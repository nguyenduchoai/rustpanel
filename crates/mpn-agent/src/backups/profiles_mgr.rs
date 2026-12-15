//! Provision and manage encrypted rustic backup storage profiles (Local, S3/R2, Google Drive, OneDrive)
//! as well as 1-click installation of `rustic` (pinned SHA-256) and `rclone`.

use super::{config, process, profile};
use mpn_protocol::backup::{
    valid_cloud_folder, valid_profile, BackupEngineStatus, BackupProfileOp, BackupProfileSummary,
    BackupStorageConfig,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const RUSTIC_VERSION: &str = "v0.12.0";
const RUSTIC_X86_ARCHIVE_SHA: &str =
    "c7dc0772bb6e81f9acdcd7c2642c076c99455b20e3a57b2dfc1b7caee0035184";
const RUSTIC_X86_BIN_SHA: &str =
    "ab2998f1b3ca85ce94a814ab353b8d084535f68485125fd0095433ecd039d5e5";
const RUSTIC_ARM_ARCHIVE_SHA: &str =
    "192d0701216edecba4d523b5ce0e1183b3904140791789ee4974bf70b41b483b";
const RUSTIC_ARM_BIN_SHA: &str =
    "2150b8b3f2ca73a859f32fae090f2dce136daee31084323dfc97b46befeace5c";

const TEST_TIMEOUT: Duration = Duration::from_secs(60);

pub(in crate::backups) fn dispatch(op: &BackupProfileOp) -> Result<Value, String> {
    match op {
        BackupProfileOp::Status => serde_json::to_value(collect_status()).map_err(|e| e.to_string()),
        BackupProfileOp::InstallRustic => install_rustic(),
        BackupProfileOp::InstallRclone => install_rclone(),
        BackupProfileOp::UpsertProfile {
            name,
            config,
            encryption_password,
            init_repository,
        } => upsert_profile(
            name,
            config,
            encryption_password.as_deref(),
            *init_repository,
        ),
        BackupProfileOp::TestProfile { name } => test_profile(name),
        BackupProfileOp::DeleteProfile { name } => delete_profile(name),
    }
}

fn read_cmd_version(bin: &Path) -> Option<String> {
    let out = Command::new(bin).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn is_valid_rustic_bin() -> bool {
    let p = Path::new(profile::ENGINE);
    let Ok(m) = fs::symlink_metadata(p) else {
        return false;
    };
    m.is_file()
        && m.uid() == 0
        && m.nlink() == 1
        && m.mode() & 0o022 == 0
        && m.mode() & 0o100 != 0
}

fn classify_profile(dir: &Path, name: &str) -> BackupProfileSummary {
    let profile_path = dir.join("profile.toml");
    let raw = fs::read_to_string(&profile_path).unwrap_or_default();
    let parsed: Option<toml::Value> = toml::from_str(&raw).ok();
    let repo = parsed
        .as_ref()
        .and_then(|v| v.get("repository"))
        .and_then(|r| r.get("repository"))
        .and_then(|s| s.as_str())
        .unwrap_or("");
    let opts = parsed
        .as_ref()
        .and_then(|v| v.get("repository"))
        .and_then(|r| r.get("options"))
        .and_then(|o| o.as_table());

    if repo == "opendal:s3" {
        let bucket = opts
            .and_then(|o| o.get("bucket"))
            .and_then(|v| v.as_str())
            .unwrap_or("s3");
        let root = opts
            .and_then(|o| o.get("root"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim_matches('/');
        let endpoint = opts
            .and_then(|o| o.get("endpoint"))
            .and_then(|v| v.as_str())
            .and_then(|u| reqwest::Url::parse(u).ok())
            .and_then(|u| u.host_str().map(ToOwned::to_owned));
        let mut target = if root.is_empty() {
            format!("S3 · {bucket}")
        } else {
            format!("S3 · {bucket}/{root}")
        };
        if let Some(host) = endpoint {
            target.push_str(&format!(" ({host})"));
        }
        return BackupProfileSummary {
            name: name.to_string(),
            kind: "s3".into(),
            target,
        };
    }

    if let Some(rest) = repo.strip_prefix("rclone:") {
        let folder = rest.split_once(':').map(|(_, f)| f).unwrap_or(rest);
        let rclone_raw = fs::read_to_string(dir.join("rclone.conf")).unwrap_or_default();
        let (kind, label) = detect_rclone_kind(&rclone_raw);
        return BackupProfileSummary {
            name: name.to_string(),
            kind: kind.into(),
            target: format!("{label} · {folder}"),
        };
    }

    if let Some(rest_url) = repo.strip_prefix("rest:") {
        let host = reqwest::Url::parse(rest_url)
            .ok()
            .and_then(|u| u.host_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| "https".into());
        return BackupProfileSummary {
            name: name.to_string(),
            kind: "rest".into(),
            target: format!("REST HTTPS · {host}"),
        };
    }

    BackupProfileSummary {
        name: name.to_string(),
        kind: "local".into(),
        target: if repo.is_empty() {
            "Local".into()
        } else {
            format!("Local · {repo}")
        },
    }
}

pub(crate) fn detect_rclone_kind(rclone_conf: &str) -> (&'static str, &'static str) {
    for line in rclone_conf.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("type") {
            if let Some(val) = rest.trim_start().strip_prefix('=') {
                match val.trim().to_ascii_lowercase().as_str() {
                    "drive" => return ("gdrive", "Google Drive"),
                    "onedrive" => return ("onedrive", "OneDrive"),
                    _ => {}
                }
            }
        }
    }
    ("rclone", "rclone")
}

pub(super) fn collect_status() -> BackupEngineStatus {
    let rustic_installed = is_valid_rustic_bin();
    let rustic_version = if rustic_installed {
        read_cmd_version(Path::new(profile::ENGINE))
    } else {
        None
    };
    let rclone_bin = profile::find_rclone_bin();
    let rclone_installed = rclone_bin.is_some();
    let rclone_version = rclone_bin.as_deref().and_then(read_cmd_version);

    let mut profiles = Vec::new();
    let base = Path::new(profile::PROFILES);
    if let Ok(names) = profile::profiles() {
        for name in names {
            profiles.push(classify_profile(&base.join(&name), &name));
        }
    }

    BackupEngineStatus {
        rustic_installed,
        rustic_version,
        rclone_installed,
        rclone_version,
        profiles,
    }
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|e| format!("Không đọc được tệp: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32768];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Lỗi đọc tệp tính SHA-256: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn ensure_dir_mode(dir: &Path, mode: u32) -> Result<(), String> {
    match fs::DirBuilder::new().mode(mode).create(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            return Err(format!("Không tạo được thư mục {}: {e}", dir.display()));
        }
        _ => {}
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("Không đặt được quyền cho {}: {e}", dir.display()))
}

fn write_private_file(path: &Path, content: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "Đường dẫn tệp không có thư mục cha.".to_string())?;
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("bak"),
        std::process::id()
    ));
    fs::write(&tmp, content).map_err(|e| format!("Không ghi được tệp cấu hình: {e}"))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("Không đặt được quyền 0600: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("Không lưu được tệp {}: {e}", path.display()))
}

fn random_hex_password() -> Result<String, String> {
    let mut f = fs::File::open("/dev/urandom")
        .map_err(|_| "Không tạo được mật khẩu ngẫu nhiên từ /dev/urandom.".to_string())?;
    let mut bytes = [0u8; 32];
    f.read_exact(&mut bytes)
        .map_err(|_| "Không đọc đủ byte ngẫu nhiên để sinh mật khẩu.".to_string())?;
    Ok(hex::encode(bytes))
}

fn install_rustic() -> Result<Value, String> {
    if is_valid_rustic_bin() {
        let st = collect_status();
        return Ok(json!({
            "message": format!("rustic đã được cài sẵn ({}).", st.rustic_version.as_deref().unwrap_or(RUSTIC_VERSION)),
            "status": st,
        }));
    }

    let (target, archive_sha, bin_sha) = match std::env::consts::ARCH {
        "x86_64" => (
            "x86_64-unknown-linux-musl",
            RUSTIC_X86_ARCHIVE_SHA,
            RUSTIC_X86_BIN_SHA,
        ),
        "aarch64" => (
            "aarch64-unknown-linux-musl",
            RUSTIC_ARM_ARCHIVE_SHA,
            RUSTIC_ARM_BIN_SHA,
        ),
        other => return Err(format!("Kiến trúc CPU {other} chưa hỗ trợ tải tự động rustic.")),
    };

    ensure_dir_mode(Path::new("/usr/local/lib"), 0o755)?;
    ensure_dir_mode(Path::new("/usr/local/lib/rustpanel"), 0o755)?;

    let tmp = tempfile::Builder::new()
        .prefix("rp-rustic-")
        .tempdir()
        .map_err(|e| format!("Không tạo được thư mục tạm: {e}"))?;
    let archive_path = tmp.path().join("rustic.tar.gz");
    let url = format!(
        "https://github.com/rustic-rs/rustic/releases/download/{RUSTIC_VERSION}/rustic-{RUSTIC_VERSION}-{target}.tar.gz"
    );

    let dl = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--retry",
            "2",
            "--connect-timeout",
            "15",
            "--max-time",
            "300",
            "-o",
        ])
        .arg(&archive_path)
        .arg(&url)
        .output()
        .map_err(|e| format!("Không chạy được curl để tải rustic: {e}"))?;
    if !dl.status.success() {
        return Err(format!(
            "Tải gói rustic thất bại: {}",
            String::from_utf8_lossy(&dl.stderr).trim()
        ));
    }

    if sha256_file(&archive_path)? != archive_sha {
        return Err("SHA-256 của gói rustic tải về không khớp chữ ký kiểm định.".into());
    }

    let bin_stage = PathBuf::from(format!("/usr/local/lib/rustpanel/.rustic.{}", std::process::id()));
    let tar = Command::new("tar")
        .args(["-xzf"])
        .arg(&archive_path)
        .args(["-C"])
        .arg(tmp.path())
        .arg("rustic")
        .output()
        .map_err(|e| format!("Không giải nén được rustic: {e}"))?;
    if !tar.status.success() {
        return Err("Giải nén gói rustic thất bại.".into());
    }

    let extracted = tmp.path().join("rustic");
    if sha256_file(&extracted)? != bin_sha {
        return Err("SHA-256 của binary rustic không khớp.".into());
    }
    fs::copy(&extracted, &bin_stage).map_err(|e| format!("Không chép được rustic: {e}"))?;
    fs::set_permissions(&bin_stage, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("Không đặt quyền thực thi rustic: {e}"))?;
    fs::rename(&bin_stage, profile::ENGINE)
        .map_err(|e| format!("Không hoàn tất cài đặt rustic: {e}"))?;

    let st = collect_status();
    Ok(json!({
        "message": format!("Đã cài đặt thành công rustic ({}) đã xác minh SHA-256.", st.rustic_version.as_deref().unwrap_or(RUSTIC_VERSION)),
        "status": st,
    }))
}

fn install_rclone() -> Result<Value, String> {
    if let Some(bin) = profile::find_rclone_bin() {
        let st = collect_status();
        return Ok(json!({
            "message": format!(
                "rclone đã được cài sẵn tại {} ({}).",
                bin.display(),
                st.rclone_version.as_deref().unwrap_or("rclone")
            ),
            "status": st,
        }));
    }

    let arch_slug = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => return Err(format!("Kiến trúc CPU {other} chưa hỗ trợ cài tự động rclone.")),
    };

    // 1. Try downloading official rclone binary zip from downloads.rclone.org
    let mut official_err: Option<String> = None;
    let tmp = tempfile::Builder::new()
        .prefix("rp-rclone-")
        .tempdir()
        .map_err(|e| format!("Không tạo được thư mục tạm: {e}"))?;
    let zip_path = tmp.path().join("rclone.zip");
    let url = format!("https://downloads.rclone.org/rclone-current-linux-{arch_slug}.zip");

    let dl = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--retry",
            "2",
            "--connect-timeout",
            "15",
            "--max-time",
            "300",
            "-o",
        ])
        .arg(&zip_path)
        .arg(&url)
        .output();

    let mut installed_official = false;
    if let Ok(o) = dl {
        if o.status.success() {
            let extract_dir = tmp.path().join("out");
            let _ = fs::create_dir_all(&extract_dir);
            let extracted_ok = Command::new("unzip")
                .args(["-q", "-o"])
                .arg(&zip_path)
                .args(["-d"])
                .arg(&extract_dir)
                .status()
                .is_ok_and(|s| s.success())
                || Command::new("python3")
                    .args(["-m", "zipfile", "-e"])
                    .arg(&zip_path)
                    .arg(&extract_dir)
                    .status()
                    .is_ok_and(|s| s.success());

            if extracted_ok {
                if let Some(rclone_src) = find_file_named(&extract_dir, "rclone") {
                    ensure_dir_mode(Path::new("/usr/local/bin"), 0o755)?;
                    let stage = PathBuf::from(format!("/usr/local/bin/.rclone.{}", std::process::id()));
                    if fs::copy(&rclone_src, &stage).is_ok()
                        && fs::set_permissions(&stage, fs::Permissions::from_mode(0o755)).is_ok()
                        && fs::rename(&stage, "/usr/local/bin/rclone").is_ok()
                    {
                        installed_official = true;
                    } else {
                        let _ = fs::remove_file(&stage);
                    }
                }
            }
        } else {
            official_err = Some(String::from_utf8_lossy(&o.stderr).trim().to_string());
        }
    }

    // 2. Fallback to apt-get install -y rclone on Debian/Ubuntu
    if !installed_official {
        let apt_update = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["update", "-qq"])
            .output();
        if apt_update.is_err() {
            return Err(format!(
                "Không tải được rclone từ downloads.rclone.org ({}) và không chạy được apt-get.",
                official_err.unwrap_or_else(|| "lỗi mạng".into())
            ));
        }
        let apt_inst = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["install", "-y", "-qq", "rclone"])
            .output()
            .map_err(|e| format!("Không chạy được apt-get install rclone: {e}"))?;
        if !apt_inst.status.success() {
            return Err(format!(
                "Cài đặt rclone thất bại: {}",
                String::from_utf8_lossy(&apt_inst.stderr).trim()
            ));
        }
    }

    let st = collect_status();
    if !st.rclone_installed {
        return Err("Đã chạy cài đặt nhưng chưa tìm thấy binary rclone hợp lệ thuộc root.".into());
    }
    Ok(json!({
        "message": format!(
            "Đã cài đặt rclone ({}) — sẵn sàng kết nối Google Drive & OneDrive.",
            st.rclone_version.as_deref().unwrap_or("rclone")
        ),
        "status": st,
    }))
}

fn find_file_named(dir: &Path, target: &str) -> Option<PathBuf> {
    for entry in fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let p = entry.path();
        if p.is_file() && entry.file_name() == target {
            return Some(p);
        }
        if p.is_dir() {
            if let Some(found) = find_file_named(&p, target) {
                return Some(found);
            }
        }
    }
    None
}

fn sanitize_single_line(value: &str, label: &str, max_len: usize) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > max_len || trimmed.chars().any(char::is_control) {
        return Err(format!("{label} không hợp lệ."));
    }
    Ok(trimmed.to_string())
}

fn sanitize_optional_line(value: &Option<String>, label: &str, max_len: usize) -> Result<Option<String>, String> {
    match value.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) => {
            if v.len() > max_len || v.chars().any(char::is_control) {
                return Err(format!("{label} không hợp lệ."));
            }
            Ok(Some(v.to_string()))
        }
    }
}

pub(crate) fn normalize_oauth_token_json(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 16384 {
        return Err("OAuth Token JSON trống hoặc quá lớn.".into());
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|_| {
        "OAuth Token phải là chuỗi JSON hợp lệ (ví dụ lấy từ lệnh `rclone authorize \"drive\"` hoặc `rclone authorize \"onedrive\"`)."
    })?;
    let obj = val
        .as_object()
        .ok_or("OAuth Token phải là JSON object dạng {\"access_token\":\"...\",...}.")?;
    if !obj.contains_key("access_token") && !obj.contains_key("refresh_token") {
        return Err("OAuth Token JSON thiếu trường `access_token` hoặc `refresh_token`.".into());
    }
    serde_json::to_string(&val).map_err(|_| "Không chuẩn hoá được OAuth Token JSON.".into())
}

fn toml_quote(s: &str) -> Result<String, String> {
    serde_json::to_string(s).map_err(|_| "Không mã hoá được chuỗi cấu hình TOML.".into())
}

pub(crate) fn build_gdrive_rclone_conf(
    token_compact: &str,
    root_folder_id: Option<&str>,
    team_drive: Option<&str>,
    client_id: Option<&str>,
    client_secret: Option<&str>,
) -> String {
    let mut out = String::from("[remote]\ntype = drive\nscope = drive\n");
    if let Some(cid) = client_id {
        out.push_str(&format!("client_id = {cid}\n"));
    }
    if let Some(csec) = client_secret {
        out.push_str(&format!("client_secret = {csec}\n"));
    }
    out.push_str(&format!("token = {token_compact}\n"));
    if let Some(rf) = root_folder_id {
        out.push_str(&format!("root_folder_id = {rf}\n"));
    }
    if let Some(td) = team_drive {
        out.push_str(&format!("team_drive = {td}\n"));
    }
    out
}

pub(crate) fn build_onedrive_rclone_conf(
    token_compact: &str,
    drive_id: Option<&str>,
    drive_type: Option<&str>,
    client_id: Option<&str>,
    client_secret: Option<&str>,
) -> String {
    let mut out = String::from("[remote]\ntype = onedrive\n");
    if let Some(cid) = client_id {
        out.push_str(&format!("client_id = {cid}\n"));
    }
    if let Some(csec) = client_secret {
        out.push_str(&format!("client_secret = {csec}\n"));
    }
    out.push_str(&format!("token = {token_compact}\n"));
    if let Some(did) = drive_id {
        out.push_str(&format!("drive_id = {did}\n"));
    }
    if let Some(dt) = drive_type {
        out.push_str(&format!("drive_type = {dt}\n"));
    }
    out
}

/// Auto-discover OneDrive `drive_id` and `drive_type` using `rclone backend drives` so users
/// only have to paste the JSON token from `rclone authorize "onedrive"`.
fn discover_onedrive_drive(
    rclone_bin: &Path,
    token_compact: &str,
    client_id: Option<&str>,
    client_secret: Option<&str>,
) -> Result<(String, String), String> {
    let tmp = tempfile::Builder::new()
        .prefix("rp-od-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .map_err(|e| format!("Không tạo được thư mục tạm để nhận diện OneDrive: {e}"))?;
    let conf_path = tmp.path().join("rclone.conf");
    let seed = build_onedrive_rclone_conf(token_compact, None, None, client_id, client_secret);
    write_private_file(&conf_path, seed.as_bytes())?;

    let out = Command::new(rclone_bin)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("RCLONE_CONFIG", &conf_path)
        .env("XDG_CACHE_HOME", tmp.path())
        .env("TMPDIR", tmp.path())
        .args(["backend", "drives", "remote:"])
        .output()
        .map_err(|e| format!("Không chạy được rclone để nhận diện OneDrive: {e}"))?;

    if !out.status.success() {
        return Err(
            "Không tự động nhận diện được OneDrive từ token đã dán. Hãy kiểm tra lại token từ `rclone authorize \"onedrive\"` hoặc điền thủ công Drive ID."
                .into(),
        );
    }

    let drives: Vec<Value> = serde_json::from_slice(&out.stdout).map_err(|_| {
        "Phản hồi danh sách ổ OneDrive chưa hợp lệ. Hãy nhập thủ công Drive ID và Drive Type."
    })?;
    let chosen = drives
        .iter()
        .find(|d| d.get("driveType").and_then(Value::as_str) == Some("personal"))
        .or_else(|| drives.first())
        .ok_or("Tài khoản OneDrive không có ổ lưu trữ nào khả dụng.")?;

    let id = chosen
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .ok_or("Không đọc được `drive_id` của OneDrive.")?;
    let dtype = chosen
        .get("driveType")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| matches!(*s, "personal" | "business" | "documentLibrary"))
        .unwrap_or("personal");

    Ok((id.to_string(), dtype.to_string()))
}

fn upsert_profile(
    name: &str,
    storage: &BackupStorageConfig,
    encryption_password: Option<&str>,
    init_repository: bool,
) -> Result<Value, String> {
    if !valid_profile(name) {
        return Err("Tên kho chỉ gồm 1–32 chữ thường, số và dấu gạch ngang (bắt đầu bằng chữ thường).".into());
    }

    // Never tighten `/etc/rustpanel` permissions — `rustpanel-local` needs traverse access to read auth files.
    if !Path::new("/etc/rustpanel").exists() {
        ensure_dir_mode(Path::new("/etc/rustpanel"), 0o755)?;
    }
    let base = Path::new(profile::PROFILES);
    ensure_dir_mode(base, 0o700)?;
    profile::private_directory(base)?;

    let dir = base.join(name);
    let existed = dir.exists();

    // Build profile.toml + optional rclone.conf
    let (profile_toml, rclone_conf_opt, kind_label) = match storage {
        BackupStorageConfig::Local { path } => {
            let repo_path = match path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(p) => {
                    let pp = Path::new(p);
                    if !pp.is_absolute()
                        || p.chars().any(char::is_control)
                        || pp.components().any(|c| matches!(c, std::path::Component::ParentDir))
                    {
                        return Err("Đường dẫn kho cục bộ phải là đường dẫn tuyệt đối an toàn (vd: /var/backups/rustpanel/repository).".into());
                    }
                    p.to_string()
                }
                None => {
                    ensure_dir_mode(Path::new("/var/backups"), 0o755)?;
                    ensure_dir_mode(Path::new("/var/backups/rustpanel"), 0o700)?;
                    if name == "local" {
                        "/var/backups/rustpanel/repository".to_string()
                    } else {
                        format!("/var/backups/rustpanel/{name}")
                    }
                }
            };
            if let Some(parent) = Path::new(&repo_path).parent() {
                profile::trusted_directories(parent)
                    .map_err(|_| "Thư mục cha của kho cục bộ phải do root quản lý.")?;
            }
            ensure_dir_mode(Path::new(&repo_path), 0o700)?;
            let toml = format!("[repository]\nrepository = {}\n", toml_quote(&repo_path)?);
            (toml, None, "local")
        }
        BackupStorageConfig::S3 {
            endpoint,
            region,
            bucket,
            root,
            access_key_id,
            secret_access_key,
        } => {
            let endpoint = sanitize_single_line(endpoint, "Endpoint S3", 256)?;
            let region = sanitize_single_line(region, "Region S3", 64)?;
            let bucket = sanitize_single_line(bucket, "Bucket S3", 128)?;
            let access_key_id = sanitize_single_line(access_key_id, "Access Key ID", 256)?;
            let secret_access_key =
                sanitize_single_line(secret_access_key, "Secret Access Key", 512)?;
            let root = sanitize_optional_line(root, "Thư mục gốc S3", 160)?;

            let mut toml = String::from(
                "[repository]\nrepository = \"opendal:s3\"\n\n[repository.options]\n",
            );
            toml.push_str(&format!("endpoint = {}\n", toml_quote(&endpoint)?));
            toml.push_str(&format!("region = {}\n", toml_quote(&region)?));
            toml.push_str(&format!("bucket = {}\n", toml_quote(&bucket)?));
            if let Some(r) = root {
                toml.push_str(&format!("root = {}\n", toml_quote(&r)?));
            }
            toml.push_str(&format!("access_key_id = {}\n", toml_quote(&access_key_id)?));
            toml.push_str(&format!(
                "secret_access_key = {}\n",
                toml_quote(&secret_access_key)?
            ));
            (toml, None, "s3")
        }
        BackupStorageConfig::Gdrive {
            token_json,
            folder_path,
            root_folder_id,
            team_drive,
            client_id,
            client_secret,
        } => {
            if profile::find_rclone_bin().is_none() {
                return Err(
                    "Cần cài đặt `rclone` trước khi thêm kho Google Drive (bấm nút \"Cài rclone\" ở trên)."
                        .into(),
                );
            }
            let folder = folder_path.trim().trim_matches('/');
            if !valid_cloud_folder(folder) {
                return Err("Thư mục trên Google Drive không hợp lệ (vd: RustPanelBackups).".into());
            }
            let token_compact = normalize_oauth_token_json(token_json)?;
            let rf = sanitize_optional_line(root_folder_id, "Root Folder ID", 128)?;
            let td = sanitize_optional_line(team_drive, "Team Drive ID", 128)?;
            let cid = sanitize_optional_line(client_id, "Client ID", 256)?;
            let csec = sanitize_optional_line(client_secret, "Client Secret", 256)?;

            let conf = build_gdrive_rclone_conf(
                &token_compact,
                rf.as_deref(),
                td.as_deref(),
                cid.as_deref(),
                csec.as_deref(),
            );
            let toml = format!(
                "[repository]\nrepository = {}\n",
                toml_quote(&format!("rclone:remote:{folder}"))?
            );
            (toml, Some(conf), "gdrive")
        }
        BackupStorageConfig::Onedrive {
            token_json,
            folder_path,
            drive_id,
            drive_type,
            client_id,
            client_secret,
        } => {
            let rclone_bin = profile::find_rclone_bin().ok_or(
                "Cần cài đặt `rclone` trước khi thêm kho OneDrive (bấm nút \"Cài rclone\" ở trên).",
            )?;
            let folder = folder_path.trim().trim_matches('/');
            if !valid_cloud_folder(folder) {
                return Err("Thư mục trên OneDrive không hợp lệ (vd: RustPanelBackups).".into());
            }
            let token_compact = normalize_oauth_token_json(token_json)?;
            let cid = sanitize_optional_line(client_id, "Client ID", 256)?;
            let csec = sanitize_optional_line(client_secret, "Client Secret", 256)?;
            let manual_did = sanitize_optional_line(drive_id, "Drive ID", 128)?;
            let manual_dtype = sanitize_optional_line(drive_type, "Drive Type", 32)?;

            let (final_did, final_dtype) = match manual_did {
                Some(did) => {
                    let dt = manual_dtype.unwrap_or_else(|| "personal".into());
                    if !matches!(dt.as_str(), "personal" | "business" | "documentLibrary") {
                        return Err("Drive Type OneDrive chỉ nhận: personal, business hoặc documentLibrary.".into());
                    }
                    (did, dt)
                }
                None => discover_onedrive_drive(
                    &rclone_bin,
                    &token_compact,
                    cid.as_deref(),
                    csec.as_deref(),
                )?,
            };

            let conf = build_onedrive_rclone_conf(
                &token_compact,
                Some(&final_did),
                Some(&final_dtype),
                cid.as_deref(),
                csec.as_deref(),
            );
            let toml = format!(
                "[repository]\nrepository = {}\n",
                toml_quote(&format!("rclone:remote:{folder}"))?
            );
            (toml, Some(conf), "onedrive")
        }
    };

    // Resolve encryption password
    let mut generated_password: Option<String> = None;
    let password_content: String = match encryption_password.map(str::trim).filter(|s| !s.is_empty())
    {
        Some(pw) => {
            if pw.len() < 8 || pw.len() > 256 || pw.chars().any(char::is_control) {
                return Err("Mật khẩu mã hoá kho cần từ 8–256 ký tự (không chứa ký tự xuống dòng).".into());
            }
            pw.to_string()
        }
        None => {
            let existing_pw = dir.join("password");
            if existed && existing_pw.is_file() {
                fs::read_to_string(&existing_pw)
                    .map_err(|_| "Không đọc được mật khẩu mã hoá hiện có của kho.")?
                    .trim()
                    .to_string()
            } else {
                let gen = random_hex_password()?;
                generated_password = Some(gen.clone());
                gen
            }
        }
    };

    // Stage directory atomically before validating & activating
    let stage = tempfile::Builder::new()
        .prefix(&format!(".{name}."))
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(base)
        .map_err(|e| format!("Không tạo được thư mục tạm cho kho sao lưu: {e}"))?;

    write_private_file(&stage.path().join("password"), format!("{password_content}\n").as_bytes())?;
    if let Some(rc) = &rclone_conf_opt {
        write_private_file(&stage.path().join("rclone.conf"), rc.as_bytes())?;
    }
    write_private_file(&stage.path().join("profile.toml"), profile_toml.as_bytes())?;

    // Validate with the exact same validator used at backup/restore runtime!
    config::validate(stage.path(), &profile_toml)?;

    if existed {
        // Replace files in existing dir cleanly
        profile::private_directory(&dir)?;
        write_private_file(&dir.join("password"), format!("{password_content}\n").as_bytes())?;
        if let Some(rc) = &rclone_conf_opt {
            write_private_file(&dir.join("rclone.conf"), rc.as_bytes())?;
        } else {
            let _ = fs::remove_file(dir.join("rclone.conf"));
        }
        write_private_file(&dir.join("profile.toml"), profile_toml.as_bytes())?;
        drop(stage);
    } else {
        let kept = stage.keep();
        if let Err(e) = fs::rename(&kept, &dir) {
            let _ = fs::remove_dir_all(&kept);
            return Err(format!("Không kích hoạt được kho sao lưu '{name}': {e}"));
        }
    }

    let mut initialized = false;
    if init_repository {
        if !is_valid_rustic_bin() {
            if !existed {
                let _ = fs::remove_dir_all(&dir);
            }
            return Err(
                "Chưa cài bộ máy rustic. Hãy bấm \"Cài rustic\" trước khi khởi tạo kho sao lưu."
                    .into(),
            );
        }
        let mut init_cmd = profile::command(name)?;
        init_cmd.arg("init");
        if process::run(&mut init_cmd, TEST_TIMEOUT).is_ok() {
            initialized = true;
        } else {
            // Repository may already exist (e.g., reconnecting existing Google Drive/OneDrive/S3 repo on a new VPS).
            let mut verify_cmd = profile::command(name)?;
            verify_cmd.args(["cat", "config"]);
            if process::run(&mut verify_cmd, TEST_TIMEOUT).is_ok() {
                initialized = true;
            } else {
                if !existed {
                    let _ = fs::remove_dir_all(&dir);
                }
                return Err(format!(
                    "Không kết nối hoặc khởi tạo được kho '{name}' ({kind_label}). Kiểm tra lại token/khóa truy cập, quyền ghi thư mục hoặc mật khẩu giải mã nếu nối lại kho cũ."
                ));
            }
        }
    }

    let summary = classify_profile(&dir, name);
    Ok(json!({
        "message": format!("Đã lưu và xác minh kho sao lưu '{}' ({}).", summary.name, summary.target),
        "profile": summary,
        "initialized": initialized,
        "generated_password": generated_password,
        "status": collect_status(),
    }))
}

fn test_profile(name: &str) -> Result<Value, String> {
    if !valid_profile(name) {
        return Err("Tên kho sao lưu không hợp lệ.".into());
    }
    let mut cmd = profile::command(name)?;
    cmd.args(["cat", "config"]);
    process::run(&mut cmd, TEST_TIMEOUT).map_err(|_| {
        format!("Không đọc được kho '{name}'. Kiểm tra kết nối mạng, token Google Drive / OneDrive / S3 và mật khẩu giải mã.")
    })?;
    let summary = classify_profile(&Path::new(profile::PROFILES).join(name), name);
    Ok(json!({
        "ok": true,
        "message": format!("Kết nối & giải mã kho '{}' ({}) thành công!", summary.name, summary.target),
        "profile": summary,
    }))
}

fn delete_profile(name: &str) -> Result<Value, String> {
    if !valid_profile(name) {
        return Err("Tên kho sao lưu không hợp lệ.".into());
    }
    let base = Path::new(profile::PROFILES);
    profile::private_directory(base)?;
    let dir = base.join(name);
    let meta = fs::symlink_metadata(&dir)
        .map_err(|_| format!("Không tìm thấy kho sao lưu '{name}'."))?;
    if !meta.is_dir() || meta.uid() != 0 {
        return Err("Thư mục kho sao lưu không hợp lệ.".into());
    }
    fs::remove_dir_all(&dir)
        .map_err(|e| format!("Không xoá được cấu hình kho '{name}': {e}"))?;
    Ok(json!({
        "message": format!("Đã gỡ cấu hình kho '{name}' khỏi VPS (dữ liệu đã sao lưu trên cloud vẫn được giữ nguyên)."),
        "status": collect_status(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_validates_oauth_tokens() {
        let valid = r#" { "access_token": "ya29.abc", "refresh_token": "1//xyz", "token_type": "Bearer" } "#;
        let compact = normalize_oauth_token_json(valid).expect("valid token");
        assert!(!compact.contains('\n'));
        assert!(compact.contains("\"access_token\":\"ya29.abc\""));

        assert!(normalize_oauth_token_json("").is_err());
        assert!(normalize_oauth_token_json("not-json").is_err());
        assert!(normalize_oauth_token_json("{\"foo\":\"bar\"}").is_err());
        assert!(normalize_oauth_token_json("[]").is_err());
    }

    #[test]
    fn builds_and_detects_gdrive_and_onedrive_rclone_confs() {
        let gd = build_gdrive_rclone_conf(
            "{\"access_token\":\"t\"}",
            Some("1AbCdEf"),
            None,
            None,
            None,
        );
        assert!(gd.contains("type = drive"));
        assert!(gd.contains("root_folder_id = 1AbCdEf"));
        assert_eq!(detect_rclone_kind(&gd), ("gdrive", "Google Drive"));

        let od = build_onedrive_rclone_conf(
            "{\"access_token\":\"t\"}",
            Some("drive-123"),
            Some("personal"),
            None,
            None,
        );
        assert!(od.contains("type = onedrive"));
        assert!(od.contains("drive_id = drive-123"));
        assert!(od.contains("drive_type = personal"));
        assert_eq!(detect_rclone_kind(&od), ("onedrive", "OneDrive"));
    }
}
