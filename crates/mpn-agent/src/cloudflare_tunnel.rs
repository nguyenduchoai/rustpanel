//! Privileged root operations for managing Cloudflare Tunnel (`cloudflared`)
//! so home-network / behind-NAT servers can publish `/panel` and websites safely
//! without opening router ports or needing a static public IP.

use crate::security_triage::redact_sensitive;
use mpn_protocol::{
    validate_quick_target_url, CloudflareTunnelOp, CloudflareTunnelStatus, RootResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

const SERVICE_NAME: &str = "rustpanel-cloudflared.service";
const UNIT_PATH: &str = "/etc/systemd/system/rustpanel-cloudflared.service";
const ENV_PATH: &str = "/etc/rustpanel/cloudflared.env";
const META_PATH: &str = "/etc/rustpanel/cloudflared.json";
const INSTALL_BIN_PATH: &str = "/usr/local/bin/cloudflared";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct TunnelMeta {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    panel_hostname: Option<String>,
    #[serde(default)]
    quick_target_url: Option<String>,
}

fn find_cloudflared_bin() -> Option<PathBuf> {
    for candidate in [INSTALL_BIN_PATH, "/usr/bin/cloudflared", "/bin/cloudflared"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    Command::new("which")
        .arg("cloudflared")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
        .filter(|p| p.is_file())
}

fn read_version(bin: &Path) -> Option<String> {
    let out = Command::new(bin).arg("--version").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().next().unwrap_or("").trim();
    if line.is_empty() {
        let err = String::from_utf8_lossy(&out.stderr);
        let eline = err.lines().next().unwrap_or("").trim();
        (!eline.is_empty()).then(|| eline.to_string())
    } else {
        Some(line.to_string())
    }
}

fn load_meta() -> TunnelMeta {
    fs::read_to_string(META_PATH)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_meta(meta: &TunnelMeta) -> Result<(), String> {
    fs::create_dir_all("/etc/rustpanel").map_err(|e| format!("Không tạo được /etc/rustpanel: {e}"))?;
    let data = serde_json::to_string_pretty(meta).map_err(|e| e.to_string())?;
    write_private_file(Path::new(META_PATH), data.as_bytes(), 0o600)
}

fn write_private_file(path: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "Đường dẫn tệp không có thư mục cha.".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("Không tạo được thư mục: {e}"))?;
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("cf"),
        std::process::id()
    ));
    fs::write(&tmp, content).map_err(|e| format!("Không ghi được tệp tạm: {e}"))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("Không đặt được quyền tệp: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("Không lưu được tệp {}: {e}", path.display()))?;
    Ok(())
}

fn service_state() -> (bool, String) {
    let out = Command::new("systemctl")
        .args(["is-active", SERVICE_NAME])
        .output();
    match out {
        Ok(o) => {
            let text = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let state = if text.is_empty() {
                "inactive".to_string()
            } else {
                text
            };
            (o.status.success() && state == "active", state)
        }
        Err(_) => (false, "unknown".to_string()),
    }
}

fn read_journal_logs(tail: usize) -> String {
    let n = tail.clamp(1, 500).to_string();
    let out = Command::new("journalctl")
        .args(["-u", SERVICE_NAME, "-n", &n, "--no-pager", "-o", "short-iso"])
        .output();
    match out {
        Ok(o) => {
            let text = String::from_utf8_lossy(&o.stdout);
            redact_sensitive(text.trim())
        }
        Err(e) => format!("Không đọc được journalctl: {e}"),
    }
}

pub fn extract_trycloudflare_url(logs: &str) -> Option<String> {
    // Pick the most recent `https://<slug>.trycloudflare.com` URL emitted by cloudflared.
    let mut found: Option<String> = None;
    for token in logs.split(|c: char| c.is_whitespace() || matches!(c, '|' | '"' | '\'' | '<' | '>' | ')')) {
        if let Some(rest) = token.strip_prefix("https://") {
            let host = rest.trim_end_matches(['/', '.', ',', ';']);
            if let Some(prefix) = host.strip_suffix(".trycloudflare.com") {
                if !prefix.is_empty()
                    && prefix.len() <= 80
                    && prefix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    found = Some(format!("https://{host}"));
                }
            }
        }
    }
    found
}

pub fn collect_status() -> CloudflareTunnelStatus {
    let bin = find_cloudflared_bin();
    let installed = bin.is_some();
    let version = bin.as_deref().and_then(read_version);
    let (service_active, service_state) = service_state();
    let meta = load_meta();
    let has_token = Path::new(ENV_PATH).is_file();
    let mode = if meta.mode.is_empty() {
        "none".to_string()
    } else {
        meta.mode.clone()
    };

    let public_url = if !service_active {
        None
    } else if mode == "quick" {
        let logs = read_journal_logs(80);
        extract_trycloudflare_url(&logs)
    } else if mode == "token" {
        meta.panel_hostname
            .as_deref()
            .filter(|h| !h.is_empty())
            .map(|h| format!("https://{h}"))
    } else {
        None
    };

    CloudflareTunnelStatus {
        installed,
        binary_path: bin.map(|p| p.display().to_string()),
        version,
        service_active,
        service_state,
        mode,
        has_token,
        panel_hostname: meta.panel_hostname,
        quick_target_url: meta.quick_target_url,
        public_url,
    }
}

fn install_cloudflared() -> Result<String, String> {
    let cf_arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => return Err(format!("Kiến trúc CPU '{other}' chưa được hỗ trợ cho cloudflared.")),
    };
    let url = format!(
        "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-{cf_arch}"
    );
    let tmp = PathBuf::from(format!("/tmp/cloudflared-download-{}", std::process::id()));
    let status = Command::new("curl")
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
            &url,
            "-o",
        ])
        .arg(&tmp)
        .output()
        .map_err(|e| format!("Không chạy được curl để tải cloudflared: {e}"))?;

    if !status.status.success() {
        let _ = fs::remove_file(&tmp);
        let stderr = String::from_utf8_lossy(&status.stderr);
        return Err(format!("Tải cloudflared thất bại: {}", stderr.trim()));
    }

    let bytes = fs::read(&tmp).map_err(|e| format!("Không đọc được binary tải về: {e}"))?;
    let _ = fs::remove_file(&tmp);
    if bytes.len() < 1024 * 1024 || &bytes[..4] != b"\x7fELF" {
        return Err("Tệp cloudflared tải về không phải binary ELF Linux hợp lệ.".into());
    }

    fs::create_dir_all("/usr/local/bin").map_err(|e| format!("Không tạo được /usr/local/bin: {e}"))?;
    write_private_file(Path::new(INSTALL_BIN_PATH), &bytes, 0o755)?;

    let ver = read_version(Path::new(INSTALL_BIN_PATH))
        .unwrap_or_else(|| "cloudflared".to_string());
    Ok(format!("Đã cài đặt thành công {ver} tại {INSTALL_BIN_PATH}."))
}

fn reload_and_start_service() -> Result<(), String> {
    let reload = Command::new("systemctl")
        .arg("daemon-reload")
        .output()
        .map_err(|e| format!("Không chạy được systemctl daemon-reload: {e}"))?;
    if !reload.status.success() {
        return Err(format!(
            "systemctl daemon-reload thất bại: {}",
            String::from_utf8_lossy(&reload.stderr).trim()
        ));
    }
    let _ = Command::new("systemctl")
        .args(["enable", SERVICE_NAME])
        .output();
    let restart = Command::new("systemctl")
        .args(["restart", SERVICE_NAME])
        .output()
        .map_err(|e| format!("Không khởi động được {SERVICE_NAME}: {e}"))?;
    if !restart.status.success() {
        return Err(format!(
            "Khởi động {SERVICE_NAME} thất bại: {}",
            String::from_utf8_lossy(&restart.stderr).trim()
        ));
    }
    Ok(())
}

fn configure_token_tunnel(token: &str, panel_hostname: Option<&str>) -> Result<CloudflareTunnelStatus, String> {
    let bin = find_cloudflared_bin()
        .ok_or_else(|| "Chưa cài đặt cloudflared. Hãy bấm 'Cài Cloudflare Tunnel (1-click)' trước.".to_string())?;
    let clean_token = token.trim();
    let clean_host = panel_hostname
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty());

    // Store token strictly in 0600 root-only environment file (never in systemd unit or argv).
    write_private_file(
        Path::new(ENV_PATH),
        format!("TUNNEL_TOKEN={clean_token}\n").as_bytes(),
        0o600,
    )?;

    let unit = format!(
        "[Unit]\n\
         Description=RustPanel Managed Cloudflare Tunnel (Named Token)\n\
         After=network-online.target nginx.service\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         EnvironmentFile={ENV_PATH}\n\
         ExecStart={} tunnel --no-autoupdate run\n\
         Restart=on-failure\n\
         RestartSec=5s\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        bin.display()
    );
    write_private_file(Path::new(UNIT_PATH), unit.as_bytes(), 0o644)?;
    save_meta(&TunnelMeta {
        mode: "token".to_string(),
        panel_hostname: clean_host,
        quick_target_url: None,
    })?;

    reload_and_start_service()?;
    thread::sleep(Duration::from_millis(800));
    Ok(collect_status())
}

fn start_quick_tunnel(raw_target: &str) -> Result<CloudflareTunnelStatus, String> {
    let bin = find_cloudflared_bin()
        .ok_or_else(|| "Chưa cài đặt cloudflared. Hãy bấm 'Cài Cloudflare Tunnel (1-click)' trước.".to_string())?;
    let target = validate_quick_target_url(raw_target)?;
    let extra_tls = if target.starts_with("https://") {
        " --no-tls-verify"
    } else {
        ""
    };

    let unit = format!(
        "[Unit]\n\
         Description=RustPanel Managed Cloudflare Quick Tunnel (TryCloudflare)\n\
         After=network-online.target nginx.service\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={} tunnel --no-autoupdate{extra_tls} --url {target}\n\
         Restart=on-failure\n\
         RestartSec=5s\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        bin.display()
    );
    write_private_file(Path::new(UNIT_PATH), unit.as_bytes(), 0o644)?;
    save_meta(&TunnelMeta {
        mode: "quick".to_string(),
        panel_hostname: None,
        quick_target_url: Some(target),
    })?;

    // Clear old service start timestamp ambiguity by capturing time right before restart
    let since_marker = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    reload_and_start_service()?;

    let mut found_url = None;
    for _ in 0..12 {
        thread::sleep(Duration::from_millis(750));
        let out = Command::new("journalctl")
            .args([
                "-u",
                SERVICE_NAME,
                "--since",
                &since_marker,
                "-n",
                "60",
                "--no-pager",
            ])
            .output();
        if let Ok(o) = out {
            let text = String::from_utf8_lossy(&o.stdout);
            if let Some(url) = extract_trycloudflare_url(&text) {
                found_url = Some(url);
                break;
            }
        }
    }

    let mut st = collect_status();
    if found_url.is_some() {
        st.public_url = found_url;
    }
    Ok(st)
}

fn stop_tunnel() -> Result<CloudflareTunnelStatus, String> {
    let _ = Command::new("systemctl")
        .args(["stop", SERVICE_NAME])
        .output();
    let _ = Command::new("systemctl")
        .args(["disable", SERVICE_NAME])
        .output();
    let mut meta = load_meta();
    meta.mode = "none".to_string();
    meta.quick_target_url = None;
    let _ = save_meta(&meta);
    Ok(collect_status())
}

pub fn handle_op(op: CloudflareTunnelOp, real_system: bool) -> RootResponse {
    if let Err(e) = op.validate() {
        return RootResponse::err(e);
    }
    match op {
        CloudflareTunnelOp::Status => {
            let status = collect_status();
            RootResponse {
                ok: true,
                message: "tunnel_status".into(),
                logs: vec![],
                data: serde_json::to_value(status).ok(),
            }
        }
        CloudflareTunnelOp::Logs { tail } => {
            let logs = read_journal_logs(tail);
            RootResponse {
                ok: true,
                message: "tunnel_logs".into(),
                logs: vec![],
                data: Some(json!({ "logs": logs })),
            }
        }
        CloudflareTunnelOp::Install => {
            if !real_system {
                return RootResponse::err("Live root helper required");
            }
            match install_cloudflared() {
                Ok(msg) => RootResponse {
                    ok: true,
                    message: msg,
                    logs: vec![],
                    data: serde_json::to_value(collect_status()).ok(),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        CloudflareTunnelOp::ConfigureToken {
            token,
            panel_hostname,
        } => {
            if !real_system {
                return RootResponse::err("Live root helper required");
            }
            match configure_token_tunnel(&token, panel_hostname.as_deref()) {
                Ok(status) => RootResponse {
                    ok: true,
                    message: "Đã cấu hình và khởi chạy Cloudflare Named Tunnel.".into(),
                    logs: vec![],
                    data: serde_json::to_value(status).ok(),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        CloudflareTunnelOp::StartQuick { target_url } => {
            if !real_system {
                return RootResponse::err("Live root helper required");
            }
            match start_quick_tunnel(&target_url) {
                Ok(status) => RootResponse {
                    ok: true,
                    message: if let Some(u) = &status.public_url {
                        format!("Đã bật Quick Tunnel công khai tại {u}")
                    } else {
                        "Đã khởi chạy Quick Tunnel (đang chờ Cloudflare cấp URL — bấm Làm mới sau vài giây).".into()
                    },
                    logs: vec![],
                    data: serde_json::to_value(status).ok(),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        CloudflareTunnelOp::Stop => {
            if !real_system {
                return RootResponse::err("Live root helper required");
            }
            match stop_tunnel() {
                Ok(status) => RootResponse {
                    ok: true,
                    message: "Đã dừng Cloudflare Tunnel.".into(),
                    logs: vec![],
                    data: serde_json::to_value(status).ok(),
                },
                Err(e) => RootResponse::err(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_latest_trycloudflare_url_from_journal_output() {
        let sample = "\
2026-12-14T10:00:01Z host cloudflared[101]: +------------------------------------------------------------+\n\
2026-12-14T10:00:01Z host cloudflared[101]: |  Your quick Tunnel has been created! Visit it at:          |\n\
2026-12-14T10:00:01Z host cloudflared[101]: |  https://quiet-river-1234.trycloudflare.com                |\n\
2026-12-14T10:00:01Z host cloudflared[101]: +------------------------------------------------------------+\n\
2026-12-14T10:05:01Z host cloudflared[202]: |  https://bright-forest-9988.trycloudflare.com              |\n";
        assert_eq!(
            extract_trycloudflare_url(sample).as_deref(),
            Some("https://bright-forest-9988.trycloudflare.com")
        );
        assert_eq!(extract_trycloudflare_url("no tunnel url yet"), None);
    }
}
