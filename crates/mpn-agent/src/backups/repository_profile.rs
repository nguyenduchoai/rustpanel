use mpn_protocol::backup::valid_profile;
use std::io::Read;
use std::{
    fs, io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::Command,
};

const ENGINE: &str = "/usr/local/lib/rustpanel/rustic";
const PROFILES: &str = "/etc/rustpanel/backups";
const PRIVATE: &str = "Thư mục và tệp cấu hình sao lưu cần thuộc root với quyền truy cập riêng.";
const BINARY: &str = "Cần cài bộ máy sao lưu rustic của RustPanel trên VPS.";

/// The native profile contains backend credentials. Every directory through
/// which it is looked up must be controlled by root, including the binary's parent chain.
pub(super) fn trusted_directories(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(PRIVATE.into());
    }
    crate::site_binding::secure_parent(path).map_err(|_| PRIVATE.into())
}

pub(super) fn private_directory(path: &Path) -> Result<(), String> {
    trusted_directories(path)?;
    let m = fs::symlink_metadata(path).map_err(|_| PRIVATE)?;
    if m.mode() & 0o7777 != 0o700 {
        return Err(PRIVATE.into());
    }
    Ok(())
}

fn private_file(path: &Path) -> Result<(), String> {
    let m = fs::symlink_metadata(path).map_err(|_| PRIVATE)?;
    if !m.is_file()
        || m.uid() != 0
        || m.nlink() != 1
        || !matches!(m.mode() & 0o7777, 0o600 | 0o400)
        || m.len() == 0
    {
        return Err(PRIVATE.into());
    }
    Ok(())
}

fn check_profile(base: &Path, name: &str) -> Result<(), String> {
    if !valid_profile(name) {
        return Err("Tên kho sao lưu không hợp lệ.".into());
    }
    let dir = base.join(name);
    private_directory(&dir)?;
    for file in ["profile.toml", "password"] {
        private_file(&dir.join(file))?;
    }
    Ok(())
}

pub(in crate::backups) fn profiles() -> Result<Vec<String>, String> {
    let base = Path::new(PROFILES);
    match fs::symlink_metadata(base) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        Err(_) => return Err(PRIVATE.into()),
        Ok(_) => private_directory(base)?,
    }
    let mut profiles = Vec::new();
    for entry in fs::read_dir(base).map_err(|_| PRIVATE)? {
        let name = entry.map_err(|_| PRIVATE)?.file_name();
        if let Some(name) = name.to_str().filter(|n| valid_profile(n)) {
            check_profile(base, name)?;
            profiles.push(name.to_owned());
        }
    }
    profiles.sort();
    Ok(profiles)
}

pub(super) fn command(name: &str) -> Result<Command, String> {
    let base = Path::new(PROFILES);
    private_directory(base)?;
    check_profile(base, name)?;
    let bin = Path::new(ENGINE);
    trusted_directories(bin.parent().ok_or(BINARY)?).map_err(|_| BINARY)?;
    let m = fs::symlink_metadata(bin).map_err(|_| BINARY)?;
    if !m.is_file()
        || m.uid() != 0
        || m.nlink() != 1
        || m.mode() & 0o022 != 0
        || m.mode() & 0o100 == 0
    {
        return Err(BINARY.into());
    }
    let dir = base.join(name);
    let profile = dir.join("profile.toml");
    // A target definition contains a handful of strings. Bound the read before TOML parsing.
    const MAX_PROFILE: u64 = 64 * 1024;
    let input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&profile)
        .map_err(|_| PRIVATE)?;
    let mut content = String::new();
    if input
        .take(MAX_PROFILE + 1)
        .read_to_string(&mut content)
        .map_err(|_| PRIVATE)? as u64
        > MAX_PROFILE
    {
        return Err(PRIVATE.into());
    }
    super::config::validate(&dir, &content)?;
    let mut c = Command::new(bin);
    c.env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", "/var/empty")
        .env("LANG", "C")
        .env("TZ", "UTC")
        .current_dir("/")
        .args([
            "--no-progress",
            "--no-cache",
            "--log-level",
            "error",
            "--use-profile",
        ])
        .arg(profile)
        .arg("--password-file")
        .arg(dir.join("password"));
    Ok(c)
}
