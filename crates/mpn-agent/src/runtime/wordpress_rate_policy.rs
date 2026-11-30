//! Install the shared zones before any site opts in. Each site keeps the original
//! request and connection limits if the optional WordPress location snippet is absent.
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const DEFAULT_ZONE: &str = "server_tokens off;\nlimit_req_zone $binary_remote_addr zone=xgo_per_ip:10m rate=20r/s;\nlimit_conn_zone $binary_remote_addr zone=xgo_conn_per_ip:10m;\nlimit_req_status 429;\nlimit_conn_status 429;\n";
const DEFAULT_LIMIT: &str =
    "limit_req zone=xgo_per_ip burst=80 nodelay;\nlimit_conn xgo_conn_per_ip 60;\n";

fn apply(root: &Path, check_and_reload: impl Fn() -> Result<(), String>) -> Result<(), String> {
    let files = [
        ("conf.d/00-xgo-security.conf", DEFAULT_ZONE, true),
        ("xgo-snippets/ratelimit.conf", DEFAULT_LIMIT, true),
        (
            "conf.d/01-rustpanel-wordpress-core.conf",
            include_str!("wordpress-core-rate-zone.conf"),
            false,
        ),
        (
            "xgo-snippets/wordpress-core-read.conf",
            include_str!("wordpress-core-rate-limit.conf"),
            false,
        ),
    ];
    let mut created = Vec::<PathBuf>::new();
    let result = (|| {
        for (name, contents, legacy) in files {
            let target = root.join(name);
            match fs::symlink_metadata(&target) {
                Ok(m)
                    if m.is_file() && m.uid() == crate::current_uid() && m.mode() & 0o022 == 0 =>
                {
                    if !legacy
                        && fs::read(&target).map_err(|e| e.to_string())? != contents.as_bytes()
                    {
                        return Err(format!("Refusing to overwrite customized policy {name}"));
                    }
                }
                Ok(_) => return Err(format!("Untrusted Nginx policy {name}")),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    crate::atomic_file::replace(&target, contents.as_bytes(), 0o644)
                        .map_err(|e| format!("Cannot install {name}: {e}"))?;
                    created.push(target);
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        check_and_reload()
    })();
    if let Err(error) = result {
        // Old files were never replaced. Undo in reverse order so a location never
        // references a zone that has already been removed.
        for path in created.iter().rev() {
            fs::remove_file(path)
                .map_err(|e| format!("{error}; could not restore {}: {e}", path.display()))?;
        }
        if !created.is_empty() {
            check_and_reload().map_err(|rollback| format!("{error}; restored previous Nginx files but validation/reload also failed: {rollback}"))?;
        }
        return Err(error);
    }
    Ok(())
}

pub fn install() -> Result<(), String> {
    if !crate::is_effective_root() {
        return Err("Nginx policy installation requires root".into());
    }
    let root = Path::new("/etc/nginx");
    for sub in ["conf.d", "xgo-snippets"] {
        crate::site_binding::secure_parent(&root.join(sub))?;
    }
    let lock = File::open(root).map_err(|e| e.to_string())?;
    // SAFETY: this fd remains open for the full policy transaction.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    apply(root, || {
        crate::executor::run_cmd_checked("nginx", &["-t"])?;
        let status = Command::new("systemctl")
            .args(["is-active", "--quiet", "nginx"])
            .status()
            .map_err(|e| e.to_string())?;
        if status.success() {
            crate::executor::run_cmd_checked("systemctl", &["reload", "nginx"])?;
        } else if status.code() != Some(3) {
            return Err("Cannot determine Nginx service state".into());
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_preserves_old_limits_and_rolls_back_if_nginx_refuses_policy() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        for sub in ["conf.d", "xgo-snippets"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let default = dir.join("xgo-snippets/ratelimit.conf");
        fs::write(
            &default,
            "# administrator's previous dynamic and connection policy",
        )
        .unwrap();
        assert!(apply(&dir, || Err("nginx config test/reload failed".into())).is_err());
        assert!(!dir.join("conf.d/01-rustpanel-wordpress-core.conf").exists());
        assert!(!dir.join("xgo-snippets/wordpress-core-read.conf").exists());
        assert!(fs::read_to_string(&default).unwrap().contains("previous"));
        apply(&dir, || Ok(())).unwrap();
        apply(&dir, || Ok(())).unwrap();
        assert!(fs::read_to_string(dir.join("conf.d/00-xgo-security.conf"))
            .unwrap()
            .contains("rate=20r/s"));
        fs::remove_dir_all(dir).unwrap();
    }
}
