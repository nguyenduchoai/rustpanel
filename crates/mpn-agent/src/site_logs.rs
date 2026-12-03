//! Read-only bounded log inspection for a managed website (`mpn-root`).

use mpn_protocol::{SiteConfig, SiteLogKind};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;

const MAX_READ_BYTES: u64 = 256 * 1024;
const MAX_OUTPUT_BYTES: usize = 64 * 1024;

fn truncate_tail_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut start = input.len() - max_bytes;
    while !input.is_char_boundary(start) && start < input.len() {
        start += 1;
    }
    let slice = &input[start..];
    if let Some(pos) = slice.find('\n') {
        slice[pos + 1..].to_string()
    } else {
        slice.to_string()
    }
}

fn tail_lines(text: &str, tail: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let keep = tail.clamp(1, 500);
    let start = lines.len().saturating_sub(keep);
    let joined = lines[start..].join("\n");
    truncate_tail_utf8(&joined, MAX_OUTPUT_BYTES)
}

fn read_log_tail(path: &Path, tail: usize) -> Result<String, String> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(format!("Không mở được nhật ký {}: {e}", path.display())),
    };
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err(format!("Đường dẫn nhật ký không hợp lệ: {}", path.display()));
    }
    let len = meta.len();
    if len > MAX_READ_BYTES {
        file.seek(SeekFrom::Start(len - MAX_READ_BYTES))
            .map_err(|e| e.to_string())?;
    }
    let mut buf = Vec::with_capacity((len.min(MAX_READ_BYTES)) as usize);
    file.take(MAX_READ_BYTES)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    Ok(tail_lines(&text, tail))
}

fn run_log_command(program: &str, args: &[&str], tail: usize) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("Không đọc được log từ `{program}`: {e}"))?;
    let combined = if out.stdout.is_empty() && !out.status.success() {
        String::from_utf8_lossy(&out.stderr).into_owned()
    } else if out.stderr.is_empty() {
        String::from_utf8_lossy(&out.stdout).into_owned()
    } else {
        format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };
    if !out.status.success() && combined.trim().is_empty() {
        return Err(format!("Lệnh `{program}` thất bại khi đọc nhật ký."));
    }
    Ok(tail_lines(&combined, tail))
}

/// Reads the trailing lines of a website's service, Nginx, or PHP-FPM log safely.
pub fn read_site_logs(
    site: &SiteConfig,
    kind: SiteLogKind,
    tail: usize,
    real: bool,
) -> Result<serde_json::Value, String> {
    site.validate().map_err(|e| e.to_string())?;
    let tail = tail.clamp(1, 500);
    if !real {
        return Ok(serde_json::json!({
            "source": "dry-run",
            "logs": format!("[DRY-RUN] Tail {tail} lines ({kind:?}) for {}", site.name),
        }));
    }

    let log_dir = format!("/var/log/mpn/sites/{}", site.name);
    let (source, logs) = match kind {
        SiteLogKind::NginxAccess => (
            "nginx_access",
            read_log_tail(Path::new(&format!("{log_dir}/access.log")), tail)?,
        ),
        SiteLogKind::NginxError => (
            "nginx_error",
            read_log_tail(Path::new(&format!("{log_dir}/error.log")), tail)?,
        ),
        SiteLogKind::PhpFpm => (
            "php_fpm",
            read_log_tail(Path::new(&format!("{log_dir}/php-fpm.log")), tail)?,
        ),
        SiteLogKind::Service => {
            let compose_path = format!("/etc/mpn/compose/{}/docker-compose.yml", site.name);
            let unit = crate::systemd_unit_name(site);
            let unit_path = format!("/etc/systemd/system/{unit}");
            if Path::new(&compose_path).exists() {
                let project = format!("mpn-{}", site.name);
                let tail_arg = tail.to_string();
                let cli = crate::docker_sock::resolve_docker_cli();
                (
                    "docker_compose",
                    run_log_command(
                        &cli,
                        &[
                            "compose",
                            "-p",
                            &project,
                            "-f",
                            &compose_path,
                            "logs",
                            "--no-color",
                            "--tail",
                            &tail_arg,
                        ],
                        tail,
                    )?,
                )
            } else if Path::new(&unit_path).exists() {
                let tail_arg = tail.to_string();
                (
                    "systemd_journal",
                    run_log_command(
                        "journalctl",
                        &["-u", &unit, "-n", &tail_arg, "--no-pager"],
                        tail,
                    )?,
                )
            } else {
                (
                    "nginx_error (fallback)",
                    read_log_tail(Path::new(&format!("{log_dir}/error.log")), tail)?,
                )
            }
        }
    };

    Ok(serde_json::json!({
        "source": source,
        "logs": logs,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn read_log_tail_limits_lines_caps_bytes_and_rejects_symlinks() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("access.log");
        {
            let mut f = std::fs::File::create(&file).unwrap();
            for i in 1..=300 {
                writeln!(f, "line-{i:03}").unwrap();
            }
        }
        let tail = read_log_tail(&file, 5).unwrap();
        assert_eq!(tail, "line-296\nline-297\nline-298\nline-299\nline-300");

        let large = dir.path().join("big.log");
        {
            let mut f = std::fs::File::create(&large).unwrap();
            let row = "x".repeat(1000);
            for i in 0..100 {
                writeln!(f, "{i:03}-{row}").unwrap();
            }
        }
        let capped = read_log_tail(&large, 500).unwrap();
        assert!(capped.len() <= MAX_OUTPUT_BYTES);
        assert!(capped.ends_with(&format!("099-{}", "x".repeat(1000))));

        let link = dir.path().join("link.log");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(read_log_tail(&link, 10).is_err());

        assert_eq!(read_log_tail(&dir.path().join("missing.log"), 10).unwrap(), "");
    }
}
