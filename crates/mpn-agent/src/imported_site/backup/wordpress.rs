use super::super::containers::Project;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

/// The live registration identifies the database we can back up. Check that
/// WordPress still uses it, without loading any code from the website.
pub(super) fn verify(stage: &Path, project: &Project<'_>) -> Result<(), String> {
    let wp = stage.join("web");
    if wp
        .join("wp-content/db.php")
        .try_exists()
        .map_err(|e| e.to_string())?
    {
        return Err(
            "Site có bộ kết nối database WordPress tùy chỉnh cần nguồn sao lưu riêng.".into(),
        );
    }
    let config = fs::File::open(wp.join("wp-config.php")).map_err(|_| "Thiếu wp-config.php.")?;
    if config.metadata().map_err(|e| e.to_string())?.len() > 1024 * 1024 {
        return Err("wp-config.php quá lớn.".into());
    }
    let password = fs::read_to_string(stage.join("deployment/app-password"))
        .map_err(|_| "Thiếu thông tin xác thực của database site.")?;
    let mut child = Command::new("/usr/bin/timeout")
        .args(["-k", "5", "35"])
        .arg(crate::docker_sock::resolve_docker_cli())
        .args([
            "run",
            "--rm",
            "-i",
            "--pull=never",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "32",
            "--memory",
            "96m",
            "--user",
            "33:33",
            "--entrypoint",
            "php",
            super::super::project_spec::PHP_IMAGE,
            "-n",
            "-r",
            include_str!("wordpress-config.php"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Không chạy được trình kiểm tra cấu hình WordPress.")?;
    let mut stdin = child.stdin.take().unwrap();
    let wrote = writeln!(stdin, "{}", password.trim_end())
        .and_then(|()| std::io::copy(&mut config.take(1024 * 1024 + 1), &mut stdin));
    drop(stdin);
    if !child.wait().is_ok_and(|s| s.success()) || wrote.is_err() {
        return Err(
            "Cấu hình WordPress phải dùng database app và tài khoản MariaDB đã đăng ký của site."
                .into(),
        );
    }
    let output = project
        .cmd(&[
            "exec",
            "-T",
            "--user",
            "mysql",
            "db",
            "mariadb",
            "--defaults-file=/run/secrets/client.cnf",
            "--skip-reconnect",
            "--skip-column-names",
            "--batch",
            "app",
            "-e",
            "SELECT DATABASE(),SUBSTRING_INDEX(CURRENT_USER(),'@',1)",
        ])
        .stderr(Stdio::null())
        .output()
        .map_err(|_| "Không xác minh được tài khoản MariaDB của WordPress.")?;
    if !output.status.success() || output.stdout != b"app\trustpanel\n" {
        return Err("Tài khoản MariaDB của WordPress không đọc được database app.".into());
    }
    Ok(())
}
