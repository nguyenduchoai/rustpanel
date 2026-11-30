//! A container can outlive its Compose definition. Verify the actual web mount,
//! including nested mounts that could hide uploads, before snapshotting its host tree.
use super::super::containers::Project;
use serde_json::Value;
use std::path::Path;
use std::process::{Command, Stdio};

fn ids(project: &Project<'_>, service: &str) -> Result<Vec<String>, String> {
    let out = project
        .cmd(&["ps", "--all", "--quiet", service])
        .stderr(Stdio::null())
        .output()
        .map_err(|_| "Không xác minh được container của site.")?;
    if !out.status.success() {
        return Err("Không xác minh được container của site.".into());
    }
    let raw = std::str::from_utf8(&out.stdout).map_err(|_| "Trạng thái Docker không hợp lệ.")?;
    raw.lines()
        .map(|id| {
            if (12..=64).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_hexdigit()) {
                Ok(id.to_owned())
            } else {
                Err("Định danh container của site không hợp lệ.".into())
            }
        })
        .collect()
}
fn inspect(id: &str) -> Result<Vec<Value>, String> {
    let out = Command::new("/usr/bin/timeout")
        .args(["-k", "5", "30"])
        .arg(crate::docker_sock::resolve_docker_cli())
        .args(["inspect", "--format", "{{json .Mounts}}", id])
        .stderr(Stdio::null())
        .output()
        .map_err(|_| "Không xác minh được volume của site.")?;
    if !out.status.success() {
        return Err("Container của site đã thay đổi.".into());
    }
    serde_json::from_slice(&out.stdout).map_err(|_| "Mount của container không hợp lệ.".into())
}

fn bound_web(mounts: &[Value], root: &Path, expected: &Path) -> bool {
    let mut found = false;
    for m in mounts {
        let Some(dest) = m["Destination"].as_str().map(Path::new) else {
            return false;
        };
        if dest == root {
            if found || m["Type"] != "bind" || m["Source"].as_str().map(Path::new) != Some(expected)
            {
                return false;
            }
            found = true;
        } else if dest.starts_with(root) {
            return false;
        }
    }
    found
}

pub(super) fn verify(project: &Project<'_>, runtime: &str, with_db: bool) -> Result<(), String> {
    let target = if runtime == "static" {
        Path::new("/usr/share/nginx/html")
    } else {
        Path::new("/var/www/html")
    };
    let expected = project.dir.join("web");
    // A removed web container leaves its registered, root-anchored tree available offline.
    // Every existing replica must serve that exact source.
    for id in ids(project, "web")? {
        if !bound_web(&inspect(&id)?, target, &expected) {
            return Err(
                "Container web có thư mục hoặc volume dữ liệu khác với nguồn đã đăng ký.".into(),
            );
        }
    }
    if with_db {
        let db = ids(project, "db")?;
        let [id] = db.as_slice() else {
            return Err("Không xác định được một container MariaDB của site.".into());
        };
        if !inspect(id)?.iter().any(|m| {
            m["Type"] == "volume"
                && m["Destination"] == "/var/lib/mysql"
                && m["Name"] == format!("{}_database", project.id)
        }) {
            return Err("MariaDB đang dùng volume khác với đăng ký của site.".into());
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn mounted_uploads_must_have_a_backup_source() {
        let source = Path::new("/registered/web");
        let target = Path::new("/var/www/html");
        let main = json!({"Type":"bind","Source":source,"Destination":target});
        let config = json!({"Type":"bind","Source":"/registered/apache.conf","Destination":"/etc/apache2/site.conf"});
        assert!(bound_web(&[main.clone(), config], target, source));
        assert!(!bound_web(
            &[
                main.clone(),
                json!({"Type":"volume","Destination":"/var/www/html/wp-content/uploads"})
            ],
            target,
            source
        ));
        assert!(!bound_web(&[main], target, Path::new("/registered/other")));
    }
}
