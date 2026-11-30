use super::{
    super::tree::{private_file, Space},
    Postgres,
};
use serde::Deserialize;
use std::{
    fs::File,
    path::Path,
    process::{Command, Stdio},
};

fn docker(seconds: &str) -> Command {
    let mut cmd = Command::new("/usr/bin/timeout");
    cmd.args(["-k", "10", seconds])
        .arg(crate::docker_sock::resolve_docker_cli())
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn output(cmd: &mut Command) -> Result<String, String> {
    let msg = "Không xác minh được container, volume hoặc quyền đọc database PostgreSQL.";
    let out = cmd.output().map_err(|_| msg)?;
    if !out.status.success() || out.stdout.len() > 65536 {
        return Err(msg.into());
    }
    String::from_utf8(out.stdout)
        .map(|s| s.trim().to_string())
        .map_err(|_| msg.into())
}

#[derive(Deserialize)]
struct Mount {
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Destination")]
    destination: std::path::PathBuf,
}

fn includes_data_volume(mounts: &[Mount], pgdata: &Path, volume: &str) -> bool {
    pgdata.is_absolute()
        && mounts
            .iter()
            .filter(|m| pgdata.starts_with(&m.destination))
            .max_by_key(|m| m.destination.components().count())
            .is_some_and(|m| m.kind == "volume" && m.name == volume)
        && !mounts
            .iter()
            .any(|m| m.destination != pgdata && m.destination.starts_with(pgdata))
}

fn engine(seconds: &str, container: &str, cli: &str) -> Command {
    let mut cmd = docker(seconds);
    cmd.args(["exec", "-i", "--user", "postgres", container, cli]);
    cmd
}

pub(super) fn identify(db: &Postgres) -> Result<String, String> {
    let id = output(docker("30").args([
        "ps",
        "--no-trunc",
        "--quiet",
        "--filter",
        &format!("label=com.docker.compose.project={}", db.project),
        "--filter",
        &format!("label=com.docker.compose.service={}", db.service),
    ]))?;
    if !mpn_protocol::backup::valid_snapshot(&id) {
        return Err(
            "Cần đúng một container PostgreSQL đang chạy cho project và service đã đăng ký.".into(),
        );
    }
    let mounts: Vec<Mount> = serde_json::from_str(&output(docker("30").args([
        "inspect",
        "--type",
        "container",
        "--format",
        "{{json .Mounts}}",
        &id,
    ]))?)
    .map_err(|_| "Không đọc được ánh xạ volume của PostgreSQL.")?;
    let dbinfo = output(engine("30", &id, "psql").args([
        "-X",
        "--no-password",
        "--host=/var/run/postgresql",
        "--username",
        &db.user,
        "--dbname",
        &db.database,
        "-A",
        "-t",
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        "SHOW data_directory",
        "-c",
        "SELECT EXISTS (SELECT 1 FROM pg_class WHERE relkind='f')",
    ]))?;
    let mut fields = dbinfo.lines();
    let pgdata = Path::new(fields.next().unwrap_or_default());
    if fields.next() != Some("f")
        || fields.next().is_some()
        || !includes_data_volume(&mounts, pgdata, &db.volume)
    {
        return Err(
            "Volume PostgreSQL không khớp PGDATA hoặc database có bảng ngoài cần sao lưu riêng."
                .into(),
        );
    }
    Ok(id)
}

pub(super) fn dump(db: &Postgres, id: &str, path: &Path, space: &mut Space) -> Result<(), String> {
    let message =
        "Bản dump PostgreSQL chưa hoàn tất. Kiểm tra dung lượng, kết nối và quyền đọc database.";
    let mut file = private_file(path).map_err(|_| message)?;
    let mut child = engine("3600", id, "pg_dump")
        .args([
            "--no-password",
            "--host=/var/run/postgresql",
            "--format=custom",
            "--lock-wait-timeout=15s",
            "--username",
            &db.user,
            "--dbname",
            &db.database,
        ])
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| message)?;
    let streamed = space.stream(&mut child.stdout.take().expect("piped stdout"), &mut file);
    if streamed.is_err() {
        let _ = child.kill();
    }
    if !child.wait().map_err(|_| message)?.success() || !streamed.is_ok_and(|n| n > 0) {
        return Err(message.into());
    }
    file.sync_all().map_err(|_| message)?;
    let checked = engine("120", id, "pg_restore")
        .arg("--list")
        .stdin(File::open(path).map_err(|_| message)?)
        .stdout(Stdio::null())
        .status()
        .map_err(|_| message)?;
    if !checked.success() {
        return Err("pg_restore không đọc được mục lục bản dump.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn data_directory_must_land_on_the_exact_volume() {
        let volume = Mount {
            kind: "volume".into(),
            name: "app_data".into(),
            destination: "/var/lib/postgresql".into(),
        };
        let nested = Mount {
            kind: "bind".into(),
            name: String::new(),
            destination: "/var/lib/postgresql/data/base".into(),
        };
        let pgdata = Path::new("/var/lib/postgresql/data");
        assert!(includes_data_volume(
            std::slice::from_ref(&volume),
            pgdata,
            "app_data"
        ));
        assert!(!includes_data_volume(
            std::slice::from_ref(&volume),
            pgdata,
            "other"
        ));
        assert!(!includes_data_volume(&[volume, nested], pgdata, "app_data"));
    }
}
