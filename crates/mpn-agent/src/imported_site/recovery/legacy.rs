use super::{
    super::{registry, require_recovery_space},
    containers::Project,
};
use mpn_protocol::{ImportManifest, SiteConfig};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Read,
    path::Path,
    process::{Command, Stdio},
};
use uuid::Uuid;

fn static_manifest(web: &Path, host: &str) -> Result<ImportManifest, String> {
    // Native static sites have no source panel manifest. Measure their verified web tree
    // and a real tar stream to create a registration suitable for subsequent backups.
    let mut todo = vec![web.to_owned()];
    let (mut n, mut bytes) = (0u64, 0u64);
    while let Some(dir) = todo.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let t = entry.file_type().map_err(|e| e.to_string())?;
            if t.is_dir() {
                todo.push(entry.path());
            } else if t.is_file() {
                n += 1;
                bytes += entry.metadata().map_err(|e| e.to_string())?.len();
            }
        }
    }
    let mut tar = Command::new("/bin/tar")
        .arg("-C")
        .arg(web)
        .args(["-cf", "-", "."])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    let size = std::io::copy(
        &mut tar.stdout.take().ok_or("Missing tar stream")?,
        &mut hash,
    )
    .map_err(|e| e.to_string())?;
    if !tar.wait().is_ok_and(|s| s.success()) {
        return Err("Cannot inventory static site archive".into());
    }
    Ok(ImportManifest {
        runtime: "static".into(),
        domain: host.into(),
        databases: Vec::new(),
        files_sha256: hex::encode(hash.finalize()),
        files_bytes: size,
        database_sha256: vec![],
        database_bytes: vec![],
        file_count: n,
        file_payload_bytes: bytes,
        database_tables: vec![],
    })
}
fn restore_db(p: &Project<'_>, pkg: &Path) -> Result<(), String> {
    let pass = fs::read_to_string(pkg.join("deployment/app-password"))
        .map_err(|_| "Missing WordPress app credential")?;
    let pass = pass.trim_end();
    if pass.len() != 64 || !pass.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Unsupported WordPress app credential format".into());
    }
    let admin = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    for (k, v) in [
        ("app-password", pass.to_owned()),
        ("root-password", admin),
        (
            "client.cnf",
            format!("[client]\nuser=rustpanel\npassword={pass}\nprotocol=socket\n"),
        ),
    ] {
        crate::atomic_file::replace(&p.dir.join(k), v.as_bytes(), 0o444)
            .map_err(|e| e.to_string())?;
    }
    p.run(
        &["up", "-d", "--wait", "--wait-timeout", "160", "db"],
        "Cannot start clean MariaDB recovery volume",
    )?;
    let mut load = p.cmd(&[
        "exec",
        "-T",
        "--user",
        "mysql",
        "db",
        "mariadb",
        "--defaults-file=/run/secrets/client.cnf",
        "--binary-mode",
        "--local-infile=0",
        "--skip-reconnect",
        "app",
    ]);
    let ok = load
        .stdin(File::open(pkg.join("database.sql")).map_err(|_| "Missing WordPress SQL")?)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !ok.is_ok_and(|s| s.success()) {
        return Err("WordPress database restore did not complete".into());
    }
    Ok(())
}

pub(super) fn restore(
    p: &Project<'_>,
    pkg: &Path,
    site: &SiteConfig,
    owner: Uuid,
    kind: &str,
) -> Result<(), String> {
    let runtime = kind.strip_prefix("imported-").unwrap_or(kind);
    let m = if kind == "static" {
        static_manifest(&pkg.join("web"), &site.hostnames[0])?
    } else {
        let f = File::open(pkg.join("deployment/manifest.json")).map_err(|e| e.to_string())?;
        serde_json::from_reader(f.take(2 * 1024 * 1024))
            .map_err(|_| "Invalid imported site manifest")?
    };
    m.validate()?;
    if m.runtime != runtime {
        return Err("Snapshot runtime differs from the imported application".into());
    }
    let wp = runtime == "wordpress";
    if wp && !site.hostnames.contains(&m.domain) {
        return Err(
            "Recover WordPress with its original domain to preserve its URLs and redirects".into(),
        );
    }
    let port = super::super::proxy_port(site)?;
    std::net::TcpListener::bind(("127.0.0.1", port)).map_err(|_| "Destination HTTP port in use")?;
    if wp {
        let sql = fs::metadata(pkg.join("database.sql"))
            .map_err(|e| e.to_string())?
            .len();
        require_recovery_space(&p.docker_storage()?, sql.saturating_mul(3))?;
    }
    crate::site_binding::secure_parent(p.dir)?;
    let dest = p.dir.join("web");
    super::move_web(&pkg.join("web"), &dest)?;
    if kind == "static" {
        // The generated static origin and subsequent import-aware backup both use www-data.
        let out = Command::new("chown")
            .args(["-R", "--no-dereference", "33:33", "--"])
            .arg(&dest)
            .status()
            .map_err(|e| e.to_string())?;
        if !out.success() {
            return Err("Cannot apply web origin ownership".into());
        }
    }
    let manifest = serde_json::to_vec(&m).map_err(|e| e.to_string())?;
    p.write_config(&m, port)?;
    if wp {
        restore_db(p, pkg)?;
    }
    crate::atomic_file::replace(&p.dir.join("manifest.json"), &manifest, 0o600)
        .map_err(|e| e.to_string())?;
    registry::save(
        p.dir,
        &registry::Registration {
            job: owner,
            owner,
            resource_key: p.key,
            manifest_sha256: hex::encode(Sha256::digest(&manifest)),
            has_database: wp,
            ready: true,
        },
    )
}
