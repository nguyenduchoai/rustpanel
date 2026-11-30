use super::super::registry::Registration;
use super::filesystem::attributes;
use super::tree::{private_dir, private_file};
use mpn_protocol::ImportManifest;
use serde_yaml::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

fn config(path: &Path) -> Result<(Vec<u8>, fs::Metadata), String> {
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "Thiếu cấu hình quản lý của site đã nhập.")?;
    let m = f.metadata().map_err(|e| e.to_string())?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != 0
        || m.mode() & 0o022 != 0
        || m.len() > 2 * 1024 * 1024
    {
        return Err("Tệp cấu hình site đã nhập có quyền hoặc loại không phù hợp.".into());
    }
    let mut out = Vec::new();
    f.take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    if out.len() as u64 != m.len() {
        return Err("Cấu hình site thay đổi trong khi sao lưu.".into());
    }
    Ok((out, m))
}

fn volumes(service: &Value) -> Result<BTreeSet<&str>, String> {
    service["volumes"]
        .as_sequence()
        .ok_or("Không xác định được volume của site.")?
        .iter()
        .map(|v| {
            v.as_str()
                .ok_or_else(|| "Cấu hình volume đã được tùy chỉnh.".into())
        })
        .collect()
}
fn compose_scope(bytes: &[u8], runtime: &str) -> Result<bool, String> {
    let yaml: Value =
        serde_yaml::from_slice(bytes).map_err(|_| "Cấu hình Compose đã nhập không hợp lệ.")?;
    let services = yaml["services"]
        .as_mapping()
        .ok_or("Thiếu service Compose.")?;
    let wordpress = runtime == "wordpress";
    let web = volumes(&yaml["services"]["web"])?;
    let core =
        "./wordpress-core.conf:/etc/apache2/conf-enabled/zzz-rustpanel-wordpress-core.conf:ro";
    let mut expected = if runtime == "static" {
        BTreeSet::from([
            "./web:/usr/share/nginx/html:ro",
            "./static.conf:/etc/nginx/conf.d/default.conf:ro",
        ])
    } else {
        BTreeSet::from([
            "./web:/var/www/html",
            "./apache.conf:/etc/apache2/conf-enabled/zz-rustpanel.conf:ro",
        ])
    };
    if wordpress && web.contains(core) {
        expected.insert(core);
    }
    if web != expected || services.len() != if wordpress { 2 } else { 1 } {
        return Err("Compose có service hoặc dữ liệu web ngoài phạm vi đã đăng ký.".into());
    }
    if wordpress {
        let db = volumes(&yaml["services"]["db"])?;
        if db
            != BTreeSet::from([
                "database:/var/lib/mysql",
                "./app-password:/run/secrets/app-password:ro",
                "./root-password:/run/secrets/root-password:ro",
                "./client.cnf:/run/secrets/client.cnf:ro",
            ])
        {
            return Err("Volume MariaDB đã được tùy chỉnh.".into());
        }
    }
    Ok(web.contains(core))
}

pub(super) fn copy(
    source: &Path,
    destination: &Path,
    reg: &Registration,
) -> Result<String, String> {
    let (manifest, _) = config(&source.join("manifest.json"))?;
    if hex::encode(Sha256::digest(&manifest)) != reg.manifest_sha256 {
        return Err("Manifest gốc của site đã nhập không khớp đăng ký.".into());
    }
    let m: ImportManifest =
        serde_json::from_slice(&manifest).map_err(|_| "Không đọc được manifest của site.")?;
    if !matches!(m.runtime.as_str(), "static" | "php" | "wordpress")
        || (m.runtime == "wordpress") != reg.has_database
    {
        return Err("Loại site hoặc database chưa xác định.".into());
    }
    let (compose, _) = config(&source.join("compose.yaml"))?;
    let core = compose_scope(&compose, &m.runtime)?;
    let mut paths = vec![
        "compose.yaml",
        "manifest.json",
        "registration.json",
        if m.runtime == "static" {
            "static.conf"
        } else {
            "apache.conf"
        },
    ];
    if reg.has_database {
        paths.extend(["root-password", "app-password", "client.cnf"]);
        if core {
            paths.push("wordpress-core.conf");
        }
    }
    private_dir(destination).map_err(|e| e.to_string())?;
    for name in paths {
        let (bytes, md) = config(&source.join(name))?;
        let mut dst = private_file(&destination.join(name)).map_err(|e| e.to_string())?;
        dst.write_all(&bytes)
            .and_then(|()| attributes(&dst, &md))
            .map_err(|e| e.to_string())?;
    }
    Ok(m.runtime)
}

pub(super) fn verify_copy(source: &Path, staged: &Path) -> Result<(), String> {
    for file in fs::read_dir(staged).map_err(|e| e.to_string())? {
        let name = file.map_err(|e| e.to_string())?.file_name();
        let (live, orig) = config(&source.join(&name))?;
        let (copy, saved) = config(&staged.join(&name))?;
        if live != copy
            || orig.mode() != saved.mode()
            || orig.uid() != saved.uid()
            || orig.gid() != saved.gid()
        {
            return Err("Cấu hình triển khai đã thay đổi trong khi sao lưu.".into());
        }
    }
    Ok(())
}
