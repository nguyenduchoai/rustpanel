use super::proxy_port;
use mpn_protocol::SiteConfig;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub(super) const BASE: &str = "/var/lib/mpn/imported-sites";

#[derive(Serialize, Deserialize)]
pub(super) struct Registration {
    pub(super) job: Uuid,
    pub(super) owner: Uuid,
    pub(super) resource_key: Uuid,
    pub(super) manifest_sha256: String,
    pub(super) has_database: bool,
    pub(super) ready: bool,
}

pub(super) fn dir(site: &SiteConfig) -> PathBuf {
    Path::new(BASE).join(&site.name)
}

pub(super) fn private_directory(path: &Path) -> Result<(), String> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e.to_string()),
        _ => (),
    }
    crate::site_binding::secure_parent(path)?;
    if fs::symlink_metadata(path)
        .map_err(|e| e.to_string())?
        .mode()
        & 0o077
        != 0
    {
        return Err("Import directory must be private to root".into());
    }
    Ok(())
}

pub(super) fn registration(path: &Path) -> Result<Option<Registration>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
        Ok(_) => crate::site_binding::secure_parent(path)?,
    }
    let file = path.join("registration.json");
    let meta = fs::symlink_metadata(&file)
        .map_err(|_| "Import directory already exists without a root ownership record")?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 || meta.len() > 4096 {
        return Err("Invalid root import registration".into());
    }
    serde_json::from_slice(&fs::read(file).map_err(|e| e.to_string())?)
        .map(Some)
        .map_err(|e| e.to_string())
}

pub(super) fn save(path: &Path, reg: &Registration) -> Result<(), String> {
    crate::atomic_file::replace(
        &path.join("registration.json"),
        &serde_json::to_vec(reg).map_err(|e| e.to_string())?,
        0o600,
    )
    .map_err(|e| e.to_string())
}

pub(crate) fn check_registration(site: &SiteConfig, job: Uuid, owner: Uuid) -> Result<(), String> {
    proxy_port(site)?;
    if let Some(reg) = registration(&dir(site))? {
        if reg.job != job || reg.owner != owner {
            return Err("Imported site owned by a different job or administrator".into());
        }
    } else {
        for path in [
            format!("/etc/mpn/site-identities/{}.json", site.name),
            format!("/home/{}", site.system_user),
            format!("/etc/nginx/conf.d/{}.conf", site.name),
            format!("/etc/nginx/conf.d/{}.conf.stopped", site.name),
        ] {
            match fs::symlink_metadata(path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                _ => return Err("Refusing to replace an existing destination site".into()),
            }
        }
    }
    Ok(())
}
