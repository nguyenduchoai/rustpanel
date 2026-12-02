//! Sources are derived from root-owned registrations, never paths supplied by the browser.
mod database;
mod deployment;
mod filesystem;
mod mapped;
mod mounts;
#[cfg(test)]
mod tests;
pub(super) mod tree;
mod wordpress;

use super::containers::Project;
use super::registry::{dir, registration};
use filesystem::checked_source;
use mpn_protocol::{local_site, RuntimeConfig, SiteConfig};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use tree::{visit, Space};
use uuid::Uuid;
pub(super) const SOURCE_MAPPING_LIMIT:usize=8192;

fn native_static(site: &SiteConfig) -> Result<(PathBuf, u32), String> {
    if !matches!(site.runtime, RuntimeConfig::Static { .. }) {
        return Err(
            "Site này dùng ứng dụng hoặc database bên ngoài chưa có nguồn sao lưu được đăng ký."
                .into(),
        );
    }
    if crate::site_binding::registered_root(&site.name)?
        != Some((site.root_dir.clone(), site.system_user.clone()))
    {
        return Err("Thiếu định danh chính chủ của thư mục web.".into());
    }
    let uid = crate::root_helper::lookup_uid(&site.system_user)
        .filter(|u| *u >= 1000)
        .ok_or("Thiếu tài khoản của site.")?;
    let root = Path::new(&site.root_dir);
    Ok((crate::release_source::backing_root(root)?, uid))
}

/// destination must be exclusively owned by the backup job. A failed staging
/// attempt is never published and the worker discards this entire scratch tree.
pub(crate) fn stage_backup(
    site: &SiteConfig,
    owner: Uuid,
    destination: &Path,
) -> Result<(), String> {
    local_site::validate(site)?;
    if owner.is_nil() {
        return Err("Thiếu chủ sở hữu site.".into());
    }
    crate::site_binding::secure_parent(destination)?;
    let md = fs::symlink_metadata(destination).map_err(|e| e.to_string())?;
    if !md.is_dir()
        || md.uid() != 0
        || md.mode() & 0o077 != 0
        || fs::read_dir(destination)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
    {
        return Err("Đích tạo bản sao phải là thư mục riêng và trống.".into());
    }
    let source = dir(site);
    let reg = registration(&source)?;
    if reg.is_none() && mapped::stage_if_configured(site, owner, destination)? {
        return Ok(());
    }
    let mut project = None;
    let (path, uid, runtime) = if let Some(r) = reg.as_ref() {
        if !r.ready || r.owner != owner {
            return Err("Site đã nhập chưa sẵn sàng hoặc khác người quản trị.".into());
        }
        let runtime = deployment::copy(&source, &destination.join("deployment"), r)?;
        let p = Project::new(&source, r.job, r.resource_key);
        p.check_resources(false)?;
        p.require_verified_storage(r.has_database)?;
        mounts::verify(&p, &runtime, r.has_database)?;
        if r.has_database {
            project = Some(p);
        }
        (source.join("web"), 33, runtime)
    } else {
        let (root, uid) = native_static(site)?;
        (root, uid, "static".to_owned())
    };
    let open = || -> Result<File, String> {
        let f = checked_source(&path)?;
        if f.metadata().map_err(|e| e.to_string())?.uid() != uid {
            return Err("Quyền sở hữu thư mục web đã thay đổi.".into());
        }
        Ok(f)
    };
    let mut space = Space::new(destination).map_err(|e| e.to_string())?;
    let before = visit(&mut open()?, Some(&destination.join("web")), &mut space)
        .map_err(|e| format!("Không sao chép được đầy đủ thư mục web: {e}"))?;
    if let Some(project) = project.as_ref() {
        wordpress::verify(destination, project)?;
        database::dump(project, &destination.join("database.sql"), &mut space)?;
    }
    let after = visit(&mut open()?, None, &mut space)
        .map_err(|e| format!("Không kiểm tra lại được thư mục web: {e}"))?;
    if before != after {
        return Err(
            "Tệp web đã thay đổi trong lúc sao lưu. Thử lại sau khi hoàn tất thao tác ghi.".into(),
        );
    }
    let kind = if let Some(r) = reg.as_ref() {
        deployment::verify_copy(&source, &destination.join("deployment"))?;
        mounts::verify(
            &Project::new(&source, r.job, r.resource_key),
            &runtime,
            r.has_database,
        )?;
        format!("imported-{runtime}")
    } else {
        runtime
    };
    // A managed checkout can atomically change generation outside a manual run.
    if reg.is_none() && native_static(site)?.0 != path {
        return Err("Site vừa đổi phiên bản trong khi sao lưu.".into());
    }
    let metadata = serde_json::json!({"format":1,"kind":kind,"site":site,"owner":owner,
        "database":project.as_ref().map(|_|"app"),"web_files":before.files,"web_bytes":before.bytes});
    let mut output =
        tree::private_file(&destination.join("site.json")).map_err(|e| e.to_string())?;
    output
        .write_all(&serde_json::to_vec_pretty(&metadata).map_err(|e| e.to_string())?)
        .and_then(|()| output.sync_all())
        .map_err(|e| e.to_string())
}
