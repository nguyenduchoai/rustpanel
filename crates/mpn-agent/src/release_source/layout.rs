//! Root-owned layout and atomic checkout publication.
use super::{err, SiteConfig};
use crate::site_binding::secure_parent;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub(super) fn store(root: &Path) -> Result<PathBuf, String> {
    Ok(root
        .parent()
        .ok_or("Site has no parent")?
        .join(".rustpanel-releases"))
}

pub(super) fn is_generation(value: &str) -> bool {
    Uuid::parse_str(value).is_ok_and(|id| id.to_string() == value)
}

/// The root helper may follow only its own one-level pointer under root-owned parents.
pub(crate) fn backing_root(root: &Path) -> Result<PathBuf, String> {
    let info = match fs::symlink_metadata(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(root.to_owned()),
        result => result.map_err(err)?,
    };
    if !info.is_symlink() {
        return Ok(root.to_owned());
    }
    let dir = store(root)?;
    secure_parent(&dir)?;
    let target = fs::read_link(root).map_err(err)?;
    if info.uid() != 0
        || target.parent() != Some(dir.as_path())
        || !target
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s == "original" || is_generation(s))
        || !fs::symlink_metadata(&target).map_err(err)?.is_dir()
    {
        return Err("Untrusted managed checkout pointer".into());
    }
    Ok(target)
}

#[cfg(target_os = "linux")]
fn exchange(a: &Path, b: &Path) -> Result<(), String> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let a = CString::new(a.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let b = CString::new(b.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    // SAFETY: both paths are NUL-terminated, under already verified root-owned parents.
    if unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn exchange(_: &Path, _: &Path) -> Result<(), String> {
    Err("Live rollout requires Linux".into())
}

pub(super) fn initialize(root: &Path) -> Result<PathBuf, String> {
    let dir = store(root)?;
    secure_parent(dir.parent().unwrap())?;
    match fs::create_dir(&dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(err(e)),
        Ok(()) => fs::set_permissions(&dir, fs::Permissions::from_mode(0o711)).map_err(err)?,
        _ => (),
    }
    secure_parent(&dir)?;
    let backing = backing_root(root)?;
    if backing != root {
        return Ok(backing);
    }
    // Exchange the original directory with a pointer to that same inode. A legacy bind mount,
    // concurrent readers of www, and future restarts all continue to see the original tree.
    let original = dir.join("original");
    match symlink(&original, &original) {
        Err(e)
            if e.kind() == std::io::ErrorKind::AlreadyExists
                && fs::read_link(&original).ok().as_ref() == Some(&original) =>
        {
            ()
        }
        other => other.map_err(err)?,
    }
    exchange(root, &original)?;
    fs::File::open(&dir)
        .and_then(|f| f.sync_all())
        .map_err(err)?;
    fs::File::open(root.parent().unwrap())
        .and_then(|f| f.sync_all())
        .map_err(err)?;
    Ok(original)
}

pub(super) fn make_workspace(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    fs::create_dir(path).map_err(err)?;
    let f = fs::File::open(path).map_err(err)?;
    std::os::unix::fs::fchown(&f, Some(uid), Some(gid)).map_err(err)?;
    f.set_permissions(fs::Permissions::from_mode(0o750))
        .map_err(err)
}

/// Only used after verifying the live route's header and the exact Docker container ID.
pub(crate) fn recover_published(site: &SiteConfig, generation: &str) -> Result<(), String> {
    if !is_generation(generation) {
        return Err("Invalid recovery generation".into());
    }
    let root = Path::new(&site.root_dir);
    let current = backing_root(root)?;
    let target = store(root)?.join(generation);
    if current == target {
        return Ok(());
    }
    let info = fs::symlink_metadata(&target).map_err(err)?;
    if !info.is_dir() || info.uid() != fs::symlink_metadata(current).map_err(err)?.uid() {
        return Err("Refusing to recover an untrusted checkout".into());
    }
    publish(root, &target)
}

pub(super) fn publish(root: &Path, target: &Path) -> Result<(), String> {
    let parent = root.parent().unwrap();
    let tmp = parent.join(format!(".mpn-publish-{}", Uuid::new_v4()));
    symlink(target, &tmp).map_err(err)?;
    if let Err(e) = fs::rename(&tmp, root) {
        let _ = fs::remove_file(tmp);
        return Err(err(e));
    }
    // The pointer has switched. A failed directory sync must not undo the separately
    // verified HTTP route while the canonical path still identifies this new release.
    if let Err(e) = fs::File::open(parent).and_then(|f| f.sync_all()) {
        eprintln!("Could not sync the published checkout directory: {e}");
    }
    Ok(())
}

pub(crate) fn purge(site: &SiteConfig) -> Result<(), String> {
    let root = Path::new(&site.root_dir);
    let live = backing_root(root)?;
    if live != root {
        let bank = store(root)?;
        secure_parent(&bank)?;
        fs::remove_file(root).map_err(err)?;
        fs::remove_dir_all(bank).map_err(err)
    } else {
        fs::remove_dir_all(root).map_err(err)
    }
}
