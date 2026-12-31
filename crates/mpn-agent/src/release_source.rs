//! A container keeps its own code directory through Nginx worker drain and daemon restarts.
//! The site's original directory and shared files stay available at stable bind-mount paths.
use crate::{executor::owner_command, site_files};
use mpn_protocol::SiteConfig;
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

mod layout;
mod shared_files;
pub(crate) use layout::{backing_root, is_generation, publish, purge, recover_published, store};
use layout::{initialize, make_workspace};
pub(crate) use shared_files::{file_location, release_file_location};
use serde::Serialize;
const WORKER: &str = include_str!("release_source/checkout.py");

fn err(e: std::io::Error) -> String {
    e.to_string()
}

fn worker(owner: &str, cwd: &Path, args: &[&str]) -> Result<(), String> {
    let output = owner_command(
        owner,
        cwd.to_str().ok_or("Invalid working path")?,
        "python3",
        &[],
    )
    .args(["-I", "-c", WORKER])
    .args(args)
    .output()
    .map_err(err)?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "Could not prepare or retire release files: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

pub(crate) struct PreparedSource {
    site_root: PathBuf,
    checkout: String,
    mounts: Vec<String>,
    owner: String,
    base: PathBuf,
    expected_env: String,
    repo: Option<String>,
    native: bool,
}

impl PreparedSource {
    pub(crate) fn prepare(
        site: &SiteConfig,
        generation: &str,
        _preserve: bool,
        dotenv: Option<(&str, Option<&str>)>,
    ) -> Result<Self, String> {
        Self::stage(site, generation, false, dotenv)
    }

    pub(crate) fn stage(
        site: &SiteConfig,
        generation: &str,
        native: bool,
        dotenv: Option<(&str, Option<&str>)>,
    ) -> Result<Self, String> {
        if !is_generation(generation) {
            return Err("Invalid release generation".into());
        }
        let site_root = PathBuf::from(&site.root_dir);
        let base = initialize(&site_root)?;
        let dir = store(&site_root)?;
        let meta = fs::symlink_metadata(&base).map_err(err)?;
        let shared = dir.join("shared");
        if !shared.try_exists().map_err(err)? {
            make_workspace(&shared, meta.uid(), meta.gid())?;
        }
        let original = dir.join("original");
        let dest = dir.join(generation);
        make_workspace(&dest, meta.uid(), meta.gid())?;
        let path = dest.to_str().ok_or("Invalid release path")?;
        let work = (|| {
            let live_env =
                site_files::call_at(&site.system_user, &base, "read", ".env", "0600", &[], None)?;
            let env_hash = live_env.as_deref().map(site_files::digest);
            if let Some((_, expected)) = dotenv {
                if env_hash.as_deref() != expected {
                    return Err("The live .env differs from the panel copy".into());
                }
            }
            worker(
                &site.system_user,
                &base,
                &[
                    "stage",
                    path,
                    site.codebase.git_repo_url.as_deref().unwrap_or(""),
                    &site.codebase.git_branch,
                    if native { "native" } else { "preserve" },
                ],
            )?;
            if let Some(bytes) = dotenv
                .map(|(text, _)| text.as_bytes())
                .or(live_env.as_deref())
            {
                site_files::call_at(
                    &site.system_user,
                    &dest,
                    "write",
                    ".env",
                    "0600",
                    bytes,
                    None,
                )?;
            }
            Ok(Self {
                site_root,
                checkout: path.to_owned(),
                base: base.clone(),
                owner: site.system_user.clone(),
                expected_env: env_hash.unwrap_or_else(|| "absent".into()),
                repo: site.codebase.git_repo_url.clone(),
                native,
                mounts: vec![
                    format!("{0}:{0}", original.display()),
                    format!("{0}:{0}", shared.display()),
                ],
            })
        })();
        if work.is_err() {
            let _ = worker(&site.system_user, &dest, &["discard"]);
            let _ = fs::remove_dir(&dest);
        }
        work
    }

    pub(crate) fn root(&self) -> &str {
        &self.checkout
    }
    pub(crate) fn mounts(&self) -> &[String] {
        &self.mounts
    }

    pub(crate) fn previous_generation(&self) -> Option<&str> {
        self.base.file_name()?.to_str().filter(|name| is_generation(name))
    }

    pub(crate) fn attach_native(&self) -> Result<(), String> {
        worker(&self.owner, &self.base, &["native-attach", self.root()])
    }

    pub(crate) fn check_base(&self) -> Result<(), String> {
        if let Some(url) = self.repo.as_deref().filter(|s| !s.is_empty()) {
            worker(&self.owner, &self.base, &["verify-base", self.root(), url])?;
        }

        if backing_root(&self.site_root)? != self.base {
            return Err("Active checkout changed while the release was starting".into());
        }
        let current =
            site_files::call_at(&self.owner, &self.base, "read", ".env", "0600", &[], None)?;
        let digest = current.as_deref().map(site_files::digest);
        if self.expected_env != digest.as_deref().unwrap_or("absent") {
            return Err("The live .env changed while the release was starting".into());
        }
        Ok(())
    }

    pub(crate) fn commit(&mut self) -> Result<(), String> {
        self.check_base()?;
        if self.native {
            worker(&self.owner, &self.base, &["native-refresh", self.root()])?;
        }
        layout::publish(&self.site_root, Path::new(&self.checkout))
    }
}
pub(crate) fn retire(site: &str, generation: &str) -> Result<(), String> {
    if !is_generation(generation) {
        return Err("Invalid retired generation".into());
    }
    let Some((root, owner)) = crate::site_binding::registered_root(site)? else {
        return Ok(());
    };
    let root = Path::new(&root);
    let dir = store(root)?;
    let dest = dir.join(generation);
    if !dest.try_exists().map_err(err)? {
        return Ok(());
    }
    let active = backing_root(root)?;
    if active == dest {
        // A switch to a native runtime continues using this exact checkout.
        return Ok(());
    }
    // Leave unexpected application-created files intact (including writes made during drain).
    // The worker also transfers late files to the new tree without overwriting user data.
    worker(
        &owner,
        &dest,
        &["retire", active.to_str().ok_or("Invalid active path")?],
    )?;
    match fs::remove_dir(&dest) {
        Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
            eprintln!(
                "Retained {} with local application data after draining",
                dest.display()
            );
            Ok(())
        }
        result => result.map_err(err),
    }
}

pub(crate) fn retire_native(site: &SiteConfig, generation: &str) -> Result<bool, String> {
    if !is_generation(generation) { return Err("Invalid retired checkout identity".into()); }
    let root = Path::new(&site.root_dir);
    let active = backing_root(root)?;
    let old = store(root)?.join(generation);
    if old == active { return Err("Refusing to retire active native checkout".into()); }
    if !old.try_exists().map_err(err)? { return Ok(true); }
    worker(&site.system_user, &old, &["retire-native", active.to_str().ok_or("Invalid site root")?])?;
    match fs::remove_dir(&old) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => Ok(false),
        Err(e) => Err(err(e))
    }
}

pub(crate) fn retire_legacy(site: &str) -> Result<(), String> {
    let Some((root, owner)) = crate::site_binding::registered_root(site)? else {
        return Ok(());
    };
    let root = Path::new(&root);
    let active = backing_root(root)?;
    let original = store(root)?.join("original");
    if active == root || active == original {
        return Ok(());
    }
    worker(
        &owner,
        &original,
        &["legacy", active.to_str().ok_or("Invalid active path")?],
    )
}

pub(crate) fn discard(site: &str, generation: &str) -> Result<(), String> {
    if !is_generation(generation) {
        return Err("Invalid rejected generation".into());
    }
    let Some((root, owner)) = crate::site_binding::registered_root(site)? else {
        return Ok(());
    };
    let root = Path::new(&root);
    let dest = store(root)?.join(generation);
    if !dest.try_exists().map_err(err)? {
        return Ok(());
    }
    if dest == backing_root(root)? {
        return Err("Refusing to discard the published checkout".into());
    }
    worker(&owner, &dest, &["discard"])?;
    fs::remove_dir(&dest).map_err(err)
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ReleaseInfo {
    pub generation: String,
    pub active: bool,
    pub created_at_epoch: i64,
    pub commit_sha: Option<String>,
}

fn read_git_head_short(dir: &Path) -> Option<String> {
    let git_dir = dir.join(".git");
    let head_raw = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head = head_raw.trim();
    let sha = if let Some(rel_ref) = head.strip_prefix("ref:").map(str::trim) {
        if rel_ref.contains("..") || rel_ref.starts_with('/') {
            return None;
        }
        let ref_path = git_dir.join(rel_ref);
        fs::read_to_string(ref_path)
            .ok()
            .map(|s| s.trim().to_string())
            .or_else(|| {
                let packed = fs::read_to_string(git_dir.join("packed-refs")).ok()?;
                packed.lines().find_map(|line| {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                        return None;
                    }
                    let mut parts = line.split_whitespace();
                    let hash = parts.next()?;
                    let name = parts.next()?;
                    (name == rel_ref).then(|| hash.to_string())
                })
            })?
    } else {
        head.to_string()
    };
    if sha.len() >= 7 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(sha[..sha.len().min(7)].to_ascii_lowercase())
    } else {
        None
    }
}

pub(crate) fn list_releases(site: &SiteConfig) -> Result<Vec<ReleaseInfo>, String> {
    let root = Path::new(&site.root_dir);
    let dir = store(root)?;
    if !dir.try_exists().map_err(err)? {
        return Ok(Vec::new());
    }
    let active = backing_root(root)?;
    let mut releases = Vec::new();
    for entry in fs::read_dir(&dir).map_err(err)? {
        let entry = entry.map_err(err)?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let is_active = path == active;
        if !(is_generation(name) || (name == "original" && is_active)) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let created_at_epoch = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let commit_sha = read_git_head_short(&path);
        releases.push(ReleaseInfo {
            generation: name.to_string(),
            active: is_active,
            created_at_epoch,
            commit_sha,
        });
    }
    releases.sort_by(|a, b| {
        b.active
            .cmp(&a.active)
            .then_with(|| b.created_at_epoch.cmp(&a.created_at_epoch))
    });
    Ok(releases)
}

pub(crate) fn verify_existing_generation(
    site: &SiteConfig,
    generation: &str,
) -> Result<(PathBuf, Option<String>), String> {
    if !is_generation(generation) {
        return Err("Mã bản phát hành (generation) không hợp lệ.".into());
    }
    let root = Path::new(&site.root_dir);
    let active = backing_root(root)?;
    let target = store(root)?.join(generation);
    if !target.try_exists().map_err(err)? {
        return Err("Không tìm thấy bản phát hành đã chọn trên máy chủ.".into());
    }
    if target == active {
        return Err("Bản phát hành này đang chạy rồi.".into());
    }
    let target_meta = fs::symlink_metadata(&target).map_err(err)?;
    let active_meta = fs::symlink_metadata(&active).map_err(err)?;
    if !target_meta.is_dir() || target_meta.uid() != active_meta.uid() {
        return Err("Từ chối rollback sang thư mục không hợp lệ.".into());
    }
    let previous = active
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|name| is_generation(name))
        .map(ToOwned::to_owned);
    Ok((target, previous))
}

#[cfg(test)]
#[path = "release_source/tests.rs"]
mod tests;
