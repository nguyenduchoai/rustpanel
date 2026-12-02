//! Recover a complete site into new, exclusively owned resources. Only the selected
//! site's route is published afterwards by the existing local deploy/receipt workflow.
use super::{containers, registry::private_directory};
use containers::Project;
use mpn_protocol::{backup::RecoverySnapshot, ServiceAction, SiteConfig};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs::{self, File},
    io::{ErrorKind, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use uuid::Uuid;

mod capture;
pub(super) use capture::capture;
mod source;
pub(super) use source::inspect_web;
mod images;
mod legacy;
mod postgres;
mod roles;
pub(in crate::imported_site) use roles::Proof;
mod spec;
pub(crate) use spec::Web;
pub(crate) fn eligible_postgres_recipe(data: &[u8]) -> bool {
    serde_json::from_slice::<spec::PostgresStack>(data).is_ok_and(|recipe| {
        recipe.validate().is_ok()
            && recipe
                .app_privileges
                .as_deref()
                .is_some_and(mpn_protocol::backup::valid_snapshot)
    })
}

const BASE: &str = "/srv/rustpanel-recovered";
const SOURCES: &str = "/etc/rustpanel/backup-sources";
pub(super) struct Mapping(Value);
#[derive(Serialize, Deserialize)]
struct Claim {
    owner: Uuid,
    source: RecoverySnapshot,
    key: Uuid,
    kind: String,
    ready: bool,
    #[serde(default)]
    data_ready: bool,
}

fn no_clobber(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("Missing candidate parent")?;
    let mut f = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    f.write_all(bytes)
        .and_then(|()| f.as_file().sync_all())
        .map_err(|e| e.to_string())?;
    f.persist_noclobber(path)
        .map_err(|_| "Destination configuration is already claimed")?;
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| e.to_string())
}
fn write_mapping(site: &str, m: &Mapping) -> Result<(), String> {
    let dir = Path::new(SOURCES);
    private_directory(dir)?;
    let path = dir.join(format!("{site}.json"));
    let bytes = serde_json::to_vec(&m.0).map_err(|e| e.to_string())?;
    if bytes.len() > super::backup::SOURCE_MAPPING_LIMIT {
        return Err("Recovered application mapping exceeds the supported limit; shorten its configured environment".into());
    }
    if fs::read(&path).is_ok_and(|v| v == bytes) {
        return Ok(());
    }
    no_clobber(&path, &bytes)
}
fn dir(site: &SiteConfig) -> PathBuf {
    Path::new(BASE).join(&site.name)
}
pub(crate) fn target_available(name: &str, source: &RecoverySnapshot) -> Result<bool, String> {
    if !mpn_protocol::site::is_valid_site_name(name) || name.len() > 27 {
        return Err("Invalid target site name".into());
    }
    Ok(load(&Path::new(BASE).join(name))?
        .is_none_or(|c| c.source == *source || (!c.ready && !c.data_ready)))
}
fn load(path: &Path) -> Result<Option<Claim>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
        Ok(_) => crate::site_binding::secure_parent(path)?,
    }
    fs::read(path.join("claim.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .map(Some)
        .ok_or_else(|| "Recovery destination already exists without a verified claim".into())
}
fn update(path: &Path, c: &Claim) -> Result<(), String> {
    crate::atomic_file::replace(
        &path.join("claim.json"),
        &serde_json::to_vec(c).map_err(|e| e.to_string())?,
        0o600,
    )
    .map_err(|e| e.to_string())
}

fn move_web(source: &Path, dest: &Path) -> Result<(), String> {
    if let Err(e) = fs::rename(source, dest) {
        if e.raw_os_error() != Some(libc::EXDEV) {
            return Err(e.to_string());
        }
        let mut space =
            super::backup::tree::Space::new(dest.parent().ok_or("Invalid recovery path")?)
                .map_err(|e| e.to_string())?;
        super::backup::tree::visit(
            &mut File::open(source).map_err(|e| e.to_string())?,
            Some(dest),
            &mut space,
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}
fn runtime_dir(path: &Path, site: &SiteConfig, kind: &str) -> PathBuf {
    if kind == "compose-postgresql" {
        path.to_owned()
    } else {
        super::dir(site)
    }
}
fn clean(project: &Project<'_>) -> Result<(), String> {
    project.check_resources(false)?;
    if project.dir.join("compose.yaml").is_file() {
        project.run(
            &["down", "--volumes", "--timeout", "15"],
            "Cannot dispose of the unfinished recovery candidate",
        )?;
    }
    for file in [
        "compose.yaml",
        "db-admin",
        "root-password",
        "app-password",
        "client.cnf",
        "manifest.json",
        "registration.json",
        "static.conf",
        "apache.conf",
        "wordpress-core.conf",
    ] {
        if let Err(e) = fs::remove_file(project.dir.join(file)) {
            if e.kind() != ErrorKind::NotFound {
                return Err(e.to_string());
            }
        }
    }
    if let Err(e) = fs::remove_dir_all(project.dir.join("web")) {
        if e.kind() != ErrorKind::NotFound {
            return Err(e.to_string());
        }
    }
    Ok(())
}
fn assert_unpublished(site: &SiteConfig) -> Result<(), String> {
    for suffix in [".conf", ".conf.stopped"] {
        match fs::symlink_metadata(format!("/etc/nginx/conf.d/{}{suffix}", site.name)) {
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            _ => return Err("Published vhost fences cleanup of this incomplete restore".into()),
        }
    }
    Ok(())
}

pub(crate) fn prepare(
    site: &SiteConfig,
    owner: Uuid,
    source: &RecoverySnapshot,
) -> Result<(), String> {
    super::proxy_port(site)?;
    crate::local_ownership::check_backup_owner(&site.name, owner)?;
    private_directory(Path::new(BASE))?;
    let path = dir(site);
    let mut claim = match load(&path)? {
        Some(c) if c.owner == owner && &c.source == source => c,
        Some(mut c) if c.owner == owner && !c.ready && !c.data_ready => {
            // A new request can replace only a failed unpublished candidate. The
            // existing root owner, route, service labels and backup mapping fence cleanup.
            assert_unpublished(site)?;
            if Path::new(SOURCES)
                .join(format!("{}.json", site.name))
                .try_exists()
                .map_err(|e| e.to_string())?
            {
                return Err(
                    "Ready or externally registered site prevents replacing a recovery candidate"
                        .into(),
                );
            }
            if !c.kind.is_empty() {
                let old = runtime_dir(&path, site, &c.kind);
                if old.try_exists().map_err(|e| e.to_string())? {
                    clean(&Project::new(&old, owner, c.key))?;
                    if old != path {
                        fs::remove_dir(old).map_err(|e| e.to_string())?;
                    }
                }
            }
            c.source = source.clone();
            c.kind.clear();
            update(&path, &c)?;
            c
        }
        Some(_) => return Err("Recovery destination belongs to another site or snapshot".into()),
        None => {
            assert_unpublished(site)?;
            let mapping = Path::new(SOURCES).join(format!("{}.json", site.name));
            if mapping.try_exists().map_err(|e| e.to_string())?
                || super::dir(site).try_exists().map_err(|e| e.to_string())?
            {
                return Err("Existing site or backup source already uses this name".into());
            }
            let c = Claim {
                owner,
                source: source.clone(),
                key: Uuid::new_v4(),
                kind: String::new(),
                ready: false,
                data_ready: false,
            };
            // Publish the claim with its directory: an interrupted creation cannot leave
            // an unowned candidate that a later retry would have to adopt.
            let tmp = tempfile::Builder::new()
                .prefix(".claim-")
                .tempdir_in(BASE)
                .map_err(|e| e.to_string())?;
            fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())?;
            update(tmp.path(), &c)?;
            fs::rename(tmp.path(), &path).map_err(|e| e.to_string())?;
            File::open(BASE)
                .and_then(|d| d.sync_all())
                .map_err(|e| e.to_string())?;
            c
        }
    };
    if claim.ready {
        return service(site, &path, &claim, &ServiceAction::Start);
    }
    if claim.data_ready {
        return publish_candidate(site, &path, &mut claim);
    }
    assert_unpublished(site)?;
    for entry in fs::read_dir(&path).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(".snapshot-")
            && entry.file_type().map_err(|e| e.to_string())?.is_dir()
        {
            fs::remove_dir_all(entry.path()).map_err(|e| e.to_string())?;
        }
    }
    let scratch = tempfile::Builder::new()
        .prefix(".snapshot-")
        .tempdir_in(&path)
        .map_err(|e| e.to_string())?;
    fs::set_permissions(scratch.path(), fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    crate::backups::restore_recovery(source, scratch.path())?;
    let file = File::open(scratch.path().join("site.json")).map_err(|e| e.to_string())?;
    if file.metadata().map_err(|e| e.to_string())?.len() > 131072 {
        return Err("Invalid recovery metadata".into());
    }
    let meta: Value = serde_json::from_reader(file).map_err(|_| "Invalid recovery metadata")?;
    if meta["format"] != 1
        || meta["site"]["name"] != source.site
        || meta["owner"] != source.owner.to_string()
    {
        return Err("Source site identity mismatch".into());
    }
    let kind = meta["kind"].as_str().ok_or("Missing recovery type")?;
    if !matches!(
        kind,
        "compose-postgresql" | "static" | "imported-static" | "imported-php" | "imported-wordpress"
    ) {
        return Err("Unsupported full-site recovery type".into());
    }
    let fresh = claim.kind.is_empty();
    if !fresh && claim.kind != kind {
        return Err("Recovered site kind changed".into());
    }
    let run = runtime_dir(&path, site, kind);
    if fresh && kind != "compose-postgresql" && run.try_exists().map_err(|e| e.to_string())? {
        return Err("Imported site directory already exists".into());
    }
    if kind != "compose-postgresql" {
        private_directory(Path::new(super::BASE))?;
    }
    if fresh {
        claim.kind = kind.to_owned();
        update(&path, &claim)?;
    }
    private_directory(&run)?;
    let p = Project::new(&run, owner, claim.key);
    if !fresh {
        clean(&p)?;
    }
    p.check_resources(true)?;
    let result = if kind == "compose-postgresql" {
        postgres::restore(&p, scratch.path(), site, owner)
            .and_then(|mapped| write_mapping(&site.name, &mapped))
    } else {
        legacy::restore(&p, scratch.path(), site, owner, kind)
    };
    if let Err(e) = result {
        clean(&p).map_err(|clean| format!("{e}. Candidate cleanup: {clean}"))?;
        return Err(e);
    }
    if kind != "compose-postgresql" {
        // Expose one stable operator-visible webroot for all restored site types.
        let alias = path.join("web");
        let target = run.join("web");
        if fs::read_link(&alias).ok().as_ref() != Some(&target) {
            std::os::unix::fs::symlink(&target, &alias).map_err(|e| e.to_string())?;
        }
    }
    // From this fsynced point onward an application's workers can modify the recovered
    // data. Neither process recovery nor selecting another snapshot can discard it.
    claim.data_ready = true;
    update(&path, &claim)?;
    publish_candidate(site, &path, &mut claim)
}
fn publish_candidate(site: &SiteConfig, path: &Path, claim: &mut Claim) -> Result<(), String> {
    service(site, path, claim, &ServiceAction::Start)?;
    claim.ready = true;
    update(path, claim)
}
fn service(
    site: &SiteConfig,
    path: &Path,
    c: &Claim,
    action: &ServiceAction,
) -> Result<(), String> {
    let run = runtime_dir(path, site, &c.kind);
    let p = Project::new(&run, c.owner, c.key);
    p.check_resources(false)?;
    if matches!(action, ServiceAction::Stop) {
        return p.run(&["stop"], "Could not stop recovered services");
    }
    p.require_verified_storage(matches!(
        c.kind.as_str(),
        "compose-postgresql" | "imported-wordpress"
    ))?;
    if c.kind == "compose-postgresql" {
        p.run(
            &["up", "-d", "--wait", "--wait-timeout", "120"],
            "Could not start recovered services",
        )?;
    } else {
        super::start(site, &p, c.kind == "imported-wordpress")?;
    }
    if matches!(action, ServiceAction::Restart | ServiceAction::Reload) {
        p.run(&["restart", "web"], "Could not restart recovered web")?;
    }
    containers::probe(
        site,
        super::proxy_port(site)?,
        c.kind == "imported-wordpress",
    )
}
pub(super) fn control_if_recovered(
    site: &SiteConfig,
    action: &ServiceAction,
) -> Result<bool, String> {
    let path = dir(site);
    let Some(c) = load(&path)? else {
        return Ok(false);
    };
    if !c.ready {
        return Err("Unfinished site recovery requires retry".into());
    }
    crate::local_ownership::check_backup_owner(&site.name, c.owner)?;
    service(site, &path, &c, action)?;
    Ok(true)
}

#[cfg(test)]
mod tests;
