mod capacity;
mod containers;
mod database;
#[path = "project-spec.rs"]
mod project_spec;
mod registry;
pub(crate) use registry::check_registration;
use registry::{dir, private_directory, registration, save, Registration, BASE};
mod staging;
#[cfg(test)]
mod tests;

use containers::Project;
use mpn_protocol::{local_site, RuntimeConfig, ServiceAction, SiteConfig};
use sha2::{Digest, Sha256};
use staging::{extract, Stage};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use uuid::Uuid;

fn proxy_port(site: &SiteConfig) -> Result<u16, String> {
    if !matches!(site.runtime, RuntimeConfig::Proxy { .. }) || site.speed_boost {
        return Err("Imported sites require a loopback reverse proxy with default routing".into());
    }
    local_site::service_port(site).ok_or_else(|| "Invalid import proxy port".into())
}

/// Runs under the root helper mutation lock. A verified candidate is never re-imported, even
/// if the process died while Nginx or ACME was publishing it.
pub(super) fn prepare(site: &SiteConfig, job: Uuid, owner: Uuid) -> Result<(), String> {
    let port = proxy_port(site)?;
    let path = dir(site);
    let old = registration(&path)?;
    if let Some(reg) = old.as_ref().filter(|r| r.ready) {
        let project = Project::new(&path, job, reg.resource_key);
        project.require_verified_storage(reg.has_database)?;
        return start(site, &project);
    }
    let input = Stage::open(job)?;
    let hash = hex::encode(Sha256::digest(
        serde_json::to_vec(&input.manifest).map_err(|e| e.to_string())?,
    ));
    let mut reg = match old {
        Some(reg) if reg.manifest_sha256 == hash => reg,
        Some(_) => return Err("Staged import changed since the previous attempt".into()),
        None => {
            private_directory(Path::new(BASE))?;
            private_directory(&path)?;
            let reg = Registration {
                job,
                owner,
                resource_key: Uuid::new_v4(),
                manifest_sha256: hash,
                has_database: !input.manifest.databases.is_empty(),
                ready: false,
            };
            save(&path, &reg)?;
            crate::atomic_file::replace(
                &path.join("manifest.json"),
                &serde_json::to_vec(&input.manifest).map_err(|e| e.to_string())?,
                0o600,
            )
            .map_err(|e| e.to_string())?;
            reg
        }
    };
    let project = Project::new(&path, job, reg.resource_key);
    // No client can publish a verified candidate before the ready marker is durable. A
    // pre-existing route here indicates manual recovery or an ownership conflict.
    for suffix in [".conf", ".conf.stopped"] {
        let route = format!("/etc/nginx/conf.d/{}{suffix}", site.name);
        match fs::symlink_metadata(route) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            _ => return Err("An existing destination route fences cleanup of this import".into()),
        }
    }
    clean_candidate(&project)?;
    project.check_resources(true)?;
    capacity::preflight(&path, &project.docker_storage()?, &input.manifest)?;
    std::net::TcpListener::bind(("127.0.0.1", port))
        .map_err(|_| "Destination web port is already occupied")?;
    let built = build(&project, &input, site, port);
    if let Err(e) = built {
        clean_candidate(&project)
            .map_err(|clean| format!("{e}. Candidate cleanup needs attention: {clean}"))?;
        return Err(e);
    }
    reg.ready = true;
    save(&path, &reg)
}

fn clean_candidate(project: &Project<'_>) -> Result<(), String> {
    // Only attempted prior to publication and only after matching the root-owned job identity.
    if project.dir.join("compose.yaml").is_file() {
        project.check_resources(false)?;
        project.run(
            &["down", "--volumes", "--timeout", "15"],
            "Could not remove the unfinished import candidate",
        )?;
    }
    for file in [
        "site.tar",
        "db-0.sql",
        "compose.yaml",
        "apache.conf",
        "static.conf",
        "client.cnf",
        "app-password",
        "root-password",
    ] {
        match fs::remove_file(project.dir.join(file)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.to_string()),
            _ => (),
        }
    }
    match fs::remove_dir_all(project.dir.join("web")) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}

fn build(project: &Project<'_>, input: &Stage, site: &SiteConfig, port: u16) -> Result<(), String> {
    let manifest = &input.manifest;
    let archive_path = project.dir.join("site.tar");
    let tar = input.copy_verified(
        "site.tar",
        &archive_path,
        manifest.files_bytes,
        &manifest.files_sha256,
    )?;
    let web = project.dir.join("web");
    fs::DirBuilder::new()
        .mode(0o755)
        .create(&web)
        .map_err(|e| e.to_string())?;
    let web_fd = File::open(&web).map_err(|e| e.to_string())?;
    // The PHP image uses Debian's www-data account. The root-only parent confines this
    // writable directory to the container bind mount and the one extraction process.
    std::os::unix::fs::fchown(&web_fd, Some(33), Some(33)).map_err(|e| e.to_string())?;
    fs::set_permissions(&web, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    extract(&web_fd, tar, manifest)?;
    fs::remove_file(archive_path).map_err(|e| e.to_string())?;
    project.write_config(manifest, port)?;
    if manifest.runtime == "wordpress" {
        let dump_path = project.dir.join("db-0.sql");
        let dump = input.copy_verified(
            "db-0.sql",
            &dump_path,
            manifest.database_bytes[0],
            &manifest.database_sha256[0],
        )?;
        project.restore_wp(manifest, dump)?;
        fs::remove_file(dump_path).map_err(|e| e.to_string())?;
    }
    start(site, project)
}

fn start(site: &SiteConfig, project: &Project<'_>) -> Result<(), String> {
    project.check_resources(false)?;
    project.run(
        &["up", "-d", "--wait", "--wait-timeout", "150"],
        "Imported web container failed to start",
    )?;
    containers::probe(site, proxy_port(site)?)
}

pub(super) fn control(site: &SiteConfig, action: &ServiceAction) -> Result<(), String> {
    let path = dir(site);
    if let Some(reg) = registration(&path)? {
        if !reg.ready {
            return Err("Imported site has not completed verification".into());
        }
        let project = Project::new(&path, reg.job, reg.resource_key);
        project.check_resources(false)?;
        if !matches!(action, ServiceAction::Stop) {
            project.require_verified_storage(reg.has_database)?;
        }
        match action {
            ServiceAction::Stop => project.run(&["stop"], "Could not stop imported services")?,
            ServiceAction::Start => start(site, &project)?,
            ServiceAction::Restart | ServiceAction::Reload => {
                start(site, &project)?;
                project.run(
                    &["restart", "web"],
                    "Could not restart imported web service",
                )?;
                containers::probe(site, proxy_port(site)?)?;
            }
        }
    }
    Ok(())
}
