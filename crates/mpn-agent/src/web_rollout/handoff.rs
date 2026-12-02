//! Keep the previous disk route until the independently verified Nginx cutover and checkout
//! publication both finish. The receipt contains no request bodies or application environment.
use super::{compose_dir, docker, drain, reload, route};
use mpn_protocol::{SiteConfig, SslMode};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
struct Pending {
    generation: Uuid,
    hosts: Vec<String>,
    tls: bool,
    #[serde(default)]
    health_path: Option<String>,
    previous: Option<route::SavedConfig>,
}

fn path(site: &str) -> PathBuf {
    compose_dir(site).join("pending-web.json")
}

pub(super) fn begin(
    site: &SiteConfig,
    generation: Uuid,
    previous: Option<&route::SavedConfig>,
    health_path: &str,
) -> Result<(), String> {
    let handoff = Pending {
        generation,
        hosts: site.hostnames.clone(),
        tls: site.ssl_mode != SslMode::None,
        previous: previous.cloned(),
        health_path: Some(health_path.to_owned()),
    };
    let bytes = serde_json::to_vec(&handoff).map_err(|e| e.to_string())?;
    crate::atomic_file::replace(&path(&site.name), &bytes, 0o600).map_err(|e| e.to_string())
}

pub(super) fn clear(site: &str) -> Result<(), String> {
    let path = path(site);
    match fs::remove_file(&path) {
        Ok(()) => fs::File::open(path.parent().unwrap())
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

pub(super) fn restore(
    site: &str,
    previous: Option<&route::SavedConfig>,
    candidate: Option<docker::Container>,
) -> Result<(), String> {
    let workers = drain::workers()?;
    route::restore(site, previous)?;
    reload()?;
    if let Some(candidate) = candidate {
        drain::finish(site, candidate, workers)?;
    }
    clear(site)
}

pub(crate) fn recover(site: &SiteConfig) -> Result<(), String> {
    if !super::installed(&site.name) {
        return Ok(());
    }
    crate::site_binding::secure_parent(&compose_dir(&site.name))?;
    let pending: Option<Pending> = match fs::read(path(&site.name)) {
        Ok(bytes) => Some(serde_json::from_slice(&bytes).map_err(|e| e.to_string())?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.to_string()),
    };
    let active = route::read_route(&site.name)?;
    if let Some(p) = &pending {
        if active.as_ref().map(|r| r.generation) != Some(p.generation) {
            if route::saved_config(&site.name)? != p.previous {
                return Err(
                    "Pending web handoff no longer matches either saved Nginx route".into(),
                );
            }
            // Disk is already on the old config. Reload that exact selection before an unused
            // slot is reclaimed, since surviving workers could still use the candidate.
            reload()?;
            clear(&site.name)?;
        }
    }
    let Some(route) = active else { return Ok(()) };
    let token = route.generation.to_string();
    let backing = crate::release_source::backing_root(Path::new(&site.root_dir))?;
    if backing.file_name().and_then(|name| name.to_str()) == Some(&token) {
        if pending.is_some() {
            clear(&site.name)?;
        }
        return Ok(());
    }
    let guard = pending
        .as_ref()
        .filter(|p| p.generation == route.generation);
    let container = docker::find(&site.name, Some(route.slot))?;
    if container
        .as_ref()
        .is_some_and(|c| c.id != route.id || c.generation != Some(route.generation))
    {
        return Err("Routed web container changed during handoff recovery".into());
    }
    let (hosts, tls) = guard.map_or((&site.hostnames, site.ssl_mode != SslMode::None), |p| {
        (&p.hosts, p.tls)
    });
    let verified = container
        .as_ref()
        .ok_or_else(|| "Routed container no longer exists".to_string())
        .and_then(|_| {
            crate::site_lifecycle::probe_path(hosts, tls, Some(&site.name), Some(&token), guard.and_then(|p| p.health_path.as_deref()).unwrap_or("/"))
        });
    match verified {
        Ok(_) => {
            // Traffic has demonstrably reached this exact container's Nginx generation.
            crate::release_source::recover_published(site, &token)?;
            clear(&site.name)
        }
        Err(reason) => match guard {
            Some(p) => restore(&site.name, p.previous.as_ref(), container),
            None => Err(format!(
                "Cannot reconcile the checkout with the running Nginx generation: {reason}"
            )),
        },
    }
}
