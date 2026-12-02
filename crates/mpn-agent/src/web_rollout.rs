//! Keep the currently routed web container serving while its replacement starts. The root-owned
//! Nginx vhost is the durable selection of a generation, including across helper restarts.
mod docker;
pub(crate) mod drain;
mod handoff;
pub(crate) mod ports;
pub(crate) mod readiness;
mod route;

pub(crate) use handoff::recover;
pub(crate) use route::{active_container, active_generation};
use route::{read_route, vhost};

use crate::{
    executor::run_cmd_checked, release_source::PreparedSource, runtime::nginx::render_vhost,
};
use mpn_protocol::{SiteConfig, SslMode};
use std::{fs, path::PathBuf};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Blue,
    Green,
}

impl Slot {
    fn next(self) -> Self {
        match self {
            Self::Blue => Self::Green,
            Self::Green => Self::Blue,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Blue => "blue",
            Self::Green => "green",
        }
    }
    fn service(self) -> &'static str {
        match self {
            Self::Blue => "app-blue",
            Self::Green => "app-green",
        }
    }
    fn manifest(self) -> &'static str {
        match self {
            Self::Blue => "web-blue.yml",
            Self::Green => "web-green.yml",
        }
    }
}

fn compose_dir(site: &str) -> PathBuf {
    PathBuf::from(crate::executor::COMPOSE_ROOT).join(site)
}
/// Docker retains the explicitly published host port across stop/start. Probe the live binding
/// before acknowledging a user-requested restart, including services with a longer warm-up.
pub(crate) fn wait_for_active(site: &SiteConfig, id: &str) -> Result<(), String> {
    let bindings = docker::command(&["container", "port", id])?;
    let ports: Vec<u16> = bindings
        .lines()
        .filter_map(|line| {
            let (_, binding) = line.split_once("/tcp -> 127.0.0.1:")?;
            binding.parse().ok()
        })
        .collect();
    let [port] = ports.as_slice() else {
        return Err("Missing unambiguous loopback port on the active web service".into());
    };
    let root = crate::release_source::backing_root(std::path::Path::new(&site.root_dir))?;
    readiness::readiness(site, *port, &readiness::path(site, &root)?)
}

pub(crate) fn installed(site: &str) -> bool {
    [Slot::Blue, Slot::Green]
        .iter()
        .any(|s| compose_dir(site).join(s.manifest()).is_file())
}

pub(crate) fn remove(site: &str, include_legacy: bool) -> Result<(), String> {
    for slot in [Some(Slot::Blue), Some(Slot::Green), None] {
        if slot.is_none() && !include_legacy {
            continue;
        }
        if let Some(c) = docker::find(site, slot)? {
            docker::remove(&c.id, true)?;
        }
    }
    fs::remove_dir_all(compose_dir(site)).map_err(|e| e.to_string())
}

/// An existing web slot can also be superseded by an ordinary native, PHP or custom-vhost plan.
pub(crate) struct DisplacedWeb {
    container: docker::Container,
    workers: Vec<drain::Worker>,
}

impl DisplacedWeb {
    pub(crate) fn capture(site: &str) -> Result<Option<Self>, String> {
        let Some(route) = read_route(site)? else {
            return Ok(None);
        };
        let Some(container) = docker::find(site, Some(route.slot))? else {
            return Ok(None);
        };
        if container.id != route.id || container.generation != Some(route.generation) {
            return Err("Routed web container changed outside the panel".into());
        }
        Ok(Some(Self {
            container,
            workers: drain::workers()?,
        }))
    }

    pub(crate) fn retire(self, site: &str) {
        if let Err(e) = drain::finish(site, self.container, self.workers) {
            eprintln!("Site {site} switched its route; previous web container retained: {e}");
        }
    }
}

fn reload() -> Result<(), String> {
    run_cmd_checked("nginx", &["-t"])
        .and_then(|_| run_cmd_checked("systemctl", &["reload", "nginx"]))
}

fn reclaim_other_slots(site: &str, active: Option<Slot>) -> Result<(), String> {
    for slot in [None, Some(Slot::Blue), Some(Slot::Green)] {
        if slot != active {
            if let Some(stale) = docker::find(site, slot)? {
                drain::reclaim(site, stale)?;
            }
        }
    }
    Ok(())
}

fn reject_candidate(site: &str, slot: Slot, generation: Uuid) -> Result<(), String> {
    if let Some(container) = docker::find(site, Some(slot))? {
        if container.generation != Some(generation) {
            return Err("Unexpected candidate identity".into());
        }
        docker::remove(&container.id, false)?;
    }
    crate::release_source::discard(site, &generation.to_string())
}

pub(crate) fn deploy(
    site: &SiteConfig,
    preserve_git: bool,
    dotenv: Option<(&str, Option<&str>)>,
) -> Result<String, String> {
    recover(site)?;
    let directory = compose_dir(&site.name);
    fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
    crate::site_binding::secure_parent(&directory)?;
    let path = vhost(&site.name);
    crate::site_binding::secure_parent(path.parent().unwrap())?;
    let previous = route::saved_config(&site.name)?;
    let active = read_route(&site.name)?;
    let old_slot = active.as_ref().map(|r| r.slot);
    let old = docker::find(&site.name, old_slot)?;
    if let (Some(route), Some(container)) = (&active, &old) {
        if route.id != container.id || Some(route.generation) != container.generation {
            return Err("Refusing to replace a web container with an unexpected identity".into());
        }
    }
    reclaim_other_slots(&site.name, old_slot)?;
    let slot = old_slot.map_or(Slot::Blue, Slot::next);
    let generation = Uuid::new_v4();
    let token = generation.to_string();
    let mut source = PreparedSource::prepare(site, &token, preserve_git, dotenv)?;
    let prepared = (|| {
        let health = readiness::path(site, std::path::Path::new(source.root()))?;
        let (candidate, port) =
            docker::start(site, slot, generation, source.root(), source.mounts())?;
        readiness::readiness(site, port, &health)?;
        let config =
            render_vhost(site, Some((port, source.root(), &token)), false).map_err(|e| e.to_string())?;
        let config = format!(
            "# rustpanel-compose-web {} {generation} {}\n{config}",
            slot.name(),
            candidate.id
        );
        if route::saved_config(&site.name)? != previous {
            return Err("Nginx vhost changed while the web release was starting".into());
        }
        let workers = drain::workers()?;
        handoff::begin(site, generation, previous.as_ref(), &health)?;
        Ok::<_, String>((candidate, workers, config, health))
    })();
    let (candidate, workers, config, health) = match prepared {
        Ok(pair) => pair,
        Err(e) => {
            return match reject_candidate(&site.name, slot, generation) {
                Ok(()) => Err(e),
                Err(cleanup) => Err(format!("{e}. Candidate cleanup: {cleanup}")),
            };
        }
    };
    let result = crate::atomic_file::replace(&path, config.as_bytes(), 0o644)
        .map_err(|e| e.to_string())
        .and_then(|_| reload())
        .and_then(|_| {
            crate::site_lifecycle::probe_path(
                &site.hostnames,
                site.ssl_mode != SslMode::None,
                Some(&site.name),
                Some(&token),
                &health,
            )
        })
        .and_then(|_| source.commit());
    if let Err(cause) = result {
        let recovery = handoff::restore(&site.name, previous.as_ref(), Some(candidate));
        return Err(format!(
            "{cause}. Previous web route recovery: {recovery:?}"
        ));
    }
    if let Err(e) = handoff::clear(&site.name) {
        eprintln!(
            "Could not clear the verified handoff receipt for {}: {e}",
            site.name
        );
    }
    if let Some(old) = old {
        if let Err(e) = drain::finish(&site.name, old, workers) {
            // The replacement is already serving and verified. Preserve both if we cannot prove
            // the old workers have exited. The next rollout resumes cleanup before reusing a slot.
            eprintln!(
                "Site {} is serving its new web release; previous container retained: {e}",
                site.name
            );
        }
    }
    Ok(format!(
        "Web generation {generation} is ready and serving {}",
        site.name
    ))
}
