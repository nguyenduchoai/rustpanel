//! Persist the old routing and service configuration before changing anything on the host.
//! The committed www pointer is the decision record; retries can recover a dead helper.
use super::{native_handoff, read_config_backup, run_cmd_checked, COMPOSE_ROOT};
use crate::{atomic_file, release_source, site_binding};
use mpn_protocol::{ExecutionPlan, PlanStep, SiteConfig};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Serialize, Deserialize)]
struct Journal {
    generation: String,
    #[serde(default)]
    health: Option<(Vec<String>, bool, String)>,
    #[serde(default = "previous_format_activated")]
    services_may_have_changed: bool,
    files: BTreeMap<String, Option<(Vec<u8>, u32)>>,
    active_unit: Option<(bool, bool)>,
    php_version: Option<String>,
    compose: Option<(String, String)>,
}
fn previous_format_activated() -> bool {
    true
}
fn path(root: &str) -> Result<PathBuf, String> {
    Ok(Path::new(root)
        .parent()
        .ok_or("Invalid site root")?
        .join(".rustpanel-releases/pending-native.json"))
}
fn capture(files: &mut BTreeMap<String, Option<(Vec<u8>, u32)>>, path: &str) -> Result<(), String> {
    let previous = match read_config_backup(path) {
        Ok(entry) => Some(entry),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.to_string()),
    };
    files.insert(path.to_owned(), previous);
    Ok(())
}
pub(super) fn begin(
    site: &SiteConfig,
    plan: &ExecutionPlan,
    generation: &str,
) -> Result<(), String> {
    let path = path(&site.root_dir)?;
    site_binding::secure_parent(path.parent().unwrap())?;
    if path.try_exists().map_err(|e| e.to_string())? {
        return Err("Interrupted deployment still needs reconciliation".into());
    }
    let mut journal = Journal {
        generation: generation.into(),
        health: None,
        services_may_have_changed: false,
        files: BTreeMap::new(),
        active_unit: None,
        php_version: None,
        compose: None,
    };
    for step in &plan.steps {
        match step {
            PlanStep::WriteConfigFile { path, .. }
            | PlanStep::WriteServiceEnvironment { path, .. } => capture(&mut journal.files, path)?,
            PlanStep::EnableSystemdUnit { unit_name, .. } => {
                journal.active_unit = Some((
                    run_cmd_checked("systemctl", &["is-enabled", unit_name]).is_ok(),
                    run_cmd_checked("systemctl", &["is-active", unit_name]).is_ok(),
                ));
            }
            PlanStep::RetireLegacyPhpPool { site_name, version } => {
                let file = format!("/etc/php/{version}/fpm/pool.d/{site_name}.conf");
                if Path::new(&file).is_file() {
                    capture(&mut journal.files, &file)?;
                    journal.php_version = Some(version.clone());
                }
            }
            PlanStep::ConfigureWaf { site_name, .. } => capture(
                &mut journal.files,
                &format!("{}/site-{site_name}.conf", crate::security::WAF_SITE_DIR),
            )?,
            PlanStep::ConfigureContainerPhp { site_name, .. } => capture(
                &mut journal.files,
                &format!("{COMPOSE_ROOT}/{site_name}/mpn-fpm.conf"),
            )?,
            PlanStep::DeployDockerComposeStack {
                project_name,
                compose_file_path,
                ..
            } => journal.compose = Some((project_name.clone(), compose_file_path.clone())),
            _ => (),
        }
    }
    native_handoff::private_legacy(site, &mut journal.files)?;
    if site.runtime.internal_port().is_some()
        && journal.active_unit.is_some_and(|(_, active)| active)
    {
        let old = release_source::backing_root(Path::new(&site.root_dir))?;
        let health = crate::web_rollout::readiness::path(site, &old)?;
        journal.health = Some((
            site.hostnames.clone(),
            site.ssl_mode != mpn_protocol::SslMode::None,
            health,
        ));
    }
    atomic_file::replace(
        &path,
        &serde_json::to_vec(&journal).map_err(|e| e.to_string())?,
        0o600,
    )
    .map_err(|e| e.to_string())
}
pub(super) fn activating(site: &SiteConfig) -> Result<(), String> {
    let path = path(&site.root_dir)?;
    let (bytes, _) = read_config_backup(path.to_str().unwrap()).map_err(|e| e.to_string())?;
    let mut j: Journal = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    j.services_may_have_changed = true;
    atomic_file::replace(
        &path,
        &serde_json::to_vec(&j).map_err(|e| e.to_string())?,
        0o600,
    )
    .map_err(|e| e.to_string())
}
pub(super) fn clear(site: &SiteConfig) -> Result<(), String> {
    clear_at(&site.root_dir)
}
fn clear_at(root: &str) -> Result<(), String> {
    let path = path(root)?;
    match fs::remove_file(&path) {
        Ok(()) => fs::File::open(path.parent().unwrap())
            .and_then(|d| d.sync_all())
            .map_err(|e| e.to_string()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}
pub(crate) fn recover(site: &SiteConfig) -> Result<(), String> {
    recover_site(&site.name, &site.root_dir)
}
fn recover_site(site: &str, root: &str) -> Result<(), String> {
    let path = path(root)?;
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    site_binding::secure_parent(path.parent().unwrap())?;
    let bytes = read_config_backup(path.to_str().unwrap())
        .map_err(|e| e.to_string())?
        .0;
    let journal: Journal = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let active = release_source::backing_root(Path::new(root))?;
    if active.file_name().and_then(|g| g.to_str()) == Some(journal.generation.as_str()) {
        native_handoff::finish(&journal.generation)?;
        return clear_at(root);
    }
    let unit = format!("mpn-app-{site}.service");
    let initial_unit = journal
        .active_unit
        .filter(|_| journal.services_may_have_changed);
    let vhost = format!("/etc/nginx/conf.d/{site}.conf");
    let canonical_port = match journal.files.get(&vhost) {
        Some(Some((previous, mode))) if initial_unit.is_some_and(|(_, active)| active) => {
            native_handoff::protect_rollback(&journal.generation, &vhost, previous, *mode)?
        }
        _ => None,
    };
    if let Some((enabled, active)) = initial_unit {
        if !active && run_cmd_checked("systemctl", &["is-active", &unit]).is_ok() {
            run_cmd_checked("systemctl", &["stop", &unit])?;
        }
        if !enabled && run_cmd_checked("systemctl", &["is-enabled", &unit]).is_ok() {
            run_cmd_checked("systemctl", &["disable", &unit])?;
        }
    }
    if let Some((project, file)) = &journal.compose {
        if matches!(journal.files.get(file), Some(None)) && Path::new(file).is_file() {
            run_cmd_checked(
                &crate::docker_sock::resolve_docker_cli(),
                &["compose", "-p", project, "-f", file, "down"],
            )?;
        }
    }
    for (name, previous) in &journal.files {
        let path = Path::new(name);
        match previous {
            Some((bytes, mode)) => {
                if name == &crate::runtime::systemd::service_environment_path(site) {
                    let parent = path.parent().unwrap();
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    site_binding::secure_parent(parent)?;
                }
                atomic_file::replace(path, bytes, *mode).map_err(|e| e.to_string())?
            }
            None => match fs::remove_file(path) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.to_string()),
            },
        }
    }
    if let Some((enabled, active)) = initial_unit {
        run_cmd_checked("systemctl", &["daemon-reload"])?;
        if enabled {
            run_cmd_checked("systemctl", &["enable", &unit])?;
        }
        if active {
            run_cmd_checked("systemctl", &["restart", &unit])?;
            if let (Some(port), Some((hosts, tls, health))) = (canonical_port, &journal.health) {
                crate::web_rollout::readiness::wait_for_hosts(hosts, *tls, port, health)?;
            }
        }
    }
    if let Some(version) = journal.php_version {
        run_cmd_checked("systemctl", &["reload", &format!("php{version}-fpm")])?;
    }
    if let Some((project, file)) = journal.compose {
        if Path::new(&file).is_file() {
            run_cmd_checked(
                &crate::docker_sock::resolve_docker_cli(),
                &["compose", "-p", &project, "-f", &file, "up", "-d"],
            )?;
        }
    }
    run_cmd_checked("nginx", &["-t"])
        .and_then(|_| run_cmd_checked("systemctl", &["reload", "nginx"]))?;
    native_handoff::finish(&journal.generation)?;
    clear_at(root)
}

pub(crate) fn recover_registered() {
    let registry = Path::new(site_binding::REGISTRY);
    if !registry.exists() {
        return;
    }
    let recover = || -> Result<(), String> {
        super::candidate_probe::clear_interrupted()?;
        site_binding::secure_parent(registry)?;
        for item in fs::read_dir(registry).map_err(|e| e.to_string())? {
            let path = item.map_err(|e| e.to_string())?.path();
            if path.extension().is_none_or(|s| s != "json") {
                continue;
            }
            let Some(site) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let execute = || -> Result<(), String> {
                if let Some((root, _)) = site_binding::registered_root(site)? {
                    recover_site(site, &root)?;
                }
                Ok(())
            };
            if let Err(e) = execute() {
                eprintln!("Interrupted deployment recovery for {site}: {e}");
            }
        }
        native_handoff::recover_orphans()
    };
    if let Err(e) = recover() {
        eprintln!("Interrupted deployment recovery: {e}");
    }
}

#[derive(Serialize, Deserialize, Default)]
struct History {
    current: String,
    retired: Vec<(String, Vec<crate::web_rollout::drain::Worker>)>,
}

const MAX_RETAINED_RELEASES: usize = 3;

/// Keep up to 3 previous known-good native generations alongside the active release.
/// Older copies are eligible only after the workers that could read them finished
/// and user files have been preserved.
pub(super) fn retain_previous(
    site: &SiteConfig,
    current: &str,
    previous: Option<&str>,
    workers: Vec<crate::web_rollout::drain::Worker>,
) -> Result<(), String> {
    let history = path(&site.root_dir)?.with_file_name("native-history.json");
    let mut h: History = match fs::read(&history) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => History::default(),
        Err(e) => return Err(e.to_string()),
    };
    if previous == Some(h.current.as_str()) {
        h.retired.push((h.current, workers));
    }
    for i in (0..h.retired.len().saturating_sub(MAX_RETAINED_RELEASES)).rev() {
        let (gen, workers) = &h.retired[i];
        if crate::web_rollout::drain::all_gone(workers).map_err(|e| e.to_string())?
            && release_source::retire_native(site, gen)?
        {
            h.retired.remove(i);
        }
    }
    h.current = current.to_owned();
    atomic_file::replace(
        &history,
        &serde_json::to_vec(&h).map_err(|e| e.to_string())?,
        0o600,
    )
    .map_err(|e| e.to_string())
}
