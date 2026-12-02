//! Serve the already-running native release on a second loopback port while the
//! canonical systemd unit is restarted. Nginx drains existing connections before
//! that unit is touched. A journal owns the temporary service across helper restarts.
use super::{read_config_backup, run_cmd_checked};
use crate::{
    atomic_file, release_source,
    runtime::systemd,
    site_binding,
    web_rollout::{drain, ports, readiness},
};
use mpn_protocol::SiteConfig;
use std::{
    fs, io,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};
use uuid::Uuid;

fn unit_name(id: &str) -> String {
    format!("rustpanel-previous-{id}.service")
}
fn unit_path(id: &str) -> PathBuf {
    Path::new("/run/systemd/system").join(unit_name(id))
}
fn env_path(id: &str) -> String {
    format!("/run/rustpanel-previous-{id}.env")
}
fn reload() -> Result<(), String> {
    run_cmd_checked("nginx", &["-t"])?;
    run_cmd_checked("systemctl", &["reload", "nginx"])
}
fn read(path: &str) -> Result<(String, u32), String> {
    let (bytes, mode) = read_config_backup(path).map_err(|e| e.to_string())?;
    String::from_utf8(bytes)
        .map(|s| (s, mode))
        .map_err(|e| e.to_string())
}

fn old_upstream(vhost: &str) -> Option<u16> {
    vhost.lines().find_map(|line| {
        line.trim()
            .strip_prefix("proxy_pass http://127.0.0.1:")?
            .strip_suffix(';')?
            .parse()
            .ok()
    })
}

fn temporary_unit(original: &str, old: u16, port: u16, override_file: &str) -> String {
    let mut lines = Vec::new();
    for line in original.lines() {
        if line == "[Install]" {
            break;
        }
        if line.starts_with("EnvironmentFile=") || line.starts_with("Environment=\"") {
            continue;
        }
        if line == "Restart=always" {
            lines.push("Restart=on-failure".to_string());
        } else if line.starts_with("ExecStart=") {
            // Only rewrite the generated Gunicorn/Uvicorn port argument, never application environment values.
            lines.push(
                line.replace(
                    &format!(" --bind 127.0.0.1:{old} "),
                    &format!(" --bind 127.0.0.1:{port} "),
                )
                .replace(&format!(" --port {old} "), &format!(" --port {port} ")),
            );
        } else {
            lines.push(line.to_owned());
        }
    }
    lines.push(format!("EnvironmentFile={override_file}"));
    lines.push(String::new());
    lines.join("\n")
}

pub(super) fn protect(site: &SiteConfig, id: &str) -> Result<(), String> {
    let canonical = systemd::systemd_unit_name(site);
    if run_cmd_checked("systemctl", &["is-active", &canonical]).is_err() {
        return Ok(());
    }
    let file = format!("/etc/nginx/conf.d/{}.conf", site.name);
    if !Path::new(&file).try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    let (vhost, mode) = read(&file)?;
    // An existing custom vhost or a transition from PHP can use another upstream protocol.
    let Some(old) = old_upstream(&vhost) else {
        return Ok(());
    };
    let (original, _) = read(&format!("/etc/systemd/system/{canonical}"))?;
    let (reservation, port) = ports::reserve()?;
    let override_file = env_path(id);
    let mut env = legacy_environment(&original, &canonical)?;
    let canonical_env = systemd::service_environment_path(&site.name);
    if original
        .lines()
        .any(|l| l == format!("EnvironmentFile={canonical_env}"))
    {
        env = read(&canonical_env)?.0;
    }
    env.push_str(&format!("\nPORT={port}\nHOST=127.0.0.1\n"));
    atomic_file::replace(Path::new(&override_file), env.as_bytes(), 0o600)
        .map_err(|e| e.to_string())?;
    let unit = temporary_unit(&original, old, port, &override_file);
    atomic_file::replace(&unit_path(id), unit.as_bytes(), 0o600).map_err(|e| e.to_string())?;
    drop(reservation);
    run_cmd_checked("systemctl", &["daemon-reload"])?;
    run_cmd_checked("systemctl", &["start", &unit_name(id)])?;
    let health = readiness::path(
        site,
        &release_source::backing_root(Path::new(&site.root_dir))?,
    )?;
    readiness::readiness(site, port, &health)?;
    route_previous(id, &file, &vhost, mode, old, port)
}

fn route_previous(
    id: &str,
    file: &str,
    vhost: &str,
    mode: u32,
    old: u16,
    port: u16,
) -> Result<(), String> {
    let workers = drain::workers()?;
    let alternate = vhost.replace(
        &format!("proxy_pass http://127.0.0.1:{old};"),
        &format!("proxy_pass http://127.0.0.1:{port}; # rustpanel-previous-{id}"),
    );
    atomic_file::replace(Path::new(file), alternate.as_bytes(), mode).map_err(|e| e.to_string())?;
    reload()?;
    if !drain::wait(&workers, Duration::from_secs(4))? {
        return Err("Existing Nginx connections are still using the previous service. Retry once they finish.".to_string());
    }
    Ok(())
}

/// Return public traffic to the warm old process before restarting the canonical unit.
pub(super) fn protect_rollback(
    id: &str,
    file: &str,
    previous: &[u8],
    mode: u32,
) -> Result<Option<u16>, String> {
    if !unit_path(id).try_exists().map_err(|e| e.to_string())?
        || run_cmd_checked("systemctl", &["is-active", &unit_name(id)]).is_err()
    {
        return Ok(None);
    }
    let vhost = std::str::from_utf8(previous).map_err(|e| e.to_string())?;
    let Some(old) = old_upstream(vhost) else {
        return Ok(None);
    };
    let port = read(&env_path(id))?
        .0
        .lines()
        .rev()
        .find_map(|l| l.strip_prefix("PORT=")?.parse::<u16>().ok())
        .ok_or("Missing previous service port")?;
    route_previous(id, file, vhost, mode, old, port)?;
    Ok(Some(old))
}

fn legacy_keys(unit: &str) -> Vec<&str> {
    unit.lines()
        .filter_map(|l| {
            l.strip_prefix("Environment=\"")?
                .split_once('=')
                .map(|(k, _)| k)
        })
        .collect()
}

fn legacy_environment(unit: &str, name: &str) -> Result<String, String> {
    let keys = legacy_keys(unit);
    if keys.is_empty() {
        return Ok(String::new());
    }
    let out = std::process::Command::new("systemctl")
        .args(["show", "-p", "MainPID", "--value", name])
        .output()
        .map_err(|e| e.to_string())?;
    let pid = std::str::from_utf8(&out.stdout)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|p| *p > 0)
        .ok_or("Cannot read the effective environment of the previous service")?;
    let bytes = fs::read(format!("/proc/{pid}/environ")).map_err(|e| e.to_string())?;
    let mut env = String::new();
    for k in keys {
        let prefix = format!("{k}=");
        let value = bytes
            .split(|&b| b == 0)
            .find_map(|e| e.strip_prefix(prefix.as_bytes()))
            .ok_or("Missing previous service environment entry")?;
        let value =
            std::str::from_utf8(value).map_err(|_| "Invalid previous service environment entry")?;
        env.push_str(&format!(
            "{k}=\"{}\"\n",
            value.replace('\\', "\\\\").replace('"', "\\\"")
        ));
    }
    Ok(env)
}

/// Migrate already-running legacy assignments without serializing cleartext in a unit.
pub(super) fn private_legacy(
    site: &SiteConfig,
    files: &mut std::collections::BTreeMap<String, Option<(Vec<u8>, u32)>>,
) -> Result<(), String> {
    let name = systemd::systemd_unit_name(site);
    let path = format!("/etc/systemd/system/{name}");
    let Some(Some((bytes, mode))) = files.get(&path) else {
        return Ok(());
    };
    let unit = std::str::from_utf8(bytes).map_err(|_| "Invalid previous service unit")?;
    let keys = legacy_keys(unit);
    if keys.is_empty() {
        return Ok(());
    }
    if run_cmd_checked("systemctl", &["is-active", &name]).is_err() {
        // A stopped legacy unit has no effective process environment. Its rollback
        // must retain the original systemd escaping and reduce the old file's mode.
        files.get_mut(&path).unwrap().as_mut().unwrap().1 = 0o600;
        return Ok(());
    }
    let old = legacy_environment(unit, &name)?;
    let env = systemd::service_environment_path(&site.name);
    let first = unit
        .lines()
        .find(|l| l.starts_with("Environment=\""))
        .unwrap();
    let mut protected = String::new();
    for line in unit.lines() {
        if line == first {
            protected.push_str(&format!("EnvironmentFile={env}\n"));
        }
        if !line.starts_with("Environment=\"") {
            protected.push_str(line);
            protected.push('\n');
        }
    }
    let mode = *mode & 0o600;
    files.insert(path, Some((protected.into_bytes(), mode)));
    files.insert(env, Some((old.into_bytes(), 0o600)));
    Ok(())
}

fn cleanup(id: &str) -> Result<(), String> {
    if unit_path(id).try_exists().map_err(|e| e.to_string())? {
        run_cmd_checked("systemctl", &["stop", &unit_name(id)])?;
    }
    for p in [unit_path(id), PathBuf::from(env_path(id))] {
        match fs::remove_file(p) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.to_string()),
        }
    }
    run_cmd_checked("systemctl", &["daemon-reload"])
}

pub(super) fn finish(id: &str) -> Result<(), String> {
    if !Path::new(&env_path(id))
        .try_exists()
        .map_err(|e| e.to_string())?
    {
        return Ok(());
    }
    let workers = drain::workers()?;
    // Force all processes still using the shadow upstream into graceful shutdown.
    // A fresh worker reads the canonical config already restored or published by the caller.
    reload()?;
    if drain::wait(&workers, Duration::from_secs(2))? {
        return cleanup(id);
    }
    let id = id.to_owned();
    thread::Builder::new()
        .name("native-service-drain".into())
        .spawn(move || loop {
            match drain::wait(&workers, Duration::from_secs(10)) {
                Ok(false) => continue,
                Ok(true) => {
                    if let Err(e) = cleanup(&id) {
                        eprintln!("Native service drain: {e}");
                    }
                }
                Err(e) => eprintln!("Native service drain: {e}"),
            }
            break;
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// A helper may exit after the commit decision and before an asynchronous drain.
/// A vhost that still references the shadow belongs to a pending/recoverable site.
pub(super) fn recover_orphans() -> Result<(), String> {
    let entries = fs::read_dir("/run/systemd/system").map_err(|e| e.to_string())?;
    let mut configs = Vec::new();
    for entry in entries {
        let name = entry.map_err(|e| e.to_string())?.file_name();
        let Some(id) = name.to_str().and_then(|s| {
            s.strip_prefix("rustpanel-previous-")?
                .strip_suffix(".service")
        }) else {
            continue;
        };
        if Uuid::parse_str(id).is_err() {
            continue;
        }
        if configs.is_empty() {
            site_binding::secure_parent(Path::new("/etc/nginx/conf.d"))?;
            for item in fs::read_dir("/etc/nginx/conf.d").map_err(|e| e.to_string())? {
                let path = item.map_err(|e| e.to_string())?.path();
                if path.extension().is_some_and(|x| x == "conf") {
                    configs.push(fs::read_to_string(path).map_err(|e| e.to_string())?);
                }
            }
        }
        if !configs
            .iter()
            .any(|c| c.contains(&format!("# rustpanel-previous-{id}")))
        {
            finish(id)?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn shadow_changes_generated_port_without_rewriting_environment_values() {
    let old = "[Service]\nEnvironment=URL=127.0.0.1:8701\nEnvironmentFile=/private\nExecStart=/venv/uvicorn web:app --port 8701 --workers 2\nRestart=always\n[Install]\nWantedBy=multi-user.target";
    let new = temporary_unit(old, 8701, 45100, "/run/shadow.env");
    assert!(new.contains("--port 45100 --workers") && new.contains("URL=127.0.0.1:8701"));
    assert!(
        new.contains("EnvironmentFile=/run/shadow.env")
            && !new.contains("EnvironmentFile=/private")
    );
}
