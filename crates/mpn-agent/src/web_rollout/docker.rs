use super::{compose_dir, Slot};
use crate::runtime::compose::{render_compose, WebService};
use mpn_protocol::SiteConfig;
use std::process::Command;
use uuid::Uuid;

pub(super) struct Container {
    pub id: String,
    pub generation: Option<Uuid>,
}

pub(super) fn valid_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn command(args: &[&str]) -> Result<String, String> {
    let out = Command::new(crate::docker_sock::resolve_docker_cli())
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned());
    }
    Err(format!(
        "Docker {} failed: {}",
        args[0],
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

/// Only adopt containers created by this site's managed Compose service. Use the immutable ID for
/// all subsequent operations, so a renamed or replaced container cannot be stopped by accident.
pub(super) fn find(site: &str, slot: Option<Slot>) -> Result<Option<Container>, String> {
    let project = format!("mpn-{site}");
    let name = slot.map_or_else(|| project.clone(), |s| format!("{project}.{}", s.name()));
    let service = slot.map_or("app", Slot::service);
    const FIELDS: &str = r#"{{.Id}}|{{index .Config.Labels "mpn.managed"}}|{{index .Config.Labels "mpn.site"}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{index .Config.Labels "mpn.generation"}}"#;
    let out = match command(&["container", "inspect", "--format", FIELDS, &name]) {
        Err(e) if e.contains("No such container:") || e.contains("No such object:") => {
            return Ok(None)
        }
        other => other?,
    };
    let fields: Vec<_> = out.split('|').collect();
    if fields.len() != 6
        || !valid_id(fields[0])
        || fields[1..5] != ["true", site, &project, service]
    {
        return Err(format!(
            "Container {name} does not belong to the expected managed web service"
        ));
    }
    let generation = if slot.is_some() {
        Some(
            fields[5]
                .parse::<Uuid>()
                .map_err(|_| format!("Missing deployment identity on {name}"))?,
        )
    } else {
        None
    };
    Ok(Some(Container {
        id: fields[0].into(),
        generation,
    }))
}

pub(super) fn start(
    site: &SiteConfig,
    slot: Slot,
    generation: Uuid,
    root: &str,
    mounts: &[String],
) -> Result<(Container, u16), String> {
    let project = format!("mpn-{}", site.name);
    let name = format!("{project}.{}", slot.name());
    let manifest = compose_dir(&site.name).join(slot.manifest());
    let manifest_arg = manifest.to_str().ok_or("Invalid manifest path")?;
    let generation = generation.to_string();
    for attempt in 0..3 {
        // Fix the published port in Docker's HostConfig so stop/start and daemon restarts retain
        // the route. Binding port zero directly in Compose can allocate a new port on restart.
        let (reservation, port) = super::ports::reserve()?;
        let web = WebService {
            service: slot.service(),
            container: &name,
            generation: &generation,
            published_port: port,
            root,
            mounts,
        };
        let yaml = render_compose(site, Some(&web))
            .map_err(|e| e.to_string())?
            .ok_or("Missing web Compose service")?;
        crate::atomic_file::replace(
            &manifest,
            format!("# rustpanel-loopback {port}\n{yaml}").as_bytes(),
            0o600,
        )
        .map_err(|e| e.to_string())?;
        drop(reservation);
        // Keep the existing project, dependency network and named volumes. Never reconcile
        // other services in that project, even if this host sets COMPOSE_REMOVE_ORPHANS.
        let out = Command::new(crate::docker_sock::resolve_docker_cli())
            .env("COMPOSE_REMOVE_ORPHANS", "false")
            .env("COMPOSE_IGNORE_ORPHANS", "true")
            .args([
                "compose",
                "-p",
                &project,
                "-f",
                manifest_arg,
                "up",
                "-d",
                "--no-deps",
                slot.service(),
            ])
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            let container = find(&site.name, Some(slot))?
                .ok_or("Compose did not create the replacement web container")?;
            if container
                .generation
                .as_ref()
                .map(Uuid::to_string)
                .as_deref()
                != Some(generation.as_str())
            {
                return Err("Compose returned a different web generation".into());
            }
            return Ok((container, port));
        }
        let detail = String::from_utf8_lossy(&out.stderr);
        if attempt < 2
            && (detail.contains("port is already allocated")
                || detail.contains("address already in use"))
        {
            continue;
        }
        return Err(format!(
            "Compose could not start the replacement: {}",
            detail.trim()
        ));
    }
    unreachable!()
}

pub(super) fn remove(id: &str, graceful: bool) -> Result<(), String> {
    if graceful {
        command(&["stop", "--time", "5", id])?;
    }
    command(&["rm", "-f", id]).map(|_| ())
}
