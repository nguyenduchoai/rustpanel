use super::{compose_dir, docker, read_route, reload};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::PathBuf,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

/// PID plus Linux start ticks distinguishes a retiring worker from a process that reused its PID.
#[derive(Deserialize, Serialize)]
pub(crate) struct Worker {
    pid: u32,
    start: u64,
}

fn start_ticks(pid: u32) -> io::Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    stat.rsplit_once(')')
        .and_then(|(_, fields)| fields.split_whitespace().nth(19))
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| io::Error::other("Malformed process stat"))
}

fn children(master: u32) -> io::Result<Vec<u32>> {
    fs::read_to_string(format!("/proc/{master}/task/{master}/children"))?
        .split_whitespace()
        .map(|p| p.parse().map_err(io::Error::other))
        .collect()
}

pub(crate) fn workers() -> Result<Vec<Worker>, String> {
    let raw = fs::read_to_string("/run/nginx.pid")
        .map_err(|e| format!("Cannot locate Nginx master: {e}"))?;
    let master = raw.trim().parse::<u32>().map_err(|e| e.to_string())?;
    let mut workers = Vec::new();
    for pid in children(master).map_err(|e| e.to_string())? {
        let process = fs::read(format!("/proc/{pid}/cmdline"));
        match process {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.to_string()),
            Ok(name) if name.starts_with(b"nginx: worker process") => match start_ticks(pid) {
                Ok(start) => workers.push(Worker { pid, start }),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.to_string()),
            },
            Ok(_) => (),
        }
    }
    if workers.is_empty() {
        return Err("No Nginx workers available for a graceful handoff".into());
    }
    Ok(workers)
}

pub(crate) fn all_gone(workers: &[Worker]) -> io::Result<bool> {
    for worker in workers {
        match start_ticks(worker.pid) {
            Ok(start) if start == worker.start => return Ok(false),
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => (),
        }
    }
    Ok(true)
}

pub(crate) fn wait(workers: &[Worker], duration: Duration) -> Result<bool, String> {
    let start = Instant::now();
    loop {
        if all_gone(workers).map_err(|e| e.to_string())? {
            return Ok(true);
        }
        if start.elapsed() >= duration {
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn receipt(site: &str, id: &str) -> PathBuf {
    compose_dir(site).join(format!("drain-{id}.json"))
}

// The helper serializes user operations, but a deferred drain may race the next retry.
// Keep the stopped container in its slot until its final filesystem writes have been delivered.
static RETIREMENT: Mutex<()> = Mutex::new(());

fn missing_container(e: &str) -> bool {
    e.contains("No such container:") || e.contains("No such object:")
}

fn retire(site: &str, id: &str, generation: Option<Uuid>) -> Result<(), String> {
    let _guard = RETIREMENT.lock().unwrap_or_else(|e| e.into_inner());
    let path = receipt(site, id);
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    if read_route(site)?.is_some_and(|r| r.id == id) {
        return Err("This generation is still selected by Nginx".into());
    }
    match docker::command(&["stop", "--time", "5", id]) {
        Err(e) if missing_container(&e) => (),
        other => {
            other?;
        }
    }
    // On conflicting late writes release_source preserves the checkout for the operator. The
    // container itself has stopped and the slot can be reused once that decision is complete.
    let files = match generation {
        Some(g) => crate::release_source::retire(site, &g.to_string()),
        None => crate::release_source::retire_legacy(site),
    };
    match docker::remove(id, false) {
        Err(e) if missing_container(&e) => (),
        other => other?,
    }
    fs::remove_file(path).map_err(|e| e.to_string())?;
    files
}

/// Never terminate a websocket, upload or long response to meet a deploy timeout. Retain the old
/// generation until its workers exit. A subsequent helper process can resume from the receipt.
pub(super) fn finish(
    site: &str,
    old: docker::Container,
    workers: Vec<Worker>,
) -> Result<(), String> {
    let path = receipt(site, &old.id);
    crate::atomic_file::replace(
        &path,
        &serde_json::to_vec(&workers).map_err(|e| e.to_string())?,
        0o600,
    )
    .map_err(|e| e.to_string())?;
    if wait(&workers, Duration::from_secs(2))? {
        return retire(site, &old.id, old.generation);
    }
    let site = site.to_owned();
    thread::Builder::new()
        .name("web-drain".into())
        .spawn(move || loop {
            match wait(&workers, Duration::from_secs(10)) {
                Ok(true) => {
                    if let Err(e) = retire(&site, &old.id, old.generation) {
                        eprintln!("Web drain for {site}: {e}");
                    }
                    break;
                }
                Ok(false) => (),
                Err(e) => {
                    eprintln!("Web drain for {site}: {e}");
                    break;
                }
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// A killed helper may have written the new vhost immediately before/after the reload. With no
/// completed drain receipt, reload the durable route, then wait for *all previously live workers*.
pub(super) fn reclaim(site: &str, stale: docker::Container) -> Result<(), String> {
    let path = receipt(site, &stale.id);
    let workers: Vec<Worker> = match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let workers = workers()?;
            reload()?;
            crate::atomic_file::replace(
                &path,
                &serde_json::to_vec(&workers).map_err(|e| e.to_string())?,
                0o600,
            )
            .map_err(|e| e.to_string())?;
            workers
        }
        Err(e) => return Err(e.to_string()),
    };
    if !wait(&workers, Duration::from_secs(2))? {
        return Err("Previous Nginx workers are still serving requests. Retry when the retiring connections finish.".into());
    }
    retire(site, &stale.id, stale.generation)
}
