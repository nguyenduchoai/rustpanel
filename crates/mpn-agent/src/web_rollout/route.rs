use super::{docker, Slot};
use std::{
    fs,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
};
use uuid::Uuid;

pub(super) struct Route {
    pub slot: Slot,
    pub generation: Uuid,
    pub id: String,
}

pub(super) fn vhost(site: &str) -> PathBuf {
    PathBuf::from(format!("/etc/nginx/conf.d/{site}.conf"))
}

fn parse_route(config: &str) -> Result<Option<Route>, String> {
    let Some(mark) = config
        .lines()
        .next()
        .and_then(|s| s.strip_prefix("# rustpanel-compose-web "))
    else {
        return Ok(None);
    };
    let fields: Vec<_> = mark.split_whitespace().collect();
    let [slot, generation, id] = fields.as_slice() else {
        return Err("Invalid web route metadata".into());
    };
    let slot = match *slot {
        "blue" => Slot::Blue,
        "green" => Slot::Green,
        _ => return Err("Invalid web slot".into()),
    };
    let generation = generation.parse().map_err(|_| "Invalid web generation")?;
    if !docker::valid_id(id) {
        return Err("Invalid routed container ID".into());
    }
    Ok(Some(Route {
        slot,
        generation,
        id: (*id).into(),
    }))
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct SavedConfig {
    pub text: String,
    pub mode: u32,
}

pub(super) fn saved_config(site: &str) -> Result<Option<SavedConfig>, String> {
    if !mpn_protocol::site::is_valid_site_name(site) {
        return Err("Invalid site name".into());
    }
    let path = vhost(site);
    let mut file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let m = file.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(format!("Untrusted Nginx vhost for {site}"));
    }
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(|e| e.to_string())?;
    Ok(Some(SavedConfig {
        text,
        mode: m.mode() & 0o777,
    }))
}

pub(super) fn read_route(site: &str) -> Result<Option<Route>, String> {
    saved_config(site)?.map_or(Ok(None), |saved| parse_route(&saved.text))
}

pub(super) fn restore(site: &str, saved: Option<&SavedConfig>) -> Result<(), String> {
    let path = vhost(site);
    match saved {
        Some(config) => crate::atomic_file::replace(&path, config.text.as_bytes(), config.mode),
        None => match fs::remove_file(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Ok(()) => fs::File::open(path.parent().unwrap()).and_then(|f| f.sync_all()),
            Err(e) => Err(e),
        },
    }
    .map_err(|e| e.to_string())
}
pub(crate) fn active_generation(site: &str) -> Result<Option<String>, String> {
    Ok(read_route(site)?.map(|r| r.generation.to_string()))
}

pub(crate) fn active_container(site: &str) -> Result<Option<String>, String> {
    let Some(route) = read_route(site)? else {
        return Ok(None);
    };
    let current = docker::find(site, Some(route.slot))?.ok_or("Routed web container is missing")?;
    if current.id != route.id || current.generation != Some(route.generation) {
        return Err("Routed web container identity changed outside the panel".into());
    }
    Ok(Some(current.id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_vhosts_and_malformed_slot_metadata_are_distinguished() {
        assert!(parse_route("server {\n}").unwrap().is_none());
        assert!(parse_route("# rustpanel-compose-web blue bad ff").is_err());
        let id = "a".repeat(64);
        let gen = Uuid::new_v4();
        let route = parse_route(&format!(
            "# rustpanel-compose-web green {gen} {id}\nserver {{}}"
        ))
        .unwrap()
        .unwrap();
        assert!(route.slot == Slot::Green && route.slot.next() == Slot::Blue);
        assert_eq!((route.generation, route.id), (gen, id));
    }
}
