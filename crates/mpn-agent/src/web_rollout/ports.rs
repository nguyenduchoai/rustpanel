//! A free TCP port can still belong to a stopped site's Nginx route. Exclude those addresses
//! before binding a replacement, so its startup is never visible through another virtual host.
use super::Slot;
use serde::Deserialize;
use std::{
    collections::HashSet,
    fs,
    io::{self, BufRead, BufReader},
    net::{Ipv4Addr, TcpListener},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::Command,
};

fn file(path: &Path) -> io::Result<fs::File> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("Port reservations must be regular files"));
    }
    Ok(f)
}

fn collect_upstreams(config: &str, ports: &mut HashSet<u16>) {
    // Conservative matching also catches named upstream blocks, maps and quoted set values.
    // Reserving a literal in a comment is harmless: the kernel supplies another free port.
    let lower = config.to_ascii_lowercase();
    for address in [
        "127.0.0.1:",
        "127.1:",
        "localhost:",
        "localhost.:",
        "[::1]:",
        "0.0.0.0:",
    ] {
        for (start, _) in lower.match_indices(address) {
            let rest = &lower[start + address.len()..];
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if let Ok(port) = rest[..digits].parse::<u16>() {
                ports.insert(port);
            }
        }
    }
}

fn stopped_vhosts(dir: &Path, ports: &mut HashSet<u16>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "stopped") {
            for line in BufReader::new(file(&path)?).split(b'\n') {
                collect_upstreams(&String::from_utf8_lossy(&line?), ports);
            }
        }
    }
    Ok(())
}

fn local_claims(dir: &Path, ports: &mut HashSet<u16>) -> io::Result<()> {
    #[derive(Deserialize)]
    struct Claim {
        port: Option<u16>,
    }
    let entries = match fs::read_dir(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "json") {
            let claim: Claim = serde_json::from_reader(file(&path)?).map_err(io::Error::other)?;
            ports.extend(claim.port);
        }
    }
    Ok(())
}

fn slot_manifests(dir: &Path, ports: &mut HashSet<u16>) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        for slot in [Slot::Blue, Slot::Green] {
            let manifest = match file(&entry.path().join(slot.manifest())) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                other => other?,
            };
            let mut header = String::new();
            BufReader::new(manifest).read_line(&mut header)?;
            let port = header
                .trim_end()
                .strip_prefix("# rustpanel-loopback ")
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| io::Error::other("Invalid managed web port reservation"))?;
            ports.insert(port);
        }
    }
    Ok(())
}

pub(crate) fn reserve() -> Result<(TcpListener, u16), String> {
    let output = Command::new("nginx")
        .arg("-T")
        .output()
        .map_err(|e| format!("Cannot inspect active Nginx upstreams: {e}"))?;
    if !output.status.success() {
        return Err("Cannot allocate a web port until nginx -T succeeds".into());
    }
    let mut ports = HashSet::new();
    collect_upstreams(&String::from_utf8_lossy(&output.stdout), &mut ports);
    stopped_vhosts(Path::new("/etc/nginx/conf.d"), &mut ports)
        .and_then(|_| local_claims(Path::new("/etc/mpn/local-sites"), &mut ports))
        .and_then(|_| slot_manifests(Path::new(crate::executor::COMPOSE_ROOT), &mut ports))
        .map_err(|e| format!("Cannot inspect existing web port reservations: {e}"))?;
    for _ in 0..32 {
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
        let port = socket.local_addr().map_err(|e| e.to_string())?.port();
        if !ports.contains(&port) {
            return Ok((socket, port));
        }
    }
    Err("Could not allocate an unused loopback port".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn reserves_loaded_upstreams_stopped_vhosts_claims_and_stopped_containers() {
        let root = std::env::temp_dir().join(format!("rustpanel-reservations-{}", Uuid::new_v4()));
        let claims = root.join("claims");
        let slots = root.join("compose/site");
        fs::create_dir_all(&claims).unwrap();
        fs::create_dir_all(&slots).unwrap();
        fs::write(
            root.join("other.conf.stopped"),
            "proxy_pass http://127.0.0.1:40103;",
        )
        .unwrap();
        fs::write(
            claims.join("offline.json"),
            r#"{"name":"offline","port":40104}"#,
        )
        .unwrap();
        fs::write(
            slots.join("web-blue.yml"),
            "# rustpanel-loopback 40105\nservices:\n",
        )
        .unwrap();
        let mut ports = HashSet::new();
        collect_upstreams(
            "upstream x { server LOCALHOST:40101; } set $backend 'http://[::1]:40102/path';",
            &mut ports,
        );
        stopped_vhosts(&root, &mut ports).unwrap();
        local_claims(&claims, &mut ports).unwrap();
        local_claims(&root.join("no-local-panel"), &mut ports).unwrap();
        slot_manifests(&root.join("compose"), &mut ports).unwrap();
        assert_eq!(ports, HashSet::from([40101, 40102, 40103, 40104, 40105]));
        fs::write(claims.join("bad.json"), "{").unwrap();
        assert!(local_claims(&claims, &mut ports).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
