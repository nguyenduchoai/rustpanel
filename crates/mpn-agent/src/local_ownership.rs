use mpn_protocol::{local_site, SiteConfig};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use uuid::Uuid;

const CLAIMS: &str = "/etc/mpn/local-sites";

#[derive(Serialize, Deserialize)]
struct Claim {
    owner: Uuid,
    name: String,
    user: String,
    hosts: Vec<String>,
    port: Option<u16>,
}

fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern
        .trim_matches(['\'', '"'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    pattern == host
        || pattern.starts_with('~')
        || pattern.contains('$')
        || pattern
            .strip_suffix(".*")
            .is_some_and(|d| host.starts_with(&format!("{d}.")))
        || pattern
            .strip_prefix("*.")
            .is_some_and(|d| host.ends_with(&format!(".{d}")))
        || pattern
            .strip_prefix('.')
            .is_some_and(|d| host == d || host.ends_with(&format!(".{d}")))
}

fn vhost_conflicts(config: &str, hosts: &[String], port: Option<u16>) -> bool {
    let stripped: String = config
        .lines()
        .map(|line| line.split('#').next().unwrap_or("").to_owned() + "\n")
        .collect();
    stripped.split(['{', '}', ';']).any(|statement| {
        let mut words = statement.split_whitespace();
        match words.next() {
            Some("server_name") => {
                words.any(|name| hosts.iter().any(|host| host_matches(name, host)))
            }
            Some("proxy_pass" | "fastcgi_pass" | "server") if port.is_some() => {
                words.next().is_some_and(|v| {
                    let addr = v.trim_matches(['\'', '"']);
                    let addr = addr
                        .split_once("://")
                        .map_or(addr, |(_, a)| a)
                        .split('/')
                        .next()
                        .unwrap_or("");
                    addr.rsplit_once(':').is_some_and(|(host, text)| {
                        matches!(host, "127.0.0.1" | "localhost" | "[::1]")
                            && text.parse::<u16>().ok() == port
                    })
                })
            }
            _ => false,
        }
    })
}

fn check_unmanaged_nginx_conflicts(hosts: &[String], port: Option<u16>) -> Result<(), String> {
    if hosts.is_empty() && port.is_none() {
        return Ok(());
    }
    let result = Command::new("nginx")
        .arg("-T")
        .output()
        .map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err("Check the existing Nginx configuration before modifying virtual hosts".into());
    }
    if vhost_conflicts(&String::from_utf8_lossy(&result.stdout), hosts, port) {
        return Err(
            "Hostname or application port already belongs to an active Nginx virtual host".into(),
        );
    }
    for entry in fs::read_dir("/etc/nginx/conf.d").map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().is_some_and(|e| e == "stopped")
            && vhost_conflicts(
                &fs::read_to_string(path).map_err(|e| e.to_string())?,
                hosts,
                port,
            )
        {
            return Err("Hostname or port belongs to a stopped website".into());
        }
    }
    Ok(())
}

fn ensure_new_site(site: &SiteConfig) -> Result<(), String> {
    let vhost = format!("/etc/nginx/conf.d/{}.conf", site.name);
    let mut paths = vec![
        format!("/etc/mpn/site-identities/{}.json", site.name),
        format!("/etc/systemd/system/{}", crate::systemd_unit_name(site)),
        format!("/etc/mpn/php-fpm/{}.conf", site.name),
        format!("/etc/mpn/compose/{}", site.name),
        vhost.clone(),
        format!("{vhost}.stopped"),
        format!("/home/{}", site.system_user),
        site.root_dir.clone(),
    ];
    if let mpn_protocol::RuntimeConfig::Php { version, .. } = &site.runtime {
        paths.push(format!("/etc/php/{version}/fpm/pool.d/{}.conf", site.name));
    }
    for path in paths {
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                return Err("Site name, account or directory is already in use on this VPS".into())
            }
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e.to_string()),
        }
    }
    if crate::root_helper::lookup_uid(&site.system_user).is_some() {
        return Err("Linux account already exists".into());
    }
    check_unmanaged_nginx_conflicts(&site.hostnames, local_site::service_port(site))?;
    if let Some(port) = site.runtime.internal_port() {
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        if TcpStream::connect_timeout(&addr.into(), Duration::from_millis(300)).is_ok() {
            return Err("Application port is already in use".into());
        }
    }
    Ok(())
}

fn added_hostnames(previous: &[String], next: &[String]) -> Vec<String> {
    next.iter()
        .filter(|h| !previous.iter().any(|old| old.eq_ignore_ascii_case(h)))
        .cloned()
        .collect()
}

pub(crate) fn release_claim(name: &str, owner: Uuid) -> Result<(), String> {
    check_backup_owner(name, owner)?;
    let claim_path = Path::new(CLAIMS).join(format!("{name}.json"));
    match fs::remove_file(claim_path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// Reading history also requires a claim, even if the site's application or DB is offline.
pub(crate) fn check_backup_owner(name: &str, owner: Uuid) -> Result<(), String> {
    let refused = || "Không xác minh được chủ sở hữu website trên VPS.".to_owned();
    if owner.is_nil() || !mpn_protocol::site::is_valid_site_name(name) {
        return Err(refused());
    }
    let dir = Path::new(CLAIMS);
    crate::site_binding::secure_parent(dir).map_err(|_| refused())?;
    let claim_path = dir.join(format!("{name}.json"));
    let meta = fs::symlink_metadata(&claim_path).map_err(|_| refused())?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 || meta.len() > 65536 {
        return Err(refused());
    }
    let claim: Claim = serde_json::from_slice(&fs::read(claim_path).map_err(|_| refused())?)
        .map_err(|_| refused())?;
    if claim.name == name && claim.owner == owner {
        Ok(())
    } else {
        Err(refused())
    }
}

/// Runs under the helper's mutation lock, before adopting any Unix account, directory or vhost.
pub(crate) fn authorize(
    site: &SiteConfig,
    local: Option<(Uuid, bool)>,
    deploy: bool,
) -> Result<(), String> {
    let dir = Path::new(CLAIMS);
    if matches!(site.name.as_str(), "rustpanel-local" | "00-rustpanel-local")
        && (local.is_some() || Path::new("/etc/nginx/conf.d/00-rustpanel-local.conf").exists())
    {
        return Err("Site name is reserved for the local management panel".into());
    }
    if let Some((owner, create)) = local {
        local_site::validate(site)?;
        if owner.is_nil() || (create && !deploy) {
            return Err("Invalid local site registration".into());
        }
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e.to_string()),
            _ => (),
        }
    }
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound && local.is_none() => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
        return Err("Invalid local site registry permissions".into());
    }
    let port = local_site::service_port(site);
    let mut registered = false;
    let mut updated_claim: Option<Claim> = None;
    let mut added_hosts: Vec<String> = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let claim: Claim = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        if claim.name == site.name {
            if local.map(|x| x.0) != Some(claim.owner)
                || claim.user != site.system_user
                || claim.port != port
            {
                return Err("Website is managed by a different owner or configuration".into());
            }
            if claim.hosts != site.hostnames {
                if !deploy || local.is_none_or(|(_, create)| create) {
                    return Err("Website is managed by a different owner or configuration".into());
                }
                added_hosts = added_hostnames(&claim.hosts, &site.hostnames);
                updated_claim = Some(Claim {
                    owner: claim.owner,
                    name: claim.name,
                    user: claim.user,
                    hosts: site.hostnames.clone(),
                    port: claim.port,
                });
            }
            registered = true;
        } else if claim.user == site.system_user
            || (port.is_some() && claim.port == port)
            || claim
                .hosts
                .iter()
                .any(|a| site.hostnames.iter().any(|b| host_matches(a, b)))
        {
            return Err("Hostname, port or account belongs to another local website".into());
        }
    }
    if let Some(next_claim) = updated_claim {
        if !added_hosts.is_empty() {
            check_unmanaged_nginx_conflicts(&added_hosts, None)?;
        }
        let payload = serde_json::to_vec(&next_claim).map_err(|e| e.to_string())?;
        crate::atomic_file::replace(&dir.join(format!("{}.json", site.name)), &payload, 0o600)
            .map_err(|e| e.to_string())?;
    }
    if registered || local.is_none() {
        return Ok(());
    }
    let Some((owner, true)) = local else {
        return Err("Missing local ownership record".into());
    };
    ensure_new_site(site)?;
    let claim = Claim {
        owner,
        name: site.name.clone(),
        user: site.system_user.clone(),
        hosts: site.hostnames.clone(),
        port,
    };
    let payload = serde_json::to_vec(&claim).map_err(|e| e.to_string())?;
    crate::atomic_file::replace(&dir.join(format!("{}.json", site.name)), &payload, 0o600)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_loopback_upstreams_hold_their_port_even_when_stopped() {
        let config = "location / { proxy_pass http://127.0.0.1:19171/; }";
        assert!(vhost_conflicts(config, &[], Some(19171)));
        assert!(!vhost_conflicts(config, &[], Some(1917)));
        assert!(!vhost_conflicts(config, &[], None));
    }

    #[test]
    fn existing_nginx_names_include_multiple_names_wildcards_and_line_breaks() {
        let config = "# server_name ignore.test;\nserver { server_name example.test\n'*.apps.test'; location / { } }";
        assert!(vhost_conflicts(config, &["Example.test".into()], None));
        assert!(vhost_conflicts(config, &["demo.apps.test".into()], None));
        assert!(!vhost_conflicts(
            config,
            &["ignore.test".into(), "demo.other.test".into()],
            None
        ));
    }

    #[test]
    fn added_hostnames_detects_new_domains_case_insensitively() {
        let prev = vec!["app.example.com".to_string()];
        let next = vec!["APP.example.com".to_string(), "www.example.com".to_string()];
        assert_eq!(added_hostnames(&prev, &next), vec!["www.example.com"]);
        let config = "server { server_name www.example.com; location / { } }";
        assert!(vhost_conflicts(config, &added_hostnames(&prev, &next), None));
    }
}
