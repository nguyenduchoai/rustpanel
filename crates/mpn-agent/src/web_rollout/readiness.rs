use mpn_protocol::{SiteConfig, SslMode};
use std::{
    process::Command,
    thread,
    time::{Duration, Instant},
};

pub(crate) fn path(site: &SiteConfig, root: &std::path::Path) -> Result<String, String> {
    let (root, name) = crate::release_source::release_file_location(std::path::Path::new(&site.root_dir), root, ".rustpanel-health")?;
    let value = crate::site_files::call_at(&site.system_user, &root, "read", &name, "0600", &[], None)?;
    match value {
        None => Ok("/".into()),
        Some(value) => parse_path(&value),
    }
}

fn parse_path(value: &[u8]) -> Result<String, String> {
    let path = std::str::from_utf8(value).unwrap_or("").trim_end_matches(['\r', '\n']);
    if path.len() <= 256 && path.starts_with('/') && !path.contains("//")
        && path.split('/').all(|p| p != "." && p != "..")
        && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/.-_~".contains(&b)) {
        return Ok(path.into());
    }
    Err("Invalid .rustpanel-health: expected one absolute HTTP path".into())
}

pub(crate) fn success(path: &str, code: &str) -> bool {
    let limit = if path == "/" { 399 } else { 299 };
    code.parse::<u16>().is_ok_and(|code| (200..=limit).contains(&code))
}

pub(crate) fn readiness(site: &SiteConfig, port: u16, path: &str) -> Result<(), String> {
    wait_for_hosts(&site.hostnames, site.ssl_mode != SslMode::None, port, path)
}

pub(crate) fn wait_for_hosts(hosts: &[String], tls: bool, port: u16, path: &str) -> Result<(), String> {
    let max_secs = std::env::var("MPN_WEB_READY_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(45)
        .clamp(1, 900);
    probe_hosts(
        hosts,
        tls,
        port,
        path,
        Duration::from_secs(max_secs),
    )
}

fn probe_hosts(hosts: &[String], tls: bool, port: u16, path: &str, limit: Duration) -> Result<(), String> {
    let deadline = Instant::now() + limit;
    let address = format!("http://127.0.0.1:{port}{path}");
    let forwarded = if !tls {
        "X-Forwarded-Proto: http"
    } else {
        "X-Forwarded-Proto: https"
    };
    loop {
        let mut last_failure = None;
        for host in hosts {
            let out = Command::new("curl")
                .args([
                    "--noproxy",
                    "*",
                    "--silent",
                    "--show-error",
                    "--max-time",
                    "2",
                    "--output",
                    "/dev/null",
                    "--write-out",
                    "%{http_code}",
                    "-H",
                    &format!("Host: {host}"),
                    "-H",
                    forwarded,
                    &address,
                ])
                .output()
                .map_err(|e| format!("Cannot probe replacement web service: {e}"))?;
            let code = String::from_utf8_lossy(&out.stdout);
            if !out.status.success() || !success(path, &code) {
                last_failure = Some(format!(
                    "{host} returned {code} {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
                break;
            }
        }
        let Some(reason) = last_failure else {
            return Ok(());
        };
        if Instant::now() >= deadline {
            return Err(format!(
                "Replacement web service was not ready after {limit:?}: {reason}"
            ));
        }
        thread::sleep(Duration::from_millis(200));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
    };

    #[test]
    fn checks_every_hostname_and_waits_for_http_success() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let check = thread::spawn(move || {
            for (status, host) in [(503, "one.test"), (200, "one.test"), (204, "two.test")] {
                let (mut socket, _) = listener.accept().unwrap();
                let headers: Vec<String> = BufReader::new(&socket)
                    .lines()
                    .map(Result::unwrap)
                    .take_while(|l| !l.is_empty())
                    .collect();
                assert!(headers[0].starts_with("GET /ready "));
                assert!(headers.contains(&format!("Host: {host}")));
                assert!(headers.contains(&"X-Forwarded-Proto: https".into()));
                write!(
                    socket,
                    "HTTP/1.1 {status} result\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
            }
        });
        probe_hosts(
            &["one.test".into(), "two.test".into()],
            true,
            port,
            "/ready",
            Duration::from_secs(4),
        )
        .unwrap();
        check.join().unwrap();
    }
}

#[cfg(test)]
#[test]
fn readiness_path_is_local_and_explicit_endpoints_cannot_redirect() {
    assert_eq!(parse_path(b"/ready\n").unwrap(), "/ready");
    for bad in [b"//remote".as_slice(), b"/../bad", b"/x#y", b"http://remote", b"/x\ny"] {
        assert!(parse_path(bad).is_err());
    }
    assert!(!success("/ready", "302") && success("/ready", "204") && success("/", "301"));
}
