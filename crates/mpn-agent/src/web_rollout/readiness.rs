use mpn_protocol::{SiteConfig, SslMode};
use std::{
    process::Command,
    thread,
    time::{Duration, Instant},
};

pub(super) fn readiness(site: &SiteConfig, port: u16) -> Result<(), String> {
    let max_secs = std::env::var("MPN_WEB_READY_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(45)
        .clamp(1, 900);
    probe_hosts(
        &site.hostnames,
        site.ssl_mode != SslMode::None,
        port,
        Duration::from_secs(max_secs),
    )
}

fn probe_hosts(hosts: &[String], tls: bool, port: u16, limit: Duration) -> Result<(), String> {
    let deadline = Instant::now() + limit;
    let address = format!("http://127.0.0.1:{port}/");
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
            if !out.status.success() || !matches!(code.parse::<u16>(), Ok(200..=399)) {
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
            Duration::from_secs(4),
        )
        .unwrap();
        check.join().unwrap();
    }
}
