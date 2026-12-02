use crate::executor::run_cmd_checked;
use mpn_protocol::{SiteConfig, SslMode};
use std::{path::Path, process::Command, thread, time::Duration};

pub(crate) fn cert_dir(name: &str, mode: &SslMode) -> String {
    match mode {
        SslMode::LetsEncrypt => format!("/etc/letsencrypt/live/mpn-{name}"),
        _ => format!("/etc/mpn/certs/{name}"),
    }
}

pub(crate) fn certificate(name: &str, hosts: &[String], mode: &SslMode) -> Result<String, String> {
    if *mode == SslMode::LetsEncrypt {
        // The authenticator provisions a temporary HTTP-01 challenge and restores Nginx
        // before returning. The TLS-only site configuration is installed afterwards.
        let lineage = format!("mpn-{name}");
        let mut args = vec![
            "certonly",
            "--nginx",
            "--non-interactive",
            "--agree-tos",
            "--keep-until-expiring",
            "--renew-with-new-domains",
            "--cert-name",
            &lineage,
        ];
        let email = std::env::var("MPN_ACME_EMAIL")
            .ok()
            .filter(|e| !e.is_empty());
        if let Some(email) = email.as_deref() {
            args.extend(["--email", email]);
        } else {
            args.push("--register-unsafely-without-email");
        }
        for host in hosts {
            args.extend(["-d", host]);
        }
        run_cmd_checked("certbot", &args)?;
    }
    let dir = cert_dir(name, mode);
    for filename in ["fullchain.pem", "privkey.pem"] {
        if !Path::new(&dir).join(filename).is_file() {
            return Err(format!("Missing {dir}/{filename}"));
        }
    }
    Ok(format!("TLS certificate is available for {name}"))
}

pub(crate) fn site_marker(site: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(site.as_bytes()))
}

pub(crate) fn probe(hosts: &[String], tls: bool, site: Option<&str>) -> Result<String, String> {
    probe_generation(hosts, tls, site, None)
}

pub(crate) fn probe_generation(
    hosts: &[String],
    tls: bool,
    site: Option<&str>,
    generation: Option<&str>,
) -> Result<String, String> {
    probe_path(hosts, tls, site, generation, "/")
}

pub(crate) fn probe_path(
    hosts: &[String], tls: bool, site: Option<&str>, generation: Option<&str>, path: &str,
) -> Result<String, String> {
    probe_on_port(hosts, tls, site, generation, path, if tls {443} else {80})
}

pub(crate) fn probe_on_port(
    hosts: &[String], tls: bool, site: Option<&str>, generation: Option<&str>, path: &str, port: u16,
) -> Result<String,String> {
    let scheme = if tls {"https"} else {"http"};
    for host in hosts {
        let mut last = String::new();
        for i in 0..5 {
            let out = Command::new("curl")
                .args([
                    "--silent",
                    "--show-error",
                    "--max-time",
                    "5",
                    "--noproxy",
                    "*",
                    "--resolve",
                    &format!("{host}:{port}:127.0.0.1"),
                    "--output",
                    "/dev/null",
                    "--dump-header",
                    "-",
                    "--write-out",
                    "\n%{http_code}",
                    &format!("{scheme}://{host}:{port}{path}"),
                ])
                .output()
                .map_err(|e| e.to_string())?;
            let headers = String::from_utf8_lossy(&out.stdout);
            let code = headers.lines().last().unwrap_or("");
            let marker = site.map(site_marker);
            let has_header = |name: &str, expected: &str| {
                headers
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .any(|(key, value)| key.eq_ignore_ascii_case(name) && value.trim() == expected)
            };
            let routed = marker
                .as_deref()
                .is_none_or(|v| has_header("X-MPN-Route", v))
                && generation.is_none_or(|v| has_header("X-MPN-Generation", v));
            if routed && out.status.success() && crate::web_rollout::readiness::success(path, code) {
                last.clear();
                break;
            }
            last = format!(
                "{scheme}://{host}{path} returned {code}, expected route matched={routed}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            if i < 4 {
                thread::sleep(Duration::from_secs(1))
            }
        }
        if !last.is_empty() {
            return Err(last);
        }
    }
    Ok("Virtual host HTTP health check passed".into())
}

pub(crate) fn revision(site: &SiteConfig) -> Option<String> {
    if site.codebase.git_repo_url.is_none() {
        return None;
    }
    let result = crate::executor::owner_command(&site.system_user, &site.root_dir, "git", &[])
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .ok()?;
    let rev = String::from_utf8(result.stdout).ok()?.trim().to_string();
    (result.status.success()
        && matches!(rev.len(), 40 | 64)
        && rev.bytes().all(|b| b.is_ascii_hexdigit()))
    .then_some(rev)
}
