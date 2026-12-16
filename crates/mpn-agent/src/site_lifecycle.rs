use crate::executor::run_cmd_checked;
use mpn_protocol::{SiteConfig, SslMode};
use std::{path::Path, process::Command, thread, time::Duration};

pub(crate) fn cert_dir(name: &str, mode: &SslMode) -> String {
    match mode {
        SslMode::LetsEncrypt => format!("/etc/letsencrypt/live/mpn-{name}"),
        _ => format!("/etc/mpn/certs/{name}"),
    }
}

/// Cài chứng chỉ SSL tuỳ chỉnh (Cloudflare Origin Certificate / Wildcard / Commercial SSL)
/// vào `/etc/mpn/certs/<site_name>/{fullchain.pem, privkey.pem}` sau khi kiểm tra hợp lệ bằng OpenSSL.
pub fn install_custom_ssl(site_name: &str, cert_pem: &str, key_pem: &str) -> Result<serde_json::Value, String> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;

    let cert = cert_pem.trim();
    let key = key_pem.trim();
    if !cert.contains("-----BEGIN CERTIFICATE-----") || !cert.contains("-----END CERTIFICATE-----") {
        return Err("Chứng chỉ PEM không hợp lệ (thiếu BEGIN/END CERTIFICATE).".into());
    }
    if !key.contains("-----BEGIN ") || !key.contains("PRIVATE KEY-----") {
        return Err("Khoá bí mật Private Key PEM không hợp lệ.".into());
    }
    if cert.len() > 128 * 1024 || key.len() > 64 * 1024 {
        return Err("Kích thước tệp chứng chỉ hoặc khoá bí mật quá lớn.".into());
    }

    // Xác thực bằng openssl trước khi ghi xuống đĩa
    let run_openssl = |args: &[&str], stdin_data: &str| -> Result<String, String> {
        let mut child = Command::new("openssl")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Không chạy được openssl: {e}"))?;
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(stdin_data.as_bytes());
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };

    let cert_pub = run_openssl(&["x509", "-pubkey", "-noout"], cert)
        .map_err(|e| format!("Chứng chỉ PEM không hợp lệ: {e}"))?;
    let key_pub = run_openssl(&["pkey", "-pubout"], key)
        .map_err(|e| format!("Private Key PEM không hợp lệ: {e}"))?;
    if cert_pub != key_pub {
        return Err("Certificate PEM và Private Key không khớp cặp với nhau.".into());
    }

    let dir = cert_dir(site_name, &SslMode::Custom);
    std::fs::create_dir_all(&dir).map_err(|e| format!("Không tạo được thư mục {dir}: {e}"))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("Không đặt quyền thư mục chứng chỉ: {e}"))?;
    let fullchain_path = Path::new(&dir).join("fullchain.pem");
    let privkey_path = Path::new(&dir).join("privkey.pem");
    crate::atomic_file::replace(&fullchain_path, format!("{cert}\n").as_bytes(), 0o644)
        .map_err(|e| format!("Không ghi được fullchain.pem: {e}"))?;
    crate::atomic_file::replace(&privkey_path, format!("{key}\n").as_bytes(), 0o600)
        .map_err(|e| format!("Không ghi được privkey.pem: {e}"))?;

    let info = inspect_site_ssl(site_name, &SslMode::Custom);
    Ok(serde_json::json!({
        "message": format!("Đã cài chứng chỉ SSL tuỳ chỉnh cho '{site_name}'."),
        "ssl": info,
    }))
}

/// Kiểm tra ngày hết hạn & thông tin chứng chỉ SSL hiện có của site.
pub fn inspect_site_ssl(site_name: &str, mode: &SslMode) -> serde_json::Value {
    let dir = cert_dir(site_name, mode);
    let cert_path = Path::new(&dir).join("fullchain.pem");
    if !cert_path.is_file() {
        return serde_json::json!({
            "has_cert": false,
            "mode": mode,
        });
    }
    let out = Command::new("openssl")
        .args([
            "x509",
            "-in",
            &cert_path.to_string_lossy(),
            "-noout",
            "-enddate",
            "-subject",
            "-issuer",
        ])
        .output();
    let Ok(out) = out else {
        return serde_json::json!({ "has_cert": true, "mode": mode });
    };
    if !out.status.success() {
        return serde_json::json!({ "has_cert": true, "mode": mode });
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut not_after = String::new();
    let mut subject = String::new();
    let mut issuer = String::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("notAfter=") {
            not_after = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("subject=") {
            subject = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("issuer=") {
            issuer = v.trim().to_string();
        }
    }
    let days_remaining = parse_openssl_enddate_days(&not_after);
    serde_json::json!({
        "has_cert": true,
        "mode": mode,
        "not_after": not_after,
        "days_remaining": days_remaining,
        "subject": subject,
        "issuer": issuer,
    })
}

fn parse_openssl_enddate_days(raw: &str) -> Option<i64> {
    // OpenSSL format: "Mar 15 12:34:56 2027 GMT" (single-digit day may have extra space)
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let parsed = chrono::NaiveDateTime::parse_from_str(&normalized, "%b %e %H:%M:%S %Y GMT").ok()?;
    let end = parsed.and_utc();
    Some((end - chrono::Utc::now()).num_days())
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
