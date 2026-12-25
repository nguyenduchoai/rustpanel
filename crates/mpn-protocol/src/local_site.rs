//! Constraints shared by the standalone panel and its privileged site command handler.
use crate::{site, IsolationEngine, RuntimeConfig, SiteConfig};
use std::collections::BTreeSet;

pub fn canonical_user(name: &str) -> String {
    format!("site_{}", name.replace('-', "_"))
}

/// A reverse proxy may attach an existing unprivileged application on this host. Keep the
/// upstream literal: Nginx must never reinterpret user-supplied hosts, paths or directives.
fn proxy_port(upstream: &str) -> Option<u16> {
    let digits = upstream.strip_prefix("http://127.0.0.1:")?;
    let port: u16 = digits.parse().ok()?;
    (digits == port.to_string()).then_some(port)
}

pub fn service_port(site: &SiteConfig) -> Option<u16> {
    match &site.runtime {
        RuntimeConfig::Proxy { upstream_url, .. } => proxy_port(upstream_url),
        runtime => runtime.internal_port(),
    }
}

fn https_repository(url: &str) -> bool {
    let Some((host, path)) = url.strip_prefix("https://").and_then(|s| s.split_once('/')) else {
        return false;
    };
    let host = host.strip_suffix(":443").unwrap_or(host);
    site::is_valid_hostname(host)
        && !host.ends_with(".localhost")
        && !host.ends_with(".local")
        && !host.ends_with(".internal")
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
        })
}

fn ssh_repository(url: &str) -> bool {
    let Some((host, path)) = url.strip_prefix("git@").and_then(|s| s.split_once(':')) else {
        return false;
    };
    let mut segments = path.split('/');
    let mut count = 0usize;
    let valid_path = segments.all(|part| {
        count += 1;
        !matches!(part, "" | "." | "..")
            && !part.starts_with('-')
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
    });
    site::is_valid_hostname(host)
        && !host.ends_with(".localhost")
        && !host.ends_with(".local")
        && !host.ends_with(".internal")
        && count >= 1
        && valid_path
}

fn allowed_repository(url: &str) -> bool {
    https_repository(url) || ssh_repository(url)
}

fn valid_args(args: &[String]) -> bool {
    args.iter().all(|arg| {
        !arg.is_empty()
            && arg.len() <= 256
            && arg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-/=:".contains(&b))
    })
}

pub fn validate(site: &SiteConfig) -> Result<(), String> {
    // The general validator includes rejected values in its errors. These can contain
    // credentials when a client accidentally posts a private Git URL or an environment value.
    site.validate()
        .map_err(|_| "Tên site, tên miền hoặc cấu hình runtime không hợp lệ.")?;
    if site.name.len() > 27
        || matches!(
            site.name.as_str(),
            "panel"
                | "rustpanel"
                | "rustpanel-local"
                | "00-rustpanel-local"
                | "mpn-root"
                | "mpn-agent"
        )
    {
        return Err("Tên site quá dài hoặc đã dành cho dịch vụ quản trị.".into());
    }
    if site.system_user != canonical_user(&site.name)
        || site.root_dir != format!("/home/{}/www", site.system_user)
    {
        return Err(
            "Site phải dùng tài khoản riêng site_<tên> và thư mục /home/<tài khoản>/www.".into(),
        );
    }
    let mut hosts = BTreeSet::new();
    if site.hostnames.iter().any(|host| {
        !hosts.insert(host) || host.ends_with(".localhost") || host == "localhost.localdomain"
    }) {
        return Err("Tên miền bị lặp hoặc đã dành cho máy cục bộ.".into());
    }
    if site.isolation != IsolationEngine::NativeSystemd || site.custom_vhost.is_some() {
        return Err(
            "Panel cục bộ dùng systemd và vhost do RustPanel tạo, với HTTP, Let's Encrypt hoặc chứng chỉ tuỳ chỉnh."
                .into(),
        );
    }
    if site.codebase.post_deploy_script.is_some() || site.codebase.current_commit.is_some() {
        return Err("Không nhận lệnh sau triển khai hoặc mã commit do client cung cấp.".into());
    }
    match &site.runtime {
        RuntimeConfig::Proxy { upstream_url, .. } => {
            if proxy_port(upstream_url).is_none() || site.codebase.git_repo_url.is_some() {
                return Err(
                    "Reverse proxy cần địa chỉ http://127.0.0.1:<cổng> và không cần kho Git."
                        .into(),
                );
            }
        }
        RuntimeConfig::Static { .. } | RuntimeConfig::Php { .. } => {
            if let Some(url) = site.codebase.git_repo_url.as_deref() {
                if !allowed_repository(url) || site.codebase.git_branch.is_empty() {
                    return Err(
                        "Cần URL kho Git HTTPS (không chứa thông tin đăng nhập) hoặc SSH git@host:org/repo.git và tên nhánh.".into(),
                    );
                }
            }
        }
        _ => {
            if !site
                .codebase
                .git_repo_url
                .as_deref()
                .is_some_and(allowed_repository)
                || site.codebase.git_branch.is_empty()
            {
                return Err(
                    "Cần URL kho Git HTTPS (không chứa thông tin đăng nhập) hoặc SSH git@host:org/repo.git và tên nhánh.".into(),
                );
            }
        }
    }
    if service_port(site)
        .is_some_and(|port| port < 1024 || matches!(port, 2375 | 2376 | 2610 | 3306 | 5432 | 6379))
    {
        return Err("Cổng ứng dụng đã dành cho hệ thống hoặc dịch vụ quản trị.".into());
    }
    let safe_runtime = match &site.runtime {
        RuntimeConfig::Php {
            php_ini_overrides, ..
        } => php_ini_overrides.is_empty(),
        RuntimeConfig::Node {
            env_vars,
            build_script,
            ..
        } => {
            env_vars.is_empty()
                && build_script.as_ref().is_none_or(|s| {
                    s.len() <= 64
                        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-:".contains(&b))
                })
        }
        RuntimeConfig::Go {
            env_vars,
            runtime_args,
            ..
        }
        | RuntimeConfig::Rust {
            env_vars,
            runtime_args,
            ..
        } => env_vars.is_empty() && valid_args(runtime_args),
        RuntimeConfig::Python { env_vars, .. } => env_vars.is_empty(),
        _ => true,
    };
    if !safe_runtime {
        return Err(
            "Tham số runtime, script build, biến môi trường hoặc tùy chỉnh PHP không được hỗ trợ."
                .into(),
        );
    }
    Ok(())
}
