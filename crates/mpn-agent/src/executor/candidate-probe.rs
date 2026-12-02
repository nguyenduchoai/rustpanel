//! Test a replacement native web service on a dedicated port while the live service
//! still owns its configured port. All candidate units and sensitive files are host-owned.
use super::run_cmd_checked;
use crate::{
    atomic_file, runtime,
    web_rollout::{ports, readiness},
};
use mpn_protocol::{RuntimeConfig, SiteConfig, SslMode};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

struct Probe {
    id: String,
    files: Vec<PathBuf>,
    unit: bool,
    nginx: bool,
}

impl Probe {
    fn write(&mut self, path: PathBuf, content: &str, mode: u32) -> Result<(), String> {
        atomic_file::replace(&path, content.as_bytes(), mode).map_err(|e| e.to_string())?;
        self.files.push(path);
        Ok(())
    }
    fn name(&self) -> String {
        format!("rustpanel-probe-{}.service", self.id)
    }
    fn start(&mut self, unit: &str) -> Result<(), String> {
        let name = self.name();
        self.write(Path::new("/run/systemd/system").join(&name), unit, 0o644)?;
        self.unit = true;
        run_cmd_checked("systemctl", &["daemon-reload"])?;
        run_cmd_checked("systemctl", &["start", &name])
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        if self.unit {
            let _ = Command::new("systemctl")
                .args(["stop", &self.name()])
                .output();
        }
        for p in &self.files {
            let _ = fs::remove_file(p);
        }
        if self.unit {
            let _ = Command::new("systemctl").arg("daemon-reload").output();
        }
        if self.nginx {
            let _ = run_cmd_checked("nginx", &["-t"])
                .and_then(|_| run_cmd_checked("systemctl", &["reload", "nginx"]));
        }
    }
}

pub(super) fn verify(site: &SiteConfig, id: &str, health: &str) -> Result<(), String> {
    let mut probe = Probe {
        id: id.into(),
        files: Vec::new(),
        unit: false,
        nginx: false,
    };
    let (reservation, port) = ports::reserve()?;
    let mut candidate = site.clone();
    match &mut candidate.runtime {
        RuntimeConfig::Node {
            internal_port,
            env_vars,
            ..
        }
        | RuntimeConfig::Python {
            internal_port,
            env_vars,
            ..
        }
        | RuntimeConfig::Go {
            internal_port,
            env_vars,
            ..
        }
        | RuntimeConfig::Rust {
            internal_port,
            env_vars,
            ..
        } => {
            *internal_port = port;
            env_vars.insert("PORT".into(), port.to_string());
            env_vars.insert("HOST".into(), "127.0.0.1".into());
            let private_env = format!("/run/rustpanel-probe-{id}.env");
            let env = runtime::systemd::render_service_environment(&candidate.runtime)
                .ok_or("Missing candidate environment")?;
            probe.write(PathBuf::from(&private_env), &env, 0o600)?;
            let unit = runtime::systemd::render_systemd_unit(&candidate)
                .map_err(|e| e.to_string())?
                .ok_or("Missing native application unit")?
                .replace(
                    &format!(
                        "EnvironmentFile={}",
                        runtime::systemd::service_environment_path(&site.name)
                    ),
                    &format!("EnvironmentFile={private_env}"),
                )
                .replace("Restart=always", "Restart=no\nRuntimeMaxSec=930");
            drop(reservation);
            probe.start(&unit)?;
        }
        RuntimeConfig::Static { .. } | RuntimeConfig::Php { .. } => {
            candidate.ssl_mode = SslMode::None;
            // Test a generated, loopback-only vhost (without any administrator-supplied listeners).
            candidate.custom_vhost = None;
            let mut vhost = runtime::nginx::render_nginx_vhost(&candidate)
                .map_err(|e| e.to_string())?
                .replace(
                    "    listen 80;\n    listen [::]:80;",
                    &format!("    listen 127.0.0.1:{port};"),
                );
            if let RuntimeConfig::Php { version, .. } = &candidate.runtime {
                let pool_path = format!("/run/rustpanel-probe-{id}.conf");
                let old_socket = format!("/run/php/php-{}.sock", site.name);
                let new_socket = format!("/run/php/rustpanel-{id}.sock");
                let config = runtime::php::render_php_fpm_pool(&candidate)
                    .map_err(|e| e.to_string())?
                    .ok_or("Missing candidate PHP pool")?
                    .replace(&old_socket, &new_socket)
                    .replace(
                        &format!("/run/php/mpn-{}.pid", site.name),
                        &format!("/run/php/rustpanel-{id}.pid"),
                    );
                probe.write(PathBuf::from(&pool_path), &config, 0o600)?;
                probe.start(&format!("[Unit]\nDescription=RustPanel candidate PHP\n[Service]\nType=simple\nRuntimeMaxSec=930\nExecStart=/usr/sbin/php-fpm{version} --nodaemonize --fpm-config {pool_path}\n"))?;
                vhost = vhost.replace(&old_socket, &new_socket);
            }
            probe.write(
                PathBuf::from(format!("/etc/nginx/conf.d/rustpanel-probe-{id}.conf")),
                &vhost,
                0o644,
            )?;
            probe.nginx = true;
            drop(reservation);
            run_cmd_checked("nginx", &["-t"])?;
            run_cmd_checked("systemctl", &["reload", "nginx"])?;
        }
        RuntimeConfig::Proxy { .. } => return Ok(()),
    }
    readiness::readiness(site, port, health)
}

/// Exercise the exact generated TLS/HTTP server, certificate, proxy headers and locations on
/// loopback before the public vhost is replaced. The public route continues to serve its old backend.
pub(super) fn verify_vhost(
    hosts: &[String],
    tls: bool,
    site: &str,
    generation: &str,
    health: &str,
    vhost: &str,
) -> Result<(), String> {
    let (reservation, port) = ports::reserve()?;
    let serving = if tls {
        let (_, serving) = vhost
            .rsplit_once("\n\nserver {")
            .ok_or("Missing generated HTTPS server")?;
        format!("server {{{serving}")
    } else {
        vhost.to_owned()
    };
    let (native, isolated) = if tls {
        (
            "    listen 443 ssl;\n    listen [::]:443 ssl;",
            format!("    listen 127.0.0.1:{port} ssl;"),
        )
    } else {
        (
            "    listen 80;\n    listen [::]:80;",
            format!("    listen 127.0.0.1:{port};"),
        )
    };
    if !serving.contains(native) {
        return Err("Missing generated listener in candidate vhost".into());
    }
    let mut probe = Probe {
        id: generation.into(),
        files: Vec::new(),
        unit: false,
        nginx: false,
    };
    probe.write(
        PathBuf::from(format!(
            "/etc/nginx/conf.d/rustpanel-probe-{generation}.conf"
        )),
        &serving.replace(native, &isolated),
        0o644,
    )?;
    probe.nginx = true;
    drop(reservation);
    run_cmd_checked("nginx", &["-t"])?;
    run_cmd_checked("systemctl", &["reload", "nginx"])?;
    crate::site_lifecycle::probe_on_port(hosts, tls, Some(site), Some(generation), health, port)?;
    Ok(())
}

/// Loopback candidate files may survive a killed helper. Reap only UUID-named
/// resources created by this module, before accepting new commands on startup.
pub(super) fn clear_interrupted() -> Result<(), String> {
    let mut reload_nginx = false;
    let mut reload_systemd = false;
    for (dir, extension) in [
        ("/run/systemd/system", "service"),
        ("/etc/nginx/conf.d", "conf"),
        ("/run", "env"),
        ("/run", "conf"),
    ] {
        let paths = match fs::read_dir(dir) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.to_string()),
        };
        for path in paths {
            let file = path.map_err(|e| e.to_string())?.path();
            if file.extension().and_then(|v| v.to_str()) != Some(extension) {
                continue;
            }
            let Some(id) = file
                .file_stem()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix("rustpanel-probe-"))
            else {
                continue;
            };
            if uuid::Uuid::parse_str(id).is_err() {
                continue;
            }
            if extension == "service" {
                run_cmd_checked(
                    "systemctl",
                    &["stop", file.file_name().unwrap().to_str().unwrap()],
                )?;
                reload_systemd = true;
            }
            if dir == "/etc/nginx/conf.d" {
                reload_nginx = true;
            }
            fs::remove_file(file).map_err(|e| e.to_string())?;
        }
    }
    if reload_systemd {
        run_cmd_checked("systemctl", &["daemon-reload"])?;
    }
    if reload_nginx {
        run_cmd_checked("nginx", &["-t"])?;
        run_cmd_checked("systemctl", &["reload", "nginx"])?;
    }
    Ok(())
}
