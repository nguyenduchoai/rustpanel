use mpn_protocol::{
    GoExecutionMode, PythonRunnerMode, RuntimeConfig, RustExecutionMode, SiteConfig, ValidationError,
};

pub const NODE_RUNTIME_ROOT: &str = "/opt/mpn/node";
pub const GO_RUNTIME_ROOT: &str = "/opt/mpn/go";
pub const RUST_RUNTIME_ROOT: &str = "/opt/mpn/rust";

pub fn systemd_unit_name(site: &SiteConfig) -> String {
    format!("mpn-app-{}.service", site.name)
}

pub fn service_environment_path(site_name: &str) -> String {
    format!("/etc/mpn/service-env/{site_name}.env")
}

/// EnvironmentFile uses its own double-quote rules. Dollars, percent signs and
/// backticks are literal here. Escape quotes and backslashes to preserve the value.
pub fn render_service_environment(runtime: &RuntimeConfig) -> Option<String> {
    let vars = runtime.environment()?;
    let mut output = String::new();
    for (key, value) in vars {
        output.push_str(key);
        output.push_str("=\"");
        for chr in value.chars() {
            if matches!(chr, '\\' | '"') {
                output.push('\\');
            }
            output.push(chr);
        }
        output.push_str("\"\n");
    }
    Some(output)
}

pub fn render_systemd_unit(site: &SiteConfig) -> Result<Option<String>, ValidationError> {
    site.validate()?;

    match &site.runtime {
        RuntimeConfig::Static { .. } | RuntimeConfig::Proxy { .. } => {
            Ok(None)
        }
        RuntimeConfig::Php {version,..} => Ok(Some(format!(
            "[Unit]\nDescription=XGO PHP-FPM for {}\nAfter=network.target\n[Service]\nType=simple\nExecStart=/usr/sbin/php-fpm{} --nodaemonize --fpm-config /etc/mpn/php-fpm/{}.conf\nExecReload=/bin/kill -USR2 $MAINPID\nRestart=on-failure\n[Install]\nWantedBy=multi-user.target\n",site.name,version,site.name
        ))),
        RuntimeConfig::Node {
            version,
            entry_script,
            internal_port,
            memory_mb,
            ..
        } => {
            let mut lines = vec![
                "[Unit]".to_string(),
                format!("Description=XGO Panel Node.js v{} App ({})", version, site.name),
                "After=network.target".to_string(),
                "".to_string(),
                "[Service]".to_string(),
                "Type=simple".to_string(),
                format!("User={}", site.system_user),
                format!("Group={}", site.system_user),
                format!("WorkingDirectory={}", site.root_dir),
                "Environment=NODE_ENV=production".to_string(),
                format!("Environment=PORT={}", internal_port),
            ];
            lines.push(format!("EnvironmentFile={}", service_environment_path(&site.name)));
            lines.push(format!(
                "ExecStart={}/{}/bin/node {}",
                NODE_RUNTIME_ROOT, version, entry_script
            ));
            append_hardening(&mut lines, *memory_mb);
            Ok(Some(lines.join("\n")))
        }
        RuntimeConfig::Python {
            version,
            runner_mode,
            app_target,
            workers,
            internal_port,
            memory_mb,
            ..
        } => {
            let venv = site.venv_dir();
            let worker_count = (*workers).max(1);
            let exec_start = match runner_mode {
                PythonRunnerMode::UvicornAsgi => format!(
                    "{}/bin/uvicorn {} --host 127.0.0.1 --port {} --workers {}",
                    venv, app_target, internal_port, worker_count
                ),
                PythonRunnerMode::GunicornWsgi => format!(
                    "{}/bin/gunicorn {} --bind 127.0.0.1:{} --workers {}",
                    venv, app_target, internal_port, worker_count
                ),
                PythonRunnerMode::GunicornUvicornWorker => format!(
                    "{}/bin/gunicorn {} -k uvicorn.workers.UvicornWorker --bind 127.0.0.1:{} --workers {}",
                    venv, app_target, internal_port, worker_count
                ),
                PythonRunnerMode::CustomScriptOrModule => {
                    format!("{}/bin/python {}", venv, app_target)
                }
            };

            let mut lines = vec![
                "[Unit]".to_string(),
                format!(
                    "Description=XGO Panel Python {} App ({})",
                    version, site.name
                ),
                "After=network.target".to_string(),
                "".to_string(),
                "[Service]".to_string(),
                "Type=simple".to_string(),
                format!("User={}", site.system_user),
                format!("Group={}", site.system_user),
                format!("WorkingDirectory={}", site.root_dir),
                "Environment=PYTHONUNBUFFERED=1".to_string(),
                format!("Environment=VIRTUAL_ENV={}", venv),
                format!("Environment=PORT={}", internal_port),
            ];
            lines.push(format!("EnvironmentFile={}", service_environment_path(&site.name)));
            lines.push(format!("ExecStart={}", exec_start));
            append_hardening(&mut lines, *memory_mb);
            Ok(Some(lines.join("\n")))
        }
        RuntimeConfig::Go {
            version,
            execution_mode,
            binary_name,
            runtime_args,
            internal_port,
            memory_mb,
            ..
        } => {
            let bin_path = match execution_mode {
                GoExecutionMode::BuildFromSource { .. } => {
                    format!("{}/.mpn-bin/{}", site.root_dir, binary_name)
                }
                GoExecutionMode::PrebuiltBinary {
                    relative_binary_path,
                } => format!("{}/{}", site.root_dir, relative_binary_path),
            };
            let args_joined = if runtime_args.is_empty() {
                String::new()
            } else {
                format!(" {}", runtime_args.join(" "))
            };

            let mut lines = vec![
                "[Unit]".to_string(),
                format!("Description=XGO Panel Go {} Service ({})", version, site.name),
                "After=network.target".to_string(),
                "".to_string(),
                "[Service]".to_string(),
                "Type=simple".to_string(),
                format!("User={}", site.system_user),
                format!("Group={}", site.system_user),
                format!("WorkingDirectory={}", site.root_dir),
                format!("Environment=PORT={}", internal_port),
            ];
            lines.push(format!("EnvironmentFile={}", service_environment_path(&site.name)));
            lines.push(format!("ExecStart={}{}", bin_path, args_joined));
            append_hardening(&mut lines, *memory_mb);
            Ok(Some(lines.join("\n")))
        }
        RuntimeConfig::Rust {
            version,
            execution_mode,
            binary_name,
            runtime_args,
            internal_port,
            memory_mb,
            env_vars,
        } => {
            let bin_path = match execution_mode {
                RustExecutionMode::BuildFromSource { .. } => {
                    format!("{}/.mpn-bin/{}", site.root_dir, binary_name)
                }
                RustExecutionMode::PrebuiltBinary {
                    relative_binary_path,
                } => format!("{}/{}", site.root_dir, relative_binary_path),
            };
            let args_joined = if runtime_args.is_empty() {
                String::new()
            } else {
                format!(" {}", runtime_args.join(" "))
            };

            let mut lines = vec![
                "[Unit]".to_string(),
                format!("Description=XGO Panel Rust {} Web App ({})", version, site.name),
                "After=network.target".to_string(),
                "".to_string(),
                "[Service]".to_string(),
                "Type=simple".to_string(),
                format!("User={}", site.system_user),
                format!("Group={}", site.system_user),
                format!("WorkingDirectory={}", site.root_dir),
                "Environment=HOST=127.0.0.1".to_string(),
                format!("Environment=PORT={}", internal_port),
            ];
            if !env_vars.contains_key("RUST_LOG") {
                lines.push("Environment=RUST_LOG=info".to_string());
            }
            lines.push(format!("EnvironmentFile={}", service_environment_path(&site.name)));
            lines.push(format!("ExecStart={}{}", bin_path, args_joined));
            append_hardening(&mut lines, *memory_mb);
            Ok(Some(lines.join("\n")))
        }
    }
}

fn append_hardening(lines: &mut Vec<String>, memory_mb: u32) {
    lines.push("Restart=always".to_string());
    lines.push("RestartSec=3".to_string());
    lines.push("NoNewPrivileges=yes".to_string());
    lines.push("PrivateTmp=yes".to_string());
    if memory_mb > 0 {
        lines.push(format!("MemoryMax={}M", memory_mb));
    }
    lines.push("".to_string());
    lines.push("[Install]".to_string());
    lines.push("WantedBy=multi-user.target".to_string());
    lines.push("".to_string());
}

#[cfg(test)]
#[path = "private-environment-tests.rs"]
mod private_environment_tests;
