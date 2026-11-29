use mpn_protocol::{
    GoExecutionMode, IsolationEngine, PythonRunnerMode, RuntimeConfig, RustExecutionMode,
    SiteConfig, ValidationError,
};

pub fn render_docker_compose(site: &SiteConfig) -> Result<Option<String>, ValidationError> {
    site.validate()?;

    if site.isolation == IsolationEngine::NativeSystemd {
        return Ok(None);
    }

    match &site.runtime {
        RuntimeConfig::Static { .. } | RuntimeConfig::Proxy { .. } => Ok(None),
        RuntimeConfig::Php { version, .. } => {
            let yaml = format!(
                "services:\n\
                 \x20 php:\n\
                 \x20   image: php:{version}-fpm-alpine\n\
                 \x20   container_name: mpn-{name}\n\
                 \x20   restart: unless-stopped\n\
                 \x20   working_dir: /var/www/html\n\
                 \x20   mem_limit: 256m\n\
                 \x20   volumes:\n\
                 \x20     - {root}:/var/www/html\n\
                 \x20     - /opt/mpn/php-sockets/{name}:/run/mpn-php\n\
                 \x20     - /etc/mpn/compose/{name}/mpn-fpm.conf:/usr/local/etc/php-fpm.d/zzzz-mpn.conf:ro\n\
                 \x20   labels:\n\
                 \x20     mpn.managed: \"true\"\n\
                 \x20     mpn.site: \"{name}\"\n\
                 \x20     mpn.runtime: \"php-{version}\"\n",
                name = site.name,
                version = version,
                root = site.root_dir
            );
            Ok(Some(yaml))
        }
        RuntimeConfig::Node {
            version,
            entry_script,
            internal_port,
            memory_mb,
            env_vars,
            ..
        } => {
            let mem = (*memory_mb).max(128);
            let mut env_lines = vec![
                "      NODE_ENV: \"production\"".to_string(),
                format!("      PORT: \"{}\"", internal_port),
            ];
            for (k, v) in env_vars {
                env_lines.push(format!("      {}: \"{}\"", k, v.replace('"', "\\\"")));
            }
            let yaml = format!(
                "services:\n\
                 \x20 app:\n\
                 \x20   image: node:{version}-alpine\n\
                 \x20   container_name: mpn-{name}\n\
                 \x20   restart: unless-stopped\n\
                 \x20   working_dir: /app\n\
                 \x20   mem_limit: {mem}m\n\
                 \x20   command: [\"node\", \"{entry}\"]\n\
                 \x20   ports:\n\
                 \x20     - \"127.0.0.1:{port}:{port}\"\n\
                 \x20   environment:\n\
                 {env}\n\
                 \x20   volumes:\n\
                 \x20     - {root}:/app\n\
                 \x20   labels:\n\
                 \x20     mpn.managed: \"true\"\n\
                 \x20     mpn.site: \"{name}\"\n\
                 \x20     mpn.runtime: \"node-{version}\"\n",
                name = site.name,
                version = version,
                mem = mem,
                entry = entry_script,
                port = internal_port,
                env = env_lines.join("\n"),
                root = site.root_dir
            );
            Ok(Some(yaml))
        }
        RuntimeConfig::Python {
            version,
            runner_mode,
            app_target,
            workers,
            internal_port,
            memory_mb,
            env_vars,
            ..
        } => {
            let mem = (*memory_mb).max(256);
            let w = (*workers).max(1);
            let run_cmd = match runner_mode {
                PythonRunnerMode::UvicornAsgi => format!(
                    "uv run uvicorn {app_target} --host 0.0.0.0 --port {internal_port} --workers {w}"
                ),
                PythonRunnerMode::GunicornWsgi => format!(
                    "uv run gunicorn {app_target} --bind 0.0.0.0:{internal_port} --workers {w}"
                ),
                PythonRunnerMode::GunicornUvicornWorker => format!(
                    "uv run gunicorn {app_target} -k uvicorn.workers.UvicornWorker --bind 0.0.0.0:{internal_port} --workers {w}"
                ),
                PythonRunnerMode::CustomScriptOrModule => format!("uv run python {app_target}"),
            };

            let mut env_lines = vec![
                "      PYTHONUNBUFFERED: \"1\"".to_string(),
                format!("      PORT: \"{}\"", internal_port),
            ];
            for (k, v) in env_vars {
                env_lines.push(format!("      {}: \"{}\"", k, v.replace('"', "\\\"")));
            }
            let yaml = format!(
                "services:\n\
                 \x20 app:\n\
                 \x20   image: ghcr.io/astral-sh/uv:python{version}-alpine\n\
                 \x20   container_name: mpn-{name}\n\
                 \x20   restart: unless-stopped\n\
                 \x20   working_dir: /app\n\
                 \x20   mem_limit: {mem}m\n\
                 \x20   command: [\"sh\", \"-c\", \"{run_cmd}\"]\n\
                 \x20   ports:\n\
                 \x20     - \"127.0.0.1:{port}:{port}\"\n\
                 \x20   environment:\n\
                 {env}\n\
                 \x20   volumes:\n\
                 \x20     - {root}:/app\n\
                 \x20   labels:\n\
                 \x20     mpn.managed: \"true\"\n\
                 \x20     mpn.site: \"{name}\"\n\
                 \x20     mpn.runtime: \"python-{version}\"\n",
                name = site.name,
                version = version,
                mem = mem,
                run_cmd = run_cmd,
                port = internal_port,
                env = env_lines.join("\n"),
                root = site.root_dir
            );
            Ok(Some(yaml))
        }
        RuntimeConfig::Go {
            version,
            execution_mode,
            binary_name,
            runtime_args,
            internal_port,
            memory_mb,
            env_vars,
        } => {
            let mem = (*memory_mb).max(128);
            let args_str = if runtime_args.is_empty() {
                String::new()
            } else {
                format!(" {}", runtime_args.join(" "))
            };
            let start_cmd = match execution_mode {
                GoExecutionMode::BuildFromSource {
                    package_path,
                    cgo_enabled,
                } => {
                    let cgo = if *cgo_enabled { "1" } else { "0" };
                    format!(
                        "CGO_ENABLED={cgo} go build -trimpath -o .mpn-bin/{binary_name} {package_path} && ./.mpn-bin/{binary_name}{args_str}"
                    )
                }
                GoExecutionMode::PrebuiltBinary {
                    relative_binary_path,
                } => format!("./{relative_binary_path}{args_str}"),
            };

            let mut env_lines = vec![format!("      PORT: \"{}\"", internal_port)];
            for (k, v) in env_vars {
                env_lines.push(format!("      {}: \"{}\"", k, v.replace('"', "\\\"")));
            }
            let yaml = format!(
                "services:\n\
                 \x20 app:\n\
                 \x20   image: golang:{version}-alpine\n\
                 \x20   container_name: mpn-{name}\n\
                 \x20   restart: unless-stopped\n\
                 \x20   working_dir: /app\n\
                 \x20   mem_limit: {mem}m\n\
                 \x20   command: [\"sh\", \"-c\", \"{start_cmd}\"]\n\
                 \x20   ports:\n\
                 \x20     - \"127.0.0.1:{port}:{port}\"\n\
                 \x20   environment:\n\
                 {env}\n\
                 \x20   volumes:\n\
                 \x20     - {root}:/app\n\
                 \x20     - mpn-gocache:/go/pkg/mod\n\
                 \x20   labels:\n\
                 \x20     mpn.managed: \"true\"\n\
                 \x20     mpn.site: \"{name}\"\n\
                 \x20     mpn.runtime: \"go-{version}\"\n\
                 volumes:\n\
                 \x20 mpn-gocache:\n",
                name = site.name,
                version = version,
                mem = mem,
                start_cmd = start_cmd,
                port = internal_port,
                env = env_lines.join("\n"),
                root = site.root_dir
            );
            Ok(Some(yaml))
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
            let args_str = if runtime_args.is_empty() {
                String::new()
            } else {
                format!(" {}", runtime_args.join(" "))
            };
            let mut env_lines = vec![
                "      HOST: \"0.0.0.0\"".to_string(),
                format!("      PORT: \"{}\"", internal_port),
            ];
            if !env_vars.contains_key("RUST_LOG") {
                env_lines.push("      RUST_LOG: \"info\"".to_string());
            }
            for (k, v) in env_vars {
                env_lines.push(format!("      {}: \"{}\"", k, v.replace('"', "\\\"")));
            }
            let yaml = match execution_mode {
                RustExecutionMode::PrebuiltBinary {
                    relative_binary_path,
                } => {
                    let mem = (*memory_mb).max(64);
                    format!(
                        "services:\n\
                         \x20 app:\n\
                         \x20   image: debian:bookworm-slim\n\
                         \x20   container_name: mpn-{name}\n\
                         \x20   restart: unless-stopped\n\
                         \x20   working_dir: /app\n\
                         \x20   mem_limit: {mem}m\n\
                         \x20   command: [\"sh\", \"-c\", \"chmod +x ./{bin_rel} && exec ./{bin_rel}{args}\"]\n\
                         \x20   ports:\n\
                         \x20     - \"127.0.0.1:{port}:{port}\"\n\
                         \x20   environment:\n\
                         {env}\n\
                         \x20   volumes:\n\
                         \x20     - {root}:/app\n\
                         \x20     - /etc/ssl/certs:/etc/ssl/certs:ro\n\
                         \x20   labels:\n\
                         \x20     mpn.managed: \"true\"\n\
                         \x20     mpn.site: \"{name}\"\n\
                         \x20     mpn.runtime: \"rust-{version}\"\n",
                        name = site.name,
                        version = version,
                        mem = mem,
                        bin_rel = relative_binary_path,
                        args = args_str,
                        port = internal_port,
                        env = env_lines.join("\n"),
                        root = site.root_dir
                    )
                }
                RustExecutionMode::BuildFromSource {
                    cargo_bin,
                    features,
                } => {
                    let mem = (*memory_mb).max(512);
                    let img_tag = if version == "stable" {
                        "1"
                    } else {
                        version.as_str()
                    };
                    let bin_out = cargo_bin
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(binary_name.as_str());
                    let bin_flag = cargo_bin
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .map(|b| format!(" --bin {}", b))
                        .unwrap_or_default();
                    let feat_flag = if features.is_empty() {
                        String::new()
                    } else {
                        format!(" --features {}", features.join(","))
                    };
                    let start_cmd = format!(
                        "cargo build --release{bin_flag}{feat_flag} --target-dir /cargo-target && mkdir -p .mpn-bin && cp /cargo-target/release/{bin_out} .mpn-bin/{binary_name} && exec ./.mpn-bin/{binary_name}{args_str}"
                    );
                    format!(
                        "services:\n\
                         \x20 app:\n\
                         \x20   image: rust:{img_tag}-bookworm\n\
                         \x20   container_name: mpn-{name}\n\
                         \x20   restart: unless-stopped\n\
                         \x20   working_dir: /app\n\
                         \x20   mem_limit: {mem}m\n\
                         \x20   command: [\"sh\", \"-c\", \"{start_cmd}\"]\n\
                         \x20   ports:\n\
                         \x20     - \"127.0.0.1:{port}:{port}\"\n\
                         \x20   environment:\n\
                         {env}\n\
                         \x20   volumes:\n\
                         \x20     - {root}:/app\n\
                         \x20     - mpn-cargoreg:/usr/local/cargo/registry\n\
                         \x20     - mpn-target-{name}:/cargo-target\n\
                         \x20   labels:\n\
                         \x20     mpn.managed: \"true\"\n\
                         \x20     mpn.site: \"{name}\"\n\
                         \x20     mpn.runtime: \"rust-{version}\"\n\
                         volumes:\n\
                         \x20 mpn-cargoreg:\n\
                         \x20 mpn-target-{name}:\n",
                        name = site.name,
                        version = version,
                        img_tag = img_tag,
                        mem = mem,
                        start_cmd = start_cmd,
                        port = internal_port,
                        env = env_lines.join("\n"),
                        root = site.root_dir
                    )
                }
            };
            Ok(Some(yaml))
        }
    }
}
