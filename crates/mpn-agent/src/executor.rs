use crate::runtime::{
    compose::render_docker_compose,
    nginx::render_vhost,
    php::render_php_fpm_pool,
    systemd::{
        render_systemd_unit, systemd_unit_name, GO_RUNTIME_ROOT, NODE_RUNTIME_ROOT,
        RUST_RUNTIME_ROOT,
    },
};
use mpn_protocol::{
    ExecutionPlan, GoExecutionMode, IsolationEngine, PlanStep, PythonRunnerMode, RuntimeConfig,
    RustExecutionMode, SiteConfig, ValidationError, WafMode,
};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;

#[path = "executor/python-venv.rs"]
mod python_venv;
#[path = "executor/staged-deploy.rs"]
pub(crate) mod staged_deploy;
#[path = "executor/staged-journal.rs"]
pub(crate) mod staged_journal;
#[path = "executor/candidate-probe.rs"]
mod candidate_probe;
#[path = "executor/native-handoff.rs"]
mod native_handoff;

pub fn build_site_plan(site: &SiteConfig) -> Result<ExecutionPlan, ValidationError> {
    build_site_plan_with_import(site, false)
}

pub(crate) fn build_site_plan_with_import(site: &SiteConfig, wordpress: bool) -> Result<ExecutionPlan, ValidationError> {
    site.validate()?;

    let nginx_vhost = render_vhost(site, None, wordpress)?;
    let docker_compose = render_docker_compose(site)?;
    let systemd_unit = if docker_compose.is_some() {
        None
    } else {
        render_systemd_unit(site)?
    };
    let php_fpm_pool = if docker_compose.is_some() {
        None
    } else {
        render_php_fpm_pool(site)?
    };

    let tls = !matches!(site.ssl_mode, mpn_protocol::SslMode::None);
    let finish_plan = |steps: &mut Vec<PlanStep>| {
        if tls {
            // Insert before the generated vhost is written. Certbot can validate the HTTP challenge
            // against an existing or new site before Nginx has a usable TLS certificate.
            let at = steps.iter().position(|step| matches!(step, PlanStep::WriteConfigFile { path, .. } if path.starts_with("/etc/nginx/conf.d/"))).unwrap_or(steps.len());
            steps.insert(
                at,
                PlanStep::EnsureSiteCertificate {
                    site_name: site.name.clone(),
                    hostnames: site.hostnames.clone(),
                    mode: site.ssl_mode.clone(),
                },
            );
        }
        steps.push(PlanStep::VerifySiteHealth {
            expected_site: site
                .custom_vhost
                .as_deref()
                .filter(|v| !v.trim().is_empty())
                .is_none()
                .then(|| site.name.clone()),
            hostnames: site.hostnames.clone(),
            tls,
        });
    };

    if site.isolation == IsolationEngine::DockerCompose {
        if let Some(compose_yaml) = &docker_compose {
            let mut steps = vec![
                PlanStep::EnsureSystemUser {
                    username: site.system_user.clone(),
                    home_dir: format!("/home/{}", site.system_user),
                },
                PlanStep::EnsureDirectory {
                    path: site.root_dir.clone(),
                    owner: site.system_user.clone(),
                    mode: "0755".to_string(),
                },
                PlanStep::EnsureDirectory {
                    path: format!("/var/log/mpn/sites/{}", site.name),
                    owner: "www-data".to_string(),
                    mode: "0750".to_string(),
                },
            ];

            if let Some(repo_url) = &site.codebase.git_repo_url {
                if !repo_url.trim().is_empty() {
                    steps.push(PlanStep::SyncGitCodebase {
                        repo_url: repo_url.trim().to_string(),
                        branch: site.codebase.git_branch.clone(),
                        root_dir: site.root_dir.clone(),
                        owner: site.system_user.clone(),
                    });
                }
            }

            // File compose nằm ngoài thư mục code (root sở hữu) để user site / container
            // không thể sửa docker-compose.yml nhằm leo thang đặc quyền.
            let compose_dir = format!("{}/{}", COMPOSE_ROOT, site.name);
            let compose_path = format!("{}/docker-compose.yml", compose_dir);
            if matches!(site.runtime, RuntimeConfig::Php { .. }) {
                steps.push(PlanStep::EnsureDirectory {
                    path: format!("/opt/mpn/php-sockets/{}", site.name),
                    owner: "www-data".into(),
                    mode: "0750".into(),
                });
                steps.push(PlanStep::ConfigureContainerPhp {
                    site_name: site.name.clone(),
                    owner: site.system_user.clone(),
                });
            }
            if site.runtime.internal_port().is_some()
                && site.custom_vhost.as_deref().is_none_or(|s| s.trim().is_empty())
            {
                steps.push(PlanStep::ConfigureWaf {
                    site_name: site.name.clone(),
                    mode: site.waf_mode,
                });
                if tls {
                    steps.push(PlanStep::EnsureSiteCertificate {
                        site_name: site.name.clone(),
                        hostnames: site.hostnames.clone(),
                        mode: site.ssl_mode.clone(),
                    });
                }
                steps.push(PlanStep::RolloutComposeWeb { site: Box::new(site.clone()) });
            } else {
                steps.push(PlanStep::WriteConfigFile {
                    path: compose_path.clone(),
                    content: compose_yaml.clone(),
                    mode: "0600".to_string(),
                    description: format!("Tạo Docker Compose Bind-Mount cho {}", site.name),
                });
                steps.push(PlanStep::DeployDockerComposeStack {
                    project_name: format!("mpn-{}", site.name),
                    compose_file_path: compose_path,
                    root_dir: compose_dir,
                });
                steps.push(PlanStep::ConfigureWaf {
                    site_name: site.name.clone(),
                    mode: site.waf_mode,
                });
                steps.push(PlanStep::WriteConfigFile {
                    path: format!("/etc/nginx/conf.d/{}.conf", site.name),
                    content: nginx_vhost.clone(),
                    mode: "0644".to_string(),
                    description: format!("Nginx Reverse Proxy cho {}", site.name),
                });
                steps.push(PlanStep::ValidateAndReloadNginx {
                    test_cmd: "nginx -t".to_string(),
                    reload_cmd: "systemctl reload nginx".to_string(),
                });

                finish_plan(&mut steps);
            }
            let summary = format!(
                "Triển khai '{}' ({} • Docker Compose + Bind Mount, Tên miền: {}) gồm {} bước gọn sạch",
                site.name,
                site.runtime.version_label(),
                site.hostnames.join(", "),
                steps.len()
            );

            return Ok(ExecutionPlan {
                site_name: site.name.clone(),
                runtime_kind: site.runtime.kind_label().to_string(),
                summary,
                steps,
                generated_nginx_vhost: nginx_vhost,
                generated_systemd_unit: None,
                generated_php_fpm_pool: None,
                generated_docker_compose: Some(compose_yaml.clone()),
            });
        }
    }

    let mut steps = vec![
        PlanStep::EnsureSystemUser {
            username: site.system_user.clone(),
            home_dir: format!("/home/{}", site.system_user),
        },
        PlanStep::EnsureDirectory {
            path: site.root_dir.clone(),
            owner: site.system_user.clone(),
            mode: "0755".to_string(),
        },
        PlanStep::EnsureDirectory {
            path: format!("/var/log/mpn/sites/{}", site.name),
            owner: "www-data".to_string(),
            mode: "0750".to_string(),
        },
    ];

    if let Some(repo_url) = &site.codebase.git_repo_url {
        if !repo_url.trim().is_empty() {
            steps.push(PlanStep::SyncGitCodebase {
                repo_url: repo_url.trim().to_string(),
                branch: site.codebase.git_branch.clone(),
                root_dir: site.root_dir.clone(),
                owner: site.system_user.clone(),
            });
        }
    }

    match &site.runtime {
        RuntimeConfig::Static { .. } | RuntimeConfig::Proxy { .. } => {}
        RuntimeConfig::Php {
            version,
            extensions,
            composer_install,
            ..
        } => {
            steps.push(PlanStep::EnsureRuntimeInstalled {
                runtime: "php-fpm".to_string(),
                version: version.clone(),
                install_dir: format!("/etc/php/{}/fpm", version),
            });
            if !extensions.is_empty() {
                steps.push(PlanStep::EnsurePhpExtensions {
                    php_version: version.clone(),
                    extensions: extensions.clone(),
                });
            }
            if *composer_install {
                steps.push(PlanStep::RunComposerInstall {
                    php_version: version.clone(),
                    root_dir: site.root_dir.clone(),
                    owner: site.system_user.clone(),
                });
            }
            steps.push(PlanStep::RetireLegacyPhpPool {
                site_name: site.name.clone(),
                version: version.clone(),
            });
            if let Some(pool_cfg) = &php_fpm_pool {
                steps.push(PlanStep::WriteConfigFile {
                    path: format!("/etc/mpn/php-fpm/{}.conf", site.name),
                    content: pool_cfg.clone(),
                    mode: "0644".to_string(),
                    description: format!("Cấu hình PHP-FPM {} pool cho {}", version, site.name),
                });
            }
        }
        RuntimeConfig::Node {
            version,
            package_manager,
            build_script,
            ..
        } => {
            steps.push(PlanStep::EnsureRuntimeInstalled {
                runtime: "nodejs".to_string(),
                version: version.clone(),
                install_dir: format!("{}/{}", NODE_RUNTIME_ROOT, version),
            });
            steps.push(PlanStep::InstallNodeDependencies {
                node_version: version.clone(),
                root_dir: site.root_dir.clone(),
                owner: site.system_user.clone(),
                package_manager_cmd: package_manager.install_cmd().to_string(),
            });
            if let Some(script) = build_script {
                if !script.trim().is_empty() {
                    steps.push(PlanStep::RunNodeBuildScript {
                        node_version: version.clone(),
                        root_dir: site.root_dir.clone(),
                        owner: site.system_user.clone(),
                        build_cmd: package_manager.build_cmd(script.trim()),
                    });
                }
            }
        }
        RuntimeConfig::Python {
            version,
            runner_mode,
            auto_install_deps,
            ..
        } => {
            let runner_packages = match runner_mode {
                PythonRunnerMode::UvicornAsgi => vec!["uvicorn[standard]".to_string()],
                PythonRunnerMode::GunicornWsgi => vec!["gunicorn".to_string()],
                PythonRunnerMode::GunicornUvicornWorker => {
                    vec!["gunicorn".to_string(), "uvicorn[standard]".to_string()]
                }
                PythonRunnerMode::CustomScriptOrModule => vec![],
            };
            steps.push(PlanStep::EnsureRuntimeInstalled {
                runtime: "python-uv".to_string(),
                version: version.clone(),
                install_dir: "/usr/local/bin/uv".to_string(),
            });
            steps.push(PlanStep::SetupPythonVirtualenv {
                python_version: version.clone(),
                venv_dir: site.venv_dir(),
                root_dir: site.root_dir.clone(),
                owner: site.system_user.clone(),
                auto_install_deps: *auto_install_deps,
                runner_packages,
            });
        }
        RuntimeConfig::Go {
            version,
            execution_mode,
            binary_name,
            ..
        } => {
            steps.push(PlanStep::EnsureRuntimeInstalled {
                runtime: "golang".to_string(),
                version: version.clone(),
                install_dir: format!("{}/{}", GO_RUNTIME_ROOT, version),
            });
            if let GoExecutionMode::BuildFromSource {
                package_path,
                cgo_enabled,
            } = execution_mode
            {
                steps.push(PlanStep::CompileGoApplication {
                    go_version: version.clone(),
                    root_dir: site.root_dir.clone(),
                    owner: site.system_user.clone(),
                    package_path: package_path.clone(),
                    output_binary: format!("{}/.mpn-bin/{}", site.root_dir, binary_name),
                    cgo_enabled: *cgo_enabled,
                });
            }
        }
        RuntimeConfig::Rust {
            version,
            execution_mode,
            binary_name,
            ..
        } => {
            if let RustExecutionMode::BuildFromSource {
                cargo_bin,
                features,
            } = execution_mode
            {
                steps.push(PlanStep::EnsureRuntimeInstalled {
                    runtime: "rust".to_string(),
                    version: version.clone(),
                    install_dir: RUST_RUNTIME_ROOT.to_string(),
                });
                steps.push(PlanStep::CompileRustApplication {
                    rust_version: version.clone(),
                    root_dir: site.root_dir.clone(),
                    owner: site.system_user.clone(),
                    cargo_bin: cargo_bin.clone(),
                    features: features.clone(),
                    output_binary: format!("{}/.mpn-bin/{}", site.root_dir, binary_name),
                });
            }
        }
    }

    if let Some(hook) = &site.codebase.post_deploy_script {
        if !hook.trim().is_empty() {
            steps.push(PlanStep::RunPostDeployHook {
                root_dir: site.root_dir.clone(),
                owner: site.system_user.clone(),
                command: hook.trim().to_string(),
            });
        }
    }

    if let Some(unit_content) = &systemd_unit {
        let unit_name = systemd_unit_name(site);
        if let Some(environment) = crate::runtime::systemd::render_service_environment(&site.runtime) {
            steps.push(PlanStep::WriteServiceEnvironment {
                path: crate::runtime::systemd::service_environment_path(&site.name),
                content: Some(mpn_protocol::plan::ServiceEnvironment(environment)),
            });
        }
        steps.push(PlanStep::WriteConfigFile {
            path: format!("/etc/systemd/system/{}", unit_name),
            content: unit_content.clone(),
            mode: "0644".to_string(),
            description: format!("Systemd service unit {}", unit_name),
        });
        steps.push(PlanStep::EnableSystemdUnit {
            unit_name,
            restart: true,
        });
    }

    steps.push(PlanStep::ConfigureWaf {
        site_name: site.name.clone(),
        mode: site.waf_mode,
    });
    steps.push(PlanStep::WriteConfigFile {
        path: format!("/etc/nginx/conf.d/{}.conf", site.name),
        content: nginx_vhost.clone(),
        mode: "0644".to_string(),
        description: format!("Nginx vHost cho {}", site.name),
    });

    steps.push(PlanStep::ValidateAndReloadNginx {
        test_cmd: "nginx -t".to_string(),
        reload_cmd: "systemctl reload nginx".to_string(),
    });

    finish_plan(&mut steps);
    let summary = format!(
        "Triển khai & đồng bộ Codebase '{}' ({}, User: {}, Tên miền: {}) gồm {} bước an toàn",
        site.name,
        site.runtime.version_label(),
        site.system_user,
        site.hostnames.join(", "),
        steps.len()
    );

    Ok(ExecutionPlan {
        site_name: site.name.clone(),
        runtime_kind: site.runtime.kind_label().to_string(),
        summary,
        steps,
        generated_nginx_vhost: nginx_vhost,
        generated_systemd_unit: systemd_unit,
        generated_php_fpm_pool: php_fpm_pool,
        generated_docker_compose: docker_compose,
    })
}

/// Lưu bản chụp (snapshot) của các file cấu hình trước khi ghi đè để tự động Rollback nếu lỗi
pub struct TransactionalFileSnapshot {
    backups: HashMap<String, Option<(Vec<u8>, u32)>>,
    python_interpreter: Option<python_venv::PreviousInterpreter>,
}

fn read_config_backup(path: &str) -> std::io::Result<(Vec<u8>, u32)> {
    use std::os::unix::fs::PermissionsExt;
    let file = fs::symlink_metadata(path)?;
    if !file.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Configuration must be a regular file",
        ));
    }
    Ok((fs::read(path)?, file.permissions().mode() & 0o777))
}

impl TransactionalFileSnapshot {
    pub fn new() -> Self {
        Self {
            backups: HashMap::new(),
            python_interpreter: None,
        }
    }

    pub fn write_atomic(&mut self, path: &str, content: &[u8]) -> std::io::Result<()> {
        self.write_with_mode(path, content, 0o644)
    }

    pub(crate) fn write_with_mode(&mut self, path: &str, content: &[u8], mode: u32) -> std::io::Result<()> {
        if !self.backups.contains_key(path) {
            let existing = if Path::new(path).exists() {
                let (bytes, previous_mode) = read_config_backup(path)?;
                // A rollback must not reopen an old manifest or a legacy unit containing
                // inline runtime variables to other Linux accounts.
                let legacy_env = path.ends_with(".service")
                    && bytes.split(|b| *b == b'\n').any(|line| line.starts_with(b"Environment=\""));
                let restore_mode = if mode == 0o600 || legacy_env {
                    previous_mode & 0o600
                } else {
                    previous_mode
                };
                Some((bytes, restore_mode))
            } else {
                None
            };
            self.backups.insert(path.to_string(), existing);
        }
        if let Some(parent) = Path::new(path).parent() {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().recursive(true)
                .mode(if mode == 0o600 { 0o700 } else { 0o755 })
                .create(parent)?;
        }
        crate::atomic_file::replace(Path::new(path), content, mode)
    }

    /// Xoá file nhưng vẫn giữ bản sao để rollback nếu bước sau lỗi.
    pub fn remove_with_backup(&mut self, path: &str) -> std::io::Result<()> {
        if !Path::new(path).exists() {
            return Ok(());
        }
        if !self.backups.contains_key(path) {
            self.backups
                .insert(path.to_string(), Some(read_config_backup(path)?));
        }
        fs::remove_file(path)
    }

    pub fn rollback_all(&self) -> Result<(), String> {
        let mut errors = Vec::new();
        if let Some(previous) = &self.python_interpreter {
            if let Err(error) = previous.restore() {
                errors.push(error);
            }
        }
        for (path, previous) in &self.backups {
            let result = match previous {
                Some((bytes, mode)) => crate::atomic_file::replace(Path::new(path), bytes, *mode),
                None => match fs::remove_file(path) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    other => other,
                },
            };
            if let Err(e) = result {
                errors.push(format!("{path}: {e}"))
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join(", "))
        }
    }
}

impl Default for TransactionalFileSnapshot {
    fn default() -> Self {
        Self::new()
    }
}

/// Thực thi thật `ExecutionPlan` trên VPS Linux (khi chạy dưới quyền root trên Linux),
/// tự động Rollback toàn bộ file cấu hình nếu bất kỳ bước nào hoặc `nginx -t` thất bại.
pub fn execute_plan_transactional(
    plan: &ExecutionPlan,
    apply_on_system: bool,
) -> Result<Vec<String>, String> {
    let mut logs = Vec::new();
    if !apply_on_system {
        logs.push(format!(
            "[DRY-RUN] Đã kiểm tra {} bước cho site '{}'",
            plan.steps.len(),
            plan.site_name
        ));
        return Ok(logs);
    }

    execute_site_plan(plan, None, false)
}

fn seed_blank_site_index(site: &SiteConfig) -> Result<(), String> {
    let is_php = matches!(site.runtime, RuntimeConfig::Php { .. });
    let is_laravel = matches!(
        &site.runtime,
        RuntimeConfig::Php { app_preset: Some(p), .. } if p == "laravel"
    );
    let check_paths: &[&str] = if is_laravel {
        &["public/index.php", "public/index.html"]
    } else if is_php {
        &["index.php", "index.html", "index.htm"]
    } else {
        &["index.html", "index.htm"]
    };
    for p in check_paths {
        if crate::site_files::call(site, "read", p, "0644", &[])?.is_some() {
            return Ok(());
        }
    }
    let host = site.hostnames.first().map(String::as_str).unwrap_or(&site.name);
    if is_laravel {
        crate::site_files::mkdir(site, "public")?;
    }
    let (target, content) = if is_php {
        let rel = if is_laravel { "public/index.php" } else { "index.php" };
        let body = format!(
            "<!doctype html><html lang=\"vi\"><head><meta charset=\"utf-8\"><title>{host}</title></head>\
             <body style=\"font-family:system-ui,sans-serif;max-width:640px;margin:48px auto;padding:0 20px;color:#1b2a28\">\
             <h1>Website PHP đã sẵn sàng</h1>\
             <p>Tên miền <strong>{host}</strong> đang chạy trên RustPanel (PHP <?php echo htmlspecialchars(PHP_VERSION); ?>).</p>\
             <p>Mở <strong>Quản lý Tệp</strong> trong RustPanel để tải lên tệp hoặc file <code>.zip</code> mã nguồn của bạn.</p>\
             </body></html>\n"
        );
        (rel, body)
    } else {
        let body = format!(
            "<!doctype html><html lang=\"vi\"><head><meta charset=\"utf-8\"><title>{host}</title></head>\
             <body style=\"font-family:system-ui,sans-serif;max-width:640px;margin:48px auto;padding:0 20px;color:#1b2a28\">\
             <h1>Website đã sẵn sàng</h1>\
             <p>Tên miền <strong>{host}</strong> đang hoạt động trên RustPanel.</p>\
             <p>Mở <strong>Quản lý Tệp</strong> trong RustPanel để tải lên tệp HTML/CSS/JS hoặc giải nén file <code>.zip</code>.</p>\
             </body></html>\n"
        );
        ("index.html", body)
    };
    crate::site_files::call(site, "write", target, "0644", content.as_bytes())?;
    Ok(())
}

pub(crate) fn execute_managed_site(
    site: &SiteConfig, plan: &ExecutionPlan, wordpress: bool,
    dotenv: Option<(&SiteConfig, &str, Option<&str>)>,
) -> Result<Vec<String>, String> {
    let git = plan.steps.iter().any(|s| matches!(s, PlanStep::SyncGitCodebase { .. }));
    if git && !matches!(plan.steps.last(), Some(PlanStep::RolloutComposeWeb { .. })) {
        return staged_deploy::deploy(site, wordpress, dotenv.map(|(_, value, expected)| (value, expected)));
    }
    if !git && matches!(site.runtime, RuntimeConfig::Static { .. } | RuntimeConfig::Php { .. }) {
        seed_blank_site_index(site)?;
    }
    execute_site_plan(plan, dotenv, true)
}

pub(crate) fn execute_site_plan(
    plan: &ExecutionPlan,
    dotenv: Option<(&SiteConfig, &str, Option<&str>)>,
    preserve_git_worktree: bool,
) -> Result<Vec<String>, String> {
    execute_site_steps(plan, dotenv, preserve_git_worktree, None)
}

enum StagedTarget<'a> {
    New(&'a mut crate::release_source::PreparedSource),
    Rollback {
        site_root: &'a Path,
        target: &'a Path,
    },
}

impl StagedTarget<'_> {
    fn root(&self) -> &str {
        match self {
            Self::New(source) => source.root(),
            Self::Rollback { target, .. } => target.to_str().unwrap_or(""),
        }
    }

    fn commit(&mut self) -> Result<(), String> {
        match self {
            Self::New(source) => source.commit(),
            Self::Rollback { site_root, target } => {
                crate::release_source::publish(site_root, target)
            }
        }
    }
}

fn execute_site_steps(
    plan: &ExecutionPlan,
    dotenv: Option<(&SiteConfig, &str, Option<&str>)>,
    preserve_git_worktree: bool,
    staged: Option<(StagedTarget<'_>, &str, Option<u16>)>,
) -> Result<Vec<String>, String> {
    let mut logs = Vec::new();
    let mut snapshot = TransactionalFileSnapshot::new();
    let mut units = Vec::new();
    // Refuse stale panel data before Git/build steps can change the work tree.
    // The rolling controller stages Git and dotenv together on the candidate release.
    let rolling = matches!(plan.steps.last(), Some(PlanStep::RolloutComposeWeb { .. }));
    let displaced = if rolling { None } else {
        crate::web_rollout::DisplacedWeb::capture(&plan.site_name)?
    };
    let rolling_env = dotenv.map(|(_, text, expected)| (text, expected));
    let dotenv = dotenv.filter(|_| !rolling);
    let mut staged = staged;
    let mut previous_env = None;
    let mut env_written = false;
    if let Some((site, _, expected)) = dotenv {
        previous_env = crate::site_files::call(site, "read", ".env", "0600", &[])?;
        if previous_env
            .as_deref()
            .map(crate::site_files::digest)
            .as_deref()
            != expected
        {
            return Err("The live .env differs from the panel copy. Synchronize it before applying changes.".into());
        }
    }
    // Insert configuration after a fresh clone and before dependency/build/service steps.
    let env_at = plan
        .steps
        .iter()
        .rposition(|s| {
            matches!(
                s,
                PlanStep::SyncGitCodebase { .. } | PlanStep::EnsureDirectory { .. }
            )
        })
        .map(|n| n + 1);
    for (idx, step) in plan.steps.iter().enumerate() {
        let step_res = (|| {
            if let Some((site, text, expected)) = dotenv.filter(|_| Some(idx) == env_at) {
                crate::site_files::call_if(
                    site,
                    "write",
                    ".env",
                    "0600",
                    text.as_bytes(),
                    Some(expected.unwrap_or("absent")),
                )?;
                env_written = true;
            }
            if let PlanStep::EnableSystemdUnit { unit_name, .. } = step {
                let active = run_cmd_checked("systemctl", &["is-active", unit_name]).is_ok();
                let enabled = run_cmd_checked("systemctl", &["is-enabled", unit_name]).is_ok();
                units.push((unit_name, enabled, active));
            }
            match step {
                PlanStep::VerifySiteHealth { hostnames, tls, expected_site } if staged.is_some() => {
                    let (source, path, _) = staged.as_mut().unwrap();
                    let generation = expected_site.as_ref().and_then(|_| Path::new(source.root()).file_name()?.to_str());
                    let message = crate::site_lifecycle::probe_path(hostnames, *tls, expected_site.as_deref(), generation, path)?;
                    source.commit()?;
                    Ok(message)
                }
                PlanStep::WriteConfigFile { path, content, .. } if staged.is_some() && path == &format!("/etc/nginx/conf.d/{}.conf", plan.site_name) => {
                    if let Some(PlanStep::VerifySiteHealth { hostnames, tls, expected_site: Some(site) }) = plan.steps.last() {
                        let (source, health, _) = staged.as_ref().unwrap();
                        let generation = Path::new(source.root()).file_name().and_then(|s| s.to_str()).ok_or("Invalid generation")?;
                        candidate_probe::verify_vhost(hostnames, *tls, site, generation, health, content)?;
                    }
                    execute_step(step, &mut snapshot, preserve_git_worktree)
                }
                PlanStep::EnableSystemdUnit { .. } if staged.as_ref().is_some_and(|(_, _, port)| port.is_some()) => {
                    let message = execute_step(step, &mut snapshot, preserve_git_worktree)?;
                    let (_, path, port) = staged.as_ref().unwrap();
                    if let Some(PlanStep::VerifySiteHealth { hostnames, tls, .. }) = plan.steps.last() {
                        crate::web_rollout::readiness::wait_for_hosts(hostnames, *tls, port.unwrap(), path)?;
                    }
                    Ok(message)
                }
                PlanStep::RolloutComposeWeb { site } => {
                    crate::web_rollout::deploy(site, preserve_git_worktree, rolling_env)
                }
                PlanStep::SyncGitCodebase { .. } if rolling => Ok("Staging Git with the replacement web service".into()),
                _ => execute_step(step, &mut snapshot, preserve_git_worktree),
            }
        })();
        match step_res {
            Ok(msg) => logs.push(msg),
            Err(err) => {
                // The staged journal restores routing before restarting a displaced backend.
                if staged.is_some() {return Err(err);}
                let env_rollback = if let Some((site, text, _)) = dotenv.filter(|_| env_written) {
                    let written = crate::site_files::digest(text.as_bytes());
                    match previous_env.as_ref() {
                        Some(bytes) => crate::site_files::call_if(
                            site,
                            "write",
                            ".env",
                            "0600",
                            bytes,
                            Some(&written),
                        ),
                        None => crate::site_files::call_if(
                            site,
                            "delete",
                            ".env",
                            "0600",
                            &[],
                            Some(&written),
                        ),
                    }
                    .map(|_| ())
                } else {
                    Ok(())
                };
                let mut services = Vec::new();
                // Stop newly enabled services while their unit files still exist.
                for (unit, enabled, active) in &units {
                    if !active {
                        if let Err(e) = run_cmd_checked("systemctl", &["stop", unit]) {
                            services.push(e)
                        }
                    }
                    if !enabled {
                        if let Err(e) = run_cmd_checked("systemctl", &["disable", unit]) {
                            services.push(e)
                        }
                    }
                }
                let restored = snapshot.rollback_all();
                if !units.is_empty() {
                    if let Err(e) = run_cmd_checked("systemctl", &["daemon-reload"]) {
                        services.push(e)
                    }
                    for (unit, _, active) in &units {
                        if *active {
                            if let Err(e) = run_cmd_checked("systemctl", &["restart", unit]) {
                                services.push(e)
                            }
                        }
                    }
                }
                for step in &plan.steps {
                    if let PlanStep::RetireLegacyPhpPool { site_name, version } = step {
                        if snapshot.backups.contains_key(&format!(
                            "/etc/php/{version}/fpm/pool.d/{site_name}.conf"
                        )) {
                            if let Err(e) = run_cmd_checked(
                                "systemctl",
                                &["reload", &format!("php{version}-fpm.service")],
                            ) {
                                services.push(e)
                            }
                        }
                    }
                }
                let nginx = if snapshot
                    .backups
                    .keys()
                    .any(|p| p.starts_with("/etc/nginx/"))
                {
                    run_cmd_checked("nginx", &["-t"])
                        .and_then(|_| run_cmd_checked("systemctl", &["reload", "nginx"]))
                } else {
                    Ok(())
                };
                return Err(format!("Deployment failed: {err}. Config rollback: {:?}; Nginx recovery: {:?}; environment recovery: {:?}; service recovery errors: {:?}",restored,nginx,env_rollback,services));
            }
        }
    }
    if let Some(old) = displaced {
        old.retire(&plan.site_name);
    }
    Ok(logs)
}

fn execute_step(
    step: &PlanStep,
    snapshot: &mut TransactionalFileSnapshot,
    _preserve_git_worktree: bool,
) -> Result<String, String> {
    match step {
        PlanStep::EnsureSystemUser { username, home_dir } => {
            let status = Command::new("id").arg("-u").arg(username).output();
            if status.map(|o| o.status.success()).unwrap_or(false) {
                Ok(format!("User '{}' đã tồn tại", username))
            } else {
                run_cmd_checked(
                    "useradd",
                    &["-m", "-d", home_dir, "-s", "/bin/bash", username],
                )
                .map(|_| format!("Đã tạo system user '{}'", username))
            }
        }
        PlanStep::EnsureDirectory { path, owner, mode } => {
            fs::create_dir_all(path).map_err(|e| format!("Lỗi tạo thư mục {}: {}", path, e))?;
            if owner != "www-data" {
                return Ok(format!("Bound site directory {path}"));
            }
            run_cmd_checked("chmod", &[mode, path])?;
            run_cmd_checked("chown", &[&format!("{}:{}", owner, owner), path])?;
            Ok(format!("Đã chuẩn bị thư mục {}", path))
        }
        PlanStep::EnsureRuntimeInstalled {
            runtime, version, ..
        } => crate::runtime_installer::install_host_runtime(runtime, version, true),
        PlanStep::SyncGitCodebase { .. } => Err("A live Git deployment requires a staged site configuration".into()),
        PlanStep::ExtractArchiveToRoot {
            archive_name,
            root_dir,
            owner,
        } => {
            let archive_path = format!("{}/{}", root_dir, archive_name);
            if archive_name.ends_with(".zip") {
                run_as_owner_checked(
                    owner,
                    root_dir,
                    "unzip",
                    &["-oq", &archive_path, "-d", root_dir],
                    &[],
                )?;
            } else {
                run_as_owner_checked(
                    owner,
                    root_dir,
                    "tar",
                    &[
                        "--no-same-owner",
                        "--no-same-permissions",
                        "-xzf",
                        &archive_path,
                        "-C",
                        root_dir,
                    ],
                    &[],
                )?;
            }
            Ok(format!(
                "Đã giải nén gói mã nguồn {} vào {}",
                archive_name, root_dir
            ))
        }
        PlanStep::EnsurePhpExtensions {
            php_version,
            extensions,
        } => crate::runtime_installer::ensure_php_extensions_on_host(php_version, extensions, true),
        PlanStep::RunComposerInstall {
            php_version,
            root_dir,
            owner,
        } => {
            let php_bin = format!("php{}", php_version);
            run_as_owner_checked(
                owner,
                root_dir,
                &php_bin,
                &[
                    "/usr/local/bin/composer",
                    "install",
                    "--working-dir",
                    root_dir,
                    "--no-dev",
                    "--optimize-autoloader",
                    "--no-interaction",
                ],
                &[],
            )?;
            Ok(format!("Đã chạy Composer install với PHP {}", php_version))
        }
        PlanStep::SetupPythonVirtualenv {
            python_version,
            venv_dir,
            root_dir,
            auto_install_deps,
            runner_packages,
            owner,
        } => {
            python_venv::ensure(
                owner,
                root_dir,
                venv_dir,
                python_version,
                &mut snapshot.python_interpreter,
            )?;
            if !runner_packages.is_empty() {
                let mut args = vec!["pip", "install", "--python", venv_dir];
                for pkg in runner_packages {
                    args.push(pkg.as_str());
                }
                run_as_owner_checked(owner, root_dir, "uv", &args, &[])?;
            }
            let req_txt = format!("{}/requirements.txt", root_dir);
            if *auto_install_deps && Path::new(&req_txt).exists() {
                run_as_owner_checked(
                    owner,
                    root_dir,
                    "uv",
                    &["pip", "install", "--python", venv_dir, "-r", &req_txt],
                    &[],
                )?;
            }
            Ok(format!(
                "Đã khởi tạo Python {} venv tại {}",
                python_version, venv_dir
            ))
        }
        PlanStep::InstallNodeDependencies {
            node_version,
            root_dir,
            package_manager_cmd,
            owner,
        } => {
            let pkg_json = format!("{}/package.json", root_dir);
            if Path::new(&pkg_json).exists() {
                let path_env = format!(
                    "{}/{}/bin:/usr/local/bin:/usr/bin:/bin",
                    NODE_RUNTIME_ROOT, node_version
                );
                let out = owner_command(owner, root_dir, "sh", &[("PATH", path_env.as_str())])
                    .args(["-c", package_manager_cmd])
                    .output()
                    .map_err(|e| format!("Lỗi chạy npm/pnpm install: {}", e))?;
                if !out.status.success() {
                    return Err(format!(
                        "Lỗi cài Node dependencies: {}",
                        String::from_utf8_lossy(&out.stderr)
                    ));
                }
            }
            Ok(format!(
                "Đã đồng bộ gói Node.js v{} trong {}",
                node_version, root_dir
            ))
        }
        PlanStep::RunNodeBuildScript {
            node_version,
            root_dir,
            build_cmd,
            owner,
        } => {
            let pkg_json = format!("{}/package.json", root_dir);
            if Path::new(&pkg_json).exists() {
                let path_env = format!(
                    "{}/{}/bin:/usr/local/bin:/usr/bin:/bin",
                    NODE_RUNTIME_ROOT, node_version
                );
                let out = owner_command(owner, root_dir, "sh", &[("PATH", path_env.as_str())])
                    .args(["-c", build_cmd])
                    .output()
                    .map_err(|e| format!("Lỗi chạy Node build script: {}", e))?;
                if !out.status.success() {
                    return Err(format!(
                        "Lỗi Node build script `{}`: {}",
                        build_cmd,
                        String::from_utf8_lossy(&out.stderr)
                    ));
                }
            }
            Ok(format!(
                "Đã chạy lệnh build `{}` (Node.js v{}) tại {}",
                build_cmd, node_version, root_dir
            ))
        }
        PlanStep::CompileGoApplication {
            go_version,
            root_dir,
            package_path,
            output_binary,
            cgo_enabled,
            owner,
        } => {
            if let Some(parent) = Path::new(output_binary).parent() {
                run_as_owner_checked(
                    owner,
                    root_dir,
                    "mkdir",
                    &[
                        "-p",
                        "--",
                        parent.to_str().ok_or("Invalid build directory")?,
                    ],
                    &[],
                )?;
            }
            let go_bin = format!("{}/{}/bin/go", GO_RUNTIME_ROOT, go_version);
            let go_cmd = if Path::new(&go_bin).exists() {
                go_bin
            } else {
                "go".to_string()
            };
            let cgo_val = if *cgo_enabled { "1" } else { "0" };
            let out = owner_command(owner, root_dir, &go_cmd, &[("CGO_ENABLED", cgo_val)])
                .args(["build", "-trimpath", "-o", output_binary, package_path])
                .output()
                .map_err(|e| format!("Không thể gọi trình biên dịch Go: {}", e))?;
            if !out.status.success() {
                return Err(format!(
                    "Lỗi biên dịch Go: {}",
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            Ok(format!("Đã biên dịch Go binary {}", output_binary))
        }
        PlanStep::CompileRustApplication {
            rust_version,
            root_dir,
            owner,
            cargo_bin,
            features,
            output_binary,
        } => {
            if let Some(parent) = Path::new(output_binary).parent() {
                run_as_owner_checked(
                    owner,
                    root_dir,
                    "mkdir",
                    &[
                        "-p",
                        "--",
                        parent.to_str().ok_or("Invalid build directory")?,
                    ],
                    &[],
                )?;
            }
            let target_dir = format!("/home/{}/.cache/cargo-target", owner);

            let mut args: Vec<String> = vec![
                "build".into(),
                "--release".into(),
                "--target-dir".into(),
                target_dir.clone(),
            ];
            if let Some(bin) = cargo_bin.as_deref().filter(|s| !s.is_empty()) {
                args.push("--bin".into());
                args.push(bin.into());
            }
            if !features.is_empty() {
                args.push("--features".into());
                args.push(features.join(","));
            }

            let out = cargo_build_command(owner, root_dir, rust_version, &target_dir)
                .args(&args)
                .output()
                .map_err(|e| format!("Không thể gọi Cargo build: {}", e))?;
            if !out.status.success() {
                return Err(format!(
                    "Lỗi biên dịch Rust (cargo build --release): {}",
                    String::from_utf8_lossy(&out.stderr)
                ));
            }

            let bin_name = cargo_bin
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    Path::new(output_binary)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("app")
                });
            let built = format!("{}/release/{}", target_dir, bin_name);
            run_as_owner_checked(
                owner,
                root_dir,
                "install",
                &["-m", "0755", "--", &built, output_binary],
                &[],
            )?;
            Ok(format!(
                "Đã biên dịch Rust {} release binary {}",
                rust_version, output_binary
            ))
        }
        PlanStep::RunPostDeployHook {
            root_dir,
            command,
            owner,
        } => {
            // Chạy bằng user của site (KHÔNG phải root), giới hạn 15 phút.
            let out = owner_command(owner, root_dir, "timeout", &[])
                .args(["900", "sh", "-c", command])
                .output()
                .map_err(|e| format!("Lỗi thực thi post-deploy hook: {}", e))?;
            if !out.status.success() {
                return Err(format!(
                    "Lỗi post-deploy hook `{}`: {}",
                    command,
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            Ok(format!(
                "Đã thực thi post-deploy hook `{}` tại {}",
                command, root_dir
            ))
        }
        PlanStep::WriteServiceEnvironment { path, content } => {
            let env = content.as_ref().ok_or("Cannot execute a preview: rebuild the plan from its site configuration")?;
            snapshot.write_with_mode(path, env.0.as_bytes(), 0o600)
                .map_err(|e| format!("Failed to write private service environment {path}: {e}"))?;
            Ok(format!("Installed private service environment {path}"))
        }
        PlanStep::WriteConfigFile {
            path,
            content,
            description,
            mode,
        } => snapshot
            .write_with_mode(path, content.as_bytes(), match mode.as_str() {
                "0600" => 0o600,
                "0644" => 0o644,
                other => return Err(format!("Unsupported generated configuration mode: {other}")),
            })
            .map(|_| format!("Đã ghi file {} ({})", path, description))
            .map_err(|e| format!("Không thể ghi file {}: {}", path, e)),
        PlanStep::EnableSystemdUnit { unit_name, restart } => {
            run_cmd_checked("systemctl", &["daemon-reload"])?;
            run_cmd_checked("systemctl", &["enable", unit_name])?;
            if *restart {
                run_cmd_checked("systemctl", &["restart", unit_name])?;
            }
            Ok(format!("Đã kích hoạt systemd service {}", unit_name))
        }
        PlanStep::RolloutComposeWeb { .. } => Err("Rolling service needs a deployment context".into()),
        PlanStep::DeployDockerComposeStack {
            project_name,
            compose_file_path,
            root_dir,
        } => {
            let compose_yaml = fs::read_to_string(compose_file_path)
                .map_err(|e| format!("Không đọc được {}: {}", compose_file_path, e))?;
            crate::docker_sock::deploy_compose_stack_on_host(project_name, root_dir, &compose_yaml)
        }
        PlanStep::ConfigureWaf { site_name, mode } => {
            let path = format!("{}/site-{}.conf", crate::security::WAF_SITE_DIR, site_name);
            match crate::security::render_site_waf_conf(*mode) {
                    None => snapshot
                        .remove_with_backup(&path)
                        .map(|_| format!("Đã tắt WAF cho {}", site_name))
                        .map_err(|e| format!("Không xoá được {}: {}", path, e)),
                    Some(_) if !Path::new(crate::security::WAF_MAIN_CONF).exists() => Ok(format!(
                        "VPS chưa cài ModSecurity/OWASP CRS — bỏ qua WAF cho {} (chạy lại script cài đặt với MPN_ENABLE_WAF=1)",
                        site_name
                    )),
                    Some(content) => snapshot
                        .write_atomic(&path, content.as_bytes())
                        .map(|_| format!(
                            "Đã bật WAF ({}) cho {}",
                            if *mode == WafMode::On { "chặn" } else { "chỉ ghi log" },
                            site_name
                        ))
                        .map_err(|e| format!("Không ghi được {}: {}", path, e)),
                }
        }
        PlanStep::RetireLegacyPhpPool { site_name, version } => {
            let path = format!("/etc/php/{version}/fpm/pool.d/{site_name}.conf");
            if Path::new(&path).is_file() {
                snapshot
                    .remove_with_backup(&path)
                    .map_err(|e| e.to_string())?;
                run_cmd_checked(
                    "systemctl",
                    &["reload", &format!("php{version}-fpm.service")],
                )?;
            }
            Ok("Dedicated PHP-FPM service selected".into())
        }
        PlanStep::ConfigureContainerPhp { site_name, owner } => {
            let uid = crate::root_helper::lookup_uid(owner).ok_or("Missing PHP site UID")?;
            let gid = crate::root_helper::lookup_gid(owner).ok_or("Missing PHP site group")?;
            let conf=format!("[www]\nuser = {uid}\ngroup = {gid}\nlisten = /run/mpn-php/fpm.sock\nlisten.mode = 0666\n");
            snapshot
                .write_atomic(
                    &format!("{COMPOSE_ROOT}/{site_name}/mpn-fpm.conf"),
                    conf.as_bytes(),
                )
                .map_err(|e| e.to_string())?;
            Ok("Configured isolated PHP socket".into())
        }
        PlanStep::EnsureSiteCertificate {
            site_name,
            hostnames,
            mode,
        } => crate::site_lifecycle::certificate(site_name, hostnames, mode),
        PlanStep::VerifySiteHealth {
            expected_site,
            hostnames,
            tls,
        } => crate::site_lifecycle::probe(hostnames, *tls, expected_site.as_deref()),
        PlanStep::ValidateAndReloadNginx { .. } => {
            run_cmd_checked("nginx", &["-t"])?;
            run_cmd_checked("systemctl", &["reload", "nginx"])?;
            Ok("Đã kiểm tra `nginx -t` hợp lệ và nạp lại Nginx".to_string())
        }
    }
}

pub(crate) fn run_cmd_checked(program: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("Lỗi chạy `{}`: {}", program, e))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Lệnh `{} {}` thất bại: {}",
            program,
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

/// Thư mục chứa docker-compose.yml do root quản lý (ngoài thư mục code của site).
pub const COMPOSE_ROOT: &str = "/etc/mpn/compose";

fn cargo_build_command(owner: &str, dir: &str, version: &str, target_dir: &str) -> Command {
    let cargo = format!("{RUST_RUNTIME_ROOT}/cargo/bin/cargo");
    let program = if Path::new(&cargo).is_file() {
        cargo.as_str()
    } else {
        "cargo"
    };
    let path = format!("{RUST_RUNTIME_ROOT}/cargo/bin:/usr/local/bin:/usr/bin:/bin");
    let mut command = owner_command(owner, dir, program, &[("PATH", &path)]);
    command
        .env("CARGO_HOME", format!("/home/{owner}/.cache/cargo"))
        .env("CARGO_TARGET_DIR", target_dir);
    let rustup_home = format!("{RUST_RUNTIME_ROOT}/rustup");
    if Path::new(&rustup_home).is_dir() {
        command
            .env("RUSTUP_HOME", rustup_home)
            .env("RUSTUP_TOOLCHAIN", version);
    }
    command
}

fn runuser_command(owner: &str, program: &str, envs: &[(&str, &str)]) -> Command {
    // The helper locates runuser through its own PATH. Apply the runtime PATH after PAM switches users.
    let mut command = Command::new("runuser");
    command.args(["-u", owner, "--", "/usr/bin/env"]);
    for (key, value) in envs {
        command.arg(format!("{key}={value}"));
    }
    command.arg(program);
    command
}

/// Tạo `Command` chạy bằng user của site qua `runuser` khi agent/root đang là root trên Linux.
/// HOME, cache npm/composer/go/uv được đặt trong home của user để không ghi vào /root.
pub fn owner_command(owner: &str, dir: &str, program: &str, envs: &[(&str, &str)]) -> Command {
    let drop_privs = cfg!(target_os = "linux")
        && crate::is_effective_root()
        && mpn_protocol::site::is_valid_system_user(owner)
        && owner != "root";
    let mut cmd = if drop_privs {
        runuser_command(owner, program, envs)
    } else {
        Command::new(program)
    };
    let home = format!("/home/{}", owner);
    cmd.current_dir(dir)
        .env("HOME", &home)
        .env("USER", owner)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("COMPOSER_HOME", format!("{}/.composer", home))
        .env("npm_config_cache", format!("{}/.npm", home))
        .env("GOPATH", format!("{}/.go", home))
        .env("GOCACHE", format!("{}/.cache/go-build", home))
        .env("UV_CACHE_DIR", format!("{}/.cache/uv", home));
    if !drop_privs {
        cmd.envs(envs.iter().copied());
    }
    cmd
}

pub fn is_real_system_execution() -> bool {
    cfg!(target_os = "linux")
        && crate::is_effective_root()
        && std::env::var("MPN_APPLY_SYSTEM").as_deref() == Ok("1")
}

fn control_vhost(site: &SiteConfig, action: &mpn_protocol::ServiceAction) -> Result<(), String> {
    use mpn_protocol::ServiceAction;
    let live = format!("/etc/nginx/conf.d/{}.conf", site.name);
    let stopped = format!("{live}.stopped");
    let (from, to) = match action {
        ServiceAction::Stop => (&live, &stopped),
        ServiceAction::Start | ServiceAction::Restart => (&stopped, &live),
        ServiceAction::Reload => {
            return if Path::new(&live).is_file() {
                Ok(())
            } else {
                Err("Site is stopped".into())
            }
        }
    };
    if !Path::new(from).is_file() {
        return if Path::new(to).is_file() {
            Ok(())
        } else {
            Err("Site vhost is missing".into())
        };
    }
    fs::rename(from, to).map_err(|e| e.to_string())?;
    if let Err(e) = run_cmd_checked("nginx", &["-t"])
        .and_then(|_| run_cmd_checked("systemctl", &["reload", "nginx"]))
    {
        fs::rename(to, from).map_err(|r| format!("{e}. Restore failed: {r}"))?;
        run_cmd_checked("nginx", &["-t"])?;
        run_cmd_checked("systemctl", &["reload", "nginx"])?;
        return Err(e);
    }
    Ok(())
}

pub fn control_site_service_exec(
    site: &SiteConfig,
    action: mpn_protocol::ServiceAction,
    real: bool,
) -> Result<String, String> {
    site.validate().map_err(|e| e.to_string())?;
    let action_arg = match action {
        mpn_protocol::ServiceAction::Start => "start",
        mpn_protocol::ServiceAction::Stop => "stop",
        mpn_protocol::ServiceAction::Restart => "restart",
        mpn_protocol::ServiceAction::Reload => "reload",
    };

    if !real {
        return Ok(format!(
            "[DRY-RUN] Site '{}' service {:?} validated",
            site.name, action
        ));
    }

    if site.isolation == IsolationEngine::DockerCompose
        && !matches!(
            site.runtime,
            RuntimeConfig::Static { .. } | RuntimeConfig::Proxy { .. }
        )
    {
        let sub = if action_arg == "reload" { "restart" } else { action_arg };
        let cli = crate::docker_sock::resolve_docker_cli();
        if let Some(id) = crate::web_rollout::active_container(&site.name)? {
            run_cmd_checked(&cli, &[sub, &id])?;
            if sub != "stop" {
                crate::web_rollout::wait_for_active(site, &id)?;
            }
        } else {
            let compose_path = format!("{}/{}/docker-compose.yml", COMPOSE_ROOT, site.name);
            if !Path::new(&compose_path).is_file() {
                return Err("Site Compose manifest is missing".into());
            }
            let project = format!("mpn-{}", site.name);
            run_cmd_checked(&cli, &["compose", "-p", &project, "-f", &compose_path, sub])?;
        }
    } else {
        match &site.runtime {
            RuntimeConfig::Static { .. } | RuntimeConfig::Proxy { .. } => {
                control_vhost(site, &action)?;
            }
            RuntimeConfig::Php { .. } => {
                let unit = systemd_unit_name(site);
                if !Path::new(&format!("/etc/systemd/system/{unit}")).is_file() {
                    return Err(
                        "Redeploy this legacy PHP site to enable isolated service control".into(),
                    );
                }
                run_cmd_checked("systemctl", &[action_arg, &unit])?;
            }
            RuntimeConfig::Node { .. }
            | RuntimeConfig::Python { .. }
            | RuntimeConfig::Go { .. }
            | RuntimeConfig::Rust { .. } => {
                let unit = systemd_unit_name(site);
                run_cmd_checked("systemctl", &[action_arg, &unit])?;
            }
        }
    }

    if matches!(
        action,
        mpn_protocol::ServiceAction::Reload | mpn_protocol::ServiceAction::Restart
    ) {
        run_cmd_checked("nginx", &["-t"])
            .and_then(|_| run_cmd_checked("systemctl", &["reload", "nginx"]))?;
    }

    Ok(format!("Executed '{}' on site '{}'", action_arg, site.name))
}

pub fn write_site_file_safe(
    site: &SiteConfig,
    rel_path: &str,
    content: &str,
    permissions: &str,
    restart_service: bool,
    real: bool,
) -> Result<String, String> {
    site.validate().map_err(|e| e.to_string())?;
    if !mpn_protocol::is_safe_site_relative_file_path(rel_path) {
        return Err("Invalid site path or mode".into());
    }
    let effective_mode = mpn_protocol::site_file_permissions(rel_path, permissions)
        .ok_or_else(|| "Invalid site path or mode".to_string())?;
    if !real {
        return Err("A live root helper is required to write site files".into());
    }
    crate::site_files::call(site, "write", rel_path, effective_mode, content.as_bytes())?;

    if restart_service {
        control_site_service_exec(site, mpn_protocol::ServiceAction::Restart, true)?;
    }

    Ok(format!(
        "Wrote '{}' ({} bytes) for site '{}'{}",
        rel_path,
        content.len(),
        site.name,
        if restart_service {
            " & restarted service"
        } else {
            ""
        }
    ))
}

pub fn list_site_files_safe(
    site: &SiteConfig,
    rel_dir: &str,
    real: bool,
) -> Result<Vec<mpn_protocol::SiteFileEntry>, String> {
    site.validate().map_err(|e| e.to_string())?;
    if !mpn_protocol::is_safe_site_relative_dir(rel_dir) {
        return Err("Đường dẫn thư mục không hợp lệ.".into());
    }
    if !real {
        return Ok(Vec::new());
    }
    crate::site_files::list(site, rel_dir)
}

pub fn read_site_file_safe(
    site: &SiteConfig,
    rel_path: &str,
    real: bool,
) -> Result<(String, String, u64), String> {
    site.validate().map_err(|e| e.to_string())?;
    if !mpn_protocol::is_safe_site_relative_file_path(rel_path) {
        return Err("Đường dẫn tệp không hợp lệ.".into());
    }
    if !real {
        return Err("A live root helper is required to read site files".into());
    }
    let bytes = crate::site_files::read(site, rel_path)?
        .ok_or_else(|| format!("Không tìm thấy tệp '{rel_path}'."))?;
    let size = bytes.len() as u64;
    let sha256 = crate::site_files::digest(&bytes);
    let text = String::from_utf8(bytes)
        .map_err(|_| "Tệp nhị phân không hỗ trợ mở trong trình soạn thảo văn bản.".to_string())?;
    Ok((text, sha256, size))
}

pub fn delete_site_file_safe(
    site: &SiteConfig,
    rel_path: &str,
    real: bool,
) -> Result<String, String> {
    site.validate().map_err(|e| e.to_string())?;
    if !mpn_protocol::is_safe_site_relative_file_path(rel_path) {
        return Err(format!("Unsafe relative file path: {}", rel_path));
    }
    if !real {
        return Err("A live root helper is required to delete site files".into());
    }
    crate::site_files::call(site, "delete", rel_path, "0600", &[])?;
    Ok(format!("Deleted '{}' from site '{}'", rel_path, site.name))
}

pub fn remove_site_transactional(
    site: &SiteConfig,
    purge_files: bool,
    real: bool,
) -> Result<Vec<String>, String> {
    site.validate().map_err(|e| e.to_string())?;
    let mut logs = Vec::new();
    if !real {
        logs.push(format!(
            "[DRY-RUN] Validated removal of site '{}' (purge_files={})",
            site.name, purge_files
        ));
        return Ok(logs);
    }

    let compose_dir = format!("{}/{}", COMPOSE_ROOT, site.name);
    let compose_path = format!("{}/docker-compose.yml", compose_dir);
    let has_web_slots = crate::web_rollout::installed(&site.name);
    let rolling = has_web_slots && crate::web_rollout::active_generation(&site.name)?.is_some();
    if !rolling && Path::new(&compose_path).exists() {
        let project = format!("mpn-{}", site.name);
        let cli = crate::docker_sock::resolve_docker_cli();
        run_cmd_checked(
            &cli,
            &["compose", "-p", &project, "-f", &compose_path, "rm", "--stop", "--force"],
        )?;
        if !has_web_slots {
            fs::remove_dir_all(&compose_dir).map_err(|e| e.to_string())?;
        }
        logs.push(format!("Removed Compose stack {}", project));
    }

    let unit = systemd_unit_name(site);
    let unit_path = format!("/etc/systemd/system/{}", unit);
    if Path::new(&unit_path).exists() {
        run_cmd_checked("systemctl", &["stop", &unit])?;
        run_cmd_checked("systemctl", &["disable", &unit])?;
        fs::remove_file(&unit_path).map_err(|e| e.to_string())?;
        run_cmd_checked("systemctl", &["daemon-reload"])?;
        logs.push(format!("Removed systemd unit {}", unit));
    }

    let env_file = crate::runtime::systemd::service_environment_path(&site.name);
    match fs::remove_file(&env_file) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Failed removing the private service environment: {e}")),
    }

    if let RuntimeConfig::Php { version, .. } = &site.runtime {
        let pool_path = format!("/etc/php/{}/fpm/pool.d/{}.conf", version, site.name);
        if Path::new(&pool_path).exists() {
            fs::remove_file(&pool_path).map_err(|e| e.to_string())?;
            run_cmd_checked(
                "systemctl",
                &["reload", &format!("php{}-fpm.service", version)],
            )?;
            logs.push(format!("Removed PHP-FPM pool {}", pool_path));
        }
    }

    let mut snapshot = TransactionalFileSnapshot::new();
    let nginx_conf = format!("/etc/nginx/conf.d/{}.conf", site.name);
    let waf_conf = format!("{}/site-{}.conf", crate::security::WAF_SITE_DIR, site.name);
    snapshot
        .remove_with_backup(&nginx_conf)
        .and_then(|_| snapshot.remove_with_backup(&format!("{nginx_conf}.stopped")))
        .and_then(|_| snapshot.remove_with_backup(&format!("/etc/mpn/php-fpm/{}.conf", site.name)))
        .and_then(|_| snapshot.remove_with_backup(&waf_conf))
        .map_err(|e| format!("Failed removing Nginx/WAF configs: {}", e))?;

    if let Err(err) = run_cmd_checked("nginx", &["-t"])
        .and_then(|_| run_cmd_checked("systemctl", &["reload", "nginx"]))
    {
        snapshot.rollback_all()?;
        return Err(format!(
            "Rolled back site removal because Nginx reload failed: {}",
            err
        ));
    }
    if has_web_slots {
        crate::web_rollout::remove(&site.name, rolling)?;
        logs.push(format!("Removed the managed web containers for '{}'", site.name));
    }
    logs.push(format!("Removed Nginx & WAF configs for '{}'", site.name));

    if purge_files && crate::site_binding::managed_layout(site) {
        if Path::new(&site.root_dir).exists() {
            crate::release_source::purge(site)?;
            logs.push(format!("Purged site directory {}", site.root_dir));
        }
        let log_dir = format!("/var/log/mpn/sites/{}", site.name);
        if fs::symlink_metadata(&log_dir).is_ok_and(|m| m.is_dir()) {
            let _ = fs::remove_dir_all(&log_dir);
        }
        let expected_home = format!("/home/{}", site.system_user);
        if site.system_user.starts_with("site_")
            && site.root_dir == format!("{expected_home}/www")
        {
            let _ = Command::new("pkill")
                .args(["-TERM", "-u", &site.system_user])
                .status();
            if crate::root_helper::lookup_uid(&site.system_user).is_some() {
                let _ = Command::new("userdel").arg(&site.system_user).output();
            }
            if fs::symlink_metadata(&expected_home).is_ok_and(|m| m.is_dir()) {
                fs::remove_dir_all(&expected_home).map_err(|e| e.to_string())?;
                logs.push(format!("Removed managed home directory {expected_home}"));
            }
        }
    }

    Ok(logs)
}

fn run_as_owner_checked(
    owner: &str,
    dir: &str,
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
) -> Result<(), String> {
    let workdir = if Path::new(dir).exists() { dir } else { "/" };
    let out = owner_command(owner, workdir, program, envs)
        .args(args)
        .output()
        .map_err(|e| format!("Lỗi chạy `{}` (user {}): {}", program, owner, e))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Lệnh `{} {}` (user {}) thất bại: {}",
            program,
            args.join(" "),
            owner,
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

#[cfg(test)]
#[path = "executor/local-git-update.rs"]
mod local_git_update;

#[cfg(test)]
#[path = "executor/native-build-tests.rs"]
mod native_build_tests;

#[cfg(test)]
mod transaction_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn failed_nginx_test_restores_old_config() {
        // Isolate PATH in a test subprocess. Neither nginx nor systemctl touches the host.
        let marker = "MPN_TEST_ROLLBACK_FIXTURE";
        if let Ok(dir) = std::env::var(marker) {
            let file = Path::new(&dir).join("site.conf");
            fs::write(&file, b"working").unwrap();
            let plan = ExecutionPlan {
                site_name: "fixture".into(),
                runtime_kind: "static".into(),
                summary: String::new(),
                generated_nginx_vhost: String::new(),
                generated_php_fpm_pool: None,
                generated_systemd_unit: None,
                generated_docker_compose: None,
                steps: vec![
                    PlanStep::WriteConfigFile {
                        path: file.display().to_string(),
                        content: "candidate".into(),
                        mode: "0644".into(),
                        description: "fixture".into(),
                    },
                    PlanStep::ValidateAndReloadNginx {
                        test_cmd: "nginx -t".into(),
                        reload_cmd: "".into(),
                    },
                ],
            };
            let error = execute_plan_transactional(&plan, true).unwrap_err();
            assert!(error.contains("fixture rejects config"), "{error}");
            assert_eq!(fs::read(file).unwrap(), b"working");
            return;
        }
        let dir = std::env::temp_dir().join(format!("mpn-nginx-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let nginx = dir.join("nginx");
        fs::write(
            &nginx,
            "#!/bin/sh\necho 'fixture rejects config' >&2\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&nginx, fs::Permissions::from_mode(0o700)).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "executor::transaction_tests::failed_nginx_test_restores_old_config",
            ])
            .env("PATH", &dir)
            .env(marker, &dir)
            .output()
            .unwrap();
        fs::remove_dir_all(dir).unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stdout)
        );
    }
}
