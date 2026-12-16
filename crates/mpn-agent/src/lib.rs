mod atomic_file;
#[path = "plan-preview.rs"]
pub mod plan_preview;
pub mod cloudflare_tunnel;
pub mod cron;
pub mod databases;
pub mod docker_sock;
pub mod executor;
mod local_ownership;
mod imported_site;
mod operation_journal;
mod release_source;
pub mod root_client;
pub mod root_helper;
pub mod runtime;
pub mod runtime_installer;
pub mod security;
pub mod security_triage;
mod backups;
mod site_binding;
pub mod site_files;
mod site_lifecycle;
pub mod site_logs;
pub mod system_tools;
pub mod telemetry;
mod web_rollout;
pub mod tls_pin;

pub use executor::{
    build_site_plan, control_site_service_exec, delete_site_file_safe, execute_plan_transactional,
    is_real_system_execution, list_site_files_safe, read_site_file_safe, remove_site_transactional,
    write_site_file_safe, TransactionalFileSnapshot,
};
pub use runtime::{
    compose::render_docker_compose,
    nginx::render_nginx_vhost,
    php::render_php_fpm_pool,
    systemd::{render_systemd_unit, systemd_unit_name},
};
pub use telemetry::collect_local_telemetry;

/// Account executing this process, independent of shell commands or PATH.
pub fn current_uid() -> u32 {
    // SAFETY: geteuid takes no pointers and has no failure case.
    unsafe { libc::geteuid() }
}

pub fn is_effective_root() -> bool {
    current_uid() == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpn_protocol::{
        CodebaseConfig, GoExecutionMode, IsolationEngine, NodePackageManager, PlanStep,
        PythonRunnerMode, RuntimeConfig, SiteConfig, SslMode,
    };
    use std::collections::BTreeMap;

    #[test]
    fn test_build_go_and_python_plans() {
        let go_site = SiteConfig {
            name: "payment-gw".to_string(),
            system_user: "site_pay".to_string(),
            root_dir: "/home/site_pay/www".to_string(),
            hostnames: vec!["pay.example.com".to_string()],
            runtime: RuntimeConfig::Go {
                version: "1.24".to_string(),
                execution_mode: GoExecutionMode::BuildFromSource {
                    package_path: "./cmd/gateway".to_string(),
                    cgo_enabled: false,
                },
                binary_name: "pay-gw".to_string(),
                runtime_args: vec!["-env=prod".to_string()],
                internal_port: 19001,
                memory_mb: 512,
                env_vars: BTreeMap::new(),
            },
            isolation: IsolationEngine::NativeSystemd,
            codebase: CodebaseConfig {
                git_repo_url: Some("https://github.com/example/pay-gw.git".to_string()),
                git_branch: "main".to_string(),
                post_deploy_script: None,
                current_commit: None,
            },
            ssl_mode: SslMode::LetsEncrypt,
            speed_boost: true,
            custom_vhost: None,
            waf_mode: mpn_protocol::WafMode::On,
            nginx_options: Default::default(),
        };

        let plan = build_site_plan(&go_site).expect("Go plan should succeed");
        assert!(plan
            .generated_nginx_vhost
            .contains("proxy_pass http://127.0.0.1:19001;"));
        assert!(plan
            .steps
            .iter()
            .any(|s| matches!(s, PlanStep::SyncGitCodebase { .. })));
        let unit = plan
            .generated_systemd_unit
            .expect("Go site must have systemd unit");
        assert!(unit.contains("ExecStart=/home/site_pay/www/.mpn-bin/pay-gw -env=prod"));
        assert!(unit.contains("MemoryMax=512M"));

        let py_site = SiteConfig {
            name: "ml-service".to_string(),
            system_user: "site_ml".to_string(),
            root_dir: "/home/site_ml/www".to_string(),
            hostnames: vec!["ml.example.com".to_string()],
            runtime: RuntimeConfig::Python {
                version: "3.12".to_string(),
                runner_mode: PythonRunnerMode::GunicornUvicornWorker,
                app_target: "app.server:app".to_string(),
                workers: 4,
                auto_install_deps: true,
                internal_port: 19002,
                memory_mb: 1024,
                env_vars: BTreeMap::new(),
            },
            isolation: IsolationEngine::NativeSystemd,
            codebase: CodebaseConfig::default(),
            ssl_mode: SslMode::LetsEncrypt,
            speed_boost: true,
            custom_vhost: None,
            waf_mode: mpn_protocol::WafMode::On,
            nginx_options: Default::default(),
        };

        let py_plan = build_site_plan(&py_site).expect("Python plan should succeed");
        let py_unit = py_plan
            .generated_systemd_unit
            .expect("Python site must have systemd unit");
        assert!(
            py_unit.contains("uvicorn.workers.UvicornWorker --bind 127.0.0.1:19002 --workers 4")
        );
    }

    #[test]
    fn test_php_composer_and_node_build_pipeline() {
        let php_site = SiteConfig {
            name: "laravel-erp".to_string(),
            system_user: "site_erp".to_string(),
            root_dir: "/home/site_erp/www".to_string(),
            hostnames: vec!["erp.example.com".to_string()],
            runtime: RuntimeConfig::Php {
                version: "8.4".to_string(),
                app_preset: Some("laravel".to_string()),
                extensions: vec!["redis".to_string(), "intl".to_string(), "gd".to_string()],
                composer_install: true,
                php_ini_overrides: BTreeMap::new(),
                max_children: 16,
            },
            isolation: IsolationEngine::NativeSystemd,
            codebase: CodebaseConfig {
                git_repo_url: Some("https://github.com/example/erp.git".to_string()),
                git_branch: "production".to_string(),
                post_deploy_script: Some("php8.4 artisan migrate --force".to_string()),
                current_commit: None,
            },
            ssl_mode: SslMode::LetsEncrypt,
            speed_boost: true,
            custom_vhost: None,
            waf_mode: mpn_protocol::WafMode::On,
            nginx_options: Default::default(),
        };

        let php_plan = build_site_plan(&php_site).expect("PHP Laravel plan should succeed");
        assert!(php_plan
            .generated_systemd_unit
            .as_ref()
            .unwrap()
            .contains("/etc/mpn/php-fpm/laravel-erp.conf"));
        assert!(php_plan
            .generated_nginx_vhost
            .contains("/home/site_erp/www/public"));
        let certificate = php_plan
            .steps
            .iter()
            .position(|s| matches!(s, PlanStep::EnsureSiteCertificate { .. }))
            .unwrap();
        let vhost=php_plan.steps.iter().position(|s|matches!(s,PlanStep::WriteConfigFile{path,..} if path.starts_with("/etc/nginx/conf.d/"))).unwrap();
        assert!(certificate < vhost);
        assert!(matches!(
            php_plan.steps.last(),
            Some(PlanStep::VerifySiteHealth { tls: true, .. })
        ));
        assert!(crate::site_binding::managed_layout(&php_site));
        let mut alternate = php_site.clone();
        alternate.root_dir = "/opt/mpn/sites/laravel-erp/www".into();
        assert!(crate::site_binding::managed_layout(&alternate));
        alternate.root_dir = "/opt/mpn/sites/other-project/www".into();
        assert!(!crate::site_binding::managed_layout(&alternate));
        assert!(php_plan
            .steps
            .iter()
            .any(|s| matches!(s, PlanStep::EnsurePhpExtensions { .. })));
        assert!(php_plan
            .steps
            .iter()
            .any(|s| matches!(s, PlanStep::RunComposerInstall { .. })));
        assert!(php_plan
            .steps
            .iter()
            .any(|s| matches!(s, PlanStep::RunPostDeployHook { .. })));

        let node_site = SiteConfig {
            name: "nextjs-portal".to_string(),
            system_user: "site_next".to_string(),
            root_dir: "/home/site_next/www".to_string(),
            hostnames: vec!["next.example.com".to_string()],
            runtime: RuntimeConfig::Node {
                version: "22".to_string(),
                package_manager: NodePackageManager::Pnpm,
                build_script: Some("build".to_string()),
                entry_script: ".next/standalone/server.js".to_string(),
                internal_port: 13099,
                memory_mb: 1024,
                env_vars: BTreeMap::new(),
            },
            isolation: IsolationEngine::NativeSystemd,
            codebase: CodebaseConfig::default(),
            ssl_mode: SslMode::LetsEncrypt,
            speed_boost: true,
            custom_vhost: None,
            waf_mode: mpn_protocol::WafMode::On,
            nginx_options: Default::default(),
        };

        let node_plan = build_site_plan(&node_site).expect("Node build plan should succeed");
        assert!(node_plan
            .steps
            .iter()
            .any(|s| matches!(s, PlanStep::RunNodeBuildScript { .. })));
    }

    #[test]
    fn test_docker_compose_bind_mount_plans() {
        let go_site = SiteConfig {
            name: "docker-go".to_string(),
            system_user: "site_dgo".to_string(),
            root_dir: "/opt/mpn/sites/docker-go/www".to_string(),
            hostnames: vec!["dgo.example.com".to_string()],
            runtime: RuntimeConfig::Go {
                version: "1.24".to_string(),
                execution_mode: GoExecutionMode::BuildFromSource {
                    package_path: ".".to_string(),
                    cgo_enabled: false,
                },
                binary_name: "dgo".to_string(),
                runtime_args: vec![],
                internal_port: 18111,
                memory_mb: 256,
                env_vars: BTreeMap::new(),
            },
            isolation: IsolationEngine::DockerCompose,
            codebase: CodebaseConfig::default(),
            ssl_mode: SslMode::LetsEncrypt,
            speed_boost: true,
            custom_vhost: None,
            waf_mode: mpn_protocol::WafMode::On,
            nginx_options: Default::default(),
        };

        let plan = build_site_plan(&go_site).expect("Docker Go plan should succeed");
        assert!(plan
            .steps
            .iter()
            .any(|s| matches!(s, PlanStep::RolloutComposeWeb { .. })));
        let compose = plan
            .generated_docker_compose
            .expect("Should generate docker-compose.yml");
        assert!(compose.contains("image: golang:1.24-alpine"));
        assert!(compose.contains("/opt/mpn/sites/docker-go/www:/app"));
        assert!(compose.contains("127.0.0.1:18111:18111"));

        let php_site = SiteConfig {
            name: "docker-php".to_string(),
            system_user: "site_dphp".to_string(),
            root_dir: "/opt/mpn/sites/docker-php/www".to_string(),
            hostnames: vec!["dphp.example.com".to_string()],
            runtime: RuntimeConfig::Php {
                version: "8.4".to_string(),
                app_preset: Some("wordpress".to_string()),
                extensions: vec!["redis".to_string()],
                composer_install: false,
                php_ini_overrides: BTreeMap::new(),
                max_children: 8,
            },
            isolation: IsolationEngine::DockerCompose,
            codebase: CodebaseConfig::default(),
            ssl_mode: SslMode::LetsEncrypt,
            speed_boost: true,
            custom_vhost: None,
            waf_mode: mpn_protocol::WafMode::On,
            nginx_options: Default::default(),
        };

        let php_plan = build_site_plan(&php_site).expect("Docker PHP plan should succeed");
        let php_compose = php_plan
            .generated_docker_compose
            .expect("PHP Docker Compose expected");
        assert!(php_compose.contains("image: php:8.4-fpm-alpine"));
        assert!(php_compose.contains("/opt/mpn/sites/docker-php/www:/var/www/html"));
        assert!(php_compose.contains("/opt/mpn/php-sockets/docker-php:/run/mpn-php"));
        assert!(php_plan
            .generated_nginx_vhost
            .contains("unix:/opt/mpn/php-sockets/docker-php/fpm.sock"));
        assert!(php_plan.steps.iter().any(
            |s| matches!(s,PlanStep::ConfigureContainerPhp{site_name,..} if site_name=="docker-php")
        ));
    }

    #[tokio::test]
    async fn root_helper_roundtrip_over_real_unix_socket() {
        use crate::root_client::call_root;
        use mpn_protocol::{IsolationEngine, RootRequest, SecurityOp, WafMode};
        use std::os::unix::fs::PermissionsExt;
        use std::time::Duration;

        let dir = std::env::temp_dir().join(format!("xgo-root-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("root.sock").to_string_lossy().to_string();
        let sock_srv = sock.clone();
        tokio::spawn(async move {
            let _ = crate::root_helper::run_root_helper(&sock_srv).await;
        });
        for _ in 0..100 {
            if std::path::Path::new(&sock).exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if !crate::is_effective_root() {
            let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "socket phải chỉ chủ sở hữu truy cập");
        }

        let pong = call_root(&sock, &RootRequest::Ping, Duration::from_secs(5)).await.unwrap();
        assert!(pong.ok && pong.message == "pong");

        // mpn-root tự kiểm tra lại SiteConfig — user `root` bị từ chối dù Agent gửi lên
        let mut bad = SiteConfig {
            name: "demo-site".into(),
            system_user: "root".into(),
            root_dir: "/home/site_demo/www".into(),
            hostnames: vec!["demo.example.com".into()],
            runtime: RuntimeConfig::Static { spa_fallback: false },
            isolation: IsolationEngine::NativeSystemd,
            codebase: CodebaseConfig::default(),
            ssl_mode: SslMode::None,
            speed_boost: false,
            custom_vhost: None,
            waf_mode: WafMode::On,
            nginx_options: Default::default(),
        };
        let r = call_root(
            &sock,
            &RootRequest::DeploySite {
                site: bad.clone(),
                dotenv_content: None,
                dotenv_expected_sha256: None,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(!r.ok && r.message.contains("từ chối"), "{}", r.message);

        // custom_vhost độc hại (proxy tới docker.sock) bị chặn
        bad.system_user = "site_demo".into();
        bad.custom_vhost =
            Some("server { location / { proxy_pass http://unix:/var/run/docker.sock:/; } }".into());
        let r = call_root(
            &sock,
            &RootRequest::DeploySite {
                site: bad.clone(),
                dotenv_content: None,
                dotenv_expected_sha256: None,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(!r.ok, "custom_vhost nguy hiểm phải bị chặn");

        // A preview can be rendered locally, but a disabled root helper cannot acknowledge a deployment.
        bad.custom_vhost = None;
        let r = call_root(
            &sock,
            &RootRequest::DeploySite {
                site: bad.clone(),
                dotenv_content: None,
                dotenv_expected_sha256: None,
            },
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        assert!(!r.ok && r.message.contains("Live root helper"));
        let plan = build_site_plan(&bad).unwrap();
        assert!(plan.steps.iter().any(|s| matches!(
            s,
            PlanStep::ConfigureWaf {
                mode: WafMode::On,
                ..
            }
        )));
        assert!(plan
            .generated_nginx_vhost
            .contains("include /etc/nginx/xgo-waf/site-demo-site*.conf;"));
        assert!(plan
            .generated_nginx_vhost
            .contains("include /etc/nginx/xgo-snippets/ratelimit*.conf;"));

        // Lệnh bảo mật với tham số độc hại bị chặn ngay
        let r = call_root(
            &sock,
            &RootRequest::Security { op: SecurityOp::FirewallBlockIp { ip: "1.2.3.4; reboot".into() } },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(!r.ok);

        // Dữ liệu rác không làm sập root helper
        {
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            let mut s = tokio::net::UnixStream::connect(&sock).await.unwrap();
            s.write_all(b"{not json}\n").await.unwrap();
            let mut line = String::new();
            BufReader::new(s).read_line(&mut line).await.unwrap();
            assert!(line.contains("\"ok\":false"));
        }
        let still_alive = call_root(&sock, &RootRequest::Ping, Duration::from_secs(5)).await.unwrap();
        assert!(still_alive.ok);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn post_deploy_and_builds_drop_to_site_user() {
        let cmd = crate::executor::owner_command("site_demo", "/tmp", "sh", &[]);
        let prog = format!("{:?}", cmd);
        if cfg!(target_os = "linux") && crate::is_effective_root() {
            assert!(prog.contains("runuser") && prog.contains("site_demo"));
        } else {
            assert!(prog.contains("\"sh\""));
        }
        assert!(prog.contains("HOME") && prog.contains("/home/site_demo"));
        assert!(!crate::runtime_installer::validate_runtime_label("rust-stable").is_err());
    }

    #[test]
    fn test_build_rust_prebuilt_and_cargo_plans_and_self_update_validation() {
        use mpn_protocol::RustExecutionMode;

        // 1. Docker Compose Prebuilt Binary (Low-RAM debian:bookworm-slim)
        let prebuilt_site = SiteConfig {
            name: "axum-edge".to_string(),
            system_user: "site_axum".to_string(),
            root_dir: "/opt/mpn/sites/axum-edge/www".to_string(),
            hostnames: vec!["edge.example.com".to_string()],
            runtime: RuntimeConfig::Rust {
                version: "stable".to_string(),
                execution_mode: RustExecutionMode::PrebuiltBinary {
                    relative_binary_path: "bin/axum-edge".to_string(),
                },
                binary_name: "axum-edge".to_string(),
                runtime_args: vec!["--workers=2".to_string()],
                internal_port: 18088,
                memory_mb: 128,
                env_vars: BTreeMap::new(),
            },
            isolation: IsolationEngine::DockerCompose,
            codebase: CodebaseConfig::default(),
            ssl_mode: SslMode::LetsEncrypt,
            speed_boost: true,
            custom_vhost: None,
            waf_mode: mpn_protocol::WafMode::On,
            nginx_options: Default::default(),
        };
        let p_plan = build_site_plan(&prebuilt_site).expect("Docker Rust prebuilt plan");
        assert!(p_plan.generated_nginx_vhost.contains("proxy_pass http://127.0.0.1:18088;"));
        let p_compose = p_plan.generated_docker_compose.expect("compose YAML expected");
        assert!(p_compose.contains("image: debian:bookworm-slim"));
        assert!(p_compose.contains("exec ./bin/axum-edge --workers=2"));
        assert!(p_compose.contains("127.0.0.1:18088:18088"));

        // 2. Native Systemd Cargo BuildFromSource
        let cargo_site = SiteConfig {
            name: "actix-core".to_string(),
            system_user: "site_actix".to_string(),
            root_dir: "/home/site_actix/www".to_string(),
            hostnames: vec!["core.example.com".to_string()],
            runtime: RuntimeConfig::Rust {
                version: "1.90".to_string(),
                execution_mode: RustExecutionMode::BuildFromSource {
                    cargo_bin: Some("actix_srv".to_string()),
                    features: vec!["postgres".to_string()],
                },
                binary_name: "actix-core".to_string(),
                runtime_args: vec![],
                internal_port: 18089,
                memory_mb: 1024,
                env_vars: BTreeMap::from([("RUST_LOG".to_string(), "warn".to_string())]),
            },
            isolation: IsolationEngine::NativeSystemd,
            codebase: CodebaseConfig::default(),
            ssl_mode: SslMode::LetsEncrypt,
            speed_boost: true,
            custom_vhost: None,
            waf_mode: mpn_protocol::WafMode::Off,
            nginx_options: Default::default(),
        };
        let c_plan = build_site_plan(&cargo_site).expect("Systemd Rust cargo plan");
        assert!(c_plan.steps.iter().any(|s| matches!(
            s,
            PlanStep::CompileRustApplication {
                rust_version,
                cargo_bin: Some(bin),
                ..
            } if rust_version == "1.90" && bin == "actix_srv"
        )));
        let c_unit = c_plan.generated_systemd_unit.expect("systemd unit expected");
        assert!(c_unit.contains("ExecStart=/home/site_actix/www/.mpn-bin/actix-core"));
        assert!(c_unit.contains("MemoryMax=1024M"));
        assert!(c_unit.contains("EnvironmentFile=/etc/mpn/service-env/"));
        assert!(!c_unit.contains("RUST_LOG=warn"));

        // 3. validate_runtime_label & execute_self_update dry-run + rejections
        assert_eq!(
            crate::runtime_installer::validate_runtime_label("rust-stable").unwrap(),
            ("rust", "stable".to_string())
        );
        assert_eq!(
            crate::runtime_installer::validate_runtime_label("python-3.12 (uv)").unwrap(),
            ("python-uv", "3.12".to_string())
        );
        assert!(crate::runtime_installer::validate_runtime_label("rm -rf /").is_err());

        let good_sha = "a".repeat(64);
        let ok = crate::runtime_installer::execute_self_update(
            "https://cloud.xgo.com.vn/api/agent/binary?arch=x86_64",
            &good_sha,
            "0.2.0",
            false,
        );
        assert!(ok.is_ok(), "{:?}", ok);
        assert!(crate::runtime_installer::execute_self_update(
            "https://cloud.xgo.com.vn/api/agent/binary",
            "bad-sha",
            "0.2.0",
            false
        )
        .is_err());
        assert!(crate::runtime_installer::execute_self_update(
            "http://evil.example/bin",
            &good_sha,
            "0.2.0",
            false
        )
        .is_err());
    }
}
