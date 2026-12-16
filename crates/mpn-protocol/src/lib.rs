pub mod backup;
pub mod cloudflare;
pub mod cron;
pub mod database;
pub mod docker;
pub mod fm;
pub mod local_site;
pub mod migration;
pub mod plan;
pub mod root;
pub mod security;
pub mod site;
pub mod system;
pub mod tunnel;

pub use backup::{BackupAction, BackupSnapshot};
pub use cloudflare::{
    is_valid_tunnel_hostname, is_valid_tunnel_token, validate_quick_target_url,
    CloudflareTunnelOp, CloudflareTunnelStatus,
};
pub use cron::{
    is_valid_cron_id, is_valid_cron_schedule, is_valid_cron_user, CronJob, CronOp, CronRunResult,
};
pub use database::{
    is_valid_db_identifier, is_valid_db_password, DatabaseEngine, DatabaseEngineStatus,
    DatabaseInfo, DatabaseOp, DatabaseOverview,
};
pub use docker::{
    validate_user_compose_security, DockerContainerInfo, DockerContainerStats, DockerEngineStatus,
    DockerImageInfo, DockerNetworkInfo, DockerOp, DockerStackInfo, DockerVolumeInfo,
    IsolationEngine,
};
pub use fm::{
    is_safe_site_relative_dir, is_safe_site_relative_file_path, is_site_credential_file,
    site_file_permissions, SiteFileEntry,
};
pub use migration::ImportManifest;
pub use plan::{ExecutionPlan, PlanStep};
pub use root::{
    HostServiceAction, RootRequest, RootResponse, SiteLogKind, ROOT_SOCKET_MAX_REQUEST_BYTES,
};
pub use security::{
    FirewallProto, MalwareScanScope, MalwareScanSummary, SecurityOp, SecurityOpError,
    SecurityPosture,
};
pub use site::{
    CodebaseConfig, GoExecutionMode, NodePackageManager, ProxyPathRule, PythonRunnerMode,
    RuntimeConfig, RustExecutionMode, SiteConfig, SiteNginxOptions, SslMode, ValidationError,
    WafMode, GO_VERSIONS, NODE_VERSIONS, PHP_APPS, PHP_EXTENSIONS, PHP_VERSIONS, PYTHON_VERSIONS,
    RUST_VERSIONS,
};
pub use system::{ProcessInfo, SshConfigSummary, SshKeyEntry, SwapSummary, SystemOp, SystemOverview};
pub use tunnel::{AgentToCloudMessage, CloudToAgentMessage, NodeTelemetry, ServiceAction};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn test_validate_go_source_build_site() {
        let mut env = BTreeMap::new();
        env.insert("GIN_MODE".to_string(), "release".to_string());

        let site = SiteConfig {
            name: "order-service".to_string(),
            system_user: "site_order".to_string(),
            root_dir: "/home/site_order/www".to_string(),
            hostnames: vec!["api.example.com".to_string()],
            runtime: RuntimeConfig::Go {
                version: "1.24".to_string(),
                execution_mode: GoExecutionMode::BuildFromSource {
                    package_path: "./cmd/server".to_string(),
                    cgo_enabled: false,
                },
                binary_name: "order-server".to_string(),
                runtime_args: vec!["--workers=4".to_string()],
                internal_port: 18080,
                memory_mb: 512,
                env_vars: env,
            },
            isolation: IsolationEngine::DockerCompose,
            codebase: CodebaseConfig {
                git_repo_url: Some("https://github.com/example/order-service.git".to_string()),
                git_branch: "main".to_string(),
                post_deploy_script: None,
                current_commit: Some("a1b2c3d".to_string()),
            },
            ssl_mode: SslMode::LetsEncrypt,
            speed_boost: true,
            custom_vhost: None,
            waf_mode: WafMode::Off,
            nginx_options: Default::default(),
        };

        assert!(site.validate().is_ok());
    }

    #[test]
    fn test_validate_python_fastapi_uvicorn_site() {
        let site = SiteConfig {
            name: "ai-worker".to_string(),
            system_user: "site_ai".to_string(),
            root_dir: "/home/site_ai/www".to_string(),
            hostnames: vec!["ai.example.com".to_string()],
            runtime: RuntimeConfig::Python {
                version: "3.12".to_string(),
                runner_mode: PythonRunnerMode::UvicornAsgi,
                app_target: "app.main:app".to_string(),
                workers: 4,
                auto_install_deps: true,
                internal_port: 18000,
                memory_mb: 1024,
                env_vars: BTreeMap::new(),
            },
            isolation: IsolationEngine::DockerCompose,
            codebase: CodebaseConfig::default(),
            ssl_mode: SslMode::LetsEncrypt,
            speed_boost: true,
            custom_vhost: None,
            waf_mode: WafMode::Off,
            nginx_options: Default::default(),
        };

        assert!(site.validate().is_ok());
    }

    #[test]
    fn test_reject_reserved_user_and_path_traversal() {
        let mut site = SiteConfig {
            name: "bad-site".to_string(),
            system_user: "root".to_string(),
            root_dir: "/home/root/www".to_string(),
            hostnames: vec!["example.com".to_string()],
            runtime: RuntimeConfig::Static {
                spa_fallback: false,
            },
            isolation: IsolationEngine::default(),
            codebase: CodebaseConfig::default(),
            ssl_mode: SslMode::None,
            speed_boost: false,
            custom_vhost: None,
            waf_mode: WafMode::Off,
            nginx_options: Default::default(),
        };
        assert!(matches!(
            site.validate(),
            Err(ValidationError::InvalidOrReservedUser(_))
        ));

        site.system_user = "site_ok".to_string();
        site.root_dir = "/home/site_ok/../etc/passwd".to_string();
        assert!(matches!(
            site.validate(),
            Err(ValidationError::UnsafePath(_))
        ));
    }

    #[test]
    fn test_safe_site_relative_file_path() {
        assert!(is_safe_site_relative_file_path(".env"));
        assert!(is_safe_site_relative_file_path("cmd/server/main.go"));
        assert!(is_safe_site_relative_file_path("public/index.php"));
        assert!(is_safe_site_relative_file_path(".gitignore"));
        assert!(is_safe_site_relative_file_path(".github/workflows/ci.yml"));

        assert!(!is_safe_site_relative_file_path("../etc/passwd"));
        assert!(!is_safe_site_relative_file_path("/etc/shadow"));
        assert!(!is_safe_site_relative_file_path(""));
        assert!(!is_safe_site_relative_file_path("src/"));
        assert!(!is_safe_site_relative_file_path(".git"));
        assert!(!is_safe_site_relative_file_path(".git/config"));
        assert!(!is_safe_site_relative_file_path(".git/hooks/pre-commit"));
        assert!(!is_safe_site_relative_file_path("sub/.git/HEAD"));
    }

    #[test]
    fn test_git_option_injection_and_custom_vhost_rejected() {
        let mut site = SiteConfig {
            name: "safe-site".to_string(),
            system_user: "site_safe".to_string(),
            root_dir: "/home/site_safe/www".to_string(),
            hostnames: vec!["safe.example.com".to_string()],
            runtime: RuntimeConfig::Static { spa_fallback: true },
            isolation: IsolationEngine::default(),
            codebase: CodebaseConfig {
                git_repo_url: Some("https://github.com/org/repo.git".into()),
                git_branch: "--upload-pack=touch /tmp/pwned".into(),
                post_deploy_script: None,
                current_commit: None,
            },
            ssl_mode: SslMode::None,
            speed_boost: false,
            custom_vhost: None,
            waf_mode: WafMode::Off,
            nginx_options: Default::default(),
        };
        assert!(site.validate().is_err(), "nhánh bắt đầu bằng '-' phải bị chặn");
        site.codebase.git_branch = "main".into();
        site.codebase.git_repo_url = Some("ssh://-oProxyCommand=id/x".into());
        assert!(site.validate().is_err());
        site.codebase.git_repo_url = Some("https://github.com/org/repo.git".into());
        assert!(site.validate().is_ok());
        for evil in [
            "load_module /tmp/evil.so;",
            "server { include /etc/shadow; }",
            "server { location / { proxy_pass http://unix:/run/mpn/root.sock; } }",
            "server { location /x { alias /root/; } }",
        ] {
            site.custom_vhost = Some(evil.into());
            assert!(site.validate().is_err(), "phải chặn custom_vhost: {}", evil);
        }
        site.custom_vhost = Some("server { listen 80; server_name safe.example.com; root /home/site_safe/www; }".into());
        assert!(site.validate().is_ok());
    }

    #[test]
    fn test_validate_rust_prebuilt_and_cargo_build_site() {
        let mut site = SiteConfig {
            name: "axum-api".to_string(),
            system_user: "site_axum".to_string(),
            root_dir: "/home/site_axum/www".to_string(),
            hostnames: vec!["rust.example.com".to_string()],
            runtime: RuntimeConfig::Rust {
                version: "stable".to_string(),
                execution_mode: RustExecutionMode::PrebuiltBinary {
                    relative_binary_path: "bin/axum-api".to_string(),
                },
                binary_name: "axum-api".to_string(),
                runtime_args: vec!["--workers=4".to_string()],
                internal_port: 18088,
                memory_mb: 256,
                env_vars: BTreeMap::from([("RUST_LOG".to_string(), "info".to_string())]),
            },
            isolation: IsolationEngine::DockerCompose,
            codebase: CodebaseConfig::default(),
            ssl_mode: SslMode::LetsEncrypt,
            speed_boost: true,
            custom_vhost: None,
            waf_mode: WafMode::Off,
            nginx_options: Default::default(),
        };
        assert!(site.validate().is_ok());

        // Cargo build mode + unsafe feature / args rejection
        site.runtime = RuntimeConfig::Rust {
            version: "1.90".to_string(),
            execution_mode: RustExecutionMode::BuildFromSource {
                cargo_bin: Some("api_server".to_string()),
                features: vec!["postgres".to_string()],
            },
            binary_name: "axum-api".to_string(),
            runtime_args: vec!["--host=0.0.0.0".to_string()],
            internal_port: 18089,
            memory_mb: 1024,
            env_vars: BTreeMap::new(),
        };
        assert!(site.validate().is_ok());

        site.runtime = RuntimeConfig::Rust {
            version: "1.90".to_string(),
            execution_mode: RustExecutionMode::BuildFromSource {
                cargo_bin: None,
                features: vec!["bad;rm -rf /".to_string()],
            },
            binary_name: "axum-api".to_string(),
            runtime_args: vec![],
            internal_port: 18089,
            memory_mb: 1024,
            env_vars: BTreeMap::new(),
        };
        assert!(site.validate().is_err());
    }
}
