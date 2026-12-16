use super::*;
use mpn_protocol::{CodebaseConfig, SslMode, WafMode};
use std::collections::BTreeMap;

fn manifests(runtime: RuntimeConfig) -> (String, String) {
    let site = SiteConfig {
        name: "sample".into(),
        system_user: "site_sample".into(),
        root_dir: "/home/site_sample/www".into(),
        hostnames: vec!["app.example.test".into()],
        runtime,
        isolation: IsolationEngine::DockerCompose,
        codebase: CodebaseConfig::default(),
        ssl_mode: SslMode::None,
        speed_boost: false,
        custom_vhost: None,
        waf_mode: WafMode::Off,
        nginx_options: Default::default(),
    };
    let web = WebService {
        service: "app-blue",
        container: "mpn-sample.blue",
        generation: "dc1ae9d7-b9cd-42f6-a48c-49a0f6e1114b",
        published_port: 48000,
        root: "/home/site_sample/.rustpanel-releases/test",
        mounts: &[],
    };
    (
        render_docker_compose(&site).unwrap().unwrap(),
        render_compose(&site, Some(&web)).unwrap().unwrap(),
    )
}

#[test]
fn source_builds_run_a_private_executable_while_sharing_compiler_caches() {
    let go = RuntimeConfig::Go {
        version: "1.24".into(),
        execution_mode: GoExecutionMode::BuildFromSource {
            package_path: ".".into(),
            cgo_enabled: false,
        },
        binary_name: "server".into(),
        runtime_args: vec![],
        internal_port: 18401,
        memory_mb: 256,
        env_vars: BTreeMap::new(),
    };
    let rust = RuntimeConfig::Rust {
        version: "stable".into(),
        execution_mode: RustExecutionMode::BuildFromSource {
            cargo_bin: Some("server".into()),
            features: vec![],
        },
        binary_name: "server".into(),
        runtime_args: vec![],
        internal_port: 18402,
        memory_mb: 512,
        env_vars: BTreeMap::new(),
    };
    for (runtime, cache) in [
        (go, "mpn-gocache:/go/pkg/mod"),
        (rust, "mpn-target-sample:/cargo-target"),
    ] {
        let (legacy, rolling) = manifests(runtime);
        assert!(rolling.contains("exec /tmp/rustpanel-bin/server"));
        assert!(rolling.contains(cache));
        assert!(!rolling.contains(".mpn-bin/server"));
        assert!(legacy.contains(".mpn-bin/server"));
    }
}

#[test]
fn rolling_python_gives_uv_a_private_project_environment_by_default() {
    let python = |env_vars| RuntimeConfig::Python {
        version: "3.12".into(),
        runner_mode: PythonRunnerMode::UvicornAsgi,
        app_target: "main:app".into(),
        workers: 1,
        auto_install_deps: true,
        internal_port: 18403,
        memory_mb: 256,
        env_vars,
    };
    let (legacy, rolling) = manifests(python(BTreeMap::new()));
    assert!(rolling.contains("UV_PROJECT_ENVIRONMENT: \"/opt/rustpanel/venv\""));
    assert!(!legacy.contains("UV_PROJECT_ENVIRONMENT"));
    let explicit = BTreeMap::from([("UV_PROJECT_ENVIRONMENT".into(), "/opt/manual-venv".into())]);
    let (_, custom) = manifests(python(explicit));
    assert_eq!(custom.matches("UV_PROJECT_ENVIRONMENT:").count(), 1);
    assert!(custom.contains("/opt/manual-venv"));
}
