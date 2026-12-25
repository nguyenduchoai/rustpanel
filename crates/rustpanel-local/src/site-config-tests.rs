use super::helper::site;
use mpn_protocol::{local_site, IsolationEngine, NodePackageManager, RuntimeConfig};

#[test]
fn proxies_use_a_dedicated_loopback_application_port() {
    let mut s = site("web-api", "api.example.com", 18099);
    assert_eq!(s.system_user, "site_web_api");
    assert_eq!(local_site::service_port(&s), Some(18099));
    assert!(local_site::validate(&s).is_ok());
    for invalid in [
        "http://localhost:18099",
        "http://127.0.0.1:018099",
        "http://127.0.0.1:8443/panel/",
        "http://127.0.0.1:2000?query",
        "http://127.0.0.1:22",
        "https://example.com",
        "http://127.0.0.1:3306",
        "http://example.com@127.0.0.1:2000",
    ] {
        s.runtime = RuntimeConfig::Proxy {
            upstream_url: invalid.into(),
            pass_websocket: true,
        };
        assert!(local_site::validate(&s).is_err(), "{invalid}");
    }
}

#[test]
fn validated_site_uses_canonical_identity_and_a_credential_free_source() {
    let mut s = site("web-api", "api.example.com", 18099);
    s.runtime = RuntimeConfig::Static {
        spa_fallback: false,
    };
    s.codebase.git_branch = "main".into();
    // Static & PHP allow blank/upload sites without a Git repository
    assert!(local_site::validate(&s).is_ok());
    for source in [
        "https://user:password@example.com/org/web.git",
        "http://example.com/org/web.git",
        "https://example.com/org/web.git?token=password",
        "git@-evil:org/web.git",
        "git@localhost:org/web.git",
        "git@github.com:../etc/passwd",
    ] {
        s.codebase.git_repo_url = Some(source.into());
        let err = local_site::validate(&s).unwrap_err();
        assert!(!err.contains("password"));
    }
    s.codebase.git_repo_url = Some("git@github.com:org/private-app.git".into());
    assert!(local_site::validate(&s).is_ok());
    s.codebase.git_repo_url = Some("https://example.com/group/web.git".into());
    assert!(local_site::validate(&s).is_ok());
    let mut changed = s.clone();
    changed.custom_vhost = Some(String::new());
    assert!(local_site::validate(&changed).is_err());
    changed = s.clone();
    changed.root_dir = "/home/site_other/www".into();
    assert!(local_site::validate(&changed).is_err());
    changed = s.clone();
    changed.isolation = IsolationEngine::DockerCompose;
    assert!(local_site::validate(&changed).is_err());
    changed = s.clone();
    changed.hostnames.push(changed.hostnames[0].clone());
    assert!(local_site::validate(&changed).is_err());
    s.runtime = RuntimeConfig::Node {
        version: "22".into(),
        package_manager: NodePackageManager::Npm,
        build_script: Some("build:prod".into()),
        entry_script: "server.js".into(),
        internal_port: 18001,
        memory_mb: 256,
        env_vars: Default::default(),
    };
    // Compiled/managed app runtimes still require a Git repository
    let mut node_no_git = s.clone();
    node_no_git.codebase.git_repo_url = None;
    assert!(local_site::validate(&node_no_git).is_err());
    assert!(local_site::validate(&s).is_ok());
    if let RuntimeConfig::Node { env_vars, .. } = &mut s.runtime {
        env_vars.insert("PASSWORD".into(), "private-example".into());
    }
    assert!(!local_site::validate(&s)
        .unwrap_err()
        .contains("private-example"));
}
