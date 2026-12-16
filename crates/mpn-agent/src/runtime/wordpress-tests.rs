use super::{apache_files_only, CORE_PATH};
use crate::executor::build_site_plan_with_import;
use mpn_protocol::{CodebaseConfig, IsolationEngine, RuntimeConfig, SiteConfig, SslMode, WafMode};
use std::fs;
use std::process::Command;

fn site(runtime: RuntimeConfig) -> SiteConfig {
    SiteConfig {
        name: "editor".into(),
        system_user: "site_editor".into(),
        root_dir: "/home/site_editor/www".into(),
        hostnames: vec!["editor.example.org".into()],
        runtime,
        isolation: IsolationEngine::NativeSystemd,
        codebase: CodebaseConfig::default(),
        ssl_mode: SslMode::None,
        speed_boost: false,
        custom_vhost: None,
        waf_mode: WafMode::On,
        nginx_options: Default::default(),
    }
}
fn php(preset: Option<&str>) -> SiteConfig {
    site(RuntimeConfig::Php {
        version: "8.3".into(),
        app_preset: preset.map(Into::into),
        extensions: vec![],
        composer_install: false,
        php_ini_overrides: Default::default(),
        max_children: 5,
    })
}
fn imported() -> SiteConfig {
    site(RuntimeConfig::Proxy {
        upstream_url: "http://127.0.0.1:8080".into(),
        pass_websocket: false,
    })
}

#[test]
fn managed_wordpress_routes_only_core_reads_and_preserves_dynamic_waf_and_connection_limits() {
    for isolation in [
        IsolationEngine::NativeSystemd,
        IsolationEngine::DockerCompose,
    ] {
        let mut wp = php(Some("wordpress"));
        wp.isolation = isolation;
        wp.speed_boost = true;
        let vhost = build_site_plan_with_import(&wp, false)
            .unwrap()
            .generated_nginx_vhost;
        assert!(vhost.contains("try_files $uri =404;"));
        assert!(vhost.find(CORE_PATH).unwrap() < vhost.find("location ~*").unwrap());
        assert!(vhost.contains("fastcgi_pass") && vhost.contains("site-editor*.conf;"));
    }
    let vhost = build_site_plan_with_import(&imported(), true)
        .unwrap()
        .generated_nginx_vhost;
    assert!(vhost.contains("proxy_pass http://127.0.0.1:8080$uri;"));
    assert!(vhost.contains("if ($request_method !~ ^(GET|HEAD)$)"));
    assert!(vhost.contains("include /etc/nginx/xgo-snippets/ratelimit*.conf;"));
    let origin = apache_files_only();
    assert!(origin.contains(CORE_PATH) && origin.contains("FallbackResource disabled"));
    assert!(origin.contains("SetHandler default-handler"));
    for other in [imported(), php(None), php(Some("laravel"))] {
        assert!(!build_site_plan_with_import(&other, false)
            .unwrap()
            .generated_nginx_vhost
            .contains("wordpress-core-read"));
    }
}

#[test]
#[ignore = "runs real Nginx and the pinned WordPress Apache image using Docker"]
fn serves_real_core_assets_through_nginx_and_keeps_front_controller_protected() {
    let temp = std::env::temp_dir().join(format!("rp-core-route-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&temp).unwrap();
    fs::write(temp.join("apache-core.conf"), apache_files_only()).unwrap();
    fs::write(
        temp.join("apache-site.conf"),
        include_str!("../imported_site/php.conf"),
    )
    .unwrap();
    fs::write(
        temp.join("zone.conf"),
        include_str!("wordpress-core-rate-zone.conf"),
    )
    .unwrap();
    fs::write(
        temp.join("limit.conf"),
        include_str!("wordpress-core-rate-limit.conf"),
    )
    .unwrap();
    fs::write(
        temp.join("site.conf"),
        build_site_plan_with_import(&imported(), true)
            .unwrap()
            .generated_nginx_vhost,
    )
    .unwrap();
    fs::write(
        temp.join("native.conf"),
        build_site_plan_with_import(&php(Some("wordpress")), false)
            .unwrap()
            .generated_nginx_vhost,
    )
    .unwrap();
    let status = Command::new("python3")
        .args(["-I", "-c", include_str!("wordpress-routing-check.py")])
        .arg(&temp)
        .status();
    fs::remove_dir_all(temp).unwrap();
    assert!(status.unwrap().success());
}
