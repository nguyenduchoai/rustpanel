use mpn_protocol::{RuntimeConfig, SiteConfig, SslMode, ValidationError};

pub fn render_nginx_vhost(site: &SiteConfig) -> Result<String, ValidationError> {
    render_vhost(site, None, false)
}

pub(crate) fn render_vhost(
    site: &SiteConfig,
    web: Option<(u16, &str, &str)>,
    imported_wordpress: bool,
) -> Result<String, ValidationError> {
    render_release_vhost(site, web.map(|(port, root, _)| (port, root)), web.map(|(_, _, generation)| generation), imported_wordpress)
}

pub(crate) fn render_release_vhost(
    site: &SiteConfig,
    web: Option<(u16, &str)>,
    generation: Option<&str>,
    imported_wordpress: bool,
) -> Result<String, ValidationError> {
    site.validate()?;

    if let Some(custom) = &site.custom_vhost {
        if !custom.trim().is_empty() {
            return Ok(custom.clone());
        }
    }

    let route_marker = crate::site_lifecycle::site_marker(&site.name);
    let generation_header = generation.map_or_else(String::new, |token| {
        format!("    add_header X-MPN-Generation {token} always;\n    proxy_hide_header X-MPN-Generation;\n    fastcgi_hide_header X-MPN-Generation;\n")
    });
    let server_names = site.hostnames.join(" ");
    let wordpress = super::wordpress::locations(&site.runtime, imported_wordpress);
    let tls_enabled = !matches!(site.ssl_mode, SslMode::None);
    let mut blocks = Vec::new();

    if tls_enabled {
        blocks.push(format!(
            "server {{\n\
             \x20   listen 80;\n\
             \x20   listen [::]:80;\n\
             \x20   server_name {server_names};\n\n\
             \x20   location ^~ /.well-known/acme-challenge/ {{\n\
             \x20       root /var/lib/mpn/acme;\n\
             \x20   }}\n\n\
             \x20   location / {{\n\
             \x20       return 301 https://$host$request_uri;\n\
             \x20   }}\n\
             }}"
        ));
    }

    let cert_dir = crate::site_lifecycle::cert_dir(&site.name, &site.ssl_mode);
    let listen_directives = if tls_enabled {
        format!(
            "    listen 443 ssl;\n\
             \x20   listen [::]:443 ssl;\n\
             \x20   ssl_certificate {cert_dir}/fullchain.pem;\n\
             \x20   ssl_certificate_key {cert_dir}/privkey.pem;\n\
             \x20   ssl_protocols TLSv1.2 TLSv1.3;",
            cert_dir = cert_dir
        )
    } else {
        "    listen 80;\n    listen [::]:80;".to_string()
    };

    let speed_snippet = if site.speed_boost {
        "\n    gzip on;\n\
         \x20   gzip_types text/plain text/css application/json application/javascript image/svg+xml;\n\
         \x20   location ~* \\.(?:css|js|jpg|jpeg|gif|png|ico|webp|woff2)$ {\n\
         \x20       expires 30d;\n\
         \x20       add_header Cache-Control \"public, immutable\";\n\
         \x20   }\n"
    } else {
        ""
    };

    let public_suffix = if matches!(&site.runtime,RuntimeConfig::Php {app_preset:Some(p),..} if p=="laravel")
        || site.nginx_options.rewrite_preset.as_deref() == Some("laravel")
    {
        "/public"
    } else {
        ""
    };
    let max_upload_mb = site.nginx_options.max_upload_mb.unwrap_or(64);
    let redirect_snippet = match site.nginx_options.redirect_host.as_deref() {
        Some("to_www") => {
            if let Some(primary) = site.hostnames.first() {
                if !primary.starts_with("www.") {
                    format!(
                        "\n    if ($host = {primary}) {{\n        return 301 $scheme://www.{primary}$request_uri;\n    }}\n"
                    )
                } else {
                    String::new()
                }
            } else {
                String::new()
            }
        }
        Some("to_non_www") => {
            if let Some(primary) = site.hostnames.first() {
                let bare = primary.strip_prefix("www.").unwrap_or(primary);
                format!(
                    "\n    if ($host = www.{bare}) {{\n        return 301 $scheme://{bare}$request_uri;\n    }}\n"
                )
            } else {
                String::new()
            }
        }
        _ => String::new(),
    };
    let mut extra_proxy_snippet = String::new();
    for rule in &site.nginx_options.extra_proxy_paths {
        let ws = if rule.pass_websocket {
            "\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";"
        } else {
            ""
        };
        extra_proxy_snippet.push_str(&format!(
            "\n    location ^~ {path} {{\n\
             \x20       proxy_pass {upstream};\n\
             \x20       proxy_http_version 1.1;\n\
             \x20       proxy_set_header Host $host;\n\
             \x20       proxy_set_header X-Real-IP $remote_addr;\n\
             \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
             \x20       proxy_set_header X-Forwarded-Proto $scheme;{ws}\n\
             \x20   }}\n",
            path = rule.path.trim(),
            upstream = rule.upstream_url,
        ));
    }
    let rewrite_preset = site.nginx_options.rewrite_preset.as_deref().unwrap_or("");
    let routing_snippet = match &site.runtime {
        RuntimeConfig::Static { spa_fallback } => {
            let fallback = if *spa_fallback || rewrite_preset == "spa" {
                "/index.html"
            } else {
                "=404"
            };
            format!(
                "    index index.html index.htm;\n\
                 \x20   location / {{\n\
                 \x20       try_files $uri $uri/ {fallback};\n\
                 \x20   }}"
            )
        }
        RuntimeConfig::Php { .. } => {
            let (script_root, socket) =
                if site.isolation == mpn_protocol::IsolationEngine::DockerCompose {
                    (
                        if public_suffix.is_empty() {
                            "/var/www/html"
                        } else {
                            "/var/www/html/public"
                        },
                        format!("/opt/mpn/php-sockets/{}/fpm.sock", site.name),
                    )
                } else {
                    ("$document_root", format!("/run/php/php-{}.sock", site.name))
                };
            let php_try = match rewrite_preset {
                "wordpress" => "/index.php?$args",
                "php_clean" => "$uri.php?$query_string",
                _ => "/index.php?$query_string",
            };
            format!(
                "    index index.php index.html;\n\
             \x20   location / {{\n\
             \x20       try_files $uri $uri/ {php_try};\n\
             \x20   }}\n\n\
             \x20   location ~ \\.php$ {{\n\
             \x20       include fastcgi_params;\n\
             \x20       fastcgi_param SCRIPT_FILENAME {script_root}$fastcgi_script_name;\n\
             \x20       fastcgi_pass unix:{socket};\n\
             \x20   }}",
            )
        }
        RuntimeConfig::Node { internal_port, .. }
        | RuntimeConfig::Python { internal_port, .. }
        | RuntimeConfig::Go { internal_port, .. }
        | RuntimeConfig::Rust { internal_port, .. } => format!(
            "    location / {{\n\
             \x20       proxy_pass http://127.0.0.1:{internal_port};\n\
             \x20       proxy_http_version 1.1;\n\
             \x20       proxy_set_header Host $host;\n\
             \x20       proxy_set_header X-Real-IP $remote_addr;\n\
             \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
             \x20       proxy_set_header X-Forwarded-Proto $scheme;\n\
             \x20       proxy_set_header Upgrade $http_upgrade;\n\
             \x20       proxy_set_header Connection \"upgrade\";\n\
             \x20   }}",
            internal_port = web.map_or(*internal_port, |(port, _)| port)
        ),
        RuntimeConfig::Proxy {
            upstream_url,
            pass_websocket,
        } => {
            let ws_headers = if *pass_websocket {
                "\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";"
            } else {
                ""
            };
            format!(
                "    location / {{\n\
                 \x20       proxy_pass {upstream_url};\n\
                 \x20       proxy_http_version 1.1;\n\
                 \x20       proxy_set_header Host $host;\n\
                 \x20       proxy_set_header X-Real-IP $remote_addr;\n\
                 \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
                 \x20       proxy_set_header X-Forwarded-Proto $scheme;{ws_headers}\n\
                 \x20   }}"
            )
        }
    };

    blocks.push(format!(
        "server {{\n\
         {listen_directives}\n\
         \x20   server_name {server_names};\n\
         \x20   root {root_dir}{public_suffix};\n    disable_symlinks if_not_owner from=$document_root;\n\n\
         \x20   access_log /var/log/mpn/sites/{name}/access.log;\n\
         \x20   error_log /var/log/mpn/sites/{name}/error.log warn;\n\n\
         {generation_header}\x20   add_header X-MPN-Route {route_marker} always;\n\
         \x20   proxy_hide_header X-MPN-Route;\n\
         \x20   fastcgi_hide_header X-MPN-Route;\n\
         \x20   server_tokens off;\n\
         \x20   client_max_body_size {max_upload_mb}m;\n\
         \x20   # WAF ModSecurity + OWASP CRS (file chỉ tồn tại khi bật WAF cho site)\n\
         \x20   include /etc/nginx/xgo-waf/site-{name}*.conf;\n\
         \x20   # Giới hạn tần suất request theo IP (chống flood / brute-force)\n\
         \x20   include /etc/nginx/xgo-snippets/ratelimit*.conf;\n\n\
         \x20   add_header X-Frame-Options \"SAMEORIGIN\" always;\n\
         \x20   add_header X-Content-Type-Options \"nosniff\" always;\n\
         \x20   add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n\
         {redirect_snippet}{wordpress}{speed_snippet}{extra_proxy_snippet}\n\
         {routing_snippet}\n\n\
         \x20   location ~ /\\.(?!well-known) {{\n\
         \x20       deny all;\n\
         \x20   }}\n\
         }}\n",
        name = site.name,
        root_dir = web.map_or(site.root_dir.as_str(), |(_, root)| root)
    ));

    Ok(blocks.join("\n\n"))
}

#[cfg(test)]
mod nginx_options_tests {
    use super::*;
    use mpn_protocol::{IsolationEngine, ProxyPathRule, SiteNginxOptions, WafMode};

    #[test]
    fn renders_structured_nginx_options_safely() {
        let site = SiteConfig {
            name: "shop".into(),
            system_user: "site_shop".into(),
            root_dir: "/home/site_shop/www".into(),
            hostnames: vec!["shop.example.com".into()],
            runtime: RuntimeConfig::Php {
                version: "8.3".into(),
                app_preset: None,
                extensions: vec![],
                composer_install: false,
                php_ini_overrides: Default::default(),
                max_children: 5,
            },
            isolation: IsolationEngine::NativeSystemd,
            codebase: Default::default(),
            ssl_mode: SslMode::Custom,
            speed_boost: true,
            custom_vhost: None,
            waf_mode: WafMode::Off,
            nginx_options: SiteNginxOptions {
                rewrite_preset: Some("laravel".into()),
                redirect_host: Some("to_non_www".into()),
                max_upload_mb: Some(256),
                extra_proxy_paths: vec![ProxyPathRule {
                    path: "/api/".into(),
                    upstream_url: "http://127.0.0.1:8080".into(),
                    pass_websocket: true,
                }],
            },
        };
        let conf = render_nginx_vhost(&site).expect("valid structured options");
        assert!(conf.contains("client_max_body_size 256m;"));
        assert!(conf.contains("root /home/site_shop/www/public;"));
        assert!(conf.contains("if ($host = www.shop.example.com)"));
        assert!(conf.contains("location ^~ /api/"));
        assert!(conf.contains("proxy_pass http://127.0.0.1:8080;"));
        assert!(conf.contains("ssl_certificate /etc/mpn/certs/shop/fullchain.pem;"));

        let mut bad = site.clone();
        bad.nginx_options.extra_proxy_paths[0].upstream_url = "http://169.254.169.254:80".into();
        assert!(render_nginx_vhost(&bad).is_err());
    }
}
