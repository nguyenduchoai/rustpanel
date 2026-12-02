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
    {
        "/public"
    } else {
        ""
    };
    let routing_snippet = match &site.runtime {
        RuntimeConfig::Static { spa_fallback } => {
            let fallback = if *spa_fallback { "/index.html" } else { "=404" };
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
            format!(
                "    index index.php index.html;\n\
             \x20   location / {{\n\
             \x20       try_files $uri $uri/ /index.php?$query_string;\n\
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
         \x20   client_max_body_size 64m;\n\
         \x20   # WAF ModSecurity + OWASP CRS (file chỉ tồn tại khi bật WAF cho site)\n\
         \x20   include /etc/nginx/xgo-waf/site-{name}*.conf;\n\
         \x20   # Giới hạn tần suất request theo IP (chống flood / brute-force)\n\
         \x20   include /etc/nginx/xgo-snippets/ratelimit*.conf;\n\n\
         \x20   add_header X-Frame-Options \"SAMEORIGIN\" always;\n\
         \x20   add_header X-Content-Type-Options \"nosniff\" always;\n\
         \x20   add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n\
         {wordpress}{speed_snippet}\n\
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
