//! The frontend and the imported Apache origin must agree on which URLs can only be files.
//! Restrict directories, filename variants and extensions to public WordPress core assets.
use mpn_protocol::RuntimeConfig;

const CORE_PATH: &str = concat!(
    r"^/(?:wp-admin/(?:css|images|js)|wp-includes/(?:assets|blocks|build|css|fonts|images|js))/",
    r"(?!.*\.(?i:php[0-9]*|phtml|phar|inc|sql|bak|old|ini|log|conf|env|pem|key|p12|pfx|jks|keystore)(?:[./]|$))",
    r"(?:[A-Za-z0-9_@-]+(?:\.[A-Za-z0-9_@-]+)*/)*[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*",
    r"\.(?:css|js|mjs|gif|ico|jpe?g|png|svg|webp|woff2?|ttf)$"
);

pub(crate) fn apache_files_only() -> String {
    // No .htaccess, PHP handlers, PATH_INFO, directory indexes or front-controller fallback
    // in this location. The host does not need read access to the private import directory.
    format!(
        r#"<Directory "/var/www/html">
    Options -FollowSymLinks -SymLinksIfOwnerMatch
</Directory>
<Directory "/var/www/html/wp-content">
    Options +SymLinksIfOwnerMatch
</Directory>
<LocationMatch "{CORE_PATH}">
    <If "%{{REQUEST_METHOD}} == 'GET' || %{{REQUEST_METHOD}} == 'HEAD'">
        SetHandler default-handler
        FallbackResource disabled
        AcceptPathInfo Off
        DirectoryIndex disabled
        Options None
        ErrorDocument 404 "RustPanel core file not found."
        <If "! -f %{{REQUEST_FILENAME}}">
            RedirectMatch 404 "^"
        </If>
    </If>
</LocationMatch>
"#
    )
}

pub(crate) fn locations(runtime: &RuntimeConfig, imported_wordpress: bool) -> String {
    let (read, write) = match runtime {
        RuntimeConfig::Php { app_preset: Some(preset), .. } if preset == "wordpress" => (
            "disable_symlinks on from=$document_root;\n        try_files $uri =404;".into(),
            "try_files $uri $uri/ /index.php?$query_string;".into(),
        ),
        RuntimeConfig::Proxy { upstream_url, .. } if imported_wordpress => (
            // Send only the matched, normalized ASCII filename. Cache-busting query strings
            // never need to be forwarded to a static origin.
            format!("proxy_pass {upstream_url}$uri;\n        proxy_set_header Host $host;\n        proxy_set_header X-Forwarded-Proto $scheme;"),
            format!("proxy_pass {upstream_url};\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;"),
        ),
        _ => return String::new(),
    };
    // Dispatch before Nginx's preaccess phase. The internal named location preserves
    // the original request method and inherits the same dynamic bucket as login and REST.
    format!(
        r#"    location ~ "{CORE_PATH}" {{
        error_page 418 = @rustpanel_wp_core_write;
        if ($request_method !~ ^(GET|HEAD)$) {{ return 418; }}
        include /etc/nginx/xgo-snippets/wordpress-core-read*.conf;
        {read}
    }}
    location @rustpanel_wp_core_write {{
        {write}
    }}
"#
    )
}

#[cfg(test)]
#[path = "wordpress-tests.rs"]
mod tests;
