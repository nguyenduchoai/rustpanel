use mpn_protocol::{RuntimeConfig, SiteConfig, ValidationError};

pub fn render_php_fpm_pool(site: &SiteConfig) -> Result<Option<String>, ValidationError> {
    site.validate()?;

    let RuntimeConfig::Php {
        php_ini_overrides,
        max_children,
        ..
    } = &site.runtime
    else {
        return Ok(None);
    };

    let children = (*max_children).clamp(2, 128);
    let allowed = if let Some(bank) = std::path::Path::new(&site.root_dir).parent().filter(|p| p.file_name().is_some_and(|n| n == ".rustpanel-releases")) {
        format!("{}:{}/original:{}/shared", site.root_dir, bank.display(), bank.display())
    } else { site.root_dir.clone() };
    let mut lines = vec![
        "[global]".into(),
        format!("pid = /run/php/mpn-{}.pid", site.name),
        format!("error_log = /var/log/mpn/sites/{}/php-fpm.log", site.name),
        format!("[{}]", site.name),
        format!("user = {}", site.system_user),
        format!("group = {}", site.system_user),
        format!("listen = /run/php/php-{}.sock", site.name),
        "listen.owner = www-data".to_string(),
        "listen.group = www-data".to_string(),
        "listen.mode = 0660".to_string(),
        "pm = ondemand".to_string(),
        format!("pm.max_children = {}", children),
        "pm.process_idle_timeout = 10s".to_string(),
        "pm.max_requests = 500".to_string(),
        format!("chdir = {}", site.root_dir),
        format!(
            "php_admin_value[open_basedir] = {}:/tmp:/usr/share/php",
            allowed
        ),
        format!(
            "php_admin_value[upload_tmp_dir] = /home/{}/tmp",
            site.system_user
        ),
        format!(
            "php_admin_value[session.save_path] = /home/{}/tmp",
            site.system_user
        ),
    ];

    for (k, v) in php_ini_overrides {
        lines.push(format!("php_admin_value[{}] = {}", k, v));
    }
    lines.push(String::new());

    Ok(Some(lines.join("\n")))
}
