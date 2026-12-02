use mpn_protocol::ExecutionPlan;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::{fs, io, path::Path};

/// Previews from old agents may contain literal runtime variables. Seal the
/// parent before serving requests, including on upgrades without a new preview.
pub fn protect_existing(dir: &Path) -> io::Result<()> {
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
    {
        Ok(file) => file.set_permissions(fs::Permissions::from_mode(0o700)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn persist(dir: &Path, plan: &ExecutionPlan) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    protect_existing(dir)?;
    for (folder, filename, content) in [
        (
            "nginx",
            format!("{}.conf", plan.site_name),
            Some(&plan.generated_nginx_vhost),
        ),
        (
            "systemd",
            format!("mpn-app-{}.service", plan.site_name),
            plan.generated_systemd_unit.as_ref(),
        ),
        (
            "php-fpm",
            format!("{}.conf", plan.site_name),
            plan.generated_php_fpm_pool.as_ref(),
        ),
    ] {
        let subdir = dir.join(folder);
        let path = subdir.join(filename);
        if let Some(text) = content {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&subdir)?;
            crate::atomic_file::replace(&path, text.as_bytes(), 0o600)?;
        } else if let Err(e) = fs::remove_file(&path) {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e);
            }
        }
    }
    Ok(())
}
