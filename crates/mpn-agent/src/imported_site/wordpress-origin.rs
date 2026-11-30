//! Upgrade an existing v0.3.0 import using its managed, root-owned Compose project.
//! Adding one read-only mount changes only the web service configuration. The original
//! Apache config, website files, credentials, database service and volume stay in place.
use super::containers::Project;
use std::fs;
use std::os::unix::fs::MetadataExt;

const APACHE: &str = "      - './apache.conf:/etc/apache2/conf-enabled/zz-rustpanel.conf:ro'\n";
pub(super) const ASSETS: &str = "      - './wordpress-core.conf:/etc/apache2/conf-enabled/zzz-rustpanel-wordpress-core.conf:ro'\n";

impl Project<'_> {
    pub(super) fn install_core_file(&self) -> Result<(), String> {
        let config = crate::runtime::wordpress::apache_files_only();
        let drop_in = self.dir.join("wordpress-core.conf");
        match fs::symlink_metadata(&drop_in) {
            Ok(m)
                if m.is_file()
                    && m.uid() == crate::current_uid()
                    && m.mode() & 0o022 == 0
                    && m.len() == config.len() as u64
                    && fs::read(&drop_in).map_err(|e| e.to_string())? == config.as_bytes() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                crate::atomic_file::replace(&drop_in, config.as_bytes(), 0o444)
                    .map_err(|e| e.to_string())?;
            }
            _ => return Err("The WordPress core Apache policy was customized".into()),
        }
        Ok(())
    }

    /// Returns the previous Compose bytes only if a legacy web service needs to be recreated.
    pub(super) fn configure_core_files(&self) -> Result<Option<String>, String> {
        let path = self.dir.join("compose.yaml");
        let m = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if !m.is_file()
            || m.uid() != crate::current_uid()
            || m.mode() & 0o022 != 0
            || m.len() > 65536
        {
            return Err("Invalid root-owned import Compose specification".into());
        }
        let compose = fs::read_to_string(&path).map_err(|e| e.to_string())?;
        if compose.matches(APACHE).count() != 1
            || !compose.contains("      - database:/var/lib/mysql\n")
        {
            return Err(
                "The imported WordPress Compose layout was changed; check the managed web service"
                    .into(),
            );
        }
        self.install_core_file()?;
        if compose.contains(&format!("{APACHE}{ASSETS}")) {
            return Ok(None);
        }
        if compose.contains("wordpress-core.conf") {
            return Err("An existing Apache mount conflicts with the WordPress core policy".into());
        }
        let new = compose.replace(APACHE, &format!("{APACHE}{ASSETS}"));
        crate::atomic_file::replace(&path, new.as_bytes(), 0o600).map_err(|e| e.to_string())?;
        Ok(Some(compose))
    }
}
