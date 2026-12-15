use serde::{Deserialize, Serialize};

pub const BACKUP_FORMAT_VERSION: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BackupAction {
    Backup,
    Restore { snapshot: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSnapshot {
    pub id: String,
    pub time: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverySnapshot {
    pub profile: String,
    pub site: String,
    pub owner: uuid::Uuid,
    pub snapshot: String,
}

impl RecoverySnapshot {
    pub fn valid(&self) -> bool {
        valid_profile(&self.profile)
            && crate::site::is_valid_site_name(&self.site)
            && self.site.len() <= 27
            && !self.owner.is_nil()
            && valid_snapshot(&self.snapshot)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub site: String,
    pub owner: uuid::Uuid,
    pub id: String,
    pub time: String,
    /// Older archives have no capability tag. The helper reads their metadata before claiming a target.
    #[serde(default)]
    pub full_site: Option<bool>,
}

#[derive(Serialize, Deserialize)]
pub struct RecoveryCheck {
    pub full_site: bool,
    pub target_available: bool,
}

/// Profiles are directory names provisioned by the VPS administrator.
pub fn valid_profile(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id.as_bytes()[0].is_ascii_lowercase()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn valid_snapshot(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Safe remote name inside `rclone.conf` (e.g. `remote`, `gdrive`, `onedrive`).
pub fn valid_rclone_remote(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Relative folder path inside Google Drive / OneDrive / S3 root (no `..`, no control chars).
pub fn valid_cloud_folder(folder: &str) -> bool {
    let trimmed = folder.trim().trim_matches('/');
    if trimmed.is_empty() || trimmed.len() > 160 {
        return false;
    }
    if trimmed.starts_with('-')
        || trimmed
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | ':' | '"' | '\'' | '`' | '$' | ';' | '|'))
    {
        return false;
    }
    trimmed
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupProfileSummary {
    pub name: String,
    /// `"local"`, `"s3"`, `"rest"`, `"gdrive"`, `"onedrive"`, or `"rclone"`
    pub kind: String,
    /// Safe display destination (never contains secrets/tokens).
    pub target: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupEngineStatus {
    pub rustic_installed: bool,
    pub rustic_version: Option<String>,
    pub rclone_installed: bool,
    pub rclone_version: Option<String>,
    pub profiles: Vec<BackupProfileSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BackupStorageConfig {
    Local {
        #[serde(default)]
        path: Option<String>,
    },
    S3 {
        endpoint: String,
        region: String,
        bucket: String,
        #[serde(default)]
        root: Option<String>,
        access_key_id: String,
        secret_access_key: String,
    },
    Gdrive {
        token_json: String,
        folder_path: String,
        #[serde(default)]
        root_folder_id: Option<String>,
        #[serde(default)]
        team_drive: Option<String>,
        #[serde(default)]
        client_id: Option<String>,
        #[serde(default)]
        client_secret: Option<String>,
    },
    Onedrive {
        token_json: String,
        folder_path: String,
        #[serde(default)]
        drive_id: Option<String>,
        #[serde(default)]
        drive_type: Option<String>,
        #[serde(default)]
        client_id: Option<String>,
        #[serde(default)]
        client_secret: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum BackupProfileOp {
    Status,
    InstallRustic,
    InstallRclone,
    UpsertProfile {
        name: String,
        config: BackupStorageConfig,
        #[serde(default)]
        encryption_password: Option<String>,
        #[serde(default = "default_init_repository")]
        init_repository: bool,
    },
    TestProfile {
        name: String,
    },
    DeleteProfile {
        name: String,
    },
}

fn default_init_repository() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_profile_names_and_complete_snapshot_ids() {
        assert!(valid_profile("office-nas-2"));
        for id in ["", "s3:bucket", "a/../b", "-p", "a.toml"] {
            assert!(!valid_profile(id));
        }
        assert!(valid_snapshot(&"da01".repeat(16)));
        for id in ["latest", "ab12", &"A".repeat(64), &"g".repeat(64)] {
            assert!(!valid_snapshot(id));
        }
        assert!(valid_rclone_remote("remote"));
        assert!(valid_rclone_remote("gdrive_1"));
        assert!(!valid_rclone_remote(""));
        assert!(!valid_rclone_remote("-bad"));
        assert!(!valid_rclone_remote("a:b"));

        assert!(valid_cloud_folder("RustPanelBackups"));
        assert!(valid_cloud_folder("backups/vps-hn-01"));
        assert!(!valid_cloud_folder(""));
        assert!(!valid_cloud_folder("../etc"));
        assert!(!valid_cloud_folder("ok/../../bad"));
        assert!(!valid_cloud_folder("-flag"));
        assert!(!valid_cloud_folder("a\nb"));
    }
}
