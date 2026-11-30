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
    }
}
