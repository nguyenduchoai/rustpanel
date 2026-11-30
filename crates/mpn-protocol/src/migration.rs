use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Inventory of the specific export, written only once its streams have completed.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImportManifest {
    pub runtime: String,
    pub domain: String,
    pub databases: Vec<String>,
    pub files_sha256: String,
    /// Length of the uncompressed tar in transit, including padding.
    pub files_bytes: u64,
    pub database_sha256: Vec<String>,
    pub database_bytes: Vec<u64>,
    pub file_count: u64,
    pub file_payload_bytes: u64,
    pub database_tables: Vec<BTreeMap<String, u64>>,
}

pub const MAX_IMPORT_BYTES: u64 = 8 * 1024 * 1024 * 1024;

impl ImportManifest {
    pub fn validate(&self) -> Result<(), String> {
        let safe_identifier = |s: &str| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
        };
        let digest = |s: &str| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit());
        let databases = match self.runtime.as_str() {
            "static" | "php" => 0,
            "wordpress" => 1,
            _ => return Err("Unsupported imported application runtime".into()),
        };
        if !crate::site::is_valid_hostname(&self.domain)
            || self.databases.len() != databases
            || self.database_sha256.len() != databases
            || self.database_bytes.len() != databases
            || self.database_tables.len() != databases
            || !self.databases.iter().all(|s| safe_identifier(s))
            || !digest(&self.files_sha256)
            || !self.database_sha256.iter().all(|s| digest(s))
            || self.file_count == 0
            || self.file_count > 100_000
            || self.files_bytes == 0
            || self.files_bytes > MAX_IMPORT_BYTES
            || self.file_payload_bytes > self.files_bytes
            || self
                .database_bytes
                .iter()
                .any(|&n| n == 0 || n > MAX_IMPORT_BYTES - self.files_bytes)
            || self.database_tables.iter().any(|tables| {
                tables.is_empty()
                    || tables.len() > 4096
                    || !tables.keys().all(|s| safe_identifier(s))
            })
        {
            return Err("Invalid size, identifier or checksum in website export manifest".into());
        }
        Ok(())
    }
}
