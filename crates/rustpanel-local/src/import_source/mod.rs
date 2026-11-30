//! Read-only, pinned SSH imports from one administrator-selected VPS.
#[path = "host-key.rs"]
mod host_key;
mod ssh;
mod stream;

use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::IpAddr, path::Path};
use tokio::io::{AsyncReadExt, BufReader};
use tokio::time::{timeout, Duration};
use zeroize::Zeroizing;

pub use ssh::serve_askpass;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum SourcePanel {
    Aapanel,
    Cyberpanel,
}

impl SourcePanel {
    fn argument(self) -> &'static str {
        match self {
            Self::Aapanel => "aapanel",
            Self::Cyberpanel => "cyberpanel",
        }
    }
}

// Deliberately neither Debug nor Serialize: this only lives for the authorized request.
pub struct SourceConnection {
    pub host: IpAddr,
    pub port: u16,
    pub fingerprint: String,
    pub password: Zeroizing<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceSite {
    pub domain: String,
    pub aliases: Vec<String>,
    pub runtime: String,
    pub databases: Vec<String>,
    pub blockers: Vec<String>,
}

#[derive(Debug)]
pub struct ExportReceipt {
    pub site: SourceSite,
    pub files_sha256: String,
    pub files_bytes: u64,
    pub file_count: u64,
    pub file_bytes: u64,
    pub database_sha256: Vec<String>,
    pub database_bytes: Vec<u64>,
    pub database_tables: Vec<BTreeMap<String, u64>>,
}

pub(crate) fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub(crate) fn valid_db(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && ![
            "mysql",
            "sys",
            "information_schema",
            "performance_schema",
            "cyberpanel",
        ]
        .contains(&name.to_ascii_lowercase().as_str())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl SourceSite {
    fn check(&self) -> Result<(), String> {
        let unsupported_label = !self.blockers.is_empty()
            && !self.domain.is_empty()
            && self.domain.len() <= 253
            && self.domain.bytes().all(|c| {
                c.is_ascii_lowercase()
                    || c.is_ascii_digit()
                    || matches!(c, b'.' | b'*' | b'_' | b':' | b'-')
            });
        let safe = (valid_domain(&self.domain) || unsupported_label)
            && self.aliases.len() <= 128
            && self.aliases.iter().all(|name| valid_domain(name))
            && matches!(self.runtime.as_str(), "static" | "php" | "wordpress")
            && self.databases.len() <= 128
            && self.databases.iter().all(|name| valid_db(name))
            && self.blockers.len() <= 32
            && self
                .blockers
                .iter()
                .all(|text| text.len() <= 256 && !text.chars().any(char::is_control));
        if !safe {
            return Err("Danh sách website do VPS nguồn trả về không hợp lệ.".into());
        }
        Ok(())
    }
}

const READER: &str = concat!(
    include_str!("common.py"),
    "\n",
    include_str!("site-policy.py"),
    "\n",
    include_str!("aapanel-layout.py"),
    "\n",
    include_str!("panels.py"),
    "\n",
    include_str!("webroot.py"),
    "\n",
    include_str!("database.py"),
    "\n",
    include_str!("entry.py"),
);

pub async fn inventory(
    source: &SourceConnection,
    panel: SourcePanel,
) -> Result<Vec<SourceSite>, String> {
    timeout(Duration::from_secs(90), async {
        let mut ssh = ssh::Remote::open(source, panel, None).await?;
        let mut data = Vec::new();
        let mut out = ssh.stdout()?.take(1024 * 1024 + 1);
        out.read_to_end(&mut data)
            .await
            .map_err(|_| "Không nhận được danh sách website nguồn.")?;
        drop(out);
        if data.len() > 1024 * 1024 {
            return Err("Danh sách website nguồn lớn hơn 1 MiB.".into());
        }
        ssh.finish().await?;
        let sites: Vec<SourceSite> =
            serde_json::from_slice(&data).map_err(|_| "Danh sách website nguồn không hợp lệ.")?;
        if sites.len() > 1000 {
            return Err("VPS nguồn vượt giới hạn 1.000 website cho một lần đọc.".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for site in &sites {
            site.check()?;
            if !seen.insert(&site.domain) {
                return Err("Panel nguồn có nhiều website trùng tên miền.".into());
            }
        }
        Ok(sites)
    })
    .await
    .map_err(|_| "Đã hết thời gian chờ đọc danh sách website trên VPS nguồn.".to_string())?
}

pub async fn export(
    source: &SourceConnection,
    panel: SourcePanel,
    domain: &str,
    destination: &Path,
) -> Result<ExportReceipt, String> {
    if !valid_domain(domain) {
        return Err("Tên miền nguồn đã chọn không hợp lệ.".into());
    }
    stream::check_destination(destination)?;
    timeout(Duration::from_secs(4 * 3600), async {
        let mut ssh = ssh::Remote::open(source, panel, Some(domain)).await?;
        let mut out = BufReader::new(ssh.stdout()?);
        let staged = stream::receive(&mut out, domain, destination).await;
        drop(out);
        // A remote failure can arrive after a partial frame. Prefer its bounded,
        // typed error to a truncated-stream message. Never publish partial data.
        match staged {
            Ok(staged) => {
                ssh.finish().await?;
                staged.publish()
            }
            Err(error) if error.starts_with("Incomplete source") => {
                if let Ok(Err(reason)) = timeout(Duration::from_secs(2), ssh.finish()).await {
                    return Err(reason);
                }
                Err(error)
            }
            Err(error) => Err(error),
        }
    })
    .await
    .map_err(|_| "Đã dừng vì quá trình sao chép từ VPS nguồn kéo dài hơn bốn giờ.".to_string())?
}

#[cfg(test)]
mod tests;
