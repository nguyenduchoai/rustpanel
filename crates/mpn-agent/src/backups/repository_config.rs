use reqwest::Url;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    path::{Component, Path},
};

const INVALID: &str =
    "Profile sao lưu chỉ nhận cấu hình kho local, HTTPS REST hoặc S3 theo hướng dẫn RustPanel.";
const HTTP_OPTIONS: &[&str] = &[
    "http-cacert",
    "http-tls-client-cert",
    "http-connect-timeout",
    "http-read-timeout",
    "timeout",
    "retry",
];
const S3_OPTIONS: &[&str] = &[
    "endpoint",
    "region",
    "bucket",
    "root",
    "access_key_id",
    "secret_access_key",
    "session_token",
    "enable_virtual_host_style",
    "connections",
];

// Native rustic profiles also support includes, hooks and source filters. The Panel exports an
// entire site, so only repository settings can be applied to its backup and recovery commands.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    repository: Destination,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    repository: String,
    #[serde(default)]
    options: BTreeMap<String, String>,
}

fn https(url: &str, basic_auth: bool) -> bool {
    Url::parse(url).is_ok_and(|u| {
        u.scheme() == "https"
            && u.has_host()
            && u.query().is_none()
            && u.fragment().is_none()
            && (basic_auth || (u.username().is_empty() && u.password().is_none()))
    })
}

fn clean_path(path: &Path) -> bool {
    path.components()
        .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

impl Destination {
    fn valid(&self) -> bool {
        let path = Path::new(&self.repository);
        if path.is_absolute() {
            return path.parent().is_some() && clean_path(path) && self.options.is_empty();
        }
        let s3 = self.repository == "opendal:s3";
        if !s3
            && !self
                .repository
                .strip_prefix("rest:")
                .is_some_and(|url| https(url, true))
        {
            return false;
        }
        if !self.options.iter().all(|(k, v)| {
            (HTTP_OPTIONS.contains(&k.as_str()) || s3 && S3_OPTIONS.contains(&k.as_str()))
                && !v.is_empty()
                && !v.chars().any(char::is_control)
        }) {
            return false;
        }
        if !s3 {
            return true;
        }
        ["bucket", "region", "access_key_id", "secret_access_key"]
            .iter()
            .all(|k| self.options.contains_key(*k))
            && self
                .options
                .get("endpoint")
                .is_none_or(|endpoint| https(endpoint, false))
            && self
                .options
                .get("root")
                .is_none_or(|root| clean_path(Path::new(root)))
    }
}

pub(super) fn validate(dir: &Path, content: &str) -> Result<(), String> {
    let cfg: Profile = toml::from_str(content).map_err(|_| INVALID)?;
    if !cfg.repository.valid() {
        return Err(INVALID.into());
    }
    let local = Path::new(&cfg.repository.repository);
    if local.is_absolute() {
        // A site user must not be able to substitute a symlink beneath a root-run local backend.
        super::profile::trusted_directories(local)
            .map_err(|_| "Kho local cần được gắn tại một thư mục do root quản lý.")?;
    }
    // Certificate paths are consumed by an elevated HTTP client. Private client identities
    // stay next to the target profile; the system CA store can also be selected explicitly.
    for key in ["http-cacert", "http-tls-client-cert"] {
        let Some(path) = cfg.repository.options.get(key).map(Path::new) else {
            continue;
        };
        let client = key == "http-tls-client-cert";
        let system_ca = !client && path == Path::new("/etc/ssl/certs/ca-certificates.crt");
        if !path.is_absolute() || !clean_path(path) || (!system_ca && path.parent() != Some(dir)) {
            return Err(INVALID.into());
        }
        let permissions = fs::symlink_metadata(path).map_err(|_| INVALID)?;
        if !permissions.is_file()
            || permissions.uid() != 0
            || permissions.nlink() != 1
            || permissions.mode() & (if client { 0o077 } else { 0o022 }) != 0
        {
            return Err(INVALID.into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const DIR: &str = "/etc/rustpanel/backups/office";
    #[test]
    fn accepts_only_storage_settings_and_verified_remote_transports() {
        let allowed="[repository]\nrepository='rest:https://user:password@backup.example.org/repo/'\n[repository.options]\nretry='1'";
        assert!(validate(Path::new(DIR), allowed).is_ok());
        let s3="[repository]\nrepository='opendal:s3'\n[repository.options]\nbucket='example'\nregion='auto'\nroot='/site'\nendpoint='https://s3.example.org'\naccess_key_id='test'\nsecret_access_key='test'";
        assert!(validate(Path::new(DIR), s3).is_ok());
        for content in [
            allowed.replace("rest:https:", "rest:http:"),
            format!("{allowed}\nhttp-insecure-tls='true'"),
            format!("{allowed}\n[backup]\niglob=['!*.sql']"),
            format!("{allowed}\n[global]\nuse-profiles=['x']"),
            format!("{allowed}\npost-create-command='ignored'"),
            format!("{allowed}\nhttp-tls-client-cert='/tmp/untrusted'"),
            s3.replace("https://s3", "http://s3"),
            "[repository]\nrepository='/root/../tmp'".to_owned(),
            "[repository]\nrepository='/var/backups/r'\npassword-command='ignored'".to_owned(),
        ] {
            assert!(validate(Path::new(DIR), &content).is_err());
        }
    }
}
