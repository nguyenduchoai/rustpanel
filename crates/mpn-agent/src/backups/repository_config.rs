use reqwest::Url;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    path::{Component, Path},
};

const INVALID: &str =
    "Profile sao lưu chỉ nhận cấu hình kho local, HTTPS REST, S3 hoặc rclone (Google Drive / OneDrive) theo hướng dẫn RustPanel.";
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

fn valid_rclone_target(repo: &str) -> bool {
    let Some(rest) = repo.strip_prefix("rclone:") else {
        return false;
    };
    let Some((remote, folder)) = rest.split_once(':') else {
        return false;
    };
    mpn_protocol::backup::valid_rclone_remote(remote)
        && mpn_protocol::backup::valid_cloud_folder(folder)
}

impl Destination {
    fn valid(&self) -> bool {
        let path = Path::new(&self.repository);
        if path.is_absolute() {
            return path.parent().is_some() && clean_path(path) && self.options.is_empty();
        }
        let s3 = self.repository == "opendal:s3";
        let rclone = valid_rclone_target(&self.repository);
        if !s3
            && !rclone
            && !self
                .repository
                .strip_prefix("rest:")
                .is_some_and(|url| https(url, true))
        {
            return false;
        }
        // Explicitly forbid `rclone-command` or arbitrary keys; rclone only allows safe HTTP timing options.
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

pub(super) struct ValidatedProfile {
    pub(super) is_rclone: bool,
}

pub(super) fn validate(dir: &Path, content: &str) -> Result<ValidatedProfile, String> {
    let cfg: Profile = toml::from_str(content).map_err(|_| INVALID)?;
    if !cfg.repository.valid() {
        return Err(INVALID.into());
    }
    let is_rclone = cfg.repository.repository.starts_with("rclone:");
    let local = Path::new(&cfg.repository.repository);
    if local.is_absolute() {
        // A site user must not be able to substitute a symlink beneath a root-run local backend.
        super::profile::trusted_directories(local)
            .map_err(|_| "Kho local cần được gắn tại một thư mục do root quản lý.")?;
    }
    if is_rclone {
        let conf = dir.join("rclone.conf");
        let meta = fs::symlink_metadata(&conf).map_err(|_| {
            "Kho rclone (Google Drive / OneDrive) thiếu tệp cấu hình rclone.conf quyền 0600."
        })?;
        if !meta.is_file()
            || meta.uid() != 0
            || meta.nlink() != 1
            || !matches!(meta.mode() & 0o7777, 0o600 | 0o400)
            || meta.len() == 0
        {
            return Err(
                "Tệp rclone.conf cần thuộc root với quyền 0600 và không được là symlink.".into(),
            );
        }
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
    Ok(ValidatedProfile { is_rclone })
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

        // rclone target validation (syntax & forbidden options)
        let rclone_ok: Profile =
            toml::from_str("[repository]\nrepository='rclone:remote:RustPanelBackups'\n").unwrap();
        assert!(rclone_ok.repository.valid());
        let rclone_bad_cmd: Profile = toml::from_str(
            "[repository]\nrepository='rclone:remote:RustPanelBackups'\n[repository.options]\nrclone-command='sh -c id'\n",
        )
        .unwrap();
        assert!(!rclone_bad_cmd.repository.valid());
        let rclone_bad_path: Profile =
            toml::from_str("[repository]\nrepository='rclone:remote:../etc'\n").unwrap();
        assert!(!rclone_bad_path.repository.valid());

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
            "[repository]\nrepository='rclone:remote:RustPanelBackups'\n[repository.options]\nrclone-command='/bin/sh'".to_owned(),
        ] {
            assert!(validate(Path::new(DIR), &content).is_err());
        }
    }
}
