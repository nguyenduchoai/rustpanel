use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Component, Path},
};

/// A root-configured description of the part of the web service that must be recreated.
/// Docker daemon access, bind mount sources and published interfaces are never accepted here.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Web {
    pub web_project: String,
    pub web_service: String,
    pub web_mount: String,
    pub web_port: u16,
    pub web_user: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    #[serde(default)]
    pub app_role: Option<String>,
    #[serde(default)]
    pub writable_web: bool,
    #[serde(default = "default_bundle_images")]
    pub bundle_images: bool,
}

fn default_bundle_images() -> bool {
    true
}

pub(super) fn name(v: &str) -> bool {
    (1..=128).contains(&v.len())
        && v.as_bytes()[0].is_ascii_alphanumeric()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}
pub(super) fn sql_name(v: &str) -> bool {
    (1..=63).contains(&v.len())
        && (v.as_bytes()[0].is_ascii_alphabetic() || v.starts_with('_'))
        && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !v.starts_with("pg_")
        && v != "rp_recovery_admin"
}
impl Web {
    pub(crate) fn validate(&self) -> Result<(), String> {
        let path = Path::new(&self.web_mount);
        let mount = path.is_absolute()
            && path.components().count() > 1
            && path
                .components()
                .skip(1)
                .all(|c| matches!(c, Component::Normal(_)))
            && self
                .web_mount
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-./".contains(&c))
            && !["/proc", "/sys", "/dev", "/etc", "/run", "/var/run"]
                .iter()
                .any(|v| path.starts_with(v));
        let user = self.web_user.split_once(':').is_some_and(|(u, g)| {
            [u, g].iter().all(|s| {
                s.parse::<u32>()
                    .is_ok_and(|n| n > 0 && n < 1_000_000 && n.to_string() == **s)
            })
        });
        let env = self.environment.len() <= 64
            && self.environment.iter().all(|(k, v)| {
                !k.is_empty()
                    && k.len() <= 128
                    && !k.as_bytes()[0].is_ascii_digit()
                    && k.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    && ![
                        "PGHOST",
                        "PGPORT",
                        "PGDATABASE",
                        "PGUSER",
                        "PGPASSWORD",
                        "DATABASE_URL",
                    ]
                    .contains(&k.as_str())
                    && v.len() <= 4096
                    && !v.contains(['\n', '\r', '\0'])
            });
        if !name(&self.web_project)
            || !name(&self.web_service)
            || !mount
            || !user
            || self.web_port == 0
            || !env
            || self.command.len() > 64
            || self
                .command
                .iter()
                .any(|v| v.len() > 2048 || v.contains(['\0', '\n', '\r']))
            || self.app_role.as_deref().is_some_and(|r| !sql_name(r))
        {
            return Err("Invalid PostgreSQL web recovery recipe (project, mount, user, environment or command)".into());
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Image {
    pub id: String,
    pub bytes: u64,
    pub registry_digest: Option<String>,
}
impl Image {
    pub fn valid(&self) -> bool {
        self.bytes > 0
            && self
                .id
                .strip_prefix("sha256:")
                .is_some_and(mpn_protocol::backup::valid_snapshot)
            && self.registry_digest.as_ref().is_none_or(|s| {
                s.split_once("@sha256:").is_some_and(|(repo, hash)| {
                    (1..=255).contains(&repo.len())
                        && repo.as_bytes()[0].is_ascii_alphanumeric()
                        && repo
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"/:._-".contains(&b))
                        && mpn_protocol::backup::valid_snapshot(hash)
                })
            })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PostgresStack {
    pub web: Web,
    pub(super) web_image: Image,
    pub(super) db_image: Image,
    pub pg_mount: String,
    pub pgdata: String,
    pub database: String,
    pub app_role: String,
    pub roles: Vec<String>,
    #[serde(default)]
    pub app_privileges: Option<String>,
    pub database_bytes: u64,
}
impl PostgresStack {
    pub(super) fn validate(&self) -> Result<(), String> {
        self.web.validate()?;
        if matches!(
            self.pg_mount.as_str(),
            "/var/lib/postgresql" | "/var/lib/postgresql/data"
        ) && Path::new(&self.pgdata).starts_with(&self.pg_mount)
            && Path::new(&self.pgdata)
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
            && self
                .pgdata
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
            && self.web_image.valid()
            && self.db_image.valid()
            && sql_name(&self.database)
            && !matches!(self.database.as_str(), "template0" | "template1")
            && sql_name(&self.app_role)
            && self.roles.contains(&self.app_role)
            && self.roles.len() <= 128
            && self.roles.iter().all(|s| sql_name(s))
            && self.database_bytes > 0
        {
            Ok(())
        } else {
            Err("Incomplete or unsupported PostgreSQL role, database or image description".into())
        }
    }
}
