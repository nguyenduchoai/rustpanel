//! Explicit backup sources for a reverse proxy serving an independently managed Compose app.
//! Only the VPS administrator can bind a site's durable owner to this project and volume.
#[path = "mapped-postgres.rs"]
mod postgres;

use super::{
    filesystem::checked_source,
    tree::{private_file, visit, Space},
};
use mpn_protocol::{RuntimeConfig, SiteConfig};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};
use uuid::Uuid;

const SOURCES: &str = "/etc/rustpanel/backup-sources";
const INVALID: &str = "Ánh xạ nguồn sao lưu PostgreSQL không hợp lệ hoặc thuộc website khác.";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    owner: Uuid,
    webroot: PathBuf,
    postgres: Postgres,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<crate::imported_site::recovery::Web>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Postgres {
    project: String,
    service: String,
    volume: String,
    database: String,
    user: String,
}

fn name(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

impl Source {
    fn validate(&self, owner: Uuid) -> Result<(), String> {
        if let Some(web) = &self.recovery {
            web.validate()?;
        }
        let path = &self.webroot;
        let db = &self.postgres;
        if owner.is_nil()
            || self.owner != owner
            || !path.is_absolute()
            || !path
                .components()
                .skip(1)
                .all(|c| matches!(c, Component::Normal(_)))
            || !["/srv", "/home", "/opt", "/var/www"]
                .iter()
                .map(Path::new)
                .any(|base| path.starts_with(base) && path != base)
            || ![&db.project, &db.service, &db.volume, &db.database, &db.user]
                .into_iter()
                .all(|s| name(s))
        {
            return Err(INVALID.into());
        }
        Ok(())
    }
}

fn mapping(site: &str, owner: Uuid) -> Result<Option<Source>, String> {
    let dir = Path::new(SOURCES);
    let file = dir.join(format!("{site}.json"));
    let meta = match fs::symlink_metadata(&file) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(INVALID.into()),
    };
    crate::site_binding::secure_parent(dir)?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
        || meta.len() > super::SOURCE_MAPPING_LIMIT as u64
    {
        return Err(INVALID.into());
    }
    let source: Source =
        serde_json::from_slice(&fs::read(file).map_err(|_| INVALID)?).map_err(|_| INVALID)?;
    source.validate(owner)?;
    Ok(Some(source))
}

pub(super) fn stage_if_configured(
    site: &SiteConfig,
    owner: Uuid,
    destination: &Path,
) -> Result<bool, String> {
    if !matches!(site.runtime, RuntimeConfig::Proxy { .. }) {
        return Ok(false);
    }
    let source = mapping(&site.name, owner)?.ok_or("Reverse proxy cần ánh xạ thư mục ứng dụng và volume PostgreSQL trong /etc/rustpanel/backup-sources.")?;
    let db = &source.postgres;
    let container = postgres::identify(db)?;
    let mut space = Space::new(destination).map_err(|e| e.to_string())?;
    let inspect = || {
        source
            .recovery
            .as_ref()
            .map(|web| crate::imported_site::recovery::inspect_web(web, &source.webroot))
            .transpose()
    };
    let initial = inspect()?;
    let webroot = initial
        .as_ref()
        .map_or(&source.webroot, |selected| &selected.root);
    let role_proof = if let (Some(web), Some(selected)) = (&source.recovery, &initial) {
        Some(crate::imported_site::recovery::capture(
            web,
            selected,
            &container,
            &db.volume,
            &db.database,
            &db.user,
            destination,
            &mut space,
        )?)
    } else {
        None
    };
    let before = visit(
        &mut checked_source(webroot)?,
        Some(&destination.join("web")),
        &mut space,
    )
    .map_err(|e| format!("Không sao chép được thư mục ứng dụng: {e}"))?;
    postgres::dump(
        db,
        &container,
        &destination.join("database.dump"),
        &mut space,
    )?;
    if let Some(proof) = role_proof {
        proof.recheck(&container, &db.database, &db.user)?;
    }
    let after = visit(&mut checked_source(webroot)?, None, &mut space)
        .map_err(|e| format!("Không kiểm tra lại được thư mục ứng dụng: {e}"))?;
    if before != after || postgres::identify(db)? != container || inspect()? != initial {
        return Err("Thư mục ứng dụng hoặc container PostgreSQL đã đổi trong khi sao lưu.".into());
    }
    let metadata = serde_json::json!({"format":1,"kind":"compose-postgresql","site":site,"owner":owner,
        "database":db.database,"source":source,"web_files":before.files,"web_bytes":before.bytes});
    let mut out = private_file(&destination.join("site.json")).map_err(|e| e.to_string())?;
    out.write_all(&serde_json::to_vec_pretty(&metadata).map_err(|e| e.to_string())?)
        .and_then(|()| out.sync_all())
        .map_err(|e| e.to_string())?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_an_app_directory_and_database_to_one_site_owner() {
        let owner = Uuid::new_v4();
        let mut src = Source {
            owner,
            webroot: "/srv/shop/app".into(),
            recovery: None,
            postgres: Postgres {
                project: "shop".into(),
                service: "db".into(),
                volume: "shop_pgdata".into(),
                database: "shop".into(),
                user: "postgres".into(),
            },
        };
        assert!(src.validate(owner).is_ok());
        assert!(src.validate(Uuid::new_v4()).is_err());
        for dir in ["/", "/srv", "/etc/rustpanel", "/srv/shop/../../etc"] {
            src.webroot = dir.into();
            assert!(src.validate(owner).is_err());
        }
        src.webroot = "/srv/shop".into();
        src.postgres.database = "dbname=elsewhere".into();
        assert!(src.validate(owner).is_err());
    }
}
