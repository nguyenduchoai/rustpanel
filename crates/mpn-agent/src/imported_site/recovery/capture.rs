use super::spec::{PostgresStack, Web};
use crate::imported_site::backup::tree::Space;
use std::{fs::File, path::Path};

pub(in crate::imported_site) fn capture(
    web: &Web,
    source: &super::source::WebSource,
    db_id: &str,
    volume: &str,
    database: &str,
    dump_user: &str,
    dest: &Path,
    space: &mut Space,
) -> Result<super::Proof, String> {
    let message = "Không xác minh được service web, mount, hoặc vai trò PostgreSQL của site.";
    let pg_mount = super::source::mounts(db_id)?
        .into_iter()
        .find(|m| m.kind == "volume" && m.name == volume)
        .ok_or(message)?
        .destination;
    let app_role = web.app_role.clone().unwrap_or_else(|| dump_user.to_owned());
    let (db, proof) = super::roles::inspect(db_id, database, dump_user, &app_role)?;
    let stack = PostgresStack {
        web: web.clone(),
        web_image: super::images::capture(
            &source.id,
            &dest.join("web-image.tar"),
            space,
            web.bundle_images,
        )?,
        db_image: super::images::capture(
            db_id,
            &dest.join("db-image.tar"),
            space,
            web.bundle_images,
        )?,
        database: database.to_owned(),
        app_role,
        roles: db.roles,
        app_privileges: Some(proof.app_access.clone()),
        database_bytes: db.bytes,
        pgdata: db.pgdata,
        pg_mount,
    };
    stack.validate()?;
    let file = File::create_new(dest.join("recovery.json")).map_err(|e| e.to_string())?;
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    serde_json::to_writer(&file, &stack).map_err(|_| message)?;
    file.sync_all().map_err(|e| e.to_string())?;
    Ok(proof)
}
