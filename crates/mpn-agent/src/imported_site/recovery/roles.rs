use super::{containers::Project, images::docker, spec::sql_name};
use serde::Deserialize;
use std::io::Write;
use std::process::{Command, Stdio};

const POLICY: &str = include_str!("role-policy.sql");
const PRIVILEGES: &str = include_str!("app-privileges.sql");
const READ_ERROR: &str = "Cannot verify PostgreSQL role ownership and application privileges. Check database access and the recovery recipe.";

#[derive(Deserialize)]
pub(super) struct Metadata {
    pub roles: Vec<String>,
    pub pgdata: String,
    pub bytes: u64,
    stamp: String,
    issue: String,
}

pub(in crate::imported_site) struct Proof {
    role: String,
    stamp: String,
    pub(super) app_access: String,
}

fn query(mut cmd: Command, sql: &str) -> Result<String, String> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| READ_ERROR)?;
    // Use identical name qualification for function argument types when the dump
    // session and the destination application have different default search paths.
    let sql = format!("SET search_path TO pg_catalog;\n{sql}");
    let written = child
        .stdin
        .take()
        .ok_or(READ_ERROR)?
        .write_all(sql.as_bytes());
    let out = child.wait_with_output().map_err(|_| READ_ERROR)?;
    if written.is_err() || !out.status.success() || out.stdout.len() > 65536 {
        return Err(READ_ERROR.into());
    }
    Ok(std::str::from_utf8(&out.stdout)
        .map_err(|_| READ_ERROR)?
        .trim()
        .to_owned())
}

pub(super) fn inspect(
    id: &str,
    database: &str,
    user: &str,
    app: &str,
) -> Result<(Metadata, Proof), String> {
    if !sql_name(app) {
        return Err("Invalid PostgreSQL application role.".into());
    }
    let cmd = docker(&[
        "exec",
        "-i",
        "--user",
        "postgres",
        id,
        "psql",
        "-X",
        "-qAt",
        "-v",
        "ON_ERROR_STOP=1",
        "--no-password",
        "--host=/var/run/postgresql",
        "--username",
        user,
        "--dbname",
        database,
        "-v",
        &format!("app={app}"),
    ]);
    let sql = format!(
        "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\n{POLICY}\n{PRIVILEGES}\nCOMMIT;\n"
    );
    let out = query(cmd, &sql)?;
    let (json, access) = out.split_once('\n').ok_or(READ_ERROR)?;
    let info: Metadata = serde_json::from_str(json).map_err(|_| READ_ERROR)?;
    let issue=match info.issue.as_str(){
        "" => None,
        "reserved" => Some("A source role collides with the recovery administrator identity. Choose a separate backup policy."),
        "elevated_definer" => Some("A SECURITY DEFINER routine relies on its privileged owner. Use a role-aware recovery policy."),
        "missing_login" => Some("The selected application role must be an existing LOGIN role."),
        "special_app" => Some("Select an ordinary application LOGIN role. Full-site recovery cannot reproduce cluster privileges, BYPASSRLS, role expiry or connection limits."),
        "other_role" => Some("This database references another login or privileged role. Use a separate role-aware backup policy."),
        "membership" => Some("Database roles have direct or inherited memberships. Use a separate role-aware backup policy."),
        "setting" => Some("Custom database/role settings (including search_path) need a separate role-aware backup policy."),
        "connect" => Some("The application role must be able to CONNECT to the selected database."),
        _ => Some(READ_ERROR),
    };
    if let Some(issue) = issue {
        return Err(issue.into());
    }
    if !mpn_protocol::backup::valid_snapshot(&info.stamp)
        || !mpn_protocol::backup::valid_snapshot(access)
    {
        return Err(READ_ERROR.into());
    }
    let proof = Proof {
        role: app.to_owned(),
        stamp: info.stamp.clone(),
        app_access: access.to_owned(),
    };
    Ok((info, proof))
}

impl Proof {
    pub(in crate::imported_site) fn recheck(
        &self,
        id: &str,
        database: &str,
        user: &str,
    ) -> Result<(), String> {
        let (_, after) = inspect(id, database, user, &self.role)?;
        if self.stamp != after.stamp || self.app_access != after.app_access {
            return Err("PostgreSQL ownership, grants or schema changed during the dump. Retry after DDL and permission changes finish.".into());
        }
        Ok(())
    }
}

pub(super) fn verify_restored(
    p: &Project<'_>,
    database: &str,
    app: &str,
    password: &str,
    expected: &str,
) -> Result<(), String> {
    let mut cmd = p.cmd(&[
        "exec",
        "-T",
        "--user",
        "postgres",
        "-e",
        "PGPASSWORD",
        "db",
        "psql",
        "-X",
        "-qAt",
        "-v",
        "ON_ERROR_STOP=1",
        "--no-password",
        "--host=127.0.0.1",
        "--username",
        app,
        "--dbname",
        database,
        "-v",
        &format!("app={app}"),
    ]);
    cmd.env("PGPASSWORD", password);
    let got = query(cmd, PRIVILEGES)?;
    if got != expected {
        return Err("The restored application role has different effective database privileges. The recovered site was not published.".into());
    }
    Ok(())
}
