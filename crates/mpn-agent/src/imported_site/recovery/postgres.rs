use super::{containers::Project, images, spec::PostgresStack};
use mpn_protocol::SiteConfig;
use serde_json::{json, Value};
use std::{
    fs::File,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};
use uuid::Uuid;

fn exec(cmd: &mut Command, message: &str) -> Result<(), String> {
    if cmd
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        Ok(())
    } else {
        Err(message.into())
    }
}

fn bootstrap(p: &Project<'_>, recipe: &PostgresStack, app_password: &str) -> Result<(), String> {
    let msg = "Không tạo được database và quyền ứng dụng trên volume PostgreSQL mới.";
    // Identifiers are independently validated before we start any container. The two passwords
    // are random hex and written only into private files or an anonymous pipe.
    let mut sql = String::new();
    for role in &recipe.roles {
        let options = if role == &recipe.app_role {
            format!("LOGIN PASSWORD '{app_password}'")
        } else {
            "NOLOGIN".to_owned()
        };
        sql.push_str(&format!(
            "CREATE ROLE \"{role}\" {options} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;\n"
        ));
    }
    if recipe.database == "postgres" {
        sql.push_str("DROP DATABASE postgres;\n");
    }
    let mut command = p.cmd(&[
        "exec",
        "-T",
        "--user",
        "postgres",
        "db",
        "psql",
        "-X",
        "--no-password",
        "--host=/var/run/postgresql",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        "rp_recovery_admin",
        "-d",
        "template1",
    ]);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| msg)?;
    let wrote = child.stdin.take().ok_or(msg)?.write_all(sql.as_bytes());
    if !child.wait().is_ok_and(|s| s.success()) || wrote.is_err() {
        return Err(msg.into());
    }
    Ok(())
}

fn literal(s: &str) -> String {
    s.replace('$', "$$")
}
fn write_compose(
    p: &Project<'_>,
    stack: &PostgresStack,
    port: u16,
    app_password: &str,
    admin_password: &str,
) -> Result<(), String> {
    let mut env = stack
        .web
        .environment
        .iter()
        .map(|(k, v)| (k.clone(), literal(v)))
        .collect::<std::collections::BTreeMap<_, _>>();
    for (k, v) in [
        ("PGHOST", "db"),
        ("PGPORT", "5432"),
        ("PGDATABASE", &stack.database),
        ("PGUSER", &stack.app_role),
        ("PGPASSWORD", app_password),
    ] {
        env.insert(k.to_owned(), v.to_owned());
    }
    env.insert(
        "DATABASE_URL".to_owned(),
        format!(
            "postgresql://{}:{app_password}@db:5432/{}",
            stack.app_role, stack.database
        ),
    );
    let labels = json!({"io.rustpanel.import":p.key.to_string()});
    let mut web = json!({"image":stack.web_image.id,"pull_policy":"never","restart":"unless-stopped","labels":labels,
        "user":stack.web.web_user,"working_dir":stack.web.web_mount,"cap_drop":["ALL"],"security_opt":["no-new-privileges:true"],
        "environment":env,"ports":[format!("127.0.0.1:{port}:{}",stack.web.web_port)],
        "volumes":[{"type":"bind","source":"./web","target":stack.web.web_mount,"read_only":!stack.web.writable_web}]});
    if !stack.web.command.is_empty() {
        web["command"] = json!(stack
            .web
            .command
            .iter()
            .map(|s| literal(s))
            .collect::<Vec<_>>());
    }
    let db = json!({"image":stack.db_image.id,"pull_policy":"never","restart":"unless-stopped","labels":labels,
        "security_opt":["no-new-privileges:true"],
        "environment":{"PGDATA":stack.pgdata,"POSTGRES_USER":"rp_recovery_admin","POSTGRES_DB":"postgres","POSTGRES_PASSWORD_FILE":"/run/secrets/db-admin"},
        "volumes":[{"type":"volume","source":"database","target":stack.pg_mount},{"type":"bind","source":"./db-admin","target":"/run/secrets/db-admin","read_only":true}],
        "healthcheck":{"test":["CMD","pg_isready","-U","rp_recovery_admin","-d","template1"],"interval":"2s","timeout":"3s","retries":75}});
    // A private network allows the SQL restore to execute strictly inside this site's DB.
    web["networks"] = json!(["default", "database"]);
    let mut db = db;
    db["networks"] = json!(["database"]);
    let compose = json!({"services":{"db":db,"web":web},"networks":{"default":{"labels":labels},"database":{"internal":true,"labels":labels}},
        "volumes":{"database":{"labels":labels}}});
    crate::atomic_file::replace(&p.dir.join("db-admin"), admin_password.as_bytes(), 0o444)
        .map_err(|e| e.to_string())?;
    crate::atomic_file::replace(
        &p.dir.join("compose.yaml"),
        &serde_json::to_vec_pretty(&compose).map_err(|e| e.to_string())?,
        0o600,
    )
    .map_err(|e| e.to_string())
}

pub(super) fn restore(
    p: &Project<'_>,
    pkg: &Path,
    site: &SiteConfig,
    owner: Uuid,
) -> Result<super::Mapping, String> {
    let no_recipe="Snapshot PostgreSQL này chỉ chứa dữ liệu; cấu hình recovery trên nguồn rồi tạo snapshot mới để dựng toàn site.";
    let f = File::open(pkg.join("recovery.json")).map_err(|_| no_recipe)?;
    if f.metadata().map_err(|e| e.to_string())?.len() > 65536 {
        return Err(no_recipe.into());
    }
    let stack: PostgresStack = serde_json::from_reader(f).map_err(|_| no_recipe)?;
    stack.validate()?;
    let app_privileges=stack.app_privileges.as_deref().filter(|hash|mpn_protocol::backup::valid_snapshot(hash))
        .ok_or("This PostgreSQL snapshot predates verification of application privileges. Create a new full-site backup or restore the existing dump manually.")?;
    let docker_dir = p.docker_storage()?;
    let disk = stack
        .database_bytes
        .saturating_mul(2)
        .saturating_add(stack.web_image.bytes)
        .saturating_add(stack.db_image.bytes);
    super::super::require_recovery_space(&docker_dir, disk)?;
    images::ensure(&stack.db_image, &pkg.join("db-image.tar"))?;
    images::ensure(&stack.web_image, &pkg.join("web-image.tar"))?;
    let password = || format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let app_password = password();
    let port = super::super::proxy_port(site)?;
    std::net::TcpListener::bind(("127.0.0.1", port))
        .map_err(|_| "Cổng ứng dụng đích đang được dùng.")?;
    write_compose(p, &stack, port, &app_password, &password())?;
    super::move_web(&pkg.join("web"), &p.dir.join("web"))?;
    p.run(
        &["up", "-d", "--wait", "--wait-timeout", "160", "db"],
        "Không khởi động được PostgreSQL trên volume mới.",
    )?;
    bootstrap(p, &stack, &app_password)?;
    let mut restore = p.cmd(&[
        "exec",
        "-T",
        "--user",
        "postgres",
        "db",
        "pg_restore",
        "--exit-on-error",
        "--create",
        "--no-password",
        "--host=/var/run/postgresql",
        "--username",
        "rp_recovery_admin",
        "--dbname",
        "template1",
    ]);
    restore.stdin(File::open(pkg.join("database.dump")).map_err(|_| "Thiếu PostgreSQL dump.")?);
    exec(
        &mut restore,
        "pg_restore chưa hoàn tất. Kiểm tra phiên bản, extension và quyền của database nguồn.",
    )?;
    super::roles::verify_restored(
        p,
        &stack.database,
        &stack.app_role,
        &app_password,
        app_privileges,
    )?;
    let mut next = stack.web;
    next.web_project = p.id.clone();
    next.web_service = "web".into();
    next.app_role = Some(stack.app_role);
    let document: Value = json!({"owner":owner,"webroot":p.dir.join("web"),"postgres":{"project":p.id,"service":"db","volume":format!("{}_database",p.id),"database":stack.database,"user":"rp_recovery_admin"},"recovery":next});
    Ok(super::Mapping(document))
}
