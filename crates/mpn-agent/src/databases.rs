//! MariaDB, PostgreSQL and MongoDB database provisioning and inspection executed by `mpn-root`.

use mpn_protocol::{DatabaseEngine, DatabaseEngineStatus, DatabaseInfo, DatabaseOp, DatabaseOverview};
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};

const MONGO_ADMIN_URI_FILE: &str = "/etc/rustpanel/mongodb-admin.uri";

fn escape_mariadb_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

fn escape_postgres_str(s: &str) -> String {
    s.replace('\'', "''")
}

fn find_mariadb_cli() -> Option<String> {
    crate::security::find_binary("mariadb").or_else(|| crate::security::find_binary("mysql"))
}

fn find_mongo_cli() -> Option<String> {
    crate::security::find_binary("mongosh").or_else(|| crate::security::find_binary("mongo"))
}

fn find_mongod() -> Option<String> {
    crate::security::find_binary("mongod")
}

fn service_active(names: &[&str]) -> bool {
    names.iter().any(|name| {
        Command::new("systemctl")
            .args(["is-active", "--quiet", name])
            .status()
            .is_ok_and(|s| s.success())
    })
}

fn command_version(bin: &str, arg: &str) -> String {
    Command::new(bin)
        .arg(arg)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string()
        })
        .unwrap_or_default()
}

fn run_sql_stdin(program: &str, args: &[&str], sql: &str) -> Result<String, String> {
    run_sql_stdin_env(program, args, &[], sql)
}

fn run_sql_stdin_env(
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    sql: &str,
) -> Result<String, String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Không chạy được `{program}`: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(sql.as_bytes())
            .map_err(|e| format!("Không ghi được SQL vào `{program}`: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("Lỗi chờ `{program}`: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("Lệnh `{program}` thất bại (mã {:?}).", out.status.code())
        } else {
            stderr
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn load_mongo_admin_uri_for_uid(path: &Path, expected_uid: u32) -> Result<Option<String>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Không đọc được tệp URI MongoDB {}: {e}", path.display())),
    };
    if !meta.is_file() || meta.uid() != expected_uid || meta.mode() & 0o077 != 0 || meta.len() > 1024
    {
        return Err(format!(
            "Tệp {} phải là tệp thường (0600, uid {expected_uid}, <= 1024 byte).",
            path.display()
        ));
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("Không đọc được {}: {e}", path.display()))?;
    let uri = raw.trim();
    if uri.is_empty() {
        return Ok(None);
    }
    if uri.chars().any(|c| c.is_control())
        || !(uri.starts_with("mongodb://") || uri.starts_with("mongodb+srv://"))
    {
        return Err("URI kết nối MongoDB phải bắt đầu bằng mongodb:// hoặc mongodb+srv:// và không chứa ký tự điều khiển.".into());
    }
    Ok(Some(uri.to_string()))
}

fn is_mongosh(bin: &str) -> bool {
    Path::new(bin)
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| name == "mongosh")
}

fn run_mongo_js(bin: &str, js: &str) -> Result<String, String> {
    let uri = load_mongo_admin_uri_for_uid(Path::new(MONGO_ADMIN_URI_FILE), 0)?;
    if is_mongosh(bin) {
        let target_uri = uri.as_deref().unwrap_or("mongodb://127.0.0.1:27017");
        let bootstrap = "const __rpConn = new Mongo(process.env.RP_MONGO_URI || \"mongodb://127.0.0.1:27017\");\n\
                         const db = __rpConn.getDB(\"admin\");\n";
        let script = format!("{bootstrap}{js}");
        // Executing from a 0600 temp file keeps credentials out of argv and disables REPL prompts.
        let mut tmp = tempfile::Builder::new()
            .prefix("rp-mongo-")
            .suffix(".js")
            .tempfile()
            .map_err(|e| format!("Không tạo được tệp tạm MongoDB: {e}"))?;
        tmp.write_all(script.as_bytes())
            .and_then(|_| tmp.flush())
            .map_err(|e| format!("Không ghi được script MongoDB: {e}"))?;
        let script_path = tmp
            .path()
            .to_str()
            .ok_or_else(|| "Đường dẫn script MongoDB không hợp lệ.".to_string())?;
        let out = Command::new(bin)
            .args(["--quiet", "--norc", "--nodb", script_path])
            .env("RP_MONGO_URI", target_uri)
            .output()
            .map_err(|e| format!("Không chạy được `{bin}`: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let msg = if !stderr.is_empty() { stderr } else { stdout };
            return Err(if msg.is_empty() {
                format!("Lệnh `{bin}` thất bại (mã {:?}).", out.status.code())
            } else {
                msg
            });
        }
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    if uri.is_some() {
        return Err("Để dùng MongoDB với xác thực (--auth), hãy cài đặt mongosh.".into());
    }
    run_sql_stdin(bin, &["--quiet", "--norc"], js)
}

fn build_mariadb_create_sql(db_name: &str, username: &str, password: &str) -> String {
    let pw = escape_mariadb_str(password);
    format!(
        "CREATE DATABASE IF NOT EXISTS `{db_name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n\
         CREATE USER IF NOT EXISTS '{username}'@'localhost' IDENTIFIED BY '{pw}';\n\
         ALTER USER '{username}'@'localhost' IDENTIFIED BY '{pw}';\n\
         GRANT ALL PRIVILEGES ON `{db_name}`.* TO '{username}'@'localhost';\n\
         FLUSH PRIVILEGES;\n"
    )
}

fn build_mariadb_delete_sql(db_name: &str, drop_user: Option<&str>) -> String {
    let mut sql = format!("DROP DATABASE IF EXISTS `{db_name}`;\n");
    if let Some(user) = drop_user {
        sql.push_str(&format!(
            "DROP USER IF EXISTS '{user}'@'localhost';\nFLUSH PRIVILEGES;\n"
        ));
    }
    sql
}

fn build_mariadb_password_sql(username: &str, password: &str) -> String {
    let pw = escape_mariadb_str(password);
    format!("ALTER USER '{username}'@'localhost' IDENTIFIED BY '{pw}';\nFLUSH PRIVILEGES;\n")
}

fn build_postgres_create_sql(db_name: &str, username: &str, password: &str) -> String {
    let pw = escape_postgres_str(password);
    format!(
        "DO $$ BEGIN\n\
           IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{username}') THEN\n\
             CREATE ROLE \"{username}\" LOGIN PASSWORD '{pw}';\n\
           END IF;\n\
         END $$;\n\
         CREATE DATABASE \"{db_name}\" OWNER \"{username}\";\n"
    )
}

fn build_postgres_delete_sql(db_name: &str, drop_user: Option<&str>) -> String {
    let mut sql = format!(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{db_name}' AND pid <> pg_backend_pid();\n\
         DROP DATABASE IF EXISTS \"{db_name}\";\n"
    );
    if let Some(user) = drop_user {
        sql.push_str(&format!("DROP ROLE IF EXISTS \"{user}\";\n"));
    }
    sql
}

fn build_postgres_password_sql(username: &str, password: &str) -> String {
    let pw = escape_postgres_str(password);
    format!("ALTER ROLE \"{username}\" WITH LOGIN PASSWORD '{pw}';\n")
}

fn js_str(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string())
}

fn build_mongo_create_js(db_name: &str, username: &str, password: &str) -> String {
    let db_lit = js_str(db_name);
    let user_lit = js_str(username);
    let pw_lit = js_str(password);
    format!(
        "const target = db.getSiblingDB({db_lit});\n\
         const user = {user_lit};\n\
         const pwd = {pw_lit};\n\
         if (target.getCollectionNames().length === 0) {{ target.createCollection(\"_rustpanel_init\"); }}\n\
         if (target.getUser(user)) {{ target.changeUserPassword(user, pwd); }} \
         else {{ target.createUser({{ user: user, pwd: pwd, roles: [{{ role: \"readWrite\", db: {db_lit} }}] }}); }}\n"
    )
}

fn build_mongo_delete_js(db_name: &str, drop_user: Option<&str>) -> String {
    let db_lit = js_str(db_name);
    let mut js = format!("const target = db.getSiblingDB({db_lit});\n");
    if let Some(user) = drop_user {
        let user_lit = js_str(user);
        js.push_str(&format!("try {{ target.dropUser({user_lit}); }} catch (e) {{}}\n"));
    }
    js.push_str("target.dropDatabase();\n");
    js
}

fn build_mongo_password_js(db_name: &str, username: &str, password: &str) -> String {
    let db_lit = js_str(db_name);
    let user_lit = js_str(username);
    let pw_lit = js_str(password);
    format!("db.getSiblingDB({db_lit}).changeUserPassword({user_lit}, {pw_lit});\n")
}

fn collect_overview(real: bool) -> DatabaseOverview {
    if !real {
        return DatabaseOverview {
            engines: vec![
                DatabaseEngineStatus {
                    engine: DatabaseEngine::Mariadb,
                    installed: false,
                    running: false,
                    version: String::new(),
                },
                DatabaseEngineStatus {
                    engine: DatabaseEngine::Postgres,
                    installed: false,
                    running: false,
                    version: String::new(),
                },
                DatabaseEngineStatus {
                    engine: DatabaseEngine::Mongodb,
                    installed: false,
                    running: false,
                    version: String::new(),
                },
            ],
            databases: Vec::new(),
        };
    }

    let mut databases = Vec::new();
    let mariadb_bin = find_mariadb_cli();
    let mariadb_running = mariadb_bin.is_some() && service_active(&["mariadb", "mysql", "mysqld"]);
    let mariadb_version = mariadb_bin
        .as_deref()
        .map(|b| command_version(b, "--version"))
        .unwrap_or_default();
    if let Some(bin) = mariadb_bin.as_deref().filter(|_| mariadb_running) {
        let query = "SELECT s.SCHEMA_NAME, COALESCE(SUM(t.DATA_LENGTH + t.INDEX_LENGTH), 0) \
                     FROM information_schema.SCHEMATA s \
                     LEFT JOIN information_schema.TABLES t ON s.SCHEMA_NAME = t.TABLE_SCHEMA \
                     WHERE s.SCHEMA_NAME NOT IN ('information_schema','mysql','performance_schema','sys') \
                     GROUP BY s.SCHEMA_NAME ORDER BY s.SCHEMA_NAME;\n";
        if let Ok(out) = run_sql_stdin(bin, &["-N", "-B"], query) {
            for line in out.lines() {
                let mut cols = line.split('\t');
                if let (Some(name), Some(size_str)) = (cols.next(), cols.next()) {
                    databases.push(DatabaseInfo {
                        engine: DatabaseEngine::Mariadb,
                        name: name.trim().to_string(),
                        size_bytes: size_str.trim().parse().unwrap_or(0),
                        owner: None,
                    });
                }
            }
        }
    }

    let psql_bin = crate::security::find_binary("psql");
    let pg_running = psql_bin.is_some() && service_active(&["postgresql"]);
    let pg_version = psql_bin
        .as_deref()
        .map(|b| command_version(b, "--version"))
        .unwrap_or_default();
    if pg_running {
        let query = "SELECT d.datname, pg_database_size(d.datname), pg_catalog.pg_get_userbyid(d.datdba) \
                     FROM pg_database d WHERE NOT d.datistemplate AND d.datname <> 'postgres' ORDER BY d.datname;\n";
        if let Ok(out) = run_sql_stdin(
            "runuser",
            &["-u", "postgres", "--", "psql", "-X", "-qAt", "-F", "\t"],
            query,
        ) {
            for line in out.lines() {
                let mut cols = line.split('\t');
                if let (Some(name), Some(size_str), owner) = (cols.next(), cols.next(), cols.next())
                {
                    databases.push(DatabaseInfo {
                        engine: DatabaseEngine::Postgres,
                        name: name.trim().to_string(),
                        size_bytes: size_str.trim().parse().unwrap_or(0),
                        owner: owner
                            .map(|o| o.trim().to_string())
                            .filter(|o| !o.is_empty()),
                    });
                }
            }
        }
    }

    let mongo_cli = find_mongo_cli();
    let mongod_bin = find_mongod();
    let mongo_installed = mongod_bin.is_some() || mongo_cli.is_some();
    let mongo_running = mongo_installed && service_active(&["mongod", "mongodb"]);
    let mongo_version = mongod_bin
        .as_deref()
        .or(mongo_cli.as_deref())
        .map(|b| command_version(b, "--version"))
        .unwrap_or_default();
    if let Some(bin) = mongo_cli.as_deref().filter(|_| mongo_running) {
        let query = "const res = db.adminCommand({ listDatabases: 1 });\n\
                     for (const d of (res.databases || [])) {\n\
                       if (d.name !== \"admin\" && d.name !== \"local\" && d.name !== \"config\") {\n\
                         print(d.name + \"\\t\" + Math.round(Number(d.sizeOnDisk || 0)));\n\
                       }\n\
                     }\n";
        if let Ok(out) = run_mongo_js(bin, query) {
            for line in out.lines() {
                let mut cols = line.split('\t');
                if let (Some(name), Some(size_str)) = (cols.next(), cols.next()) {
                    let name = name.trim();
                    if name.is_empty() {
                        continue;
                    }
                    databases.push(DatabaseInfo {
                        engine: DatabaseEngine::Mongodb,
                        name: name.to_string(),
                        size_bytes: size_str.trim().parse().unwrap_or(0),
                        owner: None,
                    });
                }
            }
        }
    }

    DatabaseOverview {
        engines: vec![
            DatabaseEngineStatus {
                engine: DatabaseEngine::Mariadb,
                installed: mariadb_bin.is_some(),
                running: mariadb_running,
                version: mariadb_version,
            },
            DatabaseEngineStatus {
                engine: DatabaseEngine::Postgres,
                installed: psql_bin.is_some(),
                running: pg_running,
                version: pg_version,
            },
            DatabaseEngineStatus {
                engine: DatabaseEngine::Mongodb,
                installed: mongo_installed,
                running: mongo_running,
                version: mongo_version,
            },
        ],
        databases,
    }
}

/// Validates and executes a database management operation.
pub fn execute_database_op(op: &DatabaseOp, real: bool) -> Result<serde_json::Value, String> {
    op.validate()?;
    if matches!(op, DatabaseOp::Overview) {
        let overview = collect_overview(real);
        return serde_json::to_value(overview).map_err(|e| e.to_string());
    }
    if !real {
        return Err("Cần quyền root helper trên VPS để thao tác cơ sở dữ liệu.".into());
    }

    match op {
        DatabaseOp::Overview => unreachable!(),
        DatabaseOp::CreateDatabase {
            engine: DatabaseEngine::Mariadb,
            db_name,
            username,
            password,
        } => {
            let bin = find_mariadb_cli()
                .ok_or_else(|| "Chưa cài đặt MariaDB/MySQL trên VPS.".to_string())?;
            let sql = build_mariadb_create_sql(db_name, username, password);
            run_sql_stdin(&bin, &[], &sql)?;
            Ok(serde_json::json!({
                "message": format!("Đã tạo database MariaDB '{db_name}' và tài khoản '{username}'."),
                "db_name": db_name,
                "username": username,
            }))
        }
        DatabaseOp::CreateDatabase {
            engine: DatabaseEngine::Postgres,
            db_name,
            username,
            password,
        } => {
            if crate::security::find_binary("psql").is_none() {
                return Err("Chưa cài đặt PostgreSQL trên VPS.".into());
            }
            let sql = build_postgres_create_sql(db_name, username, password);
            run_sql_stdin(
                "runuser",
                &["-u", "postgres", "--", "psql", "-X", "-v", "ON_ERROR_STOP=1"],
                &sql,
            )?;
            Ok(serde_json::json!({
                "message": format!("Đã tạo database PostgreSQL '{db_name}' và role '{username}'."),
                "db_name": db_name,
                "username": username,
            }))
        }
        DatabaseOp::CreateDatabase {
            engine: DatabaseEngine::Mongodb,
            db_name,
            username,
            password,
        } => {
            let bin = find_mongo_cli()
                .ok_or_else(|| "Chưa cài đặt mongosh/mongo CLI trên VPS.".to_string())?;
            let js = build_mongo_create_js(db_name, username, password);
            run_mongo_js(&bin, &js)?;
            Ok(serde_json::json!({
                "message": format!("Đã tạo database MongoDB '{db_name}' và user '{username}'."),
                "db_name": db_name,
                "username": username,
            }))
        }
        DatabaseOp::DeleteDatabase {
            engine: DatabaseEngine::Mariadb,
            db_name,
            drop_user,
        } => {
            let bin = find_mariadb_cli()
                .ok_or_else(|| "Chưa cài đặt MariaDB/MySQL trên VPS.".to_string())?;
            let sql = build_mariadb_delete_sql(db_name, drop_user.as_deref());
            run_sql_stdin(&bin, &[], &sql)?;
            Ok(serde_json::json!({
                "message": format!("Đã xoá database MariaDB '{db_name}'."),
            }))
        }
        DatabaseOp::DeleteDatabase {
            engine: DatabaseEngine::Postgres,
            db_name,
            drop_user,
        } => {
            if crate::security::find_binary("psql").is_none() {
                return Err("Chưa cài đặt PostgreSQL trên VPS.".into());
            }
            let sql = build_postgres_delete_sql(db_name, drop_user.as_deref());
            run_sql_stdin(
                "runuser",
                &["-u", "postgres", "--", "psql", "-X", "-v", "ON_ERROR_STOP=1"],
                &sql,
            )?;
            Ok(serde_json::json!({
                "message": format!("Đã xoá database PostgreSQL '{db_name}'."),
            }))
        }
        DatabaseOp::DeleteDatabase {
            engine: DatabaseEngine::Mongodb,
            db_name,
            drop_user,
        } => {
            let bin = find_mongo_cli()
                .ok_or_else(|| "Chưa cài đặt mongosh/mongo CLI trên VPS.".to_string())?;
            let js = build_mongo_delete_js(db_name, drop_user.as_deref());
            run_mongo_js(&bin, &js)?;
            Ok(serde_json::json!({
                "message": format!("Đã xoá database MongoDB '{db_name}'."),
            }))
        }
        DatabaseOp::ResetPassword {
            engine: DatabaseEngine::Mariadb,
            username,
            password,
            ..
        } => {
            let bin = find_mariadb_cli()
                .ok_or_else(|| "Chưa cài đặt MariaDB/MySQL trên VPS.".to_string())?;
            let sql = build_mariadb_password_sql(username, password);
            run_sql_stdin(&bin, &[], &sql)?;
            Ok(serde_json::json!({
                "message": format!("Đã đặt lại mật khẩu tài khoản MariaDB '{username}'."),
            }))
        }
        DatabaseOp::ResetPassword {
            engine: DatabaseEngine::Postgres,
            username,
            password,
            ..
        } => {
            if crate::security::find_binary("psql").is_none() {
                return Err("Chưa cài đặt PostgreSQL trên VPS.".into());
            }
            let sql = build_postgres_password_sql(username, password);
            run_sql_stdin(
                "runuser",
                &["-u", "postgres", "--", "psql", "-X", "-v", "ON_ERROR_STOP=1"],
                &sql,
            )?;
            Ok(serde_json::json!({
                "message": format!("Đã đặt lại mật khẩu role PostgreSQL '{username}'."),
            }))
        }
        DatabaseOp::ResetPassword {
            engine: DatabaseEngine::Mongodb,
            username,
            password,
            db_name,
        } => {
            let bin = find_mongo_cli()
                .ok_or_else(|| "Chưa cài đặt mongosh/mongo CLI trên VPS.".to_string())?;
            let db = db_name
                .as_deref()
                .ok_or_else(|| "Đặt lại mật khẩu MongoDB cần chỉ định tên database.".to_string())?;
            let js = build_mongo_password_js(db, username, password);
            run_mongo_js(&bin, &js)?;
            Ok(serde_json::json!({
                "message": format!("Đã đặt lại mật khẩu user MongoDB '{username}' trên '{db}'."),
            }))
        }
        DatabaseOp::DumpDatabase {
            engine: DatabaseEngine::Mariadb,
            db_name,
        } => {
            let dump_bin = crate::security::find_binary("mariadb-dump")
                .or_else(|| crate::security::find_binary("mysqldump"))
                .ok_or_else(|| "Chưa tìm thấy mariadb-dump / mysqldump trên VPS.".to_string())?;
            let out = Command::new(&dump_bin)
                .args(["--single-transaction", "--quick", "--routines", "--triggers", db_name])
                .output()
                .map_err(|e| format!("Không chạy được {dump_bin}: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "Xuất SQL MariaDB lỗi: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            const MAX_DUMP: usize = 16 * 1024 * 1024;
            if out.stdout.len() > MAX_DUMP {
                return Err(
                    "Bản xuất SQL vượt quá 16 MiB. Hãy dùng tính năng Sao lưu rustic cho database lớn."
                        .into(),
                );
            }
            let sql = String::from_utf8_lossy(&out.stdout).into_owned();
            Ok(serde_json::json!({
                "filename": format!("{db_name}.sql"),
                "size_bytes": sql.len(),
                "sql": sql,
            }))
        }
        DatabaseOp::DumpDatabase {
            engine: DatabaseEngine::Postgres,
            db_name,
        } => {
            if crate::security::find_binary("pg_dump").is_none() {
                return Err("Chưa tìm thấy pg_dump trên VPS.".into());
            }
            let out = Command::new("runuser")
                .args(["-u", "postgres", "--", "pg_dump", "--no-owner", "--no-privileges", db_name])
                .output()
                .map_err(|e| format!("Không chạy được pg_dump: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "Xuất SQL PostgreSQL lỗi: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            const MAX_DUMP: usize = 16 * 1024 * 1024;
            if out.stdout.len() > MAX_DUMP {
                return Err(
                    "Bản xuất SQL vượt quá 16 MiB. Hãy dùng tính năng Sao lưu rustic cho database lớn."
                        .into(),
                );
            }
            let sql = String::from_utf8_lossy(&out.stdout).into_owned();
            Ok(serde_json::json!({
                "filename": format!("{db_name}.sql"),
                "size_bytes": sql.len(),
                "sql": sql,
            }))
        }
        DatabaseOp::DumpDatabase {
            engine: DatabaseEngine::Mongodb,
            ..
        } => Err("Xuất tệp .sql hiện hỗ trợ MariaDB / MySQL và PostgreSQL.".into()),
        DatabaseOp::ImportSql {
            engine,
            db_name,
            content_base64,
            gzipped,
        } => {
            let raw = crate::site_files::decode_base64(content_base64)?;
            const MAX_RAW: usize = 24 * 1024 * 1024;
            const MAX_UNZIPPED: usize = 128 * 1024 * 1024;
            if raw.is_empty() || raw.len() > MAX_RAW {
                return Err("Tệp SQL trống hoặc vượt quá giới hạn 24 MiB.".into());
            }
            let sql_bytes = if *gzipped || (raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b) {
                let mut child = Command::new("python3")
                    .args([
                        "-c",
                        "import gzip, io, sys; data = sys.stdin.buffer.read(); out = gzip.GzipFile(fileobj=io.BytesIO(data)).read(134217729); sys.exit('Tệp .sql.gz sau giải nén vượt 128 MiB') if len(out) > 134217728 else sys.stdout.buffer.write(out)",
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("Không giải nén được .sql.gz: {e}"))?;
                if let Some(mut sin) = child.stdin.take() {
                    let _ = sin.write_all(&raw);
                }
                let out = child
                    .wait_with_output()
                    .map_err(|e| format!("Lỗi đọc kết quả giải nén: {e}"))?;
                if !out.status.success() {
                    return Err(format!(
                        "Giải nén .sql.gz thất bại: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
                if out.stdout.len() > MAX_UNZIPPED {
                    return Err("Tệp .sql sau giải nén vượt 128 MiB.".into());
                }
                out.stdout
            } else {
                raw
            };

            match engine {
                DatabaseEngine::Mariadb => {
                    let bin = find_mariadb_cli()
                        .ok_or_else(|| "MariaDB/MySQL chưa cài trên VPS.".to_string())?;
                    let mut child = Command::new(&bin)
                        .args(["--batch", db_name])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                        .map_err(|e| format!("Không chạy được {bin}: {e}"))?;
                    if let Some(mut sin) = child.stdin.take() {
                        let _ = sin.write_all(&sql_bytes);
                    }
                    let out = child
                        .wait_with_output()
                        .map_err(|e| format!("Lỗi nhập SQL MariaDB: {e}"))?;
                    if !out.status.success() {
                        return Err(format!(
                            "Nhập SQL vào MariaDB `{db_name}` thất bại: {}",
                            String::from_utf8_lossy(&out.stderr).trim()
                        ));
                    }
                }
                DatabaseEngine::Postgres => {
                    if crate::security::find_binary("psql").is_none() {
                        return Err("PostgreSQL (psql) chưa cài trên VPS.".into());
                    }
                    let mut child = Command::new("runuser")
                        .args(["-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-d", db_name])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                        .map_err(|e| format!("Không chạy được psql: {e}"))?;
                    if let Some(mut sin) = child.stdin.take() {
                        let _ = sin.write_all(&sql_bytes);
                    }
                    let out = child
                        .wait_with_output()
                        .map_err(|e| format!("Lỗi nhập SQL PostgreSQL: {e}"))?;
                    if !out.status.success() {
                        return Err(format!(
                            "Nhập SQL vào PostgreSQL `{db_name}` thất bại: {}",
                            String::from_utf8_lossy(&out.stderr).trim()
                        ));
                    }
                }
                DatabaseEngine::Mongodb => {
                    return Err("Nhập tệp .sql/.sql.gz hiện hỗ trợ MariaDB / MySQL và PostgreSQL.".into());
                }
            }
            Ok(serde_json::json!({
                "ok": true,
                "engine": engine,
                "db_name": db_name,
                "imported_bytes": sql_bytes.len(),
                "message": format!("Đã nhập thành công {} bytes SQL vào database `{db_name}`.", sql_bytes.len()),
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_passwords_safely_for_mariadb_postgres_and_mongodb() {
        let mariadb_sql = build_mariadb_create_sql("shop_db", "shop_user", "a'b\\c\"d");
        assert!(mariadb_sql.contains("IDENTIFIED BY 'a\\'b\\\\c\"d'"));
        assert!(mariadb_sql.contains("CREATE DATABASE IF NOT EXISTS `shop_db`"));

        let pg_sql = build_postgres_create_sql("shop_db", "shop_user", "a'b''c\\d");
        assert!(pg_sql.contains("PASSWORD 'a''b''''c\\d'"));
        assert!(pg_sql.contains("CREATE DATABASE \"shop_db\" OWNER \"shop_user\""));

        let mongo_js = build_mongo_create_js("app_mongo", "app_user", "p\"q\\r$s");
        assert!(mongo_js.contains("db.getSiblingDB(\"app_mongo\")"));
        assert!(mongo_js.contains("\"p\\\"q\\\\r$s\""));
        assert!(mongo_js.contains("role: \"readWrite\", db: \"app_mongo\""));

        let mongo_pw = build_mongo_password_js("app_mongo", "app_user", "new\"pw\\123456");
        assert!(mongo_pw.contains("changeUserPassword(\"app_user\", \"new\\\"pw\\\\123456\")"));
    }

    #[test]
    fn rejects_reserved_names_before_sql_execution() {
        for (engine, name) in [
            (DatabaseEngine::Mariadb, "mysql"),
            (DatabaseEngine::Postgres, "postgres"),
            (DatabaseEngine::Mongodb, "local"),
            (DatabaseEngine::Mongodb, "config"),
            (DatabaseEngine::Mongodb, "admin"),
        ] {
            let op = DatabaseOp::DeleteDatabase {
                engine,
                db_name: name.into(),
                drop_user: None,
            };
            assert!(execute_database_op(&op, false).is_err());
        }

        let overview = execute_database_op(&DatabaseOp::Overview, false).unwrap();
        assert_eq!(overview["engines"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn loads_mongo_admin_uri_with_strict_file_and_scheme_checks() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let uid = crate::current_uid();
        let missing = dir.path().join("missing.uri");
        assert_eq!(load_mongo_admin_uri_for_uid(&missing, uid).unwrap(), None);

        let uri_file = dir.path().join("mongodb-admin.uri");
        fs::write(&uri_file, "mongodb://root:secret@127.0.0.1:27017/admin\n").unwrap();
        fs::set_permissions(&uri_file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_mongo_admin_uri_for_uid(&uri_file, uid).is_err());

        fs::set_permissions(&uri_file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            load_mongo_admin_uri_for_uid(&uri_file, uid).unwrap().as_deref(),
            Some("mongodb://root:secret@127.0.0.1:27017/admin")
        );
        assert!(load_mongo_admin_uri_for_uid(&uri_file, uid.saturating_add(1)).is_err());

        fs::write(&uri_file, "http://127.0.0.1:27017\n").unwrap();
        fs::set_permissions(&uri_file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_mongo_admin_uri_for_uid(&uri_file, uid).is_err());
    }
}
