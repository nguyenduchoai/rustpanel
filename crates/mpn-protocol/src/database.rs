use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseEngine {
    Mariadb,
    Postgres,
    Mongodb,
}

impl DatabaseEngine {
    pub fn as_str(&self) -> &'static str {
        match self {
            DatabaseEngine::Mariadb => "mariadb",
            DatabaseEngine::Postgres => "postgres",
            DatabaseEngine::Mongodb => "mongodb",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DatabaseEngineStatus {
    pub engine: DatabaseEngine,
    pub installed: bool,
    pub running: bool,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DatabaseInfo {
    pub engine: DatabaseEngine,
    pub name: String,
    pub size_bytes: u64,
    pub owner: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DatabaseOverview {
    pub engines: Vec<DatabaseEngineStatus>,
    pub databases: Vec<DatabaseInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DatabaseOp {
    Overview,
    CreateDatabase {
        engine: DatabaseEngine,
        db_name: String,
        username: String,
        password: String,
    },
    DeleteDatabase {
        engine: DatabaseEngine,
        db_name: String,
        #[serde(default)]
        drop_user: Option<String>,
    },
    ResetPassword {
        engine: DatabaseEngine,
        username: String,
        password: String,
        #[serde(default)]
        db_name: Option<String>,
    },
    DumpDatabase {
        engine: DatabaseEngine,
        db_name: String,
    },
    ImportSql {
        engine: DatabaseEngine,
        db_name: String,
        content_base64: String,
        #[serde(default)]
        gzipped: bool,
    },
}

pub fn is_valid_db_identifier(s: &str) -> bool {
    if !(2..=48).contains(&s.len()) {
        return false;
    }
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
        return false;
    }
    !matches!(
        s,
        "mysql"
            | "information_schema"
            | "performance_schema"
            | "sys"
            | "postgres"
            | "template0"
            | "template1"
            | "root"
            | "mariadb"
            | "debian-sys-maint"
            | "phpmyadmin"
            | "admin"
            | "local"
            | "config"
            | "rdsadmin"
    )
}

pub fn is_valid_db_password(s: &str) -> bool {
    (12..=128).contains(&s.len()) && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

impl DatabaseOp {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            DatabaseOp::Overview => Ok(()),
            DatabaseOp::CreateDatabase {
                db_name,
                username,
                password,
                ..
            } => {
                if !is_valid_db_identifier(db_name) {
                    return Err(
                        "Tên database phải dài 2–48 ký tự, bắt đầu bằng chữ thường a-z, chỉ gồm a-z, 0-9, _ và không trùng tên hệ thống."
                            .into(),
                    );
                }
                if !is_valid_db_identifier(username) {
                    return Err(
                        "Tên người dùng DB phải dài 2–48 ký tự, bắt đầu bằng chữ thường a-z, chỉ gồm a-z, 0-9, _ và không trùng tên hệ thống."
                            .into(),
                    );
                }
                if !is_valid_db_password(password) {
                    return Err(
                        "Mật khẩu DB phải dài 12–128 ký tự ASCII in được, không chứa khoảng trắng hay ký tự điều khiển."
                            .into(),
                    );
                }
                Ok(())
            }
            DatabaseOp::DeleteDatabase {
                db_name, drop_user, ..
            } => {
                if !is_valid_db_identifier(db_name) {
                    return Err("Tên database không hợp lệ hoặc thuộc cơ sở dữ liệu hệ thống.".into());
                }
                if let Some(user) = drop_user {
                    if !is_valid_db_identifier(user) {
                        return Err("Tên người dùng DB không hợp lệ hoặc thuộc hệ thống.".into());
                    }
                }
                Ok(())
            }
            DatabaseOp::ResetPassword {
                engine,
                username,
                password,
                db_name,
            } => {
                if !is_valid_db_identifier(username) {
                    return Err("Tên người dùng DB không hợp lệ hoặc thuộc hệ thống.".into());
                }
                if let Some(db) = db_name {
                    if !is_valid_db_identifier(db) {
                        return Err(
                            "Tên database không hợp lệ hoặc thuộc cơ sở dữ liệu hệ thống.".into(),
                        );
                    }
                } else if *engine == DatabaseEngine::Mongodb {
                    return Err(
                        "Đặt lại mật khẩu MongoDB cần chỉ định tên database (db_name).".into(),
                    );
                }
                if !is_valid_db_password(password) {
                    return Err(
                        "Mật khẩu DB phải dài 12–128 ký tự ASCII in được, không chứa khoảng trắng hay ký tự điều khiển."
                            .into(),
                    );
                }
                Ok(())
            }
            DatabaseOp::DumpDatabase { engine, db_name } => {
                if !is_valid_db_identifier(db_name) {
                    return Err("Tên database không hợp lệ hoặc thuộc cơ sở dữ liệu hệ thống.".into());
                }
                if *engine == DatabaseEngine::Mongodb {
                    return Err("Xuất tệp .sql hiện hỗ trợ MariaDB / MySQL và PostgreSQL.".into());
                }
                Ok(())
            }
            DatabaseOp::ImportSql {
                engine,
                db_name,
                content_base64,
                ..
            } => {
                if !is_valid_db_identifier(db_name) {
                    return Err("Tên database không hợp lệ hoặc thuộc cơ sở dữ liệu hệ thống.".into());
                }
                if *engine == DatabaseEngine::Mongodb {
                    return Err("Nhập tệp .sql/.sql.gz hiện hỗ trợ MariaDB / MySQL và PostgreSQL.".into());
                }
                if content_base64.trim().is_empty() || content_base64.len() > 33 * 1024 * 1024 {
                    return Err("Tệp SQL trống hoặc vượt quá giới hạn 24 MiB.".into());
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_db_identifiers_and_passwords() {
        assert!(is_valid_db_identifier("app_prod_1"));
        assert!(is_valid_db_identifier("db"));
        assert!(!is_valid_db_identifier("a"));
        assert!(!is_valid_db_identifier("1bad"));
        assert!(!is_valid_db_identifier("App_Prod"));
        assert!(!is_valid_db_identifier("app-prod"));
        assert!(!is_valid_db_identifier("app;DROP TABLE"));
        for reserved in [
            "mysql",
            "information_schema",
            "performance_schema",
            "sys",
            "postgres",
            "template0",
            "template1",
            "root",
            "mariadb",
            "phpmyadmin",
            "admin",
            "local",
            "config",
            "rdsadmin",
        ] {
            assert!(!is_valid_db_identifier(reserved));
        }

        assert!(is_valid_db_password("StrongPass!2026"));
        assert!(!is_valid_db_password("short123"));
        assert!(!is_valid_db_password("has space inside 1234"));
        assert!(!is_valid_db_password("has\nnewline1234"));
    }

    #[test]
    fn database_op_rejects_injection_and_system_targets() {
        let ok = DatabaseOp::CreateDatabase {
            engine: DatabaseEngine::Postgres,
            db_name: "shop_db".into(),
            username: "shop_user".into(),
            password: "ValidPassword#2026".into(),
        };
        assert!(ok.validate().is_ok());

        let mongo_ok = DatabaseOp::CreateDatabase {
            engine: DatabaseEngine::Mongodb,
            db_name: "app_mongo".into(),
            username: "app_user".into(),
            password: "ValidPassword#2026".into(),
        };
        assert!(mongo_ok.validate().is_ok());

        let mongo_reset_missing_db = DatabaseOp::ResetPassword {
            engine: DatabaseEngine::Mongodb,
            username: "app_user".into(),
            password: "ValidPassword#2026".into(),
            db_name: None,
        };
        assert!(mongo_reset_missing_db.validate().is_err());

        let mongo_reset_ok = DatabaseOp::ResetPassword {
            engine: DatabaseEngine::Mongodb,
            username: "app_user".into(),
            password: "ValidPassword#2026".into(),
            db_name: Some("app_mongo".into()),
        };
        assert!(mongo_reset_ok.validate().is_ok());

        let bad_db = DatabaseOp::DeleteDatabase {
            engine: DatabaseEngine::Mariadb,
            db_name: "mysql".into(),
            drop_user: Some("root".into()),
        };
        assert!(bad_db.validate().is_err());

        let bad_pw = DatabaseOp::ResetPassword {
            engine: DatabaseEngine::Postgres,
            username: "shop_user".into(),
            password: "weak".into(),
            db_name: None,
        };
        assert!(bad_pw.validate().is_err());
    }
}
