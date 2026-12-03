use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiteFileEntry {
    pub name: String,
    pub rel_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub mode: String,
    pub modified: Option<String>,
}

/// Conventional database and runtime credential files need private access even
/// when an older Cloud snapshot labels them world-readable.
pub fn is_site_credential_file(rel_path: &str) -> bool {
    let path = rel_path.to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or(&path);
    let compose = name
        .strip_prefix("docker-compose")
        .or_else(|| name.strip_prefix("compose"));
    name == ".env"
        || name.starts_with(".env.")
        || name.ends_with(".env")
        || name == "wp-config.php"
        || name.starts_with("wp-config.php.")
        || matches!(
            name,
            ".pgpass"
                | "pgpass.conf"
                | ".pg_service.conf"
                | ".my.cnf"
                | "client.cnf"
                | "app-password"
                | "root-password"
                | "db-admin"
        )
        || compose.is_some_and(|tail| {
            tail.starts_with('.') && (tail.ends_with(".yaml") || tail.ends_with(".yml"))
        })
        || path.split('/').any(|part| part == "secrets")
}

pub fn site_file_permissions<'a>(rel_path: &str, requested: &'a str) -> Option<&'a str> {
    match requested {
        "0644" | "0755" if is_site_credential_file(rel_path) => Some("0600"),
        "0600" | "0640" | "0644" | "0755" => Some(requested),
        _ => None,
    }
}

pub fn is_safe_site_relative_file_path(rel_path: &str) -> bool {
    if rel_path.is_empty()
        || rel_path.len() > 240
        || rel_path == "."
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains("..")
        || rel_path.contains('\\')
        || rel_path.contains('\0')
    {
        return false;
    }
    if rel_path == ".git"
        || rel_path.starts_with(".git/")
        || rel_path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == ".." || seg == ".git")
    {
        return false;
    }
    rel_path
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
}

pub fn is_safe_site_relative_dir(rel_dir: &str) -> bool {
    rel_dir.is_empty() || is_safe_site_relative_file_path(rel_dir)
}

#[cfg(test)]
mod tests {
    use super::{is_safe_site_relative_dir, site_file_permissions};

    #[test]
    fn recognized_database_configs_never_get_world_permissions() {
        for name in [
            ".env",
            "nested/.env.prod",
            "db.env",
            "docker-compose.yml",
            "compose.prod.yaml",
            "config/wp-config.php",
            "secrets/postgres",
            ".pgpass",
        ] {
            assert_eq!(site_file_permissions(name, "0644"), Some("0600"));
            assert_eq!(site_file_permissions(name, "0755"), Some("0600"));
            assert_eq!(site_file_permissions(name, "0640"), Some("0640"));
            assert_eq!(site_file_permissions(name, "0777"), None);
        }
        for name in ["public.txt", "styles/compose.css", "scripts/compose.sh"] {
            assert_eq!(site_file_permissions(name, "0644"), Some("0644"));
        }
    }

    #[test]
    fn safe_site_relative_dir_validation() {
        assert!(is_safe_site_relative_dir(""));
        assert!(is_safe_site_relative_dir("public"));
        assert!(is_safe_site_relative_dir("app/config"));
        assert!(!is_safe_site_relative_dir("/"));
        assert!(!is_safe_site_relative_dir(".."));
        assert!(!is_safe_site_relative_dir(".git"));
        assert!(!is_safe_site_relative_dir("a/../b"));
        assert!(!is_safe_site_relative_dir("public/"));
    }
}
