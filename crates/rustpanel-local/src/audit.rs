//! Bounded user activity audit log persisted atomically in `<data_dir>/user-audit.json`.
use crate::{auth::Session, http_error::ApiError, origin::single_header, sites::SiteManager};
use axum::{
    extract::{Query, State},
    http::HeaderMap,
    routing::get,
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use mpn_agent::security_triage::redact_sensitive;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::VecDeque,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex, OnceLock},
};
use uuid::Uuid;

const AUDIT_FILE: &str = "user-audit.json";
const MAX_AUDIT_ENTRIES: usize = 500;
const MAX_DETAIL_CHARS: usize = 240;

static AUDIT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn lock() -> &'static Mutex<()> {
    AUDIT_LOCK.get_or_init(|| Mutex::new(()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AuditEntry {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub username: String,
    pub role: String,
    pub action: String,
    pub target: String,
    pub ip: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AuditStore {
    #[serde(default)]
    entries: VecDeque<AuditEntry>,
}

fn load_store(data_dir: &Path) -> AuditStore {
    let Ok(raw) = fs::read_to_string(data_dir.join(AUDIT_FILE)) else {
        return AuditStore::default();
    };
    serde_json::from_str::<AuditStore>(&raw).unwrap_or_default()
}

fn save_store(data_dir: &Path, store: &AuditStore) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("Không tạo được thư mục dữ liệu: {e}"))?;
    let bytes = serde_json::to_vec_pretty(store)
        .map_err(|e| format!("Không tuần tự hoá được user-audit.json: {e}"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(data_dir)
        .map_err(|e| format!("Không tạo được tệp tạm: {e}"))?;
    tmp.write_all(&bytes)
        .map_err(|e| format!("Không ghi được user-audit.json: {e}"))?;
    let _ = tmp
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600));
    let _ = tmp.as_file().sync_all();
    tmp.persist(data_dir.join(AUDIT_FILE))
        .map_err(|e| format!("Không lưu được user-audit.json: {e}"))?;
    Ok(())
}

fn clean_field(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

pub(crate) fn client_ip(headers: &HeaderMap) -> String {
    single_header(headers, "x-real-ip")
        .or_else(|| {
            single_header(headers, "x-forwarded-for")
                .and_then(|s| s.split(',').next().map(str::trim))
        })
        .map(|s| clean_field(s, 64))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "local".to_string())
}

pub(crate) fn role_str(role: crate::users::UserRole) -> &'static str {
    match role {
        crate::users::UserRole::SuperAdmin => "super_admin",
        crate::users::UserRole::Admin => "admin",
        crate::users::UserRole::Operator => "operator",
        crate::users::UserRole::Viewer => "viewer",
    }
}

pub(crate) fn record(
    data_dir: &Path,
    username: &str,
    role: &str,
    action: &str,
    target: &str,
    ip: &str,
    ok: bool,
    detail: impl AsRef<str>,
) {
    let Ok(_guard) = lock().lock() else {
        return;
    };
    let mut store = load_store(data_dir);
    let safe_detail = clean_field(&redact_sensitive(detail.as_ref()), MAX_DETAIL_CHARS);
    store.entries.push_front(AuditEntry {
        id: Uuid::new_v4(),
        timestamp: Utc::now(),
        username: clean_field(username, 64),
        role: clean_field(role, 32),
        action: clean_field(action, 48),
        target: clean_field(target, 128),
        ip: clean_field(ip, 64),
        ok,
        detail: safe_detail,
    });
    while store.entries.len() > MAX_AUDIT_ENTRIES {
        store.entries.pop_back();
    }
    let _ = save_store(data_dir, &store);
}

#[derive(Deserialize)]
struct AuditQuery {
    user: Option<String>,
    action: Option<String>,
    limit: Option<usize>,
}

async fn list_audit(
    Extension(session): Extension<Session>,
    State(sites): State<Arc<SiteManager>>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    session.require_admin()?;
    let limit = q.limit.unwrap_or(100).clamp(1, MAX_AUDIT_ENTRIES);
    let user_filter = q
        .user
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let action_filter = q
        .action
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let store = {
        let _guard = lock().lock().map_err(|_| ApiError::internal())?;
        load_store(sites.state_dir())
    };
    let total = store.entries.len();
    let entries: Vec<AuditEntry> = store
        .entries
        .into_iter()
        .filter(|e| {
            user_filter
                .as_deref()
                .is_none_or(|f| e.username.to_ascii_lowercase().contains(f))
        })
        .filter(|e| {
            action_filter
                .as_deref()
                .is_none_or(|f| e.action.to_ascii_lowercase() == f)
        })
        .take(limit)
        .collect();
    Ok(Json(serde_json::json!({
        "entries": entries,
        "total": total,
    })))
}

pub(crate) fn routes(sites: Arc<SiteManager>) -> Router {
    Router::new()
        .route("/panel/api/audit", get(list_audit))
        .with_state(sites)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_redacts_and_bounds_audit_entries() {
        let dir = tempfile::tempdir().unwrap();
        record(
            dir.path(),
            "alice",
            "operator",
            "file_write",
            "shop/.env",
            "203.0.113.5",
            true,
            "updated api_key=sk-1234567890abcdef123456",
        );
        let store = load_store(dir.path());
        assert_eq!(store.entries.len(), 1);
        assert!(!store.entries[0].detail.contains("sk-1234567890abcdef123456"));
        assert_eq!(store.entries[0].username, "alice");

        for i in 0..520 {
            record(
                dir.path(),
                "bob",
                "admin",
                "site_action",
                &format!("site-{i}"),
                "127.0.0.1",
                true,
                "restart",
            );
        }
        let bounded = load_store(dir.path());
        assert_eq!(bounded.entries.len(), MAX_AUDIT_ENTRIES);
        assert_eq!(bounded.entries[0].target, "site-519");
    }
}
