use crate::{
    auth::{Auth, Session},
    credentials::{random_bytes, valid_password, valid_username, Rotation, MAX_PASSWORD},
    http_error::ApiError,
    root_rpc,
    sites::SiteManager,
};
use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::StatusCode,
    routing::{get, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use mpn_protocol::{is_valid_db_identifier, site::is_valid_site_name, DatabaseOp, RootRequest};
use ring::pbkdf2;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Write},
    num::NonZeroU32,
    os::unix::fs::PermissionsExt,
    path::{Path as FsPath, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;

const USERS_FILE: &str = "users.json";
const MAX_SUB_USERS: usize = 64;
const PBKDF2_ITERATIONS: NonZeroU32 = NonZeroU32::new(600_000).unwrap();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserRole {
    SuperAdmin,
    Admin,
    Operator,
    Viewer,
}

impl UserRole {
    pub fn is_admin(self) -> bool {
        matches!(self, Self::SuperAdmin | Self::Admin)
    }

    pub fn can_write(self) -> bool {
        matches!(self, Self::SuperAdmin | Self::Admin | Self::Operator)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserAccess {
    pub role: UserRole,
    pub allowed_sites: BTreeSet<String>,
    pub allowed_databases: BTreeSet<String>,
}

impl UserAccess {
    pub fn super_admin() -> Self {
        Self {
            role: UserRole::SuperAdmin,
            allowed_sites: BTreeSet::new(),
            allowed_databases: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredSubUser {
    pub username: String,
    pub display_name: String,
    pub role: UserRole,
    pub enabled: bool,
    #[serde(default)]
    pub allowed_sites: Vec<String>,
    #[serde(default)]
    pub allowed_databases: Vec<String>,
    pub salt: String,
    pub hash: String,
    pub revision: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_login_at: Option<DateTime<Utc>>,
}

impl StoredSubUser {
    fn to_access(&self) -> UserAccess {
        UserAccess {
            role: self.role,
            allowed_sites: self.allowed_sites.iter().cloned().collect(),
            allowed_databases: self.allowed_databases.iter().cloned().collect(),
        }
    }

    fn revision_bytes(&self) -> Option<[u8; 16]> {
        let raw = hex::decode(&self.revision).ok()?;
        raw.try_into().ok()
    }

    fn to_public(&self, data_dir: &FsPath) -> UserPublicView {
        UserPublicView {
            username: self.username.clone(),
            display_name: self.display_name.clone(),
            role: self.role,
            enabled: self.enabled,
            allowed_sites: self.allowed_sites.clone(),
            allowed_databases: self.allowed_databases.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
            last_login_at: self.last_login_at,
            totp_enabled: crate::totp::is_enabled(data_dir, &self.username),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct UserPublicView {
    pub username: String,
    pub display_name: String,
    pub role: UserRole,
    pub enabled: bool,
    pub allowed_sites: Vec<String>,
    pub allowed_databases: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
    pub totp_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct UsersFile {
    pub version: u32,
    #[serde(default)]
    pub users: Vec<StoredSubUser>,
}

impl Default for UsersFile {
    fn default() -> Self {
        Self {
            version: 1,
            users: Vec::new(),
        }
    }
}

fn load_users(data_dir: &FsPath) -> UsersFile {
    let Ok(raw) = fs::read_to_string(data_dir.join(USERS_FILE)) else {
        return UsersFile::default();
    };
    serde_json::from_str::<UsersFile>(&raw).unwrap_or_default()
}

fn save_users(data_dir: &FsPath, store: &UsersFile) -> io::Result<()> {
    fs::create_dir_all(data_dir)?;
    let bytes = serde_json::to_vec_pretty(store)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut tmp = tempfile::NamedTempFile::new_in(data_dir)?;
    tmp.write_all(&bytes)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    tmp.as_file().sync_all()?;
    tmp.persist(data_dir.join(USERS_FILE))
        .map_err(|e| e.error)?;
    Ok(())
}

fn hash_password(password: &[u8]) -> Result<(String, String), String> {
    let salt = random_bytes::<16>().map_err(|e| e.to_string())?;
    let mut hash = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        PBKDF2_ITERATIONS,
        &salt,
        password,
        &mut hash,
    );
    Ok((hex::encode(salt), hex::encode(hash)))
}

fn verify_hash(salt_hex: &str, hash_hex: &str, password: &[u8]) -> bool {
    let (Ok(salt), Ok(expected)) = (hex::decode(salt_hex), hex::decode(hash_hex)) else {
        return false;
    };
    if salt.len() != 16 || expected.len() != 32 {
        return false;
    }
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        PBKDF2_ITERATIONS,
        &salt,
        password,
        &expected,
    )
    .is_ok()
}

fn fresh_revision_hex() -> Result<String, String> {
    random_bytes::<16>()
        .map(hex::encode)
        .map_err(|e| e.to_string())
}

pub(crate) fn validate_site_scope_entry(raw: &str) -> Option<String> {
    let clean = raw.trim().to_ascii_lowercase();
    is_valid_site_name(&clean).then_some(clean)
}

pub(crate) fn validate_db_scope_entry(raw: &str) -> Option<String> {
    let clean = raw.trim().to_ascii_lowercase();
    let (engine, db_name) = clean.split_once(':')?;
    if !matches!(engine, "mariadb" | "postgres" | "mongodb") {
        return None;
    }
    if !is_valid_db_identifier(db_name) {
        return None;
    }
    Some(format!("{engine}:{db_name}"))
}

fn sanitize_display_name(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize_site_list(items: &[String]) -> Result<Vec<String>, ApiError> {
    let mut set = BTreeSet::new();
    for item in items {
        let valid = validate_site_scope_entry(item).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("Tên site phân quyền không hợp lệ: {}", item.trim()),
            )
        })?;
        set.insert(valid);
    }
    Ok(set.into_iter().collect())
}

fn sanitize_db_list(items: &[String]) -> Result<Vec<String>, ApiError> {
    let mut set = BTreeSet::new();
    for item in items {
        let valid = validate_db_scope_entry(item).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                format!(
                    "Tên database phân quyền không hợp lệ (dạng engine:db_name): {}",
                    item.trim()
                ),
            )
        })?;
        set.insert(valid);
    }
    Ok(set.into_iter().collect())
}

pub(crate) fn verify_sub_user(
    data_dir: &FsPath,
    username: &str,
    password: &[u8],
) -> Option<(String, [u8; 16], UserAccess)> {
    let mut store = load_users(data_dir);
    let idx = store
        .users
        .iter()
        .position(|u| u.username == username && u.enabled)?;
    if !verify_hash(&store.users[idx].salt, &store.users[idx].hash, password) {
        return None;
    }
    let rev = store.users[idx].revision_bytes()?;
    let access = store.users[idx].to_access();
    let matched_name = store.users[idx].username.clone();
    store.users[idx].last_login_at = Some(Utc::now());
    let _ = save_users(data_dir, &store);
    Some((matched_name, rev, access))
}

pub(crate) fn current_sub_user_state(
    data_dir: &FsPath,
    username: &str,
) -> Option<([u8; 16], UserAccess)> {
    let store = load_users(data_dir);
    let user = store
        .users
        .iter()
        .find(|u| u.username == username && u.enabled)?;
    Some((user.revision_bytes()?, user.to_access()))
}

pub(crate) fn rotate_sub_user_password(
    data_dir: &FsPath,
    username: &str,
    expected_revision: [u8; 16],
    current_pw: &[u8],
    new_pw: &[u8],
) -> Result<Rotation, io::Error> {
    let mut store = load_users(data_dir);
    let Some(user) = store.users.iter_mut().find(|u| u.username == username && u.enabled) else {
        return Ok(Rotation::Stale);
    };
    if user.revision_bytes() != Some(expected_revision) {
        return Ok(Rotation::Stale);
    }
    if !verify_hash(&user.salt, &user.hash, current_pw) {
        return Ok(Rotation::WrongPassword);
    }
    let (salt, hash) =
        hash_password(new_pw).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    let rev = fresh_revision_hex().map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    user.salt = salt;
    user.hash = hash;
    user.revision = rev;
    user.updated_at = Utc::now();
    save_users(data_dir, &store)?;
    Ok(Rotation::Changed)
}

#[derive(Clone)]
struct UsersState {
    auth: Arc<Auth>,
    sites: Arc<SiteManager>,
    data_dir: PathBuf,
    root_socket: String,
    write_lock: Arc<std::sync::Mutex<()>>,
}

pub(crate) fn routes(auth: Arc<Auth>, sites: Arc<SiteManager>, root_socket: String) -> Router {
    let data_dir = sites.state_dir().to_path_buf();
    let state = UsersState {
        auth,
        sites,
        data_dir,
        root_socket,
        write_lock: Arc::new(std::sync::Mutex::new(())),
    };
    Router::new()
        .route("/panel/api/users", get(list_users).post(create_user))
        .route("/panel/api/users/{username}/update", post(update_user))
        .route("/panel/api/users/{username}/delete", post(delete_user))
        .route("/panel/api/users/{username}/reset-2fa", post(reset_user_2fa))
        .with_state(state)
}

async fn list_users(
    State(state): State<UsersState>,
    Extension(session): Extension<Session>,
) -> Result<Json<serde_json::Value>, ApiError> {
    session.require_admin()?;
    let users: Vec<UserPublicView> = load_users(&state.data_dir)
        .users
        .iter()
        .map(|u| u.to_public(&state.data_dir))
        .collect();
    let super_admin = state.auth.primary_username().unwrap_or_default();
    let available_sites: Vec<serde_json::Value> = state
        .sites
        .list()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|s| {
            json!({
                "name": s.name,
                "hostname": s.hostname,
                "runtime": s.runtime,
            })
        })
        .collect();
    let available_databases: Vec<serde_json::Value> = root_rpc::call_data(
        &state.root_socket,
        &RootRequest::Database {
            op: DatabaseOp::Overview,
        },
        10,
    )
    .await
    .ok()
    .and_then(|d| d["databases"].as_array().cloned())
    .unwrap_or_default()
    .into_iter()
    .filter_map(|db| {
        let engine = db["engine"].as_str()?;
        let name = db["name"].as_str()?;
        Some(json!({
            "key": format!("{engine}:{name}"),
            "engine": engine,
            "name": name,
        }))
    })
    .collect();

    Ok(Json(json!({
        "super_admin": super_admin,
        "users": users,
        "available_sites": available_sites,
        "available_databases": available_databases,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateUserBody {
    username: String,
    #[serde(default)]
    display_name: String,
    password: String,
    role: UserRole,
    #[serde(default)]
    allowed_sites: Vec<String>,
    #[serde(default)]
    allowed_databases: Vec<String>,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_true() -> bool {
    true
}

async fn create_user(
    State(state): State<UsersState>,
    Extension(session): Extension<Session>,
    headers: axum::http::HeaderMap,
    body: Result<Json<CreateUserBody>, JsonRejection>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    session.require_admin()?;
    let Json(req) = body?;
    let username = req.username.trim().to_string();
    if !valid_username(&username) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Tên đăng nhập không hợp lệ (1–64 ký tự chữ, số, -, _, .).",
        ));
    }
    if req.role == UserRole::SuperAdmin {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Không thể tạo thêm tài khoản Super Admin.",
        ));
    }
    let password = Zeroizing::new(req.password);
    if !valid_password(password.as_bytes()) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Mật khẩu cần dài 12–1024 byte và không chứa ký tự xuống dòng.",
        ));
    }
    let primary_name = state.auth.primary_username().unwrap_or_default();
    if username.eq_ignore_ascii_case(&primary_name) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "Tên đăng nhập trùng với tài khoản Super Admin.",
        ));
    }

    let allowed_sites = if req.role.is_admin() {
        Vec::new()
    } else {
        sanitize_site_list(&req.allowed_sites)?
    };
    let allowed_databases = if req.role.is_admin() {
        Vec::new()
    } else {
        sanitize_db_list(&req.allowed_databases)?
    };
    let display_name = sanitize_display_name(&req.display_name);

    let (salt, hash) = tokio::task::spawn_blocking(move || hash_password(password.as_bytes()))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let revision = fresh_revision_hex().map_err(|_| ApiError::internal())?;
    let now = Utc::now();

    let created = {
        let _guard = state.write_lock.lock().map_err(|_| ApiError::internal())?;
        let mut store = load_users(&state.data_dir);
        if store.users.len() >= MAX_SUB_USERS {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "Đã đạt giới hạn tối đa 64 tài khoản phụ.",
            ));
        }
        if store
            .users
            .iter()
            .any(|u| u.username.eq_ignore_ascii_case(&username))
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "Tên đăng nhập đã tồn tại.",
            ));
        }
        let user = StoredSubUser {
            username: username.clone(),
            display_name,
            role: req.role,
            enabled: req.enabled,
            allowed_sites,
            allowed_databases,
            salt,
            hash,
            revision,
            created_at: now,
            updated_at: now,
            last_login_at: None,
        };
        let pub_view = user.to_public(&state.data_dir);
        store.users.push(user);
        save_users(&state.data_dir, &store).map_err(|_| ApiError::internal())?;
        pub_view
    };

    crate::audit::record(
        &state.data_dir,
        session.username(),
        crate::audit::role_str(session.access.role),
        "user_create",
        &username,
        &crate::audit::client_ip(&headers),
        true,
        format!("Tạo tài khoản vai trò {:?}", req.role),
    );
    state.sites.push_ai_event(format!(
        "{} đã tạo tài khoản phụ {} ({:?}).",
        session.username(),
        username,
        req.role
    ));

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "message": format!("Đã tạo tài khoản {username}."),
            "user": created,
        })),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateUserBody {
    display_name: Option<String>,
    role: Option<UserRole>,
    enabled: Option<bool>,
    allowed_sites: Option<Vec<String>>,
    allowed_databases: Option<Vec<String>>,
    new_password: Option<String>,
}

async fn update_user(
    State(state): State<UsersState>,
    Extension(session): Extension<Session>,
    headers: axum::http::HeaderMap,
    Path(username): Path<String>,
    body: Result<Json<UpdateUserBody>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    session.require_admin()?;
    let Json(req) = body?;
    if !valid_username(&username) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Tên đăng nhập không hợp lệ.",
        ));
    }
    if req.role == Some(UserRole::SuperAdmin) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Không thể gán vai trò Super Admin.",
        ));
    }

    let next_sites = match &req.allowed_sites {
        Some(list) => Some(sanitize_site_list(list)?),
        None => None,
    };
    let next_dbs = match &req.allowed_databases {
        Some(list) => Some(sanitize_db_list(list)?),
        None => None,
    };

    let new_pw_hashed = match req.new_password.as_deref() {
        Some(pw) if !pw.is_empty() => {
            if pw.len() > MAX_PASSWORD || !valid_password(pw.as_bytes()) {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "Mật khẩu mới cần dài 12–1024 byte và không chứa ký tự xuống dòng.",
                ));
            }
            let owned = Zeroizing::new(pw.to_string());
            let pair = tokio::task::spawn_blocking(move || hash_password(owned.as_bytes()))
                .await
                .map_err(|_| ApiError::internal())?
                .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
            Some(pair)
        }
        _ => None,
    };

    let updated = {
        let _guard = state.write_lock.lock().map_err(|_| ApiError::internal())?;
        let mut store = load_users(&state.data_dir);
        let Some(user) = store.users.iter_mut().find(|u| u.username == username) else {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "Không tìm thấy tài khoản.",
            ));
        };
        if let Some(name) = req.display_name {
            user.display_name = sanitize_display_name(&name);
        }
        if let Some(role) = req.role {
            user.role = role;
        }
        if let Some(enabled) = req.enabled {
            user.enabled = enabled;
        }
        if user.role.is_admin() {
            user.allowed_sites.clear();
            user.allowed_databases.clear();
        } else {
            if let Some(sites) = next_sites {
                user.allowed_sites = sites;
            }
            if let Some(dbs) = next_dbs {
                user.allowed_databases = dbs;
            }
        }
        if let Some((salt, hash)) = new_pw_hashed {
            user.salt = salt;
            user.hash = hash;
        }
        // Rotate revision so any existing session for this user must re-authenticate.
        user.revision = fresh_revision_hex().map_err(|_| ApiError::internal())?;
        user.updated_at = Utc::now();
        let pub_view = user.to_public(&state.data_dir);
        save_users(&state.data_dir, &store).map_err(|_| ApiError::internal())?;
        pub_view
    };

    state.auth.revoke_user(&username);
    crate::audit::record(
        &state.data_dir,
        session.username(),
        crate::audit::role_str(session.access.role),
        "user_update",
        &username,
        &crate::audit::client_ip(&headers),
        true,
        "Cập nhật quyền / trạng thái tài khoản",
    );
    Ok(Json(json!({
        "ok": true,
        "message": format!("Đã cập nhật quyền cho tài khoản {username}."),
        "user": updated,
    })))
}

async fn delete_user(
    State(state): State<UsersState>,
    Extension(session): Extension<Session>,
    headers: axum::http::HeaderMap,
    Path(username): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    session.require_admin()?;
    {
        let _guard = state.write_lock.lock().map_err(|_| ApiError::internal())?;
        let mut store = load_users(&state.data_dir);
        let before = store.users.len();
        store.users.retain(|u| u.username != username);
        if store.users.len() == before {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "Không tìm thấy tài khoản.",
            ));
        }
        save_users(&state.data_dir, &store).map_err(|_| ApiError::internal())?;
    }
    let _ = crate::totp::reset_for_user(&state.data_dir, &username);
    state.auth.revoke_user(&username);
    crate::audit::record(
        &state.data_dir,
        session.username(),
        crate::audit::role_str(session.access.role),
        "user_delete",
        &username,
        &crate::audit::client_ip(&headers),
        true,
        "Đã xoá tài khoản phụ",
    );
    state.sites.push_ai_event(format!(
        "{} đã xoá tài khoản phụ {}.",
        session.username(),
        username
    ));
    Ok(Json(json!({
        "ok": true,
        "message": format!("Đã xoá tài khoản {username}."),
    })))
}

async fn reset_user_2fa(
    State(state): State<UsersState>,
    Extension(session): Extension<Session>,
    headers: axum::http::HeaderMap,
    Path(username): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    session.require_admin()?;
    if !valid_username(&username) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Tên đăng nhập không hợp lệ.",
        ));
    }
    let removed = crate::totp::reset_for_user(&state.data_dir, &username)
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    crate::audit::record(
        &state.data_dir,
        session.username(),
        crate::audit::role_str(session.access.role),
        "user_reset_2fa",
        &username,
        &crate::audit::client_ip(&headers),
        true,
        if removed {
            "Đã gỡ 2FA cho tài khoản"
        } else {
            "Tài khoản chưa bật 2FA"
        },
    );
    Ok(Json(json!({
        "ok": true,
        "removed": removed,
        "message": if removed {
            format!("Đã gỡ xác thực 2 lớp cho tài khoản {username}.")
        } else {
            format!("Tài khoản {username} hiện không bật 2FA.")
        },
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::Auth,
        credentials::{set_password, Account},
        origin::ManagementOrigin,
        server,
        sites::SiteManager,
    };
    use axum::{
        body::{to_bytes, Body},
        http::{header, Method, Request},
    };
    use mpn_protocol::{IsolationEngine, RuntimeConfig, SiteConfig, SslMode};
    use tower::ServiceExt;

    const ORIGIN: &str = "https://panel.example.com";
    const ADMIN_PW: &str = "super-admin-password-123";
    const OP_PW: &str = "operator-password-456";
    const VIEWER_PW: &str = "viewer-password-789";

    fn site_cfg(name: &str, host: &str) -> SiteConfig {
        let user = format!("site_{}", name.replace('-', "_"));
        SiteConfig {
            name: name.into(),
            system_user: user.clone(),
            root_dir: format!("/home/{user}/www"),
            hostnames: vec![host.into()],
            runtime: RuntimeConfig::Static { spa_fallback: true },
            isolation: IsolationEngine::NativeSystemd,
            codebase: Default::default(),
            ssl_mode: SslMode::None,
            speed_boost: false,
            custom_vhost: None,
            waf_mode: mpn_protocol::WafMode::Off,
            nginx_options: Default::default(),
        }
    }

    async fn http_call(
        app: &Router,
        method: Method,
        uri: &str,
        headers: &[(&str, &str)],
        body: Option<serde_json::Value>,
    ) -> axum::response::Response {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, "panel.example.com");
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let body = match body {
            Some(v) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(&v).unwrap())
            }
            None => Body::empty(),
        };
        app.clone().oneshot(builder.body(body).unwrap()).await.unwrap()
    }

    async fn json_body(resp: axum::response::Response) -> serde_json::Value {
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn login_as(app: &Router, username: &str, password: &str) -> (String, String, serde_json::Value) {
        let resp = http_call(
            app,
            Method::POST,
            "/panel/api/login",
            &[("origin", ORIGIN)],
            Some(json!({ "username": username, "password": password })),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "login failed for {username}");
        let cookie = resp.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let info = json_body(resp).await;
        let csrf = info["csrf"].as_str().unwrap().to_string();
        (cookie, csrf, info)
    }

    #[test]
    fn scope_validators_accept_valid_and_reject_invalid() {
        assert_eq!(validate_site_scope_entry("Shop-1"), Some("shop-1".into()));
        assert_eq!(validate_site_scope_entry("../etc"), None);
        assert_eq!(
            validate_db_scope_entry("MariaDB:shop_db"),
            Some("mariadb:shop_db".into())
        );
        assert_eq!(validate_db_scope_entry("mysql:shop_db"), None);
        assert_eq!(validate_db_scope_entry("mariadb:mysql"), None);
        assert_eq!(validate_db_scope_entry("no_colon"), None);
    }

    #[tokio::test]
    async fn rbac_enforces_domain_db_scopes_and_immediate_revocation() {
        let dir = tempfile::tempdir().unwrap();
        let account_path = dir.path().join("account.json");
        set_password(&account_path, "admin", ADMIN_PW.as_bytes()).unwrap();
        let auth = Arc::new(Auth::new(Account::load(&account_path).unwrap()));
        let origin = Arc::new(ManagementOrigin::parse(ORIGIN).unwrap());
        let socket = dir.path().join("root.sock").to_str().unwrap().to_owned();
        let sites = Arc::new(
            SiteManager::new(dir.path().join("data"), socket.clone(), "panel.example.com".into(), 443)
                .unwrap(),
        );
        let _ = sites.create(site_cfg("alpha", "alpha.example.com"), None).await;
        let _ = sites.create(site_cfg("beta", "beta.example.com"), None).await;

        let app = server::router(auth, origin, sites.clone(), socket);

        // 1. Super admin logs in and creates Operator (alpha + mariadb:alpha_db) & Viewer (alpha)
        let (admin_cookie, admin_csrf, admin_info) = login_as(&app, "admin", ADMIN_PW).await;
        assert_eq!(admin_info["role"], "super_admin");
        assert_eq!(admin_info["is_admin"], true);

        let create_op = http_call(
            &app,
            Method::POST,
            "/panel/api/users",
            &[("origin", ORIGIN), ("cookie", &admin_cookie), ("x-rustpanel-csrf", &admin_csrf)],
            Some(json!({
                "username": "dev_alpha",
                "display_name": "Dev Alpha",
                "password": OP_PW,
                "role": "operator",
                "allowed_sites": ["alpha"],
                "allowed_databases": ["mariadb:alpha_db"],
            })),
        )
        .await;
        assert_eq!(create_op.status(), StatusCode::CREATED);

        let create_viewer = http_call(
            &app,
            Method::POST,
            "/panel/api/users",
            &[("origin", ORIGIN), ("cookie", &admin_cookie), ("x-rustpanel-csrf", &admin_csrf)],
            Some(json!({
                "username": "view_alpha",
                "display_name": "Viewer Alpha",
                "password": VIEWER_PW,
                "role": "viewer",
                "allowed_sites": ["alpha"],
                "allowed_databases": ["mariadb:alpha_db"],
            })),
        )
        .await;
        assert_eq!(create_viewer.status(), StatusCode::CREATED);

        // 2. Operator logs in and sees only alpha
        let (op_cookie, op_csrf, op_info) = login_as(&app, "dev_alpha", OP_PW).await;
        assert_eq!(op_info["role"], "operator");
        assert_eq!(op_info["is_admin"], false);
        assert_eq!(op_info["can_write"], true);

        let ov = http_call(&app, Method::GET, "/panel/api/overview", &[("cookie", &op_cookie)], None).await;
        assert_eq!(ov.status(), StatusCode::OK);
        let ov_json = json_body(ov).await;
        let site_names: Vec<&str> = ov_json["sites"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["name"].as_str().unwrap())
            .collect();
        assert_eq!(site_names, vec!["alpha"]);

        // Operator blocked from beta site, admin endpoints, site create/delete, DB create/delete/other dump
        for (method, path, payload) in [
            (Method::GET, "/panel/api/sites/beta/logs", None),
            (Method::GET, "/panel/api/users", None),
            (Method::GET, "/panel/api/docker", None),
            (Method::GET, "/panel/api/security", None),
            (Method::POST, "/panel/api/sites", Some(json!({}))),
            (Method::POST, "/panel/api/sites/alpha/delete", Some(json!({ "purge_files": false }))),
            (Method::POST, "/panel/api/databases", Some(json!({}))),
            (Method::GET, "/panel/api/databases/mariadb/beta_db/dump", None),
        ] {
            let resp = http_call(
                &app,
                method,
                path,
                &[("origin", ORIGIN), ("cookie", &op_cookie), ("x-rustpanel-csrf", &op_csrf)],
                payload,
            )
            .await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "expected 403 for operator on {path}");
        }

        // Operator settings inbox returns empty (no VPS notifications leaked)
        let settings_resp = http_call(&app, Method::GET, "/panel/api/settings", &[("cookie", &op_cookie)], None).await;
        assert_eq!(settings_resp.status(), StatusCode::OK);
        assert_eq!(json_body(settings_resp).await["notifications"], json!([]));

        // 3. Viewer cannot write to alpha or dump alpha_db
        let (vw_cookie, vw_csrf, vw_info) = login_as(&app, "view_alpha", VIEWER_PW).await;
        assert_eq!(vw_info["role"], "viewer");
        assert_eq!(vw_info["can_write"], false);
        for (method, path, payload) in [
            (Method::POST, "/panel/api/sites/alpha/restart", Some(json!({}))),
            (Method::POST, "/panel/api/deployments/trigger", Some(json!({ "site": "alpha" }))),
            (Method::GET, "/panel/api/databases/mariadb/alpha_db/dump", None),
        ] {
            let resp = http_call(
                &app,
                method,
                path,
                &[("origin", ORIGIN), ("cookie", &vw_cookie), ("x-rustpanel-csrf", &vw_csrf)],
                payload,
            )
            .await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "expected 403 for viewer on {path}");
        }

        // 4. Disabling operator immediately revokes existing session
        let disable_resp = http_call(
            &app,
            Method::POST,
            "/panel/api/users/dev_alpha/update",
            &[("origin", ORIGIN), ("cookie", &admin_cookie), ("x-rustpanel-csrf", &admin_csrf)],
            Some(json!({ "enabled": false })),
        )
        .await;
        assert_eq!(disable_resp.status(), StatusCode::OK);

        let revoked = http_call(&app, Method::GET, "/panel/api/session", &[("cookie", &op_cookie)], None).await;
        assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);

        // 5. Sub-user password change updates users.json without touching Super Admin account.json
        let new_vw_pw = "new-viewer-password-999";
        let pw_change = http_call(
            &app,
            Method::POST,
            "/panel/api/settings/password",
            &[("origin", ORIGIN), ("cookie", &vw_cookie), ("x-rustpanel-csrf", &vw_csrf)],
            Some(json!({
                "current_password": VIEWER_PW,
                "new_password": new_vw_pw,
                "confirmation": new_vw_pw,
            })),
        )
        .await;
        assert_eq!(pw_change.status(), StatusCode::NO_CONTENT);
        // Super admin still logs in with original password
        let _ = login_as(&app, "admin", ADMIN_PW).await;
        // Viewer logs in with new password
        let _ = login_as(&app, "view_alpha", new_vw_pw).await;
    }

    #[tokio::test]
    async fn totp_2fa_login_flow_recovery_reset_and_audit_log_rbac() {
        let dir = tempfile::tempdir().unwrap();
        let account_path = dir.path().join("account.json");
        set_password(&account_path, "admin", ADMIN_PW.as_bytes()).unwrap();
        let auth = Arc::new(Auth::new(Account::load(&account_path).unwrap()));
        let origin = Arc::new(ManagementOrigin::parse(ORIGIN).unwrap());
        let socket = dir.path().join("root.sock").to_str().unwrap().to_owned();
        let sites = Arc::new(
            SiteManager::new(
                dir.path().join("data"),
                socket.clone(),
                "panel.example.com".into(),
                443,
            )
            .unwrap(),
        );
        let app = server::router(auth, origin, sites.clone(), socket);
        let (admin_cookie, admin_csrf, _) = login_as(&app, "admin", ADMIN_PW).await;

        // Create sub-user
        let create_op = http_call(
            &app,
            Method::POST,
            "/panel/api/users",
            &[
                ("origin", ORIGIN),
                ("cookie", &admin_cookie),
                ("x-rustpanel-csrf", &admin_csrf),
            ],
            Some(json!({
                "username": "ops2fa",
                "display_name": "Ops 2FA",
                "password": OP_PW,
                "role": "operator",
                "allowed_sites": [],
                "allowed_databases": [],
            })),
        )
        .await;
        assert_eq!(create_op.status(), StatusCode::CREATED);

        // Sub-user logs in and sets up 2FA
        let (op_cookie, op_csrf, _) = login_as(&app, "ops2fa", OP_PW).await;
        let setup = http_call(
            &app,
            Method::POST,
            "/panel/api/settings/2fa/setup",
            &[
                ("origin", ORIGIN),
                ("cookie", &op_cookie),
                ("x-rustpanel-csrf", &op_csrf),
            ],
            Some(json!({})),
        )
        .await;
        assert_eq!(setup.status(), StatusCode::OK);
        let setup_json = json_body(setup).await;
        let secret_b32 = setup_json["secret"].as_str().unwrap().to_string();
        assert!(setup_json["otpauth_uri"].as_str().unwrap().starts_with("otpauth://totp/"));

        let secret_bytes = crate::totp::base32_decode(&secret_b32).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let valid_code = crate::totp::totp_code_at(&secret_bytes, now);

        // Enable 2FA with valid TOTP code
        let enable = http_call(
            &app,
            Method::POST,
            "/panel/api/settings/2fa/enable",
            &[
                ("origin", ORIGIN),
                ("cookie", &op_cookie),
                ("x-rustpanel-csrf", &op_csrf),
            ],
            Some(json!({ "code": valid_code })),
        )
        .await;
        assert_eq!(enable.status(), StatusCode::OK);
        let enable_json = json_body(enable).await;
        let recovery_code = enable_json["recovery_codes"][0].as_str().unwrap().to_string();

        // Password-only login returns 401 with totp_required: true
        let need_2fa = http_call(
            &app,
            Method::POST,
            "/panel/api/login",
            &[("origin", ORIGIN)],
            Some(json!({ "username": "ops2fa", "password": OP_PW })),
        )
        .await;
        assert_eq!(need_2fa.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(need_2fa).await["totp_required"], true);

        // Replaying the same TOTP code from enable is rejected
        let replay = http_call(
            &app,
            Method::POST,
            "/panel/api/login",
            &[("origin", ORIGIN)],
            Some(json!({ "username": "ops2fa", "password": OP_PW, "totp_code": valid_code })),
        )
        .await;
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

        // Recovery code works once
        let rec_ok = http_call(
            &app,
            Method::POST,
            "/panel/api/login",
            &[("origin", ORIGIN)],
            Some(json!({ "username": "ops2fa", "password": OP_PW, "totp_code": recovery_code })),
        )
        .await;
        assert_eq!(rec_ok.status(), StatusCode::OK);

        // Reusing same recovery code fails
        let rec_dup = http_call(
            &app,
            Method::POST,
            "/panel/api/login",
            &[("origin", ORIGIN)],
            Some(json!({ "username": "ops2fa", "password": OP_PW, "totp_code": recovery_code })),
        )
        .await;
        assert_eq!(rec_dup.status(), StatusCode::UNAUTHORIZED);

        // Sub-user cannot read admin Audit Log (403)
        let audit_denied = http_call(
            &app,
            Method::GET,
            "/panel/api/audit",
            &[("cookie", &op_cookie)],
            None,
        )
        .await;
        assert_eq!(audit_denied.status(), StatusCode::FORBIDDEN);

        // Admin reads Audit Log and sees recorded events
        let audit_ok = http_call(
            &app,
            Method::GET,
            "/panel/api/audit",
            &[("cookie", &admin_cookie)],
            None,
        )
        .await;
        assert_eq!(audit_ok.status(), StatusCode::OK);
        let audit_json = json_body(audit_ok).await;
        let actions: Vec<&str> = audit_json["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["action"].as_str().unwrap())
            .collect();
        assert!(actions.contains(&"login"));
        assert!(actions.contains(&"user_create"));
        assert!(actions.contains(&"2fa_enable"));
        assert!(actions.contains(&"login_2fa_failed"));

        // Admin resets sub-user 2FA -> password-only login works again
        let reset = http_call(
            &app,
            Method::POST,
            "/panel/api/users/ops2fa/reset-2fa",
            &[
                ("origin", ORIGIN),
                ("cookie", &admin_cookie),
                ("x-rustpanel-csrf", &admin_csrf),
            ],
            Some(json!({})),
        )
        .await;
        assert_eq!(reset.status(), StatusCode::OK);
        let _ = login_as(&app, "ops2fa", OP_PW).await;
    }
}
