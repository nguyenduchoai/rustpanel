use crate::{
    cookies::{cookie_id, session_cookie},
    credentials::{random_bytes, valid_username, Account, MAX_PASSWORD},
    http_error::ApiError,
    origin::single_header,
    users::{self, UserAccess, UserRole},
};
use axum::{
    extract::{rejection::JsonRejection, Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

#[path = "account-change.rs"]
pub mod password;

#[cfg(test)]
#[path = "session-state-tests.rs"]
mod tests;

const SESSION_TTL: Duration = Duration::from_secs(8 * 60 * 60);
const ATTEMPT_WINDOW: Duration = Duration::from_secs(5 * 60);
const MAX_ATTEMPTS: usize = 8;
const MAX_TOTAL_ATTEMPTS: usize = 64;

#[derive(Clone, Serialize)]
pub struct SessionInfo {
    username: String,
    csrf: String,
    role: UserRole,
    is_admin: bool,
    can_write: bool,
    allowed_sites: Vec<String>,
    allowed_databases: Vec<String>,
}

#[derive(Clone)]
pub struct Session {
    id: String,
    info: SessionInfo,
    expires: Instant,
    revision: [u8; 16],
    pub(crate) is_super_admin: bool,
    pub(crate) access: UserAccess,
}

impl Session {
    #[cfg(test)]
    pub(crate) fn test_admin() -> Self {
        let access = UserAccess::super_admin();
        Self {
            id: "test-session".into(),
            info: SessionInfo {
                username: "admin".into(),
                csrf: "test-csrf".into(),
                role: access.role,
                is_admin: true,
                can_write: true,
                allowed_sites: Vec::new(),
                allowed_databases: Vec::new(),
            },
            expires: Instant::now() + SESSION_TTL,
            revision: [0u8; 16],
            is_super_admin: true,
            access,
        }
    }

    #[cfg(test)]
    pub(crate) fn test_with_role(
        username: &str,
        role: UserRole,
        allowed_sites: Vec<String>,
        allowed_databases: Vec<String>,
    ) -> Self {
        let access = UserAccess {
            role,
            allowed_sites: allowed_sites.iter().cloned().collect(),
            allowed_databases: allowed_databases.iter().cloned().collect(),
        };
        Self {
            id: format!("test-{username}"),
            info: SessionInfo {
                username: username.into(),
                csrf: "test-csrf".into(),
                role,
                is_admin: role.is_admin(),
                can_write: role.can_write(),
                allowed_sites,
                allowed_databases,
            },
            expires: Instant::now() + SESSION_TTL,
            revision: [0u8; 16],
            is_super_admin: false,
            access,
        }
    }

    pub(crate) fn handle(&self) -> &str {
        &self.id
    }

    pub(crate) fn username(&self) -> &str {
        &self.info.username
    }

    pub(crate) fn is_admin(&self) -> bool {
        self.access.role.is_admin()
    }

    pub(crate) fn can_write(&self) -> bool {
        self.access.role.can_write()
    }

    pub(crate) fn require_admin(&self) -> Result<(), ApiError> {
        if self.is_admin() {
            Ok(())
        } else {
            Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "Chỉ quản trị viên mới được phép thực hiện thao tác này.",
            ))
        }
    }

    pub(crate) fn can_view_site(&self, site: &str) -> bool {
        self.is_admin() || self.access.allowed_sites.contains(site)
    }

    pub(crate) fn require_site_read(&self, site: &str) -> Result<(), ApiError> {
        if self.can_view_site(site) {
            Ok(())
        } else {
            Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "Tài khoản không được phân quyền truy cập website này.",
            ))
        }
    }

    pub(crate) fn require_site_write(&self, site: &str) -> Result<(), ApiError> {
        if self.can_view_site(site) && self.can_write() {
            Ok(())
        } else {
            Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "Tài khoản không có quyền thao tác ghi trên website này.",
            ))
        }
    }

    pub(crate) fn can_view_db(&self, engine: &str, db_name: &str) -> bool {
        if self.is_admin() {
            return true;
        }
        let key = format!("{}:{}", engine.to_ascii_lowercase(), db_name.to_ascii_lowercase());
        self.access.allowed_databases.contains(&key)
    }

    pub(crate) fn require_db_write(&self, engine: &str, db_name: &str) -> Result<(), ApiError> {
        if self.can_view_db(engine, db_name) && self.can_write() {
            Ok(())
        } else {
            Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "Tài khoản không có quyền thao tác trên cơ sở dữ liệu này.",
            ))
        }
    }
}

#[derive(Default)]
struct AuthState {
    sessions: HashMap<String, Session>,
    attempts: VecDeque<(Instant, Option<IpAddr>)>,
}

pub struct Auth {
    account_path: std::path::PathBuf,
    users_dir: Mutex<Option<std::path::PathBuf>>,
    state: Mutex<AuthState>,
    verifying: Arc<Semaphore>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    username: String,
    password: String,
    #[serde(default)]
    totp_code: Option<String>,
}

impl Auth {
    pub fn new(account: Account) -> Self {
        Self {
            account_path: account.path,
            users_dir: Mutex::new(None),
            state: Mutex::default(),
            verifying: Arc::new(Semaphore::new(2)),
        }
    }

    pub fn attach_users_dir(&self, dir: &std::path::Path) {
        if let Ok(mut guard) = self.users_dir.lock() {
            *guard = Some(dir.to_path_buf());
        }
    }

    pub(crate) fn users_dir(&self) -> Option<std::path::PathBuf> {
        self.users_dir.lock().ok().and_then(|g| g.clone())
    }

    pub(crate) fn primary_username(&self) -> Option<String> {
        self.account().ok().map(|a| a.username)
    }

    pub fn revoke_user(&self, username: &str) {
        if let Ok(mut state) = self.state.lock() {
            state
                .sessions
                .retain(|_, s| s.is_super_admin || s.info.username != username);
        }
    }

    fn register_attempt(&self, now: Instant, peer: Option<IpAddr>) -> Result<(), ApiError> {
        let mut state = self.state.lock().map_err(|_| ApiError::internal())?;
        state
            .attempts
            .retain(|(started, _)| now.duration_since(*started) < ATTEMPT_WINDOW);
        if state.attempts.len() >= MAX_TOTAL_ATTEMPTS
            || state.attempts.iter().filter(|(_, ip)| *ip == peer).count() >= MAX_ATTEMPTS
        {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "Quá nhiều lần đăng nhập. Thử lại sau 5 phút.",
            ));
        }
        // Count before verifying to bound concurrent attempts for this single administrator.
        state.attempts.push_back((now, peer));
        Ok(())
    }

    fn account(&self) -> Result<Account, ApiError> {
        Account::load(&self.account_path).map_err(|_| ApiError::internal())
    }

    fn issue(
        &self,
        username: String,
        revision: [u8; 16],
        is_super_admin: bool,
        access: UserAccess,
        previous: Option<&str>,
    ) -> Result<Session, ApiError> {
        let token = || {
            random_bytes::<32>()
                .map(hex::encode)
                .map_err(|_| ApiError::internal())
        };
        let now = Instant::now();
        let session = Session {
            id: token()?,
            info: SessionInfo {
                username: username.clone(),
                csrf: token()?,
                role: access.role,
                is_admin: access.role.is_admin(),
                can_write: access.role.can_write(),
                allowed_sites: access.allowed_sites.iter().cloned().collect(),
                allowed_databases: access.allowed_databases.iter().cloned().collect(),
            },
            expires: now + SESSION_TTL,
            revision,
            is_super_admin,
            access,
        };
        let mut state = self.state.lock().map_err(|_| ApiError::internal())?;
        if is_super_admin && self.account()?.revision() != revision {
            return Err(ApiError::unauthorized());
        }
        state.sessions.retain(|id, entry| {
            entry.expires > now
                && Some(id.as_str()) != previous
                && (!entry.is_super_admin || !is_super_admin || entry.revision == revision)
        });
        if state.sessions.len() >= 64 {
            if let Some(oldest) = state
                .sessions
                .values()
                .min_by_key(|item| item.expires)
                .cloned()
            {
                state.sessions.remove(&oldest.id);
            }
        }
        state.sessions.insert(session.id.clone(), session.clone());
        Ok(session)
    }

    fn get(&self, headers: &HeaderMap) -> Result<Session, ApiError> {
        let id = cookie_id(headers).ok_or_else(ApiError::unauthorized)?;
        let session = self
            .state
            .lock()
            .map_err(|_| ApiError::internal())?
            .sessions
            .get(id)
            .filter(|s| s.expires > Instant::now())
            .cloned()
            .ok_or_else(ApiError::unauthorized)?;
        if session.is_super_admin {
            if session.revision != self.account()?.revision() {
                self.state
                    .lock()
                    .map_err(|_| ApiError::internal())?
                    .sessions
                    .retain(|_, entry| !entry.is_super_admin || entry.revision != session.revision);
                return Err(ApiError::unauthorized());
            }
        } else {
            let Some(dir) = self.users_dir() else {
                return Err(ApiError::unauthorized());
            };
            let current = users::current_sub_user_state(&dir, &session.info.username);
            if current.as_ref().map(|(rev, _)| *rev) != Some(session.revision) {
                self.revoke_user(&session.info.username);
                return Err(ApiError::unauthorized());
            }
        }
        Ok(session)
    }
}

pub async fn login(
    State(auth): State<Arc<Auth>>,
    headers: HeaderMap,
    body: Result<Json<Login>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(login) = body?;
    let password = Zeroizing::new(login.password);
    let invalid = || ApiError::new(StatusCode::UNAUTHORIZED, "Sai tên đăng nhập hoặc mật khẩu.");
    if !valid_username(&login.username) || password.len() > MAX_PASSWORD {
        return Err(invalid());
    }
    let permit = auth.verifying.clone().try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "Đang xác minh đăng nhập. Vui lòng thử lại.",
        )
    })?;
    // The bundled Nginx vhost replaces X-Real-IP with its TCP peer address.
    // The global cap also applies when the header is absent or the address rotates.
    let peer = single_header(&headers, "x-real-ip").and_then(|value| value.parse().ok());
    auth.register_attempt(Instant::now(), peer)?;
    let account = auth.account()?;
    let users_dir = auth.users_dir();
    let username = login.username.clone();
    let client_ip = crate::audit::client_ip(&headers);
    let users_dir_for_audit = auth.users_dir();
    let verified = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if account.verify(&username, password.as_bytes()) {
            return Some((
                account.username.clone(),
                account.revision(),
                true,
                UserAccess::super_admin(),
            ));
        }
        if let Some(dir) = users_dir {
            if let Some((u, rev, access)) =
                users::verify_sub_user(&dir, &username, password.as_bytes())
            {
                return Some((u, rev, false, access));
            }
        }
        None
    })
    .await
    .map_err(|_| ApiError::internal())?;
    let Some(verified) = verified else {
        if let Some(dir) = users_dir_for_audit.as_deref() {
            crate::audit::record(
                dir,
                &login.username,
                "unknown",
                "login_failed",
                "panel",
                &client_ip,
                false,
                "Sai tên đăng nhập hoặc mật khẩu",
            );
        }
        return Err(invalid());
    };
    let role_label = crate::audit::role_str(verified.3.role);
    if let Some(dir) = users_dir_for_audit.as_deref() {
        if crate::totp::is_enabled(dir, &verified.0) {
            let code = login.totp_code.as_deref().map(str::trim).unwrap_or("");
            if code.is_empty() {
                return Ok((
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({
                        "error": "Tài khoản đã bật xác thực 2 lớp. Nhập mã 6 chữ số từ ứng dụng Authenticator (hoặc mã khôi phục).",
                        "totp_required": true,
                    })),
                )
                    .into_response());
            }
            let ok = crate::totp::verify_login_code(dir, &verified.0, code)
                .map_err(|_| ApiError::internal())?;
            if !ok {
                crate::audit::record(
                    dir,
                    &verified.0,
                    role_label,
                    "login_2fa_failed",
                    "panel",
                    &client_ip,
                    false,
                    "Mã 2FA hoặc mã khôi phục không đúng",
                );
                return Ok((
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({
                        "error": "Mã 2FA hoặc mã khôi phục không đúng.",
                        "totp_required": true,
                    })),
                )
                    .into_response());
            }
        }
    }
    let session = auth.issue(
        verified.0.clone(),
        verified.1,
        verified.2,
        verified.3,
        cookie_id(&headers),
    )?;
    if let Some(dir) = users_dir_for_audit.as_deref() {
        crate::audit::record(
            dir,
            &verified.0,
            role_label,
            "login",
            "panel",
            &client_ip,
            true,
            "Đăng nhập thành công",
        );
    }
    let cookie = session_cookie(&session.id, SESSION_TTL.as_secs())?;
    Ok(([(header::SET_COOKIE, cookie)], Json(session.info)).into_response())
}

pub async fn require_admin(request: Request, next: Next) -> Result<Response, ApiError> {
    let session = request
        .extensions()
        .get::<Session>()
        .ok_or_else(ApiError::unauthorized)?;
    session.require_admin()?;
    Ok(next.run(request).await)
}

pub async fn require_session(
    State(auth): State<Arc<Auth>>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let session = auth.get(request.headers())?;
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        let provided = single_header(request.headers(), "x-rustpanel-csrf").unwrap_or("");
        if !bool::from(session.info.csrf.as_bytes().ct_eq(provided.as_bytes())) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "Mã CSRF không hợp lệ.",
            ));
        }
    }
    request.extensions_mut().insert(session);
    Ok(next.run(request).await)
}

pub async fn current(Extension(session): Extension<Session>) -> Json<SessionInfo> {
    Json(session.info)
}

pub async fn logout(
    State(auth): State<Arc<Auth>>,
    Extension(session): Extension<Session>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    auth.state
        .lock()
        .map_err(|_| ApiError::internal())?
        .sessions
        .remove(&session.id);
    if let Some(dir) = auth.users_dir() {
        crate::audit::record(
            &dir,
            session.username(),
            crate::audit::role_str(session.access.role),
            "logout",
            "panel",
            &crate::audit::client_ip(&headers),
            true,
            "Đăng xuất",
        );
    }
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, session_cookie("", 0)?)],
    )
        .into_response())
}
