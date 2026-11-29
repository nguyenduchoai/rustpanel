use crate::{
    cookies::{cookie_id, session_cookie},
    credentials::{random_bytes, valid_username, Account, MAX_PASSWORD},
    http_error::ApiError,
    origin::single_header,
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
}

#[derive(Clone)]
pub struct Session {
    id: String,
    info: SessionInfo,
    expires: Instant,
}

#[derive(Default)]
struct AuthState {
    sessions: HashMap<String, Session>,
    attempts: VecDeque<(Instant, Option<IpAddr>)>,
}

pub struct Auth {
    account: Arc<Account>,
    state: Mutex<AuthState>,
    verifying: Arc<Semaphore>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    username: String,
    password: String,
}

impl Auth {
    pub fn new(account: Account) -> Self {
        Self {
            account: Arc::new(account),
            state: Mutex::default(),
            verifying: Arc::new(Semaphore::new(2)),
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

    fn issue(&self, previous: Option<&str>) -> Result<Session, ApiError> {
        let token = || {
            random_bytes::<32>()
                .map(hex::encode)
                .map_err(|_| ApiError::internal())
        };
        let now = Instant::now();
        let session = Session {
            id: token()?,
            info: SessionInfo {
                username: self.account.username.clone(),
                csrf: token()?,
            },
            expires: now + SESSION_TTL,
        };
        let mut state = self.state.lock().map_err(|_| ApiError::internal())?;
        state
            .sessions
            .retain(|id, entry| entry.expires > now && Some(id.as_str()) != previous);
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
        let state = self.state.lock().map_err(|_| ApiError::internal())?;
        state
            .sessions
            .get(id)
            .filter(|s| s.expires > Instant::now())
            .cloned()
            .ok_or_else(ApiError::unauthorized)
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
    let account = auth.account.clone();
    let valid = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        account.verify(&login.username, password.as_bytes())
    })
    .await
    .map_err(|_| ApiError::internal())?;
    if !valid {
        return Err(invalid());
    }
    let session = auth.issue(cookie_id(&headers))?;
    let cookie = session_cookie(&session.id, SESSION_TTL.as_secs())?;
    Ok(([(header::SET_COOKIE, cookie)], Json(session.info)).into_response())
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
) -> Result<Response, ApiError> {
    auth.state
        .lock()
        .map_err(|_| ApiError::internal())?
        .sessions
        .remove(&session.id);
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, session_cookie("", 0)?)],
    )
        .into_response())
}
