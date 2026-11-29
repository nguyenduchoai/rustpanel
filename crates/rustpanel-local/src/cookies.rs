use crate::http_error::ApiError;
use axum::http::{header, HeaderMap, HeaderValue};

const COOKIE: &str = "__Host-rustpanel_session";

pub fn cookie_id(headers: &HeaderMap) -> Option<&str> {
    let mut id = None;
    for line in headers.get_all(header::COOKIE) {
        for cookie in line.to_str().ok()?.split(';') {
            if let Some((COOKIE, value)) = cookie.trim().split_once('=') {
                if id.is_some()
                    || value.len() != 64
                    || !value.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return None;
                }
                id = Some(value);
            }
        }
    }
    id
}

pub fn session_cookie(value: &str, max_age: u64) -> Result<HeaderValue, ApiError> {
    HeaderValue::from_str(&format!(
        "{COOKIE}={value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={max_age}"
    ))
    .map_err(|_| ApiError::internal())
}
