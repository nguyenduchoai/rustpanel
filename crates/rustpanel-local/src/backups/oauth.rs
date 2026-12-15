//! Browser-based OAuth2 (PKCE) authorization link & code-exchange helper for Google Drive and OneDrive.
//! Lets admins authorize directly in their browser (aaPanel-style: click link -> approve -> paste
//! redirect URL or code -> automatic refresh-token JSON) without installing `rclone` on their laptop
//! and without routing credentials through any third-party relay server.

use crate::http_error::ApiError;
use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, Utc};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use url::Url;
use uuid::Uuid;

const LOOPBACK_REDIRECT_URI: &str = "http://127.0.0.1:53682/";
const SESSION_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_SESSIONS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum OAuthProvider {
    Gdrive,
    Onedrive,
}

#[derive(Clone)]
struct PendingOAuth {
    provider: OAuthProvider,
    client_id: String,
    client_secret: Option<String>,
    code_verifier: String,
    state: String,
    created_at: Instant,
}

#[derive(Default)]
pub(super) struct OAuthSessions {
    entries: Mutex<HashMap<String, PendingOAuth>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StartOAuthRequest {
    pub(super) provider: OAuthProvider,
    pub(super) client_id: String,
    #[serde(default)]
    pub(super) client_secret: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExchangeOAuthRequest {
    pub(super) session_id: String,
    pub(super) code_or_url: String,
}

fn base64url_nopad(bytes: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHA[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHA[(n & 63) as usize] as char);
        }
    }
    out
}

fn generate_pkce() -> Result<(String, String), ApiError> {
    let rng = SystemRandom::new();
    let mut raw = [0u8; 32];
    rng.fill(&mut raw).map_err(|_| ApiError::internal())?;
    let verifier = base64url_nopad(&raw);
    let hash = digest::digest(&digest::SHA256, verifier.as_bytes());
    let challenge = base64url_nopad(hash.as_ref());
    Ok((verifier, challenge))
}

fn clean_credential(raw: &str, label: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("{label} không hợp lệ."),
        ));
    }
    Ok(trimmed.to_string())
}

pub(super) fn extract_code_and_state(input: &str) -> Result<(String, Option<String>), ApiError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Hãy dán đường dẫn trả về (http://127.0.0.1:53682/?code=...) hoặc mã code cấp quyền.",
        ));
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let parsed = Url::parse(trimmed).map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "Đường dẫn trả về không đúng định dạng URL.",
            )
        })?;
        let mut code = None;
        let mut state = None;
        let mut oauth_err = None;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "code" if !v.trim().is_empty() => code = Some(v.trim().to_string()),
                "state" if !v.trim().is_empty() => state = Some(v.trim().to_string()),
                "error" if !v.trim().is_empty() => oauth_err = Some(v.trim().to_string()),
                _ => {}
            }
        }
        if let Some(err) = oauth_err {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("Nhà cung cấp từ chối cấp quyền ({err})."),
            ));
        }
        let code = code.ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "Không tìm thấy tham số `code=` trong đường dẫn bạn vừa dán.",
            )
        })?;
        return Ok((code, state));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Mã cấp quyền không được chứa khoảng trắng hay ký tự xuống dòng.",
        ));
    }
    Ok((trimmed.to_string(), None))
}

impl OAuthSessions {
    pub(super) fn start(&self, req: StartOAuthRequest) -> Result<Value, ApiError> {
        let client_id = clean_credential(&req.client_id, "OAuth Client ID")?;
        let client_secret = match req.client_secret.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(clean_credential(s, "OAuth Client Secret")?),
            None => None,
        };
        if req.provider == OAuthProvider::Gdrive && client_secret.is_none() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "Google Drive Desktop OAuth cần nhập cả Client ID và Client Secret.",
            ));
        }

        let (code_verifier, code_challenge) = generate_pkce()?;
        let session_id = Uuid::new_v4().to_string();
        let state = Uuid::new_v4().simple().to_string();

        let auth_url = match req.provider {
            OAuthProvider::Gdrive => {
                let mut u = Url::parse("https://accounts.google.com/o/oauth2/v2/auth")
                    .map_err(|_| ApiError::internal())?;
                u.query_pairs_mut()
                    .append_pair("client_id", &client_id)
                    .append_pair("redirect_uri", LOOPBACK_REDIRECT_URI)
                    .append_pair("response_type", "code")
                    .append_pair("scope", "https://www.googleapis.com/auth/drive")
                    .append_pair("access_type", "offline")
                    .append_pair("prompt", "consent")
                    .append_pair("code_challenge", &code_challenge)
                    .append_pair("code_challenge_method", "S256")
                    .append_pair("state", &state);
                u.to_string()
            }
            OAuthProvider::Onedrive => {
                let mut u =
                    Url::parse("https://login.microsoftonline.com/common/oauth2/v2.0/authorize")
                        .map_err(|_| ApiError::internal())?;
                u.query_pairs_mut()
                    .append_pair("client_id", &client_id)
                    .append_pair("redirect_uri", LOOPBACK_REDIRECT_URI)
                    .append_pair("response_type", "code")
                    .append_pair("scope", "Files.ReadWrite.All offline_access")
                    .append_pair("response_mode", "query")
                    .append_pair("code_challenge", &code_challenge)
                    .append_pair("code_challenge_method", "S256")
                    .append_pair("state", &state);
                u.to_string()
            }
        };

        let mut guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        guard.retain(|_, v| now.duration_since(v.created_at) < SESSION_TTL);
        if guard.len() >= MAX_SESSIONS {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(
            session_id.clone(),
            PendingOAuth {
                provider: req.provider,
                client_id,
                client_secret,
                code_verifier,
                state,
                created_at: now,
            },
        );

        Ok(json!({
            "session_id": session_id,
            "auth_url": auth_url,
            "redirect_uri": LOOPBACK_REDIRECT_URI,
            "expires_in_secs": SESSION_TTL.as_secs(),
        }))
    }

    pub(super) async fn exchange(&self, req: ExchangeOAuthRequest) -> Result<Value, ApiError> {
        let (code, returned_state) = extract_code_and_state(&req.code_or_url)?;
        let pending = {
            let mut guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
            let now = Instant::now();
            guard.retain(|_, v| now.duration_since(v.created_at) < SESSION_TTL);
            guard.remove(req.session_id.trim())
        }
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "Phiên cấp quyền đã hết hạn hoặc không tồn tại. Hãy bấm tạo lại link cấp quyền.",
            )
        })?;

        if let Some(st) = returned_state {
            if st != pending.state {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "Tham số state trong link trả về không khớp phiên hiện tại. Hãy thử lại.",
                ));
            }
        }

        let (token_url, extra_scope) = match pending.provider {
            OAuthProvider::Gdrive => ("https://oauth2.googleapis.com/token", None),
            OAuthProvider::Onedrive => (
                "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                Some("Files.ReadWrite.All offline_access"),
            ),
        };

        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "authorization_code".into()),
            ("code", code),
            ("client_id", pending.client_id.clone()),
            ("redirect_uri", LOOPBACK_REDIRECT_URI.into()),
            ("code_verifier", pending.code_verifier.clone()),
        ];
        if let Some(secret) = &pending.client_secret {
            form.push(("client_secret", secret.clone()));
        }
        if let Some(scope) = extra_scope {
            form.push(("scope", scope.into()));
        }

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|_| ApiError::internal())?;
        let resp = client
            .post(token_url)
            .form(&form)
            .send()
            .await
            .map_err(|_| {
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "Không kết nối được tới máy chủ OAuth của Google / Microsoft.",
                )
            })?;
        let status = resp.status();
        let body: Value = resp.json().await.map_err(|_| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "Phản hồi OAuth từ Google / Microsoft không hợp lệ.",
            )
        })?;
        if !status.is_success() {
            let desc = body["error_description"]
                .as_str()
                .or_else(|| body["error"].as_str())
                .unwrap_or("Đổi mã cấp quyền thất bại");
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("Không đổi được OAuth Token: {desc}"),
            ));
        }

        let access_token = body["access_token"].as_str().ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "Phản hồi OAuth thiếu access_token.",
            )
        })?;
        let refresh_token = body["refresh_token"].as_str().unwrap_or("");
        let token_type = body["token_type"].as_str().unwrap_or("Bearer");
        let expires_in = body["expires_in"].as_i64().unwrap_or(3600).clamp(60, 86400 * 30);
        let expiry = (Utc::now() + ChronoDuration::seconds(expires_in)).to_rfc3339();

        let mut rclone_token = json!({
            "access_token": access_token,
            "token_type": token_type,
            "expiry": expiry,
        });
        if !refresh_token.is_empty() {
            rclone_token["refresh_token"] = json!(refresh_token);
        }
        let token_json = serde_json::to_string(&rclone_token).map_err(|_| ApiError::internal())?;

        Ok(json!({
            "ok": true,
            "provider": pending.provider,
            "token_json": token_json,
            "has_refresh_token": !refresh_token.is_empty(),
            "message": if !refresh_token.is_empty() {
                "Đã đổi thành công OAuth Token (có Refresh Token tự động gia hạn). Bấm \"Lưu & Kết nối kho sao lưu\" để hoàn tất."
            } else {
                "Đã lấy được Access Token (chú ý thiếu Refresh Token — nên thu hồi app cũ hoặc cấp lại quyền với prompt=consent)."
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_code_from_redirect_url_or_raw_code() {
        let (c1, s1) = extract_code_and_state(
            "http://127.0.0.1:53682/?state=abc123&code=4/0AeaYSH_test&scope=https://www.googleapis.com/auth/drive",
        )
        .unwrap();
        assert_eq!(c1, "4/0AeaYSH_test");
        assert_eq!(s1.as_deref(), Some("abc123"));

        let (c2, s2) = extract_code_and_state("M.C510_BAY_raw_code").unwrap();
        assert_eq!(c2, "M.C510_BAY_raw_code");
        assert_eq!(s2, None);

        assert!(extract_code_and_state("http://127.0.0.1:53682/?error=access_denied").is_err());
        assert!(extract_code_and_state("").is_err());
    }

    #[test]
    fn generates_google_and_onedrive_pkce_auth_links() {
        let store = OAuthSessions::default();
        let gd = store
            .start(StartOAuthRequest {
                provider: OAuthProvider::Gdrive,
                client_id: "123.apps.googleusercontent.com".into(),
                client_secret: Some("GOCSPX-secret".into()),
            })
            .unwrap();
        let url = gd["auth_url"].as_str().unwrap();
        assert!(url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"));
        assert!(url.contains("access_type=offline"));
        assert!(url.contains("code_challenge="));

        // OneDrive allows public client without client_secret
        let od = store
            .start(StartOAuthRequest {
                provider: OAuthProvider::Onedrive,
                client_id: "11111111-2222-3333-4444-555555555555".into(),
                client_secret: None,
            })
            .unwrap();
        let od_url = od["auth_url"].as_str().unwrap();
        assert!(od_url.starts_with("https://login.microsoftonline.com/common/oauth2/v2.0/authorize?"));
        assert!(od_url.contains("Files.ReadWrite.All"));
    }
}
