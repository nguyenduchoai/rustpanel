//! Pure-Rust RFC 6238 TOTP (HMAC-SHA1, 30s step, 6 digits, ±1 drift) + single-use recovery codes.
//! Zero external crate dependencies beyond existing `ring`, `sha2`, `subtle`.
use crate::{audit, auth::Session, http_error::ApiError, sites::SiteManager};
use axum::{
    extract::{rejection::JsonRejection, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

const TOTP_FILE: &str = "totp.json";
const TOTP_PERIOD_SECS: u64 = 30;
const RECOVERY_CODE_COUNT: usize = 8;
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

static TOTP_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn lock() -> &'static Mutex<()> {
    TOTP_LOCK.get_or_init(|| Mutex::new(()))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TotpUserEntry {
    enabled: bool,
    secret_base32: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_secret: Option<String>,
    #[serde(default)]
    recovery_hashes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_used_step: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enabled_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TotpStore {
    #[serde(default)]
    users: BTreeMap<String, TotpUserEntry>,
}

fn load_store(data_dir: &Path) -> TotpStore {
    let Ok(raw) = fs::read_to_string(data_dir.join(TOTP_FILE)) else {
        return TotpStore::default();
    };
    serde_json::from_str::<TotpStore>(&raw).unwrap_or_default()
}

fn save_store(data_dir: &Path, store: &TotpStore) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("Không tạo được thư mục dữ liệu: {e}"))?;
    let bytes = serde_json::to_vec_pretty(store)
        .map_err(|e| format!("Không tuần tự hoá được totp.json: {e}"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(data_dir)
        .map_err(|e| format!("Không tạo được tệp tạm: {e}"))?;
    tmp.write_all(&bytes)
        .map_err(|e| format!("Không ghi được totp.json: {e}"))?;
    let _ = tmp
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600));
    let _ = tmp.as_file().sync_all();
    tmp.persist(data_dir.join(TOTP_FILE))
        .map_err(|e| format!("Không lưu được totp.json: {e}"))?;
    Ok(())
}

pub(crate) fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

pub(crate) fn base32_decode(raw: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() || ch == '-' || ch == '=' {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u32) - ('A' as u32),
            '2'..='7' => (ch as u32) - ('2' as u32) + 26,
            _ => return None,
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

pub(crate) fn hotp_at(secret: &[u8], counter: u64) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let mac = tag.as_ref();
    let offset = (mac[mac.len() - 1] & 0x0f) as usize;
    let code = ((u32::from(mac[offset]) & 0x7f) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);
    code
}

#[cfg(test)]
pub(crate) fn totp_code_at(secret: &[u8], unix_secs: u64) -> String {
    let step = unix_secs / TOTP_PERIOD_SECS;
    format!("{:06}", hotp_at(secret, step) % 1_000_000)
}

pub(crate) fn verify_code_at(
    secret_b32: &str,
    code: &str,
    unix_secs: u64,
    last_used_step: Option<u64>,
) -> Option<u64> {
    let digits: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 6 || code.trim().replace(' ', "").len() != 6 {
        return None;
    }
    let secret = base32_decode(secret_b32)?;
    if secret.is_empty() {
        return None;
    }
    let current_step = unix_secs / TOTP_PERIOD_SECS;
    let min_step = last_used_step.unwrap_or(0);
    for delta in [-1i64, 0, 1] {
        let candidate = if delta < 0 {
            current_step.checked_sub((-delta) as u64)?
        } else {
            current_step.checked_add(delta as u64)?
        };
        if candidate <= min_step {
            continue;
        }
        let expected = format!("{:06}", hotp_at(&secret, candidate) % 1_000_000);
        if bool::from(expected.as_bytes().ct_eq(digits.as_bytes())) {
            return Some(candidate);
        }
    }
    None
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn normalize_recovery(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn hash_recovery(code: &str) -> String {
    let normalized = normalize_recovery(code);
    hex::encode(Sha256::digest(normalized.as_bytes()))
}

fn generate_secret_b32() -> Result<String, ApiError> {
    let mut bytes = [0u8; 20];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ApiError::internal())?;
    Ok(base32_encode(&bytes))
}

fn generate_recovery_codes() -> Result<(Vec<String>, Vec<String>), ApiError> {
    const CHARS: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let rng = SystemRandom::new();
    let mut plain = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut hashes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for _ in 0..RECOVERY_CODE_COUNT {
        let mut buf = [0u8; 8];
        rng.fill(&mut buf).map_err(|_| ApiError::internal())?;
        let raw: String = buf.iter().map(|b| CHARS[(*b as usize) % CHARS.len()] as char).collect();
        let display = format!("{}-{}", &raw[..4], &raw[4..]);
        hashes.push(hash_recovery(&display));
        plain.push(display);
    }
    Ok((plain, hashes))
}

fn percent_encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(crate) fn is_enabled(data_dir: &Path, username: &str) -> bool {
    let Ok(_guard) = lock().lock() else {
        return false;
    };
    load_store(data_dir)
        .users
        .get(username)
        .is_some_and(|e| e.enabled && !e.secret_base32.is_empty())
}

pub(crate) fn verify_login_code(
    data_dir: &Path,
    username: &str,
    code: &str,
) -> Result<bool, String> {
    let Ok(_guard) = lock().lock() else {
        return Err("Không khoá được dữ liệu 2FA.".into());
    };
    let mut store = load_store(data_dir);
    let Some(entry) = store.users.get_mut(username) else {
        return Ok(false);
    };
    if !entry.enabled || entry.secret_base32.is_empty() {
        return Ok(true);
    }
    if let Some(step) = verify_code_at(&entry.secret_base32, code, now_secs(), entry.last_used_step) {
        entry.last_used_step = Some(step);
        save_store(data_dir, &store)?;
        return Ok(true);
    }
    let normalized = normalize_recovery(code);
    if normalized.len() == 8 {
        let candidate_hash = hash_recovery(&normalized);
        if let Some(idx) = entry
            .recovery_hashes
            .iter()
            .position(|h| bool::from(h.as_bytes().ct_eq(candidate_hash.as_bytes())))
        {
            entry.recovery_hashes.remove(idx);
            save_store(data_dir, &store)?;
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn reset_for_user(data_dir: &Path, username: &str) -> Result<bool, String> {
    let Ok(_guard) = lock().lock() else {
        return Err("Không khoá được dữ liệu 2FA.".into());
    };
    let mut store = load_store(data_dir);
    let existed = store.users.remove(username).is_some();
    if existed {
        save_store(data_dir, &store)?;
    }
    Ok(existed)
}

async fn status_2fa(
    Extension(session): Extension<Session>,
    State(sites): State<Arc<SiteManager>>,
) -> Result<Json<Value>, ApiError> {
    let entry = {
        let _guard = lock().lock().map_err(|_| ApiError::internal())?;
        load_store(sites.state_dir())
            .users
            .get(session.username())
            .cloned()
            .unwrap_or_default()
    };
    Ok(Json(serde_json::json!({
        "enabled": entry.enabled && !entry.secret_base32.is_empty(),
        "has_pending": entry.pending_secret.is_some(),
        "recovery_remaining": entry.recovery_hashes.len(),
        "enabled_at": entry.enabled_at,
    })))
}

async fn setup_2fa(
    Extension(session): Extension<Session>,
    State(sites): State<Arc<SiteManager>>,
) -> Result<Json<Value>, ApiError> {
    let secret = generate_secret_b32()?;
    let username = session.username().to_string();
    {
        let _guard = lock().lock().map_err(|_| ApiError::internal())?;
        let mut store = load_store(sites.state_dir());
        let entry = store.users.entry(username.clone()).or_default();
        entry.pending_secret = Some(secret.clone());
        save_store(sites.state_dir(), &store)
            .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }
    let label = percent_encode_uri_component(&format!("RustPanel:{username}"));
    let otpauth_uri = format!(
        "otpauth://totp/{label}?secret={secret}&issuer=RustPanel&algorithm=SHA1&digits=6&period=30"
    );
    Ok(Json(serde_json::json!({
        "secret": secret,
        "otpauth_uri": otpauth_uri,
        "issuer": "RustPanel",
        "account": username,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeBody {
    code: String,
}

async fn enable_2fa(
    Extension(session): Extension<Session>,
    State(sites): State<Arc<SiteManager>>,
    headers: HeaderMap,
    body: Result<Json<CodeBody>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    let username = session.username().to_string();
    let (plain_codes, hashes) = generate_recovery_codes()?;
    let step = {
        let _guard = lock().lock().map_err(|_| ApiError::internal())?;
        let mut store = load_store(sites.state_dir());
        let Some(entry) = store.users.get_mut(&username) else {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "Hãy nhấn \"Thiết lập 2FA\" trước khi xác nhận.",
            ));
        };
        let Some(pending) = entry.pending_secret.clone() else {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "Chưa có khoá thiết lập 2FA nào đang chờ xác nhận.",
            ));
        };
        let Some(step) = verify_code_at(&pending, &req.code, now_secs(), None) else {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "Mã 6 chữ số không đúng. Hãy kiểm tra đồng hồ thiết bị và thử lại.",
            ));
        };
        entry.enabled = true;
        entry.secret_base32 = pending;
        entry.pending_secret = None;
        entry.recovery_hashes = hashes;
        entry.last_used_step = Some(step);
        entry.enabled_at = Some(Utc::now());
        save_store(sites.state_dir(), &store)
            .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        step
    };
    let _ = step;
    audit::record(
        sites.state_dir(),
        &username,
        audit::role_str(session.access.role),
        "2fa_enable",
        &username,
        &audit::client_ip(&headers),
        true,
        "Đã bật xác thực 2 lớp (TOTP)",
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "enabled": true,
        "recovery_codes": plain_codes,
    })))
}

async fn disable_2fa(
    Extension(session): Extension<Session>,
    State(sites): State<Arc<SiteManager>>,
    headers: HeaderMap,
    body: Result<Json<CodeBody>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    let username = session.username().to_string();
    let verified = verify_login_code(sites.state_dir(), &username, &req.code)
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if !verified {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "Mã 2FA hoặc mã khôi phục không đúng.",
        ));
    }
    reset_for_user(sites.state_dir(), &username)
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    audit::record(
        sites.state_dir(),
        &username,
        audit::role_str(session.access.role),
        "2fa_disable",
        &username,
        &audit::client_ip(&headers),
        true,
        "Đã tắt xác thực 2 lớp (TOTP)",
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "enabled": false,
    })))
}

pub(crate) fn routes(sites: Arc<SiteManager>) -> Router {
    Router::new()
        .route("/panel/api/settings/2fa", get(status_2fa))
        .route("/panel/api/settings/2fa/setup", post(setup_2fa))
        .route("/panel/api/settings/2fa/enable", post(enable_2fa))
        .route("/panel/api/settings/2fa/disable", post(disable_2fa))
        .with_state(sites)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vectors_and_base32_roundtrip() {
        let secret = b"12345678901234567890";
        let b32 = base32_encode(secret);
        assert_eq!(base32_decode(&b32).unwrap(), secret);
        assert_eq!(totp_code_at(secret, 59), "287082");
        assert_eq!(totp_code_at(secret, 1_111_111_109), "081804");
        assert_eq!(totp_code_at(secret, 1_234_567_890), "005924");
    }

    #[test]
    fn window_drift_and_replay_protection() {
        let secret = b"12345678901234567890";
        let b32 = base32_encode(secret);
        let t = 1_700_000_000u64;
        let code_now = totp_code_at(secret, t);
        let code_prev = totp_code_at(secret, t - 30);
        let code_old = totp_code_at(secret, t - 90);

        let accepted_step = verify_code_at(&b32, &code_now, t, None).unwrap();
        assert!(verify_code_at(&b32, &code_now, t, Some(accepted_step)).is_none());
        assert!(verify_code_at(&b32, &code_prev, t, None).is_some());
        assert!(verify_code_at(&b32, &code_old, t, None).is_none());
    }

    #[test]
    fn recovery_code_single_use_and_reset() {
        let dir = tempfile::tempdir().unwrap();
        let (plain, hashes) = generate_recovery_codes().unwrap();
        assert_eq!(plain.len(), RECOVERY_CODE_COUNT);
        let mut store = TotpStore::default();
        store.users.insert(
            "alice".into(),
            TotpUserEntry {
                enabled: true,
                secret_base32: base32_encode(b"12345678901234567890"),
                pending_secret: None,
                recovery_hashes: hashes,
                last_used_step: None,
                enabled_at: Some(Utc::now()),
            },
        );
        save_store(dir.path(), &store).unwrap();
        assert!(is_enabled(dir.path(), "alice"));

        // Works once (case-insensitive, with or without dash)
        assert!(verify_login_code(dir.path(), "alice", &plain[0].to_lowercase()).unwrap());
        // Cannot reuse
        assert!(!verify_login_code(dir.path(), "alice", &plain[0]).unwrap());
        // Second code still works
        assert!(verify_login_code(dir.path(), "alice", &plain[1].replace('-', "")).unwrap());

        assert!(reset_for_user(dir.path(), "alice").unwrap());
        assert!(!is_enabled(dir.path(), "alice"));
    }
}
