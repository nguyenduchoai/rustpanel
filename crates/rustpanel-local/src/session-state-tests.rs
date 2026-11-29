use super::*;
use crate::credentials::set_password;

#[test]
fn brute_force_window_expires_and_revoked_or_expired_sessions_fail() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account");
    set_password(&path, "admin", "a local test passphrase".as_bytes()).unwrap();
    let auth = Auth::new(Account::load(&path).unwrap());
    let now = Instant::now();
    for _ in 0..MAX_ATTEMPTS {
        assert!(auth.register_attempt(now, None).is_ok());
    }
    assert!(
        matches!(auth.register_attempt(now, None), Err(e) if e.status == StatusCode::TOO_MANY_REQUESTS)
    );
    for octet in 1..=(MAX_TOTAL_ATTEMPTS - MAX_ATTEMPTS) {
        let peer = IpAddr::from([192, 0, 2, octet as u8]);
        assert!(auth.register_attempt(now, Some(peer)).is_ok());
    }
    let another = IpAddr::from([192, 0, 2, 254]);
    assert!(
        matches!(auth.register_attempt(now, Some(another)), Err(e) if e.status == StatusCode::TOO_MANY_REQUESTS)
    );
    assert!(auth.register_attempt(now + ATTEMPT_WINDOW, None).is_ok());
    let session = auth.issue(None).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("__Host-rustpanel_session={}", session.id)
            .parse()
            .unwrap(),
    );
    assert!(auth.get(&headers).is_ok());
    let next = auth.issue(Some(&session.id)).unwrap();
    assert!(auth.get(&headers).is_err());
    let cookie = format!("__Host-rustpanel_session={}", next.id);
    headers.insert(
        header::COOKIE,
        format!("{cookie}; {cookie}").parse().unwrap(),
    );
    assert!(auth.get(&headers).is_err());
    headers.insert(header::COOKIE, cookie.parse().unwrap());
    auth.state
        .lock()
        .unwrap()
        .sessions
        .get_mut(&next.id)
        .unwrap()
        .expires = now;
    assert!(auth.get(&headers).is_err());
}
