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
    let acct = auth.account().unwrap();
    let session = auth
        .issue(
            acct.username.clone(),
            acct.revision(),
            true,
            UserAccess::super_admin(),
            None,
        )
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("__Host-rustpanel_session={}", session.id)
            .parse()
            .unwrap(),
    );
    assert!(auth.get(&headers).is_ok());
    let acct = auth.account().unwrap();
    let next = auth
        .issue(
            acct.username.clone(),
            acct.revision(),
            true,
            UserAccess::super_admin(),
            Some(&session.id),
        )
        .unwrap();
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

#[test]
fn pending_old_login_and_old_cookies_stay_revoked_after_observing_cli_reset() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account");
    set_password(&path, "admin", b"original test passphrase".as_slice()).unwrap();
    let initial = std::fs::read(&path).unwrap();
    let verified = Account::load(&path).unwrap();
    let auth = Auth::new(Account::load(&path).unwrap());
    let session = auth
        .issue(
            verified.username.clone(),
            verified.revision(),
            true,
            UserAccess::super_admin(),
            None,
        )
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("__Host-rustpanel_session={}", session.id)
            .parse()
            .unwrap(),
    );
    set_password(&path, "admin", b"replacement test passphrase".as_slice()).unwrap();
    assert!(
        matches!(
            auth.issue(
                verified.username.clone(),
                verified.revision(),
                true,
                UserAccess::super_admin(),
                None
            ),
            Err(e) if e.status == StatusCode::UNAUTHORIZED
        )
    );
    assert!(matches!(auth.get(&headers), Err(e) if e.status == StatusCode::UNAUTHORIZED));
    std::fs::write(&path, initial).unwrap();
    assert!(matches!(auth.get(&headers), Err(e) if e.status == StatusCode::UNAUTHORIZED));
}
