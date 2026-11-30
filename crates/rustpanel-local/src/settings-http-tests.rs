use super::*;

pub(super) async fn sign_in(app: &Router, password: &str) -> (String, String) {
    let r = request(
        app,
        Method::POST,
        "/panel/api/login",
        &[("origin", ORIGIN)],
        Some(json!({"username": "admin", "password": password})),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let cookie = r.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let csrf = body_json(r).await["csrf"].as_str().unwrap().to_owned();
    (cookie, csrf)
}

#[tokio::test]
async fn rotate_web_password_checks_origin_current_and_confirmation_then_revokes_all_sessions() {
    let (dir, app) = fixture();
    let (a, csrf) = sign_in(&app, PASSWORD).await;
    let (b, _) = sign_in(&app, PASSWORD).await;
    let path = "/panel/api/settings/password";
    let next = "new unique local passphrase";
    let body = |current: &str, new: &str, confirm: &str| {
        Some(json!({
            "current_password": current, "new_password": new, "confirmation": confirm
        }))
    };
    let headers = [
        ("cookie", a.as_str()),
        ("origin", ORIGIN),
        ("x-rustpanel-csrf", csrf.as_str()),
    ];
    assert_eq!(
        request(
            &app,
            Method::POST,
            path,
            &headers[..2],
            body(PASSWORD, next, next)
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            &app,
            Method::POST,
            path,
            &[headers[0], ("origin", "https://other.example"), headers[2]],
            body(PASSWORD, next, next)
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    for (current, new, confirmation, status) in [
        ("wrong", next, next, StatusCode::FORBIDDEN),
        (PASSWORD, "short", "short", StatusCode::BAD_REQUEST),
        (PASSWORD, next, "different", StatusCode::BAD_REQUEST),
        (PASSWORD, PASSWORD, PASSWORD, StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            request(
                &app,
                Method::POST,
                path,
                &headers,
                body(current, new, confirmation)
            )
            .await
            .status(),
            status
        );
    }
    let r = request(
        &app,
        Method::POST,
        path,
        &headers,
        body(PASSWORD, next, next),
    )
    .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert!(r.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .contains("Max-Age=0"));
    for stale in [a.as_str(), b.as_str()] {
        assert_eq!(
            request(
                &app,
                Method::GET,
                "/panel/api/settings",
                &[("cookie", stale)],
                None
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let r = request(
        &app,
        Method::POST,
        "/panel/api/login",
        &[("origin", ORIGIN)],
        Some(credentials()),
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let (fresh, _) = sign_in(&app, next).await;
    let inbox = body_json(
        request(
            &app,
            Method::GET,
            "/panel/api/settings",
            &[("cookie", &fresh)],
            None,
        )
        .await,
    )
    .await;
    assert_eq!(inbox["notifications"][0]["category"], "account");
    let path = dir.path().join("account");
    assert!(Account::load(&path)
        .unwrap()
        .verify("admin", next.as_bytes()));
    let encoded = std::fs::read_to_string(&path).unwrap();
    assert!(!encoded.contains(PASSWORD) && !encoded.contains(next));

    // The recovery CLI and the running service share the live verifier. No restart
    // or additional HTTP mutation may be needed to revoke the last browser's session.
    set_password(
        &path,
        "admin",
        b"command line recovery passphrase".as_slice(),
    )
    .unwrap();
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/panel/api/settings",
            &[("cookie", fresh.as_str())],
            None
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn concurrent_password_rotations_commit_once_and_fence_slow_logins() {
    let (dir, app) = fixture();
    let (cookie, csrf) = sign_in(&app, PASSWORD).await;
    let path = dir.path().join("account");
    let verified_before = Account::load(&path).unwrap();
    let headers = [
        ("cookie", cookie.as_str()),
        ("origin", ORIGIN),
        ("x-rustpanel-csrf", csrf.as_str()),
    ];
    let payload = |next: &str| {
        Some(json!({"current_password": PASSWORD, "new_password": next, "confirmation": next}))
    };
    let left = "first replacement passphrase";
    let right = "other replacement passphrase";
    let (a, b) = tokio::join!(
        request(
            &app,
            Method::POST,
            "/panel/api/settings/password",
            &headers,
            payload(left)
        ),
        request(
            &app,
            Method::POST,
            "/panel/api/settings/password",
            &headers,
            payload(right)
        ),
    );
    let statuses = [a.status(), b.status()];
    assert!(
        statuses.contains(&StatusCode::NO_CONTENT) && statuses.contains(&StatusCode::UNAUTHORIZED),
        "{statuses:?}"
    );
    let current = Account::load(&path).unwrap();
    assert_ne!(current.revision(), verified_before.revision());
    let password = if a.status() == StatusCode::NO_CONTENT {
        left
    } else {
        right
    };
    assert!(current.verify("admin", password.as_bytes()));
}

#[tokio::test]
async fn notification_preferences_require_authentication_and_protect_writes() {
    let (_dir, app) = fixture();
    let path = "/panel/api/settings/notifications";
    assert_eq!(
        request(&app, Method::GET, "/panel/api/settings", &[], None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let (cookie, csrf) = sign_in(&app, PASSWORD).await;
    let headers = [
        ("cookie", cookie.as_str()),
        ("origin", ORIGIN),
        ("x-rustpanel-csrf", csrf.as_str()),
    ];
    let prefs = json!({"website": false, "migration": true, "server": false});
    assert_eq!(
        request(&app, Method::POST, path, &headers[..2], Some(prefs.clone()))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let r = request(&app, Method::POST, path, &headers, Some(prefs.clone())).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(body_json(r).await["preferences"], prefs);
    assert_eq!(
        request(
            &app,
            Method::POST,
            path,
            &headers,
            Some(json!({"website": false}))
        )
        .await
        .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let r = request(
        &app,
        Method::GET,
        "/panel/api/settings",
        &headers[..1],
        None,
    )
    .await;
    assert_eq!(body_json(r).await["preferences"], prefs);
}
