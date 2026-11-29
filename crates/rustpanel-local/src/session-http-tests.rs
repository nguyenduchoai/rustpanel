use super::*;

#[tokio::test]
async fn login_csrf_and_logout_work_through_http() {
    let (_dir, app) = fixture();
    for creds in [
        json!({"username":"admin","password":"wrong"}),
        json!({"username":"other","password":PASSWORD}),
    ] {
        let response = request(
            &app,
            Method::POST,
            "/panel/api/login",
            &[("origin", ORIGIN)],
            Some(creds),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().get(header::SET_COOKIE).is_none());
    }
    let response = request(
        &app,
        Method::POST,
        "/panel/api/login",
        &[("origin", ORIGIN)],
        Some(credentials()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let set_cookie = response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie.starts_with("__Host-rustpanel_session="));
    for flag in [
        "HttpOnly",
        "Secure",
        "SameSite=Strict",
        "Path=/",
        "Max-Age=28800",
    ] {
        assert!(set_cookie.split("; ").any(|attribute| attribute == flag));
    }
    let cookie = set_cookie.split(';').next().unwrap();
    let info = body_json(response).await;
    assert_eq!(info["username"], "admin");
    let csrf = info["csrf"].as_str().unwrap();
    assert_eq!(csrf.len(), 64);

    let response = request(
        &app,
        Method::GET,
        "/panel/api/session",
        &[("cookie", cookie)],
        None,
    )
    .await;
    assert_eq!(body_json(response).await, info);
    for path in [
        "/panel/api/logout",
        "/panel/api/sites",
        "/panel/api/sites/demo/restart",
    ] {
        let denied = request(
            &app,
            Method::POST,
            path,
            &[("origin", ORIGIN), ("cookie", cookie)],
            None,
        )
        .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    }
    let denied = request(
        &app,
        Method::POST,
        "/panel/api/logout",
        &[
            ("origin", ORIGIN),
            ("cookie", cookie),
            ("x-rustpanel-csrf", "wrong"),
        ],
        None,
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denied = request(
        &app,
        Method::POST,
        "/panel/api/logout",
        &[
            ("origin", "https://site.example.com"),
            ("cookie", cookie),
            ("x-rustpanel-csrf", csrf),
        ],
        None,
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denied = request(
        &app,
        Method::GET,
        "/panel/api/session",
        &[("cookie", cookie), ("sec-fetch-site", "same-site")],
        None,
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let headers = [
        ("origin", ORIGIN),
        ("cookie", cookie),
        ("x-rustpanel-csrf", csrf),
    ];
    let invalid = request(
        &app,
        Method::POST,
        "/panel/api/sites",
        &headers,
        Some(json!({})),
    )
    .await;
    assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body_json(invalid).await["error"].is_string());
    let response = request(&app, Method::POST, "/panel/api/logout", &headers, None).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .contains("Max-Age=0"));
    let response = request(
        &app,
        Method::GET,
        "/panel/api/session",
        &[("cookie", cookie)],
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}
