use super::*;
use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
    response::Response,
    Router,
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

const HOST: &str = "192.0.2.10";
const ORIGIN: &str = "https://192.0.2.10";
const PASSWORD: &str = "correct local passphrase";

fn fixture() -> (TempDir, Router) {
    let dir = tempfile::tempdir().unwrap();
    let account = dir.path().join("account");
    set_password(&account, "admin", PASSWORD.as_bytes()).unwrap();
    let socket = dir.path().join("root.sock").to_str().unwrap().to_owned();
    let sites = SiteManager::new(dir.path().join("data"), socket.clone(), HOST.into(), 443)
        .map_err(|e| e.message)
        .unwrap();
    let app = server::router(
        Arc::new(Auth::new(Account::load(&account).unwrap())),
        Arc::new(ManagementOrigin::parse(ORIGIN).unwrap()),
        Arc::new(sites),
        socket,
    );
    (dir, app)
}

async fn request(
    app: &Router,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Response {
    let mut builder = Request::builder().method(method).uri(path);
    builder
        .headers_mut()
        .unwrap()
        .insert(header::HOST, HOST.parse().unwrap());
    for &(name, value) in headers {
        builder.headers_mut().unwrap().insert(
            name.parse::<header::HeaderName>().unwrap(),
            value.parse().unwrap(),
        );
    }
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    app.clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap()
}

async fn body_json(response: Response) -> Value {
    let data = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    serde_json::from_slice(&data).unwrap()
}

fn credentials() -> Value {
    json!({"username":"admin", "password":PASSWORD})
}

#[tokio::test]
async fn api_requires_session_and_binds_to_canonical_host_and_origin() {
    let (_dir, app) = fixture();
    let denied = request(&app, Method::GET, "/panel/api/overview", &[], None).await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    assert!(body_json(denied).await["error"].is_string());

    let denied = request(
        &app,
        Method::POST,
        "/panel/api/sites",
        &[("origin", ORIGIN)],
        None,
    )
    .await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    for origin in [None, Some("null"), Some("https://site.example.com")] {
        let headers = origin.map(|v| vec![("origin", v)]).unwrap_or_default();
        let denied = request(
            &app,
            Method::POST,
            "/panel/api/login",
            &headers,
            Some(credentials()),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    }
    let denied = request(
        &app,
        Method::POST,
        "/panel/api/login",
        &[
            ("host", "site.example.com"),
            ("x-forwarded-host", HOST),
            ("origin", ORIGIN),
        ],
        Some(credentials()),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::MISDIRECTED_REQUEST);
    let public = request(&app, Method::GET, "/panel/", &[], None).await;
    assert_eq!(public.status(), StatusCode::OK);
    assert_eq!(public.headers()["cache-control"], "no-store");
    assert!(public.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("frame-ancestors 'none'"));
}

#[path = "session-http-tests.rs"]
mod session_http_tests;

#[path = "settings-http-tests.rs"]
mod settings_http_tests;

#[path = "backups-http-tests.rs"]
mod backups_http_tests;

#[path = "local-modules-http-tests.rs"]
mod local_modules_http_tests;
