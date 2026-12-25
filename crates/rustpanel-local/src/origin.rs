use crate::http_error::ApiError;
use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::{
    fs, io,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, RwLock},
};
use url::Url;

const TUNNEL_ORIGINS_FILE: &str = "tunnel-origins.json";

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedOrigin {
    serialized: String,
    authority: String,
    port: u16,
}

impl ParsedOrigin {
    fn parse(value: &str) -> io::Result<(Self, String)> {
        let invalid = || {
            io::Error::other(
                "RUSTPANEL_ORIGIN must be a canonical HTTPS origin, e.g. https://192.0.2.10",
            )
        };
        let url = Url::parse(value).map_err(|_| invalid())?;
        let serialized = url.origin().ascii_serialization();
        if url.scheme() != "https" || serialized != value || url.port() == Some(0) {
            return Err(invalid());
        }
        let host = url.host().ok_or_else(invalid)?;
        let port = url.port_or_known_default().ok_or_else(invalid)?;
        Ok((
            Self {
                authority: serialized["https://".len()..].into(),
                serialized,
                port,
            },
            host.to_string().trim_matches(['[', ']']).to_owned(),
        ))
    }

    fn matches_host(&self, actual_host: &str) -> bool {
        actual_host.eq_ignore_ascii_case(&self.authority)
            || (self.port == 443
                && actual_host
                    .strip_suffix(":443")
                    .is_some_and(|h| h.eq_ignore_ascii_case(&self.authority)))
    }

    fn matches_origin(&self, actual_origin: &str) -> bool {
        let normalized = actual_origin.trim();
        normalized.eq_ignore_ascii_case(&self.serialized)
            || (self.port == 443
                && normalized
                    .strip_suffix(":443")
                    .is_some_and(|o| o.eq_ignore_ascii_case(&self.serialized)))
    }
}

pub struct ManagementOrigin {
    primary: ParsedOrigin,
    extra: RwLock<Vec<ParsedOrigin>>,
    pub host: String,
    pub port: u16,
}

impl ManagementOrigin {
    pub fn primary_origin(&self) -> &str {
        &self.primary.serialized
    }

    pub fn parse(value: &str) -> io::Result<Self> {
        let (primary, host) = ParsedOrigin::parse(value)?;
        let port = primary.port;
        Ok(Self {
            primary,
            extra: RwLock::new(Vec::new()),
            host,
            port,
        })
    }

    /// Load optional persisted Cloudflare Tunnel HTTPS origins (e.g. `https://panel.home.example.com`)
    /// so admins behind home NAT/CGNAT can access `/panel/` over Cloudflare Tunnel without relaxing CSP/CSRF.
    pub fn load_extra_origins(&self, data_dir: &Path) {
        let path = data_dir.join(TUNNEL_ORIGINS_FILE);
        let Ok(raw) = fs::read_to_string(&path) else {
            return;
        };
        let Ok(list) = serde_json::from_str::<Vec<String>>(&raw) else {
            return;
        };
        let parsed: Vec<ParsedOrigin> = list
            .into_iter()
            .filter_map(|s| ParsedOrigin::parse(s.trim()).ok().map(|(p, _)| p))
            .filter(|p| p.serialized != self.primary.serialized)
            .take(4)
            .collect();
        if let Ok(mut guard) = self.extra.write() {
            *guard = parsed;
        }
    }

    pub fn set_tunnel_origin(
        &self,
        data_dir: &Path,
        origin_opt: Option<&str>,
    ) -> Result<Vec<String>, String> {
        let mut next = Vec::new();
        if let Some(raw) = origin_opt.map(str::trim).filter(|s| !s.is_empty()) {
            let normalized = if raw.starts_with("https://") {
                raw.trim_end_matches('/').to_ascii_lowercase()
            } else {
                format!("https://{}", raw.trim_end_matches('/').to_ascii_lowercase())
            };
            let (parsed, _) = ParsedOrigin::parse(&normalized).map_err(|_| {
                "Địa chỉ origin HTTPS của Cloudflare Tunnel không hợp lệ.".to_string()
            })?;
            if parsed.serialized != self.primary.serialized {
                next.push(parsed);
            }
        }
        let serialized_list: Vec<String> = next.iter().map(|p| p.serialized.clone()).collect();
        if let Ok(mut guard) = self.extra.write() {
            *guard = next;
        }
        let _ = fs::create_dir_all(data_dir);
        if let Ok(mut tmp) = tempfile::NamedTempFile::new_in(data_dir) {
            if serde_json::to_writer_pretty(tmp.as_file_mut(), &serialized_list).is_ok() {
                let _ = tmp
                    .as_file()
                    .set_permissions(fs::Permissions::from_mode(0o600));
                let _ = tmp.as_file().sync_all();
                let _ = tmp.persist(data_dir.join(TUNNEL_ORIGINS_FILE));
            }
        }
        Ok(serialized_list)
    }

    pub fn extra_origins(&self) -> Vec<String> {
        self.extra
            .read()
            .map(|g| g.iter().map(|p| p.serialized.clone()).collect())
            .unwrap_or_default()
    }

    fn resolve_matched_origin(&self, actual_host: &str) -> Option<ParsedOrigin> {
        if self.primary.matches_host(actual_host) {
            return Some(self.primary.clone());
        }
        if let Ok(guard) = self.extra.read() {
            for item in guard.iter() {
                if item.matches_host(actual_host) {
                    return Some(item.clone());
                }
            }
        }
        None
    }

    fn check(&self, request: &Request) -> Result<(), ApiError> {
        let headers = request.headers();
        let actual_host = single_header(headers, header::HOST.as_str());
        let matched_origin = actual_host.and_then(|h| self.resolve_matched_origin(h));
        let Some(expected) = matched_origin else {
            return Err(ApiError::new(
                StatusCode::MISDIRECTED_REQUEST,
                "Host không khớp địa chỉ quản trị.",
            ));
        };
        if request.uri().authority().is_some() {
            return Err(ApiError::new(
                StatusCode::MISDIRECTED_REQUEST,
                "Host không khớp địa chỉ quản trị.",
            ));
        }
        let is_deploy_webhook = *request.method() == Method::POST
            && request.uri().path().starts_with("/panel/hooks/deploy/");
        let is_public_ingest = request.uri().path().starts_with("/panel/ingest/")
            && matches!(
                *request.method(),
                Method::GET | Method::POST | Method::OPTIONS
            );
        if is_deploy_webhook || is_public_ingest {
            // Git webhooks and browser analytics/error beacons do not use same-origin panel auth.
            // Host validation still applies above; authenticity is verified by HMAC/ingest key.
            return Ok(());
        }
        let safe_method = matches!(*request.method(), Method::GET | Method::HEAD);
        let origin_present = headers.contains_key(header::ORIGIN);
        let origin_val = single_header(headers, header::ORIGIN.as_str());
        if (!safe_method || origin_present)
            && !origin_val.is_some_and(|val| expected.matches_origin(val))
        {
            let hint = match origin_val {
                Some(v) if v.starts_with("http://") => format!(
                    "Origin không khớp địa chỉ quản trị (đang mở qua HTTP; hãy truy cập {}/panel).",
                    expected.serialized
                ),
                Some(v) => {
                    let clean: String = v.chars().filter(|c| !c.is_control()).take(80).collect();
                    format!(
                        "Origin không khớp địa chỉ quản trị (nhận: {clean}, cần: {}). Hãy mở đúng {}/panel.",
                        expected.serialized, expected.serialized
                    )
                }
                None => format!(
                    "Origin không khớp địa chỉ quản trị (thiếu hoặc trùng header Origin; hãy mở trực tiếp {}/panel).",
                    expected.serialized
                ),
            };
            return Err(ApiError::new(StatusCode::FORBIDDEN, hint));
        }
        if request.uri().path().starts_with("/panel/api/")
            && headers.contains_key("sec-fetch-site")
            && !matches!(
                single_header(headers, "sec-fetch-site"),
                Some("same-origin" | "none")
            )
        {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "Chỉ trang quản trị được truy cập API.",
            ));
        }
        Ok(())
    }
}

/// Reject duplicates and non-text values at trust boundaries.
pub fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

/// Sent on every panel response. The referrer policy must not be `no-referrer`: under
/// it browsers send `Origin: null` on same-origin POSTs, which `check` rejects, so
/// nobody could log in from a browser. `same-origin` still sends nothing cross-site.
const SECURITY_HEADERS: [(&str, &str); 6] = [
    ("cache-control", "no-store"),
    ("referrer-policy", "same-origin"),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("cross-origin-resource-policy", "same-origin"),
    ("content-security-policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
];

pub async fn protect_origin(
    State(origin): State<Arc<ManagementOrigin>>,
    request: Request,
    next: Next,
) -> Response {
    let is_ingest = request.uri().path().starts_with("/panel/ingest/");
    let mut response = match origin.check(&request) {
        Ok(()) => next.run(request).await,
        Err(error) => error.into_response(),
    };
    if is_ingest {
        // Keep cross-origin resource/CORS/cache headers intact so customer sites can load sdk.js
        // and send analytics/error beacons cross-origin.
        response
            .headers_mut()
            .insert("x-content-type-options", HeaderValue::from_static("nosniff"));
        response
            .headers_mut()
            .insert("x-frame-options", HeaderValue::from_static("DENY"));
        return response;
    }
    for (name, value) in SECURITY_HEADERS {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    #[test]
    fn referrer_policy_keeps_the_origin_header_on_same_origin_posts() {
        let policy = SECURITY_HEADERS
            .iter()
            .find(|(name, _)| *name == "referrer-policy")
            .map(|(_, value)| *value);
        // Policies under which browsers serialize Origin as "null" for same-origin POSTs.
        assert!(
            !matches!(policy, Some("no-referrer") | None),
            "got {policy:?}"
        );
    }

    #[test]
    fn browser_login_with_same_origin_header_passes_the_check() {
        let origin = ManagementOrigin::parse("https://203.0.113.10").unwrap();
        let login = |value: &str| {
            Request::builder()
                .method(Method::POST)
                .uri("/panel/api/auth/login")
                .header(header::HOST, "203.0.113.10")
                .header(header::ORIGIN, value)
                .header("sec-fetch-site", "same-origin")
                .body(Body::empty())
                .unwrap()
        };
        assert!(origin.check(&login("https://203.0.113.10")).is_ok());
        assert!(origin.check(&login("null")).is_err());
    }

    #[test]
    fn tunnel_origin_binds_host_and_origin_strictly() {
        let dir = tempfile::tempdir().unwrap();
        let origin = ManagementOrigin::parse("https://192.168.1.50").unwrap();
        let saved = origin
            .set_tunnel_origin(dir.path(), Some("panel.myhome.example.com"))
            .unwrap();
        assert_eq!(saved, vec!["https://panel.myhome.example.com"]);

        // Matching tunnel Host + Origin succeeds
        let ok_req = Request::builder()
            .method(Method::POST)
            .uri("/panel/api/login")
            .header(header::HOST, "panel.myhome.example.com")
            .header(header::ORIGIN, "https://panel.myhome.example.com")
            .body(Body::empty())
            .unwrap();
        assert!(origin.check(&ok_req).is_ok());

        // Cross-origin between primary and tunnel is rejected
        let cross_req = Request::builder()
            .method(Method::POST)
            .uri("/panel/api/login")
            .header(header::HOST, "panel.myhome.example.com")
            .header(header::ORIGIN, "https://192.168.1.50")
            .body(Body::empty())
            .unwrap();
        assert!(origin.check(&cross_req).is_err());

        // Persisted origins reload cleanly
        let reloaded = ManagementOrigin::parse("https://192.168.1.50").unwrap();
        reloaded.load_extra_origins(dir.path());
        assert_eq!(
            reloaded.extra_origins(),
            vec!["https://panel.myhome.example.com"]
        );
    }

    #[test]
    fn origin_accepts_default_443_and_rejects_null_http_or_cross_site() {
        let origin = ManagementOrigin::parse("https://103.20.102.185").unwrap();

        // Explicit :443 on Origin matches port-443 canonical origin
        let port443 = Request::builder()
            .method(Method::POST)
            .uri("/panel/api/login")
            .header(header::HOST, "103.20.102.185")
            .header(header::ORIGIN, "https://103.20.102.185:443")
            .body(Body::empty())
            .unwrap();
        assert!(origin.check(&port443).is_ok());

        // Null, HTTP downgraded, or cross-site Origin is strictly rejected
        for bad in ["null", "http://103.20.102.185", "https://evil.example.com"] {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/panel/api/login")
                .header(header::HOST, "103.20.102.185")
                .header(header::ORIGIN, bad)
                .header("sec-fetch-site", "same-origin")
                .body(Body::empty())
                .unwrap();
            assert!(origin.check(&req).is_err());
        }
    }

    #[test]
    fn deploy_webhook_allows_missing_origin_but_enforces_host() {
        let origin = ManagementOrigin::parse("https://panel.example.com").unwrap();
        assert_eq!(origin.primary_origin(), "https://panel.example.com");

        let ok_hook = Request::builder()
            .method(Method::POST)
            .uri("/panel/hooks/deploy/demo")
            .header(header::HOST, "panel.example.com")
            .body(Body::empty())
            .unwrap();
        assert!(origin.check(&ok_hook).is_ok());

        let bad_host = Request::builder()
            .method(Method::POST)
            .uri("/panel/hooks/deploy/demo")
            .header(header::HOST, "evil.example.com")
            .body(Body::empty())
            .unwrap();
        let err = origin.check(&bad_host).unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::MISDIRECTED_REQUEST);

        let login_no_origin = Request::builder()
            .method(Method::POST)
            .uri("/panel/api/login")
            .header(header::HOST, "panel.example.com")
            .body(Body::empty())
            .unwrap();
        let err = origin.check(&login_no_origin).unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn public_ingest_allows_cross_origin_but_enforces_host() {
        let origin = ManagementOrigin::parse("https://panel.example.com").unwrap();
        let sdk = Request::builder()
            .method(Method::GET)
            .uri("/panel/ingest/sdk.js")
            .header(header::HOST, "panel.example.com")
            .body(Body::empty())
            .unwrap();
        assert!(origin.check(&sdk).is_ok());

        let event = Request::builder()
            .method(Method::POST)
            .uri("/panel/ingest/events/demo")
            .header(header::HOST, "panel.example.com")
            .header(header::ORIGIN, "https://shop.customer.com")
            .body(Body::empty())
            .unwrap();
        assert!(origin.check(&event).is_ok());

        let bad_host = Request::builder()
            .method(Method::POST)
            .uri("/panel/ingest/events/demo")
            .header(header::HOST, "evil.example.com")
            .body(Body::empty())
            .unwrap();
        let err = origin.check(&bad_host).unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::MISDIRECTED_REQUEST);
    }
}
