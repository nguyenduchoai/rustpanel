use crate::http_error::ApiError;
use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::{io, sync::Arc};
use url::Url;

pub struct ManagementOrigin {
    serialized: String,
    authority: String,
    pub host: String,
    pub port: u16,
}

impl ManagementOrigin {
    pub fn parse(value: &str) -> io::Result<Self> {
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
        Ok(Self {
            authority: serialized["https://".len()..].into(),
            host: host.to_string().trim_matches(['[', ']']).to_owned(),
            serialized,
            port: url.port_or_known_default().ok_or_else(invalid)?,
        })
    }

    fn check(&self, request: &Request) -> Result<(), ApiError> {
        let headers = request.headers();
        let actual_host = single_header(headers, header::HOST.as_str());
        let valid_host = actual_host.is_some_and(|host| {
            host.eq_ignore_ascii_case(&self.authority)
                || (self.port == 443
                    && host
                        .strip_suffix(":443")
                        .is_some_and(|h| h.eq_ignore_ascii_case(&self.authority)))
        });
        if !valid_host || request.uri().authority().is_some() {
            return Err(ApiError::new(
                StatusCode::MISDIRECTED_REQUEST,
                "Host không khớp địa chỉ quản trị.",
            ));
        }
        let safe_method = matches!(*request.method(), Method::GET | Method::HEAD);
        if (!safe_method || headers.contains_key(header::ORIGIN))
            && single_header(headers, header::ORIGIN.as_str()) != Some(self.serialized.as_str())
        {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "Origin không khớp địa chỉ quản trị.",
            ));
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

pub async fn protect_origin(
    State(origin): State<Arc<ManagementOrigin>>,
    request: Request,
    next: Next,
) -> Response {
    let mut response = match origin.check(&request) {
        Ok(()) => next.run(request).await,
        Err(error) => error.into_response(),
    };
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("cross-origin-resource-policy", "same-origin"),
        ("content-security-policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
    ] {
        response.headers_mut().insert(name, HeaderValue::from_static(value));
    }
    response
}
