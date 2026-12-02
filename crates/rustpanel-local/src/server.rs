use crate::{
    auth::{self, Auth},
    http_error::ApiError,
    origin::{protect_origin, single_header, ManagementOrigin},
    sites::{SiteManager, SiteSummary},
};
use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection},
        DefaultBodyLimit, Path, State,
    },
    http::{header, HeaderMap, StatusCode},
    middleware,
    response::{Html, IntoResponse, Redirect},
    routing::{get, post},
    Json, Router,
};
use mpn_agent::{collect_local_telemetry, root_client};
use mpn_protocol::{NodeTelemetry, RootRequest, SiteConfig};
use serde::Serialize;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use uuid::Uuid;

struct Operations {
    sites: Arc<SiteManager>,
    root_socket: String,
    telemetry: Mutex<Option<(Instant, NodeTelemetry)>>,
}

impl Operations {
    async fn telemetry(&self) -> Result<NodeTelemetry, ApiError> {
        let mut cache = self.telemetry.lock().await;
        if let Some((updated, sample)) = cache.as_ref() {
            if updated.elapsed() < Duration::from_secs(15) {
                return Ok(sample.clone());
            }
        }
        let sample = tokio::task::spawn_blocking(collect_local_telemetry)
            .await
            .map_err(|_| ApiError::internal())?;
        *cache = Some((Instant::now(), sample.clone()));
        Ok(sample)
    }
}

#[derive(Serialize)]
struct Overview {
    telemetry: NodeTelemetry,
    helper_online: bool,
    sites: Vec<SiteSummary>,
}

async fn overview(State(ops): State<Arc<Operations>>) -> Result<Json<Overview>, ApiError> {
    let (telemetry, helper, sites) = tokio::join!(
        ops.telemetry(),
        root_client::call_root(&ops.root_socket, &RootRequest::Ping, Duration::from_secs(2)),
        ops.sites.list(),
    );
    Ok(Json(Overview {
        telemetry: telemetry?,
        helper_online: helper.is_ok_and(|reply| reply.ok),
        sites: sites?,
    }))
}

pub(crate) fn idempotency_key(headers: &HeaderMap) -> Result<Option<Uuid>, ApiError> {
    if !headers.contains_key("idempotency-key") {
        return Ok(None);
    }
    let key = single_header(headers, "idempotency-key")
        .and_then(|key| Uuid::parse_str(key).ok())
        .ok_or_else(|| {
            ApiError::new(StatusCode::BAD_REQUEST, "Idempotency-Key cần là một UUID.")
        })?;
    Ok(Some(key))
}

async fn create_site(
    State(ops): State<Arc<Operations>>,
    headers: HeaderMap,
    body: Result<Json<SiteConfig>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let Json(site) = body?;
    let summary = ops.sites.create(site, idempotency_key(&headers)?).await?;
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn site_action(
    State(ops): State<Arc<Operations>>,
    headers: HeaderMap,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<SiteSummary>, ApiError> {
    let Path((name, action)) =
        path.map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Đường dẫn không hợp lệ."))?;
    Ok(Json(
        ops.sites
            .action(&name, &action, idempotency_key(&headers)?)
            .await?,
    ))
}

pub fn router(
    auth: Arc<Auth>,
    origin: Arc<ManagementOrigin>,
    sites: Arc<SiteManager>,
    root_socket: String,
) -> Router {
    let operations = Arc::new(Operations {
        sites: sites.clone(),
        root_socket: root_socket.clone(),
        telemetry: Mutex::new(None),
    });
    let protected = Router::new()
        .route("/panel/api/session", get(auth::current))
        .route("/panel/api/logout", post(auth::logout))
        .with_state(auth.clone())
        .merge(
            Router::new()
                .route("/panel/api/overview", get(overview))
                .route("/panel/api/sites", post(create_site))
                .route("/panel/api/sites/{name}/{action}", post(site_action))
                .with_state(operations),
        )
        .merge(crate::settings::routes(auth.clone(), sites.clone()))
        .merge(crate::backups::routes(sites.clone(), root_socket))
        .merge(crate::migrations::routes(sites))
        .route_layer(middleware::from_fn_with_state(
            auth.clone(),
            auth::require_session,
        ));
    Router::new()
        .route("/panel", get(|| async { Redirect::permanent("/panel/") }))
        .route(
            "/panel/",
            get(|| async { Html(include_str!("../web/index.html")) }),
        )
        .route(
            "/panel/assets/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/app.js"),
                )
            }),
        )
        .route(
            "/panel/assets/settings.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/settings.js"),
                )
            }),
        )
        .route(
            "/panel/assets/migrations.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/migrations.js"),
                )
            }),
        )
        .route(
            "/panel/assets/backups.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/backups.js"),
                )
            }),
        )
        .route(
            "/panel/assets/recovery.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/recovery.js"),
                )
            }),
        )
        .route(
            "/panel/assets/app.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("../web/app.css"),
                )
            }),
        )
        .route(
            "/panel/api/login",
            post(auth::login).layer(DefaultBodyLimit::max(8192)),
        )
        .with_state(auth)
        .merge(protected)
        .method_not_allowed_fallback(|| async {
            ApiError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "Phương thức không được hỗ trợ.",
            )
        })
        .fallback(|| async {
            ApiError::new(StatusCode::NOT_FOUND, "Không tìm thấy đường dẫn.")
        })
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(origin, protect_origin))
}
