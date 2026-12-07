use crate::{
    auth::{self, Auth},
    http_error::ApiError,
    origin::{protect_origin, single_header, ManagementOrigin},
    root_rpc,
    sites::{SiteManager, SiteSummary, SiteUpdatePatch},
};
use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection, QueryRejection},
        DefaultBodyLimit, Path, Query, State,
    },
    http::{header, HeaderMap, StatusCode},
    middleware,
    response::{Html, IntoResponse, Redirect},
    routing::{get, post},
    Json, Router,
};
use mpn_agent::{collect_local_telemetry, root_client};
use mpn_protocol::{NodeTelemetry, RootRequest, SiteConfig, SiteLogKind};
use serde::{Deserialize, Serialize};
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteSiteBody {
    #[serde(default)]
    purge_files: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SiteLogsQuery {
    kind: Option<String>,
    tail: Option<usize>,
}

fn parse_log_kind(raw: Option<&str>) -> Result<(&'static str, SiteLogKind), ApiError> {
    match raw.unwrap_or("service").trim().to_ascii_lowercase().as_str() {
        "service" => Ok(("service", SiteLogKind::Service)),
        "nginx_error" => Ok(("nginx_error", SiteLogKind::NginxError)),
        "nginx_access" => Ok(("nginx_access", SiteLogKind::NginxAccess)),
        "php_fpm" => Ok(("php_fpm", SiteLogKind::PhpFpm)),
        _ => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Loại nhật ký cần là service, nginx_error, nginx_access hoặc php_fpm.",
        )),
    }
}

async fn update_site(
    State(ops): State<Arc<Operations>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    body: Result<Json<SiteUpdatePatch>, JsonRejection>,
) -> Result<Json<SiteSummary>, ApiError> {
    let Path(name) =
        path.map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Đường dẫn không hợp lệ."))?;
    let Json(patch) = body?;
    Ok(Json(
        ops.sites
            .update(&name, patch, idempotency_key(&headers)?)
            .await?,
    ))
}

async fn delete_site(
    State(ops): State<Arc<Operations>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    body: Result<Json<DeleteSiteBody>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Path(name) =
        path.map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Đường dẫn không hợp lệ."))?;
    let Json(req) = body?;
    Ok(Json(
        ops.sites
            .delete(&name, req.purge_files, idempotency_key(&headers)?)
            .await?,
    ))
}

async fn site_logs(
    State(ops): State<Arc<Operations>>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<SiteLogsQuery>, QueryRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Path(name) =
        path.map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Đường dẫn không hợp lệ."))?;
    let Query(q) =
        query.map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Tham số logs không hợp lệ."))?;
    let (kind_label, kind) = parse_log_kind(q.kind.as_deref())?;
    let tail = q.tail.unwrap_or(150).clamp(1, 500);
    let (owner_id, site) = ops.sites.site_config(&name)?;
    let data = root_rpc::call_data(
        &ops.root_socket,
        &RootRequest::SiteLogs {
            site,
            log_kind: kind,
            tail,
            owner_id: Some(owner_id),
        },
        15,
    )
    .await?;
    Ok(Json(serde_json::json!({
        "site": name,
        "kind": kind_label,
        "source": data["source"],
        "logs": data["logs"],
    })))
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
                .route("/panel/api/sites/{name}/logs", get(site_logs))
                .route("/panel/api/sites/{name}/update", post(update_site))
                .route("/panel/api/sites/{name}/delete", post(delete_site))
                .route("/panel/api/sites/{name}/{action}", post(site_action))
                .with_state(operations),
        )
        .merge(crate::settings::routes(auth.clone(), sites.clone()))
        .merge(crate::backups::routes(sites.clone(), root_socket.clone()))
        .merge(crate::files::routes(sites.clone(), root_socket.clone()))
        .merge(crate::databases::routes(root_socket.clone()))
        .merge(crate::cron::routes(root_socket.clone()))
        .merge(crate::docker::routes(root_socket.clone()))
        .merge(crate::security::routes(root_socket.clone()))
        .merge(crate::runtimes::routes(root_socket.clone()))
        .merge(crate::ai::routes(sites.clone(), root_socket))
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
            "/panel/assets/files.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/files.js"),
                )
            }),
        )
        .route(
            "/panel/assets/databases.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/databases.js"),
                )
            }),
        )
        .route(
            "/panel/assets/cron.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/cron.js"),
                )
            }),
        )
        .route(
            "/panel/assets/docker.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/docker.js"),
                )
            }),
        )
        .route(
            "/panel/assets/security.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/security.js"),
                )
            }),
        )
        .route(
            "/panel/assets/runtimes.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/runtimes.js"),
                )
            }),
        )
        .route(
            "/panel/assets/ai.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/ai.js"),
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
