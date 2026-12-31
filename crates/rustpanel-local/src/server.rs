use crate::{
    auth::{self, Auth, Session},
    deployments::{DeployService, DeployTrigger},
    http_error::ApiError,
    observability::ObservabilityService,
    origin::{protect_origin, single_header, ManagementOrigin},
    root_rpc,
    sites::{SiteManager, SiteSummary, SiteUpdatePatch},
    uptime::UptimeMonitor,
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
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use mpn_agent::{collect_local_telemetry, root_client};
use mpn_protocol::{NodeTelemetry, RootRequest, SiteConfig, SiteLogKind};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use uuid::Uuid;

const MAX_TELEMETRY_HISTORY: usize = 60;

#[derive(Clone, Serialize)]
pub(crate) struct TelemetryPoint {
    timestamp: DateTime<Utc>,
    cpu_usage_percent: f32,
    ram_percent: f32,
    disk_percent: f32,
}

impl TelemetryPoint {
    fn from_telemetry(sample: &NodeTelemetry) -> Self {
        let ram_percent = if sample.ram_total_mb > 0 {
            ((sample.ram_used_mb as f64 / sample.ram_total_mb as f64) * 100.0).clamp(0.0, 100.0)
                as f32
        } else {
            0.0
        };
        let disk_percent = if sample.disk_total_gb > 0.0 {
            ((sample.disk_used_gb / sample.disk_total_gb) * 100.0).clamp(0.0, 100.0) as f32
        } else {
            0.0
        };
        Self {
            timestamp: sample.timestamp,
            cpu_usage_percent: sample.cpu_usage_percent.clamp(0.0, 100.0),
            ram_percent,
            disk_percent,
        }
    }
}

struct Operations {
    sites: Arc<SiteManager>,
    deploy_service: Arc<DeployService>,
    root_socket: String,
    telemetry: Mutex<Option<(Instant, NodeTelemetry)>>,
    history: Mutex<VecDeque<TelemetryPoint>>,
}

impl Operations {
    async fn record_point(&self, point: TelemetryPoint) {
        let mut history = self.history.lock().await;
        if let Some(last) = history.back() {
            if (point.timestamp - last.timestamp).num_seconds().abs() < 10 {
                return;
            }
        }
        history.push_back(point);
        while history.len() > MAX_TELEMETRY_HISTORY {
            history.pop_front();
        }
    }

    async fn record_history(&self, sample: &NodeTelemetry) {
        self.record_point(TelemetryPoint::from_telemetry(sample))
            .await;
    }

    async fn telemetry(&self) -> Result<NodeTelemetry, ApiError> {
        {
            let cache = self.telemetry.lock().await;
            if let Some((updated, sample)) = cache.as_ref() {
                if updated.elapsed() < Duration::from_secs(15) {
                    let cached = sample.clone();
                    drop(cache);
                    if self.history.lock().await.is_empty() {
                        self.record_history(&cached).await;
                    }
                    return Ok(cached);
                }
            }
        }
        let sample = tokio::task::spawn_blocking(collect_local_telemetry)
            .await
            .map_err(|_| ApiError::internal())?;
        {
            let mut cache = self.telemetry.lock().await;
            *cache = Some((Instant::now(), sample.clone()));
        }
        self.record_history(&sample).await;
        Ok(sample)
    }

    async fn telemetry_history(&self) -> Vec<TelemetryPoint> {
        self.history.lock().await.iter().cloned().collect()
    }
}

#[cfg(target_os = "linux")]
fn sample_lightweight_point() -> Option<TelemetryPoint> {
    fn round_1(v: f32) -> f32 {
        (v * 10.0).round() / 10.0
    }

    let cores = std::thread::available_parallelism()
        .map(|n| n.get() as f32)
        .unwrap_or(4.0);
    let load_1m = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f32>().ok()))?;
    let cpu_usage_percent = round_1(((load_1m / cores) * 100.0).clamp(0.5, 100.0));

    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    let ram_percent = if total_kb > 0 {
        let used_kb = total_kb.saturating_sub(avail_kb);
        round_1(((used_kb as f64 / total_kb as f64) * 100.0).clamp(0.0, 100.0) as f32)
    } else {
        0.0
    };

    // SAFETY: `stat` is POD initialized cleanly with `zeroed`, and `c"/"` is a static NUL-terminated path.
    let disk_percent = unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c"/".as_ptr(), &mut stat) == 0 && stat.f_blocks > 0 {
            let used = stat.f_blocks.saturating_sub(stat.f_bavail);
            round_1(((used as f64 / stat.f_blocks as f64) * 100.0).clamp(0.0, 100.0) as f32)
        } else {
            0.0
        }
    };

    Some(TelemetryPoint {
        timestamp: Utc::now(),
        cpu_usage_percent,
        ram_percent,
        disk_percent,
    })
}

#[cfg(not(target_os = "linux"))]
fn sample_lightweight_point() -> Option<TelemetryPoint> {
    None
}

#[derive(Serialize)]
struct Overview {
    telemetry: NodeTelemetry,
    telemetry_history: Vec<TelemetryPoint>,
    helper_online: bool,
    sites: Vec<SiteSummary>,
}

async fn overview(
    Extension(session): Extension<Session>,
    State(ops): State<Arc<Operations>>,
) -> Result<Json<Overview>, ApiError> {
    let (telemetry, helper, sites) = tokio::join!(
        ops.telemetry(),
        root_client::call_root(&ops.root_socket, &RootRequest::Ping, Duration::from_secs(2)),
        ops.sites.list(),
    );
    let telemetry = telemetry?;
    let telemetry_history = ops.telemetry_history().await;
    let visible_sites = sites?
        .into_iter()
        .filter(|s| session.can_view_site(&s.name))
        .collect();
    Ok(Json(Overview {
        telemetry,
        telemetry_history,
        helper_online: helper.is_ok_and(|reply| reply.ok),
        sites: visible_sites,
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
    Extension(session): Extension<Session>,
    State(ops): State<Arc<Operations>>,
    headers: HeaderMap,
    body: Result<Json<SiteConfig>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    session.require_admin()?;
    let Json(site) = body?;
    let site_name = site.name.clone();
    let summary = ops.sites.create(site, idempotency_key(&headers)?).await?;
    crate::audit::record(
        ops.sites.state_dir(),
        session.username(),
        crate::audit::role_str(session.access.role),
        "site_create",
        &site_name,
        &crate::audit::client_ip(&headers),
        true,
        &summary.message,
    );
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
    Extension(session): Extension<Session>,
    State(ops): State<Arc<Operations>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    body: Result<Json<SiteUpdatePatch>, JsonRejection>,
) -> Result<Json<SiteSummary>, ApiError> {
    let Path(name) =
        path.map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Đường dẫn không hợp lệ."))?;
    session.require_site_write(&name)?;
    let Json(patch) = body?;
    let summary = ops
        .sites
        .update(&name, patch, idempotency_key(&headers)?)
        .await?;
    crate::audit::record(
        ops.sites.state_dir(),
        session.username(),
        crate::audit::role_str(session.access.role),
        "site_update",
        &name,
        &crate::audit::client_ip(&headers),
        true,
        &summary.message,
    );
    Ok(Json(summary))
}

async fn delete_site(
    Extension(session): Extension<Session>,
    State(ops): State<Arc<Operations>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    body: Result<Json<DeleteSiteBody>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    session.require_admin()?;
    let Path(name) =
        path.map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Đường dẫn không hợp lệ."))?;
    let Json(req) = body?;
    let result = ops
        .sites
        .delete(&name, req.purge_files, idempotency_key(&headers)?)
        .await?;
    crate::audit::record(
        ops.sites.state_dir(),
        session.username(),
        crate::audit::role_str(session.access.role),
        "site_delete",
        &name,
        &crate::audit::client_ip(&headers),
        true,
        if req.purge_files {
            "Xoá website kèm dữ liệu"
        } else {
            "Gỡ website (giữ tệp)"
        },
    );
    Ok(Json(result))
}

async fn site_logs(
    Extension(session): Extension<Session>,
    State(ops): State<Arc<Operations>>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<SiteLogsQuery>, QueryRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Path(name) =
        path.map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Đường dẫn không hợp lệ."))?;
    session.require_site_read(&name)?;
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallCustomSslBody {
    cert_pem: String,
    key_pem: String,
    #[serde(default = "default_true")]
    activate: bool,
}

fn default_true() -> bool {
    true
}

async fn site_ssl_status(
    Extension(session): Extension<Session>,
    State(ops): State<Arc<Operations>>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Path(name) =
        path.map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Đường dẫn không hợp lệ."))?;
    session.require_site_read(&name)?;
    let (_, site) = ops.sites.site_config(&name)?;
    let data = root_rpc::call_data(
        &ops.root_socket,
        &RootRequest::InspectSiteSsl {
            site_name: site.name,
            ssl_mode: site.ssl_mode,
        },
        10,
    )
    .await?;
    Ok(Json(data))
}

async fn install_site_custom_ssl(
    Extension(session): Extension<Session>,
    State(ops): State<Arc<Operations>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    body: Result<Json<InstallCustomSslBody>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Path(name) =
        path.map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Đường dẫn không hợp lệ."))?;
    session.require_site_write(&name)?;
    let Json(req) = body?;
    let (owner_id, site) = ops.sites.site_config(&name)?;
    let data = root_rpc::call_data(
        &ops.root_socket,
        &RootRequest::InstallSiteSsl {
            site,
            cert_pem: req.cert_pem,
            key_pem: req.key_pem,
            owner_id: Some(owner_id),
        },
        20,
    )
    .await?;
    let mut summary = None;
    if req.activate {
        let patch = SiteUpdatePatch {
            hostnames: None,
            ssl_mode: Some(mpn_protocol::SslMode::Custom),
            memory_mb: None,
            spa_fallback: None,
            pass_websocket: None,
            git_branch: None,
            nginx_options: None,
            ..Default::default()
        };
        summary = Some(
            ops.sites
                .update(&name, patch, idempotency_key(&headers)?)
                .await?,
        );
    }
    Ok(Json(serde_json::json!({
        "ok": true,
        "message": data.get("message").and_then(|m| m.as_str()).unwrap_or("Đã cài chứng chỉ SSL tuỳ chỉnh."),
        "ssl": data.get("ssl"),
        "site": summary,
    })))
}

async fn site_action(
    Extension(session): Extension<Session>,
    State(ops): State<Arc<Operations>>,
    headers: HeaderMap,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<SiteSummary>, ApiError> {
    let Path((name, action)) =
        path.map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Đường dẫn không hợp lệ."))?;
    session.require_site_write(&name)?;
    let summary = ops
        .sites
        .action(&name, &action, idempotency_key(&headers)?)
        .await?;
    if action == "redeploy" {
        ops.deploy_service
            .record_external_redeploy(&name, &summary, DeployTrigger::Manual);
    }
    crate::audit::record(
        ops.sites.state_dir(),
        session.username(),
        crate::audit::role_str(session.access.role),
        "site_action",
        &name,
        &crate::audit::client_ip(&headers),
        true,
        format!("Thao tác: {action}"),
    );
    Ok(Json(summary))
}

pub fn router(
    auth: Arc<Auth>,
    origin: Arc<ManagementOrigin>,
    sites: Arc<SiteManager>,
    root_socket: String,
) -> Router {
    auth.attach_users_dir(sites.state_dir());
    origin.load_extra_origins(sites.state_dir());
    let deploy_service = DeployService::new(sites.clone(), origin.clone(), root_socket.clone());
    deploy_service.spawn_background();
    let observability = ObservabilityService::new(sites.clone(), origin.clone());
    observability.spawn_background();
    let uptime_monitor = UptimeMonitor::new(sites.clone());
    uptime_monitor.spawn_background();
    let operations = Arc::new(Operations {
        sites: sites.clone(),
        deploy_service: deploy_service.clone(),
        root_socket: root_socket.clone(),
        telemetry: Mutex::new(None),
        history: Mutex::new(VecDeque::with_capacity(MAX_TELEMETRY_HISTORY)),
    });
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let weak_ops = Arc::downgrade(&operations);
        handle.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(30));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(ops) = weak_ops.upgrade() else {
                    break;
                };
                if let Ok(Some(point)) = tokio::task::spawn_blocking(sample_lightweight_point).await
                {
                    ops.record_point(point).await;
                }
            }
        });
    }
    let (backup_routes, backup_handle) =
        crate::backups::routes_with_handle(sites.clone(), root_socket.clone());
    let protected = Router::new()
        .route("/panel/api/session", get(auth::current))
        .route("/panel/api/logout", post(auth::logout))
        .with_state(auth.clone())
        .merge(
            Router::new()
                .route("/panel/api/overview", get(overview))
                .route("/panel/api/sites", post(create_site))
                .route("/panel/api/sites/{name}/logs", get(site_logs))
                .route("/panel/api/sites/{name}/ssl", get(site_ssl_status))
                .route(
                    "/panel/api/sites/{name}/ssl/custom",
                    post(install_site_custom_ssl).layer(DefaultBodyLimit::max(256 * 1024)),
                )
                .route("/panel/api/sites/{name}/update", post(update_site))
                .route("/panel/api/sites/{name}/delete", post(delete_site))
                .route("/panel/api/sites/{name}/{action}", post(site_action))
                .with_state(operations),
        )
        .merge(deploy_service.protected_routes())
        .merge(observability.protected_routes())
        .merge(uptime_monitor.routes())
        .merge(crate::settings::routes(auth.clone(), sites.clone()))
        .merge(crate::totp::routes(sites.clone()))
        .merge(crate::files::routes(sites.clone(), root_socket.clone()))
        .merge(crate::databases::routes(
            sites.state_dir().to_path_buf(),
            root_socket.clone(),
        ))
        .merge(
            Router::new()
                .merge(backup_routes)
                .merge(crate::cron::routes(root_socket.clone()))
                .merge(crate::docker::routes(root_socket.clone()))
                .merge(crate::apps::routes(root_socket.clone()))
                .merge(crate::system::routes(root_socket.clone()))
                .merge(crate::security::routes(root_socket.clone()))
                .merge(crate::runtimes::routes(root_socket.clone()))
                .merge(crate::tunnel::routes(
                    sites.clone(),
                    origin.clone(),
                    root_socket.clone(),
                ))
                .merge(crate::ai::routes(
                    sites.clone(),
                    root_socket.clone(),
                    backup_handle,
                    origin.clone(),
                ))
                .merge(crate::migrations::routes(sites.clone()))
                .merge(crate::audit::routes(sites.clone()))
                .merge(crate::users::routes(auth.clone(), sites, root_socket))
                .route_layer(middleware::from_fn(auth::require_admin)),
        )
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
            "/panel/assets/ui.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/ui.js"),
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
            "/panel/assets/tunnel.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/tunnel.js"),
                )
            }),
        )
        .route(
            "/panel/assets/apps.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/apps.js"),
                )
            }),
        )
        .route(
            "/panel/assets/system.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/system.js"),
                )
            }),
        )
        .route(
            "/panel/assets/deployments.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/deployments.js"),
                )
            }),
        )
        .route(
            "/panel/assets/observability.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/observability.js"),
                )
            }),
        )
        .route(
            "/panel/assets/users.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/users.js"),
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
        .merge(deploy_service.webhook_routes())
        .merge(observability.public_routes())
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

#[cfg(test)]
mod history_tests {
    use super::*;
    use chrono::Duration as ChronoDuration;

    fn sample_telemetry(
        timestamp: DateTime<Utc>,
        cpu: f32,
        ram_used: u64,
        ram_total: u64,
        disk_used: f32,
        disk_total: f32,
    ) -> NodeTelemetry {
        NodeTelemetry {
            cpu_usage_percent: cpu,
            ram_used_mb: ram_used,
            ram_total_mb: ram_total,
            disk_used_gb: disk_used,
            disk_total_gb: disk_total,
            load_avg_1m: 0.5,
            load_avg_5m: 0.4,
            load_avg_15m: 0.3,
            swap_used_mb: 0,
            swap_total_mb: 0,
            net_rx_kb_s: 0.0,
            net_tx_kb_s: 0.0,
            disk_read_kb_s: 0.0,
            disk_write_kb_s: 0.0,
            os_distro: "Debian 12".into(),
            arch: "aarch64".into(),
            kernel_version: "6.1".into(),
            uptime_seconds: 120,
            installed_runtimes: vec![],
            docker: None,
            security: None,
            timestamp,
        }
    }

    #[test]
    fn from_telemetry_clamps_percentages() {
        let now = Utc::now();
        let point = TelemetryPoint::from_telemetry(&sample_telemetry(now, 145.0, 2048, 1024, -1.0, 10.0));
        assert_eq!(point.cpu_usage_percent, 100.0);
        assert_eq!(point.ram_percent, 100.0);
        assert_eq!(point.disk_percent, 0.0);

        let zero_totals = TelemetryPoint::from_telemetry(&sample_telemetry(now, -5.0, 100, 0, 10.0, 0.0));
        assert_eq!(zero_totals.cpu_usage_percent, 0.0);
        assert_eq!(zero_totals.ram_percent, 0.0);
        assert_eq!(zero_totals.disk_percent, 0.0);
    }

    #[tokio::test]
    async fn record_point_dedups_within_10s_and_caps_at_60() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("root.sock").to_str().unwrap().to_owned();
        let sites = Arc::new(
            SiteManager::new(dir.path().join("data"), socket.clone(), "127.0.0.1".into(), 443)
                .unwrap(),
        );
        let origin = Arc::new(ManagementOrigin::parse("https://127.0.0.1").unwrap());
        let deploy_service = DeployService::new(sites.clone(), origin, socket.clone());
        let ops = Operations {
            sites,
            deploy_service,
            root_socket: socket,
            telemetry: Mutex::new(None),
            history: Mutex::new(VecDeque::with_capacity(MAX_TELEMETRY_HISTORY)),
        };

        let base = Utc::now() - ChronoDuration::hours(2);
        ops.record_point(TelemetryPoint {
            timestamp: base,
            cpu_usage_percent: 10.0,
            ram_percent: 20.0,
            disk_percent: 30.0,
        })
        .await;
        // Within 10 seconds -> skipped
        ops.record_point(TelemetryPoint {
            timestamp: base + ChronoDuration::seconds(5),
            cpu_usage_percent: 99.0,
            ram_percent: 99.0,
            disk_percent: 99.0,
        })
        .await;
        assert_eq!(ops.telemetry_history().await.len(), 1);
        assert_eq!(ops.telemetry_history().await[0].cpu_usage_percent, 10.0);

        // Push 65 more spaced by 30s -> capped cleanly at 60 keeping latest entries
        for i in 1..=65 {
            ops.record_point(TelemetryPoint {
                timestamp: base + ChronoDuration::seconds(i * 30),
                cpu_usage_percent: i as f32,
                ram_percent: 25.0,
                disk_percent: 35.0,
            })
            .await;
        }
        let history = ops.telemetry_history().await;
        assert_eq!(history.len(), MAX_TELEMETRY_HISTORY);
        assert_eq!(history.first().unwrap().cpu_usage_percent, 6.0);
        assert_eq!(history.last().unwrap().cpu_usage_percent, 65.0);
    }
}
