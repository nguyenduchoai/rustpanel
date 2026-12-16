//! System management routes (Swap RAM, Timezone, SSH Keys/Config, Top Processes).

use crate::{http_error::ApiError, root_rpc};
use axum::{
    extract::{rejection::JsonRejection, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use mpn_protocol::{RootRequest, SystemOp};
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KillProcessRequest {
    pid: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SwapRequest {
    size_mb: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TimezoneRequest {
    timezone: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddSshKeyRequest {
    public_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveSshKeyRequest {
    index: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateSshConfigRequest {
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    password_auth: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SelfUpdateRequest {
    target_version: String,
}

pub(crate) fn routes(root_socket: String) -> Router {
    let socket = Arc::new(root_socket);
    Router::new()
        .route("/panel/api/system", get(overview))
        .route("/panel/api/system/processes", get(list_processes))
        .route("/panel/api/system/processes/kill", post(kill_process))
        .route("/panel/api/system/swap", post(configure_swap))
        .route("/panel/api/system/timezone", post(set_timezone))
        .route("/panel/api/system/ssh/keys", post(add_ssh_key))
        .route("/panel/api/system/ssh/keys/delete", post(remove_ssh_key))
        .route("/panel/api/system/ssh/config", post(update_ssh_config))
        .route(
            "/panel/api/system/panel-update",
            get(check_panel_update).post(apply_panel_update),
        )
        .with_state(socket)
}

async fn run_op(socket: &str, op: SystemOp, timeout_secs: u64) -> Result<Json<Value>, ApiError> {
    op.validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let data = root_rpc::call_data(socket, &RootRequest::System { op }, timeout_secs).await?;
    Ok(Json(data))
}

async fn overview(State(socket): State<Arc<String>>) -> Result<Json<Value>, ApiError> {
    run_op(&socket, SystemOp::Overview, 15).await
}

async fn list_processes(State(socket): State<Arc<String>>) -> Result<Json<Value>, ApiError> {
    run_op(&socket, SystemOp::ListProcesses, 10).await
}

async fn kill_process(
    State(socket): State<Arc<String>>,
    body: Result<Json<KillProcessRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    run_op(&socket, SystemOp::KillProcess { pid: req.pid }, 10).await
}

async fn configure_swap(
    State(socket): State<Arc<String>>,
    body: Result<Json<SwapRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    run_op(&socket, SystemOp::ConfigureSwap { size_mb: req.size_mb }, 120).await
}

async fn set_timezone(
    State(socket): State<Arc<String>>,
    body: Result<Json<TimezoneRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    run_op(
        &socket,
        SystemOp::SetTimezone {
            timezone: req.timezone.trim().to_string(),
        },
        15,
    )
    .await
}

async fn add_ssh_key(
    State(socket): State<Arc<String>>,
    body: Result<Json<AddSshKeyRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    run_op(
        &socket,
        SystemOp::AddSshKey {
            public_key: req.public_key.trim().to_string(),
        },
        15,
    )
    .await
}

async fn remove_ssh_key(
    State(socket): State<Arc<String>>,
    body: Result<Json<RemoveSshKeyRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    run_op(&socket, SystemOp::RemoveSshKey { index: req.index }, 15).await
}

async fn update_ssh_config(
    State(socket): State<Arc<String>>,
    body: Result<Json<UpdateSshConfigRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    run_op(
        &socket,
        SystemOp::UpdateSshConfig {
            port: req.port,
            password_auth: req.password_auth,
        },
        20,
    )
    .await
}

fn parse_semver_tuple(tag: &str) -> Option<(u32, u32, u32)> {
    let clean = tag.trim().trim_start_matches('v');
    let mut parts = clean.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next()?.parse::<u32>().ok()?;
    Some((major, minor, patch))
}

async fn check_panel_update() -> Result<Json<Value>, ApiError> {
    let current = format!("v{}", env!("CARGO_PKG_VERSION"));
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .user_agent(format!("rustpanel-local/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| ApiError::internal())?;
    let resp = client
        .get("https://api.github.com/repos/nguyenduchoai/rustpanel/releases/latest")
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("Không kết nối được GitHub kiểm tra bản mới: {e}"),
            )
        })?;
    if !resp.status().is_success() {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            format!("GitHub API trả về HTTP {}.", resp.status()),
        ));
    }
    let rel: Value = resp
        .json()
        .await
        .map_err(|_| ApiError::new(StatusCode::BAD_GATEWAY, "Phản hồi GitHub không hợp lệ."))?;
    let latest = rel["tag_name"].as_str().unwrap_or(&current).to_string();
    let update_available = match (parse_semver_tuple(&current), parse_semver_tuple(&latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => latest != current,
    };
    Ok(Json(serde_json::json!({
        "current_version": current,
        "latest_version": latest,
        "update_available": update_available,
        "release_title": rel["name"].as_str().unwrap_or(""),
        "release_url": rel["html_url"].as_str().unwrap_or("https://github.com/nguyenduchoai/rustpanel/releases"),
        "published_at": rel["published_at"].as_str().unwrap_or(""),
    })))
}

async fn apply_panel_update(
    State(socket): State<Arc<String>>,
    body: Result<Json<SelfUpdateRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    run_op(
        &socket,
        SystemOp::SelfUpdatePanel {
            target_version: req.target_version.trim().to_string(),
        },
        180,
    )
    .await
}
