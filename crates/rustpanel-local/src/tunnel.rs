//! Cloudflare Tunnel HTTP routes for exposing home-network / behind-NAT servers
//! cleanly to the public internet without port forwarding.

use crate::{http_error::ApiError, origin::ManagementOrigin, root_rpc, sites::SiteManager};
use axum::{
    extract::{rejection::JsonRejection, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use mpn_protocol::{CloudflareTunnelOp, RootRequest};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Clone)]
struct TunnelState {
    sites: Arc<SiteManager>,
    origin: Arc<ManagementOrigin>,
    root_socket: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigureTokenRequest {
    token: String,
    #[serde(default)]
    panel_hostname: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartQuickRequest {
    target_url: String,
}

#[derive(Deserialize)]
struct LogsQuery {
    tail: Option<usize>,
}

pub(crate) fn routes(
    sites: Arc<SiteManager>,
    origin: Arc<ManagementOrigin>,
    root_socket: String,
) -> Router {
    let state = Arc::new(TunnelState {
        sites,
        origin,
        root_socket,
    });
    Router::new()
        .route("/panel/api/tunnel", get(status))
        .route("/panel/api/tunnel/install", post(install))
        .route("/panel/api/tunnel/token", post(configure_token))
        .route("/panel/api/tunnel/quick", post(start_quick))
        .route("/panel/api/tunnel/stop", post(stop))
        .route("/panel/api/tunnel/logs", get(logs))
        .with_state(state)
}

fn sync_origin_from_status(st: &TunnelState, data: &Value) {
    let active = data["service_active"].as_bool().unwrap_or(false);
    let mode = data["mode"].as_str().unwrap_or("none");
    let target = data["quick_target_url"].as_str().unwrap_or("");
    let public_url = data["public_url"].as_str();
    let panel_host = data["panel_hostname"].as_str();

    if active && mode == "token" {
        let _ = st.origin.set_tunnel_origin(st.sites.state_dir(), panel_host);
    } else if active && mode == "quick" && target.starts_with("https://127.0.0.1") {
        let _ = st.origin.set_tunnel_origin(st.sites.state_dir(), public_url);
    }
}

async fn status(State(st): State<Arc<TunnelState>>) -> Result<Json<Value>, ApiError> {
    let mut data = root_rpc::call_data(
        &st.root_socket,
        &RootRequest::CloudflareTunnel {
            op: CloudflareTunnelOp::Status,
        },
        15,
    )
    .await?;
    sync_origin_from_status(&st, &data);
    data["allowed_origins"] = json!(st.origin.extra_origins());
    Ok(Json(data))
}

async fn install(State(st): State<Arc<TunnelState>>) -> Result<Json<Value>, ApiError> {
    let reply = root_rpc::call(
        &st.root_socket,
        &RootRequest::CloudflareTunnel {
            op: CloudflareTunnelOp::Install,
        },
        120,
    )
    .await?;
    let mut data = reply.data.unwrap_or_else(|| json!({}));
    data["message"] = Value::String(reply.message);
    data["allowed_origins"] = json!(st.origin.extra_origins());
    Ok(Json(data))
}

async fn configure_token(
    State(st): State<Arc<TunnelState>>,
    body: Result<Json<ConfigureTokenRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    let op = CloudflareTunnelOp::ConfigureToken {
        token: req.token,
        panel_hostname: req.panel_hostname.clone(),
    };
    op.validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let reply = root_rpc::call(
        &st.root_socket,
        &RootRequest::CloudflareTunnel { op },
        30,
    )
    .await?;
    let allowed = st
        .origin
        .set_tunnel_origin(st.sites.state_dir(), req.panel_hostname.as_deref())
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let mut data = reply.data.unwrap_or_else(|| json!({}));
    data["message"] = Value::String(reply.message);
    data["allowed_origins"] = json!(allowed);
    Ok(Json(data))
}

async fn start_quick(
    State(st): State<Arc<TunnelState>>,
    body: Result<Json<StartQuickRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    let op = CloudflareTunnelOp::StartQuick {
        target_url: req.target_url.clone(),
    };
    op.validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let reply = root_rpc::call(
        &st.root_socket,
        &RootRequest::CloudflareTunnel { op },
        45,
    )
    .await?;
    let mut data = reply.data.unwrap_or_else(|| json!({}));
    sync_origin_from_status(&st, &data);
    data["message"] = Value::String(reply.message);
    data["allowed_origins"] = json!(st.origin.extra_origins());
    Ok(Json(data))
}

async fn stop(State(st): State<Arc<TunnelState>>) -> Result<Json<Value>, ApiError> {
    let reply = root_rpc::call(
        &st.root_socket,
        &RootRequest::CloudflareTunnel {
            op: CloudflareTunnelOp::Stop,
        },
        20,
    )
    .await?;
    let allowed = st
        .origin
        .set_tunnel_origin(st.sites.state_dir(), None)
        .unwrap_or_default();
    let mut data = reply.data.unwrap_or_else(|| json!({}));
    data["message"] = Value::String(reply.message);
    data["allowed_origins"] = json!(allowed);
    Ok(Json(data))
}

async fn logs(
    State(st): State<Arc<TunnelState>>,
    Query(q): Query<LogsQuery>,
) -> Result<Json<Value>, ApiError> {
    let tail = q.tail.unwrap_or(100).clamp(1, 500);
    let data = root_rpc::call_data(
        &st.root_socket,
        &RootRequest::CloudflareTunnel {
            op: CloudflareTunnelOp::Logs { tail },
        },
        15,
    )
    .await?;
    Ok(Json(data))
}
