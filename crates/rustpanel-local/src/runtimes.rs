//! Host runtime inspection and installation routes.

use crate::{http_error::ApiError, root_rpc};
use axum::{
    extract::{rejection::JsonRejection, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use mpn_agent::runtime_installer::validate_runtime_label;
use mpn_protocol::{HostServiceAction, RootRequest};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallRuntimeRequest {
    runtime_label: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlServiceRequest {
    unit: String,
    action: HostServiceAction,
}

pub(crate) fn routes(root_socket: String) -> Router {
    let socket = Arc::new(root_socket);
    Router::new()
        .route("/panel/api/runtimes", get(list_runtimes))
        .route("/panel/api/runtimes/install", post(install_runtime))
        .route("/panel/api/runtimes/service", post(control_service))
        .with_state(socket)
}

async fn list_runtimes(State(socket): State<Arc<String>>) -> Result<Json<Value>, ApiError> {
    let data = root_rpc::call_data(&socket, &RootRequest::ListRuntimes, 15).await?;
    Ok(Json(data))
}

async fn install_runtime(
    State(socket): State<Arc<String>>,
    body: Result<Json<InstallRuntimeRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    let label = req.runtime_label.trim().to_string();
    validate_runtime_label(&label).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let reply = root_rpc::call(
        &socket,
        &RootRequest::InstallRuntime {
            runtime_label: label,
        },
        300,
    )
    .await?;
    Ok(Json(json!({
        "ok": true,
        "message": reply.message,
    })))
}

async fn control_service(
    State(socket): State<Arc<String>>,
    body: Result<Json<ControlServiceRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    let unit = req.unit.trim().to_string();
    let data = root_rpc::call_data(
        &socket,
        &RootRequest::ControlHostService {
            unit,
            action: req.action,
        },
        30,
    )
    .await?;
    Ok(Json(data))
}
