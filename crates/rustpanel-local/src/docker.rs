//! Docker engine inspection, container control, logs, and Compose stack deployment routes.

use crate::{http_error::ApiError, root_rpc};
use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use mpn_protocol::{DockerOp, RootRequest};
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;

#[derive(Deserialize)]
struct LogsQuery {
    tail: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeployStackRequest {
    stack_name: String,
    compose_yaml: String,
}

pub(crate) fn routes(root_socket: String) -> Router {
    let socket = Arc::new(root_socket);
    Router::new()
        .route("/panel/api/docker", get(inspect))
        .route(
            "/panel/api/docker/containers/{id}/{action}",
            post(control_container),
        )
        .route("/panel/api/docker/containers/{id}/logs", get(container_logs))
        .route(
            "/panel/api/docker/stacks",
            post(deploy_stack).layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .with_state(socket)
}

async fn inspect(State(socket): State<Arc<String>>) -> Result<Json<Value>, ApiError> {
    let data = root_rpc::call_data(
        &socket,
        &RootRequest::DockerInspect {
            include_images: true,
        },
        15,
    )
    .await?;
    Ok(Json(data))
}

async fn control_container(
    State(socket): State<Arc<String>>,
    Path((id, action)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let op = DockerOp::ControlContainer {
        container_id: id,
        action,
    };
    op.validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let data = root_rpc::call_data(&socket, &RootRequest::Docker { op }, 45).await?;
    Ok(Json(data))
}

async fn container_logs(
    State(socket): State<Arc<String>>,
    Path(id): Path<String>,
    Query(query): Query<LogsQuery>,
) -> Result<Json<Value>, ApiError> {
    let tail = query.tail.unwrap_or(200).clamp(1, 500);
    let op = DockerOp::ContainerLogs {
        container_id: id,
        tail,
    };
    op.validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let data = root_rpc::call_data(&socket, &RootRequest::Docker { op }, 20).await?;
    Ok(Json(data))
}

async fn deploy_stack(
    State(socket): State<Arc<String>>,
    body: Result<Json<DeployStackRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    let op = DockerOp::DeployStack {
        stack_name: req.stack_name.trim().to_string(),
        compose_yaml: req.compose_yaml,
        execute_up: true,
    };
    op.validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let data = root_rpc::call_data(&socket, &RootRequest::Docker { op }, 180).await?;
    Ok(Json(data))
}
