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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveStackRequest {
    #[serde(default)]
    remove_volumes: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PullImageRequest {
    image: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveImageRequest {
    image_id: String,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveVolumeRequest {
    name: String,
}

pub(crate) fn routes(root_socket: String) -> Router {
    let socket = Arc::new(root_socket);
    Router::new()
        .route("/panel/api/docker", get(inspect))
        .route("/panel/api/docker/stats", get(container_stats))
        .route(
            "/panel/api/docker/containers/{id}/{action}",
            post(control_container),
        )
        .route("/panel/api/docker/containers/{id}/logs", get(container_logs))
        .route(
            "/panel/api/docker/stacks",
            get(list_stacks)
                .post(deploy_stack)
                .layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route("/panel/api/docker/stacks/{name}", get(read_stack))
        .route(
            "/panel/api/docker/stacks/{name}/remove",
            post(remove_stack),
        )
        .route("/panel/api/docker/images/pull", post(pull_image))
        .route("/panel/api/docker/images/remove", post(remove_image))
        .route("/panel/api/docker/images/prune", post(prune_images))
        .route("/panel/api/docker/volumes", get(list_volumes))
        .route("/panel/api/docker/volumes/remove", post(remove_volume))
        .route("/panel/api/docker/networks", get(list_networks))
        .with_state(socket)
}

async fn run_docker_op(socket: &str, op: DockerOp, timeout_secs: u64) -> Result<Json<Value>, ApiError> {
    op.validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let data = root_rpc::call_data(socket, &RootRequest::Docker { op }, timeout_secs).await?;
    Ok(Json(data))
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

async fn container_stats(State(socket): State<Arc<String>>) -> Result<Json<Value>, ApiError> {
    run_docker_op(&socket, DockerOp::ContainerStats, 15).await
}

async fn control_container(
    State(socket): State<Arc<String>>,
    Path((id, action)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    run_docker_op(
        &socket,
        DockerOp::ControlContainer {
            container_id: id,
            action,
        },
        45,
    )
    .await
}

async fn container_logs(
    State(socket): State<Arc<String>>,
    Path(id): Path<String>,
    Query(query): Query<LogsQuery>,
) -> Result<Json<Value>, ApiError> {
    let tail = query.tail.unwrap_or(200).clamp(1, 500);
    run_docker_op(
        &socket,
        DockerOp::ContainerLogs {
            container_id: id,
            tail,
        },
        20,
    )
    .await
}

async fn list_stacks(State(socket): State<Arc<String>>) -> Result<Json<Value>, ApiError> {
    run_docker_op(&socket, DockerOp::ListStacks, 15).await
}

async fn read_stack(
    State(socket): State<Arc<String>>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    run_docker_op(
        &socket,
        DockerOp::ReadStack {
            stack_name: name.trim().to_string(),
        },
        15,
    )
    .await
}

async fn deploy_stack(
    State(socket): State<Arc<String>>,
    body: Result<Json<DeployStackRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    run_docker_op(
        &socket,
        DockerOp::DeployStack {
            stack_name: req.stack_name.trim().to_string(),
            compose_yaml: req.compose_yaml,
            execute_up: true,
        },
        180,
    )
    .await
}

async fn remove_stack(
    State(socket): State<Arc<String>>,
    Path(name): Path<String>,
    body: Result<Json<RemoveStackRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let remove_volumes = body.map(|Json(r)| r.remove_volumes).unwrap_or(false);
    run_docker_op(
        &socket,
        DockerOp::RemoveStack {
            stack_name: name.trim().to_string(),
            remove_volumes,
        },
        120,
    )
    .await
}

async fn pull_image(
    State(socket): State<Arc<String>>,
    body: Result<Json<PullImageRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    run_docker_op(
        &socket,
        DockerOp::PullImage {
            image: req.image.trim().to_string(),
        },
        240,
    )
    .await
}

async fn remove_image(
    State(socket): State<Arc<String>>,
    body: Result<Json<RemoveImageRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    run_docker_op(
        &socket,
        DockerOp::RemoveImage {
            image_id: req.image_id.trim().to_string(),
            force: req.force,
        },
        30,
    )
    .await
}

async fn prune_images(State(socket): State<Arc<String>>) -> Result<Json<Value>, ApiError> {
    run_docker_op(&socket, DockerOp::PruneImages, 60).await
}

async fn list_volumes(State(socket): State<Arc<String>>) -> Result<Json<Value>, ApiError> {
    run_docker_op(&socket, DockerOp::ListVolumes, 15).await
}

async fn remove_volume(
    State(socket): State<Arc<String>>,
    body: Result<Json<RemoveVolumeRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    run_docker_op(
        &socket,
        DockerOp::RemoveVolume {
            name: req.name.trim().to_string(),
        },
        30,
    )
    .await
}

async fn list_networks(State(socket): State<Arc<String>>) -> Result<Json<Value>, ApiError> {
    run_docker_op(&socket, DockerOp::ListNetworks, 15).await
}
