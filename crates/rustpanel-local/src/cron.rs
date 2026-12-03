//! Managed cron job routes.

use crate::{http_error::ApiError, root_rpc};
use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use mpn_protocol::{is_valid_cron_id, CronJob, CronOp, RootRequest};
use serde_json::Value;
use std::sync::Arc;

pub(crate) fn routes(root_socket: String) -> Router {
    let socket = Arc::new(root_socket);
    Router::new()
        .route("/panel/api/cron", get(list_jobs).post(upsert_job))
        .route("/panel/api/cron/{id}/delete", post(delete_job))
        .route("/panel/api/cron/{id}/run", post(run_job))
        .with_state(socket)
}

async fn list_jobs(State(socket): State<Arc<String>>) -> Result<Json<Value>, ApiError> {
    let data = root_rpc::call_data(&socket, &RootRequest::Cron { op: CronOp::List }, 10).await?;
    Ok(Json(data))
}

async fn upsert_job(
    State(socket): State<Arc<String>>,
    body: Result<Json<CronJob>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(job) = body?;
    let op = CronOp::Upsert { job };
    op.validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let data = root_rpc::call_data(&socket, &RootRequest::Cron { op }, 15).await?;
    Ok(Json(data))
}

async fn delete_job(
    State(socket): State<Arc<String>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !is_valid_cron_id(&id) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Mã tác vụ cron không hợp lệ.",
        ));
    }
    let op = CronOp::Delete { id };
    let data = root_rpc::call_data(&socket, &RootRequest::Cron { op }, 15).await?;
    Ok(Json(data))
}

async fn run_job(
    State(socket): State<Arc<String>>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !is_valid_cron_id(&id) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Mã tác vụ cron không hợp lệ.",
        ));
    }
    let op = CronOp::RunNow { id };
    let data = root_rpc::call_data(&socket, &RootRequest::Cron { op }, 40).await?;
    Ok(Json(data))
}
