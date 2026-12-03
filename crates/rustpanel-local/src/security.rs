//! Firewall, Fail2ban, WAF, and malware scan management routes.

use crate::{http_error::ApiError, root_rpc};
use axum::{
    extract::{rejection::JsonRejection, State},
    http::StatusCode,
    routing::get,
    Json, Router,
};
use mpn_protocol::{RootRequest, SecurityOp};
use serde_json::Value;
use std::sync::Arc;

pub(crate) fn routes(root_socket: String) -> Router {
    let socket = Arc::new(root_socket);
    Router::new()
        .route("/panel/api/security", get(overview).post(execute))
        .with_state(socket)
}

async fn overview(State(socket): State<Arc<String>>) -> Result<Json<Value>, ApiError> {
    let data = root_rpc::call_data(
        &socket,
        &RootRequest::Security {
            op: SecurityOp::Overview,
        },
        15,
    )
    .await?;
    Ok(Json(data))
}

async fn execute(
    State(socket): State<Arc<String>>,
    body: Result<Json<SecurityOp>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(op) = body?;
    op.validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    let timeout = if matches!(op, SecurityOp::MalwareScanStart { .. }) {
        180
    } else {
        20
    };
    let data = root_rpc::call_data(&socket, &RootRequest::Security { op }, timeout).await?;
    Ok(Json(data))
}
