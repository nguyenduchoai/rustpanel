//! Shared root-helper RPC dispatch helper for local panel modules.

use crate::http_error::ApiError;
use axum::http::StatusCode;
use mpn_agent::root_client::call_root;
use mpn_protocol::{RootRequest, RootResponse};
use serde_json::{json, Value};
use std::time::Duration;

/// Dispatches a `RootRequest` to `mpn-root` and converts failures to structured `ApiError`.
pub(crate) async fn call(
    socket: &str,
    request: &RootRequest,
    timeout_secs: u64,
) -> Result<RootResponse, ApiError> {
    let reply = call_root(socket, request, Duration::from_secs(timeout_secs))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Không kết nối được với dịch vụ mpn-root trên VPS.",
            )
        })?;
    if !reply.ok {
        let msg = if reply.message.trim().is_empty() {
            "Dịch vụ mpn-root từ chối yêu cầu.".to_string()
        } else {
            reply.message
        };
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, msg));
    }
    Ok(reply)
}

/// Dispatches a `RootRequest` and extracts `data` (or `{ "message": ... }` fallback).
pub(crate) async fn call_data(
    socket: &str,
    request: &RootRequest,
    timeout_secs: u64,
) -> Result<Value, ApiError> {
    let reply = call(socket, request, timeout_secs).await?;
    Ok(reply
        .data
        .unwrap_or_else(|| json!({ "ok": true, "message": reply.message })))
}
