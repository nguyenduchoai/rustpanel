//! MariaDB and PostgreSQL database management routes.

use crate::{http_error::ApiError, root_rpc};
use axum::{
    extract::{rejection::JsonRejection, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use mpn_protocol::{DatabaseEngine, DatabaseOp, RootRequest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

const PASSWORD_ALPHABET: &[u8] =
    b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%_-";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateDbRequest {
    engine: DatabaseEngine,
    db_name: String,
    username: String,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteDbRequest {
    engine: DatabaseEngine,
    db_name: String,
    #[serde(default)]
    drop_user: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResetPasswordRequest {
    engine: DatabaseEngine,
    username: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    db_name: Option<String>,
}

fn generate_password(len: usize) -> Result<String, ApiError> {
    let rng = SystemRandom::new();
    let mut bytes = vec![0u8; len];
    rng.fill(&mut bytes).map_err(|_| ApiError::internal())?;
    let mut out = String::with_capacity(len);
    for b in bytes {
        out.push(PASSWORD_ALPHABET[(b as usize) % PASSWORD_ALPHABET.len()] as char);
    }
    Ok(out)
}

fn resolve_password(input: Option<String>) -> Result<String, ApiError> {
    match input {
        Some(s) if !s.trim().is_empty() => Ok(s),
        _ => generate_password(24),
    }
}

pub(crate) fn routes(root_socket: String) -> Router {
    let socket = Arc::new(root_socket);
    Router::new()
        .route("/panel/api/databases", get(overview).post(create_database))
        .route("/panel/api/databases/delete", post(delete_database))
        .route("/panel/api/databases/password", post(reset_password))
        .with_state(socket)
}

async fn overview(State(socket): State<Arc<String>>) -> Result<Json<Value>, ApiError> {
    let data = root_rpc::call_data(
        &socket,
        &RootRequest::Database {
            op: DatabaseOp::Overview,
        },
        15,
    )
    .await?;
    Ok(Json(data))
}

async fn create_database(
    State(socket): State<Arc<String>>,
    body: Result<Json<CreateDbRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let Json(req) = body?;
    let password = resolve_password(req.password)?;
    let op = DatabaseOp::CreateDatabase {
        engine: req.engine,
        db_name: req.db_name.trim().to_string(),
        username: req.username.trim().to_string(),
        password: password.clone(),
    };
    op.validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let reply = root_rpc::call(&socket, &RootRequest::Database { op }, 20).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "message": reply.message,
            "engine": req.engine,
            "db_name": req.db_name.trim(),
            "username": req.username.trim(),
            "password": password,
        })),
    ))
}

async fn delete_database(
    State(socket): State<Arc<String>>,
    body: Result<Json<DeleteDbRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    let drop_user = req
        .drop_user
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());
    let op = DatabaseOp::DeleteDatabase {
        engine: req.engine,
        db_name: req.db_name.trim().to_string(),
        drop_user,
    };
    op.validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let reply = root_rpc::call(&socket, &RootRequest::Database { op }, 20).await?;
    Ok(Json(json!({
        "ok": true,
        "message": reply.message,
    })))
}

async fn reset_password(
    State(socket): State<Arc<String>>,
    body: Result<Json<ResetPasswordRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    let password = resolve_password(req.password)?;
    let db_name = req
        .db_name
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty());
    let op = DatabaseOp::ResetPassword {
        engine: req.engine,
        username: req.username.trim().to_string(),
        password: password.clone(),
        db_name,
    };
    op.validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let reply = root_rpc::call(&socket, &RootRequest::Database { op }, 20).await?;
    Ok(Json(json!({
        "ok": true,
        "message": reply.message,
        "engine": req.engine,
        "username": req.username.trim(),
        "password": password,
    })))
}
