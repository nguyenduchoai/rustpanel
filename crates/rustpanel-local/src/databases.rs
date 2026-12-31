//! MariaDB and PostgreSQL database management routes.

use crate::{auth::Session, http_error::ApiError, root_rpc};
use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportSqlRequest {
    engine: DatabaseEngine,
    db_name: String,
    content_base64: String,
    #[serde(default)]
    gzipped: bool,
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

#[derive(Clone)]
struct DbState {
    data_dir: std::path::PathBuf,
    socket: String,
}

pub(crate) fn routes(data_dir: std::path::PathBuf, root_socket: String) -> Router {
    let state = Arc::new(DbState {
        data_dir,
        socket: root_socket,
    });
    Router::new()
        .route("/panel/api/databases", get(overview).post(create_database))
        .route("/panel/api/databases/delete", post(delete_database))
        .route("/panel/api/databases/password", post(reset_password))
        .route(
            "/panel/api/databases/import",
            post(import_sql).layer(axum::extract::DefaultBodyLimit::max(36 * 1024 * 1024)),
        )
        .route(
            "/panel/api/databases/{engine}/{db_name}/dump",
            get(dump_database),
        )
        .with_state(state)
}

async fn overview(
    Extension(session): Extension<Session>,
    State(state): State<Arc<DbState>>,
) -> Result<Json<Value>, ApiError> {
    let mut data = root_rpc::call_data(
        &state.socket,
        &RootRequest::Database {
            op: DatabaseOp::Overview,
        },
        15,
    )
    .await?;
    if !session.is_admin() {
        if let Some(dbs) = data.get_mut("databases").and_then(Value::as_array_mut) {
            dbs.retain(|db| {
                let engine = db["engine"].as_str().unwrap_or("");
                let name = db["name"].as_str().unwrap_or("");
                session.can_view_db(engine, name)
            });
        }
    }
    Ok(Json(data))
}

async fn create_database(
    Extension(session): Extension<Session>,
    State(state): State<Arc<DbState>>,
    headers: axum::http::HeaderMap,
    body: Result<Json<CreateDbRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    session.require_admin()?;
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
    let reply = root_rpc::call(&state.socket, &RootRequest::Database { op }, 20).await?;
    crate::audit::record(
        &state.data_dir,
        session.username(),
        crate::audit::role_str(session.access.role),
        "db_create",
        &format!("{}:{}", req.engine.as_str(), req.db_name.trim()),
        &crate::audit::client_ip(&headers),
        true,
        &reply.message,
    );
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
    Extension(session): Extension<Session>,
    State(state): State<Arc<DbState>>,
    headers: axum::http::HeaderMap,
    body: Result<Json<DeleteDbRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    session.require_admin()?;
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
    let reply = root_rpc::call(&state.socket, &RootRequest::Database { op }, 20).await?;
    crate::audit::record(
        &state.data_dir,
        session.username(),
        crate::audit::role_str(session.access.role),
        "db_delete",
        &format!("{}:{}", req.engine.as_str(), req.db_name.trim()),
        &crate::audit::client_ip(&headers),
        true,
        &reply.message,
    );
    Ok(Json(json!({
        "ok": true,
        "message": reply.message,
    })))
}

async fn reset_password(
    Extension(session): Extension<Session>,
    State(state): State<Arc<DbState>>,
    headers: axum::http::HeaderMap,
    body: Result<Json<ResetPasswordRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    session.require_admin()?;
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
    let reply = root_rpc::call(&state.socket, &RootRequest::Database { op }, 20).await?;
    crate::audit::record(
        &state.data_dir,
        session.username(),
        crate::audit::role_str(session.access.role),
        "db_password",
        &format!("{}:{}", req.engine.as_str(), req.username.trim()),
        &crate::audit::client_ip(&headers),
        true,
        "Đổi mật khẩu database user",
    );
    Ok(Json(json!({
        "ok": true,
        "message": reply.message,
        "engine": req.engine,
        "username": req.username.trim(),
        "password": password,
    })))
}

async fn dump_database(
    Extension(session): Extension<Session>,
    State(state): State<Arc<DbState>>,
    headers: axum::http::HeaderMap,
    Path((engine_str, db_name)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let engine = match engine_str.as_str() {
        "mariadb" | "mysql" => DatabaseEngine::Mariadb,
        "postgres" | "postgresql" => DatabaseEngine::Postgres,
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "Xuất tệp .sql hiện hỗ trợ MariaDB và PostgreSQL.",
            ))
        }
    };
    let db_name = db_name.trim().to_string();
    session.require_db_write(engine.as_str(), &db_name)?;
    let op = DatabaseOp::DumpDatabase {
        engine,
        db_name: db_name.clone(),
    };
    op.validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let data = root_rpc::call_data(&state.socket, &RootRequest::Database { op }, 90).await?;
    let sql = data["sql"].as_str().unwrap_or("").to_string();
    crate::audit::record(
        &state.data_dir,
        session.username(),
        crate::audit::role_str(session.access.role),
        "db_dump",
        &format!("{}:{}", engine.as_str(), db_name),
        &crate::audit::client_ip(&headers),
        true,
        "Xuất bản sao lưu SQL",
    );
    let mut resp = (StatusCode::OK, sql).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/sql; charset=utf-8"),
    );
    if let Ok(val) = HeaderValue::from_str(&format!("attachment; filename=\"{db_name}.sql\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    Ok(resp)
}

async fn import_sql(
    Extension(session): Extension<Session>,
    State(state): State<Arc<DbState>>,
    headers: axum::http::HeaderMap,
    body: Result<Json<ImportSqlRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    session.require_db_write(req.engine.as_str(), req.db_name.trim())?;
    let op = DatabaseOp::ImportSql {
        engine: req.engine,
        db_name: req.db_name.trim().to_string(),
        content_base64: req.content_base64,
        gzipped: req.gzipped,
    };
    op.validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let data = root_rpc::call_data(&state.socket, &RootRequest::Database { op }, 180).await?;
    crate::audit::record(
        &state.data_dir,
        session.username(),
        crate::audit::role_str(session.access.role),
        "db_import",
        &format!("{}:{}", req.engine.as_str(), req.db_name.trim()),
        &crate::audit::client_ip(&headers),
        true,
        "Nhập tệp SQL",
    );
    Ok(Json(data))
}
