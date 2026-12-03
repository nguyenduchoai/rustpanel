//! Per-site file browser and inline text editor routes.

use crate::{http_error::ApiError, root_rpc, sites::SiteManager};
use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use mpn_protocol::{
    is_safe_site_relative_dir, is_safe_site_relative_file_path, site_file_permissions,
    RootRequest,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
struct FilesState {
    sites: Arc<SiteManager>,
    root_socket: String,
}

#[derive(Deserialize)]
struct DirQuery {
    #[serde(default)]
    dir: String,
}

#[derive(Deserialize)]
struct FileQuery {
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteFileRequest {
    rel_path: String,
    content: String,
    #[serde(default = "default_mode")]
    permissions: String,
    #[serde(default)]
    restart_service: bool,
}

fn default_mode() -> String {
    "0644".to_string()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteFileRequest {
    rel_path: String,
}

pub(crate) fn routes(sites: Arc<SiteManager>, root_socket: String) -> Router {
    let state = Arc::new(FilesState { sites, root_socket });
    Router::new()
        .route("/panel/api/sites/{name}/files", get(list_files))
        .route(
            "/panel/api/sites/{name}/file",
            get(read_file)
                .post(write_file)
                .layer(DefaultBodyLimit::max(512 * 1024)),
        )
        .route("/panel/api/sites/{name}/file/delete", post(delete_file))
        .with_state(state)
}

async fn list_files(
    State(state): State<Arc<FilesState>>,
    Path(name): Path<String>,
    Query(query): Query<DirQuery>,
) -> Result<Json<Value>, ApiError> {
    let dir = query.dir.trim().to_string();
    if !is_safe_site_relative_dir(&dir) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Đường dẫn thư mục không hợp lệ.",
        ));
    }
    let (owner_id, site) = state.sites.site_config(&name)?;
    let entries = root_rpc::call_data(
        &state.root_socket,
        &RootRequest::ListSiteFiles {
            site,
            rel_dir: dir.clone(),
            owner_id: Some(owner_id),
        },
        15,
    )
    .await?;
    Ok(Json(json!({
        "site": name,
        "dir": dir,
        "entries": entries,
    })))
}

async fn read_file(
    State(state): State<Arc<FilesState>>,
    Path(name): Path<String>,
    Query(query): Query<FileQuery>,
) -> Result<Json<Value>, ApiError> {
    let rel_path = query.path.trim().to_string();
    if !is_safe_site_relative_file_path(&rel_path) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Đường dẫn tệp không hợp lệ.",
        ));
    }
    let (owner_id, site) = state.sites.site_config(&name)?;
    let data = root_rpc::call_data(
        &state.root_socket,
        &RootRequest::ReadSiteFile {
            site,
            rel_path,
            owner_id: Some(owner_id),
        },
        15,
    )
    .await?;
    Ok(Json(data))
}

async fn write_file(
    State(state): State<Arc<FilesState>>,
    Path(name): Path<String>,
    body: Result<Json<WriteFileRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    let rel_path = req.rel_path.trim().to_string();
    if !is_safe_site_relative_file_path(&rel_path) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Đường dẫn tệp không hợp lệ.",
        ));
    }
    let permissions = site_file_permissions(&rel_path, req.permissions.trim())
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "Quyền tệp không hợp lệ."))?
        .to_string();
    let (owner_id, site) = state.sites.site_config(&name)?;
    let reply = root_rpc::call(
        &state.root_socket,
        &RootRequest::SiteOperation {
            operation_id: Uuid::new_v4(),
            command: Box::new(RootRequest::LocalSiteCommand {
                owner_id,
                create: false,
                command: Box::new(RootRequest::WriteSiteFile {
                    site,
                    rel_path: rel_path.clone(),
                    content: req.content,
                    permissions: permissions.clone(),
                    restart_service: req.restart_service,
                }),
            }),
        },
        30,
    )
    .await?;
    Ok(Json(json!({
        "ok": true,
        "message": reply.message,
        "rel_path": rel_path,
        "permissions": permissions,
    })))
}

async fn delete_file(
    State(state): State<Arc<FilesState>>,
    Path(name): Path<String>,
    body: Result<Json<DeleteFileRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    let rel_path = req.rel_path.trim().to_string();
    if !is_safe_site_relative_file_path(&rel_path) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Đường dẫn tệp không hợp lệ.",
        ));
    }
    let (owner_id, site) = state.sites.site_config(&name)?;
    let reply = root_rpc::call(
        &state.root_socket,
        &RootRequest::SiteOperation {
            operation_id: Uuid::new_v4(),
            command: Box::new(RootRequest::LocalSiteCommand {
                owner_id,
                create: false,
                command: Box::new(RootRequest::DeleteSiteFile {
                    site,
                    rel_path: rel_path.clone(),
                }),
            }),
        },
        20,
    )
    .await?;
    Ok(Json(json!({
        "ok": true,
        "message": reply.message,
        "rel_path": rel_path,
    })))
}
