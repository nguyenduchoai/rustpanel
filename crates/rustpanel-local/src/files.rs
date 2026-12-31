//! Per-site file browser and inline text editor routes.

use crate::{auth::Session, http_error::ApiError, root_rpc, sites::SiteManager};
use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MkdirRequest {
    rel_path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameRequest {
    from_path: String,
    to_path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadRequest {
    rel_path: String,
    content_base64: String,
    #[serde(default = "default_mode")]
    permissions: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtractZipRequest {
    rel_path: String,
    #[serde(default)]
    dest_dir: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompressZipRequest {
    source_paths: Vec<String>,
    archive_path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CopyEntryRequest {
    from_path: String,
    to_path: String,
}

#[derive(Deserialize)]
struct SearchQuery {
    q: String,
}

pub(crate) fn routes(sites: Arc<SiteManager>, root_socket: String) -> Router {
    let state = Arc::new(FilesState { sites, root_socket });
    Router::new()
        .route("/panel/api/sites/{name}/files", get(list_files))
        .route("/panel/api/sites/{name}/files/mkdir", post(mkdir_dir))
        .route("/panel/api/sites/{name}/files/rename", post(rename_entry))
        .route(
            "/panel/api/sites/{name}/files/upload",
            post(upload_file).layer(DefaultBodyLimit::max(36 * 1024 * 1024)),
        )
        .route("/panel/api/sites/{name}/files/extract", post(extract_zip))
        .route("/panel/api/sites/{name}/files/compress", post(compress_zip))
        .route("/panel/api/sites/{name}/files/copy", post(copy_entry))
        .route("/panel/api/sites/{name}/files/search", get(search_files))
        .route("/panel/api/sites/{name}/files/download", get(download_file))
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
    Extension(session): Extension<Session>,
    State(state): State<Arc<FilesState>>,
    Path(name): Path<String>,
    Query(query): Query<DirQuery>,
) -> Result<Json<Value>, ApiError> {
    session.require_site_read(&name)?;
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
    Extension(session): Extension<Session>,
    State(state): State<Arc<FilesState>>,
    Path(name): Path<String>,
    Query(query): Query<FileQuery>,
) -> Result<Json<Value>, ApiError> {
    session.require_site_read(&name)?;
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
    Extension(session): Extension<Session>,
    State(state): State<Arc<FilesState>>,
    headers: axum::http::HeaderMap,
    Path(name): Path<String>,
    body: Result<Json<WriteFileRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    session.require_site_write(&name)?;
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
    crate::audit::record(
        state.sites.state_dir(),
        session.username(),
        crate::audit::role_str(session.access.role),
        "file_write",
        &format!("{name}/{rel_path}"),
        &crate::audit::client_ip(&headers),
        true,
        "Lưu tệp",
    );
    Ok(Json(json!({
        "ok": true,
        "message": reply.message,
        "rel_path": rel_path,
        "permissions": permissions,
    })))
}

async fn delete_file(
    Extension(session): Extension<Session>,
    State(state): State<Arc<FilesState>>,
    headers: axum::http::HeaderMap,
    Path(name): Path<String>,
    body: Result<Json<DeleteFileRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    session.require_site_write(&name)?;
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
    crate::audit::record(
        state.sites.state_dir(),
        session.username(),
        crate::audit::role_str(session.access.role),
        "file_delete",
        &format!("{name}/{rel_path}"),
        &crate::audit::client_ip(&headers),
        true,
        "Xoá tệp",
    );
    Ok(Json(json!({
        "ok": true,
        "message": reply.message,
        "rel_path": rel_path,
    })))
}

async fn mkdir_dir(
    Extension(session): Extension<Session>,
    State(state): State<Arc<FilesState>>,
    Path(name): Path<String>,
    body: Result<Json<MkdirRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    session.require_site_write(&name)?;
    let Json(req) = body?;
    let rel_path = req.rel_path.trim().trim_matches('/').to_string();
    if !is_safe_site_relative_file_path(&rel_path) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Tên thư mục không hợp lệ.",
        ));
    }
    let (owner_id, site) = state.sites.site_config(&name)?;
    let reply = root_rpc::call(
        &state.root_socket,
        &RootRequest::MkdirSiteDir {
            site,
            rel_path: rel_path.clone(),
            owner_id: Some(owner_id),
        },
        15,
    )
    .await?;
    Ok(Json(json!({
        "ok": true,
        "message": reply.message,
        "rel_path": rel_path,
    })))
}

async fn rename_entry(
    Extension(session): Extension<Session>,
    State(state): State<Arc<FilesState>>,
    Path(name): Path<String>,
    body: Result<Json<RenameRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    session.require_site_write(&name)?;
    let Json(req) = body?;
    let from_path = req.from_path.trim().trim_matches('/').to_string();
    let to_path = req.to_path.trim().trim_matches('/').to_string();
    if !is_safe_site_relative_file_path(&from_path) || !is_safe_site_relative_file_path(&to_path) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Đường dẫn nguồn hoặc đích không hợp lệ.",
        ));
    }
    let (owner_id, site) = state.sites.site_config(&name)?;
    let reply = root_rpc::call(
        &state.root_socket,
        &RootRequest::RenameSiteEntry {
            site,
            from_path: from_path.clone(),
            to_path: to_path.clone(),
            owner_id: Some(owner_id),
        },
        20,
    )
    .await?;
    Ok(Json(json!({
        "ok": true,
        "message": reply.message,
        "from_path": from_path,
        "to_path": to_path,
    })))
}

async fn upload_file(
    Extension(session): Extension<Session>,
    State(state): State<Arc<FilesState>>,
    headers: axum::http::HeaderMap,
    Path(name): Path<String>,
    body: Result<Json<UploadRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    session.require_site_write(&name)?;
    let Json(req) = body?;
    let rel_path = req.rel_path.trim().trim_matches('/').to_string();
    if !is_safe_site_relative_file_path(&rel_path) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Đường dẫn tệp tải lên không hợp lệ.",
        ));
    }
    let permissions = site_file_permissions(&rel_path, req.permissions.trim())
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "Quyền tệp không hợp lệ."))?
        .to_string();
    let (owner_id, site) = state.sites.site_config(&name)?;
    let reply = root_rpc::call(
        &state.root_socket,
        &RootRequest::UploadSiteFile {
            site,
            rel_path: rel_path.clone(),
            content_base64: req.content_base64,
            permissions,
            owner_id: Some(owner_id),
        },
        60,
    )
    .await?;
    crate::audit::record(
        state.sites.state_dir(),
        session.username(),
        crate::audit::role_str(session.access.role),
        "file_upload",
        &format!("{name}/{rel_path}"),
        &crate::audit::client_ip(&headers),
        true,
        "Tải lên tệp",
    );
    Ok(Json(json!({
        "ok": true,
        "message": reply.message,
        "rel_path": rel_path,
        "data": reply.data,
    })))
}

async fn extract_zip(
    Extension(session): Extension<Session>,
    State(state): State<Arc<FilesState>>,
    Path(name): Path<String>,
    body: Result<Json<ExtractZipRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    session.require_site_write(&name)?;
    let Json(req) = body?;
    let rel_path = req.rel_path.trim().trim_matches('/').to_string();
    let dest_dir = req.dest_dir.trim().trim_matches('/').to_string();
    if !is_safe_site_relative_file_path(&rel_path) || !is_safe_site_relative_dir(&dest_dir) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Đường dẫn tệp ZIP hoặc thư mục đích không hợp lệ.",
        ));
    }
    let (owner_id, site) = state.sites.site_config(&name)?;
    let reply = root_rpc::call(
        &state.root_socket,
        &RootRequest::ExtractSiteZip {
            site,
            rel_path,
            dest_dir,
            owner_id: Some(owner_id),
        },
        120,
    )
    .await?;
    Ok(Json(json!({
        "ok": true,
        "message": reply.message,
        "data": reply.data,
    })))
}

async fn download_file(
    Extension(session): Extension<Session>,
    State(state): State<Arc<FilesState>>,
    Path(name): Path<String>,
    Query(query): Query<FileQuery>,
) -> Result<Response, ApiError> {
    session.require_site_read(&name)?;
    let rel_path = query.path.trim().trim_matches('/').to_string();
    if !is_safe_site_relative_file_path(&rel_path) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Đường dẫn tệp không hợp lệ.",
        ));
    }
    let (owner_id, site) = state.sites.site_config(&name)?;
    let data = root_rpc::call_data(
        &state.root_socket,
        &RootRequest::DownloadSiteFile {
            site,
            rel_path: rel_path.clone(),
            owner_id: Some(owner_id),
        },
        60,
    )
    .await?;
    let b64 = data["content_base64"]
        .as_str()
        .ok_or_else(ApiError::internal)?;
    let bytes = mpn_agent::site_files::decode_base64(b64).map_err(|_| ApiError::internal())?;
    let filename = rel_path
        .rsplit('/')
        .next()
        .unwrap_or("download.bin")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect::<String>();
    let safe_name = if filename.is_empty() {
        "download.bin".to_string()
    } else {
        filename
    };
    let mut resp = (StatusCode::OK, bytes).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(val) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_name}\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    Ok(resp)
}

async fn compress_zip(
    Extension(session): Extension<Session>,
    State(state): State<Arc<FilesState>>,
    Path(name): Path<String>,
    body: Result<Json<CompressZipRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    session.require_site_write(&name)?;
    let Json(req) = body?;
    let archive_path = req.archive_path.trim().trim_matches('/').to_string();
    let source_paths: Vec<String> = req
        .source_paths
        .into_iter()
        .map(|s| s.trim().trim_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if source_paths.is_empty()
        || !source_paths.iter().all(|p| is_safe_site_relative_file_path(p))
        || !is_safe_site_relative_file_path(&archive_path)
        || !archive_path.to_ascii_lowercase().ends_with(".zip")
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Đường dẫn nguồn hoặc tên tệp .zip đích không hợp lệ.",
        ));
    }
    let (owner_id, site) = state.sites.site_config(&name)?;
    let reply = root_rpc::call(
        &state.root_socket,
        &RootRequest::CompressSiteZip {
            site,
            source_paths,
            archive_path,
            owner_id: Some(owner_id),
        },
        120,
    )
    .await?;
    Ok(Json(json!({
        "ok": true,
        "message": reply.message,
        "data": reply.data,
    })))
}

async fn copy_entry(
    Extension(session): Extension<Session>,
    State(state): State<Arc<FilesState>>,
    Path(name): Path<String>,
    body: Result<Json<CopyEntryRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    session.require_site_write(&name)?;
    let Json(req) = body?;
    let from_path = req.from_path.trim().trim_matches('/').to_string();
    let to_path = req.to_path.trim().trim_matches('/').to_string();
    if !is_safe_site_relative_file_path(&from_path) || !is_safe_site_relative_file_path(&to_path) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Đường dẫn sao chép không hợp lệ.",
        ));
    }
    let (owner_id, site) = state.sites.site_config(&name)?;
    let reply = root_rpc::call(
        &state.root_socket,
        &RootRequest::CopySiteEntry {
            site,
            from_path,
            to_path,
            owner_id: Some(owner_id),
        },
        60,
    )
    .await?;
    Ok(Json(json!({
        "ok": true,
        "message": reply.message,
        "data": reply.data,
    })))
}

async fn search_files(
    Extension(session): Extension<Session>,
    State(state): State<Arc<FilesState>>,
    Path(name): Path<String>,
    Query(query): Query<SearchQuery>,
) -> Result<Json<Value>, ApiError> {
    session.require_site_read(&name)?;
    let q = query.q.trim().to_string();
    if q.is_empty() || q.len() > 80 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Từ khoá tìm kiếm phải dài 1–80 ký tự.",
        ));
    }
    let (owner_id, site) = state.sites.site_config(&name)?;
    let data = root_rpc::call_data(
        &state.root_socket,
        &RootRequest::SearchSiteFiles {
            site,
            query: q,
            owner_id: Some(owner_id),
        },
        20,
    )
    .await?;
    Ok(Json(data))
}
