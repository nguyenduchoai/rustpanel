//! `mpn-root` — Trình thực thi đặc quyền chạy bằng root, lắng nghe trên Unix Socket.
//!
//! - Socket `0660 root:mpn`, chỉ chấp nhận tiến trình có UID = 0 hoặc UID của user `mpn-agent`
//!   (kiểm tra bằng `SO_PEERCRED` — không thể giả mạo từ phía client).
//! - Chỉ nhận yêu cầu cấp cao (`RootRequest`), KHÔNG nhận `ExecutionPlan`/lệnh shell từ Agent.
//!   `SiteConfig` và `SecurityOp` được kiểm tra lại tại đây rồi root tự sinh kế hoạch.
//! - Các thao tác thay đổi hệ thống được tuần tự hoá bằng mutex (không chạy chồng nhau).

use crate::{
    control_site_service_exec, delete_site_file_safe, is_real_system_execution,
    list_site_files_safe, read_site_file_safe, remove_site_transactional, security,
    write_site_file_safe,
};
use mpn_protocol::{RootRequest, RootResponse, ROOT_SOCKET_MAX_REQUEST_BYTES};
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{error, info, warn};

pub fn lookup_uid(user: &str) -> Option<u32> {
    let out = Command::new("id").args(["-u", user]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

pub fn lookup_gid(group: &str) -> Option<u32> {
    let out = Command::new("getent")
        .args(["group", group])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .split(':')
        .nth(2)
        .and_then(|g| g.parse().ok())
}

/// Tập UID được phép gọi `mpn-root`: root, chính tiến trình hiện tại và user `mpn-agent`.
pub fn allowed_peer_uids() -> BTreeSet<u32> {
    let mut set = BTreeSet::new();
    set.insert(0);
    set.insert(crate::current_uid());
    let agent_user = std::env::var("MPN_AGENT_USER").unwrap_or_else(|_| "mpn-agent".to_string());
    if let Some(uid) = lookup_uid(&agent_user) {
        set.insert(uid);
    }
    set
}

pub async fn run_root_helper(sock_path: &str) -> Result<(), String> {
    let path = Path::new(sock_path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Không tạo được {:?}: {}", parent, e))?;
    }
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    let listener =
        UnixListener::bind(path).map_err(|e| format!("Không bind được {}: {}", sock_path, e))?;

    let group = std::env::var("MPN_AGENT_GROUP").unwrap_or_else(|_| "mpn".to_string());
    let gid = lookup_gid(&group);
    if crate::is_effective_root() {
        if let Some(gid) = gid {
            let _ = std::os::unix::fs::chown(path, Some(0), Some(gid));
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660));
        } else {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            warn!(
                "Không tìm thấy group `{}` — socket chỉ cho root truy cập (0600)",
                group
            );
        }
    } else {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        warn!("mpn-root KHÔNG chạy bằng root — chỉ dùng cho môi trường phát triển");
    }

    if is_real_system_execution() {
        crate::executor::staged_journal::recover_registered();
    }
    let allowed = Arc::new(allowed_peer_uids());
    let exec_lock = Arc::new(Mutex::new(()));
    info!(
        "mpn-root đang lắng nghe {} (UID được phép: {:?})",
        sock_path, allowed
    );

    loop {
        let (stream, _) = listener.accept().await.map_err(|e| e.to_string())?;
        let allowed = allowed.clone();
        let exec_lock = exec_lock.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, allowed, exec_lock).await {
                warn!("mpn-root: {}", e);
            }
        });
    }
}

async fn handle_connection(
    stream: UnixStream,
    allowed: Arc<BTreeSet<u32>>,
    exec_lock: Arc<Mutex<()>>,
) -> Result<(), String> {
    let cred = stream
        .peer_cred()
        .map_err(|e| format!("Không đọc được peer credentials: {}", e))?;
    if !allowed.contains(&cred.uid()) {
        error!(
            "mpn-root: TỪ CHỐI kết nối từ UID {} (pid {:?})",
            cred.uid(),
            cred.pid()
        );
        let mut s = stream;
        let resp = RootResponse::err("Không có quyền gọi mpn-root");
        let _ = s
            .write_all(format!("{}\n", serde_json::to_string(&resp).unwrap_or_default()).as_bytes())
            .await;
        return Err(format!("UID {} không được phép", cred.uid()));
    }

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half).take(ROOT_SOCKET_MAX_REQUEST_BYTES as u64 + 1);
    let mut line = Vec::new();
    reader
        .read_until(b'\n', &mut line)
        .await
        .map_err(|e| e.to_string())?;
    let response = if line.len() > ROOT_SOCKET_MAX_REQUEST_BYTES {
        RootResponse::err("Yêu cầu vượt quá giới hạn kích thước")
    } else {
        match serde_json::from_slice::<RootRequest>(&line) {
            Ok(req) => tokio::task::spawn_blocking(move || dispatch(req, &exec_lock))
                .await
                .unwrap_or_else(|e| RootResponse::err(format!("Lỗi nội bộ: {}", e))),
            Err(e) => RootResponse::err(format!("Yêu cầu không hợp lệ: {}", e)),
        }
    };
    let payload = serde_json::to_string(&response).map_err(|e| e.to_string())?;
    write_half
        .write_all(format!("{}\n", payload).as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Xử lý 1 yêu cầu (đồng bộ, chạy trong `spawn_blocking`).
pub fn dispatch(req: RootRequest, exec_lock: &Mutex<()>) -> RootResponse {
    match req {
        RootRequest::Ping => RootResponse::ok("pong"),
        req @ (RootRequest::BackupTargets
        | RootRequest::BackupProfile { .. }
        | RootRequest::RecoveryCatalog { .. }
        | RootRequest::ValidateRecoverySource { .. }
        | RootRequest::QueryBackupJob { .. }
        | RootRequest::BackupSnapshots { .. }
        | RootRequest::BackupJob { .. }) => {
            crate::backups::dispatch(&req, exec_lock)
        }
        RootRequest::DockerInspect { include_images } => {
            let status = crate::docker_sock::inspect_docker_engine(include_images);
            RootResponse {
                ok: true,
                message: "docker".into(),
                logs: vec![],
                data: serde_json::to_value(status).ok(),
            }
        }
        RootRequest::CloseOperation { operation_id } => {
            if !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            let dir = Path::new("/var/lib/mpn/operation-receipts");
            match exec_lock.try_lock() {
                Ok(_guard) => crate::operation_journal::close(dir, operation_id),
                Err(_) => RootResponse {
                    data: Some(serde_json::json!({"status":"in_progress","result":null})),
                    ..RootResponse::ok("Helper busy")
                },
            }
        }
        RootRequest::QueryOperation { operation_id } => {
            if !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            let lock = exec_lock.try_lock();
            crate::operation_journal::query(
                Path::new("/var/lib/mpn/operation-receipts"),
                operation_id,
                lock.is_err(),
            )
        }
        RootRequest::QueryOperationLogs { operation_id } => {
            if !is_real_system_execution() {
                return RootResponse {
                    ok: true,
                    message: "OK".into(),
                    logs: vec![],
                    data: Some(serde_json::json!({"found": false, "logs": []})),
                };
            }
            crate::operation_journal::query_logs(
                Path::new("/var/lib/mpn/operation-receipts"),
                operation_id,
            )
        }
        RootRequest::ListSiteReleases { site, owner_id } => {
            if let Err(e) = site.validate() {
                return RootResponse::err(format!("SiteConfig bị từ chối: {e}"));
            }
            if let Err(e) =
                crate::local_ownership::authorize(&site, owner_id.map(|id| (id, false)), false)
            {
                return RootResponse::err(e);
            }
            if !is_real_system_execution() {
                return RootResponse {
                    ok: true,
                    message: "OK".into(),
                    logs: vec![],
                    data: Some(serde_json::json!({"releases": []})),
                };
            }
            if let Err(e) = crate::site_binding::authorize(&site, false) {
                return RootResponse::err(e);
            }
            match crate::release_source::list_releases(&site) {
                Ok(releases) => RootResponse {
                    ok: true,
                    message: "OK".into(),
                    logs: vec![],
                    data: Some(serde_json::json!({"releases": releases})),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::RollbackSiteRelease {
            site,
            generation,
            owner_id,
        } => {
            if !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            if let Err(e) = site.validate() {
                return RootResponse::err(format!("SiteConfig bị từ chối: {e}"));
            }
            if !crate::release_source::is_generation(&generation) {
                return RootResponse::err("Mã bản phát hành không hợp lệ.");
            }
            if let Err(e) =
                crate::local_ownership::authorize(&site, owner_id.map(|id| (id, false)), false)
            {
                return RootResponse::err(e);
            }
            let _guard = exec_lock.lock().unwrap_or_else(|p| p.into_inner());
            if let Err(e) = crate::site_binding::authorize(&site, false) {
                return RootResponse::err(e);
            }
            match crate::executor::staged_deploy::rollback(&site, &generation) {
                Ok(logs) => {
                    let redacted: Vec<String> = logs
                        .iter()
                        .map(|l| crate::security_triage::redact_sensitive(l))
                        .collect();
                    RootResponse {
                        ok: true,
                        message: format!(
                            "Đã khôi phục website {} về bản phát hành {}.",
                            site.name,
                            &generation[..generation.len().min(8)]
                        ),
                        logs: redacted,
                        data: Some(serde_json::json!({
                            "site": site.name,
                            "generation": generation,
                        })),
                    }
                }
                Err(e) => RootResponse::err(crate::security_triage::redact_sensitive(&e)),
            }
        }
        RootRequest::SiteOperation { operation_id, command }
        | RootRequest::StagedGitOperation { operation_id, command }
        | RootRequest::PrivateEnvironmentOperation { operation_id, command } => {
            if !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            let _guard = exec_lock.lock().unwrap_or_else(|p| p.into_inner());
            crate::operation_journal::apply(
                Path::new("/var/lib/mpn/operation-receipts"),
                operation_id,
                &command,
                || apply_site_command(&command),
            )
        }
        command @ (RootRequest::DeploySite { .. }
        | RootRequest::RemoveSite { .. }
        | RootRequest::ControlSiteService { .. }
        | RootRequest::WriteSiteFile { .. }
        | RootRequest::DeleteSiteFile { .. }) => {
            let _guard = exec_lock.lock().unwrap_or_else(|p| p.into_inner());
            apply_site_command(&command)
        }
        RootRequest::LocalSiteCommand { .. } | RootRequest::RecoverLocalSite { .. } | RootRequest::ImportLocalSite { .. } => RootResponse::err("Local site changes require an operation receipt"),
        RootRequest::Docker { op } => {
            let mutating = !matches!(
                op,
                mpn_protocol::DockerOp::Inspect { .. }
                    | mpn_protocol::DockerOp::ContainerLogs { .. }
                    | mpn_protocol::DockerOp::ContainerStats
                    | mpn_protocol::DockerOp::ListStacks
                    | mpn_protocol::DockerOp::ReadStack { .. }
                    | mpn_protocol::DockerOp::ListVolumes
                    | mpn_protocol::DockerOp::ListNetworks
            );
            if mutating && !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            let _guard = if mutating {
                Some(exec_lock.lock().unwrap_or_else(|p| p.into_inner()))
            } else {
                None
            };
            match crate::docker_sock::execute_docker_op(&op) {
                Ok(data) => RootResponse {
                    ok: true,
                    message: data
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("OK")
                        .to_string(),
                    logs: vec![],
                    data: Some(data),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::ListSiteFiles {
            site,
            rel_dir,
            owner_id,
        } => {
            if let Err(e) = site.validate() {
                return RootResponse::err(format!("SiteConfig bị từ chối: {e}"));
            }
            if let Err(e) =
                crate::local_ownership::authorize(&site, owner_id.map(|id| (id, false)), false)
            {
                return RootResponse::err(e);
            }
            match list_site_files_safe(&site, &rel_dir, is_real_system_execution()) {
                Ok(entries) => RootResponse {
                    ok: true,
                    message: "files".into(),
                    logs: vec![],
                    data: serde_json::to_value(entries).ok(),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::ReadSiteFile {
            site,
            rel_path,
            owner_id,
        } => {
            if let Err(e) = site.validate() {
                return RootResponse::err(format!("SiteConfig bị từ chối: {e}"));
            }
            if let Err(e) =
                crate::local_ownership::authorize(&site, owner_id.map(|id| (id, false)), false)
            {
                return RootResponse::err(e);
            }
            match read_site_file_safe(&site, &rel_path, is_real_system_execution()) {
                Ok((content, sha256, size)) => RootResponse {
                    ok: true,
                    message: "file".into(),
                    logs: vec![],
                    data: Some(serde_json::json!({
                        "rel_path": rel_path,
                        "content": content,
                        "sha256": sha256,
                        "size": size,
                    })),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::MkdirSiteDir {
            site,
            rel_path,
            owner_id,
        } => {
            if !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            if let Err(e) = site.validate() {
                return RootResponse::err(format!("SiteConfig bị từ chối: {e}"));
            }
            if let Err(e) =
                crate::local_ownership::authorize(&site, owner_id.map(|id| (id, false)), false)
            {
                return RootResponse::err(e);
            }
            if let Err(e) = crate::site_binding::authorize(&site, false) {
                return RootResponse::err(e);
            }
            match crate::site_files::mkdir(&site, &rel_path) {
                Ok(()) => RootResponse::ok(format!("Đã tạo thư mục {rel_path}")),
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::RenameSiteEntry {
            site,
            from_path,
            to_path,
            owner_id,
        } => {
            if !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            if let Err(e) = site.validate() {
                return RootResponse::err(format!("SiteConfig bị từ chối: {e}"));
            }
            if let Err(e) =
                crate::local_ownership::authorize(&site, owner_id.map(|id| (id, false)), false)
            {
                return RootResponse::err(e);
            }
            if let Err(e) = crate::site_binding::authorize(&site, false) {
                return RootResponse::err(e);
            }
            match crate::site_files::rename_entry(&site, &from_path, &to_path) {
                Ok(()) => RootResponse::ok(format!("Đã đổi tên {from_path} → {to_path}")),
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::UploadSiteFile {
            site,
            rel_path,
            content_base64,
            permissions,
            owner_id,
        } => {
            if !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            if let Err(e) = site.validate() {
                return RootResponse::err(format!("SiteConfig bị từ chối: {e}"));
            }
            if let Err(e) =
                crate::local_ownership::authorize(&site, owner_id.map(|id| (id, false)), false)
            {
                return RootResponse::err(e);
            }
            if let Err(e) = crate::site_binding::authorize(&site, false) {
                return RootResponse::err(e);
            }
            let bytes = match crate::site_files::decode_base64(&content_base64) {
                Ok(b) => b,
                Err(e) => return RootResponse::err(e),
            };
            match crate::site_files::upload_bytes(&site, &rel_path, &permissions, &bytes) {
                Ok(()) => RootResponse {
                    ok: true,
                    message: format!("Đã tải lên {rel_path} ({} byte)", bytes.len()),
                    logs: vec![],
                    data: Some(serde_json::json!({ "rel_path": rel_path, "size": bytes.len() })),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::ExtractSiteZip {
            site,
            rel_path,
            dest_dir,
            owner_id,
        } => {
            if !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            if let Err(e) = site.validate() {
                return RootResponse::err(format!("SiteConfig bị từ chối: {e}"));
            }
            if let Err(e) =
                crate::local_ownership::authorize(&site, owner_id.map(|id| (id, false)), false)
            {
                return RootResponse::err(e);
            }
            if let Err(e) = crate::site_binding::authorize(&site, false) {
                return RootResponse::err(e);
            }
            match crate::site_files::extract_zip(&site, &rel_path, &dest_dir) {
                Ok(count) => RootResponse {
                    ok: true,
                    message: format!("Đã giải nén {count} tệp từ {rel_path}."),
                    logs: vec![],
                    data: Some(serde_json::json!({ "extracted_files": count })),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::DownloadSiteFile {
            site,
            rel_path,
            owner_id,
        } => {
            if !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            if let Err(e) = site.validate() {
                return RootResponse::err(format!("SiteConfig bị từ chối: {e}"));
            }
            if let Err(e) =
                crate::local_ownership::authorize(&site, owner_id.map(|id| (id, false)), false)
            {
                return RootResponse::err(e);
            }
            if let Err(e) = crate::site_binding::authorize(&site, false) {
                return RootResponse::err(e);
            }
            match crate::site_files::download(&site, &rel_path) {
                Ok(bytes) => RootResponse {
                    ok: true,
                    message: "OK".into(),
                    logs: vec![],
                    data: Some(serde_json::json!({
                        "rel_path": rel_path,
                        "size": bytes.len(),
                        "content_base64": crate::site_files::encode_base64(&bytes),
                    })),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::CompressSiteZip {
            site,
            source_paths,
            archive_path,
            owner_id,
        } => {
            if !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            if let Err(e) = site.validate() {
                return RootResponse::err(format!("SiteConfig bị từ chối: {e}"));
            }
            if let Err(e) =
                crate::local_ownership::authorize(&site, owner_id.map(|id| (id, false)), false)
            {
                return RootResponse::err(e);
            }
            if let Err(e) = crate::site_binding::authorize(&site, false) {
                return RootResponse::err(e);
            }
            match crate::site_files::compress_site_zip(&site, &source_paths, &archive_path) {
                Ok(count) => RootResponse {
                    ok: true,
                    message: format!("Đã nén {count} tệp vào {archive_path}."),
                    logs: vec![],
                    data: Some(serde_json::json!({
                        "archive_path": archive_path,
                        "compressed_files": count,
                    })),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::CopySiteEntry {
            site,
            from_path,
            to_path,
            owner_id,
        } => {
            if !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            if let Err(e) = site.validate() {
                return RootResponse::err(format!("SiteConfig bị từ chối: {e}"));
            }
            if let Err(e) =
                crate::local_ownership::authorize(&site, owner_id.map(|id| (id, false)), false)
            {
                return RootResponse::err(e);
            }
            if let Err(e) = crate::site_binding::authorize(&site, false) {
                return RootResponse::err(e);
            }
            match crate::site_files::copy_site_entry(&site, &from_path, &to_path) {
                Ok(()) => RootResponse {
                    ok: true,
                    message: format!("Đã sao chép {from_path} sang {to_path}."),
                    logs: vec![],
                    data: Some(serde_json::json!({ "from_path": from_path, "to_path": to_path })),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::SearchSiteFiles {
            site,
            query,
            owner_id,
        } => {
            if let Err(e) = site.validate() {
                return RootResponse::err(format!("SiteConfig bị từ chối: {e}"));
            }
            if let Err(e) =
                crate::local_ownership::authorize(&site, owner_id.map(|id| (id, false)), false)
            {
                return RootResponse::err(e);
            }
            if let Err(e) = crate::site_binding::authorize(&site, false) {
                return RootResponse::err(e);
            }
            match crate::site_files::search_site_files(&site, &query) {
                Ok(entries) => RootResponse {
                    ok: true,
                    message: "OK".into(),
                    logs: vec![],
                    data: Some(serde_json::json!({ "entries": entries, "query": query })),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::InstallSiteSsl {
            site,
            cert_pem,
            key_pem,
            owner_id,
        } => {
            if !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            if let Err(e) = site.validate() {
                return RootResponse::err(format!("SiteConfig bị từ chối: {e}"));
            }
            if let Err(e) =
                crate::local_ownership::authorize(&site, owner_id.map(|id| (id, false)), false)
            {
                return RootResponse::err(e);
            }
            let _guard = exec_lock.lock().unwrap_or_else(|p| p.into_inner());
            match crate::site_lifecycle::install_custom_ssl(&site.name, &cert_pem, &key_pem) {
                Ok(data) => RootResponse {
                    ok: true,
                    message: data
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("OK")
                        .to_string(),
                    logs: vec![],
                    data: Some(data),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::InspectSiteSsl {
            site_name,
            ssl_mode,
        } => {
            if !mpn_protocol::site::is_valid_site_name(&site_name) {
                return RootResponse::err("Tên site không hợp lệ.");
            }
            let data = crate::site_lifecycle::inspect_site_ssl(&site_name, &ssl_mode);
            RootResponse {
                ok: true,
                message: "OK".into(),
                logs: vec![],
                data: Some(data),
            }
        }
        RootRequest::SiteDeployKey {
            site,
            owner_id,
            generate,
            rotate,
        } => {
            if let Err(e) = site.validate() {
                return RootResponse::err(format!("SiteConfig bị từ chối: {e}"));
            }
            if let Err(e) =
                crate::local_ownership::authorize(&site, owner_id.map(|id| (id, false)), false)
            {
                return RootResponse::err(e);
            }
            if !is_real_system_execution() {
                if generate {
                    return RootResponse::err("Live root helper required");
                }
                return RootResponse {
                    ok: true,
                    message: "OK".into(),
                    logs: vec![],
                    data: Some(serde_json::json!({
                        "exists": false,
                        "public_key": null,
                        "fingerprint": null,
                    })),
                };
            }
            let ssh_dir = Path::new("/home").join(&site.system_user).join(".ssh");
            let key_path = ssh_dir.join("rustpanel_deploy_ed25519");
            let pub_path = ssh_dir.join("rustpanel_deploy_ed25519.pub");
            if generate {
                let Some(uid) = lookup_uid(&site.system_user) else {
                    return RootResponse::err(format!(
                        "Không tìm thấy user hệ thống {}.",
                        site.system_user
                    ));
                };
                let Some(gid) = lookup_gid(&site.system_user).or(Some(uid)) else {
                    return RootResponse::err("Không xác định được group của site.");
                };
                if let Err(e) = std::fs::create_dir_all(&ssh_dir) {
                    return RootResponse::err(format!("Không tạo được thư mục .ssh: {e}"));
                }
                let _ = std::os::unix::fs::chown(&ssh_dir, Some(uid), Some(gid));
                let _ = std::fs::set_permissions(
                    &ssh_dir,
                    std::fs::Permissions::from_mode(0o700),
                );
                if rotate {
                    let _ = std::fs::remove_file(&key_path);
                    let _ = std::fs::remove_file(&pub_path);
                }
                if !key_path.exists() {
                    let comment = format!("rustpanel-deploy-{}", site.name);
                    let status = Command::new("ssh-keygen")
                        .args(["-q", "-t", "ed25519", "-N", "", "-C", &comment, "-f"])
                        .arg(&key_path)
                        .status();
                    match status {
                        Ok(s) if s.success() => {
                            let _ = std::os::unix::fs::chown(&key_path, Some(uid), Some(gid));
                            let _ = std::fs::set_permissions(
                                &key_path,
                                std::fs::Permissions::from_mode(0o600),
                            );
                            let _ = std::os::unix::fs::chown(&pub_path, Some(uid), Some(gid));
                            let _ = std::fs::set_permissions(
                                &pub_path,
                                std::fs::Permissions::from_mode(0o644),
                            );
                        }
                        Ok(s) => {
                            return RootResponse::err(format!(
                                "ssh-keygen thất bại (mã {s})."
                            ));
                        }
                        Err(e) => {
                            return RootResponse::err(format!("Không chạy được ssh-keygen: {e}"));
                        }
                    }
                }
            }
            if !pub_path.is_file() {
                return RootResponse {
                    ok: true,
                    message: "Chưa có SSH Deploy Key.".into(),
                    logs: vec![],
                    data: Some(serde_json::json!({
                        "exists": false,
                        "public_key": null,
                        "fingerprint": null,
                    })),
                };
            }
            let public_key = match std::fs::read_to_string(&pub_path) {
                Ok(s) => s.trim().to_string(),
                Err(e) => return RootResponse::err(format!("Không đọc được public key: {e}")),
            };
            let fingerprint = Command::new("ssh-keygen")
                .args(["-lf"])
                .arg(&pub_path)
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
            RootResponse {
                ok: true,
                message: if generate {
                    "Đã tạo SSH Deploy Key (Ed25519).".into()
                } else {
                    "OK".into()
                },
                logs: vec![],
                data: Some(serde_json::json!({
                    "exists": true,
                    "public_key": public_key,
                    "fingerprint": fingerprint,
                })),
            }
        }
        RootRequest::SiteLogs {
            site,
            log_kind,
            tail,
            owner_id,
        } => {
            if let Err(e) = site.validate() {
                return RootResponse::err(format!("SiteConfig bị từ chối: {e}"));
            }
            if let Some(owner) = owner_id {
                if let Err(e) = crate::local_ownership::check_backup_owner(&site.name, owner) {
                    return RootResponse::err(e);
                }
            }
            match crate::site_logs::read_site_logs(
                &site,
                log_kind,
                tail,
                is_real_system_execution(),
            ) {
                Ok(data) => RootResponse {
                    ok: true,
                    message: "OK".into(),
                    logs: vec![],
                    data: Some(data),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::Database { op } => {
            let mutating = !matches!(op, mpn_protocol::DatabaseOp::Overview);
            if mutating && !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            let _guard = if mutating {
                Some(exec_lock.lock().unwrap_or_else(|p| p.into_inner()))
            } else {
                None
            };
            match crate::databases::execute_database_op(&op, is_real_system_execution()) {
                Ok(data) => RootResponse {
                    ok: true,
                    message: data
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("OK")
                        .to_string(),
                    logs: vec![],
                    data: Some(data),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::Cron { op } => {
            let mutating = !matches!(op, mpn_protocol::CronOp::List);
            if mutating && !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            let _guard = if mutating {
                Some(exec_lock.lock().unwrap_or_else(|p| p.into_inner()))
            } else {
                None
            };
            match crate::cron::execute_cron_op(&op, is_real_system_execution()) {
                Ok(data) => RootResponse {
                    ok: true,
                    message: data
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("OK")
                        .to_string(),
                    logs: vec![],
                    data: Some(data),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::ListRuntimes => {
            let items = crate::runtime_installer::list_host_runtimes();
            RootResponse {
                ok: true,
                message: "runtimes".into(),
                logs: vec![],
                data: serde_json::to_value(items).ok(),
            }
        }
        RootRequest::SecurityTriage => {
            let data = crate::security_triage::collect_security_triage(is_real_system_execution());
            RootResponse {
                ok: true,
                message: "triage".into(),
                logs: vec![],
                data: Some(data),
            }
        }
        RootRequest::Security { op } => {
            let mutating = !matches!(op, mpn_protocol::SecurityOp::Overview);
            if mutating && !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            let _guard = if mutating {
                Some(exec_lock.lock().unwrap_or_else(|p| p.into_inner()))
            } else {
                None
            };
            match security::execute_security_op(&op) {
                Ok(data) => RootResponse {
                    ok: true,
                    message: data
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("OK")
                        .to_string(),
                    logs: vec![],
                    data: Some(data),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::InstallRuntime { runtime_label } => {
            if !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            let (kind, ver) = match crate::runtime_installer::validate_runtime_label(&runtime_label)
            {
                Ok(v) => v,
                Err(e) => return RootResponse::err(e),
            };
            let _guard = exec_lock.lock().unwrap_or_else(|p| p.into_inner());
            match crate::runtime_installer::install_host_runtime(
                kind,
                &ver,
                is_real_system_execution(),
            ) {
                Ok(msg) => RootResponse::ok(msg),
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::ControlHostService { unit, action } => {
            let mutating = !matches!(action, mpn_protocol::HostServiceAction::Logs { .. });
            if mutating && !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            let _guard = if mutating {
                Some(exec_lock.lock().unwrap_or_else(|p| p.into_inner()))
            } else {
                None
            };
            match crate::runtime_installer::control_host_service(
                &unit,
                action,
                is_real_system_execution(),
            ) {
                Ok(data) => RootResponse {
                    ok: true,
                    message: data
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("OK")
                        .to_string(),
                    logs: vec![],
                    data: Some(data),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::CloudflareTunnel { op } => {
            let _guard = exec_lock.lock().unwrap_or_else(|p| p.into_inner());
            crate::cloudflare_tunnel::handle_op(op, is_real_system_execution())
        }
        RootRequest::System { op } => {
            let mutating = !matches!(
                op,
                mpn_protocol::SystemOp::Overview | mpn_protocol::SystemOp::ListProcesses
            );
            if mutating && !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            let _guard = if mutating {
                Some(exec_lock.lock().unwrap_or_else(|p| p.into_inner()))
            } else {
                None
            };
            match crate::system_tools::execute_system_op(&op, is_real_system_execution()) {
                Ok(data) => RootResponse {
                    ok: true,
                    message: data
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("OK")
                        .to_string(),
                    logs: vec![],
                    data: Some(data),
                },
                Err(e) => RootResponse::err(e),
            }
        }
        RootRequest::UpdateAgent {
            download_url,
            expected_sha256,
            target_version,
        } => {
            if !is_real_system_execution() {
                return RootResponse::err("Live root helper required");
            }
            let _guard = exec_lock.lock().unwrap_or_else(|p| p.into_inner());
            match crate::runtime_installer::execute_self_update(
                &download_url,
                &expected_sha256,
                &target_version,
                is_real_system_execution(),
            ) {
                Ok(msg) => RootResponse::ok(msg),
                Err(e) => RootResponse::err(e),
            }
        }
    }
}

fn apply_site_command(cmd: &RootRequest) -> RootResponse {
    let result = (|| -> Result<RootResponse, String> {
        let (cmd, local) = match cmd {
            RootRequest::LocalSiteCommand { owner_id, create, command } => {
                if !matches!(
                    command.as_ref(),
                    RootRequest::DeploySite {
                        dotenv_content: None,
                        dotenv_expected_sha256: None,
                        ..
                    } | RootRequest::ControlSiteService { .. }
                        | RootRequest::RecoverLocalSite { .. }
                        | RootRequest::ImportLocalSite { .. }
                        | RootRequest::RemoveSite { .. }
                        | RootRequest::WriteSiteFile { .. }
                        | RootRequest::DeleteSiteFile { .. }
                ) {
                    return Err("Unsupported local site command".into());
                }
                (command.as_ref(), Some((*owner_id, *create)))
            }
            _ => (cmd, None),
        };
        let site = match cmd {
            RootRequest::DeploySite { site, .. }
            | RootRequest::RecoverLocalSite { site, .. }
            | RootRequest::ImportLocalSite { site, .. }
            | RootRequest::RemoveSite { site, .. }
            | RootRequest::ControlSiteService { site, .. }
            | RootRequest::WriteSiteFile { site, .. }
            | RootRequest::DeleteSiteFile { site, .. } => site,
            _ => return Err("Unsupported site operation".into()),
        };
        site.validate()
            .map_err(|e| format!("SiteConfig bị từ chối: {e}"))?;
        if !is_real_system_execution() {
            return Err(
                "Live root helper required; dry-run cannot acknowledge a site mutation".into(),
            );
        }
        let deploy = matches!(cmd, RootRequest::DeploySite { .. } | RootRequest::RecoverLocalSite { .. } | RootRequest::ImportLocalSite { .. });
        if let RootRequest::RecoverLocalSite { source, .. } = cmd {
            if !source.valid() || !matches!(local, Some((_, true))) {
                return Err("Recovery requires a new local site and an identified snapshot".into());
            }
        }
        let import = if let RootRequest::ImportLocalSite { job_id, .. } = cmd {
            let (owner, true) = local.ok_or("A local site registration is required for import")? else {
                return Err("Import requires the initial local site registration".into());
            };
            mpn_protocol::local_site::validate(site)?;
            crate::imported_site::check_registration(site, *job_id, owner)?;
            Some((*job_id,owner))
        } else { None };
        crate::local_ownership::authorize(site, local, deploy)?;
        if let Some((job,owner)) = import {
            crate::imported_site::prepare(site,job,owner)?;
        }
        crate::site_binding::authorize(site, deploy)?;
        crate::executor::staged_journal::recover(site)?;
        crate::web_rollout::recover(site)?;
        let (msg, data) = match cmd {
            RootRequest::DeploySite {
                dotenv_content,
                dotenv_expected_sha256,
                ..
            } => {
                if local.is_some() {
                    crate::imported_site::control(site, &mpn_protocol::ServiceAction::Start)?;
                }
                let wordpress = local.is_some() && crate::imported_site::is_wordpress(site)?;
                let plan = crate::executor::build_site_plan_with_import(site, wordpress).map_err(|e| e.to_string())?;
                crate::executor::execute_managed_site(
                    site, &plan, wordpress,
                    dotenv_content
                        .as_deref()
                        .map(|c| (site, c, dotenv_expected_sha256.as_deref())),
                )?;
                (
                    "Site deployed and verified".into(),
                    Some(
                        serde_json::json!({"site_health":"running","current_commit":crate::site_lifecycle::revision(site)}),
                    ),
                )
            }
            RootRequest::RecoverLocalSite { source, .. } => {
                let owner = local.ok_or("Missing local recovery owner")?.0;
                crate::imported_site::recovery::prepare(site, owner, source)?;
                let wordpress = crate::imported_site::is_wordpress(site)?;
                let plan = crate::executor::build_site_plan_with_import(site, wordpress).map_err(|e| e.to_string())?;
                crate::executor::execute_site_plan(&plan, None, true)?;
                ("Recovered site and route verified".into(), Some(serde_json::json!({"site_health":"running","snapshot":source.snapshot})))
            }
            RootRequest::ImportLocalSite { .. } => {
                let wordpress = local.is_some() && crate::imported_site::is_wordpress(site)?;
                let plan = crate::executor::build_site_plan_with_import(site, wordpress).map_err(|e| e.to_string())?;
                crate::executor::execute_site_plan(&plan, None, true)?;
                ("Imported files, database and web route verified".into(),
                 Some(serde_json::json!({"site_health":"running"})))
            }
            RootRequest::RemoveSite { purge_files, .. } => {
                remove_site_transactional(site, *purge_files, true)?;
                if *purge_files {
                    crate::site_binding::remove_binding(site)?;
                }
                if let Some((owner, _)) = local {
                    crate::local_ownership::release_claim(&site.name, owner)?;
                }
                (
                    "Site removed".into(),
                    Some(serde_json::json!({"site_health":"removed"})),
                )
            }
            RootRequest::ControlSiteService { action, .. } => {
                if local.is_some() && !matches!(action,mpn_protocol::ServiceAction::Stop) {
                    crate::imported_site::control(site,action)?;
                }
                let msg = control_site_service_exec(site, action.clone(), true)?;
                if local.is_some() && matches!(action,mpn_protocol::ServiceAction::Stop) {
                    crate::imported_site::control(site,action)?;
                }
                let health = if matches!(action, mpn_protocol::ServiceAction::Stop) {
                    "stopped"
                } else {
                    crate::site_lifecycle::probe(
                        &site.hostnames,
                        !matches!(site.ssl_mode, mpn_protocol::SslMode::None),
                        site.custom_vhost
                            .as_deref()
                            .filter(|v| !v.trim().is_empty())
                            .is_none()
                            .then_some(site.name.as_str()),
                    )?;
                    "running"
                };
                (
                    msg,
                    Some(
                        serde_json::json!({"site_health":health,"current_commit":crate::site_lifecycle::revision(site)}),
                    ),
                )
            }
            RootRequest::WriteSiteFile {
                rel_path,
                content,
                permissions,
                restart_service,
                ..
            } => (
                write_site_file_safe(site, rel_path, content, permissions, *restart_service, true)?,
                None,
            ),
            RootRequest::DeleteSiteFile { rel_path, .. } => {
                (delete_site_file_safe(site, rel_path, true)?, None)
            }
            _ => unreachable!(),
        };
        Ok(RootResponse {
            data,
            ..RootResponse::ok(msg)
        })
    })();
    result.unwrap_or_else(RootResponse::err)
}
