mod integrity;
mod jobs;
mod repository;

use mpn_protocol::{backup, BackupAction, RootRequest, RootResponse, SiteConfig};
use serde::Serialize;
use serde_json::json;
use std::{
    fs::{self, File},
    io::ErrorKind,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::Mutex,
};
use uuid::Uuid;

const BASE: &str = "/var/lib/mpn/backups";
const RECEIPTS: &str = "/var/lib/mpn/backups/receipts";

fn response<T: Serialize>(result: Result<T, String>) -> RootResponse {
    match result.and_then(|value| {
        serde_json::to_value(value).map_err(|_| "Kết quả sao lưu không hợp lệ.".into())
    }) {
        Ok(data) => RootResponse {
            data: Some(data),
            ..RootResponse::ok("OK")
        },
        Err(error) => RootResponse::err(error),
    }
}

pub(super) fn dispatch(req: &RootRequest, exec_lock: &Mutex<()>) -> RootResponse {
    if !crate::is_real_system_execution() {
        return RootResponse::err("Sao lưu cần dịch vụ mpn-root đang chạy trên VPS.");
    }
    match req {
        RootRequest::BackupTargets => response(repository::profiles()),
        RootRequest::BackupProfile { op } => response(repository::dispatch_profile_op(op)),
        RootRequest::RecoveryCatalog { profile } => response(repository::catalog(profile)),
        RootRequest::ValidateRecoverySource { source,target } => response(repository::verify_source(source).and_then(|full_site|{
            let target_available=crate::imported_site::recovery::target_available(target,source)?;
            Ok(mpn_protocol::backup::RecoveryCheck{full_site,target_available})
        })),
        RootRequest::QueryBackupJob { operation_id } => {
            jobs::query(Path::new(RECEIPTS), *operation_id)
        }
        RootRequest::BackupSnapshots {
            profile,
            site,
            owner_id,
        } => response(
            check_scope(profile, site, *owner_id)
                .and_then(|()| repository::snapshots(profile, site, *owner_id)),
        ),
        RootRequest::BackupJob {
            operation_id,
            profile,
            site,
            owner_id,
            action,
        } => {
            if operation_id.is_nil() {
                return RootResponse::err("Thiếu mã tác vụ sao lưu.");
            }
            let Some(_slot) = jobs::Slot::acquire(*operation_id) else {
                return jobs::query(Path::new(RECEIPTS), *operation_id);
            };
            if let Err(e) =
                private_dir(Path::new(BASE)).and_then(|()| private_dir(Path::new(RECEIPTS)))
            {
                return RootResponse::err(e);
            }
            crate::operation_journal::apply(Path::new(RECEIPTS), *operation_id, req, || {
                response(run(
                    *operation_id,
                    profile,
                    site,
                    *owner_id,
                    action,
                    exec_lock,
                ))
            })
        }
        _ => RootResponse::err("Tác vụ sao lưu không hợp lệ."),
    }
}

fn check_scope(profile: &str, site: &str, owner: Uuid) -> Result<(), String> {
    if !backup::valid_profile(profile) {
        return Err("Tên kho sao lưu không hợp lệ.".into());
    }
    crate::local_ownership::check_backup_owner(site, owner)
}

fn private_dir(dir: &Path) -> Result<(), String> {
    let err = || "Thư mục sao lưu cần do root sở hữu với quyền 0700.".to_string();
    let parent = dir.parent().ok_or_else(err)?;
    crate::site_binding::secure_parent(parent)?;
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(err()),
        _ => (),
    }
    let m = fs::symlink_metadata(dir).map_err(|_| err())?;
    if m.is_dir() && m.uid() == 0 && m.mode() & 0o7777 == 0o700 {
        Ok(())
    } else {
        Err(err())
    }
}

fn staging_area(base: &Path) -> Result<std::path::PathBuf, String> {
    private_dir(base)?;
    let staging = base.join("staging");
    private_dir(&staging)?;
    // Only this helper writes under staging, with the same execution lock. Discard private,
    // incomplete source exports or restores left by a power loss before starting new work.
    for entry in fs::read_dir(&staging).map_err(|_| "Không đọc được vùng tạm của bản sao.")?
    {
        let entry = entry.map_err(|_| "Không đọc được vùng tạm của bản sao.")?;
        if entry.file_name().to_string_lossy().starts_with(".work-")
            && entry.file_type().is_ok_and(|t| t.is_dir())
        {
            fs::remove_dir_all(entry.path()).map_err(|_| "Không dọn được bản tạm bị gián đoạn.")?;
        }
    }
    Ok(staging)
}

fn run(
    id: Uuid,
    profile: &str,
    site: &SiteConfig,
    owner: Uuid,
    action: &BackupAction,
    exec_lock: &Mutex<()>,
) -> Result<serde_json::Value, String> {
    check_scope(profile, &site.name, owner)?;
    mpn_protocol::local_site::validate(site)?;
    let authorize = || crate::local_ownership::authorize(site, Some((owner, false)), false);
    if !repository::profiles()?.iter().any(|p| p == profile) {
        return Err("Kho sao lưu chưa được cấu hình trên VPS.".into());
    }
    let base = Path::new(BASE);
    let staging = staging_area(base)?;
    let work = tempfile::Builder::new()
        .prefix(".work-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(staging)
        .map_err(|_| "Không tạo được vùng tạm riêng của tác vụ.")?;
    match action {
        BackupAction::Backup => {
            {
                // The live source must be stable during the export. The private copy can
                // upload while the administrator redeploys or restarts a site.
                let _site = exec_lock.lock().unwrap_or_else(|p| p.into_inner());
                authorize()?;
                let bound = crate::site_binding::registered_root(&site.name)?;
                if !bound
                    .is_some_and(|(root, user)| root == site.root_dir && user == site.system_user)
                {
                    return Err("Website chưa có định danh lưu trữ đã xác minh.".into());
                }
                crate::imported_site::stage_backup(site, owner, work.path())?;
            }
            integrity::seal(work.path(), &site.name, owner)?;
            let snapshot = repository::save(profile, &site.name, owner, work.path())?;
            if !backup::valid_snapshot(&snapshot) {
                return Err("Kho sao lưu chưa xác nhận mã snapshot hoàn chỉnh.".into());
            }
            Ok(json!({ "snapshot": snapshot }))
        }
        BackupAction::Restore { snapshot } => {
            if !backup::valid_snapshot(snapshot) {
                return Err("Mã snapshot cần đủ 64 ký tự hệ thập lục phân.".into());
            }
            let restored = base.join("restored");
            private_dir(&restored)?;
            let destination = restored.join(id.to_string());
            match fs::symlink_metadata(&destination) {
                Err(e) if e.kind() == ErrorKind::NotFound => (),
                _ => {
                    return Err(
                        "Thư mục khôi phục của tác vụ này đã tồn tại hoặc không truy cập được."
                            .into(),
                    )
                }
            }
            repository::restore(profile, &site.name, owner, snapshot, work.path())?;
            integrity::verify(work.path(), &site.name, owner)?;
            let _site = exec_lock.lock().unwrap_or_else(|p| p.into_inner());
            authorize()?;
            fs::rename(work.path(), &destination)
                .map_err(|_| "Không công bố được bản khôi phục.")?;
            File::open(&restored)
                .and_then(|dir| dir.sync_all())
                .map_err(|_| "Không đồng bộ được bản khôi phục.")?;
            Ok(json!({ "snapshot": snapshot, "restore_path": destination }))
        }
    }
}

/// A replacement host has no registration for the source. The caller must hold the new
/// destination claim; exact snapshot identity and the encrypted inventory bind source data.
pub(crate) fn restore_recovery(source: &mpn_protocol::backup::RecoverySnapshot, dir: &Path) -> Result<(), String> {
    if !source.valid() { return Err("Định danh bản sao khôi phục không hợp lệ.".into()); }
    repository::restore(&source.profile, &source.site, source.owner, &source.snapshot, dir)?;
    integrity::verify(dir, &source.site, source.owner)
}
