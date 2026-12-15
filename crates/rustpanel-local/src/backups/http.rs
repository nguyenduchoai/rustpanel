use super::{
    state::{Job, Schedule},
    Manager, Result,
};
use crate::{http_error::ApiError, server::idempotency_key};
use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use mpn_protocol::{
    backup::{valid_profile, valid_snapshot, BackupProfileOp, BackupStorageConfig},
    BackupAction, BackupSnapshot, RootRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

pub(super) fn routes(manager: Arc<Manager>) -> Router {
    Router::new()
        .route("/panel/api/backups", get(overview))
        .route("/panel/api/backups/storage", get(storage_status))
        .route(
            "/panel/api/backups/storage/install-rustic",
            post(storage_install_rustic),
        )
        .route(
            "/panel/api/backups/storage/install-rclone",
            post(storage_install_rclone),
        )
        .route(
            "/panel/api/backups/storage/profiles",
            post(storage_upsert_profile),
        )
        .route(
            "/panel/api/backups/storage/profiles/{name}/test",
            post(storage_test_profile),
        )
        .route(
            "/panel/api/backups/storage/profiles/{name}/delete",
            post(storage_delete_profile),
        )
        .route(
            "/panel/api/backups/storage/oauth/start",
            post(storage_oauth_start),
        )
        .route(
            "/panel/api/backups/storage/oauth/exchange",
            post(storage_oauth_exchange),
        )
        .route("/panel/api/backups/recovery/{profile}", get(super::recovery::catalog))
        .route("/panel/api/backups/recover", post(super::recovery::recover))
        .route(
            "/panel/api/backups/snapshots/{site}/{profile}",
            get(snapshots),
        )
        .route("/panel/api/backups/jobs", post(start))
        .route("/panel/api/backups/schedules", post(schedule))
        .with_state(manager)
}

async fn storage_status(State(m): State<Arc<Manager>>) -> Result<Json<Value>> {
    Ok(Json(m.profile_op(BackupProfileOp::Status, 10).await?))
}

async fn storage_install_rustic(State(m): State<Arc<Manager>>) -> Result<Json<Value>> {
    Ok(Json(m.profile_op(BackupProfileOp::InstallRustic, 320).await?))
}

async fn storage_install_rclone(State(m): State<Arc<Manager>>) -> Result<Json<Value>> {
    Ok(Json(m.profile_op(BackupProfileOp::InstallRclone, 320).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpsertProfileReq {
    name: String,
    config: BackupStorageConfig,
    #[serde(default)]
    encryption_password: Option<String>,
    #[serde(default = "default_true")]
    init_repository: bool,
}

fn default_true() -> bool {
    true
}

async fn storage_upsert_profile(
    State(m): State<Arc<Manager>>,
    body: std::result::Result<Json<UpsertProfileReq>, JsonRejection>,
) -> Result<Json<Value>> {
    let Json(req) = body?;
    if !valid_profile(&req.name) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Tên kho chỉ gồm 1–32 chữ thường, số và dấu gạch ngang (bắt đầu bằng chữ thường).",
        ));
    }
    let data = m
        .profile_op(
            BackupProfileOp::UpsertProfile {
                name: req.name,
                config: req.config,
                encryption_password: req.encryption_password,
                init_repository: req.init_repository,
            },
            120,
        )
        .await?;
    Ok(Json(data))
}

async fn storage_test_profile(
    State(m): State<Arc<Manager>>,
    Path(name): Path<String>,
) -> Result<Json<Value>> {
    if !valid_profile(&name) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Tên kho sao lưu không hợp lệ.",
        ));
    }
    Ok(Json(
        m.profile_op(BackupProfileOp::TestProfile { name }, 70).await?,
    ))
}

async fn storage_delete_profile(
    State(m): State<Arc<Manager>>,
    Path(name): Path<String>,
) -> Result<Json<Value>> {
    if !valid_profile(&name) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Tên kho sao lưu không hợp lệ.",
        ));
    }
    Ok(Json(
        m.profile_op(BackupProfileOp::DeleteProfile { name }, 15)
            .await?,
    ))
}

async fn storage_oauth_start(
    State(m): State<Arc<Manager>>,
    body: std::result::Result<Json<super::oauth::StartOAuthRequest>, JsonRejection>,
) -> Result<Json<Value>> {
    let Json(req) = body?;
    Ok(Json(m.oauth.start(req)?))
}

async fn storage_oauth_exchange(
    State(m): State<Arc<Manager>>,
    body: std::result::Result<Json<super::oauth::ExchangeOAuthRequest>, JsonRejection>,
) -> Result<Json<Value>> {
    let Json(req) = body?;
    Ok(Json(m.oauth.exchange(req).await?))
}

#[derive(Serialize)]
struct Overview {
    sites: Vec<String>,
    profiles: Vec<String>,
    profiles_error: Option<String>,
    jobs: Vec<Job>,
    schedules: Vec<Schedule>,
}
async fn overview(State(m): State<Arc<Manager>>) -> Result<Json<Overview>> {
    let (jobs, schedules) = m.store.read(|s| {
        Ok((
            s.tasks
                .iter()
                .rev()
                .take(100)
                .map(|t| t.job.clone())
                .collect(),
            s.schedules(),
        ))
    })?;
    let sites = m.sites.backup_sources()?;
    let (profiles, profiles_error) = match m.profiles().await {
        Ok(p) => (p, None),
        Err(error) => (vec![], Some(error.message().to_owned())),
    };
    Ok(Json(Overview {
        sites,
        profiles,
        profiles_error,
        jobs,
        schedules,
    }))
}

fn check_target(site: &str, profile: &str) -> Result<()> {
    if !mpn_protocol::site::is_valid_site_name(site) || site.len() > 27 || !valid_profile(profile) {
        Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Tên website hoặc kho sao lưu không hợp lệ.",
        ))
    } else {
        Ok(())
    }
}
async fn snapshots(
    State(m): State<Arc<Manager>>,
    Path((site, profile)): Path<(String, String)>,
) -> Result<Json<Vec<BackupSnapshot>>> {
    check_target(&site, &profile)?;
    let source = m.source(&site)?;
    // Keep the permit until the actual remote read finishes, even if the browser disconnects.
    let list: Vec<BackupSnapshot> = tokio::spawn(async move {
        let _permit = m.remote_reads.try_acquire().map_err(|_| {
            ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "VPS đang đọc các kho khác. Vui lòng thử lại.",
            )
        })?;
        m.root_data(
            RootRequest::BackupSnapshots {
                site,
                profile,
                owner_id: source.owner,
            },
            130,
        )
        .await
    })
    .await
    .map_err(|_| ApiError::internal())??;
    if !list
        .iter()
        .all(|s| valid_snapshot(&s.id) && chrono::DateTime::parse_from_rfc3339(&s.time).is_ok())
    {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "Danh sách snapshot do dịch vụ trả về chưa hợp lệ.",
        ));
    }
    Ok(Json(list))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    site: String,
    profile: String,
    action: BackupAction,
}
async fn start(
    State(m): State<Arc<Manager>>,
    headers: HeaderMap,
    body: std::result::Result<Json<Start>, JsonRejection>,
) -> Result<(StatusCode, Json<Job>)> {
    let Json(new) = body?;
    let key = idempotency_key(&headers)?
        .filter(|k| !k.is_nil())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "Cần Idempotency-Key dạng UUID cho lượt sao lưu hoặc khôi phục.",
            )
        })?;
    check_target(&new.site, &new.profile)?;
    if matches!(&new.action, BackupAction::Restore {snapshot} if !valid_snapshot(snapshot)) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Chọn mã snapshot đầy đủ của website.",
        ));
    }
    if let Some(j) = m
        .store
        .read(|s| s.existing(key, &new.site, &new.profile, &new.action))?
    {
        return Ok((StatusCode::ACCEPTED, Json(j)));
    }
    let source = m.source(&new.site)?;
    m.check_profile(&new.profile).await?;
    let job = m.store.change(|s| {
        if let Some(j) = s.existing(key, &new.site, &new.profile, &new.action)? {
            return Ok((j, false));
        }
        let j = s.enqueue(source, new.profile, new.action, Some(key), None, Utc::now())?;
        Ok((j, true))
    })?;
    m.wake.notify_one();
    Ok((StatusCode::ACCEPTED, Json(job)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetSchedule {
    site: String,
    profile: String,
    #[serde(deserialize_with = "required_hour")]
    hour_utc: Option<u8>,
}
fn required_hour<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<u8>, D::Error> {
    Option::deserialize(d)
}
async fn schedule(
    State(m): State<Arc<Manager>>,
    body: std::result::Result<Json<SetSchedule>, JsonRejection>,
) -> Result<StatusCode> {
    let Json(new) = body?;
    check_target(&new.site, &new.profile)?;
    if let Some(hour) = new.hour_utc {
        if hour > 23 {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "Giờ UTC phải từ 0 đến 23.",
            ));
        }
        let source = m.source(&new.site)?;
        m.check_profile(&new.profile).await?;
        m.store
            .change(|s| Ok(((), s.schedule(source, new.profile, hour, Utc::now())?)))?;
    } else {
        m.store
            .change(|s| Ok(((), s.remove_schedule(&new.site, &new.profile))))?;
    }
    Ok(StatusCode::NO_CONTENT)
}
