use super::{Manager, Result};
use crate::{http_error::ApiError, server::idempotency_key, sites::SiteSummary};
use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use mpn_protocol::{
    backup::{CatalogEntry, RecoverySnapshot},
    local_site, CodebaseConfig, IsolationEngine, RootRequest, RuntimeConfig, SiteConfig, SslMode,
};
use serde::Deserialize;
use std::sync::Arc;
use uuid::Uuid;

pub(super) async fn catalog(
    State(m): State<Arc<Manager>>,
    Path(profile): Path<String>,
) -> Result<Json<Vec<CatalogEntry>>> {
    m.check_profile(&profile).await?;
    let entries: Vec<CatalogEntry> = tokio::spawn(async move {
        let _slot = m.remote_reads.try_acquire().map_err(|_| {
            ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "Kho đang được đọc. Vui lòng thử lại.",
            )
        })?;
        m.root_data(RootRequest::RecoveryCatalog { profile }, 130)
            .await
    })
    .await
    .map_err(|_| ApiError::internal())??;
    Ok(Json(entries))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    profile: String,
    snapshot: String,
    owner: Uuid,
    site: String,
    target: String,
    hostname: String,
    port: u16,
    https: bool,
}

pub(super) async fn recover(
    State(m): State<Arc<Manager>>,
    headers: HeaderMap,
    body: std::result::Result<Json<Start>, JsonRejection>,
) -> Result<Json<SiteSummary>> {
    let Json(input) = body?;
    let key = idempotency_key(&headers)?
        .filter(|id| !id.is_nil())
        .ok_or_else(|| {
            ApiError::new(StatusCode::BAD_REQUEST, "Cần Idempotency-Key là một UUID.")
        })?;
    let source = RecoverySnapshot {
        profile: input.profile,
        site: input.site,
        owner: input.owner,
        snapshot: input.snapshot,
    };
    if !source.valid() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Định danh snapshot không hợp lệ.",
        ));
    }
    let user = local_site::canonical_user(&input.target);
    let site = SiteConfig {
        name: input.target,
        root_dir: format!("/home/{user}/www"),
        system_user: user,
        hostnames: vec![input.hostname],
        isolation: IsolationEngine::NativeSystemd,
        runtime: RuntimeConfig::Proxy {
            upstream_url: format!("http://127.0.0.1:{}", input.port),
            pass_websocket: true,
        },
        codebase: CodebaseConfig::default(),
        ssl_mode: if input.https {
            SslMode::LetsEncrypt
        } else {
            SslMode::None
        },
        speed_boost: false,
        custom_vhost: None,
        waf_mode: Default::default(),
        nginx_options: Default::default(),
    };
    local_site::validate(&site)
        .map_err(|message| ApiError::new(StatusCode::BAD_REQUEST, message))?;
    if let Some(previous) = m.sites.recovery_retry(&site, &source, key).await? {
        return Ok(Json(previous));
    }
    let back = m.clone();
    let checked = source.clone();
    let target = site.name.clone();
    let exists = tokio::spawn(async move {
        let _slot = back.remote_reads.try_acquire().map_err(|_| {
            ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "Kho đang được đọc. Vui lòng thử lại.",
            )
        })?;
        back.root_data::<mpn_protocol::backup::RecoveryCheck>(
            RootRequest::ValidateRecoverySource {
                source: checked,
                target,
            },
            130,
        )
        .await
    })
    .await
    .map_err(|_| ApiError::internal())??;
    if !exists.full_site {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY,"Bản sao này chỉ hỗ trợ lấy dữ liệu ra thư mục riêng. Để dựng lại cả site, tạo snapshot mới có cấu hình phục hồi và quyền PostgreSQL ở máy nguồn."));
    }
    if !exists.target_available {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "Đích đã nhận dữ liệu. Tiếp tục với cùng snapshot hoặc chọn site đích mới.",
        ));
    }
    Ok(Json(m.sites.recover(site, source, Some(key)).await?))
}
