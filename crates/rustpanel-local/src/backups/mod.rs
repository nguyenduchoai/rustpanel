//! Backup browser API. Only the root helper opens repositories or touches site files.
mod http;
mod oauth;
mod recovery;
mod state;
mod store;
mod worker;

use crate::{http_error::ApiError, sites::SiteManager};
use axum::{http::StatusCode, Router};
use mpn_agent::root_client::call_root;
use mpn_protocol::{backup::valid_profile, BackupAction, RootRequest};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use state::Source;
use std::{sync::Arc, time::Duration};
use store::Store;
use tokio::sync::{Notify, Semaphore};
use uuid::Uuid;

type Result<T> = std::result::Result<T, ApiError>;
fn invalid() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Không đọc/ghi được lịch sử sao lưu an toàn trên VPS.",
    )
}
const HELPER_ERROR: &str =
    "Không đọc được kho sao lưu. Kiểm tra dịch vụ mpn-root, phiên bản và cấu hình kho trên VPS.";
struct Manager {
    sites: Arc<SiteManager>,
    socket: String,
    store: Store,
    oauth: oauth::OAuthSessions,
    remote_reads: Semaphore,
    wake: Arc<Notify>,
}

#[derive(Clone)]
pub(crate) struct BackupHandle {
    manager: Arc<Manager>,
}

impl BackupHandle {
    pub(crate) async fn overview_json(&self) -> std::result::Result<Value, String> {
        let (jobs, schedules) = self
            .manager
            .store
            .read(|s| {
                Ok((
                    s.tasks
                        .iter()
                        .rev()
                        .take(20)
                        .map(|t| t.job.clone())
                        .collect::<Vec<_>>(),
                    s.schedules(),
                ))
            })
            .map_err(|e| e.message().to_string())?;
        let sites = self
            .manager
            .sites
            .backup_sources()
            .map_err(|e| e.message)?;
        let (profiles, profiles_error) = match self.manager.profiles().await {
            Ok(p) => (p, None),
            Err(error) => (vec![], Some(error.message().to_owned())),
        };
        Ok(json!({
            "sites": sites,
            "profiles": profiles,
            "profiles_error": profiles_error,
            "schedules": schedules,
            "recent_jobs": jobs,
        }))
    }

    pub(crate) async fn enqueue_backup(
        &self,
        site: &str,
        profile: &str,
    ) -> std::result::Result<Value, String> {
        if !mpn_protocol::site::is_valid_site_name(site)
            || site.len() > 27
            || !valid_profile(profile)
        {
            return Err("Tên website hoặc kho sao lưu không hợp lệ.".into());
        }
        let source = self.manager.source(site).map_err(|e| e.message().to_string())?;
        self.manager
            .check_profile(profile)
            .await
            .map_err(|e| e.message().to_string())?;
        let key = Uuid::new_v4();
        let job = self
            .manager
            .store
            .change(|s| {
                let j = s.enqueue(
                    source,
                    profile.to_string(),
                    BackupAction::Backup,
                    Some(key),
                    None,
                    chrono::Utc::now(),
                )?;
                Ok((j, true))
            })
            .map_err(|e| e.message().to_string())?;
        self.manager.wake.notify_one();
        Ok(json!({
            "message": format!("Đã xếp hàng sao lưu cho site '{site}' tới kho '{profile}'."),
            "job": job,
        }))
    }

    pub(crate) async fn set_schedule(
        &self,
        site: &str,
        profile: &str,
        hour_utc: Option<u8>,
    ) -> std::result::Result<Value, String> {
        if !mpn_protocol::site::is_valid_site_name(site)
            || site.len() > 27
            || !valid_profile(profile)
        {
            return Err("Tên website hoặc kho sao lưu không hợp lệ.".into());
        }
        if let Some(hour) = hour_utc {
            if hour > 23 {
                return Err("Giờ UTC phải từ 0 đến 23.".into());
            }
            let source = self.manager.source(site).map_err(|e| e.message().to_string())?;
            self.manager
                .check_profile(profile)
                .await
                .map_err(|e| e.message().to_string())?;
            self.manager
                .store
                .change(|s| {
                    Ok((
                        (),
                        s.schedule(source, profile.to_string(), hour, chrono::Utc::now())?,
                    ))
                })
                .map_err(|e| e.message().to_string())?;
            Ok(json!({
                "message": format!("Đã đặt lịch sao lưu hằng ngày cho '{site}' lúc {hour:02}:00 UTC ({profile}).")
            }))
        } else {
            self.manager
                .store
                .change(|s| Ok(((), s.remove_schedule(site, profile))))
                .map_err(|e| e.message().to_string())?;
            Ok(json!({
                "message": format!("Đã tắt lịch sao lưu cho '{site}' ({profile}).")
            }))
        }
    }
}

pub(crate) fn routes_with_handle(
    sites: Arc<SiteManager>,
    socket: String,
) -> (Router, BackupHandle) {
    let manager = Arc::new(Manager {
        socket,
        store: Store::new(sites.state_dir()),
        oauth: oauth::OAuthSessions::default(),
        sites,
        remote_reads: Semaphore::new(2),
        wake: Default::default(),
    });
    let weak = Arc::downgrade(&manager);
    let wake = manager.wake.clone();
    tokio::spawn(async move {
        loop {
            let Some(m) = weak.upgrade() else { break };
            if m.tick().await.is_err() {
                eprintln!("RustPanel: không đối chiếu được lịch sao lưu.");
            }
            drop(m);
            tokio::select! { _=tokio::time::sleep(Duration::from_secs(5)) => (), _=wake.notified() => () }
        }
    });
    let handle = BackupHandle {
        manager: manager.clone(),
    };
    (http::routes(manager), handle)
}

#[allow(dead_code)]
pub fn routes(sites: Arc<SiteManager>, socket: String) -> Router {
    routes_with_handle(sites, socket).0
}

impl Manager {
    async fn root_data<T: DeserializeOwned>(
        &self,
        req: RootRequest,
        timeout_secs: u64,
    ) -> Result<T> {
        let failed = || ApiError::new(StatusCode::SERVICE_UNAVAILABLE, HELPER_ERROR);
        let result = call_root(&self.socket, &req, Duration::from_secs(timeout_secs))
            .await
            .map_err(|_| failed())?;
        if !result.ok {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                worker::failure_hint(&result.message, HELPER_ERROR),
            ));
        }
        serde_json::from_value(result.data.ok_or_else(failed)?).map_err(|_| failed())
    }
    async fn profile_op(
        &self,
        op: mpn_protocol::backup::BackupProfileOp,
        timeout_secs: u64,
    ) -> Result<Value> {
        let failed = || ApiError::new(StatusCode::SERVICE_UNAVAILABLE, HELPER_ERROR);
        let result = call_root(
            &self.socket,
            &RootRequest::BackupProfile { op },
            Duration::from_secs(timeout_secs),
        )
        .await
        .map_err(|_| failed())?;
        if !result.ok {
            let safe_msg = mpn_agent::security_triage::redact_sensitive(&result.message);
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                if safe_msg.trim().is_empty() {
                    HELPER_ERROR.to_string()
                } else {
                    safe_msg
                },
            ));
        }
        Ok(result.data.unwrap_or_else(|| json!({ "ok": true })))
    }
    async fn profiles(&self) -> Result<Vec<String>> {
        let mut list: Vec<String> = self.root_data(RootRequest::BackupTargets, 4).await?;
        if list.len() > 128 || !list.iter().all(|p| valid_profile(p)) {
            return Err(ApiError::new(StatusCode::BAD_GATEWAY, HELPER_ERROR));
        }
        list.sort();
        list.dedup();
        Ok(list)
    }
    fn source(&self, site: &str) -> Result<Source> {
        let (owner, config) = self.sites.backup_source(site)?;
        Ok(Source { owner, config })
    }
    async fn check_profile(&self, profile: &str) -> Result<()> {
        if self.profiles().await?.iter().any(|p| p == profile) {
            Ok(())
        } else {
            Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "Kho sao lưu này chưa được cấu hình trên VPS.",
            ))
        }
    }
}

#[cfg(test)]
mod tests;
