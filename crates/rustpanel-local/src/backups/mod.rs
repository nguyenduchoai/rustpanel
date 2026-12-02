//! Backup browser API. Only the root helper opens repositories or touches site files.
mod http;
mod recovery;
mod state;
mod store;
mod worker;

use crate::{http_error::ApiError, sites::SiteManager};
use axum::{http::StatusCode, Router};
use mpn_agent::root_client::call_root;
use mpn_protocol::{backup::valid_profile, RootRequest};
use serde::de::DeserializeOwned;
use state::Source;
use std::{sync::Arc, time::Duration};
use store::Store;
use tokio::sync::{Notify, Semaphore};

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
    remote_reads: Semaphore,
    wake: Arc<Notify>,
}

pub fn routes(sites: Arc<SiteManager>, socket: String) -> Router {
    let manager = Arc::new(Manager {
        socket,
        store: Store::new(sites.state_dir()),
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
    http::routes(manager)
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
