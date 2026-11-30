//! Source credentials live only in a short-lived, session-bound scan and its active transfers.
mod destination;
mod jobs;
mod scan;
mod worker;

use crate::{
    auth::Session,
    http_error::ApiError,
    import_source::{self, SourceConnection, SourcePanel, SourceSite},
    sites::SiteManager,
};
use axum::{
    extract::{rejection::JsonRejection, State},
    http::StatusCode,
    routing::{get, post},
    Extension, Json, Router,
};
use chrono::Utc;
use jobs::{Job, Jobs, Phase};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::Zeroizing;

const SCAN_TTL: Duration = Duration::from_secs(600);
type Result<T> = std::result::Result<T, ApiError>;

struct Survey {
    session: String,
    expires: Instant,
    panel: SourcePanel,
    source: Arc<SourceConnection>,
    sites: Vec<Choice>,
}

#[derive(Clone, Serialize)]
struct Choice {
    job_id: Uuid,
    #[serde(flatten)]
    site: SourceSite,
}

struct Manager {
    sites: Arc<SiteManager>,
    jobs: Jobs,
    scans: Mutex<HashMap<Uuid, Survey>>,
    active: Mutex<HashSet<Uuid>>,
    probing: Semaphore,
    transfers: Semaphore,
}

impl Manager {
    fn new(sites: Arc<SiteManager>) -> Self {
        Self {
            jobs: Jobs::new(sites.state_dir()),
            sites,
            scans: Default::default(),
            active: Default::default(),
            probing: Semaphore::new(2),
            transfers: Semaphore::new(1),
        }
    }
}

pub fn routes(sites: Arc<SiteManager>) -> Router {
    let state = Arc::new(Manager::new(sites));
    let weak = Arc::downgrade(&state);
    tokio::spawn(async move {
        let mut ticks = tokio::time::interval(Duration::from_secs(5));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            let Some(m) = weak.upgrade() else { break };
            if m.maintain().await.is_err() {
                eprintln!("RustPanel: chưa đối chiếu được lịch sử chuyển website.");
            }
        }
    });
    Router::new()
        .route("/panel/api/migrations", get(list))
        .route("/panel/api/migrations/scan", post(scan::scan))
        .route("/panel/api/migrations/start", post(start))
        .route("/panel/api/migrations/forget", post(scan::forget))
        .with_state(state)
}

fn busy() -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "Đang có nhiều tác vụ chuyển dữ liệu trên VPS. Hãy thử lại sau.",
    )
}
fn source_error(message: String) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, message)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    scan_id: Uuid,
    domain: String,
    name: String,
    #[serde(default)]
    https: bool,
}

async fn start(
    State(m): State<Arc<Manager>>,
    Extension(session): Extension<Session>,
    body: std::result::Result<Json<Start>, JsonRejection>,
) -> Result<(StatusCode, Json<Job>)> {
    let Json(input) = body?;
    let (panel, source, choice) = {
        let scans = m.scans.lock().map_err(|_| ApiError::internal())?;
        let scan = scans
            .get(&input.scan_id)
            .filter(|s| s.session == session.handle() && s.expires > Instant::now())
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::GONE,
                    "Phiên đọc máy nguồn đã hết. Hãy kết nối lại.",
                )
            })?;
        let choice = scan
            .sites
            .iter()
            .find(|c| c.site.domain == input.domain)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "Website chưa có trong danh sách vừa đọc.",
                )
            })?;
        (scan.panel, scan.source.clone(), choice.clone())
    };
    if !choice.site.blockers.is_empty() {
        return Err(source_error(
            "Website cần xử lý các mục chưa hỗ trợ trước khi chuyển.".into(),
        ));
    }
    let new_job = {
        let mut active = m.active.lock().map_err(|_| ApiError::internal())?;
        if let Some(old) = m.jobs.load(choice.job_id)? {
            if old.site.name != input.name
                || (old.site.ssl_mode == mpn_protocol::SslMode::LetsEncrypt) != input.https
            {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "Website này đã được gửi với cấu hình khác.",
                ));
            }
            return Ok((StatusCode::ACCEPTED, Json(old)));
        }
        if active.len() >= 16 {
            return Err(busy());
        }
        let site = destination::site(&input.name, &choice.site, input.https)?;
        m.sites.check_available(&site)?;
        // Jobs reserve their destination before downloading potentially large packages.
        if m.jobs.list()?.iter().any(|j| {
            matches!(
                j.phase,
                Phase::Queued | Phase::Copying | Phase::Staged | Phase::Restoring
            ) && (j.site.name == site.name
                || j.site.hostnames.iter().any(|h| site.hostnames.contains(h))
                || mpn_protocol::local_site::service_port(&j.site)
                    == mpn_protocol::local_site::service_port(&site))
        }) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "Tên, tên miền hoặc cổng đích đã dành cho lượt nhập khác.",
            ));
        }
        let job = Job {
            id: choice.job_id,
            panel,
            domain: input.domain,
            site,
            phase: Phase::Queued,
            detail: "Đã nhận yêu cầu chuyển website.".into(),
            updated_at: Utc::now(),
            files: 0,
            bytes: 0,
            tables: 0,
            rows: 0,
        };
        m.jobs.create(&job)?;
        active.insert(job.id);
        job
    };
    let work = new_job.clone();
    tokio::spawn(async move {
        m.transfer(work, panel, source, choice.site).await;
    });
    Ok((StatusCode::ACCEPTED, Json(new_job)))
}

async fn list(State(m): State<Arc<Manager>>) -> Result<Json<Vec<Job>>> {
    Ok(Json(m.jobs.list()?.into_iter().take(100).collect()))
}

#[cfg(test)]
mod tests;
