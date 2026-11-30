mod scheduler;

use super::{invalid, ApiError, Result};
use axum::http::StatusCode;
use chrono::{DateTime, Timelike, Utc};
use mpn_protocol::{BackupAction, SiteConfig};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const MAX_PENDING: usize = 16;
const MAX_SCHEDULES: usize = 128;
const MAX_JOBS: usize = 256;

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    Queued,
    Offline,
    Running,
    Succeeded,
    Failed,
    Interrupted,
}

impl Phase {
    pub(super) fn pending(&self) -> bool {
        matches!(self, Self::Queued | Self::Offline | Self::Running)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Job {
    pub id: Uuid,
    pub site: String,
    pub profile: String,
    pub action: BackupAction,
    pub phase: Phase,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub scheduled_for: Option<DateTime<Utc>>,
    pub detail: String,
    pub snapshot: Option<String>,
    pub restore_path: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Source {
    pub owner: Uuid,
    pub config: SiteConfig,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Task {
    pub job: Job,
    // Store the accepted command unchanged, even if a site is edited between reconciliations.
    pub source: Source,
    pub request_key: Option<Uuid>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Schedule {
    pub site: String,
    pub profile: String,
    pub hour_utc: u8,
    pub next_run: DateTime<Utc>,
}

#[derive(Serialize, Deserialize)]
struct Plan {
    schedule: Schedule,
    source: Source,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct History {
    pub tasks: Vec<Task>,
    plans: Vec<Plan>,
}

impl History {
    pub fn existing(
        &self,
        key: Uuid,
        site: &str,
        profile: &str,
        action: &BackupAction,
    ) -> Result<Option<Job>> {
        let Some(task) = self.tasks.iter().find(|t| t.request_key == Some(key)) else {
            return Ok(None);
        };
        if task.job.site != site || task.job.profile != profile || &task.job.action != action {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "Mã yêu cầu đã dùng cho thao tác khác.",
            ));
        }
        Ok(Some(task.job.clone()))
    }

    fn room(&self, site: &str, profile: &str) -> bool {
        let mut pending = self.tasks.iter().filter(|t| t.job.phase.pending());
        pending.clone().count() < MAX_PENDING
            && !pending.any(|t| t.job.site == site && t.job.profile == profile)
    }

    pub fn enqueue(
        &mut self,
        source: Source,
        profile: String,
        action: BackupAction,
        key: Option<Uuid>,
        scheduled_for: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<Job> {
        if !self.room(&source.config.name, &profile) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "Đã có lượt đang chờ cho website và kho này, hoặc hàng đợi đang đầy.",
            ));
        }
        if self.tasks.len() >= MAX_JOBS {
            let idx = self
                .tasks
                .iter()
                .position(|t| !t.job.phase.pending())
                .ok_or_else(invalid)?;
            self.tasks.remove(idx);
        }
        let job = Job {
            id: Uuid::new_v4(),
            site: source.config.name.clone(),
            profile,
            action,
            phase: Phase::Queued,
            created_at: now,
            updated_at: now,
            scheduled_for,
            detail: "Đã lưu yêu cầu trên VPS.".into(),
            snapshot: None,
            restore_path: None,
        };
        self.tasks.push(Task {
            job: job.clone(),
            source,
            request_key: key,
        });
        Ok(job)
    }

    pub fn valid(&self) -> bool {
        self.tasks.len() <= MAX_JOBS
            && self.plans.len() <= MAX_SCHEDULES
            && self.plans.iter().all(|p| {
                p.schedule.hour_utc <= 23
                    && p.schedule.next_run.hour() == u32::from(p.schedule.hour_utc)
            })
    }
}
