use super::{SiteError, SiteManager};
use crate::settings::{Category, Preferences, Settings};
use mpn_protocol::RootRequest;
use std::time::{Duration, Instant};
use uuid::Uuid;

impl SiteManager {
    pub(crate) fn settings(&self) -> Result<Settings, SiteError> {
        self.store.read(|state| Ok(Settings::from(&state.inbox)))
    }

    pub(crate) fn update_preferences(
        &self,
        preferences: Preferences,
    ) -> Result<Settings, SiteError> {
        self.store.update(|state| {
            let changed = preferences != state.inbox.preferences;
            state.inbox.preferences = preferences;
            Ok((Settings::from(&state.inbox), changed))
        })
    }

    pub(crate) fn mark_read(&self, ids: &[Uuid]) -> Result<Settings, SiteError> {
        self.store.update(|state| {
            let mut changed = false;
            for item in &mut state.inbox.events {
                if !item.read && ids.contains(&item.id) {
                    item.read = true;
                    changed = true;
                }
            }
            Ok((Settings::from(&state.inbox), changed))
        })
    }

    pub(crate) fn record_password_change(&self) -> Result<(), SiteError> {
        self.store.update(|state| {
            let changed = state.inbox.push(
                Category::Account,
                None,
                "Đã đổi mật khẩu quản trị từ trình duyệt và thu hồi các phiên đăng nhập cũ.".into(),
            );
            Ok(((), changed))
        })
    }

    pub(crate) fn record_migration(
        &self,
        job_id: Uuid,
        site: &str,
        success: bool,
    ) -> Result<(), SiteError> {
        // Use the validated site label only. SSH/DB errors can include credentials.
        let name: String = site
            .chars()
            .take(253)
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        let result = if success {
            "Hoàn tất"
        } else {
            "Chưa hoàn tất"
        };
        self.store.update(|state| {
            let changed = state.inbox.push(
                Category::Migration,
                Some(job_id),
                format!("{result} chuyển website {name}."),
            );
            Ok(((), changed))
        })
    }

    pub(crate) fn record_backup_issue(
        &self,
        id: Uuid,
        site: &str,
        detail: &str,
    ) -> Result<(), SiteError> {
        self.store.update(|state| {
            let changed =
                state
                    .inbox
                    .push(Category::Website, Some(id), format!("{site} · {detail}"));
            Ok(((), changed))
        })
    }

    pub(super) async fn monitor_helper(&self) -> Result<(), SiteError> {
        {
            let mut last = self
                .health_check
                .lock()
                .map_err(|_| SiteError::new(503, "Không đọc được trạng thái dịch vụ."))?;
            if last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
                return Ok(());
            }
            *last = Some(Instant::now());
        }
        let online = mpn_agent::root_client::call_root(
            &self.root_socket,
            &RootRequest::Ping,
            Duration::from_secs(2),
        )
        .await
        .is_ok_and(|r| r.ok);
        self.store.update(|state| {
            let changed = state.inbox.helper_status(online);
            Ok(((), changed))
        })
    }
}
