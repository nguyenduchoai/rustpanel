use super::{
    ApiError, BackupAction, DateTime, History, Plan, Result, Schedule, Source, StatusCode, Utc,
    MAX_SCHEDULES,
};
use chrono::Days;

fn slot(now: DateTime<Utc>, hour: u8) -> DateTime<Utc> {
    now.date_naive()
        .and_hms_opt(u32::from(hour), 0, 0)
        .expect("validated hour")
        .and_utc()
}
fn next(now: DateTime<Utc>, hour: u8) -> DateTime<Utc> {
    let today = slot(now, hour);
    if today > now {
        today
    } else {
        today + Days::new(1)
    }
}

impl History {
    pub fn schedules(&self) -> Vec<Schedule> {
        self.plans.iter().map(|p| p.schedule.clone()).collect()
    }

    pub fn remove_schedule(&mut self, site: &str, profile: &str) -> bool {
        let before = self.plans.len();
        self.plans
            .retain(|p| p.schedule.site != site || p.schedule.profile != profile);
        before != self.plans.len()
    }

    pub fn schedule(
        &mut self,
        source: Source,
        profile: String,
        hour: u8,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        let site = source.config.name.clone();
        if hour > 23 {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "Giờ UTC phải từ 0 đến 23.",
            ));
        }
        if let Some(plan) = self
            .plans
            .iter_mut()
            .find(|p| p.schedule.site == site && p.schedule.profile == profile)
        {
            if plan.schedule.hour_utc == hour && plan.source.owner == source.owner {
                return Ok(false);
            }
            plan.schedule.hour_utc = hour;
            plan.schedule.next_run = next(now, hour);
            plan.source = source;
        } else {
            if self.plans.len() >= MAX_SCHEDULES {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "Đã đạt giới hạn 128 lịch trên VPS.",
                ));
            }
            self.plans.push(Plan {
                source,
                schedule: Schedule {
                    site,
                    profile,
                    hour_utc: hour,
                    next_run: next(now, hour),
                },
            });
        }
        Ok(true)
    }

    // Claim the most recent missed slot and advance its cursor in the same atomic file write.
    pub fn due(&mut self, now: DateTime<Utc>) -> Result<bool> {
        let mut changed = false;
        for i in 0..self.plans.len() {
            let plan = &self.plans[i];
            let s = &plan.schedule;
            if s.next_run > now || !self.room(&s.site, &s.profile) {
                continue;
            }
            let upcoming = next(now, s.hour_utc);
            self.enqueue(
                plan.source.clone(),
                s.profile.clone(),
                BackupAction::Backup,
                None,
                Some(upcoming - Days::new(1)),
                now,
            )?;
            self.plans[i].schedule.next_run = upcoming;
            changed = true;
        }
        Ok(changed)
    }
}
