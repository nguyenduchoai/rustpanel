use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CronJob {
    pub id: String,
    pub name: String,
    pub schedule: String,
    pub user: String,
    pub command: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CronRunResult {
    pub id: String,
    pub exit_code: i32,
    pub output: String,
    pub ran_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CronOp {
    List,
    Upsert { job: CronJob },
    Delete { id: String },
    RunNow { id: String },
}

pub fn is_valid_cron_id(id: &str) -> bool {
    if !(1..=48).contains(&id.len()) {
        return false;
    }
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

pub fn is_valid_cron_schedule(schedule: &str) -> bool {
    let fields: Vec<&str> = schedule.split_whitespace().collect();
    if fields.len() != 5 {
        return false;
    }
    fields.iter().all(|f| {
        !f.is_empty()
            && f.len() <= 32
            && f.chars()
                .all(|c| c.is_ascii_digit() || matches!(c, '*' | '/' | ',' | '-'))
    })
}

pub fn is_valid_cron_user(user: &str) -> bool {
    if !(1..=32).contains(&user.len()) {
        return false;
    }
    let mut chars = user.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first == '_')
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

impl CronJob {
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_cron_id(&self.id) {
            return Err(
                "Mã cron phải dài 1–48 ký tự, bắt đầu bằng chữ thường hoặc số, chỉ gồm a-z, 0-9, -."
                    .into(),
            );
        }
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > 80 || name.chars().any(|c| c.is_control()) {
            return Err("Tên tác vụ cron phải dài 1–80 ký tự và không chứa ký tự điều khiển.".into());
        }
        if !is_valid_cron_schedule(&self.schedule) {
            return Err(
                "Lịch cron phải gồm đúng 5 trường hợp lệ (ví dụ: '*/5 * * * *').".into(),
            );
        }
        if !is_valid_cron_user(&self.user) {
            return Err("Tên người dùng thực thi cron không hợp lệ.".into());
        }
        let cmd = self.command.trim();
        if cmd.is_empty()
            || cmd.len() > 1024
            || cmd.contains('\n')
            || cmd.contains('\r')
            || cmd.contains('\0')
        {
            return Err(
                "Lệnh cron phải dài 1–1024 byte và không được chứa xuống dòng hoặc ký tự NUL."
                    .into(),
            );
        }
        Ok(())
    }
}

impl CronOp {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            CronOp::List => Ok(()),
            CronOp::Upsert { job } => job.validate(),
            CronOp::Delete { id } | CronOp::RunNow { id } => {
                if !is_valid_cron_id(id) {
                    return Err("Mã tác vụ cron không hợp lệ.".into());
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_cron_fields() {
        assert!(is_valid_cron_id("nightly-db-1"));
        assert!(!is_valid_cron_id("-bad"));
        assert!(!is_valid_cron_id("Bad_Id"));

        assert!(is_valid_cron_schedule("*/5 * * * *"));
        assert!(is_valid_cron_schedule("0 2 1-15 */2 1,3,5"));
        assert!(!is_valid_cron_schedule("* * * *"));
        assert!(!is_valid_cron_schedule("@daily"));
        assert!(!is_valid_cron_schedule("* * * * *;id"));

        assert!(is_valid_cron_user("www-data"));
        assert!(is_valid_cron_user("root"));
        assert!(!is_valid_cron_user("root;id"));
    }

    #[test]
    fn cron_op_rejects_multiline_commands() {
        let valid = CronOp::Upsert {
            job: CronJob {
                id: "laravel-schedule".into(),
                name: "Laravel Scheduler".into(),
                schedule: "* * * * *".into(),
                user: "www-data".into(),
                command: "php /home/site/www/artisan schedule:run".into(),
                enabled: true,
            },
        };
        assert!(valid.validate().is_ok());

        let multiline = CronOp::Upsert {
            job: CronJob {
                id: "bad-cron".into(),
                name: "Inject".into(),
                schedule: "* * * * *".into(),
                user: "root".into(),
                command: "echo ok\n* * * * * root id".into(),
                enabled: true,
            },
        };
        assert!(multiline.validate().is_err());
    }
}
