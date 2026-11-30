use super::{
    state::{Phase, Task},
    Manager, Result,
};
use chrono::Utc;
use mpn_agent::root_client::call_root;
use mpn_protocol::{backup::valid_snapshot, BackupAction, RootRequest, RootResponse};
use std::time::Duration;

struct Outcome {
    phase: Phase,
    detail: &'static str,
    snapshot: Option<String>,
    restore_path: Option<String>,
}

fn state(phase: Phase, detail: &'static str) -> Outcome {
    Outcome {
        phase,
        detail,
        snapshot: None,
        restore_path: None,
    }
}

fn bad_receipt() -> Outcome {
    state(
        Phase::Interrupted,
        "Biên nhận thiếu kết quả hợp lệ. Tra mã tác vụ trên VPS trước khi thử lại.",
    )
}

pub(super) fn failure_hint(raw: &str, fallback: &'static str) -> &'static str {
    // Return fixed text. Output from a database client or remote repository can contain credentials.
    let m = raw.to_lowercase();
    if m.contains("nguồn sao lưu") || m.contains("backup-sources") {
        "Kiểm tra khai báo nguồn ứng dụng và PostgreSQL của website trong /etc/rustpanel/backup-sources/."
    } else if m.contains("innodb") {
        "Cơ sở dữ liệu WordPress có bảng hoặc đối tượng ngoài phạm vi hỗ trợ. Kiểm tra loại bảng, view, trigger, routine và event."
    } else if m.contains("thay đổi trong") || m.contains("đổi phiên bản") {
        "Tệp web thay đổi trong lúc sao lưu. Chạy lại khi website đã hoàn tất ghi dữ liệu."
    } else if m.contains("mariadb") || m.contains("postgres") || m.contains("database") {
        "Bản sao database chưa hoàn tất. Kiểm tra container, volume, quyền đọc và dung lượng trống."
    } else if m.contains("sha-256") || m.contains("đầy đủ vì rustic") {
        "Kiểm tra dữ liệu thất bại. Đối chiếu tính toàn vẹn của tệp và bản sao đã chọn trước khi sử dụng."
    } else if m.contains("định danh") || m.contains("ownership") || m.contains("quyền sở hữu")
    {
        "Định danh hoặc quyền sở hữu website chưa khớp với cấu hình trên VPS."
    } else if m.contains("quyền truy cập riêng") {
        "Kiểm tra chủ sở hữu và quyền riêng tư của tệp cấu hình, khóa và thư mục kho trên VPS."
    } else if m.contains("cài bộ máy") {
        "Cần cài rustic trên VPS bằng scripts/install-backup-engine.sh."
    } else if m.contains("kho sao lưu") || m.contains("rustic") {
        "Kho chưa xác nhận thao tác. Kiểm tra vị trí kho, kết nối, khóa và dung lượng trống."
    } else {
        fallback
    }
}

fn completed(task: &Task, result: &serde_json::Value) -> Outcome {
    if result["data"]["operation_uncertain"].as_bool() == Some(true) {
        return bad_receipt();
    }
    if result["success"].as_bool() == Some(false) {
        return state(
            Phase::Failed,
            failure_hint(
                result["message"].as_str().unwrap_or(""),
                "Tác vụ thất bại. Tra biên nhận trên VPS bằng mã tác vụ trong lịch sử sao lưu.",
            ),
        );
    }
    let Some(id) = result["data"]["snapshot"]
        .as_str()
        .filter(|s| valid_snapshot(s))
    else {
        return bad_receipt();
    };
    if result["success"].as_bool() != Some(true) {
        return bad_receipt();
    }
    let (detail, path) = match &task.job.action {
        BackupAction::Backup => ("Đã tạo bản sao trong kho.", None),
        BackupAction::Restore { snapshot } => {
            let path = format!("/var/lib/mpn/backups/restored/{}", task.job.id);
            if snapshot != id || result["data"]["restore_path"].as_str() != Some(path.as_str()) {
                return bad_receipt();
            }
            ("Đã khôi phục vào thư mục riêng trên VPS.", Some(path))
        }
    };
    Outcome {
        phase: Phase::Succeeded,
        detail,
        snapshot: Some(id.to_owned()),
        restore_path: path,
    }
}

fn decode(task: &Task, reply: RootResponse) -> Option<Outcome> {
    let data = reply.data.unwrap_or_default();
    if !reply.ok {
        return Some(bad_receipt());
    }
    match data["status"].as_str() {
        Some("absent") => None,
        Some("waiting") => Some(state(
            Phase::Queued,
            "Đang chờ lượt sao lưu hoặc khôi phục trước hoàn tất.",
        )),
        Some("in_progress") => Some(state(
            Phase::Running,
            "Đang chờ biên nhận hoàn tất từ dịch vụ trên VPS.",
        )),
        Some("closed" | "interrupted") => Some(state(
            Phase::Interrupted,
            "Dịch vụ đã ngắt hoặc đóng tác vụ. Kiểm tra mã tác vụ và kho trước khi thử lại.",
        )),
        Some("completed") => Some(completed(task, &data["result"])),
        _ => Some(bad_receipt()),
    }
}

impl Manager {
    async fn query(&self, task: &Task) -> Option<Outcome> {
        let query = RootRequest::QueryBackupJob {
            operation_id: task.job.id,
        };
        match call_root(&self.socket, &query, Duration::from_secs(2)).await {
            Ok(reply) => decode(task, reply),
            Err(_) => Some(state(
                Phase::Offline,
                "Chưa liên lạc được với dịch vụ trên VPS. Panel sẽ đối chiếu lại cùng mã tác vụ.",
            )),
        }
    }

    pub(super) async fn tick(&self) -> Result<()> {
        let tasks = self.store.change(|s| {
            let changed = s.due(Utc::now())?;
            Ok((
                s.tasks
                    .iter()
                    .filter(|t| t.job.phase.pending())
                    .cloned()
                    .collect::<Vec<_>>(),
                changed,
            ))
        })?;
        for task in tasks {
            let outcome = match self.query(&task).await {
                Some(outcome) => outcome,
                None => {
                    let req = RootRequest::BackupJob {
                        operation_id: task.job.id,
                        profile: task.job.profile.clone(),
                        site: task.source.config.clone(),
                        owner_id: task.source.owner,
                        action: task.job.action.clone(),
                    };
                    // The root helper owns the durable receipt and continues after this short client timeout.
                    let submitted =
                        call_root(&self.socket, &req, Duration::from_millis(1200)).await;
                    match self.query(&task).await {
                        Some(outcome) => outcome,
                        None if submitted.is_ok_and(|r| !r.ok) => state(Phase::Failed, "Dịch vụ đã từ chối yêu cầu. Kiểm tra phiên bản mpn-root và cấu hình kho."),
                        None => state(Phase::Queued, "Chưa có biên nhận từ VPS. Panel sẽ gửi lại cùng mã tác vụ."),
                    }
                }
            };
            if matches!(outcome.phase, Phase::Failed | Phase::Interrupted) {
                // Notification insertion is idempotent by operation UUID even if saving the job is interrupted.
                self.sites
                    .record_backup_issue(task.job.id, &task.job.site, outcome.detail)?;
            }
            self.store.change(|s| {
                let Some(job) = s
                    .tasks
                    .iter_mut()
                    .find(|t| t.job.id == task.job.id)
                    .map(|t| &mut t.job)
                else {
                    return Ok(((), false));
                };
                if !job.phase.pending()
                    || (job.phase == outcome.phase && job.detail == outcome.detail)
                {
                    return Ok(((), false));
                }
                job.phase = outcome.phase;
                job.detail = outcome.detail.into();
                job.updated_at = Utc::now();
                job.snapshot = outcome.snapshot;
                job.restore_path = outcome.restore_path;
                Ok(((), true))
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) fn test_receipt_phase(task: &Task, data: serde_json::Value) -> Option<Phase> {
    decode(
        task,
        RootResponse {
            data: Some(data),
            ..RootResponse::ok("receipt")
        },
    )
    .map(|o| o.phase)
}
