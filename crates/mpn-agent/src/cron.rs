//! Managed cron job persistence and `/etc/cron.d/rustpanel-local` rendering.

use chrono::Utc;
use mpn_protocol::{CronJob, CronOp, CronRunResult};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DEFAULT_STATE_PATH: &str = "/var/lib/mpn/cron-jobs.json";
const DEFAULT_CROND_PATH: &str = "/etc/cron.d/rustpanel-local";
const DEFAULT_LOG_DIR: &str = "/var/log/mpn";
const MAX_OUTPUT_BYTES: usize = 16 * 1024;
const RUN_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) fn load_jobs_from(state_path: &Path) -> Result<Vec<CronJob>, String> {
    if !state_path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read(state_path).map_err(|e| format!("Không đọc được danh sách cron: {e}"))?;
    let jobs: Vec<CronJob> =
        serde_json::from_slice(&raw).map_err(|e| format!("Tệp cấu hình cron bị hỏng: {e}"))?;
    Ok(jobs)
}

pub(crate) fn render_crontab(jobs: &[CronJob]) -> Result<String, String> {
    let mut out = String::from(
        "# Managed by RustPanel Local - do not edit manually\n\
         SHELL=/bin/bash\n\
         PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n",
    );
    for job in jobs {
        job.validate()?;
        if job.enabled {
            out.push_str(&format!(
                "{} {} {} >> {}/cron-{}.log 2>&1\n",
                job.schedule.trim(),
                job.user.trim(),
                job.command.trim(),
                DEFAULT_LOG_DIR,
                job.id
            ));
        }
    }
    Ok(out)
}

pub(crate) fn store_and_render(
    jobs: &[CronJob],
    state_path: &Path,
    crond_path: &Path,
) -> Result<(), String> {
    for job in jobs {
        job.validate()?;
    }
    let rendered = render_crontab(jobs)?;
    let serialized = serde_json::to_vec_pretty(jobs).map_err(|e| e.to_string())?;
    crate::atomic_file::replace(state_path, &serialized, 0o600).map_err(|e| e.to_string())?;
    crate::atomic_file::replace(crond_path, rendered.as_bytes(), 0o644)
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn upsert_in(
    mut job: CronJob,
    state_path: &Path,
    crond_path: &Path,
) -> Result<Vec<CronJob>, String> {
    job.name = job.name.trim().to_string();
    job.schedule = job.schedule.split_whitespace().collect::<Vec<_>>().join(" ");
    job.user = job.user.trim().to_string();
    job.command = job.command.trim().to_string();
    job.validate()?;
    let mut jobs = load_jobs_from(state_path)?;
    if let Some(existing) = jobs.iter_mut().find(|item| item.id == job.id) {
        *existing = job;
    } else {
        jobs.push(job);
    }
    store_and_render(&jobs, state_path, crond_path)?;
    Ok(jobs)
}

fn delete_in(id: &str, state_path: &Path, crond_path: &Path) -> Result<Vec<CronJob>, String> {
    let mut jobs = load_jobs_from(state_path)?;
    let before = jobs.len();
    jobs.retain(|j| j.id != id);
    if jobs.len() == before {
        return Err(format!("Không tìm thấy tác vụ cron '{id}'."));
    }
    store_and_render(&jobs, state_path, crond_path)?;
    Ok(jobs)
}

fn truncate_utf8(bytes: &[u8], max_bytes: usize) -> String {
    if bytes.len() <= max_bytes {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut end = max_bytes;
    while end > 0 && std::str::from_utf8(&bytes[..end]).is_err() {
        end -= 1;
    }
    format!(
        "{}\n... [đã cắt bớt do vượt quá 16 KiB]",
        String::from_utf8_lossy(&bytes[..end])
    )
}

fn run_job_now(job: &CronJob) -> Result<CronRunResult, String> {
    job.validate()?;
    let mut cmd = if job.user == "root" {
        let mut c = Command::new("/bin/bash");
        c.args(["-c", job.command.trim()]);
        c
    } else {
        let mut c = Command::new("runuser");
        c.args(["-u", job.user.trim(), "--", "/bin/bash", "-c", job.command.trim()]);
        c
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Không chạy được tác vụ cron: {e}"))?;
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() >= RUN_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Ok(CronRunResult {
                    id: job.id.clone(),
                    exit_code: -1,
                    output: "Tác vụ vượt quá thời gian chờ 30 giây và đã bị dừng.".into(),
                    ran_at: Utc::now().to_rfc3339(),
                });
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(format!("Lỗi theo dõi tiến trình cron: {e}")),
        }
    };

    let mut combined = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let _ = stdout
            .take((MAX_OUTPUT_BYTES + 1) as u64)
            .read_to_end(&mut combined);
    }
    if let Some(stderr) = child.stderr.take() {
        let mut err_buf = Vec::new();
        let _ = stderr
            .take((MAX_OUTPUT_BYTES + 1) as u64)
            .read_to_end(&mut err_buf);
        if !err_buf.is_empty() {
            if !combined.is_empty() && !combined.ends_with(b"\n") {
                combined.push(b'\n');
            }
            combined.extend_from_slice(&err_buf);
        }
    }
    Ok(CronRunResult {
        id: job.id.clone(),
        exit_code: status.code().unwrap_or(-1),
        output: truncate_utf8(&combined, MAX_OUTPUT_BYTES),
        ran_at: Utc::now().to_rfc3339(),
    })
}

/// Validates and executes a cron management operation.
pub fn execute_cron_op(op: &CronOp, real: bool) -> Result<serde_json::Value, String> {
    op.validate()?;
    let state_path = Path::new(DEFAULT_STATE_PATH);
    let crond_path = Path::new(DEFAULT_CROND_PATH);
    if matches!(op, CronOp::List) {
        let jobs = if real {
            load_jobs_from(state_path)?
        } else {
            Vec::new()
        };
        return serde_json::to_value(jobs).map_err(|e| e.to_string());
    }
    if !real {
        return Err("Cần quyền root helper trên VPS để thay đổi hoặc chạy tác vụ cron.".into());
    }
    let _ = fs::create_dir_all(DEFAULT_LOG_DIR);
    match op {
        CronOp::List => unreachable!(),
        CronOp::Upsert { job } => {
            let jobs = upsert_in(job.clone(), state_path, crond_path)?;
            Ok(serde_json::json!({
                "message": format!("Đã lưu tác vụ cron '{}'.", job.name.trim()),
                "jobs": jobs,
            }))
        }
        CronOp::Delete { id } => {
            let jobs = delete_in(id, state_path, crond_path)?;
            Ok(serde_json::json!({
                "message": format!("Đã xoá tác vụ cron '{id}'."),
                "jobs": jobs,
            }))
        }
        CronOp::RunNow { id } => {
            let jobs = load_jobs_from(state_path)?;
            let job = jobs
                .iter()
                .find(|j| j.id == *id)
                .ok_or_else(|| format!("Không tìm thấy tác vụ cron '{id}'."))?;
            let result = run_job_now(job)?;
            serde_json::to_value(result).map_err(|e| e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_renders_cron_jobs_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("cron-jobs.json");
        let crond = dir.path().join("rustpanel-local");

        let jobs = upsert_in(
            CronJob {
                id: "sync-1".into(),
                name: "Sync Cache".into(),
                schedule: "*/10  *  *  *  *".into(),
                user: "www-data".into(),
                command: "/usr/bin/curl -fsS http://127.0.0.1:8080/health".into(),
                enabled: true,
            },
            &state,
            &crond,
        )
        .unwrap();
        assert_eq!(jobs.len(), 1);
        let rendered = fs::read_to_string(&crond).unwrap();
        assert!(rendered.contains("*/10 * * * * www-data /usr/bin/curl -fsS http://127.0.0.1:8080/health >> /var/log/mpn/cron-sync-1.log 2>&1"));

        let jobs = upsert_in(
            CronJob {
                enabled: false,
                ..jobs[0].clone()
            },
            &state,
            &crond,
        )
        .unwrap();
        assert!(!jobs[0].enabled);
        let rendered = fs::read_to_string(&crond).unwrap();
        assert!(!rendered.contains("sync-1"));

        let remaining = delete_in("sync-1", &state, &crond).unwrap();
        assert!(remaining.is_empty());
    }
}
