use crate::{
    audit,
    auth::Session,
    http_error::ApiError,
    origin::{single_header, ManagementOrigin},
    rate_limit::RateLimiter,
    sites::{SiteManager, SiteSummary},
};
use axum::{
    body::Bytes,
    extract::{rejection::JsonRejection, DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path as FsPath, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use subtle::ConstantTimeEq;
use uuid::Uuid;

const DEPLOYMENTS_FILE: &str = "deployments.json";
const MAX_DEPLOY_HISTORY: usize = 200;
const ALLOWED_POLL_INTERVALS: [u64; 5] = [0, 60, 300, 900, 1800];
const MAX_RUNNING_AGE_SECS: i64 = 20 * 60;
const WEBHOOK_IP_SITE_LIMIT: u32 = 20;
const MAX_BUILD_LOG_BYTES: usize = 12 * 1024;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SiteDeployConfig {
    pub webhook_enabled: bool,
    pub webhook_secret: String,
    pub poll_interval_secs: u64,
    #[serde(default = "default_true")]
    pub notify_on_deploy: bool,
    #[serde(default)]
    pub last_polled_commit: Option<String>,
    #[serde(default)]
    pub last_polled_at: Option<DateTime<Utc>>,
}

impl SiteDeployConfig {
    fn new_default() -> Self {
        Self {
            webhook_enabled: false,
            webhook_secret: generate_webhook_secret(),
            poll_interval_secs: 0,
            notify_on_deploy: true,
            last_polled_commit: None,
            last_polled_at: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DeployTrigger {
    Manual,
    GithubWebhook,
    GitlabWebhook,
    GiteaWebhook,
    GenericWebhook,
    GitPoll,
    Rollback,
    Mcp,
    Ai,
}

impl DeployTrigger {
    pub(crate) fn label_vi(self) -> &'static str {
        match self {
            Self::Manual => "Thủ công",
            Self::GithubWebhook => "GitHub Webhook",
            Self::GitlabWebhook => "GitLab Webhook",
            Self::GiteaWebhook => "Gitea Webhook",
            Self::GenericWebhook => "Generic Webhook",
            Self::GitPoll => "Git Auto-Poll",
            Self::Rollback => "Rollback",
            Self::Mcp => "MCP",
            Self::Ai => "AI Ops",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DeployStatus {
    Queued,
    Running,
    Success,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DeploymentRecord {
    pub id: Uuid,
    pub site: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<Uuid>,
    pub trigger: DeployTrigger,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_author: Option<String>,
    pub status: DeployStatus,
    pub summary: String,
    pub started_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_log: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct DeployStoreState {
    #[serde(default)]
    pub configs: BTreeMap<String, SiteDeployConfig>,
    #[serde(default)]
    pub history: VecDeque<DeploymentRecord>,
}

#[derive(Debug, Clone)]
struct PendingDeploy {
    trigger: DeployTrigger,
    commit_sha: Option<String>,
    commit_message: Option<String>,
    commit_author: Option<String>,
}

pub(crate) struct DeployService {
    sites: Arc<SiteManager>,
    origin: Arc<ManagementOrigin>,
    root_socket: String,
    data_dir: PathBuf,
    state: Mutex<DeployStoreState>,
    pending_coalesce: Mutex<BTreeMap<String, PendingDeploy>>,
    webhook_limiter: RateLimiter,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WebhookOutcome {
    Unauthorized,
    Ping(&'static str),
    Ignored(&'static str),
    Trigger {
        trigger: DeployTrigger,
        branch: String,
        commit_sha: Option<String>,
        commit_message: Option<String>,
        commit_author: Option<String>,
    },
}

fn generate_webhook_secret() -> String {
    let mut bytes = [0u8; 32];
    let rng = SystemRandom::new();
    let _ = rng.fill(&mut bytes);
    hex::encode(bytes)
}

fn sanitize_line(raw: &str, max_chars: usize) -> Option<String> {
    let first = raw.lines().next().unwrap_or("").trim();
    let clean: String = first
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect();
    let clean = clean.trim();
    (!clean.is_empty()).then(|| clean.to_string())
}

fn sanitize_sha(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.len() >= 7 && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        // Git all-zero SHA marks deletion events.
        if s.bytes().all(|b| b == b'0') {
            return None;
        }
        Some(s.to_ascii_lowercase())
    } else {
        None
    }
}

fn load_store(data_dir: &FsPath) -> DeployStoreState {
    let path = data_dir.join(DEPLOYMENTS_FILE);
    let Ok(raw) = fs::read_to_string(&path) else {
        return DeployStoreState::default();
    };
    serde_json::from_str::<DeployStoreState>(&raw).unwrap_or_default()
}

fn save_store(data_dir: &FsPath, state: &DeployStoreState) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("Không tạo được thư mục dữ liệu: {e}"))?;
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("Không tuần tự hoá được dữ liệu triển khai: {e}"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(data_dir)
        .map_err(|e| format!("Không tạo được tệp tạm: {e}"))?;
    tmp.write_all(&bytes)
        .map_err(|e| format!("Không ghi được tệp deployments.json: {e}"))?;
    let _ = tmp
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600));
    let _ = tmp.as_file().sync_all();
    tmp.persist(data_dir.join(DEPLOYMENTS_FILE))
        .map_err(|e| format!("Không lưu được deployments.json: {e}"))?;
    Ok(())
}

pub(crate) fn load_deployments_readonly(data_dir: &FsPath) -> DeployStoreState {
    load_store(data_dir)
}

pub(crate) fn append_mcp_deployment(data_dir: &FsPath, record: DeploymentRecord) {
    let mut state = load_store(data_dir);
    state.history.push_front(record);
    while state.history.len() > MAX_DEPLOY_HISTORY {
        state.history.pop_back();
    }
    let _ = save_store(data_dir, &state);
}

fn verify_hmac_sha256(secret: &str, body: &[u8], hex_sig: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    let Ok(sig_bytes) = hex::decode(hex_sig.trim()) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(&key, body, &sig_bytes).is_ok()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn parse_push_payload(body: &[u8], expected_branch: &str, trigger: DeployTrigger) -> WebhookOutcome {
    let Ok(payload) = serde_json::from_slice::<Value>(body) else {
        return WebhookOutcome::Ignored("invalid_json");
    };
    if payload.get("deleted").and_then(Value::as_bool) == Some(true) {
        return WebhookOutcome::Ignored("branch_deleted");
    }
    let branch = payload
        .get("ref")
        .and_then(Value::as_str)
        .and_then(|r| r.strip_prefix("refs/heads/"));
    let Some(branch) = branch else {
        return WebhookOutcome::Ignored("not_branch_push");
    };
    if branch != expected_branch {
        return WebhookOutcome::Ignored("branch_mismatch");
    }

    let head = payload.get("head_commit");
    let last_commit = payload
        .get("commits")
        .and_then(Value::as_array)
        .and_then(|arr| arr.last());

    let commit_sha = sanitize_sha(
        head.and_then(|h| h.get("id"))
            .and_then(Value::as_str)
            .or_else(|| payload.get("after").and_then(Value::as_str))
            .or_else(|| last_commit.and_then(|c| c.get("id")).and_then(Value::as_str)),
    );
    let commit_message = head
        .and_then(|h| h.get("message"))
        .and_then(Value::as_str)
        .or_else(|| last_commit.and_then(|c| c.get("message")).and_then(Value::as_str))
        .and_then(|m| sanitize_line(m, 200));
    let commit_author = head
        .and_then(|h| h.get("author"))
        .and_then(|a| a.get("name"))
        .and_then(Value::as_str)
        .or_else(|| {
            last_commit
                .and_then(|c| c.get("author"))
                .and_then(|a| a.get("name"))
                .and_then(Value::as_str)
        })
        .or_else(|| payload.get("pusher").and_then(|p| p.get("name")).and_then(Value::as_str))
        .or_else(|| payload.get("user_name").and_then(Value::as_str))
        .and_then(|a| sanitize_line(a, 80));

    WebhookOutcome::Trigger {
        trigger,
        branch: branch.to_string(),
        commit_sha,
        commit_message,
        commit_author,
    }
}

pub(crate) fn verify_and_parse_webhook(
    secret: &str,
    headers: &HeaderMap,
    body: &[u8],
    expected_branch: &str,
) -> WebhookOutcome {
    // 1. GitHub
    if let Some(sig_header) = single_header(headers, "x-hub-signature-256") {
        let Some(hex_sig) = sig_header.trim().strip_prefix("sha256=") else {
            return WebhookOutcome::Unauthorized;
        };
        if !verify_hmac_sha256(secret, body, hex_sig) {
            return WebhookOutcome::Unauthorized;
        }
        let event = single_header(headers, "x-github-event")
            .unwrap_or("push")
            .trim()
            .to_ascii_lowercase();
        return match event.as_str() {
            "ping" => WebhookOutcome::Ping("github"),
            "push" => parse_push_payload(body, expected_branch, DeployTrigger::GithubWebhook),
            _ => WebhookOutcome::Ignored("event_ignored"),
        };
    }

    // 2. GitLab
    if let Some(token) = single_header(headers, "x-gitlab-token") {
        if !constant_time_eq(secret, token.trim()) {
            return WebhookOutcome::Unauthorized;
        }
        if let Some(event) = single_header(headers, "x-gitlab-event") {
            if !event.to_ascii_lowercase().contains("push") {
                return WebhookOutcome::Ignored("event_ignored");
            }
        }
        return parse_push_payload(body, expected_branch, DeployTrigger::GitlabWebhook);
    }

    // 3. Gitea / Forgejo
    if let Some(sig_header) = single_header(headers, "x-gitea-signature") {
        if !verify_hmac_sha256(secret, body, sig_header) {
            return WebhookOutcome::Unauthorized;
        }
        let event = single_header(headers, "x-gitea-event")
            .unwrap_or("push")
            .trim()
            .to_ascii_lowercase();
        return match event.as_str() {
            "ping" => WebhookOutcome::Ping("gitea"),
            "push" => parse_push_payload(body, expected_branch, DeployTrigger::GiteaWebhook),
            _ => WebhookOutcome::Ignored("event_ignored"),
        };
    }

    // 4. Generic / CI (HMAC header or Bearer token)
    let generic_ok = if let Some(sig_header) = single_header(headers, "x-rustpanel-signature") {
        sig_header
            .trim()
            .strip_prefix("sha256=")
            .is_some_and(|hex_sig| verify_hmac_sha256(secret, body, hex_sig))
    } else if let Some(auth) = single_header(headers, "authorization") {
        auth.trim()
            .strip_prefix("Bearer ")
            .is_some_and(|token| constant_time_eq(secret, token.trim()))
    } else {
        return WebhookOutcome::Unauthorized;
    };

    if !generic_ok {
        return WebhookOutcome::Unauthorized;
    }

    let payload = if body.is_empty() {
        Value::Object(Default::default())
    } else {
        serde_json::from_slice::<Value>(body).unwrap_or_else(|_| Value::Object(Default::default()))
    };
    if let Some(branch) = payload.get("branch").and_then(Value::as_str) {
        let branch = branch.trim();
        if !branch.is_empty() && branch != expected_branch {
            return WebhookOutcome::Ignored("branch_mismatch");
        }
    }
    let commit_sha = sanitize_sha(payload.get("commit_sha").and_then(Value::as_str));
    let commit_message = payload
        .get("commit_message")
        .and_then(Value::as_str)
        .and_then(|m| sanitize_line(m, 200));
    let commit_author = payload
        .get("author")
        .and_then(Value::as_str)
        .and_then(|a| sanitize_line(a, 80));

    WebhookOutcome::Trigger {
        trigger: DeployTrigger::GenericWebhook,
        branch: expected_branch.to_string(),
        commit_sha,
        commit_message,
        commit_author,
    }
}

fn push_record_locked(state: &mut DeployStoreState, record: DeploymentRecord) {
    state.history.push_front(record);
    while state.history.len() > MAX_DEPLOY_HISTORY {
        state.history.pop_back();
    }
}

impl DeployService {
    pub(crate) fn new(
        sites: Arc<SiteManager>,
        origin: Arc<ManagementOrigin>,
        root_socket: String,
    ) -> Arc<Self> {
        let data_dir = sites.state_dir().to_path_buf();
        let initial = load_store(&data_dir);
        Arc::new(Self {
            sites,
            origin,
            root_socket,
            data_dir,
            state: Mutex::new(initial),
            pending_coalesce: Mutex::new(BTreeMap::new()),
            webhook_limiter: RateLimiter::new(2048),
        })
    }

    pub(crate) fn protected_routes(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/panel/api/deployments", get(list_deployments))
            .route("/panel/api/deployments/config", post(update_deploy_config))
            .route("/panel/api/deployments/trigger", post(manual_trigger_deploy))
            .route("/panel/api/deployments/rollback", post(rollback_site_release))
            .route("/panel/api/deployments/{id}/log", get(get_deployment_log))
            .route(
                "/panel/api/deployments/releases/{site}",
                get(list_site_releases),
            )
            .route(
                "/panel/api/deployments/deploy-key/{site}",
                get(get_deploy_key).post(generate_deploy_key),
            )
            .with_state(self.clone())
    }

    pub(crate) fn webhook_routes(self: &Arc<Self>) -> Router {
        Router::new()
            .route(
                "/panel/hooks/deploy/{site}",
                post(receive_webhook).layer(DefaultBodyLimit::max(512 * 1024)),
            )
            .with_state(self.clone())
    }

    pub(crate) fn spawn_background(self: &Arc<Self>) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let weak = Arc::downgrade(self);
        handle.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut tick_count: u64 = 0;
            loop {
                ticker.tick().await;
                let Some(svc) = weak.upgrade() else {
                    break;
                };
                tick_count = tick_count.wrapping_add(1);
                svc.reconcile_running().await;
                svc.drain_coalesced();
                if tick_count % 6 == 0 {
                    svc.poll_git_repos().await;
                }
            }
        });
    }

    fn persist_locked(&self, state: &DeployStoreState) {
        let _ = save_store(&self.data_dir, state);
    }

    fn finalize_record(
        self: &Arc<Self>,
        id: Uuid,
        status: DeployStatus,
        summary: String,
        operation_id: Option<Uuid>,
    ) -> Option<(DeploymentRecord, bool)> {
        let mut notify_on_deploy = true;
        let finalized = {
            let mut state = self.state.lock().ok()?;
            let rec = state.history.iter_mut().find(|r| r.id == id)?;
            if !matches!(rec.status, DeployStatus::Running | DeployStatus::Queued) {
                return None;
            }
            let now = Utc::now();
            rec.status = status;
            rec.summary = summary;
            if let Some(op_id) = operation_id {
                rec.operation_id = Some(op_id);
            }
            rec.finished_at = Some(now);
            rec.duration_ms = Some((now - rec.started_at).num_milliseconds().max(0) as u64);
            let copy = rec.clone();
            if let Some(cfg) = state.configs.get(&copy.site) {
                notify_on_deploy = cfg.notify_on_deploy;
            }
            self.persist_locked(&state);
            copy
        };

        let status_label = match finalized.status {
            DeployStatus::Success => "thành công",
            DeployStatus::Failed => "thất bại",
            DeployStatus::Skipped => "đã bỏ qua",
            _ => "đã cập nhật",
        };
        let sha_part = finalized
            .commit_sha
            .as_deref()
            .map(|s| format!(" @ {}", &s[..s.len().min(7)]))
            .unwrap_or_default();
        self.sites.push_ai_event(format!(
            "Deploy {} ({}{}) {} — {}",
            finalized.site,
            finalized.trigger.label_vi(),
            sha_part,
            status_label,
            finalized.summary
        ));
        if let Some(op_id) = finalized.operation_id {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let svc = self.clone();
                let rec_id = finalized.id;
                handle.spawn(async move {
                    let _ = svc.capture_operation_log(rec_id, op_id).await;
                });
            }
        }
        Some((finalized, notify_on_deploy))
    }

    async fn capture_operation_log(&self, rec_id: Uuid, op_id: Uuid) -> Option<String> {
        let data = crate::root_rpc::call_data(
            &self.root_socket,
            &mpn_protocol::RootRequest::QueryOperationLogs {
                operation_id: op_id,
            },
            5,
        )
        .await
        .ok()?;
        if data.get("found").and_then(Value::as_bool) != Some(true) {
            return None;
        }
        let mut text = String::new();
        if let Some(lines) = data.get("logs").and_then(Value::as_array) {
            for line in lines.iter().filter_map(Value::as_str) {
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(line);
            }
        }
        if let Some(msg) = data
            .get("message")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if !text.is_empty() {
                text.push_str("\n---\n");
            }
            text.push_str(msg);
        }
        if text.is_empty() {
            return None;
        }
        if text.len() > MAX_BUILD_LOG_BYTES {
            let start = text.len() - MAX_BUILD_LOG_BYTES;
            let safe_start = text
                .char_indices()
                .find(|(i, _)| *i >= start)
                .map(|(i, _)| i)
                .unwrap_or(0);
            text = format!("…(đã rút gọn)\n{}", &text[safe_start..]);
        }
        if let Ok(mut state) = self.state.lock() {
            if let Some(rec) = state.history.iter_mut().find(|r| r.id == rec_id) {
                rec.build_log = Some(text.clone());
                self.persist_locked(&state);
            }
        }
        Some(text)
    }

    fn notify_if_enabled(&self, rec: DeploymentRecord, enabled: bool) {
        if !enabled {
            return;
        }
        let cfg = crate::ai::config::load_config(&self.data_dir).unwrap_or_default();
        if cfg.telegram_bot_token.is_empty() && cfg.alert_webhook_url.is_none() {
            return;
        }
        let ok = rec.status == DeployStatus::Success;
        let title = if ok {
            format!("Deploy {} thành công", rec.site)
        } else {
            format!("Deploy {} thất bại", rec.site)
        };
        let sha = rec
            .commit_sha
            .as_deref()
            .map(|s| &s[..s.len().min(7)])
            .unwrap_or("—");
        let dur = rec
            .duration_ms
            .map(|ms| format!("{:.1}s", ms as f64 / 1000.0))
            .unwrap_or_else(|| "—".into());
        let body = format!(
            "Nguồn: {}\nNhánh: {} ({})\nThời gian: {}\nChi tiết: {}",
            rec.trigger.label_vi(),
            rec.branch,
            sha,
            dur,
            rec.summary
        );
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                crate::ai::tools::send_optional_alert(&cfg, &title, &body).await;
            });
        }
    }

    pub(crate) fn record_external_redeploy(
        self: &Arc<Self>,
        site: &str,
        summary: &SiteSummary,
        trigger: DeployTrigger,
    ) {
        let branch = summary
            .git_branch
            .clone()
            .unwrap_or_else(|| "main".to_string());
        let (status, finished_at, duration_ms) = match summary.status {
            "running" => (DeployStatus::Success, Some(Utc::now()), Some(0)),
            "pending" => (DeployStatus::Running, None, None),
            _ => (DeployStatus::Failed, Some(Utc::now()), Some(0)),
        };
        let record = DeploymentRecord {
            id: Uuid::new_v4(),
            site: site.to_string(),
            operation_id: Some(summary.operation_id),
            trigger,
            branch,
            commit_sha: None,
            commit_message: None,
            commit_author: None,
            status,
            summary: summary.message.to_string(),
            started_at: Utc::now(),
            finished_at,
            duration_ms,
            build_log: None,
        };
        if let Ok(mut state) = self.state.lock() {
            // Avoid duplicating an identical operation_id already tracked by trigger_deploy.
            if state
                .history
                .iter()
                .any(|r| r.operation_id == Some(summary.operation_id))
            {
                return;
            }
            push_record_locked(&mut state, record);
            self.persist_locked(&state);
        }
    }

    pub(crate) fn trigger_deploy(
        self: &Arc<Self>,
        site_name: &str,
        trigger: DeployTrigger,
        commit_sha: Option<String>,
        commit_message: Option<String>,
        commit_author: Option<String>,
    ) -> Result<(DeploymentRecord, bool), ApiError> {
        let (_, cfg) = self.sites.site_config(site_name)?;
        let branch = cfg.codebase.git_branch.clone();
        let site_is_pending = self
            .sites
            .list_configs()
            .ok()
            .and_then(|list| list.into_iter().find(|(s, _)| s.name == site_name))
            .is_some_and(|(s, _)| s.status == "pending");

        let running_in_history = self
            .state
            .lock()
            .map_err(|_| ApiError::internal())?
            .history
            .iter()
            .any(|r| r.site == site_name && r.status == DeployStatus::Running);

        if running_in_history || site_is_pending {
            if let Ok(mut pending) = self.pending_coalesce.lock() {
                pending.insert(
                    site_name.to_string(),
                    PendingDeploy {
                        trigger,
                        commit_sha: commit_sha.clone(),
                        commit_message: commit_message.clone(),
                        commit_author: commit_author.clone(),
                    },
                );
            }
            let queued = DeploymentRecord {
                id: Uuid::new_v4(),
                site: site_name.to_string(),
                operation_id: None,
                trigger,
                branch,
                commit_sha,
                commit_message,
                commit_author,
                status: DeployStatus::Queued,
                summary: "Đang có bản triển khai khác chạy — đã xếp hàng tự chạy tiếp ngay sau khi xong.".into(),
                started_at: Utc::now(),
                finished_at: None,
                duration_ms: None,
                build_log: None,
            };
            return Ok((queued, true));
        }

        let record = DeploymentRecord {
            id: Uuid::new_v4(),
            site: site_name.to_string(),
            operation_id: None,
            trigger,
            branch,
            commit_sha,
            commit_message,
            commit_author,
            status: DeployStatus::Running,
            summary: "Đang gửi yêu cầu triển khai không gián đoạn…".into(),
            started_at: Utc::now(),
            finished_at: None,
            duration_ms: None,
            build_log: None,
        };
        {
            let mut state = self.state.lock().map_err(|_| ApiError::internal())?;
            push_record_locked(&mut state, record.clone());
            self.persist_locked(&state);
        }

        let svc = self.clone();
        let site_owned = site_name.to_string();
        let rec_id = record.id;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                match svc.sites.action(&site_owned, "redeploy", None).await {
                    Ok(summary) => {
                        if let Ok(mut state) = svc.state.lock() {
                            if let Some(rec) = state.history.iter_mut().find(|r| r.id == rec_id) {
                                rec.operation_id = Some(summary.operation_id);
                                rec.summary = summary.message.to_string();
                                svc.persist_locked(&state);
                            }
                        }
                        match summary.status {
                            "running" => {
                                if let Some((rec, notify)) = svc.finalize_record(
                                    rec_id,
                                    DeployStatus::Success,
                                    summary.message.to_string(),
                                    Some(summary.operation_id),
                                ) {
                                    svc.notify_if_enabled(rec, notify);
                                }
                            }
                            "pending" => {
                                // Left Running for reconcile_running() to finalize.
                            }
                            _ => {
                                if let Some((rec, notify)) = svc.finalize_record(
                                    rec_id,
                                    DeployStatus::Failed,
                                    summary.message.to_string(),
                                    Some(summary.operation_id),
                                ) {
                                    svc.notify_if_enabled(rec, notify);
                                }
                            }
                        }
                    }
                    Err(err) => {
                        if let Some((rec, notify)) = svc.finalize_record(
                            rec_id,
                            DeployStatus::Failed,
                            err.message,
                            None,
                        ) {
                            svc.notify_if_enabled(rec, notify);
                        }
                    }
                }
            });
        }

        Ok((record, false))
    }

    async fn reconcile_running(self: &Arc<Self>) {
        let running: Vec<(Uuid, String, Option<Uuid>, DateTime<Utc>)> = self
            .state
            .lock()
            .map(|s| {
                s.history
                    .iter()
                    .filter(|r| r.status == DeployStatus::Running)
                    .map(|r| (r.id, r.site.clone(), r.operation_id, r.started_at))
                    .collect()
            })
            .unwrap_or_default();

        for (rec_id, site, op_id, started_at) in running {
            match op_id {
                Some(op_id) => {
                    if let Ok(Some(summary)) = self.sites.operation_summary(&site, op_id) {
                        match summary.status {
                            "running" => {
                                if let Some((rec, notify)) = self.finalize_record(
                                    rec_id,
                                    DeployStatus::Success,
                                    summary.message.to_string(),
                                    Some(op_id),
                                ) {
                                    self.notify_if_enabled(rec, notify);
                                }
                            }
                            "pending" => {}
                            _ => {
                                if let Some((rec, notify)) = self.finalize_record(
                                    rec_id,
                                    DeployStatus::Failed,
                                    summary.message.to_string(),
                                    Some(op_id),
                                ) {
                                    self.notify_if_enabled(rec, notify);
                                }
                            }
                        }
                    }
                }
                None if (Utc::now() - started_at).num_seconds() > MAX_RUNNING_AGE_SECS => {
                    if let Some((rec, notify)) = self.finalize_record(
                        rec_id,
                        DeployStatus::Failed,
                        "Quá thời gian chờ triển khai.".into(),
                        None,
                    ) {
                        self.notify_if_enabled(rec, notify);
                    }
                }
                None => {}
            }
        }
    }

    fn drain_coalesced(self: &Arc<Self>) {
        let candidates: Vec<String> = self
            .pending_coalesce
            .lock()
            .map(|p| p.keys().cloned().collect())
            .unwrap_or_default();
        for site in candidates {
            let busy = self
                .state
                .lock()
                .map(|s| {
                    s.history
                        .iter()
                        .any(|r| r.site == site && r.status == DeployStatus::Running)
                })
                .unwrap_or(true);
            if busy {
                continue;
            }
            let pending = self
                .pending_coalesce
                .lock()
                .ok()
                .and_then(|mut p| p.remove(&site));
            if let Some(p) = pending {
                let _ = self.trigger_deploy(
                    &site,
                    p.trigger,
                    p.commit_sha,
                    p.commit_message,
                    p.commit_author,
                );
            }
        }
    }

    async fn poll_git_repos(self: &Arc<Self>) {
        let Ok(sites) = self.sites.list_configs() else {
            return;
        };
        let now = Utc::now();
        let mut due = Vec::new();
        if let Ok(state) = self.state.lock() {
            for (summary, cfg) in sites {
                let Some(repo_url) = summary.git_repo_url.as_deref() else {
                    continue;
                };
                if summary.status != "running" {
                    continue;
                }
                let Some(dcfg) = state.configs.get(&summary.name) else {
                    continue;
                };
                if dcfg.poll_interval_secs == 0 {
                    continue;
                }
                let elapsed = dcfg
                    .last_polled_at
                    .map(|t| (now - t).num_seconds().max(0) as u64)
                    .unwrap_or(u64::MAX);
                if elapsed >= dcfg.poll_interval_secs {
                    due.push((
                        summary.name,
                        repo_url.to_string(),
                        cfg.codebase.git_branch,
                    ));
                }
            }
        }

        for (site_name, repo_url, branch) in due {
            let sha = fetch_remote_branch_sha(&repo_url, &branch).await;
            let mut should_deploy: Option<String> = None;
            if let Ok(mut state) = self.state.lock() {
                if let Some(dcfg) = state.configs.get_mut(&site_name) {
                    dcfg.last_polled_at = Some(Utc::now());
                    if let Some(sha) = sha {
                        match dcfg.last_polled_commit.as_deref() {
                            None => {
                                dcfg.last_polled_commit = Some(sha);
                            }
                            Some(prev) if prev != sha => {
                                dcfg.last_polled_commit = Some(sha.clone());
                                should_deploy = Some(sha);
                            }
                            Some(_) => {}
                        }
                    }
                    self.persist_locked(&state);
                }
            }
            if let Some(sha) = should_deploy {
                let _ = self.trigger_deploy(
                    &site_name,
                    DeployTrigger::GitPoll,
                    Some(sha),
                    Some(format!("Phát hiện commit mới trên nhánh {branch}")),
                    None,
                );
            }
        }
    }

    fn site_deploy_entry(
        &self,
        summary: &SiteSummary,
        dcfg: Option<&SiteDeployConfig>,
        last_deploy: Option<DeploymentRecord>,
    ) -> Value {
        let primary = self.origin.primary_origin();
        let tunnel_webhook_url = self
            .origin
            .extra_origins()
            .into_iter()
            .next()
            .map(|t| format!("{t}/panel/hooks/deploy/{}", summary.name));
        let default_cfg = SiteDeployConfig {
            webhook_enabled: false,
            webhook_secret: String::new(),
            poll_interval_secs: 0,
            notify_on_deploy: true,
            last_polled_commit: None,
            last_polled_at: None,
        };
        let cfg = dcfg.unwrap_or(&default_cfg);
        serde_json::json!({
            "name": summary.name,
            "hostname": summary.hostname,
            "runtime": summary.runtime,
            "status": summary.status,
            "git_repo_url": summary.git_repo_url,
            "git_branch": summary.git_branch,
            "webhook_enabled": cfg.webhook_enabled,
            "webhook_secret": cfg.webhook_secret,
            "webhook_url": format!("{primary}/panel/hooks/deploy/{}", summary.name),
            "tunnel_webhook_url": tunnel_webhook_url,
            "poll_interval_secs": cfg.poll_interval_secs,
            "notify_on_deploy": cfg.notify_on_deploy,
            "last_polled_commit": cfg.last_polled_commit,
            "last_polled_at": cfg.last_polled_at,
            "last_deploy": last_deploy,
        })
    }
}

async fn fetch_remote_branch_sha(repo_url: &str, branch: &str) -> Option<String> {
    let fut = tokio::process::Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["ls-remote", "--heads", "--", repo_url, branch])
        .output();
    let output = tokio::time::timeout(Duration::from_secs(15), fut)
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let sha = stdout.split_whitespace().next()?;
    if sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(sha.to_ascii_lowercase())
    } else {
        None
    }
}

async fn list_deployments(
    Extension(session): Extension<Session>,
    State(svc): State<Arc<DeployService>>,
) -> Result<Json<Value>, ApiError> {
    let site_list: Vec<_> = svc
        .sites
        .list_configs()?
        .into_iter()
        .filter(|(s, _)| session.can_view_site(&s.name))
        .collect();
    let (configs, history): (BTreeMap<String, SiteDeployConfig>, Vec<DeploymentRecord>) = {
        let state = svc.state.lock().map_err(|_| ApiError::internal())?;
        (
            state.configs.clone(),
            state
                .history
                .iter()
                .filter(|r| session.can_view_site(&r.site))
                .cloned()
                .collect(),
        )
    };

    let mut sites_out = Vec::new();
    let mut webhook_enabled_count = 0usize;
    let mut poll_enabled_count = 0usize;
    for (summary, _) in &site_list {
        let dcfg = configs.get(&summary.name);
        if dcfg.is_some_and(|c| c.webhook_enabled) {
            webhook_enabled_count += 1;
        }
        if dcfg.is_some_and(|c| c.poll_interval_secs > 0) {
            poll_enabled_count += 1;
        }
        let last_deploy = history.iter().find(|r| r.site == summary.name).cloned();
        let mut entry = svc.site_deploy_entry(summary, dcfg, last_deploy);
        if !session.can_write() {
            entry["webhook_secret"] = Value::String(String::new());
        }
        sites_out.push(entry);
    }

    let running_count = history
        .iter()
        .filter(|r| r.status == DeployStatus::Running)
        .count();
    let success_count = history
        .iter()
        .filter(|r| r.status == DeployStatus::Success)
        .count();
    let failed_count = history
        .iter()
        .filter(|r| r.status == DeployStatus::Failed)
        .count();

    Ok(Json(serde_json::json!({
        "sites": sites_out,
        "history": history,
        "stats": {
            "total_sites": site_list.len(),
            "webhook_enabled": webhook_enabled_count,
            "poll_enabled": poll_enabled_count,
            "running": running_count,
            "success": success_count,
            "failed": failed_count,
            "total_deploys": history.len(),
        }
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateDeployConfigBody {
    site: String,
    webhook_enabled: Option<bool>,
    poll_interval_secs: Option<u64>,
    notify_on_deploy: Option<bool>,
    #[serde(default)]
    rotate_secret: bool,
}

async fn update_deploy_config(
    Extension(session): Extension<Session>,
    State(svc): State<Arc<DeployService>>,
    body: Result<Json<UpdateDeployConfigBody>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    session.require_site_write(&req.site)?;
    let site_summary = svc
        .sites
        .list_configs()?
        .into_iter()
        .map(|(s, _)| s)
        .find(|s| s.name == req.site)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Không tìm thấy website."))?;
    if site_summary.git_repo_url.is_none() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Website này chưa gắn kho mã nguồn Git.",
        ));
    }
    if let Some(interval) = req.poll_interval_secs {
        if !ALLOWED_POLL_INTERVALS.contains(&interval) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "Chu kỳ Git Auto-Poll cần là 0, 60, 300, 900 hoặc 1800 giây.",
            ));
        }
    }

    let (updated_cfg, last_deploy) = {
        let mut state = svc.state.lock().map_err(|_| ApiError::internal())?;
        let cfg = state
            .configs
            .entry(req.site.clone())
            .or_insert_with(SiteDeployConfig::new_default);
        if cfg.webhook_secret.is_empty() || req.rotate_secret {
            cfg.webhook_secret = generate_webhook_secret();
        }
        if let Some(enabled) = req.webhook_enabled {
            cfg.webhook_enabled = enabled;
        }
        if let Some(interval) = req.poll_interval_secs {
            if cfg.poll_interval_secs != interval {
                cfg.poll_interval_secs = interval;
                if interval == 0 {
                    cfg.last_polled_at = None;
                }
            }
        }
        if let Some(notify) = req.notify_on_deploy {
            cfg.notify_on_deploy = notify;
        }
        let copy = cfg.clone();
        let last = state
            .history
            .iter()
            .find(|r| r.site == req.site)
            .cloned();
        save_store(&svc.data_dir, &state)
            .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        (copy, last)
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "message": if req.rotate_secret {
            "Đã tạo lại Webhook Secret và lưu cấu hình."
        } else {
            "Đã lưu cấu hình Git Auto-Deploy."
        },
        "site": svc.site_deploy_entry(&site_summary, Some(&updated_cfg), last_deploy),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TriggerDeployBody {
    site: String,
    commit_message: Option<String>,
}

async fn manual_trigger_deploy(
    Extension(session): Extension<Session>,
    State(svc): State<Arc<DeployService>>,
    headers: HeaderMap,
    body: Result<Json<TriggerDeployBody>, JsonRejection>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let Json(req) = body?;
    session.require_site_write(&req.site)?;
    let msg = req
        .commit_message
        .as_deref()
        .and_then(|m| sanitize_line(m, 200));
    let (record, queued_after_current) =
        svc.trigger_deploy(&req.site, DeployTrigger::Manual, None, msg, None)?;
    audit::record(
        &svc.data_dir,
        session.username(),
        audit::role_str(session.access.role),
        "deploy_trigger",
        &req.site,
        &audit::client_ip(&headers),
        true,
        if queued_after_current {
            "Đã xếp hàng triển khai thủ công"
        } else {
            "Đã bắt đầu triển khai thủ công"
        },
    );
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "ok": true,
            "queued_after_current": queued_after_current,
            "deployment": record,
        })),
    ))
}

async fn get_deployment_log(
    Extension(session): Extension<Session>,
    State(svc): State<Arc<DeployService>>,
    Path(id_raw): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let id = Uuid::parse_str(&id_raw)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Mã bản triển khai không hợp lệ."))?;
    let snapshot = {
        let state = svc.state.lock().map_err(|_| ApiError::internal())?;
        state
            .history
            .iter()
            .find(|r| r.id == id)
            .cloned()
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Không tìm thấy lượt triển khai."))?
    };
    session.require_site_read(&snapshot.site)?;
    let mut build_log = snapshot.build_log.clone();
    if build_log.is_none() {
        if let Some(op_id) = snapshot.operation_id {
            build_log = svc.capture_operation_log(snapshot.id, op_id).await;
        }
    }
    Ok(Json(serde_json::json!({
        "id": snapshot.id,
        "site": snapshot.site,
        "trigger": snapshot.trigger,
        "branch": snapshot.branch,
        "commit_sha": snapshot.commit_sha,
        "status": snapshot.status,
        "summary": snapshot.summary,
        "started_at": snapshot.started_at,
        "finished_at": snapshot.finished_at,
        "duration_ms": snapshot.duration_ms,
        "build_log": build_log,
    })))
}

async fn list_site_releases(
    Extension(session): Extension<Session>,
    State(svc): State<Arc<DeployService>>,
    Path(site_name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    session.require_site_read(&site_name)?;
    if !mpn_protocol::site::is_valid_site_name(&site_name) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "Tên site không hợp lệ."));
    }
    let (owner_id, site) = svc.sites.site_config(&site_name)?;
    let data = crate::root_rpc::call_data(
        &svc.root_socket,
        &mpn_protocol::RootRequest::ListSiteReleases {
            site,
            owner_id: Some(owner_id),
        },
        10,
    )
    .await?;
    Ok(Json(serde_json::json!({
        "site": site_name,
        "releases": data.get("releases").cloned().unwrap_or_else(|| Value::Array(vec![])),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RollbackBody {
    site: String,
    generation: String,
}

async fn rollback_site_release(
    Extension(session): Extension<Session>,
    State(svc): State<Arc<DeployService>>,
    headers: HeaderMap,
    body: Result<Json<RollbackBody>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    session.require_site_write(&req.site)?;
    if !mpn_protocol::site::is_valid_site_name(&req.site) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "Tên site không hợp lệ."));
    }
    if Uuid::parse_str(&req.generation)
        .map(|id| id.to_string() != req.generation)
        .unwrap_or(true)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Mã bản phát hành (generation) không hợp lệ.",
        ));
    }
    let (owner_id, site) = svc.sites.site_config(&req.site)?;
    let started_at = Utc::now();
    let rpc = mpn_agent::root_client::call_root(
        &svc.root_socket,
        &mpn_protocol::RootRequest::RollbackSiteRelease {
            site: site.clone(),
            generation: req.generation.clone(),
            owner_id: Some(owner_id),
        },
        Duration::from_secs(90),
    )
    .await;
    let finished_at = Utc::now();
    let duration_ms = (finished_at - started_at).num_milliseconds().max(0) as u64;
    let ip = audit::client_ip(&headers);
    let role = audit::role_str(session.access.role);

    match rpc {
        Ok(resp) => {
            let log_text = if resp.logs.is_empty() {
                Some(resp.message.clone())
            } else {
                Some(resp.logs.join("\n"))
            };
            let record = DeploymentRecord {
                id: Uuid::new_v4(),
                site: req.site.clone(),
                operation_id: None,
                trigger: DeployTrigger::Rollback,
                branch: site.codebase.git_branch.clone(),
                commit_sha: Some(req.generation[..req.generation.len().min(7)].to_string()),
                commit_message: Some(format!(
                    "Rollback về release {}",
                    &req.generation[..req.generation.len().min(8)]
                )),
                commit_author: Some(session.username().to_string()),
                status: if resp.ok {
                    DeployStatus::Success
                } else {
                    DeployStatus::Failed
                },
                summary: resp.message.clone(),
                started_at,
                finished_at: Some(finished_at),
                duration_ms: Some(duration_ms),
                build_log: log_text,
            };
            if let Ok(mut state) = svc.state.lock() {
                push_record_locked(&mut state, record.clone());
                svc.persist_locked(&state);
            }
            audit::record(
                &svc.data_dir,
                session.username(),
                role,
                "deploy_rollback",
                &req.site,
                &ip,
                resp.ok,
                &resp.message,
            );
            if !resp.ok {
                return Err(ApiError::new(StatusCode::BAD_GATEWAY, resp.message));
            }
            Ok(Json(serde_json::json!({
                "ok": true,
                "message": resp.message,
                "deployment": record,
            })))
        }
        Err(err) => {
            audit::record(
                &svc.data_dir,
                session.username(),
                role,
                "deploy_rollback",
                &req.site,
                &ip,
                false,
                &err,
            );
            Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("Không thể rollback website: {err}"),
            ))
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeployKeyBody {
    #[serde(default)]
    rotate: bool,
}

async fn get_deploy_key(
    Extension(session): Extension<Session>,
    State(svc): State<Arc<DeployService>>,
    Path(site_name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    session.require_site_read(&site_name)?;
    if !mpn_protocol::site::is_valid_site_name(&site_name) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "Tên site không hợp lệ."));
    }
    let (owner_id, site) = svc.sites.site_config(&site_name)?;
    let data = crate::root_rpc::call_data(
        &svc.root_socket,
        &mpn_protocol::RootRequest::SiteDeployKey {
            site,
            owner_id: Some(owner_id),
            generate: false,
            rotate: false,
        },
        10,
    )
    .await?;
    Ok(Json(data))
}

async fn generate_deploy_key(
    Extension(session): Extension<Session>,
    State(svc): State<Arc<DeployService>>,
    Path(site_name): Path<String>,
    body: Result<Json<DeployKeyBody>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    session.require_site_write(&site_name)?;
    if !mpn_protocol::site::is_valid_site_name(&site_name) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "Tên site không hợp lệ."));
    }
    let Json(req) = body?;
    let (owner_id, site) = svc.sites.site_config(&site_name)?;
    let data = crate::root_rpc::call_data(
        &svc.root_socket,
        &mpn_protocol::RootRequest::SiteDeployKey {
            site,
            owner_id: Some(owner_id),
            generate: true,
            rotate: req.rotate,
        },
        15,
    )
    .await?;
    Ok(Json(data))
}

use axum::response::IntoResponse;

async fn receive_webhook(
    State(svc): State<Arc<DeployService>>,
    Path(site_name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    if !mpn_protocol::site::is_valid_site_name(&site_name) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "site_not_found" })),
        )
            .into_response();
    }
    let client_ip = audit::client_ip(&headers);
    if !svc.webhook_limiter.allow(
        &format!("wh:{client_ip}|{site_name}"),
        WEBHOOK_IP_SITE_LIMIT,
        Duration::from_secs(60),
    ) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(axum::http::header::RETRY_AFTER, "60")],
            Json(serde_json::json!({
                "ok": false,
                "error": "rate_limited",
                "message": "Quá nhiều webhook trong 1 phút. Vui lòng thử lại sau."
            })),
        )
            .into_response();
    }
    let Ok((_, site_cfg)) = svc.sites.site_config(&site_name) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "site_not_found" })),
        )
            .into_response();
    };
    if !site_cfg.uses_git_source() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "not_git_site" })),
        )
            .into_response();
    }
    let secret = {
        let Ok(state) = svc.state.lock() else {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "ok": false, "error": "state_error" })),
            )
                .into_response();
        };
        let Some(dcfg) = state.configs.get(&site_name) else {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "ok": false, "error": "webhook_disabled" })),
            )
                .into_response();
        };
        if !dcfg.webhook_enabled || dcfg.webhook_secret.is_empty() {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "ok": false, "error": "webhook_disabled" })),
            )
                .into_response();
        }
        dcfg.webhook_secret.clone()
    };

    match verify_and_parse_webhook(&secret, &headers, &body, &site_cfg.codebase.git_branch) {
        WebhookOutcome::Unauthorized => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "invalid_signature" })),
        )
            .into_response(),
        WebhookOutcome::Ping(provider) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "pong": true, "provider": provider })),
        )
            .into_response(),
        WebhookOutcome::Ignored(reason) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "ignored": true, "reason": reason })),
        )
            .into_response(),
        WebhookOutcome::Trigger {
            trigger,
            branch,
            commit_sha,
            commit_message,
            commit_author,
        } => {
            if let Some(sha) = commit_sha.clone() {
                if let Ok(mut state) = svc.state.lock() {
                    if let Some(dcfg) = state.configs.get_mut(&site_name) {
                        dcfg.last_polled_commit = Some(sha);
                        svc.persist_locked(&state);
                    }
                }
            }
            match svc.trigger_deploy(
                &site_name,
                trigger,
                commit_sha,
                commit_message,
                commit_author,
            ) {
                Ok((record, queued_after_current)) => (
                    StatusCode::ACCEPTED,
                    Json(serde_json::json!({
                        "ok": true,
                        "site": site_name,
                        "branch": branch,
                        "queued_after_current": queued_after_current,
                        "deployment_id": record.id,
                        "status": record.status,
                    })),
                )
                    .into_response(),
                Err(err) => (
                    err.status,
                    Json(serde_json::json!({ "ok": false, "error": "trigger_failed", "message": err.message() })),
                )
                    .into_response(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use mpn_protocol::{IsolationEngine, RuntimeConfig, SiteConfig, SslMode};

    fn sign_sha256(secret: &str, body: &[u8]) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        hex::encode(hmac::sign(&key, body).as_ref())
    }

    fn git_site(name: &str, host: &str) -> SiteConfig {
        let user = format!("site_{}", name.replace('-', "_"));
        SiteConfig {
            name: name.into(),
            system_user: user.clone(),
            root_dir: format!("/home/{user}/www"),
            hostnames: vec![host.into()],
            runtime: RuntimeConfig::Static { spa_fallback: true },
            isolation: IsolationEngine::NativeSystemd,
            codebase: mpn_protocol::CodebaseConfig {
                git_repo_url: Some("https://github.com/org/repo.git".into()),
                git_branch: "main".into(),
                post_deploy_script: None,
                current_commit: None,
            },
            ssl_mode: SslMode::None,
            speed_boost: false,
            custom_vhost: None,
            waf_mode: mpn_protocol::WafMode::Off,
            nginx_options: Default::default(),
        }
    }

    #[test]
    fn verifies_github_push_ping_deleted_and_branch_mismatch() {
        let secret = "super-secret-hex-key";
        let payload = br#"{"ref":"refs/heads/main","after":"0123456789abcdef0123456789abcdef01234567","head_commit":{"id":"0123456789abcdef0123456789abcdef01234567","message":"feat: ship v2\nbody","author":{"name":"Hoai"}}}"#;
        let sig = format!("sha256={}", sign_sha256(secret, payload));

        let mut h = HeaderMap::new();
        h.insert("x-hub-signature-256", HeaderValue::from_str(&sig).unwrap());
        h.insert("x-github-event", HeaderValue::from_static("push"));

        let out = verify_and_parse_webhook(secret, &h, payload, "main");
        match out {
            WebhookOutcome::Trigger {
                trigger,
                branch,
                commit_sha,
                commit_message,
                commit_author,
            } => {
                assert_eq!(trigger, DeployTrigger::GithubWebhook);
                assert_eq!(branch, "main");
                assert_eq!(
                    commit_sha.as_deref(),
                    Some("0123456789abcdef0123456789abcdef01234567")
                );
                assert_eq!(commit_message.as_deref(), Some("feat: ship v2"));
                assert_eq!(commit_author.as_deref(), Some("Hoai"));
            }
            other => panic!("expected trigger, got {other:?}"),
        }

        // Invalid signature
        let mut bad_h = HeaderMap::new();
        bad_h.insert(
            "x-hub-signature-256",
            HeaderValue::from_static("sha256=deadbeef"),
        );
        bad_h.insert("x-github-event", HeaderValue::from_static("push"));
        assert_eq!(
            verify_and_parse_webhook(secret, &bad_h, payload, "main"),
            WebhookOutcome::Unauthorized
        );

        // Wrong branch
        assert_eq!(
            verify_and_parse_webhook(secret, &h, payload, "production"),
            WebhookOutcome::Ignored("branch_mismatch")
        );

        // Ping event
        let mut ping_h = HeaderMap::new();
        let ping_body = br#"{"zen":"hello"}"#;
        ping_h.insert(
            "x-hub-signature-256",
            HeaderValue::from_str(&format!("sha256={}", sign_sha256(secret, ping_body))).unwrap(),
        );
        ping_h.insert("x-github-event", HeaderValue::from_static("ping"));
        assert_eq!(
            verify_and_parse_webhook(secret, &ping_h, ping_body, "main"),
            WebhookOutcome::Ping("github")
        );

        // Deleted branch
        let del_body = br#"{"ref":"refs/heads/main","deleted":true}"#;
        let mut del_h = HeaderMap::new();
        del_h.insert(
            "x-hub-signature-256",
            HeaderValue::from_str(&format!("sha256={}", sign_sha256(secret, del_body))).unwrap(),
        );
        del_h.insert("x-github-event", HeaderValue::from_static("push"));
        assert_eq!(
            verify_and_parse_webhook(secret, &del_h, del_body, "main"),
            WebhookOutcome::Ignored("branch_deleted")
        );
    }

    #[test]
    fn verifies_gitlab_gitea_and_generic_webhooks() {
        let secret = "my-token-1234";

        // GitLab
        let gl_body = br#"{"ref":"refs/heads/main","after":"abcdef1234567890","user_name":"alice","commits":[{"id":"abcdef1234567890","message":"gl fix","author":{"name":"Alice"}}]}"#;
        let mut gl_h = HeaderMap::new();
        gl_h.insert("x-gitlab-token", HeaderValue::from_static(secret));
        gl_h.insert("x-gitlab-event", HeaderValue::from_static("Push Hook"));
        match verify_and_parse_webhook(secret, &gl_h, gl_body, "main") {
            WebhookOutcome::Trigger {
                trigger,
                commit_author,
                ..
            } => {
                assert_eq!(trigger, DeployTrigger::GitlabWebhook);
                assert_eq!(commit_author.as_deref(), Some("Alice"));
            }
            other => panic!("expected gitlab trigger, got {other:?}"),
        }

        // Gitea
        let mut gt_h = HeaderMap::new();
        gt_h.insert(
            "x-gitea-signature",
            HeaderValue::from_str(&sign_sha256(secret, gl_body)).unwrap(),
        );
        gt_h.insert("x-gitea-event", HeaderValue::from_static("push"));
        assert!(matches!(
            verify_and_parse_webhook(secret, &gt_h, gl_body, "main"),
            WebhookOutcome::Trigger {
                trigger: DeployTrigger::GiteaWebhook,
                ..
            }
        ));

        // Generic Bearer
        let gen_body = br#"{"branch":"main","commit_sha":"1234567abcdef","commit_message":"ci build","author":"ci"}"#;
        let mut gen_h = HeaderMap::new();
        gen_h.insert(
            "authorization",
            HeaderValue::from_static("Bearer my-token-1234"),
        );
        assert!(matches!(
            verify_and_parse_webhook(secret, &gen_h, gen_body, "main"),
            WebhookOutcome::Trigger {
                trigger: DeployTrigger::GenericWebhook,
                ..
            }
        ));

        // Generic wrong bearer
        let mut bad_gen = HeaderMap::new();
        bad_gen.insert("authorization", HeaderValue::from_static("Bearer wrong"));
        assert_eq!(
            verify_and_parse_webhook(secret, &bad_gen, gen_body, "main"),
            WebhookOutcome::Unauthorized
        );
    }

    #[tokio::test]
    async fn config_persistence_secret_rotation_and_coalesce() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("root.sock").to_str().unwrap().to_owned();
        let sites = Arc::new(
            SiteManager::new(
                dir.path().join("data"),
                socket.clone(),
                "panel.example.com".into(),
                443,
            )
            .unwrap(),
        );
        let origin = Arc::new(ManagementOrigin::parse("https://panel.example.com").unwrap());
        let _ = sites.create(git_site("demo", "demo.example.com"), None).await;

        let svc = DeployService::new(sites.clone(), origin.clone(), socket);

        // Enable webhook and rotate secret
        let res = update_deploy_config(
            Extension(Session::test_admin()),
            State(svc.clone()),
            Ok(Json(UpdateDeployConfigBody {
                site: "demo".into(),
                webhook_enabled: Some(true),
                poll_interval_secs: Some(300),
                notify_on_deploy: Some(true),
                rotate_secret: true,
            })),
        )
        .await
        .unwrap();
        let secret1 = res.0["site"]["webhook_secret"].as_str().unwrap().to_string();
        assert_eq!(secret1.len(), 64);
        assert_eq!(res.0["site"]["webhook_enabled"], true);
        assert_eq!(res.0["site"]["poll_interval_secs"], 300);

        // Reload from disk verifies atomic persistence
        let reloaded = load_deployments_readonly(sites.state_dir());
        assert_eq!(reloaded.configs["demo"].webhook_secret, secret1);

        // Rotate again produces a different secret
        let res2 = update_deploy_config(
            Extension(Session::test_admin()),
            State(svc.clone()),
            Ok(Json(UpdateDeployConfigBody {
                site: "demo".into(),
                webhook_enabled: None,
                poll_interval_secs: None,
                notify_on_deploy: None,
                rotate_secret: true,
            })),
        )
        .await
        .unwrap();
        let secret2 = res2.0["site"]["webhook_secret"].as_str().unwrap().to_string();
        assert_ne!(secret1, secret2);

        // Coalescing queue when a Running record exists for the site
        {
            let mut state = svc.state.lock().unwrap();
            push_record_locked(
                &mut state,
                DeploymentRecord {
                    id: Uuid::new_v4(),
                    site: "demo".into(),
                    operation_id: None,
                    trigger: DeployTrigger::GithubWebhook,
                    branch: "main".into(),
                    commit_sha: Some("1111111".into()),
                    commit_message: Some("first".into()),
                    commit_author: None,
                    status: DeployStatus::Running,
                    summary: "running".into(),
                    started_at: Utc::now(),
                    finished_at: None,
                    duration_ms: None,
                    build_log: None,
                },
            );
        }
        let (queued, coalesced) = svc
            .trigger_deploy(
                "demo",
                DeployTrigger::GithubWebhook,
                Some("2222222".into()),
                Some("second".into()),
                Some("dev".into()),
            )
            .unwrap();
        assert!(coalesced);
        assert_eq!(queued.status, DeployStatus::Queued);
        assert!(svc.pending_coalesce.lock().unwrap().contains_key("demo"));

        // Invalid webhook signature returns 401
        let resp = receive_webhook(
            State(svc.clone()),
            Path("demo".into()),
            HeaderMap::new(),
            Bytes::from_static(b"{}"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Valid GitHub ping returns 200 pong
        let ping_body = br#"{"zen":"ok"}"#;
        let mut h = HeaderMap::new();
        h.insert(
            "x-hub-signature-256",
            HeaderValue::from_str(&format!("sha256={}", sign_sha256(&secret2, ping_body))).unwrap(),
        );
        h.insert("x-github-event", HeaderValue::from_static("ping"));
        let resp = receive_webhook(
            State(svc.clone()),
            Path("demo".into()),
            h.clone(),
            Bytes::from_static(ping_body),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(json["pong"], true);

        // Rate limit: 20 total allowed (2 already sent above), 21st returns 429
        for _ in 2..WEBHOOK_IP_SITE_LIMIT {
            let r = receive_webhook(
                State(svc.clone()),
                Path("demo".into()),
                h.clone(),
                Bytes::from_static(ping_body),
            )
            .await;
            assert_eq!(r.status(), StatusCode::OK);
        }
        let limited = receive_webhook(
            State(svc),
            Path("demo".into()),
            h,
            Bytes::from_static(ping_body),
        )
        .await;
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.headers().get("retry-after").unwrap(), "60");
    }

    #[tokio::test]
    async fn deployment_log_enforces_site_rbac() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("root.sock").to_str().unwrap().to_owned();
        let sites = Arc::new(
            SiteManager::new(
                dir.path().join("data"),
                socket.clone(),
                "panel.example.com".into(),
                443,
            )
            .unwrap(),
        );
        let origin = Arc::new(ManagementOrigin::parse("https://panel.example.com").unwrap());
        let _ = sites.create(git_site("shop", "shop.example.com"), None).await;
        let svc = DeployService::new(sites, origin, socket);
        let rec_id = Uuid::new_v4();
        {
            let mut state = svc.state.lock().unwrap();
            push_record_locked(
                &mut state,
                DeploymentRecord {
                    id: rec_id,
                    site: "shop".into(),
                    operation_id: None,
                    trigger: DeployTrigger::Manual,
                    branch: "main".into(),
                    commit_sha: Some("abcdef1".into()),
                    commit_message: None,
                    commit_author: None,
                    status: DeployStatus::Success,
                    summary: "OK".into(),
                    started_at: Utc::now(),
                    finished_at: Some(Utc::now()),
                    duration_ms: Some(1200),
                    build_log: Some("step 1 ok\nstep 2 ok".into()),
                },
            );
        }

        // Admin can read
        let ok = get_deployment_log(
            Extension(Session::test_admin()),
            State(svc.clone()),
            Path(rec_id.to_string()),
        )
        .await
        .unwrap();
        assert_eq!(ok.0["build_log"], "step 1 ok\nstep 2 ok");

        // Sub-user without access to `shop` gets 403
        let denied_session = Session::test_with_role(
            "viewer1",
            crate::users::UserRole::Viewer,
            vec!["other-site".into()],
            vec![],
        );
        let err = get_deployment_log(
            Extension(denied_session),
            State(svc),
            Path(rec_id.to_string()),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
    }
}
