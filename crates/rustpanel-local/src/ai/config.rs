//! Persistent BYOK configuration, provider routing presets, and VPS Incident Memory (`ai-config.json`, `ai-memory.json`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use url::Url;
use uuid::Uuid;

const CONFIG_FILE: &str = "ai-config.json";
const MEMORY_FILE: &str = "ai-memory.json";
const AUDIT_FILE: &str = "ai-audit.json";
const WATCHDOG_STATE_FILE: &str = "ai-watchdog-state.json";
const MAX_STATE_BYTES: u64 = 1024 * 1024;
const MAX_MEMORY_ITEMS: usize = 60;
const MAX_AUDIT_ITEMS: usize = 120;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiMode {
    Plan,
    #[default]
    Guarded,
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProviderKind {
    Anthropic,
    Openai,
    Gemini,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiProviderConfig {
    pub id: String,
    pub name: String,
    pub kind: AiProviderKind,
    pub model: String,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_key: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_priority")]
    pub priority: u8,
}

fn default_true() -> bool {
    true
}

fn default_priority() -> u8 {
    10
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiUsage {
    pub month: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub requests: u64,
}

fn default_monthly_token_limit() -> u64 {
    2_000_000
}

fn default_interval_secs() -> u64 {
    180
}
fn default_risk_threshold() -> u8 {
    45
}
fn default_cpu_alert() -> u8 {
    90
}
fn default_ram_alert() -> u8 {
    90
}
fn default_disk_alert() -> u8 {
    85
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WatchdogConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
    #[serde(default = "default_risk_threshold")]
    pub risk_threshold: u8,
    #[serde(default)]
    pub auto_block_attackers: bool,
    #[serde(default)]
    pub auto_heal_sites: bool,
    #[serde(default = "default_cpu_alert")]
    pub cpu_alert_percent: u8,
    #[serde(default = "default_ram_alert")]
    pub ram_alert_percent: u8,
    #[serde(default = "default_disk_alert")]
    pub disk_alert_percent: u8,
    #[serde(default)]
    pub daily_digest_hour_utc: Option<u8>,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: default_interval_secs(),
            risk_threshold: default_risk_threshold(),
            auto_block_attackers: false,
            auto_heal_sites: false,
            cpu_alert_percent: default_cpu_alert(),
            ram_alert_percent: default_ram_alert(),
            disk_alert_percent: default_disk_alert(),
            daily_digest_hour_utc: None,
        }
    }
}

impl WatchdogConfig {
    pub fn sanitized(mut self) -> Result<Self, String> {
        self.interval_secs = self.interval_secs.clamp(60, 3600);
        self.risk_threshold = self.risk_threshold.clamp(15, 100);
        self.cpu_alert_percent = self.cpu_alert_percent.clamp(50, 99);
        self.ram_alert_percent = self.ram_alert_percent.clamp(50, 99);
        self.disk_alert_percent = self.disk_alert_percent.clamp(50, 99);
        if let Some(h) = self.daily_digest_hour_utc {
            if h > 23 {
                return Err("Giờ gửi báo cáo hằng ngày (UTC) phải từ 0 đến 23.".into());
            }
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WatchdogStatus {
    pub running: bool,
    pub last_scan_at: Option<DateTime<Utc>>,
    pub next_scan_at: Option<DateTime<Utc>>,
    pub last_risk_score: u8,
    pub last_status: String,
    pub last_summary: String,
    pub last_ai_diagnosis: Option<String>,
    pub total_scans: u64,
    pub total_ai_wakeups: u64,
    pub total_auto_blocks: u64,
    pub total_auto_heals: u64,
    pub last_digest_date: Option<String>,
    #[serde(default)]
    pub recent_findings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: AiMode,
    #[serde(default = "default_true")]
    pub allow_log_reading: bool,
    #[serde(default)]
    pub fast_provider_id: Option<String>,
    #[serde(default)]
    pub deep_provider_id: Option<String>,
    #[serde(default)]
    pub providers: Vec<AiProviderConfig>,
    #[serde(default)]
    pub alert_webhook_url: Option<String>,
    #[serde(default)]
    pub telegram_bot_token: String,
    #[serde(default)]
    pub telegram_chat_id: String,
    #[serde(default)]
    pub usage: AiUsage,
    #[serde(default = "default_monthly_token_limit")]
    pub monthly_token_limit: u64,
    #[serde(default)]
    pub watchdog: WatchdogConfig,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: AiMode::Guarded,
            allow_log_reading: true,
            fast_provider_id: None,
            deep_provider_id: None,
            providers: Vec::new(),
            alert_webhook_url: None,
            telegram_bot_token: String::new(),
            telegram_chat_id: String::new(),
            usage: AiUsage::default(),
            monthly_token_limit: default_monthly_token_limit(),
            watchdog: WatchdogConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicProviderConfig {
    pub id: String,
    pub name: String,
    pub kind: AiProviderKind,
    pub model: String,
    pub base_url: Option<String>,
    pub has_api_key: bool,
    pub api_key_hint: String,
    pub enabled: bool,
    pub priority: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicAiConfig {
    pub enabled: bool,
    pub mode: AiMode,
    pub allow_log_reading: bool,
    pub fast_provider_id: Option<String>,
    pub deep_provider_id: Option<String>,
    pub providers: Vec<PublicProviderConfig>,
    pub alert_webhook_url: Option<String>,
    pub has_telegram_token: bool,
    pub telegram_chat_id: String,
    pub usage: AiUsage,
    pub monthly_token_limit: u64,
    pub watchdog: WatchdogConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderUpdateInput {
    pub id: String,
    pub name: String,
    pub kind: AiProviderKind,
    pub model: String,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub clear_api_key: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_priority")]
    pub priority: u8,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiConfigUpdate {
    pub enabled: bool,
    pub mode: AiMode,
    #[serde(default = "default_true")]
    pub allow_log_reading: bool,
    #[serde(default)]
    pub fast_provider_id: Option<String>,
    #[serde(default)]
    pub deep_provider_id: Option<String>,
    #[serde(default)]
    pub providers: Vec<ProviderUpdateInput>,
    #[serde(default)]
    pub alert_webhook_url: Option<String>,
    #[serde(default)]
    pub telegram_bot_token: Option<String>,
    #[serde(default)]
    pub clear_telegram_token: bool,
    #[serde(default)]
    pub telegram_chat_id: String,
    #[serde(default)]
    pub monthly_token_limit: Option<u64>,
    #[serde(default)]
    pub watchdog: Option<WatchdogConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentNote {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub severity: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiAuditEntry {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub tier: String,
    pub action: String,
    pub target: String,
    pub summary: String,
    pub ok: bool,
    pub detail: String,
}

pub fn mask_secret_hint(secret: &str) -> String {
    let s = secret.trim();
    if s.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 8 {
        return "••••••••".to_string();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

pub fn is_local_http_url(url: &Url) -> bool {
    url.scheme() == "http"
        && matches!(
            url.host_str(),
            Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
        )
}

pub fn validate_endpoint_url(raw: &str, allow_local_http: bool) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err("URL endpoint không hợp lệ.".into());
    }
    let parsed = Url::parse(trimmed).map_err(|_| "URL endpoint không đúng định dạng.".to_string())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL endpoint không được chứa thông tin đăng nhập.".into());
    }
    let host = parsed.host_str().unwrap_or("");
    if host.is_empty() || host == "169.254.169.254" || host == "metadata.google.internal" {
        return Err("Host của URL endpoint không được phép.".into());
    }
    let ok_scheme = parsed.scheme() == "https" || (allow_local_http && is_local_http_url(&parsed));
    if !ok_scheme {
        return Err(if allow_local_http {
            "URL provider phải dùng HTTPS hoặc http://127.0.0.1 / http://localhost cho Ollama/vLLM.".into()
        } else {
            "URL webhook cảnh báo phải dùng HTTPS.".into()
        });
    }
    Ok(trimmed.to_string())
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

pub fn merge_config(existing: &AiConfig, update: AiConfigUpdate) -> Result<AiConfig, String> {
    if update.providers.len() > 16 {
        return Err("Chỉ cấu hình tối đa 16 AI provider.".into());
    }
    let alert_webhook_url = match update.alert_webhook_url.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(url) => Some(validate_endpoint_url(url, false)?),
    };
    let telegram_bot_token = if update.clear_telegram_token {
        String::new()
    } else if let Some(tok) = update
        .telegram_bot_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if tok.len() > 256 || tok.chars().any(char::is_control) {
            return Err("Telegram bot token không hợp lệ.".into());
        }
        tok.to_string()
    } else {
        existing.telegram_bot_token.clone()
    };
    let telegram_chat_id = update.telegram_chat_id.trim().to_string();
    if telegram_chat_id.len() > 64 || telegram_chat_id.chars().any(char::is_control) {
        return Err("Telegram chat ID không hợp lệ.".into());
    }

    let mut seen_ids = std::collections::BTreeSet::new();
    let mut providers = Vec::with_capacity(update.providers.len());
    for item in update.providers {
        let id = item.id.trim().to_ascii_lowercase();
        if !valid_id(&id) || !seen_ids.insert(id.clone()) {
            return Err(format!("ID provider '{}' không hợp lệ hoặc bị trùng.", item.id));
        }
        let name = item.name.trim().to_string();
        let model = item.model.trim().to_string();
        if name.is_empty() || name.len() > 64 || model.is_empty() || model.len() > 128 {
            return Err("Tên hiển thị và tên model không được trống hoặc quá dài.".into());
        }
        if model.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err("Tên model không được chứa khoảng trắng.".into());
        }
        let base_url = match item.base_url.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(url) => Some(validate_endpoint_url(url, true)?),
        };
        let prev_key = existing
            .providers
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.api_key.clone())
            .unwrap_or_default();
        let api_key = if item.clear_api_key {
            String::new()
        } else if let Some(k) = item
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if k.len() > 512 || k.chars().any(char::is_control) {
                return Err("API key chứa ký tự không hợp lệ.".into());
            }
            k.to_string()
        } else {
            prev_key
        };
        providers.push(AiProviderConfig {
            id,
            name,
            kind: item.kind,
            model,
            base_url,
            api_key,
            enabled: item.enabled,
            priority: item.priority,
        });
    }

    let watchdog = match update.watchdog {
        Some(w) => w.sanitized()?,
        None => existing.watchdog.clone(),
    };

    Ok(AiConfig {
        enabled: update.enabled,
        mode: update.mode,
        allow_log_reading: update.allow_log_reading,
        fast_provider_id: update
            .fast_provider_id
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && seen_ids.contains(s)),
        deep_provider_id: update
            .deep_provider_id
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && seen_ids.contains(s)),
        providers,
        alert_webhook_url,
        telegram_bot_token,
        telegram_chat_id,
        usage: existing.usage.clone(),
        monthly_token_limit: update
            .monthly_token_limit
            .unwrap_or(existing.monthly_token_limit),
        watchdog,
    })
}

pub fn to_public_config(cfg: &AiConfig) -> PublicAiConfig {
    PublicAiConfig {
        enabled: cfg.enabled,
        mode: cfg.mode,
        allow_log_reading: cfg.allow_log_reading,
        fast_provider_id: cfg.fast_provider_id.clone(),
        deep_provider_id: cfg.deep_provider_id.clone(),
        providers: cfg
            .providers
            .iter()
            .map(|p| PublicProviderConfig {
                id: p.id.clone(),
                name: p.name.clone(),
                kind: p.kind,
                model: p.model.clone(),
                base_url: p.base_url.clone(),
                has_api_key: !p.api_key.is_empty(),
                api_key_hint: mask_secret_hint(&p.api_key),
                enabled: p.enabled,
                priority: p.priority,
            })
            .collect(),
        alert_webhook_url: cfg.alert_webhook_url.clone(),
        has_telegram_token: !cfg.telegram_bot_token.is_empty(),
        telegram_chat_id: cfg.telegram_chat_id.clone(),
        usage: cfg.usage.clone(),
        monthly_token_limit: cfg.monthly_token_limit,
        watchdog: cfg.watchdog.clone(),
    }
}

fn read_json_private<T: for<'de> Deserialize<'de> + Default>(path: &Path) -> Result<T, String> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(T::default()),
        Err(e) => return Err(format!("Không đọc được {}: {e}", path.display())),
    };
    let md = file.metadata().map_err(|e| e.to_string())?;
    if !md.is_file() || md.len() > MAX_STATE_BYTES {
        return Err(format!("Tệp cấu hình AI không hợp lệ: {}", path.display()));
    }
    let mut raw = Vec::with_capacity(md.len() as usize);
    file.take(MAX_STATE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&raw).map_err(|e| format!("Lỗi định dạng {}: {e}", path.display()))
}

fn write_json_private<T: Serialize>(dir: &Path, filename: &str, value: &T) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|e| e.to_string())?;
    serde_json::to_writer_pretty(tmp.as_file_mut(), value).map_err(|e| e.to_string())?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    tmp.as_file().sync_all().map_err(|e| e.to_string())?;
    tmp.persist(dir.join(filename))
        .map_err(|e| e.error.to_string())?;
    Ok(())
}

pub fn load_config(data_dir: &Path) -> Result<AiConfig, String> {
    read_json_private(&data_dir.join(CONFIG_FILE))
}

pub fn save_config(data_dir: &Path, cfg: &AiConfig) -> Result<(), String> {
    write_json_private(data_dir, CONFIG_FILE, cfg)
}

pub fn record_usage(data_dir: &Path, input_tokens: u64, output_tokens: u64) {
    if let Ok(mut cfg) = load_config(data_dir) {
        let month = Utc::now().format("%Y-%m").to_string();
        if cfg.usage.month != month {
            cfg.usage = AiUsage {
                month,
                input_tokens,
                output_tokens,
                requests: 1,
            };
        } else {
            cfg.usage.input_tokens = cfg.usage.input_tokens.saturating_add(input_tokens);
            cfg.usage.output_tokens = cfg.usage.output_tokens.saturating_add(output_tokens);
            cfg.usage.requests = cfg.usage.requests.saturating_add(1);
        }
        let _ = save_config(data_dir, &cfg);
    }
}

pub fn load_memory(data_dir: &Path) -> Result<Vec<IncidentNote>, String> {
    read_json_private(&data_dir.join(MEMORY_FILE))
}

pub fn append_memory(
    data_dir: &Path,
    title: String,
    summary: String,
    severity: String,
) -> Result<Vec<IncidentNote>, String> {
    let title = title.trim().chars().take(120).collect::<String>();
    let summary = summary.trim().chars().take(1200).collect::<String>();
    if title.is_empty() || summary.is_empty() {
        return Err("Tiêu đề và nội dung ghi nhớ sự cố không được trống.".into());
    }
    let sev = match severity.trim().to_ascii_lowercase().as_str() {
        "critical" | "high" | "medium" | "low" => severity.trim().to_ascii_lowercase(),
        _ => "info".to_string(),
    };
    let mut notes = load_memory(data_dir)?;
    notes.insert(
        0,
        IncidentNote {
            id: Uuid::new_v4().to_string(),
            title,
            summary,
            severity: sev,
            created_at: Utc::now(),
        },
    );
    notes.truncate(MAX_MEMORY_ITEMS);
    write_json_private(data_dir, MEMORY_FILE, &notes)?;
    Ok(notes)
}

pub fn delete_memory(data_dir: &Path, id: &str) -> Result<Vec<IncidentNote>, String> {
    let mut notes = load_memory(data_dir)?;
    let before = notes.len();
    notes.retain(|n| n.id != id);
    if notes.len() == before {
        return Err("Không tìm thấy ghi nhớ sự cố.".into());
    }
    write_json_private(data_dir, MEMORY_FILE, &notes)?;
    Ok(notes)
}

pub fn load_audit(data_dir: &Path) -> Result<Vec<AiAuditEntry>, String> {
    read_json_private(&data_dir.join(AUDIT_FILE))
}

pub fn append_audit(
    data_dir: &Path,
    actor: &str,
    tier: &str,
    action: &str,
    target: &str,
    summary: &str,
    ok: bool,
    detail: &str,
) {
    let mut entries = load_audit(data_dir).unwrap_or_default();
    entries.insert(
        0,
        AiAuditEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            actor: actor.chars().take(32).collect(),
            tier: tier.chars().take(16).collect(),
            action: action.chars().take(64).collect(),
            target: target.chars().take(160).collect(),
            summary: summary.chars().take(240).collect(),
            ok,
            detail: detail.chars().take(500).collect(),
        },
    );
    entries.truncate(MAX_AUDIT_ITEMS);
    let _ = write_json_private(data_dir, AUDIT_FILE, &entries);
}

pub fn load_watchdog_state(data_dir: &Path) -> WatchdogStatus {
    let mut st: WatchdogStatus =
        read_json_private(&data_dir.join(WATCHDOG_STATE_FILE)).unwrap_or_default();
    if st.last_status.is_empty() {
        st.last_status = "idle".to_string();
    }
    st
}

pub fn save_watchdog_state(data_dir: &Path, status: &WatchdogStatus) {
    let _ = write_json_private(data_dir, WATCHDOG_STATE_FILE, status);
}
