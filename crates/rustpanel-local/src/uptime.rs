use crate::{auth::Session, http_error::ApiError, sites::SiteManager};
use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use mpn_protocol::{local_site, SiteConfig};
use reqwest::header::HOST;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const UPTIME_FILE: &str = "uptime-state.json";
const MAX_CHECKS_PER_SITE: usize = 60;
const DOWN_ALERT_THRESHOLD: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct UptimePoint {
    pub checked_at: DateTime<Utc>,
    pub up: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub latency_ms: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SiteUptime {
    pub site: String,
    pub hostname: String,
    pub state: String,
    pub uptime_percent: f32,
    pub avg_latency_ms: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<DateTime<Utc>>,
    pub consecutive_failures: u32,
    pub checks: VecDeque<UptimePoint>,
}

impl SiteUptime {
    fn new(site: String, hostname: String) -> Self {
        Self {
            site,
            hostname,
            state: "unknown".into(),
            uptime_percent: 0.0,
            avg_latency_ms: 0,
            last_status_code: None,
            last_error: None,
            last_checked_at: None,
            consecutive_failures: 0,
            checks: VecDeque::with_capacity(MAX_CHECKS_PER_SITE),
        }
    }

    /// Returns `Some(true)` when transitioning to DOWN (at threshold),
    /// `Some(false)` when recovering from DOWN back to UP.
    fn record_point(&mut self, point: UptimePoint) -> Option<bool> {
        let prev_failures = self.consecutive_failures;
        let mut transition = None;
        if point.up {
            self.consecutive_failures = 0;
            self.state = "up".into();
            if prev_failures >= DOWN_ALERT_THRESHOLD {
                transition = Some(false);
            }
        } else {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            if self.consecutive_failures >= DOWN_ALERT_THRESHOLD {
                self.state = "down".into();
            }
            if self.consecutive_failures == DOWN_ALERT_THRESHOLD {
                transition = Some(true);
            }
        }

        self.last_status_code = point.status_code;
        self.last_error = point.error.clone();
        self.last_checked_at = Some(point.checked_at);

        self.checks.push_back(point);
        while self.checks.len() > MAX_CHECKS_PER_SITE {
            self.checks.pop_front();
        }

        let total = self.checks.len() as f32;
        if total > 0.0 {
            let up_count = self.checks.iter().filter(|c| c.up).count() as f32;
            self.uptime_percent = ((up_count / total) * 1000.0).round() / 10.0;
            let sum_lat: u64 = self.checks.iter().map(|c| c.latency_ms as u64).sum();
            self.avg_latency_ms = (sum_lat / self.checks.len() as u64) as u32;
        }
        transition
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct UptimeSnapshot {
    pub updated_at: DateTime<Utc>,
    pub sites: Vec<SiteUptime>,
}

pub(crate) struct UptimeMonitor {
    sites: Arc<SiteManager>,
    data_dir: PathBuf,
    client: reqwest::Client,
    entries: Mutex<BTreeMap<String, SiteUptime>>,
}

fn save_snapshot(data_dir: &Path, snapshot: &UptimeSnapshot) {
    let Ok(bytes) = serde_json::to_vec_pretty(snapshot) else {
        return;
    };
    let _ = fs::create_dir_all(data_dir);
    let Ok(mut tmp) = tempfile::NamedTempFile::new_in(data_dir) else {
        return;
    };
    if tmp.write_all(&bytes).is_ok() {
        let _ = tmp
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600));
        let _ = tmp.as_file().sync_all();
        let _ = tmp.persist(data_dir.join(UPTIME_FILE));
    }
}

pub(crate) fn load_uptime_readonly(data_dir: &Path) -> Option<UptimeSnapshot> {
    let raw = fs::read_to_string(data_dir.join(UPTIME_FILE)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn build_loopback_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

async fn probe_site(client: &reqwest::Client, cfg: &SiteConfig) -> UptimePoint {
    let host = cfg.hostnames.first().map(String::as_str).unwrap_or("");
    let started = Instant::now();
    let checked_at = Utc::now();

    let (primary_url, allow_https_hop) = match local_site::service_port(cfg) {
        Some(port) => (format!("http://127.0.0.1:{port}/"), false),
        None => ("http://127.0.0.1:80/".to_string(), true),
    };

    let mut resp = client.get(&primary_url).header(HOST, host).send().await;

    if allow_https_hop {
        if let Ok(r) = &resp {
            let code = r.status().as_u16();
            let redirect_https = matches!(code, 301 | 302 | 307 | 308)
                && r.headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|loc| loc.starts_with("https://"));
            if redirect_https {
                resp = client
                    .get("https://127.0.0.1:443/")
                    .header(HOST, host)
                    .send()
                    .await;
            }
        }
    }

    let latency_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    match resp {
        Ok(r) => {
            let code = r.status().as_u16();
            let up = code < 500;
            UptimePoint {
                checked_at,
                up,
                status_code: Some(code),
                latency_ms,
                error: (!up).then(|| format!("HTTP {code}")),
            }
        }
        Err(err) => {
            let msg = if err.is_timeout() {
                "Quá thời gian phản hồi (5s)".to_string()
            } else if err.is_connect() {
                "Không kết nối được dịch vụ".to_string()
            } else {
                "Lỗi kết nối HTTP".to_string()
            };
            UptimePoint {
                checked_at,
                up: false,
                status_code: None,
                latency_ms,
                error: Some(msg),
            }
        }
    }
}

impl UptimeMonitor {
    pub(crate) fn new(sites: Arc<SiteManager>) -> Arc<Self> {
        let data_dir = sites.state_dir().to_path_buf();
        let mut initial = BTreeMap::new();
        if let Some(snap) = load_uptime_readonly(&data_dir) {
            for s in snap.sites {
                initial.insert(s.site.clone(), s);
            }
        }
        Arc::new(Self {
            sites,
            data_dir,
            client: build_loopback_client(),
            entries: Mutex::new(initial),
        })
    }

    pub(crate) fn routes(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/panel/api/uptime", get(get_uptime))
            .route("/panel/api/uptime/check", post(check_uptime_now))
            .with_state(self.clone())
    }

    pub(crate) fn spawn_background(self: &Arc<Self>) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let weak = Arc::downgrade(self);
        handle.spawn(async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                let Some(mon) = weak.upgrade() else {
                    break;
                };
                mon.sweep().await;
            }
        });
    }

    pub(crate) fn snapshot(&self) -> UptimeSnapshot {
        let sites = self
            .entries
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        UptimeSnapshot {
            updated_at: Utc::now(),
            sites,
        }
    }

    pub(crate) async fn sweep(&self) -> UptimeSnapshot {
        let site_configs = self.sites.list_configs().unwrap_or_default();
        let active_names: BTreeMap<String, String> = site_configs
            .iter()
            .map(|(s, _)| (s.name.clone(), s.hostname.clone()))
            .collect();

        let mut results = Vec::new();
        for (summary, cfg) in site_configs {
            if summary.status != "running" {
                continue;
            }
            let point = probe_site(&self.client, &cfg).await;
            results.push((summary.name, summary.hostname, point));
        }

        let mut alerts = Vec::new();
        let snapshot = {
            let mut map = match self.entries.lock() {
                Ok(g) => g,
                Err(_) => return self.snapshot(),
            };
            map.retain(|name, _| active_names.contains_key(name));
            for (name, hostname) in &active_names {
                map.entry(name.clone())
                    .or_insert_with(|| SiteUptime::new(name.clone(), hostname.clone()));
            }
            for (name, hostname, point) in results {
                let entry = map
                    .entry(name.clone())
                    .or_insert_with(|| SiteUptime::new(name.clone(), hostname.clone()));
                entry.hostname = hostname.clone();
                let err_txt = point.error.clone().unwrap_or_default();
                let code = point.status_code;
                if let Some(went_down) = entry.record_point(point) {
                    alerts.push((name, hostname, went_down, code, err_txt));
                }
            }
            UptimeSnapshot {
                updated_at: Utc::now(),
                sites: map.values().cloned().collect(),
            }
        };

        save_snapshot(&self.data_dir, &snapshot);

        if !alerts.is_empty() {
            let ai_cfg = crate::ai::config::load_config(&self.data_dir).unwrap_or_default();
            for (name, host, went_down, code, err_txt) in alerts {
                let (title, body) = if went_down {
                    let detail = if err_txt.is_empty() {
                        format!("HTTP {}", code.unwrap_or(0))
                    } else {
                        err_txt
                    };
                    (
                        format!("Cảnh báo Uptime: {name} DOWN"),
                        format!("Website {name} ({host}) lỗi liên tiếp {DOWN_ALERT_THRESHOLD} lần: {detail}"),
                    )
                } else {
                    (
                        format!("Phục hồi Uptime: {name} UP"),
                        format!("Website {name} ({host}) đã phản hồi bình thường trở lại."),
                    )
                };
                self.sites.push_ai_event(format!("{title} — {body}"));
                if !ai_cfg.telegram_bot_token.is_empty() || ai_cfg.alert_webhook_url.is_some() {
                    let cfg_clone = ai_cfg.clone();
                    tokio::spawn(async move {
                        crate::ai::tools::send_optional_alert(&cfg_clone, &title, &body).await;
                    });
                }
            }
        }

        snapshot
    }
}

async fn get_uptime(
    Extension(session): Extension<Session>,
    State(mon): State<Arc<UptimeMonitor>>,
) -> Json<UptimeSnapshot> {
    let mut snap = mon.snapshot();
    snap.sites.retain(|s| session.can_view_site(&s.site));
    Json(snap)
}

async fn check_uptime_now(
    Extension(session): Extension<Session>,
    State(mon): State<Arc<UptimeMonitor>>,
) -> Result<Json<UptimeSnapshot>, ApiError> {
    if !session.can_write() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "Tài khoản chỉ xem không thể kích hoạt kiểm tra thủ công.",
        ));
    }
    let mut snap = mon.sweep().await;
    snap.sites.retain(|s| session.can_view_site(&s.site));
    Ok(Json(snap))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pt(up: bool, code: Option<u16>, lat: u32) -> UptimePoint {
        UptimePoint {
            checked_at: Utc::now(),
            up,
            status_code: code,
            latency_ms: lat,
            error: (!up).then(|| "down".into()),
        }
    }

    #[test]
    fn ring_buffer_caps_and_computes_stats_and_transitions() {
        let mut s = SiteUptime::new("demo".into(), "demo.example.com".into());
        assert_eq!(s.record_point(pt(true, Some(200), 100)), None);
        assert_eq!(s.state, "up");
        assert_eq!(s.uptime_percent, 100.0);
        assert_eq!(s.avg_latency_ms, 100);

        // First failure does not alert yet
        assert_eq!(s.record_point(pt(false, Some(502), 50)), None);
        assert_eq!(s.consecutive_failures, 1);

        // Second consecutive failure alerts DOWN
        assert_eq!(s.record_point(pt(false, Some(502), 50)), Some(true));
        assert_eq!(s.state, "down");
        assert_eq!(s.consecutive_failures, 2);

        // Third failure stays down without duplicate alert
        assert_eq!(s.record_point(pt(false, None, 5000)), None);
        assert_eq!(s.consecutive_failures, 3);

        // Recovery emits Some(false)
        assert_eq!(s.record_point(pt(true, Some(200), 80)), Some(false));
        assert_eq!(s.state, "up");
        assert_eq!(s.consecutive_failures, 0);

        // Cap at MAX_CHECKS_PER_SITE
        for _ in 0..80 {
            s.record_point(pt(true, Some(200), 40));
        }
        assert_eq!(s.checks.len(), MAX_CHECKS_PER_SITE);
        assert_eq!(s.uptime_percent, 100.0);
        assert_eq!(s.avg_latency_ms, 40);
    }
}
