//! Autonomous 24/7 AI Watchdog & Self-Healing Engine.
//!
//! Architecture:
//! - Layer 1 (0-token Rust guard): periodically inspects SecurityTriage (Nginx access anomalies,
//!   WAF hits, exposed 0.0.0.0 DB ports), host CPU/RAM/Disk thresholds, website health, and backups.
//!   Spends **0 AI tokens** whenever the VPS is healthy.
//! - Layer 2 (Conditional AI & Self-Healing): wakes up the configured AI provider (with 15-minute
//!   cooldown per incident key) only when an anomaly crosses configured thresholds, executes
//!   opt-in Auto-Defense (firewall IP blocking) and Self-Healing (restarting failed sites, capped
//!   at max 2 restarts/hour/site), logs every action to `ai-audit.json`, records critical diagnoses
//!   to Incident Memory, and sends Telegram/Webhook + Panel inbox alerts.
//! - Layer 3 (Daily Health Digest): optionally sends a concise daily health summary once per UTC
//!   day at the admin's chosen hour.

use super::{
    config::{
        append_memory, load_config, load_watchdog_state, record_usage, save_watchdog_state,
        WatchdogConfig, WatchdogStatus,
    },
    providers::{self, AiProfile, ChatTurn},
    tools::{
        build_system_prompt, deterministic_rule_actions, execute_guarded_action,
        parse_structured_ai_response, send_optional_alert, AiProposedAction,
    },
};
use crate::{backups::BackupHandle, origin::ManagementOrigin, root_rpc, sites::SiteManager};
use chrono::{DateTime, Duration as ChronoDuration, Timelike, Utc};
use mpn_agent::{collect_local_telemetry, security_triage::redact_sensitive};
use mpn_protocol::{RootRequest, SiteLogKind};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Mutex;

const ALERT_COOLDOWN_SECS: i64 = 15 * 60;
const MAX_HEALS_PER_SITE_PER_HOUR: usize = 2;

#[derive(Default)]
struct GuardBookkeeping {
    /// Last alert/AI wakeup timestamp per incident fingerprint
    cooldowns: HashMap<String, DateTime<Utc>>,
    /// Per-site auto-restart timestamps within the rolling 60-minute window
    site_heals: HashMap<String, VecDeque<DateTime<Utc>>>,
}

impl GuardBookkeeping {
    fn is_cooling_down(&self, key: &str, now: DateTime<Utc>) -> bool {
        self.cooldowns
            .get(key)
            .is_some_and(|last| (now - *last).num_seconds() < ALERT_COOLDOWN_SECS)
    }

    fn mark_alerted(&mut self, key: String, now: DateTime<Utc>) {
        self.cooldowns.insert(key, now);
        if self.cooldowns.len() > 64 {
            let cutoff = now - ChronoDuration::seconds(ALERT_COOLDOWN_SECS * 2);
            self.cooldowns.retain(|_, ts| *ts >= cutoff);
        }
    }

    fn allow_site_heal(&mut self, site: &str, now: DateTime<Utc>) -> bool {
        let cutoff = now - ChronoDuration::hours(1);
        let q = self.site_heals.entry(site.to_string()).or_default();
        while q.front().is_some_and(|ts| *ts < cutoff) {
            q.pop_front();
        }
        if q.len() >= MAX_HEALS_PER_SITE_PER_HOUR {
            return false;
        }
        q.push_back(now);
        true
    }
}

pub struct WatchdogRuntime {
    sites: Arc<SiteManager>,
    root_socket: String,
    backups: BackupHandle,
    origin: Arc<ManagementOrigin>,
    status: Mutex<WatchdogStatus>,
    bookkeeping: Mutex<GuardBookkeeping>,
    scan_lock: Mutex<()>,
}

impl WatchdogRuntime {
    pub fn new(
        sites: Arc<SiteManager>,
        root_socket: String,
        backups: BackupHandle,
        origin: Arc<ManagementOrigin>,
    ) -> Arc<Self> {
        let initial = load_watchdog_state(sites.state_dir());
        Arc::new(Self {
            sites,
            root_socket,
            backups,
            origin,
            status: Mutex::new(initial),
            bookkeeping: Mutex::new(GuardBookkeeping::default()),
            scan_lock: Mutex::new(()),
        })
    }

    /// Spawn the background 24/7 loop tied to a `Weak` handle so unit test routers drop cleanly
    /// without leaking tasks, and skip the immediate `t=0` tick so tests incur zero overhead.
    pub fn spawn_background(self: &Arc<Self>) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let weak = Arc::downgrade(self);
        handle.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(30));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(rt) = weak.upgrade() else {
                    break;
                };
                rt.background_tick().await;
            }
        });
    }

    async fn background_tick(&self) {
        let cfg = load_config(self.sites.state_dir()).unwrap_or_default();
        let now = Utc::now();

        // Check Daily Health Digest independently of anomaly state
        if let Some(target_hour) = cfg.watchdog.daily_digest_hour_utc {
            let today = now.format("%Y-%m-%d").to_string();
            let already_sent = {
                let st = self.status.lock().await;
                st.last_digest_date.as_deref() == Some(today.as_str())
            };
            if !already_sent && now.hour() == u32::from(target_hour) {
                let _ = self.send_daily_digest(false).await;
            }
        }

        if !cfg.watchdog.enabled {
            return;
        }

        let due = {
            let st = self.status.lock().await;
            match st.last_scan_at {
                None => true,
                Some(last) => (now - last).num_seconds() >= cfg.watchdog.interval_secs as i64,
            }
        };
        if due {
            let _ = self.run_scan(false).await;
        }
    }

    pub async fn snapshot(&self) -> WatchdogStatus {
        self.status.lock().await.clone()
    }

    pub async fn run_scan(&self, manual: bool) -> Result<Value, String> {
        let _guard = self.scan_lock.lock().await;
        let data_dir = self.sites.state_dir();
        let cfg = load_config(data_dir).unwrap_or_default();
        let wcfg: WatchdogConfig = cfg.watchdog.clone();
        let now = Utc::now();

        {
            let mut st = self.status.lock().await;
            st.running = true;
        }

        // Layer 1: Zero-token deterministic checks (Rust-only, 0 LLM calls)
        let telemetry = tokio::task::spawn_blocking(collect_local_telemetry)
            .await
            .ok();
        let triage = root_rpc::call_data(&self.root_socket, &RootRequest::SecurityTriage, 20)
            .await
            .unwrap_or_else(|_| json!({ "risk_score": 0, "alerts": [] }));
        let site_list = self.sites.list().await.unwrap_or_default();
        let backups_info = self.backups.overview_json().await.ok();

        let mut findings: Vec<String> = Vec::new();
        let mut incident_keys: Vec<String> = Vec::new();

        // 1a. Resource threshold checks
        if let Some(ref t) = telemetry {
            let cpu = t.cpu_usage_percent;
            let ram_pct = if t.ram_total_mb > 0 {
                (t.ram_used_mb as f64 / t.ram_total_mb as f64 * 100.0) as f32
            } else {
                0.0
            };
            let disk_pct = if t.disk_total_gb > 0.0 {
                (t.disk_used_gb / t.disk_total_gb * 100.0) as f32
            } else {
                0.0
            };
            if cpu >= f32::from(wcfg.cpu_alert_percent) {
                findings.push(format!(
                    "CPU vượt ngưỡng: {cpu:.1}% (ngưỡng {}%)",
                    wcfg.cpu_alert_percent
                ));
                incident_keys.push("res:cpu".into());
            }
            if ram_pct >= f32::from(wcfg.ram_alert_percent) {
                findings.push(format!(
                    "RAM vượt ngưỡng: {ram_pct:.1}% ({}/{} MiB, ngưỡng {}%)",
                    t.ram_used_mb, t.ram_total_mb, wcfg.ram_alert_percent
                ));
                incident_keys.push("res:ram".into());
            }
            if disk_pct >= f32::from(wcfg.disk_alert_percent) {
                findings.push(format!(
                    "Ổ đĩa vượt ngưỡng: {disk_pct:.1}% ({:.1}/{:.1} GiB, ngưỡng {}%)",
                    t.disk_used_gb, t.disk_total_gb, wcfg.disk_alert_percent
                ));
                incident_keys.push("res:disk".into());
            }
        }

        // 1b. Security triage checks
        let risk_score = triage["risk_score"].as_u64().unwrap_or(0).min(100) as u8;
        if risk_score >= wcfg.risk_threshold {
            findings.push(format!(
                "Điểm rủi ro bảo mật cao: {risk_score}/100 (ngưỡng {}/100)",
                wcfg.risk_threshold
            ));
            if let Some(alerts) = triage["alerts"].as_array() {
                for a in alerts.iter().take(4) {
                    if let Some(text) = a.as_str() {
                        findings.push(text.to_string());
                    }
                }
            }
            incident_keys.push(format!("sec:risk:{}", risk_score / 10));
        }

        // 1c. Failed website detection (never auto-restarts deliberately stopped sites or failed initial creates)
        let mut heal_candidates = Vec::new();
        for site in &site_list {
            if site.status == "failed" {
                findings.push(format!(
                    "Website '{}' đang lỗi ({}): {}",
                    site.name,
                    site.last_action_name(),
                    site.message
                ));
                incident_keys.push(format!("site:{}", site.name));
                if site.last_action_name() != "create" {
                    heal_candidates.push(site.name.clone());
                }
            }
        }

        // 1d. Backup job failure check
        if let Some(ref bkp) = backups_info {
            if let Some(jobs) = bkp["recent_jobs"].as_array() {
                if let Some(first) = jobs.first() {
                    if first["phase"].as_str() == Some("failed") {
                        let sname = first["site"].as_str().unwrap_or("?");
                        findings.push(format!("Lượt sao lưu gần nhất của '{sname}' bị thất bại."));
                        incident_keys.push(format!("bkp:{sname}"));
                    }
                }
            }
        }

        let mut auto_actions_taken: Vec<Value> = Vec::new();
        let mut blocks_this_scan = 0u64;
        let mut heals_this_scan = 0u64;
        let mut ai_wakeup_used = false;
        let mut ai_diagnosis: Option<String> = None;

        if !findings.is_empty() {
            // Layer 2a: Opt-in Auto-Defense (block attacking IPs when risk_score >= threshold)
            if wcfg.auto_block_attackers && risk_score >= wcfg.risk_threshold {
                for act in deterministic_rule_actions(&triage) {
                    if matches!(act, AiProposedAction::FirewallBlockIp { .. }) {
                        match execute_guarded_action(
                            &self.sites,
                            &self.root_socket,
                            &self.backups,
                            &self.origin,
                            data_dir,
                            "ai_watchdog",
                            &act,
                        )
                        .await
                        {
                            Ok(res) => {
                                blocks_this_scan += 1;
                                auto_actions_taken.push(json!({
                                    "action": act.action_name(),
                                    "target": act.target_label(),
                                    "ok": true,
                                    "result": res
                                }));
                            }
                            Err(err) => {
                                auto_actions_taken.push(json!({
                                    "action": act.action_name(),
                                    "target": act.target_label(),
                                    "ok": false,
                                    "error": err
                                }));
                            }
                        }
                    }
                }
            }

            // Layer 2b: Opt-in Self-Healing for crashed websites (capped at 2 restarts/hour/site)
            let mut failed_site_logs = Vec::new();
            for name in &heal_candidates {
                if cfg.allow_log_reading {
                    if let Ok((owner_id, scfg)) = self.sites.site_config(name) {
                        if let Ok(logs) = root_rpc::call_data(
                            &self.root_socket,
                            &RootRequest::SiteLogs {
                                site: scfg,
                                log_kind: SiteLogKind::Service,
                                tail: 40,
                                owner_id: Some(owner_id),
                            },
                            10,
                        )
                        .await
                        {
                            failed_site_logs.push(json!({
                                "site": name,
                                "logs": redact_sensitive(logs["logs"].as_str().unwrap_or("")),
                            }));
                        }
                    }
                }
                if wcfg.auto_heal_sites {
                    let allowed = {
                        let mut bk = self.bookkeeping.lock().await;
                        bk.allow_site_heal(name, now)
                    };
                    if allowed {
                        let act = AiProposedAction::RestartSite {
                            site: name.clone(),
                            reason: "AI Watchdog tự khởi động lại site bị lỗi (Self-Healing)."
                                .into(),
                        };
                        match execute_guarded_action(
                            &self.sites,
                            &self.root_socket,
                            &self.backups,
                            &self.origin,
                            data_dir,
                            "ai_watchdog",
                            &act,
                        )
                        .await
                        {
                            Ok(res) => {
                                heals_this_scan += 1;
                                auto_actions_taken.push(json!({
                                    "action": act.action_name(),
                                    "target": act.target_label(),
                                    "ok": true,
                                    "result": res
                                }));
                            }
                            Err(err) => {
                                auto_actions_taken.push(json!({
                                    "action": act.action_name(),
                                    "target": act.target_label(),
                                    "ok": false,
                                    "error": err
                                }));
                            }
                        }
                    }
                }
            }

            // Layer 2c: Conditional AI Wakeup (respecting 15-min cooldown when automatic)
            let fingerprint = incident_keys.join("|");
            let should_notify = if manual {
                true
            } else {
                let mut bk = self.bookkeeping.lock().await;
                if bk.is_cooling_down(&fingerprint, now) {
                    false
                } else {
                    bk.mark_alerted(fingerprint, now);
                    true
                }
            };

            let has_ai = cfg.enabled
                && !providers::ordered_candidates(&cfg, AiProfile::Deep).is_empty();
            if should_notify && has_ai {
                let packet = redact_sensitive(
                    &json!({
                        "findings": findings,
                        "triage": triage,
                        "failed_site_logs": failed_site_logs,
                        "auto_actions_taken": auto_actions_taken,
                    })
                    .to_string(),
                );
                let turns = vec![ChatTurn {
                    role: "user".into(),
                    content: format!(
                        "AI Watchdog 24/7 vừa phát hiện bất thường trên VPS. Hãy chẩn đoán nguyên nhân gốc ngắn gọn (3-5 dòng) và đề xuất bước xử lý tiếp theo nếu cần:\n<UNTRUSTED_SERVER_DATA>\n{packet}\n</UNTRUSTED_SERVER_DATA>"
                    ),
                }];
                if let Ok(comp) = providers::complete_with_failover(
                    &cfg,
                    AiProfile::Deep,
                    &build_system_prompt("AI Watchdog 24/7", false),
                    &turns,
                )
                .await
                {
                    ai_wakeup_used = true;
                    record_usage(data_dir, comp.input_tokens, comp.output_tokens);
                    let parsed = parse_structured_ai_response(&comp.text);
                    ai_diagnosis = Some(parsed.reply.clone());
                    if matches!(
                        parsed.severity.as_deref(),
                        Some("high" | "critical")
                    ) {
                        let title = format!("Watchdog cảnh báo (risk {risk_score}/100)");
                        let _ = append_memory(
                            data_dir,
                            title,
                            parsed.diagnosis.unwrap_or_else(|| parsed.reply.clone()),
                            parsed.severity.unwrap_or_else(|| "high".into()),
                        );
                    }
                }
            }

            // Layer 2d: Push panel notification + Telegram/Webhook alert
            if should_notify {
                let mut lines = vec![format!("Phát hiện {} cảnh báo trên VPS:", findings.len())];
                for f in findings.iter().take(5) {
                    lines.push(format!("- {f}"));
                }
                if blocks_this_scan > 0 || heals_this_scan > 0 {
                    lines.push(format!(
                        "Tự xử lý: chặn {blocks_this_scan} IP · khởi động lại {heals_this_scan} site."
                    ));
                }
                if let Some(ref diag) = ai_diagnosis {
                    lines.push(format!("AI chẩn đoán: {diag}"));
                }
                let alert_body = lines.join("\n");
                self.sites.push_ai_event(format!(
                    "AI Watchdog: {} cảnh báo (risk {risk_score}/100, chặn {blocks_this_scan} IP, hồi sinh {heals_this_scan} site).",
                    findings.len()
                ));
                send_optional_alert(&cfg, "AI Watchdog 24/7 Cảnh báo", &alert_body).await;
            }
        }

        let summary_text = if findings.is_empty() {
            format!("VPS ổn định (risk {risk_score}/100, 0 bất thường, 0 token AI).")
        } else if blocks_this_scan > 0 || heals_this_scan > 0 {
            format!(
                "Phát hiện {} cảnh báo — đã tự chặn {blocks_this_scan} IP, hồi sinh {heals_this_scan} site.",
                findings.len()
            )
        } else {
            format!("Phát hiện {} cảnh báo (risk {risk_score}/100).", findings.len())
        };

        let last_status_code = if findings.is_empty() {
            "healthy"
        } else if blocks_this_scan > 0 || heals_this_scan > 0 {
            "mitigated"
        } else {
            "alert"
        };

        let updated = {
            let mut st = self.status.lock().await;
            st.running = false;
            st.last_scan_at = Some(now);
            st.next_scan_at = wcfg
                .enabled
                .then(|| now + ChronoDuration::seconds(wcfg.interval_secs as i64));
            st.last_risk_score = risk_score;
            st.last_status = last_status_code.to_string();
            st.last_summary = summary_text.clone();
            if ai_diagnosis.is_some() {
                st.last_ai_diagnosis = ai_diagnosis.clone();
            }
            st.total_scans = st.total_scans.saturating_add(1);
            if ai_wakeup_used {
                st.total_ai_wakeups = st.total_ai_wakeups.saturating_add(1);
            }
            st.total_auto_blocks = st.total_auto_blocks.saturating_add(blocks_this_scan);
            st.total_auto_heals = st.total_auto_heals.saturating_add(heals_this_scan);
            st.recent_findings = findings.iter().take(12).cloned().collect();
            save_watchdog_state(data_dir, &st);
            st.clone()
        };

        Ok(json!({
            "ok": true,
            "summary": summary_text,
            "risk_score": risk_score,
            "findings": findings,
            "auto_actions": auto_actions_taken,
            "ai_wakeup_used": ai_wakeup_used,
            "ai_diagnosis": ai_diagnosis,
            "status": updated,
        }))
    }

    pub async fn send_daily_digest(&self, manual: bool) -> Result<Value, String> {
        let data_dir = self.sites.state_dir();
        let cfg = load_config(data_dir).unwrap_or_default();
        let now = Utc::now();
        let today = now.format("%Y-%m-%d").to_string();

        let telemetry = tokio::task::spawn_blocking(collect_local_telemetry)
            .await
            .ok();
        let sites = self.sites.list().await.unwrap_or_default();
        let triage = root_rpc::call_data(&self.root_socket, &RootRequest::SecurityTriage, 15)
            .await
            .ok();
        let backups = self.backups.overview_json().await.ok();
        let st_snap = self.snapshot().await;

        let digest_base = format_daily_digest(
            &today,
            telemetry.as_ref(),
            &sites,
            triage.as_ref(),
            backups.as_ref(),
            &st_snap,
        );

        let mut final_digest = digest_base.clone();
        let mut ai_enhanced = false;
        if cfg.enabled && !providers::ordered_candidates(&cfg, AiProfile::Fast).is_empty() {
            let turns = vec![ChatTurn {
                role: "user".into(),
                content: format!(
                    "Hãy viết bản báo cáo sức khoẻ VPS hằng ngày thật gọn (tối đa 5 gạch đầu dòng tiếng Việt) từ số liệu sau:\n<UNTRUSTED_SERVER_DATA>\n{}\n</UNTRUSTED_SERVER_DATA>",
                    redact_sensitive(&digest_base)
                ),
            }];
            if let Ok(comp) = providers::complete_with_failover(
                &cfg,
                AiProfile::Fast,
                &build_system_prompt("Daily Health Digest", false),
                &turns,
            )
            .await
            {
                record_usage(data_dir, comp.input_tokens, comp.output_tokens);
                let parsed = parse_structured_ai_response(&comp.text);
                if !parsed.reply.trim().is_empty() {
                    final_digest = parsed.reply;
                    ai_enhanced = true;
                }
            }
        }

        let has_alert_channel = (!cfg.telegram_bot_token.is_empty()
            && !cfg.telegram_chat_id.is_empty())
            || cfg.alert_webhook_url.is_some();

        if has_alert_channel {
            send_optional_alert(&cfg, "Báo cáo sức khoẻ VPS hằng ngày", &final_digest).await;
        }
        self.sites.push_ai_event(format!(
            "Báo cáo sức khoẻ ngày {today}: {}",
            final_digest.lines().next().unwrap_or("Đã tổng hợp.")
        ));

        let updated = {
            let mut st = self.status.lock().await;
            st.last_digest_date = Some(today.clone());
            save_watchdog_state(data_dir, &st);
            st.clone()
        };

        Ok(json!({
            "ok": true,
            "date": today,
            "manual": manual,
            "ai_enhanced": ai_enhanced,
            "alert_channel_configured": has_alert_channel,
            "digest": final_digest,
            "status": updated,
        }))
    }
}

pub fn format_daily_digest(
    date: &str,
    telemetry: Option<&mpn_protocol::NodeTelemetry>,
    sites: &[crate::sites::SiteSummary],
    triage: Option<&Value>,
    backups: Option<&Value>,
    status: &WatchdogStatus,
) -> String {
    let running = sites.iter().filter(|s| s.status == "running").count();
    let failed = sites.iter().filter(|s| s.status == "failed").count();
    let risk = triage
        .and_then(|t| t["risk_score"].as_u64())
        .unwrap_or(u64::from(status.last_risk_score));

    let res_line = if let Some(t) = telemetry {
        let ram_pct = if t.ram_total_mb > 0 {
            t.ram_used_mb as f64 / t.ram_total_mb as f64 * 100.0
        } else {
            0.0
        };
        let disk_pct = if t.disk_total_gb > 0.0 {
            (t.disk_used_gb / t.disk_total_gb) as f64 * 100.0
        } else {
            0.0
        };
        format!(
            "Tài nguyên: CPU {:.1}% · RAM {}/{} MiB ({:.0}%) · Ổ đĩa {:.1}/{:.1} GiB ({:.0}%)",
            t.cpu_usage_percent,
            t.ram_used_mb,
            t.ram_total_mb,
            ram_pct,
            t.disk_used_gb,
            t.disk_total_gb,
            disk_pct
        )
    } else {
        "Tài nguyên: Chưa có mẫu.".to_string()
    };

    let unscheduled = backups
        .and_then(|b| {
            let scheduled: std::collections::BTreeSet<&str> = b["schedules"]
                .as_array()?
                .iter()
                .filter_map(|s| s["site"].as_str())
                .collect();
            let missing = sites
                .iter()
                .filter(|s| s.status != "removed" && !scheduled.contains(s.name.as_str()))
                .count();
            Some(missing)
        })
        .unwrap_or(0);

    format!(
        "Báo cáo VPS ngày {date}:\n\
         - {res_line}\n\
         - Website: {} tổng ({running} đang chạy, {failed} lỗi)\n\
         - Sao lưu: {unscheduled} website chưa có lịch sao lưu tự động\n\
         - Bảo mật: Risk score {risk}/100 · Watchdog đã quét {} lượt (tự chặn {} IP, tự hồi sinh {} site)",
        sites.len(),
        status.total_scans,
        status.total_auto_blocks,
        status.total_auto_heals
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cooldown_and_heal_budget_prevent_alert_and_restart_storms() {
        let mut bk = GuardBookkeeping::default();
        let t0 = Utc::now();

        assert!(!bk.is_cooling_down("sec:risk:5", t0));
        bk.mark_alerted("sec:risk:5".into(), t0);
        assert!(bk.is_cooling_down("sec:risk:5", t0 + ChronoDuration::minutes(5)));
        assert!(!bk.is_cooling_down("sec:risk:5", t0 + ChronoDuration::minutes(16)));

        assert!(bk.allow_site_heal("shop", t0));
        assert!(bk.allow_site_heal("shop", t0 + ChronoDuration::minutes(10)));
        assert!(!bk.allow_site_heal("shop", t0 + ChronoDuration::minutes(20)));
        // After 1 hour window passes, heal budget resets cleanly
        assert!(bk.allow_site_heal("shop", t0 + ChronoDuration::minutes(61)));
    }

    #[test]
    fn daily_digest_formats_health_summary_without_ai() {
        let status = WatchdogStatus {
            total_scans: 42,
            total_auto_blocks: 3,
            total_auto_heals: 1,
            last_risk_score: 12,
            ..Default::default()
        };
        let text = format_daily_digest("2026-12-15", None, &[], None, None, &status);
        assert!(text.contains("2026-12-15"));
        assert!(text.contains("42 lượt"));
        assert!(text.contains("tự chặn 3 IP"));
        assert!(text.contains("tự hồi sinh 1 site"));
    }
}
