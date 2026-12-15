//! HTTP routes for the built-in multi-provider AI assistant, security triage, and incident memory.

pub mod config;
pub mod providers;
pub mod tools;
pub mod watchdog;

use crate::{
    backups::BackupHandle, http_error::ApiError, origin::ManagementOrigin, root_rpc,
    sites::SiteManager,
};
use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use mpn_agent::security_triage::redact_sensitive;
use mpn_protocol::RootRequest;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Clone)]
struct AiState {
    sites: Arc<SiteManager>,
    root_socket: String,
    backups: BackupHandle,
    origin: Arc<ManagementOrigin>,
    watchdog: Arc<watchdog::WatchdogRuntime>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestProviderBody {
    provider: config::ProviderUpdateInput,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatRequest {
    message: String,
    #[serde(default)]
    history: Vec<ChatTurnInput>,
    #[serde(default)]
    page: Option<String>,
    #[serde(default)]
    site: Option<String>,
    #[serde(default)]
    deep: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatTurnInput {
    role: String,
    content: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TriageRequest {
    #[serde(default)]
    auto_mitigate: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddMemoryRequest {
    title: String,
    summary: String,
    #[serde(default = "default_info")]
    severity: String,
}

fn default_info() -> String {
    "info".to_string()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecuteBatchRequest {
    actions: Vec<tools::AiProposedAction>,
}

pub(crate) fn routes(
    sites: Arc<SiteManager>,
    root_socket: String,
    backups: BackupHandle,
    origin: Arc<ManagementOrigin>,
) -> Router {
    let watchdog_rt = watchdog::WatchdogRuntime::new(
        sites.clone(),
        root_socket.clone(),
        backups.clone(),
        origin.clone(),
    );
    watchdog_rt.spawn_background();
    let state = Arc::new(AiState {
        sites,
        root_socket,
        backups,
        origin,
        watchdog: watchdog_rt,
    });
    Router::new()
        .route("/panel/api/ai/config", get(get_config).post(update_config))
        .route("/panel/api/ai/test", post(test_provider))
        .route("/panel/api/ai/chat", post(chat))
        .route("/panel/api/ai/triage", post(triage))
        .route("/panel/api/ai/execute", post(execute_action))
        .route("/panel/api/ai/execute-batch", post(execute_batch))
        .route("/panel/api/ai/audit", get(list_audit))
        .route("/panel/api/ai/watchdog", get(get_watchdog))
        .route("/panel/api/ai/watchdog/run", post(run_watchdog_now))
        .route("/panel/api/ai/watchdog/digest", post(send_watchdog_digest))
        .route("/panel/api/ai/memory", get(list_memory).post(add_memory))
        .route("/panel/api/ai/memory/{id}/delete", post(delete_memory_item))
        .with_state(state)
}

async fn get_config(State(st): State<Arc<AiState>>) -> Result<Json<config::PublicAiConfig>, ApiError> {
    let cfg = config::load_config(st.sites.state_dir())
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(config::to_public_config(&cfg)))
}

async fn update_config(
    State(st): State<Arc<AiState>>,
    body: Result<Json<config::AiConfigUpdate>, JsonRejection>,
) -> Result<Json<config::PublicAiConfig>, ApiError> {
    let Json(input) = body?;
    let existing = config::load_config(st.sites.state_dir())
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let merged =
        config::merge_config(&existing, input).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    config::save_config(st.sites.state_dir(), &merged)
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(config::to_public_config(&merged)))
}

async fn test_provider(
    State(st): State<Arc<AiState>>,
    body: Result<Json<TestProviderBody>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    let existing = config::load_config(st.sites.state_dir())
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let fake_update = config::AiConfigUpdate {
        enabled: true,
        mode: existing.mode,
        allow_log_reading: existing.allow_log_reading,
        fast_provider_id: None,
        deep_provider_id: None,
        providers: vec![req.provider],
        alert_webhook_url: None,
        telegram_bot_token: None,
        clear_telegram_token: false,
        telegram_chat_id: String::new(),
        monthly_token_limit: None,
        watchdog: None,
    };
    let merged = config::merge_config(&existing, fake_update)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let provider = merged
        .providers
        .into_iter()
        .next()
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "Thiếu thông tin provider."))?;
    let result = providers::test_provider(&provider)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, e))?;
    Ok(Json(result))
}

async fn chat(
    State(st): State<Arc<AiState>>,
    body: Result<Json<ChatRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    let message = req.message.trim();
    if message.is_empty() || message.len() > 8000 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Nội dung câu hỏi cần từ 1 đến 8000 ký tự.",
        ));
    }
    let cfg = config::load_config(st.sites.state_dir())
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if !cfg.enabled {
        return Err(ApiError::new(
            StatusCode::PRECONDITION_FAILED,
            "Trợ lý AI đang tắt. Hãy bật trong mục Trợ lý AI & MCP.",
        ));
    }
    let memory = config::load_memory(st.sites.state_dir()).unwrap_or_default();
    let (context_block, mut tools_used) = tools::collect_context(
        &st.sites,
        &st.root_socket,
        &st.backups,
        req.page.as_deref(),
        req.site.as_deref(),
        cfg.allow_log_reading,
        &memory,
    )
    .await;

    let mut turns: Vec<providers::ChatTurn> = req
        .history
        .into_iter()
        .rev()
        .take(8)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|h| providers::ChatTurn {
            role: h.role,
            content: redact_sensitive(&h.content),
        })
        .collect();
    turns.push(providers::ChatTurn {
        role: "user".into(),
        content: format!(
            "Câu hỏi / yêu cầu của quản trị viên: {}\n\nTrạng thái máy chủ hiện tại:\n{}",
            redact_sensitive(message),
            context_block
        ),
    });

    let lower_msg = message.to_ascii_lowercase();
    let profile = if req.deep
        || lower_msg.contains("tấn công")
        || lower_msg.contains("bảo mật")
        || lower_msg.contains("lỗi")
        || lower_msg.contains("attack")
        || lower_msg.contains("triển khai")
        || lower_msg.contains("deploy")
        || lower_msg.contains("docker")
    {
        providers::AiProfile::Deep
    } else {
        providers::AiProfile::Fast
    };
    let mode_label = match cfg.mode {
        config::AiMode::Plan => "Plan (chỉ đọc và tư vấn)",
        config::AiMode::Guarded => "Guarded (đề xuất kế hoạch, Admin duyệt 1-click mới chạy)",
        config::AiMode::Auto => {
            "Auto (tự chạy thao tác vận hành Tier-1; tác vụ xoá Tier-2 vẫn luôn yêu cầu Admin xác nhận)"
        }
    };

    const MAX_READ_ROUNDS: usize = 2;
    let mut total_latency_ms = 0u64;
    let mut failover_used = false;
    let mut final_completion = None;
    let mut parsed = tools::StructuredAiReply {
        reply: String::new(),
        severity: None,
        diagnosis: None,
        proposed_actions: Vec::new(),
        read_requests: Vec::new(),
    };

    for round in 0..=MAX_READ_ROUNDS {
        let allow_more_reads = round < MAX_READ_ROUNDS;
        let completion = providers::complete_with_failover(
            &cfg,
            profile,
            &tools::build_system_prompt(mode_label, allow_more_reads),
            &turns,
        )
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, e))?;
        config::record_usage(
            st.sites.state_dir(),
            completion.input_tokens,
            completion.output_tokens,
        );
        total_latency_ms = total_latency_ms.saturating_add(completion.latency_ms);
        failover_used |= completion.failover_used;
        parsed = tools::parse_structured_ai_response(&completion.text);
        final_completion = Some(completion);

        if !allow_more_reads || parsed.read_requests.is_empty() {
            break;
        }

        let mut results = Vec::new();
        for read_req in &parsed.read_requests {
            let (label, data) = tools::execute_read_request(
                &st.sites,
                &st.root_socket,
                &st.backups,
                cfg.allow_log_reading,
                read_req,
            )
            .await;
            tools_used.push(label.clone());
            results.push(json!({ "tool": label, "data": data }));
        }
        let sanitized_results = redact_sensitive(&Value::Array(results).to_string());
        turns.push(providers::ChatTurn {
            role: "assistant".into(),
            content: final_completion
                .as_ref()
                .map(|c| c.text.clone())
                .unwrap_or_default(),
        });
        turns.push(providers::ChatTurn {
            role: "user".into(),
            content: format!(
                "Kết quả đọc Tier-0 bạn yêu cầu (hãy đưa ra kết luận cuối cùng và proposed_actions nếu cần):\n<UNTRUSTED_SERVER_DATA>\n{sanitized_results}\n</UNTRUSTED_SERVER_DATA>"
            ),
        });
    }

    let completion = final_completion.ok_or_else(ApiError::internal)?;
    let mut auto_executed = Vec::new();
    let mut remaining_actions = Vec::new();

    if cfg.mode == config::AiMode::Auto {
        for act in parsed.proposed_actions {
            if act.tier() == tools::ActionTier::Tier1Operational && act.is_auto_safe() {
                match tools::execute_guarded_action(
                    &st.sites,
                    &st.root_socket,
                    &st.backups,
                    &st.origin,
                    st.sites.state_dir(),
                    "ai_auto",
                    &act,
                )
                .await
                {
                    Ok(res) => auto_executed.push(json!({ "action": act, "ok": true, "result": res })),
                    Err(err) => auto_executed.push(json!({ "action": act, "ok": false, "error": err })),
                }
            } else {
                // Config/code/DB/port mutations and Tier-2 destructive actions always wait for Admin approval.
                remaining_actions.push(act);
            }
        }
    } else if cfg.mode == config::AiMode::Guarded {
        remaining_actions = parsed.proposed_actions;
    }

    Ok(Json(json!({
        "reply": parsed.reply,
        "severity": parsed.severity,
        "diagnosis": parsed.diagnosis,
        "proposed_actions": remaining_actions,
        "auto_executed": auto_executed,
        "tools_used": tools_used,
        "provider_id": completion.provider_id,
        "provider_name": completion.provider_name,
        "model": completion.model,
        "failover_used": failover_used,
        "latency_ms": total_latency_ms,
    })))
}

async fn triage(
    State(st): State<Arc<AiState>>,
    body: Result<Json<TriageRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    let auto_mitigate = req.auto_mitigate;

    let triage = root_rpc::call_data(&st.root_socket, &RootRequest::SecurityTriage, 20).await?;
    let mut proposed_actions = tools::deterministic_rule_actions(&triage);

    let cfg = config::load_config(st.sites.state_dir()).unwrap_or_default();
    let has_ai_provider =
        cfg.enabled && !providers::ordered_candidates(&cfg, providers::AiProfile::Deep).is_empty();

    let mut ai_summary: Option<Value> = None;
    if has_ai_provider {
        let sanitized = redact_sensitive(&triage.to_string());
        let turns = vec![providers::ChatTurn {
            role: "user".into(),
            content: format!(
                "Hãy phân tích gói Security Triage này, xác định kiểu tấn công/rủi ro (L7 flood, brute-force, dò lỗ hổng, port lộ 0.0.0.0, lỗi ứng dụng) và đề xuất tối đa 5 hành động khắc phục cụ thể:\n<UNTRUSTED_SERVER_DATA>\n{sanitized}\n</UNTRUSTED_SERVER_DATA>"
            ),
        }];
        if let Ok(completion) = providers::complete_with_failover(
            &cfg,
            providers::AiProfile::Deep,
            &tools::build_system_prompt("Security Triage", false),
            &turns,
        )
        .await
        {
            config::record_usage(
                st.sites.state_dir(),
                completion.input_tokens,
                completion.output_tokens,
            );
            let parsed = tools::parse_structured_ai_response(&completion.text);
            if !parsed.proposed_actions.is_empty() {
                proposed_actions = parsed.proposed_actions;
            }
            ai_summary = Some(json!({
                "reply": parsed.reply,
                "severity": parsed.severity,
                "diagnosis": parsed.diagnosis,
                "provider_name": completion.provider_name,
                "model": completion.model,
                "failover_used": completion.failover_used,
                "latency_ms": completion.latency_ms,
            }));
        }
    }

    let mut auto_executed = Vec::new();
    if cfg.mode == config::AiMode::Auto && auto_mitigate {
        for act in &proposed_actions {
            if matches!(act, tools::AiProposedAction::FirewallBlockIp { .. }) {
                if let Ok(res) = tools::execute_guarded_action(
                    &st.sites,
                    &st.root_socket,
                    &st.backups,
                    &st.origin,
                    st.sites.state_dir(),
                    "ai_auto",
                    act,
                )
                .await
                {
                    auto_executed.push(json!({ "action": act, "result": res }));
                }
            }
        }
        if !auto_executed.is_empty() {
            let msg = format!(
                "Tự động chặn {} IP nghi vấn tấn công (risk_score={}).",
                auto_executed.len(),
                triage["risk_score"]
            );
            tools::send_optional_alert(&cfg, "Auto-Mitigation kích hoạt", &msg).await;
        }
    }

    Ok(Json(json!({
        "triage": triage,
        "ai_configured": has_ai_provider,
        "ai": ai_summary,
        "proposed_actions": if cfg.mode == config::AiMode::Plan { Vec::new() } else { proposed_actions },
        "auto_executed": auto_executed,
    })))
}

async fn execute_action(
    State(st): State<Arc<AiState>>,
    body: Result<Json<tools::AiProposedAction>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(action) = body?;
    tools::validate_action(&action)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    if action.tier() == tools::ActionTier::Tier2Destructive && !action.is_confirmed_destructive() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Thao tác phá huỷ (Tier-2) bắt buộc xác nhận tường minh từ quản trị viên (confirm=true).",
        ));
    }
    let res = tools::execute_guarded_action(
        &st.sites,
        &st.root_socket,
        &st.backups,
        &st.origin,
        st.sites.state_dir(),
        "ai_drawer",
        &action,
    )
    .await
    .map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    Ok(Json(res))
}

async fn execute_batch(
    State(st): State<Arc<AiState>>,
    body: Result<Json<ExecuteBatchRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(req) = body?;
    if req.actions.is_empty() || req.actions.len() > 8 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Kế hoạch thực thi cần từ 1 đến 8 thao tác.",
        ));
    }
    for act in &req.actions {
        tools::validate_action(act).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
        if act.tier() == tools::ActionTier::Tier2Destructive && !act.is_confirmed_destructive() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "Kế hoạch chứa thao tác phá huỷ (Tier-2) chưa được xác nhận.",
            ));
        }
    }
    let mut results = Vec::with_capacity(req.actions.len());
    for act in &req.actions {
        match tools::execute_guarded_action(
            &st.sites,
            &st.root_socket,
            &st.backups,
            &st.origin,
            st.sites.state_dir(),
            "ai_drawer",
            act,
        )
        .await
        {
            Ok(res) => results.push(json!({
                "action": act.action_name(),
                "target": act.target_label(),
                "ok": true,
                "result": res,
            })),
            Err(err) => {
                results.push(json!({
                    "action": act.action_name(),
                    "target": act.target_label(),
                    "ok": false,
                    "error": err,
                }));
                return Ok(Json(json!({
                    "ok": false,
                    "completed": results.len().saturating_sub(1),
                    "total": req.actions.len(),
                    "results": results,
                })));
            }
        }
    }
    Ok(Json(json!({
        "ok": true,
        "completed": results.len(),
        "total": req.actions.len(),
        "results": results,
    })))
}

async fn list_audit(
    State(st): State<Arc<AiState>>,
) -> Result<Json<Vec<config::AiAuditEntry>>, ApiError> {
    let entries = config::load_audit(st.sites.state_dir())
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(entries))
}

async fn get_watchdog(State(st): State<Arc<AiState>>) -> Result<Json<Value>, ApiError> {
    let cfg = config::load_config(st.sites.state_dir())
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let status = st.watchdog.snapshot().await;
    Ok(Json(json!({
        "config": cfg.watchdog,
        "status": status,
    })))
}

async fn run_watchdog_now(State(st): State<Arc<AiState>>) -> Result<Json<Value>, ApiError> {
    let report = st
        .watchdog
        .run_scan(true)
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(report))
}

async fn send_watchdog_digest(State(st): State<Arc<AiState>>) -> Result<Json<Value>, ApiError> {
    let report = st
        .watchdog
        .send_daily_digest(true)
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(report))
}

async fn list_memory(State(st): State<Arc<AiState>>) -> Result<Json<Vec<config::IncidentNote>>, ApiError> {
    let notes = config::load_memory(st.sites.state_dir())
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(notes))
}

async fn add_memory(
    State(st): State<Arc<AiState>>,
    body: Result<Json<AddMemoryRequest>, JsonRejection>,
) -> Result<Json<Vec<config::IncidentNote>>, ApiError> {
    let Json(req) = body?;
    let notes = config::append_memory(
        st.sites.state_dir(),
        req.title,
        req.summary,
        req.severity,
    )
    .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(notes))
}

async fn delete_memory_item(
    State(st): State<Arc<AiState>>,
    path: Path<String>,
) -> Result<Json<Vec<config::IncidentNote>>, ApiError> {
    let Path(id) = path;
    let notes = config::delete_memory(st.sites.state_dir(), &id)
        .map_err(|e| ApiError::new(StatusCode::NOT_FOUND, e))?;
    Ok(Json(notes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_api_keys_and_preserves_existing_secret_on_blank_update() {
        let initial = config::merge_config(
            &config::AiConfig::default(),
            config::AiConfigUpdate {
                enabled: true,
                mode: config::AiMode::Guarded,
                allow_log_reading: true,
                fast_provider_id: Some("gemini-flash".into()),
                deep_provider_id: Some("claude-sonnet".into()),
                providers: vec![
                    config::ProviderUpdateInput {
                        id: "claude-sonnet".into(),
                        name: "Claude Sonnet".into(),
                        kind: config::AiProviderKind::Anthropic,
                        model: "claude-sonnet-4-5".into(),
                        base_url: None,
                        api_key: Some("sk-ant-api03-verysecretkey9988".into()),
                        clear_api_key: false,
                        enabled: true,
                        priority: 1,
                    },
                    config::ProviderUpdateInput {
                        id: "gemini-flash".into(),
                        name: "Gemini Flash".into(),
                        kind: config::AiProviderKind::Gemini,
                        model: "gemini-2.5-flash".into(),
                        base_url: None,
                        api_key: Some("AIzaSyDummyTestKey123456".into()),
                        clear_api_key: false,
                        enabled: true,
                        priority: 2,
                    },
                ],
                alert_webhook_url: None,
                telegram_bot_token: Some("123456:ABC-DEF".into()),
                clear_telegram_token: false,
                telegram_chat_id: "-10012345".into(),
                monthly_token_limit: Some(500_000),
                watchdog: None,
            },
        )
        .unwrap();

        let pub_view = config::to_public_config(&initial);
        assert!(pub_view.providers[0].has_api_key);
        assert_eq!(pub_view.providers[0].api_key_hint, "sk-a…9988");
        assert!(pub_view.has_telegram_token);
        assert_eq!(pub_view.monthly_token_limit, 500_000);

        let updated = config::merge_config(
            &initial,
            config::AiConfigUpdate {
                enabled: true,
                mode: config::AiMode::Auto,
                allow_log_reading: false,
                fast_provider_id: Some("gemini-flash".into()),
                deep_provider_id: Some("claude-sonnet".into()),
                providers: vec![
                    config::ProviderUpdateInput {
                        id: "claude-sonnet".into(),
                        name: "Claude Sonnet".into(),
                        kind: config::AiProviderKind::Anthropic,
                        model: "claude-sonnet-4-5".into(),
                        base_url: None,
                        api_key: Some("".into()),
                        clear_api_key: false,
                        enabled: true,
                        priority: 1,
                    },
                ],
                alert_webhook_url: Some("https://hooks.example.com/alert".into()),
                telegram_bot_token: None,
                clear_telegram_token: false,
                telegram_chat_id: "-10012345".into(),
                monthly_token_limit: None,
                watchdog: None,
            },
        )
        .unwrap();
        assert_eq!(updated.providers[0].api_key, "sk-ant-api03-verysecretkey9988");
        assert_eq!(updated.telegram_bot_token, "123456:ABC-DEF");
    }

    #[test]
    fn rejects_ssrf_and_parses_structured_ai_reply_safely() {
        assert!(config::validate_endpoint_url("http://169.254.169.254/latest", true).is_err());
        assert!(config::validate_endpoint_url("http://127.0.0.1:11434/v1", true).is_ok());
        assert!(config::validate_endpoint_url("http://127.0.0.1:8080/hook", false).is_err());

        let raw = "```json\n{\n\
            \"reply\": \"IP 203.0.113.9 đang brute-force wp-login.php.\",\n\
            \"severity\": \"high\",\n\
            \"diagnosis\": \"Brute-force WordPress\",\n\
            \"proposed_actions\": [\n\
              {\"action\": \"firewall_block_ip\", \"ip\": \"203.0.113.9\", \"reason\": \"Brute force\"},\n\
              {\"action\": \"firewall_block_ip\", \"ip\": \"127.0.0.1\", \"reason\": \"Loopback hack\"},\n\
              {\"action\": \"delete_database\", \"engine\": \"postgres\", \"db_name\": \"shop_db\", \"confirm\": true, \"reason\": \"Injected confirm\"}\n\
            ]\n\
        }\n```";
        let parsed = tools::parse_structured_ai_response(raw);
        assert_eq!(parsed.severity.as_deref(), Some("high"));
        assert_eq!(parsed.proposed_actions.len(), 2);
        assert!(matches!(
            &parsed.proposed_actions[0],
            tools::AiProposedAction::FirewallBlockIp { ip, .. } if ip == "203.0.113.9"
        ));
        assert_eq!(
            parsed.proposed_actions[1].tier(),
            tools::ActionTier::Tier2Destructive
        );
        assert!(
            !parsed.proposed_actions[1].is_confirmed_destructive(),
            "LLM must never pre-confirm a Tier-2 destructive action"
        );
        // AI must not open internal DB/Docker ports publicly
        assert!(tools::validate_action(&tools::AiProposedAction::FirewallAllowPort {
            port: 3306,
            proto: mpn_protocol::FirewallProto::Tcp,
            reason: "Expose DB".into(),
        })
        .is_err());
        assert!(tools::validate_action(&tools::AiProposedAction::FirewallAllowPort {
            port: 8080,
            proto: mpn_protocol::FirewallProto::Tcp,
            reason: "Open app port".into(),
        })
        .is_ok());
    }

    #[test]
    fn orders_failover_candidates_by_profile_and_priority() {
        let cfg = config::AiConfig {
            enabled: true,
            fast_provider_id: Some("gemini".into()),
            deep_provider_id: Some("claude".into()),
            providers: vec![
                config::AiProviderConfig {
                    id: "claude".into(),
                    name: "Claude".into(),
                    kind: config::AiProviderKind::Anthropic,
                    model: "claude-sonnet-4-5".into(),
                    base_url: None,
                    api_key: "sk-ant-test".into(),
                    enabled: true,
                    priority: 5,
                },
                config::AiProviderConfig {
                    id: "gemini".into(),
                    name: "Gemini".into(),
                    kind: config::AiProviderKind::Gemini,
                    model: "gemini-2.5-flash".into(),
                    base_url: None,
                    api_key: "AIzaTest".into(),
                    enabled: true,
                    priority: 1,
                },
                config::AiProviderConfig {
                    id: "ollama".into(),
                    name: "Ollama Local".into(),
                    kind: config::AiProviderKind::Openai,
                    model: "qwen2.5:14b".into(),
                    base_url: Some("http://127.0.0.1:11434/v1".into()),
                    api_key: String::new(),
                    enabled: true,
                    priority: 10,
                },
            ],
            ..Default::default()
        };

        let deep_list = providers::ordered_candidates(&cfg, providers::AiProfile::Deep);
        assert_eq!(deep_list[0].id, "claude");
        assert_eq!(deep_list[1].id, "gemini");
        assert_eq!(deep_list[2].id, "ollama");

        let fast_list = providers::ordered_candidates(&cfg, providers::AiProfile::Fast);
        assert_eq!(fast_list[0].id, "gemini");
    }
}
