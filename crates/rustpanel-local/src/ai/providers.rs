//! Multi-provider AI adapter (Anthropic Claude, OpenAI/OpenRouter/Ollama, Google Gemini)
//! with task routing and automatic failover when a provider errors or hits rate/quota limits.

use super::config::{is_local_http_url, AiConfig, AiProviderConfig, AiProviderKind};
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiProfile {
    Fast,
    Deep,
}

#[derive(Debug, Clone)]
pub struct ChatTurn {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct AiCompletion {
    pub text: String,
    pub provider_id: String,
    pub provider_name: String,
    pub model: String,
    pub failover_used: bool,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub latency_ms: u64,
}

fn is_local_free_provider(p: &AiProviderConfig) -> bool {
    p.api_key.trim().is_empty()
        && p.kind == AiProviderKind::Openai
        && p.base_url
            .as_deref()
            .and_then(|u| Url::parse(u).ok())
            .is_some_and(|u| is_local_http_url(&u))
}

fn is_provider_usable(p: &AiProviderConfig) -> bool {
    if !p.enabled {
        return false;
    }
    !p.api_key.trim().is_empty() || is_local_free_provider(p)
}

pub fn monthly_budget_exceeded(cfg: &AiConfig) -> bool {
    if cfg.monthly_token_limit == 0 {
        return false;
    }
    let this_month = chrono::Utc::now().format("%Y-%m").to_string();
    if cfg.usage.month != this_month {
        return false;
    }
    cfg.usage
        .input_tokens
        .saturating_add(cfg.usage.output_tokens)
        >= cfg.monthly_token_limit
}

pub fn ordered_candidates(cfg: &AiConfig, profile: AiProfile) -> Vec<AiProviderConfig> {
    let preferred_id = match profile {
        AiProfile::Fast => cfg.fast_provider_id.as_deref(),
        AiProfile::Deep => cfg.deep_provider_id.as_deref(),
    };
    let mut usable: Vec<AiProviderConfig> = cfg
        .providers
        .iter()
        .filter(|p| is_provider_usable(p))
        .cloned()
        .collect();
    usable.sort_by_key(|p| {
        let is_pref = preferred_id == Some(p.id.as_str());
        (!is_pref, p.priority, p.id.clone())
    });
    usable
}

fn http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent(concat!("rustpanel/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("Không khởi tạo được HTTP client AI: {e}"))
}

async fn call_anthropic(
    client: &reqwest::Client,
    provider: &AiProviderConfig,
    system_prompt: &str,
    turns: &[ChatTurn],
    max_tokens: u32,
) -> Result<(String, u64, u64), String> {
    let base = provider
        .base_url
        .as_deref()
        .unwrap_or("https://api.anthropic.com")
        .trim_end_matches('/');
    let url = if base.ends_with("/v1") {
        format!("{base}/messages")
    } else {
        format!("{base}/v1/messages")
    };
    let messages: Vec<Value> = turns
        .iter()
        .map(|t| {
            let role = if t.role == "assistant" { "assistant" } else { "user" };
            json!({ "role": role, "content": t.content })
        })
        .collect();
    let body = json!({
        "model": provider.model,
        "max_tokens": max_tokens,
        "system": system_prompt,
        "messages": messages,
    });
    let resp = client
        .post(&url)
        .header("x-api-key", &provider.api_key)
        .header("anthropic-version", "2023-06-01")
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("Lỗi mạng tới Anthropic: {e}"))?;
    let status = resp.status();
    let payload: Value = resp
        .json()
        .await
        .map_err(|e| format!("Phản hồi Anthropic không phải JSON: {e}"))?;
    if !status.is_success() {
        let msg = payload["error"]["message"]
            .as_str()
            .unwrap_or("Anthropic từ chối yêu cầu.");
        return Err(format!("HTTP {}: {msg}", status.as_u16()));
    }
    let text = payload["content"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item["text"].as_str())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    if text.trim().is_empty() {
        return Err("Anthropic trả về nội dung rỗng.".into());
    }
    let in_tok = payload["usage"]["input_tokens"].as_u64().unwrap_or(0);
    let out_tok = payload["usage"]["output_tokens"].as_u64().unwrap_or(0);
    Ok((text, in_tok, out_tok))
}

async fn call_openai(
    client: &reqwest::Client,
    provider: &AiProviderConfig,
    system_prompt: &str,
    turns: &[ChatTurn],
    max_tokens: u32,
) -> Result<(String, u64, u64), String> {
    let base = provider
        .base_url
        .as_deref()
        .unwrap_or("https://api.openai.com/v1")
        .trim_end_matches('/');
    let url = if base.ends_with("/v1") {
        format!("{base}/chat/completions")
    } else {
        format!("{base}/v1/chat/completions")
    };
    let mut messages = vec![json!({ "role": "system", "content": system_prompt })];
    for t in turns {
        let role = if t.role == "assistant" { "assistant" } else { "user" };
        messages.push(json!({ "role": role, "content": t.content }));
    }
    let body = json!({
        "model": provider.model,
        "max_tokens": max_tokens,
        "messages": messages,
    });
    let mut req = client.post(&url).json(&body);
    if !provider.api_key.trim().is_empty() {
        req = req.bearer_auth(&provider.api_key);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("Lỗi mạng tới OpenAI endpoint: {e}"))?;
    let status = resp.status();
    let payload: Value = resp
        .json()
        .await
        .map_err(|e| format!("Phản hồi OpenAI không phải JSON: {e}"))?;
    if !status.is_success() {
        let msg = payload["error"]["message"]
            .as_str()
            .unwrap_or("OpenAI endpoint từ chối yêu cầu.");
        return Err(format!("HTTP {}: {msg}", status.as_u16()));
    }
    let text = payload["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("")
        .to_string();
    if text.trim().is_empty() {
        return Err("Model trả về nội dung rỗng.".into());
    }
    let in_tok = payload["usage"]["prompt_tokens"].as_u64().unwrap_or(0);
    let out_tok = payload["usage"]["completion_tokens"].as_u64().unwrap_or(0);
    Ok((text, in_tok, out_tok))
}

async fn call_gemini(
    client: &reqwest::Client,
    provider: &AiProviderConfig,
    system_prompt: &str,
    turns: &[ChatTurn],
    max_tokens: u32,
) -> Result<(String, u64, u64), String> {
    let base = provider
        .base_url
        .as_deref()
        .unwrap_or("https://generativelanguage.googleapis.com")
        .trim_end_matches('/');
    let url = format!("{base}/v1beta/models/{}:generateContent", provider.model);
    let contents: Vec<Value> = turns
        .iter()
        .map(|t| {
            let role = if t.role == "assistant" { "model" } else { "user" };
            json!({ "role": role, "parts": [{ "text": t.content }] })
        })
        .collect();
    let body = json!({
        "systemInstruction": { "parts": [{ "text": system_prompt }] },
        "contents": contents,
        "generationConfig": { "maxOutputTokens": max_tokens }
    });
    let resp = client
        .post(&url)
        .header("x-goog-api-key", &provider.api_key)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("Lỗi mạng tới Gemini: {e}"))?;
    let status = resp.status();
    let payload: Value = resp
        .json()
        .await
        .map_err(|e| format!("Phản hồi Gemini không phải JSON: {e}"))?;
    if !status.is_success() {
        let msg = payload["error"]["message"]
            .as_str()
            .unwrap_or("Gemini từ chối yêu cầu.");
        return Err(format!("HTTP {}: {msg}", status.as_u16()));
    }
    let text = payload["candidates"][0]["content"]["parts"]
        .as_array()
        .map(|parts| {
            parts
                .iter()
                .filter_map(|p| p["text"].as_str())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    if text.trim().is_empty() {
        return Err("Gemini trả về nội dung rỗng.".into());
    }
    let in_tok = payload["usageMetadata"]["promptTokenCount"]
        .as_u64()
        .unwrap_or(0);
    let out_tok = payload["usageMetadata"]["candidatesTokenCount"]
        .as_u64()
        .unwrap_or(0);
    Ok((text, in_tok, out_tok))
}

async fn call_single(
    client: &reqwest::Client,
    provider: &AiProviderConfig,
    system_prompt: &str,
    turns: &[ChatTurn],
    max_tokens: u32,
) -> Result<(String, u64, u64), String> {
    match provider.kind {
        AiProviderKind::Anthropic => {
            call_anthropic(client, provider, system_prompt, turns, max_tokens).await
        }
        AiProviderKind::Openai => {
            call_openai(client, provider, system_prompt, turns, max_tokens).await
        }
        AiProviderKind::Gemini => {
            call_gemini(client, provider, system_prompt, turns, max_tokens).await
        }
    }
}

/// Calls enabled providers in priority order with automatic failover if a provider fails or hits quota.
pub async fn complete_with_failover(
    cfg: &AiConfig,
    profile: AiProfile,
    system_prompt: &str,
    turns: &[ChatTurn],
) -> Result<AiCompletion, String> {
    let mut candidates = ordered_candidates(cfg, profile);
    if candidates.is_empty() {
        return Err(
            "Chưa có AI provider nào được bật và có API key hợp lệ. Hãy cấu hình trong mục Trợ lý AI."
                .into(),
        );
    }
    if monthly_budget_exceeded(cfg) {
        candidates.retain(is_local_free_provider);
        if candidates.is_empty() {
            return Err(format!(
                "Đã chạm hạn mức ngân sách AI tháng này ({} tokens). Hãy tăng 'Hạn mức token/tháng' trong Trợ lý AI & MCP hoặc dùng Ollama nội bộ.",
                cfg.monthly_token_limit
            ));
        }
    }
    let client = http_client()?;
    let mut errors = Vec::new();
    for (idx, provider) in candidates.iter().enumerate() {
        let started = Instant::now();
        match call_single(&client, provider, system_prompt, turns, 2048).await {
            Ok((text, input_tokens, output_tokens)) => {
                return Ok(AiCompletion {
                    text,
                    provider_id: provider.id.clone(),
                    provider_name: provider.name.clone(),
                    model: provider.model.clone(),
                    failover_used: idx > 0,
                    input_tokens,
                    output_tokens,
                    latency_ms: started.elapsed().as_millis() as u64,
                });
            }
            Err(err) => {
                errors.push(format!("{} ({}): {}", provider.name, provider.model, err));
            }
        }
    }
    Err(format!(
        "Tất cả AI provider đều thất bại: {}",
        errors.join(" | ")
    ))
}

pub async fn test_provider(provider: &AiProviderConfig) -> Result<Value, String> {
    if !is_provider_usable(provider) {
        return Err("Provider chưa bật hoặc thiếu API key.".into());
    }
    let client = http_client()?;
    let started = Instant::now();
    let turns = [ChatTurn {
        role: "user".into(),
        content: "Reply with exactly: OK".into(),
    }];
    let (reply, _, _) = call_single(
        &client,
        provider,
        "You are a connectivity test. Reply with OK.",
        &turns,
        32,
    )
    .await?;
    Ok(json!({
        "ok": true,
        "provider_id": provider.id,
        "name": provider.name,
        "model": provider.model,
        "latency_ms": started.elapsed().as_millis() as u64,
        "reply": reply.trim(),
    }))
}
