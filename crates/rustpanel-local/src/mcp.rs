//! Native MCP (Model Context Protocol) JSON-RPC 2.0 stdio server for Claude Code, LightCode, Cursor, and Codex.
//!
//! Connects read-only to `/var/lib/rustpanel-local/sites.json` (no lock contention with `rustpanel-local serve`)
//! and routes host telemetry/operations strictly through the allowlisted `mpn-root` Unix socket.

use crate::sites::SiteManager;
use mpn_agent::{
    collect_local_telemetry,
    root_client::{call_root, default_root_socket},
    security_triage::redact_sensitive,
};
use mpn_protocol::{
    site::is_valid_site_name, CronOp, DatabaseOp, DockerOp, MalwareScanScope, RootRequest,
    SecurityOp, ServiceAction, SiteLogKind,
};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

fn tool_definitions() -> Value {
    json!([
        {
            "name": "server_overview",
            "description": "Read host CPU, RAM, disk, uptime, OS, helper connectivity, and site count.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "list_sites",
            "description": "List all websites managed by RustPanel Local with domains, runtime, SSL mode, and health status.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "get_site_logs",
            "description": "Read bounded, secret-redacted logs for a managed website.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site": { "type": "string", "description": "Website name" },
                    "kind": { "type": "string", "enum": ["service", "nginx_error", "nginx_access", "php_fpm"] },
                    "tail": { "type": "integer", "minimum": 1, "maximum": 500 }
                },
                "required": ["site"],
                "additionalProperties": false
            }
        },
        {
            "name": "security_triage",
            "description": "Run deterministic security triage: listening port audit (0.0.0.0 exposure), traffic anomalies, ModSecurity WAF hits, Fail2ban bans, and risk score.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "security_overview",
            "description": "Read firewall rules, Fail2ban jails, WAF status, and last ClamAV malware scan.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "list_databases",
            "description": "List MariaDB/MySQL, PostgreSQL, and MongoDB engine status and user databases.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "list_docker",
            "description": "Inspect Docker Engine status, containers, and images.",
            "inputSchema": {
                "type": "object",
                "properties": { "include_images": { "type": "boolean" } },
                "additionalProperties": false
            }
        },
        {
            "name": "get_docker_logs",
            "description": "Read bounded, secret-redacted logs of a Docker container.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "container_id": { "type": "string" },
                    "tail": { "type": "integer", "minimum": 1, "maximum": 500 }
                },
                "required": ["container_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "list_cron",
            "description": "List scheduled cron jobs managed in /etc/cron.d/rustpanel-local.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "list_runtimes",
            "description": "List installed web, language, container, and database runtimes on the VPS.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "control_site_service",
            "description": "Start, stop, or restart a managed website service.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site": { "type": "string" },
                    "action": { "type": "string", "enum": ["start", "stop", "restart"] }
                },
                "required": ["site", "action"],
                "additionalProperties": false
            }
        },
        {
            "name": "firewall_block_ip",
            "description": "Block an attacking public IP or CIDR in the host firewall (loopback/SSH safely guarded).",
            "inputSchema": {
                "type": "object",
                "properties": { "ip": { "type": "string" } },
                "required": ["ip"],
                "additionalProperties": false
            }
        },
        {
            "name": "firewall_unblock_ip",
            "description": "Unblock a previously blocked IP or CIDR in the host firewall.",
            "inputSchema": {
                "type": "object",
                "properties": { "ip": { "type": "string" } },
                "required": ["ip"],
                "additionalProperties": false
            }
        },
        {
            "name": "start_malware_scan",
            "description": "Run ClamAV/maldet malware scan on websites or full host.",
            "inputSchema": {
                "type": "object",
                "properties": { "scope": { "type": "string", "enum": ["sites", "full"] } },
                "required": ["scope"],
                "additionalProperties": false
            }
        }
    ])
}

async fn rpc_root(socket: &str, request: &RootRequest, timeout_secs: u64) -> Result<Value, String> {
    let reply = call_root(socket, request, Duration::from_secs(timeout_secs))
        .await
        .map_err(|e| format!("Không kết nối được mpn-root: {e}"))?;
    if !reply.ok {
        return Err(if reply.message.trim().is_empty() {
            "mpn-root từ chối yêu cầu.".into()
        } else {
            reply.message
        });
    }
    Ok(reply
        .data
        .unwrap_or_else(|| json!({ "ok": true, "message": reply.message })))
}

async fn execute_tool(
    data_dir: &Path,
    socket: &str,
    name: &str,
    args: &Value,
) -> Result<Value, String> {
    match name {
        "server_overview" => {
            let telemetry = tokio::task::spawn_blocking(collect_local_telemetry)
                .await
                .map_err(|e| e.to_string())?;
            let ping = call_root(socket, &RootRequest::Ping, Duration::from_secs(2))
                .await
                .is_ok_and(|r| r.ok);
            let sites = SiteManager::read_sites_readonly(data_dir)
                .map(|s| s.len())
                .unwrap_or(0);
            Ok(json!({
                "helper_online": ping,
                "site_count": sites,
                "telemetry": telemetry,
            }))
        }
        "list_sites" => {
            let sites = SiteManager::read_sites_readonly(data_dir).map_err(|e| e.message)?;
            let summaries: Vec<_> = sites.into_iter().map(|(_, s, _)| s).collect();
            Ok(json!({ "sites": summaries }))
        }
        "get_site_logs" => {
            let site_name = args["site"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số site.".to_string())?;
            if !is_valid_site_name(site_name) {
                return Err("Tên site không hợp lệ.".into());
            }
            let kind = match args["kind"].as_str().unwrap_or("service") {
                "service" => SiteLogKind::Service,
                "nginx_error" => SiteLogKind::NginxError,
                "nginx_access" => SiteLogKind::NginxAccess,
                "php_fpm" => SiteLogKind::PhpFpm,
                other => return Err(format!("Loại log '{other}' không hỗ trợ.")),
            };
            let tail = args["tail"].as_u64().unwrap_or(150).clamp(1, 500) as usize;
            let entries = SiteManager::read_sites_readonly(data_dir).map_err(|e| e.message)?;
            let (owner_id, _, site) = entries
                .into_iter()
                .find(|(_, _, cfg)| cfg.name == site_name)
                .ok_or_else(|| format!("Không tìm thấy site '{site_name}'."))?;
            let mut data = rpc_root(
                socket,
                &RootRequest::SiteLogs {
                    site,
                    log_kind: kind,
                    tail,
                    owner_id: Some(owner_id),
                },
                15,
            )
            .await?;
            if let Some(raw) = data["logs"].as_str() {
                data["logs"] = Value::String(redact_sensitive(raw));
            }
            Ok(data)
        }
        "security_triage" => rpc_root(socket, &RootRequest::SecurityTriage, 20).await,
        "security_overview" => {
            rpc_root(
                socket,
                &RootRequest::Security {
                    op: SecurityOp::Overview,
                },
                15,
            )
            .await
        }
        "list_databases" => {
            rpc_root(
                socket,
                &RootRequest::Database {
                    op: DatabaseOp::Overview,
                },
                15,
            )
            .await
        }
        "list_docker" => {
            let include_images = args["include_images"].as_bool().unwrap_or(false);
            rpc_root(socket, &RootRequest::DockerInspect { include_images }, 15).await
        }
        "get_docker_logs" => {
            let container_id = args["container_id"]
                .as_str()
                .ok_or_else(|| "Thiếu container_id.".to_string())?
                .to_string();
            let tail = args["tail"].as_u64().unwrap_or(120).clamp(1, 500) as usize;
            let op = DockerOp::ContainerLogs { container_id, tail };
            op.validate()?;
            let mut data = rpc_root(socket, &RootRequest::Docker { op }, 15).await?;
            if let Some(raw) = data["logs"].as_str() {
                data["logs"] = Value::String(redact_sensitive(raw));
            }
            Ok(data)
        }
        "list_cron" => rpc_root(socket, &RootRequest::Cron { op: CronOp::List }, 10).await,
        "list_runtimes" => rpc_root(socket, &RootRequest::ListRuntimes, 15).await,
        "control_site_service" => {
            let site_name = args["site"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số site.".to_string())?;
            if !is_valid_site_name(site_name) {
                return Err("Tên site không hợp lệ.".into());
            }
            let action = match args["action"].as_str() {
                Some("start") => ServiceAction::Start,
                Some("stop") => ServiceAction::Stop,
                Some("restart") => ServiceAction::Restart,
                _ => return Err("action cần là start, stop hoặc restart.".into()),
            };
            let entries = SiteManager::read_sites_readonly(data_dir).map_err(|e| e.message)?;
            let (owner_id, _, site) = entries
                .into_iter()
                .find(|(_, _, cfg)| cfg.name == site_name)
                .ok_or_else(|| format!("Không tìm thấy site '{site_name}'."))?;
            let req = RootRequest::SiteOperation {
                operation_id: Uuid::new_v4(),
                command: Box::new(RootRequest::LocalSiteCommand {
                    owner_id,
                    create: false,
                    command: Box::new(RootRequest::ControlSiteService { site, action }),
                }),
            };
            rpc_root(socket, &req, 30).await
        }
        "firewall_block_ip" => {
            let ip = args["ip"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số ip.".to_string())?
                .to_string();
            let op = SecurityOp::FirewallBlockIp { ip };
            op.validate().map_err(|e| e.to_string())?;
            rpc_root(socket, &RootRequest::Security { op }, 20).await
        }
        "firewall_unblock_ip" => {
            let ip = args["ip"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số ip.".to_string())?
                .to_string();
            let op = SecurityOp::FirewallUnblockIp { ip };
            op.validate().map_err(|e| e.to_string())?;
            rpc_root(socket, &RootRequest::Security { op }, 20).await
        }
        "start_malware_scan" => {
            let scope = match args["scope"].as_str() {
                Some("sites") => MalwareScanScope::Sites,
                Some("full") => MalwareScanScope::Full,
                _ => return Err("scope cần là 'sites' hoặc 'full'.".into()),
            };
            let op = SecurityOp::MalwareScanStart { scope };
            op.validate().map_err(|e| e.to_string())?;
            rpc_root(socket, &RootRequest::Security { op }, 180).await
        }
        other => Err(format!("Unknown tool: {other}")),
    }
}

pub async fn handle_rpc_line(data_dir: &Path, socket: &str, line: &str) -> Option<Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let req: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Parse error: {e}") }
            }));
        }
    };
    let id = req.get("id").cloned();
    let method = req["method"].as_str().unwrap_or("");
    let Some(id) = id else {
        // Notification (e.g. notifications/initialized) -> no response
        return None;
    };

    let response = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "rustpanel", "version": env!("CARGO_PKG_VERSION") }
            }
        }),
        "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tool_definitions() }
        }),
        "tools/call" => {
            let tool_name = req["params"]["name"].as_str().unwrap_or("");
            let args = &req["params"]["arguments"];
            match execute_tool(data_dir, socket, tool_name, args).await {
                Ok(data) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&data).unwrap_or_default() }],
                        "isError": false
                    }
                }),
                Err(err) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": err }],
                        "isError": true
                    }
                }),
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        }),
    };
    Some(response)
}

pub async fn serve_stdio() -> io::Result<()> {
    let data_dir = std::env::var_os("RUSTPANEL_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/var/lib/rustpanel-local".into());
    let socket = default_root_socket();
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line_res in stdin.lock().lines() {
        let line = line_res?;
        if let Some(resp) = handle_rpc_line(&data_dir, &socket, &line).await {
            let serialized = serde_json::to_string(&resp).unwrap_or_default();
            writeln!(stdout, "{serialized}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn mcp_initialize_lists_fourteen_tools_and_executes_overview() {
        let dir = tempdir().unwrap();
        let sock = dir.path().join("missing.sock");
        let sock_str = sock.to_string_lossy();

        let init = handle_rpc_line(
            dir.path(),
            &sock_str,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .await
        .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "rustpanel");

        let list = handle_rpc_line(
            dir.path(),
            &sock_str,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        )
        .await
        .unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 14);

        let notif = handle_rpc_line(
            dir.path(),
            &sock_str,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        )
        .await;
        assert!(notif.is_none());

        let ping = handle_rpc_line(
            dir.path(),
            &sock_str,
            r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#,
        )
        .await
        .unwrap();
        assert_eq!(ping["result"], json!({}));

        let unknown = handle_rpc_line(
            dir.path(),
            &sock_str,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"raw_shell","arguments":{}}}"#,
        )
        .await
        .unwrap();
        assert_eq!(unknown["result"]["isError"], true);

        let ov = handle_rpc_line(
            dir.path(),
            &sock_str,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"server_overview","arguments":{}}}"#,
        )
        .await
        .unwrap();
        assert_eq!(ov["result"]["isError"], false);
        assert!(ov["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("helper_online"));
    }
}
