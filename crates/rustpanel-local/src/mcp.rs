//! Native MCP (Model Context Protocol) JSON-RPC 2.0 stdio server for Claude Code, LightCode, Cursor, and Codex.
//!
//! Exposes 35 safe, allowlisted operational tools covering all RustPanel subsystems
//! (Websites, Site Files, Databases, Cron, Docker, Security/Firewall, Runtimes, Backups,
//! Cloudflare Tunnel, and AI Audit/Memory). Connects read-only to `sites.json` (zero lock
//! contention with `rustpanel-local serve`), routes host operations strictly through `mpn-root`,
//! enforces explicit `confirm: true` on destructive tools, and logs every write to `ai-audit.json`.

use crate::ai::config::{append_audit, load_audit, load_config, load_memory, load_watchdog_state};
use crate::ai::tools::generate_strong_password;
use crate::sites::SiteManager;
use mpn_agent::{
    collect_local_telemetry,
    root_client::{call_root, default_root_socket},
    runtime_installer::validate_runtime_label,
    security_triage::redact_sensitive,
};
use mpn_protocol::{
    is_safe_site_relative_dir, is_safe_site_relative_file_path, is_valid_cron_id,
    site::is_valid_site_name, site_file_permissions, CloudflareTunnelOp, CronJob, CronOp,
    DatabaseEngine, DatabaseOp, DockerOp, FirewallProto, MalwareScanScope, RootRequest, SecurityOp,
    ServiceAction, SiteLogKind,
};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

fn tool_definitions() -> Value {
    let mut read_tools = json!([
        // --- Read / Inspect (20 tools) ---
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
            "name": "list_site_files",
            "description": "List files and directories inside a managed website root.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site": { "type": "string" },
                    "dir": { "type": "string", "description": "Relative directory path (empty for root)" }
                },
                "required": ["site"],
                "additionalProperties": false
            }
        },
        {
            "name": "read_site_file",
            "description": "Read a text file inside a managed website root (secrets automatically redacted).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site": { "type": "string" },
                    "rel_path": { "type": "string" }
                },
                "required": ["site", "rel_path"],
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
            "name": "list_backup_targets",
            "description": "List configured rustic backup repository profiles on the VPS.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "backup_storage_status",
            "description": "Inspect rustic and rclone installation status and all configured backup storage profiles (Local, S3/R2, Google Drive, OneDrive).",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "tunnel_status",
            "description": "Inspect Cloudflare Tunnel (cloudflared) installation, service state, mode, and active public URL.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "list_ai_audit",
            "description": "Read recent AI/MCP operational audit entries and VPS incident memory notes.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "watchdog_status",
            "description": "Read 24/7 AI Watchdog configuration, scan counts, auto-blocks, auto-heals, and recent findings.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "list_deployments",
            "description": "List recent Git/manual/MCP deployment records with commit SHA, branch, trigger source, duration, and status.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site": { "type": "string", "description": "Optional website name filter" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "get_deploy_config",
            "description": "Inspect Git Push-to-Deploy webhook enablement, webhook path, Git Auto-Poll interval, last polled commit, and masked secret prefix (never leaks full secret).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site": { "type": "string", "description": "Optional website name filter" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "uptime_status",
            "description": "Read HTTP uptime percentage, average latency, last HTTP status code, and recent check history for managed websites.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "list_site_errors",
            "description": "List captured runtime/JS error issues for managed websites (secret-redacted, grouped by fingerprint).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site": { "type": "string", "description": "Optional website name filter" },
                    "status": { "type": "string", "enum": ["open", "resolved", "ignored", "all"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "site_analytics",
            "description": "Read privacy-first 24h web analytics (pageviews, unique visitors, average load time, top paths, top referrers) for managed websites.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site": { "type": "string", "description": "Optional website name filter" }
                },
                "additionalProperties": false
            }
        }
    ]);
    let write_tools = json!([
        // --- Operate / Tier-1 & Tier-2 (23 tools) ---
        {
            "name": "site_deploy_key",
            "description": "Inspect or generate a per-site Ed25519 SSH Deploy Key for pulling private Git repositories (never returns private key material).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site": { "type": "string", "description": "Website name" },
                    "generate": { "type": "boolean", "description": "If true, create the Ed25519 key pair when missing" }
                },
                "required": ["site"],
                "additionalProperties": false
            }
        },
        {
            "name": "deploy_site",
            "description": "Trigger a zero-downtime redeploy for a managed website (staged Git rollout when the site uses a Git repository). Audited in AI audit log and deployment history.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site": { "type": "string", "description": "Website name" },
                    "reason": { "type": "string", "description": "Optional short note recorded in deployment history" }
                },
                "required": ["site"],
                "additionalProperties": false
            }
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
            "name": "write_site_file",
            "description": "Create or update a file inside a managed website root (0600 enforced automatically for .env/credentials).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site": { "type": "string" },
                    "rel_path": { "type": "string" },
                    "content": { "type": "string" },
                    "permissions": { "type": "string", "enum": ["0644", "0640", "0600", "0755"] },
                    "restart_service": { "type": "boolean" }
                },
                "required": ["site", "rel_path", "content"],
                "additionalProperties": false
            }
        },
        {
            "name": "delete_site_file",
            "description": "Tier-2 destructive: delete a file inside a managed website root (requires confirm=true).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site": { "type": "string" },
                    "rel_path": { "type": "string" },
                    "confirm": { "type": "boolean" }
                },
                "required": ["site", "rel_path", "confirm"],
                "additionalProperties": false
            }
        },
        {
            "name": "create_database",
            "description": "Create a MariaDB, PostgreSQL, or MongoDB database and user (auto-generates a strong 24-char password if omitted).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "engine": { "type": "string", "enum": ["mariadb", "postgres", "mongodb"] },
                    "db_name": { "type": "string" },
                    "username": { "type": "string" },
                    "password": { "type": "string" }
                },
                "required": ["engine", "db_name", "username"],
                "additionalProperties": false
            }
        },
        {
            "name": "reset_database_password",
            "description": "Reset password for an existing MariaDB, PostgreSQL, or MongoDB user.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "engine": { "type": "string", "enum": ["mariadb", "postgres", "mongodb"] },
                    "username": { "type": "string" },
                    "db_name": { "type": "string" },
                    "password": { "type": "string" }
                },
                "required": ["engine", "username"],
                "additionalProperties": false
            }
        },
        {
            "name": "delete_database",
            "description": "Tier-2 destructive: permanently drop a user database (requires confirm=true).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "engine": { "type": "string", "enum": ["mariadb", "postgres", "mongodb"] },
                    "db_name": { "type": "string" },
                    "drop_user": { "type": "string" },
                    "confirm": { "type": "boolean" }
                },
                "required": ["engine", "db_name", "confirm"],
                "additionalProperties": false
            }
        },
        {
            "name": "upsert_cron_job",
            "description": "Create or update a scheduled cron job in /etc/cron.d/rustpanel-local.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "name": { "type": "string" },
                    "schedule": { "type": "string" },
                    "user": { "type": "string" },
                    "command": { "type": "string" },
                    "enabled": { "type": "boolean" }
                },
                "required": ["id", "name", "schedule", "user", "command"],
                "additionalProperties": false
            }
        },
        {
            "name": "run_cron_job",
            "description": "Immediately execute an existing managed cron job and return its output.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"],
                "additionalProperties": false
            }
        },
        {
            "name": "delete_cron_job",
            "description": "Tier-2 destructive: delete a managed cron job (requires confirm=true).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "confirm": { "type": "boolean" }
                },
                "required": ["id", "confirm"],
                "additionalProperties": false
            }
        },
        {
            "name": "control_docker_container",
            "description": "Start, stop, or restart a Docker container.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "container_id": { "type": "string" },
                    "action": { "type": "string", "enum": ["start", "stop", "restart"] }
                },
                "required": ["container_id", "action"],
                "additionalProperties": false
            }
        },
        {
            "name": "deploy_docker_stack",
            "description": "Validate and deploy a hardened Docker Compose stack (ports must bind 127.0.0.1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "stack_name": { "type": "string" },
                    "compose_yaml": { "type": "string" }
                },
                "required": ["stack_name", "compose_yaml"],
                "additionalProperties": false
            }
        },
        {
            "name": "firewall_allow_port",
            "description": "Open a TCP or UDP port in the host firewall.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "proto": { "type": "string", "enum": ["tcp", "udp"] }
                },
                "required": ["port", "proto"],
                "additionalProperties": false
            }
        },
        {
            "name": "firewall_remove_port",
            "description": "Close a TCP or UDP port in the host firewall.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "proto": { "type": "string", "enum": ["tcp", "udp"] }
                },
                "required": ["port", "proto"],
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
            "name": "fail2ban_unban",
            "description": "Unban an IP address from a Fail2ban jail.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "jail": { "type": "string" },
                    "ip": { "type": "string" }
                },
                "required": ["jail", "ip"],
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
        },
        {
            "name": "install_runtime",
            "description": "Install a runtime or database engine 1-click (e.g. php-8.3, nodejs-22, python-3.12, go-1.24, docker, mariadb, postgres, mongodb, redis).",
            "inputSchema": {
                "type": "object",
                "properties": { "runtime_label": { "type": "string" } },
                "required": ["runtime_label"],
                "additionalProperties": false
            }
        },
        {
            "name": "install_cloudflared",
            "description": "Download and install the official Cloudflare Tunnel (cloudflared) binary for this CPU architecture.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "start_quick_tunnel",
            "description": "Start a TryCloudflare Quick Tunnel targeting a loopback URL (e.g. https://127.0.0.1:443 or http://127.0.0.1:80).",
            "inputSchema": {
                "type": "object",
                "properties": { "target_url": { "type": "string" } },
                "required": ["target_url"],
                "additionalProperties": false
            }
        },
        {
            "name": "stop_tunnel",
            "description": "Stop and disable the managed Cloudflare Tunnel service.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }
    ]);
    if let (Some(dst), Some(src)) = (read_tools.as_array_mut(), write_tools.as_array()) {
        dst.extend(src.iter().cloned());
    }
    read_tools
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

fn parse_db_engine(raw: Option<&str>) -> Result<DatabaseEngine, String> {
    match raw {
        Some("mariadb") => Ok(DatabaseEngine::Mariadb),
        Some("postgres") => Ok(DatabaseEngine::Postgres),
        Some("mongodb") => Ok(DatabaseEngine::Mongodb),
        _ => Err("engine cần là mariadb, postgres hoặc mongodb.".into()),
    }
}

fn parse_proto(raw: Option<&str>) -> Result<FirewallProto, String> {
    match raw {
        Some("tcp") => Ok(FirewallProto::Tcp),
        Some("udp") => Ok(FirewallProto::Udp),
        _ => Err("proto cần là tcp hoặc udp.".into()),
    }
}

fn find_site_readonly(
    data_dir: &Path,
    site_name: &str,
) -> Result<(Uuid, mpn_protocol::SiteConfig), String> {
    if !is_valid_site_name(site_name) {
        return Err("Tên site không hợp lệ.".into());
    }
    let entries = SiteManager::read_sites_readonly(data_dir).map_err(|e| e.message)?;
    entries
        .into_iter()
        .find(|(_, _, cfg)| cfg.name == site_name)
        .map(|(owner_id, _, cfg)| (owner_id, cfg))
        .ok_or_else(|| format!("Không tìm thấy site '{site_name}'."))
}

fn audit_mcp(
    data_dir: &Path,
    tier: &str,
    action: &str,
    target: &str,
    result: &Result<Value, String>,
) {
    match result {
        Ok(v) => {
            let msg = v["message"]
                .as_str()
                .map(redact_sensitive)
                .unwrap_or_else(|| "Hoàn tất".to_string());
            append_audit(
                data_dir,
                "mcp_stdio",
                tier,
                action,
                target,
                "Thực thi qua MCP Server",
                true,
                &msg,
            );
        }
        Err(e) => {
            append_audit(
                data_dir,
                "mcp_stdio",
                tier,
                action,
                target,
                "Thực thi qua MCP Server",
                false,
                &redact_sensitive(e),
            );
        }
    }
}

async fn execute_tool(
    data_dir: &Path,
    socket: &str,
    name: &str,
    args: &Value,
) -> Result<Value, String> {
    match name {
        // --- Read-only tools ---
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
            let (owner_id, site) = find_site_readonly(data_dir, site_name)?;
            let kind = match args["kind"].as_str().unwrap_or("service") {
                "service" => SiteLogKind::Service,
                "nginx_error" => SiteLogKind::NginxError,
                "nginx_access" => SiteLogKind::NginxAccess,
                "php_fpm" => SiteLogKind::PhpFpm,
                other => return Err(format!("Loại log '{other}' không hỗ trợ.")),
            };
            let tail = args["tail"].as_u64().unwrap_or(150).clamp(1, 500) as usize;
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
        "list_site_files" => {
            let site_name = args["site"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số site.".to_string())?;
            let dir = args["dir"].as_str().unwrap_or("").trim().to_string();
            if !is_safe_site_relative_dir(&dir) {
                return Err("Đường dẫn thư mục không hợp lệ.".into());
            }
            let (owner_id, site) = find_site_readonly(data_dir, site_name)?;
            rpc_root(
                socket,
                &RootRequest::ListSiteFiles {
                    site,
                    rel_dir: dir,
                    owner_id: Some(owner_id),
                },
                15,
            )
            .await
        }
        "read_site_file" => {
            let site_name = args["site"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số site.".to_string())?;
            let rel_path = args["rel_path"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số rel_path.".to_string())?
                .trim()
                .to_string();
            if !is_safe_site_relative_file_path(&rel_path) {
                return Err("Đường dẫn tệp không hợp lệ.".into());
            }
            let (owner_id, site) = find_site_readonly(data_dir, site_name)?;
            let mut data = rpc_root(
                socket,
                &RootRequest::ReadSiteFile {
                    site,
                    rel_path,
                    owner_id: Some(owner_id),
                },
                15,
            )
            .await?;
            if let Some(raw) = data["content"].as_str() {
                data["content"] = Value::String(redact_sensitive(raw));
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
        "list_backup_targets" => rpc_root(socket, &RootRequest::BackupTargets, 10).await,
        "backup_storage_status" => {
            rpc_root(
                socket,
                &RootRequest::BackupProfile {
                    op: mpn_protocol::backup::BackupProfileOp::Status,
                },
                15,
            )
            .await
        }
        "tunnel_status" => {
            rpc_root(
                socket,
                &RootRequest::CloudflareTunnel {
                    op: CloudflareTunnelOp::Status,
                },
                15,
            )
            .await
        }
        "list_ai_audit" => {
            let audit = load_audit(data_dir).unwrap_or_default();
            let memory = load_memory(data_dir).unwrap_or_default();
            Ok(json!({ "audit": audit, "incident_memory": memory }))
        }
        "watchdog_status" => {
            let cfg = load_config(data_dir).unwrap_or_default();
            let status = load_watchdog_state(data_dir);
            Ok(json!({ "config": cfg.watchdog, "status": status }))
        }
        "list_deployments" => {
            let site_filter = args["site"].as_str().map(str::trim).filter(|s| !s.is_empty());
            let limit = args["limit"].as_u64().unwrap_or(20).clamp(1, 100) as usize;
            let state = crate::deployments::load_deployments_readonly(data_dir);
            let rows: Vec<_> = state
                .history
                .into_iter()
                .filter(|r| site_filter.is_none_or(|f| r.site == f))
                .take(limit)
                .collect();
            Ok(json!({ "deployments": rows, "count": rows.len() }))
        }
        "get_deploy_config" => {
            let site_filter = args["site"].as_str().map(str::trim).filter(|s| !s.is_empty());
            let sites = SiteManager::read_sites_readonly(data_dir).unwrap_or_default();
            let state = crate::deployments::load_deployments_readonly(data_dir);
            let entries: Vec<Value> = sites
                .into_iter()
                .filter(|(_, s, _)| site_filter.is_none_or(|f| s.name == f))
                .map(|(_, s, cfg)| {
                    let dcfg = state.configs.get(&s.name);
                    let secret_prefix = dcfg
                        .map(|c| c.webhook_secret.as_str())
                        .filter(|sec| !sec.is_empty())
                        .map(|sec| format!("{}…", &sec[..sec.len().min(6)]));
                    json!({
                        "site": s.name,
                        "hostname": s.hostname,
                        "git_repo_url": cfg.codebase.git_repo_url,
                        "git_branch": cfg.codebase.git_branch,
                        "webhook_enabled": dcfg.is_some_and(|c| c.webhook_enabled),
                        "webhook_path": format!("/panel/hooks/deploy/{}", s.name),
                        "webhook_secret_prefix": secret_prefix,
                        "poll_interval_secs": dcfg.map(|c| c.poll_interval_secs).unwrap_or(0),
                        "notify_on_deploy": dcfg.map(|c| c.notify_on_deploy).unwrap_or(true),
                        "last_polled_commit": dcfg.and_then(|c| c.last_polled_commit.clone()),
                        "last_polled_at": dcfg.and_then(|c| c.last_polled_at),
                    })
                })
                .collect();
            Ok(json!({ "configs": entries }))
        }
        "uptime_status" => match crate::uptime::load_uptime_readonly(data_dir) {
            Some(snap) => serde_json::to_value(snap).map_err(|e| e.to_string()),
            None => Ok(json!({ "updated_at": null, "sites": [] })),
        },
        "list_site_errors" => {
            let site_filter = args["site"].as_str().map(str::trim).filter(|s| !s.is_empty());
            let status_filter = args["status"].as_str().unwrap_or("open").trim();
            let limit = args["limit"].as_u64().unwrap_or(20).clamp(1, 100) as usize;
            let store = crate::observability::load_observability_readonly(data_dir);
            let issues: Vec<_> = store
                .issues
                .into_iter()
                .filter(|i| site_filter.is_none_or(|f| i.site == f))
                .filter(|i| match status_filter {
                    "all" => true,
                    "resolved" => i.status == crate::observability::ErrorStatus::Resolved,
                    "ignored" => i.status == crate::observability::ErrorStatus::Ignored,
                    _ => i.status == crate::observability::ErrorStatus::Open,
                })
                .take(limit)
                .collect();
            Ok(json!({ "issues": issues, "count": issues.len() }))
        }
        "site_analytics" => {
            let site_filter = args["site"].as_str().map(str::trim).filter(|s| !s.is_empty());
            let store = crate::observability::load_observability_readonly(data_dir);
            let cutoff = chrono::Utc::now().timestamp() - (23 * 3600);
            let sites: Vec<Value> = store
                .analytics
                .into_iter()
                .filter(|(name, _)| site_filter.is_none_or(|f| name == f))
                .map(|(name, a)| {
                    let (mut pv_24h, mut vis_24h, mut err_24h) = (0u64, 0u64, 0u64);
                    for b in &a.hourly {
                        if b.hour_epoch >= cutoff {
                            pv_24h += b.pageviews;
                            vis_24h += b.visitors;
                            err_24h += b.errors;
                        }
                    }
                    let avg_load_ms = if a.load_samples == 0 {
                        0
                    } else {
                        a.total_load_ms / a.load_samples
                    };
                    json!({
                        "site": name,
                        "total_pageviews": a.total_pageviews,
                        "pageviews_24h": pv_24h,
                        "visitors_24h": vis_24h,
                        "errors_24h": err_24h,
                        "avg_load_ms": avg_load_ms,
                        "top_paths": a.top_paths,
                        "top_referrers": a.top_referrers,
                    })
                })
                .collect();
            Ok(json!({ "sites": sites }))
        }

        // --- Write / Operate tools (audited) ---
        "site_deploy_key" => {
            let site_name = args["site"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số site.".to_string())?
                .trim();
            if !is_valid_site_name(site_name) {
                return Err("Tên site không hợp lệ.".into());
            }
            let generate = args["generate"].as_bool().unwrap_or(false);
            let (owner_id, site) = find_site_readonly(data_dir, site_name)?;
            let res = rpc_root(
                socket,
                &RootRequest::SiteDeployKey {
                    site,
                    owner_id: Some(owner_id),
                    generate,
                    rotate: false,
                },
                15,
            )
            .await;
            if generate {
                audit_mcp(data_dir, "tier1", name, site_name, &res);
            }
            res
        }
        "deploy_site" => {
            let site_name = args["site"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số site.".to_string())?
                .trim();
            if !is_valid_site_name(site_name) {
                return Err("Tên site không hợp lệ.".into());
            }
            let reason = args["reason"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.chars().take(200).collect::<String>());
            let (owner_id, site) = find_site_readonly(data_dir, site_name)?;
            let op_id = Uuid::new_v4();
            let inner = Box::new(RootRequest::LocalSiteCommand {
                owner_id,
                create: false,
                command: Box::new(RootRequest::DeploySite {
                    site: site.clone(),
                    dotenv_content: None,
                    dotenv_expected_sha256: None,
                }),
            });
            let req = if site.uses_git_source() {
                RootRequest::StagedGitOperation {
                    operation_id: op_id,
                    command: inner,
                }
            } else {
                RootRequest::SiteOperation {
                    operation_id: op_id,
                    command: inner,
                }
            };
            let started_at = chrono::Utc::now();
            let res = rpc_root(socket, &req, 180).await;
            let finished_at = chrono::Utc::now();
            let duration_ms = (finished_at - started_at).num_milliseconds().max(0) as u64;
            let (status, summary) = match &res {
                Ok(_) => (
                    crate::deployments::DeployStatus::Success,
                    "Triển khai qua MCP hoàn tất.".to_string(),
                ),
                Err(e) => (
                    crate::deployments::DeployStatus::Failed,
                    redact_sensitive(e),
                ),
            };
            crate::deployments::append_mcp_deployment(
                data_dir,
                crate::deployments::DeploymentRecord {
                    id: Uuid::new_v4(),
                    site: site_name.to_string(),
                    operation_id: Some(op_id),
                    trigger: crate::deployments::DeployTrigger::Mcp,
                    branch: site.codebase.git_branch.clone(),
                    commit_sha: None,
                    commit_message: reason,
                    commit_author: Some("mcp".into()),
                    status,
                    summary,
                    started_at,
                    finished_at: Some(finished_at),
                    duration_ms: Some(duration_ms),
                    build_log: None,
                },
            );
            audit_mcp(data_dir, "tier1", name, site_name, &res);
            res
        }
        "control_site_service" => {
            let site_name = args["site"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số site.".to_string())?;
            let action = match args["action"].as_str() {
                Some("start") => ServiceAction::Start,
                Some("stop") => ServiceAction::Stop,
                Some("restart") => ServiceAction::Restart,
                _ => return Err("action cần là start, stop hoặc restart.".into()),
            };
            let (owner_id, site) = find_site_readonly(data_dir, site_name)?;
            let req = RootRequest::SiteOperation {
                operation_id: Uuid::new_v4(),
                command: Box::new(RootRequest::LocalSiteCommand {
                    owner_id,
                    create: false,
                    command: Box::new(RootRequest::ControlSiteService { site, action }),
                }),
            };
            let res = rpc_root(socket, &req, 30).await;
            audit_mcp(data_dir, "tier1", name, site_name, &res);
            res
        }
        "write_site_file" => {
            let site_name = args["site"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số site.".to_string())?;
            let rel_path = args["rel_path"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số rel_path.".to_string())?
                .trim()
                .to_string();
            let content = args["content"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số content.".to_string())?
                .to_string();
            if !is_safe_site_relative_file_path(&rel_path) {
                return Err("Đường dẫn tệp không hợp lệ.".into());
            }
            if content.len() > 256 * 1024 {
                return Err("Nội dung tệp vượt quá 256 KiB.".into());
            }
            let perm_req = args["permissions"].as_str().unwrap_or("0644");
            let permissions = site_file_permissions(&rel_path, perm_req)
                .ok_or_else(|| "Quyền tệp không hợp lệ.".to_string())?
                .to_string();
            let restart_service = args["restart_service"].as_bool().unwrap_or(false);
            let (owner_id, site) = find_site_readonly(data_dir, site_name)?;
            let req = RootRequest::SiteOperation {
                operation_id: Uuid::new_v4(),
                command: Box::new(RootRequest::LocalSiteCommand {
                    owner_id,
                    create: false,
                    command: Box::new(RootRequest::WriteSiteFile {
                        site,
                        rel_path: rel_path.clone(),
                        content,
                        permissions: permissions.clone(),
                        restart_service,
                    }),
                }),
            };
            let res = rpc_root(socket, &req, 30).await;
            audit_mcp(
                data_dir,
                "tier1",
                name,
                &format!("{site_name}:{rel_path}"),
                &res,
            );
            res
        }
        "delete_site_file" => {
            if args["confirm"].as_bool() != Some(true) {
                return Err("Thao tác phá huỷ delete_site_file yêu cầu confirm=true.".into());
            }
            let site_name = args["site"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số site.".to_string())?;
            let rel_path = args["rel_path"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số rel_path.".to_string())?
                .trim()
                .to_string();
            if !is_safe_site_relative_file_path(&rel_path) {
                return Err("Đường dẫn tệp không hợp lệ.".into());
            }
            let (owner_id, site) = find_site_readonly(data_dir, site_name)?;
            let req = RootRequest::SiteOperation {
                operation_id: Uuid::new_v4(),
                command: Box::new(RootRequest::LocalSiteCommand {
                    owner_id,
                    create: false,
                    command: Box::new(RootRequest::DeleteSiteFile {
                        site,
                        rel_path: rel_path.clone(),
                    }),
                }),
            };
            let res = rpc_root(socket, &req, 20).await;
            audit_mcp(
                data_dir,
                "tier2",
                name,
                &format!("{site_name}:{rel_path}"),
                &res,
            );
            res
        }
        "create_database" => {
            let engine = parse_db_engine(args["engine"].as_str())?;
            let db_name = args["db_name"]
                .as_str()
                .ok_or_else(|| "Thiếu db_name.".to_string())?
                .trim()
                .to_string();
            let username = args["username"]
                .as_str()
                .ok_or_else(|| "Thiếu username.".to_string())?
                .trim()
                .to_string();
            let password = match args["password"].as_str().map(str::trim) {
                Some(p) if !p.is_empty() => p.to_string(),
                _ => generate_strong_password(24)?,
            };
            let op = DatabaseOp::CreateDatabase {
                engine,
                db_name: db_name.clone(),
                username: username.clone(),
                password: password.clone(),
            };
            op.validate()?;
            let res = rpc_root(socket, &RootRequest::Database { op }, 20).await.map(|_| {
                json!({
                    "ok": true,
                    "message": format!("Đã tạo DB {engine:?}/{db_name}"),
                    "engine": engine,
                    "db_name": db_name,
                    "username": username,
                    "password": password,
                })
            });
            audit_mcp(
                data_dir,
                "tier1",
                name,
                &format!("{engine:?}/{db_name}"),
                &res,
            );
            res
        }
        "reset_database_password" => {
            let engine = parse_db_engine(args["engine"].as_str())?;
            let username = args["username"]
                .as_str()
                .ok_or_else(|| "Thiếu username.".to_string())?
                .trim()
                .to_string();
            let db_name = args["db_name"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let password = match args["password"].as_str().map(str::trim) {
                Some(p) if !p.is_empty() => p.to_string(),
                _ => generate_strong_password(24)?,
            };
            let op = DatabaseOp::ResetPassword {
                engine,
                username: username.clone(),
                password: password.clone(),
                db_name,
            };
            op.validate()?;
            let res = rpc_root(socket, &RootRequest::Database { op }, 20).await.map(|_| {
                json!({
                    "ok": true,
                    "message": format!("Đã đổi mật khẩu user {username}"),
                    "engine": engine,
                    "username": username,
                    "password": password,
                })
            });
            audit_mcp(
                data_dir,
                "tier1",
                name,
                &format!("{engine:?}/{username}"),
                &res,
            );
            res
        }
        "delete_database" => {
            if args["confirm"].as_bool() != Some(true) {
                return Err("Thao tác phá huỷ delete_database yêu cầu confirm=true.".into());
            }
            let engine = parse_db_engine(args["engine"].as_str())?;
            let db_name = args["db_name"]
                .as_str()
                .ok_or_else(|| "Thiếu db_name.".to_string())?
                .trim()
                .to_string();
            let drop_user = args["drop_user"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let op = DatabaseOp::DeleteDatabase {
                engine,
                db_name: db_name.clone(),
                drop_user,
            };
            op.validate()?;
            let res = rpc_root(socket, &RootRequest::Database { op }, 20).await;
            audit_mcp(
                data_dir,
                "tier2",
                name,
                &format!("{engine:?}/{db_name}"),
                &res,
            );
            res
        }
        "upsert_cron_job" => {
            let job = CronJob {
                id: args["id"]
                    .as_str()
                    .ok_or_else(|| "Thiếu id.".to_string())?
                    .trim()
                    .to_string(),
                name: args["name"]
                    .as_str()
                    .ok_or_else(|| "Thiếu name.".to_string())?
                    .trim()
                    .to_string(),
                schedule: args["schedule"]
                    .as_str()
                    .ok_or_else(|| "Thiếu schedule.".to_string())?
                    .trim()
                    .to_string(),
                user: args["user"]
                    .as_str()
                    .ok_or_else(|| "Thiếu user.".to_string())?
                    .trim()
                    .to_string(),
                command: args["command"]
                    .as_str()
                    .ok_or_else(|| "Thiếu command.".to_string())?
                    .trim()
                    .to_string(),
                enabled: args["enabled"].as_bool().unwrap_or(true),
            };
            let target = job.id.clone();
            let op = CronOp::Upsert { job };
            op.validate()?;
            let res = rpc_root(socket, &RootRequest::Cron { op }, 15).await;
            audit_mcp(data_dir, "tier1", name, &target, &res);
            res
        }
        "run_cron_job" => {
            let id = args["id"]
                .as_str()
                .ok_or_else(|| "Thiếu id.".to_string())?
                .trim()
                .to_string();
            if !is_valid_cron_id(&id) {
                return Err("Mã tác vụ cron không hợp lệ.".into());
            }
            let res = rpc_root(socket, &RootRequest::Cron { op: CronOp::RunNow { id: id.clone() } }, 40).await;
            audit_mcp(data_dir, "tier1", name, &id, &res);
            res
        }
        "delete_cron_job" => {
            if args["confirm"].as_bool() != Some(true) {
                return Err("Thao tác phá huỷ delete_cron_job yêu cầu confirm=true.".into());
            }
            let id = args["id"]
                .as_str()
                .ok_or_else(|| "Thiếu id.".to_string())?
                .trim()
                .to_string();
            if !is_valid_cron_id(&id) {
                return Err("Mã tác vụ cron không hợp lệ.".into());
            }
            let res = rpc_root(socket, &RootRequest::Cron { op: CronOp::Delete { id: id.clone() } }, 15).await;
            audit_mcp(data_dir, "tier2", name, &id, &res);
            res
        }
        "control_docker_container" => {
            let container_id = args["container_id"]
                .as_str()
                .ok_or_else(|| "Thiếu container_id.".to_string())?
                .to_string();
            let action = args["action"]
                .as_str()
                .ok_or_else(|| "Thiếu action.".to_string())?
                .to_string();
            let target = format!("{container_id} ({action})");
            let op = DockerOp::ControlContainer {
                container_id,
                action,
            };
            op.validate()?;
            let res = rpc_root(socket, &RootRequest::Docker { op }, 45).await;
            audit_mcp(data_dir, "tier1", name, &target, &res);
            res
        }
        "deploy_docker_stack" => {
            let stack_name = args["stack_name"]
                .as_str()
                .ok_or_else(|| "Thiếu stack_name.".to_string())?
                .trim()
                .to_string();
            let compose_yaml = args["compose_yaml"]
                .as_str()
                .ok_or_else(|| "Thiếu compose_yaml.".to_string())?
                .to_string();
            let op = DockerOp::DeployStack {
                stack_name: stack_name.clone(),
                compose_yaml,
                execute_up: true,
            };
            op.validate()?;
            let res = rpc_root(socket, &RootRequest::Docker { op }, 180).await;
            audit_mcp(data_dir, "tier1", name, &stack_name, &res);
            res
        }
        "firewall_allow_port" => {
            let port = args["port"]
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .ok_or_else(|| "Port không hợp lệ.".to_string())?;
            if crate::ai::tools::is_forbidden_ai_public_port(port) {
                return Err(format!(
                    "MCP từ chối mở công khai cổng nội bộ/DB {port} để tránh lộ cơ sở dữ liệu."
                ));
            }
            let proto = parse_proto(args["proto"].as_str())?;
            let op = SecurityOp::FirewallAllowPort { port, proto };
            op.validate().map_err(|e| e.to_string())?;
            let res = rpc_root(socket, &RootRequest::Security { op }, 20).await;
            audit_mcp(data_dir, "tier1", name, &format!("{port}/{proto:?}"), &res);
            res
        }
        "firewall_remove_port" => {
            let port = args["port"]
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .ok_or_else(|| "Port không hợp lệ.".to_string())?;
            let proto = parse_proto(args["proto"].as_str())?;
            let op = SecurityOp::FirewallRemovePort { port, proto };
            op.validate().map_err(|e| e.to_string())?;
            let res = rpc_root(socket, &RootRequest::Security { op }, 20).await;
            audit_mcp(data_dir, "tier1", name, &format!("{port}/{proto:?}"), &res);
            res
        }
        "firewall_block_ip" => {
            let ip = args["ip"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số ip.".to_string())?
                .to_string();
            let op = SecurityOp::FirewallBlockIp { ip: ip.clone() };
            op.validate().map_err(|e| e.to_string())?;
            let res = rpc_root(socket, &RootRequest::Security { op }, 20).await;
            audit_mcp(data_dir, "tier1", name, &ip, &res);
            res
        }
        "firewall_unblock_ip" => {
            let ip = args["ip"]
                .as_str()
                .ok_or_else(|| "Thiếu tham số ip.".to_string())?
                .to_string();
            let op = SecurityOp::FirewallUnblockIp { ip: ip.clone() };
            op.validate().map_err(|e| e.to_string())?;
            let res = rpc_root(socket, &RootRequest::Security { op }, 20).await;
            audit_mcp(data_dir, "tier1", name, &ip, &res);
            res
        }
        "fail2ban_unban" => {
            let jail = args["jail"]
                .as_str()
                .ok_or_else(|| "Thiếu jail.".to_string())?
                .to_string();
            let ip = args["ip"]
                .as_str()
                .ok_or_else(|| "Thiếu ip.".to_string())?
                .to_string();
            let target = format!("{jail}/{ip}");
            let op = SecurityOp::Fail2banUnban { jail, ip };
            op.validate().map_err(|e| e.to_string())?;
            let res = rpc_root(socket, &RootRequest::Security { op }, 20).await;
            audit_mcp(data_dir, "tier1", name, &target, &res);
            res
        }
        "start_malware_scan" => {
            let scope = match args["scope"].as_str() {
                Some("sites") => MalwareScanScope::Sites,
                Some("full") => MalwareScanScope::Full,
                _ => return Err("scope cần là 'sites' hoặc 'full'.".into()),
            };
            let op = SecurityOp::MalwareScanStart {
                scope: scope.clone(),
            };
            op.validate().map_err(|e| e.to_string())?;
            let res = rpc_root(socket, &RootRequest::Security { op }, 180).await;
            audit_mcp(data_dir, "tier1", name, &format!("{scope:?}"), &res);
            res
        }
        "install_runtime" => {
            let label = args["runtime_label"]
                .as_str()
                .ok_or_else(|| "Thiếu runtime_label.".to_string())?
                .trim()
                .to_string();
            validate_runtime_label(&label)?;
            let res = rpc_root(
                socket,
                &RootRequest::InstallRuntime {
                    runtime_label: label.clone(),
                },
                300,
            )
            .await;
            audit_mcp(data_dir, "tier1", name, &label, &res);
            res
        }
        "install_cloudflared" => {
            let res = rpc_root(
                socket,
                &RootRequest::CloudflareTunnel {
                    op: CloudflareTunnelOp::Install,
                },
                120,
            )
            .await;
            audit_mcp(data_dir, "tier1", name, "cloudflared", &res);
            res
        }
        "start_quick_tunnel" => {
            let target_url = args["target_url"]
                .as_str()
                .ok_or_else(|| "Thiếu target_url.".to_string())?
                .to_string();
            let op = CloudflareTunnelOp::StartQuick {
                target_url: target_url.clone(),
            };
            op.validate()?;
            let res = rpc_root(socket, &RootRequest::CloudflareTunnel { op }, 45).await;
            audit_mcp(data_dir, "tier1", name, &target_url, &res);
            res
        }
        "stop_tunnel" => {
            let res = rpc_root(
                socket,
                &RootRequest::CloudflareTunnel {
                    op: CloudflareTunnelOp::Stop,
                },
                20,
            )
            .await;
            audit_mcp(data_dir, "tier1", name, "rustpanel-cloudflared", &res);
            res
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
    async fn mcp_initialize_lists_all_operational_tools_and_enforces_tier2_confirm() {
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
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 45);
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for expected in [
            "list_deployments",
            "get_deploy_config",
            "uptime_status",
            "deploy_site",
            "list_site_errors",
            "site_analytics",
            "site_deploy_key",
        ] {
            assert!(names.contains(&expected), "missing MCP tool: {expected}");
        }

        let errs = handle_rpc_line(
            dir.path(),
            &sock_str,
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"list_site_errors","arguments":{}}}"#,
        )
        .await
        .unwrap();
        assert_eq!(errs["result"]["isError"], false);

        let an = handle_rpc_line(
            dir.path(),
            &sock_str,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"site_analytics","arguments":{}}}"#,
        )
        .await
        .unwrap();
        assert_eq!(an["result"]["isError"], false);

        let deps = handle_rpc_line(
            dir.path(),
            &sock_str,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"list_deployments","arguments":{}}}"#,
        )
        .await
        .unwrap();
        assert_eq!(deps["result"]["isError"], false);

        let up = handle_rpc_line(
            dir.path(),
            &sock_str,
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"uptime_status","arguments":{}}}"#,
        )
        .await
        .unwrap();
        assert_eq!(up["result"]["isError"], false);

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

        // Tier-2 destructive tool without confirm=true must fail immediately
        let unconfirmed = handle_rpc_line(
            dir.path(),
            &sock_str,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"delete_database","arguments":{"engine":"postgres","db_name":"shop_db","confirm":false}}}"#,
        )
        .await
        .unwrap();
        assert_eq!(unconfirmed["result"]["isError"], true);

        let ov = handle_rpc_line(
            dir.path(),
            &sock_str,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"server_overview","arguments":{}}}"#,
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
