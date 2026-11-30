use futures_util::{SinkExt, StreamExt};
use mpn_agent::root_client::{call_root, default_root_socket, root_helper_available};
use mpn_agent::tls_pin::{build_client_config, check_cloud_ws_url, parse_pin};
use mpn_agent::{build_site_plan, collect_local_telemetry};
use mpn_protocol::{AgentToCloudMessage, CloudToAgentMessage, DockerEngineStatus, RootRequest};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio_tungstenite::{connect_async_tls_with_config, tungstenite::Message, Connector};
use tracing::{error, info, warn};

fn agent_config_root() -> String {
    let data_dir = std::env::var("MPN_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
    format!("{}/configs", data_dir)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("help");

    if mode == "site-file" {
        if let Err(e) = mpn_agent::site_files::worker(&args[2..]) {
            eprintln!("{e}");
            std::process::exit(1)
        }
        return;
    }
    let builder = tracing_subscriber::fmt().with_env_filter(
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
    );
    if mode == "mcp" {
        builder.with_writer(std::io::stderr).init();
    } else {
        builder.init();
    }

    match mode {
        "--backup-format-version" => println!("{}", mpn_protocol::backup::BACKUP_FORMAT_VERSION),
        "daemon" => run_daemon().await,
        "mcp" => run_mcp_stdio_bridge().await,
        "root" => {
            let sock = default_root_socket();
            if let Err(e) = mpn_agent::root_helper::run_root_helper(&sock).await {
                error!("mpn-root dừng: {}", e);
                std::process::exit(1);
            }
        }
        "install-wordpress-rate-policy" => {
            if let Err(e) = mpn_agent::runtime::wordpress_rate_policy::install() {
                eprintln!("{e}");
                std::process::exit(1);
            }
            println!("WordPress core asset rate policy verified");
        }
        "firewall-apply" => match mpn_agent::security::firewall_apply_from_state() {
            Ok(msg) => println!("{}", msg),
            Err(e) => {
                eprintln!("Lỗi áp dụng tường lửa: {}", e);
                std::process::exit(1);
            }
        },
        "posture" => {
            let p = mpn_agent::security::collect_security_posture();
            println!("{}", serde_json::to_string_pretty(&p).unwrap_or_default());
        }
        _ => {
            println!(
                "XGO Panel Rust VPS Agent (mpn-agent v{})",
                env!("CARGO_PKG_VERSION")
            );
            println!("Usage:");
            println!("  mpn-agent daemon          Connect Outbound Reverse Tunnel (wss://) to Cloud Hub (unprivileged mpn-agent)");
            println!("  mpn-agent root            Privileged Unix socket executor (/run/mpn/root.sock, root)");
            println!("  mpn-agent mcp             Stdio MCP bridge forwarding JSON-RPC frames to XGO_MCP_URL using XGO_MCP_API_KEY");
            println!(
                "  mpn-agent firewall-apply  Re-apply XGO Panel nftables firewall rules (root)"
            );
            println!("  mpn-agent install-wordpress-rate-policy  Install and verify the Nginx rate limits (root)");
            println!("  mpn-agent posture         Print server security posture JSON");
        }
    }
}

async fn run_daemon() {
    let cloud_ws = std::env::var("MPN_CLOUD_WS")
        .unwrap_or_else(|_| "ws://127.0.0.1:3880/api/tunnel/ws".to_string());
    let node_id = std::env::var("MPN_NODE_ID").unwrap_or_default();
    let token = std::env::var("MPN_ENROLL_TOKEN").unwrap_or_default();

    if node_id.trim().is_empty() || token.trim().len() < 32 {
        error!("Thiếu MPN_NODE_ID hoặc MPN_ENROLL_TOKEN (>= 32 ký tự). Agent không có token mặc định — từ chối khởi động.");
        std::process::exit(2);
    }
    let allow_insecure = std::env::var("MPN_ALLOW_INSECURE_WS").as_deref() == Ok("1");
    if let Err(e) = check_cloud_ws_url(&cloud_ws, allow_insecure) {
        error!("{}", e);
        std::process::exit(2);
    }
    if allow_insecure && cloud_ws.starts_with("ws://") {
        warn!("ĐANG DÙNG ws:// KHÔNG MÃ HOÁ (MPN_ALLOW_INSECURE_WS=1) — chỉ dùng cho thử nghiệm!");
    }
    let pin = match std::env::var("MPN_CLOUD_CERT_SHA256") {
        Ok(raw) if !raw.trim().is_empty() => match parse_pin(&raw) {
            Ok(p) => Some(p),
            Err(e) => {
                error!("{}", e);
                std::process::exit(2);
            }
        },
        _ => None,
    };
    let pin_only = std::env::var("MPN_CLOUD_PIN_ONLY").as_deref() == Ok("1");
    let tls_config = match build_client_config(pin, pin_only) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            error!("Không tạo được cấu hình TLS: {}", e);
            std::process::exit(2);
        }
    };

    let root_sock = default_root_socket();
    if mpn_agent::is_effective_root() {
        warn!("mpn-agent daemon đang chạy bằng ROOT — khuyến nghị chạy bằng user `mpn-agent` và để mpn-root xử lý thao tác đặc quyền");
    }
    info!(
        "Khởi chạy Reverse Tunnel tới {} (node_id={}, TLS pin: {}, mpn-root: {})",
        cloud_ws,
        node_id,
        if pin.is_some() { "BẬT" } else { "tắt" },
        if root_helper_available(&root_sock) {
            root_sock.as_str()
        } else {
            "không có (chế độ dev)"
        }
    );
    run_reverse_tunnel_loop(&cloud_ws, &node_id, &token, tls_config, &root_sock).await;
}

async fn run_reverse_tunnel_loop(
    cloud_ws: &str,
    node_id: &str,
    token: &str,
    tls_config: Arc<rustls::ClientConfig>,
    root_sock: &str,
) {
    let mut backoff = Duration::from_secs(3);
    loop {
        match connect_async_tls_with_config(
            cloud_ws,
            None,
            false,
            Some(Connector::Rustls(tls_config.clone())),
        )
        .await
        {
            Ok((ws_stream, _)) => {
                info!("Đã thiết lập Reverse Tunnel tới Cloud Hub, đang xác thực enroll token...");
                let (mut write, mut read) = ws_stream.split();
                let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<AgentToCloudMessage>();
                let mut docker_cache: Option<(Instant, DockerEngineStatus)> = None;

                let reg_msg = AgentToCloudMessage::Register {
                    node_id: node_id.to_string(),
                    enroll_token: token.to_string(),
                    agent_version: env!("CARGO_PKG_VERSION").to_string(),
                    site_operations_v1: true,
                    telemetry: telemetry_with_docker(root_sock, &mut docker_cache).await,
                };
                if let Ok(json) = serde_json::to_string(&reg_msg) {
                    let _ = write.send(Message::Text(json)).await;
                }

                let hb_secs: u64 = std::env::var("MPN_HEARTBEAT_SECS")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .map(|v: u64| v.clamp(2, 60))
                    .unwrap_or(5);
                let mut ticker = tokio::time::interval(Duration::from_secs(hb_secs));
                let mut auth_rejected = false;
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {
                            let hb = AgentToCloudMessage::Heartbeat {
                                node_id: node_id.to_string(),
                                telemetry: telemetry_with_docker(root_sock, &mut docker_cache).await,
                            };
                            if let Ok(json) = serde_json::to_string(&hb) {
                                if write.send(Message::Text(json)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Some(reply) = reply_rx.recv() => {
                            if let Ok(json) = serde_json::to_string(&reply) {
                                if write.send(Message::Text(json)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        msg_res = read.next() => {
                            match msg_res {
                                Some(Ok(Message::Ping(payload))) => {
                                    if write.send(Message::Pong(payload)).await.is_err() {
                                        break;
                                    }
                                }
                                Some(Ok(Message::Text(text))) => {
                                    match serde_json::from_str::<CloudToAgentMessage>(&text) {
                                        Ok(CloudToAgentMessage::AuthError { reason }) => {
                                            error!("Cloud TỪ CHỐI xác thực Agent: {}", reason);
                                            auth_rejected = true;
                                            break;
                                        }
                                        Ok(CloudToAgentMessage::RegisteredAck { cloud_time, .. }) => {
                                            info!("Cloud xác nhận Agent hợp lệ lúc {}", cloud_time);
                                            backoff = Duration::from_secs(3);
                                        }
                                        Ok(cmd) => {
                                            let tx = reply_tx.clone();
                                            let nid = node_id.to_string();
                                            let sock = root_sock.to_string();
                                            tokio::spawn(async move {
                                                if let Some(reply) = handle_cloud_command(&nid, &sock, cmd).await {
                                                    let _ = tx.send(reply);
                                                }
                                            });
                                        }
                                        Err(e) => warn!("Gói tin Cloud không hợp lệ: {}", e),
                                    }
                                }
                                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                                    warn!("Mất kết nối Reverse Tunnel, chuẩn bị kết nối lại...");
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                if auth_rejected {
                    backoff = Duration::from_secs(60);
                }
            }
            Err(e) => {
                error!(
                    "Không thể kết nối tới Cloud Hub ({}): {}. Thử lại sau {}s...",
                    cloud_ws,
                    e,
                    backoff.as_secs()
                );
                backoff = (backoff * 2).min(Duration::from_secs(60));
            }
        }
        let jitter_ms = (uuid::Uuid::new_v4().as_u128() % 1000) as u64;
        tokio::time::sleep(backoff + Duration::from_millis(jitter_ms)).await;
    }
}

/// Telemetry đọc bằng user thường; trạng thái Docker lấy qua mpn-root (cache 15 giây)
/// vì chỉ root mới đọc được `/var/run/docker.sock`.
async fn telemetry_with_docker(
    root_sock: &str,
    cache: &mut Option<(Instant, DockerEngineStatus)>,
) -> mpn_protocol::NodeTelemetry {
    let mut t = tokio::task::spawn_blocking(collect_local_telemetry)
        .await
        .unwrap_or_else(|_| collect_local_telemetry());
    if root_helper_available(root_sock) {
        let fresh = cache
            .as_ref()
            .map(|(at, _)| at.elapsed() < Duration::from_secs(15))
            .unwrap_or(false);
        if !fresh {
            if let Ok(resp) = call_root(
                root_sock,
                &RootRequest::DockerInspect {
                    include_images: false,
                },
                Duration::from_secs(10),
            )
            .await
            {
                if let Some(status) = resp
                    .data
                    .and_then(|d| serde_json::from_value::<DockerEngineStatus>(d).ok())
                {
                    *cache = Some((Instant::now(), status));
                }
            }
        }
        if let Some((_, status)) = cache {
            if status.available
                && !t
                    .installed_runtimes
                    .iter()
                    .any(|r| r.starts_with("docker-"))
                && !status.engine_version.is_empty()
            {
                t.installed_runtimes
                    .insert(0, format!("docker-{}", status.engine_version));
            }
            t.docker = Some(status.clone());
        }
    }
    t
}

fn persist_configs_to_disk(plan: &mpn_protocol::ExecutionPlan) {
    let config_root = agent_config_root();
    let nginx_dir = format!("{}/nginx", config_root);
    let systemd_dir = format!("{}/systemd", config_root);
    let php_dir = format!("{}/php-fpm", config_root);
    let _ = fs::create_dir_all(&nginx_dir);
    let _ = fs::create_dir_all(&systemd_dir);
    let _ = fs::create_dir_all(&php_dir);

    let _ = fs::write(
        Path::new(&nginx_dir).join(format!("{}.conf", plan.site_name)),
        &plan.generated_nginx_vhost,
    );
    if let Some(unit) = &plan.generated_systemd_unit {
        let _ = fs::write(
            Path::new(&systemd_dir).join(format!("mpn-app-{}.service", plan.site_name)),
            unit,
        );
    }
    if let Some(pool) = &plan.generated_php_fpm_pool {
        let _ = fs::write(
            Path::new(&php_dir).join(format!("{}.conf", plan.site_name)),
            pool,
        );
    }
}

fn response(
    request_id: uuid::Uuid,
    node_id: &str,
    success: bool,
    message: String,
    plan: Option<mpn_protocol::ExecutionPlan>,
    data: Option<serde_json::Value>,
) -> AgentToCloudMessage {
    AgentToCloudMessage::CommandResponse {
        request_id,
        node_id: node_id.to_string(),
        success,
        message,
        plan,
        data,
    }
}

async fn root_response(
    node: &str,
    id: uuid::Uuid,
    socket: &str,
    req: RootRequest,
    seconds: u64,
) -> AgentToCloudMessage {
    match call_root(socket, &req, Duration::from_secs(seconds)).await {
        Ok(r) => response(id, node, r.ok, r.message, None, r.data),
        Err(e) => response(
            id,
            node,
            false,
            e,
            None,
            Some(serde_json::json!({"operation_uncertain":true})),
        ),
    }
}

async fn site_request(
    node: &str,
    id: uuid::Uuid,
    socket: &str,
    command: RootRequest,
    seconds: u64,
) -> AgentToCloudMessage {
    if !root_helper_available(socket) {
        return response(
            id,
            node,
            false,
            "mpn-root is unavailable; site operation was not applied".into(),
            None,
            None,
        );
    }
    root_response(
        node,
        id,
        socket,
        RootRequest::SiteOperation {
            operation_id: id,
            command: Box::new(command),
        },
        seconds,
    )
    .await
}

async fn handle_cloud_command(
    node_id: &str,
    root_sock: &str,
    cmd: CloudToAgentMessage,
) -> Option<AgentToCloudMessage> {
    match cmd {
        CloudToAgentMessage::RegisteredAck { .. } | CloudToAgentMessage::AuthError { .. } => None,
        CloudToAgentMessage::CloseOperation {
            request_id,
            operation_id,
        } => Some(
            root_response(
                node_id,
                request_id,
                root_sock,
                RootRequest::CloseOperation { operation_id },
                20,
            )
            .await,
        ),
        CloudToAgentMessage::QueryOperation {
            request_id,
            operation_id,
        } => Some(
            root_response(
                node_id,
                request_id,
                root_sock,
                RootRequest::QueryOperation { operation_id },
                20,
            )
            .await,
        ),
        CloudToAgentMessage::DeploySite {
            request_id,
            site,
            apply_immediately,
            dotenv_content,
            dotenv_expected_sha256,
        } => {
            if !apply_immediately {
                return Some(match build_site_plan(&site) {
                    Ok(plan) => {
                        persist_configs_to_disk(&plan);
                        response(
                            request_id,
                            node_id,
                            true,
                            "Preview only".into(),
                            Some(plan),
                            None,
                        )
                    }
                    Err(err) => response(request_id, node_id, false, err.to_string(), None, None),
                });
            }
            Some(
                site_request(
                    node_id,
                    request_id,
                    root_sock,
                    RootRequest::DeploySite {
                        site,
                        dotenv_content,
                        dotenv_expected_sha256,
                    },
                    1800,
                )
                .await,
            )
        }
        CloudToAgentMessage::SecurityCommand { request_id, op } => {
            if let Err(e) = op.validate() {
                return Some(response(
                    request_id,
                    node_id,
                    false,
                    e.to_string(),
                    None,
                    None,
                ));
            }
            if !root_helper_available(root_sock)
                && !matches!(op, mpn_protocol::SecurityOp::Overview)
            {
                return Some(response(
                    request_id,
                    node_id,
                    false,
                    "Live root helper required".into(),
                    None,
                    None,
                ));
            }
            let res = if root_helper_available(root_sock) {
                call_root(
                    root_sock,
                    &RootRequest::Security { op },
                    Duration::from_secs(120),
                )
                .await
                .map(|r| (r.ok, r.message, r.data))
            } else {
                tokio::task::spawn_blocking(move || mpn_agent::security::execute_security_op(&op))
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r)
                    .map(|data| {
                        let msg = data
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("OK")
                            .to_string();
                        (true, msg, Some(data))
                    })
            };
            Some(match res {
                Ok((ok, msg, data)) => response(request_id, node_id, ok, msg, None, data),
                Err(e) => response(request_id, node_id, false, e, None, None),
            })
        }
        CloudToAgentMessage::ControlSiteService {
            request_id,
            site,
            action,
        } => Some(
            site_request(
                node_id,
                request_id,
                root_sock,
                RootRequest::ControlSiteService { site, action },
                120,
            )
            .await,
        ),
        CloudToAgentMessage::RemoveSite {
            request_id,
            site,
            purge_files,
        } => Some(
            site_request(
                node_id,
                request_id,
                root_sock,
                RootRequest::RemoveSite { site, purge_files },
                120,
            )
            .await,
        ),
        CloudToAgentMessage::WriteSiteFile {
            request_id,
            site,
            rel_path,
            content,
            permissions,
            restart_service,
        } => Some(
            site_request(
                node_id,
                request_id,
                root_sock,
                RootRequest::WriteSiteFile {
                    site,
                    rel_path,
                    content,
                    permissions,
                    restart_service,
                },
                120,
            )
            .await,
        ),
        CloudToAgentMessage::DeleteSiteFile {
            request_id,
            site,
            rel_path,
        } => Some(
            site_request(
                node_id,
                request_id,
                root_sock,
                RootRequest::DeleteSiteFile { site, rel_path },
                60,
            )
            .await,
        ),
        CloudToAgentMessage::DockerCommand { request_id, op } => {
            if let Err(e) = op.validate() {
                return Some(response(request_id, node_id, false, e, None, None));
            }
            if !root_helper_available(root_sock)
                && !matches!(
                    op,
                    mpn_protocol::DockerOp::Inspect { .. }
                        | mpn_protocol::DockerOp::ContainerLogs { .. }
                )
            {
                return Some(response(
                    request_id,
                    node_id,
                    false,
                    "Live root helper required".into(),
                    None,
                    None,
                ));
            }
            let res = if root_helper_available(root_sock) {
                call_root(
                    root_sock,
                    &RootRequest::Docker { op },
                    Duration::from_secs(180),
                )
                .await
                .map(|r| (r.ok, r.message, r.data))
            } else {
                tokio::task::spawn_blocking(move || mpn_agent::docker_sock::execute_docker_op(&op))
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r)
                    .map(|data| {
                        let msg = data
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("OK")
                            .to_string();
                        (true, msg, Some(data))
                    })
            };
            Some(match res {
                Ok((ok, msg, data)) => response(request_id, node_id, ok, msg, None, data),
                Err(e) => response(request_id, node_id, false, e, None, None),
            })
        }
        CloudToAgentMessage::InstallRuntime {
            request_id,
            runtime,
            ..
        } => Some(
            root_response(
                node_id,
                request_id,
                root_sock,
                RootRequest::InstallRuntime {
                    runtime_label: runtime,
                },
                300,
            )
            .await,
        ),
        CloudToAgentMessage::UpdateAgent {
            request_id,
            download_url,
            expected_sha256,
            target_version,
        } => Some(
            root_response(
                node_id,
                request_id,
                root_sock,
                RootRequest::UpdateAgent {
                    download_url,
                    expected_sha256,
                    target_version,
                },
                120,
            )
            .await,
        ),
    }
}

async fn run_mcp_stdio_bridge() {
    let url = std::env::var("XGO_MCP_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:3880/api/mcp".to_string());
    let api_key = std::env::var("XGO_MCP_API_KEY").unwrap_or_default();
    if api_key.trim().is_empty() {
        eprintln!("XGO_MCP_API_KEY is required (set XGO_MCP_API_KEY=xgo_mcp_...)");
        std::process::exit(2);
    }

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to initialize HTTP client: {}", e);
            std::process::exit(2);
        }
    };

    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdout = tokio::io::stdout();

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match client
            .post(&url)
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {}", api_key.trim()))
            .body(trimmed.to_string())
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                eprintln!("XGO MCP bridge transport error: {}", e);
                continue;
            }
        };

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if status.as_u16() == 202 || body.trim().is_empty() {
            continue;
        }
        if !status.is_success() {
            eprintln!("XGO MCP endpoint returned HTTP {}: {}", status, body);
        }
        let one_line = body.lines().map(|l| l.trim()).collect::<Vec<_>>().join(" ");
        let _ = stdout.write_all(one_line.as_bytes()).await;
        let _ = stdout.write_all(b"\n").await;
        let _ = stdout.flush().await;
    }
}

#[cfg(test)]
mod root_required_tests {
    use super::*;

    #[tokio::test]
    async fn install_runtime_refuses_missing_helper() {
        let id = uuid::Uuid::new_v4();
        let socket = std::env::temp_dir().join(format!("missing-mpn-root-{id}.sock"));
        let reply = handle_cloud_command(
            "fixture",
            socket.to_str().unwrap(),
            CloudToAgentMessage::InstallRuntime {
                request_id: id,
                runtime: "php-8.4".into(),
                version: "8.4".into(),
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(reply,AgentToCloudMessage::CommandResponse {request_id,success:false,..} if request_id==id)
        );
    }
}
