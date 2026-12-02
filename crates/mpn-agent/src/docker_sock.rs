use mpn_protocol::{DockerContainerInfo, DockerEngineStatus, DockerImageInfo};
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

pub fn resolve_docker_cli() -> String {
    let candidates = [
        "/opt/homebrew/bin/docker",
        "/usr/local/bin/docker",
        "/usr/bin/docker",
    ];
    for c in candidates {
        if Path::new(c).exists() {
            return c.to_string();
        }
    }
    "docker".to_string()
}

pub fn resolve_docker_socket_path() -> Option<String> {
    let mut candidates = Vec::new();
    if let Ok(env_host) = std::env::var("DOCKER_HOST") {
        if let Some(p) = env_host.strip_prefix("unix://") {
            candidates.push(p.to_string());
        }
    }

    if let Ok(out) = Command::new(resolve_docker_cli())
        .args(["context", "inspect", "--format", "{{.Endpoints.docker.Host}}"])
        .output()
    {
        if out.status.success() {
            let endpoint = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if let Some(p) = endpoint.strip_prefix("unix://") {
                candidates.push(p.to_string());
            }
        }
    }

    let home = std::env::var("HOME").unwrap_or_default();
    candidates.push("/var/run/docker.sock".to_string());
    if !home.is_empty() {
        candidates.push(format!("{}/.dockz/docker.sock", home));
        candidates.push(format!("{}/.colima/default/docker.sock", home));
        candidates.push(format!("{}/.docker/run/docker.sock", home));
    }

    for sock in candidates {
        if !sock.is_empty() && Path::new(&sock).exists() && UnixStream::connect(&sock).is_ok() {
            return Some(sock);
        }
    }
    None
}

fn unix_http_request(sock_path: &str, method: &str, uri: &str) -> Result<(u16, Vec<u8>), String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("Không thể kết nối Docker socket {}: {}", sock_path, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(8000)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(3000)));

    let req = format!(
        "{method} {uri} HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Lỗi gửi yêu cầu qua Docker socket: {}", e))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("Lỗi đọc phản hồi từ Docker socket: {}", e))?;

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Phản hồi HTTP từ Docker socket không hợp lệ".to_string())?;

    let header_str = String::from_utf8_lossy(&raw[..split_pos]);
    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(500);

    let body = raw[split_pos + 4..].to_vec();
    Ok((status, body))
}

pub fn inspect_docker_engine(include_images: bool) -> DockerEngineStatus {
    let Some(sock) = resolve_docker_socket_path() else {
        return DockerEngineStatus::default();
    };

    let mut engine_version = String::new();
    let mut api_version = String::new();
    let mut os_arch = String::new();

    if let Ok((200, body)) = unix_http_request(&sock, "GET", "/version") {
        if let Ok(v) = serde_json::from_slice::<Value>(&body) {
            engine_version = v["Version"].as_str().unwrap_or_default().to_string();
            api_version = v["ApiVersion"].as_str().unwrap_or_default().to_string();
            let os = v["Os"].as_str().unwrap_or("linux");
            let arch = v["Arch"].as_str().unwrap_or("unknown");
            os_arch = format!("{}/{}", os, arch);
        }
    }

    let mut containers = Vec::new();
    if let Ok((200, body)) = unix_http_request(&sock, "GET", "/containers/json?all=1") {
        if let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(&body) {
            for item in items {
                let id = item["Id"]
                    .as_str()
                    .unwrap_or_default()
                    .chars()
                    .take(12)
                    .collect::<String>();
                let name = item["Names"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                    .unwrap_or(&id)
                    .trim_start_matches('/')
                    .to_string();
                let image = item["Image"].as_str().unwrap_or_default().to_string();
                let state = item["State"].as_str().unwrap_or("unknown").to_string();
                let status = item["Status"].as_str().unwrap_or_default().to_string();

                let mut port_parts = Vec::new();
                if let Some(ports_arr) = item["Ports"].as_array() {
                    for p in ports_arr {
                        let priv_p = p["PrivatePort"].as_u64().unwrap_or(0);
                        let p_type = p["Type"].as_str().unwrap_or("tcp");
                        if let Some(pub_p) = p["PublicPort"].as_u64() {
                            let ip = p["IP"].as_str().unwrap_or("0.0.0.0");
                            let formatted = if ip.is_empty() {
                                format!("{pub_p}->{priv_p}/{p_type}")
                            } else {
                                format!("{ip}:{pub_p}->{priv_p}/{p_type}")
                            };
                            if !port_parts.contains(&formatted) {
                                port_parts.push(formatted);
                            }
                        } else if priv_p > 0 {
                            let formatted = format!("{priv_p}/{p_type}");
                            if !port_parts.contains(&formatted) {
                                port_parts.push(formatted);
                            }
                        }
                    }
                }

                let compose_project = item["Labels"]["com.docker.compose.project"]
                    .as_str()
                    .map(|s| s.to_string());
                let is_mpn_managed = name.starts_with("mpn-")
                    || item["Labels"]["mpn.managed"].as_str() == Some("true");

                containers.push(DockerContainerInfo {
                    id,
                    name,
                    image,
                    state,
                    status,
                    ports: if port_parts.is_empty() {
                        "-".to_string()
                    } else {
                        port_parts.join(", ")
                    },
                    compose_project,
                    is_mpn_managed,
                });
            }
        }
    }

    containers.sort_by(|a, b| {
        b.is_mpn_managed
            .cmp(&a.is_mpn_managed)
            .then_with(|| (b.state == "running").cmp(&(a.state == "running")))
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut images = Vec::new();
    if include_images {
        if let Ok((200, body)) = unix_http_request(&sock, "GET", "/images/json") {
            if let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(&body) {
                for item in items {
                    let id = item["Id"]
                        .as_str()
                        .unwrap_or_default()
                        .trim_start_matches("sha256:")
                        .chars()
                        .take(12)
                        .collect::<String>();
                    let repo_tags = item["RepoTags"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                                .collect::<Vec<String>>()
                        })
                        .unwrap_or_default();
                    let size_bytes = item["Size"].as_u64().unwrap_or(0) as f32;
                    let size_mb = ((size_bytes / (1024.0 * 1024.0)) * 10.0).round() / 10.0;

                    images.push(DockerImageInfo {
                        id,
                        repo_tags,
                        size_mb,
                    });
                }
            }
        }
    }

    DockerEngineStatus {
        available: !engine_version.is_empty() || !containers.is_empty(),
        socket_path: sock,
        engine_version,
        api_version,
        os_arch,
        containers,
        images,
    }
}

fn is_valid_container_ref(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub fn control_docker_container(container_id: &str, action: &str) -> Result<String, String> {
    if !is_valid_container_ref(container_id) {
        return Err("ID hoặc tên Container không hợp lệ".to_string());
    }
    if !matches!(action, "start" | "stop" | "restart") {
        return Err(format!("Hành động Docker không hợp lệ: {}", action));
    }

    let sock = resolve_docker_socket_path()
        .ok_or_else(|| "Không tìm thấy Docker Engine socket trên máy chủ".to_string())?;

    let uri = format!("/containers/{}/{}", container_id, action);
    let (status, body) = unix_http_request(&sock, "POST", &uri)?;
    if (200..=304).contains(&status) {
        Ok(format!(
            "Đã gửi lệnh `{}` tới container '{}' thành công!",
            action, container_id
        ))
    } else {
        Err(format!(
            "Docker API trả về HTTP {}: {}",
            status,
            String::from_utf8_lossy(&body)
        ))
    }
}

pub fn fetch_docker_container_logs(container_id: &str, tail: usize) -> Result<String, String> {
    if !is_valid_container_ref(container_id) {
        return Err("ID hoặc tên Container không hợp lệ".to_string());
    }

    let sock = resolve_docker_socket_path()
        .ok_or_else(|| "Không tìm thấy Docker Engine socket trên máy chủ".to_string())?;

    let uri = format!(
        "/containers/{}/logs?stdout=1&stderr=1&tail={}",
        container_id,
        tail.clamp(10, 500)
    );
    let (status, body) = unix_http_request(&sock, "GET", &uri)?;
    if status != 200 {
        return Err(format!(
            "Không thể đọc logs (HTTP {}): {}",
            status,
            String::from_utf8_lossy(&body)
        ));
    }

    Ok(decode_docker_log_stream(&body))
}

fn decode_docker_log_stream(raw: &[u8]) -> String {
    // Kiểm tra header 8-byte multiplexed của Docker ([stream_type, 0, 0, 0, size_be...])
    if raw.len() >= 8 && raw[0] <= 2 && raw[1..4] == [0, 0, 0] {
        let mut out = String::new();
        let mut idx = 0;
        while idx + 8 <= raw.len() {
            if raw[idx] <= 2 && raw[idx + 1..idx + 4] == [0, 0, 0] {
                let len = u32::from_be_bytes([
                    raw[idx + 4],
                    raw[idx + 5],
                    raw[idx + 6],
                    raw[idx + 7],
                ]) as usize;
                idx += 8;
                let end = (idx + len).min(raw.len());
                out.push_str(&String::from_utf8_lossy(&raw[idx..end]));
                idx = end;
            } else {
                out.push_str(&String::from_utf8_lossy(&raw[idx..]));
                break;
            }
        }
        return out;
    }

    String::from_utf8_lossy(raw)
        .chars()
        .filter(|&c| c == '\n' || c == '\t' || !c.is_control())
        .collect()
}

pub fn deploy_compose_stack_on_host(
    project_name: &str,
    stack_dir: &str,
    compose_yaml: &str,
) -> Result<String, String> {
    fs::create_dir_all(stack_dir)
        .map_err(|e| format!("Không thể tạo thư mục stack {}: {}", stack_dir, e))?;
    let compose_path = Path::new(stack_dir).join("docker-compose.yml");
    crate::atomic_file::replace(Path::new(&compose_path), compose_yaml.as_bytes(), 0o600)
        .map_err(|e| format!("Không thể ghi docker-compose.yml: {}", e))?;

    let compose_str = compose_path.to_string_lossy().to_string();
    let out = Command::new(resolve_docker_cli())
        .args(["compose", "-p", project_name, "-f", &compose_str, "up", "-d"])
        .output()
        .map_err(|e| format!("Lỗi chạy docker compose: {}", e))?;

    if out.status.success() {
        Ok(format!(
            "Đã triển khai Compose stack '{}' thành công!",
            project_name
        ))
    } else {
        Err(format!(
            "docker compose up thất bại: {}",
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

pub fn execute_docker_op(op: &mpn_protocol::DockerOp) -> Result<serde_json::Value, String> {
    op.validate()?;
    match op {
        mpn_protocol::DockerOp::Inspect { include_images } => {
            let status = inspect_docker_engine(*include_images);
            serde_json::to_value(status).map_err(|e| e.to_string())
        }
        mpn_protocol::DockerOp::ControlContainer {
            container_id,
            action,
        } => {
            let msg = control_docker_container(container_id, action)?;
            let fresh = inspect_docker_engine(false);
            Ok(serde_json::json!({ "message": msg, "docker": fresh }))
        }
        mpn_protocol::DockerOp::ContainerLogs { container_id, tail } => {
            let logs = fetch_docker_container_logs(container_id, *tail)?;
            Ok(serde_json::json!({ "container_id": container_id, "logs": logs }))
        }
        mpn_protocol::DockerOp::DeployStack {
            stack_name,
            compose_yaml,
            execute_up,
        } => {
            let data_dir = std::env::var("MPN_DATA_DIR").unwrap_or_else(|_| "./data".to_string());
            let stack_dir = format!("{}/stacks/{}", data_dir, stack_name);
            let compose_path = format!("{}/docker-compose.yml", stack_dir);
            if *execute_up {
                let project = format!("mpn-{}", stack_name);
                let msg = deploy_compose_stack_on_host(&project, &stack_dir, compose_yaml)?;
                let fresh = inspect_docker_engine(false);
                Ok(serde_json::json!({
                    "message": msg,
                    "compose_path": compose_path,
                    "docker": fresh,
                }))
            } else {
                fs::create_dir_all(&stack_dir)
                    .and_then(|_| crate::atomic_file::replace(Path::new(&compose_path), compose_yaml.as_bytes(), 0o600))
                    .map_err(|e| format!("Failed to write Compose stack: {}", e))?;
                Ok(serde_json::json!({
                    "message": format!("Saved Compose stack '{}' at {}", stack_name, compose_path),
                    "compose_path": compose_path,
                }))
            }
        }
    }
}
