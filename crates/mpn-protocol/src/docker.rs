use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum IsolationEngine {
    #[default]
    DockerCompose,
    NativeSystemd,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DockerContainerInfo {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: String,
    pub compose_project: Option<String>,
    pub is_mpn_managed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerImageInfo {
    pub id: String,
    pub repo_tags: Vec<String>,
    pub size_mb: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DockerContainerStats {
    pub id: String,
    pub name: String,
    pub cpu_percent: String,
    pub mem_usage: String,
    pub mem_percent: String,
    pub net_io: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DockerStackInfo {
    pub name: String,
    pub compose_path: String,
    pub running_containers: usize,
    pub total_containers: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DockerVolumeInfo {
    pub name: String,
    pub driver: String,
    pub mountpoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DockerNetworkInfo {
    pub id: String,
    pub name: String,
    pub driver: String,
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DockerEngineStatus {
    pub available: bool,
    pub socket_path: String,
    pub engine_version: String,
    pub api_version: String,
    pub os_arch: String,
    pub containers: Vec<DockerContainerInfo>,
    pub images: Vec<DockerImageInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DockerOp {
    Inspect {
        #[serde(default)]
        include_images: bool,
    },
    ControlContainer {
        container_id: String,
        action: String,
    },
    ContainerLogs {
        container_id: String,
        #[serde(default = "default_docker_logs_tail")]
        tail: usize,
    },
    DeployStack {
        stack_name: String,
        compose_yaml: String,
        #[serde(default)]
        execute_up: bool,
    },
    ContainerStats,
    ListStacks,
    ReadStack {
        stack_name: String,
    },
    RemoveStack {
        stack_name: String,
        #[serde(default)]
        remove_volumes: bool,
    },
    PullImage {
        image: String,
    },
    RemoveImage {
        image_id: String,
        #[serde(default)]
        force: bool,
    },
    PruneImages,
    ListVolumes,
    RemoveVolume {
        name: String,
    },
    ListNetworks,
}

fn default_docker_logs_tail() -> usize {
    120
}

fn is_valid_container_id_str(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn is_valid_stack_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn is_valid_image_ref(image: &str) -> bool {
    let image = image.trim();
    !image.is_empty()
        && image.len() <= 200
        && !image.starts_with('-')
        && !image.contains("..")
        && image
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | ':' | '.' | '_' | '-' | '@'))
}

impl DockerOp {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            DockerOp::Inspect { .. }
            | DockerOp::ContainerStats
            | DockerOp::ListStacks
            | DockerOp::PruneImages
            | DockerOp::ListVolumes
            | DockerOp::ListNetworks => Ok(()),
            DockerOp::ControlContainer {
                container_id,
                action,
            } => {
                if !is_valid_container_id_str(container_id) {
                    return Err("Invalid container_id".to_string());
                }
                if !matches!(action.as_str(), "start" | "stop" | "restart" | "remove") {
                    return Err(format!("Unsupported Docker container action: {}", action));
                }
                Ok(())
            }
            DockerOp::ContainerLogs { container_id, tail } => {
                if !is_valid_container_id_str(container_id) {
                    return Err("Invalid container_id".to_string());
                }
                if !(1..=500).contains(tail) {
                    return Err("Logs tail must be between 1 and 500".to_string());
                }
                Ok(())
            }
            DockerOp::DeployStack {
                stack_name,
                compose_yaml,
                ..
            } => {
                if !is_valid_stack_name(stack_name) {
                    return Err(
                        "Invalid stack_name (use 1..=48 lowercase alphanumeric or '-')".to_string(),
                    );
                }
                validate_user_compose_security(compose_yaml)
            }
            DockerOp::ReadStack { stack_name } | DockerOp::RemoveStack { stack_name, .. } => {
                if !is_valid_stack_name(stack_name) {
                    return Err("Tên stack không hợp lệ.".to_string());
                }
                Ok(())
            }
            DockerOp::PullImage { image } => {
                if !is_valid_image_ref(image) {
                    return Err("Tên Docker image không hợp lệ (vd: redis:7-alpine).".to_string());
                }
                Ok(())
            }
            DockerOp::RemoveImage { image_id, .. } => {
                if !is_valid_image_ref(image_id) {
                    return Err("Mã Docker image không hợp lệ.".to_string());
                }
                Ok(())
            }
            DockerOp::RemoveVolume { name } => {
                if !is_valid_container_id_str(name) {
                    return Err("Tên Docker volume không hợp lệ.".to_string());
                }
                Ok(())
            }
        }
    }
}

/// Kích thước tối đa của 1 file docker-compose.yml do người dùng gửi lên.
pub const MAX_USER_COMPOSE_BYTES: usize = 64 * 1024;

/// Kiểm tra an toàn cho Docker Compose do người dùng tự nhập (1-Click Stacks tuỳ chỉnh).
///
/// Chặn mọi cấu hình cho phép thoát khỏi container để chiếm quyền root máy chủ:
/// `privileged`, `cap_add`, `devices`, `network_mode/pid/ipc/uts/userns_mode: host`,
/// `security_opt: *unconfined`, mount đường dẫn tuyệt đối của host (kể cả `/var/run/docker.sock`),
/// `build`, `env_file`/`configs`/`secrets` trỏ ra ngoài thư mục stack, `include`/`extends`,
/// và publish port ra ngoài `127.0.0.1` (Docker bỏ qua ufw/firewalld khi publish port).
pub fn validate_user_compose_security(yaml: &str) -> Result<(), String> {
    use serde_yaml::Value;

    if yaml.len() > MAX_USER_COMPOSE_BYTES {
        return Err(format!(
            "docker-compose.yml vượt quá {} KB",
            MAX_USER_COMPOSE_BYTES / 1024
        ));
    }
    let doc: Value =
        serde_yaml::from_str(yaml).map_err(|e| format!("YAML không hợp lệ: {}", e))?;
    let root = doc
        .as_mapping()
        .ok_or_else(|| "docker-compose.yml phải là một mapping YAML".to_string())?;

    for key in ["include", "extends"] {
        if root.contains_key(Value::from(key)) {
            return Err(format!("Không cho phép khoá `{}` ở cấp gốc", key));
        }
    }

    let services = root
        .get(Value::from("services"))
        .and_then(|v| v.as_mapping())
        .ok_or_else(|| "Thiếu khối `services`".to_string())?;
    if services.is_empty() {
        return Err("Khối `services` đang trống".to_string());
    }

    for (name_v, svc_v) in services {
        let name = name_v.as_str().unwrap_or("?");
        let svc = svc_v
            .as_mapping()
            .ok_or_else(|| format!("Service `{}` không hợp lệ", name))?;
        let get = |k: &str| svc.get(Value::from(k));

        if get("privileged").and_then(|v| v.as_bool()).unwrap_or(false) {
            return Err(format!("Service `{}`: không cho phép `privileged: true`", name));
        }
        for forbidden in ["cap_add", "devices", "device_cgroup_rules", "build", "extends"] {
            if get(forbidden).is_some() {
                return Err(format!("Service `{}`: không cho phép khoá `{}`", name, forbidden));
            }
        }
        for ns in ["network_mode", "pid", "ipc", "uts", "userns_mode", "cgroup"] {
            if let Some(v) = get(ns).and_then(|v| v.as_str()) {
                let v = v.trim().to_ascii_lowercase();
                if v == "host" || v.starts_with("container:") || v.starts_with("service:") {
                    return Err(format!("Service `{}`: không cho phép `{}: {}`", name, ns, v));
                }
            }
        }
        if let Some(opts) = get("security_opt").and_then(|v| v.as_sequence()) {
            for o in opts {
                let s = o.as_str().unwrap_or("").to_ascii_lowercase();
                if s.contains("unconfined") || s.contains("label=disable") || s.contains("label:disable") {
                    return Err(format!("Service `{}`: không cho phép security_opt `{}`", name, s));
                }
            }
        }
        if let Some(vols) = get("volumes").and_then(|v| v.as_sequence()) {
            for vol in vols {
                let source = match vol {
                    Value::String(s) => s.split(':').next().unwrap_or("").to_string(),
                    Value::Mapping(m) => m
                        .get(Value::from("source"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    _ => String::new(),
                };
                check_compose_host_path(name, "volumes", &source)?;
            }
        }
        if let Some(env_file) = get("env_file") {
            let files: Vec<String> = match env_file {
                Value::String(s) => vec![s.clone()],
                Value::Sequence(seq) => seq
                    .iter()
                    .filter_map(|v| match v {
                        Value::String(s) => Some(s.clone()),
                        Value::Mapping(m) => m
                            .get(Value::from("path"))
                            .and_then(|p| p.as_str())
                            .map(|s| s.to_string()),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            for f in files {
                if !is_safe_stack_relative(&f) {
                    return Err(format!("Service `{}`: env_file `{}` phải nằm trong thư mục stack", name, f));
                }
            }
        }
        if let Some(ports) = get("ports").and_then(|v| v.as_sequence()) {
            for p in ports {
                let host_ip = match p {
                    Value::String(s) => published_host_ip(s),
                    Value::Number(_) => None,
                    Value::Mapping(m) => {
                        if m.get(Value::from("published")).is_none() {
                            continue;
                        }
                        m.get(Value::from("host_ip"))
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                    }
                    _ => None,
                };
                let is_publish = match p {
                    Value::String(s) => s.contains(':'),
                    Value::Number(_) => false,
                    _ => true,
                };
                if !is_publish {
                    continue;
                }
                match host_ip.as_deref() {
                    Some("127.0.0.1") | Some("::1") | Some("[::1]") => {}
                    _ => {
                        return Err(format!(
                            "Service `{}`: port phải bind `127.0.0.1` (vd: \"127.0.0.1:8080:80\"). Docker publish port ra ngoài sẽ bỏ qua tường lửa — hãy truy cập qua Nginx reverse proxy",
                            name
                        ))
                    }
                }
            }
        }
    }

    for section in ["configs", "secrets"] {
        if let Some(map) = root.get(Value::from(section)).and_then(|v| v.as_mapping()) {
            for (k, v) in map {
                if let Some(file) = v
                    .as_mapping()
                    .and_then(|m| m.get(Value::from("file")))
                    .and_then(|f| f.as_str())
                {
                    if !is_safe_stack_relative(file) {
                        return Err(format!(
                            "{} `{}`: file `{}` phải nằm trong thư mục stack",
                            section,
                            k.as_str().unwrap_or("?"),
                            file
                        ));
                    }
                }
            }
        }
    }

    if let Some(vols) = root.get(Value::from("volumes")).and_then(|v| v.as_mapping()) {
        for (k, v) in vols {
            let device = v
                .as_mapping()
                .and_then(|m| m.get(Value::from("driver_opts")))
                .and_then(|d| d.as_mapping())
                .and_then(|d| d.get(Value::from("device")))
                .and_then(|d| d.as_str());
            if let Some(dev) = device {
                if dev.starts_with('/') || dev.contains("..") {
                    return Err(format!(
                        "Volume `{}`: không cho phép driver_opts.device trỏ tới host `{}`",
                        k.as_str().unwrap_or("?"),
                        dev
                    ));
                }
            }
        }
    }

    Ok(())
}

fn check_compose_host_path(service: &str, field: &str, source: &str) -> Result<(), String> {
    let s = source.trim();
    if s.is_empty() {
        return Ok(());
    }
    if s.starts_with('/') || s.starts_with('~') || s.starts_with('$') || s.contains("..") {
        return Err(format!(
            "Service `{}`: {} `{}` mount đường dẫn của máy chủ — chỉ cho phép named volume hoặc thư mục tương đối `./...` trong stack",
            service, field, s
        ));
    }
    Ok(())
}

fn is_safe_stack_relative(path: &str) -> bool {
    let p = path.trim();
    !p.is_empty() && !p.starts_with('/') && !p.starts_with('~') && !p.starts_with('$') && !p.contains("..")
}

/// Phân tích host IP trong cú pháp ngắn `"[HOST_IP:]HOST_PORT:CONTAINER_PORT[/proto]"`.
fn published_host_ip(spec: &str) -> Option<String> {
    let spec = spec.split('/').next().unwrap_or(spec);
    if let Some(rest) = spec.strip_prefix('[') {
        return rest.split(']').next().map(|s| s.to_string());
    }
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() >= 3 {
        Some(parts[..parts.len() - 2].join(":"))
    } else {
        None
    }
}

#[cfg(test)]
mod compose_guard_tests {
    use super::*;

    #[test]
    fn accepts_loopback_service_with_named_volume() {
        let compose = r#"services:
  web:
    image: nginx:alpine
    ports:
      - "127.0.0.1:18080:80"
    volumes:
      - content:/usr/share/nginx/html:ro
volumes:
  content: {}
"#;
        assert!(validate_user_compose_security(compose).is_ok());
    }

    #[test]
    fn rejects_container_escape_vectors() {
        let cases = [
            "services:\n  x:\n    image: alpine\n    privileged: true\n",
            "services:\n  x:\n    image: alpine\n    volumes:\n      - /:/host\n",
            "services:\n  x:\n    image: alpine\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
            "services:\n  x:\n    image: alpine\n    volumes:\n      - type: bind\n        source: /etc\n        target: /x\n",
            "services:\n  x:\n    image: alpine\n    network_mode: host\n",
            "services:\n  x:\n    image: alpine\n    pid: host\n",
            "services:\n  x:\n    image: alpine\n    cap_add: [SYS_ADMIN]\n",
            "services:\n  x:\n    image: alpine\n    security_opt: [\"apparmor=unconfined\"]\n",
            "services:\n  x:\n    image: alpine\n    env_file: /etc/shadow\n",
            "services:\n  x:\n    image: alpine\n    volumes:\n      - ../../etc:/x\n",
            "services:\n  x:\n    image: mysql\n    ports:\n      - \"3306:3306\"\n",
            "services:\n  x:\n    image: alpine\n    build: .\n",
            "services:\n  x:\n    image: alpine\nvolumes:\n  h:\n    driver_opts:\n      type: none\n      o: bind\n      device: /root\n",
        ];
        for c in cases {
            assert!(validate_user_compose_security(c).is_err(), "phải chặn:\n{}", c);
        }
    }

    #[test]
    fn allows_safe_stack() {
        let ok = "services:\n  db:\n    image: postgres:16\n    ports:\n      - \"127.0.0.1:5432:5432\"\n    volumes:\n      - ./pg:/var/lib/postgresql/data\n      - pgdata:/backup\nvolumes:\n  pgdata: {}\n";
        assert!(validate_user_compose_security(ok).is_ok());
    }
}
