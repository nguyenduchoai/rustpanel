//! 1Panel-style App Store 1-click (curated Docker Compose templates bound strictly to 127.0.0.1).

use crate::{http_error::ApiError, root_rpc};
use axum::{
    extract::{rejection::JsonRejection, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use mpn_protocol::{DockerOp, RootRequest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

const SECRET_ALPHABET: &[u8] =
    b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

#[derive(Debug, Clone, Serialize)]
pub struct AppTemplate {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub tagline: &'static str,
    pub default_port: u16,
    pub default_stack: &'static str,
    pub needs_secret: bool,
    pub secret_label: &'static str,
    pub access_hint: &'static str,
}

pub const CATALOG: &[AppTemplate] = &[
    AppTemplate {
        id: "wordpress",
        name: "WordPress + MariaDB",
        category: "CMS & Blog",
        tagline: "Cài trọn bộ WordPress mới nhất kèm MariaDB 11 riêng biệt trong 1 lần bấm.",
        default_port: 18080,
        default_stack: "app-wordpress",
        needs_secret: true,
        secret_label: "Mật khẩu Database MariaDB (tự sinh nếu để trống)",
        access_hint: "Sau khi cài xong, tạo Website Reverse Proxy trỏ về http://127.0.0.1:<cổng> để gắn tên miền HTTPS.",
    },
    AppTemplate {
        id: "n8n",
        name: "n8n Automation",
        category: "AI & Tự động hoá",
        tagline: "Nền tảng tự động hoá quy trình, AI Agent & Webhook mã nguồn mở cực mạnh.",
        default_port: 15678,
        default_stack: "app-n8n",
        needs_secret: true,
        secret_label: "Encryption Key cho n8n (tự sinh nếu để trống)",
        access_hint: "Tạo Website Reverse Proxy bật WebSocket trỏ về http://127.0.0.1:<cổng> để dùng tên miền HTTPS.",
    },
    AppTemplate {
        id: "adminer",
        name: "Adminer (Web SQL GUI)",
        category: "Cơ sở dữ liệu",
        tagline: "Quản trị trực quan MariaDB, MySQL, PostgreSQL & MongoDB trên trình duyệt — nhẹ gấp 20× phpMyAdmin.",
        default_port: 18081,
        default_stack: "app-adminer",
        needs_secret: false,
        secret_label: "",
        access_hint: "Truy cập qua SSH tunnel hoặc gắn Reverse Proxy có HTTPS về http://127.0.0.1:<cổng>.",
    },
    AppTemplate {
        id: "redis",
        name: "Redis 7 Cache",
        category: "Bộ nhớ đệm",
        tagline: "Redis 7 tối ưu bộ nhớ có mật khẩu bảo vệ cho Laravel, WordPress, Node.js, BullMQ.",
        default_port: 16379,
        default_stack: "app-redis",
        needs_secret: true,
        secret_label: "Mật khẩu Redis (requirepass)",
        access_hint: "Kết nối từ ứng dụng trên VPS qua 127.0.0.1:<cổng> với mật khẩu vừa tạo.",
    },
    AppTemplate {
        id: "uptime-kuma",
        name: "Uptime Kuma",
        category: "Giám sát",
        tagline: "Theo dõi trạng thái sống/chết website, chứng chỉ SSL, ping & gửi cảnh báo Telegram.",
        default_port: 13001,
        default_stack: "app-uptime-kuma",
        needs_secret: false,
        secret_label: "",
        access_hint: "Tạo Website Reverse Proxy bật WebSocket trỏ về http://127.0.0.1:<cổng> để mở giao diện giám sát.",
    },
    AppTemplate {
        id: "minio",
        name: "MinIO S3 Storage",
        category: "Lưu trữ Cloud",
        tagline: "Kho lưu trữ đối tượng tương thích 100% Amazon S3 / Cloudflare R2 ngay trên VPS.",
        default_port: 19000,
        default_stack: "app-minio",
        needs_secret: true,
        secret_label: "Mật khẩu Root MinIO (tài khoản: rustpanel)",
        access_hint: "S3 API chạy tại 127.0.0.1:<cổng> và Web Console tại 127.0.0.1:<cổng+1>.",
    },
    AppTemplate {
        id: "ghost",
        name: "Ghost CMS",
        category: "CMS & Blog",
        tagline: "Nền tảng xuất bản blog, trang tin tức & bản tin email tốc độ cao viết bằng Node.js.",
        default_port: 12368,
        default_stack: "app-ghost",
        needs_secret: false,
        secret_label: "",
        access_hint: "Tạo Website Reverse Proxy trỏ về http://127.0.0.1:<cổng> và mở /ghost để thiết lập tài khoản.",
    },
    AppTemplate {
        id: "open-webui",
        name: "Open WebUI (AI Chat)",
        category: "AI & Tự động hoá",
        tagline: "Giao diện chat AI tự chủ cho Ollama nội bộ, OpenAI, Claude và OpenRouter.",
        default_port: 13080,
        default_stack: "app-open-webui",
        needs_secret: true,
        secret_label: "WEBUI_SECRET_KEY (tự sinh nếu để trống)",
        access_hint: "Tạo Website Reverse Proxy bật WebSocket trỏ về http://127.0.0.1:<cổng>.",
    },
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallAppRequest {
    app_id: String,
    #[serde(default)]
    stack_name: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    secret: Option<String>,
}

fn gen_secret(len: usize) -> Result<String, ApiError> {
    let rng = SystemRandom::new();
    let mut bytes = vec![0u8; len];
    rng.fill(&mut bytes).map_err(|_| ApiError::internal())?;
    Ok(bytes
        .into_iter()
        .map(|b| SECRET_ALPHABET[(b as usize) % SECRET_ALPHABET.len()] as char)
        .collect())
}

fn resolve_secret(input: Option<String>, len: usize) -> Result<String, ApiError> {
    match input {
        Some(s) if !s.trim().is_empty() => {
            let trimmed = s.trim().to_string();
            if trimmed.len() < 8
                || trimmed.len() > 128
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-!@#%".contains(&b))
            {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "Mật khẩu/khoá phải dài 8–128 ký tự ASCII đơn giản (không chứa dấu nháy hay khoảng trắng).",
                ));
            }
            Ok(trimmed)
        }
        _ => gen_secret(len),
    }
}

pub(crate) fn render_app_compose(
    app_id: &str,
    port: u16,
    secret: &str,
) -> Result<(String, Value), ApiError> {
    if port < 1024 || matches!(port, 2375 | 2376 | 2610 | 3306 | 5432 | 6379 | 8443 | 27017) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Cổng phải nằm trong khoảng 1024–65535 và không trùng cổng hệ thống.",
        ));
    }
    let (yaml, creds) = match app_id {
        "wordpress" => (
            format!(
                "services:\n\
                 \x20 db:\n\
                 \x20   image: mariadb:11\n\
                 \x20   restart: unless-stopped\n\
                 \x20   environment:\n\
                 \x20     MYSQL_DATABASE: wordpress\n\
                 \x20     MYSQL_USER: wpuser\n\
                 \x20     MYSQL_PASSWORD: \"{secret}\"\n\
                 \x20     MYSQL_ROOT_PASSWORD: \"{secret}R\"\n\
                 \x20   volumes:\n\
                 \x20     - wp_db:/var/lib/mysql\n\
                 \x20 wordpress:\n\
                 \x20   image: wordpress:latest\n\
                 \x20   restart: unless-stopped\n\
                 \x20   depends_on:\n\
                 \x20     - db\n\
                 \x20   ports:\n\
                 \x20     - \"127.0.0.1:{port}:80\"\n\
                 \x20   environment:\n\
                 \x20     WORDPRESS_DB_HOST: db:3306\n\
                 \x20     WORDPRESS_DB_USER: wpuser\n\
                 \x20     WORDPRESS_DB_PASSWORD: \"{secret}\"\n\
                 \x20     WORDPRESS_DB_NAME: wordpress\n\
                 \x20   volumes:\n\
                 \x20     - wp_html:/var/www/html\n\
                 volumes:\n\
                 \x20 wp_db:\n\
                 \x20 wp_html:\n"
            ),
            json!({
                "upstream": format!("http://127.0.0.1:{port}"),
                "db_name": "wordpress",
                "db_user": "wpuser",
                "db_password": secret,
            }),
        ),
        "n8n" => (
            format!(
                "services:\n\
                 \x20 n8n:\n\
                 \x20   image: docker.n8n.io/n8nio/n8n:latest\n\
                 \x20   restart: unless-stopped\n\
                 \x20   ports:\n\
                 \x20     - \"127.0.0.1:{port}:5678\"\n\
                 \x20   environment:\n\
                 \x20     N8N_ENCRYPTION_KEY: \"{secret}\"\n\
                 \x20     GENERIC_TIMEZONE: \"Asia/Ho_Chi_Minh\"\n\
                 \x20     TZ: \"Asia/Ho_Chi_Minh\"\n\
                 \x20   volumes:\n\
                 \x20     - n8n_data:/home/node/.n8n\n\
                 volumes:\n\
                 \x20 n8n_data:\n"
            ),
            json!({
                "upstream": format!("http://127.0.0.1:{port}"),
                "encryption_key": secret,
            }),
        ),
        "adminer" => (
            format!(
                "services:\n\
                 \x20 adminer:\n\
                 \x20   image: adminer:latest\n\
                 \x20   restart: unless-stopped\n\
                 \x20   ports:\n\
                 \x20     - \"127.0.0.1:{port}:8080\"\n\
                 \x20   environment:\n\
                 \x20     ADMINER_DESIGN: \"pepa-linha-dark\"\n"
            ),
            json!({
                "upstream": format!("http://127.0.0.1:{port}"),
            }),
        ),
        "redis" => (
            format!(
                "services:\n\
                 \x20 redis:\n\
                 \x20   image: redis:7-alpine\n\
                 \x20   restart: unless-stopped\n\
                 \x20   command: [\"redis-server\", \"--appendonly\", \"yes\", \"--requirepass\", \"{secret}\"]\n\
                 \x20   ports:\n\
                 \x20     - \"127.0.0.1:{port}:6379\"\n\
                 \x20   volumes:\n\
                 \x20     - redis_data:/data\n\
                 volumes:\n\
                 \x20 redis_data:\n"
            ),
            json!({
                "host": "127.0.0.1",
                "port": port,
                "password": secret,
                "redis_url": format!("redis://:{secret}@127.0.0.1:{port}/0"),
            }),
        ),
        "uptime-kuma" => (
            format!(
                "services:\n\
                 \x20 uptime-kuma:\n\
                 \x20   image: louislam/uptime-kuma:1\n\
                 \x20   restart: unless-stopped\n\
                 \x20   ports:\n\
                 \x20     - \"127.0.0.1:{port}:3001\"\n\
                 \x20   volumes:\n\
                 \x20     - kuma_data:/app/data\n\
                 volumes:\n\
                 \x20 kuma_data:\n"
            ),
            json!({
                "upstream": format!("http://127.0.0.1:{port}"),
            }),
        ),
        "minio" => {
            let console_port = port.checked_add(1).ok_or_else(|| {
                ApiError::new(StatusCode::BAD_REQUEST, "Cổng MinIO phải nhỏ hơn 65535.")
            })?;
            (
                format!(
                    "services:\n\
                     \x20 minio:\n\
                     \x20   image: quay.io/minio/minio:latest\n\
                     \x20   restart: unless-stopped\n\
                     \x20   command: server /data --console-address \":9001\"\n\
                     \x20   ports:\n\
                     \x20     - \"127.0.0.1:{port}:9000\"\n\
                     \x20     - \"127.0.0.1:{console_port}:9001\"\n\
                     \x20   environment:\n\
                     \x20     MINIO_ROOT_USER: \"rustpanel\"\n\
                     \x20     MINIO_ROOT_PASSWORD: \"{secret}\"\n\
                     \x20   volumes:\n\
                     \x20     - minio_data:/data\n\
                     volumes:\n\
                     \x20 minio_data:\n"
                ),
                json!({
                    "s3_upstream": format!("http://127.0.0.1:{port}"),
                    "console_upstream": format!("http://127.0.0.1:{console_port}"),
                    "root_user": "rustpanel",
                    "root_password": secret,
                }),
            )
        }
        "ghost" => (
            format!(
                "services:\n\
                 \x20 ghost:\n\
                 \x20   image: ghost:5-alpine\n\
                 \x20   restart: unless-stopped\n\
                 \x20   ports:\n\
                 \x20     - \"127.0.0.1:{port}:2368\"\n\
                 \x20   environment:\n\
                 \x20     NODE_ENV: production\n\
                 \x20     database__client: sqlite3\n\
                 \x20     database__connection__filename: /var/lib/ghost/content/data/ghost.db\n\
                 \x20   volumes:\n\
                 \x20     - ghost_content:/var/lib/ghost/content\n\
                 volumes:\n\
                 \x20 ghost_content:\n"
            ),
            json!({
                "upstream": format!("http://127.0.0.1:{port}"),
            }),
        ),
        "open-webui" => (
            format!(
                "services:\n\
                 \x20 open-webui:\n\
                 \x20   image: ghcr.io/open-webui/open-webui:main\n\
                 \x20   restart: unless-stopped\n\
                 \x20   ports:\n\
                 \x20     - \"127.0.0.1:{port}:8080\"\n\
                 \x20   environment:\n\
                 \x20     WEBUI_SECRET_KEY: \"{secret}\"\n\
                 \x20   volumes:\n\
                 \x20     - open_webui_data:/app/backend/data\n\
                 volumes:\n\
                 \x20 open_webui_data:\n"
            ),
            json!({
                "upstream": format!("http://127.0.0.1:{port}"),
                "secret_key": secret,
            }),
        ),
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "Ứng dụng không có trong danh mục App Store.",
            ))
        }
    };
    Ok((yaml, creds))
}

pub(crate) fn routes(root_socket: String) -> Router {
    let socket = Arc::new(root_socket);
    Router::new()
        .route("/panel/api/apps", get(list_apps))
        .route("/panel/api/apps/install", post(install_app))
        .with_state(socket)
}

async fn list_apps(State(socket): State<Arc<String>>) -> Result<Json<Value>, ApiError> {
    let stacks = root_rpc::call_data(
        &socket,
        &RootRequest::Docker {
            op: DockerOp::ListStacks,
        },
        15,
    )
    .await
    .ok()
    .and_then(|v| v.get("stacks").cloned())
    .unwrap_or_else(|| json!([]));

    let docker = root_rpc::call_data(
        &socket,
        &RootRequest::DockerInspect {
            include_images: false,
        },
        10,
    )
    .await
    .ok();
    let docker_available = docker
        .as_ref()
        .and_then(|d| d.get("available").and_then(|v| v.as_bool()))
        .unwrap_or(false);

    Ok(Json(json!({
        "docker_available": docker_available,
        "catalog": CATALOG,
        "installed_stacks": stacks,
    })))
}

async fn install_app(
    State(socket): State<Arc<String>>,
    body: Result<Json<InstallAppRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let Json(req) = body?;
    let template = CATALOG
        .iter()
        .find(|t| t.id == req.app_id.trim())
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "Không tìm thấy ứng dụng trong App Store."))?;

    let stack_name = req
        .stack_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(template.default_stack)
        .to_string();
    let port = req.port.unwrap_or(template.default_port);
    let secret = if template.needs_secret {
        resolve_secret(req.secret, 24)?
    } else {
        String::new()
    };

    let (compose_yaml, credentials) = render_app_compose(template.id, port, &secret)?;
    let op = DockerOp::DeployStack {
        stack_name: stack_name.clone(),
        compose_yaml,
        execute_up: true,
    };
    op.validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;

    let data = root_rpc::call_data(&socket, &RootRequest::Docker { op }, 240).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "app_id": template.id,
            "stack_name": stack_name,
            "message": data.get("message").and_then(|m| m.as_str()).unwrap_or("Đã cài đặt ứng dụng thành công."),
            "credentials": credentials,
            "access_hint": template.access_hint,
        })),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpn_protocol::validate_user_compose_security;

    #[test]
    fn every_app_store_template_passes_compose_security_validator() {
        for app in CATALOG {
            let (yaml, _) = render_app_compose(app.id, app.default_port, "TestSecretKey2026").unwrap();
            assert!(
                validate_user_compose_security(&yaml).is_ok(),
                "Template {} must pass strict compose security validator",
                app.id
            );
        }
    }
}
