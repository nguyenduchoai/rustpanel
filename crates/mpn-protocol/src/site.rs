use crate::docker::IsolationEngine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

pub const PHP_VERSIONS: &[&str] = &[
    "7.0", "7.1", "7.2", "7.3", "7.4", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5",
];

pub const PHP_EXTENSIONS: &[&str] = &[
    "opcache",
    "redis",
    "imagick",
    "intl",
    "gd",
    "zip",
    "bcmath",
    "mbstring",
    "curl",
    "pdo_mysql",
    "pdo_pgsql",
];

pub const NODE_VERSIONS: &[&str] = &["18", "20", "22", "24"];

pub const PYTHON_VERSIONS: &[&str] = &["3.9", "3.10", "3.11", "3.12", "3.13"];

pub const GO_VERSIONS: &[&str] = &["1.21", "1.22", "1.23", "1.24"];

pub const RUST_VERSIONS: &[&str] = &["stable", "1.88", "1.89", "1.90"];

pub const PHP_APPS: &[&str] = &["wordpress", "laravel", "codeigniter", "cakephp", "yii"];

pub const RESERVED_USERS: &[&str] = &[
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news",
    "uucp", "proxy", "www-data", "backup", "list", "irc", "nobody", "nginx", "mysql",
    "mariadb", "postgres", "redis", "memcache", "postfix", "sshd", "ubuntu", "debian",
    "admin", "administrator", "mpn-agent", "mpn-root",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("Tên site không hợp lệ (chỉ dùng chữ thường a-z, số 0-9 và dấu gạch ngang, dài 1-31 ký tự): {0}")]
    InvalidSiteName(String),
    #[error("Tài khoản hệ thống không hợp lệ hoặc nằm trong danh sách cấm: {0}")]
    InvalidOrReservedUser(String),
    #[error("Đường dẫn thư mục gốc không an toàn: {0}")]
    UnsafePath(String),
    #[error("Cần ít nhất một tên miền hợp lệ")]
    EmptyHostnames,
    #[error("Tên miền không hợp lệ: {0}")]
    InvalidHostname(String),
    #[error("Phiên bản {runtime} không được hỗ trợ: {version}")]
    UnsupportedRuntimeVersion { runtime: &'static str, version: String },
    #[error("Cổng nội bộ {0} không hợp lệ (phải nằm trong khoảng 1024..=65535 và khác 22, 80, 443)")]
    InvalidInternalPort(u16),
    #[error("Lệnh khởi chạy hoặc module không an toàn: {0}")]
    UnsafeEntryOrTarget(String),
    #[error("URL Upstream không hợp lệ: {0}")]
    InvalidUpstream(String),
    #[error("Tên biến môi trường không hợp lệ: {0}")]
    InvalidEnvKey(String),
    #[error("Cấu hình Git Repository không hợp lệ: {0}")]
    InvalidGitConfig(String),
    #[error("Cấu hình Nginx tuỳ chỉnh không an toàn: {0}")]
    UnsafeCustomVhost(String),
    #[error("Lệnh post-deploy không hợp lệ: {0}")]
    InvalidPostDeployHook(String),
}

/// Cấu hình quản lý & cập nhật Codebase tự động (Git Pull / Webhook / Archive) trên Cloud
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CodebaseConfig {
    /// URL Git repository (HTTPS hoặc SSH, vd: `https://github.com/org/repo.git`)
    pub git_repo_url: Option<String>,
    /// Nhánh Git cần theo dõi & cập nhật (vd: `main`, `production`)
    #[serde(default = "default_git_branch")]
    pub git_branch: String,
    /// Lệnh build/hook chạy sau khi cập nhật code (vd: `pnpm build`, `php artisan migrate --force`)
    pub post_deploy_script: Option<String>,
    /// Mã commit hiện tại đang chạy
    pub current_commit: Option<String>,
}

fn default_git_branch() -> String {
    "main".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NodePackageManager {
    Npm,
    Pnpm,
    Yarn,
    Bun,
}

impl NodePackageManager {
    pub fn install_cmd(&self) -> &'static str {
        match self {
            Self::Npm => "npm ci --omit=dev || npm install --production",
            Self::Pnpm => "pnpm install --prod",
            Self::Yarn => "yarn install --production",
            Self::Bun => "bun install --production",
        }
    }

    pub fn build_cmd(&self, script_name: &str) -> String {
        match self {
            Self::Npm => format!("npm run {}", script_name),
            Self::Pnpm => format!("pnpm run {}", script_name),
            Self::Yarn => format!("yarn {}", script_name),
            Self::Bun => format!("bun run {}", script_name),
        }
    }
}

/// Chế độ khởi chạy ứng dụng Python
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PythonRunnerMode {
    /// Chạy FastAPI / Starlette / ASGI qua Uvicorn (vd: `main:app`)
    UvicornAsgi,
    /// Chạy Django / Flask / WSGI qua Gunicorn (vd: `config.wsgi:application` hoặc `app:app`)
    GunicornWsgi,
    /// Chạy FastAPI production qua Gunicorn + UvicornWorker
    GunicornUvicornWorker,
    /// Chạy script hoặc module tùy chỉnh (vd: `bot.py` hoặc `-m app.server`)
    CustomScriptOrModule,
}

/// Chế độ chạy dự án Go
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum GoExecutionMode {
    /// Tự động biên dịch từ mã nguồn Go trên VPS (`CGO_ENABLED=0 go build -trimpath -o <binary> <package_path>`)
    BuildFromSource {
        /// Đường dẫn package cần build (vd: `./cmd/api` hoặc `.`)
        package_path: String,
        /// Có bật CGO hay không (mặc định tắt để ra static binary gọn nhẹ)
        cgo_enabled: bool,
    },
    /// Chạy trực tiếp file binary đã biên dịch sẵn nằm trong thư mục gốc của site
    PrebuiltBinary {
        /// Tên file binary tương đối so với Root (vd: `bin/server` hoặc `app`)
        relative_binary_path: String,
    },
}

/// Chế độ chạy dự án Rust (Axum / Actix-Web / Rocket / Loco / Binary)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum RustExecutionMode {
    /// Chạy trực tiếp binary Rust release đã biên dịch sẵn (tối ưu cho VPS 512MB–2GB RAM)
    PrebuiltBinary {
        /// Tên file binary tương đối so với Root (vd: `bin/web-server` hoặc `target/release/app`)
        relative_binary_path: String,
    },
    /// Biên dịch từ mã nguồn trên VPS bằng `cargo build --release` (có cache registry & target)
    BuildFromSource {
        /// Tên binary cụ thể trong workspace Cargo (`--bin`), bỏ trống để dùng binary mặc định
        #[serde(default)]
        cargo_bin: Option<String>,
        /// Danh sách Cargo features bổ sung (`--features`)
        #[serde(default)]
        features: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuntimeConfig {
    Static {
        spa_fallback: bool,
    },
    Php {
        version: String,
        /// Ứng dụng cài đặt sẵn 1-chạm: "", "wordpress", "laravel", "codeigniter", "cakephp", "yii"
        app_preset: Option<String>,
        /// Danh sách PHP Extensions bật cho phiên bản này (redis, imagick, gd, intl...)
        #[serde(default)]
        extensions: Vec<String>,
        /// Tự động chạy `composer install --no-dev --optimize-autoloader` khi cập nhật codebase
        #[serde(default)]
        composer_install: bool,
        php_ini_overrides: BTreeMap<String, String>,
        max_children: u16,
    },
    Node {
        version: String,
        package_manager: NodePackageManager,
        /// Lệnh build khi cập nhật codebase (vd: `build` -> `pnpm run build`)
        #[serde(default)]
        build_script: Option<String>,
        /// File thực thi tương đối (vd: `dist/main.js`, `server.js`)
        entry_script: String,
        internal_port: u16,
        memory_mb: u32,
        env_vars: BTreeMap<String, String>,
    },
    Python {
        version: String,
        runner_mode: PythonRunnerMode,
        /// Với Uvicorn/Gunicorn: `main:app` hoặc `myproject.wsgi:application`; với Custom: `main.py` hoặc `-m app`
        app_target: String,
        workers: u8,
        /// Tự động cài đặt `requirements.txt` hoặc `pyproject.toml` bằng `uv pip install`
        auto_install_deps: bool,
        internal_port: u16,
        memory_mb: u32,
        env_vars: BTreeMap<String, String>,
    },
    Go {
        version: String,
        execution_mode: GoExecutionMode,
        /// Tên binary đầu ra khi build hoặc thực thi (vd: `mpn-go-app`)
        binary_name: String,
        /// Tham số dòng lệnh truyền vào binary (vd: `["-config", "prod.yaml"]`)
        runtime_args: Vec<String>,
        internal_port: u16,
        memory_mb: u32,
        env_vars: BTreeMap<String, String>,
    },
    Rust {
        version: String,
        execution_mode: RustExecutionMode,
        /// Tên binary đầu ra khi build hoặc thực thi (vd: `rust-api`)
        binary_name: String,
        /// Tham số dòng lệnh truyền vào binary (vd: `["--workers=4"]`)
        #[serde(default)]
        runtime_args: Vec<String>,
        internal_port: u16,
        memory_mb: u32,
        #[serde(default)]
        env_vars: BTreeMap<String, String>,
    },
    Proxy {
        upstream_url: String,
        pass_websocket: bool,
    },
}

impl RuntimeConfig {
    pub fn environment(&self) -> Option<&BTreeMap<String, String>> {
        match self {
            Self::Node { env_vars, .. } | Self::Python { env_vars, .. }
            | Self::Go { env_vars, .. } | Self::Rust { env_vars, .. } => Some(env_vars),
            _ => None,
        }
    }

    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::Static { .. } => "static",
            Self::Php { .. } => "php",
            Self::Node { .. } => "node",
            Self::Python { .. } => "python",
            Self::Go { .. } => "go",
            Self::Rust { .. } => "rust",
            Self::Proxy { .. } => "proxy",
        }
    }

    pub fn version_label(&self) -> String {
        match self {
            Self::Static { .. } => "Nginx Static".to_string(),
            Self::Php { version, .. } => format!("PHP {}", version),
            Self::Node { version, .. } => format!("Node.js {}", version),
            Self::Python { version, .. } => format!("Python {}", version),
            Self::Go { version, .. } => format!("Go {}", version),
            Self::Rust { version, .. } => format!("Rust {}", version),
            Self::Proxy { .. } => "Reverse Proxy".to_string(),
        }
    }

    pub fn internal_port(&self) -> Option<u16> {
        match self {
            Self::Node { internal_port, .. }
            | Self::Python { internal_port, .. }
            | Self::Go { internal_port, .. }
            | Self::Rust { internal_port, .. } => Some(*internal_port),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SslMode {
    None,
    LetsEncrypt,
    Custom,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyPathRule {
    pub path: String,
    pub upstream_url: String,
    #[serde(default)]
    pub pass_websocket: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiteNginxOptions {
    /// Preset URL Rewrite an toàn: "", "wordpress", "laravel", "spa", "php_clean"
    #[serde(default)]
    pub rewrite_preset: Option<String>,
    /// Điều hướng tên miền 301: "", "to_www", "to_non_www"
    #[serde(default)]
    pub redirect_host: Option<String>,
    /// Giới hạn dung lượng upload Nginx (client_max_body_size, 1..=512 MiB)
    #[serde(default)]
    pub max_upload_mb: Option<u16>,
    /// Reverse proxy bổ sung theo đường dẫn (vd: `/api/` -> `http://127.0.0.1:8000`)
    #[serde(default)]
    pub extra_proxy_paths: Vec<ProxyPathRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiteConfig {
    /// Định danh site (vd: `crm-api`, `landing-page`)
    pub name: String,
    /// User Linux cô lập sở hữu mã nguồn & tiến trình (vd: `site_crm_api`)
    pub system_user: String,
    /// Thư mục gốc tuyệt đối (vd: `/home/site_crm_api/www`)
    pub root_dir: String,
    /// Danh sách tên miền (tên miền đầu tiên là primary domain)
    pub hostnames: Vec<String>,
    /// Cấu hình runtime (Static, PHP, Node.js, Python, Go, Proxy)
    pub runtime: RuntimeConfig,
    /// Cơ chế cô lập tiến trình (DockerCompose + Bind Mount mặc định, hoặc NativeSystemd cho VPS 512MB)
    #[serde(default)]
    pub isolation: IsolationEngine,
    /// Cấu hình quản lý & cập nhật Codebase (Git repo, branch, post-deploy script)
    #[serde(default)]
    pub codebase: CodebaseConfig,
    /// Chế độ SSL / TLS
    pub ssl_mode: SslMode,
    /// Bật nén Gzip/Brotli và cache tài nguyên tĩnh
    pub speed_boost: bool,
    /// Cấu hình Nginx vHost tùy chỉnh (nếu người dùng muốn ghi đè thủ công)
    pub custom_vhost: Option<String>,
    /// Web Application Firewall (ModSecurity + OWASP CRS) cho site
    #[serde(default)]
    pub waf_mode: WafMode,
    /// Tùy chọn Nginx an toàn có cấu trúc (URL Rewrite, 301 www, max upload, multi-path reverse proxy)
    #[serde(default)]
    pub nginx_options: SiteNginxOptions,
}

impl SiteConfig {
    pub fn uses_git_source(&self) -> bool {
        self.codebase.git_repo_url.as_deref().is_some_and(|url| !url.trim().is_empty())
    }

    pub fn requires_private_service_environment(&self) -> bool {
        self.isolation == IsolationEngine::NativeSystemd
            && self.runtime.environment().is_some_and(|vars| !vars.is_empty())
    }

    pub fn venv_dir(&self) -> String {
        // Staged Git releases need independent native modules and Python dependencies.
        let root = std::path::Path::new(&self.root_dir);
        if root.parent().and_then(|p| p.file_name()).is_some_and(|p| p == ".rustpanel-releases") {
            return format!("{}/.git/rustpanel-venv", self.root_dir);
        }
        format!("/home/{}/venv", self.system_user)
    }

    pub fn go_workspace_dir(&self) -> String {
        format!("/home/{}/.go", self.system_user)
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        if !is_valid_site_name(&self.name) {
            return Err(ValidationError::InvalidSiteName(self.name.clone()));
        }
        if !is_valid_system_user(&self.system_user) || is_reserved_user(&self.system_user) {
            return Err(ValidationError::InvalidOrReservedUser(self.system_user.clone()));
        }
        if !is_safe_absolute_path(&self.root_dir) {
            return Err(ValidationError::UnsafePath(self.root_dir.clone()));
        }
        if self.hostnames.is_empty() {
            return Err(ValidationError::EmptyHostnames);
        }
        for host in &self.hostnames {
            if !is_valid_hostname(host) {
                return Err(ValidationError::InvalidHostname(host.clone()));
            }
        }

        if let Some(repo) = &self.codebase.git_repo_url {
            if !repo.is_empty() && !is_safe_git_url(repo) {
                return Err(ValidationError::InvalidGitConfig(repo.clone()));
            }
        }
        if !self.codebase.git_branch.is_empty()
            && (self.codebase.git_branch.starts_with('-')
                || self.codebase.git_branch.contains("..")
                || self.codebase.git_branch.len() > 128
                || !self
                    .codebase
                    .git_branch
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/' | '.')))
        {
            return Err(ValidationError::InvalidGitConfig(
                self.codebase.git_branch.clone(),
            ));
        }
        if let Some(hook) = &self.codebase.post_deploy_script {
            if hook.len() > 2048 || hook.contains('\0') {
                return Err(ValidationError::InvalidPostDeployHook(
                    "tối đa 2048 ký tự, không chứa ký tự NUL".into(),
                ));
            }
        }
        if let Some(custom) = &self.custom_vhost {
            if !custom.trim().is_empty() {
                validate_custom_vhost(custom)?;
            }
        }
        validate_nginx_options(&self.nginx_options)?;

        match &self.runtime {
            RuntimeConfig::Static { .. } => {}
            RuntimeConfig::Php {
                version,
                app_preset,
                extensions,
                php_ini_overrides,
                ..
            } => {
                for (name, value) in php_ini_overrides {
                    if name.is_empty()
                        || !name
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
                        || value.len() > 256
                        || value
                            .chars()
                            .any(|c| c.is_control() || matches!(c, '[' | ']' | '$' | '{' | '}'))
                    {
                        return Err(ValidationError::UnsafeEntryOrTarget(
                            "Invalid PHP option".into(),
                        ));
                    }
                }
                if !PHP_VERSIONS.contains(&version.as_str()) {
                    return Err(ValidationError::UnsupportedRuntimeVersion {
                        runtime: "PHP",
                        version: version.clone(),
                    });
                }
                if let Some(app) = app_preset {
                    if !app.is_empty() && !PHP_APPS.contains(&app.as_str()) {
                        return Err(ValidationError::UnsafeEntryOrTarget(app.clone()));
                    }
                }
                for ext in extensions {
                    if !PHP_EXTENSIONS.contains(&ext.as_str()) {
                        return Err(ValidationError::UnsafeEntryOrTarget(ext.clone()));
                    }
                }
            }
            RuntimeConfig::Node {
                version,
                entry_script,
                internal_port,
                env_vars,
                ..
            } => {
                if !NODE_VERSIONS.contains(&version.as_str()) {
                    return Err(ValidationError::UnsupportedRuntimeVersion {
                        runtime: "Node.js",
                        version: version.clone(),
                    });
                }
                validate_internal_port(*internal_port)?;
                if !is_safe_relative_entry(entry_script) {
                    return Err(ValidationError::UnsafeEntryOrTarget(entry_script.clone()));
                }
                validate_env_vars(env_vars)?;
            }
            RuntimeConfig::Python {
                version,
                runner_mode,
                app_target,
                internal_port,
                env_vars,
                ..
            } => {
                if !PYTHON_VERSIONS.contains(&version.as_str()) {
                    return Err(ValidationError::UnsupportedRuntimeVersion {
                        runtime: "Python",
                        version: version.clone(),
                    });
                }
                validate_internal_port(*internal_port)?;
                let valid_target = match runner_mode {
                    PythonRunnerMode::UvicornAsgi
                    | PythonRunnerMode::GunicornWsgi
                    | PythonRunnerMode::GunicornUvicornWorker => is_safe_wsgi_asgi_target(app_target),
                    PythonRunnerMode::CustomScriptOrModule => is_safe_python_entry(app_target),
                };
                if !valid_target {
                    return Err(ValidationError::UnsafeEntryOrTarget(app_target.clone()));
                }
                validate_env_vars(env_vars)?;
            }
            RuntimeConfig::Go {
                version,
                execution_mode,
                binary_name,
                runtime_args,
                internal_port,
                env_vars,
                ..
            } => {
                if !GO_VERSIONS.contains(&version.as_str()) {
                    return Err(ValidationError::UnsupportedRuntimeVersion {
                        runtime: "Go",
                        version: version.clone(),
                    });
                }
                validate_internal_port(*internal_port)?;
                if !is_safe_binary_identifier(binary_name) {
                    return Err(ValidationError::UnsafeEntryOrTarget(binary_name.clone()));
                }
                match execution_mode {
                    GoExecutionMode::BuildFromSource { package_path, .. } => {
                        if !is_safe_go_package_path(package_path) {
                            return Err(ValidationError::UnsafeEntryOrTarget(package_path.clone()));
                        }
                    }
                    GoExecutionMode::PrebuiltBinary {
                        relative_binary_path,
                    } => {
                        if !is_safe_relative_entry(relative_binary_path) {
                            return Err(ValidationError::UnsafeEntryOrTarget(
                                relative_binary_path.clone(),
                            ));
                        }
                    }
                }
                for arg in runtime_args {
                    if arg.contains('\n') || arg.contains('\r') || arg.contains('\0') {
                        return Err(ValidationError::UnsafeEntryOrTarget(arg.clone()));
                    }
                }
                validate_env_vars(env_vars)?;
            }
            RuntimeConfig::Rust {
                version,
                execution_mode,
                binary_name,
                runtime_args,
                internal_port,
                env_vars,
                ..
            } => {
                if !RUST_VERSIONS.contains(&version.as_str()) {
                    return Err(ValidationError::UnsupportedRuntimeVersion {
                        runtime: "Rust",
                        version: version.clone(),
                    });
                }
                validate_internal_port(*internal_port)?;
                if !is_safe_binary_identifier(binary_name) {
                    return Err(ValidationError::UnsafeEntryOrTarget(binary_name.clone()));
                }
                match execution_mode {
                    RustExecutionMode::PrebuiltBinary {
                        relative_binary_path,
                    } => {
                        if !is_safe_relative_entry(relative_binary_path) {
                            return Err(ValidationError::UnsafeEntryOrTarget(
                                relative_binary_path.clone(),
                            ));
                        }
                    }
                    RustExecutionMode::BuildFromSource {
                        cargo_bin,
                        features,
                    } => {
                        if let Some(bin) = cargo_bin.as_deref().filter(|s| !s.is_empty()) {
                            if !is_safe_binary_identifier(bin) {
                                return Err(ValidationError::UnsafeEntryOrTarget(bin.to_string()));
                            }
                        }
                        for f in features {
                            if f.is_empty()
                                || f.len() > 64
                                || !f
                                    .chars()
                                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/'))
                            {
                                return Err(ValidationError::UnsafeEntryOrTarget(f.clone()));
                            }
                        }
                    }
                }
                for arg in runtime_args {
                    if arg.is_empty()
                        || arg.len() > 256
                        || arg.chars().any(|c| {
                            matches!(c, '\n' | '\r' | '\0' | ';' | '&' | '|' | '`' | '$' | '\'' | '"')
                        })
                    {
                        return Err(ValidationError::UnsafeEntryOrTarget(arg.clone()));
                    }
                }
                validate_env_vars(env_vars)?;
            }
            RuntimeConfig::Proxy { upstream_url, .. } => {
                if !(upstream_url.starts_with("http://") || upstream_url.starts_with("https://"))
                    || upstream_url.contains(char::is_whitespace)
                    || upstream_url.contains(';')
                {
                    return Err(ValidationError::InvalidUpstream(upstream_url.clone()));
                }
            }
        }

        Ok(())
    }
}

pub fn is_safe_git_url(url: &str) -> bool {
    let valid_prefix = url.starts_with("https://")
        || url.starts_with("git@")
        || url.starts_with("ssh://");
    valid_prefix
        && url.len() <= 512
        && !url.contains(char::is_whitespace)
        && !url.contains(';')
        && !url.contains('|')
        && !url.contains('`')
        && !url.contains('$')
        && !url.contains("://-")
        && !url.starts_with("git@-")
        && !url.contains("::")
}

/// Chế độ Web Application Firewall (ModSecurity + OWASP CRS) cho từng site
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum WafMode {
    /// Tắt WAF
    #[default]
    Off,
    /// Chỉ ghi log tấn công, không chặn (dùng khi mới bật để dò false-positive)
    DetectionOnly,
    /// Chặn request độc hại (HTTP 403)
    On,
}

/// Danh sách chỉ thị Nginx bị cấm trong `custom_vhost` vì có thể dùng để đọc file root,
/// proxy tới Unix socket đặc quyền (docker.sock / root.sock) hoặc nạp module tuỳ ý.
pub const FORBIDDEN_CUSTOM_VHOST_TOKENS: &[&str] = &[
    "load_module",
    "include",
    "unix:",
    "perl",
    "lua",
    "js_import",
    "js_content",
    "njs",
    "alias",
    "ssl_certificate_key /etc/",
    "/etc/shadow",
    "/root",
    "/var/run/docker.sock",
    "/run/mpn",
    "/etc/mpn",
    "/var/lib/mpn",
    "auth_basic_user_file",
    "client_body_temp_path",
    "proxy_temp_path",
    "fastcgi_temp_path",
    "access_log /etc",
    "error_log /etc",
    "user ",
    "env ",
    "working_directory",
];

pub fn validate_custom_vhost(content: &str) -> Result<(), ValidationError> {
    if content.len() > 64 * 1024 {
        return Err(ValidationError::UnsafeCustomVhost("vượt quá 64 KB".into()));
    }
    let lower = content.to_ascii_lowercase();
    for token in FORBIDDEN_CUSTOM_VHOST_TOKENS {
        if lower.contains(token) {
            return Err(ValidationError::UnsafeCustomVhost(format!(
                "chứa chỉ thị bị cấm `{}`",
                token.trim()
            )));
        }
    }
    Ok(())
}

pub fn is_reserved_user(user: &str) -> bool {
    RESERVED_USERS.contains(&user) || user.starts_with("systemd-")
}

pub fn is_valid_site_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 31 {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

pub fn is_valid_system_user(user: &str) -> bool {
    if user.is_empty() || user.len() > 32 {
        return false;
    }
    let mut chars = user.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() && first != '_' {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

pub fn is_safe_absolute_path(path: &str) -> bool {
    if !path.starts_with('/') || path.len() < 2 || path.contains("..") {
        return false;
    }
    path.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'))
}

pub fn is_valid_hostname(host: &str) -> bool {
    if host.len() < 4 || host.len() > 253 || !host.contains('.') {
        return false;
    }
    let parts: Vec<&str> = host.split('.').collect();
    let Some(tld) = parts.last() else {
        return false;
    };
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_lowercase()) {
        return false;
    }
    for part in parts {
        if part.is_empty() || part.len() > 63 || part.starts_with('-') || part.ends_with('-') {
            return false;
        }
        if !part
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return false;
        }
    }
    true
}

fn validate_internal_port(port: u16) -> Result<(), ValidationError> {
    if port < 1024 || matches!(port, 2610 | 3306 | 5432 | 6379) {
        return Err(ValidationError::InvalidInternalPort(port));
    }
    Ok(())
}

fn is_safe_relative_entry(entry: &str) -> bool {
    if entry.is_empty() || entry == "." || entry.starts_with('/') || entry.contains("..") {
        return false;
    }
    let mut chars = entry.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() && first != '_' && first != '.' {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'))
}

fn is_safe_python_entry(entry: &str) -> bool {
    if let Some(module) = entry.strip_prefix("-m ") {
        if module.is_empty() {
            return false;
        }
        return module
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
    }
    is_safe_relative_entry(entry)
}

fn is_safe_wsgi_asgi_target(target: &str) -> bool {
    let Some((module, callable)) = target.split_once(':') else {
        return false;
    };
    if module.is_empty() || callable.is_empty() || module.contains("..") {
        return false;
    }
    let valid_module = module
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
    let valid_callable = callable
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '(' || c == ')');
    valid_module && valid_callable
}

fn is_safe_go_package_path(pkg: &str) -> bool {
    if pkg == "." {
        return true;
    }
    if pkg.contains("..") || pkg.is_empty() {
        return false;
    }
    let stripped = pkg.strip_prefix("./").unwrap_or(pkg);
    !stripped.is_empty()
        && stripped
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/' | '.'))
}

fn is_safe_binary_identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn validate_env_vars(env_vars: &BTreeMap<String, String>) -> Result<(), ValidationError> {
    for (k, v) in env_vars {
        if k.is_empty()
            || k.starts_with(|c: char| c.is_ascii_digit())
            || !k.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            return Err(ValidationError::InvalidEnvKey(k.clone()));
        }
        if v.contains('\n') || v.contains('\r') || v.contains('\0') {
            return Err(ValidationError::InvalidEnvKey(k.clone()));
        }
    }
    Ok(())
}

pub fn validate_nginx_options(opts: &SiteNginxOptions) -> Result<(), ValidationError> {
    if let Some(preset) = opts.rewrite_preset.as_deref() {
        if !matches!(
            preset,
            "" | "none" | "wordpress" | "laravel" | "spa" | "php_clean"
        ) {
            return Err(ValidationError::UnsafeCustomVhost(format!(
                "rewrite_preset không hỗ trợ: {preset}"
            )));
        }
    }
    if let Some(redir) = opts.redirect_host.as_deref() {
        if !matches!(redir, "" | "none" | "to_www" | "to_non_www") {
            return Err(ValidationError::UnsafeCustomVhost(format!(
                "redirect_host không hỗ trợ: {redir}"
            )));
        }
    }
    if let Some(mb) = opts.max_upload_mb {
        if !(1..=512).contains(&mb) {
            return Err(ValidationError::UnsafeCustomVhost(
                "max_upload_mb phải nằm trong khoảng 1..=512 MiB".into(),
            ));
        }
    }
    if opts.extra_proxy_paths.len() > 12 {
        return Err(ValidationError::UnsafeCustomVhost(
            "Tối đa 12 luật reverse proxy theo đường dẫn".into(),
        ));
    }
    for rule in &opts.extra_proxy_paths {
        let p = rule.path.trim();
        if p.len() < 2
            || p.len() > 128
            || !p.starts_with('/')
            || p.contains("..")
            || p.starts_with("/.well-known")
            || !p
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))
        {
            return Err(ValidationError::UnsafeCustomVhost(format!(
                "Đường dẫn reverse proxy không hợp lệ: {}",
                rule.path
            )));
        }
        let Some(port_str) = rule.upstream_url.strip_prefix("http://127.0.0.1:") else {
            return Err(ValidationError::InvalidUpstream(rule.upstream_url.clone()));
        };
        let port: u16 = port_str
            .parse()
            .map_err(|_| ValidationError::InvalidUpstream(rule.upstream_url.clone()))?;
        if port_str != port.to_string() {
            return Err(ValidationError::InvalidUpstream(rule.upstream_url.clone()));
        }
        validate_internal_port(port)?;
    }
    Ok(())
}
