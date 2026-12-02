use crate::site::WafMode;
use serde::{Deserialize, Serialize};

/// A runtime value available only to the root helper that built the plan.
#[derive(Clone, PartialEq, Eq)]
pub struct ServiceEnvironment(pub String);

impl std::fmt::Debug for ServiceEnvironment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("[private environment]")
    }
}

/// Mỗi bước thay đổi hệ thống hoặc cập nhật Codebase trên VPS được mô tả tường minh,
/// không nối chuỗi shell, cho phép xem trước (Dry-Run Plan) và tự động khôi phục (Rollback) nếu có bước thất bại.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "step_type", rename_all = "snake_case")]
pub enum PlanStep {
    EnsureSystemUser {
        username: String,
        home_dir: String,
    },
    EnsureDirectory {
        path: String,
        owner: String,
        mode: String,
    },
    EnsureRuntimeInstalled {
        runtime: String,
        version: String,
        install_dir: String,
    },
    /// Đồng bộ hoặc cập nhật Codebase từ Git (Clone lần đầu hoặc `git fetch && git reset --hard origin/<branch>`)
    SyncGitCodebase {
        repo_url: String,
        branch: String,
        root_dir: String,
        owner: String,
    },
    /// Giải nén gói mã nguồn (.zip / .tar.gz) tải lên từ trình quản lý File và phân quyền cho site user
    ExtractArchiveToRoot {
        archive_name: String,
        root_dir: String,
        owner: String,
    },
    /// Cài đặt và kích hoạt các PHP Extensions (redis, imagick, gd, intl, zip, opcache...)
    EnsurePhpExtensions {
        php_version: String,
        extensions: Vec<String>,
    },
    /// Chạy Composer cho dự án PHP/Laravel (`phpX.Y /usr/local/bin/composer install --no-dev --optimize-autoloader`)
    RunComposerInstall {
        php_version: String,
        root_dir: String,
        owner: String,
    },
    SetupPythonVirtualenv {
        python_version: String,
        venv_dir: String,
        root_dir: String,
        owner: String,
        auto_install_deps: bool,
        runner_packages: Vec<String>,
    },
    InstallNodeDependencies {
        node_version: String,
        root_dir: String,
        owner: String,
        package_manager_cmd: String,
    },
    /// Chạy lệnh Build cho dự án Node.js (vd: `pnpm run build`, `npm run build` khi cập nhật Codebase)
    RunNodeBuildScript {
        node_version: String,
        root_dir: String,
        owner: String,
        build_cmd: String,
    },
    CompileGoApplication {
        go_version: String,
        root_dir: String,
        owner: String,
        package_path: String,
        output_binary: String,
        cgo_enabled: bool,
    },
    CompileRustApplication {
        rust_version: String,
        root_dir: String,
        owner: String,
        cargo_bin: Option<String>,
        features: Vec<String>,
        output_binary: String,
    },
    /// Chạy hook sau khi cập nhật Codebase (vd: `php8.4 artisan migrate --force && php8.4 artisan optimize`)
    RunPostDeployHook {
        root_dir: String,
        owner: String,
        command: String,
    },
    WriteServiceEnvironment {
        path: String,
        #[serde(skip)]
        content: Option<ServiceEnvironment>,
    },
    WriteConfigFile {
        path: String,
        content: String,
        mode: String,
        description: String,
    },
    EnableSystemdUnit {
        unit_name: String,
        restart: bool,
    },
    /// Triển khai hoặc cập nhật Stack Docker Compose (Bind Mount vào thư mục gốc của site)
    DeployDockerComposeStack {
        project_name: String,
        compose_file_path: String,
        root_dir: String,
    },
    /// Start the replacement HTTP service, verify its response, then switch the Nginx route.
    RolloutComposeWeb {
        site: Box<crate::site::SiteConfig>,
    },
    /// Bật/tắt ModSecurity + OWASP CRS cho site (`/etc/nginx/xgo-waf/site-<name>.conf`).
    /// Nếu VPS chưa cài WAF, bước này được bỏ qua an toàn (không làm hỏng Nginx).
    ConfigureWaf {
        site_name: String,
        mode: WafMode,
    },
    RetireLegacyPhpPool {
        site_name: String,
        version: String,
    },
    ConfigureContainerPhp {
        site_name: String,
        owner: String,
    },
    EnsureSiteCertificate {
        site_name: String,
        hostnames: Vec<String>,
        mode: crate::site::SslMode,
    },
    VerifySiteHealth {
        #[serde(default)]
        expected_site: Option<String>,
        hostnames: Vec<String>,
        tls: bool,
    },
    ValidateAndReloadNginx {
        test_cmd: String,
        reload_cmd: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutionPlan {
    pub site_name: String,
    pub runtime_kind: String,
    pub summary: String,
    pub steps: Vec<PlanStep>,
    pub generated_nginx_vhost: String,
    pub generated_systemd_unit: Option<String>,
    pub generated_php_fpm_pool: Option<String>,
    #[serde(default)]
    pub generated_docker_compose: Option<String>,
}
