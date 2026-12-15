//! Trình cài đặt Runtime thật trên Linux host (`rust`, `golang`, `nodejs`, `python-uv`, `php`, `nginx`, `docker`)
//! và cơ chế tự nâng cấp an toàn `mpn-agent` qua Reverse Tunnel (`execute_self_update`).
//!
//! Mọi thay đổi hệ thống thật chỉ chạy khi `real == true` (`is_real_system_execution()`),
//! còn trên macOS/môi trường dev trả về `[DRY-RUN]` sau khi đã kiểm tra chặt đầu vào.

use mpn_protocol::{
    GO_VERSIONS, NODE_VERSIONS, PHP_VERSIONS, PYTHON_VERSIONS, RUST_VERSIONS,
};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeStatusItem {
    pub id: String,
    pub label: String,
    pub category: String,
    pub installed: bool,
    pub version: String,
    pub service_active: Option<bool>,
    #[serde(default)]
    pub service_unit: Option<String>,
    pub installable: bool,
}

fn first_line_output(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout.lines().next().unwrap_or("").trim();
    if !line.is_empty() {
        return Some(line.to_string());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let line = stderr.lines().next().unwrap_or("").trim();
    (!line.is_empty()).then(|| line.to_string())
}

fn systemd_is_active(unit: &str) -> Option<bool> {
    if !crate::is_real_system_execution() {
        return None;
    }
    Some(
        Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .is_ok_and(|s| s.success()),
    )
}

/// Inspects installed runtimes and core host services quickly without network calls.
pub fn list_host_runtimes() -> Vec<RuntimeStatusItem> {
    let mut items = Vec::new();

    let nginx_ver = first_line_output("nginx", &["-v"]).unwrap_or_default();
    items.push(RuntimeStatusItem {
        id: "nginx".into(),
        label: "Nginx Web Server".into(),
        category: "web".into(),
        installed: !nginx_ver.is_empty() || crate::security::find_binary("nginx").is_some(),
        version: nginx_ver,
        service_active: systemd_is_active("nginx"),
        service_unit: Some("nginx".into()),
        installable: true,
    });

    for ver in ["8.3", "8.4", "8.2"] {
        let bin = format!("/usr/bin/php{ver}");
        let installed = Path::new(&bin).exists();
        let version = if installed {
            first_line_output(&bin, &["-v"]).unwrap_or_else(|| format!("PHP {ver}"))
        } else {
            String::new()
        };
        items.push(RuntimeStatusItem {
            id: format!("php-{ver}"),
            label: format!("PHP {ver} FPM"),
            category: "php".into(),
            installed,
            version,
            service_active: if installed {
                systemd_is_active(&format!("php{ver}-fpm"))
            } else {
                None
            },
            service_unit: installed.then(|| format!("php{ver}-fpm")),
            installable: true,
        });
    }

    for ver in ["22", "24", "20"] {
        let managed = format!("{}/{}/bin/node", crate::runtime::systemd::NODE_RUNTIME_ROOT, ver);
        let version = if Path::new(&managed).exists() {
            first_line_output(&managed, &["-v"]).unwrap_or_else(|| format!("v{ver}"))
        } else if let Some(sys) = first_line_output("node", &["-v"]) {
            if sys.starts_with(&format!("v{ver}.")) {
                sys
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        items.push(RuntimeStatusItem {
            id: format!("node-{ver}"),
            label: format!("Node.js {ver} LTS"),
            category: "node".into(),
            installed: !version.is_empty(),
            version,
            service_active: None,
            service_unit: None,
            installable: true,
        });
    }

    let uv_bin = "/usr/local/bin/uv";
    let py_ver = if Path::new(uv_bin).exists() {
        first_line_output(uv_bin, &["--version"]).unwrap_or_else(|| "uv".into())
    } else {
        first_line_output("python3", &["--version"]).unwrap_or_default()
    };
    items.push(RuntimeStatusItem {
        id: "python-3.12".into(),
        label: "Python 3.12 (uv)".into(),
        category: "python".into(),
        installed: !py_ver.is_empty(),
        version: py_ver,
        service_active: None,
        service_unit: None,
        installable: true,
    });

    let go_managed = format!("{}/1.24/bin/go", crate::runtime::systemd::GO_RUNTIME_ROOT);
    let go_ver = if Path::new(&go_managed).exists() {
        first_line_output(&go_managed, &["version"]).unwrap_or_else(|| "go1.24".into())
    } else {
        first_line_output("go", &["version"]).unwrap_or_default()
    };
    items.push(RuntimeStatusItem {
        id: "go-1.24".into(),
        label: "Go 1.24".into(),
        category: "go".into(),
        installed: !go_ver.is_empty(),
        version: go_ver,
        service_active: None,
        service_unit: None,
        installable: true,
    });

    let rustc_bin = format!("{}/cargo/bin/rustc", crate::runtime::systemd::RUST_RUNTIME_ROOT);
    let rust_ver = if Path::new(&rustc_bin).exists() {
        first_line_output(&rustc_bin, &["--version"]).unwrap_or_else(|| "rustc".into())
    } else {
        first_line_output("rustc", &["--version"]).unwrap_or_default()
    };
    items.push(RuntimeStatusItem {
        id: "rust-stable".into(),
        label: "Rust Toolchain (stable)".into(),
        category: "rust".into(),
        installed: !rust_ver.is_empty(),
        version: rust_ver,
        service_active: None,
        service_unit: None,
        installable: true,
    });

    let docker_ver = first_line_output("docker", &["--version"]).unwrap_or_default();
    let docker_installed = !docker_ver.is_empty() || crate::security::find_binary("docker").is_some();
    items.push(RuntimeStatusItem {
        id: "docker-engine".into(),
        label: "Docker Engine".into(),
        category: "container".into(),
        installed: docker_installed,
        version: docker_ver,
        service_active: systemd_is_active("docker"),
        service_unit: docker_installed.then(|| "docker".into()),
        installable: true,
    });

    let maria_bin = crate::security::find_binary("mariadb").or_else(|| crate::security::find_binary("mysql"));
    let maria_ver = maria_bin
        .as_deref()
        .and_then(|b| first_line_output(b, &["--version"]))
        .unwrap_or_default();
    let maria_unit = if systemd_is_active("mariadb").unwrap_or(false) {
        "mariadb"
    } else if systemd_is_active("mysql").unwrap_or(false) {
        "mysql"
    } else {
        "mariadb"
    };
    items.push(RuntimeStatusItem {
        id: "mariadb".into(),
        label: "MariaDB / MySQL".into(),
        category: "database".into(),
        installed: maria_bin.is_some(),
        version: maria_ver,
        service_active: if maria_bin.is_some() {
            Some(
                systemd_is_active("mariadb").unwrap_or(false)
                    || systemd_is_active("mysql").unwrap_or(false),
            )
        } else {
            None
        },
        service_unit: maria_bin.is_some().then(|| maria_unit.into()),
        installable: true,
    });

    let pg_bin = crate::security::find_binary("psql");
    let pg_ver = pg_bin
        .as_deref()
        .and_then(|b| first_line_output(b, &["--version"]))
        .unwrap_or_default();
    items.push(RuntimeStatusItem {
        id: "postgresql".into(),
        label: "PostgreSQL".into(),
        category: "database".into(),
        installed: pg_bin.is_some(),
        version: pg_ver,
        service_active: if pg_bin.is_some() {
            systemd_is_active("postgresql")
        } else {
            None
        },
        service_unit: pg_bin.is_some().then(|| "postgresql".into()),
        installable: true,
    });

    let mongo_bin = crate::security::find_binary("mongod")
        .or_else(|| crate::security::find_binary("mongosh"))
        .or_else(|| crate::security::find_binary("mongo"));
    let mongo_ver = mongo_bin
        .as_deref()
        .and_then(|b| first_line_output(b, &["--version"]))
        .unwrap_or_default();
    items.push(RuntimeStatusItem {
        id: "mongodb".into(),
        label: "MongoDB".into(),
        category: "database".into(),
        installed: mongo_bin.is_some(),
        version: mongo_ver,
        service_active: if mongo_bin.is_some() {
            Some(
                systemd_is_active("mongod").unwrap_or(false)
                    || systemd_is_active("mongodb").unwrap_or(false),
            )
        } else {
            None
        },
        service_unit: mongo_bin.is_some().then(|| "mongod".into()),
        installable: true,
    });

    let redis_bin = crate::security::find_binary("redis-server")
        .or_else(|| crate::security::find_binary("redis-cli"));
    let redis_ver = redis_bin
        .as_deref()
        .and_then(|b| first_line_output(b, &["--version"]))
        .unwrap_or_default();
    items.push(RuntimeStatusItem {
        id: "redis".into(),
        label: "Redis".into(),
        category: "database".into(),
        installed: redis_bin.is_some(),
        version: redis_ver,
        service_active: if redis_bin.is_some() {
            Some(
                systemd_is_active("redis-server").unwrap_or(false)
                    || systemd_is_active("redis").unwrap_or(false),
            )
        } else {
            None
        },
        service_unit: redis_bin.is_some().then(|| "redis-server".into()),
        installable: true,
    });

    items
}

const ALLOWED_HOST_SERVICES: &[&str] = &[
    "nginx",
    "mariadb",
    "mysql",
    "postgresql",
    "mongod",
    "redis-server",
    "docker",
    "fail2ban",
    "php8.4-fpm",
    "php8.3-fpm",
    "php8.2-fpm",
    "php8.1-fpm",
    "php8.0-fpm",
    "php7.4-fpm",
    "rustpanel-cloudflared",
];

pub fn control_host_service(
    unit: &str,
    action: mpn_protocol::HostServiceAction,
    real: bool,
) -> Result<serde_json::Value, String> {
    let unit = unit.trim();
    if !ALLOWED_HOST_SERVICES.contains(&unit) {
        return Err(format!("Dịch vụ '{unit}' không nằm trong danh sách được phép điều khiển."));
    }
    if !real {
        return Ok(serde_json::json!({
            "unit": unit,
            "message": format!("[DRY-RUN] Thao tác dịch vụ {unit} hợp lệ."),
            "logs": "",
        }));
    }
    match action {
        mpn_protocol::HostServiceAction::Logs { tail } => {
            let n = tail.clamp(10, 400).to_string();
            let out = Command::new("journalctl")
                .args(["-u", unit, "-n", &n, "--no-pager", "-o", "short-iso"])
                .output()
                .map_err(|e| format!("Không đọc được nhật ký {unit}: {e}"))?;
            let text = crate::security_triage::redact_sensitive(
                String::from_utf8_lossy(&out.stdout).trim(),
            );
            Ok(serde_json::json!({
                "unit": unit,
                "logs": text,
                "message": format!("Đã đọc nhật ký dịch vụ {unit}."),
            }))
        }
        mpn_protocol::HostServiceAction::Start
        | mpn_protocol::HostServiceAction::Stop
        | mpn_protocol::HostServiceAction::Restart
        | mpn_protocol::HostServiceAction::Reload => {
            if unit == "nginx"
                && matches!(
                    action,
                    mpn_protocol::HostServiceAction::Reload
                        | mpn_protocol::HostServiceAction::Restart
                )
            {
                let test = Command::new("nginx")
                    .arg("-t")
                    .output()
                    .map_err(|e| format!("Không kiểm tra được nginx -t: {e}"))?;
                if !test.status.success() {
                    return Err(format!(
                        "Cấu hình Nginx có lỗi (đã huỷ reload để tránh sập web): {}",
                        String::from_utf8_lossy(&test.stderr).trim()
                    ));
                }
            }
            let verb = match action {
                mpn_protocol::HostServiceAction::Start => "start",
                mpn_protocol::HostServiceAction::Stop => "stop",
                mpn_protocol::HostServiceAction::Restart => "restart",
                mpn_protocol::HostServiceAction::Reload => "reload",
                mpn_protocol::HostServiceAction::Logs { .. } => unreachable!(),
            };
            let out = Command::new("systemctl")
                .args([verb, unit])
                .output()
                .map_err(|e| format!("Không chạy được systemctl {verb} {unit}: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "systemctl {verb} {unit} thất bại: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            let active = systemd_is_active(unit).unwrap_or(false);
            Ok(serde_json::json!({
                "unit": unit,
                "active": active,
                "message": format!("Đã thực hiện '{verb}' dịch vụ {unit}."),
            }))
        }
    }
}

pub fn validate_runtime_label(label: &str) -> Result<(&'static str, String), String> {
    let raw = label.trim().to_ascii_lowercase();
    if raw == "docker-engine" || raw == "docker" {
        return Ok(("docker", "latest".to_string()));
    }
    if raw == "nginx" || raw.starts_with("nginx-") {
        return Ok(("nginx", "stable".to_string()));
    }
    if raw == "mariadb" || raw == "mysql" {
        return Ok(("mariadb", "stable".to_string()));
    }
    if raw == "postgresql" || raw == "postgres" {
        return Ok(("postgresql", "stable".to_string()));
    }
    if raw == "mongodb" || raw == "mongo" {
        return Ok(("mongodb", "8.0".to_string()));
    }
    if raw == "redis" {
        return Ok(("redis", "stable".to_string()));
    }
    if raw == "rust" || raw == "rust-stable" {
        return Ok(("rust", "stable".to_string()));
    }
    if let Some(ver) = raw.strip_prefix("rust-") {
        if RUST_VERSIONS.contains(&ver) {
            return Ok(("rust", ver.to_string()));
        }
        return Err(format!("Unsupported Rust version: {}", ver));
    }
    if let Some(ver) = raw.strip_prefix("go-") {
        if GO_VERSIONS.contains(&ver) {
            return Ok(("golang", ver.to_string()));
        }
        return Err(format!("Unsupported Go version: {}", ver));
    }
    if let Some(ver) = raw.strip_prefix("node-") {
        if NODE_VERSIONS.contains(&ver) {
            return Ok(("nodejs", ver.to_string()));
        }
        return Err(format!("Unsupported Node.js version: {}", ver));
    }
    if let Some(rest) = raw.strip_prefix("python-") {
        let ver = rest.trim_end_matches(" (uv)").trim();
        if PYTHON_VERSIONS.contains(&ver) {
            return Ok(("python-uv", ver.to_string()));
        }
        return Err(format!("Unsupported Python version: {}", ver));
    }
    if let Some(ver) = raw.strip_prefix("php-") {
        if PHP_VERSIONS.contains(&ver) {
            return Ok(("php", ver.to_string()));
        }
        return Err(format!("Unsupported PHP version: {}", ver));
    }
    Err(format!("Unsupported runtime label: {}", label))
}

fn validate_kind_version(kind: &str, version: &str) -> Result<(), String> {
    match kind {
        "rust" if RUST_VERSIONS.contains(&version) => Ok(()),
        "golang" if GO_VERSIONS.contains(&version) => Ok(()),
        "nodejs" if NODE_VERSIONS.contains(&version) => Ok(()),
        "python-uv" if PYTHON_VERSIONS.contains(&version) => Ok(()),
        "php" | "php-fpm" if PHP_VERSIONS.contains(&version) => Ok(()),
        "nginx" | "docker" | "mariadb" | "postgresql" | "mongodb" | "redis" => Ok(()),
        _ => Err(format!("Runtime không hợp lệ hoặc không được hỗ trợ: {} {}", kind, version)),
    }
}

fn run_shell_checked(cmd: &str) -> Result<(), String> {
    let out = Command::new("sh")
        .args(["-c", cmd])
        .output()
        .map_err(|e| format!("Lỗi chạy shell `{}`: {}", cmd, e))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Lỗi thực thi `{}`: {}",
            cmd,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

pub fn install_host_runtime(kind: &str, version: &str, real: bool) -> Result<String, String> {
    validate_kind_version(kind, version)?;
    if !real {
        return Ok(format!(
            "[DRY-RUN] Đã kiểm tra cài đặt runtime {} ({})",
            kind, version
        ));
    }

    let arch_raw = std::env::consts::ARCH;
    let go_arch = match arch_raw {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => return Err(format!("Kiến trúc không hỗ trợ cho tarball runtime: {}", other)),
    };
    let node_arch = match arch_raw {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => return Err(format!("Kiến trúc không hỗ trợ cho Node.js: {}", other)),
    };

    match kind {
        "rust" => {
            let root = crate::runtime::systemd::RUST_RUNTIME_ROOT;
            let rustup_home = format!("{}/rustup", root);
            let cargo_home = format!("{}/cargo", root);
            fs::create_dir_all(root).map_err(|e| e.to_string())?;
            let rustup_bin = format!("{}/bin/rustup", cargo_home);
            if !Path::new(&rustup_bin).exists() {
                let script = format!(
                    "curl -fsSL --proto '=https' --tlsv1.2 https://sh.rustup.rs | RUSTUP_HOME='{rustup_home}' CARGO_HOME='{cargo_home}' sh -s -- -y --default-toolchain '{version}' --profile minimal"
                );
                run_shell_checked(&script)?;
            } else {
                let out = Command::new(&rustup_bin)
                    .env("RUSTUP_HOME", &rustup_home)
                    .env("CARGO_HOME", &cargo_home)
                    .args(["toolchain", "install", version, "--profile", "minimal"])
                    .output()
                    .map_err(|e| e.to_string())?;
                if !out.status.success() {
                    return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
                }
            }
            let _ = Command::new("chmod").args(["-R", "a+rX", root]).output();
            for tool in ["cargo", "rustc", "rustup"] {
                let src = format!("{}/bin/{}", cargo_home, tool);
                let dst = format!("/usr/local/bin/{}", tool);
                if Path::new(&src).exists() {
                    let _ = fs::remove_file(&dst);
                    let _ = std::os::unix::fs::symlink(&src, &dst);
                }
            }
            Ok(format!("Đã cài đặt Rust toolchain {} tại {}", version, root))
        }
        "golang" => {
            let dir = format!("{}/{}", crate::runtime::systemd::GO_RUNTIME_ROOT, version);
            if !Path::new(&format!("{}/bin/go", dir)).exists() {
                fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                let script = format!(
                    "set -e; TMP=$(mktemp); trap 'rm -f \"$TMP\"' EXIT; \
                     if ! curl -fsSL --proto '=https' --tlsv1.2 \"https://go.dev/dl/go{version}.0.linux-{go_arch}.tar.gz\" -o \"$TMP\"; then \
                       curl -fsSL --proto '=https' --tlsv1.2 \"https://go.dev/dl/go{version}.linux-{go_arch}.tar.gz\" -o \"$TMP\"; \
                     fi; \
                     tar --strip-components=1 -xzf \"$TMP\" -C '{dir}'; chmod -R a+rX '{dir}'"
                );
                run_shell_checked(&script)?;
            }
            let _ = fs::remove_file("/usr/local/bin/go");
            let _ = std::os::unix::fs::symlink(format!("{}/bin/go", dir), "/usr/local/bin/go");
            Ok(format!("Đã cài đặt Go {} SDK tại {}", version, dir))
        }
        "python-uv" => {
            if !Path::new("/usr/local/bin/uv").exists() {
                run_shell_checked(
                    "curl -LsSf --proto '=https' --tlsv1.2 https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh",
                )?;
            }
            let out = Command::new("/usr/local/bin/uv")
                .args(["python", "install", version])
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(format!("Đã cài đặt Python {} (uv)", version))
        }
        "nodejs" => {
            let dir = format!("{}/{}", crate::runtime::systemd::NODE_RUNTIME_ROOT, version);
            if !Path::new(&format!("{}/bin/node", dir)).exists() {
                fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                let script = format!(
                    "set -e; TMP=$(mktemp); trap 'rm -f \"$TMP\"' EXIT; \
                     FILE=$(curl -fsSL https://nodejs.org/dist/latest-v{version}.x/SHASUMS256.txt | awk '/linux-{node_arch}\\.tar\\.gz$/{{print $2; exit}}'); \
                     [ -n \"$FILE\" ]; \
                     curl -fsSL --proto '=https' --tlsv1.2 \"https://nodejs.org/dist/latest-v{version}.x/$FILE\" -o \"$TMP\"; \
                     tar --strip-components=1 -xzf \"$TMP\" -C '{dir}'; chmod -R a+rX '{dir}'"
                );
                run_shell_checked(&script)?;
            }
            for tool in ["node", "npm", "npx"] {
                let src = format!("{}/bin/{}", dir, tool);
                let dst = format!("/usr/local/bin/{}", tool);
                if Path::new(&src).exists() {
                    let _ = fs::remove_file(&dst);
                    let _ = std::os::unix::fs::symlink(&src, &dst);
                }
            }
            let _ = Command::new(format!("{}/bin/corepack", dir)).arg("enable").output();
            Ok(format!("Đã cài đặt Node.js v{} tại {}", version, dir))
        }
        "php" | "php-fpm" => {
            if Command::new("apt-get").arg("--version").output().map(|o| o.status.success()).unwrap_or(false) {
                let script = format!(
                    "set -e; if ! apt-cache show php{version}-fpm >/dev/null 2>&1; then \
                       DEBIAN_FRONTEND=noninteractive apt-get update -y -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q software-properties-common lsb-release ca-certificates curl && \
                       add-apt-repository -y ppa:ondrej/php >/dev/null 2>&1 || true; \
                     fi; \
                     DEBIAN_FRONTEND=noninteractive apt-get update -y -q; \
                     DEBIAN_FRONTEND=noninteractive apt-get install -y -q php{version}-fpm php{version}-cli php{version}-common php{version}-curl php{version}-mbstring php{version}-xml php{version}-zip php{version}-gd php{version}-intl php{version}-mysql php{version}-bcmath; \
                     if [ ! -x /usr/local/bin/composer ]; then \
                       curl -fsSL https://getcomposer.org/installer | php{version} -- --install-dir=/usr/local/bin --filename=composer; \
                     fi; \
                     systemctl enable --now php{version}-fpm >/dev/null 2>&1 || true"
                );
                run_shell_checked(&script)?;
            } else {
                let script = format!(
                    "dnf install -y -q php-fpm php-cli php-json php-mbstring php-xml php-opcache && systemctl enable --now php-fpm"
                );
                run_shell_checked(&script)?;
            }
            Ok(format!("Đã cài đặt PHP {} FPM + Extensions + Composer", version))
        }
        "nginx" => {
            run_shell_checked(
                "if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get install -y -q nginx; else dnf install -y -q nginx; fi; systemctl enable --now nginx",
            )?;
            Ok("Đã cài đặt & bật Nginx".to_string())
        }
        "docker" => {
            run_shell_checked(
                "if ! command -v docker >/dev/null 2>&1; then curl -fsSL --proto '=https' --tlsv1.2 https://get.docker.com | sh; fi; systemctl enable --now docker",
            )?;
            Ok("Đã cài đặt & bật Docker Engine".to_string())
        }
        "mariadb" => {
            run_shell_checked(
                "if command -v apt-get >/dev/null 2>&1; then \
                   DEBIAN_FRONTEND=noninteractive apt-get update -y -q && \
                   DEBIAN_FRONTEND=noninteractive apt-get install -y -q mariadb-server mariadb-client; \
                 else \
                   dnf install -y -q mariadb-server mariadb; \
                 fi; \
                 systemctl enable --now mariadb >/dev/null 2>&1 || systemctl enable --now mysql",
            )?;
            Ok("Đã cài đặt & bật MariaDB".to_string())
        }
        "postgresql" => {
            run_shell_checked(
                "if command -v apt-get >/dev/null 2>&1; then \
                   DEBIAN_FRONTEND=noninteractive apt-get update -y -q && \
                   DEBIAN_FRONTEND=noninteractive apt-get install -y -q postgresql postgresql-client; \
                 else \
                   dnf install -y -q postgresql-server postgresql && \
                   if [ ! -f /var/lib/pgsql/data/PG_VERSION ]; then postgresql-setup --initdb; fi; \
                 fi; \
                 systemctl enable --now postgresql",
            )?;
            Ok("Đã cài đặt & bật PostgreSQL".to_string())
        }
        "redis" => {
            run_shell_checked(
                "if command -v apt-get >/dev/null 2>&1; then \
                   DEBIAN_FRONTEND=noninteractive apt-get update -y -q && \
                   DEBIAN_FRONTEND=noninteractive apt-get install -y -q redis-server; \
                 else \
                   dnf install -y -q redis; \
                 fi; \
                 systemctl enable --now redis-server >/dev/null 2>&1 || systemctl enable --now redis",
            )?;
            Ok("Đã cài đặt & bật Redis".to_string())
        }
        "mongodb" => {
            if !Command::new("apt-get")
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
            {
                return Err("Cài đặt tự động MongoDB 8.0 hiện chỉ hỗ trợ Debian/Ubuntu (apt-get).".into());
            }
            let os_release = fs::read_to_string("/etc/os-release").unwrap_or_default();
            let mut distro = "";
            let mut codename = "";
            for line in os_release.lines() {
                if let Some(v) = line.strip_prefix("ID=") {
                    distro = v.trim_matches('"');
                } else if let Some(v) = line.strip_prefix("VERSION_CODENAME=") {
                    codename = v.trim_matches('"');
                }
            }
            if arch_raw == "aarch64" && distro == "debian" && codename == "bullseye" {
                return Err(
                    "MongoDB 8.0 trên ARM64 yêu cầu Debian 12 (bookworm) hoặc Ubuntu 22.04/24.04."
                        .into(),
                );
            }
            let (repo_url, component) = match (distro, codename) {
                ("debian", "bookworm" | "bullseye") => (
                    format!("https://repo.mongodb.org/apt/debian {codename}/mongodb-org/8.0"),
                    "main",
                ),
                ("ubuntu", "noble" | "jammy" | "focal") => (
                    format!("https://repo.mongodb.org/apt/ubuntu {codename}/mongodb-org/8.0"),
                    "multiverse",
                ),
                _ => {
                    return Err(format!(
                        "Hệ điều hành '{distro} {codename}' chưa có repo chính thức MongoDB 8.0 (hỗ trợ Debian 11/12, Ubuntu 20.04/22.04/24.04)."
                    ));
                }
            };
            let script = if arch_raw == "aarch64" && distro == "debian" && codename == "bookworm" {
                format!(
                    "set -e; \
                     DEBIAN_FRONTEND=noninteractive apt-get update -y -q && \
                     DEBIAN_FRONTEND=noninteractive apt-get install -y -q curl gnupg ca-certificates libcurl4 libssl3 && \
                     curl -fsSL https://www.mongodb.org/static/pgp/server-8.0.asc | gpg --batch --yes --dearmor -o /usr/share/keyrings/mongodb-server-8.0.gpg && \
                     echo 'deb [ signed-by=/usr/share/keyrings/mongodb-server-8.0.gpg ] {repo_url} {component}' > /etc/apt/sources.list.d/mongodb-org-8.0.list && \
                     DEBIAN_FRONTEND=noninteractive apt-get update -y -q && \
                     DEBIAN_FRONTEND=noninteractive apt-get install -y -q mongodb-mongosh && \
                     if [ ! -x /usr/local/bin/mongod ] && [ ! -x /usr/bin/mongod ]; then \
                       TMP=$(mktemp); trap 'rm -f \"$TMP\"' EXIT; \
                       curl -fsSL --proto '=https' --tlsv1.2 https://fastdl.mongodb.org/linux/mongodb-linux-aarch64-ubuntu2204-8.0.4.tgz -o \"$TMP\"; \
                       tar --wildcards --strip-components=2 -xzf \"$TMP\" -C /usr/local/bin '*/bin/mongod'; \
                       chmod 0755 /usr/local/bin/mongod; \
                     fi; \
                     id -u mongodb >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin mongodb; \
                     install -d -o mongodb -g mongodb -m 0750 /var/lib/mongodb /var/log/mongodb; \
                     if [ ! -f /etc/mongod.conf ]; then \
                       printf 'storage:\\n  dbPath: /var/lib/mongodb\\nsystemLog:\\n  destination: file\\n  logAppend: true\\n  path: /var/log/mongodb/mongod.log\\nnet:\\n  port: 27017\\n  bindIp: 127.0.0.1\\n' > /etc/mongod.conf; \
                       chmod 0644 /etc/mongod.conf; \
                     fi; \
                     if [ ! -f /etc/systemd/system/mongod.service ]; then \
                       MONGOD_BIN=$(command -v mongod || echo /usr/local/bin/mongod); \
                       printf '[Unit]\\nDescription=MongoDB Database Server\\nAfter=network-online.target\\nWants=network-online.target\\n\\n[Service]\\nUser=mongodb\\nGroup=mongodb\\nExecStart=%s --config /etc/mongod.conf\\nRestart=on-failure\\nLimitNOFILE=64000\\n\\n[Install]\\nWantedBy=multi-user.target\\n' \"$MONGOD_BIN\" > /etc/systemd/system/mongod.service; \
                       chmod 0644 /etc/systemd/system/mongod.service; \
                     fi; \
                     systemctl daemon-reload && \
                     systemctl enable --now mongod"
                )
            } else {
                format!(
                    "set -e; \
                     DEBIAN_FRONTEND=noninteractive apt-get update -y -q && \
                     DEBIAN_FRONTEND=noninteractive apt-get install -y -q curl gnupg ca-certificates && \
                     curl -fsSL https://www.mongodb.org/static/pgp/server-8.0.asc | gpg --batch --yes --dearmor -o /usr/share/keyrings/mongodb-server-8.0.gpg && \
                     echo 'deb [ signed-by=/usr/share/keyrings/mongodb-server-8.0.gpg ] {repo_url} {component}' > /etc/apt/sources.list.d/mongodb-org-8.0.list && \
                     DEBIAN_FRONTEND=noninteractive apt-get update -y -q && \
                     DEBIAN_FRONTEND=noninteractive apt-get install -y -q mongodb-org && \
                     systemctl daemon-reload && \
                     systemctl enable --now mongod"
                )
            };
            run_shell_checked(&script)?;
            Ok("Đã cài đặt & bật MongoDB 8.0".to_string())
        }
        other => Err(format!("Runtime không được hỗ trợ: {}", other)),
    }
}

pub fn ensure_php_extensions_on_host(version: &str, extensions: &[String], real: bool) -> Result<String, String> {
    if !PHP_VERSIONS.contains(&version) {
        return Err(format!("Unsupported PHP version: {}", version));
    }
    if extensions.is_empty() || !real {
        return Ok(format!("PHP {} extensions checked: {}", version, extensions.join(", ")));
    }
    if Command::new("apt-get").arg("--version").output().map(|o| o.status.success()).unwrap_or(false) {
        let mut pkgs = Vec::new();
        for ext in extensions {
            let e = ext.trim().to_ascii_lowercase();
            if e == "opcache" {
                continue; // tích hợp sẵn trong phpX.Y-opcache / phpX.Y-common
            }
            let mapped = match e.as_str() {
                "pdo_mysql" => format!("php{}-mysql", version),
                "pdo_pgsql" => format!("php{}-pgsql", version),
                "redis" | "imagick" | "intl" | "gd" | "zip" | "bcmath" | "mbstring" | "curl" => {
                    format!("php{}-{}", version, e)
                }
                _ => continue,
            };
            pkgs.push(mapped);
        }
        if !pkgs.is_empty() {
            let joined = pkgs.join(" ");
            run_shell_checked(&format!(
                "DEBIAN_FRONTEND=noninteractive apt-get install -y -q {} && systemctl reload php{}-fpm >/dev/null 2>&1 || true",
                joined, version
            ))?;
        }
    }
    Ok(format!("Đã bật PHP {} extensions: {}", version, extensions.join(", ")))
}

pub fn execute_self_update(
    download_url: &str,
    expected_sha256: &str,
    target_version: &str,
    real: bool,
) -> Result<String, String> {
    let url = download_url.trim();
    let sha = expected_sha256.trim().to_ascii_lowercase();
    let ver = target_version.trim();

    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("expected_sha256 phải là chuỗi hex 64 ký tự".to_string());
    }
    if ver.is_empty()
        || ver.len() > 32
        || !ver
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err("target_version không hợp lệ".to_string());
    }
    let allow_insecure = std::env::var("MPN_ALLOW_INSECURE_WS").as_deref() == Ok("1")
        || url.starts_with("http://127.0.0.1")
        || url.starts_with("http://localhost");
    let valid_scheme = url.starts_with("https://") || (allow_insecure && url.starts_with("http://"));
    if !valid_scheme
        || url.len() > 512
        || url.chars().any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | ';' | '`') || c.is_control())
    {
        return Err(format!("download_url không hợp lệ hoặc không an toàn: {}", url));
    }

    if !real {
        return Ok(format!(
            "[DRY-RUN] Đã xác thực gói cập nhật Agent v{} (SHA-256 {}...)",
            ver,
            &sha[..12]
        ));
    }

    use std::os::unix::fs::PermissionsExt;
    let dst = "/usr/local/bin/mpn-agent";
    let tmp = format!("/usr/local/bin/.mpn-agent.new-{}", std::process::id());
    let mut curl = Command::new("curl");
    curl.arg("-fsSL");
    if url.starts_with("https://") {
        curl.args(["--proto", "=https", "--tlsv1.2"]);
    }
    let out = curl
        .args([url, "-o", &tmp])
        .output()
        .map_err(|e| format!("Không chạy được curl tải bản cập nhật: {}", e))?;
    if !out.status.success() {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "Tải binary thất bại: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    let bytes = match fs::read(&tmp) {
        Ok(b) => b,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(format!("Không đọc được binary vừa tải: {}", e));
        }
    };
    if bytes.len() < 4 || &bytes[..4] != b"\x7fELF" {
        let _ = fs::remove_file(&tmp);
        return Err("File tải về không phải binary Linux ELF hợp lệ".to_string());
    }
    let actual_sha = hex::encode(sha2::Sha256::digest(&bytes));
    if actual_sha != sha {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "SHA-256 không khớp (mong đợi {}, thực tế {}) — huỷ ghi đè",
            sha, actual_sha
        ));
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })?;
    fs::rename(&tmp, dst).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("Không thay thế được {}: {}", dst, e)
    })?;

    let _ = Command::new("sh")
        .args([
            "-c",
            "sleep 1 && systemctl restart mpn-root mpn-agent >/dev/null 2>&1",
        ])
        .spawn();

    Ok(format!(
        "Đã cập nhật mpn-agent lên v{} (SHA-256 {}...) và lên lịch khởi động lại dịch vụ.",
        ver,
        &sha[..12]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_database_runtime_labels_and_dry_run_install() {
        for label in ["mariadb", "mysql", "postgresql", "postgres", "mongodb", "mongo", "redis"] {
            let (kind, ver) = validate_runtime_label(label).expect(label);
            let msg = install_host_runtime(kind, &ver, false).expect(label);
            assert!(msg.contains("[DRY-RUN]"));
        }
        assert!(validate_runtime_label("ruby-3.3").is_err());
    }
}
