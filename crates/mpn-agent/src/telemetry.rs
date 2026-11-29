use chrono::Utc;
use mpn_protocol::NodeTelemetry;
use std::fs;
use std::path::Path;
use std::process::Command;

pub fn collect_local_telemetry() -> NodeTelemetry {
    let (load_avg_1m, cpu_usage_percent) = get_load_and_cpu();
    let (ram_used_mb, ram_total_mb) = get_ram_mb();
    let (disk_used_gb, disk_total_gb) = get_disk_gb();
    let (os_distro, kernel_version) = get_os_and_kernel();
    let uptime_seconds = get_uptime_seconds();
    let mut installed_runtimes = detect_installed_runtimes();
    let docker_status = crate::docker_sock::inspect_docker_engine(false);
    if docker_status.available && !docker_status.engine_version.is_empty() {
        installed_runtimes.insert(0, format!("docker-{}", docker_status.engine_version));
    }

    NodeTelemetry {
        cpu_usage_percent,
        ram_used_mb,
        ram_total_mb,
        disk_used_gb,
        disk_total_gb,
        load_avg_1m,
        os_distro,
        arch: std::env::consts::ARCH.to_string(),
        kernel_version,
        uptime_seconds,
        installed_runtimes,
        docker: Some(docker_status),
        security: Some(crate::security::collect_security_posture()),
        timestamp: Utc::now(),
    }
}

fn round_1(v: f32) -> f32 {
    (v * 10.0).round() / 10.0
}

fn get_load_and_cpu() -> (f32, f32) {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get() as f32)
        .unwrap_or(4.0);

    let load_1m = if cfg!(target_os = "linux") {
        fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f32>().ok()))
            .unwrap_or(0.0)
    } else {
        Command::new("sysctl")
            .args(["-n", "vm.loadavg"])
            .output()
            .ok()
            .and_then(|o| {
                let text = String::from_utf8_lossy(&o.stdout);
                text.replace(['{', '}'], "")
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<f32>().ok())
            })
            .unwrap_or(0.0)
    };

    let cpu_pct = round_1(((load_1m / cores) * 100.0).clamp(0.5, 100.0));
    (round_1(load_1m * 10.0) / 10.0, cpu_pct)
}

fn get_ram_mb() -> (u64, u64) {
    if cfg!(target_os = "linux") {
        if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
            let mut total_kb = 0u64;
            let mut avail_kb = 0u64;
            for line in meminfo.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    total_kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                    avail_kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                }
            }
            if total_kb > 0 {
                let total_mb = total_kb / 1024;
                let used_mb = total_kb.saturating_sub(avail_kb) / 1024;
                return (used_mb, total_mb);
            }
        }
        return (0, 0);
    }

    // macOS real RAM via sysctl hw.memsize + vm_stat
    let total_bytes: u64 = Command::new("sysctl")
        .args(["-n", "hw.memsize"])
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u64>()
                .ok()
        })
        .unwrap_or(0);
    let total_mb = total_bytes / (1024 * 1024);

    let vm_out = Command::new("vm_stat").output().ok();
    if let Some(o) = vm_out {
        let text = String::from_utf8_lossy(&o.stdout);
        let mut page_size: u64 = 16384;
        let mut active_pages: u64 = 0;
        let mut wired_pages: u64 = 0;

        for line in text.lines() {
            if line.contains("page size of") {
                if let Some(num) = line
                    .split("page size of ")
                    .nth(1)
                    .and_then(|s| s.split_whitespace().next())
                    .and_then(|n| n.parse::<u64>().ok())
                {
                    page_size = num;
                }
            } else if let Some(rest) = line.strip_prefix("Pages active:") {
                active_pages = rest.trim().trim_end_matches('.').parse().unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("Pages wired down:") {
                wired_pages = rest.trim().trim_end_matches('.').parse().unwrap_or(0);
            }
        }
        let used_mb = (active_pages + wired_pages).saturating_mul(page_size) / (1024 * 1024);
        return (used_mb.min(total_mb), total_mb);
    }

    (0, total_mb)
}

fn get_disk_gb() -> (f32, f32) {
    let out = Command::new("df").args(["-k", "/"]).output().ok();
    if let Some(o) = out {
        let text = String::from_utf8_lossy(&o.stdout);
        if let Some(last) = text.lines().last() {
            let cols: Vec<&str> = last.split_whitespace().collect();
            if cols.len() >= 4 {
                let total_kb: f64 = cols[1].parse().unwrap_or(0.0);
                let avail_kb: f64 = cols[3].parse().unwrap_or(0.0);
                if total_kb > 0.0 {
                    let total_gb = (total_kb / 1_048_576.0) as f32;
                    let used_gb = ((total_kb - avail_kb).max(0.0) / 1_048_576.0) as f32;
                    return (round_1(used_gb), round_1(total_gb));
                }
            }
        }
    }
    (0.0, 0.0)
}

fn get_os_and_kernel() -> (String, String) {
    let kernel = Command::new("uname")
        .arg("-r")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    if cfg!(target_os = "linux") {
        if let Ok(os_rel) = fs::read_to_string("/etc/os-release") {
            for line in os_rel.lines() {
                if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
                    return (val.trim_matches('"').to_string(), kernel);
                }
            }
        }
        return ("Linux".to_string(), kernel);
    }

    let mac_ver = Command::new("sw_vers")
        .arg("-productVersion")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());

    let os_str = match mac_ver {
        Some(v) => format!("macOS {}", v),
        None => std::env::consts::OS.to_string(),
    };
    (os_str, kernel)
}

fn get_uptime_seconds() -> u64 {
    if cfg!(target_os = "linux") {
        if let Ok(up) = fs::read_to_string("/proc/uptime") {
            if let Some(first) = up.split_whitespace().next() {
                return first.parse::<f64>().map(|v| v as u64).unwrap_or(0);
            }
        }
    } else if let Ok(out) = Command::new("sysctl").args(["-n", "kern.boottime"]).output() {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(sec_str) = text
            .split("sec = ")
            .nth(1)
            .and_then(|s| s.split(',').next())
        {
            if let Ok(boot_ts) = sec_str.trim().parse::<i64>() {
                let now_ts = Utc::now().timestamp();
                if now_ts > boot_ts {
                    return (now_ts - boot_ts) as u64;
                }
            }
        }
    }
    0
}

fn resolve_bin(name: &str) -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    let candidates = [
        format!("/opt/homebrew/bin/{}", name),
        format!("/usr/local/bin/{}", name),
        format!("/opt/mpn/rust/cargo/bin/{}", name),
        format!("/usr/bin/{}", name),
        format!("{}/.cargo/bin/{}", home, name),
        format!("{}/.local/bin/{}", home, name),
        format!("/Library/Frameworks/Python.framework/Versions/3.12/bin/{}", name),
    ];
    for c in candidates {
        if Path::new(&c).exists() {
            return c;
        }
    }
    name.to_string()
}

fn run_version_cmd(bin: &str, args: &[&str]) -> Option<String> {
    let resolved = resolve_bin(bin);
    let out = Command::new(resolved).args(args).output().ok()?;
    if !out.status.success() && out.stderr.is_empty() && out.stdout.is_empty() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let combined = if stdout.is_empty() { stderr } else { stdout };
    combined.lines().next().map(|l| l.trim().to_string())
}

pub fn detect_installed_runtimes() -> Vec<String> {
    let mut runtimes = Vec::new();

    if let Some(line) = run_version_cmd("nginx", &["-v"]) {
        if let Some(ver) = line.split('/').nth(1) {
            runtimes.push(format!("nginx-{}", ver.trim()));
        } else {
            runtimes.push("nginx".to_string());
        }
    }

    if let Some(line) = run_version_cmd("php", &["-v"]) {
        if let Some(ver) = line.split_whitespace().nth(1) {
            let short: Vec<&str> = ver.split('.').take(2).collect();
            runtimes.push(format!("php-{}", short.join(".")));
        }
    }

    if let Some(line) = run_version_cmd("node", &["-v"]) {
        let ver = line.trim_start_matches('v');
        if let Some(major) = ver.split('.').next() {
            runtimes.push(format!("node-{}", major));
        }
    }

    if let Some(line) = run_version_cmd("python3", &["--version"]) {
        if let Some(ver) = line.split_whitespace().nth(1) {
            let short: Vec<&str> = ver.split('.').take(2).collect();
            runtimes.push(format!("python-{} (uv)", short.join(".")));
        }
    } else if run_version_cmd("uv", &["--version"]).is_some() {
        runtimes.push("uv-runtime".to_string());
    }

    if let Some(line) = run_version_cmd("go", &["version"]) {
        if let Some(ver_tok) = line.split_whitespace().nth(2) {
            let ver = ver_tok.trim_start_matches("go");
            let short: Vec<&str> = ver.split('.').take(2).collect();
            runtimes.push(format!("go-{}", short.join(".")));
        }
    }

    if let Some(line) = run_version_cmd("rustc", &["--version"]) {
        if let Some(ver) = line.split_whitespace().nth(1) {
            let short: Vec<&str> = ver.split('.').take(2).collect();
            runtimes.push(format!("rust-{}", short.join(".")));
        }
    }

    if let Some(line) = run_version_cmd("git", &["--version"]) {
        if let Some(ver) = line.split_whitespace().nth(2) {
            runtimes.push(format!("git-{}", ver));
        }
    }

    runtimes
}
