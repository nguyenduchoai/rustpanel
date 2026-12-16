//! Công cụ quản trị hệ thống kiểu aaPanel / 1Panel:
//! Swap RAM 1-click, Timezone, SSH Keys & Config (có kiểm tra `sshd -t` + chống tự khoá),
//! và danh sách tiến trình ngốn CPU/RAM (Top Processes + Kill an toàn).

use mpn_protocol::{
    ProcessInfo, SshConfigSummary, SshKeyEntry, SwapSummary, SystemOp, SystemOverview,
};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

const PROTECTED_COMM_PREFIXES: &[&str] = &[
    "systemd",
    "init",
    "sshd",
    "nginx",
    "rustpanel-local",
    "mpn-agent",
    "mariadbd",
    "mysqld",
    "postgres",
    "mongod",
    "dockerd",
    "containerd",
    "cloudflared",
    "fail2ban",
    "dbus-daemon",
    "journald",
    "udevd",
    "cron",
];

fn is_protected_process(pid: u32, cmd: &str) -> bool {
    if pid <= 1 || pid == std::process::id() {
        return true;
    }
    let first = cmd.split_whitespace().next().unwrap_or("");
    let base = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first)
        .trim_start_matches('-');
    PROTECTED_COMM_PREFIXES
        .iter()
        .any(|p| base.eq_ignore_ascii_case(p) || base.starts_with(p))
}

pub fn collect_load_avg() -> [f32; 3] {
    if cfg!(target_os = "linux") {
        if let Ok(text) = fs::read_to_string("/proc/loadavg") {
            let nums: Vec<f32> = text
                .split_whitespace()
                .take(3)
                .filter_map(|s| s.parse::<f32>().ok())
                .collect();
            if nums.len() == 3 {
                return [
                    (nums[0] * 100.0).round() / 100.0,
                    (nums[1] * 100.0).round() / 100.0,
                    (nums[2] * 100.0).round() / 100.0,
                ];
            }
        }
    } else if let Ok(out) = Command::new("sysctl").args(["-n", "vm.loadavg"]).output() {
        let text = String::from_utf8_lossy(&out.stdout);
        let nums: Vec<f32> = text
            .replace(['{', '}'], "")
            .split_whitespace()
            .take(3)
            .filter_map(|s| s.parse::<f32>().ok())
            .collect();
        if nums.len() == 3 {
            return [nums[0], nums[1], nums[2]];
        }
    }
    [0.0, 0.0, 0.0]
}

pub fn collect_swap_summary() -> SwapSummary {
    let mut total_mb = 0u64;
    let mut used_mb = 0u64;
    if cfg!(target_os = "linux") {
        if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
            let mut total_kb = 0u64;
            let mut free_kb = 0u64;
            for line in meminfo.lines() {
                if let Some(rest) = line.strip_prefix("SwapTotal:") {
                    total_kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                } else if let Some(rest) = line.strip_prefix("SwapFree:") {
                    free_kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                }
            }
            total_mb = total_kb / 1024;
            used_mb = total_kb.saturating_sub(free_kb) / 1024;
        }
    }
    let swapfile_active = fs::read_to_string("/proc/swaps")
        .map(|s| s.lines().any(|l| l.starts_with("/swapfile")))
        .unwrap_or(false);
    let swappiness = fs::read_to_string("/proc/sys/vm/swappiness")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(60);
    SwapSummary {
        total_mb,
        used_mb,
        swapfile_active,
        swappiness,
    }
}

pub fn collect_top_processes(limit: usize) -> Vec<ProcessInfo> {
    let args = if cfg!(target_os = "linux") {
        vec![
            "-eo",
            "pid=,user=,%cpu=,%mem=,rss=,args=",
            "--sort=-%cpu,-%mem",
        ]
    } else {
        vec!["-Ao", "pid=,user=,%cpu=,%mem=,rss=,args="]
    };
    let Ok(out) = Command::new("ps").args(&args).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut rows = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(6, char::is_whitespace);
        let Some(pid_s) = parts.next() else { continue };
        let rest1 = trimmed[pid_s.len()..].trim_start();
        let mut tokens = rest1.split_whitespace();
        let (Some(user), Some(cpu_s), Some(mem_s), Some(rss_s)) =
            (tokens.next(), tokens.next(), tokens.next(), tokens.next())
        else {
            continue;
        };
        let Ok(pid) = pid_s.parse::<u32>() else { continue };
        let cpu_percent = cpu_s.parse::<f32>().unwrap_or(0.0);
        let mem_percent = mem_s.parse::<f32>().unwrap_or(0.0);
        let rss_kb = rss_s.parse::<f32>().unwrap_or(0.0);
        let rss_mb = ((rss_kb / 1024.0) * 10.0).round() / 10.0;
        let cmd = extract_command_column(trimmed);
        let protected = is_protected_process(pid, &cmd);
        rows.push(ProcessInfo {
            pid,
            user: user.to_string(),
            cpu_percent,
            mem_percent,
            rss_mb,
            command: cmd.chars().take(160).collect(),
            protected,
        });
    }
    if !cfg!(target_os = "linux") {
        rows.sort_by(|a, b| {
            b.cpu_percent
                .partial_cmp(&a.cpu_percent)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    b.mem_percent
                        .partial_cmp(&a.mem_percent)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });
    }
    rows.truncate(limit.clamp(5, 50));
    rows
}

fn extract_command_column(line: &str) -> String {
    let mut in_ws = false;
    let mut col = 0usize;
    for (idx, ch) in line.char_indices() {
        if ch.is_whitespace() {
            if !in_ws {
                col += 1;
                in_ws = true;
            }
        } else {
            if in_ws && col >= 5 {
                return line[idx..].trim().to_string();
            }
            in_ws = false;
        }
    }
    String::new()
}

fn read_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            Command::new("hostname")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })
        .unwrap_or_else(|| "localhost".to_string())
}

fn read_timezone() -> String {
    if let Ok(tz) = fs::read_to_string("/etc/timezone") {
        let t = tz.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    if let Ok(out) = Command::new("timedatectl")
        .args(["show", "-p", "Timezone", "--value"])
        .output()
    {
        if out.status.success() {
            let t = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !t.is_empty() {
                return t;
            }
        }
    }
    if let Ok(link) = fs::read_link("/etc/localtime") {
        let s = link.to_string_lossy();
        if let Some((_, tz)) = s.split_once("zoneinfo/") {
            return tz.to_string();
        }
    }
    "UTC".to_string()
}

fn read_authorized_keys(path: &Path) -> Vec<SshKeyEntry> {
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(key_type) = parts.next() else { continue };
        let Some(blob) = parts.next() else { continue };
        let comment = parts.collect::<Vec<_>>().join(" ");
        let preview = if blob.len() > 24 {
            format!("{}…{}", &blob[..12], &blob[blob.len() - 10..])
        } else {
            blob.to_string()
        };
        keys.push(SshKeyEntry {
            index: keys.len(),
            key_type: key_type.to_string(),
            comment,
            preview,
        });
    }
    keys
}

fn read_ssh_config_summary() -> SshConfigSummary {
    let mut port = 22u16;
    let mut password_auth = true;
    let mut permit_root_login = "prohibit-password".to_string();

    if let Ok(out) = Command::new("sshd").arg("-T").output() {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let mut parts = line.split_whitespace();
                let Some(k) = parts.next() else { continue };
                let Some(v) = parts.next() else { continue };
                match k {
                    "port" => {
                        if let Ok(p) = v.parse::<u16>() {
                            port = p;
                        }
                    }
                    "passwordauthentication" => {
                        password_auth = v.eq_ignore_ascii_case("yes");
                    }
                    "permitrootlogin" => {
                        permit_root_login = v.to_string();
                    }
                    _ => {}
                }
            }
        }
    }
    let keys = read_authorized_keys(Path::new("/root/.ssh/authorized_keys"));
    SshConfigSummary {
        port,
        password_auth,
        permit_root_login,
        keys,
    }
}

pub fn collect_system_overview() -> SystemOverview {
    SystemOverview {
        hostname: read_hostname(),
        timezone: read_timezone(),
        load_avg: collect_load_avg(),
        swap: collect_swap_summary(),
        ssh: read_ssh_config_summary(),
        processes: collect_top_processes(20),
    }
}

fn configure_swap_file(size_mb: u32) -> Result<String, String> {
    let swap_path = Path::new("/swapfile");
    let _ = Command::new("swapoff").arg(swap_path).output();
    if swap_path.exists() {
        fs::remove_file(swap_path).map_err(|e| format!("Không xoá được /swapfile cũ: {e}"))?;
    }
    // Dọn dòng /swapfile cũ trong /etc/fstab
    if let Ok(fstab) = fs::read_to_string("/etc/fstab") {
        let filtered: Vec<&str> = fstab
            .lines()
            .filter(|l| !l.trim_start().starts_with("/swapfile "))
            .collect();
        let mut content = filtered.join("\n");
        if !content.is_empty() {
            content.push('\n');
        }
        if size_mb > 0 {
            content.push_str("/swapfile none swap sw 0 0\n");
        }
        crate::atomic_file::replace(Path::new("/etc/fstab"), content.as_bytes(), 0o644)
            .map_err(|e| format!("Không cập nhật được /etc/fstab: {e}"))?;
    }
    if size_mb == 0 {
        return Ok("Đã tắt và giải phóng /swapfile thành công.".into());
    }

    let fallocate_ok = Command::new("fallocate")
        .args(["-l", &format!("{size_mb}M"), "/swapfile"])
        .status()
        .is_ok_and(|s| s.success());
    if !fallocate_ok {
        let out = Command::new("dd")
            .args([
                "if=/dev/zero",
                "of=/swapfile",
                "bs=1M",
                &format!("count={size_mb}"),
                "status=none",
            ])
            .output()
            .map_err(|e| format!("Không tạo được /swapfile: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "dd tạo /swapfile thất bại: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    fs::set_permissions(swap_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("Không đặt quyền 0600 cho /swapfile: {e}"))?;
    let mk = Command::new("mkswap")
        .arg(swap_path)
        .output()
        .map_err(|e| format!("Không chạy được mkswap: {e}"))?;
    if !mk.status.success() {
        let _ = fs::remove_file(swap_path);
        return Err(format!(
            "mkswap thất bại: {}",
            String::from_utf8_lossy(&mk.stderr).trim()
        ));
    }
    let on = Command::new("swapon")
        .arg(swap_path)
        .output()
        .map_err(|e| format!("Không chạy được swapon: {e}"))?;
    if !on.status.success() {
        let _ = fs::remove_file(swap_path);
        return Err(format!(
            "swapon thất bại: {}",
            String::from_utf8_lossy(&on.stderr).trim()
        ));
    }
    let _ = Command::new("sysctl").args(["-w", "vm.swappiness=20"]).output();
    Ok(format!(
        "Đã tạo và kích hoạt Swap RAM {size_mb} MiB (/swapfile, tự bật lại khi khởi động)."
    ))
}

fn set_host_timezone(timezone: &str) -> Result<String, String> {
    let zone_file = format!("/usr/share/zoneinfo/{timezone}");
    if !Path::new(&zone_file).is_file() {
        return Err(format!("Không tìm thấy múi giờ '{timezone}' trên hệ thống."));
    }
    let out = Command::new("timedatectl")
        .args(["set-timezone", timezone])
        .output()
        .map_err(|e| format!("Không chạy được timedatectl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "Đổi múi giờ thất bại: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(format!("Đã đổi múi giờ hệ thống sang {timezone}."))
}

fn add_root_ssh_key(public_key: &str) -> Result<String, String> {
    let dir = Path::new("/root/.ssh");
    fs::create_dir_all(dir).map_err(|e| format!("Không tạo được /root/.ssh: {e}"))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("Không đặt quyền 0700 cho /root/.ssh: {e}"))?;
    let file = dir.join("authorized_keys");
    let mut existing = fs::read_to_string(&file).unwrap_or_default();
    let clean = public_key.trim();
    if existing.lines().any(|l| l.trim() == clean) {
        return Ok("Khoá SSH này đã tồn tại trong /root/.ssh/authorized_keys.".into());
    }
    if !existing.is_empty() && !existing.ends_with('\n') {
        existing.push('\n');
    }
    existing.push_str(clean);
    existing.push('\n');
    crate::atomic_file::replace(&file, existing.as_bytes(), 0o600)
        .map_err(|e| format!("Không ghi được authorized_keys: {e}"))?;
    Ok("Đã thêm khoá SSH công khai vào /root/.ssh/authorized_keys.".into())
}

fn remove_root_ssh_key(index: usize) -> Result<String, String> {
    let file = Path::new("/root/.ssh/authorized_keys");
    let content = fs::read_to_string(file)
        .map_err(|_| "Chưa có tệp /root/.ssh/authorized_keys.".to_string())?;
    let mut key_idx = 0usize;
    let mut removed = false;
    let mut kept = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        let is_key = !trimmed.is_empty() && !trimmed.starts_with('#') && trimmed.split_whitespace().count() >= 2;
        if is_key {
            if key_idx == index {
                removed = true;
                key_idx += 1;
                continue;
            }
            key_idx += 1;
        }
        kept.push(line);
    }
    if !removed {
        return Err("Không tìm thấy khoá SSH ở vị trí yêu cầu.".into());
    }
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    crate::atomic_file::replace(file, out.as_bytes(), 0o600)
        .map_err(|e| format!("Không lưu được authorized_keys: {e}"))?;
    Ok("Đã xoá khoá SSH khỏi /root/.ssh/authorized_keys.".into())
}

fn update_ssh_config(port: Option<u16>, password_auth: Option<bool>) -> Result<String, String> {
    let current = read_ssh_config_summary();
    let next_port = port.unwrap_or(current.port);
    let next_pw = password_auth.unwrap_or(current.password_auth);

    if !next_pw && current.keys.is_empty() {
        return Err(
            "Không thể tắt đăng nhập bằng mật khẩu SSH khi chưa có khoá SSH nào trong /root/.ssh/authorized_keys (tránh tự khoá VPS)."
                .into(),
        );
    }

    let dropin_dir = Path::new("/etc/ssh/sshd_config.d");
    fs::create_dir_all(dropin_dir).map_err(|e| format!("Không tạo được sshd_config.d: {e}"))?;
    let dropin_path = dropin_dir.join("99-rustpanel.conf");
    let previous = fs::read_to_string(&dropin_path).ok();
    let content = format!(
        "# Managed by RustPanel\nPort {next_port}\nPasswordAuthentication {}\n",
        if next_pw { "yes" } else { "no" }
    );
    crate::atomic_file::replace(&dropin_path, content.as_bytes(), 0o600)
        .map_err(|e| format!("Không ghi được cấu hình SSH: {e}"))?;

    let test = Command::new("sshd").arg("-t").output();
    if !test.as_ref().is_ok_and(|o| o.status.success()) {
        if let Some(prev) = previous {
            let _ = crate::atomic_file::replace(&dropin_path, prev.as_bytes(), 0o600);
        } else {
            let _ = fs::remove_file(&dropin_path);
        }
        let err_msg = test
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
            .unwrap_or_else(|| "sshd -t failed".into());
        return Err(format!("Cấu hình SSH không hợp lệ (đã hoàn tác): {err_msg}"));
    }

    // Nếu đổi cổng SSH, tự mở cổng mới trên UFW nếu UFW đang bật để tránh mất kết nối
    if port.is_some() && next_port != current.port {
        let _ = Command::new("ufw")
            .args(["allow", &format!("{next_port}/tcp")])
            .output();
    }

    let reloaded = Command::new("systemctl")
        .args(["reload", "ssh"])
        .status()
        .is_ok_and(|s| s.success())
        || Command::new("systemctl")
            .args(["reload", "sshd"])
            .status()
            .is_ok_and(|s| s.success());
    if !reloaded {
        return Err("Đã lưu cấu hình SSH nhưng không reload được dịch vụ ssh/sshd.".into());
    }
    Ok(format!(
        "Đã cập nhật SSH (Port {next_port}, Đăng nhập mật khẩu: {}).",
        if next_pw { "Bật" } else { "Tắt" }
    ))
}

fn kill_user_process(pid: u32) -> Result<String, String> {
    let procs = collect_top_processes(100);
    if let Some(p) = procs.iter().find(|p| p.pid == pid) {
        if p.protected {
            return Err(format!(
                "Tiến trình PID {} ({}) thuộc dịch vụ hệ thống được bảo vệ, không cho phép dừng.",
                pid, p.command
            ));
        }
    }
    let out = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .output()
        .map_err(|e| format!("Không gửi được SIGTERM cho PID {pid}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "Không dừng được PID {pid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(format!("Đã gửi tín hiệu dừng (SIGTERM) tới tiến trình PID {pid}."))
}

pub fn execute_system_op(op: &SystemOp, live: bool) -> Result<serde_json::Value, String> {
    op.validate()?;
    match op {
        SystemOp::Overview => serde_json::to_value(collect_system_overview()).map_err(|e| e.to_string()),
        SystemOp::ListProcesses => Ok(serde_json::json!({
            "load_avg": collect_load_avg(),
            "processes": collect_top_processes(25),
        })),
        SystemOp::KillProcess { pid } => {
            if !live {
                return Err("Live root helper required".into());
            }
            let message = kill_user_process(*pid)?;
            Ok(serde_json::json!({
                "message": message,
                "processes": collect_top_processes(25),
            }))
        }
        SystemOp::ConfigureSwap { size_mb } => {
            if !live {
                return Err("Live root helper required".into());
            }
            let message = configure_swap_file(*size_mb)?;
            Ok(serde_json::json!({
                "message": message,
                "swap": collect_swap_summary(),
            }))
        }
        SystemOp::SetTimezone { timezone } => {
            if !live {
                return Err("Live root helper required".into());
            }
            let message = set_host_timezone(timezone.trim())?;
            Ok(serde_json::json!({
                "message": message,
                "timezone": read_timezone(),
            }))
        }
        SystemOp::AddSshKey { public_key } => {
            if !live {
                return Err("Live root helper required".into());
            }
            let message = add_root_ssh_key(public_key)?;
            Ok(serde_json::json!({
                "message": message,
                "ssh": read_ssh_config_summary(),
            }))
        }
        SystemOp::RemoveSshKey { index } => {
            if !live {
                return Err("Live root helper required".into());
            }
            let message = remove_root_ssh_key(*index)?;
            Ok(serde_json::json!({
                "message": message,
                "ssh": read_ssh_config_summary(),
            }))
        }
        SystemOp::UpdateSshConfig {
            port,
            password_auth,
        } => {
            if !live {
                return Err("Live root helper required".into());
            }
            let message = update_ssh_config(*port, *password_auth)?;
            Ok(serde_json::json!({
                "message": message,
                "ssh": read_ssh_config_summary(),
            }))
        }
        SystemOp::SelfUpdatePanel { target_version } => {
            if !live {
                return Err("Live root helper required".into());
            }
            let message = self_update_panel(target_version.trim())?;
            Ok(serde_json::json!({
                "ok": true,
                "target_version": target_version.trim(),
                "message": message,
            }))
        }
    }
}

fn self_update_panel(target_version: &str) -> Result<String, String> {
    use sha2::Digest;

    let (arch, expected_elf_machine): (&str, u16) = match std::env::consts::ARCH {
        "x86_64" => ("x86_64", 62),
        "aarch64" => ("aarch64", 183),
        other => return Err(format!("Kiến trúc CPU '{other}' chưa được hỗ trợ tự cập nhật.")),
    };

    let base_url = format!(
        "https://github.com/nguyenduchoai/rustpanel/releases/download/{target_version}"
    );
    let tmp = tempfile::tempdir().map_err(|e| format!("Không tạo được thư mục tạm: {e}"))?;

    let fetch = |asset: &str| -> Result<std::path::PathBuf, String> {
        let dst = tmp.path().join(asset);
        let url = format!("{base_url}/{asset}");
        let out = Command::new("curl")
            .args([
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--tlsv1.2",
                "--max-time",
                "120",
                &url,
                "-o",
            ])
            .arg(&dst)
            .output()
            .map_err(|e| format!("Không chạy được curl tải {asset}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "Tải {asset} thất bại: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(dst)
    };

    let sums_path = fetch("SHA256SUMS")?;
    let sums_text = fs::read_to_string(&sums_path)
        .map_err(|e| format!("Không đọc được SHA256SUMS: {e}"))?;

    let find_sha = |asset: &str| -> Result<String, String> {
        for line in sums_text.lines() {
            let mut parts = line.split_whitespace();
            let (Some(hash), Some(name)) = (parts.next(), parts.next()) else {
                continue;
            };
            if name == asset && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
                return Ok(hash.to_ascii_lowercase());
            }
        }
        Err(format!("Không tìm thấy mã SHA-256 hợp lệ cho {asset} trong SHA256SUMS."))
    };

    let targets = [
        (format!("mpn-agent-linux-{arch}"), "/usr/local/bin/mpn-agent"),
        (
            format!("rustpanel-local-linux-{arch}"),
            "/usr/local/lib/rustpanel/rustpanel-local",
        ),
    ];

    let mut verified_paths = Vec::new();
    for (asset, install_path) in &targets {
        let expected_sha = find_sha(asset)?;
        let downloaded = fetch(asset)?;
        let bytes = fs::read(&downloaded)
            .map_err(|e| format!("Không đọc được {asset} sau khi tải: {e}"))?;
        if bytes.len() < 20
            || &bytes[..7] != b"\x7fELF\x02\x01\x01"
            || u16::from_le_bytes([bytes[18], bytes[19]]) != expected_elf_machine
        {
            return Err(format!("Tệp {asset} không phải binary Linux ELF {arch} hợp lệ."));
        }
        let actual_sha = hex::encode(sha2::Sha256::digest(&bytes));
        if actual_sha != expected_sha {
            return Err(format!(
                "Sai SHA-256 cho {asset} (mong đợi {expected_sha}, thực tế {actual_sha}) — huỷ cập nhật."
            ));
        }
        verified_paths.push((downloaded, *install_path));
    }

    for (src, dst) in verified_paths {
        let dst_path = Path::new(dst);
        if let Some(parent) = dst_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Không tạo được thư mục {}: {e}", parent.display()))?;
        }
        let staged = dst_path.with_extension(format!("new-{}", std::process::id()));
        fs::copy(&src, &staged)
            .map_err(|e| format!("Không sao chép binary vào {}: {e}", staged.display()))?;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("Không cấp quyền thực thi cho {}: {e}", staged.display()))?;
        fs::rename(&staged, dst_path)
            .map_err(|e| format!("Không thay thế được {dst}: {e}"))?;
    }

    let _ = Command::new("sh")
        .args([
            "-c",
            "sleep 1 && systemctl restart mpn-root rustpanel-local >/dev/null 2>&1",
        ])
        .spawn();

    Ok(format!(
        "Đã cập nhật RustPanel lên {target_version} (đã xác thực SHA-256 & ELF {arch}). Dịch vụ đang khởi động lại, trang sẽ tự tải lại sau vài giây…"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_critical_system_daemons() {
        assert!(is_protected_process(1, "/sbin/init"));
        assert!(is_protected_process(420, "/usr/sbin/sshd -D"));
        assert!(is_protected_process(512, "nginx: master process /usr/sbin/nginx"));
        assert!(is_protected_process(600, "/usr/local/bin/rustpanel-local"));
        assert!(!is_protected_process(9999, "node /home/site_shop/www/server.js"));
    }

    #[test]
    fn collects_system_overview_safely() {
        let overview = collect_system_overview();
        assert!(!overview.hostname.is_empty());
        assert!(!overview.timezone.is_empty());
    }
}
