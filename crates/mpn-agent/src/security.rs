//! Thực thi bảo mật trên VPS Linux:
//! - Tường lửa: ufw / firewalld / nftables (bảng `inet xgo` do XGO Panel quản lý)
//! - fail2ban: xem jail & IP bị cấm, gỡ cấm
//! - Quét mã độc: ClamAV (+ maldet nếu có) qua systemd unit `xgo-malware-scan@<scope>.service`
//! - WAF: ModSecurity + OWASP CRS
//!
//! `collect_security_posture()` chạy được bằng user thường (chỉ đọc trạng thái dịch vụ).
//! `execute_security_op()` cần quyền root → chỉ được gọi bên trong `mpn-root`.

use chrono::Utc;
use mpn_protocol::{
    FirewallProto, MalwareScanSummary, SecurityOp, SecurityPosture,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const FIREWALL_STATE_DIR: &str = "/etc/mpn/firewall";
pub const NFT_RULES_FILE: &str = "/etc/mpn/firewall/xgo.nft";
pub const NFT_STATE_FILE: &str = "/etc/mpn/firewall/state.json";
pub const MALWARE_REPORT_JSON: &str = "/var/log/mpn/malware-scan.json";
pub const MALWARE_REPORT_LOG: &str = "/var/log/mpn/malware-scan.log";
pub const WAF_MAIN_CONF: &str = "/etc/nginx/modsec/main.conf";
pub const WAF_SITE_DIR: &str = "/etc/nginx/xgo-waf";
pub const NGINX_RATELIMIT_SNIPPET: &str = "/etc/nginx/xgo-snippets/ratelimit.conf";

const SEARCH_PATHS: &[&str] = &[
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

pub fn find_binary(name: &str) -> Option<String> {
    let mut dirs: Vec<String> = SEARCH_PATHS.iter().map(|s| s.to_string()).collect();
    if let Ok(path) = std::env::var("PATH") {
        for d in path.split(':') {
            if !d.is_empty() && !dirs.iter().any(|x| x == d) {
                dirs.push(d.to_string());
            }
        }
    }
    dirs.into_iter()
        .map(|d| format!("{}/{}", d, name))
        .find(|p| Path::new(p).is_file())
}

fn systemctl_is_active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_capture(program: &str, args: &[&str]) -> Result<String, String> {
    let bin = find_binary(program).unwrap_or_else(|| program.to_string());
    let out = Command::new(&bin)
        .args(args)
        .output()
        .map_err(|e| format!("Không chạy được `{}`: {}", program, e))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        Err(format!(
            "`{} {}` lỗi: {}{}",
            program,
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim(),
            String::from_utf8_lossy(&out.stdout).trim()
        ))
    }
}

pub fn detect_firewall_backend() -> &'static str {
    if find_binary("ufw").is_some() {
        "ufw"
    } else if find_binary("firewall-cmd").is_some() {
        "firewalld"
    } else if find_binary("nft").is_some() {
        "nftables"
    } else {
        "none"
    }
}

static POSTURE_CACHE: Mutex<Option<(Instant, SecurityPosture)>> = Mutex::new(None);

/// Trạng thái bảo mật (không cần root), cache 60 giây để không gọi `systemctl` mỗi nhịp telemetry.
pub fn collect_security_posture() -> SecurityPosture {
    if let Ok(guard) = POSTURE_CACHE.lock() {
        if let Some((at, p)) = guard.as_ref() {
            if at.elapsed() < Duration::from_secs(60) {
                return p.clone();
            }
        }
    }
    let posture = compute_security_posture();
    if let Ok(mut guard) = POSTURE_CACHE.lock() {
        *guard = Some((Instant::now(), posture.clone()));
    }
    posture
}

pub fn invalidate_posture_cache() {
    if let Ok(mut guard) = POSTURE_CACHE.lock() {
        *guard = None;
    }
}

fn compute_security_posture() -> SecurityPosture {
    if !cfg!(target_os = "linux") {
        return SecurityPosture {
            firewall_backend: "unsupported-os".to_string(),
            checked_at: Some(Utc::now()),
            ..Default::default()
        };
    }
    let backend = detect_firewall_backend();
    let firewall_active = match backend {
        "ufw" => {
            systemctl_is_active("ufw")
                && fs::read_to_string("/etc/ufw/ufw.conf")
                    .map(|s| s.lines().any(|l| l.trim() == "ENABLED=yes"))
                    .unwrap_or(false)
        }
        "firewalld" => systemctl_is_active("firewalld"),
        "nftables" => systemctl_is_active("xgo-firewall") || systemctl_is_active("nftables"),
        _ => false,
    };
    SecurityPosture {
        firewall_backend: backend.to_string(),
        firewall_active,
        fail2ban_active: systemctl_is_active("fail2ban"),
        clamav_installed: find_binary("clamscan").is_some(),
        clamav_db_updater_active: systemctl_is_active("clamav-freshclam"),
        maldet_installed: Path::new("/usr/local/sbin/maldet").exists(),
        waf_available: Path::new(WAF_MAIN_CONF).exists(),
        nginx_rate_limit_enabled: Path::new(NGINX_RATELIMIT_SNIPPET).exists(),
        malware_scan_timer_active: systemctl_is_active("xgo-malware-scan.timer"),
        last_malware_scan: read_malware_summary(),
        checked_at: Some(Utc::now()),
    }
}

fn read_malware_summary() -> Option<MalwareScanSummary> {
    fs::read_to_string(MALWARE_REPORT_JSON)
        .ok()
        .and_then(|raw| serde_json::from_str::<MalwareScanSummary>(&raw).ok())
}

/// Port SSH đang lắng nghe (để KHÔNG BAO GIỜ tự khoá SSH khi sửa tường lửa).
pub fn detect_ssh_ports() -> Vec<u16> {
    let mut ports = BTreeSet::new();
    if let Ok(out) = run_capture("sshd", &["-T"]) {
        for line in out.lines() {
            if let Some(rest) = line.strip_prefix("port ") {
                if let Ok(p) = rest.trim().parse::<u16>() {
                    ports.insert(p);
                }
            }
        }
    }
    if let Ok(env_port) = std::env::var("MPN_SSH_PORT") {
        if let Ok(p) = env_port.trim().parse::<u16>() {
            ports.insert(p);
        }
    }
    if ports.is_empty() {
        ports.insert(22);
    }
    ports.into_iter().collect()
}

// ---------------------------------------------------------------------------
// nftables backend (bảng `inet xgo` do XGO Panel quản lý hoàn toàn)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct NftState {
    pub tcp: BTreeSet<u16>,
    pub udp: BTreeSet<u16>,
    pub blocked: BTreeSet<String>,
}

impl NftState {
    pub fn default_for_ssh(ssh_ports: &[u16]) -> Self {
        let mut s = NftState::default();
        for p in ssh_ports {
            s.tcp.insert(*p);
        }
        s.tcp.insert(80);
        s.tcp.insert(443);
        s
    }
}

pub fn render_nft_ruleset(state: &NftState, ssh_ports: &[u16]) -> String {
    let mut tcp: BTreeSet<u16> = state.tcp.clone();
    for p in ssh_ports {
        tcp.insert(*p);
    }
    let v4: Vec<&String> = state.blocked.iter().filter(|b| !b.contains(':')).collect();
    let v6: Vec<&String> = state.blocked.iter().filter(|b| b.contains(':')).collect();
    let join_set = |items: Vec<String>| items.join(", ");

    let mut out = String::new();
    out.push_str("# Được sinh tự động bởi XGO Panel (mpn-root). Không sửa tay.\n");
    out.push_str("table inet xgo\ndelete table inet xgo\n");
    out.push_str("table inet xgo {\n");
    out.push_str("  set blocked_v4 {\n    type ipv4_addr\n    flags interval\n");
    if !v4.is_empty() {
        out.push_str(&format!(
            "    elements = {{ {} }}\n",
            join_set(v4.iter().map(|s| s.to_string()).collect())
        ));
    }
    out.push_str("  }\n");
    out.push_str("  set blocked_v6 {\n    type ipv6_addr\n    flags interval\n");
    if !v6.is_empty() {
        out.push_str(&format!(
            "    elements = {{ {} }}\n",
            join_set(v6.iter().map(|s| s.to_string()).collect())
        ));
    }
    out.push_str("  }\n");
    out.push_str("  chain input {\n");
    out.push_str("    type filter hook input priority filter; policy drop;\n");
    out.push_str("    iif \"lo\" accept\n");
    out.push_str("    ip saddr @blocked_v4 drop\n");
    out.push_str("    ip6 saddr @blocked_v6 drop\n");
    out.push_str("    ct state established,related accept\n");
    out.push_str("    ct state invalid drop\n");
    out.push_str("    ip protocol icmp accept\n");
    out.push_str("    meta l4proto ipv6-icmp accept\n");
    out.push_str(&format!(
        "    tcp dport {{ {} }} accept\n",
        join_set(tcp.iter().map(|p| p.to_string()).collect())
    ));
    if !state.udp.is_empty() {
        out.push_str(&format!(
            "    udp dport {{ {} }} accept\n",
            join_set(state.udp.iter().map(|p| p.to_string()).collect())
        ));
    }
    out.push_str("  }\n}\n");
    out
}

fn load_nft_state(ssh_ports: &[u16]) -> NftState {
    fs::read_to_string(NFT_STATE_FILE)
        .ok()
        .and_then(|raw| serde_json::from_str::<NftState>(&raw).ok())
        .unwrap_or_else(|| NftState::default_for_ssh(ssh_ports))
}

/// Ghi & áp dụng bảng nftables. Kiểm tra cú pháp bằng `nft -c` trước khi nạp (không làm rơi kết nối).
pub fn apply_nft_state(state: &NftState) -> Result<String, String> {
    let ssh_ports = detect_ssh_ports();
    let rules = render_nft_ruleset(state, &ssh_ports);
    fs::create_dir_all(FIREWALL_STATE_DIR).map_err(|e| e.to_string())?;
    let tmp = format!("{}.tmp", NFT_RULES_FILE);
    fs::write(&tmp, &rules).map_err(|e| format!("Không ghi được {}: {}", tmp, e))?;
    run_capture("nft", &["-c", "-f", &tmp]).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("Cú pháp nftables không hợp lệ, đã huỷ: {}", e)
    })?;
    fs::rename(&tmp, NFT_RULES_FILE).map_err(|e| e.to_string())?;
    run_capture("nft", &["-f", NFT_RULES_FILE])?;
    let json = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
    fs::write(NFT_STATE_FILE, json).map_err(|e| e.to_string())?;
    Ok(format!(
        "Đã áp dụng tường lửa nftables (SSH luôn mở: {:?})",
        ssh_ports
    ))
}

/// Dùng cho `mpn-agent firewall-apply` khi cài đặt / khởi động lại.
pub fn firewall_apply_from_state() -> Result<String, String> {
    let ssh_ports = detect_ssh_ports();
    let state = load_nft_state(&ssh_ports);
    apply_nft_state(&state)
}

// ---------------------------------------------------------------------------
// Root-only operations
// ---------------------------------------------------------------------------

fn ensure_linux_root() -> Result<(), String> {
    if !cfg!(target_os = "linux") {
        return Err("Tính năng bảo mật chỉ hỗ trợ trên VPS Linux (máy hiện tại không phải Linux)".to_string());
    }
    if !crate::is_effective_root() {
        return Err("Thao tác này cần quyền root (phải đi qua mpn-root)".to_string());
    }
    Ok(())
}

pub fn execute_security_op(op: &SecurityOp) -> Result<Value, String> {
    op.validate().map_err(|e| e.to_string())?;
    ensure_linux_root()?;
    let result = match op {
        SecurityOp::Overview => Ok(json!({
            "posture": compute_security_posture(),
            "ssh_ports": detect_ssh_ports(),
            "firewall": firewall_status(),
            "fail2ban": fail2ban_status(),
            "malware": malware_report(),
            "waf": waf_status(),
        })),
        SecurityOp::FirewallAllowPort { port, proto } => firewall_allow(*port, *proto),
        SecurityOp::FirewallRemovePort { port, proto } => firewall_remove(*port, *proto),
        SecurityOp::FirewallBlockIp { ip } => firewall_block_ip(ip.trim()),
        SecurityOp::FirewallUnblockIp { ip } => firewall_unblock_ip(ip.trim()),
        SecurityOp::Fail2banUnban { jail, ip } => {
            run_capture("fail2ban-client", &["set", jail, "unbanip", ip.trim()])
                .map(|_| json!({ "message": format!("Đã gỡ cấm {} khỏi jail {}", ip, jail) }))
        }
        SecurityOp::MalwareScanStart { scope } => {
            if find_binary("clamscan").is_none() && !Path::new("/usr/local/sbin/maldet").exists() {
                Err("Chưa cài ClamAV / maldet trên VPS (script cài đặt bỏ qua ClamAV nếu RAM < 2GB — đặt MPN_ENABLE_CLAMAV=1 để ép cài)".to_string())
            } else {
                let unit = format!("xgo-malware-scan@{}.service", scope.as_str());
                run_capture("systemctl", &["start", "--no-block", &unit]).map(|_| {
                    json!({ "message": format!("Đã bắt đầu quét mã độc ({}) ở chế độ nền, độ ưu tiên thấp", scope.as_str()) })
                })
            }
        }
    };
    invalidate_posture_cache();
    result
}

fn firewall_status() -> Value {
    let backend = detect_firewall_backend();
    match backend {
        "ufw" => {
            let raw = run_capture("ufw", &["status", "verbose"]).unwrap_or_else(|e| e);
            let mut rules = Vec::new();
            let mut in_table = false;
            for line in raw.lines() {
                if line.starts_with("--") {
                    in_table = true;
                    continue;
                }
                if in_table && !line.trim().is_empty() {
                    rules.push(line.trim().to_string());
                }
            }
            json!({ "backend": backend, "active": raw.contains("Status: active"), "rules": rules, "raw": raw })
        }
        "firewalld" => {
            let ports = run_capture("firewall-cmd", &["--list-ports"]).unwrap_or_default();
            let services = run_capture("firewall-cmd", &["--list-services"]).unwrap_or_default();
            let rich = run_capture("firewall-cmd", &["--list-rich-rules"]).unwrap_or_default();
            json!({
                "backend": backend,
                "active": systemctl_is_active("firewalld"),
                "ports": ports.split_whitespace().collect::<Vec<_>>(),
                "services": services.split_whitespace().collect::<Vec<_>>(),
                "rich_rules": rich.lines().collect::<Vec<_>>(),
            })
        }
        "nftables" => {
            let ssh = detect_ssh_ports();
            let state = load_nft_state(&ssh);
            let raw = run_capture("nft", &["list", "table", "inet", "xgo"]).unwrap_or_else(|e| e);
            json!({ "backend": backend, "active": raw.contains("chain input"), "state": state, "raw": raw })
        }
        _ => json!({ "backend": "none", "active": false }),
    }
}

fn guard_ssh(port: u16, proto: FirewallProto) -> Result<(), String> {
    if proto == FirewallProto::Tcp && detect_ssh_ports().contains(&port) {
        return Err(format!(
            "Từ chối đóng port {} vì đây là port SSH đang dùng (tránh tự khoá máy chủ)",
            port
        ));
    }
    Ok(())
}

fn firewall_allow(port: u16, proto: FirewallProto) -> Result<Value, String> {
    let spec = format!("{}/{}", port, proto.as_str());
    let msg = match detect_firewall_backend() {
        "ufw" => run_capture("ufw", &["allow", &spec]).map(|_| format!("ufw: đã mở {}", spec))?,
        "firewalld" => {
            run_capture("firewall-cmd", &["--permanent", &format!("--add-port={}", spec)])?;
            run_capture("firewall-cmd", &["--reload"])?;
            format!("firewalld: đã mở {}", spec)
        }
        "nftables" => {
            let mut st = load_nft_state(&detect_ssh_ports());
            match proto {
                FirewallProto::Tcp => st.tcp.insert(port),
                FirewallProto::Udp => st.udp.insert(port),
            };
            apply_nft_state(&st)?;
            format!("nftables: đã mở {}", spec)
        }
        _ => return Err("VPS chưa có tường lửa (ufw/firewalld/nftables)".to_string()),
    };
    Ok(json!({ "message": msg }))
}

fn firewall_remove(port: u16, proto: FirewallProto) -> Result<Value, String> {
    guard_ssh(port, proto)?;
    let spec = format!("{}/{}", port, proto.as_str());
    let msg = match detect_firewall_backend() {
        "ufw" => run_capture("ufw", &["delete", "allow", &spec]).map(|_| format!("ufw: đã đóng {}", spec))?,
        "firewalld" => {
            run_capture("firewall-cmd", &["--permanent", &format!("--remove-port={}", spec)])?;
            run_capture("firewall-cmd", &["--reload"])?;
            format!("firewalld: đã đóng {}", spec)
        }
        "nftables" => {
            let mut st = load_nft_state(&detect_ssh_ports());
            match proto {
                FirewallProto::Tcp => st.tcp.remove(&port),
                FirewallProto::Udp => st.udp.remove(&port),
            };
            apply_nft_state(&st)?;
            format!("nftables: đã đóng {}", spec)
        }
        _ => return Err("VPS chưa có tường lửa (ufw/firewalld/nftables)".to_string()),
    };
    Ok(json!({ "message": msg }))
}

fn firewalld_rich_rule(ip: &str) -> String {
    let family = if ip.contains(':') { "ipv6" } else { "ipv4" };
    format!("rule family=\"{}\" source address=\"{}\" drop", family, ip)
}

fn firewall_block_ip(ip: &str) -> Result<Value, String> {
    let msg = match detect_firewall_backend() {
        "ufw" => run_capture("ufw", &["insert", "1", "deny", "from", ip])
            .map(|_| format!("ufw: đã chặn {}", ip))?,
        "firewalld" => {
            run_capture("firewall-cmd", &["--permanent", &format!("--add-rich-rule={}", firewalld_rich_rule(ip))])?;
            run_capture("firewall-cmd", &["--reload"])?;
            format!("firewalld: đã chặn {}", ip)
        }
        "nftables" => {
            let mut st = load_nft_state(&detect_ssh_ports());
            st.blocked.insert(ip.to_string());
            apply_nft_state(&st)?;
            format!("nftables: đã chặn {}", ip)
        }
        _ => return Err("VPS chưa có tường lửa (ufw/firewalld/nftables)".to_string()),
    };
    Ok(json!({ "message": msg }))
}

fn firewall_unblock_ip(ip: &str) -> Result<Value, String> {
    let msg = match detect_firewall_backend() {
        "ufw" => run_capture("ufw", &["delete", "deny", "from", ip])
            .map(|_| format!("ufw: đã bỏ chặn {}", ip))?,
        "firewalld" => {
            run_capture("firewall-cmd", &["--permanent", &format!("--remove-rich-rule={}", firewalld_rich_rule(ip))])?;
            run_capture("firewall-cmd", &["--reload"])?;
            format!("firewalld: đã bỏ chặn {}", ip)
        }
        "nftables" => {
            let mut st = load_nft_state(&detect_ssh_ports());
            st.blocked.remove(ip);
            apply_nft_state(&st)?;
            format!("nftables: đã bỏ chặn {}", ip)
        }
        _ => return Err("VPS chưa có tường lửa (ufw/firewalld/nftables)".to_string()),
    };
    Ok(json!({ "message": msg }))
}

fn fail2ban_status() -> Value {
    if find_binary("fail2ban-client").is_none() {
        return json!({ "installed": false, "jails": [] });
    }
    let raw = match run_capture("fail2ban-client", &["status"]) {
        Ok(r) => r,
        Err(e) => return json!({ "installed": true, "active": false, "error": e, "jails": [] }),
    };
    let jail_names: Vec<String> = raw
        .lines()
        .find(|l| l.contains("Jail list:"))
        .and_then(|l| l.split(':').nth(1))
        .map(|s| {
            s.split(',')
                .map(|j| j.trim().to_string())
                .filter(|j| mpn_protocol::security::is_valid_jail_name(j))
                .collect()
        })
        .unwrap_or_default();
    let jails: Vec<Value> = jail_names
        .iter()
        .map(|j| {
            let detail = run_capture("fail2ban-client", &["status", j]).unwrap_or_default();
            let field = |name: &str| {
                detail
                    .lines()
                    .find(|l| l.contains(name))
                    .and_then(|l| l.split(':').nth(1))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            };
            json!({
                "name": j,
                "currently_banned": field("Currently banned").parse::<u64>().unwrap_or(0),
                "total_banned": field("Total banned").parse::<u64>().unwrap_or(0),
                "currently_failed": field("Currently failed").parse::<u64>().unwrap_or(0),
                "banned_ips": field("Banned IP list").split_whitespace().collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({ "installed": true, "active": true, "jails": jails })
}

fn malware_report() -> Value {
    let tail: Vec<String> = fs::read_to_string(MALWARE_REPORT_LOG)
        .map(|s| {
            let lines: Vec<&str> = s.lines().collect();
            let start = lines.len().saturating_sub(40);
            lines[start..].iter().map(|l| l.to_string()).collect()
        })
        .unwrap_or_default();
    json!({
        "clamav_installed": find_binary("clamscan").is_some(),
        "maldet_installed": Path::new("/usr/local/sbin/maldet").exists(),
        "scan_running": systemctl_is_active("xgo-malware-scan@sites.service") || systemctl_is_active("xgo-malware-scan@full.service"),
        "timer_active": systemctl_is_active("xgo-malware-scan.timer"),
        "last_summary": read_malware_summary(),
        "log_tail": tail,
    })
}

fn waf_status() -> Value {
    let rules = fs::read_to_string(WAF_MAIN_CONF).unwrap_or_default();
    // The installer includes one engine config, followed by the OWASP rule sets.
    let engine = rules
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Include "))
        .find(|path| {
            matches!(
                *path,
                "/etc/modsecurity/modsecurity.conf"
                    | "/etc/modsecurity/xgo-panel-modsecurity.conf"
                    | "/etc/nginx/xgo-panel-modsecurity.conf"
            )
        })
        .and_then(|path| fs::read_to_string(path).ok())
        .and_then(|s| {
            s.lines()
                .find(|l| l.trim_start().starts_with("SecRuleEngine"))
                .map(|l| l.trim().to_string())
        });
    let mut sites = Vec::new();
    if let Ok(entries) = fs::read_dir(WAF_SITE_DIR) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let content = fs::read_to_string(e.path()).unwrap_or_default();
            let mode = if content.contains("DetectionOnly") {
                "detection_only"
            } else if content.contains("modsecurity on") {
                "on"
            } else {
                "off"
            };
            sites.push(json!({
                "file": name,
                "site": name.trim_start_matches("site-").trim_end_matches(".conf"),
                "mode": mode,
            }));
        }
    }
    json!({
        "available": Path::new(WAF_MAIN_CONF).exists(),
        "crs_installed": Path::new("/usr/share/modsecurity-crs").exists() || Path::new("/etc/modsecurity/crs").exists(),
        "engine": engine,
        "sites": sites,
        "rate_limit_enabled": Path::new(NGINX_RATELIMIT_SNIPPET).exists(),
    })
}

/// Nội dung file WAF cho site; `None` = tắt (xoá file).
pub fn render_site_waf_conf(mode: mpn_protocol::WafMode) -> Option<String> {
    match mode {
        mpn_protocol::WafMode::Off => None,
        mpn_protocol::WafMode::On => Some(format!(
            "# XGO Panel WAF (ModSecurity + OWASP CRS) — chế độ CHẶN\nmodsecurity on;\nmodsecurity_rules_file {};\n",
            WAF_MAIN_CONF
        )),
        mpn_protocol::WafMode::DetectionOnly => Some(format!(
            "# XGO Panel WAF (ModSecurity + OWASP CRS) — chế độ CHỈ GHI LOG\nmodsecurity on;\nmodsecurity_rules_file {};\nmodsecurity_rules 'SecRuleEngine DetectionOnly';\n",
            WAF_MAIN_CONF
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nft_ruleset_always_keeps_ssh_open_and_drops_by_default() {
        let mut st = NftState::default();
        st.tcp.insert(8443);
        st.udp.insert(51820);
        st.blocked.insert("203.0.113.9".into());
        st.blocked.insert("2001:db8::/32".into());
        let rules = render_nft_ruleset(&st, &[2222]);
        assert!(rules.contains("policy drop"));
        assert!(rules.contains("tcp dport { 2222, 8443 } accept"));
        assert!(rules.contains("udp dport { 51820 } accept"));
        assert!(rules.contains("elements = { 203.0.113.9 }"));
        assert!(rules.contains("elements = { 2001:db8::/32 }"));
        assert!(rules.starts_with("# Được sinh tự động"));
        // Bảng được thay thế nguyên tử trong 1 lần `nft -f`
        assert!(rules.contains("table inet xgo\ndelete table inet xgo\n"));
    }

    #[test]
    fn waf_conf_modes() {
        assert!(render_site_waf_conf(mpn_protocol::WafMode::Off).is_none());
        let on = render_site_waf_conf(mpn_protocol::WafMode::On).unwrap();
        assert!(on.contains("modsecurity on;") && !on.contains("DetectionOnly"));
        let det = render_site_waf_conf(mpn_protocol::WafMode::DetectionOnly).unwrap();
        assert!(det.contains("SecRuleEngine DetectionOnly"));
    }
}
