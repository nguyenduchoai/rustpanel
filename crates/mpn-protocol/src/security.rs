//! Kiểu dữ liệu & kiểm tra an toàn cho các thao tác bảo mật trên VPS:
//! Tường lửa (ufw / firewalld / nftables), fail2ban, quét mã độc (ClamAV / maldet) và WAF (ModSecurity + OWASP CRS).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Trạng thái bảo mật tổng quan của VPS (Agent gửi kèm telemetry, không cần quyền root).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SecurityPosture {
    /// `ufw` | `firewalld` | `nftables` | `none`
    pub firewall_backend: String,
    pub firewall_active: bool,
    pub fail2ban_active: bool,
    pub clamav_installed: bool,
    pub clamav_db_updater_active: bool,
    pub maldet_installed: bool,
    pub waf_available: bool,
    pub nginx_rate_limit_enabled: bool,
    pub malware_scan_timer_active: bool,
    pub last_malware_scan: Option<MalwareScanSummary>,
    pub checked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct MalwareScanSummary {
    pub finished_at: String,
    pub scanned_files: u64,
    pub infected_files: u64,
    pub quarantined: Vec<String>,
    pub engine: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FirewallProto {
    Tcp,
    Udp,
}

impl FirewallProto {
    pub fn as_str(&self) -> &'static str {
        match self {
            FirewallProto::Tcp => "tcp",
            FirewallProto::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MalwareScanScope {
    /// Thư mục website: `/home/*/www`, `/opt/mpn/sites`
    Sites,
    /// Toàn bộ `/home`, `/opt/mpn`, `/var/www`, `/tmp`, `/var/tmp`, `/dev/shm`
    Full,
}

impl MalwareScanScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            MalwareScanScope::Sites => "sites",
            MalwareScanScope::Full => "full",
        }
    }
}

/// Lệnh bảo mật được Cloud gửi xuống Agent → chuyển tiếp tới `mpn-root` (đã kiểm tra lại tại root helper).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SecurityOp {
    /// Tổng hợp toàn bộ: tường lửa, fail2ban, báo cáo mã độc, WAF
    Overview,
    FirewallAllowPort { port: u16, proto: FirewallProto },
    FirewallRemovePort { port: u16, proto: FirewallProto },
    FirewallBlockIp { ip: String },
    FirewallUnblockIp { ip: String },
    Fail2banUnban { jail: String, ip: String },
    MalwareScanStart { scope: MalwareScanScope },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecurityOpError {
    #[error("Port không hợp lệ: {0}")]
    InvalidPort(u16),
    #[error("Địa chỉ IP không hợp lệ: {0}")]
    InvalidIp(String),
    #[error("Không được chặn địa chỉ loopback / không xác định: {0}")]
    ForbiddenIp(String),
    #[error("Tên jail fail2ban không hợp lệ: {0}")]
    InvalidJail(String),
}

impl SecurityOp {
    /// Kiểm tra tham số trước khi thực thi (chạy cả ở Cloud lẫn tại `mpn-root`).
    pub fn validate(&self) -> Result<(), SecurityOpError> {
        match self {
            SecurityOp::Overview | SecurityOp::MalwareScanStart { .. } => Ok(()),
            SecurityOp::FirewallAllowPort { port, .. } | SecurityOp::FirewallRemovePort { port, .. } => {
                if *port == 0 {
                    Err(SecurityOpError::InvalidPort(*port))
                } else {
                    Ok(())
                }
            }
            SecurityOp::FirewallBlockIp { ip } | SecurityOp::FirewallUnblockIp { ip } => {
                let parsed = parse_ip_or_cidr(ip)?;
                if matches!(self, SecurityOp::FirewallBlockIp { .. })
                    && (parsed.is_loopback() || parsed.is_unspecified())
                {
                    return Err(SecurityOpError::ForbiddenIp(ip.clone()));
                }
                Ok(())
            }
            SecurityOp::Fail2banUnban { jail, ip } => {
                if !is_valid_jail_name(jail) {
                    return Err(SecurityOpError::InvalidJail(jail.clone()));
                }
                ip.parse::<IpAddr>()
                    .map(|_| ())
                    .map_err(|_| SecurityOpError::InvalidIp(ip.clone()))
            }
        }
    }
}

/// Chấp nhận `1.2.3.4`, `2001:db8::1` hoặc CIDR `1.2.3.0/24` (prefix hợp lệ). Trả về địa chỉ mạng.
pub fn parse_ip_or_cidr(raw: &str) -> Result<IpAddr, SecurityOpError> {
    let raw = raw.trim();
    let (addr_part, prefix) = match raw.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (raw, None),
    };
    let addr: IpAddr = addr_part
        .parse()
        .map_err(|_| SecurityOpError::InvalidIp(raw.to_string()))?;
    if let Some(p) = prefix {
        let bits: u8 = p
            .parse()
            .map_err(|_| SecurityOpError::InvalidIp(raw.to_string()))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if bits == 0 || bits > max {
            return Err(SecurityOpError::InvalidIp(raw.to_string()));
        }
    }
    Ok(addr)
}

pub fn is_valid_jail_name(jail: &str) -> bool {
    !jail.is_empty()
        && jail.len() <= 48
        && jail
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_security_op_validation() {
        assert!(SecurityOp::FirewallAllowPort { port: 8443, proto: FirewallProto::Tcp }
            .validate()
            .is_ok());
        assert!(SecurityOp::FirewallAllowPort { port: 0, proto: FirewallProto::Tcp }
            .validate()
            .is_err());
        assert!(SecurityOp::FirewallBlockIp { ip: "203.0.113.7".into() }.validate().is_ok());
        assert!(SecurityOp::FirewallBlockIp { ip: "203.0.113.0/24".into() }.validate().is_ok());
        assert!(SecurityOp::FirewallBlockIp { ip: "127.0.0.1".into() }.validate().is_err());
        assert!(SecurityOp::FirewallBlockIp { ip: "1.2.3.4; rm -rf /".into() }.validate().is_err());
        assert!(SecurityOp::FirewallBlockIp { ip: "10.0.0.0/33".into() }.validate().is_err());
        assert!(SecurityOp::Fail2banUnban { jail: "sshd".into(), ip: "198.51.100.2".into() }
            .validate()
            .is_ok());
        assert!(SecurityOp::Fail2banUnban { jail: "sshd;id".into(), ip: "198.51.100.2".into() }
            .validate()
            .is_err());
    }
}
