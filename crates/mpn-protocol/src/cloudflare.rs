//! Cloudflare Tunnel (`cloudflared`) protocol operations & strict validation
//! for exposing home-network / behind-NAT servers without port forwarding.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CloudflareTunnelOp {
    /// Inspect `cloudflared` install status, systemd service state, active mode, and public URL.
    Status,
    /// Download & install official `cloudflared` binary for host architecture (`x86_64` / `aarch64`).
    Install,
    /// Configure & start a persistent Named Tunnel using a Cloudflare Zero Trust token (`0600` env file).
    ConfigureToken {
        token: String,
        #[serde(default)]
        panel_hostname: Option<String>,
    },
    /// Start an instant TryCloudflare Quick Tunnel targeting a strictly loopback local URL.
    StartQuick { target_url: String },
    /// Stop and disable the managed `rustpanel-cloudflared.service` tunnel.
    Stop,
    /// Read bounded, secret-redacted logs from `rustpanel-cloudflared.service`.
    Logs {
        #[serde(default = "default_tunnel_log_tail")]
        tail: usize,
    },
}

fn default_tunnel_log_tail() -> usize {
    80
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CloudflareTunnelStatus {
    pub installed: bool,
    pub binary_path: Option<String>,
    pub version: Option<String>,
    pub service_active: bool,
    pub service_state: String,
    /// `"none" | "token" | "quick"`
    pub mode: String,
    pub has_token: bool,
    pub panel_hostname: Option<String>,
    pub quick_target_url: Option<String>,
    pub public_url: Option<String>,
}

pub fn is_valid_tunnel_token(token: &str) -> bool {
    let t = token.trim();
    t.len() >= 20
        && t.len() <= 2048
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=' | b'.'))
}

pub fn is_valid_tunnel_hostname(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.');
    if h.is_empty() || h.len() > 253 || !h.contains('.') {
        return false;
    }
    h.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Strictly permit only loopback targets (`http://127.0.0.1[:port]` or `https://127.0.0.1[:port]`)
/// so Cloudflare Quick Tunnel can never be abused to proxy arbitrary LAN/cloud metadata IPs.
pub fn validate_quick_target_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else {
        return Err("Đích Quick Tunnel phải bắt đầu bằng http://127.0.0.1 hoặc https://127.0.0.1.".into());
    };
    if rest.contains('/') || rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return Err("Đích Quick Tunnel không được chứa đường dẫn hoặc tham số.".into());
    }
    let (host, port) = match rest.split_once(':') {
        Some((h, p)) => {
            let parsed_port: u16 = p
                .parse()
                .map_err(|_| "Cổng đích Quick Tunnel không hợp lệ (1-65535).".to_string())?;
            if parsed_port == 0 {
                return Err("Cổng đích Quick Tunnel phải từ 1 đến 65535.".into());
            }
            (h, Some(parsed_port))
        }
        None => (rest, None),
    };
    if !matches!(host, "127.0.0.1" | "localhost") {
        return Err("Đích Quick Tunnel chỉ cho phép 127.0.0.1 hoặc localhost trên máy chủ này.".into());
    }
    match port {
        Some(p) => Ok(format!("{scheme}://127.0.0.1:{p}")),
        None => Ok(format!("{scheme}://127.0.0.1")),
    }
}

impl CloudflareTunnelOp {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Status | Self::Install | Self::Stop => Ok(()),
            Self::ConfigureToken {
                token,
                panel_hostname,
            } => {
                if !is_valid_tunnel_token(token) {
                    return Err("Cloudflare Tunnel Token không hợp lệ (cần token từ Zero Trust Dashboard).".into());
                }
                if let Some(host) = panel_hostname.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    if !is_valid_tunnel_hostname(host) {
                        return Err("Tên miền Panel không hợp lệ (vd: panel.tenmien.com).".into());
                    }
                }
                Ok(())
            }
            Self::StartQuick { target_url } => {
                validate_quick_target_url(target_url)?;
                Ok(())
            }
            Self::Logs { tail } => {
                if *tail == 0 || *tail > 500 {
                    return Err("Số dòng nhật ký phải từ 1 đến 500.".into());
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_quick_targets_and_blocks_ssrf() {
        assert_eq!(
            validate_quick_target_url("https://127.0.0.1:443/").unwrap(),
            "https://127.0.0.1:443"
        );
        assert_eq!(
            validate_quick_target_url("http://localhost:3000").unwrap(),
            "http://127.0.0.1:3000"
        );
        assert!(validate_quick_target_url("http://169.254.169.254").is_err());
        assert!(validate_quick_target_url("http://192.168.1.1:80").is_err());
        assert!(validate_quick_target_url("http://127.0.0.1:80/admin").is_err());
        assert!(validate_quick_target_url("ftp://127.0.0.1:21").is_err());
    }

    #[test]
    fn validates_tokens_and_hostnames() {
        assert!(is_valid_tunnel_token("eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJhYmNkZWZnaCJ9"));
        assert!(!is_valid_tunnel_token("short"));
        assert!(!is_valid_tunnel_token("eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJhYmNk;rm -rf /"));
        assert!(is_valid_tunnel_hostname("panel.home.example.com"));
        assert!(!is_valid_tunnel_hostname("localhost"));
        assert!(!is_valid_tunnel_hostname("bad host.com"));
    }
}
