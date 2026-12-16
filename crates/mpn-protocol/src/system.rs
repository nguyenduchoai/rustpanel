use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub user: String,
    pub cpu_percent: f32,
    pub mem_percent: f32,
    pub rss_mb: f32,
    pub command: String,
    pub protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SshKeyEntry {
    pub index: usize,
    pub key_type: String,
    pub comment: String,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SshConfigSummary {
    pub port: u16,
    pub password_auth: bool,
    pub permit_root_login: String,
    pub keys: Vec<SshKeyEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SwapSummary {
    pub total_mb: u64,
    pub used_mb: u64,
    pub swapfile_active: bool,
    pub swappiness: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SystemOverview {
    pub hostname: String,
    pub timezone: String,
    pub load_avg: [f32; 3],
    pub swap: SwapSummary,
    pub ssh: SshConfigSummary,
    pub processes: Vec<ProcessInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SystemOp {
    Overview,
    ListProcesses,
    KillProcess {
        pid: u32,
    },
    ConfigureSwap {
        size_mb: u32,
    },
    SetTimezone {
        timezone: String,
    },
    AddSshKey {
        public_key: String,
    },
    RemoveSshKey {
        index: usize,
    },
    UpdateSshConfig {
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        password_auth: Option<bool>,
    },
    SelfUpdatePanel {
        target_version: String,
    },
}

pub fn is_valid_timezone(tz: &str) -> bool {
    let tz = tz.trim();
    if tz.is_empty() || tz.len() > 64 || tz.starts_with('/') || tz.ends_with('/') || tz.contains("..") {
        return false;
    }
    let parts: Vec<&str> = tz.split('/').collect();
    if parts.is_empty() || parts.len() > 3 {
        return false;
    }
    parts.iter().all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
    })
}

pub fn is_valid_ssh_public_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 || trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0') {
        return false;
    }
    let mut parts = trimmed.split_whitespace();
    let Some(algo) = parts.next() else {
        return false;
    };
    let Some(blob) = parts.next() else {
        return false;
    };
    matches!(
        algo,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
    ) && blob.len() >= 32
        && blob
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

pub fn is_valid_release_tag(tag: &str) -> bool {
    let Some(rest) = tag.trim().strip_prefix('v') else {
        return false;
    };
    let parts: Vec<&str> = rest.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
}

impl SystemOp {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            SystemOp::Overview | SystemOp::ListProcesses => Ok(()),
            SystemOp::KillProcess { pid } => {
                if *pid <= 1 {
                    return Err("Không được dừng tiến trình PID <= 1.".into());
                }
                Ok(())
            }
            SystemOp::ConfigureSwap { size_mb } => {
                if *size_mb != 0 && !(256..=16384).contains(size_mb) {
                    return Err("Dung lượng Swap phải là 0 (tắt) hoặc từ 256 đến 16384 MiB.".into());
                }
                Ok(())
            }
            SystemOp::SetTimezone { timezone } => {
                if !is_valid_timezone(timezone) {
                    return Err("Tên múi giờ IANA không hợp lệ (vd: Asia/Ho_Chi_Minh, UTC).".into());
                }
                Ok(())
            }
            SystemOp::AddSshKey { public_key } => {
                if !is_valid_ssh_public_key(public_key) {
                    return Err(
                        "Khoá SSH công khai không hợp lệ (cần bắt đầu bằng ssh-ed25519 / ssh-rsa / ecdsa-sha2-...)."
                            .into(),
                    );
                }
                Ok(())
            }
            SystemOp::RemoveSshKey { index } => {
                if *index > 1000 {
                    return Err("Chỉ số SSH key không hợp lệ.".into());
                }
                Ok(())
            }
            SystemOp::UpdateSshConfig {
                port,
                password_auth,
            } => {
                if port.is_none() && password_auth.is_none() {
                    return Err("Cần chỉ định ít nhất một thay đổi cấu hình SSH.".into());
                }
                if let Some(p) = port {
                    if *p != 22 && !(1024..=65535).contains(p) {
                        return Err("Cổng SSH phải là 22 hoặc trong khoảng 1024–65535.".into());
                    }
                    if matches!(*p, 80 | 443 | 3306 | 5432 | 6379 | 8443 | 27017) {
                        return Err("Cổng SSH bị trùng với dịch vụ web/database hệ thống.".into());
                    }
                }
                Ok(())
            }
            SystemOp::SelfUpdatePanel { target_version } => {
                if !is_valid_release_tag(target_version) {
                    return Err("Phiên bản phát hành không hợp lệ (cần định dạng vX.Y.Z, vd: v1.5.0).".into());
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
    fn validates_timezones_and_ssh_keys() {
        assert!(is_valid_timezone("Asia/Ho_Chi_Minh"));
        assert!(is_valid_timezone("UTC"));
        assert!(!is_valid_timezone("../etc/passwd"));
        assert!(!is_valid_timezone("/Asia/Ho_Chi_Minh"));

        assert!(is_valid_ssh_public_key(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl hoai@mac"
        ));
        assert!(!is_valid_ssh_public_key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\nsecond"));
        assert!(!is_valid_ssh_public_key("command=\"id\" ssh-ed25519 AAAA"));

        assert!(SystemOp::ConfigureSwap { size_mb: 2048 }.validate().is_ok());
        assert!(SystemOp::ConfigureSwap { size_mb: 0 }.validate().is_ok());
        assert!(SystemOp::ConfigureSwap { size_mb: 128 }.validate().is_err());
        assert!(SystemOp::UpdateSshConfig { port: Some(2222), password_auth: Some(false) }.validate().is_ok());
        assert!(SystemOp::UpdateSshConfig { port: Some(443), password_auth: None }.validate().is_err());
    }
}
