use super::SourceConnection;
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use sha2::{Digest, Sha256};
use std::{fs, net::IpAddr, process::Stdio, time::Duration};
use tempfile::TempDir;
use tokio::{process::Command, time::timeout};

pub(super) fn validate(conn: &SourceConnection) -> Result<(), String> {
    let invalid_ip = match conn.host {
        IpAddr::V4(ip) => {
            ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() || ip.is_link_local()
        }
        IpAddr::V6(ip) => {
            ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
                || ip.to_ipv4_mapped().is_some()
        }
    };
    if invalid_ip || conn.port == 0 {
        return Err("Nhập địa chỉ IP và cổng SSH hợp lệ của VPS nguồn.".into());
    }
    if conn.password.is_empty()
        || conn.password.len() > 4096
        || conn.password.contains(['\r', '\n', '\0'])
    {
        return Err("Nhập mật khẩu SSH hợp lệ của tài khoản root trên VPS nguồn.".into());
    }
    let Ok(fp) = STANDARD_NO_PAD.decode(conn.fingerprint.strip_prefix("SHA256:").unwrap_or(""))
    else {
        return Err("Nhập dấu vân tay SHA256 của khóa SSH ED25519 trên VPS nguồn.".into());
    };
    if fp.len() != 32 {
        return Err("Dấu vân tay SSH không hợp lệ.".into());
    }
    Ok(())
}

pub(super) async fn known_hosts(
    conn: &SourceConnection,
    scratch: &TempDir,
) -> Result<std::path::PathBuf, String> {
    let mut scan = Command::new("/usr/bin/ssh-keyscan");
    scan.env_clear()
        .args(["-T", "6", "-t", "ed25519", "-p"])
        .arg(conn.port.to_string())
        .arg(conn.host.to_string())
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output = timeout(Duration::from_secs(10), scan.output())
        .await
        .map_err(|_| "Đã hết thời gian kết nối SSH tới VPS nguồn.")?
        .map_err(|_| "Cần cài OpenSSH client trên VPS chạy RustPanel.")?;
    if !output.status.success() || output.stdout.len() > 8192 {
        return Err("Không đọc được khóa SSH ED25519 của VPS nguồn.".into());
    }
    let text = std::str::from_utf8(&output.stdout)
        .map_err(|_| "Khóa SSH mà VPS nguồn trả về không hợp lệ.")?;
    for line in text.lines() {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if fields.len() != 3 || fields[1] != "ssh-ed25519" {
            continue;
        }
        let key = STANDARD
            .decode(fields[2])
            .map_err(|_| "Khóa SSH mà VPS nguồn trả về không hợp lệ.")?;
        if key.len() != 51 {
            continue;
        }
        if format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(key))) == conn.fingerprint {
            let path = scratch.path().join("known_hosts");
            fs::write(
                &path,
                format!("rustpanel-import-source ssh-ed25519 {}\n", fields[2]),
            )
            .map_err(|_| "Cannot pin the verified source SSH key")?;
            return Ok(path);
        }
    }
    Err("Dấu vân tay SSH không khớp. Hãy đối chiếu khóa ED25519 tại console của VPS nguồn.".into())
}
