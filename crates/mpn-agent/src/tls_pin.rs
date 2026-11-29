//! Cấu hình TLS cho kết nối Agent → Cloud (`wss://`):
//! - Mặc định: xác thực chuỗi chứng chỉ bằng Mozilla root store (webpki-roots) + kiểm tra hostname.
//! - Tuỳ chọn ghim chứng chỉ (`MPN_CLOUD_CERT_SHA256`): ngoài xác thực chuẩn, SHA-256 của chứng chỉ
//!   lá phải khớp mã ghim → chống MITM kể cả khi một CA bị xâm phạm.
//! - `MPN_CLOUD_PIN_ONLY=1`: chỉ so mã ghim (dùng cho Cloud tự ký chứng chỉ nội bộ).

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[derive(Debug)]
pub struct PinnedCertVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    pin: [u8; 32],
    pin_only: bool,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if !self.pin_only {
            self.inner
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        }
        if cert_matches_pin(end_entity.as_ref(), &self.pin) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(
                "Chứng chỉ TLS của Cloud không khớp mã ghim MPN_CLOUD_CERT_SHA256 (nghi ngờ MITM)".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub fn cert_matches_pin(der: &[u8], pin: &[u8; 32]) -> bool {
    let digest = Sha256::digest(der);
    // so sánh hằng thời gian
    digest
        .iter()
        .zip(pin.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// Chấp nhận `ab:cd:...` (openssl -fingerprint), `sha256:abcd...` hoặc hex liền.
pub fn parse_pin(raw: &str) -> Result<[u8; 32], String> {
    let cleaned: String = raw
        .trim()
        .trim_start_matches("sha256:")
        .trim_start_matches("SHA256:")
        .chars()
        .filter(|c| *c != ':')
        .collect();
    let bytes = hex::decode(&cleaned).map_err(|_| "MPN_CLOUD_CERT_SHA256 không phải hex hợp lệ".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "MPN_CLOUD_CERT_SHA256 phải dài đúng 32 byte (64 ký tự hex)".to_string())
}

pub fn build_client_config(pin: Option<[u8; 32]>, pin_only: bool) -> Result<rustls::ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let roots = Arc::new(roots);
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    match pin {
        None => Ok(builder.with_root_certificates(roots).with_no_client_auth()),
        Some(pin) => {
            let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider)
                .build()
                .map_err(|e| e.to_string())?;
            Ok(builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier { inner, pin, pin_only }))
                .with_no_client_auth())
        }
    }
}

/// Chỉ cho phép `ws://` (không mã hoá) khi kết nối tới chính máy này hoặc bật cờ dev rõ ràng.
pub fn check_cloud_ws_url(url: &str, allow_insecure: bool) -> Result<(), String> {
    let lower = url.trim().to_ascii_lowercase();
    if lower.starts_with("wss://") {
        return Ok(());
    }
    if let Some(rest) = lower.strip_prefix("ws://") {
        let host = rest.split(['/', '?']).next().unwrap_or("");
        let host_only = if host.starts_with('[') {
            host.split(']').next().map(|h| format!("{}]", h)).unwrap_or_default()
        } else {
            host.split(':').next().unwrap_or("").to_string()
        };
        if matches!(host_only.as_str(), "127.0.0.1" | "localhost" | "[::1]") || allow_insecure {
            return Ok(());
        }
        return Err(format!(
            "Từ chối kết nối không mã hoá `{}` — hãy dùng wss:// (hoặc đặt MPN_ALLOW_INSECURE_WS=1 cho môi trường thử nghiệm)",
            url
        ));
    }
    Err(format!("URL Cloud không hợp lệ (cần wss://): {}", url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_url_policy() {
        assert!(check_cloud_ws_url("wss://cloud.xgo.com.vn/api/tunnel/ws", false).is_ok());
        assert!(check_cloud_ws_url("ws://127.0.0.1:3880/api/tunnel/ws", false).is_ok());
        assert!(check_cloud_ws_url("ws://localhost:3880/x", false).is_ok());
        assert!(check_cloud_ws_url("ws://cloud.xgo.com.vn/api/tunnel/ws", false).is_err());
        assert!(check_cloud_ws_url("ws://127.0.0.1.evil.com/x", false).is_err());
        assert!(check_cloud_ws_url("ws://cloud.xgo.com.vn/api/tunnel/ws", true).is_ok());
        assert!(check_cloud_ws_url("http://x", false).is_err());
    }

    #[test]
    fn pin_parsing_and_matching() {
        let der = b"fake-certificate-der";
        let digest = Sha256::digest(der);
        let hex_pin = hex::encode(digest);
        let colon_pin = digest.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(":");
        let p1 = parse_pin(&hex_pin).unwrap();
        let p2 = parse_pin(&colon_pin).unwrap();
        assert_eq!(p1, p2);
        assert!(cert_matches_pin(der, &p1));
        assert!(!cert_matches_pin(b"other", &p1));
        assert!(parse_pin("abcd").is_err());
        assert!(build_client_config(Some(p1), false).is_ok());
        assert!(build_client_config(None, false).is_ok());
    }
}
