use crate::{http_error::ApiError, import_source::SourceSite};
use axum::http::StatusCode;
use mpn_protocol::{
    local_site, CodebaseConfig, IsolationEngine, RuntimeConfig, SiteConfig, SslMode,
};
use std::net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket};

pub(super) fn remote_ip(host: IpAddr) -> Result<IpAddr, ApiError> {
    let host = host.to_canonical();
    let supported = match host {
        IpAddr::V4(v) => {
            !v.is_link_local() && !v.is_broadcast() && v.octets()[0] != 0 && v.octets()[0] < 224
        }
        IpAddr::V6(v) => !v.is_unicast_link_local(),
    };
    if !supported
        || host.is_unspecified()
        || host.is_loopback()
        || host.is_multicast()
        || UdpSocket::bind((host, 0)).is_ok()
    {
        Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Chọn IP của một VPS nguồn khác máy RustPanel.",
        ))
    } else {
        Ok(host)
    }
}

pub(super) fn site(name: &str, item: &SourceSite, https: bool) -> Result<SiteConfig, ApiError> {
    let user = local_site::canonical_user(name);
    let mut hosts = vec![item.domain.clone()];
    for host in &item.aliases {
        if !hosts.contains(host) {
            hosts.push(host.clone());
        }
    }
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|l| l.local_addr())
        .map_err(|_| ApiError::internal())?
        .port();
    Ok(SiteConfig {
        name: name.to_owned(),
        root_dir: format!("/home/{user}/www"),
        system_user: user,
        hostnames: hosts,
        runtime: RuntimeConfig::Proxy {
            upstream_url: format!("http://127.0.0.1:{port}"),
            pass_websocket: false,
        },
        isolation: IsolationEngine::NativeSystemd,
        codebase: CodebaseConfig::default(),
        ssl_mode: if https {
            SslMode::LetsEncrypt
        } else {
            SslMode::None
        },
        speed_boost: false,
        custom_vhost: None,
        waf_mode: Default::default(),
        nginx_options: Default::default(),
    })
}
