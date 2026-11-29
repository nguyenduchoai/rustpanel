//! Client gọi `mpn-root` qua Unix Socket (dùng bởi `mpn-agent` chạy bằng user thường).

use mpn_protocol::{RootRequest, RootResponse};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

pub fn default_root_socket() -> String {
    std::env::var("MPN_ROOT_SOCKET").unwrap_or_else(|_| "/run/mpn/root.sock".to_string())
}

pub fn root_helper_available(sock: &str) -> bool {
    Path::new(sock).exists()
}

pub async fn call_root(sock: &str, req: &RootRequest, timeout: Duration) -> Result<RootResponse, String> {
    let fut = async {
        let mut stream = UnixStream::connect(sock)
            .await
            .map_err(|e| format!("Không kết nối được mpn-root ({}): {}", sock, e))?;
        let payload = serde_json::to_string(req).map_err(|e| e.to_string())?;
        stream
            .write_all(format!("{}\n", payload).as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.map_err(|e| e.to_string())?;
        serde_json::from_str::<RootResponse>(line.trim())
            .map_err(|e| format!("Phản hồi mpn-root không hợp lệ: {}", e))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| "Hết thời gian chờ mpn-root".to_string())?
}
