use super::host_key::{known_hosts, validate};
use super::{SourceConnection, SourcePanel, READER};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    process::{ExitCode, Stdio},
    time::Duration,
};
use tempfile::TempDir;
use tokio::{
    io::AsyncWriteExt,
    net::UnixListener,
    process::{Child, ChildStdout, Command},
    task::JoinHandle,
    time::timeout,
};
use zeroize::Zeroizing;

const SOCKET_ENV: &str = "RUSTPANEL_IMPORT_ASKPASS_SOCKET";

pub fn serve_askpass() -> Option<ExitCode> {
    let path = std::env::var_os(SOCKET_ENV)?;
    let send = || -> std::io::Result<()> {
        let socket = UnixStream::connect(path)?;
        socket.set_read_timeout(Some(Duration::from_secs(8)))?;
        let mut password = Zeroizing::new(Vec::new());
        socket.take(4098).read_to_end(&mut password)?;
        if password.is_empty() || password.len() > 4096 {
            return Err(std::io::Error::other("password unavailable"));
        }
        let mut out = std::io::stdout().lock();
        out.write_all(&password)?;
        out.write_all(b"\n")?;
        out.flush()
    };
    Some(if send().is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

pub(crate) struct Remote {
    child: Child,
    askpass: JoinHandle<()>,
    _scratch: TempDir,
}

impl Drop for Remote {
    fn drop(&mut self) {
        self.askpass.abort();
    }
}

impl Remote {
    pub async fn open(
        conn: &SourceConnection,
        panel: SourcePanel,
        domain: Option<&str>,
    ) -> Result<Self, String> {
        validate(conn)?;
        let scratch = tempfile::Builder::new()
            .prefix("rp-import-")
            .tempdir()
            .map_err(|_| "Cannot create private SSH workspace")?;
        fs::set_permissions(scratch.path(), fs::Permissions::from_mode(0o700))
            .map_err(|_| "Không thiết lập được quyền riêng tư cho thư mục SSH.")?;
        let pinned = known_hosts(conn, &scratch).await?;
        let socket = scratch.path().join("askpass.sock");
        let listener =
            UnixListener::bind(&socket).map_err(|_| "Cannot prepare private SSH authentication")?;
        let pass = conn.password.clone();
        let mut cmd = Command::new("/usr/bin/ssh");
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DISPLAY", ":rustpanel")
            .env(
                "SSH_ASKPASS",
                std::env::current_exe().map_err(|_| "Cannot start SSH password helper")?,
            )
            .env(SOCKET_ENV, &socket)
            .args([
                "-F",
                "/dev/null",
                "-T",
                "-x",
                "-a",
                "-o",
                "ConnectTimeout=10",
                "-o",
                "BatchMode=no",
                "-o",
                "HostKeyAlgorithms=ssh-ed25519",
                "-o",
                "HostKeyAlias=rustpanel-import-source",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "GlobalKnownHostsFile=/dev/null",
                "-o",
                "PreferredAuthentications=password",
                "-o",
                "NumberOfPasswordPrompts=1",
                "-o",
                "PasswordAuthentication=yes",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "ClearAllForwardings=yes",
                "-o",
                "ServerAliveInterval=15",
                "-o",
                "ServerAliveCountMax=3",
                "-o",
            ])
            .arg(format!("UserKnownHostsFile={}", pinned.display()))
            .args([
                "-p",
                &conn.port.to_string(),
                "-l",
                "root",
                "--",
                &conn.host.to_string(),
            ])
            .args([
                "/usr/bin/python3",
                "-IB",
                "-",
                if domain.is_some() {
                    "export"
                } else {
                    "inventory"
                },
                panel.argument(),
            ]);
        if let Some(selected) = domain {
            cmd.arg(selected);
        } // Prevalidated DNS labels, no shell syntax.
        let child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| "Không khởi động được OpenSSH trên VPS chạy RustPanel.")?;
        let askpass = tokio::spawn(async move {
            if let Ok(Ok((mut client, _))) =
                timeout(Duration::from_secs(25), listener.accept()).await
            {
                let _ = client.write_all(pass.as_bytes()).await;
            }
        });
        let mut remote = Self {
            child,
            askpass,
            _scratch: scratch,
        };
        let mut stdin = remote.child.stdin.take().ok_or("SSH stdin unavailable")?;
        let sent = stdin.write_all(READER.as_bytes()).await;
        drop(stdin);
        if sent.is_err() {
            remote.finish().await?;
            return Err("Cannot send read-only import adapter to the source".into());
        }
        Ok(remote)
    }

    pub fn stdout(&mut self) -> Result<ChildStdout, String> {
        self.child
            .stdout
            .take()
            .ok_or_else(|| "SSH stdout unavailable".into())
    }

    pub async fn finish(&mut self) -> Result<(), String> {
        let status = self
            .child
            .wait()
            .await
            .map_err(|_| "Cannot wait for source SSH")?;
        if status.success() {
            return Ok(());
        }
        let message=match status.code() {
            Some(31)=>"Không đọc được danh sách website và cơ sở dữ liệu. Hãy kiểm tra loại panel và cấu hình trên VPS nguồn.",
            Some(32)=>"Website nguồn đã thay đổi hoặc có đường dẫn, liên kết tệp hay cấu hình chưa được hỗ trợ.",
            Some(33)=>"Không sao lưu được cơ sở dữ liệu nguồn. Hãy kiểm tra tài khoản MySQL cục bộ và công cụ mariadb-dump hoặc mysqldump.",
            Some(34)=>"Dữ liệu nguồn vượt giới hạn dung lượng, độ dài tên tệp hoặc số lượng đối tượng.",
            Some(35)=>"Tên miền đã chọn không còn trên VPS nguồn hoặc có mục cần xử lý trước khi chuyển.",
            Some(36)=>"Cơ sở dữ liệu có bảng ngoài InnoDB, tên không hỗ trợ, view, trigger, event hoặc thủ tục cần chuyển riêng.",
            Some(37)=>"Thư mục website có thông tin đăng nhập, bản sao cơ sở dữ liệu hoặc mã cần môi trường chạy khác.",
            Some(127)=>"Cần có /usr/bin/python3 trên VPS nguồn.",
            Some(255)=>"Không kết nối hoặc đăng nhập được SSH. Kiểm tra IP, cổng và mật khẩu root trên VPS nguồn.",
            _=>"VPS nguồn chưa hoàn tất việc xuất dữ liệu.",
        };
        Err(message.into())
    }
}
