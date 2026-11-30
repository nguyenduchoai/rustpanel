//! Hold MariaDB's DDL stage on a dedicated connection while the dump opens a
//! consistent InnoDB transaction. Ordinary reads and writes continue.
use super::super::containers::Project;
use super::tree::{private_file, Space};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

const ROOT_CLIENT: &str = r#"
set -eu
umask 077
cfg=$(mktemp /dev/shm/rustpanel-dump.XXXXXXXX)
trap 'rm -f "$cfg"' EXIT
{ printf '[client]\nuser=root\nprotocol=socket\npassword='; cat /run/secrets/root-password; printf '\n'; } >"$cfg"
exec 3<"$cfg"
rm -f "$cfg"
trap - EXIT
program=$1
shift
exec "$program" --defaults-file=/proc/self/fd/3 "$@"
"#;
const BEGIN: &str = "SET SESSION lock_wait_timeout=25;
BACKUP STAGE START;
BACKUP STAGE BLOCK_DDL;
SELECT IF(
 EXISTS(SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA='app')
 AND NOT EXISTS(SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA='app' AND (TABLE_TYPE<>'BASE TABLE' OR ENGINE<>'InnoDB' OR ENGINE IS NULL))
 AND NOT EXISTS(SELECT 1 FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='app')
 AND NOT EXISTS(SELECT 1 FROM information_schema.EVENTS WHERE EVENT_SCHEMA='app')
 AND NOT EXISTS(SELECT 1 FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='app'),
 'RUSTPANEL_READY', 'RUSTPANEL_UNSUPPORTED');\n";

fn client(project: &Project<'_>, args: &[&str]) -> Command {
    let mut cmd = project.cmd(&[
        "exec",
        "-T",
        "--user",
        "mysql",
        "db",
        "sh",
        "-c",
        ROOT_CLIENT,
        "rustpanel-backup",
    ]);
    cmd.args(args).stderr(Stdio::null());
    cmd
}

struct DdlGuard {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}
impl DdlGuard {
    fn open(project: &Project<'_>) -> Result<Self, String> {
        let mut cmd = client(
            project,
            &[
                "mariadb",
                "--batch",
                "--skip-column-names",
                "--unbuffered",
                "--raw",
                "--skip-reconnect",
                "app",
            ],
        );
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| "Không mở được kết nối bảo vệ cấu trúc MariaDB.")?;
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut guard = Self {
            child,
            input,
            output,
        };
        guard.send(BEGIN)?;
        let mut reply = String::new();
        guard
            .output
            .by_ref()
            .take(128)
            .read_line(&mut reply)
            .map_err(|_| "Không đọc được trạng thái MariaDB.")?;
        match reply.trim() {
            "RUSTPANEL_READY"=>Ok(guard),
            "RUSTPANEL_UNSUPPORTED"=>Err("Backup WordPress hỗ trợ các bảng InnoDB. Database có bảng khác loại, view, trigger, routine hoặc event cần quy trình sao lưu riêng.".into()),
            _=>Err("MariaDB chưa xác nhận khóa DDL và phạm vi database app.".into()),
        }
    }
    fn send(&mut self, sql: &str) -> Result<(), String> {
        let input = self.input.as_mut().ok_or("Mất phiên bảo vệ MariaDB.")?;
        input
            .write_all(sql.as_bytes())
            .and_then(|()| input.flush())
            .map_err(|_| "Mất phiên bảo vệ MariaDB.".into())
    }
    fn finish(mut self) -> Result<(), String> {
        self.send("BACKUP STAGE END;\nSELECT 'RUSTPANEL_DONE';\n")?;
        self.input.take();
        let mut reply = String::new();
        self.output
            .by_ref()
            .take(128)
            .read_line(&mut reply)
            .map_err(|_| "Mất phiên bảo vệ MariaDB.")?;
        if reply.trim() != "RUSTPANEL_DONE" || !self.child.wait().is_ok_and(|s| s.success()) {
            return Err("Mất phiên bảo vệ MariaDB trong khi sao lưu.".into());
        }
        Ok(())
    }
}
impl Drop for DdlGuard {
    fn drop(&mut self) {
        // Closing stdin closes the connection and releases its backup stage even
        // when dumping, reading the marker or writing the staging file fails.
        self.input.take();
        let _ = self.child.wait();
    }
}

pub(super) fn dump(project: &Project<'_>, target: &Path, space: &mut Space) -> Result<(), String> {
    let mut file = private_file(target).map_err(|e| e.to_string())?;
    let guard = DdlGuard::open(project)?;
    let mut child = client(
        project,
        &[
            "mariadb-dump",
            "--single-transaction",
            "--quick",
            "--hex-blob",
            "--no-tablespaces",
            "--skip-lock-tables",
            "--skip-add-locks",
            "--skip-add-drop-table",
            "--skip-triggers",
            "--skip-comments",
            "--default-character-set=utf8mb4",
            "app",
        ],
    )
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .spawn()
    .map_err(|_| "Không khởi chạy được mariadb-dump.")?;
    let copy = space.stream(&mut child.stdout.take().unwrap(), &mut file);
    if copy.is_err() {
        let _ = child.kill();
    }
    let status = child
        .wait()
        .map_err(|_| "Không xác minh được kết quả mariadb-dump.")?;
    if !status.success() || !copy.is_ok_and(|len| len > 0) {
        return Err("Bản dump MariaDB chưa hoàn tất. Kiểm tra kết nối và dung lượng trống.".into());
    }
    guard.finish()?;
    file.sync_all().map_err(|e| e.to_string())
}
