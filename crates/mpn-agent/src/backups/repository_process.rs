use std::{
    io::Read,
    os::unix::process::CommandExt,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, TryRecvError},
    thread,
    time::{Duration, Instant},
};

const MAX_OUTPUT: u64 = 16 * 1024 * 1024;
const FAILURE: &str =
    "rustic chưa hoàn tất thao tác. Hãy kiểm tra kết nối, khóa và dung lượng của kho sao lưu.";

fn stop(child: &mut Child) {
    // An exited, reaped leader's PID may be reused for an unrelated process group.
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    // `process_group(0)` gives the tool and its transport children their own process group.
    unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
    let _ = child.wait();
}

pub(super) fn run(c: &mut Command, timeout: Duration) -> Result<Vec<u8>, String> {
    let mut child = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|_| FAILURE)?;
    let stdout = child.stdout.take().expect("piped stdout");
    // A blocking filesystem/network job may run for hours. Drain stdout while it runs and
    // bound both its memory and lifetime. Backend diagnostics can contain credentials.
    let (send, receive) = mpsc::sync_channel(1);
    let reader = thread::Builder::new()
        .name("rustic-output".into())
        .spawn(move || {
            let mut bytes = Vec::new();
            let result = stdout
                .take(MAX_OUTPUT + 1)
                .read_to_end(&mut bytes)
                .map(|_| bytes);
            let _ = send.send(result);
        });
    if reader.is_err() {
        stop(&mut child);
        return Err(FAILURE.into());
    }
    let start = Instant::now();
    let mut output = None;
    let result = loop {
        if start.elapsed() >= timeout {
            break Err("Kho sao lưu không phản hồi trong thời hạn của thao tác.".into());
        }
        if output.is_none() {
            match receive.try_recv() {
                Ok(Ok(bytes)) if bytes.len() as u64 <= MAX_OUTPUT => output = Some(bytes),
                Ok(Ok(_)) => break Err("Phản hồi của kho sao lưu quá lớn.".into()),
                Err(TryRecvError::Empty) => (),
                _ => break Err(FAILURE.into()),
            }
        }
        match child.try_wait() {
            Ok(Some(status)) if status.code() == Some(3) => {
                break Err("Bản sao chưa đầy đủ vì rustic không đọc được một số tệp.".into())
            }
            Ok(Some(status)) if !status.success() => break Err(FAILURE.into()),
            Ok(Some(_)) if output.is_some() => break Ok(output.take().unwrap()),
            Err(_) => break Err(FAILURE.into()),
            _ => thread::sleep(Duration::from_millis(50)),
        }
    };
    if result.is_err() {
        stop(&mut child);
    }
    result
}
