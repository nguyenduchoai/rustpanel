use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use uuid::Uuid;

#[test]
fn edits_are_private_and_acknowledged_after_the_write() {
    if mpn_agent::is_effective_root() {
        return;
    } // The worker deliberately refuses a privileged identity.
    let root = std::env::temp_dir().join(format!("mpn-site-file-{}", Uuid::new_v4()));
    fs::create_dir(&root).unwrap();
    let invoke = |action: &str, input: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mpn-agent"))
            .arg("site-file")
            .arg(action)
            .arg(&root)
            .args(["config/value.txt", "0600"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(result.status.success());
        result.stdout
    };
    invoke("write", b"first");
    invoke("write", b"updated");
    let file = root.join("config/value.txt");
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(invoke("read", &[]), b"updated");
    invoke("delete", &[]);
    assert!(!file.exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn stale_or_missing_environment_revision_preserves_live_content() {
    use sha2::{Digest, Sha256};
    if mpn_agent::is_effective_root() {
        return;
    }
    let root = std::env::temp_dir().join(format!("mpn-site-env-{}", Uuid::new_v4()));
    fs::create_dir(&root).unwrap();
    let write = |expected: &str, value: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mpn-agent"))
            .arg("site-file")
            .arg("write")
            .arg(&root)
            .args([".env", "0600", expected])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(value).unwrap();
        child.wait_with_output().unwrap().status.success()
    };
    let file = root.join(".env");
    assert!(write("absent", b"first"));
    assert!(!write("absent", b"second"));
    fs::write(&file, b"live value").unwrap();
    assert!(!write(&hex::encode(Sha256::digest(b"first")), b"second"));
    assert_eq!(fs::read(&file).unwrap(), b"live value");
    assert!(write(
        &hex::encode(Sha256::digest(b"live value")),
        b"second"
    ));
    assert_eq!(fs::read(&file).unwrap(), b"second");
    fs::remove_dir_all(root).unwrap();
}
