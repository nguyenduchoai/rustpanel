use super::*;
use serde_json::Value;
use std::{fs, os::unix::fs::PermissionsExt};

const PASSWORD: &str = "correct local passphrase";

#[test]
fn password_file_is_private_rotatable_and_strictly_parsed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("new-directory/account");
    assert!(Account::load(&path).is_err());
    assert!(set_password(&path, "admin", "short".as_bytes()).is_err());
    set_password(&path, "admin", format!("{PASSWORD}\r\n").as_bytes()).unwrap();
    let first = fs::read_to_string(&path).unwrap();
    assert!(!first.contains(PASSWORD));
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(Account::load(&path)
        .unwrap()
        .verify("admin", PASSWORD.as_bytes()));
    set_password(&path, "admin", "replacement passphrase".as_bytes()).unwrap();
    let rotated = Account::load(&path).unwrap();
    assert!(!rotated.verify("admin", PASSWORD.as_bytes()));
    assert!(rotated.verify("admin", b"replacement passphrase"));
    let salt = |body: &str| serde_json::from_str::<Value>(body).unwrap()["salt"].clone();
    assert_ne!(salt(&first), salt(&fs::read_to_string(&path).unwrap()));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Account::load(&path).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&path, "{}").unwrap();
    assert!(Account::load(&path).is_err());
}

#[test]
fn origin_setting_requires_a_canonical_https_authority() {
    let ipv6 = ManagementOrigin::parse("https://[2001:db8::1]:9443").unwrap();
    assert_eq!(ipv6.host, "2001:db8::1");
    assert_eq!(ipv6.port, 9443);
    for bad in [
        "http://192.0.2.10",
        "https://user@192.0.2.10",
        "https://192.0.2.10/panel",
        "https://192.0.2.10?x",
        "https://example.org:0",
    ] {
        assert!(ManagementOrigin::parse(bad).is_err());
    }
}

#[tokio::test]
async fn unix_upstream_is_exclusive_and_recovers_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("panel.sock");
    let (first, lock) = listener::bind(&path).await.unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o660
    );
    assert!(tokio::net::UnixStream::connect(&path).await.is_ok());
    assert!(listener::bind(&path).await.is_err());
    drop(first);
    drop(lock);
    let restarted = listener::bind(&path).await.unwrap();
    assert!(tokio::net::UnixStream::connect(&path).await.is_ok());
    drop(restarted);
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"existing file").unwrap();
    assert!(listener::bind(&path).await.is_err());
    assert_eq!(fs::read(&path).unwrap(), b"existing file");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o777)).unwrap();
    assert!(listener::bind(&dir.path().join("other.sock"))
        .await
        .is_err());
}
