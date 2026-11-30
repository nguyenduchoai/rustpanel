use super::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn frame(bytes: &[u8], stream: &mut Vec<u8>) {
    stream.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
    stream.extend_from_slice(bytes);
}

fn text_frame(data: serde_json::Value, stream: &mut Vec<u8>) {
    frame(&serde_json::to_vec(&data).unwrap(), stream);
}

fn sample(has_db: bool, wrong_hash: bool) -> Vec<u8> {
    let mut stream = Vec::new();
    let runtime = if has_db { "wordpress" } else { "static" };
    let db = if has_db { vec!["wp"] } else { vec![] };
    text_frame(
        json!({"domain":"demo.test","aliases":[],"runtime":runtime,"databases":db,"blockers":[]}),
        &mut stream,
    );
    let payload = b"example site archive bytes";
    frame(payload, &mut stream);
    frame(&[], &mut stream);
    let hash = hex::encode(Sha256::digest(if wrong_hash {
        &b"broken"[..]
    } else {
        payload
    }));
    text_frame(
        json!({"sha256":hash,"file_count":1,"file_bytes":12}),
        &mut stream,
    );
    if has_db {
        let sql = b"sample SQL bytes";
        frame(sql, &mut stream);
        frame(&[], &mut stream);
        text_frame(
            json!({"sha256":hex::encode(Sha256::digest(sql)),"tables":{"wp_posts":2,"wp_options":0}}),
            &mut stream,
        );
    }
    stream
}

fn files(dir: &Path) -> usize {
    std::fs::read_dir(dir).unwrap().count()
}

#[tokio::test]
async fn publish_only_when_stream_metadata_and_end_of_input_match() {
    let dir = tempfile::tempdir().unwrap();
    for has_db in [false, true] {
        let raw = sample(has_db, false);
        let staged = stream::receive(&mut &raw[..], "demo.test", dir.path())
            .await
            .unwrap();
        assert!(!dir.path().join("site.tar").exists());
        let receipt = staged.publish().unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("site.tar")).unwrap(),
            b"example site archive bytes"
        );
        assert_eq!(receipt.database_tables.len(), usize::from(has_db));
        for file in dir.path().read_dir().unwrap() {
            std::fs::remove_file(file.unwrap().path()).unwrap();
        }
    }
    for raw in [
        sample(false, true),
        {
            let mut raw = sample(true, false);
            raw.pop();
            raw
        },
        {
            let mut raw = sample(true, false);
            raw.push(1);
            raw
        },
    ] {
        assert!(stream::receive(&mut &raw[..], "demo.test", dir.path())
            .await
            .is_err());
        assert_eq!(files(dir.path()), 0);
    }
}

#[tokio::test]
async fn publish_failure_keeps_existing_file_and_rolls_back_own_archive() {
    let dir = tempfile::tempdir().unwrap();
    let raw = sample(true, false);
    let staged = stream::receive(&mut &raw[..], "demo.test", dir.path())
        .await
        .unwrap();
    std::fs::write(dir.path().join("db-0.sql"), b"original").unwrap();
    assert!(staged.publish().is_err());
    assert_eq!(files(dir.path()), 1);
    assert_eq!(
        std::fs::read(dir.path().join("db-0.sql")).unwrap(),
        b"original"
    );
}

#[test]
fn restrict_source_and_schema_identifiers() {
    assert!(valid_domain("www.a-1.example"));
    assert!(!valid_domain("a .test"));
    assert!(!valid_domain("-foo.test"));
    assert!(valid_db("wp_data2"));
    assert!(!valid_db("information_schema"));
    assert!(!valid_db("sales/2025"));
}

#[test]
fn source_adapter_behaviors() {
    let mut child = Command::new("python3")
        .args(["-IB", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(b"__name__ = 'reader_test'\n").unwrap();
    input.write_all(READER.as_bytes()).unwrap();
    input.write_all(include_bytes!("cyber-fixture.py")).unwrap();
    input.write_all(include_bytes!("fixtures.py")).unwrap();
    drop(input);
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
