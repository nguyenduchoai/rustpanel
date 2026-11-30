use super::*;
use serde_json::json;

fn metadata() -> serde_json::Value {
    json!({"id":"ab".repeat(32), "time":"2026-04-02T07:08:09Z", "hostname":"owner-1",
        "label":"wordpress", "paths":[TREE], "tags":[TAG], "summary":{"total_files_processed":3}})
}

#[test]
fn only_complete_snapshots_with_the_original_site_owner_are_eligible() {
    let decode = |v| serde_json::from_value::<Entry>(v).unwrap();
    assert!(decode(metadata()).belongs_to("wordpress", "owner-1"));
    for (key, value) in [
        ("hostname", json!("old-owner")),
        ("label", json!("different")),
        ("summary", json!({"error_count": 1})),
        ("summary", json!(null)),
        ("id", json!("ab12")),
        ("paths", json!(["/other"])),
        ("tags", json!(["different"])),
    ] {
        let mut modified = metadata();
        modified[key] = value;
        assert!(!decode(modified).belongs_to("wordpress", "owner-1"));
    }
}

#[test]
fn rejects_partial_backups_and_terminates_stalled_helper() {
    let err = process::run(
        Command::new("/bin/sh").args(["-c", "printf '{}'; exit 3"]),
        Duration::from_secs(2),
    )
    .unwrap_err();
    assert!(err.contains("chưa đầy đủ"));
    let err = process::run(
        Command::new("/bin/sh").args(["-c", "sleep 20"]),
        Duration::from_millis(100),
    )
    .unwrap_err();
    assert!(err.contains("thời hạn"));
}
