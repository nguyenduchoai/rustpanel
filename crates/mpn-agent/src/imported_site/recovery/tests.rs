use super::{source, spec::Web};
use serde_json::json;
use std::{fs, os::unix::fs::MetadataExt, path::Path};

fn web_recipe() -> serde_json::Value {
    json!({"web_project":"shop","web_service":"web","web_mount":"/app","web_port":8080,
        "web_user":"2000:2000","command":["node","/app/server.js"]})
}

#[test]
fn web_recipe_checks_service_privileges_mount_and_private_environment() {
    let value = web_recipe();
    let web: Web = serde_json::from_value(value.clone()).unwrap();
    assert!(web.bundle_images);
    assert!(web.validate().is_ok());
    for (key, insecure) in [
        ("web_user", json!("0:0")),
        ("web_user", json!("2000:0")),
        ("web_mount", json!("/var/run/docker.sock")),
        ("web_mount", json!("/srv/app/../proc")),
        ("environment", json!({"DATABASE_URL":"source credential"})),
        ("app_role", json!("rp_recovery_admin")),
        ("web_port", json!(0)),
    ] {
        let mut changed = value.clone();
        changed[key] = insecure;
        assert!(serde_json::from_value::<Web>(changed)
            .unwrap()
            .validate()
            .is_err());
    }
}

#[test]
fn full_site_eligibility_requires_native_image_ids_and_proof_of_application_rights() {
    let image = json!({"id":format!("sha256:{}","a".repeat(64)),"registry_digest":null,"bytes":10});
    let mut data = json!({"web":web_recipe(),"web_image":image,"db_image":image,"pg_mount":"/var/lib/postgresql/data","pgdata":"/var/lib/postgresql/data","database":"shop","app_role":"web","roles":["web"],"database_bytes":1024});
    let eligible =
        |v: &serde_json::Value| super::eligible_postgres_recipe(&serde_json::to_vec(v).unwrap());
    assert!(!eligible(&data));
    data["app_privileges"] = json!("2".repeat(64));
    assert!(eligible(&data));
    data["db_image"]["id"] = json!("postgres:latest");
    assert!(!eligible(&data));
}

#[test]
fn release_anchor_requires_exact_mount_owner_and_empty_source_on_recheck() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("shared");
    fs::create_dir(&dir).unwrap();
    let uid = fs::metadata(&dir).unwrap().uid();
    let mount = |target: &Path| source::Mount {
        kind: "bind".into(),
        source: dir.clone(),
        destination: target.display().to_string(),
        name: String::new(),
        writable: true,
    };
    assert!(source::empty_anchor(root.path(), "shared", uid, &[mount(&dir)]).is_ok());
    assert!(source::empty_anchor(
        root.path(),
        "shared",
        uid,
        &[mount(Path::new("/different"))]
    )
    .is_err());
    assert!(
        source::empty_anchor(root.path(), "shared", uid.wrapping_add(1), &[mount(&dir)]).is_err()
    );
    fs::write(dir.join("uploads.bin"), b"live application data").unwrap();
    assert!(source::empty_anchor(root.path(), "shared", uid, &[mount(&dir)]).is_err());
}

#[test]
fn restorer_preserves_space_for_system_even_on_overflowing_claims() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(super::super::require_recovery_space(tmp.path(), u64::MAX).is_err());
}
