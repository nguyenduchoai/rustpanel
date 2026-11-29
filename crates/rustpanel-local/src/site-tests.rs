use super::*;
use serde_json::json;
use std::{fs, os::unix::fs::PermissionsExt};

#[path = "site-test-helper.rs"]
mod helper;
use helper::{completed, manager, site, Helper};

#[path = "site-config-tests.rs"]
mod config;

fn dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("rustpanel-")
        .tempdir_in("/tmp")
        .unwrap()
}

#[tokio::test]
async fn keys_survive_restart_and_distinguish_deliberate_restarts() {
    let dir = dir();
    let sock = dir.path().join("root.sock");
    let root = Helper::listen(&sock);
    let app = manager(dir.path(), &sock).unwrap();
    assert!(manager(dir.path(), &sock).is_err());
    let config = site("web", "www.example.com", 18080);
    let create_key = Some(Uuid::new_v4());
    let result = app.create(config.clone(), create_key).await.unwrap();
    assert_eq!(result.status, "running");
    let stop_key = Some(Uuid::new_v4());
    let stopped = app.action("web", "stop", stop_key).await.unwrap();
    assert_eq!(stopped.status, "stopped");
    assert_eq!(
        app.action("web", "start", stop_key)
            .await
            .unwrap_err()
            .status,
        409
    );
    drop(app);
    let reopened = manager(dir.path(), &sock).unwrap();
    let old = reopened.create(config, create_key).await.unwrap();
    assert_eq!(old.operation_id, result.operation_id);
    assert_eq!(reopened.list().await.unwrap()[0].status, "stopped");
    assert_eq!(
        reopened
            .action("web", "stop", stop_key)
            .await
            .unwrap()
            .operation_id,
        stopped.operation_id
    );
    let first = reopened
        .action("web", "restart", Some(Uuid::new_v4()))
        .await
        .unwrap();
    let second = reopened
        .action("web", "restart", Some(Uuid::new_v4()))
        .await
        .unwrap();
    assert_ne!(first.operation_id, second.operation_id);
    let j = root.journal.lock().unwrap();
    assert_eq!(j.commands.len(), 4);
    assert!(j.commands[0].2 && j.commands[1..].iter().all(|item| !item.2));
    assert!(j.commands.iter().all(|item| item.1 == j.commands[0].1));
    assert_eq!(
        fs::metadata(dir.path().join("state/sites.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[tokio::test]
async fn offline_creation_recovers_after_restart_and_resources_remain_reserved() {
    let dir = dir();
    let sock = dir.path().join("root.sock");
    let app = manager(dir.path(), &sock).unwrap();
    let mut config = site("web", "www.example.com", 2000);
    config.hostnames.push("alias.example.com".into());
    let accepted = app.create(config.clone(), None).await.unwrap();
    assert_eq!(accepted.status, "pending");
    for other in [
        config,
        site("web", "alt.example.com", 2001),
        site("alias", "alias.example.com", 2001),
        site("port", "alt.example.com", 2000),
        site("admin", "panel.example.com", 2001),
        site("reverse", "alt.example.com", 8443),
    ] {
        assert_eq!(app.create(other, None).await.unwrap_err().status, 409);
    }
    assert_eq!(
        app.create(site("rustpanel-local", "a.example.com", 2001), None)
            .await
            .unwrap_err()
            .status,
        400
    );
    assert_eq!(
        app.create(site("ip", "127.0.0.1", 2001), None)
            .await
            .unwrap_err()
            .status,
        400
    );
    assert_eq!(
        app.action("web", "restart", None).await.unwrap_err().status,
        409
    );
    assert_eq!(
        app.action("unmanaged", "stop", None)
            .await
            .unwrap_err()
            .status,
        404
    );
    drop(app);
    let root = Helper::listen(&sock);
    let app = manager(dir.path(), &sock).unwrap();
    app.reconcile().await.unwrap();
    let row = app.list().await.unwrap().pop().unwrap();
    assert_eq!(
        (row.operation_id, row.status),
        (accepted.operation_id, "running")
    );
    assert_eq!(root.journal.lock().unwrap().commands.len(), 1);
}

#[tokio::test]
async fn interrupted_operation_is_fenced_and_stale_transport_success_cannot_override_health() {
    let dir = dir();
    let sock = dir.path().join("sock");
    let root = Helper::listen(&sock);
    root.journal.lock().unwrap().next_result = Some(json!({"status":"in_progress","result":null}));
    let app = manager(dir.path(), &sock).unwrap();
    let key = Some(Uuid::new_v4());
    let s = site("api", "api.example.com", 16001);
    let (one, two) = tokio::join!(app.create(s.clone(), key), app.create(s, key));
    let id = one.unwrap().operation_id;
    assert_eq!(two.unwrap().operation_id, id);
    assert_eq!(app.list().await.unwrap()[0].status, "pending");
    drop(app);
    let app = manager(dir.path(), &sock).unwrap();
    root.journal
        .lock()
        .unwrap()
        .receipts
        .insert(id, json!({"status":"interrupted","result":null}));
    app.reconcile().await.unwrap();
    assert_eq!(app.list().await.unwrap()[0].status, "unknown");
    root.journal.lock().unwrap().receipts.remove(&id);
    app.reconcile().await.unwrap();
    assert_eq!(
        app.action("api", "redeploy", None)
            .await
            .unwrap_err()
            .status,
        409
    );
    assert_eq!(root.journal.lock().unwrap().commands.len(), 1);
    // An operator may restore an authentic terminal receipt after inspecting the host.
    root.journal
        .lock()
        .unwrap()
        .receipts
        .insert(id, completed("running"));
    app.reconcile().await.unwrap();
    root.journal.lock().unwrap().next_result = Some(completed("running"));
    let unverified = app.action("api", "stop", None).await.unwrap();
    assert_eq!(unverified.status, "unknown");
}

#[tokio::test]
async fn fresh_deploy_retries_use_same_owner_and_never_expose_helper_stderr() {
    let dir = dir();
    let sock = dir.path().join("sock");
    let root = Helper::listen(&sock);
    root.journal.lock().unwrap().next_result = Some(json!({
        "status":"completed","result":{"success":false,"message":"repository access failed with private-credential","data":null}
    }));
    let app = manager(dir.path(), &sock).unwrap();
    let failed = app
        .create(site("web", "web.example.com", 18001), None)
        .await
        .unwrap();
    assert_eq!(failed.status, "failed");
    assert!(!serde_json::to_string(&failed)
        .unwrap()
        .contains("private-credential"));
    assert_eq!(
        app.action("web", "start", None).await.unwrap_err().status,
        409
    );
    assert_eq!(
        app.action("web", "redeploy", None).await.unwrap().status,
        "running"
    );
    assert_eq!(
        app.action("web", "redeploy", None).await.unwrap().status,
        "running"
    );
    let j = root.journal.lock().unwrap();
    assert_eq!(
        j.commands.iter().map(|c| c.2).collect::<Vec<_>>(),
        [true, true, false]
    );
    assert!(j.commands.iter().all(|c| c.1 == j.commands[0].1));
}

#[tokio::test]
async fn missing_or_corrupt_state_is_never_replaced_or_dispatched() {
    for corrupt in [false, true] {
        let dir = dir();
        let sock = dir.path().join("sock");
        let root = Helper::listen(&sock);
        let app = manager(dir.path(), &sock).unwrap();
        app.create(site("web", "www.example.com", 2000), None)
            .await
            .unwrap();
        let path = dir.path().join("state/sites.json");
        if corrupt {
            let mut envelope: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            envelope["state"]["sites"] = json!({});
            fs::write(&path, serde_json::to_vec(&envelope).unwrap()).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
        assert!(app.list().await.is_err());
        assert!(app
            .create(site("other", "other.example.com", 2002), None)
            .await
            .is_err());
        drop(app);
        assert!(manager(dir.path(), &sock).is_err());
        assert_eq!(root.journal.lock().unwrap().commands.len(), 1);
        assert_eq!(path.exists(), corrupt);
    }
}
