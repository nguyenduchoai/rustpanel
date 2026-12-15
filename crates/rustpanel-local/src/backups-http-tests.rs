use super::{settings_http_tests::sign_in, *};
use mpn_protocol::{RootRequest, RootResponse};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixListener,
};
use uuid::Uuid;

#[tokio::test]
async fn backup_api_fences_writes_deduplicates_retries_and_reads_durable_proof() {
    let (dir, app) = fixture();
    let overview = "/panel/api/backups";
    let jobs = "/panel/api/backups/jobs";
    let plans = "/panel/api/backups/schedules";
    assert_eq!(
        request(&app, Method::GET, overview, &[], None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let (cookie, csrf) = sign_in(&app, PASSWORD).await;
    let id = Uuid::new_v4().to_string();
    let headers = [
        ("cookie", cookie.as_str()),
        ("origin", ORIGIN),
        ("x-rustpanel-csrf", csrf.as_str()),
        ("idempotency-key", id.as_str()),
    ];
    let body = json!({"site":"demo","profile":"remote","action":{"kind":"backup"}});
    assert_eq!(
        request(&app, Method::POST, jobs, &headers[..2], Some(body.clone()))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            &app,
            Method::POST,
            jobs,
            &[
                headers[0],
                ("origin", "https://other.example"),
                headers[2],
                headers[3]
            ],
            Some(body.clone())
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&app, Method::POST, jobs, &headers[..3], Some(body.clone()))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let unavailable =
        body_json(request(&app, Method::GET, overview, &headers[..1], None).await).await;
    assert!(unavailable["profiles_error"].is_string());
    let sock = UnixListener::bind(dir.path().join("root.sock")).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let dispatched = calls.clone();
    let helper = tokio::spawn(async move {
        let mut receipts = BTreeMap::new();
        loop {
            let (mut stream, _) = sock.accept().await.unwrap();
            let mut line = String::new();
            BufReader::new(&mut stream)
                .read_line(&mut line)
                .await
                .unwrap();
            let data = match serde_json::from_str::<RootRequest>(&line).unwrap() {
                RootRequest::BackupTargets => json!(["remote"]),
                RootRequest::BackupSnapshots { site, profile, .. } => {
                    assert_eq!(site, "demo");
                    assert_eq!(profile, "remote");
                    json!([{"id":"c".repeat(64),"time":"2026-01-01T12:00:00Z"}])
                }
                RootRequest::QueryOperation { operation_id }
                | RootRequest::QueryBackupJob { operation_id } => receipts
                    .get(&operation_id)
                    .cloned()
                    .unwrap_or(json!({"status":"absent"})),
                RootRequest::SiteOperation { operation_id, .. }
                | RootRequest::StagedGitOperation { operation_id, .. } => {
                    receipts.insert(operation_id,json!({"status":"completed","result":{"success":true,"data":{"site_health":"running"}}}));
                    Value::Null
                }
                RootRequest::BackupJob {
                    operation_id,
                    site,
                    owner_id,
                    profile,
                    ..
                } => {
                    assert_eq!(site.name, "demo");
                    assert!(!owner_id.is_nil());
                    assert_eq!(profile, "remote");
                    dispatched.fetch_add(1, Ordering::SeqCst);
                    receipts.insert(operation_id,json!({"status":"completed","result":{"success":true,"data":{"snapshot":"c".repeat(64)}}}));
                    Value::Null // the immediate reply alone is insufficient
                }
                _ => Value::Null,
            };
            let reply = RootResponse {
                data: Some(data),
                ..RootResponse::ok("accepted")
            };
            let mut buf = serde_json::to_vec(&reply).unwrap();
            buf.push(b'\n');
            let _ = stream.write_all(&buf).await;
        }
    });
    let site = json!({"name":"demo","system_user":"site_demo","root_dir":"/home/site_demo/www","hostnames":["demo.example.com"],"runtime":{"kind":"static","spa_fallback":false},"isolation":"native_systemd","codebase":{"git_repo_url":"https://example.com/group/site.git","git_branch":"main"},"ssl_mode":"none","speed_boost":false});
    // The real create endpoint can return pending when another worker owns the receipt.
    // Backups are eligible only after site health has been durably confirmed.
    let create_key = Uuid::new_v4().to_string();
    let create_headers = [
        headers[0],
        headers[1],
        headers[2],
        ("idempotency-key", create_key.as_str()),
    ];
    tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            let created = request(
                &app,
                Method::POST,
                "/panel/api/sites",
                &create_headers,
                Some(site.clone()),
            )
            .await;
            assert_eq!(created.status(), StatusCode::CREATED);
            if body_json(created).await["status"] == "running" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let (first, retry) = tokio::join!(
        request(&app, Method::POST, jobs, &headers, Some(body.clone())),
        request(&app, Method::POST, jobs, &headers, Some(body))
    );
    assert_eq!(first.status(), StatusCode::ACCEPTED);
    assert_eq!(retry.status(), StatusCode::ACCEPTED);
    let issued = body_json(first).await["id"].clone();
    assert_eq!(body_json(retry).await["id"], issued);
    let other = json!({"site":"demo","profile":"remote","action":{"kind":"restore","snapshot":"a".repeat(64)}});
    assert_eq!(
        request(&app, Method::POST, jobs, &headers, Some(other))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let out =
                body_json(request(&app, Method::GET, overview, &headers[..1], None).await).await;
            let task = &out["jobs"][0];
            if task["phase"] == "succeeded" {
                assert_eq!(task["snapshot"], "c".repeat(64));
                assert_eq!(task["id"], issued);
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let list = body_json(
        request(
            &app,
            Method::GET,
            "/panel/api/backups/snapshots/demo/remote",
            &headers[..1],
            None,
        )
        .await,
    )
    .await;
    assert_eq!(list[0]["id"], "c".repeat(64));
    let schedule = json!({"site":"demo","profile":"remote","hour_utc":8});
    assert_eq!(
        request(
            &app,
            Method::POST,
            plans,
            &headers[..2],
            Some(schedule.clone())
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&app, Method::POST, plans, &headers, Some(schedule))
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(
            &app,
            Method::POST,
            plans,
            &headers,
            Some(json!({"site":"demo","profile":"remote"}))
        )
        .await
        .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let saved = body_json(request(&app, Method::GET, overview, &headers[..1], None).await).await;
    assert_eq!(saved["schedules"][0]["hour_utc"], 8);
    assert!(!saved.to_string().contains("owner_id"));
    helper.abort();
}

#[tokio::test]
async fn recovery_in_empty_panel_binds_snapshot_before_claim_and_requires_matching_receipt() {
    let (directory, app) = fixture();
    let list = "/panel/api/backups/recovery/remote";
    let recover = "/panel/api/backups/recover";
    assert_eq!(
        request(&app, Method::GET, list, &[], None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let (cookie, csrf) = sign_in(&app, PASSWORD).await;
    let key = Uuid::new_v4().to_string();
    let headers = [
        ("cookie", cookie.as_str()),
        ("origin", ORIGIN),
        ("x-rustpanel-csrf", csrf.as_str()),
        ("idempotency-key", key.as_str()),
    ];
    let owner = Uuid::new_v4();
    let source = "a".repeat(64);
    let mut body = json!({"profile":"remote","site":"original","owner":owner,"snapshot":source,"target":"fresh","hostname":"replacement.example.org","port":8519,"https":true});
    assert_eq!(
        request(
            &app,
            Method::POST,
            recover,
            &headers[..2],
            Some(body.clone())
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            &app,
            Method::POST,
            recover,
            &headers[..3],
            Some(body.clone())
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let sock = UnixListener::bind(directory.path().join("root.sock")).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let dispatched = calls.clone();
    let helper = tokio::spawn(async move {
        let mut receipts = BTreeMap::new();
        loop {
            let (mut stream, _) = sock.accept().await.unwrap();
            let mut line = String::new();
            BufReader::new(&mut stream)
                .read_line(&mut line)
                .await
                .unwrap();
            let data = match serde_json::from_str::<RootRequest>(&line).unwrap() {
                RootRequest::BackupTargets => json!(["remote"]),
                RootRequest::RecoveryCatalog { .. } => {
                    json!([{"id":"a".repeat(64),"owner":owner,"site":"original","time":"2026-01-01T12:00:00Z","full_site":false}])
                }
                RootRequest::ValidateRecoverySource { source, .. } => {
                    json!({"full_site":source.snapshot != "a".repeat(64),"target_available":true})
                }
                RootRequest::QueryOperation { operation_id } => receipts
                    .get(&operation_id)
                    .cloned()
                    .unwrap_or(json!({"status":"absent"})),
                RootRequest::SiteOperation {
                    operation_id,
                    command,
                } => {
                    let RootRequest::LocalSiteCommand {
                        owner_id,
                        create: true,
                        command,
                    } = *command
                    else {
                        panic!("expected target reservation");
                    };
                    assert_ne!(owner_id, owner);
                    let RootRequest::RecoverLocalSite { site, source } = *command else {
                        panic!("expected restore");
                    };
                    assert_eq!(source.owner, owner);
                    assert_eq!(site.ssl_mode, mpn_protocol::SslMode::LetsEncrypt);
                    let count = dispatched.fetch_add(1, Ordering::SeqCst);
                    let result = match count {
                        0 => json!({"success":false,"message":"free disk space"}),
                        1 => {
                            json!({"success":true,"data":{"site_health":"running","snapshot":source.snapshot}})
                        }
                        _ => {
                            json!({"success":true,"data":{"site_health":"running","snapshot":"f".repeat(64)}})
                        }
                    };
                    receipts.insert(operation_id, json!({"status":"completed","result":result}));
                    Value::Null
                }
                _ => Value::Null,
            };
            let mut frame = serde_json::to_vec(&RootResponse {
                data: Some(data),
                ..RootResponse::ok("checked")
            })
            .unwrap();
            frame.push(b'\n');
            let _ = stream.write_all(&frame).await;
        }
    });
    let catalog = body_json(request(&app, Method::GET, list, &headers[..1], None).await).await;
    assert_eq!(catalog[0]["owner"], owner.to_string());
    assert_eq!(catalog[0]["full_site"], false);
    assert_eq!(
        request(&app, Method::POST, recover, &headers, Some(body.clone()))
            .await
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    body["snapshot"] = json!("b".repeat(64));
    let first =
        body_json(request(&app, Method::POST, recover, &headers, Some(body.clone())).await).await;
    assert_eq!(first["status"], "failed", "{first}");
    // An unpublished failed candidate can be retried with a different full snapshot.
    let retry = Uuid::new_v4().to_string();
    let headers = [
        headers[0],
        headers[1],
        headers[2],
        ("idempotency-key", retry.as_str()),
    ];
    body["snapshot"] = json!("c".repeat(64));
    let complete =
        body_json(request(&app, Method::POST, recover, &headers, Some(body.clone())).await).await;
    assert_eq!(complete["status"], "running", "{complete}");
    assert_eq!(complete["root_dir"], "/srv/rustpanel-recovered/fresh/web");
    let duplicate =
        body_json(request(&app, Method::POST, recover, &headers, Some(body.clone())).await).await;
    assert_eq!(complete["operation_id"], duplicate["operation_id"]);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let next = Uuid::new_v4().to_string();
    let headers = [
        headers[0],
        headers[1],
        headers[2],
        ("idempotency-key", next.as_str()),
    ];
    assert_eq!(
        request(&app, Method::POST, recover, &headers, Some(body.clone()))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    body["target"] = json!("another");
    body["port"] = json!(8520);
    body["hostname"] = json!("another.example.org");
    let unknown = body_json(request(&app, Method::POST, recover, &headers, Some(body)).await).await;
    assert_eq!(unknown["status"], "unknown", "{unknown}");
    helper.abort();
}

#[tokio::test]
async fn backup_storage_endpoints_manage_gdrive_onedrive_s3_and_rclone() {
    let (directory, app) = fixture();
    let (cookie, csrf) = sign_in(&app, PASSWORD).await;
    let sock = UnixListener::bind(directory.path().join("root.sock")).unwrap();
    let headers = [
        ("cookie", cookie.as_str()),
        ("origin", ORIGIN),
        ("x-rustpanel-csrf", csrf.as_str()),
    ];

    let helper = tokio::spawn(async move {
        loop {
            let (mut stream, _) = sock.accept().await.unwrap();
            let mut line = String::new();
            BufReader::new(&mut stream)
                .read_line(&mut line)
                .await
                .unwrap();
            let req = serde_json::from_str::<RootRequest>(&line).unwrap();
            let data = match req {
                RootRequest::BackupProfile { op } => match op {
                    mpn_protocol::backup::BackupProfileOp::Status => json!({
                        "rustic_installed": true,
                        "rustic_version": "rustic 0.12.0",
                        "rclone_installed": true,
                        "rclone_version": "rclone v1.68.2",
                        "profiles": [
                            {"name": "gdrive", "kind": "gdrive", "target": "Google Drive · RustPanelBackups"},
                            {"name": "onedrive", "kind": "onedrive", "target": "OneDrive · RustPanelBackups"}
                        ]
                    }),
                    mpn_protocol::backup::BackupProfileOp::InstallRclone => json!({
                        "message": "Đã cài đặt rclone.",
                        "status": {
                            "rustic_installed": true,
                            "rustic_version": "rustic 0.12.0",
                            "rclone_installed": true,
                            "rclone_version": "rclone v1.68.2",
                            "profiles": []
                        }
                    }),
                    mpn_protocol::backup::BackupProfileOp::UpsertProfile { name, .. } => json!({
                        "message": format!("Đã lưu kho '{name}'."),
                        "initialized": true,
                        "generated_password": "a".repeat(64)
                    }),
                    mpn_protocol::backup::BackupProfileOp::TestProfile { name } => json!({
                        "ok": true,
                        "message": format!("Kết nối kho '{name}' thành công!")
                    }),
                    mpn_protocol::backup::BackupProfileOp::DeleteProfile { name } => json!({
                        "message": format!("Đã gỡ kho '{name}'.")
                    }),
                    _ => json!({}),
                },
                _ => Value::Null,
            };
            let mut frame = serde_json::to_vec(&RootResponse {
                data: Some(data),
                ..RootResponse::ok("ok")
            })
            .unwrap();
            frame.push(b'\n');
            let _ = stream.write_all(&frame).await;
        }
    });

    // Unauthenticated rejected
    assert_eq!(
        request(&app, Method::GET, "/panel/api/backups/storage", &[], None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Status lists rustic, rclone, gdrive & onedrive
    let st = body_json(
        request(&app, Method::GET, "/panel/api/backups/storage", &headers[..1], None).await,
    )
    .await;
    assert_eq!(st["rclone_installed"], true);
    assert_eq!(st["profiles"][0]["kind"], "gdrive");
    assert_eq!(st["profiles"][1]["kind"], "onedrive");

    // Create Google Drive profile
    let created = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/backups/storage/profiles",
            &headers,
            Some(json!({
                "name": "gdrive-main",
                "config": {
                    "kind": "gdrive",
                    "token_json": "{\"access_token\":\"ya29.test\"}",
                    "folder_path": "RustPanelBackups"
                },
                "init_repository": true
            })),
        )
        .await,
    )
    .await;
    assert_eq!(created["initialized"], true);
    assert_eq!(created["generated_password"].as_str().unwrap().len(), 64);

    // Invalid profile name rejected before touching root helper
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/backups/storage/profiles",
            &headers,
            Some(json!({
                "name": "../bad",
                "config": { "kind": "local" }
            })),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );

    // Test & Delete profile
    let tested = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/backups/storage/profiles/gdrive-main/test",
            &headers,
            Some(json!({})),
        )
        .await,
    )
    .await;
    assert_eq!(tested["ok"], true);

    let deleted = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/backups/storage/profiles/gdrive-main/delete",
            &headers,
            Some(json!({})),
        )
        .await,
    )
    .await;
    assert!(deleted["message"].as_str().unwrap().contains("gdrive-main"));

    helper.abort();
}
