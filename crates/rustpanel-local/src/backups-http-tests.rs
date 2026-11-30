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
                RootRequest::SiteOperation { operation_id, .. } => {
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
    let created = request(
        &app,
        Method::POST,
        "/panel/api/sites",
        &headers[..3],
        Some(site),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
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
