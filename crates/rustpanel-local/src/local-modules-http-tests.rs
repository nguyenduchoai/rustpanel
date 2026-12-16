use super::{settings_http_tests::sign_in, *};
use mpn_protocol::{
    CronOp, DatabaseEngine, DatabaseOp, DockerOp, RootRequest, RootResponse, SecurityOp,
};
use std::collections::BTreeMap;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixListener,
};
use uuid::Uuid;

#[tokio::test]
async fn local_modules_enforce_auth_validation_and_dispatch_over_root_socket() {
    let (dir, app) = fixture();

    // 1. Unauthenticated requests must be rejected with 401.
    for path in [
        "/panel/api/databases",
        "/panel/api/cron",
        "/panel/api/docker",
        "/panel/api/security",
        "/panel/api/runtimes",
        "/panel/api/ai/config",
        "/panel/api/ai/memory",
        "/panel/api/sites/demo/files",
    ] {
        assert_eq!(
            request(&app, Method::GET, path, &[], None).await.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 for {path}"
        );
    }

    // 2. New JS assets must be served with strict CSP & JS content-type.
    for asset in [
        "/panel/assets/files.js",
        "/panel/assets/databases.js",
        "/panel/assets/cron.js",
        "/panel/assets/docker.js",
        "/panel/assets/security.js",
        "/panel/assets/runtimes.js",
        "/panel/assets/ai.js",
    ] {
        let resp = request(&app, Method::GET, asset, &[], None).await;
        assert_eq!(resp.status(), StatusCode::OK, "asset {asset}");
        assert_eq!(
            resp.headers()[header::CONTENT_TYPE],
            "text/javascript; charset=utf-8"
        );
        assert!(resp.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("script-src 'self'"));
    }

    let (cookie, csrf) = sign_in(&app, PASSWORD).await;
    let auth_get = [("cookie", cookie.as_str())];
    let auth_post = [
        ("cookie", cookie.as_str()),
        ("origin", ORIGIN),
        ("x-rustpanel-csrf", csrf.as_str()),
    ];

    // 3. Invalid inputs must fail with 400 before touching root.sock.
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/databases",
            &auth_post,
            Some(json!({"engine": "mariadb", "db_name": "mysql", "username": "app_user"})),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/databases",
            &auth_post,
            Some(json!({"engine": "mongodb", "db_name": "local", "username": "app_user"})),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/databases/password",
            &auth_post,
            Some(json!({"engine": "mongodb", "username": "app_user"})),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/cron",
            &auth_post,
            Some(json!({
                "id": "bad-job",
                "name": "Bad",
                "schedule": "* * * *",
                "user": "root",
                "command": "echo hi",
                "enabled": true
            })),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/cron",
            &auth_post,
            Some(json!({
                "id": "newline-job",
                "name": "Bad",
                "schedule": "* * * * *",
                "user": "root",
                "command": "echo a\nid",
                "enabled": true
            })),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/security",
            &auth_post,
            Some(json!({"op": "firewall_block_ip", "ip": "127.0.0.1"})),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/runtimes/install",
            &auth_post,
            Some(json!({"runtime_label": "ruby-3.3"})),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/panel/api/sites/demo/files?dir=../etc",
            &auth_get,
            None,
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );

    // 4. Start mock mpn-root Unix socket listener.
    let sock = UnixListener::bind(dir.path().join("root.sock")).unwrap();
    let helper = tokio::spawn(async move {
        let mut receipts = BTreeMap::new();
        loop {
            let Ok((mut stream, _)) = sock.accept().await else {
                break;
            };
            let mut line = String::new();
            BufReader::new(&mut stream)
                .read_line(&mut line)
                .await
                .unwrap();
            let req: RootRequest = serde_json::from_str(&line).unwrap();
            let resp = match req {
                RootRequest::QueryOperation { operation_id } => RootResponse {
                    ok: true,
                    message: "ok".into(),
                    logs: vec![],
                    data: Some(
                        receipts
                            .get(&operation_id)
                            .cloned()
                            .unwrap_or_else(|| json!({"status": "absent"})),
                    ),
                },
                RootRequest::SiteOperation {
                    operation_id,
                    command,
                }
                | RootRequest::StagedGitOperation {
                    operation_id,
                    command,
                } => match *command {
                    RootRequest::LocalSiteCommand { command, .. } => match *command {
                        RootRequest::WriteSiteFile {
                            ref rel_path,
                            ref permissions,
                            ..
                        } => {
                            assert_eq!(rel_path, ".env");
                            assert_eq!(permissions, "0600");
                            RootResponse::ok("Wrote '.env'")
                        }
                        RootRequest::DeleteSiteFile { ref rel_path, .. } => {
                            assert_eq!(rel_path, ".env");
                            RootResponse::ok("Deleted '.env'")
                        }
                        RootRequest::RemoveSite { .. } => {
                            receipts.insert(
                                operation_id,
                                json!({"status": "completed", "result": {"success": true, "data": {"site_health": "removed"}}}),
                            );
                            RootResponse::ok("Removed")
                        }
                        _ => {
                            receipts.insert(
                                operation_id,
                                json!({"status": "completed", "result": {"success": true, "data": {"site_health": "running"}}}),
                            );
                            RootResponse::ok("Applied")
                        }
                    },
                    _ => RootResponse::ok("Applied"),
                },
                RootRequest::SiteLogs { log_kind, tail, .. } => RootResponse {
                    ok: true,
                    message: "logs".into(),
                    logs: vec![],
                    data: Some(json!({"source": "nginx_error", "logs": format!("kind={log_kind:?};tail={tail}")})),
                },
                RootRequest::ListSiteFiles { rel_dir, .. } => {
                    assert_eq!(rel_dir, "");
                    RootResponse {
                        ok: true,
                        message: "files".into(),
                        logs: vec![],
                        data: Some(json!([
                            {"name": ".env", "rel_path": ".env", "is_dir": false, "size": 12, "mode": "0600", "modified": null}
                        ])),
                    }
                }
                RootRequest::ReadSiteFile { rel_path, .. } => {
                    assert_eq!(rel_path, ".env");
                    RootResponse {
                        ok: true,
                        message: "file".into(),
                        logs: vec![],
                        data: Some(json!({"rel_path": ".env", "content": "APP_ENV=prod\n", "sha256": "a".repeat(64), "size": 13})),
                    }
                }
                RootRequest::Database { op } => match op {
                    DatabaseOp::Overview => RootResponse {
                        ok: true,
                        message: "ok".into(),
                        logs: vec![],
                        data: Some(json!({
                            "engines": [{"engine": "postgres", "installed": true, "running": true, "version": "psql 16"}],
                            "databases": [{"engine": "postgres", "name": "shop_db", "size_bytes": 8192, "owner": "shop_user"}]
                        })),
                    },
                    DatabaseOp::CreateDatabase {
                        engine,
                        db_name,
                        username,
                        password,
                    } => {
                        assert!(matches!(
                            engine,
                            DatabaseEngine::Postgres | DatabaseEngine::Mongodb
                        ));
                        assert!(matches!(
                            db_name.as_str(),
                            "shop_db" | "app_mongo" | "ai_app_db"
                        ));
                        assert!(matches!(
                            username.as_str(),
                            "shop_user" | "app_user" | "ai_app_user"
                        ));
                        assert!(password.len() >= 12);
                        RootResponse::ok("Created DB")
                    }
                    DatabaseOp::ResetPassword {
                        engine,
                        username,
                        db_name,
                        ..
                    } => {
                        if engine == DatabaseEngine::Mongodb {
                            assert_eq!(db_name.as_deref(), Some("app_mongo"));
                        }
                        assert!(matches!(username.as_str(), "shop_user" | "app_user"));
                        RootResponse::ok("Password reset")
                    }
                    DatabaseOp::DeleteDatabase { db_name, .. } => {
                        assert!(matches!(db_name.as_str(), "shop_db" | "app_mongo"));
                        RootResponse::ok("Deleted DB")
                    }
                    DatabaseOp::DumpDatabase { db_name, .. } => RootResponse {
                        ok: true,
                        message: "ok".into(),
                        logs: vec![],
                        data: Some(json!({
                            "filename": format!("{db_name}.sql"),
                            "size_bytes": 18,
                            "sql": "-- rustpanel dump\n"
                        })),
                    },
                    DatabaseOp::ImportSql { db_name, .. } => RootResponse {
                        ok: true,
                        message: format!("Imported into {db_name}"),
                        logs: vec![],
                        data: Some(json!({"ok": true, "db_name": db_name, "imported_bytes": 18})),
                    },
                },
                RootRequest::Cron { op } => match op {
                    CronOp::List => RootResponse {
                        ok: true,
                        message: "ok".into(),
                        logs: vec![],
                        data: Some(json!([])),
                    },
                    CronOp::Upsert { job } => RootResponse {
                        ok: true,
                        message: "Saved".into(),
                        logs: vec![],
                        data: Some(json!({"message": "Saved", "jobs": [job]})),
                    },
                    CronOp::RunNow { id } => RootResponse {
                        ok: true,
                        message: "Ran".into(),
                        logs: vec![],
                        data: Some(json!({"id": id, "exit_code": 0, "output": "done\n", "ran_at": "2026-12-03T00:00:00Z"})),
                    },
                    CronOp::Delete { .. } => RootResponse {
                        ok: true,
                        message: "Deleted".into(),
                        logs: vec![],
                        data: Some(json!({"message": "Deleted", "jobs": []})),
                    },
                },
                RootRequest::DockerInspect { .. } => RootResponse {
                    ok: true,
                    message: "docker".into(),
                    logs: vec![],
                    data: Some(json!({"available": true, "socket_path": "/var/run/docker.sock", "engine_version": "27.0", "containers": [], "images": [], "error": null})),
                },
                RootRequest::Docker { op } => match op {
                    DockerOp::ControlContainer { action, .. } => RootResponse {
                        ok: true,
                        message: "ok".into(),
                        logs: vec![],
                        data: Some(json!({"message": format!("Container {action}")})),
                    },
                    DockerOp::ContainerLogs { tail, .. } => RootResponse {
                        ok: true,
                        message: "ok".into(),
                        logs: vec![],
                        data: Some(json!({"logs": format!("tail={tail}")})),
                    },
                    DockerOp::DeployStack { stack_name, .. } => RootResponse {
                        ok: true,
                        message: "ok".into(),
                        logs: vec![],
                        data: Some(json!({"message": format!("Deployed {stack_name}")})),
                    },
                    DockerOp::ListStacks => RootResponse {
                        ok: true,
                        message: "ok".into(),
                        logs: vec![],
                        data: Some(json!({"stacks": []})),
                    },
                    DockerOp::ContainerStats => RootResponse {
                        ok: true,
                        message: "ok".into(),
                        logs: vec![],
                        data: Some(json!({"stats": []})),
                    },
                    DockerOp::ListVolumes => RootResponse {
                        ok: true,
                        message: "ok".into(),
                        logs: vec![],
                        data: Some(json!({"volumes": []})),
                    },
                    DockerOp::ListNetworks => RootResponse {
                        ok: true,
                        message: "ok".into(),
                        logs: vec![],
                        data: Some(json!({"networks": []})),
                    },
                    DockerOp::ReadStack { stack_name } => RootResponse {
                        ok: true,
                        message: "ok".into(),
                        logs: vec![],
                        data: Some(json!({"stack_name": stack_name, "compose_yaml": "services: {}\n"})),
                    },
                    DockerOp::RemoveStack { stack_name, .. } => RootResponse {
                        ok: true,
                        message: format!("Removed {stack_name}"),
                        logs: vec![],
                        data: Some(json!({"message": format!("Removed {stack_name}")})),
                    },
                    DockerOp::PullImage { image } => RootResponse {
                        ok: true,
                        message: format!("Pulled {image}"),
                        logs: vec![],
                        data: Some(json!({"message": format!("Pulled {image}")})),
                    },
                    DockerOp::RemoveImage { image_id, .. } => RootResponse {
                        ok: true,
                        message: format!("Removed {image_id}"),
                        logs: vec![],
                        data: Some(json!({"message": format!("Removed {image_id}")})),
                    },
                    DockerOp::PruneImages => RootResponse {
                        ok: true,
                        message: "Pruned".into(),
                        logs: vec![],
                        data: Some(json!({"message": "Pruned"})),
                    },
                    DockerOp::RemoveVolume { name } => RootResponse {
                        ok: true,
                        message: format!("Removed {name}"),
                        logs: vec![],
                        data: Some(json!({"message": format!("Removed {name}")})),
                    },
                    DockerOp::Inspect { .. } => RootResponse::ok("ok"),
                },
                RootRequest::SecurityTriage => RootResponse {
                    ok: true,
                    message: "triage".into(),
                    logs: vec![],
                    data: Some(json!({
                        "risk_score": 30,
                        "alerts": ["MariaDB/MySQL đang mở lắng nghe công khai (0.0.0.0:3306)"],
                        "listening_ports": [{"proto": "tcp", "address": "0.0.0.0", "port": 3306, "process": "mariadbd", "exposed_public": true, "warning": "MariaDB/MySQL đang mở lắng nghe công khai (0.0.0.0:3306)"}],
                        "traffic": {"sampled_requests": 100, "status_4xx": 40, "status_5xx": 2, "top_ips": [{"ip": "203.0.113.55", "requests": 50, "errors_4xx": 35, "errors_5xx": 0}], "top_error_paths": [], "attack_probes": {}},
                        "waf_hits": {"total_hits": 0, "top_rule_ids": []},
                        "top_processes": [],
                        "security": {"posture": {"firewall_backend": "ufw", "firewall_active": true}}
                    })),
                },
                RootRequest::Security { op } => match op {
                    SecurityOp::Overview => RootResponse {
                        ok: true,
                        message: "ok".into(),
                        logs: vec![],
                        data: Some(json!({"firewall_backend": "ufw", "firewall_active": true, "fail2ban_active": true})),
                    },
                    _ => RootResponse {
                        ok: true,
                        message: "Applied security".into(),
                        logs: vec![],
                        data: Some(json!({"message": "Applied security"})),
                    },
                },
                RootRequest::ListRuntimes => RootResponse {
                    ok: true,
                    message: "runtimes".into(),
                    logs: vec![],
                    data: Some(json!([{"id": "nginx", "label": "Nginx", "category": "web", "installed": true, "version": "nginx/1.24", "service_active": true, "installable": true}])),
                },
                RootRequest::InstallRuntime { runtime_label } => {
                    RootResponse::ok(format!("Installed {runtime_label}"))
                }
                RootRequest::CloudflareTunnel { op } => match op {
                    mpn_protocol::CloudflareTunnelOp::Status => RootResponse {
                        ok: true,
                        message: "tunnel_status".into(),
                        logs: vec![],
                        data: Some(json!({
                            "installed": true,
                            "binary_path": "/usr/local/bin/cloudflared",
                            "version": "cloudflared version 2026.1.0",
                            "service_active": false,
                            "service_state": "inactive",
                            "mode": "none",
                            "has_token": false,
                            "panel_hostname": null,
                            "quick_target_url": null,
                            "public_url": null
                        })),
                    },
                    mpn_protocol::CloudflareTunnelOp::Install => RootResponse {
                        ok: true,
                        message: "Installed cloudflared".into(),
                        logs: vec![],
                        data: Some(json!({
                            "installed": true,
                            "service_active": false,
                            "mode": "none"
                        })),
                    },
                    mpn_protocol::CloudflareTunnelOp::StartQuick { target_url } => RootResponse {
                        ok: true,
                        message: "Started Quick Tunnel".into(),
                        logs: vec![],
                        data: Some(json!({
                            "installed": true,
                            "service_active": true,
                            "service_state": "active",
                            "mode": "quick",
                            "quick_target_url": target_url,
                            "public_url": "https://home-test-1234.trycloudflare.com"
                        })),
                    },
                    mpn_protocol::CloudflareTunnelOp::ConfigureToken { panel_hostname, .. } => {
                        RootResponse {
                            ok: true,
                            message: "Configured Named Tunnel".into(),
                            logs: vec![],
                            data: Some(json!({
                                "installed": true,
                                "service_active": true,
                                "service_state": "active",
                                "mode": "token",
                                "has_token": true,
                                "panel_hostname": panel_hostname,
                                "public_url": panel_hostname.as_ref().map(|h| format!("https://{h}"))
                            })),
                        }
                    }
                    mpn_protocol::CloudflareTunnelOp::Stop => RootResponse {
                        ok: true,
                        message: "Stopped Tunnel".into(),
                        logs: vec![],
                        data: Some(json!({
                            "installed": true,
                            "service_active": false,
                            "service_state": "inactive",
                            "mode": "none",
                            "public_url": null
                        })),
                    },
                    mpn_protocol::CloudflareTunnelOp::Logs { tail } => RootResponse {
                        ok: true,
                        message: "tunnel_logs".into(),
                        logs: vec![],
                        data: Some(json!({ "logs": format!("tail={tail}") })),
                    },
                },
                _ => RootResponse::err("unexpected request"),
            };
            let line = serde_json::to_string(&resp).unwrap() + "\n";
            stream.write_all(line.as_bytes()).await.unwrap();
        }
    });

    // 5. Register site "demo" so site file manager routes resolve an owned site.
    let key = Uuid::new_v4().to_string();
    let site_payload = json!({
        "name": "demo",
        "system_user": "site_demo",
        "root_dir": "/home/site_demo/www",
        "hostnames": ["demo.example.com"],
        "runtime": {"kind": "static", "spa_fallback": false},
        "isolation": "native_systemd",
        "ssl_mode": "none",
        "speed_boost": false,
        "waf_mode": "off",
        "custom_vhost": null,
        "codebase": {"git_repo_url": "https://github.com/org/demo.git", "git_branch": "main", "post_deploy_script": null, "current_commit": null}
    });
    let create_site_resp = request(
        &app,
        Method::POST,
        "/panel/api/sites",
        &[
            auth_post[0],
            auth_post[1],
            auth_post[2],
            ("idempotency-key", key.as_str()),
        ],
        Some(site_payload),
    )
    .await;
    assert_eq!(create_site_resp.status(), StatusCode::CREATED);

    // Files happy path (including forcing .env permissions from 0644 -> 0600)
    let files_list = body_json(
        request(
            &app,
            Method::GET,
            "/panel/api/sites/demo/files",
            &auth_get,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(files_list["entries"][0]["name"], ".env");

    let file_read = body_json(
        request(
            &app,
            Method::GET,
            "/panel/api/sites/demo/file?path=.env",
            &auth_get,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(file_read["content"], "APP_ENV=prod\n");

    let file_write = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/sites/demo/file",
            &auth_post,
            Some(json!({"rel_path": ".env", "content": "APP_ENV=prod\n", "permissions": "0644", "restart_service": false})),
        )
        .await,
    )
    .await;
    assert_eq!(file_write["permissions"], "0600");

    let file_del = request(
        &app,
        Method::POST,
        "/panel/api/sites/demo/file/delete",
        &auth_post,
        Some(json!({"rel_path": ".env"})),
    )
    .await;
    assert_eq!(file_del.status(), StatusCode::OK);

    // Databases happy path
    let db_list = body_json(request(&app, Method::GET, "/panel/api/databases", &auth_get, None).await).await;
    assert_eq!(db_list["databases"][0]["name"], "shop_db");

    let db_create = request(
        &app,
        Method::POST,
        "/panel/api/databases",
        &auth_post,
        Some(json!({"engine": "postgres", "db_name": "shop_db", "username": "shop_user"})),
    )
    .await;
    assert_eq!(db_create.status(), StatusCode::CREATED);
    let db_created = body_json(db_create).await;
    assert_eq!(db_created["password"].as_str().unwrap().len(), 24);

    let db_pw = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/databases/password",
            &auth_post,
            Some(json!({"engine": "postgres", "username": "shop_user"})),
        )
        .await,
    )
    .await;
    assert_eq!(db_pw["password"].as_str().unwrap().len(), 24);

    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/databases/delete",
            &auth_post,
            Some(json!({"engine": "postgres", "db_name": "shop_db", "drop_user": "shop_user"})),
        )
        .await
        .status(),
        StatusCode::OK
    );

    let mongo_create = request(
        &app,
        Method::POST,
        "/panel/api/databases",
        &auth_post,
        Some(json!({"engine": "mongodb", "db_name": "app_mongo", "username": "app_user"})),
    )
    .await;
    assert_eq!(mongo_create.status(), StatusCode::CREATED);
    let mongo_created = body_json(mongo_create).await;
    assert_eq!(mongo_created["password"].as_str().unwrap().len(), 24);

    let mongo_pw = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/databases/password",
            &auth_post,
            Some(json!({"engine": "mongodb", "username": "app_user", "db_name": "app_mongo"})),
        )
        .await,
    )
    .await;
    assert_eq!(mongo_pw["password"].as_str().unwrap().len(), 24);

    // Cron happy path
    assert_eq!(
        request(&app, Method::GET, "/panel/api/cron", &auth_get, None)
            .await
            .status(),
        StatusCode::OK
    );
    let cron_up = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/cron",
            &auth_post,
            Some(json!({
                "id": "nightly",
                "name": "Nightly",
                "schedule": "0 2 * * *",
                "user": "root",
                "command": "echo ok",
                "enabled": true
            })),
        )
        .await,
    )
    .await;
    assert_eq!(cron_up["jobs"][0]["id"], "nightly");
    let cron_run = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/cron/nightly/run",
            &auth_post,
            Some(json!({})),
        )
        .await,
    )
    .await;
    assert_eq!(cron_run["exit_code"], 0);
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/cron/nightly/delete",
            &auth_post,
            Some(json!({})),
        )
        .await
        .status(),
        StatusCode::OK
    );

    // Docker happy path
    let docker_get = body_json(request(&app, Method::GET, "/panel/api/docker", &auth_get, None).await).await;
    assert_eq!(docker_get["available"], true);
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/docker/containers/abc123def456/restart",
            &auth_post,
            Some(json!({})),
        )
        .await
        .status(),
        StatusCode::OK
    );
    let logs = body_json(
        request(
            &app,
            Method::GET,
            "/panel/api/docker/containers/abc123def456/logs?tail=50",
            &auth_get,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(logs["logs"], "tail=50");
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/docker/stacks",
            &auth_post,
            Some(json!({
                "stack_name": "redis-cache",
                "compose_yaml": "services:\n  redis:\n    image: redis:7-alpine\n    ports:\n      - \"127.0.0.1:6379:6379\"\n"
            })),
        )
        .await
        .status(),
        StatusCode::OK
    );

    // Security & Runtimes happy path
    let sec_get = body_json(request(&app, Method::GET, "/panel/api/security", &auth_get, None).await).await;
    assert_eq!(sec_get["firewall_backend"], "ufw");
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/security",
            &auth_post,
            Some(json!({"op": "firewall_allow_port", "port": 8080, "proto": "tcp"})),
        )
        .await
        .status(),
        StatusCode::OK
    );
    let rt_get = body_json(request(&app, Method::GET, "/panel/api/runtimes", &auth_get, None).await).await;
    assert_eq!(rt_get[0]["id"], "nginx");
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/runtimes/install",
            &auth_post,
            Some(json!({"runtime_label": "node-22"})),
        )
        .await
        .status(),
        StatusCode::OK
    );
    for db_rt in ["mongodb", "redis", "mariadb", "postgresql"] {
        assert_eq!(
            request(
                &app,
                Method::POST,
                "/panel/api/runtimes/install",
                &auth_post,
                Some(json!({"runtime_label": db_rt})),
            )
            .await
            .status(),
            StatusCode::OK,
            "install {db_rt}"
        );
    }

    // Day-2 website operations: logs, update hostnames/ssl, and delete
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/panel/api/sites/demo/logs?kind=invalid",
            &auth_get,
            None,
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/panel/api/sites/unknown-site/logs?kind=nginx_error",
            &auth_get,
            None,
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    let site_logs_resp = body_json(
        request(
            &app,
            Method::GET,
            "/panel/api/sites/demo/logs?kind=nginx_error&tail=100",
            &auth_get,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(site_logs_resp["kind"], "nginx_error");
    assert_eq!(site_logs_resp["logs"], "kind=NginxError;tail=100");

    // Conflicting panel host (192.0.2.10 or panel.example.com — check HOST from server-tests fixture)
    let update_ok = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/sites/demo/update",
            &auth_post,
            Some(json!({
                "hostnames": ["demo.example.com", "www.demo.example.com"],
                "ssl_mode": "lets_encrypt",
                "spa_fallback": true
            })),
        )
        .await,
    )
    .await;
    assert_eq!(
        update_ok["hostnames"],
        json!(["demo.example.com", "www.demo.example.com"])
    );
    assert_eq!(update_ok["ssl_mode"], "lets_encrypt");
    assert_eq!(update_ok["spa_fallback"], true);

    let ov_after_update =
        body_json(request(&app, Method::GET, "/panel/api/overview", &auth_get, None).await).await;
    assert_eq!(
        ov_after_update["sites"][0]["hostnames"],
        json!(["demo.example.com", "www.demo.example.com"])
    );

    let delete_resp = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/sites/demo/delete",
            &auth_post,
            Some(json!({"purge_files": true})),
        )
        .await,
    )
    .await;
    assert_eq!(delete_resp["deleted"], true);
    assert_eq!(delete_resp["status"], "removed");

    let ov_after_delete =
        body_json(request(&app, Method::GET, "/panel/api/overview", &auth_get, None).await).await;
    assert!(ov_after_delete["sites"].as_array().unwrap().is_empty());

    // AI Config (BYOK masking), Security Triage, Guarded Execute, and Incident Memory
    let ai_cfg_save = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/ai/config",
            &auth_post,
            Some(json!({
                "enabled": true,
                "mode": "guarded",
                "allow_log_reading": true,
                "fast_provider_id": "gemini-flash",
                "deep_provider_id": "claude-sonnet",
                "providers": [
                    {
                        "id": "claude-sonnet",
                        "name": "Claude Sonnet",
                        "kind": "anthropic",
                        "model": "claude-sonnet-4-5",
                        "api_key": "sk-ant-test-secret-key-8899",
                        "priority": 1
                    },
                    {
                        "id": "gemini-flash",
                        "name": "Gemini Flash",
                        "kind": "gemini",
                        "model": "gemini-2.5-flash",
                        "api_key": "AIzaSyTestSecretKey1234",
                        "priority": 2
                    }
                ],
                "telegram_chat_id": ""
            })),
        )
        .await,
    )
    .await;
    assert_eq!(ai_cfg_save["enabled"], true);
    assert_eq!(ai_cfg_save["providers"][0]["has_api_key"], true);
    let ai_cfg_get =
        body_json(request(&app, Method::GET, "/panel/api/ai/config", &auth_get, None).await).await;
    let serialized = serde_json::to_string(&ai_cfg_get).unwrap();
    assert!(!serialized.contains("sk-ant-test-secret-key-8899"));
    assert!(!serialized.contains("AIzaSyTestSecretKey1234"));

    // Disable AI external calls for deterministic offline triage assertion
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/ai/config",
            &auth_post,
            Some(json!({
                "enabled": false,
                "mode": "guarded",
                "allow_log_reading": true,
                "providers": [],
                "telegram_chat_id": ""
            })),
        )
        .await
        .status(),
        StatusCode::OK
    );
    let triage_resp = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/ai/triage",
            &auth_post,
            Some(json!({"auto_mitigate": false})),
        )
        .await,
    )
    .await;
    assert_eq!(triage_resp["triage"]["risk_score"], 30);
    assert!(!triage_resp["proposed_actions"].as_array().unwrap().is_empty());

    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/ai/execute",
            &auth_post,
            Some(json!({"action": "firewall_block_ip", "ip": "127.0.0.1", "reason": "bad"})),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/ai/execute",
            &auth_post,
            Some(json!({"action": "firewall_block_ip", "ip": "203.0.113.55", "reason": "Flood 4xx"})),
        )
        .await
        .status(),
        StatusCode::OK
    );

    let mem_add = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/ai/memory",
            &auth_post,
            Some(json!({"title": "Flood 203.0.113.55", "summary": "Blocked via UFW", "severity": "high"})),
        )
        .await,
    )
    .await;
    let mem_id = mem_add[0]["id"].as_str().unwrap().to_string();
    let mem_after_del = body_json(
        request(
            &app,
            Method::POST,
            &format!("/panel/api/ai/memory/{mem_id}/delete"),
            &auth_post,
            Some(json!({})),
        )
        .await,
    )
    .await;
    assert!(mem_after_del.as_array().unwrap().is_empty());

    // 14. AI-First full operational execution (Tier-1, Tier-2 confirmation guard, batch, audit)
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/ai/execute",
            &auth_post,
            Some(json!({
                "action": "delete_database",
                "engine": "postgres",
                "db_name": "shop_db",
                "reason": "Unconfirmed drop"
            })),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let ai_db = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/ai/execute",
            &auth_post,
            Some(json!({
                "action": "create_database",
                "engine": "postgres",
                "db_name": "ai_app_db",
                "username": "ai_app_user",
                "reason": "Provision DB for new app"
            })),
        )
        .await,
    )
    .await;
    assert_eq!(ai_db["ok"], true);
    assert!(ai_db["password"].as_str().unwrap().len() >= 20);

    let batch = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/ai/execute-batch",
            &auth_post,
            Some(json!({
                "actions": [
                    {"action": "firewall_allow_port", "port": 8080, "proto": "tcp", "reason": "Open API port"},
                    {"action": "install_runtime", "runtime_label": "redis", "reason": "Install Redis cache"}
                ]
            })),
        )
        .await,
    )
    .await;
    assert_eq!(batch["ok"], true);
    assert_eq!(batch["completed"], 2);

    let audit = body_json(
        request(&app, Method::GET, "/panel/api/ai/audit", &[("cookie", &cookie)], None).await,
    )
    .await;
    assert!(audit.as_array().unwrap().len() >= 3);

    // 14b. AI Watchdog 24/7 (enable auto-block with risk_threshold=25 against mock triage risk=30)
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/ai/config",
            &auth_post,
            Some(json!({
                "enabled": false,
                "mode": "guarded",
                "allow_log_reading": true,
                "providers": [],
                "telegram_chat_id": "",
                "watchdog": {
                    "enabled": true,
                    "interval_secs": 120,
                    "risk_threshold": 25,
                    "auto_block_attackers": true,
                    "auto_heal_sites": true,
                    "cpu_alert_percent": 90,
                    "ram_alert_percent": 90,
                    "disk_alert_percent": 85,
                    "daily_digest_hour_utc": 1
                }
            })),
        )
        .await
        .status(),
        StatusCode::OK
    );
    let wd_run = body_json(
        request(&app, Method::POST, "/panel/api/ai/watchdog/run", &auth_post, Some(json!({}))).await,
    )
    .await;
    assert_eq!(wd_run["ok"], true);
    assert_eq!(wd_run["risk_score"], 30);
    assert_eq!(wd_run["status"]["total_auto_blocks"], 1);
    assert_eq!(wd_run["status"]["last_status"], "mitigated");

    let wd_state = body_json(
        request(&app, Method::GET, "/panel/api/ai/watchdog", &[("cookie", &cookie)], None).await,
    )
    .await;
    assert_eq!(wd_state["config"]["enabled"], true);
    assert_eq!(wd_state["status"]["total_scans"], 1);

    let wd_digest = body_json(
        request(&app, Method::POST, "/panel/api/ai/watchdog/digest", &auth_post, Some(json!({}))).await,
    )
    .await;
    assert_eq!(wd_digest["ok"], true);
    assert!(wd_digest["digest"].as_str().unwrap().contains("Báo cáo VPS ngày"));

    // 15. Built-in Cloudflare Tunnel routes (SSRF rejection, Quick Tunnel, Named Token, Stop, Logs)
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/panel/api/tunnel/quick",
            &auth_post,
            Some(json!({"target_url": "http://169.254.169.254"})),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let quick = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/tunnel/quick",
            &auth_post,
            Some(json!({"target_url": "https://127.0.0.1:443"})),
        )
        .await,
    )
    .await;
    assert_eq!(quick["public_url"], "https://home-test-1234.trycloudflare.com");
    assert_eq!(quick["allowed_origins"][0], "https://home-test-1234.trycloudflare.com");

    let named = body_json(
        request(
            &app,
            Method::POST,
            "/panel/api/tunnel/token",
            &auth_post,
            Some(json!({
                "token": "eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJhYmNkZWZnaCJ9",
                "panel_hostname": "panel.home.example.com"
            })),
        )
        .await,
    )
    .await;
    assert_eq!(named["allowed_origins"][0], "https://panel.home.example.com");

    let tlogs = body_json(
        request(&app, Method::GET, "/panel/api/tunnel/logs?tail=50", &[("cookie", &cookie)], None).await,
    )
    .await;
    assert_eq!(tlogs["logs"], "tail=50");

    let stopped = body_json(
        request(&app, Method::POST, "/panel/api/tunnel/stop", &auth_post, Some(json!({}))).await,
    )
    .await;
    assert_eq!(stopped["service_active"], false);
    assert!(stopped["allowed_origins"].as_array().unwrap().is_empty());

    let overview = body_json(
        request(
            &app,
            Method::GET,
            "/panel/api/overview",
            &[("cookie", &cookie)],
            None,
        )
        .await,
    )
    .await;
    let history = overview["telemetry_history"]
        .as_array()
        .expect("telemetry_history should be an array");
    assert!(!history.is_empty(), "telemetry_history should contain at least 1 sample");
    assert!(history[0]["timestamp"].is_string());
    assert!(history[0]["cpu_usage_percent"].is_number());
    assert!(history[0]["ram_percent"].is_number());
    assert!(history[0]["disk_percent"].is_number());

    helper.abort();
}
