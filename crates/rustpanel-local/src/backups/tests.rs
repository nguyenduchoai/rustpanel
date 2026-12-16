use super::*;
use chrono::{Days, TimeZone, Utc};
use mpn_protocol::BackupAction;
use mpn_protocol::{CodebaseConfig, IsolationEngine, RuntimeConfig, SiteConfig, SslMode, WafMode};
use state::Phase;
use std::os::unix::fs::PermissionsExt;
use uuid::Uuid;

fn source() -> Source {
    Source {
        owner: Uuid::new_v4(),
        config: SiteConfig {
            name: "demo".into(),
            system_user: "site_demo".into(),
            root_dir: "/home/site_demo/www".into(),
            hostnames: vec!["demo.example.com".into()],
            runtime: RuntimeConfig::Static {
                spa_fallback: false,
            },
            isolation: IsolationEngine::NativeSystemd,
            codebase: CodebaseConfig {
                git_repo_url: Some("https://example.com/group/site.git".into()),
                git_branch: "main".into(),
                ..Default::default()
            },
            ssl_mode: SslMode::None,
            waf_mode: WafMode::Off,
            nginx_options: Default::default(),
            speed_boost: false,
            custom_vhost: None,
        },
    }
}

#[test]
fn scheduled_backups_claim_only_the_latest_missed_slot_across_restarts() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::new(tmp.path());
    let origin = Utc.with_ymd_and_hms(2026, 1, 1, 18, 0, 0).unwrap();
    let source = source();
    store
        .change(|s| Ok(((), s.schedule(source.clone(), "remote".into(), 17, origin)?)))
        .unwrap();
    assert!(!store
        .change(|s| {
            let changed = s.due(origin)?;
            Ok((changed, changed))
        })
        .unwrap());
    drop(store);
    let store = Store::new(tmp.path());
    let later = origin + Days::new(4);
    store
        .change(|s| {
            assert!(s.due(later)?);
            Ok(((), true))
        })
        .unwrap();
    // Resubmitting the same schedule cannot reset its cursor or start a second operation.
    store
        .change(|s| Ok(((), s.schedule(source.clone(), "remote".into(), 17, later)?)))
        .unwrap();
    drop(store);
    let store = Store::new(tmp.path());
    store
        .change(|s| {
            let job = &s.tasks[0].job;
            assert_eq!(
                job.scheduled_for,
                Some(Utc.with_ymd_and_hms(2026, 1, 5, 17, 0, 0).unwrap())
            );
            assert_eq!(
                s.schedules()[0].next_run,
                Utc.with_ymd_and_hms(2026, 1, 6, 17, 0, 0).unwrap()
            );
            assert!(!s.due(later)?);
            assert!(!s.due(later + Days::new(2))?); // pending job owns this site and repository
            s.tasks[0].job.phase = Phase::Succeeded;
            assert!(s.due(later + Days::new(2))?);
            assert_eq!(s.tasks.len(), 2);
            assert!(s.remove_schedule("demo", "remote"));
            assert!(!s.due(later + Days::new(7))?);
            Ok(((), true))
        })
        .unwrap();
    let meta = std::fs::metadata(tmp.path().join("backups-v1/state.json")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    std::fs::remove_file(tmp.path().join("backups-v1/state.json")).unwrap();
    assert!(store.read(|s| Ok(s.tasks.len())).is_err());
}

#[test]
fn uncertain_replies_and_mismatching_snapshots_never_confirm_a_restore() {
    use super::worker::test_receipt_phase;
    use serde_json::json;
    let mut history = state::History::default();
    let id = "a".repeat(64);
    history
        .enqueue(
            source(),
            "remote".into(),
            BackupAction::Restore {
                snapshot: id.clone(),
            },
            None,
            None,
            Utc::now(),
        )
        .unwrap();
    let task = &history.tasks[0];
    let path = format!("/var/lib/mpn/backups/restored/{}", task.job.id);
    let result = |s: &str, p: &str| json!({"status":"completed","result":{"success":true,"data":{"snapshot":s,"restore_path":p}}});
    for bad in [
        json!({"status":"interrupted"}),
        json!({"status":"closed"}),
        json!({"status":"completed","result":{"success":true}}),
        result(&"b".repeat(64), &path),
        result(&id, "/tmp/elsewhere"),
    ] {
        assert_eq!(test_receipt_phase(task, bad), Some(Phase::Interrupted));
    }
    assert_eq!(test_receipt_phase(task, json!({"status":"absent"})), None);
    assert_eq!(
        test_receipt_phase(task, result(&id, &path)),
        Some(Phase::Succeeded)
    );
    assert_eq!(
        test_receipt_phase(
            task,
            json!({"status":"completed","result":{"success":false,"data":{}}})
        ),
        Some(Phase::Failed)
    );
}
