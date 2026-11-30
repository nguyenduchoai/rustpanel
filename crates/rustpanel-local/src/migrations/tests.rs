use super::*;
use std::fs;

fn local(dir: &std::path::Path) -> Manager {
    let api = SiteManager::new(
        dir.join("state"),
        dir.join("offline.sock").display().to_string(),
        "192.0.2.10".into(),
        443,
    )
    .unwrap();
    Manager::new(Arc::new(api))
}

fn sample(phase: Phase) -> Job {
    let item = SourceSite {
        domain: "shop.example.com".into(),
        aliases: vec!["www.shop.example.com".into()],
        runtime: "static".into(),
        databases: vec![],
        blockers: vec![],
    };
    Job {
        id: Uuid::new_v4(),
        panel: SourcePanel::Aapanel,
        domain: item.domain.clone(),
        site: destination::site("web", &item, false).unwrap(),
        phase,
        detail: String::new(),
        updated_at: Utc::now(),
        files: 0,
        bytes: 0,
        tables: 0,
        rows: 0,
    }
}

#[test]
fn refuses_own_machine_and_metadata_even_in_ipv6_mapped_form() {
    for v in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "169.254.169.254",
        "::ffff:169.254.1.1",
        "0.0.0.0",
        "ff02::1",
    ] {
        assert!(destination::remote_ip(v.parse().unwrap()).is_err(), "{v}");
    }
    assert!(destination::remote_ip("192.0.2.127".parse().unwrap()).is_ok());
}

#[tokio::test]
async fn a_restart_discards_partial_copies_and_never_reports_an_offline_import_as_verified() {
    let dir = tempfile::tempdir().unwrap();
    let copy = sample(Phase::Copying);
    let saved = sample(Phase::Staged);
    {
        let m = local(dir.path());
        for job in [&copy, &saved] {
            m.jobs.create(job).unwrap();
        }
        fs::write(m.jobs.input(copy.id).join("site.tar"), b"incomplete").unwrap();
        fs::write(
            m.jobs.input(saved.id).join("manifest.json"),
            b"verified export",
        )
        .unwrap();
    }
    let m = local(dir.path());
    m.maintain().await.unwrap();
    assert!(m.jobs.load(copy.id).unwrap().unwrap().phase == Phase::Interrupted);
    assert!(!m.jobs.input(copy.id).exists());
    assert!(m.jobs.load(saved.id).unwrap().unwrap().phase == Phase::Restoring);
    assert!(m.jobs.input(saved.id).join("manifest.json").is_file());
    let initial = m.sites.imported_status(saved.id).unwrap().unwrap();
    assert_eq!(initial.status, "pending");
    m.maintain().await.unwrap();
    assert_eq!(
        m.sites
            .imported_status(saved.id)
            .unwrap()
            .unwrap()
            .operation_id,
        initial.operation_id
    );
}

#[tokio::test]
async fn a_running_transfer_is_left_alone_and_private_data_never_enters_job_history() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let m = local(dir.path());
    let job = sample(Phase::Copying);
    m.active.lock().unwrap().insert(job.id);
    m.jobs.create(&job).unwrap();
    let input = m.jobs.input(job.id);
    assert_eq!(input.metadata().unwrap().permissions().mode() & 0o077, 0);
    fs::write(input.join("db-0.sql"), b"private-fixture-content").unwrap();
    m.maintain().await.unwrap();
    assert!(m.jobs.load(job.id).unwrap().unwrap().phase == Phase::Copying);
    let history = serde_json::to_string(&m.jobs.list().unwrap()).unwrap();
    assert!(!history.contains("private-fixture-content"));
}
