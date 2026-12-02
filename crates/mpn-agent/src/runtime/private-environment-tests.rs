use super::*;
use crate::{build_site_plan, execute_plan_transactional, plan_preview, TransactionalFileSnapshot};
use mpn_protocol::{ExecutionPlan, PlanStep};
use serde_json::json;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

const PASSWORD: &str = "  RP_SYNTHETIC ô$VAR `literal` %n '#;= \"x\" \\$ \\\\ \\  ";

struct FixtureDir(PathBuf);

impl FixtureDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("mpn-credentials-{}", uuid::Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn plan() -> ExecutionPlan {
    let site: SiteConfig = serde_json::from_value(json!({
        "name": "cred-fixture", "root_dir": "/home/site_cred_fixture/www",
        "system_user": "site_cred_fixture", "hostnames": ["test.invalid"],
        "runtime": {
            "kind": "go", "version": "1.24", "binary_name": "example",
            "execution_mode": { "mode":"prebuilt_binary", "relative_binary_path":"app" },
            "runtime_args": [], "internal_port": 16381, "memory_mb": 128,
            "env_vars": { "DB_PASSWORD": PASSWORD, "EMPTY_VALUE": "" }
        },
        "isolation": "native_systemd", "ssl_mode":"none", "speed_boost":false
    }))
    .unwrap();
    build_site_plan(&site).unwrap()
}

fn private_env_and_unit(plan: &mut ExecutionPlan, dir: &Path) -> (PathBuf, PathBuf) {
    let file = dir.join("fixture.env");
    let unit = dir.join("fixture.service");
    let live = service_environment_path(&plan.site_name);
    plan.steps.retain_mut(|step| match step {
        PlanStep::WriteServiceEnvironment { path, .. } => {
            assert_eq!(*path, live);
            *path = file.display().to_string();
            true
        }
        PlanStep::WriteConfigFile { path, content, .. } if path.ends_with(".service") => {
            *path = unit.display().to_string();
            *content = content.replace(&live, file.to_str().unwrap());
            true
        }
        _ => false,
    });
    assert_eq!(plan.steps.len(), 2);
    (file, unit)
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn legacy_unit_and_preview_are_replaced_without_disclosing_runtime_values() {
    let dir = FixtureDir::new();
    let mut plan = plan();
    let unit = plan.generated_systemd_unit.as_deref().unwrap();
    assert!(unit.contains("EnvironmentFile=/etc/mpn/service-env/cred-fixture.env"));
    assert!(!unit.contains("DB_PASSWORD"));
    assert!(!serde_json::to_string(&plan)
        .unwrap()
        .contains("RP_SYNTHETIC"));
    assert!(!format!("{plan:?}").contains("RP_SYNTHETIC"));

    let preview = dir.0.join("configs");
    let mirror = preview.join("systemd/mpn-app-cred-fixture.service");
    fs::create_dir_all(mirror.parent().unwrap()).unwrap();
    fs::write(&mirror, "Environment=\"DB_PASSWORD=synthetic-old\"").unwrap();
    fs::set_permissions(&preview, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&mirror, fs::Permissions::from_mode(0o644)).unwrap();
    plan_preview::protect_existing(&preview).unwrap();
    assert_eq!(mode(&preview), 0o700);
    plan_preview::persist(&preview, &plan).unwrap();
    assert_eq!(mode(&mirror), 0o600);
    assert_eq!(fs::read_to_string(&mirror).unwrap(), unit);

    let (file, unit) = private_env_and_unit(&mut plan, &dir.0);
    fs::write(&unit, "Environment=\"DB_PASSWORD=synthetic-old\"").unwrap();
    fs::set_permissions(&unit, fs::Permissions::from_mode(0o644)).unwrap();
    let logs = execute_plan_transactional(&plan, true).unwrap();
    assert!(!logs.join(" ").contains("RP_SYNTHETIC"));
    assert_eq!(mode(&file), 0o600);
    assert_eq!(mode(&unit), 0o644);
    assert!(!fs::read_to_string(&unit).unwrap().contains("DB_PASSWORD"));
    let expected = fs::read(&file).unwrap();
    assert!(std::str::from_utf8(&expected)
        .unwrap()
        .contains("DB_PASSWORD="));

    let mut transaction = TransactionalFileSnapshot::new();
    transaction
        .write_with_mode(file.to_str().unwrap(), b"candidate", 0o600)
        .unwrap();
    transaction.rollback_all().unwrap();
    assert_eq!(fs::read(&file).unwrap(), expected);
    assert_eq!(mode(&file), 0o600);

    // A plan received from the API is a preview. It cannot wipe private state.
    let preview_plan = serde_json::from_value(serde_json::to_value(plan).unwrap()).unwrap();
    assert!(execute_plan_transactional(&preview_plan, true).is_err());
    assert_eq!(fs::read(file).unwrap(), expected);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a Linux systemd host and root"]
fn systemd_passes_exact_private_values_to_the_site_process() {
    use std::os::unix::fs::MetadataExt;
    use std::process::Command;
    assert!(crate::is_effective_root());
    let dir = FixtureDir::new();
    let mut plan = plan();
    let (file, _) = private_env_and_unit(&mut plan, &dir.0);
    execute_plan_transactional(&plan, true).unwrap();
    assert_eq!(fs::metadata(&file).unwrap().uid(), 0);
    assert_eq!(mode(&file), 0o600);
    // An unrelated local user can reach this directory but still cannot read the file.
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o711)).unwrap();
    let readable = Command::new("runuser")
        .args(["-u", "nobody", "--", "test", "-r"])
        .arg(&file)
        .status()
        .unwrap();
    assert_eq!(readable.code(), Some(1));

    // PID 1 reads EnvironmentFile before switching to the service account.
    let out = Command::new("systemd-run").args(["--quiet", "--wait", "--pipe", "--collect",
        "-p", "User=nobody", "-p"]).arg(format!("EnvironmentFile={}", file.display()))
        .args(["/usr/bin/python3", "-c",
            "import os,sys; assert os.environ['EMPTY_VALUE'] == ''; sys.stdout.buffer.write(os.environ['DB_PASSWORD'].encode())"])
        .output().unwrap();
    assert!(
        out.status.success(),
        "systemd service failed: {}",
        out.status
    );
    assert!(
        out.stdout == PASSWORD.as_bytes(),
        "systemd changed the fixture value"
    );
}
