use super::containers::Project;
use mpn_protocol::ImportManifest;
use std::process::Command;
use uuid::Uuid;

#[test]
fn extraction_preserves_binary_data_and_rejects_links_traversal_duplicates_and_wrong_totals() {
    let test = r#"
import io, os, sys, tarfile, tempfile
ns={'__name__':'test'}
exec(sys.argv[1],ns)
def run(members, count, size):
    b=io.BytesIO()
    with tarfile.open(fileobj=b,mode='w') as t:
        for name,kind,data in members:
            item=tarfile.TarInfo(name); item.type=kind
            if kind==tarfile.REGTYPE: item.size=len(data)
            elif kind in (tarfile.SYMTYPE,tarfile.LNKTYPE): item.linkname=data
            t.addfile(item,io.BytesIO(data) if kind==tarfile.REGTYPE else None)
    b.seek(0)
    ns['extract'](b,count,size)
with tempfile.TemporaryDirectory() as parent:
    os.chdir(parent)
    os.mkdir('good'); os.chdir('good')
    payload=bytes(range(256))*5
    run([('media',tarfile.DIRTYPE,b''),('media/upload.bin',tarfile.REGTYPE,payload)],1,len(payload))
    assert open('media/upload.bin','rb').read()==payload
    os.chdir('..')
    bad=[
        ([('../escape',tarfile.REGTYPE,b'no')],1,2),
        ([('/escape',tarfile.REGTYPE,b'no')],1,2),
        ([('copy',tarfile.LNKTYPE,'../outside')],1,1),
        ([('link',tarfile.SYMTYPE,'../outside')],1,1),
        ([('pipe',tarfile.FIFOTYPE,b'')],1,1),
        ([('a',tarfile.REGTYPE,b'x'),('a',tarfile.REGTYPE,b'z')],2,2),
        ([('a',tarfile.REGTYPE,b'x')],1,0),
        ([('a',tarfile.REGTYPE,b'x')],2,1),
    ]
    for n,(members,count,size) in enumerate(bad):
        os.mkdir(str(n)); os.chdir(str(n))
        try: run(members,count,size)
        except ValueError: pass
        else: raise AssertionError(n)
        os.chdir('..')
    assert not os.path.exists('escape')
    os.chdir('/')
"#;
    assert!(Command::new("python3")
        .args(["-I", "-c", test, include_str!("extract.py")])
        .status()
        .unwrap()
        .success());
}

fn manifest(runtime: &str) -> ImportManifest {
    let mut m = ImportManifest {
        runtime: runtime.into(),
        domain: "test.example".into(),
        databases: vec![],
        files_sha256: "ab".repeat(32),
        files_bytes: 10240,
        database_sha256: vec![],
        database_bytes: vec![],
        file_count: 2,
        file_payload_bytes: 40,
        database_tables: vec![],
    };
    if runtime == "wordpress" {
        m.databases.push("old_db".into());
        m.database_bytes.push(240);
        m.database_sha256.push("cd".repeat(32));
        m.database_tables.push([("wp_options".into(), 15)].into());
    }
    m
}

#[test]
fn manifest_rejects_unaccounted_database_objects_and_shell_or_sql_names() {
    let good = manifest("wordpress");
    good.validate().unwrap();
    for invalid in ["", "table`name", "../escape", "a; select now()"] {
        let mut bad = good.clone();
        bad.database_tables[0].insert(invalid.into(), 0);
        assert!(bad.validate().is_err());
    }
    let mut bad = good.clone();
    bad.runtime = "static".into();
    assert!(bad.validate().is_err());
    let mut bad = good.clone();
    bad.database_bytes[0] = u64::MAX;
    assert!(bad.validate().is_err());
    let mut bad = good;
    bad.file_count = 0;
    assert!(bad.validate().is_err());
    manifest("php").validate().unwrap();
}

#[test]
fn generated_project_keeps_database_private_and_never_runs_imported_compose_or_php_on_host() {
    let temp = std::env::temp_dir().join(Uuid::new_v4().to_string());
    std::fs::create_dir(&temp).unwrap();
    let key = Uuid::new_v4();
    let project = Project::new(&temp, Uuid::new_v4(), key);
    for runtime in ["static", "php", "wordpress"] {
        project.write_config(&manifest(runtime), 12785).unwrap();
        let yaml = std::fs::read_to_string(temp.join("compose.yaml")).unwrap();
        assert!(yaml.contains("127.0.0.1:12785:80") && yaml.contains("@sha256:"));
        assert!(
            !yaml.contains("docker.sock")
                && !yaml.contains("privileged:")
                && !yaml.contains("3306:")
        );
        assert_eq!(
            yaml.contains("database:/var/lib/mysql"),
            runtime == "wordpress"
        );
        assert_eq!(yaml.contains("apache2-foreground"), runtime != "static");
        assert_eq!(
            yaml.matches(&key.to_string()).count(),
            if runtime == "wordpress" { 4 } else { 2 }
        );
    }
    std::fs::remove_dir_all(temp).unwrap();
}

#[test]
fn legacy_wordpress_origin_upgrade_adds_only_a_web_mount_and_is_idempotent() {
    let dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
    std::fs::create_dir(&dir).unwrap();
    let project = Project::new(&dir, Uuid::new_v4(), Uuid::new_v4());
    project.write_config(&manifest("wordpress"), 12457).unwrap();
    let mount = super::wordpress_origin::ASSETS;
    let fresh = std::fs::read_to_string(dir.join("compose.yaml")).unwrap();
    assert_eq!(fresh.matches(mount).count(), 1);
    let original = fresh.replace(mount, "");
    std::fs::write(dir.join("compose.yaml"), &original).unwrap();
    std::fs::remove_file(dir.join("wordpress-core.conf")).unwrap();
    let base = std::fs::read(dir.join("apache.conf")).unwrap();
    assert_eq!(
        project.configure_core_files().unwrap().as_deref(),
        Some(original.as_str())
    );
    let after = std::fs::read_to_string(dir.join("compose.yaml")).unwrap();
    assert_eq!(after.replace(mount, ""), original);
    assert_eq!(after.matches(mount).count(), 1);
    assert_eq!(std::fs::read(dir.join("apache.conf")).unwrap(), base);
    assert_eq!(project.configure_core_files().unwrap(), None);
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        dir.join("wordpress-core.conf"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    std::fs::write(dir.join("wordpress-core.conf"), "custom").unwrap();
    assert!(project.configure_core_files().is_err());
    assert_eq!(
        std::fs::read_to_string(dir.join("compose.yaml")).unwrap(),
        after
    );
    std::fs::remove_dir_all(dir).unwrap();
}
