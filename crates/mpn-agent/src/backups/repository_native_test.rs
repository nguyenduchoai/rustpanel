use super::{restore, save, snapshots};
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::CString,
    fs, io,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::Path,
    process::{Command, Stdio},
};
use uuid::Uuid;

const TEST: &str =
    "backups::repository::native_test::restores_an_exact_snapshot_in_a_private_linux_root";
const ENGINE: &str = "/usr/local/lib/rustpanel/rustic";
const PROFILE: &str = "/etc/rustpanel/backups/local/profile.toml";
const PASSWORD: &str = "/etc/rustpanel/backups/local/password";
const PRIVATE_ROOT: &str = "RUSTPANEL_TEST_PRIVATE_CHROOT";

fn private_dir(p: &Path) {
    fs::create_dir_all(p).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
}

fn enter_root(path: &Path) {
    // Only the separately spawned test process is jailed. Even absolute production paths now
    // resolve exclusively inside the fresh directory; the parent removes it after the test.
    let dest = CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(
        unsafe { libc::chroot(dest.as_ptr()) },
        0,
        "chroot: {}",
        io::Error::last_os_error()
    );
    env::set_current_dir("/").unwrap();
}

fn round_trip() {
    let status = Command::new(ENGINE)
        .args(["--no-cache", "-P", PROFILE, "-p", PASSWORD, "init"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    let original = Uuid::new_v4();
    let replacement = Uuid::new_v4();
    let stage = Path::new("/source");
    let file = stage.join("wp-image.png");
    private_dir(stage);
    fs::write(&file, b"first version").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    std::os::unix::fs::chown(&file, Some(33), Some(34)).unwrap();
    let first = save("local", "wordpress", original, stage).unwrap();
    fs::write(&file, b"second version").unwrap();
    let second = save("local", "wordpress", original, stage).unwrap();
    let foreign = save("local", "wordpress", replacement, stage).unwrap();
    let catalog = snapshots("local", "wordpress", original).unwrap();
    assert_eq!(
        catalog.iter().map(|s| &s.id).collect::<Vec<_>>(),
        [&second, &first]
    );
    fs::remove_dir_all(stage).unwrap();
    let dest = Path::new("/recovery");
    private_dir(dest);
    assert!(restore("local", "wordpress", original, &foreign, dest).is_err());
    assert!(fs::read_dir(dest).unwrap().next().is_none());
    restore("local", "wordpress", original, &first, dest).unwrap();
    assert!(restore("local", "wordpress", original, &second, dest).is_err());
    let file = dest.join("wp-image.png");
    assert_eq!(fs::read(&file).unwrap(), b"first version");
    let mode = fs::metadata(&file).unwrap();
    assert_eq!(
        (mode.uid(), mode.gid(), mode.mode() & 0o7777),
        (33, 34, 0o640)
    );
}

#[test]
#[ignore = "Linux root with CAP_SYS_CHROOT and the pinned static rustic binary (RUSTPANEL_TEST_RUSTIC_BIN)"]
fn restores_an_exact_snapshot_in_a_private_linux_root() {
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "Run the opt-in regression as root in a Linux container."
    );
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    if env::var_os(PRIVATE_ROOT).is_none() {
        let binary = env::var_os("RUSTPANEL_TEST_RUSTIC_BIN").unwrap_or_else(|| ENGINE.into());
        let status = Command::new(env::current_exe().unwrap())
            .args(["--ignored", "--exact", TEST, "--nocapture"])
            .env_clear()
            .env(PRIVATE_ROOT, "1")
            .env("TMPDIR", root.path())
            .env(
                "RUSTPANEL_TEST_RUSTIC_BIN",
                fs::canonicalize(binary).unwrap(),
            )
            .status()
            .unwrap();
        assert!(status.success());
        // Ensure this exact child test actually ran even if its module path changes.
        let jail = fs::read_dir(root.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(
            fs::read(jail.join("recovery/wp-image.png")).unwrap(),
            b"first version"
        );
        return;
    }
    // Always create the jail ourselves, even when launched with a pre-set environment.
    let dest = root.path();
    for p in [
        "etc",
        "etc/rustpanel",
        "etc/rustpanel/backups",
        "etc/rustpanel/backups/local",
        "usr",
        "usr/local",
        "usr/local/lib",
        "usr/local/lib/rustpanel",
        "var",
        "var/backups",
        "dev",
        "proc/self",
    ] {
        private_dir(&dest.join(p));
    }
    let bin = env::var_os("RUSTPANEL_TEST_RUSTIC_BIN").unwrap_or_else(|| ENGINE.into());
    let mut file = fs::File::open(bin).expect("Provide the pinned static Linux rustic executable");
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash).unwrap();
    let expected = match env::consts::ARCH {
        "aarch64" => "2150b8b3f2ca73a859f32fae090f2dce136daee31084323dfc97b46befeace5c",
        "x86_64" => "ab2998f1b3ca85ce94a814ab353b8d084535f68485125fd0095433ecd039d5e5",
        arch => panic!("Unsupported Linux architecture: {arch}"),
    };
    assert_eq!(hex::encode(hash.finalize()), expected);
    use std::io::Seek;
    file.rewind().unwrap();
    let engine = dest.join(ENGINE.trim_start_matches('/'));
    io::copy(&mut file, &mut fs::File::create(&engine).unwrap()).unwrap();
    fs::set_permissions(engine, fs::Permissions::from_mode(0o755)).unwrap();
    for (name, data) in [
        (
            PROFILE,
            "[repository]\nrepository=\"/var/backups/test\"\n".to_owned(),
        ),
        (PASSWORD, Uuid::new_v4().to_string()),
    ] {
        let name = dest.join(name.trim_start_matches('/'));
        fs::write(&name, data).unwrap();
        fs::set_permissions(name, fs::Permissions::from_mode(0o600)).unwrap();
    }
    // Empty regular file suffices for redirected fds and avoids creating any device in the jail.
    fs::File::create(dest.join("dev/null")).unwrap();
    // The static CLI obtains its application path with readlink(/proc/self/exe).
    std::os::unix::fs::symlink(ENGINE, dest.join("proc/self/exe")).unwrap();
    enter_root(dest);
    round_trip();
}
