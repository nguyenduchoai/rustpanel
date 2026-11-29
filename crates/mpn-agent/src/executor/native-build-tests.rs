use super::{cargo_build_command, runuser_command};
use std::ffi::OsStr;

#[test]
fn runtime_path_is_applied_after_runuser() {
    let runtime_path = "/opt/mpn/node/22/bin:/usr/local/bin:/usr/bin:/bin";
    let command = runuser_command("nobody", "sh", &[("PATH", runtime_path)]);
    assert_eq!(command.get_program(), "runuser");
    assert!(!command.get_envs().any(|(key, _)| key == "PATH"));
    let path_arg = format!("PATH={runtime_path}");
    let expected = ["-u", "nobody", "--", "/usr/bin/env", &path_arg, "sh"];
    assert!(command.get_args().eq(expected.map(OsStr::new)));
}

#[test]
fn cargo_registry_cache_is_private_to_each_site() {
    for owner in ["build_one", "build_two"] {
        let cache = format!("/home/{owner}/.cache");
        let target = format!("{cache}/cargo-target");
        let command = cargo_build_command(owner, "/tmp", "stable", &target);
        let get_env = |name| {
            command
                .get_envs()
                .find(|(key, _)| *key == name)
                .and_then(|(_, value)| value)
        };
        assert_eq!(
            get_env("CARGO_HOME"),
            Some(OsStr::new(&format!("{cache}/cargo")))
        );
        assert_eq!(get_env("CARGO_TARGET_DIR"), Some(OsStr::new(&target)));
    }
}
