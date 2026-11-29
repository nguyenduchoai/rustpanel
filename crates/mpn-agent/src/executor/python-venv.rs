use super::{owner_command, run_as_owner_checked};
use std::path::Path;

const INTERPRETER_INFO: &str =
    "import json, sys\nprint(json.dumps(['%d.%d' % sys.version_info[:2], sys._base_executable]))";

pub(super) struct PreviousInterpreter {
    owner: String,
    workdir: String,
    venv: String,
    base: String,
}

impl PreviousInterpreter {
    pub(super) fn restore(&self) -> Result<(), String> {
        configure(&self.owner, &self.workdir, &self.venv, &self.base)
    }
}

fn configure(owner: &str, workdir: &str, venv: &str, interpreter: &str) -> Result<(), String> {
    run_as_owner_checked(
        owner,
        workdir,
        "uv",
        &["venv", "--allow-existing", "--python", interpreter, venv],
        &[],
    )
}

pub(super) fn ensure(
    owner: &str,
    workdir: &str,
    venv: &str,
    version: &str,
    rollback: &mut Option<PreviousInterpreter>,
) -> Result<(), String> {
    let python = format!("{venv}/bin/python");
    if Path::new(venv).join("pyvenv.cfg").is_file() && Path::new(&python).is_file() {
        // Read the running interpreter as the site user. Package directories are per Python minor.
        let result = owner_command(owner, workdir, &python, &[])
            .args(["-I", "-S", "-c", INTERPRETER_INFO])
            .output()
            .map_err(|e| format!("Cannot inspect Python environment at {venv}: {e}"))?;
        if !result.status.success() {
            return Err(format!(
                "Cannot inspect Python environment at {venv}: {}",
                String::from_utf8_lossy(&result.stderr).trim()
            ));
        }
        let (active, base): (String, String) = serde_json::from_slice(&result.stdout)
            .map_err(|e| format!("Invalid interpreter information from {venv}: {e}"))?;
        if active == version {
            return Ok(());
        }
        *rollback = Some(PreviousInterpreter {
            owner: owner.into(),
            workdir: workdir.into(),
            venv: venv.into(),
            base,
        });
    }
    configure(owner, workdir, venv, version)
}

#[cfg(test)]
mod tests {
    use super::ensure;
    use std::{env, fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

    #[test]
    fn redeploy_reuses_existing_venv_and_restores_a_changed_minor() {
        const FIXTURE: &str = "MPN_TEST_PYTHON_VENV_DIR";
        if let Ok(dir) = env::var(FIXTURE) {
            let work = Path::new(&dir);
            let venv = work.join("venv");
            let path = venv.to_str().unwrap();
            let log = work.join("calls");
            let mut previous = None;
            fs::create_dir_all(venv.join("bin")).unwrap();
            fs::write(venv.join("package-data"), b"legacy").unwrap();
            let expected_args =
                |python: &str| format!("venv\n--allow-existing\n--python\n{python}\n{path}\n");
            ensure("root", &dir, path, "3.12", &mut previous).unwrap();
            assert_eq!(fs::read_to_string(&log).unwrap(), expected_args("3.12"));
            fs::remove_file(&log).unwrap();

            fs::write(venv.join("pyvenv.cfg"), "version = 3.12.3").unwrap();
            let python = venv.join("bin/python");
            fs::write(
                &python,
                "#!/bin/sh\necho '[\"3.12\",\"/usr/bin/python3.12\"]'\n",
            )
            .unwrap();
            fs::set_permissions(python, fs::Permissions::from_mode(0o755)).unwrap();
            ensure("root", &dir, path, "3.12", &mut previous).unwrap();
            assert!(previous.is_none() && !log.exists());
            ensure("root", &dir, path, "3.13", &mut previous).unwrap();
            previous.unwrap().restore().unwrap();
            assert_eq!(
                fs::read_to_string(log).unwrap(),
                expected_args("3.13") + &expected_args("/usr/bin/python3.12")
            );
            assert_eq!(fs::read(venv.join("package-data")).unwrap(), b"legacy");
            return;
        }

        // Isolate the mock uv in a child process so other tests keep their normal PATH.
        let dir = env::temp_dir().join(format!("mpn-py-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let uv = dir.join("uv");
        fs::write(
            &uv,
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$MPN_TEST_PYTHON_VENV_DIR/calls\"\n",
        )
        .unwrap();
        fs::set_permissions(uv, fs::Permissions::from_mode(0o755)).unwrap();
        let output = Command::new(env::current_exe().unwrap())
            .args(["--exact", "executor::python_venv::tests::redeploy_reuses_existing_venv_and_restores_a_changed_minor"])
            .env(FIXTURE, &dir)
            .env("PATH", &dir)
            .output()
            .unwrap();
        fs::remove_dir_all(dir).unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}
