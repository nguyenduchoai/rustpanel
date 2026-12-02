use mpn_protocol::{SiteConfig, SslMode};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use uuid::Uuid;

pub(super) struct Project<'a> {
    pub dir: &'a Path,
    pub id: String,
    pub(super) key: Uuid,
}

fn docker() -> Command {
    let mut cmd = Command::new("/usr/bin/timeout");
    cmd.args(["-k", "10", "1800"])
        .arg(crate::docker_sock::resolve_docker_cli());
    cmd.env_remove("COMPOSE_FILE")
        .env_remove("COMPOSE_PROFILES")
        .env_remove("COMPOSE_PROJECT_NAME");
    cmd
}

pub(super) fn safe_output(mut cmd: Command, error: &'static str) -> Result<Output, String> {
    let out = cmd.stderr(Stdio::null()).output().map_err(|_| error)?;
    if out.status.success() {
        Ok(out)
    } else {
        Err(error.into())
    }
}

impl<'a> Project<'a> {
    pub fn new(dir: &'a Path, id: Uuid, key: Uuid) -> Self {
        Self {
            dir,
            id: format!("rpimp-{}", id.simple()),
            key,
        }
    }

    pub(super) fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = docker();
        cmd.current_dir(self.dir)
            .args([
                "compose",
                "--env-file",
                "/dev/null",
                "-p",
                &self.id,
                "-f",
                "compose.yaml",
            ])
            .args(args);
        cmd
    }

    pub fn run(&self, args: &[&str], message: &'static str) -> Result<(), String> {
        safe_output(self.cmd(args), message).map(|_| ())
    }

    pub fn docker_storage(&self) -> Result<PathBuf, String> {
        let mut cmd = docker();
        cmd.args(["info", "--format", "{{.DockerRootDir}}"]);
        let out = safe_output(cmd, "Cannot identify the destination Docker storage")?;
        let path = PathBuf::from(
            String::from_utf8(out.stdout)
                .map_err(|_| "Invalid Docker storage path")?
                .trim(),
        );
        if !path.is_absolute() {
            return Err("Destination Docker storage path is missing".into());
        }
        Ok(path)
    }

    // Docker volumes/networks can outlive a project folder. Never attach or delete an object
    // merely because its name or Compose label resembles the job UUID.
    pub fn check_resources(&self, fresh: bool) -> Result<(), String> {
        let label = format!("label=com.docker.compose.project={}", self.id);
        for (kind, format, named) in [
            ("container", "{{.ID}}", &[][..]),
            ("volume", "{{.Name}}", &["database"][..]),
            ("network", "{{.Name}}", &["default", "database"][..]),
        ] {
            let mut cmd = docker();
            cmd.args([kind, "ls", "--filter", &label, "--format", format]);
            if kind == "container" {
                cmd.arg("-a");
            }
            let out = safe_output(
                cmd,
                "Check the destination Docker engine and Compose installation",
            )?;
            let mut ids: std::collections::BTreeSet<_> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::to_owned)
                .collect();
            for suffix in named {
                let name = format!("{}_{suffix}", self.id);
                let filter = format!("name={name}");
                let mut cmd = docker();
                cmd.args([kind, "ls", "--filter", &filter, "--format", "{{.Name}}"]);
                let out = safe_output(cmd, "Cannot check destination Docker resource names")?;
                if String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .any(|line| line == name)
                {
                    ids.insert(name);
                }
            }
            for id in ids {
                if fresh {
                    return Err("Import Docker project already in use".into());
                }
                let mut cmd = docker();
                let label = if kind == "container" {
                    r#"{{index .Config.Labels "io.rustpanel.import"}}"#
                } else {
                    r#"{{index .Labels "io.rustpanel.import"}}"#
                };
                cmd.args([kind, "inspect", "--format", label, &id]);
                let out = safe_output(cmd, "Cannot verify local import ownership")?;
                if String::from_utf8_lossy(&out.stdout).trim() != self.key.to_string() {
                    return Err("Docker object is owned by another website or administrator".into());
                }
            }
        }
        Ok(())
    }

    pub fn require_verified_storage(&self, has_database: bool) -> Result<(), String> {
        if !std::fs::symlink_metadata(self.dir.join("web")).is_ok_and(|m| m.is_dir()) {
            return Err("Verified website directory is missing; restore the site backup".into());
        }
        if has_database {
            let name = format!("{}_database", self.id);
            let mut cmd = docker();
            cmd.args([
                "volume",
                "inspect",
                "--format",
                r#"{{index .Labels "io.rustpanel.import"}}"#,
                &name,
            ]);
            let out = safe_output(
                cmd,
                "Verified database volume is missing; restore the site backup",
            )?;
            if String::from_utf8_lossy(&out.stdout).trim() != self.key.to_string() {
                return Err("Verified database volume ownership changed".into());
            }
        }
        Ok(())
    }
}

pub(super) fn probe(site: &SiteConfig, port: u16, wordpress: bool) -> Result<(), String> {
    let scheme = if site.ssl_mode == SslMode::None {
        "http"
    } else {
        "https"
    };
    let mut cmd = Command::new("/usr/bin/python3");
    cmd.args([
        "-I",
        "-c",
        include_str!("health.py"),
        &port.to_string(),
        scheme,
        if wordpress { "wordpress" } else { "ordinary" },
    ])
    .args(&site.hostnames);
    safe_output(
        cmd,
        "Imported web failed HTTP health check or redirected away from the target",
    )
    .map(|_| ())
}
