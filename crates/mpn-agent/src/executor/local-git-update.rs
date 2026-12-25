use super::{owner_command, run_as_owner_checked};

/// Apply a fast-forward for a locally managed website without discarding local data.
pub(super) fn fast_forward(owner: &str, dir: &str, url: &str, branch: &str) -> Result<(), String> {
    let key_path = std::path::Path::new("/home")
        .join(owner)
        .join(".ssh/rustpanel_deploy_ed25519");
    let ssh_cmd = key_path.is_file().then(|| {
        format!(
            "ssh -i {} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o BatchMode=yes",
            key_path.display()
        )
    });
    let mut git_env: Vec<(&str, &str)> = vec![("GIT_TERMINAL_PROMPT", "0")];
    if let Some(cmd) = ssh_cmd.as_deref() {
        git_env.push(("GIT_SSH_COMMAND", cmd));
    }
    let git = |args: &[&str]| run_as_owner_checked(owner, dir, "git", args, &git_env);
    // Read the configured URL. Git may legitimately route it through a local mirror.
    let source = owner_command(owner, dir, "git", &[])
        .args(["config", "--local", "--get-all", "remote.origin.url"])
        .output()
        .map_err(|e| e.to_string())?;
    if !source.status.success() || String::from_utf8_lossy(&source.stdout).trim() != url {
        return Err(
            "The Git remote has changed on the VPS. Check the site before redeploying.".into(),
        );
    }
    for diff in [
        &["diff", "--quiet", "--"][..],
        &["diff", "--cached", "--quiet", "--"],
    ] {
        git(diff).map_err(|_| {
            "The site has local Git changes. Commit or back them up before redeploying.".to_string()
        })?;
    }
    git(&["fetch", "origin", "--", branch])?;
    git(&["merge-base", "--is-ancestor", "HEAD", "FETCH_HEAD"]).map_err(|_| {
        "The VPS and deployment branch have diverged. Resolve their history before redeploying."
            .to_string()
    })?;
    git(&[
        "merge",
        "--ff-only",
        "--no-autostash",
        "--no-overwrite-ignore",
        "FETCH_HEAD",
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::Path, process::Command};
    use uuid::Uuid;

    fn git(dir: &Path, args: &[&str]) {
        let output = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn local_redeploy_preserves_vps_edits_and_only_accepts_its_configured_remote() {
        let temp = std::env::temp_dir().join(format!("rustpanel-git-{}", Uuid::new_v4()));
        let src = temp.join("source");
        let site = temp.join("site");
        fs::create_dir_all(&src).unwrap();
        git(&src, &["init", "--initial-branch=main"]);
        git(&src, &["config", "user.name", "RustPanel test"]);
        git(&src, &["config", "user.email", "test@example.invalid"]);
        let commit = || {
            git(
                &src,
                &["-c", "commit.gpgsign=false", "commit", "-m", "fixture"],
            )
        };
        fs::write(src.join("index.html"), "v1").unwrap();
        git(&src, &["add", "index.html"]);
        commit();
        let url = format!("file://{}", src.display());
        git(&temp, &["clone", "--depth", "1", "--", &url, "site"]);
        fs::write(src.join("index.html"), "v2").unwrap();
        git(&src, &["add", "index.html"]);
        commit();
        let path = site.to_str().unwrap();
        let update = || fast_forward("root", path, &url, "main");
        assert!(fast_forward("root", path, "https://other.test/git", "main").is_err());
        fs::write(site.join("index.html"), "vps edit").unwrap();
        assert!(update().is_err());
        assert_eq!(
            fs::read_to_string(site.join("index.html")).unwrap(),
            "vps edit"
        );
        git(&site, &["restore", "index.html"]);
        update().unwrap();
        assert_eq!(fs::read_to_string(site.join("index.html")).unwrap(), "v2");
        // A file ignored by Git can also contain persistent site data.
        fs::write(site.join(".git/info/exclude"), "data.txt\n").unwrap();
        fs::write(site.join("data.txt"), "persistent data").unwrap();
        fs::write(src.join("data.txt"), "upstream data").unwrap();
        git(&src, &["add", "data.txt"]);
        commit();
        assert!(update().is_err());
        assert_eq!(
            fs::read_to_string(site.join("data.txt")).unwrap(),
            "persistent data"
        );
        fs::remove_dir_all(temp).unwrap();
    }
}
