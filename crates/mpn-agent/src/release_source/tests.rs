use super::*;
use std::process::Command;
use uuid::Uuid;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("rustpanel-source-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        for name in ["repo", "original", "shared", "candidate", "next"] {
            fs::create_dir(dir.join(name)).unwrap();
        }
        Self(dir)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn git(dir: &Path, args: &[&str]) {
    let output = Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=RustPanel test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgSign=false",
        ])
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
fn git_generations_keep_old_code_and_concurrent_uploads() {
    let f = Fixture::new();
    let repo = f.path("repo");
    let old = f.path("original");
    let candidate = f.path("candidate");
    let next = f.path("next");
    git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("release"), "old").unwrap();
    git(&repo, &["add", "release"]);
    git(&repo, &["commit", "-qm", "first"]);
    let url = format!("file://{}", repo.display());
    git(&old, &["clone", "--", &url, "."]);
    fs::create_dir(old.join("uploads")).unwrap();
    fs::write(old.join("uploads/first"), b"one").unwrap();
    fs::write(repo.join("release"), "new").unwrap();
    git(&repo, &["commit", "-qam", "second"]);
    let prepare = |base: &Path, dest: &Path| {
        worker(
            "root",
            base,
            &["stage", dest.to_str().unwrap(), &url, "main", "preserve"],
        )
    };
    prepare(&old, &candidate).unwrap();
    assert_eq!(fs::read(old.join("release")).unwrap(), b"old");
    assert_eq!(fs::read(candidate.join("release")).unwrap(), b"new");
    fs::write(old.join("uploads/during-readiness"), b"two").unwrap();
    assert_eq!(
        fs::read(candidate.join("uploads/during-readiness")).unwrap(),
        b"two"
    );
    // A file first created by a legacy request during drain is projected after that request ends.
    fs::write(old.join("late-upload"), "finished after cutover").unwrap();
    worker("root", &old, &["legacy", candidate.to_str().unwrap()]).unwrap();
    assert_eq!(
        fs::read(candidate.join("late-upload")).unwrap(),
        b"finished after cutover"
    );
    // A dirty local checkout cannot be silently overwritten by a locally managed release.
    fs::write(candidate.join("release"), b"changed on the VPS").unwrap();
    assert!(prepare(&candidate, &next).is_err());
    assert_eq!(
        fs::read(candidate.join("release")).unwrap(),
        b"changed on the VPS"
    );
    git(&candidate, &["restore", "release"]);
    // An upstream path cannot overwrite a live, untracked file, including an ignored one.
    fs::write(repo.join("uploads"), b"would overwrite data").unwrap();
    git(&repo, &["add", "uploads"]);
    git(&repo, &["commit", "-qm", "overlap"]);
    assert!(prepare(&candidate, &next).is_err());
    assert_eq!(fs::read(old.join("uploads/first")).unwrap(), b"one");
}

#[cfg(target_os = "linux")]
#[test]
fn a_runtime_directory_created_after_migration_remains_writable_from_both_releases() {
    let f = Fixture::new();
    let base = f.path("candidate");
    let next = f.path("next");
    let uploads = base.join("uploads");
    fs::create_dir(&uploads).unwrap();
    fs::write(uploads.join("first"), "one").unwrap();
    worker(
        "root",
        &base,
        &["stage", next.to_str().unwrap(), "", "main", "replace"],
    )
    .unwrap();
    fs::write(uploads.join("while-old-drains"), "two").unwrap();
    assert_eq!(
        fs::read(next.join("uploads/while-old-drains")).unwrap(),
        b"two"
    );
    fs::write(next.join("uploads/first"), "changed by new").unwrap();
    assert_eq!(fs::read(uploads.join("first")).unwrap(), b"changed by new");
    fs::write(base.join("late-file"), "written by the retiring worker").unwrap();
    worker("root", &base, &["retire", next.to_str().unwrap()]).unwrap();
    assert_eq!(
        fs::read(next.join("late-file")).unwrap(),
        b"written by the retiring worker"
    );
    assert!(next.join("uploads/first").exists());
}

#[test]
fn an_unmanaged_git_tree_is_still_served_when_no_remote_is_configured() {
    let f = Fixture::new();
    let old = f.path("original");
    let next = f.path("next");
    git(&old, &["init", "-b", "main"]);
    fs::write(old.join("index.js"), "local entry point").unwrap();
    git(&old, &["add", "index.js"]);
    git(&old, &["commit", "-qm", "a manually checked out app"]);
    worker(
        "root",
        &old,
        &["stage", next.to_str().unwrap(), "", "main", "replace"],
    )
    .unwrap();
    assert_eq!(
        fs::read(next.join("index.js")).unwrap(),
        b"local entry point"
    );
}

#[test]
fn staged_build_isolated_from_live_outputs_and_late_tracked_edits() {
    let f = Fixture::new();
    let repo = f.path("repo");
    let old = f.path("original");
    let first = f.path("candidate");
    let next = f.path("next");
    git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("app"), b"v1").unwrap();
    git(&repo, &["add", "app"]);
    git(&repo, &["commit", "-qm", "first"]);
    let url = format!("file://{}", repo.display());
    git(&old, &["clone", "--", &url, "."]);
    fs::write(old.join("orders"), b"persistent").unwrap();
    let stage = |base: &Path, dest: &Path| worker("root", base, &["stage", dest.to_str().unwrap(), &url, "main", "native"]);
    stage(&old, &first).unwrap();
    assert!(!first.join("orders").exists());
    fs::create_dir(first.join("dist")).unwrap();
    fs::write(first.join("dist/bundle"), "compiled v1").unwrap();
    worker("root", &old, &["native-attach", first.to_str().unwrap()]).unwrap();
    assert_eq!(fs::read(first.join("orders")).unwrap(), b"persistent");
    fs::write(repo.join("app"), b"v2").unwrap();
    git(&repo, &["commit", "-qam", "second"]);
    stage(&first, &next).unwrap();
    fs::create_dir(next.join("dist")).unwrap();
    fs::write(next.join("dist/bundle"), b"broken build").unwrap();
    assert_eq!(fs::read(first.join("dist/bundle")).unwrap(), b"compiled v1");
    assert_eq!(fs::read(first.join("app")).unwrap(), b"v1");
    worker("root", &first, &["native-attach", next.to_str().unwrap()]).unwrap();
    assert_eq!(fs::read(next.join("orders")).unwrap(), b"persistent");
    worker("root", &first, &["verify-base", next.to_str().unwrap(), &url]).unwrap();
    fs::write(first.join("app"), b"operator hotfix during build").unwrap();
    assert!(worker("root", &first, &["verify-base", next.to_str().unwrap(), &url]).is_err());
    assert_eq!(fs::read(first.join("app")).unwrap(), b"operator hotfix during build");
}
