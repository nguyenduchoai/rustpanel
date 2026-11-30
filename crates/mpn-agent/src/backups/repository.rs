use chrono::{DateTime, FixedOffset};
use mpn_protocol::{backup::valid_snapshot, BackupSnapshot};
use serde::Deserialize;
use std::{fs, path::Path, process::Command, time::Duration};
use uuid::Uuid;

#[path = "repository_config.rs"]
mod config;
#[path = "repository_process.rs"]
mod process;
#[path = "repository_profile.rs"]
mod profile;

pub(super) use profile::profiles;

const TAG: &str = "rustpanel-site";
const TREE: &str = "/rustpanel";
const INVALID: &str = "Kho sao lưu chưa xác nhận snapshot hoàn chỉnh của website này.";
const LIST_TIMEOUT: Duration = Duration::from_secs(120);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(6 * 3600);

#[derive(Deserialize)]
struct Entry {
    id: String,
    time: DateTime<FixedOffset>,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    paths: Vec<String>,
    summary: Option<Summary>,
}

#[derive(Deserialize)]
struct Summary {
    // rustic 0.12 saves incomplete snapshots on exit code 3. It omits zero counts.
    #[serde(default)]
    error_count: u64,
}

impl Entry {
    fn belongs_to(&self, site: &str, owner: &str) -> bool {
        valid_snapshot(&self.id)
            && self.hostname == owner
            && self.label == site
            && self.tags.iter().any(|tag| tag == TAG)
            && self.paths == [TREE]
            && self.summary.as_ref().is_some_and(|s| s.error_count == 0)
    }
}

#[derive(Deserialize)]
struct Group {
    snapshots: Vec<Entry>,
}

fn read_entries(cmd: &mut Command) -> Result<Vec<Entry>, String> {
    let output = process::run(cmd, LIST_TIMEOUT)?;
    let groups: Vec<Group> = serde_json::from_slice(&output).map_err(|_| INVALID)?;
    Ok(groups.into_iter().flat_map(|g| g.snapshots).collect())
}

pub(super) fn snapshots(
    profile: &str,
    site: &str,
    owner: Uuid,
) -> Result<Vec<BackupSnapshot>, String> {
    let owner = owner.to_string();
    let mut cmd = profile::command(profile)?;
    cmd.args([
        "snapshots",
        "--json",
        "--filter-host",
        &owner,
        "--filter-label",
        site,
        "--filter-tags",
        TAG,
        "--filter-paths-exact",
        TREE,
    ]);
    let mut entries = read_entries(&mut cmd)?;
    entries.retain(|entry| entry.belongs_to(site, &owner));
    entries.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| b.id.cmp(&a.id)));
    Ok(entries
        .into_iter()
        .map(|e| BackupSnapshot {
            id: e.id,
            time: e.time.to_rfc3339(),
        })
        .collect())
}

/// For an explicit ID rustic skips its filters. Validate metadata retrieved by that exact ID
/// before restoring; an old site with the same name has a different persistent owner ID.
fn verify_exact(profile: &str, site: &str, owner: &str, id: &str) -> Result<(), String> {
    if !valid_snapshot(id) {
        return Err(INVALID.into());
    }
    let mut cmd = profile::command(profile)?;
    cmd.args(["snapshots", "--json", id]);
    match read_entries(&mut cmd)?.as_slice() {
        [one] if one.id == id && one.belongs_to(site, owner) => Ok(()),
        _ => Err(INVALID.into()),
    }
}

pub(super) fn save(profile: &str, site: &str, owner: Uuid, stage: &Path) -> Result<String, String> {
    profile::private_directory(stage)?;
    let owner = owner.to_string();
    let mut cmd = profile::command(profile)?;
    cmd.args([
        "backup",
        "--json",
        "--host",
        &owner,
        "--label",
        site,
        "--tag",
        TAG,
        "--as-path",
        TREE,
        "--",
    ])
    .arg(stage);
    let output = process::run(&mut cmd, TRANSFER_TIMEOUT)?;
    let entry: Entry = serde_json::from_slice(&output).map_err(|_| INVALID)?;
    if !entry.belongs_to(site, &owner) {
        return Err(INVALID.into());
    }
    verify_exact(profile, site, &owner, &entry.id)?;
    Ok(entry.id)
}

pub(super) fn restore(
    profile: &str,
    site: &str,
    owner: Uuid,
    snapshot: &str,
    empty_destination: &Path,
) -> Result<(), String> {
    profile::private_directory(empty_destination)?;
    let mut items =
        fs::read_dir(empty_destination).map_err(|_| "Không mở được thư mục khôi phục.")?;
    if items.next().is_some() {
        return Err("Khôi phục cần một thư mục riêng còn trống.".into());
    }
    verify_exact(profile, site, &owner.to_string(), snapshot)?;
    let mut cmd = profile::command(profile)?;
    cmd.args(["restore", "--numeric-id"])
        .arg(format!("{snapshot}:{TREE}"))
        .arg(empty_destination);
    process::run(&mut cmd, TRANSFER_TIMEOUT)?;
    Ok(())
}

#[cfg(test)]
#[path = "repository_tests.rs"]
mod tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "repository_native_test.rs"]
mod native_test;
