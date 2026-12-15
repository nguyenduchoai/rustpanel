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
#[path = "profiles_mgr.rs"]
mod profiles_mgr;

pub(super) use profile::profiles;
pub(super) use profiles_mgr::dispatch as dispatch_profile_op;

const TAG: &str = "rustpanel-site";
const FULL_SITE: &str = "rustpanel-full-site-v1";
const FILES_ONLY: &str = "rustpanel-files-only";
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
    #[serde(default)]
    total_bytes_processed: Option<u64>,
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

pub(super) fn catalog(profile: &str) -> Result<Vec<mpn_protocol::backup::CatalogEntry>, String> {
    let mut cmd = profile::command(profile)?;
    cmd.args([
        "snapshots",
        "--json",
        "--filter-tags",
        TAG,
        "--filter-paths-exact",
        TREE,
    ]);
    let mut output = Vec::new();
    for e in read_entries(&mut cmd)? {
        if let Ok(owner) = Uuid::parse_str(&e.hostname) {
            if !owner.is_nil()
                && mpn_protocol::site::is_valid_site_name(&e.label)
                && e.label.len() <= 27
                && e.belongs_to(&e.label, &owner.to_string())
            {
                let full_site = if e.tags.iter().any(|t| t == FILES_ONLY) {
                    Some(false)
                } else if e.tags.iter().any(|t| t == FULL_SITE) {
                    Some(true)
                } else {
                    None
                };
                output.push(mpn_protocol::backup::CatalogEntry {
                    site: e.label,
                    owner,
                    id: e.id,
                    time: e.time.to_rfc3339(),
                    full_site,
                });
            }
        }
    }
    output.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| b.id.cmp(&a.id)));
    Ok(output)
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
fn verify_exact(profile: &str, site: &str, owner: &str, id: &str) -> Result<Option<u64>, String> {
    if !valid_snapshot(id) {
        return Err(INVALID.into());
    }
    let mut cmd = profile::command(profile)?;
    cmd.args(["snapshots", "--json", id]);
    match read_entries(&mut cmd)?.as_slice() {
        [one] if one.id == id && one.belongs_to(site, owner) => {
            Ok(one.summary.as_ref().and_then(|s| s.total_bytes_processed))
        }
        _ => Err(INVALID.into()),
    }
}

pub(super) fn verify_source(
    source: &mpn_protocol::backup::RecoverySnapshot,
) -> Result<bool, String> {
    if !source.valid() {
        return Err(INVALID.into());
    }
    verify_exact(
        &source.profile,
        &source.site,
        &source.owner.to_string(),
        &source.snapshot,
    )?;
    let read = |name: &str| -> Result<Vec<u8>, String> {
        let mut cmd = profile::command(&source.profile)?;
        cmd.args([
            "dump",
            "--archive",
            "content",
            &format!("{}:{TREE}/{name}", source.snapshot),
        ]);
        let bytes = process::run(&mut cmd, LIST_TIMEOUT)?;
        if bytes.len() > 131072 {
            return Err(INVALID.into());
        }
        Ok(bytes)
    };
    let metadata: serde_json::Value =
        serde_json::from_slice(&read("site.json")?).map_err(|_| INVALID)?;
    if metadata["format"] != 1
        || metadata["owner"] != source.owner.to_string()
        || metadata["site"]["name"] != source.site
    {
        return Err(INVALID.into());
    }
    match metadata["kind"].as_str() {
        Some("static" | "imported-static" | "imported-php" | "imported-wordpress") => Ok(true),
        Some("compose-postgresql") if metadata["source"]["recovery"].is_object() => Ok(
            crate::imported_site::recovery::eligible_postgres_recipe(&read("recovery.json")?),
        ),
        _ => Ok(false),
    }
}

pub(super) fn save(profile: &str, site: &str, owner: Uuid, stage: &Path) -> Result<String, String> {
    profile::private_directory(stage)?;
    let owner = owner.to_string();
    let mut cmd = profile::command(profile)?;
    // Legacy extraction-only snapshots stay usable. Unrecognized/absent metadata
    // (e.g. a direct repository caller) gets no capability assertion.
    let metadata = fs::read(stage.join("site.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    let capability = metadata.as_ref().and_then(|m| match m["kind"].as_str() {
        Some("static" | "imported-static" | "imported-php" | "imported-wordpress") => {
            Some(FULL_SITE)
        }
        Some("compose-postgresql") => Some(if stage.join("recovery.json").is_file() {
            FULL_SITE
        } else {
            FILES_ONLY
        }),
        _ => None,
    });
    cmd.args([
        "backup", "--json", "--host", &owner, "--label", site, "--tag", TAG,
    ]);
    if let Some(tag) = capability {
        cmd.args(["--tag", tag]);
    }
    cmd.args(["--as-path", TREE, "--"]).arg(stage);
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
    let size = verify_exact(profile, site, &owner.to_string(), snapshot)?
        .ok_or("Kho không cung cấp kích thước logic của snapshot để kiểm tra đĩa đích.")?;
    crate::imported_site::require_recovery_space(empty_destination, size)?;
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
