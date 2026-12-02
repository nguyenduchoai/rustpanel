use super::{
    images::{docker, output},
    Web,
};
use serde::Deserialize;
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

const INVALID: &str = "Mount web không khớp nguồn sao lưu. Đăng ký đúng webroot và đưa dữ liệu ở các mount khác vào kế hoạch sao lưu.";

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Mount {
    #[serde(rename = "Type")]
    pub kind: String,
    pub source: PathBuf,
    pub destination: String,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "RW")]
    pub writable: bool,
}

pub(super) fn mounts(id: &str) -> Result<Vec<Mount>, String> {
    serde_json::from_str(&output(
        &mut docker(&["inspect", "--format", "{{json .Mounts}}", id]),
        INVALID,
    )?)
    .map_err(|_| INVALID.into())
}

#[derive(PartialEq, Eq)]
pub(in crate::imported_site) struct WebSource {
    pub(super) id: String,
    pub(in crate::imported_site) root: PathBuf,
    anchors: Vec<(u64, u64, i64, i64)>,
}

// These directories contain release-persistent application files on some deployments.
// A nonempty anchor must never disappear from a full-site backup.
pub(super) fn empty_anchor(
    bank: &Path,
    name: &str,
    uid: u32,
    mounts: &[Mount],
) -> Result<(u64, u64, i64, i64), String> {
    let path = bank.join(name);
    if mounts
        .iter()
        .filter(|m| m.kind == "bind" && m.source == path && Path::new(&m.destination) == path)
        .count()
        != 1
    {
        return Err(INVALID.into());
    }
    // The bank itself and every ancestor are root controlled. An unprivileged site owner
    // cannot replace the anchor inode or introduce a symlink between these checks.
    let meta = fs::symlink_metadata(&path).map_err(|_| INVALID)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o7000 != 0 {
        return Err(INVALID.into());
    }
    if fs::read_dir(&path).map_err(|_| INVALID)?.next().is_some() {
        return Err(format!("Mount release {name} chứa dữ liệu riêng; cần sao lưu các tệp này trước khi dựng toàn site."));
    }
    Ok((meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()))
}

fn managed(
    web: &Web,
    configured: &Path,
    id: String,
    mounts: Vec<Mount>,
) -> Result<WebSource, String> {
    let site = web.web_project.strip_prefix("mpn-").ok_or(INVALID)?;
    if !matches!(
        web.web_service.as_str(),
        "app-blue" | "app-green" | "active"
    ) || crate::web_rollout::active_container(site)?.as_deref() != Some(&id)
    {
        return Err(INVALID.into());
    }
    let (registered, user) = crate::site_binding::registered_root(site)?.ok_or(INVALID)?;
    let root = crate::release_source::backing_root(Path::new(&registered))?;
    let generation = crate::web_rollout::active_generation(site)?.ok_or(INVALID)?;
    let bank = Path::new(&registered)
        .parent()
        .ok_or(INVALID)?
        .join(".rustpanel-releases");
    crate::site_binding::secure_parent(&bank)?;
    if root != bank.join(generation)
        || (configured != root && configured != Path::new(&registered))
        || mounts.len() != 3
        || mounts
            .iter()
            .filter(|m| m.kind == "bind" && m.source == root && m.destination == web.web_mount)
            .count()
            != 1
    {
        return Err(INVALID.into());
    }
    let uid = crate::root_helper::lookup_uid(&user)
        .filter(|uid| *uid >= 1000)
        .ok_or(INVALID)?;
    if !fs::symlink_metadata(&root).is_ok_and(|m| m.is_dir() && m.uid() == uid) {
        return Err(INVALID.into());
    }
    let anchors = ["original", "shared"]
        .iter()
        .map(|n| empty_anchor(&bank, n, uid, &mounts))
        .collect::<Result<_, _>>()?;
    Ok(WebSource { id, root, anchors })
}

pub(in crate::imported_site) fn inspect_web(
    web: &Web,
    configured: &Path,
) -> Result<WebSource, String> {
    web.validate()?;
    let id = if let Some(site) = web
        .web_project
        .strip_prefix("mpn-")
        .filter(|_| web.web_service == "active")
    {
        crate::web_rollout::active_container(site)?.ok_or(INVALID)?
    } else {
        output(
            &mut docker(&[
                "ps",
                "-q",
                "--no-trunc",
                "--filter",
                &format!("label=com.docker.compose.project={}", web.web_project),
                "--filter",
                &format!("label=com.docker.compose.service={}", web.web_service),
            ]),
            INVALID,
        )?
    };
    if !mpn_protocol::backup::valid_snapshot(&id) {
        return Err(INVALID.into());
    }
    let pid = output(
        &mut docker(&["container", "inspect", "--format", "{{.State.Pid}}", &id]),
        INVALID,
    )?
    .parse::<u32>()
    .map_err(|_| INVALID)?;
    let status = fs::read_to_string(format!("/proc/{pid}/status")).map_err(|_| INVALID)?;
    let effective = |field: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(field))
            .and_then(|s| s.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or(INVALID)
    };
    let uid = effective("Uid:")?;
    let gid = effective("Gid:")?;
    if uid != 0 && web.web_user != format!("{uid}:{gid}") {
        return Err("UID:GID đã đăng ký phải khớp quyền của tiến trình web nguồn.".into());
    }
    let actual = mounts(&id)?;
    if web.writable_web
        && !actual
            .iter()
            .any(|m| m.destination == web.web_mount && m.writable)
    {
        return Err("Không thể cấp quyền ghi lên mount web vốn chỉ đọc ở nguồn.".into());
    }
    if actual.len() == 1
        && actual[0].kind == "bind"
        && actual[0].source == configured
        && actual[0].destination == web.web_mount
    {
        return Ok(WebSource {
            id,
            root: configured.to_owned(),
            anchors: Vec::new(),
        });
    }
    managed(web, configured, id, actual)
}
