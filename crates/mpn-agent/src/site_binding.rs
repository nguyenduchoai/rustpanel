//! Local, root-owned identity for a managed site's account and filesystem. Incoming SiteConfig
//! may describe the requested site but cannot transfer an established account/path to a new site.
use mpn_protocol::SiteConfig;
use serde::{Deserialize, Serialize};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

pub(crate) const REGISTRY: &str = "/etc/mpn/site-identities";

#[derive(Serialize, Deserialize)]
struct Binding {
    site: String,
    user: String,
    root: String,
    uid: Option<u32>,
}

fn cmd(args: &[&str]) -> Result<String, String> {
    let result = Command::new(args[0])
        .args(&args[1..])
        .output()
        .map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err(format!(
            "{}: {}",
            args[0],
            String::from_utf8_lossy(&result.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&result.stdout).trim().to_string())
}

pub(crate) fn managed_layout(site: &SiteConfig) -> bool {
    site.root_dir == format!("/home/{}/www", site.system_user)
        || site.root_dir == format!("/opt/mpn/sites/{}/www", site.name)
}

fn load(path: &Path) -> Result<Binding, String> {
    serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

fn check_legacy(site: &SiteConfig) -> Result<bool, String> {
    let dir = Path::new("/etc/nginx/conf.d");
    let mut matches = false;
    let line = format!("root {};", site.root_dir);
    let expected = dir.join(format!("{}.conf", site.name));
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().and_then(|s| s.to_str()) != Some("conf") {
            continue;
        }
        let md = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if !md.is_file() || md.uid() != 0 || md.mode() & 0o022 != 0 {
            continue;
        }
        let content = fs::read_to_string(&path).map_err(|e| e.to_string())?;
        if content
            .lines()
            .any(|s| s.trim() == line || s.trim() == format!("root {}/public;", site.root_dir))
        {
            if path != expected
                || !content.contains(&format!(
                    "access_log /var/log/mpn/sites/{}/access.log",
                    site.name
                ))
            {
                return Err("Site directory already present in another vhost".into());
            }
            matches = true;
        }
    }
    Ok(matches)
}

fn open_dir(path: &Path) -> Result<fs::File, String> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))
}

pub(crate) fn secure_parent(path: &Path) -> Result<(), String> {
    for p in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let f = open_dir(p)?;
        let m = f.metadata().map_err(|e| e.to_string())?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(format!("Untrusted parent: {}", p.display()));
        }
    }
    Ok(())
}

fn provision_dir(path: &Path, uid: u32, gid: u32, mode: u32, bind: bool) -> Result<(), String> {
    match fs::create_dir(path) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e.to_string()),
        _ => (),
    }
    let f = open_dir(path)?;
    let old = f.metadata().map_err(|e| e.to_string())?;
    if old.uid() != 0 && old.uid() != uid {
        return Err(format!("Unexpected owner: {}", path.display()));
    }
    std::os::unix::fs::fchown(&f, Some(if bind { 0 } else { uid }), Some(gid))
        .map_err(|e| e.to_string())?;
    f.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|e| e.to_string())
}

fn trusted_custom_vhost(site: &SiteConfig, content: &str) -> Result<(), String> {
    let source = format!("/etc/mpn/custom-vhosts/{}.conf", site.name);
    let installed = format!("/etc/nginx/conf.d/{}.conf", site.name);
    for candidate in [&source, &installed] {
        let path = Path::new(candidate);
        if !path.exists() {
            continue;
        }
        secure_parent(path.parent().unwrap())?;
        let mut f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| e.to_string())?;
        let meta = f.metadata().map_err(|e| e.to_string())?;
        if meta.is_file()
            && meta.uid() == 0
            && meta.mode() & 0o022 == 0
            && meta.len() == content.len() as u64
        {
            use std::io::Read;
            let mut bytes = Vec::new();
            f.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
            if bytes == content.as_bytes() {
                return Ok(());
            }
        }
    }
    Err(format!(
        "Raw vhost must match the host-owned template {source}"
    ))
}

pub(crate) fn authorize(site: &SiteConfig, deploy: bool) -> Result<(), String> {
    site.validate().map_err(|e| e.to_string())?;
    if !managed_layout(site) {
        return Err("root_dir must be the managed directory for this site".into());
    }
    if deploy {
        if let Some(custom) = site
            .custom_vhost
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            trusted_custom_vhost(site, custom)?
        }
    }
    let registry = Path::new(REGISTRY);
    secure_parent(registry.parent().unwrap())?;
    fs::create_dir_all(registry).map_err(|e| e.to_string())?;
    secure_parent(registry)?;
    let record = registry.join(format!("{}.json", site.name));
    let mut known = None;
    let mut other_uids = Vec::new();
    for ent in fs::read_dir(registry).map_err(|e| e.to_string())? {
        let p = ent.map_err(|e| e.to_string())?.path();
        if p.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        let b = load(&p)?;
        if b.site == site.name {
            if b.user != site.system_user || b.root != site.root_dir {
                return Err("Site identity cannot be reassigned".into());
            }
            known = Some(b);
        } else if b.root == site.root_dir || b.user == site.system_user {
            return Err("Managed directory or account already belongs to another site".into());
        } else if let Some(uid) = b.uid {
            other_uids.push(uid)
        }
    }
    let home = PathBuf::from(format!("/home/{}", site.system_user));
    secure_parent(home.parent().unwrap())?;
    let username = &site.system_user;
    let existing = crate::root_helper::lookup_uid(username);
    if known.is_none() {
        let vhost = PathBuf::from(format!("/etc/nginx/conf.d/{}.conf", site.name));
        if existing.is_some() || !deploy || vhost.symlink_metadata().is_ok() {
            if existing.is_none() || !check_legacy(site)? {
                return Err("Account or site has no trusted local registration".into());
            }
        } else if fs::symlink_metadata(&home).is_ok()
            || fs::symlink_metadata(&site.root_dir).is_ok()
        {
            return Err(
                "Refusing to adopt an existing directory without a trusted registration".into(),
            );
        }
    }
    let mut b = known.unwrap_or_else(|| Binding {
        site: site.name.clone(),
        user: username.clone(),
        root: site.root_dir.clone(),
        uid: None,
    });
    let store = |b: &Binding| {
        crate::atomic_file::replace(
            &record,
            &serde_json::to_vec(b).map_err(|e| e.to_string())?,
            0o600,
        )
        .map_err(|e| e.to_string())
    };
    let uid = match existing {
        Some(uid) => uid,
        None if deploy && b.uid.is_none() => {
            store(&b)?;
            cmd(&[
                "useradd",
                "-m",
                "-U",
                "-d",
                home.to_str().unwrap(),
                "-s",
                "/usr/sbin/nologin",
                username,
            ])?;
            crate::root_helper::lookup_uid(username).ok_or("Created account is unavailable")?
        }
        None => return Err("Registered account is missing".into()),
    };
    if uid < 1000 || other_uids.contains(&uid) || b.uid.is_some_and(|v| v != uid) {
        return Err("Managed site UID has changed or is reserved".into());
    }
    let gid = cmd(&["id", "-g", username])?;
    let passwd = cmd(&["getent", "passwd", username])?;
    if passwd.split(':').nth(5) != home.to_str()
        || cmd(&["id", "-gn", username])? != *username
        || cmd(&["id", "-G", username])?
            .split_whitespace()
            .any(|g| g != gid)
    {
        return Err("Account must have its own group and matching home directory".into());
    }
    let gid = gid.parse().map_err(|_| "Invalid group ID")?;
    if !deploy && b.uid == Some(uid) {
        let root = Path::new(&site.root_dir);
        secure_parent(root.parent().unwrap())?;
        let backing = crate::release_source::backing_root(root)?;
        let file = open_dir(&backing)?;
        if file.metadata().map_err(|e| e.to_string())?.uid() != uid {
            return Err("Site root ownership has changed".into());
        }
        return Ok(());
    }
    // A protected parent prevents a site process from swapping its root while a privileged
    // mount/configuration is prepared. Keep the account's build and cache directories writable.
    provision_dir(&home, uid, gid, 0o751, true)?;
    for name in [
        ".cache",
        ".npm",
        ".composer",
        ".go",
        ".local",
        "tmp",
        "venv",
    ] {
        provision_dir(&home.join(name), uid, gid, 0o700, false)?;
    }
    let root = Path::new(&site.root_dir);
    if root.parent() != Some(home.as_path()) {
        let parent = root.parent().unwrap();
        secure_parent(parent.parent().unwrap())?;
        provision_dir(parent, 0, 0, 0o755, true)?;
    }
    secure_parent(root.parent().unwrap())?;
    let web_gid = crate::root_helper::lookup_gid("www-data")
        .or_else(|| crate::root_helper::lookup_gid("nginx"))
        .ok_or("Missing Nginx worker group")?;
    let backing = crate::release_source::backing_root(root)?;
    provision_dir(&backing, uid, web_gid, 0o750, false)?;
    if b.uid != Some(uid) {
        b.uid = Some(uid);
        store(&b)?;
    }
    Ok(())
}

pub(crate) fn remove_binding(site: &SiteConfig) -> Result<(), String> {
    if !mpn_protocol::site::is_valid_site_name(&site.name) {
        return Err("Invalid site name".into());
    }
    let registry = Path::new(REGISTRY);
    if !registry.exists() {
        return Ok(());
    }
    secure_parent(registry)?;
    let record = registry.join(format!("{}.json", site.name));
    match fs::remove_file(record) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

pub(crate) fn registered_root(site: &str) -> Result<Option<(String, String)>, String> {
    if !mpn_protocol::site::is_valid_site_name(site) {
        return Err("Invalid site name".into());
    }
    let path = Path::new(REGISTRY).join(format!("{site}.json"));
    if !path.try_exists().map_err(|e| e.to_string())? { return Ok(None); }
    let binding = load(&path)?;
    if binding.site != site { return Err("Unexpected site binding".into()); }
    Ok(Some((binding.root, binding.user)))
}
