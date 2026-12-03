use super::{backing_root, err, store};
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Only these links created by the projection may cross into the site's two data mounts.
/// The actual file operation still uses descriptor-relative O_NOFOLLOW traversal as the site.
pub(crate) fn file_location(root: &Path, name: &str) -> Result<(PathBuf, String), String> {
    release_file_location(root, &backing_root(root)?, name)
}

pub(crate) fn release_file_location(root: &Path, live: &Path, name: &str) -> Result<(PathBuf, String), String> {
    if name == "." || name.is_empty() {
        return Ok((live.to_owned(), ".".to_owned()));
    }
    if live == root {
        return Ok((live.to_owned(), name.to_owned()));
    }
    let bank = store(root)?;
    let rel = Path::new(name);
    let mut prefix = PathBuf::new();
    for part in rel.components() {
        if !matches!(part, std::path::Component::Normal(_)) {
            return Err("Invalid site file".into());
        }
        prefix.push(part);
        match fs::read_link(live.join(&prefix)) {
            Ok(link) => {
                for anchor in [bank.join("original"), bank.join("shared")] {
                    if let Ok(sub) = link.strip_prefix(&anchor) {
                        let suffix = rel.strip_prefix(&prefix).unwrap();
                        let mut path = sub.to_owned();
                        if !suffix.as_os_str().is_empty() {
                            path.push(suffix);
                        }
                        let name = path.to_str().ok_or("Invalid site file")?.to_owned();
                        if !mpn_protocol::is_safe_site_relative_file_path(&name) {
                            return Err("Invalid shared path".into());
                        }
                        return Ok((anchor, name));
                    }
                }
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(err(e)),
        }
    }
    Ok((live.to_owned(), name.to_owned()))
}
