use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};
use uuid::Uuid;

const INDEX: &str = "rustpanel-index.json";

/// Stored inside the encrypted snapshot. A recovery also verifies names and file contents
/// before the restored directory becomes visible under its final name.
#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Inventory {
    version: u8,
    site: String,
    owner: Uuid,
    files: u64,
    bytes: u64,
    tree_sha256: String,
}

fn inventory(root: &Path, site: &str, owner: Uuid) -> io::Result<Inventory> {
    let mut hash = Sha256::new();
    let mut files = 0u64;
    let mut bytes = 0u64;
    // Sort entries in each directory. The hash is independent of filesystem iteration order.
    let mut pending = vec![root.to_owned()];
    let mut buf = [0u8; 64 * 1024];
    while let Some(dir) = pending.pop() {
        let mut entries = fs::read_dir(&dir)?.collect::<io::Result<Vec<_>>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            if dir == root && entry.file_name() == OsStr::new(INDEX) {
                continue;
            }
            let name = path
                .strip_prefix(root)
                .map_err(io::Error::other)?
                .as_os_str()
                .as_bytes();
            let kind = entry.file_type()?;
            hash.update((name.len() as u64).to_le_bytes());
            hash.update(name);
            let meta = fs::symlink_metadata(&path)?;
            hash.update((meta.mode() & 0o7777).to_le_bytes());
            hash.update(meta.uid().to_le_bytes());
            hash.update(meta.gid().to_le_bytes());
            if kind.is_dir() {
                hash.update(b"D");
                pending.push(path);
                continue;
            }
            if !kind.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected file type",
                ));
            }
            let mut input = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)?;
            let length = input.metadata()?.len();
            hash.update(b"F");
            hash.update(length.to_le_bytes());
            let mut count = 0u64;
            loop {
                let n = input.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hash.update(&buf[..n]);
                count += n as u64;
            }
            if count != length {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "file changed"));
            }
            files += 1;
            bytes = bytes
                .checked_add(count)
                .ok_or_else(|| io::Error::other("size overflow"))?;
        }
    }
    if !fs::symlink_metadata(root.join("site.json"))?.is_file()
        || !fs::symlink_metadata(root.join("web"))?.is_dir()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete site package",
        ));
    }
    Ok(Inventory {
        version: mpn_protocol::backup::BACKUP_FORMAT_VERSION,
        site: site.into(),
        owner,
        files,
        bytes,
        tree_sha256: hex::encode(hash.finalize()),
    })
}

pub(super) fn seal(root: &Path, site: &str, owner: Uuid) -> Result<(), String> {
    let result = (|| -> io::Result<()> {
        let inventory = inventory(root, site, owner)?;
        let out = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(root.join(INDEX))?;
        serde_json::to_writer(&out, &inventory)?;
        out.sync_all()
    })();
    result.map_err(|_| "Không thể kiểm tra và ghi SHA-256 của tệp sao lưu.".into())
}

pub(super) fn verify(root: &Path, site: &str, owner: Uuid) -> Result<(), String> {
    let checked = (|| -> io::Result<bool> {
        let input = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(root.join(INDEX))?;
        let meta = input.metadata()?;
        if !meta.is_file() || meta.len() > 4096 {
            return Ok(false);
        }
        let saved: Inventory = serde_json::from_reader(input)?;
        Ok(saved == inventory(root, site, owner)?)
    })();
    if checked.unwrap_or(false) {
        File::open(root)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| "Không đồng bộ được thư mục khôi phục.".to_string())
    } else {
        Err("Tệp khôi phục, SHA-256 hoặc định danh website không khớp với bản sao.".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn recovery_requires_exact_content_site_and_owner() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let owner = Uuid::new_v4();
        fs::create_dir(root.join("web")).unwrap();
        fs::write(root.join("site.json"), b"site").unwrap();
        fs::write(root.join("web/post"), b"before").unwrap();
        fs::write(root.join("database.sql"), b"sql").unwrap();
        seal(root, "demo", owner).unwrap();
        verify(root, "demo", owner).unwrap();
        let original = fs::metadata(root.join("site.json")).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            root.join("site.json"),
            fs::Permissions::from_mode(original.mode() ^ 0o100),
        )
        .unwrap();
        assert!(verify(root, "demo", owner).is_err());
        fs::set_permissions(root.join("site.json"), original).unwrap();
        assert!(verify(root, "another", owner).is_err());
        assert!(verify(root, "demo", Uuid::new_v4()).is_err());
        fs::write(root.join("web/post"), b"after!").unwrap();
        assert!(verify(root, "demo", owner).is_err());
        fs::write(root.join("web/post"), b"before").unwrap();
        fs::remove_file(root.join("database.sql")).unwrap();
        assert!(verify(root, "demo", owner).is_err());
        symlink("site.json", root.join("database.sql")).unwrap();
        assert!(verify(root, "demo", owner).is_err());
    }
}
