use super::DEFAULT_ACCOUNT;
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

// The packaged account directory belongs to root and is traversable only by the
// dashboard's supplemental group. CLI-owned files must also be readable by that group.
pub(super) fn forbidden_mode(path: &Path) -> u32 {
    if path == Path::new(DEFAULT_ACCOUNT) {
        0o037
    } else {
        0o077
    }
}

pub(super) fn file_mode(path: &Path) -> u32 {
    0o640 & !forbidden_mode(path)
}

pub(super) fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub(super) fn lock_account(path: &Path) -> io::Result<File> {
    let dir = parent_dir(path);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let name = path.with_added_extension("lock");
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match opts
        .clone()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&name)
    {
        Ok(file) => {
            file.set_permissions(fs::Permissions::from_mode(file_mode(path)))?;
            file
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => opts.open(name)?,
        Err(err) => return Err(err),
    };
    let md = file.metadata()?;
    if !md.is_file() || md.nlink() != 1 || md.mode() & forbidden_mode(path) != 0 {
        return Err(io::Error::other(
            "account lock must be a private regular file",
        ));
    }
    file.lock()?;
    Ok(file)
}
