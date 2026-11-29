use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    time::Duration,
};
use tokio::net::{UnixListener, UnixStream};

pub const DEFAULT_SOCKET: &str = "/run/rustpanel-local/panel.sock";

/// The systemd RuntimeDirectory belongs to the service. Only Nginx's group needs to traverse it.
pub async fn bind(path: &Path) -> io::Result<(UnixListener, File)> {
    let directory = path
        .parent()
        .filter(|_| path.is_absolute())
        .ok_or_else(|| io::Error::other("RUSTPANEL_HTTP_SOCKET must be an absolute socket path"))?;
    let parent = fs::symlink_metadata(directory)?;
    let uid = mpn_agent::current_uid();
    if !parent.is_dir() || (parent.uid() != uid && parent.uid() != 0) || parent.mode() & 0o022 != 0
    {
        return Err(io::Error::other("the HTTP socket directory must be owned by the service or root and only writable by its owner"));
    }
    let mut lock_name = path.as_os_str().to_owned();
    lock_name.push(".lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(lock_name)?;
    let lock_metadata = lock.metadata()?;
    if !lock_metadata.is_file() || lock_metadata.uid() != uid || lock_metadata.mode() & 0o077 != 0 {
        return Err(io::Error::other("invalid HTTP socket lock"));
    }
    lock.try_lock()
        .map_err(|err| io::Error::other(format!("could not lock HTTP socket: {err}")))?;

    match fs::symlink_metadata(path) {
        Ok(existing) => {
            if !existing.file_type().is_socket() || existing.uid() != uid {
                return Err(io::Error::other(
                    "HTTP socket path is occupied by an unexpected file",
                ));
            }
            match tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(path)).await {
                Ok(Err(err)) if err.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path)?
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "HTTP socket is already active",
                    ))
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    Ok((listener, lock))
}
