//! Pin each source inode before reading it. The directory containing a web server's
//! files can change concurrently even though its parent is controlled by RustPanel.
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

pub(super) fn open_child(parent: &File, name: &OsStr) -> io::Result<File> {
    let name = CString::new(name.as_bytes())?;
    #[cfg(target_os = "linux")]
    {
        // RESOLVE_NO_XDEV also rejects bind mounts on the same filesystem. O_PATH
        // lets us reject special files before opening a device, FIFO or socket for I/O.
        #[repr(C)]
        struct OpenHow {
            flags: u64,
            mode: u64,
            resolve: u64,
        }
        let how = OpenHow {
            flags: (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: 0x01 | 0x04 | 0x08, // NO_XDEV | NO_SYMLINKS | BENEATH
        };
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                parent.as_raw_fd(),
                name.as_ptr(),
                &how,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let pin = unsafe { File::from_raw_fd(fd as i32) };
        let m = pin.metadata()?;
        supported(&m)?;
        let mut flags = libc::O_CLOEXEC | libc::O_NONBLOCK;
        if m.is_dir() {
            flags |= libc::O_DIRECTORY;
        }
        File::options()
            .read(true)
            .custom_flags(flags)
            .open(format!("/proc/self/fd/{}", pin.as_raw_fd()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let m = file.metadata()?;
        supported(&m)?;
        if m.dev() != parent.metadata()?.dev() {
            return Err(io::Error::other("mount point"));
        }
        Ok(file)
    }
}

fn supported(m: &Metadata) -> io::Result<()> {
    let supported_type = m.is_dir() || (m.is_file() && m.nlink() == 1);
    if !supported_type || m.mode() & 0o7000 != 0 {
        return Err(io::Error::other(
            "unsupported link, special file or special permissions",
        ));
    }
    Ok(())
}

pub(super) fn checked_source(path: &Path) -> Result<File, String> {
    let parent = path.parent().ok_or("Missing site parent")?;
    crate::site_binding::secure_parent(parent)?;
    let source = File::open(parent)
        .and_then(|p| open_child(&p, path.file_name().ok_or(io::ErrorKind::InvalidInput)?));
    source.map_err(|_| "Không mở được thư mục dữ liệu thật của site tại vị trí đã đăng ký.".into())
}

/// Directory iteration owns a fresh descriptor so a second pass starts at entry zero.
pub(super) fn names(dir: &File, limit: usize) -> io::Result<Vec<OsString>> {
    struct Entries(*mut libc::DIR);
    impl Drop for Entries {
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let entries = unsafe { libc::fdopendir(file.as_raw_fd()) };
    if entries.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _ = file.into_raw_fd();
    let entries = Entries(entries);
    let mut out = Vec::new();
    loop {
        #[cfg(target_os = "linux")]
        unsafe {
            *libc::__errno_location() = 0;
        }
        #[cfg(target_os = "macos")]
        unsafe {
            *libc::__error() = 0;
        }
        let entry = unsafe { libc::readdir(entries.0) };
        if entry.is_null() {
            let e = io::Error::last_os_error();
            if e.raw_os_error().unwrap_or(0) != 0 {
                return Err(e);
            }
            break;
        }
        let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if out.len() >= limit {
            return Err(io::Error::other("too many entries"));
        }
        out.push(OsString::from_vec(bytes.to_vec()));
    }
    out.sort();
    Ok(out)
}

pub(super) fn check_attributes(file: &File) -> io::Result<()> {
    // ACLs, security labels and extended attributes need explicit restoration.
    // Refuse them instead of silently producing a different authorization model.
    #[cfg(target_os = "linux")]
    {
        let len = unsafe { libc::flistxattr(file.as_raw_fd(), std::ptr::null_mut(), 0) };
        if len < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EOPNOTSUPP) {
                return Ok(());
            }
            return Err(e);
        }
        if len > 0 {
            return Err(io::Error::other("extended attributes or ACLs"));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = file;
    Ok(())
}

pub(super) fn attributes(target: &File, m: &Metadata) -> io::Result<()> {
    let current = target.metadata()?;
    if m.uid() != current.uid() || m.gid() != current.gid() {
        std::os::unix::fs::fchown(target, Some(m.uid()), Some(m.gid()))?;
    }
    target.set_permissions(std::fs::Permissions::from_mode(m.mode() & 0o777))?;
    target.set_modified(m.modified()?)?;
    Ok(())
}
