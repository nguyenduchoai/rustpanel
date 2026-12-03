//! Descriptor-relative file operations. Site-owned directories can be renamed while a request
//! is running; openat + O_NOFOLLOW pins every traversed component and the writer runs as its site UID.
use mpn_protocol::{SiteConfig, SiteFileEntry};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};
use std::process::{Command, Stdio};

const DIR: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const MAX_LIST_ENTRIES: usize = 500;

fn name(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::ErrorKind::InvalidInput.into())
}

fn syscall(value: i32) -> io::Result<i32> {
    if value < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(value)
    }
}

fn open(dir: &File, part: &CString, flags: i32, mode: u32) -> io::Result<File> {
    // SAFETY: valid NUL-terminated name, owned parent fd and result ownership transferred once.
    let fd = syscall(unsafe {
        libc::openat(dir.as_raw_fd(), part.as_ptr(), flags, mode as libc::c_uint)
    })?;
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn read_regular(dir: &File, part: &CString) -> io::Result<Option<Vec<u8>>> {
    let f = match open(
        dir,
        part,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0,
    ) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        r => r?,
    };
    if !f.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    f.take(2 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(bytes))
}

struct DirStream(*mut libc::DIR);

impl Drop for DirStream {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: DirStream owns the DIR* returned by fdopendir.
            unsafe { libc::closedir(self.0) };
        }
    }
}

pub(crate) fn list_dir_entries(dir: &File, rel_prefix: &str) -> io::Result<Vec<SiteFileEntry>> {
    let dup_fd = syscall(unsafe { libc::dup(dir.as_raw_fd()) })?;
    // SAFETY: dup_fd is an owned open directory descriptor.
    let stream = unsafe { libc::fdopendir(dup_fd) };
    if stream.is_null() {
        let err = io::Error::last_os_error();
        unsafe { libc::close(dup_fd) };
        return Err(err);
    }
    let _guard = DirStream(stream);
    let mut entries = Vec::new();
    while entries.len() < MAX_LIST_ENTRIES {
        // SAFETY: stream is valid and non-null for the lifetime of _guard.
        let ent = unsafe { libc::readdir(stream) };
        if ent.is_null() {
            break;
        }
        // SAFETY: d_name is NUL-terminated inside dirent.
        let cname = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let Ok(entry_name) = cname.to_str() else {
            continue;
        };
        if entry_name.is_empty() || matches!(entry_name, "." | ".." | ".git") {
            continue;
        }
        // SAFETY: zeroed stat struct populated by fstatat without following symlinks.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                cname.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            continue;
        }
        let ftype = (st.st_mode as libc::mode_t) & libc::S_IFMT;
        if ftype != libc::S_IFDIR && ftype != libc::S_IFREG {
            continue;
        }
        let is_dir = ftype == libc::S_IFDIR;
        let size = if is_dir {
            0
        } else {
            u64::try_from(st.st_size).unwrap_or(0)
        };
        let mode = format!("{:04o}", (st.st_mode as u32) & 0o7777);
        let modified = chrono::DateTime::<chrono::Utc>::from_timestamp(st.st_mtime as i64, 0)
            .map(|dt| dt.to_rfc3339());
        let rel_path = if rel_prefix.is_empty() {
            entry_name.to_owned()
        } else {
            format!("{rel_prefix}/{entry_name}")
        };
        entries.push(SiteFileEntry {
            name: entry_name.to_owned(),
            rel_path,
            is_dir,
            size,
            mode,
            modified,
        });
    }
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(entries)
}

pub(crate) fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

fn check_expected(dir: &File, part: &CString, expected: Option<&String>) -> io::Result<()> {
    if let Some(expected) = expected {
        let current = read_regular(dir, part)?.as_deref().map(digest);
        if current.as_deref().unwrap_or("absent") != expected {
            return Err(io::Error::other(
                "File changed on the VPS. Synchronize the current version before applying changes.",
            ));
        }
    }
    Ok(())
}

pub fn worker(args: &[String]) -> io::Result<()> {
    if !(4..=5).contains(&args.len()) || crate::is_effective_root() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let action = &args[0];
    let is_list_root = action == "list" && args[2] == ".";
    if !is_list_root && !mpn_protocol::is_safe_site_relative_file_path(&args[2]) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mode = match mpn_protocol::site_file_permissions(&args[2], &args[3]) {
        Some("0644") => 0o644,
        Some("0600") => 0o600,
        Some("0755") => 0o755,
        Some("0640") => 0o640,
        _ if action == "list" && args[3] == "0600" => 0o600,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let mut dir = File::options()
        .read(true)
        .custom_flags(DIR)
        .open(&args[1])?;
    if is_list_root {
        let entries = list_dir_entries(&dir, "")?;
        serde_json::to_writer(io::stdout().lock(), &entries).map_err(io::Error::other)?;
        return Ok(());
    }
    let mut parts = Path::new(&args[2]).components().peekable();
    while let Some(Component::Normal(part)) = parts.next() {
        let part = name(part.to_str().ok_or(io::ErrorKind::InvalidInput)?)?;
        if parts.peek().is_some() {
            if action == "write" {
                let mk = unsafe { libc::mkdirat(dir.as_raw_fd(), part.as_ptr(), 0o755) };
                if mk < 0 && io::Error::last_os_error().kind() != io::ErrorKind::AlreadyExists {
                    return Err(io::Error::last_os_error());
                }
            }
            match open(&dir, &part, DIR, 0) {
                Err(e) if e.kind() == io::ErrorKind::NotFound && action == "delete" => {
                    return Ok(())
                }
                next => dir = next?,
            }
            continue;
        }
        return match action.as_str() {
            "list" => {
                let target = open(&dir, &part, DIR, 0)?;
                let entries = list_dir_entries(&target, &args[2])?;
                serde_json::to_writer(io::stdout().lock(), &entries).map_err(io::Error::other)
            }
            "write" => {
                let tmp = name(&format!(".mpn-{}", uuid::Uuid::new_v4()))?;
                let mut f = open(
                    &dir,
                    &tmp,
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
                    0o600,
                )?;
                let result = (|| {
                    io::copy(&mut io::stdin().lock(), &mut f)?;
                    use std::os::unix::fs::PermissionsExt;
                    f.set_permissions(std::fs::Permissions::from_mode(mode))?;
                    f.sync_all()?;
                    let expected = args.get(4);
                    check_expected(&dir, &part, expected)?;
                    if expected.is_some_and(|v| v == "absent") {
                        syscall(unsafe {
                            libc::linkat(
                                dir.as_raw_fd(),
                                tmp.as_ptr(),
                                dir.as_raw_fd(),
                                part.as_ptr(),
                                0,
                            )
                        })?;
                        syscall(unsafe { libc::unlinkat(dir.as_raw_fd(), tmp.as_ptr(), 0) })?;
                    } else {
                        syscall(unsafe {
                            libc::renameat(
                                dir.as_raw_fd(),
                                tmp.as_ptr(),
                                dir.as_raw_fd(),
                                part.as_ptr(),
                            )
                        })?;
                    }
                    dir.sync_all()
                })();
                if result.is_err() {
                    unsafe { libc::unlinkat(dir.as_raw_fd(), tmp.as_ptr(), 0) };
                }
                result
            }
            "read" => {
                let Some(bytes) = read_regular(&dir, &part)? else {
                    std::process::exit(44);
                };
                io::stdout().lock().write_all(&bytes)
            }
            "delete" => {
                check_expected(&dir, &part, args.get(4))?;
                match syscall(unsafe { libc::unlinkat(dir.as_raw_fd(), part.as_ptr(), 0) }) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    r => r.and_then(|_| dir.sync_all()),
                }
            }
            _ => Err(io::ErrorKind::InvalidInput.into()),
        };
    }
    Err(io::ErrorKind::InvalidInput.into())
}

pub(crate) fn call(
    site: &SiteConfig,
    action: &str,
    path: &str,
    mode: &str,
    bytes: &[u8],
) -> Result<Option<Vec<u8>>, String> {
    call_if(site, action, path, mode, bytes, None)
}

pub(crate) fn call_if(
    site: &SiteConfig,
    action: &str,
    path: &str,
    mode: &str,
    bytes: &[u8],
    expected: Option<&str>,
) -> Result<Option<Vec<u8>>, String> {
    let (root, path) = crate::release_source::file_location(Path::new(&site.root_dir), path)?;
    call_at(&site.system_user, &root, action, &path, mode, bytes, expected)
}

pub(crate) fn list(site: &SiteConfig, rel_dir: &str) -> Result<Vec<SiteFileEntry>, String> {
    if !mpn_protocol::is_safe_site_relative_dir(rel_dir) {
        return Err("Đường dẫn thư mục không hợp lệ.".into());
    }
    let path = if rel_dir.is_empty() { "." } else { rel_dir };
    let out = call(site, "list", path, "0600", &[])?
        .ok_or_else(|| "Không nhận được danh sách tệp.".to_string())?;
    serde_json::from_slice(&out).map_err(|e| format!("Lỗi phân tích danh sách tệp: {e}"))
}

pub(crate) fn read(site: &SiteConfig, rel_path: &str) -> Result<Option<Vec<u8>>, String> {
    if !mpn_protocol::is_safe_site_relative_file_path(rel_path) {
        return Err("Đường dẫn tệp không hợp lệ.".into());
    }
    call(site, "read", rel_path, "0600", &[])
}

pub(crate) fn call_at(
    owner: &str,
    root: &Path,
    action: &str,
    path: &str,
    mode: &str,
    bytes: &[u8],
    expected: Option<&str>,
) -> Result<Option<Vec<u8>>, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = Command::new("runuser")
        .args(["-u", owner, "--"])
        .arg(exe)
        .args(["site-file", action])
        .arg(root)
        .args([path, mode])
        .args(expected)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let input = child
        .stdin
        .take()
        .ok_or("No site worker stdin")?
        .write_all(bytes);
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    input.map_err(|e| e.to_string())?;
    if action == "read" && out.status.code() == Some(44) {
        return Ok(None);
    }
    if !out.status.success() {
        return Err(format!(
            "Site file operation failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(Some(out.stdout))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn list_dir_entries_sorts_dirs_first_and_skips_symlinks_and_git() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        std::fs::create_dir(dir.path().join("assets")).unwrap();
        std::fs::write(dir.path().join("README.md"), b"hello").unwrap();
        std::fs::write(dir.path().join(".env"), b"KEY=1").unwrap();
        symlink("/etc/passwd", dir.path().join("evil-link")).unwrap();

        let root_fd = File::open(dir.path()).unwrap();
        let entries = list_dir_entries(&root_fd, "").unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["assets", ".env", "README.md"]);
        assert!(entries[0].is_dir);
        assert!(!entries[1].is_dir);
        assert_eq!(entries[2].size, 5);
    }
}
