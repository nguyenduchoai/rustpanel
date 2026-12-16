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

fn read_regular_bounded(dir: &File, part: &CString, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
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
    f.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(bytes))
}

fn read_regular(dir: &File, part: &CString) -> io::Result<Option<Vec<u8>>> {
    read_regular_bounded(dir, part, 2 * 1024 * 1024)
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
            "download" => {
                let Some(bytes) = read_regular_bounded(&dir, &part, 16 * 1024 * 1024)? else {
                    std::process::exit(44);
                };
                io::stdout().lock().write_all(&bytes)
            }
            "mkdir" => {
                match syscall(unsafe { libc::mkdirat(dir.as_raw_fd(), part.as_ptr(), 0o755) }) {
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        let _ = open(&dir, &part, DIR, 0)?;
                        Ok(())
                    }
                    r => r.and_then(|_| dir.sync_all()),
                }
            }
            "delete" => {
                check_expected(&dir, &part, args.get(4))?;
                match syscall(unsafe { libc::unlinkat(dir.as_raw_fd(), part.as_ptr(), 0) }) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::IsADirectory || e.raw_os_error() == Some(libc::EISDIR) || e.raw_os_error() == Some(libc::EPERM) => {
                        syscall(unsafe { libc::unlinkat(dir.as_raw_fd(), part.as_ptr(), libc::AT_REMOVEDIR) })
                            .and_then(|_| dir.sync_all())
                    }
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

pub(crate) fn mkdir(site: &SiteConfig, rel_path: &str) -> Result<(), String> {
    if !mpn_protocol::is_safe_site_relative_file_path(rel_path) {
        return Err("Đường dẫn thư mục không hợp lệ.".into());
    }
    call(site, "mkdir", rel_path, "0755", &[])?;
    Ok(())
}

pub(crate) fn download(site: &SiteConfig, rel_path: &str) -> Result<Vec<u8>, String> {
    if !mpn_protocol::is_safe_site_relative_file_path(rel_path) {
        return Err("Đường dẫn tệp không hợp lệ.".into());
    }
    let out = call(site, "download", rel_path, "0600", &[])?
        .ok_or_else(|| "Không tìm thấy tệp hoặc tệp vượt quá 16 MiB.".to_string())?;
    Ok(out)
}

pub(crate) fn upload_bytes(
    site: &SiteConfig,
    rel_path: &str,
    mode: &str,
    bytes: &[u8],
) -> Result<(), String> {
    if !mpn_protocol::is_safe_site_relative_file_path(rel_path) {
        return Err("Đường dẫn tệp không hợp lệ.".into());
    }
    if bytes.len() > 24 * 1024 * 1024 {
        return Err("Tệp tải lên vượt quá giới hạn 24 MiB.".into());
    }
    let effective_mode = if rel_path == ".env" || rel_path.ends_with("/.env") {
        "0600"
    } else if matches!(mode, "0644" | "0640" | "0600" | "0755") {
        mode
    } else {
        "0644"
    };
    call(site, "write", rel_path, effective_mode, bytes)?;
    Ok(())
}

/// Rename/move a file or directory safely inside the site's active webroot as the site user.
pub(crate) fn rename_entry(site: &SiteConfig, from_path: &str, to_path: &str) -> Result<(), String> {
    if !mpn_protocol::is_safe_site_relative_file_path(from_path)
        || !mpn_protocol::is_safe_site_relative_file_path(to_path)
    {
        return Err("Đường dẫn nguồn hoặc đích không hợp lệ.".into());
    }
    let (root, from_rel) = crate::release_source::file_location(Path::new(&site.root_dir), from_path)?;
    let (root2, to_rel) = crate::release_source::file_location(Path::new(&site.root_dir), to_path)?;
    if root != root2 {
        return Err("Không hỗ trợ đổi tên sang thư mục gốc khác.".into());
    }
    const PY_RENAME: &str = r#"
import os, sys
root = os.path.realpath(sys.argv[1])
src = os.path.normpath(os.path.join(root, sys.argv[2]))
dst = os.path.normpath(os.path.join(root, sys.argv[3]))
if not (src.startswith(root + os.sep) and dst.startswith(root + os.sep)):
    sys.exit("Path escapes site root")
if os.path.islink(src) or os.path.islink(dst):
    sys.exit("Symlinks are forbidden")
if not os.path.exists(src):
    sys.exit("Nguồn không tồn tại")
if os.path.exists(dst):
    sys.exit("Đích đã tồn tại")
os.makedirs(os.path.dirname(dst), exist_ok=True)
os.rename(src, dst)
"#;
    let out = Command::new("runuser")
        .args(["-u", &site.system_user, "--", "python3", "-c", PY_RENAME])
        .arg(&root)
        .args([&from_rel, &to_rel])
        .output()
        .map_err(|e| format!("Không chạy được thao tác đổi tên: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "Đổi tên thất bại: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Safely extract a `.zip` archive inside the site's active webroot as the site user,
/// preventing Zip-Slip (`..`, absolute paths), symlinks, and zip-bombs (>5000 files or >256 MiB).
pub(crate) fn extract_zip(
    site: &SiteConfig,
    rel_path: &str,
    dest_dir: &str,
) -> Result<usize, String> {
    if !mpn_protocol::is_safe_site_relative_file_path(rel_path) {
        return Err("Đường dẫn tệp ZIP không hợp lệ.".into());
    }
    if !mpn_protocol::is_safe_site_relative_dir(dest_dir) {
        return Err("Thư mục đích giải nén không hợp lệ.".into());
    }
    let (root, zip_rel) = crate::release_source::file_location(Path::new(&site.root_dir), rel_path)?;
    const PY_UNZIP: &str = r#"
import os, stat, sys, zipfile
root = os.path.realpath(sys.argv[1])
zpath = os.path.normpath(os.path.join(root, sys.argv[2]))
dest_sub = sys.argv[3].strip("/")
dest = root if not dest_sub else os.path.normpath(os.path.join(root, dest_sub))
if not zpath.startswith(root + os.sep) or os.path.islink(zpath) or not os.path.isfile(zpath):
    sys.exit("Không tìm thấy tệp ZIP hợp lệ.")
if dest != root and not dest.startswith(root + os.sep):
    sys.exit("Thư mục đích vượt ngoài phạm vi website.")
os.makedirs(dest, exist_ok=True)
MAX_FILES = 5000
MAX_BYTES = 256 * 1024 * 1024
total_bytes = 0
count = 0
with zipfile.ZipFile(zpath, "r") as zf:
    infos = zf.infolist()
    if len(infos) > MAX_FILES:
        sys.exit(f"Tệp ZIP chứa quá nhiều mục (tối đa {MAX_FILES}).")
    for info in infos:
        name = info.filename
        if not name or name.startswith("/") or "\\" in name:
            sys.exit("Phát hiện đường dẫn nguy hiểm trong ZIP.")
        parts = [p for p in name.split("/") if p]
        if any(p in ("..", ".") for p in parts) or (parts and parts[0] == ".git"):
            sys.exit("Phát hiện đường dẫn vượt cấp hoặc .git trong ZIP.")
        mode = (info.external_attr >> 16) & 0o170000
        if mode == stat.S_IFLNK:
            sys.exit("Không cho phép symlink bên trong tệp ZIP.")
        target = os.path.normpath(os.path.join(dest, *parts))
        if target != dest and not target.startswith(dest + os.sep):
            sys.exit("Phát hiện Zip-Slip.")
        if info.is_dir():
            os.makedirs(target, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with zf.open(info, "r") as src, open(target, "wb") as out:
            while True:
                chunk = src.read(65536)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_BYTES:
                    sys.exit("Tổng dung lượng giải nén vượt quá 256 MiB.")
                out.write(chunk)
        if os.path.basename(target) == ".env":
            os.chmod(target, 0o600)
        else:
            os.chmod(target, 0o644)
        count += 1
print(count)
"#;
    let out = Command::new("runuser")
        .args(["-u", &site.system_user, "--", "python3", "-c", PY_UNZIP])
        .arg(&root)
        .args([&zip_rel, dest_dir])
        .output()
        .map_err(|e| format!("Không chạy được giải nén ZIP: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "Giải nén ZIP thất bại: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let count = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<usize>()
        .unwrap_or(0);
    Ok(count)
}

/// Nén một hoặc nhiều tệp/thư mục trong website thành tệp `.zip` (chạy bằng user của site, bỏ qua `.git` và symlink).
pub fn compress_site_zip(
    site: &SiteConfig,
    source_paths: &[String],
    archive_path: &str,
) -> Result<usize, String> {
    if source_paths.is_empty() || source_paths.len() > 50 {
        return Err("Cần chọn từ 1 đến 50 tệp/thư mục để nén.".into());
    }
    for sp in source_paths {
        if !mpn_protocol::is_safe_site_relative_file_path(sp) {
            return Err(format!("Đường dẫn nguồn không hợp lệ: {sp}"));
        }
    }
    if !mpn_protocol::is_safe_site_relative_file_path(archive_path)
        || !archive_path.to_ascii_lowercase().ends_with(".zip")
    {
        return Err("Tên tệp nén đích phải hợp lệ và kết thúc bằng .zip.".into());
    }
    let (root, archive_rel) =
        crate::release_source::file_location(Path::new(&site.root_dir), archive_path)?;
    const PY_ZIP: &str = r#"
import os, sys, zipfile
root = os.path.realpath(sys.argv[1])
out_path = os.path.normpath(os.path.join(root, sys.argv[2]))
sources = sys.argv[3:]
if not out_path.startswith(root + os.sep):
    sys.exit("Đường dẫn tệp nén vượt ngoài website.")
os.makedirs(os.path.dirname(out_path), exist_ok=True)
MAX_FILES = 5000
MAX_BYTES = 256 * 1024 * 1024
count = 0
total_bytes = 0
with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for rel in sources:
        src = os.path.normpath(os.path.join(root, rel))
        if not src.startswith(root + os.sep) or os.path.islink(src) or not os.path.exists(src):
            sys.exit(f"Không tìm thấy nguồn hợp lệ: {rel}")
        if os.path.isfile(src):
            total_bytes += os.path.getsize(src)
            if total_bytes > MAX_BYTES:
                sys.exit("Tổng dung lượng nén vượt quá 256 MiB.")
            zf.write(src, arcname=os.path.relpath(src, root))
            count += 1
        elif os.path.isdir(src):
            for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
                dirnames[:] = [d for d in dirnames if d != ".git" and not os.path.islink(os.path.join(dirpath, d))]
                for fn in filenames:
                    fp = os.path.join(dirpath, fn)
                    if os.path.islink(fp) or fp == out_path:
                        continue
                    count += 1
                    if count > MAX_FILES:
                        sys.exit(f"Quá nhiều tệp để nén (tối đa {MAX_FILES}).")
                    total_bytes += os.path.getsize(fp)
                    if total_bytes > MAX_BYTES:
                        sys.exit("Tổng dung lượng nén vượt quá 256 MiB.")
                    zf.write(fp, arcname=os.path.relpath(fp, root))
os.chmod(out_path, 0o644)
print(count)
"#;
    let out = Command::new("runuser")
        .args(["-u", &site.system_user, "--", "python3", "-c", PY_ZIP])
        .arg(&root)
        .arg(&archive_rel)
        .args(source_paths)
        .output()
        .map_err(|e| format!("Không chạy được nén ZIP: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "Nén ZIP thất bại: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<usize>()
        .unwrap_or(0))
}

/// Sao chép tệp hoặc thư mục trong phạm vi website (chống symlink và ghi đè ngoài root).
pub fn copy_site_entry(
    site: &SiteConfig,
    from_path: &str,
    to_path: &str,
) -> Result<(), String> {
    if !mpn_protocol::is_safe_site_relative_file_path(from_path)
        || !mpn_protocol::is_safe_site_relative_file_path(to_path)
    {
        return Err("Đường dẫn sao chép không hợp lệ.".into());
    }
    if from_path == to_path {
        return Err("Đường dẫn nguồn và đích trùng nhau.".into());
    }
    let (root, from_rel) =
        crate::release_source::file_location(Path::new(&site.root_dir), from_path)?;
    let (_, to_rel) = crate::release_source::file_location(Path::new(&site.root_dir), to_path)?;
    const PY_COPY: &str = r#"
import os, shutil, sys
root = os.path.realpath(sys.argv[1])
src = os.path.normpath(os.path.join(root, sys.argv[2]))
dst = os.path.normpath(os.path.join(root, sys.argv[3]))
if not src.startswith(root + os.sep) or not dst.startswith(root + os.sep):
    sys.exit("Đường dẫn vượt ngoài phạm vi website.")
if os.path.islink(src) or not os.path.exists(src):
    sys.exit("Không tìm thấy tệp hoặc thư mục nguồn.")
if os.path.exists(dst):
    sys.exit("Đường dẫn đích đã tồn tại.")
os.makedirs(os.path.dirname(dst), exist_ok=True)
if os.path.isdir(src):
    shutil.copytree(src, dst, symlinks=False, ignore=shutil.ignore_patterns(".git"))
else:
    shutil.copy2(src, dst)
"#;
    let out = Command::new("runuser")
        .args(["-u", &site.system_user, "--", "python3", "-c", PY_COPY])
        .arg(&root)
        .args([&from_rel, &to_rel])
        .output()
        .map_err(|e| format!("Không chạy được sao chép tệp: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "Sao chép thất bại: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Tìm kiếm tệp theo tên trong thư mục website (tối đa 100 kết quả, bỏ qua `.git` và symlink).
pub fn search_site_files(site: &SiteConfig, query: &str) -> Result<Vec<SiteFileEntry>, String> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() || q.len() > 80 {
        return Err("Từ khoá tìm kiếm phải dài 1–80 ký tự.".into());
    }
    let root = crate::release_source::backing_root(Path::new(&site.root_dir))
        .unwrap_or_else(|_| Path::new(&site.root_dir).to_path_buf());
    let mut results = Vec::new();
    let mut stack = vec![(root.clone(), String::new())];
    let mut scanned = 0usize;
    while let Some((dir_path, rel_prefix)) = stack.pop() {
        if results.len() >= 100 || scanned >= 4000 {
            break;
        }
        let Ok(read_dir) = std::fs::read_dir(&dir_path) else {
            continue;
        };
        for entry in read_dir.flatten() {
            scanned += 1;
            if results.len() >= 100 || scanned >= 4000 {
                break;
            }
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name == ".git" {
                continue;
            }
            let rel_path = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            if name.to_ascii_lowercase().contains(&q) {
                let meta = entry.metadata().ok();
                let mode = meta
                    .as_ref()
                    .map(|m| {
                        use std::os::unix::fs::PermissionsExt;
                        format!("{:04o}", m.permissions().mode() & 0o7777)
                    })
                    .unwrap_or_else(|| "0644".to_string());
                let modified = meta
                    .as_ref()
                    .and_then(|m| m.modified().ok())
                    .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339());
                results.push(SiteFileEntry {
                    name: name.clone(),
                    rel_path: rel_path.clone(),
                    is_dir: ft.is_dir(),
                    size: if ft.is_dir() {
                        0
                    } else {
                        meta.map(|m| m.len()).unwrap_or(0)
                    },
                    mode,
                    modified,
                });
            }
            if ft.is_dir() && stack.len() < 200 {
                stack.push((entry.path(), rel_path));
            }
        }
    }
    results.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.rel_path.cmp(&b.rel_path)));
    Ok(results)
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    const TABLE: [i8; 256] = {
        let mut t = [-1i8; 256];
        let mut i = 0;
        while i < 26 {
            t[(b'A' + i) as usize] = i as i8;
            t[(b'a' + i) as usize] = (i + 26) as i8;
            i += 1;
        }
        let mut d = 0;
        while d < 10 {
            t[(b'0' + d) as usize] = (d + 52) as i8;
            d += 1;
        }
        t[b'+' as usize] = 62;
        t[b'/' as usize] = 63;
        t
    };
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return Err("Dữ liệu base64 không hợp lệ.".into());
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let mut vals = [0u8; 4];
        let mut pad = 0;
        for (idx, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if idx < 2 {
                    return Err("Dữ liệu base64 bị lỗi đệm.".into());
                }
                pad += 1;
            } else {
                if pad > 0 {
                    return Err("Dữ liệu base64 không hợp lệ.".into());
                }
                let v = TABLE[b as usize];
                if v < 0 {
                    return Err("Dữ liệu base64 chứa ký tự không hợp lệ.".into());
                }
                vals[idx] = v as u8;
            }
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad < 1 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Ok(out)
}

pub fn encode_base64(bytes: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(ALPHA[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { ALPHA[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { ALPHA[(n & 63) as usize] as char } else { '=' });
    }
    out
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
    if matches!(action, "read" | "download") && out.status.code() == Some(44) {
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

    #[test]
    fn base64_roundtrips_binary_and_rejects_malformed_input() {
        for payload in [b"".as_slice(), b"a", b"ab", b"abc", b"Hello RustPanel ZIP \x00\xff\xfe!"] {
            let encoded = encode_base64(payload);
            let decoded = decode_base64(&encoded).expect("valid base64");
            assert_eq!(decoded, payload);
        }
        assert!(decode_base64("not-valid!").is_err());
        assert!(decode_base64("abc").is_err());
    }
}
