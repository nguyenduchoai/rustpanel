use mpn_protocol::ImportManifest;
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use uuid::Uuid;

pub(super) struct Stage {
    directory: File,
    owner: u32,
    pub manifest: ImportManifest,
}

fn descriptor(parent: &File, name: &str, directory: bool, owner: u32) -> io::Result<File> {
    let name = CString::new(name).map_err(|_| io::ErrorKind::InvalidInput)?;
    let flags = libc::O_RDONLY
        | libc::O_NOFOLLOW
        | libc::O_CLOEXEC
        | libc::O_NONBLOCK
        | if directory { libc::O_DIRECTORY } else { 0 };
    // Each component is anchored to an already-open directory. Replacing an ancestor or
    // swapping a symlink while the helper is copying cannot redirect a privileged read.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata()?;
    let valid = if directory {
        meta.is_dir()
    } else {
        meta.is_file() && meta.nlink() == 1
    };
    if !valid || meta.uid() != owner || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe staging ownership or permissions",
        ));
    }
    Ok(file)
}

impl Stage {
    pub fn open(job: Uuid) -> Result<Self, String> {
        if job.is_nil() {
            return Err("Missing import job ID".into());
        }
        let owner =
            crate::root_helper::lookup_uid("mpn-agent").ok_or("Local panel account is missing")?;
        let root = File::open("/var/lib").map_err(|e| e.to_string())?;
        Self::open_at(&root, job, owner)
            .map_err(|_| "Verified import staging is unavailable or invalid".into())
    }

    fn open_at(parent: &File, job: Uuid, owner: u32) -> io::Result<Self> {
        let panel = descriptor(parent, "rustpanel-local", true, owner)?;
        let migrations = descriptor(&panel, "migrations", true, owner)?;
        let job_dir = descriptor(&migrations, &job.to_string(), true, owner)?;
        let directory = descriptor(&job_dir, "input", true, owner)?;
        let file = descriptor(&directory, "manifest.json", false, owner)?;
        let mut bytes = Vec::new();
        file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > 1024 * 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let manifest: ImportManifest = serde_json::from_slice(&bytes)?;
        manifest
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Self {
            directory,
            owner,
            manifest,
        })
    }

    pub fn copy_verified(
        &self,
        name: &str,
        target: &Path,
        size: u64,
        hash: &str,
    ) -> Result<File, String> {
        let source = descriptor(&self.directory, name, false, self.owner)
            .map_err(|_| "Staged website data is missing or has unsafe file ownership")?;
        if source.metadata().map_err(|e| e.to_string())?.len() != size {
            return Err("Staged input size differs from the export".into());
        }
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(target)
            .map_err(|e| e.to_string())?;
        let mut digest = Sha256::new();
        let mut buf = vec![0; 128 * 1024];
        let mut count = 0;
        let mut limited = source.take(size + 1);
        loop {
            let n = limited.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            output.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            digest.update(&buf[..n]);
            count += n as u64;
        }
        if count != size || !hex::encode(digest.finalize()).eq_ignore_ascii_case(hash) {
            return Err("Staged input checksum differs from the export".into());
        }
        output.sync_all().map_err(|e| e.to_string())?;
        File::open(target).map_err(|e| e.to_string())
    }
}

pub(super) fn extract(web: &File, archive: File, manifest: &ImportManifest) -> Result<(), String> {
    let mut cmd = Command::new("/usr/bin/python3");
    cmd.env_clear()
        .args([
            "-I",
            "-c",
            include_str!("extract.py"),
            &manifest.file_count.to_string(),
            &manifest.file_payload_bytes.to_string(),
        ])
        .stdin(archive)
        .stderr(Stdio::null())
        .stdout(Stdio::null());
    let fd = web.as_raw_fd();
    // Drop supplementary groups as well as root UID/GID before Python can parse archive data.
    // The limit also bounds allocations for unusually large PAX/GNU extension headers.
    unsafe {
        cmd.pre_exec(move || {
            let limit = libc::rlimit {
                rlim_cur: 512 * 1024 * 1024,
                rlim_max: 512 * 1024 * 1024,
            };
            if libc::fchdir(fd) != 0
                || libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(33) != 0
                || libc::setuid(33) != 0
                || libc::setrlimit(libc::RLIMIT_AS, &limit) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    if cmd.status().is_ok_and(|s| s.success()) {
        Ok(())
    } else {
        Err("Archive contains unsupported entries or file verification failed".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn file_descriptor_refuses_links_shared_modes_and_cross_directory_swaps() {
        let path = std::env::temp_dir().join(Uuid::new_v4().to_string());
        fs::create_dir(&path).unwrap();
        let dir = File::open(&path).unwrap();
        let uid = dir.metadata().unwrap().uid();
        fs::write(path.join("owned"), "ok").unwrap();
        fs::set_permissions(path.join("owned"), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(descriptor(&dir, "owned", false, uid).is_ok());
        symlink(path.join("owned"), path.join("link")).unwrap();
        assert!(descriptor(&dir, "link", false, uid).is_err());
        fs::hard_link(path.join("owned"), path.join("shared")).unwrap();
        assert!(descriptor(&dir, "owned", false, uid).is_err());
        fs::remove_file(path.join("shared")).unwrap();
        fs::set_permissions(path.join("owned"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(descriptor(&dir, "owned", false, uid).is_err());
        fs::remove_dir_all(path).unwrap();
    }
}
