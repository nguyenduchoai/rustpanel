use mpn_protocol::ImportManifest;
use std::ffi::CString;
use std::fs;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const RESERVE: u64 = 512 * 1024 * 1024;

fn available(path: &Path) -> Result<u64, String> {
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| "Invalid storage path")?;
    let mut info = MaybeUninit::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err("Cannot verify free space on destination storage".into());
    }
    let info = unsafe { info.assume_init() };
    let bytes = u128::from(info.f_bavail) * u128::from(info.f_frsize);
    Ok(u64::try_from(bytes).unwrap_or(u64::MAX))
}

pub(crate) fn require_recovery_space(path: &Path, bytes: u64) -> Result<(), String> {
    if available(path)? < bytes.checked_add(RESERVE).ok_or("Invalid recovery size")? {
        Err("Not enough space to recover the site and keep the 512 MiB disk reserve".into())
    } else { Ok(()) }
}

pub(super) fn preflight(path: &Path, docker_dir: &Path, m: &ImportManifest) -> Result<(), String> {
    let sql = m.database_bytes.first().copied().unwrap_or(0);
    // During extraction both a verified tar and a materialized tree exist; the tar is
    // unlinked before restoring the database. Indexes and the MariaDB system files also
    // consume disk. Separate Docker and site filesystems must each have their own space.
    let db_work = if sql == 0 {
        0
    } else {
        sql * 2 + 128 * 1024 * 1024
    };
    let same_disk = fs::metadata(path)
        .and_then(|a| fs::metadata(docker_dir).map(|b| a.dev() == b.dev()))
        .map_err(|_| "Cannot identify Docker storage on this VPS")?;
    let scratch = (m.files_bytes + m.file_payload_bytes)
        .max(m.file_payload_bytes + sql + if same_disk { db_work } else { 0 });
    if available(path)? < scratch + RESERVE
        || (!same_disk && available(docker_dir)? < db_work + RESERVE)
    {
        return Err(
            "Not enough free disk space for import scratch data and the 512 MiB system reserve"
                .into(),
        );
    }
    Ok(())
}
