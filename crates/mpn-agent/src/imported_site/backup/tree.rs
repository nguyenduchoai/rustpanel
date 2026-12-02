use super::filesystem::{attributes, check_attributes, names, open_child};
use sha2::{Digest, Sha256};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

const MAX_ENTRIES: usize = 1_000_000;
const RESERVE: u64 = 128 * 1024 * 1024;

pub(in crate::imported_site) struct Space {
    volume: File,
    unchecked: u64,
}
impl Space {
    pub fn new(dir: &Path) -> io::Result<Self> {
        let mut space = Self {
            volume: File::open(dir)?,
            unchecked: 0,
        };
        space.consume(1)?;
        Ok(space)
    }
    fn consume(&mut self, bytes: u64) -> io::Result<()> {
        if bytes > self.unchecked {
            let mut stat = std::mem::MaybeUninit::uninit();
            if unsafe { libc::fstatvfs(self.volume.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let stat = unsafe { stat.assume_init() };
            let free = u128::from(stat.f_bavail) * u128::from(stat.f_frsize);
            if free < u128::from(RESERVE) + u128::from(bytes) {
                return Err(io::Error::other(
                    "site backup would exhaust the system disk reserve",
                ));
            }
            self.unchecked = u64::try_from(free - u128::from(RESERVE))
                .unwrap_or(u64::MAX)
                .min(8 * 1024 * 1024);
        }
        self.unchecked = self.unchecked.saturating_sub(bytes);
        Ok(())
    }
    pub fn stream(&mut self, src: &mut impl Read, dst: &mut File) -> io::Result<u64> {
        let mut buf = [0u8; 64 * 1024];
        let mut count = 0;
        loop {
            let n = match src.read(&mut buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if n == 0 {
                return Ok(count);
            }
            self.consume(n as u64)?;
            dst.write_all(&buf[..n])?;
            count += n as u64;
        }
    }
}

pub(super) fn private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}
pub(super) fn private_dir(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)
}

fn stamp(m: &Metadata) -> [u64; 10] {
    [
        m.dev(),
        m.ino(),
        m.mode().into(),
        m.uid().into(),
        m.gid().into(),
        m.nlink(),
        m.size(),
        m.mtime() as u64,
        m.mtime_nsec() as u64,
        m.ctime() as u64,
    ]
}
fn identity(m: &Metadata) -> ([u64; 10], i64) {
    (stamp(m), m.ctime_nsec())
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::imported_site) struct Inventory {
    pub digest: [u8; 32],
    pub files: u64,
    pub bytes: u64,
}
struct Visit<'a> {
    digest: Sha256,
    entries: usize,
    files: u64,
    bytes: u64,
    space: &'a mut Space,
}

impl Visit<'_> {
    fn walk(
        &mut self,
        from: &mut File,
        rel: &Path,
        to: Option<&Path>,
        depth: usize,
    ) -> io::Result<()> {
        let md = from.metadata()?;
        if depth > 128 || self.entries >= MAX_ENTRIES {
            return Err(io::Error::other("source tree exceeds safety limits"));
        }
        self.entries += 1;
        let name = rel.as_os_str().as_bytes();
        self.digest.update((name.len() as u64).to_be_bytes());
        self.digest.update(name);
        for part in stamp(&md) {
            self.digest.update(part.to_be_bytes());
        }
        self.digest.update(md.ctime_nsec().to_be_bytes());
        check_attributes(from)?;
        if md.is_dir() {
            let output = if let Some(path) = to {
                private_dir(path)?;
                Some(File::open(path)?)
            } else {
                None
            };
            for child in names(from, MAX_ENTRIES - self.entries)? {
                let mut handle = open_child(from, &child)?;
                self.walk(
                    &mut handle,
                    &rel.join(&child),
                    to.map(|p| p.join(&child)).as_deref(),
                    depth + 1,
                )?;
            }
            if let Some(output) = output {
                attributes(&output, &md)?;
            }
        } else {
            if !md.is_file() || md.nlink() != 1 {
                return Err(io::Error::other("unsupported site member"));
            }
            self.files += 1;
            self.bytes = self
                .bytes
                .checked_add(md.len())
                .ok_or(io::ErrorKind::InvalidData)?;
            if let Some(path) = to {
                let mut out = private_file(path)?;
                let copied = self.space.stream(&mut from.take(md.len()), &mut out)?;
                if copied != md.len() {
                    return Err(io::Error::other("site file changed during backup"));
                }
                attributes(&out, &md)?;
            }
        }
        if identity(&from.metadata()?) != identity(&md) {
            return Err(io::Error::other("site changed during backup"));
        }
        Ok(())
    }
}

pub(in crate::imported_site) fn visit(
    web: &mut File,
    target: Option<&Path>,
    space: &mut Space,
) -> io::Result<Inventory> {
    if !web.metadata()?.is_dir() {
        return Err(io::Error::other("missing web directory"));
    }
    let mut scan = Visit {
        digest: Sha256::new(),
        entries: 0,
        files: 0,
        bytes: 0,
        space,
    };
    scan.walk(web, Path::new(""), target, 0)?;
    if scan.files == 0 {
        return Err(io::Error::other("web directory contains no files"));
    }
    Ok(Inventory {
        digest: scan.digest.finalize().into(),
        files: scan.files,
        bytes: scan.bytes,
    })
}
