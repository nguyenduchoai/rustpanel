use super::{invalid, state::History, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::ErrorKind,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Mutex,
};

// SiteManager already holds the exclusive process lock on the parent data directory.
// A separate file keeps v0.3.1 site registries readable by older Panel binaries.
pub(super) struct Store {
    dir: PathBuf,
    lock: Mutex<()>,
}

#[derive(Serialize)]
struct Envelope {
    version: u8,
    sha256: String,
    history: History,
}

// Read side keeps the history bytes as stored: the checksum must not depend on how a
// newer release would re-serialise fields it added with defaults.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedEnvelope {
    version: u8,
    sha256: String,
    history: Box<serde_json::value::RawValue>,
}

impl Store {
    pub fn new(root: &Path) -> Self {
        Self {
            dir: root.join("backups-v1"),
            lock: Mutex::new(()),
        }
    }

    fn load(&self) -> Result<(History, bool)> {
        let meta = match fs::symlink_metadata(&self.dir) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok((History::default(), true)),
            Err(_) => return Err(invalid()),
        };
        let uid = unsafe { libc::geteuid() };
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
            return Err(invalid());
        }
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.dir.join("state.json"))
            .map_err(|_| invalid())?;
        let meta = f.metadata().map_err(|_| invalid())?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.uid() != uid
            || meta.mode() & 0o077 != 0
            || meta.len() > 8 * 1024 * 1024
        {
            return Err(invalid());
        }
        let saved: SavedEnvelope =
            serde_json::from_reader(std::io::BufReader::new(f)).map_err(|_| invalid())?;
        if saved.version != 1 || hex::encode(Sha256::digest(saved.history.get())) != saved.sha256 {
            return Err(invalid());
        }
        let history: History = serde_json::from_str(saved.history.get()).map_err(|_| invalid())?;
        if !history.valid() {
            return Err(invalid());
        }
        Ok((history, false))
    }

    fn write(&self, history: History, fresh: bool) -> Result<()> {
        let parent = self.dir.parent().ok_or_else(invalid)?;
        let new_dir = if fresh {
            Some(
                tempfile::Builder::new()
                    .permissions(fs::Permissions::from_mode(0o700))
                    .tempdir_in(parent)
                    .map_err(|_| invalid())?,
            )
        } else {
            None
        };
        let dir = new_dir.as_ref().map_or(self.dir.as_path(), |d| d.path());
        let bytes = serde_json::to_vec(&history).map_err(|_| invalid())?;
        let data = Envelope {
            version: 1,
            sha256: hex::encode(Sha256::digest(bytes)),
            history,
        };
        let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|_| invalid())?;
        serde_json::to_writer(tmp.as_file_mut(), &data).map_err(|_| invalid())?;
        if tmp.as_file().metadata().map_err(|_| invalid())?.len() > 8 * 1024 * 1024 {
            return Err(invalid());
        }
        tmp.as_file().sync_all().map_err(|_| invalid())?;
        tmp.persist(dir.join("state.json")).map_err(|_| invalid())?;
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|_| invalid())?;
        if let Some(tmp) = new_dir {
            fs::rename(tmp.path(), &self.dir).map_err(|_| invalid())?;
            File::open(parent)
                .and_then(|d| d.sync_all())
                .map_err(|_| invalid())?;
        }
        Ok(())
    }

    pub fn read<T>(&self, f: impl FnOnce(&History) -> Result<T>) -> Result<T> {
        let _lock = self.lock.lock().map_err(|_| invalid())?;
        f(&self.load()?.0)
    }

    pub fn change<T>(&self, f: impl FnOnce(&mut History) -> Result<(T, bool)>) -> Result<T> {
        let _lock = self.lock.lock().map_err(|_| invalid())?;
        let (mut state, fresh) = self.load()?;
        let (out, changed) = f(&mut state)?;
        if changed {
            self.write(state, fresh)?;
        }
        Ok(out)
    }
}
