use super::{records::Registry, SiteError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

const STATE: &str = "sites.json";
const MARKER: &str = "sites.lock";
const MAX_STORE_BYTES: u64 = 64 * 1024 * 1024;
const STORE_ERROR: &str = "Không đọc được kho site cục bộ an toàn. Kiểm tra quyền thư mục hoặc khôi phục cặp sites.json và sites.lock từ bản sao lưu.";

fn invalid() -> SiteError {
    SiteError::new(503, STORE_ERROR)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    sha256: String,
    state: Registry,
}

pub(super) struct Store {
    dir: PathBuf,
    marker: File,
    installation: Uuid,
    access: Mutex<()>,
}

fn owner() -> u32 {
    // geteuid simply returns the process's effective user, with no pointer arguments.
    unsafe { libc::geteuid() }
}

fn private_file(file: &File) -> Result<fs::Metadata, SiteError> {
    let md = file.metadata().map_err(|_| invalid())?;
    if md.is_file() && md.uid() == owner() && md.mode() & 0o077 == 0 && md.nlink() == 1 {
        Ok(md)
    } else {
        Err(invalid())
    }
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    options
}

impl Store {
    pub(super) fn directory(&self) -> &Path {
        &self.dir
    }

    pub(super) fn open(dir: PathBuf) -> Result<Self, SiteError> {
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&dir)
            .map_err(|_| invalid())?;
        let md = fs::symlink_metadata(&dir).map_err(|_| invalid())?;
        if !md.is_dir() || md.uid() != owner() || md.mode() & 0o022 != 0 {
            return Err(invalid());
        }
        let marker_path = dir.join(MARKER);
        let (mut marker, fresh) = match options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&marker_path)
        {
            Ok(f) => (f, true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (
                options()
                    .write(true)
                    .open(&marker_path)
                    .map_err(|_| invalid())?,
                false,
            ),
            Err(_) => return Err(invalid()),
        };
        private_file(&marker)?;
        let mut locked = false;
        for attempt in 0..6 {
            match marker.try_lock() {
                Ok(()) => {
                    locked = true;
                    break;
                }
                Err(fs::TryLockError::WouldBlock) if attempt < 5 => {
                    std::thread::sleep(std::time::Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
        if !locked {
            return Err(SiteError::new(
                503,
                "Kho site đang được một tiến trình khác sử dụng hoặc không khóa được.",
            ));
        }

        let installation = if fresh {
            // Never replace an orphaned or unreadable state file with an empty registry.
            match fs::symlink_metadata(dir.join(STATE)) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                _ => return Err(invalid()),
            }
            let id = Uuid::new_v4();
            marker
                .write_all(id.to_string().as_bytes())
                .and_then(|_| marker.sync_all())
                .map_err(|_| invalid())?;
            sync_dir(&dir)?;
            id
        } else {
            if marker.metadata().map_err(|_| invalid())?.len() != 36 {
                return Err(invalid());
            }
            let mut id = String::new();
            (&marker).read_to_string(&mut id).map_err(|_| invalid())?;
            Uuid::parse_str(&id)
                .ok()
                .filter(|v| !v.is_nil())
                .ok_or_else(invalid)?
        };
        let store = Self {
            dir,
            marker,
            installation,
            access: Mutex::new(()),
        };
        if fresh {
            store.write(
                &Registry {
                    version: 1,
                    installation_id: installation,
                    sites: Default::default(),
                    inbox: Default::default(),
                },
                true,
            )?;
        }
        store.load()?;
        Ok(store)
    }

    fn load(&self) -> Result<Registry, SiteError> {
        let held = private_file(&self.marker)?;
        let visible = fs::symlink_metadata(self.dir.join(MARKER)).map_err(|_| invalid())?;
        if held.dev() != visible.dev() || held.ino() != visible.ino() {
            return Err(invalid());
        }
        let file = options()
            .open(self.dir.join(STATE))
            .map_err(|_| invalid())?;
        if private_file(&file)?.len() > MAX_STORE_BYTES {
            return Err(invalid());
        }
        let envelope: Envelope =
            serde_json::from_reader(io::BufReader::new(file.take(MAX_STORE_BYTES + 1)))
                .map_err(|_| invalid())?;
        let payload = serde_json::to_vec(&envelope.state).map_err(|_| invalid())?;
        if envelope.sha256 != hex::encode(Sha256::digest(payload))
            || !envelope.state.valid(self.installation)
        {
            return Err(invalid());
        }
        Ok(envelope.state)
    }

    fn write(&self, registry: &Registry, fresh: bool) -> Result<(), SiteError> {
        #[derive(Serialize)]
        struct Snapshot<'a> {
            sha256: String,
            state: &'a Registry,
        }
        let bytes = serde_json::to_vec(registry).map_err(|_| invalid())?;
        let sha256 = hex::encode(Sha256::digest(bytes));
        let mut tmp = tempfile::NamedTempFile::new_in(&self.dir).map_err(|_| invalid())?;
        serde_json::to_writer(
            tmp.as_file_mut(),
            &Snapshot {
                sha256,
                state: registry,
            },
        )
        .map_err(|_| invalid())?;
        if tmp.as_file().metadata().map_err(|_| invalid())?.len() > MAX_STORE_BYTES {
            return Err(SiteError::new(
                507,
                "Kho site đã đầy. Yêu cầu chưa được gửi đến root helper.",
            ));
        }
        tmp.as_file().sync_all().map_err(|_| invalid())?;
        let path = self.dir.join(STATE);
        if fresh {
            tmp.persist_noclobber(path)
        } else {
            tmp.persist(path)
        }
        .map_err(|_| invalid())?;
        sync_dir(&self.dir)
    }

    pub(super) fn read_readonly(dir: &Path) -> Result<Registry, SiteError> {
        let md_dir = fs::symlink_metadata(dir).map_err(|_| invalid())?;
        let euid = owner();
        if !md_dir.is_dir() || (md_dir.uid() != euid && euid != 0) || md_dir.mode() & 0o022 != 0 {
            return Err(invalid());
        }
        let file = options().open(dir.join(STATE)).map_err(|_| invalid())?;
        let md = file.metadata().map_err(|_| invalid())?;
        if !md.is_file()
            || (md.uid() != euid && euid != 0)
            || md.mode() & 0o077 != 0
            || md.nlink() != 1
            || md.len() > MAX_STORE_BYTES
        {
            return Err(invalid());
        }
        let envelope: Envelope =
            serde_json::from_reader(io::BufReader::new(file.take(MAX_STORE_BYTES + 1)))
                .map_err(|_| invalid())?;
        let payload = serde_json::to_vec(&envelope.state).map_err(|_| invalid())?;
        if envelope.sha256 != hex::encode(Sha256::digest(payload)) {
            return Err(invalid());
        }
        Ok(envelope.state)
    }

    pub(super) fn read<T>(
        &self,
        f: impl FnOnce(&Registry) -> Result<T, SiteError>,
    ) -> Result<T, SiteError> {
        let _guard = self.access.lock().map_err(|_| invalid())?;
        f(&self.load()?)
    }

    pub(super) fn update<T>(
        &self,
        f: impl FnOnce(&mut Registry) -> Result<(T, bool), SiteError>,
    ) -> Result<T, SiteError> {
        let _guard = self.access.lock().map_err(|_| invalid())?;
        let mut state = self.load()?;
        let (value, changed) = f(&mut state)?;
        if changed {
            self.write(&state, false)?;
        }
        Ok(value)
    }
}

fn sync_dir(dir: &Path) -> Result<(), SiteError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| invalid())
}
