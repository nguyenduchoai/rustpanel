use crate::http_error::ApiError;
use chrono::{DateTime, Utc};
use mpn_protocol::SiteConfig;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::ErrorKind,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    Queued,
    Copying,
    Staged,
    Restoring,
    Verified,
    Failed,
    Interrupted,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Job {
    pub id: Uuid,
    pub panel: crate::import_source::SourcePanel,
    pub domain: String,
    pub site: SiteConfig,
    pub phase: Phase,
    pub detail: String,
    pub updated_at: DateTime<Utc>,
    pub files: u64,
    pub bytes: u64,
    pub tables: u64,
    pub rows: u64,
}

pub(super) struct Jobs(PathBuf);

fn io_error() -> ApiError {
    ApiError::new(
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "Không đọc hoặc ghi được lịch sử chuyển website trên VPS.",
    )
}

fn sync_dir(dir: &Path) -> Result<(), ApiError> {
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|_| io_error())
}

impl Jobs {
    pub fn new(dir: &Path) -> Self {
        Self(dir.join("migrations"))
    }
    fn dir(&self, id: Uuid) -> PathBuf {
        self.0.join(id.to_string())
    }
    pub fn input(&self, id: Uuid) -> PathBuf {
        self.dir(id).join("input")
    }

    pub fn create(&self, job: &Job) -> Result<(), ApiError> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.0)
            .map_err(|_| io_error())?;
        let tmp = tempfile::Builder::new()
            .prefix(".new-")
            .tempdir_in(&self.0)
            .map_err(|_| io_error())?;
        write_json(tmp.path(), "job.json", job)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(tmp.path().join("input"))
            .map_err(|_| io_error())?;
        sync_dir(tmp.path())?;
        fs::rename(tmp.path(), self.dir(job.id)).map_err(|_| io_error())?;
        sync_dir(&self.0)
    }

    pub fn load(&self, id: Uuid) -> Result<Option<Job>, ApiError> {
        let file = match File::open(self.dir(id).join("job.json")) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(io_error()),
        };
        let job: Job = serde_json::from_reader(file).map_err(|_| io_error())?;
        if job.id != id {
            return Err(io_error());
        }
        Ok(Some(job))
    }

    pub fn update(&self, job: &mut Job, phase: Phase, detail: &str) -> Result<(), ApiError> {
        job.updated_at = Utc::now();
        job.phase = phase;
        job.detail = detail.to_owned();
        write_json(&self.dir(job.id), "job.json", job)
    }

    pub fn list(&self) -> Result<Vec<Job>, ApiError> {
        let entries = match fs::read_dir(&self.0) {
            Ok(items) => items,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
            Err(_) => return Err(io_error()),
        };
        let mut jobs = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|_| io_error())?;
            if let Some(id) = entry
                .file_name()
                .to_str()
                .and_then(|n| Uuid::parse_str(n).ok())
            {
                if let Some(job) = self.load(id)? {
                    jobs.push(job);
                }
            }
        }
        jobs.sort_unstable_by(|a, b| b.updated_at.cmp(&a.updated_at));
        Ok(jobs)
    }

    // The input contains the original site's config. Remove only the private per-job copy.
    pub fn clear_input(&self, id: Uuid) -> Result<(), ApiError> {
        match fs::remove_dir_all(self.input(id)) {
            Ok(()) => sync_dir(&self.dir(id)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(_) => Err(io_error()),
        }
    }
}

pub(super) fn write_json<T: Serialize>(dir: &Path, name: &str, data: &T) -> Result<(), ApiError> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|_| io_error())?;
    serde_json::to_writer(tmp.as_file_mut(), data).map_err(|_| io_error())?;
    tmp.as_file().sync_all().map_err(|_| io_error())?;
    tmp.persist(dir.join(name)).map_err(|_| io_error())?;
    sync_dir(dir)
}
