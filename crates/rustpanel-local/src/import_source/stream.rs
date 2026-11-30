use super::{valid_db, ExportReceipt, SourceSite};
use serde::{de::DeserializeOwned, Deserialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    os::fd::AsRawFd,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

pub(crate) const MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;
type Error = String;

fn writable_chunk(file: &std::fs::File) -> Result<u64, Error> {
    let mut space = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // fstatvfs initializes the buffer on success. The open FD identifies the
    // staging filesystem even when the service runs in a mount namespace.
    if unsafe { libc::fstatvfs(file.as_raw_fd(), space.as_mut_ptr()) } != 0 {
        return Err("Không kiểm tra được dung lượng ổ đĩa để ghi bản sao.".into());
    }
    let space = unsafe { space.assume_init() };
    let available = u128::from(space.f_frsize) * u128::from(space.f_bavail);
    Ok(available
        .saturating_sub(512 * 1024 * 1024)
        .min(4 * 1024 * 1024) as u64)
}

pub fn check_destination(path: &Path) -> Result<(), Error> {
    let stat = path
        .symlink_metadata()
        .map_err(|_| "Missing import stage")?;
    if !stat.is_dir()
        || stat.permissions().mode() & 0o077 != 0
        || path
            .read_dir()
            .map_err(|_| "Cannot open import stage")?
            .next()
            .is_some()
    {
        return Err("Import stage must be a new private empty directory".into());
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSummary {
    sha256: String,
    file_count: u64,
    file_bytes: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DatabaseSummary {
    sha256: String,
    tables: BTreeMap<String, u64>,
}

async fn metadata<T: DeserializeOwned>(out: &mut (impl AsyncRead + Unpin)) -> Result<T, Error> {
    let size = out
        .read_u32()
        .await
        .map_err(|_| "Incomplete source metadata")? as usize;
    if size == 0 || size > 1024 * 1024 {
        return Err("Invalid source metadata length".into());
    }
    let mut bytes = vec![0; size];
    out.read_exact(&mut bytes)
        .await
        .map_err(|_| "Incomplete source metadata")?;
    serde_json::from_slice(&bytes).map_err(|_| "Invalid source metadata".into())
}

struct Payload {
    file: NamedTempFile,
    size: u64,
    sha256: String,
    destination: PathBuf,
}
impl Payload {
    async fn read(
        out: &mut (impl AsyncRead + Unpin),
        dir: &Path,
        name: &str,
        maximum: u64,
    ) -> Result<Self, Error> {
        let file = NamedTempFile::new_in(dir).map_err(|_| "Cannot create private import file")?;
        let fd = file
            .reopen()
            .map_err(|_| "Cannot open private import file")?;
        let mut writer = tokio::fs::File::from_std(fd);
        let mut buf = vec![0u8; 65536];
        let mut digest = Sha256::new();
        let mut size = 0;
        let mut budget = 0;
        loop {
            let len = out.read_u32().await.map_err(|_| "Incomplete source data")? as usize;
            if len == 0 {
                break;
            }
            if len > buf.len() || size + len as u64 > maximum {
                return Err("Dữ liệu nguồn vượt giới hạn dung lượng của một lần chuyển.".into());
            }
            if budget < len as u64 {
                budget = writable_chunk(file.as_file())?;
                if budget < len as u64 {
                    return Err(
                        "VPS đích cần giữ trống ít nhất 512 MiB ổ đĩa khi tạo bản sao.".into(),
                    );
                }
            }
            let chunk = &mut buf[..len];
            out.read_exact(chunk)
                .await
                .map_err(|_| "Incomplete source data")?;
            writer.write_all(chunk).await.map_err(|_| {
                "Không ghi được bản sao tạm. Hãy kiểm tra dung lượng ổ đĩa trên VPS đích."
            })?;
            digest.update(chunk);
            size += len as u64;
            budget -= len as u64;
        }
        if size == 0 {
            return Err("VPS nguồn trả về gói tệp hoặc bản sao SQL rỗng.".into());
        }
        writer
            .flush()
            .await
            .map_err(|_| "Cannot flush staged data")?;
        writer
            .sync_all()
            .await
            .map_err(|_| "Cannot sync staged data to disk")?;
        Ok(Self {
            file,
            size,
            sha256: hex::encode(digest.finalize()),
            destination: dir.join(name),
        })
    }
}

pub(crate) struct Staged {
    receipt: ExportReceipt,
    payloads: Vec<Payload>,
}
impl Staged {
    pub fn publish(self) -> Result<ExportReceipt, Error> {
        let mut published = Vec::new();
        for item in self.payloads {
            if item.file.persist_noclobber(&item.destination).is_err() {
                for own_file in published {
                    let _ = std::fs::remove_file(own_file);
                }
                return Err("Cannot commit a staged source file".into());
            }
            published.push(item.destination);
        }
        Ok(self.receipt)
    }
}

pub async fn receive(
    out: &mut (impl AsyncRead + Unpin),
    domain: &str,
    dest: &Path,
) -> Result<Staged, Error> {
    let site: SourceSite = metadata(out).await?;
    site.check()?;
    let has_db = site.runtime == "wordpress";
    if site.domain != domain
        || !site.blockers.is_empty()
        || site.databases.len() != usize::from(has_db)
    {
        return Err("Cấu hình website nguồn không khớp với website đã chọn.".into());
    }
    let files = Payload::read(out, dest, "site.tar", MAX_BYTES).await?;
    let FileSummary {
        sha256,
        file_count,
        file_bytes,
    } = metadata(out).await?;
    if files.sha256 != sha256 || file_count == 0 || file_count > 100_000 || file_bytes > files.size
    {
        return Err("Gói tệp của website sai mã SHA-256 hoặc số liệu thống kê không khớp.".into());
    }
    let mut receipt = ExportReceipt {
        site,
        files_sha256: files.sha256.clone(),
        files_bytes: files.size,
        file_count,
        file_bytes,
        database_sha256: vec![],
        database_tables: vec![],
        database_bytes: vec![],
    };
    let mut payloads = vec![files];
    if has_db {
        let sql = Payload::read(out, dest, "db-0.sql", MAX_BYTES - receipt.files_bytes).await?;
        let DatabaseSummary { sha256, tables } = metadata(out).await?;
        if sql.sha256 != sha256
            || tables.is_empty()
            || tables.len() > 4096
            || !tables.keys().all(|t| {
                t.len() <= 64
                    && !t.is_empty()
                    && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
            || !valid_db(&receipt.site.databases[0])
        {
            return Err("Bản sao SQL sai mã SHA-256 hoặc danh sách bảng không khớp.".into());
        }
        receipt.database_sha256.push(sql.sha256.clone());
        receipt.database_bytes.push(sql.size);
        receipt.database_tables.push(tables);
        payloads.push(sql);
    }
    let mut tail = [0];
    if out
        .read(&mut tail)
        .await
        .map_err(|_| "Cannot finish source stream")?
        != 0
    {
        return Err("Nguồn gửi thêm dữ liệu ngoài nội dung đã xác minh.".into());
    }
    Ok(Staged { receipt, payloads })
}
