#[path = "account-lock.rs"]
mod locking;
use locking::{file_mode, forbidden_mode, lock_account, parent_dir};
use ring::{
    pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, Read, Write},
    num::NonZeroU32,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const ALGORITHM: &str = "pbkdf2-hmac-sha256";
const ITERATIONS: NonZeroU32 = NonZeroU32::new(600_000).unwrap();
pub const MAX_PASSWORD: usize = 1024;
const MAX_RECORD: u64 = 4096;
const DEFAULT_ACCOUNT: &str = "/etc/rustpanel/account.d/account.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountFile {
    version: u32,
    username: String,
    algorithm: String,
    iterations: u32,
    salt: String,
    hash: String,
}

pub struct Account {
    pub path: PathBuf,
    pub username: String,
    salt: [u8; 16],
    hash: [u8; 32],
}

/// Password changes always target the persistent source file.
pub fn account_path() -> PathBuf {
    let path = std::env::var_os("RUSTPANEL_ACCOUNT_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| DEFAULT_ACCOUNT.into());
    // Accept the previous documented override after the installer migrates it.
    if path == Path::new("/etc/rustpanel/account.json")
        && fs::read_link(&path).is_ok_and(|target| target == Path::new("account.d/account.json"))
    {
        DEFAULT_ACCOUNT.into()
    } else {
        path
    }
}

pub fn valid_username(username: &str) -> bool {
    (1..=64).contains(&username.len())
        && username.as_bytes()[0].is_ascii_alphanumeric()
        && username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub fn valid_password(password: &[u8]) -> bool {
    (12..=MAX_PASSWORD).contains(&password.len())
        && std::str::from_utf8(password).is_ok()
        && !password.iter().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

pub fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("OS random source unavailable"))?;
    Ok(bytes)
}

impl Account {
    pub fn for_service() -> io::Result<Self> {
        Self::load(&account_path())
    }

    pub fn revision(&self) -> [u8; 16] {
        self.salt
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        Self::read(path, forbidden_mode(path))
    }

    fn read(path: &Path, forbidden_mode: u32) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.permissions().mode() & forbidden_mode != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "account must be a private regular file",
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_RECORD + 1).read_to_end(&mut bytes)?;
        let invalid =
            || io::Error::new(io::ErrorKind::InvalidData, "invalid RustPanel account file");
        if bytes.len() as u64 > MAX_RECORD {
            return Err(invalid());
        }
        let stored: AccountFile = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if stored.version != 1
            || stored.algorithm != ALGORITHM
            || stored.iterations != ITERATIONS.get()
            || !valid_username(&stored.username)
        {
            return Err(invalid());
        }
        let mut salt = [0; 16];
        let mut hash = [0; 32];
        hex::decode_to_slice(stored.salt, &mut salt).map_err(|_| invalid())?;
        hex::decode_to_slice(stored.hash, &mut hash).map_err(|_| invalid())?;
        Ok(Self {
            path: path.to_owned(),
            username: stored.username,
            salt,
            hash,
        })
    }

    pub fn verify(&self, username: &str, password: &[u8]) -> bool {
        let verified = pbkdf2::verify(
            pbkdf2::PBKDF2_HMAC_SHA256,
            ITERATIONS,
            &self.salt,
            password,
            &self.hash,
        );
        verified.is_ok() && username == self.username
    }
}

pub fn set_password(path: &Path, username: &str, input: impl BufRead) -> io::Result<()> {
    if !valid_username(username) {
        return Err(io::Error::other("username must start with an ASCII letter or digit and use 1–64 letters, digits, dots, underscores or hyphens"));
    }
    let mut password = Zeroizing::new(Vec::new());
    input
        .take(MAX_PASSWORD as u64 + 2)
        .read_until(b'\n', &mut password)?;
    if password.last() == Some(&b'\n') {
        password.pop();
        if password.last() == Some(&b'\r') {
            password.pop();
        }
    }
    if !valid_password(&password) {
        return Err(io::Error::other(
            "password must contain 12–1024 UTF-8 bytes on one line",
        ));
    }
    let _lock = lock_account(path)?;
    persist_password(path, username, &password)
}

pub enum Rotation {
    Changed,
    Stale,
    WrongPassword,
}

pub fn rotate(path: &Path, revision: [u8; 16], current: &[u8], new: &[u8]) -> io::Result<Rotation> {
    let _lock = lock_account(path)?;
    let account = Account::load(path)?;
    if revision != account.revision() {
        return Ok(Rotation::Stale);
    }
    if !account.verify(&account.username, current) {
        return Ok(Rotation::WrongPassword);
    }
    persist_password(path, &account.username, new)?;
    Ok(Rotation::Changed)
}

fn persist_password(path: &Path, username: &str, password: &[u8]) -> io::Result<()> {
    if !valid_password(password) {
        return Err(io::Error::other("invalid password"));
    }
    let salt: [u8; 16] = random_bytes()?;
    let mut hash = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        ITERATIONS,
        &salt,
        password,
        &mut hash,
    );
    let record = AccountFile {
        version: 1,
        username: username.into(),
        algorithm: ALGORITHM.into(),
        iterations: ITERATIONS.get(),
        salt: hex::encode(salt),
        hash: hex::encode(hash),
    };
    let dir = parent_dir(path);
    let mut pending = tempfile::NamedTempFile::new_in(dir)?;
    pending
        .as_file()
        .set_permissions(fs::Permissions::from_mode(file_mode(path)))?;
    serde_json::to_writer(&mut pending, &record)?;
    pending.write_all(b"\n")?;
    pending.as_file().sync_all()?;
    pending.persist(path)?;
    File::open(dir)?.sync_all()
}
