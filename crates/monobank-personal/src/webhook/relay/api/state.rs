//! The state file of the relay's HTTP API: its keys, as JSON written atomically with
//! mode 0600. The format is private to this crate (go-monobank-sdk has its own).

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::super::filter::Filter;
use super::keys::{KeyId, KeyMeta, MAX_EXPIRY, MAX_KEY_NAME, MAX_KEY_TARGETS, StoredKey};

/// The version of the file's format.
const STATE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateFile {
    version: u32,
    keys: Vec<StateKey>,
}

/// A key in the file: its SHA-256, never the key itself.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct StateKey {
    pub(super) id: String,
    pub(super) sha256: String,
    pub(super) name: String,
    pub(super) scope: Filter,
    pub(super) max_targets: u32,
    pub(super) expires_at: Option<i64>,
    pub(super) created_at: i64,
    pub(super) last_used_at: Option<i64>,
}

/// Why the state file could not be read. Says what is wrong, never the path or the
/// file's content.
#[derive(Debug)]
pub(super) struct LoadError(pub(super) String);

/// Why a write failed.
#[derive(Debug)]
pub(super) enum WriteError {
    /// The file is as it was.
    Failed(io::Error),
    /// The new file is in place, but its directory could not be synced: it might not
    /// outlive a power loss.
    Unsynced(io::Error),
}

/// Replaces the state file; a field so tests can make it fail or slow it down.
pub(super) type Writer = Arc<dyn Fn(&Path, &[u8]) -> Result<(), WriteError> + Send + Sync>;

pub(super) fn atomic_writer() -> Writer {
    Arc::new(write_atomic)
}

pub(super) fn encode(keys: Vec<StateKey>) -> io::Result<Vec<u8>> {
    serde_json::to_vec_pretty(&StateFile {
        version: STATE_VERSION,
        keys,
    })
    .map_err(io::Error::other)
}

/// The start of the names of `path`'s temporary files: tied to the state file, so
/// relays with state files in one directory never touch each other's.
fn temp_prefix(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    format!(".{name}.tmp-")
}

fn directory(path: &Path) -> PathBuf {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Reads the keys from `path`, `now` in unix seconds. A file that does not exist is no
/// keys. A file others may read or write is made 0600; temporary files an interrupted
/// write left are removed; expired keys are dropped (the file loses them at its next
/// write).
pub(super) fn load(path: &Path, now: i64) -> Result<HashMap<KeyId, StoredKey>, LoadError> {
    remove_stale_temps(path);
    restrict(path)?;
    let data = match fs::read(path) {
        Ok(data) => data,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(error) => return Err(LoadError(format!("it cannot be read: {}", error.kind()))),
    };
    // serde's message may quote the file: only the kind of failure is kept.
    let file: StateFile = serde_json::from_slice(&data)
        .map_err(|_| LoadError("it cannot be read as JSON of this version".to_owned()))?;
    if file.version != STATE_VERSION {
        return Err(LoadError(format!(
            "version {} is not {STATE_VERSION}",
            file.version
        )));
    }
    let mut keys = HashMap::with_capacity(file.keys.len());
    for (n, key) in file.keys.into_iter().enumerate() {
        let (id, stored) = key
            .into_stored()
            .map_err(|why| LoadError(format!("key {n}: {why}")))?;
        if keys.insert(id, stored).is_some() {
            return Err(LoadError(format!("key {n}: the id appears twice")));
        }
    }
    keys.retain(|_, key: &mut StoredKey| !key.expired(now));
    Ok(keys)
}

impl StateKey {
    fn into_stored(self) -> Result<(KeyId, StoredKey), &'static str> {
        let id = KeyId::parse(&self.id).ok_or("the id is not a key id")?;
        let digest = unhex(&self.sha256).ok_or("sha256 is not a SHA-256 in hex")?;
        if self.name.len() > MAX_KEY_NAME {
            return Err("the name is longer than 256 bytes");
        }
        if !(1..=MAX_KEY_TARGETS).contains(&self.max_targets) {
            return Err("maxTargets is out of range");
        }
        let in_range = |s: i64| (0..=MAX_EXPIRY).contains(&s);
        if !in_range(self.created_at)
            || !self.expires_at.is_none_or(in_range)
            || !self.last_used_at.is_none_or(|s| in_range(s) && s != 0)
        {
            return Err("a time is out of range");
        }
        // `scope` was read by `Filter`'s `Deserialize`, which checks it.
        Ok((
            id,
            StoredKey {
                digest,
                created_at: self.created_at,
                meta: KeyMeta {
                    name: self.name,
                    scope: self.scope,
                    max_targets: self.max_targets,
                    expires_at: self.expires_at,
                },
                last_used: self.last_used_at.unwrap_or(0).into(),
            },
        ))
    }
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut digest = [0_u8; 32];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (out, pair) in digest.iter_mut().zip(pairs) {
        let pair = std::str::from_utf8(pair).ok()?;
        // `from_str_radix` takes a sign; a digest has none.
        if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *out = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(digest)
}

/// Removes temporary files a write of `path` left when the process stopped in the
/// middle of it.
fn remove_stale_temps(path: &Path) {
    let Ok(entries) = fs::read_dir(directory(path)) else {
        return;
    };
    let prefix = temp_prefix(path);
    for entry in entries.flatten() {
        let is_file = entry.file_type().is_ok_and(|t| t.is_file());
        if is_file && entry.file_name().to_string_lossy().starts_with(&prefix) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Makes a state file that others may read or write 0600.
#[cfg(unix)]
fn restrict(path: &Path) -> Result<(), LoadError> {
    use std::os::unix::fs::PermissionsExt as _;
    let Ok(meta) = fs::metadata(path) else {
        return Ok(());
    };
    if meta.is_file() && meta.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|error| {
            LoadError(format!(
                "it cannot be made readable by its owner only: {}",
                error.kind()
            ))
        })?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict(_path: &Path) -> Result<(), LoadError> {
    Ok(())
}

/// Replaces `path` with `data`: the file at `path` is either the old one or the new
/// one, never a part.
fn write_atomic(path: &Path, data: &[u8]) -> Result<(), WriteError> {
    let dir = directory(path);
    let mut suffix = [0_u8; 8];
    getrandom::fill(&mut suffix).map_err(|_| {
        WriteError::Failed(io::Error::other(
            "the system's random number generator failed",
        ))
    })?;
    let temp = dir.join(format!(
        "{}{}",
        temp_prefix(path),
        super::super::super::event::hex(&suffix)
    ));
    let written = write_new(&temp, data).and_then(|()| fs::rename(&temp, path));
    if let Err(error) = written {
        let _ = fs::remove_file(&temp);
        return Err(WriteError::Failed(error));
    }
    sync_directory(&dir).map_err(WriteError::Unsynced)
}

fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    // The mode above is filtered by the umask; this states it, whatever the umask.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(data)?;
    file.sync_all()
}

/// Makes the rename durable. A directory that cannot be opened cannot be synced; the
/// file is in place all the same.
#[cfg(unix)]
fn sync_directory(dir: &Path) -> io::Result<()> {
    match fs::File::open(dir) {
        Ok(dir) => dir.sync_all(),
        Err(_) => Ok(()),
    }
}

#[cfg(not(unix))]
fn sync_directory(_dir: &Path) -> io::Result<()> {
    Ok(())
}
