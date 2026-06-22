//! Local filesystem blob backend.
//!
//! Stores each object as a single self-contained framed file under a configured
//! root directory (`TPBLOB01` magic + JSON metadata `{etag, attempt, size}` +
//! raw bytes). Because metadata and payload live in one file published via one
//! atomic `rename(2)`, there is no two-file sidecar/blob crash window where an
//! updated ETag can be observed alongside stale payload bytes.
//!
//! ## On-disk layout, fencing, permissions, and durability guarantees
//! - **Disjoint, case-safe layout:** Canonical blobs are stored at
//!   `<root>/blobs/<sha256(key)[0..2]>/<sha256(key)>.blob`, per-key lock files
//!   at `<root>/.locks/<sha256(key)>.lock`, and staged temporary writes at
//!   `<root>/.tmp/<uuid>.tmp-put`. Hashing keys to lowercase hex keeps distinct
//!   keys on distinct files even on case-insensitive filesystems (e.g. `Demo`
//!   vs `demo`) and keeps internal lock/temp directories disjoint from every
//!   valid [`BlobStore`] key. Pre-existing unframed files placed directly at
//!   `<root>/<key>` remain transparently readable (with exact-case matching)
//!   and migrate cleanly to canonical storage on overwrite.
//! - **Generation-specific ETags:** Every framed publication mints a fresh
//!   generation ETag on the blocking writer thread (writing header + payload
//!   without copying the archive body) so two distinct attempts carrying
//!   identical payload bytes never share an ETag. Legacy unframed files fall
//!   back to content SHA-256.
//! - **Cross-process, cancellation-aware exclusion:** Every conditional write,
//!   conditional delete, and metadata read synchronizes on the key's lockfile
//!   under `<root>/.locks/` via non-blocking OS file locks
//!   (`std::fs::File::try_lock` / `try_lock_shared`: `flock(2)` on Unix,
//!   `LockFileEx` on Windows) retried on the async runtime, so a timed-out or
//!   cancelled caller never strands a blocking worker thread. Once acquired,
//!   the lock is held across condition validation, `rename`/`unlink`, and
//!   directory fsyncs.
//! - **Owner-only file permissions:** On Unix, staged archive files and lock
//!   files are created exclusively with mode `0600` (and internal directories
//!   with `0700`) so private or withheld repository archives are never
//!   world-readable. Operators importing pre-existing files or sharing a mount
//!   across nodes must ensure the storage directory and files are owned and
//!   accessible only by the node service user.
//! - **Full ancestor directory fsync:** Newly created and existing directories
//!   from the leaf up through the storage root are fsynced bottom-up before
//!   returning receipts, returning `head` metadata or absence, or acknowledging
//!   deletion.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use sha2::{Digest, Sha256};
use tokio_util::io::ReaderStream;

use crate::git::publish::{PublishAttemptId, UploadError, UploadPrecondition, UploadReceipt};

use super::{
    encode_framed_header, generation_etag, parse_framed_prefix, validate_key, BlobStore,
    BlobStream, DeleteOutcome, ObjectMeta, BLOB_FRAME_MAGIC, MAX_BLOB_HEADER_LEN,
};

/// Internal top-level directories under the storage root.
const BLOBS_DIR_NAME: &str = "blobs";
const LOCKS_DIR_NAME: &str = ".locks";
const TMP_DIR_NAME: &str = ".tmp";

/// Retry interval when polling non-blocking OS file locks from async tasks.
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(5);

/// Removes a staged temp file on drop unless disarmed after a successful rename.
struct StagedFile {
    path: PathBuf,
    armed: bool,
}

impl StagedFile {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Every directory fsynced in this test process, so tests can assert the full
/// directory chain was made durable (mirrors `blockstore/fs.rs`).
#[cfg(test)]
static SYNCED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// Test-only hook: when set, `fsync_dir_blocking` returns a simulated I/O error
/// for matching directory paths so error-propagation paths can be proven.
#[cfg(test)]
static FAIL_FSYNC_DIR: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

#[cfg(unix)]
fn fsync_dir_blocking(dir: &Path) -> io::Result<()> {
    #[cfg(test)]
    {
        if let Some(ref target) = *FAIL_FSYNC_DIR.lock().unwrap() {
            if target == dir {
                return Err(io::Error::other("injected directory fsync failure"));
            }
        }
        SYNCED.lock().unwrap().push(dir.to_path_buf());
    }
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn fsync_dir_blocking(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Create a new file exclusively with owner-only `0600` permissions on Unix.
fn create_owner_only_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Test-only hook: when set, `KeyFileLock::acquire_async` signals this oneshot
/// when it first observes contention on the matching lock path, letting
/// cancellation tests synchronize deterministically after staging finishes.
#[cfg(test)]
static LOCK_WAIT_SIGNAL: std::sync::Mutex<Option<(PathBuf, tokio::sync::oneshot::Sender<()>)>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
fn notify_lock_contended(lock_path: &Path) {
    let mut guard = LOCK_WAIT_SIGNAL.lock().unwrap();
    if let Some((target, _)) = guard.as_ref() {
        if target == lock_path {
            if let Some((_, tx)) = guard.take() {
                let _ = tx.send(());
            }
        }
    }
}

/// Open or create a lockfile with owner-only `0600` permissions on Unix.
fn open_lock_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Ensure a directory exists with owner-only `0700` permissions on Unix.
fn create_owner_only_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Directories from `leaf` up to and including `root` (deepest first).
fn dir_chain_to_root(leaf: &Path, root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut cur = leaf;
    loop {
        dirs.push(cur.to_path_buf());
        if cur == root {
            break;
        }
        match cur.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => cur = parent,
            _ => break,
        }
    }
    dirs
}

/// Parent directories above `dir` (deepest first), used on store initialization
/// to persist the directory chain created for `root`.
fn ancestor_parents(dir: &Path) -> Vec<PathBuf> {
    dir.ancestors()
        .map_while(|d| d.parent())
        .map(|p| {
            if p.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                p.to_path_buf()
            }
        })
        .collect()
}

fn fsync_dir_chain_blocking(leaf: &Path, root: &Path) -> io::Result<()> {
    for dir in dir_chain_to_root(leaf, root) {
        fsync_dir_blocking(&dir)?;
    }
    Ok(())
}

/// Check whether a directory exists, returning `Ok(false)` ONLY for `NotFound`
/// and propagating permission/traversal/I/O errors so inaccessible storage
/// directories are never mistaken for absent archives.
fn dir_exists_strict(dir: &Path) -> Result<bool> {
    match std::fs::metadata(dir) {
        Ok(md) => {
            if md.is_dir() {
                Ok(true)
            } else {
                anyhow::bail!(
                    "expected archive directory at {}, found non-directory",
                    dir.display()
                );
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("inspecting archive directory {}", dir.display())),
    }
}

/// Cross-process OS lock guard held across condition validation, mutation, and
/// directory sync.
///
/// Wraps a `File` locked via `File::try_lock` / `File::try_lock_shared`
/// (`flock(2)` on Unix, `LockFileEx` on Windows) on a persistent lockfile in
/// `<root>/.locks/<sha256(key)>.lock`. Acquisition polls non-blocking from
/// async tasks so a cancelled or timed-out caller exits immediately without
/// stranding a blocking thread. Lock files are never unlinked so concurrent
/// processes always lock the same inode.
struct KeyFileLock {
    _file: File,
}

impl KeyFileLock {
    fn try_acquire_nb(lock_path: &Path, exclusive: bool) -> io::Result<Option<Self>> {
        let file = open_lock_file(lock_path)?;
        loop {
            let res = if exclusive {
                file.try_lock()
            } else {
                file.try_lock_shared()
            };
            match res {
                Ok(()) => return Ok(Some(Self { _file: file })),
                Err(TryLockError::WouldBlock) => return Ok(None),
                Err(TryLockError::Error(err)) if err.kind() == io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(TryLockError::Error(err)) => return Err(err),
            }
        }
    }

    async fn acquire_async(lock_path: PathBuf, exclusive: bool) -> Result<Self> {
        loop {
            let path_for_try = lock_path.clone();
            let got =
                tokio::task::spawn_blocking(move || Self::try_acquire_nb(&path_for_try, exclusive))
                    .await
                    .context("fs lock acquire task panicked")?
                    .with_context(|| format!("acquiring lock {}", lock_path.display()))?;
            if let Some(lock) = got {
                return Ok(lock);
            }
            #[cfg(test)]
            notify_lock_contended(&lock_path);
            tokio::time::sleep(LOCK_RETRY_INTERVAL).await;
        }
    }
}

/// Parsed framing info for an open file positioned at the payload start.
struct OpenedBlob {
    file: File,
    meta: ObjectMeta,
}

/// Inspect an open file's header (if framed) and position the file cursor at
/// the start of the payload bytes. For unframed legacy files, rewinds to 0 and
/// derives the ETag from a streaming SHA-256 pass when `compute_legacy_etag` is
/// true.
fn inspect_open_blob(mut file: File, path: &Path, compute_legacy_etag: bool) -> Result<OpenedBlob> {
    let file_len = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?
        .len();

    let mut magic = [0u8; 8];
    let n = read_up_to(&mut file, &mut magic)
        .with_context(|| format!("reading magic from {}", path.display()))?;
    if n == magic.len() && &magic == BLOB_FRAME_MAGIC {
        let mut len_buf = [0u8; 4];
        file.read_exact(&mut len_buf)
            .with_context(|| format!("reading frame header length from {}", path.display()))?;
        let header_len = u32::from_be_bytes(len_buf) as usize;
        if header_len > MAX_BLOB_HEADER_LEN {
            anyhow::bail!(
                "corrupt framed blob {}: header length {header_len} exceeds {MAX_BLOB_HEADER_LEN}",
                path.display()
            );
        }
        let mut prefix = Vec::with_capacity(12 + header_len);
        prefix.extend_from_slice(&magic);
        prefix.extend_from_slice(&len_buf);
        prefix.resize(12 + header_len, 0);
        file.read_exact(&mut prefix[12..])
            .with_context(|| format!("reading frame header from {}", path.display()))?;
        let (header, payload_offset) =
            parse_framed_prefix(&prefix)?.expect("magic already matched BLOB_FRAME_MAGIC");
        let expected_file_len = (payload_offset as u64)
            .checked_add(header.size)
            .context("framed blob size overflow")?;
        if file_len != expected_file_len {
            anyhow::bail!(
                "corrupt framed blob {}: file length {file_len} != expected {expected_file_len}",
                path.display()
            );
        }
        return Ok(OpenedBlob {
            file,
            meta: ObjectMeta {
                size: header.size,
                etag: Some(header.etag),
                attempt: header.attempt,
            },
        });
    }

    let etag = if compute_legacy_etag {
        let mut hasher = Sha256::new();
        hasher.update(&magic[..n]);
        let mut buf = [0u8; 64 * 1024];
        loop {
            let read = file
                .read(&mut buf)
                .with_context(|| format!("hashing legacy blob {}", path.display()))?;
            if read == 0 {
                break;
            }
            hasher.update(&buf[..read]);
        }
        Some(format!("\"{}\"", hex::encode(hasher.finalize())))
    } else {
        None
    };

    file.seek(SeekFrom::Start(0))
        .with_context(|| format!("seeking legacy blob {}", path.display()))?;
    Ok(OpenedBlob {
        file,
        meta: ObjectMeta {
            size: file_len,
            etag,
            attempt: None,
        },
    })
}

/// Read metadata for a single blob file without loading its payload into memory
/// (unless it is an unframed legacy file, whose bytes are streamed through
/// SHA-256 to derive its ETag).
fn read_head_sync(path: &Path) -> Result<Option<ObjectMeta>> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
    };
    Ok(Some(inspect_open_blob(file, path, true)?.meta))
}

fn read_up_to(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

/// Resolve the existing parent directory for a legacy unframed path
/// `<root>/<key>` using exact-case segment matching, even after the leaf file
/// itself has been unlinked. Used so retries after a failed legacy-unlink
/// directory sync can still fsync the legacy parent before confirming absence
/// or removing a remaining canonical copy.
fn resolve_legacy_parent_exact(root: &Path, key: &str) -> Result<Option<PathBuf>> {
    validate_key(key)?;
    let segments: Vec<&str> = key.split('/').collect();
    let Some(&first) = segments.first() else {
        return Ok(None);
    };
    if matches!(first, BLOBS_DIR_NAME | LOCKS_DIR_NAME | TMP_DIR_NAME) {
        return Ok(None);
    }
    let mut cur = root.to_path_buf();
    for seg in &segments[..segments.len() - 1] {
        let entries = match std::fs::read_dir(&cur) {
            Ok(rd) => rd,
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    || e.kind() == io::ErrorKind::NotADirectory =>
            {
                return Ok(None);
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("reading archive directory {}", cur.display()));
            }
        };
        let mut matched_name = None;
        for entry in entries {
            let entry =
                entry.with_context(|| format!("iterating archive directory {}", cur.display()))?;
            let name = entry.file_name();
            if name.to_str() == Some(*seg) {
                matched_name = Some(name);
                break;
            }
        }
        let Some(exact_name) = matched_name else {
            return Ok(None);
        };
        cur.push(exact_name);
    }
    if !cur.starts_with(root) {
        anyhow::bail!("legacy blob parent escaped storage root: {key}");
    }
    match std::fs::metadata(&cur) {
        Ok(md) if md.is_dir() => Ok(Some(cur)),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("stat legacy parent {}", cur.display())),
    }
}

/// Resolve a pre-existing legacy unframed blob placed directly under
/// `<root>/<key>`, checking each path segment against exact on-disk entry names
/// so case-insensitive filesystems never alias distinct keys (e.g. `Demo` vs
/// `demo`). Returns `Ok(None)` when absent, non-file, or under an internal
/// top-level directory; propagates permission and I/O errors.
fn resolve_legacy_path_exact(root: &Path, key: &str) -> Result<Option<PathBuf>> {
    let Some(mut parent) = resolve_legacy_parent_exact(root, key)? else {
        return Ok(None);
    };
    let Some(leaf) = key.rsplit('/').next() else {
        return Ok(None);
    };
    let entries = match std::fs::read_dir(&parent) {
        Ok(rd) => rd,
        Err(e)
            if e.kind() == io::ErrorKind::NotFound || e.kind() == io::ErrorKind::NotADirectory =>
        {
            return Ok(None);
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("reading archive directory {}", parent.display()));
        }
    };
    let mut matched_name = None;
    for entry in entries {
        let entry =
            entry.with_context(|| format!("iterating archive directory {}", parent.display()))?;
        let name = entry.file_name();
        if name.to_str() == Some(leaf) {
            matched_name = Some(name);
            break;
        }
    }
    let Some(exact_name) = matched_name else {
        return Ok(None);
    };
    parent.push(exact_name);
    if !parent.starts_with(root) {
        anyhow::bail!("legacy blob key escaped storage root: {key}");
    }
    match std::fs::metadata(&parent) {
        Ok(md) if md.is_file() => Ok(Some(parent)),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("stat legacy blob {}", parent.display())),
    }
}

fn key_hash(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

/// Local filesystem [`BlobStore`] implementation.
#[derive(Clone)]
pub struct FsBlobStore {
    root: PathBuf,
}

impl FsBlobStore {
    pub fn new(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        let blobs_dir = root.join(BLOBS_DIR_NAME);
        let locks_dir = root.join(LOCKS_DIR_NAME);
        let tmp_dir = root.join(TMP_DIR_NAME);
        for (label, dir) in [
            ("blobs", &blobs_dir),
            ("lock", &locks_dir),
            ("temp", &tmp_dir),
        ] {
            create_owner_only_dir(dir)
                .with_context(|| format!("creating storage {label} dir {}", dir.display()))?;
        }
        // Sync internal dirs, `root`, and every ancestor parent bottom-up so
        // the storage directory hierarchy survives a crash (mirrors `blockstore/fs.rs`).
        for (label, dir) in [
            ("blobs", &blobs_dir),
            ("lock", &locks_dir),
            ("temp", &tmp_dir),
        ] {
            fsync_dir_blocking(dir)
                .with_context(|| format!("fsyncing storage {label} dir {}", dir.display()))?;
        }
        fsync_dir_blocking(&root)
            .with_context(|| format!("fsyncing storage root {}", root.display()))?;
        for parent in ancestor_parents(&root) {
            fsync_dir_blocking(&parent)
                .with_context(|| format!("fsyncing storage root ancestor {}", parent.display()))?;
        }
        Ok(Self { root })
    }

    /// Resolve a validated blob key to its canonical hash-sharded path under
    /// `<root>/blobs/<sha256(key)[0..2]>/<sha256(key)>.blob`.
    ///
    /// Using lowercase hex SHA-256 guarantees distinct keys never alias on
    /// case-insensitive volumes and never collide with internal `.locks`/`.tmp`
    /// directories, while accepting every key permitted by [`validate_key`].
    fn canonical_path_for(&self, key: &str) -> Result<PathBuf> {
        validate_key(key)?;
        let hash = key_hash(key);
        Ok(self
            .root
            .join(BLOBS_DIR_NAME)
            .join(&hash[..2])
            .join(format!("{hash}.blob")))
    }

    /// Unique staged temp file under `<root>/.tmp/`, kept on the same
    /// filesystem as `<root>/blobs/` for atomic `rename(2)` without polluting
    /// the blob namespace.
    fn temp_path(&self) -> PathBuf {
        self.root
            .join(TMP_DIR_NAME)
            .join(format!("{}.tmp-put", uuid::Uuid::new_v4()))
    }

    /// Dedicated per-key lockfile path under `<root>/.locks/<sha256(key)>.lock`,
    /// completely disjoint from the blob namespace.
    fn lock_path_for(&self, key: &str) -> PathBuf {
        let hash = key_hash(key);
        self.root.join(LOCKS_DIR_NAME).join(format!("{hash}.lock"))
    }
}

#[async_trait]
impl BlobStore for FsBlobStore {
    fn backend_name(&self) -> &'static str {
        "fs"
    }

    async fn get_stream(&self, key: &str, _stall_timeout: Duration) -> Result<Option<BlobStream>> {
        let canonical_path = self.canonical_path_for(key)?;
        let lock_path = self.lock_path_for(key);
        let root = self.root.clone();
        let key_owned = key.to_string();

        // Hold the key's shared lock across the canonical lookup and legacy
        // fallback open so a concurrent PUT migrating legacy -> canonical
        // cannot cause a false `Ok(None)`. The lock drops as soon as the file
        // descriptor is open, before streaming begins.
        let lock = KeyFileLock::acquire_async(lock_path, false).await?;

        let opened = tokio::task::spawn_blocking(move || -> Result<Option<OpenedBlob>> {
            let _lock = lock;
            match File::open(&canonical_path) {
                Ok(f) => return inspect_open_blob(f, &canonical_path, false).map(Some),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e).with_context(|| format!("opening {}", canonical_path.display()));
                }
            }
            if let Some(legacy_path) = resolve_legacy_path_exact(&root, &key_owned)? {
                match File::open(&legacy_path) {
                    Ok(f) => return inspect_open_blob(f, &legacy_path, false).map(Some),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("opening {}", legacy_path.display()));
                    }
                }
            }
            Ok(None)
        })
        .await
        .context("fs get_stream task panicked")??;

        let Some(opened) = opened else {
            return Ok(None);
        };
        let content_length = Some(opened.meta.size);
        let async_file = tokio::fs::File::from_std(opened.file);
        let stream = ReaderStream::with_capacity(async_file, 64 * 1024);
        Ok(Some(BlobStream {
            etag: opened.meta.etag,
            content_length,
            body: Box::pin(stream),
        }))
    }

    async fn put_conditional(
        &self,
        key: &str,
        body: Bytes,
        precondition: UploadPrecondition,
        attempt: &PublishAttemptId,
    ) -> std::result::Result<UploadReceipt, UploadError> {
        let canonical_path = self
            .canonical_path_for(key)
            .map_err(UploadError::NotPublished)?;
        let tmp = self.temp_path();
        let lock_path = self.lock_path_for(key);
        let root = self.root.clone();
        let key_owned = key.to_string();
        let attempt_owned = attempt.clone();

        // Stage the framed file on the blocking pool (hashing + writing header
        // and `Bytes` payload separately without copying the archive) BEFORE
        // acquiring the cross-process lock, so lock hold time stays minimal.
        let (staged, etag) = tokio::task::spawn_blocking({
            let attempt_str = attempt_owned.as_str().to_string();
            move || -> std::result::Result<(StagedFile, String), UploadError> {
                let etag = generation_etag(&body);
                let header =
                    encode_framed_header(body.len() as u64, etag.clone(), Some(attempt_str))
                        .map_err(UploadError::NotPublished)?;

                let staged = StagedFile::new(tmp);
                {
                    let mut f = create_owner_only_file(&staged.path)
                        .with_context(|| format!("creating temp {}", staged.path.display()))
                        .map_err(UploadError::NotPublished)?;
                    f.write_all(&header)
                        .with_context(|| format!("writing header {}", staged.path.display()))
                        .map_err(UploadError::NotPublished)?;
                    f.write_all(&body)
                        .with_context(|| format!("writing body {}", staged.path.display()))
                        .map_err(UploadError::NotPublished)?;
                    f.sync_all()
                        .with_context(|| format!("fsyncing temp {}", staged.path.display()))
                        .map_err(UploadError::NotPublished)?;
                }
                Ok((staged, etag))
            }
        })
        .await
        .map_err(|e| {
            UploadError::NotPublished(anyhow::Error::new(e).context("fs stage task panicked"))
        })??;

        // Acquire cross-process exclusive lock with cancellation-aware
        // non-blocking polling so a cancelled/timed-out caller never strands a
        // blocking worker. If dropped here, `staged`'s Drop removes the temp
        // file automatically.
        let lock = KeyFileLock::acquire_async(lock_path, true)
            .await
            .map_err(UploadError::NotPublished)?;

        tokio::task::spawn_blocking(move || -> std::result::Result<UploadReceipt, UploadError> {
            let _lock = lock;
            let mut staged = staged;
            let canonical_parent = canonical_path
                .parent()
                .context("blob path has no parent")
                .map_err(UploadError::NotPublished)?;

            let legacy_path =
                resolve_legacy_path_exact(&root, &key_owned).map_err(UploadError::NotPublished)?;
            if !matches!(precondition, UploadPrecondition::Unconditional) {
                let canonical_current =
                    read_head_sync(&canonical_path).map_err(UploadError::NotPublished)?;
                let current = match canonical_current {
                    Some(meta) => Some(meta),
                    None => match legacy_path.as_deref() {
                        Some(lp) => read_head_sync(lp).map_err(UploadError::NotPublished)?,
                        None => None,
                    },
                };

                match &precondition {
                    UploadPrecondition::IfAbsent => {
                        if current.is_some() {
                            return Err(UploadError::PreconditionLost { status: 412 });
                        }
                    }
                    UploadPrecondition::IfMatch(expected) => {
                        if current.as_ref().and_then(|m| m.etag.as_deref())
                            != Some(expected.as_str())
                        {
                            return Err(UploadError::PreconditionLost { status: 412 });
                        }
                    }
                    UploadPrecondition::Unconditional => unreachable!(),
                }
            }

            create_owner_only_dir(canonical_parent)
                .with_context(|| format!("creating {}", canonical_parent.display()))
                .map_err(UploadError::NotPublished)?;

            // Atomic single-file swap: metadata and body become visible together.
            // On network filesystems (e.g. NFS) a rename RPC can commit on the
            // server before a replay fails, so a rename error does NOT prove
            // non-publication: return `Ambiguous` so callers reconcile via HEAD.
            // Keep `staged` armed on error so local failures clean up the temp
            // file (and a harmless ENOENT if the server already moved it).
            if let Err(e) = std::fs::rename(&staged.path, &canonical_path) {
                return Err(UploadError::Ambiguous {
                    attempt: attempt_owned.clone(),
                    source: anyhow::Error::new(e).context(format!(
                        "renaming {} -> {}",
                        staged.path.display(),
                        canonical_path.display()
                    )),
                });
            }
            staged.disarm();

            // Persist the entire directory chain from leaf up through root.
            // The rename already committed on disk, so a directory fsync
            // failure does NOT prove non-publication (return Ambiguous).
            if let Err(e) = fsync_dir_chain_blocking(canonical_parent, &root) {
                return Err(UploadError::Ambiguous {
                    attempt: attempt_owned.clone(),
                    source: anyhow::Error::new(e).context(format!(
                        "fsyncing directory chain for {}",
                        canonical_parent.display()
                    )),
                });
            }

            // If this key previously existed as a legacy unframed file under
            // `<root>/<key>`, unlink it now that the canonical file is durable
            // so a later delete cannot expose stale legacy bytes.
            if let Some(lp) = legacy_path {
                match std::fs::remove_file(&lp) {
                    Ok(()) => {
                        if let Some(lp_parent) = lp.parent() {
                            if let Err(e) = fsync_dir_chain_blocking(lp_parent, &root) {
                                return Err(UploadError::Ambiguous {
                                    attempt: attempt_owned.clone(),
                                    source: anyhow::Error::new(e).context(format!(
                                        "fsyncing legacy directory chain for {}",
                                        lp_parent.display()
                                    )),
                                });
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(UploadError::Ambiguous {
                            attempt: attempt_owned.clone(),
                            source: anyhow::Error::new(e)
                                .context(format!("removing migrated legacy blob {}", lp.display())),
                        });
                    }
                }
            }

            Ok(UploadReceipt {
                attempt: attempt_owned,
                etag: Some(etag),
            })
        })
        .await
        .map_err(|e| UploadError::Ambiguous {
            attempt: attempt.clone(),
            source: anyhow::Error::new(e).context("fs publish task panicked"),
        })?
    }

    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>> {
        let canonical_path = self.canonical_path_for(key)?;
        let lock_path = self.lock_path_for(key);
        let root = self.root.clone();
        let key_owned = key.to_string();

        // Synchronize with any in-flight writer/deleter holding an exclusive
        // lock on the key lockfile (cancellation-aware).
        let lock = KeyFileLock::acquire_async(lock_path, false).await?;

        tokio::task::spawn_blocking(move || -> Result<Option<ObjectMeta>> {
            let _lock = lock;
            let canonical_parent = canonical_path.parent().context("blob path has no parent")?;
            let canonical_parent_exists = dir_exists_strict(canonical_parent)?;

            if canonical_parent_exists {
                if let Some(meta) = read_head_sync(&canonical_path)? {
                    // Persist the observed object's directory chain before
                    // returning metadata that reconciliation may treat as
                    // durable confirmation.
                    fsync_dir_chain_blocking(canonical_parent, &root).with_context(|| {
                        format!(
                            "fsyncing directory chain before head for {}",
                            canonical_path.display()
                        )
                    })?;
                    return Ok(Some(meta));
                }
            }

            if let Some(legacy_path) = resolve_legacy_path_exact(&root, &key_owned)? {
                if let Some(meta) = read_head_sync(&legacy_path)? {
                    if let Some(lp_parent) = legacy_path.parent() {
                        fsync_dir_chain_blocking(lp_parent, &root).with_context(|| {
                            format!(
                                "fsyncing legacy directory chain before head for {}",
                                legacy_path.display()
                            )
                        })?;
                    }
                    return Ok(Some(meta));
                }
            }

            if canonical_parent_exists {
                // The shard directory exists and the file is absent: fsync the
                // directory so a prior unlink whose dir sync failed is durably
                // persisted before reporting absence (or keeps failing retries
                // until sync succeeds).
                fsync_dir_blocking(canonical_parent).with_context(|| {
                    format!(
                        "fsyncing parent directory before confirming absence of {}",
                        canonical_path.display()
                    )
                })?;
            }
            if let Some(lp_parent) = resolve_legacy_parent_exact(&root, &key_owned)? {
                // If a legacy parent directory exists on disk, retry its sync
                // before confirming absence so a failed legacy-unlink dir sync
                // cannot be bypassed on retry.
                fsync_dir_blocking(&lp_parent).with_context(|| {
                    format!(
                        "fsyncing legacy parent directory {} before confirming absence of {}",
                        lp_parent.display(),
                        key_owned
                    )
                })?;
            }
            Ok(None)
        })
        .await
        .context("fs head task panicked")?
    }

    async fn delete_if_match(
        &self,
        key: &str,
        expected_etag: Option<&str>,
    ) -> Result<DeleteOutcome> {
        let canonical_path = self.canonical_path_for(key)?;
        let lock_path = self.lock_path_for(key);
        let root = self.root.clone();
        let key_owned = key.to_string();
        let expected = expected_etag.map(str::to_string);

        let lock = KeyFileLock::acquire_async(lock_path, true).await?;

        tokio::task::spawn_blocking(move || -> Result<DeleteOutcome> {
            let _lock = lock;
            let canonical_parent = canonical_path.parent().context("blob path has no parent")?;
            let canonical_parent_exists = dir_exists_strict(canonical_parent)?;

            let canonical_meta = if canonical_parent_exists {
                read_head_sync(&canonical_path)?
            } else {
                None
            };
            let legacy_path = resolve_legacy_path_exact(&root, &key_owned)?;
            let legacy_meta = match legacy_path.as_deref() {
                Some(lp) => read_head_sync(lp)?,
                None => None,
            };

            let Some(effective) = canonical_meta.as_ref().or(legacy_meta.as_ref()) else {
                if canonical_parent_exists {
                    // Retry parent sync in case an earlier unlink failed its
                    // dir sync and left the removal unpersisted.
                    fsync_dir_blocking(canonical_parent).with_context(|| {
                        format!(
                            "fsyncing parent directory before confirming absence of {}",
                            canonical_path.display()
                        )
                    })?;
                }
                if let Some(lp_parent) = resolve_legacy_parent_exact(&root, &key_owned)? {
                    fsync_dir_blocking(&lp_parent).with_context(|| {
                        format!(
                            "fsyncing legacy parent directory {} before confirming absence of {}",
                            lp_parent.display(),
                            key_owned
                        )
                    })?;
                }
                return Ok(DeleteOutcome::Absent);
            };

            if let Some(exp) = expected.as_deref() {
                if effective.etag.as_deref() != Some(exp) {
                    return Ok(DeleteOutcome::PreconditionLost);
                }
            }

            // Remove any legacy copy BEFORE removing canonical so a crash
            // mid-delete can never resurrect stale legacy bytes. If a legacy
            // parent directory still exists without the leaf file (e.g. an
            // earlier retry unlinked legacy and failed its dir sync), finish
            // syncing that parent directory before touching canonical.
            if let (Some(lp), Some(_)) = (legacy_path.as_deref(), legacy_meta.as_ref()) {
                match std::fs::remove_file(lp) {
                    Ok(()) => {
                        if let Some(lp_parent) = lp.parent() {
                            fsync_dir_blocking(lp_parent).with_context(|| {
                                format!(
                                    "unlinked legacy {}, but failed to fsync parent directory {}",
                                    lp.display(),
                                    lp_parent.display()
                                )
                            })?;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(e).with_context(|| format!("removing {}", lp.display()));
                    }
                }
            } else if let Some(lp_parent) = resolve_legacy_parent_exact(&root, &key_owned)? {
                fsync_dir_blocking(&lp_parent).with_context(|| {
                    format!(
                        "fsyncing legacy parent directory {} before deleting canonical {}",
                        lp_parent.display(),
                        canonical_path.display()
                    )
                })?;
            }

            if canonical_meta.is_some() {
                match std::fs::remove_file(&canonical_path) {
                    Ok(()) => {
                        fsync_dir_blocking(canonical_parent).with_context(|| {
                            format!(
                                "unlinked {}, but failed to fsync parent directory {}; deletion persistence is not confirmed",
                                canonical_path.display(),
                                canonical_parent.display()
                            )
                        })?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        if legacy_meta.is_none() {
                            return Ok(DeleteOutcome::Absent);
                        }
                    }
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("removing {}", canonical_path.display()));
                    }
                }
            }

            Ok(DeleteOutcome::Deleted)
        })
        .await
        .context("fs delete task panicked")?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::content_sha256_etag;
    use futures::StreamExt;

    async fn read_all(store: &FsBlobStore, key: &str) -> Result<Option<Bytes>> {
        let Some(mut stream) = store.get_stream(key, Duration::from_secs(5)).await? else {
            return Ok(None);
        };
        let mut buf = Vec::new();
        while let Some(chunk) = stream.body.next().await {
            buf.extend_from_slice(&chunk?);
        }
        assert_eq!(stream.content_length, Some(buf.len() as u64));
        Ok(Some(Bytes::from(buf)))
    }

    #[tokio::test]
    async fn round_trip_crud_and_attempt_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();
        let key = "repos/v1/alice/demo.tar.zst";

        assert!(read_all(&store, key).await.unwrap().is_none());
        assert!(store.head(key).await.unwrap().is_none());
        // Absent head must not create shard subdirectories under blobs/.
        let shard_dir = store
            .canonical_path_for(key)
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        assert!(!shard_dir.exists());

        let attempt = PublishAttemptId::from_owned("attempt-1");
        let body = Bytes::from_static(b"hello archive");
        let receipt = store
            .put_conditional(key, body.clone(), UploadPrecondition::IfAbsent, &attempt)
            .await
            .unwrap();
        assert_eq!(receipt.attempt, attempt);
        let etag = receipt.etag.clone().expect("etag present");

        assert_eq!(read_all(&store, key).await.unwrap().unwrap(), body);

        let meta = store.head(key).await.unwrap().unwrap();
        assert_eq!(meta.size, body.len() as u64);
        assert_eq!(meta.etag.as_deref(), Some(etag.as_str()));
        assert_eq!(meta.attempt.as_deref(), Some("attempt-1"));

        assert_eq!(
            store
                .delete_if_match(key, Some("\"wrong-etag\""))
                .await
                .unwrap(),
            DeleteOutcome::PreconditionLost
        );
        assert!(store.head(key).await.unwrap().is_some());

        assert_eq!(
            store.delete_if_match(key, Some(&etag)).await.unwrap(),
            DeleteOutcome::Deleted
        );
        assert_eq!(
            store.delete_if_match(key, None).await.unwrap(),
            DeleteOutcome::Absent
        );
        assert!(read_all(&store, key).await.unwrap().is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn published_archive_has_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();
        let key = "repos/v1/alice/private.tar.zst";
        store
            .put_conditional(
                key,
                Bytes::from_static(b"secret"),
                UploadPrecondition::IfAbsent,
                &PublishAttemptId::from_owned("att-priv"),
            )
            .await
            .unwrap();

        let canonical = store.canonical_path_for(key).unwrap();
        let mode = std::fs::metadata(&canonical).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "archive file must be owner-only (0600)");

        let lock_mode = std::fs::metadata(store.lock_path_for(key))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(lock_mode, 0o600, "lock file must be owner-only (0600)");
    }

    #[tokio::test]
    async fn internal_named_and_dotlock_keys_work_without_collision() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();

        for (i, key) in [
            ".locks/anything",
            ".tmp/anything",
            "blobs/anything",
            "example",
            ".example.lock",
        ]
        .into_iter()
        .enumerate()
        {
            let payload = Bytes::from(format!("payload-{i}-{key}"));
            let r = store
                .put_conditional(
                    key,
                    payload.clone(),
                    UploadPrecondition::IfAbsent,
                    &PublishAttemptId::from_owned(format!("att-{i}")),
                )
                .await
                .unwrap();
            assert_eq!(read_all(&store, key).await.unwrap().unwrap(), payload);
            assert_eq!(
                store.head(key).await.unwrap().unwrap().etag.as_deref(),
                r.etag.as_deref()
            );
            assert_ne!(
                store.canonical_path_for(key).unwrap(),
                store.lock_path_for(key)
            );
            assert!(
                !store
                    .canonical_path_for(key)
                    .unwrap()
                    .starts_with(dir.path().join(LOCKS_DIR_NAME)),
                "blob path for {key} must never enter .locks/"
            );
        }

        // Deleting `.locks/anything` must not disturb other keys or lockfiles.
        assert_eq!(
            store
                .delete_if_match(".locks/anything", None)
                .await
                .unwrap(),
            DeleteOutcome::Deleted
        );
        assert!(store.head(".locks/anything").await.unwrap().is_none());
        assert_eq!(
            read_all(&store, "example").await.unwrap().unwrap(),
            Bytes::from_static(b"payload-3-example")
        );
        assert_eq!(
            read_all(&store, ".example.lock").await.unwrap().unwrap(),
            Bytes::from_static(b"payload-4-.example.lock")
        );
    }

    #[tokio::test]
    async fn distinct_case_keys_use_distinct_files_and_legacy_migration() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();
        let lower_key = "repos/v1/alice/demo.tar.zst";
        let upper_key = "repos/v1/alice/Demo.tar.zst";

        // Distinct-case keys map to distinct lowercase-hex canonical files, so
        // they cannot alias even on case-insensitive volumes.
        assert_ne!(
            store.canonical_path_for(lower_key).unwrap(),
            store.canonical_path_for(upper_key).unwrap()
        );
        assert_ne!(
            store.lock_path_for(lower_key),
            store.lock_path_for(upper_key)
        );

        // Place a legacy unframed file at `<root>/repos/v1/alice/demo.tar.zst`.
        let legacy_path = dir.path().join(lower_key);
        std::fs::create_dir_all(legacy_path.parent().unwrap()).unwrap();
        std::fs::write(&legacy_path, b"legacy-lower").unwrap();

        // Exact-case matching: `demo.tar.zst` sees the legacy file; `Demo.tar.zst` does not.
        let lower_meta = store.head(lower_key).await.unwrap().unwrap();
        assert_eq!(
            lower_meta.etag.as_deref(),
            Some(content_sha256_etag(b"legacy-lower").as_str())
        );
        assert!(
            store.head(upper_key).await.unwrap().is_none(),
            "Demo.tar.zst must not alias legacy demo.tar.zst"
        );
        assert!(read_all(&store, upper_key).await.unwrap().is_none());

        // Writing `Demo.tar.zst` leaves legacy `demo.tar.zst` untouched.
        store
            .put_conditional(
                upper_key,
                Bytes::from_static(b"upper-body"),
                UploadPrecondition::IfAbsent,
                &PublishAttemptId::from_owned("att-upper"),
            )
            .await
            .unwrap();
        assert_eq!(
            read_all(&store, upper_key).await.unwrap().unwrap(),
            Bytes::from_static(b"upper-body")
        );
        assert_eq!(
            read_all(&store, lower_key).await.unwrap().unwrap(),
            Bytes::from_static(b"legacy-lower")
        );

        // Conditionally replacing legacy `demo.tar.zst` migrates it to canonical
        // storage and removes the legacy file so a subsequent delete cannot
        // resurrect stale legacy bytes.
        let r_migrated = store
            .put_conditional(
                lower_key,
                Bytes::from_static(b"migrated-lower"),
                UploadPrecondition::IfMatch(lower_meta.etag.unwrap()),
                &PublishAttemptId::from_owned("att-migrate"),
            )
            .await
            .unwrap();
        assert!(
            !legacy_path.exists(),
            "migrated legacy file should be removed after canonical publish"
        );
        assert_eq!(
            read_all(&store, lower_key).await.unwrap().unwrap(),
            Bytes::from_static(b"migrated-lower")
        );
        assert_eq!(
            store
                .delete_if_match(lower_key, r_migrated.etag.as_deref())
                .await
                .unwrap(),
            DeleteOutcome::Deleted
        );
        assert!(store.head(lower_key).await.unwrap().is_none());
        assert_eq!(
            read_all(&store, upper_key).await.unwrap().unwrap(),
            Bytes::from_static(b"upper-body")
        );
    }

    #[tokio::test]
    async fn rename_failure_returns_ambiguous_and_cleans_up_staged_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();
        let key = "repos/v1/alice/rename-fail.tar.zst";

        // Place a non-empty directory at the canonical target path so rename(2)
        // fails (EISDIR/ENOTEMPTY) on both Unix and Windows.
        let target = store.canonical_path_for(key).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("blocker"), b"x").unwrap();

        let err = store
            .put_conditional(
                key,
                Bytes::from_static(b"payload"),
                UploadPrecondition::Unconditional,
                &PublishAttemptId::from_owned("att-rename-fail"),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, UploadError::Ambiguous { .. }),
            "rename error must return Ambiguous so callers reconcile rather than compensate, got: {err:?}"
        );
        assert!(!err.proves_not_published());

        let leftovers: Vec<_> = std::fs::read_dir(dir.path().join(TMP_DIR_NAME))
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(
            leftovers.is_empty(),
            "staged temp file must be cleaned up after failed rename: {leftovers:?}"
        );
    }

    #[tokio::test]
    async fn identical_payloads_get_distinct_etags_for_fencing() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();
        let key = "repos/v1/alice/same-bytes.tar.zst";
        let payload = Bytes::from_static(b"identical-archive-bytes");

        let r1 = store
            .put_conditional(
                key,
                payload.clone(),
                UploadPrecondition::IfAbsent,
                &PublishAttemptId::from_owned("att-1"),
            )
            .await
            .unwrap();
        let e1 = r1.etag.unwrap();

        let r2 = store
            .put_conditional(
                key,
                payload.clone(),
                UploadPrecondition::IfMatch(e1.clone()),
                &PublishAttemptId::from_owned("att-2"),
            )
            .await
            .unwrap();
        let e2 = r2.etag.unwrap();
        assert_ne!(
            e1, e2,
            "identical archive bytes published by a second attempt must produce a distinct ETag"
        );

        let err = store
            .put_conditional(
                key,
                payload,
                UploadPrecondition::IfMatch(e1.clone()),
                &PublishAttemptId::from_owned("att-stale"),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, UploadError::PreconditionLost { status: 412 }));

        assert_eq!(
            store.delete_if_match(key, Some(&e1)).await.unwrap(),
            DeleteOutcome::PreconditionLost
        );
        assert_eq!(
            store.head(key).await.unwrap().unwrap().attempt.as_deref(),
            Some("att-2")
        );
    }

    #[tokio::test]
    async fn enforces_if_absent_and_if_match_preconditions() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();
        let key = "repos/v1/alice/fenced.tar.zst";

        let err = store
            .put_conditional(
                key,
                Bytes::from_static(b"v1"),
                UploadPrecondition::IfMatch("\"stale\"".into()),
                &PublishAttemptId::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, UploadError::PreconditionLost { status: 412 }));
        assert!(err.proves_not_published());

        let r1 = store
            .put_conditional(
                key,
                Bytes::from_static(b"v1"),
                UploadPrecondition::IfAbsent,
                &PublishAttemptId::from_owned("a1"),
            )
            .await
            .unwrap();
        let e1 = r1.etag.unwrap();

        let err = store
            .put_conditional(
                key,
                Bytes::from_static(b"v2"),
                UploadPrecondition::IfAbsent,
                &PublishAttemptId::from_owned("a2"),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, UploadError::PreconditionLost { status: 412 }));
        assert_eq!(
            read_all(&store, key).await.unwrap().unwrap(),
            Bytes::from_static(b"v1")
        );

        let r2 = store
            .put_conditional(
                key,
                Bytes::from_static(b"v2"),
                UploadPrecondition::IfMatch(e1.clone()),
                &PublishAttemptId::from_owned("a3"),
            )
            .await
            .unwrap();
        assert_ne!(r2.etag.as_deref(), Some(e1.as_str()));
        assert_eq!(
            read_all(&store, key).await.unwrap().unwrap(),
            Bytes::from_static(b"v2")
        );
        assert_eq!(
            store.head(key).await.unwrap().unwrap().attempt.as_deref(),
            Some("a3")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn put_head_and_delete_fsync_chain_and_failed_delete_sync_is_retryable() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();
        let key = "repos/v1/alice/chain.tar.zst";

        let before = SYNCED.lock().unwrap().len();
        store
            .put_conditional(
                key,
                Bytes::from_static(b"durable"),
                UploadPrecondition::IfAbsent,
                &PublishAttemptId::from_owned("att-sync"),
            )
            .await
            .unwrap();

        let shard_dir = store
            .canonical_path_for(key)
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let synced: Vec<PathBuf> = SYNCED.lock().unwrap()[before..].to_vec();
        for expected in [
            shard_dir.clone(),
            dir.path().join(BLOBS_DIR_NAME),
            dir.path().to_path_buf(),
        ] {
            assert!(
                synced.contains(&expected),
                "expected directory {} to be fsynced during put; synced: {synced:?}",
                expected.display()
            );
        }

        // Inject dir fsync failure: head fails closed, delete unlinks and fails
        // closed, and a follow-up head STILL fails instead of falsely reporting
        // durable absence until the directory sync succeeds.
        *FAIL_FSYNC_DIR.lock().unwrap() = Some(shard_dir);
        let head_before_del = store.head(key).await;
        let del_res = store.delete_if_match(key, None).await;
        let head_after_failed_sync = store.head(key).await;
        *FAIL_FSYNC_DIR.lock().unwrap() = None;

        assert!(
            head_before_del.is_err(),
            "head must fail closed when directory chain sync fails"
        );
        assert!(
            del_res.is_err(),
            "delete_if_match must propagate directory fsync failure after unlink"
        );
        assert!(
            head_after_failed_sync.is_err(),
            "head after a failed unlink dir sync must keep failing until parent sync succeeds"
        );

        // Once fsync recovers, head retries parent sync and confirms absence.
        assert!(store.head(key).await.unwrap().is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_legacy_unlink_dir_sync_is_retried_by_head_and_delete() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();
        let key = "repos/v1/legacy-sync/repo.tar.zst";
        let legacy_path = dir.path().join(key);
        let legacy_parent = legacy_path.parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&legacy_parent).unwrap();
        std::fs::write(&legacy_path, b"legacy-bytes").unwrap();

        // Inject dir fsync failure on the legacy parent: delete unlinks the
        // legacy file, fails its dir sync, and follow-up head/delete retries
        // must keep failing until the legacy parent sync succeeds.
        *FAIL_FSYNC_DIR.lock().unwrap() = Some(legacy_parent.clone());
        let first_del = store.delete_if_match(key, None).await;
        let retry_head = store.head(key).await;
        let retry_del = store.delete_if_match(key, None).await;
        *FAIL_FSYNC_DIR.lock().unwrap() = None;

        assert!(
            first_del.is_err(),
            "delete must fail when legacy parent dir sync fails"
        );
        assert!(
            !legacy_path.exists(),
            "legacy file was unlinked before dir sync failed"
        );
        assert!(
            retry_head.is_err(),
            "head must keep failing until legacy parent dir sync succeeds"
        );
        assert!(
            retry_del.is_err(),
            "delete retry must keep failing until legacy parent dir sync succeeds"
        );

        // Once fsync recovers, head and delete confirm absence durably.
        assert!(store.head(key).await.unwrap().is_none());
        assert_eq!(
            store.delete_if_match(key, None).await.unwrap(),
            DeleteOutcome::Absent
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn inaccessible_parent_dir_errors_instead_of_reporting_absent() {
        use std::os::unix::fs::PermissionsExt;

        // Skip if running as root, which bypasses POSIX mode 0000 checks.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();
        let key = "repos/v1/alice/secret.tar.zst";
        store
            .put_conditional(
                key,
                Bytes::from_static(b"secret"),
                UploadPrecondition::IfAbsent,
                &PublishAttemptId::from_owned("att-perm"),
            )
            .await
            .unwrap();

        // Remove execute/read bits on `blobs/` so the canonical shard directory
        // cannot be traversed (`EACCES`, not `ENOENT`).
        let blobs = dir.path().join(BLOBS_DIR_NAME);
        std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o000)).unwrap();

        let head_res = store.head(key).await;
        let del_res = store.delete_if_match(key, None).await;

        std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(
            head_res.is_err(),
            "inaccessible directory must error on head, not return Ok(None)"
        );
        assert!(
            del_res.is_err(),
            "inaccessible directory must error on delete_if_match, not return Absent"
        );
    }

    #[tokio::test]
    async fn lock_blocks_concurrent_writer_and_cancels_promptly_when_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();
        let key = "repos/v1/alice/flocked.tar.zst";

        let r1 = store
            .put_conditional(
                key,
                Bytes::from_static(b"v1"),
                UploadPrecondition::IfAbsent,
                &PublishAttemptId::from_owned("att-1"),
            )
            .await
            .unwrap();
        let e1 = r1.etag.unwrap();
        let lock_path = store.lock_path_for(key);

        // Hold an independent OS-level file lock (same mechanism a second process uses).
        let external_lock = KeyFileLock::try_acquire_nb(&lock_path, true)
            .unwrap()
            .expect("lock uncontended");

        // 1. Wait deterministically until staging has completed and
        //    `put_conditional` has entered the contended lock-wait loop, then
        //    cancel it and verify its staged temp file is immediately removed.
        let (tx, rx) = tokio::sync::oneshot::channel();
        *LOCK_WAIT_SIGNAL.lock().unwrap() = Some((lock_path.clone(), tx));
        {
            let cancel_attempt = PublishAttemptId::from_owned("att-cancel");
            let mut put_fut = Box::pin(store.put_conditional(
                key,
                Bytes::from_static(b"cancelled"),
                UploadPrecondition::IfMatch(e1.clone()),
                &cancel_attempt,
            ));
            tokio::select! {
                res = &mut put_fut => {
                    panic!("put_conditional unexpectedly completed while OS lock was held: {res:?}");
                }
                sig = rx => {
                    sig.expect("lock contention signal dropped");
                }
            }
            // Dropping `put_fut` here cancels the lock wait and drops `StagedFile`.
        }
        let leftovers: Vec<_> = std::fs::read_dir(dir.path().join(TMP_DIR_NAME))
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(
            leftovers.is_empty(),
            "cancelled waiter must clean up staged temp file: {leftovers:?}"
        );

        // 2. Another waiter stays blocked while the OS lock is held, then succeeds once released.
        let (tx2, rx2) = tokio::sync::oneshot::channel();
        *LOCK_WAIT_SIGNAL.lock().unwrap() = Some((lock_path, tx2));
        let store_clone = store.clone();
        let mut put_task = tokio::spawn(async move {
            store_clone
                .put_conditional(
                    key,
                    Bytes::from_static(b"v2"),
                    UploadPrecondition::IfMatch(e1),
                    &PublishAttemptId::from_owned("att-2"),
                )
                .await
        });

        rx2.await.expect("second waiter must reach lock contention");
        assert!(
            !put_task.is_finished(),
            "put_conditional must wait on the cross-process lock before checking/renaming"
        );

        drop(external_lock);
        let r2 = (&mut put_task).await.unwrap().unwrap();
        assert_eq!(r2.attempt.as_str(), "att-2");
        assert_eq!(
            read_all(&store, key).await.unwrap().unwrap(),
            Bytes::from_static(b"v2")
        );
    }

    #[tokio::test]
    async fn reads_legacy_unframed_files_transparently() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();
        let key = "repos/v1/legacy/repo.tar.zst";
        let path = dir.path().join(key);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"legacy raw bytes").unwrap();

        let meta = store.head(key).await.unwrap().unwrap();
        assert_eq!(meta.size, 16);
        assert_eq!(
            meta.etag.as_deref(),
            Some(content_sha256_etag(b"legacy raw bytes").as_str())
        );
        assert!(meta.attempt.is_none());
        assert_eq!(
            read_all(&store, key).await.unwrap().unwrap(),
            Bytes::from_static(b"legacy raw bytes")
        );
    }

    #[tokio::test]
    async fn rejects_key_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();
        assert!(store
            .get_stream("../escape", Duration::from_secs(1))
            .await
            .is_err());
        assert!(store
            .put_conditional(
                "a/../../etc/passwd",
                Bytes::new(),
                UploadPrecondition::Unconditional,
                &PublishAttemptId::new(),
            )
            .await
            .is_err());
        assert!(store
            .get_stream("a\\..\\escape", Duration::from_secs(1))
            .await
            .is_err());
        assert!(store.head("/abs/path").await.is_err());
    }

    #[tokio::test]
    async fn concurrent_puts_leave_valid_consistent_generation_and_no_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();
        let key = "repos/v1/alice/race.tar.zst";

        let mut handles = Vec::new();
        for i in 0..16u32 {
            let store = store.clone();
            handles.push(tokio::spawn(async move {
                let payload = Bytes::from(format!("payload-generation-{i:02}"));
                store
                    .put_conditional(
                        key,
                        payload,
                        UploadPrecondition::Unconditional,
                        &PublishAttemptId::from_owned(format!("att-{i}")),
                    )
                    .await
            }));
        }
        for h in handles {
            h.await.unwrap().unwrap();
        }

        let meta = store.head(key).await.unwrap().unwrap();
        let body = read_all(&store, key).await.unwrap().unwrap();
        assert_eq!(meta.size, body.len() as u64);
        assert!(meta.etag.is_some());
        assert!(meta.attempt.is_some());

        let leftovers: Vec<_> = std::fs::read_dir(dir.path().join(TMP_DIR_NAME))
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(leftovers.is_empty(), "leaked temp files: {leftovers:?}");
    }
}
