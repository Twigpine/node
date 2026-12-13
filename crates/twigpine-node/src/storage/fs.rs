//! Local filesystem blob backend.
//!
//! Stores each object as a single self-contained framed file under a
//! pre-existing configured root directory (`TPBLOB01` magic + JSON metadata
//! `{etag, attempt, size}` + raw bytes). Because metadata and payload live in
//! one file published via one atomic `rename(2)`, there is no two-file
//! sidecar/blob crash window where an updated ETag can be observed alongside
//! stale payload bytes.
//!
//! ## On-disk layout, fencing, permissions, and durability guarantees
//! - **Pre-existing root (fail-closed mount guard):** [`FsBlobStore::new`]
//!   requires the configured storage root directory to already exist and
//!   refuses to create it. Operators should point `TWIGPINE_STORAGE_FS_DIR` at
//!   a pre-created directory inside the mounted volume so an unmounted volume
//!   fails startup instead of silently publishing to local disk or making
//!   `purge-spam` treat unmounted archives as absent.
//! - **Disjoint, case-safe layout:** Canonical blobs are stored at
//!   `<root>/blobs/<sha256(key)[0..2]>/<sha256(key)>.blob`, per-key lock files
//!   at `<root>/.locks/<sha256(key)>.lock`, and staged temporary writes at
//!   `<root>/.tmp/<uuid>.tmp-put`. Hashing keys to lowercase hex keeps distinct
//!   keys on distinct files even on case-insensitive filesystems (e.g. `Demo`
//!   vs `demo`) and keeps internal lock/temp directories disjoint from every
//!   valid [`BlobStore`] key.
//! - **Generation-specific ETags:** Every framed publication mints a fresh
//!   generation ETag on the blocking writer thread (writing header + payload
//!   without copying the archive body) so two distinct attempts carrying
//!   identical payload bytes never share an ETag.
//! - **Cross-process, bounded, cancellation-aware exclusion:** Every
//!   conditional write, conditional delete, and metadata/stream read
//!   synchronizes on the key's lockfile under `<root>/.locks/` via non-blocking
//!   OS file locks (`std::fs::File::try_lock` / `try_lock_shared`: `flock(2)`
//!   on Unix, `LockFileEx` on Windows) retried on the async runtime under a
//!   bounded wait deadline, so a timed-out or cancelled caller never hangs or
//!   strands a blocking worker thread. Once acquired, the lock is held across
//!   condition validation, `rename`/`unlink`, and directory fsyncs.
//!   Share a root only if the mount enforces these locks across all nodes.
//!   Host-local locks let two writers pass the same precondition before either
//!   renames its file. If cross-host locking is uncertain, use a single host.
//! - **Owner-only file permissions:** On Unix, staged archive files and lock
//!   files are created exclusively with mode `0600` (and internal directories
//!   with `0700`) so private or withheld repository archives are never
//!   world-readable. Operators sharing a mount across nodes must ensure the
//!   storage directory and files are owned and accessible only by the node
//!   service user.
//! - **Directory-chain fsync up to root:** Internal directories and shard
//!   directories from the leaf up through the storage root are fsynced
//!   bottom-up before returning receipts, returning `head` metadata or absence,
//!   or acknowledging deletion. Directories above the pre-existing root are not
//!   opened so search-only (`0711`) ancestors remain supported.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_util::io::ReaderStream;

use crate::git::publish::{
    PublishAttemptId, PublishStage, PublishStageCell, UploadError, UploadPrecondition,
    UploadReceipt,
};

use super::{validate_key, BlobStore, BlobStream, DeleteOutcome, ObjectMeta};

/// Magic header for single-file framed blobs used by the filesystem backend.
/// Keeping metadata and payload in one framed unit eliminates sidecar-before-
/// blob crash races.
const BLOB_FRAME_MAGIC: &[u8; 8] = b"TPBLOB01";

/// Upper bound on serialized JSON header size in a framed blob.
const MAX_BLOB_HEADER_LEN: usize = 16 * 1024;

/// Metadata embedded at the head of a framed blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct BlobFrameHeader {
    etag: String,
    attempt: Option<String>,
    size: u64,
}

/// Internal top-level directories under the storage root.
const BLOBS_DIR_NAME: &str = "blobs";
const LOCKS_DIR_NAME: &str = ".locks";
const TMP_DIR_NAME: &str = ".tmp";

/// Retry interval when polling non-blocking OS file locks from async tasks.
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(5);

/// Default deadline for acquiring a per-key OS file lock when not overridden
/// by [`FsBlobStore::with_lock_timeout`].
const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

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

/// Test-only path-keyed fsync failure injection registry so parallel tests
/// never overwrite or clear each other's registrations.
#[cfg(test)]
fn fail_fsync_dirs() -> &'static Mutex<std::collections::HashMap<PathBuf, usize>> {
    static REGISTRY: std::sync::OnceLock<Mutex<std::collections::HashMap<PathBuf, usize>>> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(Default::default)
}

#[cfg(test)]
struct FailFsyncGuard {
    dir: PathBuf,
}

#[cfg(test)]
impl FailFsyncGuard {
    fn register(dir: PathBuf) -> Self {
        *fail_fsync_dirs()
            .lock()
            .expect("fail_fsync_dirs poisoned")
            .entry(dir.clone())
            .or_insert(0) += 1;
        Self { dir }
    }
}

#[cfg(test)]
impl Drop for FailFsyncGuard {
    fn drop(&mut self) {
        let mut map = fail_fsync_dirs().lock().expect("fail_fsync_dirs poisoned");
        if let Some(count) = map.get_mut(&self.dir) {
            *count -= 1;
            if *count == 0 {
                map.remove(&self.dir);
            }
        }
    }
}

#[cfg(unix)]
fn fsync_dir_blocking(dir: &Path) -> io::Result<()> {
    #[cfg(test)]
    {
        if fail_fsync_dirs()
            .lock()
            .expect("fail_fsync_dirs poisoned")
            .contains_key(dir)
        {
            return Err(io::Error::other("injected directory fsync failure"));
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

/// Test-only path-keyed registry: when registered for a lock path,
/// `KeyFileLock::acquire_async` fires the oneshot when it first observes
/// contention on that path, letting tests synchronize deterministically after
/// staging finishes without parallel tests colliding on a single global slot.
#[cfg(test)]
fn lock_wait_signals(
) -> &'static Mutex<std::collections::HashMap<PathBuf, tokio::sync::oneshot::Sender<()>>> {
    static REGISTRY: std::sync::OnceLock<
        Mutex<std::collections::HashMap<PathBuf, tokio::sync::oneshot::Sender<()>>>,
    > = std::sync::OnceLock::new();
    REGISTRY.get_or_init(Default::default)
}

#[cfg(test)]
struct LockWaitSignalGuard {
    lock_path: PathBuf,
}

#[cfg(test)]
impl LockWaitSignalGuard {
    fn register(lock_path: PathBuf) -> (Self, tokio::sync::oneshot::Receiver<()>) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        lock_wait_signals()
            .lock()
            .expect("lock_wait_signals poisoned")
            .insert(lock_path.clone(), tx);
        (Self { lock_path }, rx)
    }
}

#[cfg(test)]
impl Drop for LockWaitSignalGuard {
    fn drop(&mut self) {
        lock_wait_signals()
            .lock()
            .expect("lock_wait_signals poisoned")
            .remove(&self.lock_path);
    }
}

#[cfg(test)]
fn notify_lock_contended(lock_path: &Path) {
    if let Some(tx) = lock_wait_signals()
        .lock()
        .expect("lock_wait_signals poisoned")
        .remove(lock_path)
    {
        let _ = tx.send(());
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

/// Ensure a single directory exists with owner-only `0700` permissions on Unix
/// without creating missing parent directories.
fn ensure_owner_only_dir(dir: &Path) -> io::Result<()> {
    let res = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(dir)
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir(dir)
        }
    };
    match res {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let md = std::fs::metadata(dir)?;
            if md.is_dir() {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "expected directory at {}, found non-directory",
                        dir.display()
                    ),
                ))
            }
        }
        Err(e) => Err(e),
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

    async fn acquire_async_with_timeout(
        lock_path: PathBuf,
        exclusive: bool,
        timeout: Duration,
    ) -> Result<Self> {
        let display = lock_path.display().to_string();
        tokio::time::timeout(timeout, Self::acquire_async(lock_path, exclusive))
            .await
            .map_err(|_| {
                anyhow::anyhow!("timed out after {timeout:?} waiting for fs lock {display}")
            })?
    }
}

/// Drops on cancellation of `FsBlobStore::put_conditional` while the rename
/// blocking task is queued/running. Serializes against the blocking task's
/// pre-rename check via the shared mutex so either:
///   - cancellation won first -> the blocking task aborts before `rename` and
///     leaves `PublishStage` at `PreparingArchive`, OR
///   - the blocking task won first -> it sets `PublishStage::PutDispatched`
///     before releasing the mutex, so the caller observing the stage after
///     cancellation is guaranteed to see `PutDispatched`.
struct AbortBeforeRename(Arc<Mutex<bool>>);

impl Drop for AbortBeforeRename {
    fn drop(&mut self) {
        *self.0.lock().expect("fs commit gate poisoned") = true;
    }
}

/// Mint a generation-specific ETag for a framed publication so two distinct
/// publications with identical archive bytes never share an ETag.
fn generation_etag(body: &[u8]) -> String {
    let digest = hex::encode(Sha256::digest(body));
    format!("\"{}-{}\"", &digest[..16], uuid::Uuid::new_v4().simple())
}

/// Encode only the frame header (`TPBLOB01` + length + JSON) for a payload of
/// `size` bytes, so callers can write header and payload sequentially without
/// copying large archives into a second buffer.
fn encode_framed_header(size: u64, etag: String, attempt: Option<String>) -> Result<Vec<u8>> {
    let header = BlobFrameHeader {
        etag,
        attempt,
        size,
    };
    let header_json = serde_json::to_vec(&header).context("serializing blob frame header")?;
    if header_json.len() > MAX_BLOB_HEADER_LEN {
        anyhow::bail!(
            "blob frame header exceeds limit ({} > {MAX_BLOB_HEADER_LEN})",
            header_json.len()
        );
    }
    let header_len =
        u32::try_from(header_json.len()).context("blob frame header length overflow")?;
    let mut out = Vec::with_capacity(BLOB_FRAME_MAGIC.len() + 4 + header_json.len());
    out.extend_from_slice(BLOB_FRAME_MAGIC);
    out.extend_from_slice(&header_len.to_be_bytes());
    out.extend_from_slice(&header_json);
    Ok(out)
}

/// Encode metadata and payload into a single framed blob buffer (used in tests).
#[cfg(test)]
fn encode_framed_blob(body: &[u8], etag: String, attempt: Option<String>) -> Result<Vec<u8>> {
    let mut out = encode_framed_header(body.len() as u64, etag, attempt)?;
    out.extend_from_slice(body);
    Ok(out)
}

/// Parsed framing info for an open file positioned at the payload start.
struct OpenedBlob {
    file: File,
    meta: ObjectMeta,
}

/// Inspect an open framed canonical blob's header and position the file cursor
/// at the start of the payload bytes.
fn inspect_open_blob(mut file: File, path: &Path) -> Result<OpenedBlob> {
    let file_len = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?
        .len();

    let mut magic = [0u8; BLOB_FRAME_MAGIC.len()];
    file.read_exact(&mut magic)
        .with_context(|| format!("reading magic from {}", path.display()))?;
    if &magic != BLOB_FRAME_MAGIC {
        anyhow::bail!("corrupt or unframed canonical blob {}", path.display());
    }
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
    let mut json = vec![0; header_len];
    file.read_exact(&mut json)
        .with_context(|| format!("reading frame header from {}", path.display()))?;
    let header: BlobFrameHeader = serde_json::from_slice(&json)
        .with_context(|| format!("parsing frame header from {}", path.display()))?;
    let payload_offset = magic.len() + len_buf.len() + header_len;
    let expected_file_len = (payload_offset as u64)
        .checked_add(header.size)
        .context("framed blob size overflow")?;
    if file_len != expected_file_len {
        anyhow::bail!(
            "corrupt framed blob {}: file length {file_len} != expected {expected_file_len}",
            path.display()
        );
    }
    Ok(OpenedBlob {
        file,
        meta: ObjectMeta {
            size: header.size,
            etag: Some(header.etag),
            attempt: header.attempt,
        },
    })
}

/// Read metadata for a single framed blob file without loading its payload.
fn read_head_sync(path: &Path) -> Result<Option<ObjectMeta>> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
    };
    Ok(Some(inspect_open_blob(file, path)?.meta))
}

fn key_hash(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum CommitPoint {
    BeforeDispatch,
    AfterDispatch,
}

/// Local filesystem [`BlobStore`] implementation.
#[derive(Clone)]
pub struct FsBlobStore {
    root: PathBuf,
    lock_timeout: Duration,
    #[cfg(test)]
    commit_hook: Arc<dyn Fn(CommitPoint) + Send + Sync>,
}

impl FsBlobStore {
    pub fn new(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        // Fail closed when the configured root does not exist: creating it
        // would silently publish to local disk when a shared volume is
        // unmounted and let `purge-spam` mistake unmounted archives for absent.
        match std::fs::metadata(&root) {
            Ok(md) if md.is_dir() => {}
            Ok(_) => {
                anyhow::bail!(
                    "filesystem storage root {} exists but is not a directory",
                    root.display()
                );
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                anyhow::bail!(
                    "filesystem storage root {} does not exist (refusing to create it; \
                     pre-create a directory inside the mounted volume and point \
                     TWIGPINE_STORAGE_FS_DIR at it)",
                    root.display()
                );
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("inspecting storage root {}", root.display()));
            }
        }
        let blobs_dir = root.join(BLOBS_DIR_NAME);
        let locks_dir = root.join(LOCKS_DIR_NAME);
        let tmp_dir = root.join(TMP_DIR_NAME);
        for (label, dir) in [
            ("blobs", &blobs_dir),
            ("lock", &locks_dir),
            ("temp", &tmp_dir),
        ] {
            ensure_owner_only_dir(dir)
                .with_context(|| format!("creating storage {label} dir {}", dir.display()))?;
        }
        // Sync internal directories and `root` (their containing directory) so
        // the internal layout survives a crash. Do not open ancestors above the
        // already-provisioned `root`, which may be search-only (`0711`).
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
        Ok(Self {
            root,
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
            #[cfg(test)]
            commit_hook: Arc::new(|_| {}),
        })
    }

    /// Override the maximum time [`FsBlobStore`] operations wait to acquire a
    /// per-key OS file lock before failing with a storage error.
    pub fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
        self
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

    async fn get_stream(&self, key: &str, stall_timeout: Duration) -> Result<Option<BlobStream>> {
        let canonical_path = self.canonical_path_for(key)?;
        let lock_path = self.lock_path_for(key);

        // Bound the shared lock wait by `stall_timeout` so a stalled writer
        // cannot wedge readers indefinitely. The lock drops once the file
        // descriptor is open, before streaming begins.
        let lock = KeyFileLock::acquire_async_with_timeout(lock_path, false, stall_timeout).await?;

        let opened = tokio::task::spawn_blocking(move || -> Result<Option<OpenedBlob>> {
            let _lock = lock;
            match File::open(&canonical_path) {
                Ok(f) => inspect_open_blob(f, &canonical_path).map(Some),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e).with_context(|| format!("opening {}", canonical_path.display())),
            }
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
        stage: Option<&PublishStageCell>,
    ) -> std::result::Result<UploadReceipt, UploadError> {
        let canonical_path = self
            .canonical_path_for(key)
            .map_err(UploadError::NotPublished)?;
        let tmp = self.temp_path();
        let lock_path = self.lock_path_for(key);
        let root = self.root.clone();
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

        // Acquire cross-process exclusive lock with bounded, cancellation-aware
        // non-blocking polling so a cancelled/timed-out caller never strands a
        // blocking worker and leaves `PublishStage` before `PutDispatched`. If
        // dropped here, `staged`'s Drop removes the temp file automatically.
        let lock = KeyFileLock::acquire_async_with_timeout(lock_path, true, self.lock_timeout)
            .await
            .map_err(UploadError::NotPublished)?;

        let commit_gate = Arc::new(Mutex::new(false));
        let _abort_guard = AbortBeforeRename(Arc::clone(&commit_gate));
        let stage_owned = stage.cloned();
        #[cfg(test)]
        let commit_hook = self.commit_hook.clone();

        tokio::task::spawn_blocking(move || -> std::result::Result<UploadReceipt, UploadError> {
            let _lock = lock;
            let mut staged = staged;
            let canonical_parent = canonical_path
                .parent()
                .context("blob path has no parent")
                .map_err(UploadError::NotPublished)?;

            if !matches!(precondition, UploadPrecondition::Unconditional) {
                let current = read_head_sync(&canonical_path).map_err(UploadError::NotPublished)?;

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

            ensure_owner_only_dir(canonical_parent)
                .with_context(|| format!("creating {}", canonical_parent.display()))
                .map_err(UploadError::NotPublished)?;

            // Commit boundary: check whether the outer future already cancelled
            // while this blocking task was queued, and if not, mark
            // `PutDispatched` under the same mutex BEFORE calling `rename`.
            #[cfg(test)]
            commit_hook(CommitPoint::BeforeDispatch);
            {
                let aborted = commit_gate.lock().expect("fs commit gate poisoned");
                if *aborted {
                    return Err(UploadError::NotPublished(anyhow::anyhow!(
                        "fs publish cancelled before rename"
                    )));
                }
                if let Some(ref stage) = stage_owned {
                    stage.set(PublishStage::PutDispatched {
                        attempt: attempt_owned.clone(),
                    });
                }
            }

            #[cfg(test)]
            commit_hook(CommitPoint::AfterDispatch);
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

        // Synchronize with any in-flight writer/deleter holding an exclusive
        // lock on the key lockfile under a bounded deadline.
        let lock =
            KeyFileLock::acquire_async_with_timeout(lock_path, false, self.lock_timeout).await?;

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
        let expected = expected_etag.map(str::to_string);

        let lock =
            KeyFileLock::acquire_async_with_timeout(lock_path, true, self.lock_timeout).await?;

        tokio::task::spawn_blocking(move || -> Result<DeleteOutcome> {
            let _lock = lock;
            let canonical_parent = canonical_path.parent().context("blob path has no parent")?;
            let canonical_parent_exists = dir_exists_strict(canonical_parent)?;

            let canonical_meta = if canonical_parent_exists {
                read_head_sync(&canonical_path)?
            } else {
                None
            };

            let Some(effective) = canonical_meta else {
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
                return Ok(DeleteOutcome::Absent);
            };

            if let Some(exp) = expected.as_deref() {
                if effective.etag.as_deref() != Some(exp) {
                    return Ok(DeleteOutcome::PreconditionLost);
                }
            }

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
                    return Ok(DeleteOutcome::Absent);
                }
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("removing {}", canonical_path.display()));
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
    use crate::storage::archive::{RepoArchive, DEFAULT_MAX_ARCHIVE_BYTES};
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

    #[test]
    fn canonical_blobs_reject_invalid_framing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.blob");
        let mut frame = encode_framed_blob(b"body", "etag".into(), None).unwrap();
        let mut wrong_magic = frame.clone();
        wrong_magic[0] ^= 1;
        frame.pop();
        for invalid in [
            wrong_magic,
            b"plain-legacy-archive".to_vec(),
            b"TPBLOB01\xff\xff\xff\xff".to_vec(),
            b"TPBLOB01\0\0\0\x04{}".to_vec(),
            frame,
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(read_head_sync(&path).is_err());
        }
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
            .put_conditional(
                key,
                body.clone(),
                UploadPrecondition::IfAbsent,
                &attempt,
                None,
            )
            .await
            .unwrap();
        assert_eq!(receipt.attempt, attempt);
        let etag = receipt.etag.clone().expect("etag present");

        assert_eq!(read_all(&store, key).await.unwrap().unwrap(), body);

        let meta = store.head(key).await.unwrap().unwrap();
        assert_eq!(meta.size, body.len() as u64);
        assert_eq!(meta.etag.as_deref(), Some(etag.as_str()));
        let stream = store
            .get_stream(key, Duration::from_secs(5))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stream.etag, meta.etag);
        drop(stream);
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
                None,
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
                    None,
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
    async fn distinct_case_keys_use_distinct_canonical_files() {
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

        let r_lower = store
            .put_conditional(
                lower_key,
                Bytes::from_static(b"lower-body"),
                UploadPrecondition::IfAbsent,
                &PublishAttemptId::from_owned("att-lower"),
                None,
            )
            .await
            .unwrap();
        store
            .put_conditional(
                upper_key,
                Bytes::from_static(b"upper-body"),
                UploadPrecondition::IfAbsent,
                &PublishAttemptId::from_owned("att-upper"),
                None,
            )
            .await
            .unwrap();

        assert_eq!(
            read_all(&store, lower_key).await.unwrap().unwrap(),
            Bytes::from_static(b"lower-body")
        );
        assert_eq!(
            read_all(&store, upper_key).await.unwrap().unwrap(),
            Bytes::from_static(b"upper-body")
        );

        assert_eq!(
            store
                .delete_if_match(lower_key, r_lower.etag.as_deref())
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

    async fn cancel_before_rename(at: CommitPoint) -> (PublishStage, Option<Bytes>) {
        let dir = tempfile::tempdir().unwrap();
        let mut store = FsBlobStore::new(dir.path()).unwrap();
        let key = "repos/v1/alice/cancel.tar.zst";
        // Pause outside the commit mutex so dropping the future can take it.
        let (paused, mut reached) = tokio::sync::mpsc::unbounded_channel();
        store.commit_hook = Arc::new(move |point| {
            if point == at {
                let (resume, wait) = tokio::sync::oneshot::channel();
                paused.send(resume).unwrap();
                let _ = wait.blocking_recv();
            }
        });
        let stage = PublishStageCell::seeded(PublishStage::PreparingArchive);
        let attempt = PublishAttemptId::from_owned("cancel");
        let mut put = store.put_conditional(
            key,
            Bytes::from_static(b"payload"),
            UploadPrecondition::IfAbsent,
            &attempt,
            Some(&stage),
        );
        let resume = tokio::select! {
            signal = reached.recv() => signal.unwrap(),
            result = &mut put => panic!("put completed before pause: {result:?}"),
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("commit pause timed out"),
        };
        drop(put);
        let cancelled_at = stage.get();
        assert!(!store.canonical_path_for(key).unwrap().try_exists().unwrap());
        resume.send(()).unwrap();

        // The read takes the same key lock, so the detached writer has finished.
        let stored = read_all(&store, key).await.unwrap();
        assert_eq!(stage.get(), cancelled_at);
        assert!(std::fs::read_dir(dir.path().join(TMP_DIR_NAME))
            .unwrap()
            .next()
            .is_none());
        (cancelled_at, stored)
    }

    #[tokio::test]
    async fn cancellation_before_dispatch_prevents_rename() {
        let (stage, stored) = cancel_before_rename(CommitPoint::BeforeDispatch).await;
        assert_eq!(stage, PublishStage::PreparingArchive);
        assert_eq!(stored, None);
    }

    #[tokio::test]
    async fn dispatch_before_cancellation_still_renames() {
        let (stage, stored) = cancel_before_rename(CommitPoint::AfterDispatch).await;
        assert_eq!(
            stage,
            PublishStage::PutDispatched {
                attempt: PublishAttemptId::from_owned("cancel"),
            }
        );
        assert_eq!(stored, Some(Bytes::from_static(b"payload")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn directory_sync_failure_after_rename_is_ambiguous() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();
        let key = "repos/v1/alice/put-sync.tar.zst";
        let attempt = PublishAttemptId::new();
        let err = {
            let _fail = FailFsyncGuard::register(dir.path().to_path_buf());
            store
                .put_conditional(
                    key,
                    Bytes::from_static(b"payload"),
                    UploadPrecondition::IfAbsent,
                    &attempt,
                    None,
                )
                .await
                .unwrap_err()
        };
        assert!(matches!(err, UploadError::Ambiguous { attempt: id, .. } if id == attempt));
        let meta = store.head(key).await.unwrap().unwrap();
        assert_eq!(meta.attempt.as_deref(), Some(attempt.as_str()));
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

        let stage = PublishStageCell::seeded(PublishStage::PreparingArchive);
        let attempt = PublishAttemptId::from_owned("att-rename-fail");
        let err = store
            .put_conditional(
                key,
                Bytes::from_static(b"payload"),
                UploadPrecondition::Unconditional,
                &attempt,
                Some(&stage),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, UploadError::Ambiguous { .. }),
            "rename error must return Ambiguous so callers reconcile rather than compensate, got: {err:?}"
        );
        assert!(!err.proves_not_published());
        assert_eq!(
            stage.get(),
            PublishStage::PutDispatched { attempt },
            "rename failure must have already marked PutDispatched before rename"
        );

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
                None,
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
                None,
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
                None,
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
                None,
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
                None,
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
                None,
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
                None,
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
                None,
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

        // Inject dir fsync failure scoped to this test's shard_dir: head fails
        // closed, delete unlinks and fails closed, and a follow-up head STILL
        // fails instead of falsely reporting durable absence until the
        // directory sync succeeds.
        let (head_before_del, del_res, head_after_failed_sync) = {
            let _fail = FailFsyncGuard::register(shard_dir);
            let head_before_del = store.head(key).await;
            let del_res = store.delete_if_match(key, None).await;
            let head_after_failed_sync = store.head(key).await;
            (head_before_del, del_res, head_after_failed_sync)
        };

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
                None,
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
                None,
            )
            .await
            .unwrap();
        let e1 = r1.etag.unwrap();
        let lock_path = store.lock_path_for(key);

        // Hold an independent OS-level file lock (same mechanism a second
        // process uses). Wait briefly rather than a single non-blocking try so
        // an unrelated test's fork/exec window inheriting the prior lock fd
        // cannot flake this test.
        let external_lock = KeyFileLock::acquire_async(lock_path.clone(), true)
            .await
            .expect("acquire external lock");

        // 1. Wait deterministically until staging has completed and
        //    `put_conditional` has entered the contended lock-wait loop, then
        //    cancel it and verify its staged temp file is immediately removed.
        {
            let (_guard, rx) = LockWaitSignalGuard::register(lock_path.clone());
            let cancel_attempt = PublishAttemptId::from_owned("att-cancel");
            let mut put_fut = Box::pin(store.put_conditional(
                key,
                Bytes::from_static(b"cancelled"),
                UploadPrecondition::IfMatch(e1.clone()),
                &cancel_attempt,
                None,
            ));
            tokio::select! {
                res = &mut put_fut => {
                    panic!("put_conditional unexpectedly completed while OS lock was held: {res:?}");
                }
                sig = rx => {
                    sig.expect("lock contention signal dropped");
                }
                _ = tokio::time::sleep(Duration::from_secs(5)) => {
                    panic!("timed out waiting for first waiter to reach lock contention");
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
        let (_guard2, rx2) = LockWaitSignalGuard::register(lock_path);
        let store_clone = store.clone();
        let mut put_task = tokio::spawn(async move {
            store_clone
                .put_conditional(
                    key,
                    Bytes::from_static(b"v2"),
                    UploadPrecondition::IfMatch(e1),
                    &PublishAttemptId::from_owned("att-2"),
                    None,
                )
                .await
        });

        tokio::select! {
            sig = rx2 => {
                sig.expect("second waiter must reach lock contention");
            }
            res = &mut put_task => {
                panic!("second waiter exited before reaching lock contention: {res:?}");
            }
            _ = tokio::time::sleep(Duration::from_secs(5)) => {
                panic!("timed out waiting for second waiter to reach lock contention");
            }
        }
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
    async fn precondition_is_checked_after_acquiring_key_lock() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path()).unwrap();
        let key = "repos/v1/alice/precond-order.tar.zst";

        let r1 = store
            .put_conditional(
                key,
                Bytes::from_static(b"v1"),
                UploadPrecondition::IfAbsent,
                &PublishAttemptId::from_owned("att-1"),
                None,
            )
            .await
            .unwrap();
        let e1 = r1.etag.unwrap();
        let lock_path = store.lock_path_for(key);
        let canonical = store.canonical_path_for(key).unwrap();

        let external_lock = KeyFileLock::acquire_async(lock_path.clone(), true)
            .await
            .expect("acquire external lock");
        let (_guard, rx) = LockWaitSignalGuard::register(lock_path);

        let store_clone = store.clone();
        let e1_clone = e1.clone();
        let mut put_task = tokio::spawn(async move {
            store_clone
                .put_conditional(
                    key,
                    Bytes::from_static(b"stale-writer"),
                    UploadPrecondition::IfMatch(e1_clone),
                    &PublishAttemptId::from_owned("att-stale"),
                    None,
                )
                .await
        });

        // Wait until the writer has finished staging and is blocked on the lock.
        tokio::select! {
            sig = rx => sig.expect("waiter reached lock"),
            res = &mut put_task => panic!("waiter finished while lock was held: {res:?}"),
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("timed out waiting for lock contention"),
        }

        // While holding the lock, advance the stored blob to a new generation
        // (simulating the lock holder publishing before releasing).
        let e2 = generation_etag(b"winner-v2");
        let framed_v2 =
            encode_framed_blob(b"winner-v2", e2.clone(), Some("att-winner".into())).unwrap();
        let winner_tmp = dir.path().join(TMP_DIR_NAME).join("winner.tmp");
        std::fs::write(&winner_tmp, &framed_v2).unwrap();
        std::fs::rename(&winner_tmp, &canonical).unwrap();

        drop(external_lock);
        let err = put_task
            .await
            .unwrap()
            .expect_err("waiter holding stale e1 must fail precondition once lock is acquired");
        assert!(
            matches!(err, UploadError::PreconditionLost { status: 412 }),
            "expected PreconditionLost(412), got {err:?}"
        );
        assert_eq!(
            read_all(&store, key).await.unwrap().unwrap(),
            Bytes::from_static(b"winner-v2"),
            "waiter must not overwrite winner-v2 after acquiring the lock"
        );
    }

    #[tokio::test]
    async fn timeout_during_lock_wait_leaves_stage_before_put_dispatched() {
        let store_dir = tempfile::tempdir().unwrap();
        let repos_dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FsBlobStore::new(store_dir.path()).unwrap());
        let archive = RepoArchive::new(
            store.clone(),
            DEFAULT_MAX_ARCHIVE_BYTES,
            Duration::from_secs(30),
        );

        let owner_slug = "did_key_z6MkStageTest";
        let repo_name = "demo";
        let repo_path = repos_dir.path().join("demo.git");
        std::fs::create_dir_all(&repo_path).unwrap();
        std::fs::write(repo_path.join("HEAD"), b"ref: refs/heads/main\n").unwrap();

        let key = RepoArchive::repo_key(owner_slug, repo_name);
        let lock_path = store.lock_path_for(&key);
        let external_lock = KeyFileLock::acquire_async(lock_path.clone(), true)
            .await
            .expect("acquire external lock");
        let (_guard, rx) = LockWaitSignalGuard::register(lock_path);

        let stage = PublishStageCell::new();
        let attempt = PublishAttemptId::from_owned("att-lock-timeout");
        {
            let mut upload = Box::pin(archive.upload_tracked(
                owner_slug,
                repo_name,
                &repo_path,
                UploadPrecondition::IfAbsent,
                attempt,
                Some(&stage),
            ));
            tokio::select! {
                res = &mut upload => panic!("upload completed while key lock was held: {res:?}"),
                sig = rx => sig.expect("upload reached lock wait"),
                _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("timed out waiting for lock contention"),
            }
            // Simulate bounded_transfer timing out and dropping the upload future
            // while blocked on the key lock.
        }

        assert_eq!(
            stage.get(),
            PublishStage::PreparingArchive,
            "timeout during fs lock wait must NOT mark PutDispatched"
        );
        assert!(
            !stage.get().may_have_published(),
            "stage must remain definitely not published before rename"
        );

        drop(external_lock);
        assert!(
            store.head(&key).await.unwrap().is_none(),
            "cancelled fs upload must leave nothing stored"
        );
    }

    #[tokio::test]
    async fn read_and_write_lock_waits_time_out_with_error() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path())
            .unwrap()
            .with_lock_timeout(Duration::from_millis(80));
        let key = "repos/v1/alice/locked-read.tar.zst";

        store
            .put_conditional(
                key,
                Bytes::from_static(b"existing"),
                UploadPrecondition::IfAbsent,
                &PublishAttemptId::from_owned("att-seed"),
                None,
            )
            .await
            .unwrap();

        let lock_path = store.lock_path_for(key);
        let _external_lock = KeyFileLock::acquire_async(lock_path, true)
            .await
            .expect("acquire external lock");

        let head_err = store.head(key).await.expect_err(
            "head must time out with storage error instead of hanging or returning None",
        );
        assert!(
            head_err.to_string().contains("timed out"),
            "unexpected head error: {head_err:#}"
        );

        let get_err = match store.get_stream(key, Duration::from_millis(80)).await {
            Ok(_) => panic!("get_stream must time out with storage error instead of returning Ok"),
            Err(err) => err,
        };
        assert!(
            get_err.to_string().contains("timed out"),
            "unexpected get_stream error: {get_err:#}"
        );

        let put_err = store
            .put_conditional(
                key,
                Bytes::from_static(b"v2"),
                UploadPrecondition::Unconditional,
                &PublishAttemptId::from_owned("att-timeout"),
                None,
            )
            .await
            .expect_err("put_conditional must time out when exclusive lock stays held");
        assert!(
            matches!(put_err, UploadError::NotPublished(_)),
            "lock-wait timeout before rename must classify as NotPublished, got {put_err:?}"
        );
    }

    #[test]
    fn new_fails_closed_when_root_is_missing_or_not_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("unmounted-volume-subdir");
        let err = FsBlobStore::new(&missing)
            .err()
            .expect("missing root must fail closed");
        assert!(
            err.to_string().contains("does not exist"),
            "expected missing-root error, got: {err:#}"
        );
        assert!(
            !missing.exists(),
            "FsBlobStore::new must not create a missing storage root"
        );

        let file_path = dir.path().join("not-a-dir");
        std::fs::write(&file_path, b"x").unwrap();
        let err = FsBlobStore::new(&file_path)
            .err()
            .expect("non-directory root must fail closed");
        assert!(
            err.to_string().contains("not a directory"),
            "expected non-directory error, got: {err:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn new_succeeds_under_search_only_ancestor_directory() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let ancestor = dir.path().join("search-only-parent");
        let root = ancestor.join("archives");
        std::fs::create_dir_all(&root).unwrap();
        // Search-only (0711): service can traverse into `archives`, cannot open
        // `search-only-parent` for reading/fsyncing.
        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o711)).unwrap();

        let res = FsBlobStore::new(&root);

        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o700)).unwrap();
        res.expect("FsBlobStore::new must not require read access to ancestors above root");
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
                None,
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
                        None,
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
