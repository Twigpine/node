//! Repository archive layer on top of any [`BlobStore`].
//!
//! Composes a bare git repository directory into a single
//! `repos/v1/{owner_slug}/{repo_name}.tar.zst` object, streams downloads to an
//! on-disk spool file with progress-stall and byte-ceiling enforcement, and
//! extracts back atomically through
//! [`crate::git::repo_store::swap_extracted_into_validated_repo`], preserving the
//! backend-agnostic publication boundary in [`crate::git::publish`].

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use futures::StreamExt;
use tracing::{debug, info};

pub use crate::git::publish::{
    DispatchKnowledge, PublishAttemptId, PublishStage, PublishStageCell, StoredGeneration,
    UploadError, UploadPrecondition, UploadReceipt, ATTEMPT_METADATA_KEY,
};

use super::{BlobStore, DeleteOutcome};

/// Default compressed-archive byte ceiling, used when the operator does not set
/// one. Kept independent of the per-push pack ceiling: a repo accumulated over
/// many pushes can be larger than any one push.
pub const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 2_147_483_648;

/// The compressed archive exceeded the configured byte ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("compressed repo archive exceeds the configured byte ceiling of {limit} bytes")]
pub struct ArchiveTooLarge {
    /// The configured compressed-archive byte ceiling.
    pub limit: u64,
}

/// What happened to a conditional, attempt-guarded delete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptDelete {
    /// The object was this attempt's and is gone.
    Deleted,
    /// Nothing is stored under the key.
    Absent,
    /// Something is stored, and it is NOT this attempt's work. Left alone.
    NotOurs,
}

/// A gate a BLOCKING thread parks on until a test opens it.
///
/// A condvar rather than a held `MutexGuard`: the test's assertions run while
/// the gate is shut, and holding a `std::sync::MutexGuard` across those awaits
/// is both a lint violation and a real hazard.
#[cfg(test)]
#[derive(Default)]
pub struct BlockingGate {
    open: Mutex<bool>,
    opened: std::sync::Condvar,
    entered: tokio::sync::Notify,
}

#[cfg(test)]
impl BlockingGate {
    /// A gate that starts SHUT.
    pub fn shut() -> Self {
        Self::default()
    }

    fn wait(&self) {
        let mut open = self.open.lock().expect("compression gate poisoned");
        self.entered.notify_one();
        while !*open {
            open = self
                .opened
                .wait(open)
                .expect("compression gate poisoned while waiting");
        }
    }

    #[cfg(feature = "s3")]
    pub(crate) async fn wait_until_entered(&self) {
        self.entered.notified().await;
    }

    /// Let every parked thread through. Call this at teardown so the blocking
    /// thread is not stranded for the life of the process.
    pub fn open(&self) {
        *self.open.lock().expect("compression gate poisoned") = true;
        self.opened.notify_all();
    }
}

/// Bare-repo archive storage backed by any [`BlobStore`].
#[derive(Clone)]
pub struct RepoArchive {
    store: Arc<dyn BlobStore>,
    /// Compressed-archive byte ceiling enforced while a download is spooled.
    max_archive_bytes: u64,
    /// How long an archive GET may go without progress (no response yet, or no
    /// new body chunk) before it is abandoned as stalled.
    get_stall_timeout: Duration,
    /// Test-only seam: when set, blocking compression inside `upload_tracked`
    /// parks on this barrier so a test can cancel during `PreparingArchive`.
    #[cfg(test)]
    compress_gate: Option<Arc<BlockingGate>>,
    /// Test-only seam: when set, blocking extraction inside `download_to` parks
    /// on this barrier so a test can drop the caller's future mid-extract.
    #[cfg(test)]
    extract_gate: Option<Arc<BlockingGate>>,
}

impl RepoArchive {
    pub fn new(
        store: Arc<dyn BlobStore>,
        max_archive_bytes: u64,
        get_stall_timeout: Duration,
    ) -> Self {
        Self {
            store,
            max_archive_bytes,
            get_stall_timeout,
            #[cfg(test)]
            compress_gate: None,
            #[cfg(test)]
            extract_gate: None,
        }
    }

    /// Short name of the underlying blob backend, for logs.
    pub fn backend_name(&self) -> &'static str {
        self.store.backend_name()
    }

    /// Build a test `RepoArchive` pointed at a mock S3 endpoint.
    #[cfg(all(test, feature = "s3"))]
    pub fn for_testing_s3_endpoint(bucket: &str, endpoint: &str) -> Self {
        Self::new(
            Arc::new(super::s3::S3BlobStore::for_testing_with_endpoint(
                bucket, endpoint,
            )),
            DEFAULT_MAX_ARCHIVE_BYTES,
            Duration::from_secs(30),
        )
    }

    /// Test-only: enforce `limit` as the compressed-archive byte ceiling.
    #[cfg(test)]
    pub fn with_max_archive_bytes(mut self, limit: u64) -> Self {
        self.max_archive_bytes = limit;
        self
    }

    /// Test-only: park blocking extraction on `gate` until the holder opens it.
    #[cfg(test)]
    pub fn with_extract_gate(mut self, gate: Arc<BlockingGate>) -> Self {
        self.extract_gate = Some(gate);
        self
    }

    /// Test-only: abandon an archive GET after `limit` without progress.
    #[cfg(test)]
    pub fn with_get_stall_timeout(mut self, limit: Duration) -> Self {
        self.get_stall_timeout = limit;
        self
    }

    /// Test-only: park blocking compression on `gate` until the holder releases it.
    #[cfg(test)]
    pub fn with_compress_gate(mut self, gate: Arc<BlockingGate>) -> Self {
        self.compress_gate = Some(gate);
        self
    }

    /// Object key for a given repo: `repos/v1/{owner_slug}/{repo_name}.tar.zst`.
    pub fn repo_key(owner_slug: &str, repo_name: &str) -> String {
        format!("repos/v1/{owner_slug}/{repo_name}.tar.zst")
    }

    /// Distinguish a missing archive from a hit without an ETag on cold reads.
    pub(crate) async fn head_exists_and_etag(
        &self,
        owner_slug: &str,
        repo_name: &str,
    ) -> Result<Option<Option<String>>> {
        let key = Self::repo_key(owner_slug, repo_name);
        Ok(self.store.head(&key).await?.map(|meta| meta.etag))
    }

    /// Check if a repo archive exists in the underlying store.
    pub async fn exists(&self, owner_slug: &str, repo_name: &str) -> Result<bool> {
        let key = Self::repo_key(owner_slug, repo_name);
        Ok(self.store.head(&key).await?.is_some())
    }

    /// Read the ETag of a repo archive, or `None` when nothing is stored under
    /// the key.
    pub async fn head_etag(&self, owner_slug: &str, repo_name: &str) -> Result<Option<String>> {
        Ok(self
            .head_generation(owner_slug, repo_name)
            .await?
            .and_then(|g| g.etag))
    }

    /// The full stored generation: the ETag AND the attempt that published it.
    pub async fn head_generation(
        &self,
        owner_slug: &str,
        repo_name: &str,
    ) -> Result<Option<StoredGeneration>> {
        let key = Self::repo_key(owner_slug, repo_name);
        match self.store.head(&key).await? {
            Some(meta) => {
                let etag = meta.etag.context(format!(
                    "{} HEAD {key}: hit carried no ETag",
                    self.store.backend_name()
                ))?;
                Ok(Some(StoredGeneration {
                    etag: Some(etag),
                    attempt: meta.attempt,
                }))
            }
            None => Ok(None),
        }
    }

    /// Did `attempt`'s bytes land?
    pub async fn attempt_landed(
        &self,
        owner_slug: &str,
        repo_name: &str,
        attempt: &PublishAttemptId,
    ) -> Result<bool> {
        Ok(self
            .head_generation(owner_slug, repo_name)
            .await?
            .is_some_and(|g| g.belongs_to(attempt)))
    }

    /// Upload a local bare repo directory as a tar.zst archive, fenced by
    /// `precondition`, under a freshly minted attempt identity.
    pub async fn upload(
        &self,
        owner_slug: &str,
        repo_name: &str,
        local_path: &Path,
        precondition: UploadPrecondition,
    ) -> std::result::Result<UploadReceipt, UploadError> {
        self.upload_tracked(
            owner_slug,
            repo_name,
            local_path,
            precondition,
            PublishAttemptId::new(),
            None,
        )
        .await
    }

    /// The full form: caller-chosen attempt identity and observable stage cell.
    pub async fn upload_tracked(
        &self,
        owner_slug: &str,
        repo_name: &str,
        local_path: &Path,
        precondition: UploadPrecondition,
        attempt: PublishAttemptId,
        stage: Option<&PublishStageCell>,
    ) -> std::result::Result<UploadReceipt, UploadError> {
        debug!(
            repo = %repo_name,
            path = %local_path.display(),
            attempt = %attempt,
            backend = self.store.backend_name(),
            "preparing repo archive"
        );

        if let Some(stage) = stage {
            stage.set(PublishStage::PreparingArchive);
        }

        let compressed = {
            let local_path = local_path.to_path_buf();
            let archive = self.clone();
            tokio::task::spawn_blocking(move || archive.archive_repo(&local_path)).await
        };
        let archive_bytes = match compressed {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(e)) => {
                if let Some(stage) = stage {
                    stage.set(PublishStage::Refused);
                }
                return Err(UploadError::NotPublished(e.context("compressing repo")));
            }
            Err(e) => {
                if let Some(stage) = stage {
                    stage.set(PublishStage::Refused);
                }
                return Err(UploadError::NotPublished(
                    anyhow::Error::new(e).context("tar task panicked"),
                ));
            }
        };

        self.upload_archive(
            owner_slug,
            repo_name,
            archive_bytes,
            precondition,
            attempt,
            stage,
        )
        .await
    }

    pub(crate) fn archive_repo(&self, local_path: &Path) -> Result<Vec<u8>> {
        #[cfg(test)]
        if let Some(gate) = &self.compress_gate {
            gate.wait();
        }
        compress_repo(local_path)
    }

    pub(crate) async fn upload_archive(
        &self,
        owner_slug: &str,
        repo_name: &str,
        archive_bytes: Vec<u8>,
        precondition: UploadPrecondition,
        attempt: PublishAttemptId,
        stage: Option<&PublishStageCell>,
    ) -> std::result::Result<UploadReceipt, UploadError> {
        let key = Self::repo_key(owner_slug, repo_name);

        // Delegate marking `PutDispatched` to the backend so each store flips
        // the stage only at its true commit boundary (before network send on
        // S3; immediately before `rename` on filesystem storage). Cancellation
        // or timeout before that point remains `PreparingArchive`.
        match self
            .store
            .put_conditional(
                &key,
                Bytes::from(archive_bytes),
                precondition,
                &attempt,
                stage,
            )
            .await
        {
            Ok(receipt) => {
                if let Some(stage) = stage {
                    stage.set(PublishStage::Published {
                        attempt: receipt.attempt.clone(),
                        etag: receipt.etag.clone(),
                    });
                }
                info!(
                    key = %key,
                    attempt = %receipt.attempt,
                    backend = self.store.backend_name(),
                    "uploaded repo archive"
                );
                Ok(receipt)
            }
            Err(err) => {
                if let Some(stage) = stage {
                    if err.proves_not_published() {
                        stage.set(PublishStage::Refused);
                    } else {
                        stage.set(PublishStage::Ambiguous {
                            attempt: attempt.clone(),
                        });
                    }
                }
                Err(err)
            }
        }
    }

    /// Delete a repo archive ONLY while it is still `attempt`'s work.
    pub async fn delete_if_attempt_matches(
        &self,
        owner_slug: &str,
        repo_name: &str,
        attempt: &PublishAttemptId,
    ) -> Result<AttemptDelete> {
        let Some(generation) = self.head_generation(owner_slug, repo_name).await? else {
            return Ok(AttemptDelete::Absent);
        };
        if !generation.belongs_to(attempt) {
            return Ok(AttemptDelete::NotOurs);
        }
        let key = Self::repo_key(owner_slug, repo_name);
        match self
            .store
            .delete_if_match(&key, generation.etag.as_deref())
            .await?
        {
            DeleteOutcome::Deleted => Ok(AttemptDelete::Deleted),
            DeleteOutcome::Absent => Ok(AttemptDelete::Absent),
            DeleteOutcome::PreconditionLost => Ok(AttemptDelete::NotOurs),
        }
    }

    /// Delete only if the object's generation still matches `expected`.
    pub async fn delete_current(
        &self,
        owner_slug: &str,
        repo_name: &str,
        expected: Option<&str>,
    ) -> Result<bool> {
        let Some(generation) = self.head_generation(owner_slug, repo_name).await? else {
            return Ok(false);
        };
        if generation.etag.as_deref() != expected {
            return Ok(false);
        }
        let key = Self::repo_key(owner_slug, repo_name);
        match self
            .store
            .delete_if_match(&key, generation.etag.as_deref())
            .await?
        {
            DeleteOutcome::Deleted => Ok(true),
            DeleteOutcome::Absent => Ok(false),
            DeleteOutcome::PreconditionLost => {
                anyhow::bail!("archive generation moved between head and delete; refusing");
            }
        }
    }

    /// Download a repo archive from storage and extract to local disk.
    pub async fn download(
        &self,
        owner_slug: &str,
        repo_name: &str,
        local_path: &crate::git::repo_store::ValidatedRepoDiskPath,
        swap_authority: Option<Arc<AtomicBool>>,
    ) -> Result<()> {
        self.download_to(
            owner_slug,
            repo_name,
            local_path,
            true,
            swap_authority,
            None,
        )
        .await
        .map(|_| ())
    }

    /// Spool a cancellable GET beside the repo, retaining the downloaded generation.
    pub(crate) async fn download_to_spool(
        &self,
        owner_slug: &str,
        repo_name: &str,
        target: &crate::git::repo_store::ValidatedRepoDiskPath,
    ) -> Result<DownloadedSpool> {
        use tokio::io::AsyncWriteExt;

        let key = Self::repo_key(owner_slug, repo_name);
        let backend = self.store.backend_name();
        debug!(
            key = %key,
            path = %target.as_path().display(),
            backend,
            "downloading repo archive"
        );
        let stall = self.get_stall_timeout;

        let mut stream = self
            .store
            .get_stream(&key, stall)
            .await?
            .with_context(|| format!("{backend} GET {key}: archive not found"))?;

        // Early-out on declared length over ceiling before creating the spool
        // file. Still enforced via running byte count below.
        if stream
            .content_length
            .is_some_and(|len| len > self.max_archive_bytes)
        {
            return Err(ArchiveTooLarge {
                limit: self.max_archive_bytes,
            }
            .into());
        }

        // Stream the body to a spool file beside the repo so memory stays
        // bounded regardless of archive size. File and cleanup guard are
        // created together in one blocking task so cancellation cannot strand
        // the file after dropping the guard.
        let parent = target.parent().context("repo path has no parent")?;
        std::fs::create_dir_all(parent).context("creating parent dir")?;
        let file_name = target
            .file_name()
            .context("repo path has no file name")?
            .to_string_lossy();
        let spool_path = parent.join(format!(
            ".{file_name}.tmp-download.{}",
            uuid::Uuid::new_v4()
        ));
        let (std_file, spool) = tokio::task::spawn_blocking(move || {
            let file =
                std::fs::File::create(&spool_path).context("creating download spool file")?;
            Ok::<_, anyhow::Error>((file, SpoolFile { path: spool_path }))
        })
        .await
        .context("download spool create task panicked")??;
        let mut file = tokio::fs::File::from_std(std_file);
        let mut received = 0u64;
        let mut empty_chunks: u32 = 0;

        loop {
            let chunk = tokio::time::timeout(stall, stream.body.next())
                .await
                .map_err(|_| anyhow::anyhow!("{backend} GET {key}: body stalled for {stall:?}"))?;
            match chunk {
                Some(Ok(bytes)) => {
                    if bytes.is_empty() {
                        empty_chunks += 1;
                        if empty_chunks >= 16 {
                            anyhow::bail!(
                                "{backend} GET {key}: body produced repeated empty chunks with no progress"
                            );
                        }
                        continue;
                    }
                    empty_chunks = 0;
                    let len = bytes.len() as u64;
                    if len > self.max_archive_bytes.saturating_sub(received) {
                        return Err(ArchiveTooLarge {
                            limit: self.max_archive_bytes,
                        }
                        .into());
                    }
                    file.write_all(&bytes)
                        .await
                        .context("writing download spool file")?;
                    received += len;
                }
                Some(Err(e)) => {
                    return Err(
                        anyhow::Error::new(e).context(format!("reading {backend} response body"))
                    );
                }
                None => break,
            }
        }

        file.flush().await.context("flushing download spool file")?;
        drop(file);

        Ok(DownloadedSpool {
            spool,
            etag: stream.etag,
            key,
        })
    }

    /// Stream a repo archive from storage to an on-disk spool file and extract
    /// it, returning the directory that was populated.
    ///
    /// `publish` controls whether the extract is swapped into `target` in place
    /// or unpacked into a throwaway snapshot temp dir under `target`'s parent.
    ///
    /// `hold` is dropped only after the blocking extraction returns, even when
    /// this future is dropped first.
    pub async fn download_to(
        &self,
        owner_slug: &str,
        repo_name: &str,
        target: &crate::git::repo_store::ValidatedRepoDiskPath,
        publish: bool,
        swap_authority: Option<Arc<AtomicBool>>,
        hold: Option<Box<dyn Send>>,
    ) -> Result<DownloadExtract> {
        let downloaded = self
            .download_to_spool(owner_slug, repo_name, target)
            .await?;
        self.extract_spool(downloaded, target, publish, swap_authority, hold)
            .await
    }

    pub(crate) async fn unpack_spool_to_snapshot(
        &self,
        downloaded: DownloadedSpool,
        target: &crate::git::repo_store::ValidatedRepoDiskPath,
    ) -> Result<TempSnapshotDir> {
        match self
            .extract_spool(downloaded, target, false, None, None)
            .await?
        {
            DownloadExtract::Snapshot(dir) => Ok(dir),
            DownloadExtract::Published(_) => unreachable!("snapshot extraction cannot publish"),
        }
    }

    async fn extract_spool(
        &self,
        downloaded: DownloadedSpool,
        target: &crate::git::repo_store::ValidatedRepoDiskPath,
        publish: bool,
        swap_authority: Option<Arc<AtomicBool>>,
        hold: Option<Box<dyn Send>>,
    ) -> Result<DownloadExtract> {
        let DownloadedSpool { spool, key, .. } = downloaded;
        let backend = self.store.backend_name();
        let parent = target.parent().context("repo path has no parent")?;
        let file_name = target
            .file_name()
            .context("repo path has no file name")?
            .to_string_lossy();
        let snapshot_tmp = if publish {
            None
        } else {
            Some(parent.join(format!(
                ".{file_name}.tmp-snapshot.{}",
                uuid::Uuid::new_v4()
            )))
        };

        #[cfg(test)]
        let extract_gate = self.extract_gate.clone();
        let extracted = tokio::task::spawn_blocking({
            let target = target.clone();
            let snapshot_tmp = snapshot_tmp.clone();
            move || -> Result<DownloadExtract> {
                #[cfg(test)]
                if let Some(gate) = extract_gate {
                    gate.wait();
                }
                let result = (|| -> Result<DownloadExtract> {
                    let data = std::io::BufReader::new(
                        std::fs::File::open(&spool.path).context("opening download spool file")?,
                    );
                    if publish {
                        decompress_repo(data, &target, swap_authority.as_ref())?;
                        return Ok(DownloadExtract::Published(()));
                    }
                    let tmp_dir = snapshot_tmp.expect("snapshot path was decided above");
                    std::fs::create_dir_all(&tmp_dir).context("creating temp extract dir")?;
                    let unpack = (|| -> Result<()> {
                        let decoder = zstd::stream::Decoder::new(data)?;
                        let mut archive = tar::Archive::new(decoder);
                        archive.unpack(&tmp_dir).context("unpacking tar.zst")?;
                        Ok(())
                    })();
                    if let Err(e) = unpack {
                        let _ = std::fs::remove_dir_all(&tmp_dir);
                        return Err(e);
                    }
                    Ok(DownloadExtract::Snapshot(TempSnapshotDir { path: tmp_dir }))
                })();
                // Release spool, then caller hold, only after extraction returns.
                drop(spool);
                drop(hold);
                result
            }
        })
        .await
        .context("extract task panicked")?
        .context("extracting repo")?;

        info!(
            key = %key,
            path = %target.as_path().display(),
            backend,
            "downloaded repo archive"
        );
        Ok(extracted)
    }
}

/// Compress a bare repo directory into a tar.zst byte vector.
pub(crate) fn compress_repo(repo_path: &Path) -> Result<Vec<u8>> {
    let buf = Vec::new();
    let encoder = zstd::stream::Encoder::new(buf, 3)?;
    let mut tar = tar::Builder::new(encoder);

    tar.append_dir_all(".", repo_path)
        .context("building tar archive")?;

    let encoder = tar.into_inner().context("finishing tar")?;
    let compressed = encoder.finish().context("finishing zstd")?;
    Ok(compressed)
}

/// Per-repo-path lock serializing the publish (swap-into-place) step of
/// `decompress_repo`.
pub(crate) fn publish_lock(local_path: &Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let locks = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = locks.lock().expect("publish lock map poisoned");
    map.entry(local_path.to_path_buf())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

/// Owns a snapshot temp dir from extraction through handoff to `RepoSnapshot`.
pub struct TempSnapshotDir {
    path: PathBuf,
}

impl TempSnapshotDir {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn disarm(self) {
        std::mem::forget(self);
    }

    pub(crate) fn into_repo_snapshot(self) -> crate::git::repo_store::RepoSnapshot {
        let path = self.path.clone();
        std::mem::forget(self);
        crate::git::repo_store::RepoSnapshot::from_owned_path(path)
    }
}

impl Drop for TempSnapshotDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A downloaded archive spool file paired with the ETag returned by GET.
pub(crate) struct DownloadedSpool {
    spool: SpoolFile,
    pub(crate) etag: Option<String>,
    key: String,
}

/// A download's on-disk copy of the archive body, removed when dropped.
struct SpoolFile {
    path: PathBuf,
}

impl Drop for SpoolFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// What [`RepoArchive::download_to`] produced.
pub enum DownloadExtract {
    /// Published into the validated live repo path.
    Published(()),
    /// Unpacked into a throwaway temp dir that cleans up on drop until adopted.
    Snapshot(TempSnapshotDir),
}

/// Decompress a tar.zst stream into a local directory atomically.
fn decompress_repo(
    data: impl std::io::Read,
    local_path: &crate::git::repo_store::ValidatedRepoDiskPath,
    swap_authority: Option<&Arc<AtomicBool>>,
) -> Result<()> {
    let live = local_path.as_path();
    let parent = live.parent().context("repo path has no parent")?;
    std::fs::create_dir_all(parent).context("creating parent dir")?;

    let file_name = live
        .file_name()
        .context("repo path has no file name")?
        .to_string_lossy();
    let tmp_dir = parent.join(format!(".{file_name}.tmp-extract.{}", uuid::Uuid::new_v4()));

    std::fs::create_dir_all(&tmp_dir).context("creating temp extract dir")?;

    let unpack = (|| -> Result<()> {
        let decoder = zstd::stream::Decoder::new(data)?;
        let mut archive = tar::Archive::new(decoder);
        archive.unpack(&tmp_dir).context("unpacking tar.zst")?;
        Ok(())
    })();
    if let Err(e) = unpack {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(e);
    }

    // Swap through the validated-path helper so CodeQL sees the path barrier
    // before the remove/rename sink (`rust/path-injection`).
    crate::git::repo_store::swap_extracted_into_validated_repo(
        local_path,
        &tmp_dir,
        swap_authority,
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::repo_store::validated_repo_disk_path;
    use crate::storage::fs::FsBlobStore;

    #[tokio::test]
    async fn repo_archive_round_trips_over_fs_blob_store() {
        let store_dir = tempfile::tempdir().unwrap();
        let repos_dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FsBlobStore::new(store_dir.path()).unwrap());
        let archive = RepoArchive::new(store, DEFAULT_MAX_ARCHIVE_BYTES, Duration::from_secs(30));
        assert_eq!(archive.backend_name(), "fs");

        let owner_did = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
        let owner_slug = owner_did.replace([':', '/'], "_");
        let repo_name = "demo";
        let repo_path = validated_repo_disk_path(repos_dir.path(), owner_did, repo_name).unwrap();
        std::fs::create_dir_all(repo_path.as_path()).unwrap();
        std::fs::write(repo_path.as_path().join("HEAD"), b"ref: refs/heads/main\n").unwrap();

        assert!(!archive.exists(&owner_slug, repo_name).await.unwrap());

        let stage = PublishStageCell::new();
        let attempt1 = PublishAttemptId::from_owned("att-1");
        let r1 = archive
            .upload_tracked(
                &owner_slug,
                repo_name,
                repo_path.as_path(),
                UploadPrecondition::IfAbsent,
                attempt1.clone(),
                Some(&stage),
            )
            .await
            .unwrap();
        assert!(matches!(stage.get(), PublishStage::Published { .. }));
        assert!(archive.exists(&owner_slug, repo_name).await.unwrap());
        assert!(archive
            .attempt_landed(&owner_slug, repo_name, &attempt1)
            .await
            .unwrap());
        let e1 = r1.etag.clone().unwrap();

        // Remove local repo and stream-download back from FsBlobStore.
        std::fs::remove_dir_all(repo_path.as_path()).unwrap();
        assert!(!repo_path.exists());
        archive
            .download(&owner_slug, repo_name, &repo_path, None)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(repo_path.as_path().join("HEAD")).unwrap(),
            "ref: refs/heads/main\n"
        );

        // Conditional upload of IDENTICAL bytes still produces a new ETag so
        // attempt1 cannot delete or overwrite attempt2.
        let attempt2 = PublishAttemptId::from_owned("att-2");
        let r2 = archive
            .upload_tracked(
                &owner_slug,
                repo_name,
                repo_path.as_path(),
                UploadPrecondition::IfMatch(e1.clone()),
                attempt2.clone(),
                None,
            )
            .await
            .unwrap();
        let e2 = r2.etag.unwrap();
        assert_ne!(e1, e2);

        let err = archive
            .upload_tracked(
                &owner_slug,
                repo_name,
                repo_path.as_path(),
                UploadPrecondition::IfMatch(e1.clone()),
                PublishAttemptId::from_owned("att-stale"),
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, UploadError::PreconditionLost { status: 412 }));

        assert_eq!(
            archive
                .delete_if_attempt_matches(&owner_slug, repo_name, &attempt1)
                .await
                .unwrap(),
            AttemptDelete::NotOurs
        );
        assert_eq!(
            archive
                .delete_if_attempt_matches(&owner_slug, repo_name, &attempt2)
                .await
                .unwrap(),
            AttemptDelete::Deleted
        );
        assert!(!archive.exists(&owner_slug, repo_name).await.unwrap());
    }

    #[sqlx::test]
    async fn repo_store_end_to_end_persists_and_restores_via_fs_blob_store(pool: sqlx::PgPool) {
        let store_dir = tempfile::tempdir().unwrap();
        let repos_dir = tempfile::tempdir().unwrap();
        let fs_store = Arc::new(FsBlobStore::new(store_dir.path()).unwrap());
        let archive =
            RepoArchive::new(fs_store, DEFAULT_MAX_ARCHIVE_BYTES, Duration::from_secs(30));
        let repo_store = crate::git::repo_store::RepoStore::for_testing_with_tigris(
            repos_dir.path().to_path_buf(),
            pool,
            archive.clone(),
        );

        let owner_did = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
        let owner_slug = owner_did.replace([':', '/'], "_");
        let repo_name = "fs-e2e";

        let guard = repo_store
            .acquire_write(owner_did, repo_name)
            .await
            .expect("acquire_write");
        let live_path = guard.path().to_path_buf();
        crate::git::store::init_bare(&live_path).expect("init_bare");
        std::fs::write(live_path.join("description"), b"persisted via fs backend\n").unwrap();
        let outcome = guard.release(true).await;
        assert_eq!(
            outcome,
            crate::git::repo_store::ReleaseOutcome::Released,
            "release must confirm publication to FsBlobStore"
        );
        assert!(archive.exists(&owner_slug, repo_name).await.unwrap());

        std::fs::remove_dir_all(&live_path).unwrap();
        assert!(!live_path.exists());
        let restored = repo_store
            .acquire(owner_did, repo_name)
            .await
            .expect("acquire cold cache from fs backend");
        assert_eq!(restored, live_path);
        assert_eq!(
            std::fs::read_to_string(restored.join("description")).unwrap(),
            "persisted via fs backend\n"
        );

        let snap = repo_store
            .read_snapshot(owner_did, repo_name)
            .await
            .expect("read_snapshot");
        assert_eq!(
            std::fs::read_to_string(snap.path().join("description")).unwrap(),
            "persisted via fs backend\n"
        );
    }
}

#[cfg(all(test, feature = "s3"))]
mod download_spool_tests {
    use super::*;

    // ---- Streaming download: the archive body goes to a spool file, not RAM ----

    use std::sync::atomic::Ordering;
    use std::time::Duration;

    /// How a test GET serves the archive body.
    #[derive(Clone)]
    enum BodyPlan {
        /// The whole archive at once.
        Whole,
        /// The first half, then nothing until `release` is notified, then the rest.
        HalfThenGate(Arc<tokio::sync::Notify>),
        /// The first half, then the body never makes progress again.
        HalfThenStall,
        /// The archive split into `chunks` pieces, one every `every`.
        Drip { chunks: usize, every: Duration },
        /// Endless zero-length data chunks: no progress, never ends.
        EmptyForever,
    }

    /// An in-process HTTP server answering every GET with `archive` per `plan`.
    async fn serve_archive(
        archive: Vec<u8>,
        plan: BodyPlan,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use axum::response::IntoResponse;
        let archive = Arc::new(archive);
        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any(move |method: axum::http::Method| {
                let archive = archive.clone();
                let plan = plan.clone();
                async move {
                    if method != axum::http::Method::GET {
                        return axum::http::StatusCode::OK.into_response();
                    }
                    let bytes = bytes::Bytes::from(archive.as_ref().clone());
                    let half = bytes.len() / 2;
                    let body = match plan {
                        BodyPlan::Whole => axum::body::Body::from(bytes),
                        BodyPlan::HalfThenGate(release) => {
                            let first = bytes.slice(..half);
                            let rest = bytes.slice(half..);
                            let stream = futures::stream::unfold(0u8, move |step| {
                                let (first, rest, release) =
                                    (first.clone(), rest.clone(), release.clone());
                                async move {
                                    match step {
                                        0 => Some((Ok::<_, std::io::Error>(first), 1)),
                                        1 => {
                                            release.notified().await;
                                            Some((Ok(rest), 2))
                                        }
                                        _ => None,
                                    }
                                }
                            });
                            axum::body::Body::from_stream(stream)
                        }
                        BodyPlan::HalfThenStall => {
                            let first = bytes.slice(..half);
                            let stream = futures::stream::unfold(0u8, move |step| {
                                let first = first.clone();
                                async move {
                                    if step == 0 {
                                        Some((Ok::<_, std::io::Error>(first), 1))
                                    } else {
                                        std::future::pending::<()>().await;
                                        None
                                    }
                                }
                            });
                            axum::body::Body::from_stream(stream)
                        }
                        BodyPlan::Drip { chunks, every } => {
                            let size = bytes.len().div_ceil(chunks);
                            let stream = futures::stream::unfold(0usize, move |at| {
                                let bytes = bytes.clone();
                                async move {
                                    if at >= bytes.len() {
                                        return None;
                                    }
                                    tokio::time::sleep(every).await;
                                    let end = (at + size).min(bytes.len());
                                    Some((Ok::<_, std::io::Error>(bytes.slice(at..end)), end))
                                }
                            });
                            axum::body::Body::from_stream(stream)
                        }
                        BodyPlan::EmptyForever => {
                            let stream = futures::stream::unfold((), move |_| async move {
                                // Yield an empty data chunk. This makes no progress but
                                // also never ends and never hits the stall timer on its own.
                                // Yield to the runtime so the client/stall timeout can run.
                                tokio::task::yield_now().await;
                                Some((Ok::<_, std::io::Error>(bytes::Bytes::new()), ()))
                            });
                            axum::body::Body::from_stream(stream)
                        }
                    };
                    (axum::http::StatusCode::OK, body).into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (endpoint, server)
    }

    /// A bare-repo-shaped tree carrying `payload` bytes, compressed the way an
    /// upload stores it.
    fn archive_with_payload(payload: &[u8]) -> Vec<u8> {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("objects/info")).unwrap();
        std::fs::create_dir_all(dir.path().join("refs/heads")).unwrap();
        std::fs::write(dir.path().join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(dir.path().join("PAYLOAD"), payload).unwrap();
        compress_repo(dir.path()).unwrap()
    }

    /// Bytes that do not compress, so the archive is about as large as `len`.
    fn incompressible(len: usize) -> Vec<u8> {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    fn entries_named(dir: &Path, marker: &str) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.to_string_lossy().contains(marker))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Poll until a nonempty spool file for the download exists under `dir`.
    async fn wait_for_spool(dir: &Path) -> bool {
        for _ in 0..200 {
            let found = entries_named(dir, ".tmp-download.")
                .into_iter()
                .any(|p| std::fs::metadata(&p).map(|m| m.len() > 0).unwrap_or(false));
            if found {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    fn snapshot_target(repos: &Path) -> crate::git::repo_store::ValidatedRepoDiskPath {
        crate::git::repo_store::validated_repo_disk_path(repos, "did:key:z6MkSpool", "spool")
            .expect("test repo path must validate")
    }

    /// The body is written to disk as it arrives: while half of it has been sent
    /// and the rest is held back, a nonempty spool file already exists beside
    /// the repo. Buffering the body in memory leaves nothing on disk until the
    /// whole of it has arrived.
    #[tokio::test]
    async fn download_spools_the_body_to_disk_as_it_arrives() {
        let release = Arc::new(tokio::sync::Notify::new());
        let archive = archive_with_payload(&incompressible(256 * 1024));
        let (endpoint, server) =
            serve_archive(archive, BodyPlan::HalfThenGate(release.clone())).await;
        let repos = tempfile::TempDir::new().unwrap();
        let target = snapshot_target(repos.path());
        let parent = target.parent().unwrap().to_path_buf();
        let client = RepoArchive::for_testing_s3_endpoint("b", &endpoint);

        let task = tokio::spawn(async move {
            client
                .download_to("owner", "spool", &target, false, None, None)
                .await
        });
        let spooled = wait_for_spool(&parent).await;
        release.notify_one();
        let out = task
            .await
            .unwrap()
            .expect("the download completes once released");
        drop(out);
        server.abort();
        assert!(
            spooled,
            "half the body was sent and the rest held back, yet no nonempty spool file \
             existed: the body is being buffered in memory instead of streamed to disk"
        );
    }

    /// A download whose future is dropped mid-body leaves no spool behind.
    #[tokio::test]
    async fn a_cancelled_download_leaves_no_spool_file() {
        let release = Arc::new(tokio::sync::Notify::new());
        let archive = archive_with_payload(&incompressible(256 * 1024));
        let (endpoint, server) =
            serve_archive(archive, BodyPlan::HalfThenGate(release.clone())).await;
        let repos = tempfile::TempDir::new().unwrap();
        let target = snapshot_target(repos.path());
        let parent = target.parent().unwrap().to_path_buf();
        let client = RepoArchive::for_testing_s3_endpoint("b", &endpoint);

        let task = tokio::spawn(async move {
            client
                .download_to("owner", "spool", &target, false, None, None)
                .await
        });
        assert!(
            wait_for_spool(&parent).await,
            "the spool never appeared, so cancellation cleanup cannot be observed"
        );
        task.abort();
        let _ = task.await;
        server.abort();
        assert!(
            entries_named(&parent, ".tmp-download.").is_empty(),
            "a download cancelled mid-body left its spool file on disk"
        );
    }

    /// A chunked stream carries no dependable declared length, so the byte
    /// ceiling is enforced by the running count as the body is spooled. The
    /// exactly-at-cap control proves the boundary itself is inclusive.
    #[tokio::test]
    async fn an_oversized_archive_is_rejected_while_streaming_without_extraction() {
        let payload = incompressible(256 * 1024);
        let archive = archive_with_payload(&payload);
        let archive_len = archive.len() as u64;
        let (endpoint, server) = serve_archive(
            archive,
            BodyPlan::Drip {
                chunks: 9,
                every: Duration::from_millis(1),
            },
        )
        .await;
        let repos = tempfile::TempDir::new().unwrap();
        let target = snapshot_target(repos.path());
        let parent = target.parent().unwrap().to_path_buf();

        let over_cap = archive_len - 1;
        let client =
            RepoArchive::for_testing_s3_endpoint("b", &endpoint).with_max_archive_bytes(over_cap);
        let err = client
            .download_to("owner", "spool", &target, true, None, None)
            .await
            .err()
            .expect("an archive over the byte ceiling must be rejected before extraction");
        let typed = err
            .downcast_ref::<ArchiveTooLarge>()
            .expect("the rejection must be the typed archive-size error");
        assert_eq!(typed.limit, over_cap);
        assert!(
            err.to_string().contains(&over_cap.to_string()),
            "the error must name the byte ceiling: {err}"
        );
        assert!(
            !target.exists(),
            "an over-cap archive must not install a target tree"
        );
        assert!(
            entries_named(&parent, ".tmp-download.").is_empty(),
            "an over-cap download left its partial spool file"
        );
        assert!(
            entries_named(&parent, ".tmp-extract.").is_empty(),
            "an over-cap download reached extraction"
        );

        let exact = RepoArchive::for_testing_s3_endpoint("b", &endpoint)
            .with_max_archive_bytes(archive_len);
        exact
            .download_to("owner", "spool", &target, true, None, None)
            .await
            .expect("an archive exactly at the byte ceiling downloads and extracts");
        server.abort();
        assert_eq!(std::fs::read(target.join("PAYLOAD")).unwrap(), payload);
    }

    /// A body that is not a valid archive fails the download and leaves neither
    /// the spool nor a half-unpacked extract dir behind.
    #[tokio::test]
    async fn a_corrupt_archive_leaves_no_spool_or_extract_dir() {
        let (endpoint, server) =
            serve_archive(b"not a zstd archive".repeat(64), BodyPlan::Whole).await;
        let repos = tempfile::TempDir::new().unwrap();
        let target = snapshot_target(repos.path());
        let parent = target.parent().unwrap().to_path_buf();
        let client = RepoArchive::for_testing_s3_endpoint("b", &endpoint);

        let out = client.download("owner", "spool", &target, None).await;
        server.abort();
        assert!(out.is_err(), "a corrupt archive must fail the download");
        assert!(
            entries_named(&parent, ".tmp-download.").is_empty(),
            "a failed extract left its spool file"
        );
        assert!(
            entries_named(&parent, ".tmp-extract.").is_empty(),
            "a failed extract left its temp dir"
        );
        assert!(
            !target.exists(),
            "a failed extract must not install anything"
        );
    }

    /// A multi-megabyte archive survives the spool round trip byte for byte.
    #[tokio::test]
    async fn a_large_archive_round_trips_through_the_spool() {
        let payload = incompressible(4 * 1024 * 1024);
        let archive = archive_with_payload(&payload);
        let (endpoint, server) = serve_archive(archive, BodyPlan::Whole).await;
        let repos = tempfile::TempDir::new().unwrap();
        let target = snapshot_target(repos.path());
        let client = RepoArchive::for_testing_s3_endpoint("b", &endpoint);

        client
            .download("owner", "spool", &target, None)
            .await
            .expect("the archive downloads and installs");
        server.abort();
        assert_eq!(
            std::fs::read(target.join("PAYLOAD")).unwrap(),
            payload,
            "the installed tree must match the archived bytes exactly"
        );
        assert!(entries_named(target.parent().unwrap(), ".tmp-download.").is_empty());
    }

    /// A value handed to `download_to` as the hold is released only once the
    /// blocking extraction has installed the tree, not when the async layer
    /// hands off. That is what lets a caller's lock outlive the caller's future.
    #[tokio::test]
    async fn the_hold_is_released_only_after_extraction_installs_the_tree() {
        struct Probe {
            live: PathBuf,
            installed_at_drop: Arc<AtomicBool>,
            dropped: Arc<AtomicBool>,
        }
        impl Drop for Probe {
            fn drop(&mut self) {
                self.installed_at_drop
                    .store(self.live.join("HEAD").exists(), Ordering::SeqCst);
                self.dropped.store(true, Ordering::SeqCst);
            }
        }

        let archive = archive_with_payload(b"hold");
        let (endpoint, server) = serve_archive(archive, BodyPlan::Whole).await;
        let repos = tempfile::TempDir::new().unwrap();
        let target = snapshot_target(repos.path());
        let installed_at_drop = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let probe = Probe {
            live: target.as_path().to_path_buf(),
            installed_at_drop: installed_at_drop.clone(),
            dropped: dropped.clone(),
        };
        let client = RepoArchive::for_testing_s3_endpoint("b", &endpoint);

        client
            .download_to("owner", "spool", &target, true, None, Some(Box::new(probe)))
            .await
            .expect("the archive downloads and installs");
        server.abort();
        assert!(
            dropped.load(Ordering::SeqCst),
            "the hold was never released"
        );
        assert!(
            installed_at_drop.load(Ordering::SeqCst),
            "the hold was released before extraction installed the tree"
        );
    }

    /// A GET whose body stops making progress is abandoned after the stall bound,
    /// and leaves no spool behind.
    #[tokio::test]
    async fn a_stalled_body_is_abandoned_after_the_stall_bound() {
        let archive = archive_with_payload(&incompressible(256 * 1024));
        let (endpoint, server) = serve_archive(archive, BodyPlan::HalfThenStall).await;
        let repos = tempfile::TempDir::new().unwrap();
        let target = snapshot_target(repos.path());
        let parent = target.parent().unwrap().to_path_buf();
        let client = RepoArchive::for_testing_s3_endpoint("b", &endpoint)
            .with_get_stall_timeout(Duration::from_millis(300));

        let out = tokio::time::timeout(
            Duration::from_secs(5),
            client.download("owner", "spool", &target, None),
        )
        .await;
        server.abort();
        let out = out.expect("a stalled body must be abandoned well inside 5s");
        assert!(out.is_err(), "a stalled body must fail the download");
        assert!(
            entries_named(&parent, ".tmp-download.").is_empty(),
            "an abandoned download left its spool file"
        );
    }

    /// A GET that never answers at all is abandoned after the stall bound too:
    /// the wait for the response is bounded, not only the wait for each chunk.
    #[tokio::test]
    async fn a_get_that_never_answers_is_abandoned_after_the_stall_bound() {
        use axum::response::IntoResponse;
        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any(|| async {
                std::future::pending::<()>().await;
                axum::http::StatusCode::OK.into_response()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let repos = tempfile::TempDir::new().unwrap();
        let target = snapshot_target(repos.path());
        let client = RepoArchive::for_testing_s3_endpoint("b", &endpoint)
            .with_get_stall_timeout(Duration::from_millis(300));

        let out = tokio::time::timeout(
            Duration::from_secs(5),
            client.download("owner", "spool", &target, None),
        )
        .await;
        server.abort();
        let out = out.expect("a GET that never answered must be given up on well inside 5s");
        assert!(out.is_err(), "an unanswered GET must fail the download");
    }

    /// A zero-length chunk makes no progress. Endless empty chunks must not spin
    /// the spool loop or hold the cold-download lock forever.
    #[tokio::test]
    async fn endless_empty_chunks_are_abandoned_as_stalled() {
        let archive = archive_with_payload(b"payload");
        let (endpoint, server) = serve_archive(archive, BodyPlan::EmptyForever).await;
        let repos = tempfile::TempDir::new().unwrap();
        let target = snapshot_target(repos.path());
        let parent = target.parent().unwrap().to_path_buf();
        let client = RepoArchive::for_testing_s3_endpoint("b", &endpoint)
            .with_get_stall_timeout(Duration::from_millis(300));

        let out = tokio::time::timeout(
            Duration::from_secs(5),
            client.download("owner", "spool", &target, None),
        )
        .await;
        server.abort();
        let out = out.expect("endless empty chunks must be abandoned well inside 5s");
        assert!(out.is_err(), "endless empty chunks must fail the download");
        assert!(
            entries_named(&parent, ".tmp-download.").is_empty(),
            "an abandoned empty-chunk download left its spool file"
        );
        assert!(
            !target.exists(),
            "an abandoned empty-chunk download must not install a tree"
        );
    }

    /// The configured stall timeout is the bound used for GET progress, so an
    /// operator-set acquire timeout above the default is honored.
    #[tokio::test]
    async fn a_configured_stall_timeout_above_default_is_honored() {
        let archive = archive_with_payload(&incompressible(64 * 1024));
        // Pause longer than the old default would be comfortable in this test
        // harness, but within the configured stall timeout: 800ms gap, 1500ms bound.
        let release = Arc::new(tokio::sync::Notify::new());
        let (endpoint, server) =
            serve_archive(archive, BodyPlan::HalfThenGate(release.clone())).await;
        let repos = tempfile::TempDir::new().unwrap();
        let target = snapshot_target(repos.path());
        let client = RepoArchive::for_testing_s3_endpoint("b", &endpoint)
            .with_get_stall_timeout(Duration::from_millis(1500));

        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(800)).await;
            release.notify_one();
        });
        let out = client.download("owner", "spool", &target, None).await;
        let _ = releaser.await;
        server.abort();
        out.expect("a body that resumes within the configured stall timeout must complete");
        assert!(target.join("HEAD").exists());
    }

    /// The stall bound limits time WITHOUT PROGRESS, not total time: a body that
    /// keeps arriving completes even though it takes several stall bounds.
    #[tokio::test]
    async fn a_slow_but_progressing_body_is_not_cut_off() {
        let archive = archive_with_payload(&incompressible(64 * 1024));
        let (endpoint, server) = serve_archive(
            archive,
            BodyPlan::Drip {
                chunks: 15,
                every: Duration::from_millis(100),
            },
        )
        .await;
        let repos = tempfile::TempDir::new().unwrap();
        let target = snapshot_target(repos.path());
        let client = RepoArchive::for_testing_s3_endpoint("b", &endpoint)
            .with_get_stall_timeout(Duration::from_millis(300));

        let out = client.download("owner", "spool", &target, None).await;
        server.abort();
        out.expect("a body that keeps making progress must not be abandoned");
        assert!(target.join("HEAD").exists());
    }
}
