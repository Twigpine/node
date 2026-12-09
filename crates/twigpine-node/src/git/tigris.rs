//! Tigris (S3-compatible) storage client for git bare repos.
//!
//! Repos are stored as `repos/v1/{owner_slug}/{repo_name}.tar.zst` — a
//! zstd-compressed tar archive of the bare repo directory.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Context, Result};
use aws_sdk_s3::Client as S3Client;
use tracing::{debug, info, warn};

// The publication vocabulary lives in `git::publish`, which carries no
// object-storage types, and is re-exported here so existing `git::tigris::…`
// imports keep resolving. #79 deletes this file; `git::publish` is what survives
// the swap, and the only backend-aware code below is `classify_dispatch`.
pub use super::publish::{
    DispatchKnowledge, PublishAttemptId, PublishStage, PublishStageCell, StoredGeneration,
    UploadError, UploadPrecondition, UploadReceipt, ATTEMPT_METADATA_KEY,
};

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

/// THE ONLY BACKEND-AWARE CLASSIFIER in the publish path.
///
/// It answers one question: does this failure PROVE the request never committed?
/// Anything short of proof is [`DispatchKnowledge::MaybeSent`], because the
/// caller's next move on a definite failure is destructive (delete the object,
/// drop the only local clone, invalidate the cache) and being wrong there
/// destroys published state.
///
/// - An HTTP status means the server answered. A 4xx is a refusal it took
///   BEFORE storing anything, so it proves non-publication. A 5xx does not: the
///   store can commit and then fail to report it.
/// - No status at all means no response was read. Only a construction failure
///   proves the request never left; Smithy's timeout, dispatch and response
///   errors all allow that the bytes arrived and committed while the answer was
///   lost, corrupted, or never parsed.
/// - `SdkError` is `#[non_exhaustive]`, so the fallback arm must be the CAUTIOUS
///   one. A future variant defaulting to "definitely failed" would silently
///   re-open exactly the class this closes.
///
/// #79 replaces `tigris.rs` with a `BlobStore` layer; this function is the piece
/// each backend reimplements, and nothing above it changes.
fn classify_put_failure<E, R>(
    err: &aws_sdk_s3::error::SdkError<E, R>,
    status: Option<u16>,
) -> DispatchKnowledge {
    if let Some(status) = status {
        return if (400..500).contains(&status) {
            DispatchKnowledge::NeverSent
        } else {
            DispatchKnowledge::MaybeSent
        };
    }
    match err {
        aws_sdk_s3::error::SdkError::ConstructionFailure(_) => DispatchKnowledge::NeverSent,
        _ => DispatchKnowledge::MaybeSent,
    }
}

/// Default compressed-archive byte ceiling, used when the operator does not set
/// one. Kept independent of the per-push pack ceiling: a repo accumulated over
/// many pushes can be larger than any one push.
pub const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 2_147_483_648;

/// The compressed archive exceeded the configured byte ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("compressed tigris archive exceeds the configured byte ceiling of {limit} bytes")]
pub struct ArchiveTooLarge {
    /// The configured compressed-archive byte ceiling.
    pub limit: u64,
}

/// Wrapper around the S3 client with the configured bucket.
#[derive(Clone)]
pub struct TigrisClient {
    s3: S3Client,
    bucket: String,
    /// Compressed-archive byte ceiling enforced while a download is spooled.
    max_archive_bytes: u64,
    /// How long an archive GET may go without progress (no response yet, or no
    /// new body chunk) before it is abandoned as stalled.
    get_stall_timeout: std::time::Duration,
    /// Test-only seam: when set, the blocking compression inside `upload_tracked`
    /// parks on this barrier. That is the ONLY window in which a publish attempt
    /// can be cancelled with `PublishStage::PreparingArchive` still holding, and
    /// it is unreachable from outside without a seam because compression of a
    /// test-sized repo finishes in microseconds.
    #[cfg(test)]
    compress_gate: Option<Arc<BlockingGate>>,
    /// Test-only seam: when set, the blocking extraction inside `download_to`
    /// parks here before unpacking, so a test can cancel a caller while its
    /// extraction is still running.
    #[cfg(test)]
    extract_gate: Option<Arc<BlockingGate>>,
}

/// A gate a BLOCKING thread parks on until a test opens it.
///
/// A condvar rather than a held `MutexGuard`: the test's assertions run while the
/// gate is shut, and holding a `std::sync::MutexGuard` across those awaits is
/// both a lint violation and a real hazard. Here the test owns no guard at all —
/// it flips a flag and notifies.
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

    pub(crate) async fn wait_until_entered(&self) {
        self.entered.notified().await;
    }

    /// Let every parked compression through. Call this at teardown so the
    /// blocking thread is not stranded for the life of the process.
    pub fn open(&self) {
        *self.open.lock().expect("compression gate poisoned") = true;
        self.opened.notify_all();
    }
}

impl TigrisClient {
    /// Create a new client. Uses AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, and
    /// AWS_ENDPOINT_URL_S3 env vars, all set automatically by Fly for Tigris buckets.
    pub async fn new(
        bucket: &str,
        max_archive_bytes: u64,
        get_stall_timeout: std::time::Duration,
    ) -> Result<Self> {
        let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
        let s3 = S3Client::new(&config);
        info!(bucket = %bucket, "tigris storage client initialized");
        Ok(Self {
            s3,
            bucket: bucket.to_string(),
            max_archive_bytes,
            get_stall_timeout,
            #[cfg(test)]
            compress_gate: None,
            #[cfg(test)]
            extract_gate: None,
        })
    }

    /// Build a client pointed at an arbitrary endpoint, for tests.
    ///
    /// The production constructor reads the endpoint and credentials from the
    /// environment, which a test cannot steer without mutating process-global
    /// state. This takes both explicitly so a test can aim the client at a
    /// closed port and get a prompt transport error out of `exists()`.
    ///
    /// `RetryConfig::disabled()` is load-bearing, not tidiness: the SDK's default
    /// policy retries a connection refusal with backoff, which turns each failing
    /// call into seconds of waiting.
    #[cfg(test)]
    pub fn for_testing_with_endpoint(bucket: &str, endpoint: &str) -> Self {
        use aws_sdk_s3::config::{retry::RetryConfig, Credentials, Region};

        let config = aws_sdk_s3::config::Config::builder()
            .endpoint_url(endpoint)
            .credentials_provider(Credentials::new("test", "test", None, None, "test"))
            .region(Region::new("auto"))
            .retry_config(RetryConfig::disabled())
            .behavior_version_latest()
            .build();
        Self {
            s3: S3Client::from_conf(config),
            bucket: bucket.to_string(),
            max_archive_bytes: DEFAULT_MAX_ARCHIVE_BYTES,
            get_stall_timeout: std::time::Duration::from_secs(30),
            compress_gate: None,
            extract_gate: None,
        }
    }

    /// Test-only: enforce `limit` as the compressed-archive byte ceiling.
    #[cfg(test)]
    pub fn with_max_archive_bytes(mut self, limit: u64) -> Self {
        self.max_archive_bytes = limit;
        self
    }

    /// Test-only: park this client's blocking extraction on `gate` until the
    /// holder opens it.
    #[cfg(test)]
    pub fn with_extract_gate(mut self, gate: Arc<BlockingGate>) -> Self {
        self.extract_gate = Some(gate);
        self
    }

    /// Test-only: abandon an archive GET after `limit` without progress, so a
    /// stall test does not wait out the production bound.
    #[cfg(test)]
    pub fn with_get_stall_timeout(mut self, limit: std::time::Duration) -> Self {
        self.get_stall_timeout = limit;
        self
    }

    /// Test-only: park this client's blocking compression on `gate` until the
    /// holder releases it, so a cancellation can be aimed at
    /// [`PublishStage::PreparingArchive`] rather than at the PUT.
    #[cfg(test)]
    pub fn with_compress_gate(mut self, gate: Arc<BlockingGate>) -> Self {
        self.compress_gate = Some(gate);
        self
    }

    /// S3 key for a given repo: `repos/v1/{owner_slug}/{repo_name}.tar.zst`
    fn repo_key(owner_slug: &str, repo_name: &str) -> String {
        format!("repos/v1/{owner_slug}/{repo_name}.tar.zst")
    }

    /// Like `exists`, returning `Ok(None)` on 404 and `Ok(Some(etag))` on 200
    /// without failing when a minimal mock omits the `ETag` header.
    pub(crate) async fn head_exists_and_etag(
        &self,
        owner_slug: &str,
        repo_name: &str,
    ) -> Result<Option<Option<String>>> {
        let key = Self::repo_key(owner_slug, repo_name);
        match self
            .s3
            .head_object()
            .bucket(&self.bucket)
            .key(&key)
            .send()
            .await
        {
            Ok(out) => Ok(Some(out.e_tag().map(str::to_string))),
            Err(e) => {
                if e.as_service_error().is_some_and(|e| e.is_not_found()) {
                    Ok(None)
                } else {
                    Err(anyhow::anyhow!("tigris HEAD {key}: {e}"))
                }
            }
        }
    }

    /// Check if a repo archive exists in Tigris.
    pub async fn exists(&self, owner_slug: &str, repo_name: &str) -> Result<bool> {
        let key = Self::repo_key(owner_slug, repo_name);
        match self
            .s3
            .head_object()
            .bucket(&self.bucket)
            .key(&key)
            .send()
            .await
        {
            Ok(_) => Ok(true),
            Err(e) => {
                if e.as_service_error().is_some_and(|e| e.is_not_found()) {
                    Ok(false)
                } else {
                    Err(anyhow::anyhow!("tigris HEAD {key}: {e}"))
                }
            }
        }
    }

    /// Read the ETag of a repo archive, or `None` when nothing is stored under
    /// the key. The ETag identifies the generation a later conditional upload
    /// can fence itself on.
    ///
    /// Separate from `exists` rather than folded into it: `exists` has callers
    /// that only want the boolean, and widening its return type would churn
    /// every one of them for no benefit.
    pub async fn head_etag(&self, owner_slug: &str, repo_name: &str) -> Result<Option<String>> {
        Ok(self
            .head_generation(owner_slug, repo_name)
            .await?
            .map(|g| g.etag)
            .unwrap_or(None))
    }

    /// The full stored generation: the ETag AND the attempt that published it.
    ///
    /// The attempt half is what makes a lost response recoverable. An ETag alone
    /// answers "has the generation moved", which every writer sees the same way;
    /// the attempt id answers "are the published bytes MINE", which is the
    /// question a client whose PUT response vanished actually needs answered.
    pub async fn head_generation(
        &self,
        owner_slug: &str,
        repo_name: &str,
    ) -> Result<Option<StoredGeneration>> {
        let key = Self::repo_key(owner_slug, repo_name);
        match self
            .s3
            .head_object()
            .bucket(&self.bucket)
            .key(&key)
            .send()
            .await
        {
            Ok(out) => {
                let etag = out
                    .e_tag()
                    .context(format!("tigris HEAD {key}: hit carried no ETag"))?
                    .to_string();
                let attempt = out
                    .metadata()
                    .and_then(|m| m.get(ATTEMPT_METADATA_KEY))
                    .cloned();
                Ok(Some(StoredGeneration {
                    etag: Some(etag),
                    attempt,
                }))
            }
            Err(e) => {
                if e.as_service_error().is_some_and(|e| e.is_not_found()) {
                    Ok(None)
                } else {
                    Err(anyhow::anyhow!("tigris HEAD {key}: {e}"))
                }
            }
        }
    }

    /// Did `attempt`'s bytes land? The reconciliation an ambiguous dispatch owes
    /// before anything downstream may treat it as confirmation.
    ///
    /// `Ok(false)` is deliberately NOT "the PUT failed": an abandoned request may
    /// still be in flight, so a negative answer licenses refusing and retrying,
    /// never deleting. Only `Ok(true)` upgrades an unresolved attempt to
    /// published.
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

    /// Upload a local bare repo directory to Tigris as a tar.zst archive,
    /// fenced by `precondition`, under a freshly minted attempt identity.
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

    /// The full form: a caller-chosen attempt identity, and a stage cell the
    /// upload reports its progress into.
    ///
    /// The stage cell is the answer to "a dropped future never returns an
    /// outcome". Compression runs inside `spawn_blocking` and the conditional PUT
    /// is not even constructed until it finishes, so a handler cancelled during
    /// compression definitely never attempted publication — but nothing could
    /// observe that, because the only report was the return value of a future
    /// that no longer exists. Marking [`PublishStage::PreparingArchive`] before
    /// the blocking call and [`PublishStage::PutDispatched`] immediately before
    /// `send()` makes that boundary readable from outside.
    pub async fn upload_tracked(
        &self,
        owner_slug: &str,
        repo_name: &str,
        local_path: &Path,
        precondition: UploadPrecondition,
        attempt: PublishAttemptId,
        stage: Option<&PublishStageCell>,
    ) -> std::result::Result<UploadReceipt, UploadError> {
        debug!(repo = %repo_name, path = %local_path.display(), attempt = %attempt, "preparing repo archive");

        if let Some(stage) = stage {
            stage.set(PublishStage::PreparingArchive);
        }

        // Create tar.zst in memory. Nothing has been sent at this point and
        // nothing can be: the request below is not constructed until this
        // returns. A failure or a cancellation here is a definite
        // non-publication.
        let compressed = {
            let local_path = local_path.to_path_buf();
            let tigris = self.clone();
            tokio::task::spawn_blocking(move || tigris.archive_repo(&local_path)).await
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
        let body = aws_sdk_s3::primitives::ByteStream::from(archive_bytes);

        let mut req = self
            .s3
            .put_object()
            .bucket(&self.bucket)
            .key(&key)
            // The attempt identity travels WITH the bytes. That is what makes a
            // lost response recoverable: the client can HEAD the key afterwards
            // and ask whether the published object is its own work, which is
            // decidable, instead of asking whether its request succeeded, which
            // is not.
            .metadata(ATTEMPT_METADATA_KEY, attempt.as_str())
            .body(body)
            .content_type("application/zstd");
        match &precondition {
            UploadPrecondition::IfMatch(etag) => req = req.if_match(etag),
            UploadPrecondition::IfAbsent => req = req.if_none_match("*"),
            UploadPrecondition::Unconditional => {}
        }

        // From HERE the bytes may reach the store. Everything downstream that
        // could destroy state has to treat this stage as "maybe published".
        if let Some(stage) = stage {
            stage.set(PublishStage::PutDispatched {
                attempt: attempt.clone(),
            });
        }

        let sent = req.send().await;
        let out = match sent {
            Ok(out) => out,
            Err(e) => {
                // `PutObjectError` models no PreconditionFailed variant (its arms are
                // EncryptionTypeMismatch, InvalidRequest, InvalidWriteOffset,
                // TooManyParts, Unhandled), so a refused precondition arrives as
                // `Unhandled` and matching the enum would classify it as a generic
                // failure. The raw HTTP status off the response is the only place the
                // answer actually lives.
                //
                // Read it via `raw_response()`, not a `ServiceError`-only match: the
                // SDK exposes the raw response for BOTH `ServiceError` and
                // `ResponseError`, and a refused conditional PUT whose error body the
                // SDK cannot parse (malformed XML, premature close) surfaces as
                // `ResponseError`. Matching only `ServiceError` would classify that
                // unparsable 409/412 as a generic failure, and `RepoWriteGuard::release`
                // would log-and-succeed instead of taking the supersede retry,
                // acknowledging a write that was definitively not published.
                let status = e.raw_response().map(|raw| raw.status().as_u16());
                // 412 is always a lost precondition. 409 is one only when we asked
                // for create-only, which is how S3-compatible stores report "the key
                // already exists". Everything else, 404 included, is a real failure:
                // archive keys are never deleted by the write path, so a 404 here
                // means something permanent like a missing bucket or a misrouted
                // endpoint, and reporting that as a lost precondition would tell a
                // caller to expect a successor that does not exist.
                let lost = match status {
                    Some(412) => true,
                    Some(409) => matches!(precondition, UploadPrecondition::IfAbsent),
                    _ => false,
                };
                if lost {
                    if let Some(stage) = stage {
                        stage.set(PublishStage::Refused);
                    }
                    return Err(UploadError::PreconditionLost {
                        status: status.expect("a lost precondition came from a status"),
                    });
                }
                let knowledge = classify_put_failure(&e, status);
                let ctx = anyhow::Error::new(e).context(format!("tigris PUT {key}"));
                return Err(match knowledge {
                    DispatchKnowledge::NeverSent => {
                        if let Some(stage) = stage {
                            stage.set(PublishStage::Refused);
                        }
                        UploadError::NotPublished(ctx)
                    }
                    DispatchKnowledge::MaybeSent => {
                        warn!(
                            key = %key,
                            attempt = %attempt,
                            status = ?status,
                            "tigris PUT failed WITHOUT proving it did not commit — the outcome \
                             is ambiguous and must be reconciled, not compensated"
                        );
                        if let Some(stage) = stage {
                            stage.set(PublishStage::Ambiguous {
                                attempt: attempt.clone(),
                            });
                        }
                        UploadError::Ambiguous {
                            attempt: attempt.clone(),
                            source: ctx,
                        }
                    }
                });
            }
        };

        let etag = out.e_tag().map(str::to_string);
        if let Some(stage) = stage {
            stage.set(PublishStage::Published {
                attempt: attempt.clone(),
                etag: etag.clone(),
            });
        }
        info!(key = %key, attempt = %attempt, "uploaded repo to tigris");
        Ok(UploadReceipt { attempt, etag })
    }

    /// Delete a repo archive ONLY while it is still `attempt`'s work.
    ///
    /// The unconditional delete this replaces used the logical owner/name as its
    /// cleanup authority, so a failed attempt compensating late could erase the
    /// object a SUCCESSOR had already published under the same name and already
    /// returned 201 for. A second name lookup before the delete only narrows that
    /// window; reading the attempt id off the object and fencing the delete on
    /// the generation it came from closes it.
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
        let mut req = self.s3.delete_object().bucket(&self.bucket).key(&key);
        // The If-Match guard is what makes this atomic rather than merely
        // narrowed: between the HEAD above and this call a successor can publish,
        // and the store refusing on the moved generation is the only thing that
        // stops the delete landing on their object.
        if let Some(etag) = generation.etag.as_deref() {
            req = req.if_match(etag);
        }
        match req.send().await {
            Ok(_) => Ok(AttemptDelete::Deleted),
            Err(e) => {
                // A refused conditional delete means the generation moved: the
                // object is no longer ours, which is a successful outcome for a
                // guard whose whole job is not to touch somebody else's bytes.
                if e.raw_response()
                    .map(|raw| raw.status().as_u16())
                    .is_some_and(|s| s == 412 || s == 409)
                {
                    return Ok(AttemptDelete::NotOurs);
                }
                Err(anyhow::anyhow!("tigris conditional DELETE {key}: {e}"))
            }
        }
    }

    /// Delete whatever archive currently exists, fenced on the generation read
    /// at call time: a concurrent publish between the HEAD and the DELETE makes
    /// the store refuse rather than erasing the successor's object. Used by
    /// purge-spam, which deletes a repo it did not publish (so
    /// [`delete_if_attempt_matches`](Self::delete_if_attempt_matches) cannot
    /// apply) while still needing the same moved-generation protection.
    /// Returns `true` when an archive was deleted.
    /// Delete only if the object's generation still matches `expected` — the
    /// generation the caller checked for emptiness. A PUT landing between that
    /// check and this delete makes the generation move; deleting the newer
    /// (possibly non-empty) archive is exactly the outcome the fence exists to
    /// prevent, so a moved generation refuses rather than deletes.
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
        let mut req = self.s3.delete_object().bucket(&self.bucket).key(&key);
        if let Some(etag) = generation.etag.as_deref() {
            req = req.if_match(etag);
        }
        match req.send().await {
            Ok(_) => Ok(true),
            Err(e) => {
                if e.raw_response()
                    .map(|raw| raw.status().as_u16())
                    .is_some_and(|s| s == 412 || s == 409)
                {
                    anyhow::bail!("archive generation moved between head and delete; refusing");
                }
                Err(anyhow::anyhow!("tigris DELETE {key}: {e}"))
            }
        }
    }

    /// Download a repo archive from Tigris and extract to local disk.
    pub async fn download(
        &self,
        owner_slug: &str,
        repo_name: &str,
        local_path: &super::repo_store::ValidatedRepoDiskPath,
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

    /// Stream a repo archive from Tigris into a sibling spool file beside
    /// `target`, returning the spool guard and the response ETag (if any).
    /// Cancellable while the GET is in flight: dropping the returned future
    /// removes the spool file without touching `target`.
    pub(crate) async fn download_to_spool(
        &self,
        owner_slug: &str,
        repo_name: &str,
        target: &super::repo_store::ValidatedRepoDiskPath,
    ) -> Result<DownloadedSpool> {
        use tokio::io::AsyncWriteExt;

        let key = Self::repo_key(owner_slug, repo_name);
        debug!(key = %key, path = %target.as_path().display(), "downloading repo from tigris");
        let stall = self.get_stall_timeout;

        let resp = tokio::time::timeout(
            stall,
            self.s3.get_object().bucket(&self.bucket).key(&key).send(),
        )
        .await
        .map_err(|_| anyhow::anyhow!("tigris GET {key}: no response within {stall:?}"))?
        .context(format!("tigris GET {key}"))?;

        let etag = resp.e_tag().map(str::to_string);

        // A declared length over the ceiling fails before the spool exists. It
        // is only an early-out, never proof of size: a chunked or misdeclared
        // body is still bounded by the running count below.
        if resp
            .content_length()
            .and_then(|len| u64::try_from(len).ok())
            .is_some_and(|len| len > self.max_archive_bytes)
        {
            return Err(ArchiveTooLarge {
                limit: self.max_archive_bytes,
            }
            .into());
        }

        // The body goes to a spool file beside the repo as it arrives, so memory
        // does not grow with the archive. The guard owns the file from before it
        // exists: a cancelled or failed download removes it here, and once it
        // moves into the extraction below, the blocking task removes it.
        //
        // The file and its cleanup guard are created together in one blocking task
        // so a cancellation that drops this future cannot strand the create after
        // the guard has been dropped (Tokio performs the create on a blocking
        // thread; dropping the await does not cancel that work).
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
        let mut body = resp.body;
        let mut received = 0u64;
        let mut empty_chunks: u32 = 0;
        loop {
            // Bounded per wait, not in total: a slow archive that keeps arriving
            // completes, a stalled one is abandoned.
            let chunk = tokio::time::timeout(stall, body.try_next())
                .await
                .map_err(|_| anyhow::anyhow!("tigris GET {key}: body stalled for {stall:?}"))?
                .context("reading tigris response body")?;
            match chunk {
                Some(bytes) => {
                    if bytes.is_empty() {
                        // A zero-length data chunk makes no progress; endless empties
                        // would spin this loop and hold the cold-download lock.
                        empty_chunks += 1;
                        if empty_chunks >= 16 {
                            anyhow::bail!(
                                "tigris GET {key}: body produced repeated empty chunks with no progress"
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
                None => break,
            }
        }
        // A tokio write can return before its bytes reach the file; flush so the
        // blocking reader below never sees a truncated archive.
        file.flush().await.context("flushing download spool file")?;
        drop(file);

        Ok(DownloadedSpool { spool, etag, key })
    }

    /// Unpack a downloaded spool into a fresh sibling temp directory without
    /// touching `target`. The spool is removed when unpacking finishes.
    pub(crate) async fn unpack_spool_to_snapshot(
        &self,
        downloaded: DownloadedSpool,
        target: &super::repo_store::ValidatedRepoDiskPath,
    ) -> Result<TempSnapshotDir> {
        let parent = target.parent().context("repo path has no parent")?;
        let file_name = target
            .file_name()
            .context("repo path has no file name")?
            .to_string_lossy();
        let tmp_dir = parent.join(format!(
            ".{file_name}.tmp-snapshot.{}",
            uuid::Uuid::new_v4()
        ));
        let spool = downloaded.spool;

        #[cfg(test)]
        let extract_gate = self.extract_gate.clone();
        tokio::task::spawn_blocking(move || -> Result<TempSnapshotDir> {
            #[cfg(test)]
            if let Some(gate) = extract_gate {
                gate.wait();
            }
            let result = (|| -> Result<TempSnapshotDir> {
                let data = std::io::BufReader::new(
                    std::fs::File::open(&spool.path).context("opening download spool file")?,
                );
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
                Ok(TempSnapshotDir { path: tmp_dir })
            })();
            drop(spool);
            result
        })
        .await
        .context("extract task panicked")?
        .context("extracting repo")
    }

    /// Download a repo archive from Tigris and extract it, returning the
    /// directory that was populated.
    ///
    /// `publish` controls whether the extract is swapped into `target` in place
    /// (the live-path mutation used by writes; returns `target`) or unpacked
    /// into a fresh temp directory under `target`'s parent (a non-mutating
    /// snapshot read; returns the temp dir, which the caller owns and cleans
    /// up). The snapshot form never touches the live repo path.
    ///
    /// `hold` is dropped only after the blocking extraction returns, even when
    /// this future is dropped first. A caller passes a lock guard here to keep
    /// it for exactly as long as the extraction it started.
    pub async fn download_to(
        &self,
        owner_slug: &str,
        repo_name: &str,
        target: &super::repo_store::ValidatedRepoDiskPath,
        publish: bool,
        swap_authority: Option<Arc<AtomicBool>>,
        hold: Option<Box<dyn Send>>,
    ) -> Result<DownloadExtract> {
        let DownloadedSpool { spool, key, .. } = self
            .download_to_spool(owner_slug, repo_name, target)
            .await?;

        let parent = target.parent().context("repo path has no parent")?;
        let file_name = target
            .file_name()
            .context("repo path has no file name")?
            .to_string_lossy();

        // The snapshot temp dir is decided HERE, in the async layer, before the
        // extraction runs. Cleanup ownership moves into the blocking task so a
        // cancelled async future cannot drop it while extraction is still running.
        let snapshot_tmp = if publish {
            None
        } else {
            Some(parent.join(format!(
                ".{file_name}.tmp-snapshot.{}",
                uuid::Uuid::new_v4()
            )))
        };

        // Extract tar.zst to a directory.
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
                    // Non-mutating snapshot: unpack into the temp dir decided above.
                    // The live repo path is never touched.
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
                // Released only now, after the extraction returned: the spool,
                // then the caller's hold, which may be a lock that must outlive
                // a caller whose future was dropped mid-extraction.
                drop(spool);
                drop(hold);
                result
            }
        })
        .await
        .context("extract task panicked")?
        .context("extracting repo")?;

        info!(key = %key, path = %target.as_path().display(), "downloaded repo from tigris");
        Ok(extracted)
    }
}

/// Compress a bare repo directory into a tar.zst byte vector.
/// `pub(crate)` for sweep tests that seed a fake object store with a
/// byte-identical archive (rather than duplicating the format).
pub(crate) fn compress_repo(repo_path: &Path) -> Result<Vec<u8>> {
    let buf = Vec::new();
    let encoder = zstd::stream::Encoder::new(buf, 3)?; // level 3 = fast + decent ratio
    let mut tar = tar::Builder::new(encoder);

    // Append the bare repo directory contents (not the directory itself)
    tar.append_dir_all(".", repo_path)
        .context("building tar archive")?;

    let encoder = tar.into_inner().context("finishing tar")?;
    let compressed = encoder.finish().context("finishing zstd")?;
    Ok(compressed)
}

/// Per-repo-path lock serializing the publish (swap-into-place) step of
/// `decompress_repo`. Concurrent extractions unpack into isolated temp dirs in
/// parallel, but the final `remove_dir_all` + `rename` must not interleave for
/// the same `local_path`, or they race to a nondeterministic overwrite/failure.
pub(crate) fn publish_lock(local_path: &Path) -> Arc<Mutex<()>> {
    // KNOWN LIMITATION: this map is never evicted — one (PathBuf, Arc<Mutex>)
    // entry accrues per distinct repo path for the process lifetime. Bounded by
    // the number of repos a node hosts, so it's negligible for normal use, but
    // high-volume/churning deployments may want LRU or weak-ref eviction here.
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let locks = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = locks.lock().expect("publish lock map poisoned");
    map.entry(local_path.to_path_buf())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

/// Owns a snapshot temp dir from extraction through handoff to [`RepoSnapshot`].
/// Dropped when the `spawn_blocking` join result is abandoned, so cancellation
/// before the outer future resumes still removes the directory.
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

    pub(crate) fn into_repo_snapshot(self) -> super::repo_store::RepoSnapshot {
        let path = self.path.clone();
        std::mem::forget(self);
        super::repo_store::RepoSnapshot::from_owned_path(path)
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

/// What [`TigrisClient::download_to`] produced.
pub enum DownloadExtract {
    /// Published into the validated live repo path.
    Published(()),
    /// Unpacked into a throwaway temp dir that cleans up on drop until adopted.
    Snapshot(TempSnapshotDir),
}

/// Decompress a tar.zst byte vector into a local directory.
///
/// Extraction is atomic with respect to `local_path`: the archive is unpacked
/// into a sibling temp directory first, and only swapped into place once it
/// fully succeeds. A corrupt or truncated archive therefore can never clobber a
/// good existing copy at `local_path` — on failure we discard the temp dir and
/// leave `local_path` exactly as it was.
fn decompress_repo(
    data: impl std::io::Read,
    local_path: &super::repo_store::ValidatedRepoDiskPath,
    swap_authority: Option<&Arc<AtomicBool>>,
) -> Result<()> {
    let live = local_path.as_path();
    let parent = live.parent().context("repo path has no parent")?;
    std::fs::create_dir_all(parent).context("creating parent dir")?;

    let file_name = live
        .file_name()
        .context("repo path has no file name")?
        .to_string_lossy();
    // Unique per-extraction temp dir: a fixed name would let two concurrent
    // extractions of the same repo share one dir and clobber each other's
    // in-progress unpack. A fresh UUID also means it can't collide with a
    // leftover dir from a previously-interrupted run.
    let tmp_dir = parent.join(format!(".{file_name}.tmp-extract.{}", uuid::Uuid::new_v4()));

    std::fs::create_dir_all(&tmp_dir).context("creating temp extract dir")?;

    // Unpack into the temp dir; on any failure, clean up and bail without
    // touching local_path.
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

    // Swap through the validated-path helper so CodeQL sees the barrier before the
    // remove/rename sink (`rust/path-injection`).
    super::repo_store::swap_extracted_into_validated_repo(local_path, &tmp_dir, swap_authority)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_s3::primitives::ByteStream;
    use futures::FutureExt;

    /// The envs the probe needs, all of them, or it does not run.
    ///
    /// `AWS_ENDPOINT_URL_S3` is included on purpose: without it the SDK resolves
    /// to real AWS S3, and a probe that passed there would say nothing about
    /// Tigris.
    fn probe_env() -> Option<String> {
        // Read under either name: a test never runs the startup step that
        // carries a setting's old name over, and a probe that silently skips
        // looks exactly like one that passed.
        let setting =
            |rest: &str| twigpine_core::legacy_env::read(rest).and_then(|v| v.into_string().ok());
        if setting("TIGRIS_PROBE").as_deref() != Some("1") {
            return None;
        }
        for name in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_ENDPOINT_URL_S3",
        ] {
            if std::env::var(name).is_err() {
                eprintln!("tigris conditional-write probe: {name} is unset, skipping");
                return None;
            }
        }
        match setting("TIGRIS_BUCKET") {
            Some(b) => Some(b),
            _ => {
                eprintln!(
                    "tigris conditional-write probe: TWIGPINE_TIGRIS_BUCKET is unset, skipping"
                );
                None
            }
        }
    }

    /// One conditional PUT, reported as the status that REFUSED it, or `None`
    /// when the store accepted the write.
    ///
    /// Accepted is the interesting answer here, not an error: it means the
    /// endpoint ignored the header we fenced on.
    async fn conditional_put(
        s3: &S3Client,
        bucket: &str,
        key: &str,
        body: &'static [u8],
        if_match: Option<&str>,
        if_none_match: Option<&str>,
    ) -> Result<Option<u16>, String> {
        let mut req = s3
            .put_object()
            .bucket(bucket)
            .key(key)
            .body(ByteStream::from_static(body));
        if let Some(v) = if_match {
            req = req.if_match(v);
        }
        if let Some(v) = if_none_match {
            req = req.if_none_match(v);
        }
        match req.send().await {
            Ok(_) => Ok(None),
            Err(e) => match e.raw_response() {
                // Same raw-response rule as `upload`: a refused conditional PUT
                // whose body the SDK cannot parse surfaces as `ResponseError`, and
                // the status has to come off the raw response for both variants.
                // Without it, an unparsable 409/412 would report "no HTTP
                // response" here and skip the supersede retry.
                Some(raw) => Ok(Some(raw.status().as_u16())),
                None => Err(format!("conditional PUT {key}: no HTTP response: {e}")),
            },
        }
    }

    /// The probe body, written to RETURN its failures rather than panic on
    /// them, so the caller's cleanup is reached on every arm.
    async fn conditional_write_probe(s3: &S3Client, bucket: &str, key: &str) -> Result<(), String> {
        // 1. A plain PUT under a throwaway key.
        let seeded = s3
            .put_object()
            .bucket(bucket)
            .key(key)
            .body(ByteStream::from_static(b"probe-one"))
            .send()
            .await
            .map_err(|e| format!("seeding PUT {key}: {e}"))?;

        // 2. Its ETag, which is the generation the next arm fences against.
        let etag = seeded
            .e_tag()
            .ok_or_else(|| format!("seeding PUT {key} returned no ETag"))?
            .to_string();

        // 3. A deliberately wrong If-Match. A store honoring it answers 412.
        let wrong = format!("\"{}\"", "0".repeat(32));
        if etag.trim_matches('"') == wrong.trim_matches('"') {
            return Err(format!(
                "the seeded ETag {etag} collides with the deliberately wrong one, \
                 so this arm would prove nothing"
            ));
        }
        match conditional_put(s3, bucket, key, b"probe-two", Some(&wrong), None).await? {
            Some(412) => {}
            Some(status) => {
                return Err(format!(
                    "a stale If-Match must be refused with 412, the endpoint answered {status}"
                ))
            }
            None => {
                return Err(
                    "a stale If-Match was ACCEPTED: this endpoint does not honor If-Match, so \
                     the release fence cannot hold here"
                        .to_string(),
                )
            }
        }

        // 4. If-None-Match `*` over the object that now exists. This arm matters
        // MORE than the one above. An ignored If-Match eventually surfaces as
        // odd behavior, because a stale writer overwrites and someone notices
        // the lost tree. An ignored If-None-Match just returns 200, so a publish
        // that should have been fenced lands with no error anywhere: the silent
        // no-op the bucket-type caveat on this test describes.
        match conditional_put(s3, bucket, key, b"probe-three", None, Some("*")).await? {
            // Either status is a pass, and the asymmetry with the If-Match arm
            // above mirrors `upload`'s classifier exactly: 412 is always a lost
            // precondition, and 409 is one too when we asked for create-only.
            // AWS documents 409 for a create-only conflict racing a delete, so a
            // store answering it is enforcing the precondition and we already
            // handle it. Pinning 412 alone here would fail the probe against a
            // backend that is behaving correctly, which sends whoever runs it
            // chasing a fault that is not there.
            Some(412) | Some(409) => {}
            Some(status) => {
                return Err(format!(
                    "create-only over an existing object must be refused with 412 or 409, \
                     the endpoint answered {status}"
                ))
            }
            None => {
                return Err(
                    "If-None-Match * was ACCEPTED over an existing object: this endpoint does \
                     not honor create-only, so a fenced publish lands silently"
                        .to_string(),
                )
            }
        }

        Ok(())
    }

    /// Probe the REAL Tigris endpoint for the conditional-write semantics the
    /// release fence depends on.
    ///
    /// UNTIL THIS IS RUN AGAINST REAL CREDENTIALS, the fence is verified against
    /// vendor documentation and an in-process mock, not against the backend it
    /// runs on. The mock implements the semantics we believe Tigris has; it
    /// cannot tell us whether Tigris actually has them.
    ///
    /// The bucket matters, not just the endpoint. Tigris documents conditional
    /// operations as supported on Single-region and Multi-region buckets only.
    /// Global and Dual-region buckets are eventually consistent, and a
    /// conditional PUT evaluated against a stale replica would make the fence a
    /// silent no-op rather than an error. So point `TWIGPINE_TIGRIS_BUCKET` at a
    /// throwaway bucket of the SAME type production uses.
    ///
    /// Ignored by default and additionally gated on `TWIGPINE_TIGRIS_PROBE=1`,
    /// because it writes to a real bucket and costs real requests. Run with:
    /// `TWIGPINE_TIGRIS_PROBE=1 cargo test -p twigpine-node --lib
    /// tigris_honors_conditional_writes -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "writes to a real Tigris bucket; needs TWIGPINE_TIGRIS_PROBE=1 plus credentials"]
    async fn tigris_honors_conditional_writes() {
        let Some(bucket) = probe_env() else {
            eprintln!(
                "tigris conditional-write probe: skipped. Set TWIGPINE_TIGRIS_PROBE=1, \
                 TWIGPINE_TIGRIS_BUCKET, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and \
                 AWS_ENDPOINT_URL_S3 to run it."
            );
            return;
        };

        let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
        let s3 = S3Client::new(&config);
        // A fresh key per run, so a probe that somehow orphaned an object on an
        // earlier run cannot change what this one observes.
        let key = format!("probe/conditional-write-{}.bin", uuid::Uuid::new_v4());

        // CLEANUP MUST RUN ON EVERY ARM, and a failing assertion is precisely
        // the case this probe exists to catch, so the delete cannot sit after
        // the checks. The body returns its failures rather than panicking, and
        // `catch_unwind` covers the panic an SDK call could still raise; either
        // way the delete below is reached before the verdict is re-raised.
        let outcome = std::panic::AssertUnwindSafe(conditional_write_probe(&s3, &bucket, &key))
            .catch_unwind()
            .await;

        if let Err(e) = s3.delete_object().bucket(&bucket).key(&key).send().await {
            eprintln!("tigris conditional-write probe: cleanup of {key} failed: {e}");
        }

        match outcome {
            Ok(Ok(())) => {}
            Ok(Err(msg)) => panic!("tigris conditional-write probe: {msg}"),
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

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

    fn snapshot_target(repos: &Path) -> super::super::repo_store::ValidatedRepoDiskPath {
        super::super::repo_store::validated_repo_disk_path(repos, "did:key:z6MkSpool", "spool")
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
        let client = TigrisClient::for_testing_with_endpoint("b", &endpoint);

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
        let client = TigrisClient::for_testing_with_endpoint("b", &endpoint);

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
        let client = TigrisClient::for_testing_with_endpoint("b", &endpoint)
            .with_max_archive_bytes(over_cap);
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

        let exact = TigrisClient::for_testing_with_endpoint("b", &endpoint)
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
        let client = TigrisClient::for_testing_with_endpoint("b", &endpoint);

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
        let client = TigrisClient::for_testing_with_endpoint("b", &endpoint);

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
        let client = TigrisClient::for_testing_with_endpoint("b", &endpoint);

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
        let client = TigrisClient::for_testing_with_endpoint("b", &endpoint)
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
        let client = TigrisClient::for_testing_with_endpoint("b", &endpoint)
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
        let client = TigrisClient::for_testing_with_endpoint("b", &endpoint)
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
        let client = TigrisClient::for_testing_with_endpoint("b", &endpoint)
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
        let client = TigrisClient::for_testing_with_endpoint("b", &endpoint)
            .with_get_stall_timeout(Duration::from_millis(300));

        let out = client.download("owner", "spool", &target, None).await;
        server.abort();
        out.expect("a body that keeps making progress must not be abandoned");
        assert!(target.join("HEAD").exists());
    }
}
