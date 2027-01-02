//! Centralized repo storage layer — local disk cache backed by Tigris (S3).
//!
//! Every handler that needs access to a git repo on disk goes through `RepoStore`:
//!
//! - `acquire()` — ensures the repo is on local disk (downloads from Tigris on cache miss).
//! - `upload_under_guard()`: uploads the updated repo to Tigris after a write, under a
//!   per-repo advisory lock the caller already holds (the fork tail's durability step).
//! - `init_local()` and `spawn_initial_archive_upload()`: create a bare repo locally,
//!   then upload it to Tigris after the caller registers its row.
//!
//! When Tigris is disabled (bucket empty), this is a simple passthrough to local disk.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use super::store;
use crate::storage::archive::{
    ArchiveTooLarge, AttemptDelete, DownloadExtract, PublishAttemptId, PublishStage,
    PublishStageCell, RepoArchive, UploadError, UploadPrecondition,
};

/// A live tree this store has decided it may hand out: its quarantine sidecar
/// has been read and answered.
///
/// The point of the newtype is that inside this module a hand-out of the live
/// path that skipped the gate does not type-check, so the next
/// `read_snapshot`-shaped reader cannot forget it the way `read_snapshot` did.
///
/// Module-private, constructor included, and deliberately NOT `pub(crate)`: a
/// `pub(crate)` signature mentioning a private type trips clippy's
/// `private-interfaces` under `-D warnings`, and both callers live in this file.
struct ConfirmedLiveTree(ValidatedRepoDiskPath);

impl ConfirmedLiveTree {
    fn exists(&self) -> bool {
        self.0.exists()
    }

    fn into_path_buf(self) -> PathBuf {
        self.0.into_path_buf()
    }
}

pub(crate) struct InitializedRepo {
    path: ValidatedRepoDiskPath,
    identity: Option<same_file::Handle>,
}

impl InitializedRepo {
    pub(crate) fn path(&self) -> &Path {
        self.path.as_path()
    }

    pub(crate) fn remove_if_ours(self) -> Result<()> {
        let path = self.path.as_path();
        let lock = crate::storage::archive::publish_lock(path);
        let _publish = lock.lock().expect("publish lock poisoned");
        let Some(identity) = self.identity else {
            anyhow::bail!("initialized repo identity could not be established");
        };
        let current = match same_file::Handle::from_path(path) {
            Ok(current) => current,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if current != identity {
            anyhow::bail!("initialized repo has been replaced");
        }
        drop((current, identity));
        std::fs::remove_dir_all(path).context("removing unowned initialized repo")
    }
}

/// Centralized repo storage: local disk cache + optional object-store backend.
#[derive(Clone)]
pub struct RepoStore {
    repos_dir: PathBuf,
    tigris: Option<RepoArchive>,
    /// Dedicated Postgres pool that advisory-lock connections come from, kept
    /// separate from the pool serving ordinary request handlers. Each write guard
    /// pins one connection here for its whole lifetime, so a push burst consumes
    /// this pool rather than starving application queries. Sized by
    /// `TWIGPINE_DB_LOCK_POOL_MAX_CONNECTIONS`.
    lock_pool: PgPool,
    /// Bound on any object-storage transfer that runs while the lock is HELD.
    lock_held_transfer_timeout: Duration,
    /// Wall-clock cap on HOLDING the lock, stamped onto every guard at
    /// lock-take. One deadline covers every phase under the lock, so a slow
    /// caller cannot pin a lock-pool slot for the sum of every per-phase
    /// bound. A field rather than a bare const so the bound is configurable
    /// (`TWIGPINE_WRITE_LOCK_HOLD_TIMEOUT_SECS`) and testable.
    lock_hold_timeout: Duration,
    /// Wall-clock cap on WAITING for the lock. A field rather than a bare const so
    /// the busy path can be driven in a test without a 90s wait.
    lock_acquire_deadline: Duration,
    /// Tracks repos already confirmed to exist in Tigris — avoids redundant
    /// HEAD checks and background uploads for repos we've already migrated.
    migrated: Arc<Mutex<HashSet<String>>>,
    /// One lock per repo for the cold download in [`RepoStore::acquire`], so a
    /// burst of readers of a repo that is not on disk shares one download.
    cold_downloads: ColdDownloadLocks,
    /// One in-flight [`RepoStore::acquire_inflight`] per repo. Callers share
    /// the running acquisition, and a caller that stops waiting does not cancel
    /// it.
    inflight_acquires: InflightAcquires,
    /// Test-only seam: when set, [`RepoStore::acquire`] fails as if the repo
    /// lock were held. Never set outside tests.
    #[cfg(test)]
    acquire_busy: bool,
    /// Test-only seam: when set, [`RepoStore::acquire`] sleeps this long before
    /// continuing, so a caller's acquire timeout can be driven in a test. Never
    /// set outside tests.
    #[cfg(test)]
    acquire_delay: Option<Duration>,
    /// Test-only seam: armed here, copied into every `RepoWriteGuard` this store
    /// hands out, so a test that only holds the `AppState` (not the guard) can
    /// still park `release` at its pre-unlock point. See
    /// `RepoWriteGuard::test_pre_unlock_gate`. Never set outside tests.
    #[cfg(test)]
    pre_unlock_gate: Option<Arc<tokio::sync::Notify>>,
    /// Counts guards that reached the pre-unlock gate. See
    /// [`RepoStore::pre_unlock_gate_reached`].
    #[cfg(test)]
    pre_unlock_gate_reached: Arc<std::sync::atomic::AtomicUsize>,
    /// Per store rather than a process global, so parallel tests do not see each
    /// other's uploads. See [`RepoStore::tigris_upload_site_reached`].
    #[cfg(test)]
    upload_site_reached: Arc<std::sync::atomic::AtomicUsize>,
    /// Test-only: notified whenever `lock_repo_blocking_on` finds the repo lock
    /// held, so a test can wait for a caller to reach the lock boundary instead
    /// of sleeping.
    #[cfg(test)]
    lock_contended: Option<Arc<tokio::sync::Notify>>,
    /// Test-only: leave the fork clone in place when compensation tries to
    /// remove it.
    #[cfg(test)]
    fork_clone_removal_fails: bool,
    /// Test-only: refuse the unresolved mark that runs after the fork clone and
    /// before the upload, without blocking the initial attempt stamp.
    #[cfg(test)]
    fork_mark_unresolved_fails: bool,
    /// Counts acquisitions started through [`RepoStore::acquire_inflight`], so a
    /// test can prove concurrent callers share one.
    #[cfg(test)]
    acquire_starts: Arc<std::sync::atomic::AtomicUsize>,
}

/// Why a shared in-flight acquisition failed, in a form every waiter can clone.
#[derive(Clone)]
pub(crate) enum AcquireFailure {
    Busy,
    Unavailable,
    Other(String),
}

impl AcquireFailure {
    fn from_error(err: &anyhow::Error) -> Self {
        if err.is::<RepoBusy>() {
            Self::Busy
        } else if err.is::<RepoUnavailable>() {
            Self::Unavailable
        } else {
            Self::Other(err.to_string())
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::Busy => "repository busy",
            Self::Unavailable => "repository unavailable",
            Self::Other(message) => message,
        }
    }

    pub(crate) fn into_app_error(self) -> crate::error::AppError {
        match self {
            Self::Busy => crate::error::AppError::RepoBusy,
            Self::Unavailable => crate::error::AppError::RepoUnavailable,
            Self::Other(message) => crate::error::AppError::Git(message),
        }
    }
}

type SharedAcquireResult = Result<PathBuf, AcquireFailure>;
type SharedAcquireReceiver = tokio::sync::watch::Receiver<Option<SharedAcquireResult>>;
type InflightAcquires = Arc<std::sync::Mutex<HashMap<String, SharedAcquireReceiver>>>;

/// Removes a finished acquisition from the in-flight map, on success or panic.
struct InflightAcquireGuard {
    map: InflightAcquires,
    key: String,
}

impl Drop for InflightAcquireGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.map.lock() {
            map.remove(&self.key);
        }
    }
}

/// Per-repo locks for the cold download in [`RepoStore::acquire`].
///
/// An entry lives only while someone holds or waits on its lock: a refcount kept
/// under the map lock counts both, every reference is taken under that lock, and
/// the entry is removed when the count reaches zero. A fresh entry therefore
/// only ever replaces one nobody references, so two holders of one repo can
/// never end up on different locks. Unlike `tigris::publish_lock`, nothing
/// accumulates per repo ever seen.
#[derive(Clone, Default)]
struct ColdDownloadLocks {
    repos: ColdDownloadMap,
}

type ColdDownloadMap = Arc<std::sync::Mutex<std::collections::HashMap<String, ColdDownloadSlot>>>;

struct ColdDownloadSlot {
    lock: Arc<Mutex<()>>,
    refs: usize,
}

/// One reference to a repo's entry. Live from the moment the reference is
/// taken, so a waiter cancelled while parked gives its reference back.
struct ColdDownloadRef {
    repos: ColdDownloadMap,
    key: String,
}

impl Drop for ColdDownloadRef {
    fn drop(&mut self) {
        let mut map = self.repos.lock().expect("cold download lock map poisoned");
        if let Some(slot) = map.get_mut(&self.key) {
            slot.refs -= 1;
            if slot.refs == 0 {
                map.remove(&self.key);
            }
        }
    }
}

/// A held cold-download lock for one repo. `Send + 'static`, so it can move
/// into the blocking extraction and be released only when that returns.
pub(crate) struct ColdDownloadGuard {
    // Field order is drop order: the lock is released before the reference is
    // given back, so the entry outlives its own holder.
    _held: tokio::sync::OwnedMutexGuard<()>,
    _ref: ColdDownloadRef,
}

impl ColdDownloadLocks {
    async fn lock(&self, key: &str) -> ColdDownloadGuard {
        let (lock, reference) = {
            let mut map = self.repos.lock().expect("cold download lock map poisoned");
            let slot = map
                .entry(key.to_string())
                .or_insert_with(|| ColdDownloadSlot {
                    lock: Arc::new(Mutex::new(())),
                    refs: 0,
                });
            slot.refs += 1;
            (
                Arc::clone(&slot.lock),
                ColdDownloadRef {
                    repos: Arc::clone(&self.repos),
                    key: key.to_string(),
                },
            )
        };
        ColdDownloadGuard {
            _held: lock.lock_owned().await,
            _ref: reference,
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.repos
            .lock()
            .expect("cold download lock map poisoned")
            .len()
    }
}

impl RepoStore {
    #[cfg(any(test, feature = "test-harness"))]
    pub fn for_testing(repos_dir: PathBuf, lock_pool: PgPool) -> Self {
        Self::new(repos_dir, None, lock_pool, Duration::from_secs(300))
    }

    /// Same as [`RepoStore::for_testing`] but with Tigris enabled, so the paths
    /// that only run when a backend is configured are reachable in a test.
    #[cfg(test)]
    pub fn for_testing_with_tigris(
        repos_dir: PathBuf,
        lock_pool: PgPool,
        tigris: RepoArchive,
    ) -> Self {
        Self::new(repos_dir, Some(tigris), lock_pool, Duration::from_secs(300))
    }

    /// Shorten the lock-acquire deadline so the busy path is reachable in a test
    /// without waiting out the production default.
    #[cfg(test)]
    pub fn with_lock_acquire_deadline(mut self, deadline: Duration) -> Self {
        self.lock_acquire_deadline = deadline;
        self
    }

    /// Test-only: notify this gate whenever a blocking repo-lock attempt finds
    /// the lock held.
    #[cfg(test)]
    pub fn with_lock_contended_gate(mut self, gate: Arc<tokio::sync::Notify>) -> Self {
        self.lock_contended = Some(gate);
        self
    }

    /// Test-only: leave the fork clone in place when compensation tries to
    /// remove it, so a caller's failure handling can be exercised.
    #[cfg(test)]
    pub fn with_fork_clone_removal_failure(mut self, fails: bool) -> Self {
        self.fork_clone_removal_fails = fails;
        self
    }

    /// Test-only: refuse the unresolved mark that runs after the fork clone and
    /// before the upload, without blocking the initial attempt stamp.
    #[cfg(test)]
    pub fn with_fork_mark_unresolved_failure(mut self, fails: bool) -> Self {
        self.fork_mark_unresolved_fails = fails;
        self
    }

    /// Test-only: make [`RepoStore::acquire`] fail with [`RepoBusy`], as when
    /// another writer holds the repo lock.
    #[cfg(test)]
    pub fn with_acquire_busy(mut self, busy: bool) -> Self {
        self.acquire_busy = busy;
        self
    }

    /// Test-only: make [`RepoStore::acquire`] wait `delay` before resolving, so
    /// a caller's bounded acquire can be driven without a real slow backend.
    #[cfg(test)]
    pub fn with_acquire_delay(mut self, delay: Duration) -> Self {
        self.acquire_delay = Some(delay);
        self
    }

    /// Test-only: every guard from this store parks in `release` right before the
    /// `pg_advisory_unlock` await, until `gate` is notified. Dropping the future
    /// while it is parked reproduces a client disconnect inside `release`.
    #[cfg(all(test, unix))]
    pub fn with_pre_unlock_gate(mut self, gate: Arc<tokio::sync::Notify>) -> Self {
        self.pre_unlock_gate = Some(gate);
        self
    }

    /// Bound on how long a `RepoWriteGuard` from this store may hold its lock,
    /// stamped as a deadline at lock-take. Every phase under the lock consumes
    /// `min(its own bound, the deadline's remaining budget)`.
    ///
    /// Production: set from `Config::write_lock_hold_timeout_secs`. Tests: a
    /// small value drives the expired-deadline path without a 600s wait.
    pub fn with_lock_hold_timeout(mut self, timeout: Duration) -> Self {
        self.lock_hold_timeout = timeout;
        self
    }

    /// Test-only: how many write guards from this store have reached the Tigris upload
    /// site. See [`RepoWriteGuard::release`].
    #[cfg(all(test, unix))]
    pub fn tigris_upload_site_reached(&self) -> usize {
        self.upload_site_reached
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Test-only: how many write guards from this store have reached the
    /// pre-unlock gate. See [`RepoWriteGuard::release`].
    #[cfg(all(test, unix))]
    pub fn pre_unlock_gate_reached(&self) -> usize {
        self.pre_unlock_gate_reached
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn new(
        repos_dir: PathBuf,
        tigris: Option<RepoArchive>,
        lock_pool: PgPool,
        lock_held_transfer_timeout: Duration,
    ) -> Self {
        Self {
            repos_dir,
            tigris,
            lock_pool,
            lock_held_transfer_timeout,
            lock_hold_timeout: LOCK_HOLD_TIMEOUT,
            lock_acquire_deadline: LOCK_ACQUIRE_DEADLINE,
            migrated: Arc::new(Mutex::new(HashSet::new())),
            cold_downloads: ColdDownloadLocks::default(),
            inflight_acquires: Arc::new(std::sync::Mutex::new(HashMap::new())),
            #[cfg(test)]
            acquire_busy: false,
            #[cfg(test)]
            acquire_delay: None,
            #[cfg(test)]
            pre_unlock_gate: None,
            #[cfg(test)]
            pre_unlock_gate_reached: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            upload_site_reached: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            lock_contended: None,
            #[cfg(test)]
            fork_clone_removal_fails: false,
            #[cfg(test)]
            fork_mark_unresolved_fails: false,
            #[cfg(test)]
            acquire_starts: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// Start or join one in-flight acquisition for `owner_did`/`repo_name`.
    ///
    /// The acquisition runs on its own task, so a caller that stops waiting (a
    /// request timeout) does not cancel a cold download. Callers that arrive
    /// while it is still running share its result instead of starting another
    /// acquisition. The returned receiver holds `None` until it finishes.
    pub(crate) fn acquire_inflight(
        &self,
        owner_did: &str,
        repo_name: &str,
    ) -> SharedAcquireReceiver {
        let key = format!("{owner_did}/{repo_name}");
        {
            let map = self
                .inflight_acquires
                .lock()
                .expect("inflight acquires poisoned");
            if let Some(receiver) = map.get(&key) {
                return receiver.clone();
            }
        }
        let (sender, receiver) = tokio::sync::watch::channel::<Option<SharedAcquireResult>>(None);
        {
            let mut map = self
                .inflight_acquires
                .lock()
                .expect("inflight acquires poisoned");
            if let Some(existing) = map.get(&key) {
                return existing.clone();
            }
            map.insert(key.clone(), receiver.clone());
        }
        let guard = InflightAcquireGuard {
            map: self.inflight_acquires.clone(),
            key: key.clone(),
        };
        let store = self.clone();
        let owner = owner_did.to_string();
        let name = repo_name.to_string();
        #[cfg(test)]
        self.acquire_starts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        tokio::spawn(async move {
            let _guard = guard;
            let result = store
                .acquire(&owner, &name)
                .await
                .map_err(|e| AcquireFailure::from_error(&e));
            if let Err(failure) = &result {
                warn!(repo = %name, err = %failure.message(), "repo acquire failed");
            }
            let _ = sender.send(Some(result));
        });
        receiver
    }

    /// Test-only: number of acquisitions currently shared via
    /// [`RepoStore::acquire_inflight`].
    #[cfg(test)]
    pub(crate) fn inflight_acquire_len(&self) -> usize {
        self.inflight_acquires
            .lock()
            .expect("inflight acquires poisoned")
            .len()
    }

    /// Test-only: number of acquisitions started through
    /// [`RepoStore::acquire_inflight`].
    #[cfg(test)]
    pub(crate) fn acquire_starts(&self) -> usize {
        self.acquire_starts
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Ensure a repo is available on local disk, downloading from Tigris if needed.
    /// If the repo exists locally but not yet in Tigris, a background upload is
    /// spawned to lazily migrate it (on-demand migration for pre-Tigris repos).
    /// Returns the local path to the bare repo.
    ///
    /// Concurrent cold reads of one repo share a single download: each caller
    /// checks that the archive exists, then the first downloads under a per-repo
    /// lock while the rest wait and read the tree it installs. A failed or
    /// cancelled download is never handed to the waiters; the next one re-checks
    /// and downloads for itself.
    pub async fn acquire(&self, owner_did: &str, repo_name: &str) -> Result<PathBuf> {
        #[cfg(test)]
        if self.acquire_busy {
            return Err(anyhow::Error::new(RepoBusy).context("test: repo is busy"));
        }
        #[cfg(test)]
        if let Some(delay) = self.acquire_delay {
            tokio::time::sleep(delay).await;
        }
        // Validate at the sink CodeQL watches (`rust/path-injection`), not only inside
        // `local_path()`, so `exists` and every later filesystem touch share one barrier.
        let local_path = validated_repo_disk_path(&self.repos_dir, owner_did, repo_name)?;
        let owner_slug = owner_did.replace([':', '/'], "_");

        let quarantine = read_quarantine(&local_path);
        if matches!(
            quarantine,
            Some(Quarantine::Marker(QuarantineMarker { attempt: None, .. }))
        ) || (quarantine.is_some() && !local_path.exists())
        {
            let _cold = self
                .cold_downloads
                .lock(&format!("{owner_slug}/{repo_name}"))
                .await;
            if local_path.exists() && !live_tree_publish_unresolved(&local_path) {
                return Ok(self
                    .confirm_live_tree(owner_did, &owner_slug, repo_name, local_path)
                    .await?
                    .into_path_buf());
            }
            // Unlike read_snapshot, acquire returns a bare path. Recover it
            // only under the writer's lock, or shed the read if it is held.
            let guard = self
                .acquire_write_inner(owner_did, repo_name, Some(self.lock_hold_timeout), false)
                .await
                .map_err(|e| {
                    anyhow::Error::new(RepoUnavailable).context(format!(
                        "could not refresh quarantined repo {owner_slug}/{repo_name}: {e:#}"
                    ))
                })?;
            guard.release(false).await.into_result()?;
            return Ok(self
                .confirm_live_tree(owner_did, &owner_slug, repo_name, local_path)
                .await?
                .into_path_buf());
        }

        // Fast path: repo exists locally.
        if local_path.exists() {
            // ...but existence is not the cache contract. A tree left by a write
            // whose PUT outcome was never resolved carries this node's refs with
            // no confirmed generation behind them, and serving it would publish a
            // possibly-refused write to every reader for as long as the directory
            // survives. Reconcile the quarantine before the migration
            // bookkeeping and before the path is handed out.
            let confirmed = self
                .confirm_live_tree(owner_did, &owner_slug, repo_name, local_path.clone())
                .await?;
            if confirmed.exists() {
                // Lazy migration: if Tigris is enabled and we haven't confirmed this
                // repo is in Tigris yet, check and upload in the background.
                if let Some(ref tigris) = self.tigris {
                    let key = format!("{owner_slug}/{repo_name}");
                    let already_migrated = self.migrated.lock().await.contains(&key);
                    if !already_migrated {
                        let store = self.clone();
                        let tigris = tigris.clone();
                        let owner = owner_did.to_string();
                        let slug = owner_slug.clone();
                        let name = repo_name.to_string();
                        let path = local_path.clone();
                        tokio::spawn(async move {
                            // Check if already in Tigris before uploading
                            match tigris.exists(&slug, &name).await {
                                Ok(true) => {
                                    debug!(repo = %name, "repo already in tigris — skipping migration");
                                }
                                Ok(false) => {
                                    let archive = match store
                                        .archive_for_backfill(&tigris, &owner, &name, path)
                                        .await
                                    {
                                        Ok(Some(archive)) => archive,
                                        Ok(None) => return,
                                        Err(e) => {
                                            warn!(repo = %name, err = %e, "failed to capture a repo archive for backfill");
                                            return;
                                        }
                                    };
                                    info!(repo = %name, "migrating local repo to tigris");
                                    // Create-only. This backfill was decided on a
                                    // negative existence check that is already
                                    // stale, so a refusal means someone else
                                    // published this key in between and dropping
                                    // our bytes is the correct outcome. An
                                    // unconditional PUT here would overwrite their
                                    // archive, which is the exact bug this fence
                                    // exists to close.
                                    match tigris
                                        .upload_archive(
                                            &slug,
                                            &name,
                                            archive,
                                            UploadPrecondition::IfAbsent,
                                            PublishAttemptId::new(),
                                            None,
                                        )
                                        .await
                                    {
                                        Ok(_) => {
                                            info!(repo = %name, "lazy migration to tigris complete");
                                        }
                                        // Logged apart from the warn arm below so a
                                        // refusal, which is the fence working, does
                                        // not read as a storage failure. The key is
                                        // populated either way, so this still
                                        // counts as migrated.
                                        Err(UploadError::PreconditionLost { status }) => {
                                            info!(repo = %name, status, "lazy migration dropped: another writer already published this repo");
                                        }
                                        Err(e) => {
                                            warn!(repo = %name, err = %e, "lazy migration to tigris failed");
                                            return;
                                        }
                                    }
                                }
                                Err(e) => {
                                    warn!(repo = %name, err = %e, "tigris existence check failed");
                                    return;
                                }
                            }
                            store.migrated.lock().await.insert(key);
                        });
                    }
                }
                return Ok(confirmed.into_path_buf());
            }
        }

        // Cache miss: there is no local copy to fall back on, so a HEAD that
        // cannot be answered must refuse retryably rather than read as "no
        // archive", which would hand out a path that does not exist and render a
        // populated repo as missing or empty.
        if let Some(ref tigris) = self.tigris {
            let initial_etag = match tigris.head_exists_and_etag(&owner_slug, repo_name).await {
                Ok(etag) => etag,
                Err(e) => {
                    warn!(repo = %repo_name, err = %e,
                        "acquire: tigris HEAD failed on a cache miss, refusing rather than guessing the archive is absent");
                    return Err(anyhow::Error::new(RepoUnavailable).context(format!(
                        "tigris HEAD failed on a cache miss during acquire for {owner_slug}/{repo_name}"
                    )));
                }
            };
            if let Some(initial_etag) = initial_etag {
                // One download per repo at a time: a burst of cold readers would
                // otherwise each fetch and unpack the whole archive. The lock is
                // taken only once the archive is known to exist, so a name with
                // nothing stored never creates lock state.
                let cold = self
                    .cold_downloads
                    .lock(&format!("{owner_slug}/{repo_name}"))
                    .await;
                // Whoever held the lock before us may have installed the tree.
                // Confirm it only when one is there. With no tree, confirm can
                // only reach the store to resolve a marker left by a write,
                // which has no timeout; skipping it keeps that call off this
                // lock in the common case. A tree that does carry such a marker
                // is still confirmed here, store call included, as on main.
                if local_path.exists() {
                    let confirmed = self
                        .confirm_live_tree(owner_did, &owner_slug, repo_name, local_path.clone())
                        .await?;
                    if confirmed.exists() {
                        return Ok(confirmed.into_path_buf());
                    }
                }
                debug!(repo = %repo_name, "cache miss — downloading from tigris");
                // Step 1 (cancellable while GET is in flight): stream the archive
                // to a sibling spool file. Dropping this future aborts the GET,
                // deletes the spool, and releases `cold` immediately so the next
                // caller can download for itself.
                let downloaded = tigris
                    .download_to_spool(&owner_slug, repo_name, &local_path)
                    .await
                    .map_err(|e| {
                        let context = format!(
                            "tigris download failed on a cache miss during acquire for {owner_slug}/{repo_name}"
                        );
                        if e.is::<ArchiveTooLarge>() {
                            return e.context(context);
                        }
                        warn!(repo = %repo_name, err = %format!("{e:#}"),
                            "acquire: tigris download failed on a cache miss");
                        anyhow::Error::new(RepoUnavailable).context(format!("{context}: {e:#}"))
                    })?;
                let expected_etag = downloaded.etag.clone().or(initial_etag);

                // Step 2 (owned task holding `cold`): unpack into a throwaway
                // temp dir, then take the cross-process Postgres advisory lock
                // ONLY for the publish fence. Under the lock, confirm the archive
                // is still live at the same generation before swapping into
                // `local_path`; if a concurrent purge deleted the archive (or a
                // newer generation replaced it), discard the temp dir instead of
                // resurrecting a purged tree. Running this in a spawned task keeps
                // `cold` held until extraction/publish finishes even if the
                // caller's future is aborted mid-extract.
                enum ColdPublishOutcome {
                    Published,
                    AlreadyPresent,
                    Purged,
                }
                let store = self.clone();
                let tigris = tigris.clone();
                let owner_owned = owner_did.to_string();
                let owner_slug_owned = owner_slug.clone();
                let repo_owned = repo_name.to_string();
                let local_owned = local_path.clone();
                let outcome = tokio::spawn(async move {
                    let _cold = cold;
                    let temp_dir = tigris
                        .unpack_spool_to_snapshot(downloaded, &local_owned)
                        .await
                        .map_err(|e| {
                            let context = format!(
                                "tigris extract failed on a cache miss during acquire for {owner_slug_owned}/{repo_owned}"
                            );
                            warn!(repo = %repo_owned, err = %format!("{e:#}"),
                                "acquire: tigris extract failed on a cache miss");
                            anyhow::Error::new(RepoUnavailable).context(format!("{context}: {e:#}"))
                        })?;

                    let Some(lock_guard) = store
                        .lock_repo_blocking(&owner_owned, &repo_owned)
                        .await
                        .map_err(|e| {
                            anyhow::Error::new(RepoUnavailable).context(format!(
                                "repo lock failed while publishing cold download for {owner_slug_owned}/{repo_owned}: {e:#}"
                            ))
                        })?
                    else {
                        return Err(anyhow::Error::new(RepoUnavailable).context(format!(
                            "repo lock busy while publishing cold download for {owner_slug_owned}/{repo_owned}"
                        )));
                    };

                    if local_owned.exists() {
                        lock_guard.release().await;
                        return Ok(ColdPublishOutcome::AlreadyPresent);
                    }

                    let current_etag = match tokio::time::timeout(
                        store.transfer_bound(),
                        tigris.head_exists_and_etag(&owner_slug_owned, &repo_owned),
                    )
                    .await
                    {
                        Ok(Ok(etag)) => etag,
                        Ok(Err(e)) => {
                            lock_guard.release().await;
                            warn!(repo = %repo_owned, err = %e,
                                "acquire: post-download tigris HEAD fence failed, refusing to publish");
                            return Err(anyhow::Error::new(RepoUnavailable).context(format!(
                                "tigris HEAD fence failed before publishing {owner_slug_owned}/{repo_owned}"
                            )));
                        }
                        Err(_) => {
                            lock_guard.release().await;
                            warn!(repo = %repo_owned,
                                "acquire: post-download tigris HEAD fence timed out, refusing to publish");
                            return Err(anyhow::Error::new(RepoUnavailable).context(format!(
                                "tigris HEAD fence timed out before publishing {owner_slug_owned}/{repo_owned}"
                            )));
                        }
                    };

                    let Some(current_etag) = current_etag else {
                        // Archive was removed (e.g. by purge-spam) while our
                        // download was in flight. Discard `temp_dir` without
                        // publishing so we never resurrect a purged repo.
                        lock_guard.release().await;
                        debug!(repo = %repo_owned,
                            "acquire: archive vanished before publish — discarding in-flight download");
                        return Ok(ColdPublishOutcome::Purged);
                    };

                    if expected_etag.is_some() && current_etag != expected_etag {
                        lock_guard.release().await;
                        warn!(repo = %repo_owned,
                            "acquire: archive generation moved before publish — discarding stale download");
                        return Err(anyhow::Error::new(RepoUnavailable).context(format!(
                            "archive generation moved before publishing cold download for {owner_slug_owned}/{repo_owned}"
                        )));
                    }

                    let publish_res = tokio::task::spawn_blocking({
                        let local_owned = local_owned.clone();
                        let tmp_path = temp_dir.path().to_path_buf();
                        move || swap_extracted_into_validated_repo(&local_owned, &tmp_path, None)
                    })
                    .await
                    .context("cold publish swap task panicked")?;
                    match publish_res {
                        Ok(()) => {
                            temp_dir.disarm();
                            lock_guard.release().await;
                            Ok(ColdPublishOutcome::Published)
                        }
                        Err(e) => {
                            lock_guard.release().await;
                            Err(anyhow::Error::new(RepoUnavailable).context(format!(
                                "failed to publish cold download for {owner_slug_owned}/{repo_owned}: {e:#}"
                            )))
                        }
                    }
                })
                .await
                .context("cold publish task panicked")??;

                match outcome {
                    ColdPublishOutcome::Published | ColdPublishOutcome::AlreadyPresent => {
                        // Mark as migrated since we just downloaded it
                        self.migrated
                            .lock()
                            .await
                            .insert(format!("{owner_slug}/{repo_name}"));
                        // Through the gate like every other hand-out of the live path.
                        // Cheap here: the swap that installed the archive cleared any
                        // marker, so this is one failed stat.
                        return Ok(self
                            .confirm_live_tree(owner_did, &owner_slug, repo_name, local_path)
                            .await?
                            .into_path_buf());
                    }
                    ColdPublishOutcome::Purged => {
                        // Archive disappeared before publish; fall through without
                        // publishing or marking migrated so the caller sees absent.
                    }
                }
            }
        }

        // Definitely not stored (or no backend): return the path anyway; the
        // caller gets a meaningful error from git when the path doesn't exist.
        // Still through the gate: an attempt-bearing marker with no tree beside
        // it means a PUT that may have landed is unresolved, and answering that
        // with a path is what the gate exists to prevent.
        Ok(self
            .confirm_live_tree(owner_did, &owner_slug, repo_name, local_path)
            .await?
            .into_path_buf())
    }

    async fn archive_for_backfill(
        &self,
        tigris: &RepoArchive,
        owner_did: &str,
        repo_name: &str,
        local_path: ValidatedRepoDiskPath,
    ) -> Result<Option<Vec<u8>>> {
        let Some(guard) = self.lock_repo_blocking(owner_did, repo_name).await? else {
            return Ok(None);
        };
        let tigris = tigris.clone();
        // The worker owns the lock so cancellation cannot let a writer in
        // while compression is still walking the live tree.
        let (guard, archive) = tokio::task::spawn_blocking(move || {
            // A writer may have invalidated or quarantined the tree since acquire().
            let archive = if local_path.exists() && read_quarantine(&local_path).is_none() {
                tigris.archive_repo(&local_path).map(Some)
            } else {
                Ok(None)
            };
            (guard, archive)
        })
        .await
        .context("backfill archive task failed")?;
        guard.release().await;
        archive
    }

    /// The one confirming hand-out of a live tree inside this store.
    ///
    /// The sidecar distinguishes these cases:
    ///
    /// - no marker, or this process's own running write: hand the tree out;
    /// - a marker naming an ATTEMPT: unresolved, reconcile it against the store
    ///   and refuse unless the store holds that attempt;
    /// - a marker naming NO attempt: the write never reached object storage, or
    ///   its process died before anything could say whether it did.
    ///   Refuse the live tree until it is replaced under the write lock;
    /// - an UNREADABLE sidecar: fail shut. That is the corrupt-marker case the
    ///   shape exists for, and it must not be the routine outcome of a
    ///   disconnect, which is why it is a distinct value from "no attempt".
    async fn confirm_live_tree(
        &self,
        owner_did: &str,
        owner_slug: &str,
        repo_name: &str,
        local_path: ValidatedRepoDiskPath,
    ) -> Result<ConfirmedLiveTree> {
        match read_quarantine(&local_path) {
            None => Ok(ConfirmedLiveTree(local_path)),
            Some(Quarantine::Marker(marker)) => match marker.attempt.as_deref() {
                Some(attempt) => {
                    let attempt = PublishAttemptId::from_owned(attempt);
                    self.reconcile_quarantine(owner_did, owner_slug, repo_name, &local_path, &attempt)
                        .await?;
                    Ok(ConfirmedLiveTree(local_path))
                }
                None => Err(anyhow::Error::new(RepoUnavailable).context(format!(
                    "local tree for {owner_slug}/{repo_name} is quarantined pending a confirmed replacement"
                ))),
            },
            Some(Quarantine::Unreadable) => {
                warn!(
                    repo = %repo_name,
                    "refusing a quarantined read: the marker beside this tree could not be \
                     parsed, so nothing can say which attempt it is waiting on"
                );
                Err(anyhow::Error::new(RepoUnavailable).context(format!(
                    "local tree for {owner_slug}/{repo_name} is quarantined by a marker that \
                     could not be read"
                )))
            }
        }
    }

    /// Decide whether a quarantined live tree may be served.
    ///
    /// The ONLY thing that lifts a quarantine is the store confirming it holds
    /// the attempt that left it — which is decidable, because the attempt id
    /// travelled with the bytes. Everything else refuses with a retryable
    /// `RepoUnavailable`.
    ///
    /// Deleting the tree instead is NOT a safe alternative and is deliberately
    /// not done here: the unresolved PUT may have landed, in which case this
    /// directory can be the only local copy of it. Refusing costs a 503 that a
    /// later write (whose under-lock refresh re-downloads the confirmed archive
    /// and clears the marker) or a successful reconciliation resolves; deleting
    /// costs the data.
    async fn reconcile_quarantine(
        &self,
        owner_did: &str,
        owner_slug: &str,
        repo_name: &str,
        local_path: &ValidatedRepoDiskPath,
        attempt: &PublishAttemptId,
    ) -> Result<()> {
        let refuse = || {
            Err(anyhow::Error::new(RepoUnavailable).context(format!(
                "local tree for {owner_slug}/{repo_name} is quarantined: its publish outcome \
                 is unresolved and could not be reconciled against object storage"
            )))
        };
        let Some(tigris) = self.tigris.as_ref() else {
            // No backend to ask, so nothing can confirm this tree, and a read
            // that cannot be confirmed must not be served as an ordinary success.
            warn!(
                repo = %repo_name,
                "refusing a quarantined read: no object-storage backend to reconcile against"
            );
            return refuse();
        };
        match tigris.attempt_landed(owner_slug, repo_name, attempt).await {
            Ok(true) => {
                // The HEAD may have raced a refresh or another writer's quarantine.
                // Only clear this attempt, and only while holding the repo lock.
                let guard = self
                    .try_lock_repo(owner_did, repo_name)
                    .await
                    .ok()
                    .flatten();
                let Some(guard) = guard else {
                    return refuse();
                };
                let confirmed = match read_quarantine(local_path) {
                    None => true,
                    Some(Quarantine::Marker(marker))
                        if marker.attempt.as_deref() == Some(attempt.as_str()) =>
                    {
                        info!(
                            repo = %repo_name,
                            attempt = %attempt,
                            "quarantine lifted: object storage holds this attempt's archive"
                        );
                        clear_quarantine(local_path, repo_name);
                        true
                    }
                    _ => false,
                };
                guard.release().await;
                if confirmed {
                    Ok(())
                } else {
                    refuse()
                }
            }
            Ok(false) => {
                // The store does not hold this attempt. That is NOT proof it
                // never will — an abandoned PUT can still be in flight — so the
                // tree stays put and the read is refused rather than served or
                // deleted.
                warn!(
                    repo = %repo_name,
                    attempt = %attempt,
                    "refusing a quarantined read: object storage holds a different generation \
                     than the unresolved write on local disk"
                );
                refuse()
            }
            Err(e) => {
                warn!(
                    repo = %repo_name,
                    err = %e,
                    "refusing a quarantined read: could not reach object storage to reconcile"
                );
                refuse()
            }
        }
    }

    /// Non-mutating snapshot of a repo's **latest** Tigris state, for reads that
    /// must see fresh data but must NOT write into the live repo path.
    ///
    /// The fresh-acquire form this replaced (`acquire_fresh`) downloaded and
    /// PUBLISHED into the live directory (removing the existing dir and renaming
    /// the extract into place); this unpacks into a throwaway temp dir and
    /// returns it. The live path is never touched, so an unlocked caller cannot
    /// delete or swap the directory under a concurrent guarded write.
    ///
    /// The returned snapshot owns its temp dir and removes it on drop; when
    /// there is no Tigris backend (or no archive), the snapshot borrows the live
    /// local path and owns nothing. A HEAD failure refuses rather than guessing,
    /// matching the under-lock refresh path: a transient storage blip must be a
    /// retryable refusal (`RepoUnavailable`), not a 500 or a silently stale read.
    pub async fn read_snapshot(&self, owner_did: &str, repo_name: &str) -> Result<RepoSnapshot> {
        if let Some(snapshot) = self.read_archive_snapshot(owner_did, repo_name).await? {
            return Ok(snapshot);
        }
        let (owner_slug, local_path) = self.local_path(owner_did, repo_name)?;
        // A local fallback must pass the same quarantine gate as acquire.
        Ok(RepoSnapshot::live(
            self.confirm_live_tree(owner_did, &owner_slug, repo_name, local_path)
                .await?,
        ))
    }

    pub(crate) fn has_archive(&self) -> bool {
        self.tigris.is_some()
    }

    pub(crate) async fn read_archive_snapshot(
        &self,
        owner_did: &str,
        repo_name: &str,
    ) -> Result<Option<RepoSnapshot>> {
        let (owner_slug, local_path) = self.local_path(owner_did, repo_name)?;

        if let Some(ref tigris) = self.tigris {
            match tigris.exists(&owner_slug, repo_name).await {
                Ok(true) => {
                    // Snapshot form: unpack into a temp dir, never the live path.
                    //
                    // Cancellation cleanup: the extraction runs in a
                    // `spawn_blocking` that cannot be aborted, so a dropped
                    // future (client disconnect, a bounded-transfer timeout)
                    // still leaves the temp dir on disk. The cleanup has to live
                    // in the ASYNC layer, armed for the whole download await and
                    // disarmed only when `RepoSnapshot` takes ownership.
                    let snapshot = tigris
                        .download_to(&owner_slug, repo_name, &local_path, false, None, None)
                        .await
                        .map_err(|e| {
                            let context = format!(
                                "tigris snapshot download failed during read_snapshot for {owner_slug}/{repo_name}"
                            );
                            if e.is::<ArchiveTooLarge>() {
                                // The byte ceiling is permanent for this object at
                                // this configuration. Keep the typed error in the
                                // chain rather than reclassifying it as a retryable
                                // storage blip.
                                e.context(context)
                            } else {
                                anyhow::Error::new(RepoUnavailable)
                                    .context(format!("{context}: {e:#}"))
                            }
                        })?;
                    return match snapshot {
                        DownloadExtract::Snapshot(dir) => Ok(Some(dir.into_repo_snapshot())),
                        DownloadExtract::Published(_) => {
                            unreachable!("snapshot downloads never publish into the live path")
                        }
                    };
                }
                Ok(false) => {}
                Err(e) => {
                    warn!(repo = %repo_name, err = %e,
                        "read_snapshot: tigris HEAD failed — refusing rather than guessing the archive is absent");
                    return Err(anyhow::Error::new(RepoUnavailable).context(format!(
                        "tigris HEAD failed during read_snapshot for {owner_slug}/{repo_name}"
                    )));
                }
            }
        }

        Ok(None)
    }

    /// Take a write lock (Postgres advisory lock), ensure repo is local, return guard.
    ///
    /// # Cross-machine guarantee
    ///
    /// When multiple nodes share a single Postgres database (the shared-Postgres
    /// deployment model), this lock prevents concurrent writes to the same repo
    /// across machines. The lock has no effect across separate Postgres instances
    /// (federated per-node-DB topology).
    ///
    /// # Rolling upgrade caveat (SHA-256 re-keying)
    ///
    /// This function hashes `(owner_slug, repo_name)` with SHA-256 to produce a
    /// stable `i64` key. Earlier builds used `std::collections::DefaultHasher`,
    /// whose algorithm is not frozen by the Rust standard and has already
    /// shifted across toolchain versions. The SHA-256 swap re-keys *every*
    /// repo: an old-binary node holding the legacy `DefaultHasher` key and a
    /// new-binary node holding the SHA-256 key for the same repo compute
    /// *different* i64 keys, so PostgreSQL treats them as independent locks and
    /// the cross-machine write-exclusion this lock provides is lost for the
    /// duration of a rolling upgrade.
    ///
    /// The accepted remediation (see issue #210) is operational: during a
    /// shared-Postgres rolling upgrade, **drain in-flight writes or cut over
    /// through a single node** (e.g. stop receive-pack / issue / pull / archive
    /// writers on the old version) before bringing new-binary nodes online. The
    /// window is bounded by the operator's rollout cadence. A future
    /// transition release could acquire both legacy and new keys for one cycle
    /// and drop the legacy one a release later; that's optional given the
    /// accepted-window path.
    pub async fn acquire_write(&self, owner_did: &str, repo_name: &str) -> Result<RepoWriteGuard> {
        self.acquire_write_inner(owner_did, repo_name, Some(self.lock_hold_timeout), true)
            .await
    }

    /// For merges, whose Git work has a separate deadline. Once the target
    /// ref lands, publication still gets its own transfer budget.
    pub async fn acquire_write_without_hold_deadline(
        &self,
        owner_did: &str,
        repo_name: &str,
    ) -> Result<RepoWriteGuard> {
        self.acquire_write_inner(owner_did, repo_name, None, true)
            .await
    }

    async fn acquire_write_inner(
        &self,
        owner_did: &str,
        repo_name: &str,
        hold_timeout: Option<Duration>,
        retry_lock: bool,
    ) -> Result<RepoWriteGuard> {
        let (owner_slug, local_path) = self.local_path(owner_did, repo_name)?;
        let lock_owner_slug = canonical_lock_owner_slug(owner_did);
        let lock_key = advisory_lock_key(&lock_owner_slug, repo_name);

        // Take the lock on a connection this guard will own for its whole
        // lifetime, so the release runs on the same session. `pg_try_advisory_lock`
        // with retry rather than a blocking acquire, so a stale lock from a crashed
        // connection cannot wedge us indefinitely.
        //
        // Each attempt checks a connection out and, on failure, returns it BEFORE
        // sleeping: a writer spinning on a contended repo must not pin a lock-pool
        // slot through its backoff, or a handful of spinners would starve the pool
        // for everyone else.
        //
        // Pool exhaustion is a DIFFERENT condition from "someone else holds the
        // lock" and is not retried here. Retrying it would burn all 60 attempts
        // against a pool that is full for reasons unrelated to this repo, and would
        // report a capacity problem as lock contention. It surfaces immediately with
        // its own message instead.
        // Cap the WALL CLOCK of the WAIT, not just the attempt count. 60 attempts
        // each pay a pool acquire (up to db_acquire_timeout_secs) plus a 1s sleep,
        // so an attempt-only bound reaches ~360s. This bounds the wait only; the
        // under-lock refresh below carries its own separate bound, so do not read
        // this as a total for `acquire_write` (see LOCK_ACQUIRE_DEADLINE).
        let deadline_budget = self.lock_acquire_deadline;
        let deadline = std::time::Instant::now() + deadline_budget;
        let mut lock_conn = None;
        let attempts = if retry_lock { 60 } else { 1 };
        for attempt in 0..attempts {
            // The advertised cap is WALL CLOCK, so the remaining budget must bound
            // every await in the loop, not just the sleep between attempts. A pool
            // checkout or a slow advisory query that starts just before the deadline
            // and lands after it would otherwise hold the write task past the budget
            // it was promised, which is exactly what the deadline exists to prevent.
            let left = match deadline.checked_duration_since(std::time::Instant::now()) {
                Some(left) if !left.is_zero() => left,
                _ => break,
            };
            // Bound the pool checkout by the remaining budget. A checkout that
            // would outlive the deadline is not worth starting: it either waits out
            // the full DB acquire timeout and fails anyway, or lands a connection
            // with no budget left to use it.
            let conn = match tokio::time::timeout(left, self.lock_pool.acquire()).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    // Saturation is surfaced HERE, in the request path, and
                    // deliberately not through /ready. Failing readiness on a full
                    // pool would pull this node out of routing, taking its reads
                    // with it and pushing its write load onto peers carrying the
                    // same load — the documented downward spiral. So the signals
                    // are: a retryable 503 to the caller (via the sqlx downcast on
                    // this error) and this log line for the operator.
                    //
                    // Logged at warn with the pool's own counters so an incident can
                    // tell "the pool is full" from "the database is gone" without
                    // reproducing it. Once per failed acquire, and a failed acquire
                    // already costs a multi-second timeout, so this cannot itself
                    // become a log flood.
                    warn!(
                        repo = %repo_name,
                        owner = %owner_slug,
                        pool_size = self.lock_pool.size(),
                        pool_idle = self.lock_pool.num_idle(),
                        err = %e,
                        "advisory-lock pool acquire failed — writes are being shed; \
                         raise TWIGPINE_DB_LOCK_POOL_MAX_CONNECTIONS or investigate long-held write locks"
                    );
                    return Err(anyhow::Error::new(LockPoolBusy))
                        .context(format!("advisory-lock pool exhausted or unreachable: {e}"));
                }
                Err(_) => {
                    // The pool checkout itself outlived the remaining budget. Same
                    // refusal as running out of attempts: the wall-clock cap is what
                    // is advertised, so a checkout that blows past it is contention
                    // the caller was promised would not happen.
                    warn!(
                        repo = %repo_name,
                        owner = %owner_slug,
                        waited_secs = deadline_budget.as_secs(),
                        "advisory-lock pool checkout exceeded the acquire deadline — shedding the write as busy"
                    );
                    return Err(anyhow::Error::new(RepoBusy).context(format!(
                        "advisory-lock pool checkout exceeded the {}s deadline for {owner_slug}/{repo_name}",
                        deadline_budget.as_secs()
                    )));
                }
            };
            // Bound the advisory query by the remaining budget too: a query that
            // starts with budget left but answers after the deadline must not be
            // accepted, or the cap is only as good as the fast path.
            let left = match deadline.checked_duration_since(std::time::Instant::now()) {
                Some(left) if !left.is_zero() => left,
                _ => break,
            };
            let mut probe = LockProbe::new(conn);
            let acquired = match tokio::time::timeout(left, probe.try_lock(lock_key)).await {
                Ok(Ok(acquired)) => acquired,
                Ok(Err(e)) => return Err(e).context("trying advisory lock"),
                Err(_) => {
                    // The query outlived the remaining budget. The probe's Drop
                    // closes its session, which cannot hold the lock it never
                    // confirmed taking, so this is a plain shed.
                    warn!(
                        repo = %repo_name,
                        owner = %owner_slug,
                        waited_secs = deadline_budget.as_secs(),
                        "advisory-lock query exceeded the acquire deadline — shedding the write as busy"
                    );
                    return Err(anyhow::Error::new(RepoBusy).context(format!(
                        "advisory-lock query exceeded the {}s deadline for {owner_slug}/{repo_name}",
                        deadline_budget.as_secs()
                    )));
                }
            };
            if acquired {
                lock_conn = probe.take_conn();
                break;
            }
            // Not acquired, and nothing is locked, so hand the connection back
            // before the backoff rather than holding a slot while idle.
            drop(probe);
            // Clamp the backoff to what is left of the budget: sleeping a full
            // second past the deadline would turn a short deadline into a longer
            // wait than the caller was promised.
            if attempt + 1 < attempts {
                let remaining = match deadline.checked_duration_since(std::time::Instant::now()) {
                    Some(remaining) if !remaining.is_zero() => remaining,
                    _ => break,
                };
                tokio::time::sleep(remaining.min(std::time::Duration::from_secs(1))).await;
            }
        }
        let Some(lock_conn) = lock_conn else {
            // Contention is transient, so this must NOT land as a 500. The detail
            // (which repo, which key, how long) goes to the log; the client gets a
            // retryable 503 with a fixed body via the `RepoBusy` downcast.
            warn!(
                repo = %repo_name,
                owner = %owner_slug,
                lock_key,
                waited_secs = deadline_budget.as_secs(),
                "advisory lock not acquired within the deadline — shedding the write as busy"
            );
            return Err(anyhow::Error::new(RepoBusy).context(format!(
                "could not acquire advisory lock within {}s for {owner_slug}/{repo_name}",
                deadline_budget.as_secs()
            )));
        };
        // From here the lock is HELD. Any early return must not simply drop the
        // connection back into the pool, so it is handed to the guard immediately
        // below and every exit after this point goes through the guard.
        let refresh_swap_authority = Arc::new(AtomicBool::new(true));
        let mut guard = RepoWriteGuard {
            owner_slug: owner_slug.clone(),
            repo_name: repo_name.to_string(),
            local_path: local_path.clone(),
            lock_key,
            conn: Some(lock_conn),
            tigris: self.tigris.clone(),
            lock_held_transfer_timeout: self.lock_held_transfer_timeout,
            lock_hold_deadline: hold_timeout.map(|t| Instant::now() + t),
            // Overwritten by the refresh below with the generation actually
            // observed under the lock. Only reachable unset when no backend is
            // configured, in which case `release` publishes nothing at all.
            publish_fence: UploadPrecondition::Unconditional,
            refresh_swap_authority: Some(refresh_swap_authority.clone()),
            // Seeded from whether a backend exists at all, so a cancelled
            // release can tell "there was nothing to publish" from "a publish
            // was possible and never started".
            publish_stage: Arc::new(PublishStageCell::seeded(match self.tigris {
                Some(_) => PublishStage::Idle,
                None => PublishStage::NoBackend,
            })),
            tree_settled: false,
            settlement_armed: Arc::new(AtomicBool::new(true)),
            path_handed_out: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            test_pre_unlock_gate: self.pre_unlock_gate.clone(),
            #[cfg(test)]
            pre_unlock_gate_reached: Arc::clone(&self.pre_unlock_gate_reached),
            #[cfg(test)]
            upload_site_reached: Arc::clone(&self.upload_site_reached),
        };

        // Always download the latest from Tigris before writing. Local disk may be
        // stale if another machine pushed since our last access. The guard already
        // owns the lock + its connection, so a cancellation here drops through Drop.
        if let Some(ref tigris) = self.tigris {
            // ONE budget for the whole refresh, covering the HEAD and the download
            // together. Both run with the lock held and a lock-pool slot pinned, so
            // bounding only the download would leave a mute endpoint able to hold
            // both indefinitely on the HEAD, and bounding them separately would make
            // worst-case occupancy two budgets instead of one.
            // The refresh's own bound, clamped to what is left of this
            // guard's lock-hold deadline: the two compose, they do not add.
            let refresh_bound = guard.hold_bounded(self.lock_held_transfer_timeout);
            let refreshed = match refresh_bound {
                None => None,
                Some(bound) => {
                    bounded_transfer(
                        "acquire-refresh",
                        repo_name,
                        bound,
                        async {
                    // The HEAD and the download fail for epistemically DIFFERENT
                    // reasons, so they are kept apart rather than collapsed into one
                    // `Result`. A failed HEAD leaves us not knowing whether an archive
                    // exists at all, which is the same state a timeout leaves us in;
                    // a failed download after a successful HEAD tells us an archive is
                    // there and unreadable. Only the second licenses the local
                    // fallback. Collapsing them (the `unwrap_or(false)` this replaced
                    // read a HEAD error as "no archive") skipped the refresh silently
                    // and then re-uploaded over a possibly-newer archive.
                    //
                    // `head_etag` rather than `exists`: the same request answers
                    // both questions, and the ETag it carries is the generation
                    // this write is based on. Carrying it to the release-side
                    // publish is what lets the store refuse a stale PUT, which
                    // is the only place that fence can hold: dropping an
                    // in-flight upload's future does not stop the request the
                    // server is already processing.
                    match tigris.head_etag(&owner_slug, repo_name).await {
                        Ok(Some(etag)) => {
                            debug!(repo = %repo_name, "write acquire: downloading latest from tigris");
                            let fence = UploadPrecondition::IfMatch(etag);
                            match tigris
                                .download(
                                    &owner_slug,
                                    repo_name,
                                    &local_path,
                                    Some(refresh_swap_authority.clone()),
                                )
                                .await
                            {
                                Ok(()) => Ok(fence),
                                Err(err) => Err(RefreshFailure::Download { err }),
                            }
                        }
                        Ok(None) => Ok(UploadPrecondition::IfAbsent),
                        Err(e) => Err(RefreshFailure::Unknown(e)),
                    }
                },
                    )
                    .await
                }
            };

            match refreshed {
                Some(Ok(fence)) => {
                    guard.publish_fence = fence;
                }
                Some(Err(RefreshFailure::Download { err, .. })) => {
                    // HEAD established a stored generation but the GET failed, so we
                    // do not know whether the local tree matches it. Proceeding on a
                    // cached copy and publishing fenced on the observed ETag can
                    // overwrite a newer archive with stale-local + this write.
                    let context = format!(
                        "tigris download failed during acquire_write for {owner_slug}/{repo_name}"
                    );
                    if err.is::<ArchiveTooLarge>() {
                        return Err(err.context(context));
                    }
                    warn!(repo = %repo_name, err = %err,
                        "write acquire: tigris download failed under the lock — refusing rather than writing against an unverified local tree");
                    return Err(
                        anyhow::Error::new(RepoUnavailable).context(format!("{context}: {err:#}"))
                    );
                }
                Some(Err(RefreshFailure::Unknown(e))) => {
                    // The HEAD itself failed, so we do not know whether a newer
                    // archive exists. Refuse for the same reason the timeout arm
                    // below refuses: proceeding would write against a possibly-stale
                    // tree and then re-upload over another node's newer archive. A
                    // transient object-storage blip costs a retryable refusal here,
                    // which is the cheaper failure than silent overwrite.
                    warn!(repo = %repo_name, err = %e,
                        "write acquire: tigris HEAD failed — refusing the write rather than \
                         guessing the archive is absent");
                    return Err(anyhow::Error::new(RepoUnavailable).context(format!(
                        "tigris HEAD failed before a write for {owner_slug}/{repo_name}"
                    )));
                }
                None => {
                    // TIMED OUT, which is NOT the same as failed, and must not reach
                    // the fallback above. Two reasons. We do not know whether we have
                    // the latest tree, so writing against the local copy and then
                    // re-uploading can silently overwrite another node's newer
                    // archive. Worse, the abandoned download's extraction runs in an
                    // uncancellable spawn_blocking that ends in remove_dir_all +
                    // rename over local_path, so proceeding would run git against a
                    // directory that a background task is about to delete.
                    //
                    // Refuse the acquire. Returning here drops the guard, whose Drop
                    // frees the lock and its pool slot.
                    revoke_swap_authority(&refresh_swap_authority);
                    //
                    // `error!`, not the sibling `warn!` above, and that is deliberate.
                    // The handler layer demotes every `RepoUnavailable` to warn because
                    // the common cause is an ordinary storage blip. A stall that ran out
                    // the whole bound is not that: it pinned a lock-pool slot for the
                    // full duration, and this raise-site `error!` is what keeps it
                    // paging. Do NOT "fix" it to match the arm above.
                    match refresh_bound {
                        Some(bound) => {
                            tracing::error!(
                                repo = %repo_name,
                                owner = %owner_slug,
                                bound_secs = bound.as_secs(),
                                "under-lock tigris refresh exceeded its bound, refusing the write"
                            );
                            return Err(anyhow::Error::new(RepoUnavailable).context(format!(
                                "tigris refresh exceeded the {}s under-lock bound for {owner_slug}/{repo_name}",
                                bound.as_secs()
                            )));
                        }
                        None => {
                            tracing::error!(
                                repo = %repo_name,
                                owner = %owner_slug,
                                "under-lock tigris refresh never started: the lock-hold deadline left no budget, refusing the write"
                            );
                            return Err(anyhow::Error::new(RepoUnavailable).context(format!(
                                "the lock-hold deadline left no budget for the under-lock tigris refresh for {owner_slug}/{repo_name}"
                            )));
                        }
                    }
                }
            }
        }

        if live_tree_publish_unresolved(&local_path) {
            return Err(anyhow::Error::new(RepoUnavailable).context(format!(
                "local tree for {owner_slug}/{repo_name} is quarantined and the refresh installed no confirmed replacement"
            )));
        }

        // Only when there is a stored archive to go back to. Without one this
        // tree is the only copy, and the next read uploads it, so refusing it
        // after a crash would take the repo offline and protect nothing.
        if !matches!(guard.publish_fence, UploadPrecondition::IfMatch(_)) {
            return Ok(guard);
        }
        // On the blocking pool with the guard inside, so a cancelled acquire
        // cannot leave a marker behind: the guard drops there and removes it.
        let deadline = guard.lock_hold_deadline;
        let (guard, marked) = guard
            .run_blocking(deadline, |guard| mark_write_started(&guard.local_path))
            .await
            .context("write marker task failed")?;
        match marked {
            Some(Ok(())) => Ok(guard),
            Some(Err(e)) => Err(anyhow::Error::new(RepoUnavailable).context(format!(
                "could not record the start of a write to {owner_slug}/{repo_name}: {e:#}"
            ))),
            None => Err(anyhow::Error::new(RepoUnavailable).context(format!(
                "the lock-hold deadline passed before a write to {owner_slug}/{repo_name} started"
            ))),
        }
    }

    /// Test-only convenience for callers that do not insert a row.
    #[cfg(test)]
    pub async fn init(&self, owner_did: &str, repo_name: &str) -> Result<PathBuf> {
        let initialized = self.init_local("git", owner_did, repo_name, "main")?;
        let path = initialized.path().to_path_buf();
        drop(self.spawn_initial_archive_upload(owner_did, repo_name, initialized));
        Ok(path)
    }

    pub(crate) fn init_local(
        &self,
        git_bin: &str,
        owner_did: &str,
        repo_name: &str,
        default_branch: &str,
    ) -> Result<InitializedRepo> {
        let (_, local_path) = self.local_path(owner_did, repo_name)?;
        let lock = crate::storage::archive::publish_lock(local_path.as_path());
        let _publish = lock.lock().expect("publish lock poisoned");
        store::init_bare_with_git(git_bin, &local_path, default_branch)
            .context("initializing bare repo")?;

        // A fresh repo is a confirmed tree by the same rule as the swap: nothing
        // has ever been published from it, so a marker a deleted predecessor left
        // at this path describes nothing and must not fence the new repo.
        clear_quarantine(&local_path, repo_name);

        Ok(InitializedRepo {
            identity: same_file::Handle::from_path(local_path.as_path()).ok(),
            path: local_path,
        })
    }

    pub(crate) fn spawn_initial_archive_upload(
        &self,
        owner_did: &str,
        repo_name: &str,
        initialized: InitializedRepo,
    ) -> Option<tokio::task::JoinHandle<Result<()>>> {
        let tigris = self.tigris.clone()?;
        let owner_slug = owner_did.replace([':', '/'], "_");
        let repo_name = repo_name.to_string();
        let path = initialized.path;
        Some(tokio::spawn(async move {
            // Never replace an archive another writer has already published.
            match tigris
                .upload(&owner_slug, &repo_name, &path, UploadPrecondition::IfAbsent)
                .await
            {
                Ok(_) => Ok(()),
                Err(UploadError::PreconditionLost { status }) => {
                    info!(repo = %repo_name, status, "dropped the empty-repo upload: another writer already published this repo");
                    Err(anyhow::anyhow!(
                        "empty-repo upload fenced: key already published (status {status})"
                    ))
                }
                Err(e) => {
                    warn!(repo = %repo_name, err = %e, "failed to upload new repo to tigris");
                    Err(anyhow::anyhow!("empty-repo upload failed: {e}"))
                }
            }
        }))
    }

    /// Upload a repo to Tigris after a write operation (push, merge, fork, etc.).
    /// Call this after any operation that modifies the git repo on disk.
    ///
    /// Returns `Err(UploadError::PreconditionLost)` when the create-only upload was
    /// refused because the key already exists. That is a DISTINCT outcome from a
    /// plain upload failure. The sole caller is fork creation, which uses the
    /// former to refuse the fork rather than create a DB record shadowed by an
    /// orphan other nodes would fetch. Plain upload failures are propagated so fork
    /// creation does not insert a DB row when the archive never landed.
    ///
    /// `attempt` is the identity the bytes are stamped with, and fork creation
    /// passes the `record.id` it is about to insert. That is what makes the
    /// object, the disk clone and the database row all name ONE attempt, so a
    /// later cleanup can be conditional on still owning the thing it is about to
    /// destroy instead of trusting the logical owner/name.
    pub async fn release_after_write(
        &self,
        owner_did: &str,
        repo_name: &str,
        attempt: &PublishAttemptId,
    ) -> Result<(), UploadError> {
        if let Some(ref tigris) = self.tigris {
            let (owner_slug, local_path) = match self.local_path(owner_did, repo_name) {
                Ok(p) => p,
                Err(e) => {
                    warn!(repo = %repo_name, err = %e, "rejected unsafe path in release_after_write");
                    // A path this node refused to build is a path nothing was
                    // ever sent to.
                    return Err(UploadError::NotPublished(e));
                }
            };
            // Create-only. The sole caller is fork creation, which rejects a
            // name conflict in the database before it clones anything, so the
            // key is expected absent here. A refusal therefore means someone
            // else already published this key.
            tigris
                .upload_tracked(
                    &owner_slug,
                    repo_name,
                    &local_path,
                    UploadPrecondition::IfAbsent,
                    attempt.clone(),
                    None,
                )
                .await?;
        }
        Ok(())
    }

    /// Whether an object store is configured. Used by purge-spam to decide
    /// whether a repo with no local copy can be a remote-unverified candidate
    /// (its emptiness verified under the lock after a refresh) versus fail-closed.
    pub fn has_object_store(&self) -> bool {
        self.tigris.is_some()
    }

    /// Try to take the per-repo advisory lock WITHOUT the write guard's
    /// download/upload pipeline: a bare lock for callers (purge-spam, the
    /// create/fork namespace serialization) that must serialize against the
    /// write path on the same key but are not themselves publishing a tree.
    ///
    /// Returns `Some(guard)` if the lock was free, `None` if another writer holds
    /// it (so the caller can skip rather than block). The guard holds a dedicated
    /// pooled connection for its whole lifetime, so the lock lives on that one
    /// connection and `release()` unlocks it on the SAME connection — a plain
    /// pool query could unlock on a different connection and silently fail.
    pub async fn try_lock_repo(
        &self,
        owner_did: &str,
        repo_name: &str,
    ) -> Result<Option<RepoLockGuard>> {
        self.try_lock_repo_on(&self.lock_pool, owner_did, repo_name)
            .await
    }

    pub(crate) async fn try_lock_repo_with_namespace(
        &self,
        owner_did: &str,
        namespace_owner: &str,
        repo_name: &str,
    ) -> Result<Option<RepoLockGuard>> {
        let _ = self.local_path(owner_did, repo_name)?;
        let _ = self.local_path(namespace_owner, repo_name)?;
        let owner_slug = canonical_lock_owner_slug(owner_did);
        let namespace_slug = canonical_lock_owner_slug(namespace_owner);
        let Some(mut guard) = self.try_lock_repo(owner_did, repo_name).await? else {
            return Ok(None);
        };
        let key = advisory_lock_key(&namespace_slug, repo_name);
        if namespace_slug != owner_slug && !guard.try_lock_namespace(key).await? {
            guard.release().await;
            return Ok(None);
        }
        Ok(Some(guard))
    }

    /// [`try_lock_repo`](Self::try_lock_repo) against a caller-chosen pool. The
    /// Postgres advisory lock is DATABASE-global, so the lock still mutually
    /// excludes holders of the same key from any other pool — only the connection
    /// the guard pins comes from `pool`. Backs the `lock_pool`-based delegators.
    async fn try_lock_repo_on(
        &self,
        pool: &PgPool,
        owner_did: &str,
        repo_name: &str,
    ) -> Result<Option<RepoLockGuard>> {
        let _ = self.local_path(owner_did, repo_name)?;
        let lock_owner_slug = canonical_lock_owner_slug(owner_did);
        let lock_key = advisory_lock_key(&lock_owner_slug, repo_name);
        let conn = pool.acquire().await.context("acquiring lock connection")?;
        // Route through LockProbe so a cancellation racing the query cannot
        // return a connection holding an acquired session lock to the pool:
        // the probe's Drop closes the session unless take_conn hands it out.
        let mut probe = LockProbe::new(conn);
        if !probe
            .try_lock(lock_key)
            .await
            .context("try advisory lock")?
        {
            return Ok(None);
        }
        let conn = probe
            .take_conn()
            .context("lock probe lost its connection after a confirmed acquire")?;
        Ok(Some(RepoLockGuard {
            conn: Some(conn),
            lock_key,
            namespace_key: None,
            repo_name: repo_name.to_string(),
        }))
    }

    /// Bounded-wait lock-only acquire, without any object-store I/O. Retries
    /// `try_lock_repo` with short backoff. Used by `create_repo` and `fork_repo`
    /// to serialize their existence-check -> write -> row-insert spans against a
    /// concurrent same-key purge (which holds this same lock across delete-row +
    /// remove-dir). A key held past the bounded wait surfaces as `Ok(None)`,
    /// which the create/fork handlers map to a retryable 503.
    pub async fn lock_repo_blocking(
        &self,
        owner_did: &str,
        repo_name: &str,
    ) -> Result<Option<RepoLockGuard>> {
        self.lock_repo_blocking_on(&self.lock_pool, owner_did, repo_name)
            .await
    }

    /// [`lock_repo_blocking`](Self::lock_repo_blocking) against a caller-chosen
    /// pool. The advisory lock is DB-global, so the guard mutually excludes the same
    /// key across pools; only the pinned connection comes from `pool`. Backs the
    /// `lock_pool`-based [`lock_repo_blocking`](Self::lock_repo_blocking) delegator.
    pub async fn lock_repo_blocking_on(
        &self,
        pool: &PgPool,
        owner_did: &str,
        repo_name: &str,
    ) -> Result<Option<RepoLockGuard>> {
        for attempt in 0..30 {
            if let Some(g) = self.try_lock_repo_on(pool, owner_did, repo_name).await? {
                return Ok(Some(g));
            }
            #[cfg(test)]
            if let Some(gate) = &self.lock_contended {
                gate.notify_one();
            }
            if attempt < 29 {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
        Ok(None)
    }

    /// Compute the local disk path and owner slug for a repo.
    ///
    /// Three-layer defence against path traversal:
    ///   1. Strict allowlist on `owner_did` and `repo_name` (no `..`, slashes,
    ///      null bytes, leading dots; length-bounded).
    ///   2. The joined path must remain rooted at `repos_dir`.
    ///   3. Every component of the joined path must be `Component::Normal`
    ///      (or the prefix/root from `repos_dir`); any `ParentDir`/`CurDir`
    ///      segment is rejected. This is the CodeQL-recognised barrier
    ///      pattern for `rust/path-injection`.
    fn local_path(
        &self,
        owner_did: &str,
        repo_name: &str,
    ) -> Result<(String, ValidatedRepoDiskPath)> {
        let owner_slug = owner_did.replace([':', '/'], "_");
        let local_path = validated_repo_disk_path(&self.repos_dir, owner_did, repo_name)?;
        Ok((owner_slug, local_path))
    }

    /// Did `attempt`'s fork archive land? Used to recover a create-only publish
    /// whose response was lost, instead of compensating it as a definite failure
    /// and fencing the fork name behind its own orphan.
    ///
    /// `Ok(false)` with no backend configured, where there is nothing to have
    /// landed in.
    pub async fn fork_attempt_landed(
        &self,
        owner_did: &str,
        repo_name: &str,
        attempt: &PublishAttemptId,
    ) -> Result<bool> {
        let Some(ref tigris) = self.tigris else {
            return Ok(false);
        };
        let (owner_slug, _) = self.local_path(owner_did, repo_name)?;
        tigris.attempt_landed(&owner_slug, repo_name, attempt).await
    }

    /// Best-effort cleanup when fork creation published an archive but failed to persist
    /// the database row. Removes the object-store key and the local mirror clone THIS
    /// ATTEMPT OWNS, so a retry is not blocked by its own orphan.
    ///
    /// Every destructive step is conditional on the resource still belonging to
    /// `attempt`. The unconditional version this replaces authorized itself with the
    /// logical owner/name, which identifies a namespace and not the attempt that owns a
    /// row, an object generation or a filesystem tree: recovery for a failed fork could
    /// observe `get_repo == None`, be overtaken by a successor that committed and
    /// returned 201, and then delete that successor's archive and directory. A second
    /// name lookup immediately before the delete only moves that window; the attempt
    /// guard removes it.
    pub async fn compensate_fork_archive(
        &self,
        owner_did: &str,
        repo_name: &str,
        disk_path: &Path,
        attempt: &PublishAttemptId,
    ) {
        if !self
            .delete_fork_archive_if_ours(owner_did, repo_name, attempt)
            .await
        {
            if let Some(ref tigris) = self.tigris {
                if let Ok((owner_slug, _)) = self.local_path(owner_did, repo_name) {
                    warn!(
                        repo = %repo_name,
                        attempt = %attempt,
                        "failed to delete fork archive during create_repo compensation — scheduling retry"
                    );
                    let tigris = tigris.clone();
                    let slug = owner_slug.clone();
                    let name = repo_name.to_string();
                    let attempt = attempt.clone();
                    tokio::spawn(async move {
                        retry_fork_archive_delete(&tigris, &slug, &name, &attempt).await;
                    });
                }
            }
        }
        self.remove_compensated_fork_clone(disk_path, attempt, "create_repo compensation");
    }

    /// Delete an attempt's stored fork archive when the store still holds it.
    ///
    /// Returns `true` when the archive is settled: deleted, already absent, or
    /// now belonging to another attempt (which must not be deleted). Returns
    /// `false` when the store could not confirm the delete, so the archive may
    /// still sit under the key.
    async fn delete_fork_archive_if_ours(
        &self,
        owner_did: &str,
        repo_name: &str,
        attempt: &PublishAttemptId,
    ) -> bool {
        let Some(ref tigris) = self.tigris else {
            return true;
        };
        let Ok((owner_slug, _)) = self.local_path(owner_did, repo_name) else {
            return true;
        };
        match tigris
            .delete_if_attempt_matches(&owner_slug, repo_name, attempt)
            .await
        {
            Ok(AttemptDelete::Deleted) | Ok(AttemptDelete::Absent) => true,
            Ok(AttemptDelete::NotOurs) => {
                info!(
                    repo = %repo_name,
                    attempt = %attempt,
                    "fork cleanup left the stored archive alone: it belongs to another attempt"
                );
                true
            }
            Err(e) => {
                warn!(
                    repo = %repo_name,
                    attempt = %attempt,
                    err = %e,
                    "failed to delete fork archive"
                );
                false
            }
        }
    }

    /// Discard an unresolved fork whose source changed visibility before
    /// starting a fresh fork under the same name.
    ///
    /// Returns `true` once the stored archive is settled and the kept clone
    /// (with its stamp) has been removed, so the caller may clone anew. When
    /// the archive cannot be deleted, the clone and stamp are kept and
    /// `false` is returned: the next retry repeats the discard instead of
    /// starting a fork that would collide with the leftover archive.
    pub async fn discard_unresolved_fork(
        &self,
        owner_did: &str,
        repo_name: &str,
        disk_path: &Path,
        attempt: &PublishAttemptId,
    ) -> bool {
        if !self
            .delete_fork_archive_if_ours(owner_did, repo_name, attempt)
            .await
        {
            warn!(
                repo = %repo_name,
                attempt = %attempt,
                "could not delete the discarded fork's archive; keeping its clone and stamp"
            );
            return false;
        }
        self.remove_compensated_fork_clone(disk_path, attempt, "visibility-change discard");
        true
    }

    /// Test seam shared by the compensation and discard cleanup paths: leave
    /// the fork clone in place when a test asks, otherwise remove only what
    /// still belongs to `attempt`.
    fn remove_compensated_fork_clone(
        &self,
        disk_path: &Path,
        attempt: &PublishAttemptId,
        reason: &str,
    ) {
        #[cfg(test)]
        if self.fork_clone_removal_fails {
            warn!(
                path = %disk_path.display(),
                attempt = %attempt,
                "test: leaving the fork clone in place during compensation"
            );
            return;
        }
        remove_fork_clone_if_ours(disk_path, attempt, reason);
    }

    /// Record on a kept clone's stamp what a retry needs to finish the fork
    /// instead of replacing it.
    pub(crate) fn mark_fork_unresolved(
        &self,
        disk_path: &Path,
        fork: &UnresolvedForkClone,
    ) -> std::io::Result<()> {
        #[cfg(test)]
        if self.fork_mark_unresolved_fails {
            debug_assert!(
                disk_path.is_dir(),
                "test: the fork clone must exist before it is marked unresolved"
            );
            warn!(
                path = %disk_path.display(),
                "test: refusing to mark the fork clone as unresolved"
            );
            return Err(std::io::Error::other("test: unresolved fork mark blocked"));
        }
        self::mark_fork_unresolved(disk_path, fork)
    }
}

/// Sidecar naming the attempt that owns a fork's on-disk clone, beside the
/// directory for the same reason the quarantine marker is: anything inside the
/// bare repo would be tarred into the archive and shipped to every node.
fn fork_attempt_path(disk_path: &Path) -> Option<PathBuf> {
    let parent = disk_path.parent()?;
    let file_name = disk_path.file_name()?.to_string_lossy().to_string();
    Some(parent.join(format!(".{file_name}.fork-attempt")))
}

/// Stamp a freshly cloned fork mirror with the attempt that created it. Written
/// before the archive upload, so every later cleanup can ask "is this still
/// mine?" of the directory as well as of the object.
pub(crate) fn claim_fork_disk_path(
    disk_path: &Path,
    attempt: &PublishAttemptId,
) -> std::io::Result<()> {
    let Some(path) = fork_attempt_path(disk_path) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "fork disk path has no stamp location",
        ));
    };
    // The stamp may be claimed BEFORE the mirror clone starts, when the owner
    // directory does not exist yet; create it so the claim is not silently lost
    // (a missing stamp makes every later ownership check refuse to clean).
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Write aside and rename: a failed write must not truncate an existing
    // unresolved stamp, which would lose the only record of the kept clone and
    // leave its archive unfinishable until an operator cleans it up.
    let staged = path.with_extension("fork-attempt.new");
    if let Err(e) =
        std::fs::write(&staged, attempt.as_str()).and_then(|()| std::fs::rename(&staged, &path))
    {
        warn!(
            path = %disk_path.display(),
            err = %e,
            "failed to stamp the fork clone with its attempt id — cleanup will refuse to \
             remove it rather than risk removing a successor's clone"
        );
        return Err(e);
    }
    Ok(())
}

/// Second line of the stamp on a clone kept because its upload may have landed.
const UNRESOLVED_FORK_SOURCE: &str = "unresolved-fork-of ";

/// A complete fork clone kept because its upload may have landed.
#[derive(Debug, PartialEq)]
pub(crate) struct UnresolvedForkClone {
    pub attempt: PublishAttemptId,
    pub source_id: String,
    /// The source's `policy_epoch` from before it was cloned. A fork takes the
    /// source's visibility when its row is inserted, so a clone from an earlier
    /// policy could expose content that was private at the time.
    pub source_policy: i64,
}

/// Record on a kept clone's stamp what a retry needs to finish the fork instead
/// of replacing it.
///
/// Written aside and renamed: a failed write must not cost the clone the stamp
/// it already has.
pub(crate) fn mark_fork_unresolved(
    disk_path: &Path,
    fork: &UnresolvedForkClone,
) -> std::io::Result<()> {
    let Some(path) = fork_attempt_path(disk_path) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "fork disk path has no stamp location",
        ));
    };
    let staged = path.with_extension("fork-attempt.new");
    let stamp = format!(
        "{}\n{UNRESOLVED_FORK_SOURCE}{} {}\n",
        fork.attempt, fork.source_id, fork.source_policy
    );
    if let Err(e) = std::fs::write(&staged, stamp).and_then(|()| std::fs::rename(&staged, &path)) {
        warn!(
            path = %disk_path.display(),
            err = %e,
            "failed to mark the kept fork clone as unresolved: a retry will not resume it"
        );
        return Err(e);
    }
    Ok(())
}

/// The clone `mark_fork_unresolved` kept, if it is still on disk. Read under the
/// repo lock.
pub(crate) fn unresolved_fork(disk_path: &Path) -> Option<UnresolvedForkClone> {
    if !disk_path.is_dir() {
        return None;
    }
    let stamp = std::fs::read_to_string(fork_attempt_path(disk_path)?).ok()?;
    let (attempt, rest) = stamp.split_once('\n')?;
    let (source_id, source_policy) = rest
        .trim_end()
        .strip_prefix(UNRESOLVED_FORK_SOURCE)?
        .rsplit_once(' ')?;
    Some(UnresolvedForkClone {
        attempt: PublishAttemptId::from_owned(attempt),
        source_id: source_id.to_string(),
        source_policy: source_policy.parse().ok()?,
    })
}

/// Drop the attempt stamp once the fork's row has committed and no cleanup may
/// ever remove this directory again.
///
/// Leaving the stamp would be harmless but misleading; removing it also means a
/// LATER attempt's cleanup finds no owner and therefore refuses to delete, which
/// is the safe direction.
pub(crate) fn release_fork_disk_claim(disk_path: &Path) {
    if let Some(path) = fork_attempt_path(disk_path) {
        let _ = std::fs::remove_file(path);
    }
}

/// Does the clone at `disk_path` still belong to `attempt`?
///
/// A missing stamp answers NO. That is the fail-safe direction: an unstamped
/// directory is one this attempt cannot prove it owns, and refusing to delete
/// leaves an orphan for an operator, while deleting wrongly destroys a
/// successor's repository after that successor has already returned success.
fn fork_clone_is_ours(disk_path: &Path, attempt: &PublishAttemptId) -> bool {
    fork_attempt_path(disk_path)
        .and_then(|p| std::fs::read_to_string(p).ok())
        .is_some_and(|stamp| stamp.lines().next() == Some(attempt.as_str()))
}

/// The name a claimed stamp is renamed to while the clone it names is being
/// removed: `.{name}.git.fork-attempt.removing.{attempt}`.
fn fork_removal_stamp_path(disk_path: &Path, attempt: &PublishAttemptId) -> Option<PathBuf> {
    let live = fork_attempt_path(disk_path)?;
    let name = live.file_name()?.to_string_lossy().to_string();
    Some(live.with_file_name(format!("{name}.removing.{attempt}")))
}

/// A cleanup that has established the clone at `disk_path` is still this
/// attempt's, kept apart from the removal itself so a test can interleave a
/// successor's clone and stamp between the steps.
struct ForkRemovalClaim {
    disk_path: PathBuf,
    /// The stamp this claim renamed aside. Only this path is ever removed, so a
    /// successor's stamp written at the live path afterwards survives.
    claimed_stamp: PathBuf,
    reason: String,
}

/// Claim the clone at `disk_path` for `attempt`, by RENAMING its stamp.
///
/// Read first, then claim, and never the other way round. The refusal path is a
/// pure read that touches nothing, so the rightful owner's own concurrent
/// cleanup always finds its own stamp where it left it; a protocol that renamed
/// first and renamed back on a foreign stamp would open exactly the window it
/// was meant to close.
///
/// `None` means the stamp is missing, names another attempt, or was claimed by a
/// concurrent remover for the same attempt. In every one of those cases nothing
/// on disk has been changed by this call.
fn begin_fork_removal(
    disk_path: &Path,
    attempt: &PublishAttemptId,
    reason: &str,
) -> Option<ForkRemovalClaim> {
    if !fork_clone_is_ours(disk_path, attempt) {
        info!(
            path = %disk_path.display(),
            attempt = %attempt,
            reason,
            "left the fork clone alone: it no longer belongs to this attempt"
        );
        return None;
    }
    let live = fork_attempt_path(disk_path)?;
    let claimed_stamp = fork_removal_stamp_path(disk_path, attempt)?;
    // The rename is the claim, and it is taken BEFORE the tree is touched. The
    // ownership read above is already stale by the time it returns: a successor
    // can clone and stamp between it and any later unlink of the live path, and
    // an unconditional unlink would then destroy the successor's ownership.
    match std::fs::rename(&live, &claimed_stamp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // A concurrent remover for this same attempt claimed it first. It
            // owns the removal; doing it twice is what would race.
            info!(
                path = %disk_path.display(),
                attempt = %attempt,
                reason,
                "left the fork clone alone: another cleanup for this attempt already claimed it"
            );
            return None;
        }
        Err(e) => {
            warn!(
                path = %disk_path.display(),
                attempt = %attempt,
                err = %e,
                reason,
                "could not claim the fork clone's stamp — leaving the clone alone rather than \
                 removing a tree this attempt cannot prove it still owns"
            );
            return None;
        }
    }
    Some(ForkRemovalClaim {
        disk_path: disk_path.to_path_buf(),
        claimed_stamp,
        reason: reason.to_string(),
    })
}

impl ForkRemovalClaim {
    /// Remove the clone. `false` means the tree is still there, so the caller
    /// must not go on to drop the stamp that describes it.
    fn remove_tree(&self) -> bool {
        match std::fs::remove_dir_all(&self.disk_path) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => {
                warn!(
                    path = %self.disk_path.display(),
                    err = %e,
                    reason = %self.reason,
                    "failed to remove fork clone"
                );
                false
            }
        }
    }

    /// Drop the RENAMED stamp now that the clone it named is gone.
    ///
    /// The live stamp path is never touched after the claim, so a successor that
    /// cloned into the freed name and stamped it keeps its ownership.
    fn finish(self) {
        let _ = std::fs::remove_file(&self.claimed_stamp);
    }
}

/// Remove a fork's clone only while it is still this attempt's.
pub(crate) fn remove_fork_clone_if_ours(
    disk_path: &Path,
    attempt: &PublishAttemptId,
    reason: &str,
) {
    // No directory-absent early return. The old one unlinked the live stamp
    // unconditionally on an `exists()` that is stale the moment it answers, which
    // is the most reachable form of the race this protocol closes: a successor
    // that clones and stamps in that window lost its stamp. An absent directory
    // routes through the claim like every other case, and `remove_tree` tolerates
    // the `NotFound` it gets.
    let Some(claim) = begin_fork_removal(disk_path, attempt, reason) else {
        return;
    };
    if !claim.remove_tree() {
        return;
    }
    claim.finish();
}

async fn retry_fork_archive_delete(
    tigris: &RepoArchive,
    owner_slug: &str,
    repo_name: &str,
    attempt: &PublishAttemptId,
) {
    const MAX_ATTEMPTS: u32 = 6;
    for n in 0..MAX_ATTEMPTS {
        // Re-evaluated on EVERY retry, not resolved once before the loop. The
        // whole point of retrying is that time passes, and the ownership gap the
        // unconditional version left open widened with each attempt: a successor
        // that commits between retry 2 and retry 3 would still have had its
        // archive deleted by retry 3.
        match tigris
            .delete_if_attempt_matches(owner_slug, repo_name, attempt)
            .await
        {
            Ok(AttemptDelete::Deleted) => {
                info!(
                    repo = %repo_name,
                    attempt = n,
                    "fork archive compensation delete succeeded on retry"
                );
                return;
            }
            Ok(AttemptDelete::Absent) => return,
            Ok(AttemptDelete::NotOurs) => {
                info!(
                    repo = %repo_name,
                    "fork archive compensation stopped retrying: the stored archive now \
                     belongs to another attempt"
                );
                return;
            }
            Err(e) if n + 1 < MAX_ATTEMPTS => {
                warn!(
                    repo = %repo_name,
                    attempt = n,
                    err = %e,
                    "fork archive compensation delete failed — retrying"
                );
                tokio::time::sleep(Duration::from_secs(1u64 << n.min(4))).await;
            }
            Err(e) => {
                warn!(
                    repo = %repo_name,
                    err = %e,
                    "fork archive compensation delete failed after all retries — operator cleanup required"
                );
            }
        }
    }
}

/// A repository disk path that has passed the three-layer validation barrier.
///
/// Only [`validated_repo_disk_path`] may construct this type, so sinks such as
/// `remove_dir_all` / `rename` can take it and static analysers can treat it as
/// sanitised input (CodeQL `rust/path-injection`).
#[derive(Debug, Clone)]
pub struct ValidatedRepoDiskPath(PathBuf);

impl ValidatedRepoDiskPath {
    pub(crate) fn as_path(&self) -> &Path {
        &self.0
    }

    pub(crate) fn into_path_buf(self) -> PathBuf {
        self.0
    }
}

impl std::ops::Deref for ValidatedRepoDiskPath {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for ValidatedRepoDiskPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

/// The three-layer validated form of `store::repo_disk_path`, with NO Tigris fetch and
/// no `RepoStore` (#173 round 11, F3). Extracted from `RepoStore::local_path` so a
/// second caller that must not pull a cold repo gets the same barrier instead of the
/// raw join.
pub(crate) fn validated_repo_disk_path(
    repos_dir: &Path,
    owner_did: &str,
    repo_name: &str,
) -> Result<ValidatedRepoDiskPath> {
    validate_path_components(owner_did, repo_name)?;

    let owner_slug = owner_did.replace([':', '/'], "_");
    let local_path = repos_dir.join(&owner_slug).join(format!("{repo_name}.git"));

    if !local_path.starts_with(repos_dir) {
        anyhow::bail!(
            "computed repo path escaped repos_dir: {}",
            local_path.display()
        );
    }

    // Explicit component walk, sanitisation barrier that static analysers
    // (CodeQL `rust/path-injection`) recognise. The path must be composed entirely
    // of Normal segments after the root prefix; any ParentDir or CurDir component
    // is a traversal attempt.
    for component in local_path.components() {
        use std::path::Component;
        match component {
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {}
            Component::ParentDir => {
                anyhow::bail!("path contains parent-directory component");
            }
            Component::CurDir => {
                anyhow::bail!("path contains current-directory component");
            }
        }
    }

    Ok(ValidatedRepoDiskPath(local_path))
}

/// Revoke an in-flight publish swap. Any worker that has not yet claimed the
/// commit token will refuse before touching the live tree.
pub(crate) fn revoke_swap_authority(authority: &AtomicBool) {
    authority.store(false, Ordering::Release);
}

/// Claim exclusive rights to perform the destructive publish swap. Revocation and
/// commit are mutually exclusive: only one caller can win the `true -> false`
/// transition, and that caller alone may remove/rename the live directory.
pub(crate) fn try_claim_swap_commit(authority: &AtomicBool) -> bool {
    authority
        .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

/// Swap a finished extraction into a validated live repo path. The caller must pass
/// the path returned from [`validated_repo_disk_path`]; this is the CodeQL barrier
/// for `rust/path-injection` on the remove/rename sink.
pub(crate) fn swap_extracted_into_validated_repo(
    validated_path: &ValidatedRepoDiskPath,
    tmp_dir: &Path,
    swap_authority: Option<&Arc<AtomicBool>>,
) -> Result<()> {
    let live = validated_path.as_path();
    let lock = crate::storage::archive::publish_lock(live);
    let _publish = lock.lock().expect("publish lock poisoned");
    if let Some(authority) = swap_authority {
        if !try_claim_swap_commit(authority) {
            let _ = std::fs::remove_dir_all(tmp_dir);
            anyhow::bail!("publish swap revoked after lock ownership ended");
        }
    }
    if live.exists() {
        std::fs::remove_dir_all(live).context("removing stale repo dir")?;
    }
    std::fs::rename(tmp_dir, live).context("swapping extracted repo into place")?;
    // THE CLEAR BELONGS HERE, to the event that installs a confirmed generation,
    // not to the callers that happen to observe one. This is the only function
    // that replaces a live tree with a stored archive, so every present and
    // future download site inherits the clear with no rule to remember, and a
    // marker left beside a tree that no longer exists cannot fence the archive
    // that replaces it.
    //
    // The log field is derived from the directory name (so it reads `name.git`
    // at this one site) rather than threaded down: carrying `repo_name` through
    // `decompress_repo` and `download_to` costs two signatures and a clone into
    // the spawn_blocking closure, for a log field.
    let logged_name = live
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    clear_quarantine(live, &logged_name);
    Ok(())
}

/// How long the under-lock reconciliation HEAD gets. Separate from (and much
/// smaller than) the publish bound it follows: it runs after a transfer that has
/// already used its whole budget, with the advisory lock and a lock-pool slot
/// still pinned, so it must be an addendum rather than a second budget.
const RECONCILE_BOUND: Duration = Duration::from_secs(5);

/// The sidecar that marks a live repo tree as QUARANTINED: present on disk, but
/// with no confirmed object-store generation behind it.
///
/// A sibling dotfile rather than something inside the repo directory, for two
/// reasons. Anything under the bare repo would be tarred into the next archive
/// and shipped to every node that downloads it, and the marker has to survive
/// exactly as long as the directory it describes — a swap that replaces the
/// directory wholesale must not carry the old marker along inside it.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct QuarantineMarker {
    /// The attempt whose PUT was left unresolved. `None` when the bound expired
    /// with no dispatched attempt to name (a state that should compensate rather
    /// than quarantine, kept representable so a marker is never unparseable).
    attempt: Option<String>,
    at: chrono::DateTime<chrono::Utc>,
    /// Set while a write is running: the process doing the writing. That process
    /// keeps serving the tree and settles the marker itself when the write ends.
    /// To any other process the writer died mid-write, and no code of its own
    /// ran to say what it left behind, so the tree is unconfirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    writer: Option<String>,
}

/// Identifies this process in [`QuarantineMarker::writer`]. Random rather than a
/// pid, which a restarted container gets again.
fn this_process() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| uuid::Uuid::new_v4().to_string())
}

/// Record on disk that this process is about to write to the live tree, so a
/// process killed before the write is settled leaves a marker behind. Nothing
/// else can: `Drop` does not run on a kill.
///
/// Renamed into place because reads of the same tree go on during the write and
/// a half-written marker would refuse them. Synced so that it also survives the
/// machine going down.
fn mark_write_started(local_path: &Path) -> Result<()> {
    let path = quarantine_path(local_path).context("repository path has no parent")?;
    let parent = path.parent().context("marker path has no parent")?;
    let body = serde_json::to_vec(&QuarantineMarker {
        attempt: None,
        at: chrono::Utc::now(),
        writer: Some(this_process().to_string()),
    })?;
    let staged = path.with_extension("quarantine.tmp");
    let mut file = std::fs::File::create(&staged).context("creating the write marker")?;
    std::io::Write::write_all(&mut file, &body).context("writing the write marker")?;
    file.sync_all().context("syncing the write marker")?;
    std::fs::rename(&staged, &path).context("installing the write marker")?;
    std::fs::File::open(parent)
        .and_then(|dir| dir.sync_all())
        .context("syncing the repository directory")
}

/// Remove the marker [`mark_write_started`] left, and only that one: a marker
/// that records an unresolved publish stays.
fn clear_write_started(local_path: &Path, repo_name: &str) {
    let ours = quarantine_path(local_path)
        .and_then(|path| std::fs::read(path).ok())
        .and_then(|body| serde_json::from_slice::<QuarantineMarker>(&body).ok())
        .is_some_and(|marker| marker.writer.as_deref() == Some(this_process()));
    if ours {
        clear_quarantine(local_path, repo_name);
    }
}

/// What the sidecar says about a live tree, when it says anything.
///
/// `Unreadable` is a value of its own rather than a marker with no attempt,
/// because they carry different facts: a corrupt sidecar cannot identify a
/// publish attempt, while a marker that genuinely names none records a definite
/// non-publication.
enum Quarantine {
    Marker(QuarantineMarker),
    Unreadable,
}

/// Quarantines whose sidecar could not be written, held here so the withholding
/// contract does not rest on a single `fs::write`. A full disk or a read-only
/// mount fails that write, and without this the tree it was meant to withhold is
/// served as an ordinary read.
///
/// The two media are complementary and both are consulted: disk survives a
/// restart, the map survives a filesystem that will not take the file.
///
/// Never evicted, the same shape and bound as `tigris::publish_lock`: one entry
/// per repo path that ever failed to write a marker, removed on every clear and
/// on every later successful write.
static UNWRITTEN_QUARANTINES: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<PathBuf, QuarantineMarker>>,
> = std::sync::OnceLock::new();

fn unwritten_quarantines(
) -> &'static std::sync::Mutex<std::collections::HashMap<PathBuf, QuarantineMarker>> {
    UNWRITTEN_QUARANTINES.get_or_init(Default::default)
}

/// Sidecar path for a live repo directory: `.{name}.git.quarantine` beside it.
pub(crate) fn quarantine_path(local_path: &Path) -> Option<PathBuf> {
    let parent = local_path.parent()?;
    let file_name = local_path.file_name()?.to_string_lossy().to_string();
    Some(parent.join(format!(".{file_name}.quarantine")))
}

/// Mark the live tree as carrying an unresolved generation. Reads must reconcile
/// it before serving; nothing may delete it, because the PUT may have landed and
/// this can be the only local copy.
pub(crate) fn quarantine_local_tree(
    local_path: &Path,
    repo_name: &str,
    attempt: Option<&PublishAttemptId>,
) {
    let Some(path) = quarantine_path(local_path) else {
        return;
    };
    let marker = QuarantineMarker {
        attempt: attempt.map(|a| a.as_str().to_string()),
        at: chrono::Utc::now(),
        writer: None,
    };
    let written = serde_json::to_vec(&marker)
        .map_err(|e| e.to_string())
        .and_then(|body| std::fs::write(&path, body).map_err(|e| e.to_string()));
    match written {
        Ok(()) => {
            // The disk marker is now the authority for this path, so the shadow
            // an earlier failed write left has to go. Leaving it would keep
            // refusing after a confirmation cleared the file.
            unwritten_quarantines()
                .lock()
                .expect("quarantine map poisoned")
                .remove(&path);
            warn!(
                repo = %repo_name,
                attempt = ?marker.attempt,
                "quarantined the local tree: its publish outcome is unresolved, so reads must \
                 reconcile it against the store before serving it"
            );
        }
        Err(e) => {
            unwritten_quarantines()
                .lock()
                .expect("quarantine map poisoned")
                .insert(path.clone(), marker.clone());
            warn!(
                repo = %repo_name,
                err = %e,
                attempt = ?marker.attempt,
                "could not write the quarantine marker — holding the quarantine in memory \
                 for this process instead, so reads still refuse this tree"
            );
        }
    }
}

/// Lift a quarantine. Called wherever the live tree becomes a CONFIRMED
/// generation again: a publish the store acknowledged, an under-lock refresh
/// that overwrote the tree from the stored archive, a reconciliation that found
/// the attempt did land, or an invalidation that removed the tree entirely.
pub(crate) fn clear_quarantine(local_path: &Path, repo_name: &str) {
    let Some(path) = quarantine_path(local_path) else {
        return;
    };
    // The map first: a clear that dropped the file and left the shadow would
    // keep refusing a tree the store has already confirmed.
    unwritten_quarantines()
        .lock()
        .expect("quarantine map poisoned")
        .remove(&path);
    match std::fs::remove_file(&path) {
        Ok(()) => debug!(repo = %repo_name, "cleared the local tree's quarantine"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => warn!(
            repo = %repo_name,
            err = %e,
            "failed to clear the quarantine marker — reads will keep refusing this repo"
        ),
    }
}

/// The quarantine on a live tree, when there is one. Disk first, then the
/// in-memory shadow for the markers that could not be written.
fn read_quarantine(local_path: &Path) -> Option<Quarantine> {
    let path = quarantine_path(local_path)?;
    let unwritten = || {
        unwritten_quarantines()
            .lock()
            .expect("quarantine map poisoned")
            .get(&path)
            .cloned()
            .map(Quarantine::Marker)
    };
    match std::fs::read(&path) {
        // An unparseable marker still means quarantined, and it means something
        // NARROWER than "no attempt": nothing can say what it is waiting on, so
        // it fails shut rather than resolving as a definite non-publication.
        Ok(body) => match serde_json::from_slice::<QuarantineMarker>(&body) {
            // This process's own write is not a quarantine. One it failed to
            // write over this marker still is.
            Ok(marker) if marker.writer.as_deref() == Some(this_process()) => unwritten(),
            Ok(marker) => Some(Quarantine::Marker(marker)),
            Err(_) => Some(Quarantine::Unreadable),
        },
        Err(_) => unwritten(),
    }
}

/// Is the live tree at `local_path` carrying a publish nobody has resolved?
///
/// For readers that resolve the disk path themselves and never ask the store, so
/// they cannot go through [`RepoStore::confirm_live_tree`]. Both media and both
/// marker shapes count: an unresolved publish is unresolved whether the sidecar
/// names an attempt, names none, or cannot be parsed at all.
///
/// Distinct from the operator-level `quarantined` flag on a repo row, which is a
/// different concept with the same word attached to it.
pub(crate) fn live_tree_publish_unresolved(local_path: &Path) -> bool {
    read_quarantine(local_path).is_some()
}

/// Remove a refused write from the unlocked read cache so `acquire` cannot serve
/// a tree that never landed in object storage.
fn invalidate_local_write_cache(local_path: &Path, repo_name: &str, reason: &str) {
    if !local_path.exists() {
        clear_quarantine(local_path, repo_name);
        return;
    }
    // Order matters: drop the marker only after the tree it describes is gone,
    // so a failed removal leaves the quarantine standing rather than clearing
    // the way for the tree it could not delete.
    if let Err(e) = std::fs::remove_dir_all(local_path) {
        warn!(
            repo = %repo_name,
            path = %local_path.display(),
            err = %e,
            reason,
            "failed to invalidate local write cache after a refused publish"
        );
    } else {
        clear_quarantine(local_path, repo_name);
        debug!(
            repo = %repo_name,
            reason,
            "invalidated local write cache after a refused publish"
        );
    }
}

impl RepoStore {
    pub(crate) async fn recover_quarantined_repo(
        &self,
        owner_did: &str,
        repo_name: &str,
    ) -> Result<()> {
        let (owner_slug, live) = self.local_path(owner_did, repo_name)?;
        let tigris = self.tigris.as_ref().context("no object store configured")?;
        let guard = self
            .try_lock_repo(owner_did, repo_name)
            .await?
            .context("repository is locked; retry after the active writer exits")?;
        anyhow::ensure!(
            matches!(
                read_quarantine(&live),
                Some(Quarantine::Marker(QuarantineMarker { attempt: None, .. }))
            ),
            "repository does not have a no-attempt quarantine marker"
        );
        let exists = tokio::time::timeout(
            self.lock_held_transfer_timeout,
            tigris.exists(&owner_slug, repo_name),
        )
        .await
        .context("timed out checking for a stored archive")??;
        anyhow::ensure!(!exists, "a stored archive exists; use the normal refresh");

        let repo_name = repo_name.to_owned();
        let (guard, result) = tokio::task::spawn_blocking(move || {
            // Keep the advisory lock even if the caller drops the future.
            let result = Self::install_recovery_tree(&live, &repo_name);
            (guard, result)
        })
        .await
        .context("repository recovery worker failed")?;
        guard.release().await;
        result
    }

    fn install_recovery_tree(live: &ValidatedRepoDiskPath, repo_name: &str) -> Result<()> {
        let parent = live
            .parent()
            .context("repository has no parent directory")?;
        let staged = parent.join(format!(".{repo_name}.git.recovery"));
        anyhow::ensure!(
            staged
                .symlink_metadata()
                .with_context(|| format!("opening staged recovery backup {}", staged.display()))?
                .is_dir(),
            "stage an operator-verified bare backup in {}",
            staged.display()
        );
        let (status, stdout, _) = super::visibility_pack::run_bounded_git_raw(
            "git",
            &["--git-dir=.", "rev-parse", "--is-bare-repository"],
            &staged,
            b"",
            std::time::Instant::now() + Duration::from_secs(5),
        )?;
        anyhow::ensure!(
            status.success() && stdout == b"true\n",
            "recovery backup is not a bare repository: {}",
            staged.display()
        );
        let lock = crate::storage::archive::publish_lock(live);
        let _publish = lock.lock().expect("publish lock poisoned");
        if live.try_exists()? {
            let saved = parent.join(format!(
                ".{repo_name}.git.quarantined-{}",
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir(&saved).context("creating quarantine backup directory")?;
            let saved_path = saved.join("repo.git");
            std::fs::rename(live, &saved_path).context("preserving quarantined repository")?;
            info!(path = %saved_path.display(), "preserved quarantined repository");
        }
        std::fs::rename(&staged, live).context("installing verified recovery backup")?;
        clear_quarantine(live, repo_name);
        anyhow::ensure!(
            !live_tree_publish_unresolved(live),
            "backup installed but quarantine marker could not be cleared"
        );
        Ok(())
    }

    /// Refresh the local copy from the authoritative object-store archive so an
    /// emptiness recheck reflects remote state (used by purge-spam on a Tigris
    /// deployment, where the admin node's local disk can be stale). Downloads
    /// the archive over the local path when it exists; a no-op when no object
    /// store is configured (single-machine). Errors propagate so the caller can
    /// fail closed rather than delete on a stale-local view.
    /// Returns the archive generation the refresh verified (its ETag), so the
    /// caller can fence a later delete on exactly the view it checked.
    pub async fn refresh_from_archive(
        &self,
        owner_did: &str,
        repo_name: &str,
    ) -> Result<Option<String>> {
        let Some(ref store) = self.tigris else {
            return Ok(None);
        };
        let (owner_slug, local_path) = self.local_path(owner_did, repo_name)?;
        let Some(generation) = store.head_generation(&owner_slug, repo_name).await? else {
            return Ok(None);
        };
        store
            .download(&owner_slug, repo_name, &local_path, None)
            .await?;
        Ok(generation.etag)
    }

    /// Delete the object-store archive for a repo. A no-op when no object store
    /// is configured. Used by purge-spam so a deleted repo's archive cannot be
    /// downloaded into a later repo created with the same owner/name. The
    /// delete is fenced on the generation the store sees, so a cross-node
    /// publish racing the purge makes it fail rather than erasing the
    /// successor's archive.
    /// `expected` is the generation the caller verified empty (an ETag from
    /// [`refresh_from_archive`]); a moved generation means a PUT landed after
    /// the check and the archive must be kept, so `Ok(false)` is a skip.
    pub async fn delete_archive(
        &self,
        owner_did: &str,
        repo_name: &str,
        expected: Option<&str>,
    ) -> Result<bool> {
        let Some(ref store) = self.tigris else {
            return Ok(true);
        };
        let (owner_slug, _local_path) = self.local_path(owner_did, repo_name)?;
        store.delete_current(&owner_slug, repo_name, expected).await
    }

    /// The bound applied to transfers that run while a repo lock is held.
    pub(crate) fn transfer_bound(&self) -> std::time::Duration {
        self.lock_held_transfer_timeout
    }
}

/// Strict allowlist validator for `owner_did` and `repo_name`.
///
/// Rejects any character that isn't explicitly safe, plus length and
/// special-sequence checks (`..`, leading `.`, leading `-`).
fn validate_path_components(owner_did: &str, repo_name: &str) -> Result<()> {
    validate_owner_did(owner_did)?;
    validate_repo_name(repo_name)?;
    Ok(())
}

/// Validate a peer-supplied `owner/name` sync slug and return its two halves.
///
/// The sync queue carries a single `repo` string that peers control, and the
/// worker turns it into a filesystem path. `PathBuf::join` does not normalize,
/// and an absolute second component replaces the accumulated path, so an
/// unvalidated `a//tmp/x` resolved to `/tmp/x.git` outside `repos_dir` (#272).
///
/// The halves are checked with the same validators that guard
/// `RepoStore::local_path`, so there is one owner rule and one name rule in the
/// crate. The one rule added here is the leading `.`/`-` check on the owner
/// half: `validate_owner_did` has no such rule (it also serves full DIDs, which
/// always start with `d`), and without it an owner half of `.` puts a
/// peer-controlled mirror at the `repos_dir` root, which canonicalizes back
/// inside the root and so passes containment.
pub(crate) fn validate_repo_slug(slug: &str) -> Result<(&str, &str)> {
    let mut parts = slug.split('/');
    let (Some(owner), Some(name)) = (parts.next(), parts.next()) else {
        anyhow::bail!("repo slug must be 'owner/name'");
    };
    if parts.next().is_some() {
        anyhow::bail!("repo slug must contain exactly one '/'");
    }
    if owner.is_empty() || name.is_empty() {
        anyhow::bail!("repo slug has an empty owner or name");
    }
    if owner.starts_with('.') || owner.starts_with('-') {
        anyhow::bail!("repo slug owner must not start with '.' or '-'");
    }
    // The owner half becomes one path component, so it is bounded by NAME_MAX
    // (255), not by the DID column's 256. The two differ by exactly one, and
    // that one length is the gap that matters: validate_owner_did accepts 256,
    // create_dir_all then fails with ENAMETOOLONG on every attempt, and the
    // worker leaves such a row pending, so it is re-picked forever. Rejecting
    // it here means an undeliverable slug never enters the queue at all.
    if owner.len() > 255 {
        anyhow::bail!("repo slug owner exceeds 255 chars");
    }
    validate_owner_did(owner)?;
    validate_repo_name(name)?;
    Ok((owner, name))
}

/// The answer from [`path_within_root`].
///
/// Three-valued rather than a bool because the two negative answers call for
/// opposite handling. `Outside` is a deterministic verdict about a hostile or
/// misconfigured path: the same input fails the same way forever, so the caller
/// can retire the work. `IoError` says the question could not be answered at
/// all (EACCES, an unmounted root), which is transient, so the caller must keep
/// the work and try again rather than permanently retire a legitimate repo.
#[derive(Debug)]
pub(crate) enum Containment {
    /// The candidate resolves inside the root.
    Contained,
    /// The candidate resolves outside the root.
    Outside,
    /// The filesystem could not answer the question.
    IoError(std::io::Error),
}

/// Does `candidate` canonically resolve inside `root`?
///
/// The third layer of path defence, after the character allowlist and the
/// component walk on `RepoStore::local_path`. Those two read the path as text
/// and cannot see a symlink standing between the root and the target (#272).
///
/// One contract covers both the clone and the fetch branch. `symlink_metadata`
/// decides which:
///
///   * The candidate exists (including as a symlink), so the candidate itself is
///     canonicalized. That resolves the link and catches a mirror path that is a
///     symlink to a bare repo outside the root, which a parent-only check misses
///     entirely: the parent canonicalizes clean, `exists()` follows the link, and
///     the fetch then writes through it.
///   * The candidate does not exist, so its parent is canonicalized instead.
///     This is the first-clone case. Canonicalizing the candidate unconditionally
///     would reject every first clone, since `canonicalize` errors on a path that
///     does not exist.
///
/// Pure: it reads the filesystem and never creates, moves, or removes anything.
/// Callers that need the parent directory to exist create it themselves before
/// asking, because a predicate that created a directory as a side effect of
/// being asked would be wrong for a caller asking about a path it is about to
/// delete.
pub(crate) fn path_within_root(candidate: &Path, root: &Path) -> Containment {
    let root = match root.canonicalize() {
        Ok(p) => p,
        // A root that cannot be resolved is an operator condition, never a
        // verdict on the candidate, so every error kind is retryable here.
        Err(e) => return Containment::IoError(e),
    };

    let resolved = match std::fs::symlink_metadata(candidate) {
        // The candidate exists as an entry: resolve it, links and all. A failure
        // now (a dangling symlink, a permission change mid-flight) is an I/O
        // answer, since the entry was there a moment ago.
        Ok(_) => match candidate.canonicalize() {
            Ok(p) => p,
            Err(e) => return Containment::IoError(e),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let Some(parent) = candidate.parent() else {
                return Containment::Outside;
            };
            match parent.canonicalize() {
                Ok(p) => p,
                // A parent that is not there is a real answer about where this
                // path sits; anything else is the filesystem failing to answer.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Containment::Outside;
                }
                Err(e) => return Containment::IoError(e),
            }
        }
        // Neither "it is there" nor "it is not there": we cannot tell.
        Err(e) => return Containment::IoError(e),
    };

    if resolved.starts_with(&root) {
        Containment::Contained
    } else {
        Containment::Outside
    }
}

fn validate_owner_did(owner_did: &str) -> Result<()> {
    if owner_did.is_empty() {
        anyhow::bail!("owner_did is empty");
    }
    if owner_did.len() > 256 {
        anyhow::bail!("owner_did exceeds 256 chars");
    }
    // DIDs are `did:method:identifier` — `did:key:z6Mk...`, `did:web:host:user`, etc.
    // Allow alnum + `:`, `.`, `_`, `-`. Reject `..` substring and any `/` or `\`.
    if owner_did.contains("..") {
        anyhow::bail!("owner_did contains '..' sequence");
    }
    for ch in owner_did.chars() {
        let ok = ch.is_ascii_alphanumeric() || matches!(ch, ':' | '.' | '_' | '-');
        if !ok {
            anyhow::bail!("owner_did contains disallowed character: {ch:?}");
        }
    }
    Ok(())
}

pub(crate) fn validate_repo_name(repo_name: &str) -> Result<()> {
    if repo_name.is_empty() {
        anyhow::bail!("repo_name is empty");
    }
    // Byte bound shared with the API-side validator via `MAX_REPO_NAME_LEN`:
    // the two validators differ on charset by design, but must not drift on
    // length, or an API-admitted name fails here after the proof is spent.
    if repo_name.len() > crate::db::MAX_REPO_NAME_LEN {
        anyhow::bail!("repo_name exceeds {} chars", crate::db::MAX_REPO_NAME_LEN);
    }
    // Repo names are `[A-Za-z0-9._-]+` minus path-traversal traps.
    if repo_name.contains("..") {
        anyhow::bail!("repo_name contains '..' sequence");
    }
    if repo_name.starts_with('.') || repo_name.starts_with('-') {
        anyhow::bail!("repo_name must not start with '.' or '-'");
    }
    for ch in repo_name.chars() {
        let ok = ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-');
        if !ok {
            anyhow::bail!("repo_name contains disallowed character: {ch:?}");
        }
    }
    Ok(())
}

/// Owns a lock-pool connection across an in-flight `pg_try_advisory_lock`.
///
/// A cancelled `.await` does not cancel an already-sent SQL statement, so a
/// try-lock whose future is dropped still takes the lock server-side while the
/// caller abandons the result. Protection therefore has to exist *before* the
/// statement goes out, which is what this type is: its `Drop` closes any
/// connection still held, ending the session so Postgres frees the lock.
///
/// `close_on_drop()` is a one-way setter, so the arming lives here in `Drop`
/// rather than being set up front and cleared on success; "disarming" is
/// `Option::take`, which is what `take_conn` does once an acquire is observed.
struct LockProbe {
    conn: Option<sqlx::pool::PoolConnection<sqlx::Postgres>>,
    /// True only when we have POSITIVELY established that this session does not
    /// hold the lock, i.e. `try_lock` came back `false`.
    ///
    /// The predicate has to be "we know nothing was acquired," not "we saw an
    /// answer." A `true` answer means the lock IS held, so dropping without handing
    /// the connection to a guard leaks it exactly as a cancellation would; an
    /// earlier version of this flag meant "settled" and reopened that leak. Default
    /// false so both the cancelled-mid-flight and lock-acquired cases close, and
    /// only ordinary contention returns the connection.
    lock_not_taken: bool,
}

impl LockProbe {
    fn new(conn: sqlx::pool::PoolConnection<sqlx::Postgres>) -> Self {
        Self {
            conn: Some(conn),
            lock_not_taken: false,
        }
    }

    /// Send the try-lock on the owned connection.
    async fn try_lock(&mut self, key: i64) -> Result<bool> {
        let conn = self
            .conn
            .as_mut()
            .context("LockProbe::try_lock after the connection was taken")?;
        // Cleared BEFORE the statement is sent, not after it answers. Once the
        // statement is in flight this session may hold the lock, and an error or a
        // cancellation gives us no way to find out, so the connection must not be
        // returned to the pool on any path but a positive `false`. Assigning only on
        // success would leave a previous `true`-derived value standing.
        self.lock_not_taken = false;
        let row: (bool,) = sqlx::query_as("SELECT pg_try_advisory_lock($1)")
            .bind(key)
            .fetch_one(&mut **conn)
            .await
            .context("trying advisory lock")?;
        // Only a false answer licenses returning the connection: it means the
        // statement completed and took nothing. A true answer means this session
        // now holds the lock, so Drop must still close unless `take_conn` hands it
        // to a guard.
        self.lock_not_taken = !row.0;
        Ok(row.0)
    }

    /// Hand the lock-owning connection out, leaving `Drop` with nothing to close.
    /// Only call this after `try_lock` returned true.
    ///
    /// Named `take_` rather than `into_` deliberately: clippy expects an `into_*`
    /// method to consume `self`, which a type implementing `Drop` cannot do
    /// without tripping E0509.
    fn take_conn(&mut self) -> Option<sqlx::pool::PoolConnection<sqlx::Postgres>> {
        self.conn.take()
    }
}

impl Drop for LockProbe {
    fn drop(&mut self) {
        let Some(mut conn) = self.conn.take() else {
            // take_conn already handed the connection to the guard.
            return;
        };
        if self.lock_not_taken {
            // The probe ran and reported that someone else holds the key, so nothing
            // was acquired here. Return the connection to the pool: closing would
            // make a 60-attempt spinner tear down 60 backends for ordinary
            // contention. Dropping `conn` unarmed does exactly that.
            return;
        }
        // Either the future was dropped before we saw an answer, or the answer was
        // that we DID take the lock and nobody took the connection off us. Both mean
        // a session may be holding the lock with no one to release it, so end the
        // session — which is what makes Postgres free it.
        warn!("advisory-lock probe dropped while its session may hold the lock — closing the session to free it");
        conn.close_on_drop();
    }
}

/// Non-mutating snapshot of a repo's latest Tigris state. Owns the throwaway
/// temp dir it was unpacked into and removes it on drop; a snapshot that
/// borrowed the live local path owns nothing and drops as a no-op.
pub struct RepoSnapshot {
    path: PathBuf,
    owned: bool,
}

impl RepoSnapshot {
    /// Path to the snapshot's bare repo directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn from_owned_path(path: PathBuf) -> Self {
        Self { path, owned: true }
    }

    /// A snapshot borrowing the live tree. Constructible only from a
    /// [`ConfirmedLiveTree`], so the fallback cannot skip the quarantine gate.
    /// Private, not `pub(crate)`, for the reason the newtype states.
    fn live(tree: ConfirmedLiveTree) -> Self {
        Self {
            path: tree.into_path_buf(),
            owned: false,
        }
    }
}

impl Drop for RepoSnapshot {
    fn drop(&mut self) {
        if self.owned {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Guard returned by `acquire_write()`. Holds the Postgres advisory lock and
/// uploads to Tigris + releases the lock on `release()`.
pub struct RepoWriteGuard {
    owner_slug: String,
    repo_name: String,
    pub local_path: ValidatedRepoDiskPath,
    lock_key: i64,
    /// The connection that TOOK the lock. Postgres advisory locks are
    /// session-scoped, so only this session can release it; holding it here is
    /// what makes `release` land on the right backend instead of an arbitrary
    /// pooled one.
    conn: Option<sqlx::pool::PoolConnection<sqlx::Postgres>>,
    tigris: Option<RepoArchive>,
    /// Bound on the release-side upload, which runs with the lock still held.
    lock_held_transfer_timeout: Duration,
    /// The instant this guard's lock-pool hold expires, stamped at lock-take
    /// from `RepoStore::lock_hold_timeout`. Every phase that runs while the
    /// lock is held consumes `min(its own bound, the deadline's remaining
    /// budget)` through `hold_bounded`, so one deadline covers refresh, the
    /// caller's under-lock work, and release rather than letting each spend a
    /// full budget of its own. `None` carries no deadline: every phase keeps
    /// its own bound, exactly as before the deadline existed.
    lock_hold_deadline: Option<Instant>,
    /// The generation of the stored archive as observed by the HEAD inside
    /// `acquire_write`, under the lock. `release` publishes fenced on it, so a
    /// PUT abandoned by an earlier writer's timeout cannot land on top of a
    /// successor's acknowledged archive.
    publish_fence: UploadPrecondition,
    /// When set, a timed-out or cancelled under-lock refresh revokes this before the
    /// guard drops so a detached `spawn_blocking` extraction cannot swap into the live
    /// tree after its advisory-lock ownership ends.
    refresh_swap_authority: Option<Arc<AtomicBool>>,
    /// How far THIS guard's publish attempt got, readable from outside the
    /// `release` future. A cancelled handler never returns a `ReleaseOutcome`, so
    /// this is the only thing that can tell "the PUT was never constructed" from
    /// "the PUT is on the wire and may commit" after the future is gone.
    publish_stage: Arc<PublishStageCell>,
    /// Has the live tree already been settled by `release`?
    ///
    /// `release` classifies the tree on every outcome it reaches, so `Drop` must
    /// only settle the ABANDONED path. Without this a definite refusal, which
    /// deletes the tree and clears its marker, would be followed by a `Drop` that
    /// writes a marker back beside a directory that no longer exists.
    tree_settled: bool,
    /// Is the tree still waiting to be classified by SOMEONE?
    ///
    /// Shared with every [`TreeSettlement`] this guard hands out, because
    /// `tree_settled` above is private to the guard and a token that has already
    /// left it cannot see it. `release` classifies the tree and only THEN awaits
    /// the connection-affine unlock, so a cancel in that gap drops a token the
    /// handler has not reached its `disarm` for yet. Clearing this at the moment
    /// `release` classifies, rather than when it returns, is what makes the
    /// second settle impossible instead of merely unlikely.
    settlement_armed: Arc<AtomicBool>,
    /// Was the writable tree ever handed out through `path()`?
    ///
    /// This is what answers "may a write have landed" at stage `Idle`, where no
    /// publish was ever started: the receive-pack disconnect applies its refs and
    /// then loses the guard to the reaper before `release` is entered. Every
    /// production writer obtains the tree through `path()`, so obtaining it IS
    /// the declaration and no call site has a rule to remember.
    ///
    /// An atomic rather than a `Cell` because `path()` takes `&self`, and
    /// shared with the settlement token so a hand-out is seen from either side.
    path_handed_out: Arc<AtomicBool>,
    /// Test-only seam: when set, `release` parks on this gate at the exact point
    /// it is about to await `pg_advisory_unlock` (connection still owned, not yet
    /// released). Dropping the `release` future while it is parked reproduces a
    /// mid-unlock cancellation, so a test can assert the `Drop` backstop still
    /// frees the session lock. Never set outside tests.
    #[cfg(test)]
    test_pre_unlock_gate: Option<Arc<tokio::sync::Notify>>,
    #[cfg(test)]
    pre_unlock_gate_reached: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    upload_site_reached: Arc<std::sync::atomic::AtomicUsize>,
}

impl RepoWriteGuard {
    /// Bound the wait for a blocking worker separately from the work itself.
    /// Once a worker takes the session, only it can hand it back after teardown.
    pub(crate) async fn run_blocking<T, F>(
        self,
        deadline: Option<Instant>,
        work: F,
    ) -> Result<(Self, Option<T>), tokio::task::JoinError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Self) -> T + Send + 'static,
    {
        let pending = Arc::new(std::sync::Mutex::new(Some(self)));
        let queued = Arc::downgrade(&pending);
        let mut task = tokio::task::spawn_blocking(move || {
            let mut guard = queued.upgrade()?.lock().unwrap().take()?;
            let result = deadline
                .is_none_or(|deadline| Instant::now() < deadline)
                .then(|| work(&mut guard));
            Some((guard, result))
        });
        let result = if let Some(deadline) = deadline {
            match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), &mut task).await
            {
                Ok(result) => result,
                Err(_) => {
                    if let Some(guard) = pending.lock().unwrap().take() {
                        return Ok((guard, None));
                    }
                    task.await
                }
            }
        } else {
            task.await
        };
        result.map(|result| {
            result.expect("only a caller that stopped waiting can take the queued guard")
        })
    }

    /// The deadline stamped at lock-take. Exposed so a caller that keeps the
    /// guard in shared state (the receive-pack reaper bundle) can clamp every
    /// under-lock phase against the same instant instead of a duration that
    /// silently ages.
    pub(crate) fn lock_hold_deadline(&self) -> Option<Instant> {
        self.lock_hold_deadline
    }

    /// `own` clamped to what this guard's lock-hold deadline still funds; see
    /// the module-level `hold_bounded` for the rule a `None` carries. A guard
    /// with no deadline keeps each phase's own bound.
    fn hold_bounded(&self, own: Duration) -> Option<Duration> {
        match self.lock_hold_deadline {
            Some(d) => hold_bounded(d, own),
            None => Some(own),
        }
    }

    /// Absolute deadline for a caller's own under-lock work: `own` from now,
    /// never past the lock-hold deadline, or `None` once that has passed.
    /// A guard with no lock-hold deadline keeps `own`.
    pub(crate) fn hold_deadline(&self, own: Duration) -> Option<Instant> {
        Instant::now().checked_add(self.hold_bounded(own)?)
    }

    /// Backend pid of the session holding the lock. Test-only observable for the
    /// must-not-over-close check: if `release` closed the session instead of
    /// returning it, consecutive writes would report different pids.
    #[cfg(test)]
    async fn backend_pid_for_test(&mut self) -> i32 {
        let conn = self
            .conn
            .as_mut()
            .expect("guard still holds its connection");
        let pid: (i32,) = sqlx::query_as("SELECT pg_backend_pid()")
            .fetch_one(&mut **conn)
            .await
            .expect("backend pid");
        pid.0
    }

    /// Backend pid PLUS its start timestamp. `pg_backend_pid` alone cannot tell
    /// "the same session" from "the kernel recycled the pid for the next
    /// backend", which the pool-exhaustion tests hit under parallel load; a
    /// recycled pid still gets a fresh `backend_start`.
    #[cfg(test)]
    async fn backend_identity_for_test(&mut self) -> (i32, String) {
        let conn = self
            .conn
            .as_mut()
            .expect("guard still holds its connection");
        sqlx::query_as(
            "SELECT pid, backend_start::text FROM pg_stat_activity \
             WHERE pid = pg_backend_pid()",
        )
        .fetch_one(&mut **conn)
        .await
        .expect("backend identity")
    }

    /// Path to the bare repo on local disk.
    ///
    /// Handing the tree out is also the DECLARATION that a write may land on it.
    /// Every production writer goes through here, so an abandoned guard can tell
    /// "the refs were applied and nothing published them" from "nothing ever
    /// touched this tree" without a per-caller flag anyone could forget to set.
    pub fn path(&self) -> &Path {
        self.path_handed_out.store(true, Ordering::Release);
        self.local_path.as_path()
    }

    /// Publish the tree this guard wrote, fenced on the generation observed
    /// under the lock, with at most ONE supersede-retry after a definite loss.
    ///
    /// Hard bound of two PUT attempts per release. No loop, no recursion: a
    /// third attempt would have no more reason to terminate than the second.
    async fn publish(&self, tigris: &RepoArchive) -> std::result::Result<(), PublishRefusal> {
        match tigris
            .upload_tracked(
                &self.owner_slug,
                &self.repo_name,
                &self.local_path,
                self.publish_fence.clone(),
                PublishAttemptId::new(),
                Some(&self.publish_stage),
            )
            .await
        {
            Ok(receipt) => {
                debug!(
                    repo = %self.repo_name,
                    attempt = %receipt.attempt,
                    etag = ?receipt.etag,
                    "release published the writer's tree"
                );
                return Ok(());
            }
            Err(UploadError::PreconditionLost { status }) => {
                // EPISTEMIC ASYMMETRY, and it is why one retry is sound here
                // while the timeout arm in `release` deliberately does nothing.
                // A refused precondition is a DEFINITE outcome: the store told
                // us the generation we observed under the lock is gone, and that
                // our bytes did not land. A timeout tells us nothing at all.
                //
                // We also still hold the advisory lock, so no successor can have
                // acquired and published. Whatever landed underneath was written
                // WITHOUT the lock: init's create-only upload of a freshly
                // created empty repo, or a PUT abandoned by an earlier writer
                // whose own release timed out. This writer's tree is the
                // authority over both, which is what makes exactly one
                // supersede-retry correct rather than a race.
                //
                // Honest residual: when the thing underneath was a genuine
                // orphan that landed AFTER this writer's refresh, the retry
                // supersedes it with a tree that does not contain it. That is
                // the same outcome today's unconditional publish produces. The
                // fence protects an acknowledged successor from an orphan; it
                // does not protect an unlocked orphan from the lock holder.
                warn!(
                    repo = %self.repo_name,
                    status,
                    "publish fence lost: the stored archive changed under the lock, \
                     republishing once on the current generation"
                );
            }
            Err(e) => return Err(PublishRefusal::Failed(e)),
        }

        let fresh = match tigris.head_etag(&self.owner_slug, &self.repo_name).await {
            Ok(Some(etag)) => UploadPrecondition::IfMatch(etag),
            // Nothing is stored now, so create-only is the fence that matches
            // what was just observed.
            Ok(None) => UploadPrecondition::IfAbsent,
            // A HEAD is a read. It cannot have published anything, so failing it
            // is a definite non-publication for THIS attempt — the first PUT was
            // already refused outright above.
            Err(e) => return Err(PublishRefusal::Failed(UploadError::NotPublished(e))),
        };
        match tigris
            .upload_tracked(
                &self.owner_slug,
                &self.repo_name,
                &self.local_path,
                fresh,
                PublishAttemptId::new(),
                Some(&self.publish_stage),
            )
            .await
        {
            Ok(receipt) => {
                debug!(
                    repo = %self.repo_name,
                    attempt = %receipt.attempt,
                    etag = ?receipt.etag,
                    "the supersede-retry published the writer's tree"
                );
                Ok(())
            }
            Err(UploadError::PreconditionLost { status }) => {
                // Two definite losses in a row: something is publishing this key
                // without the lock faster than we can fence on it. Refuse rather
                // than escalate. The write is on local disk and in this node's
                // tree, but it is NOT durable in object storage, so the caller
                // must not report success.
                warn!(
                    repo = %self.repo_name,
                    status,
                    "publish fence lost again on the refreshed generation, refusing the \
                     write rather than attempting a third publish"
                );
                Err(PublishRefusal::Fenced)
            }
            Err(e) => Err(PublishRefusal::Failed(e)),
        }
    }

    /// The publish stage of this guard's attempt, shared with whoever needs to
    /// classify a CANCELLED release. See [`PublishStageCell`].
    pub fn publish_stage(&self) -> Arc<PublishStageCell> {
        Arc::clone(&self.publish_stage)
    }

    /// Take the tree settlement out of this guard.
    ///
    /// The caller becomes responsible for classifying the live tree an
    /// abandoned write leaves behind, and this guard stops doing it. That is
    /// the point: a shared guard frees its advisory lock only when the last
    /// copy drops, which on a disconnect is the detached reaper, whereas the
    /// marker has to be on disk before the next read reaches the live tree.
    ///
    /// `None` once the tree is settled: `release` classifies it on every
    /// outcome it reaches, and there is nothing left to hand out.
    pub fn take_settlement(&mut self) -> Option<TreeSettlement> {
        if self.tree_settled {
            return None;
        }
        self.tree_settled = true;
        Some(self.settlement())
    }

    /// An armed settlement over this guard's tree. Shares the publish stage and
    /// the hand-out flag, so it reads the same state the guard would.
    fn settlement(&self) -> TreeSettlement {
        TreeSettlement {
            local_path: self.local_path.clone(),
            repo_name: self.repo_name.clone(),
            publish_stage: Arc::clone(&self.publish_stage),
            path_handed_out: Arc::clone(&self.path_handed_out),
            armed: Arc::clone(&self.settlement_armed),
        }
    }

    /// Decide what a publish that ran out its bound actually left behind.
    ///
    /// "The bounded transfer returned `None`" is not one state. `publish` awaits
    /// a blocking compression before it constructs the request, so the bound can
    /// expire with nothing on the wire at all. Only the stage distinguishes them,
    /// and only a dispatched attempt is genuinely unknowable.
    ///
    /// For a dispatched attempt this spends one short, separately bounded HEAD
    /// asking the store whether THIS attempt's bytes are what it holds. A `true`
    /// there is a real confirmation — the attempt id travelled with the bytes —
    /// and upgrades the outcome to `Released`. A `false` is NOT a refutation: the
    /// request may still be in flight, so it stays unknowable and the tree is
    /// quarantined rather than deleted.
    async fn resolve_unfinished_publish(&self, tigris: &RepoArchive) -> ReleaseOutcome {
        let stage = self.publish_stage.get();
        if !stage.may_have_published() {
            warn!(
                repo = %self.repo_name,
                ?stage,
                "release upload exceeded its bound before any PUT was dispatched — the write \
                 definitively did not publish"
            );
            return ReleaseOutcome::UploadFailed;
        }
        warn!(
            repo = %self.repo_name,
            "release upload exceeded its bound; the PUT may still land, so the outcome is \
             unknowable and the conditional upload is what keeps a late publish from \
             overwriting a successor's archive"
        );
        let Some(attempt) = stage.unresolved_attempt().cloned() else {
            // `Published` reaches here only if the bound expired between the
            // acknowledged PUT and the outer future resuming. The store already
            // answered, so this is durable.
            return ReleaseOutcome::Released;
        };
        // A separate, deliberately small slice rather than a share of the
        // already-exhausted publish budget: this runs with the lock still held,
        // and a store that just stalled for the whole bound must not be able to
        // hold it for a second one. An expired lock-hold deadline starts
        // nothing: `hold_bounded` returns None rather than let `timeout(0)`
        // poll the probe once and possibly land an answer the deadline no
        // longer funds.
        let reconciled = match self.hold_bounded(RECONCILE_BOUND) {
            None => None,
            Some(bound) => {
                bounded_transfer(
                    "release-reconcile",
                    &self.repo_name,
                    bound,
                    tigris.attempt_landed(&self.owner_slug, &self.repo_name, &attempt),
                )
                .await
            }
        };
        match reconciled {
            Some(Ok(true)) => {
                info!(
                    repo = %self.repo_name,
                    attempt = %attempt,
                    "reconciled an abandoned publish: the store holds this attempt's archive"
                );
                self.publish_stage.set(PublishStage::Published {
                    attempt,
                    etag: None,
                });
                ReleaseOutcome::Released
            }
            _ => ReleaseOutcome::UploadUnknowable,
        }
    }

    /// Upload to Tigris (only when the write succeeded) and release the advisory
    /// lock. Pass `success = false` when the write operation failed — uploading a
    /// half-applied or otherwise inconsistent repo would propagate corruption to
    /// Tigris (and to every node that later downloads it). The lock is always
    /// released regardless, to avoid stale locks blocking future writes.
    pub async fn release(self, success: bool) -> ReleaseOutcome {
        self.release_maybe_compensate(success, None::<fn(&Path) -> anyhow::Result<()>>)
            .await
    }

    /// Like [`release`], but runs `compensate` on the live tree while the advisory
    /// lock is still held when publish ends in a definite refusal (`Fenced` or
    /// `UploadFailed`). It is deliberately not run on `UploadUnknowable`, where the
    /// PUT may still land and a post-release undo would race a successor writer.
    pub async fn release_compensating<F>(self, success: bool, compensate: F) -> ReleaseOutcome
    where
        F: FnOnce(&Path) -> anyhow::Result<()> + Send + 'static,
    {
        self.release_maybe_compensate(success, Some(compensate))
            .await
    }

    async fn release_maybe_compensate<F>(
        mut self,
        success: bool,
        compensate: Option<F>,
    ) -> ReleaseOutcome
    where
        F: FnOnce(&Path) -> anyhow::Result<()> + Send + 'static,
    {
        let mut outcome = ReleaseOutcome::Released;
        // Upload to Tigris only on success.
        if success {
            #[cfg(test)]
            self.upload_site_reached
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(tigris) = self.tigris.clone() {
                // ONE budget for the whole publish, covering both attempts and
                // the HEAD between them, for the same reason the acquire-side
                // refresh uses one for its HEAD and download together: this runs
                // with the lock held and a lock-pool slot pinned, so bounding
                // each attempt separately would double the worst-case occupancy.
                // The bound also composes with the lock-hold deadline: a guard
                // whose deadline has passed starts nothing. The skip is
                // explicit because `timeout(0)` would still poll the publish
                // once. The write has already landed on the live tree, so the
                // skip is classified `UploadUnknowable` rather than as a
                // definite refusal: that leaves a no-attempt quarantine for a
                // later guarded refresh, instead of the recursive
                // `remove_dir_all` a definite refusal runs here,
                // which would hold this lock-pool session past the deadline
                // that caused the skip.
                let hold_spent = self.hold_bounded(self.lock_held_transfer_timeout).is_none();
                let published = match self.hold_bounded(self.lock_held_transfer_timeout) {
                    None => None,
                    Some(bound) => {
                        bounded_transfer(
                            "release-upload",
                            &self.repo_name,
                            bound,
                            self.publish(&tigris),
                        )
                        .await
                    }
                };
                match published {
                    Some(Ok(())) => {}
                    // Both attempts were definitively refused. The raise site
                    // already logged which and why, so this only has to carry
                    // the refusal out to the caller.
                    Some(Err(PublishRefusal::Fenced)) => outcome = ReleaseOutcome::Fenced,
                    Some(Err(PublishRefusal::Failed(e))) => {
                        // SPLIT BY WHAT THE FAILURE PROVES, not by "it was an
                        // error". `UploadFailed` runs destructive compensation
                        // below, and a response-loss error does not license it:
                        // the store can accept a complete conditional PUT and
                        // lose the response before the client reads it, so
                        // invalidating the cache and undoing the write would
                        // discard state that IS published.
                        if e.proves_not_published() {
                            warn!(repo = %self.repo_name, err = %e, "failed to upload repo to tigris after write");
                            outcome = ReleaseOutcome::UploadFailed;
                        } else {
                            warn!(
                                repo = %self.repo_name,
                                err = %e,
                                "release upload failed WITHOUT proving it did not commit; \
                                 quarantining the local tree rather than compensating"
                            );
                            outcome = ReleaseOutcome::UploadUnknowable;
                        }
                    }
                    None => {
                        // Timed out is UNKNOWABLE, not failed: the PUT may well
                        // still land after this returns, so there is deliberately
                        // no compensating action here. The lock is released
                        // normally regardless. Holding it would fence nothing,
                        // because `release` takes `mut self`: the guard drops the
                        // moment this function returns and `Drop` closes the
                        // session, so the lock would free within milliseconds
                        // either way. What actually protects a successor from a
                        // late publish is the conditional PUT on the upload, not
                        // the lifetime of this lock. The caller still must not
                        // report success: `into_result` maps this to a retryable
                        // refusal.
                        //
                        // But "timed out" is not one state, it is two, and only
                        // the STAGE can tell them apart. The publish awaits a
                        // blocking compression before it constructs the request
                        // at all, so a bound that expires there means no PUT was
                        // ever dispatched — a definite non-publication, safe to
                        // compensate. A bound that expires after dispatch is the
                        // genuinely unknowable case.
                        // Also a timeout that landed inside the hold: the
                        // deadline ran out while the archive was still being
                        // prepared and nothing was dispatched, which is the
                        // same landed-tree, no-PUT state as the pre-skip.
                        let hold_expired_pre_dispatch =
                            self.lock_hold_deadline.is_some_and(|d| Instant::now() >= d)
                                && !self.publish_stage.get().may_have_published();
                        outcome = if hold_spent || hold_expired_pre_dispatch {
                            warn!(
                                repo = %self.repo_name,
                                "lock-hold deadline expired before the release upload; no PUT \
                                 was dispatched, quarantining the landed tree instead of \
                                 deleting it under the lock"
                            );
                            ReleaseOutcome::UploadUnknowable
                        } else {
                            self.resolve_unfinished_publish(&tigris).await
                        };
                    }
                }
            }
        } else {
            warn!(repo = %self.repo_name, "write failed — skipping tigris upload to avoid propagating an inconsistent repo");
            clear_write_started(&self.local_path, &self.repo_name);
        }

        if success {
            match outcome {
                ReleaseOutcome::Fenced | ReleaseOutcome::UploadFailed => {
                    if let Some(compensate) = compensate {
                        let repo_name = self.repo_name.clone();
                        let deadline = self.lock_hold_deadline;
                        let recovery = self
                            .run_blocking(deadline, move |guard| {
                                invalidate_local_write_cache(
                                    &guard.local_path,
                                    &guard.repo_name,
                                    "definite publish refusal",
                                );
                                let result = compensate(guard.path());
                                guard.tree_settled = true;
                                guard.settlement_armed.store(false, Ordering::Release);
                                result
                            })
                            .await;
                        let (guard, result) = match recovery {
                            Ok((guard, Some(result))) => (guard, result),
                            Ok((_, None)) => {
                                warn!(repo = %repo_name, "compensation could not start before the lock-hold deadline");
                                return outcome;
                            }
                            Err(e) => {
                                warn!(repo = %repo_name, err = %e, "compensation task failed");
                                return outcome;
                            }
                        };
                        self = guard;
                        if let Err(e) = result {
                            warn!(
                                repo = %self.repo_name,
                                err = %e,
                                "compensation after a definite publish refusal failed"
                            );
                        }
                    } else {
                        invalidate_local_write_cache(
                            &self.local_path,
                            &self.repo_name,
                            "definite publish refusal",
                        );
                    }
                }
                ReleaseOutcome::Released => {
                    // Publication confirmed: the live tree IS the stored
                    // generation, so any quarantine an earlier attempt left on
                    // this path is answered and must be lifted, or reads would
                    // stay refused forever after a single unresolved write.
                    clear_quarantine(&self.local_path, &self.repo_name);
                }
                ReleaseOutcome::UploadUnknowable => {
                    // THE CACHE CONTRACT. The local tree carries this writer's
                    // refs but nothing ties it to a confirmed object-store
                    // generation, and deleting it is not safe either — the PUT
                    // may have landed and this could be the only local copy.
                    //
                    // So mark it, and make `acquire` reconcile before it serves.
                    // Without the marker the existing-path fast path hands the
                    // tree to every subsequent read on filesystem existence
                    // alone, and a refused write is served indefinitely while
                    // durable storage still holds the previous generation.
                    quarantine_local_tree(
                        &self.local_path,
                        &self.repo_name,
                        self.publish_stage.get().unresolved_attempt(),
                    );
                }
            }
        }

        // Whatever `release` reached, it has now classified the tree: published,
        // refused and invalidated, quarantined, or (on `success == false`) left
        // deliberately alone. `Drop` settles only the path that never got here.
        //
        // Disarmed HERE, above the unlock await, not after `release` returns.
        // The unlock is an await, so the handler's copy of the settlement can be
        // dropped between this classification and the handler's own `disarm`; a
        // token that still believed the tree unclassified would then write a
        // marker beside the directory the refusal arm above just deleted.
        self.tree_settled = true;
        self.settlement_armed.store(false, Ordering::Release);

        // Release the advisory lock on the SAME session that took it. Unlocking
        // through the pool would land on an arbitrary backend, where the call is a
        // silent no-op.
        //
        // Read the boolean. `pg_advisory_unlock` reports "you did not hold this
        // lock" as a false RETURN VALUE plus a server WARNING, never an error, so a
        // discarded result cannot distinguish a real release from a no-op. A false
        // here means this session's lock state is not what we believe it is, so the
        // connection is left in `self.conn` for `Drop` to close rather than being
        // handed back to the pool as clean. Only a confirmed unlock returns it.
        let lock_key = self.lock_key;
        // Test-only: park right before the unlock await so a test can drop this
        // future mid-unlock (connection owned, not yet released).
        #[cfg(test)]
        if let Some(gate) = self.test_pre_unlock_gate.clone() {
            self.pre_unlock_gate_reached
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            gate.notified().await;
        }
        // A lock-hold deadline already past is excluded by `hold_bounded`
        // rather than left to `timeout(0)`, which would still poll the
        // query once and could land it.
        let unlock_bound = self.hold_bounded(self.lock_held_transfer_timeout);
        let unlock = match (self.conn.as_mut(), unlock_bound) {
            (Some(conn), Some(bound)) => {
                bounded_transfer(
                    "advisory-unlock",
                    &self.repo_name,
                    bound,
                    sqlx::query_as::<_, (bool,)>("SELECT pg_advisory_unlock($1)")
                        .bind(lock_key)
                        .fetch_one(&mut **conn),
                )
                .await
            }
            // No connection, or an expired deadline with nothing left to
            // fund the wire call: the `None` arms below close the session,
            // which frees lock and slot regardless.
            _ => None,
        };
        match unlock {
            Some(Ok((true,))) => {
                // Confirmed released: safe to return to the pool.
                self.conn.take();
            }
            Some(Ok((false,))) => {
                warn!(
                    repo = %self.repo_name,
                    lock_key,
                    "advisory unlock reported the session did not hold this lock — closing the session instead of pooling it"
                );
            }
            Some(Err(e)) => {
                warn!(
                    repo = %self.repo_name,
                    lock_key,
                    err = %e,
                    "advisory unlock failed — closing the session so the lock cannot outlive it"
                );
            }
            None if self.conn.is_some() => {
                // `unlock` is None on a bounded_transfer timeout AND on a
                // deadline-expired skip; log the effective bound so a
                // zero says which happened.
                warn!(
                    repo = %self.repo_name,
                    lock_key,
                    bound_secs = unlock_bound.map(|b| b.as_secs()).unwrap_or(0),
                    "advisory unlock did not finish inside its bound; closing the session so the lock-pool slot is not held longer"
                );
            }
            None => {}
        }

        outcome
    }
}

/// The half of a write guard's settlement that does not need the advisory lock.
///
/// A `RepoWriteGuard` can be shared, and the lock frees only when the LAST copy
/// drops. On a receive-pack disconnect that copy rides the admission guard into
/// the detached process reaper, so a settlement done from `Drop` lands only
/// after the process group is torn down. `acquire` takes no advisory lock on
/// the way to the live tree, so a read inside that window is served the
/// abandoned refs.
///
/// Only the UNLOCK has to wait for the reaper. This token carries everything
/// the settlement itself needs, so the request future can hold it and settle
/// the tree at the disconnect instant while the reaper still holds the lock.
pub struct TreeSettlement {
    local_path: ValidatedRepoDiskPath,
    repo_name: String,
    /// Shared with the guard, so the stage read here is the stage the publish
    /// actually reached, not a copy taken when the token was handed out.
    publish_stage: Arc<PublishStageCell>,
    path_handed_out: Arc<AtomicBool>,
    /// Shared with the guard and with every other token over the same tree, so
    /// the first settler wins and every later one is a no-op. A plain `bool`
    /// here left the window this closes: `release` deletes the tree on a
    /// definite refusal and then awaits the unlock, and a cancel in between
    /// dropped a token that still believed nothing had classified the tree.
    armed: Arc<AtomicBool>,
}

impl TreeSettlement {
    /// `release` classified the tree itself, so this token has nothing to do.
    ///
    /// Disarming rather than forgetting the token: a settlement that ran after
    /// a definite refusal would write a marker beside a tree the refusal has
    /// already deleted.
    pub(crate) fn disarm(&mut self) {
        self.armed.store(false, Ordering::Release);
    }

    /// Classify the live tree an abandoned write left behind.
    ///
    /// Exhaustive on purpose, no wildcard arm: a new stage must be classified
    /// here rather than inheriting whatever the catch-all happened to do.
    fn settle(&mut self) {
        // Take the arm, don't just read it: the guard, this token, and any other
        // copy all race to be the one classifier, and only the winner may act.
        if self
            .armed
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let stage = self.publish_stage.get();
        match &stage {
            // The store acknowledged this write, so the live tree IS the
            // stored generation. Mirrors `release`'s `Released` arm.
            PublishStage::Published { .. } => clear_quarantine(&self.local_path, &self.repo_name),
            // Nothing to publish to: the local write is the durable copy.
            PublishStage::NoBackend => {}
            PublishStage::Idle => {
                // A publish was possible and never started. If the tree was
                // handed out, refs may already be on it (the receive-pack
                // disconnect: git applied them, the reaper killed the group,
                // and the guard dropped before `release` was entered), and
                // nothing dispatched, so this is a definite non-publication.
                // If it was never handed out, nothing touched the tree.
                if self.path_handed_out.load(Ordering::Acquire) {
                    quarantine_local_tree(&self.local_path, &self.repo_name, None);
                } else {
                    clear_write_started(&self.local_path, &self.repo_name);
                }
            }
            // A definite non-publication after a successful write. The marker
            // names no attempt. Keep the tree fenced until a confirmed archive
            // replaces it under the write lock.
            PublishStage::PreparingArchive | PublishStage::Refused => {
                quarantine_local_tree(&self.local_path, &self.repo_name, None)
            }
            // The PUT may have committed. The marker carries the attempt, so
            // a landed PUT can still lift it through reconciliation.
            PublishStage::PutDispatched { .. } | PublishStage::Ambiguous { .. } => {
                quarantine_local_tree(
                    &self.local_path,
                    &self.repo_name,
                    stage.unresolved_attempt(),
                )
            }
        }
    }
}

impl Drop for TreeSettlement {
    fn drop(&mut self) {
        self.settle();
    }
}

impl Drop for RepoWriteGuard {
    fn drop(&mut self) {
        if let Some(authority) = self.refresh_swap_authority.take() {
            revoke_swap_authority(&authority);
        }

        // SETTLE THE TREE. A guard that never reached `release` is a write whose
        // publication nobody classified, and the live tree it leaves behind is
        // served by every later read on filesystem existence alone. The slot's
        // own Drop already classified the abandoned attempt; this is the same
        // question asked of the tree.
        //
        // Exhaustive on purpose, no wildcard arm: a new stage must be classified
        // here rather than inheriting whatever the catch-all happened to do.
        // SETTLE THE TREE, if the handler did not take the settlement out.
        //
        // `take_settlement` exists because the lock and the tree do not have to
        // be freed at the same moment; when it was called this guard's copy has
        // nothing left to classify. Otherwise this is the only classifier a
        // guard that never reached `release` gets.
        if !self.tree_settled {
            let mut settlement = self.settlement();
            settlement.settle();
        }

        let Some(mut conn) = self.conn.take() else {
            // release() already unlocked and handed the connection back.
            return;
        };

        // Reached on any exit that skipped release(): an early `?`, a panic, or an
        // axum handler future cancelled when the client disconnected. The session
        // still holds the advisory lock, so returning it to the pool would block
        // every future write to this repo until sqlx recycles the connection.
        //
        // `PoolConnection::drop` spawns onto the runtime, both to close and to
        // return, and panics outright when no runtime handle exists. A panic here
        // would run inside a `Drop` and abort the process during unwind, so check
        // for a runtime first. With none, the process is already going away: leak
        // the handle deliberately rather than panic, and let socket teardown end
        // the session, which is what frees the lock at exit anyway.
        if tokio::runtime::Handle::try_current().is_ok() {
            warn!(
                repo = %self.repo_name,
                "write guard dropped without release() — closing its session to free the advisory lock"
            );
            conn.close_on_drop();
        } else {
            warn!(
                repo = %self.repo_name,
                "write guard dropped with no runtime alive — detaching the connection so Drop cannot panic"
            );
            // `PoolConnection::drop` spawns onto the runtime for BOTH closing and
            // returning, and panics without a handle; a panic inside Drop aborts the
            // process during unwind. `leak()` detaches the raw `PgConnection`, which
            // has no Drop impl of its own, so dropping it closes the socket
            // synchronously with no runtime involved. That frees the lock
            // immediately rather than at process exit, and leaks no fd — strictly
            // better than the mem::forget this replaced.
            drop(conn.leak());
        }
    }
}

/// Default wall-clock cap on WAITING for the per-repo advisory lock.
///
/// An attempt-count bound alone is not enough: 60 attempts each paying a pool
/// acquire plus a 1s sleep reach roughly 360s.
///
/// This bounds the wait only, NOT the whole of `acquire_write`. The under-lock
/// refresh carries its own separate bound (`lock_held_transfer_timeout`, default
/// 300s), so the two compose rather than nest and a caller can legitimately spend
/// this deadline waiting and then that bound refreshing. Do not read 90s as a
/// promise that `acquire_write` returns inside the 120s proxy idle timeout in
/// `infra/fly/fly.toml`; it is not. A push keeps its connection alive past that
/// timeout with side-band keepalives instead (`git_write_keepalive_secs`, #299).
const LOCK_ACQUIRE_DEADLINE: Duration = Duration::from_secs(90);

/// Production `RepoStore::new` sites override this from
/// `Config::write_lock_hold_timeout_secs`; the fallback matches that knob's
/// default so a store built without it keeps the shipped bound.
const LOCK_HOLD_TIMEOUT: Duration = Duration::from_secs(600);

/// `own` clamped to what `deadline` still funds, or `None` once nothing is
/// left. This is the one body that carries the lock-hold rule every under-lock
/// phase follows: a `tokio::time::timeout` at exactly zero polls the future
/// once before noticing (and a process runner has already spawned by then), so
/// an expired deadline must short-circuit here rather than race inside the
/// bound. Callers keep their own `None` policy: refuse, warn-and-skip, or bail.
pub(crate) fn hold_bounded(deadline: Instant, own: Duration) -> Option<Duration> {
    let bound = own.min(deadline.saturating_duration_since(Instant::now()));
    (!bound.is_zero()).then_some(bound)
}

/// `hold_bounded` for callees that take an `Instant` deadline rather than a
/// `Duration`: the phase's own bound as an instant, never past `deadline`, or
/// `None` once the hold deadline has passed.
pub(crate) fn hold_deadline(deadline: Instant, own: Duration) -> Option<Instant> {
    Instant::now().checked_add(hold_bounded(deadline, own)?)
}

/// Why an under-lock refresh did not complete, split by what it leaves us knowing.
///
/// `Unknown` (the existence check failed) and `Download` (the archive is there and
/// unreadable) must not share a branch: neither establishes that the local tree
/// matches the generation the HEAD observed.
enum RefreshFailure {
    Unknown(anyhow::Error),
    /// Carries the GET error. The under-lock path refuses the write rather than
    /// falling back to local, because a failed GET does not prove the cached tree
    /// is current.
    Download {
        err: anyhow::Error,
    },
}

/// What `release` was able to do with the writer's tree.
///
/// `#[must_use]` because dropping it is the whole defect this type exists to
/// prevent: a publish the store refused would otherwise return 201, fire
/// webhooks, and record a push that no successor can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a refused publish must reach the caller, or a write that never landed reports success"]
pub enum ReleaseOutcome {
    /// The lock was released and nothing definitively refused the publish.
    /// Also the answer when there was nothing to publish (a failed write, no
    /// storage backend).
    Released,
    /// The store refused the publish twice. The tree is on local disk but is
    /// NOT in object storage, so the caller must not report success.
    Fenced,
    /// The archive upload exceeded its under-lock bound. The PUT may still
    /// land, but durability is unknowable, so the caller must not report
    /// success.
    UploadUnknowable,
    /// The archive upload failed with a definite error (not a fence refusal).
    UploadFailed,
}

impl ReleaseOutcome {
    /// Fold into the `Result` a handler propagates with `?`.
    ///
    /// Call this at every publishing site IMMEDIATELY after `release`, before
    /// any post-release effect. A refusal that short-circuits after the DB
    /// write, the webhook, or the response body has already happened is not a
    /// refusal at all.
    pub fn into_result(self) -> anyhow::Result<()> {
        match self {
            ReleaseOutcome::Released => Ok(()),
            ReleaseOutcome::UploadUnknowable | ReleaseOutcome::UploadFailed => {
                Err(anyhow::Error::new(RepoUnavailable).context(
                    "archive upload did not complete durably before the lock was released",
                ))
            }
            // The raise site inside `publish` already logged the repo and the
            // status, so this carries no detail: the handler layer turns it
            // into a fixed 503 body.
            ReleaseOutcome::Fenced => Err(anyhow::Error::new(RepoWriteFenced)
                .context("release-side publish refused by the store on both attempts")),
        }
    }
}

/// Why the release-side publish did not land, split by what it leaves the
/// caller able to claim.
///
/// `Fenced` is a DEFINITE refusal by the store after both attempts, so the
/// write is not durable and the caller must not report success. `Failed` is
/// every other upload failure, which keeps today's behavior (log it, release
/// the lock, let the caller answer normally).
enum PublishRefusal {
    Fenced,
    Failed(UploadError),
}

/// The per-repo advisory lock was not obtained within the acquire deadline.
///
/// A distinct type rather than a bare `anyhow` string so the handler layer can map
/// it to a retryable 503 with a FIXED body. Contention is transient and ordinary,
/// and the internal message names the owner slug and repo, which must stay in the
/// log rather than reaching the client.
#[derive(Debug)]
pub struct RepoBusy;

impl std::fmt::Display for RepoBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("repository is busy")
    }
}

impl std::error::Error for RepoBusy {}

/// The under-lock refresh could not establish what is in object storage, so the
/// write was refused rather than run against a possibly-stale tree.
///
/// A distinct type rather than a bare `anyhow` string so the handler layer can map
/// it to a retryable 503 with a FIXED body. The internal message names the owner
/// slug and repo, which must stay in the log at the raise site rather than reaching
/// the client.
#[derive(Debug)]
pub struct RepoUnavailable;

impl std::fmt::Display for RepoUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("repository is temporarily unavailable")
    }
}

impl std::error::Error for RepoUnavailable {}

/// The release-side publish was refused by the store on both attempts, so the
/// write is not durable in object storage.
///
/// A distinct type rather than a bare `anyhow` string, for the same reason as
/// its two siblings above: the handler layer maps it to a retryable 503 with a
/// FIXED body, and the detail (which repo, which status) stays in the log at
/// the raise site. Distinct FROM those siblings because the condition is
/// different: not contention and not an unreadable store, but another writer
/// holding the key. The client's retry re-runs the whole write against the tree
/// that actually won.
#[derive(Debug)]
pub struct RepoWriteFenced;

impl std::fmt::Display for RepoWriteFenced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("repository write was fenced by a concurrent publish")
    }
}

impl std::error::Error for RepoWriteFenced {}

/// Run a future under a wall-clock bound, returning `None` if it did not finish.
///
/// For the object-storage transfers that run while the per-repo advisory lock is
/// held. Those were free before the lock's connection was pinned to the guard;
/// now an unbounded transfer holds a lock-pool slot for as long as it stalls, and
/// enough of them deny every write on the node.
///
/// A timed-out transfer is **unknowable**, not failed: it may well have landed.
/// Callers must not compensate as though it definitely failed.
async fn bounded_transfer<F, T>(label: &str, repo: &str, limit: Duration, fut: F) -> Option<T>
where
    F: std::future::Future<Output = T>,
{
    match tokio::time::timeout(limit, fut).await {
        Ok(v) => Some(v),
        Err(_) => {
            warn!(
                repo = %repo,
                transfer = label,
                limit_secs = limit.as_secs(),
                "object-storage transfer exceeded its under-lock bound — giving up so the advisory lock and its pool slot are not held longer"
            );
            None
        }
    }
}

/// Test-only re-export of the advisory-lock key derivation, so handler tests can
/// hold a repo's lock from an independent session.
#[cfg(test)]
pub fn advisory_lock_key_for_test(owner_slug: &str, repo_name: &str) -> i64 {
    advisory_lock_key(owner_slug, repo_name)
}

/// Error marker for "no lock-pool connection was available in time".
///
/// Carried through the `anyhow` chain so the HTTP handler can `downcast_ref` it
/// and shed a 503 + Retry-After instead of the generic 500 a git error maps to
/// (#173 F1).
#[derive(Debug, thiserror::Error)]
#[error("no lock-pool connection available")]
pub struct LockPoolBusy;

/// Build a dedicated advisory-lock pool for tests and for callers that derive one
/// from an existing pool. Connect options are cloned off `source`; the pool is lazy.
///
/// The `after_release` hook runs `pg_advisory_unlock_all()` before a connection is
/// reused, which is what makes cancellation of an in-flight `acquire_write` safe
/// when combined with the session-pinning design in `RepoWriteGuard`.
#[allow(dead_code)] // production uses Db::lock_pool; tests build pools through this helper
pub fn build_lock_pool(source: &PgPool, max_connections: u32, acquire_timeout: Duration) -> PgPool {
    PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(acquire_timeout)
        .after_release(|conn, _meta| {
            Box::pin(async move {
                sqlx::query("SELECT pg_advisory_unlock_all()")
                    .execute(&mut *conn)
                    .await?;
                Ok(true)
            })
        })
        .connect_lazy_with((*source.connect_options()).clone())
}

/// Lock-only guard from [`RepoStore::try_lock_repo`]. Holds the Postgres advisory
/// lock (and the dedicated connection it lives on) until `release()`. No Tigris
/// I/O — unlike [`RepoWriteGuard`], releasing does NOT upload anything.
pub struct RepoLockGuard {
    conn: Option<sqlx::pool::PoolConnection<sqlx::Postgres>>,
    lock_key: i64,
    namespace_key: Option<i64>,
    repo_name: String,
}

impl RepoLockGuard {
    async fn try_lock_namespace(&mut self, key: i64) -> Result<bool> {
        if key == self.lock_key {
            return Ok(true);
        }
        let conn = self.conn.as_mut().context("missing repo lock connection")?;
        let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(key)
            .fetch_one(&mut **conn)
            .await?;
        if acquired {
            self.namespace_key = Some(key);
        }
        Ok(acquired)
    }

    /// Release the advisory lock on the same connection that took it, then return
    /// the connection to the pool.
    pub async fn release(mut self) {
        if let Some(conn) = self.conn.as_mut() {
            for key in self.namespace_key.into_iter().chain([self.lock_key]) {
                if sqlx::query("SELECT pg_advisory_unlock($1)")
                    .bind(key)
                    .execute(&mut **conn)
                    .await
                    .is_err()
                {
                    return;
                }
            }
            let _ = self.conn.take();
        }
    }
}

impl Drop for RepoLockGuard {
    fn drop(&mut self) {
        // Same guarantee as RepoWriteGuard: a lock guard dropped without
        // release() closes its connection so Postgres frees the advisory lock,
        // rather than returning a lock-holding connection to the pool.
        if let Some(mut conn) = self.conn.take() {
            warn!(repo = %self.repo_name,
                "RepoLockGuard dropped without release() — closing its connection to free the advisory lock");
            conn.close_on_drop();
        }
    }
}

/// Compute a stable i64 hash for a Postgres advisory lock key.
///
/// Uses SHA-256 (not `DefaultHasher`) so the same `(owner_slug, repo_name)`
/// produces the same `i64` key across every Rust toolchain version, operating
/// system, and machine — the algorithm is frozen by the SHA-2 standard rather
/// than by a std-internal implementation detail.
///
/// Domain separation is `owner_slug + ":" + repo_name` with no length prefix,
/// so the mapping is injective only while `owner_slug` contains no `:` (the
/// `did:key:`→`did_key_` slug form `local_path` produces). A raw DID would
/// collide: `("did:key:abc", "x")` and `("did", "key:abc:x")` hash the same.
/// Normalize an owner DID or pre-slugified `did_key_...` / bare key so
/// `did:key:<k>`, `did_key_<k>`, and bare `<k>` all hash to the identical
/// Postgres advisory lock key (`did_key_<k>`), matching the existing golden
/// key for full `did:key:` callers while keeping other DID methods distinct.
fn canonical_lock_owner_slug(owner: &str) -> String {
    if let Some(rest) = owner.strip_prefix("did_key_") {
        if !rest.contains('_') && !rest.contains(':') && !rest.contains('/') {
            return format!("did_key_{rest}");
        }
        return owner.replace([':', '/'], "_");
    }
    if owner.starts_with("did_") && owner.contains('_') {
        return owner.replace([':', '/'], "_");
    }
    crate::db::canonical_did(owner).replace([':', '/'], "_")
}

pub(crate) fn advisory_lock_key(owner_slug: &str, repo_name: &str) -> i64 {
    debug_assert!(
        !owner_slug.contains(':'),
        "advisory_lock_key owner_slug must not contain ':' (domain-separation guarantee)"
    );
    let canonical_owner = canonical_lock_owner_slug(owner_slug);
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(canonical_owner.as_bytes());
    hasher.update(b":");
    hasher.update(repo_name.as_bytes());
    let digest = hasher.finalize();
    i64::from_le_bytes(digest[..8].try_into().expect("sha256 output is >= 8 bytes"))
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    #[cfg(feature = "s3")]
    use crate::git::publish::ATTEMPT_METADATA_KEY;
    #[cfg(feature = "s3")]
    use std::collections::HashMap;

    #[test]
    fn non_durable_release_outcomes_do_not_report_success() {
        assert!(ReleaseOutcome::Released.into_result().is_ok());
        assert!(ReleaseOutcome::UploadUnknowable.into_result().is_err());
        assert!(ReleaseOutcome::UploadFailed.into_result().is_err());
        assert!(ReleaseOutcome::Fenced.into_result().is_err());
    }

    #[test]
    fn swap_commit_token_is_exclusive() {
        let authority = Arc::new(AtomicBool::new(true));
        assert!(try_claim_swap_commit(&authority));
        assert!(!try_claim_swap_commit(&authority));
        revoke_swap_authority(&authority);
        assert!(!try_claim_swap_commit(&authority));
    }

    #[test]
    fn revoked_publish_swap_cannot_replace_the_live_tree() {
        let root = tempfile::TempDir::new().unwrap();
        let repos_dir = root.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let owner = "did:key:z6MkRevokedSwapAAAAAAAAAAAAAAAAAAAAAAAA";
        let name = "repo";
        let live = validated_repo_disk_path(&repos_dir, owner, name).unwrap();
        std::fs::create_dir_all(&live).unwrap();
        std::fs::write(live.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        let tmp = live
            .parent()
            .unwrap()
            .join(format!(".{}.tmp-extract.test", name));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("HEAD"), "ref: refs/heads/evil\n").unwrap();

        let authority = Arc::new(AtomicBool::new(false));
        let err = swap_extracted_into_validated_repo(&live, &tmp, Some(&authority))
            .expect_err("a revoked authority must refuse the swap");
        assert!(
            err.to_string().contains("publish swap revoked"),
            "unexpected error: {err:#}"
        );
        assert!(
            live.join("HEAD").exists(),
            "the live tree must survive a revoked late extraction"
        );
        assert!(
            !tmp.exists(),
            "the temp extraction must be cleaned up on refusal"
        );
        let head = std::fs::read_to_string(live.join("HEAD")).unwrap();
        assert_eq!(head, "ref: refs/heads/main\n");
    }

    #[test]
    fn non_revoked_publish_swap_replaces_the_live_tree() {
        let root = tempfile::TempDir::new().unwrap();
        let repos_dir = root.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let owner = "did:key:z6MkHappySwapAAAAAAAAAAAAAAAAAAAAAAAAA";
        let name = "repo";
        let live = validated_repo_disk_path(&repos_dir, owner, name).unwrap();
        std::fs::create_dir_all(&live).unwrap();
        std::fs::write(live.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        let tmp = live
            .parent()
            .unwrap()
            .join(format!(".{}.tmp-extract.test", name));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("HEAD"), "ref: refs/heads/new\n").unwrap();

        let authority = Arc::new(AtomicBool::new(true));
        swap_extracted_into_validated_repo(&live, &tmp, Some(&authority)).expect("swap succeeds");
        let head = std::fs::read_to_string(live.join("HEAD")).unwrap();
        assert_eq!(head, "ref: refs/heads/new\n");
    }

    // ── sync slug validation (#272) ────────────────────────────────────────

    #[test]
    fn slug_accepts_owner_and_name() {
        let (owner, name) = validate_repo_slug("z6Mkfoo/hello").expect("valid slug");
        assert_eq!(owner, "z6Mkfoo");
        assert_eq!(name, "hello");
    }

    #[test]
    fn slug_rejects_traversal_in_owner_half() {
        assert!(validate_repo_slug("../hello").is_err());
    }

    #[test]
    fn slug_rejects_owner_half_only_the_did_validator_catches() {
        // These are the cases that isolate the `validate_owner_did` delegation.
        // `../hello` does NOT: the leading-character rule above rejects it
        // first, so deleting the delegation leaves that case green. Each owner
        // half here has exactly one separator, a non-empty name, and a leading
        // character the slug rules allow, so only the delegation can reject it.
        for bad in [
            "a..b/hello",    // interior `..` sequence
            "a%2e%2e/hello", // percent-encoded, disallowed `%`
            "own\\er/hello", // backslash
        ] {
            assert!(validate_repo_slug(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn slug_rejects_extra_separator() {
        // The verified #272 escape: `a//tmp/x` joined to an absolute
        // `/tmp/x.git` outside repos_dir.
        assert!(validate_repo_slug("a//tmp/gitlawb-probe").is_err());
        assert!(validate_repo_slug("../../etc/evil").is_err());
        assert!(validate_repo_slug("a/../../x").is_err());
    }

    #[test]
    fn slug_rejects_trailing_segment_only_the_separator_count_catches() {
        // The case that isolates the separator-count rule. Every slug in
        // `slug_rejects_extra_separator` is caught by some earlier rule
        // instead: `a//tmp/...` has an empty name half, `../../etc/evil` trips
        // the leading-character rule, and `a/../../x` has `..` as its name. Here
        // both halves are individually valid, so only the count can reject it.
        // It matters because the worker would otherwise join
        // `repos_dir/z6Mkfoo/hello.git` while composing the remote URL from the
        // full three-segment slug, silently mirroring one repo under another's
        // path.
        assert!(validate_repo_slug("z6Mkfoo/hello/extra").is_err());
    }

    #[test]
    fn slug_rejects_missing_separator() {
        for bad in ["..", "demo", ""] {
            assert!(validate_repo_slug(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn slug_rejects_empty_half() {
        for bad in ["/hello", "z6Mkfoo/"] {
            assert!(validate_repo_slug(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn slug_rejects_leading_dot_or_dash_owner() {
        // `./hello` would otherwise resolve to a mirror at the repos_dir root,
        // which the containment check would approve.
        for bad in ["./hello", "-owner/hello"] {
            assert!(validate_repo_slug(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn slug_rejects_bad_name_half() {
        for bad in [
            "z6Mkfoo/he\0llo",
            "z6Mkfoo/.hidden",
            "z6Mkfoo/-dash",
            "z6Mkfoo/a..b",
        ] {
            assert!(validate_repo_slug(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn slug_rejects_owner_half_at_the_filesystem_name_limit() {
        // The owner half becomes a single path component, and Linux NAME_MAX is
        // 255, so 256 is accepted by validate_owner_did (which bails only above
        // 256) but can never be created on disk. That made the sync row
        // permanently un-runnable: create_dir_all failed with ENAMETOOLONG on
        // every pass and the worker left the row pending, so ten unsigned
        // requests could hold the whole oldest-first batch forever.
        assert!(validate_repo_slug(&format!("{}/hello", "z".repeat(256))).is_err());
        // 255 is the largest creatable component and must still be accepted, so
        // the bound is not quietly over-tightened.
        assert!(validate_repo_slug(&format!("{}/hello", "z".repeat(255))).is_ok());
    }

    // ── canonical containment (#272) ───────────────────────────────────────

    use tempfile::TempDir;

    #[test]
    fn containment_accepts_a_path_inside_the_root() {
        let root = TempDir::new().unwrap();
        let inside = root.path().join("z6Mkfoo");
        std::fs::create_dir_all(&inside).unwrap();
        assert!(matches!(
            path_within_root(&inside.join("hello.git"), root.path()),
            Containment::Contained
        ));
    }

    #[test]
    fn containment_rejects_a_sibling_outside_the_root() {
        let base = TempDir::new().unwrap();
        let root = base.path().join("root");
        let sibling = base.path().join("other");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        assert!(matches!(
            path_within_root(&sibling, &root),
            Containment::Outside
        ));
    }

    #[cfg(unix)]
    #[test]
    fn containment_rejects_a_symlinked_directory_inside_the_root() {
        use std::os::unix::fs::symlink;
        let base = TempDir::new().unwrap();
        let root = base.path().join("root");
        let outside = base.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let link = root.join("owner");
        symlink(&outside, &link).unwrap();
        assert!(matches!(
            path_within_root(&link, &root),
            Containment::Outside
        ));
    }

    #[cfg(unix)]
    #[test]
    fn containment_rejects_a_symlinked_file_inside_the_root() {
        use std::os::unix::fs::symlink;
        let base = TempDir::new().unwrap();
        let root = base.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let outside = base.path().join("secret.txt");
        std::fs::write(&outside, b"x").unwrap();
        let link = root.join("hello.git");
        symlink(&outside, &link).unwrap();
        assert!(matches!(
            path_within_root(&link, &root),
            Containment::Outside
        ));
    }

    #[test]
    fn containment_accepts_a_missing_candidate_whose_parent_is_inside() {
        // The first-clone case: the mirror path does not exist yet, so only the
        // parent can be canonicalized. Rejecting this is total loss of mirroring.
        let root = TempDir::new().unwrap();
        let owner = root.path().join("z6Mkfoo");
        std::fs::create_dir_all(&owner).unwrap();
        let candidate = owner.join("hello.git");
        assert!(!candidate.exists());
        assert!(matches!(
            path_within_root(&candidate, root.path()),
            Containment::Contained
        ));
    }

    #[cfg(unix)]
    #[test]
    fn containment_rejects_a_missing_candidate_under_a_symlinked_parent() {
        use std::os::unix::fs::symlink;
        let base = TempDir::new().unwrap();
        let root = base.path().join("root");
        let outside = base.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        symlink(&outside, root.join("z6Mkfoo")).unwrap();
        let candidate = root.join("z6Mkfoo").join("hello.git");
        assert!(matches!(
            path_within_root(&candidate, &root),
            Containment::Outside
        ));
    }

    #[cfg(unix)]
    #[test]
    fn containment_reports_io_error_for_a_dangling_symlink() {
        // The link entry exists, so the candidate is the thing to resolve, and
        // resolving it fails. That is an I/O answer, not a verdict of Outside:
        // the worker must retry rather than permanently retire the row.
        use std::os::unix::fs::symlink;
        let root = TempDir::new().unwrap();
        let link = root.path().join("hello.git");
        symlink(root.path().join("nothing-here"), &link).unwrap();
        assert!(matches!(
            path_within_root(&link, root.path()),
            Containment::IoError(_)
        ));
    }

    #[test]
    fn containment_reports_io_error_for_an_uncanonicalizable_root() {
        // A repos_dir that cannot be resolved is an operator condition (an
        // unmounted volume, a bad config), not a hostile path.
        let base = TempDir::new().unwrap();
        let root = base.path().join("not-mounted");
        let candidate = base.path().join("not-mounted").join("hello.git");
        assert!(matches!(
            path_within_root(&candidate, &root),
            Containment::IoError(_)
        ));
    }

    #[test]
    fn containment_creates_nothing_on_disk() {
        // The predicate is pure: the admin purge path asks it about directories
        // it is about to delete, so creating one as a side effect would be wrong.
        let root = TempDir::new().unwrap();
        let candidate = root.path().join("z6Mkfoo").join("hello.git");
        let _ = path_within_root(&candidate, root.path());
        assert!(!candidate.exists());
        assert!(!root.path().join("z6Mkfoo").exists());
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }

    // ── repo_name validation ───────────────────────────────────────────────

    #[test]
    fn repo_name_accepts_normal_names() {
        for name in [
            "hello",
            "hello-world",
            "hello_world",
            "hello.world",
            "Repo123",
            "a",
        ] {
            validate_repo_name(name).unwrap_or_else(|e| panic!("{name} should be valid: {e}"));
        }
    }

    #[test]
    fn repo_name_rejects_empty() {
        assert!(validate_repo_name("").is_err());
    }

    #[test]
    fn repo_name_rejects_path_traversal_dotdot() {
        for name in ["..", "../etc", "../../passwd", "foo/../bar", "a..b"] {
            assert!(
                validate_repo_name(name).is_err(),
                "{name:?} must be rejected"
            );
        }
    }

    #[test]
    fn repo_name_rejects_slashes() {
        for name in ["foo/bar", "foo\\bar", "/abs", "a/b/c"] {
            assert!(
                validate_repo_name(name).is_err(),
                "{name:?} must be rejected"
            );
        }
    }

    #[test]
    fn repo_name_rejects_leading_dot_or_dash() {
        for name in [".hidden", ".", "-foo"] {
            assert!(
                validate_repo_name(name).is_err(),
                "{name:?} must be rejected"
            );
        }
    }

    #[test]
    fn repo_name_rejects_null_byte() {
        assert!(validate_repo_name("foo\0bar").is_err());
    }

    #[test]
    fn repo_name_rejects_overlong() {
        let long = "a".repeat(101);
        assert!(validate_repo_name(&long).is_err());
    }

    // ── owner_did validation ───────────────────────────────────────────────

    #[test]
    fn owner_did_accepts_did_key() {
        validate_owner_did("did:key:z6MkqDnb7Siv3Cwj7pGJq4T5EsUisECqR8KpnDLwcaZq5TPr").unwrap();
    }

    #[test]
    fn owner_did_accepts_did_web_with_dots() {
        validate_owner_did("did:web:example.com:user").unwrap();
    }

    #[test]
    fn owner_did_rejects_empty() {
        assert!(validate_owner_did("").is_err());
    }

    #[test]
    fn owner_did_rejects_path_traversal() {
        for did in [
            "did:key:..",
            "did:key:../../etc",
            "..",
            "did:key:foo/../bar",
        ] {
            assert!(validate_owner_did(did).is_err(), "{did:?} must be rejected");
        }
    }

    #[test]
    fn owner_did_rejects_slashes_and_backslashes() {
        for did in ["did:key:foo/bar", "did:key:foo\\bar", "did/key/foo"] {
            assert!(validate_owner_did(did).is_err(), "{did:?} must be rejected");
        }
    }

    #[test]
    fn owner_did_rejects_null_byte() {
        assert!(validate_owner_did("did:key:z6Mk\0evil").is_err());
    }

    #[test]
    fn owner_did_rejects_overlong() {
        let long = format!("did:key:{}", "z".repeat(260));
        assert!(validate_owner_did(&long).is_err());
    }

    // ── end-to-end local_path ──────────────────────────────────────────────

    fn make_store() -> RepoStore {
        // We only exercise the path-construction code, which doesn't touch
        // the pool or the network. Fabricate a pool reference via PgPool::connect_lazy
        // so we don't need a live DB.
        let pool = sqlx::PgPool::connect_lazy("postgres://invalid").unwrap();
        RepoStore::new(
            PathBuf::from("/var/lib/gitlawb/repos"),
            None,
            pool,
            Duration::from_secs(300),
        )
    }

    #[tokio::test]
    async fn initialized_repo_cleanup_refuses_a_replaced_directory() {
        let dir = TempDir::new().unwrap();
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://localhost/unused")
            .unwrap();
        let store = RepoStore::for_testing(dir.path().to_path_buf(), pool);
        let initialized = store
            .init_local("git", "did:key:z6MkOwner", "repo", "main")
            .unwrap();
        let path = initialized.path().to_path_buf();
        std::fs::rename(&path, dir.path().join("previous.git")).unwrap();
        store::init_bare(&path).unwrap();

        assert!(initialized.remove_if_ours().is_err());
        assert!(path.join("HEAD").is_file());
    }

    #[tokio::test]
    async fn local_path_resolves_safe_inputs() {
        let store = make_store();
        let (slug, path) = store
            .local_path(
                "did:key:z6MkqDnb7Siv3Cwj7pGJq4T5EsUisECqR8KpnDLwcaZq5TPr",
                "hello",
            )
            .unwrap();
        assert_eq!(
            slug,
            "did_key_z6MkqDnb7Siv3Cwj7pGJq4T5EsUisECqR8KpnDLwcaZq5TPr"
        );
        assert!(path.starts_with("/var/lib/gitlawb/repos"));
        assert!(path.ends_with("hello.git"));
    }

    #[tokio::test]
    async fn local_path_rejects_traversal_in_repo_name() {
        let store = make_store();
        for bad in ["../etc/passwd", "..", "../../shadow"] {
            assert!(
                store.local_path("did:key:z6MkAlice", bad).is_err(),
                "repo_name={bad:?} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn local_path_rejects_traversal_in_owner_did() {
        let store = make_store();
        for bad in ["did:key:..", "..", "did/key/foo"] {
            assert!(
                store.local_path(bad, "hello").is_err(),
                "owner_did={bad:?} must be rejected"
            );
        }
    }

    // #411: layers 1-3 of validated_repo_disk_path were only reachable through
    // arguments, and layer 1 refused them all, so the Component walk ran on no
    // test. Drive it through repos_dir: the allowlist never sees it, join does
    // not normalize it, and the component-wise starts_with still matches the
    // unnormalized prefix, so ParentDir/CurDir land on the walk itself.
    #[test]
    fn component_walk_rejects_parent_dir_in_repos_dir() {
        let dir = TempDir::new().unwrap();
        let repos_dir = dir.path().join("a").join("..");
        assert!(
            validated_repo_disk_path(&repos_dir, "did:key:z6MkAlice", "hello").is_err(),
            "repos_dir containing '..' must be rejected by the component walk"
        );
    }

    #[test]
    fn component_walk_rejects_cur_dir_in_repos_dir() {
        // Interior '.' segments never reach the walk: components() drops them.
        // A leading '.' on a relative repos_dir is the one that survives.
        let repos_dir = Path::new(".").join("repos");
        assert!(
            validated_repo_disk_path(&repos_dir, "did:key:z6MkAlice", "hello").is_err(),
            "relative repos_dir starting with '.' must be rejected by the component walk"
        );
    }

    #[test]
    fn component_walk_accepts_clean_repos_dir() {
        let dir = TempDir::new().unwrap();
        let path = validated_repo_disk_path(dir.path(), "did:key:z6MkAlice", "hello").unwrap();
        assert!(path.ends_with("hello.git"));
    }

    // ── advisory_lock_key stability ─────────────────────────────────────────

    #[test]
    fn advisory_lock_key_is_stable() {
        // Golden value: SHA-256("did_key_...:<repo_name>")[..8] as i64 little-endian.
        // If this test fails, the hashing algorithm has changed — the new key
        // must be backward-compatible or the rollout planned accordingly.
        let key = advisory_lock_key(
            "did_key_z6MkqDnb7Siv3Cwj7pGJq4T5EsUisECqR8KpnDLwcaZq5TPr",
            "hello",
        );
        assert_eq!(key, -6680856138670956537_i64);
    }

    #[test]
    fn advisory_lock_key_differs_for_different_inputs() {
        // Vary one axis at a time so a regression that drops either parameter
        // from the hash is caught, not just one that drops both. The golden
        // test above backstops a total algorithm swap.
        let base = advisory_lock_key("owner_a", "repo_a");

        // Same owner, different repo: a regression that hashes only owner_slug
        // would make these collide.
        let same_owner_diff_repo = advisory_lock_key("owner_a", "repo_b");
        assert_ne!(
            base, same_owner_diff_repo,
            "key must depend on repo_name, not just owner_slug"
        );

        // Same repo, different owner: a regression that hashes only repo_name
        // would make these collide.
        let diff_owner_same_repo = advisory_lock_key("owner_b", "repo_a");
        assert_ne!(
            base, diff_owner_same_repo,
            "key must depend on owner_slug, not just repo_name"
        );

        // Sanity: both axes varying at once still differs (the original shape).
        let both_differ = advisory_lock_key("owner_b", "repo_b");
        assert_ne!(base, both_differ);
    }

    // ── advisory-lock cancellation-safety (#174 F1, RED-before/GREEN-after) ──

    // ── cancellation-safe unlock (#174 F4, RED-before/GREEN-after) ──────────

    /// F4 (P1): a cancellation DURING the unlock await must still free the session
    /// advisory lock. `release` unlocks through the connection while `self` still
    /// owns it, so if the future is dropped mid-unlock, `Drop` sees `conn == Some`
    /// + `locked && !released` and runs its detached-unlock backstop. A test-only
    /// gate parks `release` at the exact pre-unlock point; dropping the future
    /// there reproduces the cancellation.
    ///
    /// Load-bearing: RED on the original ordering (`self.conn.take()` before the
    /// await → at cancellation `self.conn == None` → `Drop` skips → the local
    /// connection returns to the pool with the session lock still held → the
    /// checker's `pg_try_advisory_lock` returns false). GREEN after the reorder.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn write_guard_release_cancelled_mid_unlock_frees_the_lock(pool: sqlx::PgPool) {
        let dir = tempfile::TempDir::new().unwrap();
        let store = RepoStore::for_testing(dir.path().to_path_buf(), pool.clone());
        let owner = "did:key:z6MkCancelMidUnlockProofCCCCCCCCCCCCCCCCCC";
        let name = "canceltest";
        let slug = owner.replace([':', '/'], "_");
        let key = advisory_lock_key(&slug, name);

        // Distinct session for the probe, held out of the pool before acquiring.
        let mut checker = pool.acquire().await.expect("checker connection");

        let mut guard = store.acquire_write(owner, name).await.expect("acquire");
        // Arm the pre-unlock gate; it is never notified, so `release` parks on it
        // with the connection still owned and `released` still false.
        let gate = Arc::new(tokio::sync::Notify::new());
        guard.test_pre_unlock_gate = Some(gate);

        // Box the future so we can drop it ourselves (tokio::pin! keeps it alive to
        // end of scope, which would defer the guard's Drop past the assertions).
        let mut fut = Box::pin(guard.release(false));
        let parked =
            tokio::time::timeout(std::time::Duration::from_millis(300), fut.as_mut()).await;
        assert!(
            parked.is_err(),
            "release should park on the pre-unlock gate, not complete"
        );
        // Cancel mid-unlock: dropping the boxed future runs RepoWriteGuard::drop.
        drop(fut);

        // Let the Drop backstop's detached unlock task run.
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;

        let (free,): (bool,) = sqlx::query_as("SELECT pg_try_advisory_lock($1)")
            .bind(key)
            .fetch_one(&mut *checker)
            .await
            .unwrap();
        assert!(
            free,
            "advisory lock must be freed when release is cancelled mid-unlock — the \
             connection must stay owned by the guard so Drop's backstop can run"
        );
        let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(key)
            .execute(&mut *checker)
            .await;
    }

    // ── unlock error disposes the connection (#174 F3b, RED-before/GREEN-after) ─

    /// Put the guard's pinned connection into a failed-transaction state, so the
    /// next statement on it errors while the SESSION stays alive and keeps holding
    /// the session-level advisory lock (those survive a transaction abort; only
    /// `pg_advisory_xact_lock` would not). This is the smallest injection that
    /// reproduces F3b's shape: `pg_advisory_unlock` returning `Err` on a live,
    /// still-locking session. No production seam is needed because the tests live
    /// in this module and can reach `conn` directly.
    async fn poison_guard_connection(guard: &mut RepoWriteGuard) {
        let conn = guard
            .conn
            .as_deref_mut()
            .expect("guard holds its connection before release");
        sqlx::query("BEGIN")
            .execute(&mut *conn)
            .await
            .expect("open a transaction on the guard connection");
        let poisoned = sqlx::query("SELECT 1 / 0").execute(&mut *conn).await;
        assert!(
            poisoned.is_err(),
            "the poison statement must fail so the transaction is aborted"
        );
    }

    /// How long the polls below may wait for an asynchronous server-side effect.
    /// Postgres frees a session advisory lock when the backend exits, which happens
    /// asynchronously to our socket close, so these are polled to a generous deadline
    /// rather than slept for a fixed interval: a constant sleep is a flake under load,
    /// and one that is long enough to be safe is dead time on every run.
    const RELEASE_POLL_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

    /// Poll `cond` until it holds, failing at the deadline so a regression fails the
    /// test rather than hanging the suite.
    async fn wait_until(mut cond: impl FnMut() -> bool, what: &str) {
        let deadline = std::time::Instant::now() + RELEASE_POLL_DEADLINE;
        while !cond() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }

    /// Poll the advisory lock from `checker` until it is free. `pg_try_advisory_lock`
    /// ACQUIRES on success, so a true result both answers the question and leaves the
    /// checker session holding the lock; the caller unlocks it.
    async fn wait_until_lock_free(checker: &mut sqlx::PgConnection, key: i64, what: &str) {
        let deadline = std::time::Instant::now() + RELEASE_POLL_DEADLINE;
        loop {
            let (free,): (bool,) = sqlx::query_as("SELECT pg_try_advisory_lock($1)")
                .bind(key)
                .fetch_one(&mut *checker)
                .await
                .unwrap();
            if free {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }

    /// A second pool over the same test database with the idle reaper DISABLED.
    ///
    /// `#[sqlx::test]`'s own pool sets `idle_timeout(1s)`, so a connection returned to
    /// it is closed by the reaper about a second later, which ends the session and
    /// frees the advisory lock all on its own. The old fixed 400ms sleep landed inside
    /// that window by luck; polling to a deadline long enough to be flake-proof would
    /// land outside it and go green whether or not `release` disposed of the
    /// connection, so the tests below would stop testing anything (measured: with the
    /// reaper in play, the disposal shows up at ~2s even with the fix reverted). With
    /// no reaper, `release` is the only thing that can end that session, so the poll
    /// measures exactly the property these two tests exist for.
    async fn pool_without_idle_reaper(pool: &sqlx::PgPool) -> sqlx::PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(5)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(pool.connect_options().as_ref().clone())
            .await
            .expect("a second pool over the test database")
    }

    /// F3b (P1): when `pg_advisory_unlock` ERRORS while the session is still alive
    /// (statement timeout, admin cancel, aborted transaction), the lock must not
    /// survive `release`. The old code discarded the error with `let _ =` and set
    /// `released = true` anyway, so `Drop` early-returned and the `PoolConnection`
    /// went back to the pool still holding the session lock.
    ///
    /// Observed from a SEPARATE connection held out of the pool before acquiring:
    /// session advisory locks are re-entrant and counted, so probing from the
    /// holding session (or via a fresh `acquire_write` that may be handed the same
    /// connection) would report free whether or not the fix is present.
    ///
    /// Load-bearing: RED before the fix (lock still held → `pg_try_advisory_lock`
    /// returns false), GREEN after (the errored connection is closed, so the
    /// session ends and Postgres drops the lock).
    #[sqlx::test]
    async fn write_guard_release_with_failing_unlock_frees_the_lock(pool: sqlx::PgPool) {
        let dir = tempfile::TempDir::new().unwrap();
        let store_pool = pool_without_idle_reaper(&pool).await;
        let store = RepoStore::for_testing(dir.path().to_path_buf(), store_pool.clone());
        let owner = "did:key:z6MkUnlockErrorProofFFFFFFFFFFFFFFFFFFFFFF";
        let name = "unlockerrtest";
        let slug = owner.replace([':', '/'], "_");
        let key = advisory_lock_key(&slug, name);

        // Distinct session for the probe, held out of the pool before acquiring.
        let mut checker = pool.acquire().await.expect("checker connection");

        let mut guard = store.acquire_write(owner, name).await.expect("acquire");
        poison_guard_connection(&mut guard).await;

        // Sanity: the poisoned session is still alive and still holds the lock, so
        // the assertion below measures the release path and not a dead session.
        let (free_before,): (bool,) = sqlx::query_as("SELECT pg_try_advisory_lock($1)")
            .bind(key)
            .fetch_one(&mut *checker)
            .await
            .unwrap();
        assert!(
            !free_before,
            "the poisoned session must still hold the lock before release"
        );

        let _ = guard.release(false).await;

        // Postgres drops the lock when the disposed session's backend exits, which is
        // asynchronous to our socket close: poll for it rather than sleeping a
        // constant. The deadline is what keeps this load-bearing: a release that
        // leaves the lock held never satisfies the probe and fails here.
        wait_until_lock_free(
            &mut checker,
            key,
            "an errored pg_advisory_unlock must not leave the lock held: release must \
             dispose of the connection so the session ends",
        )
        .await;
        let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(key)
            .execute(&mut *checker)
            .await;
    }

    // ── the Drop backstop disposes its connection too (#174 U8) ─────────────

    /// U8, the off-runtime arm: with no Tokio runtime there is nothing to spawn the
    /// unlock onto, and the connection has already been taken out of the guard, so the
    /// old code dropped it with no unlock attempted at all, back to the pool, session
    /// lock still held. Dropping a `PoolConnection` off a runtime is worse than that:
    /// sqlx's return-to-pool path spawns, and its no-runtime fallback panics, so the
    /// old arm also panicked in a destructor.
    ///
    /// Reached by dropping the guard on a plain `std::thread`, where
    /// `Handle::try_current()` fails.
    ///
    /// Load-bearing: RED before the fix (the join sees the "requires a Tokio context"
    /// panic from sqlx's return-to-pool spawn), GREEN after (`leak` gives up the
    /// pool slot, so nothing is spawned and dropping the leaked connection closes
    /// the socket, which ends the session and frees the lock).
    ///
    /// `leak`, not `detach`: the branch's off-runtime arm deliberately leaks the
    /// slot (permanently checked out, `size()` unchanged) rather than detaching
    /// (which lets the pool open a replacement), because at process-teardown time
    /// there is no runtime to service the replacement's connect. The observable
    /// is `num_idle()`: the leaked slot never returns to idle.
    #[sqlx::test]
    async fn write_guard_dropped_off_runtime_disposes_the_connection(pool: sqlx::PgPool) {
        let dir = tempfile::TempDir::new().unwrap();
        let store_pool = pool_without_idle_reaper(&pool).await;
        let store = RepoStore::for_testing(dir.path().to_path_buf(), store_pool.clone());
        let owner = "did:key:z6MkDropOffRuntimeProofKKKKKKKKKKKKKKKKKK";
        let name = "dropoffruntimetest";
        let slug = owner.replace([':', '/'], "_");
        let key = advisory_lock_key(&slug, name);

        let mut checker = pool.acquire().await.expect("checker connection");
        let guard = store.acquire_write(owner, name).await.expect("acquire");
        let size_before = store_pool.size();
        assert!(size_before > 0, "the pool owns the guard's connection");

        let dropped = std::thread::spawn(move || drop(guard)).join();
        assert!(
            dropped.is_ok(),
            "dropping a write guard off a Tokio runtime must not panic"
        );

        // The disposed connection must NOT come back to the pool as idle: that is
        // the leak-vs-return distinction that made the old code return a session
        // still holding the lock. `leak` keeps the slot permanently checked out, so
        // `num_idle` cannot rise here.
        wait_until(
            || store_pool.num_idle() == 0,
            "the leaked connection to never return to the pool's idle set",
        )
        .await;
        wait_until_lock_free(
            &mut checker,
            key,
            "a guard dropped off a runtime to end its session so postgres drops the lock",
        )
        .await;
        let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(key)
            .execute(&mut *checker)
            .await;
    }

    // ── U1: cancellation-safe lock probe ───────────────────────────────────

    /// A pool with every reaping path disabled, so a leaked lock persists through
    /// the observation window instead of being freed by ambient recycling.
    async fn no_reap_pool(opts: &sqlx::postgres::PgConnectOptions, max: u32) -> PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(max)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .min_connections(0)
            .idle_timeout(None)
            .max_lifetime(None)
            .test_before_acquire(false)
            .connect_with(opts.clone())
            .await
            .expect("no-reap pool")
    }

    /// Poll a STANDALONE connection until the key is free, or the deadline passes.
    ///
    /// Standalone, never from the pool under test: pool reuse would hand the
    /// observer the lock-holding session itself, where `pg_try_advisory_lock`
    /// succeeds reentrantly and hides the very leak being measured. Polling rather
    /// than asserting once because `PoolConnection::drop` spawns the close.
    async fn poll_until_free(
        opts: &sqlx::postgres::PgConnectOptions,
        key: i64,
        deadline: std::time::Duration,
    ) -> bool {
        use sqlx::Connection;
        let start = std::time::Instant::now();
        let mut observer = sqlx::PgConnection::connect_with(opts)
            .await
            .expect("standalone observer connection");
        while start.elapsed() < deadline {
            let got: (bool,) = sqlx::query_as("SELECT pg_try_advisory_lock($1)")
                .bind(key)
                .fetch_one(&mut observer)
                .await
                .expect("observer try-lock");
            if got.0 {
                let _: (bool,) = sqlx::query_as("SELECT pg_advisory_unlock($1)")
                    .bind(key)
                    .fetch_one(&mut observer)
                    .await
                    .expect("observer unlock");
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        false
    }

    /// THE COMMITTED GATE for the cancellation window (U1).
    ///
    /// Dropping the probe without taking its connection is exactly the state a
    /// cancellation between the try-lock's send and the guard's construction
    /// leaves behind. Deterministic on purpose: the timing sweep that first found
    /// this window leaks about 1 in 600, which is not a signal a CI gate can rest
    /// on. That sweep stays a local repro.
    #[sqlx::test]
    async fn lock_probe_dropped_without_taking_frees_the_lock(pool: PgPool) {
        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 4).await;
        let key: i64 = 990_001;

        {
            let mut probe = LockProbe::new(lock_pool.acquire().await.unwrap());
            assert!(
                probe.try_lock(key).await.unwrap(),
                "probe should take a free key"
            );
            // dropped here WITHOUT take_conn(): the cancellation shape
        }

        assert!(
            poll_until_free(&opts, key, std::time::Duration::from_secs(10)).await,
            "lock must be freed after a probe is dropped without taking its connection"
        );
    }

    /// Must-not: a successful acquire hands the connection out intact, so the
    /// normal path does not pay a reconnect per write.
    #[sqlx::test]
    async fn lock_probe_take_conn_yields_a_usable_connection(pool: PgPool) {
        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 4).await;
        let key: i64 = 990_002;

        let mut probe = LockProbe::new(lock_pool.acquire().await.unwrap());
        assert!(probe.try_lock(key).await.unwrap());
        let mut conn = probe
            .take_conn()
            .expect("connection after a successful acquire");
        drop(probe);

        let one: (i32,) = sqlx::query_as("SELECT 1")
            .fetch_one(&mut *conn)
            .await
            .expect("handed-out connection must still be usable");
        assert_eq!(one.0, 1);

        let released: (bool,) = sqlx::query_as("SELECT pg_advisory_unlock($1)")
            .bind(key)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        assert!(released.0, "the handed-out connection still owns the lock");
    }

    /// Must-not: a failed probe returns its connection without closing it. Nothing
    /// was locked, so closing would be pure churn, and closing on every failed
    /// probe would make a 60-attempt spinner tear down 60 backends.
    #[sqlx::test]
    async fn lock_probe_failed_acquire_does_not_hold_anything(pool: PgPool) {
        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 4).await;
        let key: i64 = 990_003;

        // a standalone holder takes the key first
        use sqlx::Connection;
        let mut holder = sqlx::PgConnection::connect_with(&opts).await.unwrap();
        let held: (bool,) = sqlx::query_as("SELECT pg_try_advisory_lock($1)")
            .bind(key)
            .fetch_one(&mut holder)
            .await
            .unwrap();
        assert!(held.0);

        {
            let mut probe = LockProbe::new(lock_pool.acquire().await.unwrap());
            assert!(
                !probe.try_lock(key).await.unwrap(),
                "probe must observe false for a key held elsewhere"
            );
        }

        // the holder still owns it: the failed probe neither took nor released it
        let still: (i64,) = sqlx::query_as(
            "SELECT count(*) FROM pg_locks WHERE locktype='advisory' \
             AND ((classid::bigint<<32)|objid::bigint) = $1",
        )
        .bind(key)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(still.0, 1, "the original holder must still own the key");
    }

    // ── U3: the #279 acceptance tests ──────────────────────────────────────

    /// The store under test. Pre-U3 this ignores `opts` and shares the app pool,
    /// which is exactly the broken shape; the wiring change swaps in a dedicated
    /// no-reap lock pool without touching a single test body below.
    async fn write_store(pool: &PgPool, opts: &sqlx::postgres::PgConnectOptions) -> RepoStore {
        let _ = pool;
        RepoStore::for_testing(
            PathBuf::from("/tmp/gitlawb-u3"),
            no_reap_pool(opts, 8).await,
        )
    }

    fn advisory_locks_held(key: i64) -> String {
        format!(
            "SELECT count(*) FROM pg_locks WHERE locktype='advisory' \
             AND ((classid::bigint<<32)|objid::bigint) = {key}"
        )
    }

    /// ACCEPTANCE 1 (#279): two writers on one node and the same repo must not
    /// both hold the lock. On the pre-fix shape the second acquire succeeds
    /// because the pool hands it the very session holding the lock, where
    /// pg_try_advisory_lock is reentrant.
    #[sqlx::test]
    async fn two_writers_on_the_same_repo_are_not_both_admitted(pool: PgPool) {
        let opts = (*pool.connect_options()).clone();
        let store = write_store(&pool, &opts)
            .await
            .with_lock_acquire_deadline(std::time::Duration::from_millis(300));

        let _first = store
            .acquire_write("did:key:z6MkU3Excl", "same-repo")
            .await
            .expect("first writer acquires");

        let err = match store.acquire_write("did:key:z6MkU3Excl", "same-repo").await {
            Err(e) => e,
            Ok(second) => {
                let _ = second.release(false).await;
                panic!("a second writer must NOT be admitted while the first holds the guard");
            }
        };
        assert!(
            err.downcast_ref::<RepoBusy>().is_some(),
            "the second writer must be shed as RepoBusy, got {err:#}"
        );
    }

    /// ACCEPTANCE 2 (#279): a completed write leaves no advisory lock behind.
    /// On the pre-fix shape the unlock runs on a different pooled session and
    /// returns false, so the lock leaks on essentially every write.
    #[sqlx::test]
    async fn completed_write_releases_its_advisory_lock(pool: PgPool) {
        let opts = (*pool.connect_options()).clone();
        let store = write_store(&pool, &opts).await;

        let guard = store
            .acquire_write("did:key:z6MkU3Rel", "leak-check")
            .await
            .expect("acquire");
        let _ = guard.release(true).await;

        let key = advisory_lock_key("did_key_z6MkU3Rel", "leak-check");
        let held: (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(advisory_locks_held(key)))
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            held.0, 0,
            "a completed write must leave zero advisory locks for its key"
        );
    }

    // ── U4: a guard that dies without releasing must free the lock ──────────

    /// A guard dropped without `release()` (an early `?`, a panic, or a handler
    /// future cancelled on client disconnect) must not return a lock-bearing
    /// connection to the pool, where it would block every future write to that
    /// repo until sqlx recycles the session.
    #[sqlx::test]
    async fn guard_dropped_without_release_frees_the_lock(pool: PgPool) {
        let opts = (*pool.connect_options()).clone();
        let store = write_store(&pool, &opts).await;
        let key = advisory_lock_key("did_key_z6MkU4Drop", "dropped");

        {
            let _guard = store
                .acquire_write("did:key:z6MkU4Drop", "dropped")
                .await
                .expect("acquire");
            // dropped here without release()
        }

        assert!(
            poll_until_free(&opts, key, std::time::Duration::from_secs(10)).await,
            "lock must be freed when a guard is dropped without release()"
        );
    }

    /// Must-not over-close: the normal path returns its connection to the pool, so
    /// a healthy write does not pay a reconnect. Sized to one connection so the
    /// backend pid is a direct observable: if `release` were closing the session,
    /// each cycle would land on a fresh backend.
    #[sqlx::test]
    async fn normal_release_reuses_the_same_backend(pool: PgPool) {
        let opts = (*pool.connect_options()).clone();
        let store = RepoStore::for_testing(
            PathBuf::from("/tmp/gitlawb-u4"),
            no_reap_pool(&opts, 1).await,
        );

        let mut pids = Vec::new();
        for i in 0..4 {
            let repo = format!("reuse-{i}");
            let mut guard = store
                .acquire_write("did:key:z6MkU4Reuse", &repo)
                .await
                .expect("acquire");
            pids.push(guard.backend_pid_for_test().await);
            let _ = guard.release(true).await;
        }
        assert!(
            pids.windows(2).all(|w| w[0] == w[1]),
            "a released guard must return its connection to the pool, so all four \
             writes share one backend; saw {pids:?}"
        );
    }

    // ── U5: the unlock's boolean result must be observed ────────────────────

    /// `pg_advisory_unlock` reports "you did not hold this lock" as a `false`
    /// RETURN VALUE plus a server WARNING, never an error, so a discarded result
    /// cannot tell a real release from a no-op. A session that did not hold the
    /// key must not be returned to the pool as if it were clean.
    ///
    /// The observable is the backend pid: on a one-connection pool, a session that
    /// was closed forces the next acquire onto a fresh backend, while one returned
    /// normally is handed straight back.
    #[sqlx::test]
    async fn release_that_did_not_hold_the_lock_closes_the_session(pool: PgPool) {
        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 1).await;

        let pid_before = {
            let mut c = lock_pool.acquire().await.unwrap();
            let pid: (i32,) = sqlx::query_as("SELECT pg_backend_pid()")
                .fetch_one(&mut *c)
                .await
                .unwrap();
            pid.0
        };

        let dir = tempfile::TempDir::new().unwrap();
        // A guard whose key was never locked: release()'s unlock returns false.
        let guard = RepoWriteGuard {
            owner_slug: "did_key_z6MkU5".to_string(),
            repo_name: "never-locked".to_string(),
            local_path: validated_repo_disk_path(dir.path(), "did:key:z6MkU5", "never-locked")
                .expect("test path"),
            lock_key: 995_001,
            conn: Some(lock_pool.acquire().await.unwrap()),
            tigris: None,
            lock_held_transfer_timeout: Duration::from_secs(300),
            lock_hold_deadline: Some(Instant::now() + Duration::from_secs(600)),
            // No backend, so nothing is ever published and the fence is unread.
            publish_fence: UploadPrecondition::Unconditional,
            refresh_swap_authority: None,
            publish_stage: Arc::new(PublishStageCell::new()),
            tree_settled: false,
            settlement_armed: Arc::new(AtomicBool::new(true)),
            path_handed_out: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            test_pre_unlock_gate: None,
            #[cfg(test)]
            pre_unlock_gate_reached: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            upload_site_reached: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let _ = guard.release(true).await;

        // Wait for the backend to actually go away rather than sleeping a fixed
        // span, which is flaky on slow CI. The observer is a STANDALONE
        // connection for the same reason `poll_until_free` uses one: taking it
        // from the pool under test would hand us the very session being measured.
        // Nothing but the close under test can retire that backend, because
        // `no_reap_pool` disables idle timeout and max lifetime, so a zero count
        // here is attributable to `release()` and to nothing else.
        {
            use sqlx::Connection;
            let deadline = std::time::Duration::from_secs(5);
            let start = std::time::Instant::now();
            let mut observer = sqlx::PgConnection::connect_with(&opts)
                .await
                .expect("standalone observer connection");
            while start.elapsed() < deadline {
                let alive: (i64,) =
                    sqlx::query_as("SELECT count(*) FROM pg_stat_activity WHERE pid = $1")
                        .bind(pid_before)
                        .fetch_one(&mut observer)
                        .await
                        .expect("observer pg_stat_activity probe");
                if alive.0 == 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }

        let pid_after = {
            let mut c = lock_pool.acquire().await.unwrap();
            let pid: (i32,) = sqlx::query_as("SELECT pg_backend_pid()")
                .fetch_one(&mut *c)
                .await
                .unwrap();
            pid.0
        };

        assert_ne!(
            pid_before, pid_after,
            "an unlock that returned false means the session's lock state is not \
             what we think it is; that connection must be closed, not pooled"
        );
    }

    // ── U6: under-lock transfers are bounded ────────────────────────────────

    /// The bound itself. Driving a real stalled transfer through `acquire_write`
    /// would need either the object-store abstraction (out of scope here) or a
    /// process-global `AWS_ENDPOINT_URL_S3` mutation, which would make the suite
    /// order-dependent under the concurrent test runner. So this covers the
    /// mechanism deterministically and the wiring is verified by reading, which is
    /// recorded as a coverage gap rather than papered over.
    #[tokio::test]
    async fn bounded_transfer_gives_up_past_the_limit() {
        let slow = async {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            Ok::<(), anyhow::Error>(())
        };
        let out =
            bounded_transfer("test", "repo", std::time::Duration::from_millis(50), slow).await;
        assert!(
            out.is_none(),
            "a transfer past its limit must report None so the caller stops holding the lock"
        );
    }

    /// Must-not: a transfer that finishes inside the limit is returned intact and
    /// is not truncated by the bound.
    #[tokio::test]
    async fn bounded_transfer_passes_through_a_prompt_result() {
        let quick = async { Ok::<u32, anyhow::Error>(7) };
        let out = bounded_transfer("test", "repo", std::time::Duration::from_secs(30), quick).await;
        assert!(
            matches!(out, Some(Ok(7))),
            "a prompt transfer must pass through untouched"
        );
    }

    /// F2 regression: an ordinary failed probe must RETURN its connection, not
    /// close it. The old test asserted the holder's pg_locks count, which cannot
    /// see what happened to the probe's own connection — so it passed while a
    /// 60-attempt spinner tore down 60 backends. The observable that discriminates
    /// is the backend pid on a one-connection pool.
    #[sqlx::test]
    async fn failed_probe_returns_its_connection_to_the_pool(pool: PgPool) {
        use sqlx::Connection;
        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 1).await;
        let key: i64 = 991_100;

        // someone else holds the key, from an independent session
        let mut holder = sqlx::PgConnection::connect_with(&opts).await.unwrap();
        let held: (bool,) = sqlx::query_as("SELECT pg_try_advisory_lock($1)")
            .bind(key)
            .fetch_one(&mut holder)
            .await
            .unwrap();
        assert!(held.0);

        let mut pids = Vec::new();
        for _ in 0..3 {
            let mut probe = LockProbe::new(lock_pool.acquire().await.unwrap());
            let pid: (i32,) = sqlx::query_as("SELECT pg_backend_pid()")
                .fetch_one(&mut **probe.conn.as_mut().unwrap())
                .await
                .unwrap();
            pids.push(pid.0);
            assert!(!probe.try_lock(key).await.unwrap(), "key is held elsewhere");
            drop(probe);
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
        assert!(
            pids.windows(2).all(|w| w[0] == w[1]),
            "a failed probe must return its connection so a spinner does not churn \
             backends; saw {pids:?}"
        );
    }

    // ── F5: the tests the plan required and the first pass never wrote ────────

    /// R4, the test the plan named as proving the pool split and the one that would
    /// have caught PR #215's node-wide two-write ceiling. Holding N guards on
    /// DISTINCT repos must pin N lock-pool connections while leaving the app pool
    /// free to serve ordinary queries.
    #[sqlx::test]
    async fn lock_pool_exhaustion_does_not_starve_the_app_pool(pool: PgPool) {
        const N: u32 = 3;
        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, N).await;
        let store = RepoStore::for_testing(PathBuf::from("/tmp/gitlawb-f5"), lock_pool.clone());

        let mut guards = Vec::new();
        for i in 0..N {
            guards.push(
                store
                    .acquire_write(&format!("did:key:z6MkF5Iso{i}"), "iso")
                    .await
                    .expect("distinct repos each acquire"),
            );
        }

        // Every slot is accounted for by a guard, so the pool really is exhausted
        // rather than merely slow. Asserted directly, because the starvation check
        // below cannot tell the two apart on its own.
        assert_eq!(
            lock_pool.size() as usize - lock_pool.num_idle(),
            N as usize,
            "all N slots must be checked out by the guards"
        );

        // An N+1th checkout must be refused BY THE POOL. The specific error matters:
        // `Ok(Err(_)) | Err(_)` would also be satisfied by the outer tokio timeout
        // firing for an unrelated reason, which would let this pass without the pool
        // ever having refused anything.
        let starved =
            tokio::time::timeout(std::time::Duration::from_secs(8), lock_pool.acquire()).await;
        match starved {
            Ok(Err(sqlx::Error::PoolTimedOut)) => {}
            Ok(Err(e)) => panic!("expected the pool's own timeout, got {e:?}"),
            Ok(Ok(_)) => panic!("with N guards held, an N+1th lock-pool checkout must not succeed"),
            Err(_) => panic!(
                "the pool must refuse the checkout itself within its acquire_timeout; \
                 the outer timeout firing means it never did"
            ),
        }

        // ...while the APP pool still serves queries. This is the whole point of
        // the split: write pressure must not deny ordinary reads. Weak on its own (it
        // is a different pool object, so it would serve regardless), so it is the
        // exhaustion assertions above that carry the isolation claim; this only
        // confirms the reads are actually reachable in that state.
        let alive: (i32,) = sqlx::query_as("SELECT 1")
            .fetch_one(&pool)
            .await
            .expect("app pool must remain usable while the lock pool is exhausted");
        assert_eq!(alive.0, 1);

        for g in guards.drain(..) {
            let _ = g.release(true).await;
        }
    }

    /// A waiter spinning on a contended repo must hand its pool slot back for the
    /// duration of each backoff, and must not block a write to an unrelated repo
    /// (R5, both halves).
    ///
    /// The pool-counter sampling is the load-bearing half. A second `acquire_write`
    /// succeeding proves only that two different lock keys do not collide, which is
    /// true whether or not the spinner released anything: with the slot held through
    /// the sleep, a pool of 3 still has room for it. So this samples what the
    /// spinner actually occupies across more than two backoff cycles. Moving
    /// `drop(probe)` after the backoff sleep turns it red.
    #[sqlx::test]
    async fn waiter_on_one_repo_does_not_block_another(pool: PgPool) {
        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 3).await;
        let store = std::sync::Arc::new(RepoStore::for_testing(
            PathBuf::from("/tmp/gitlawb-f5b"),
            lock_pool.clone(),
        ));

        let held = store
            .acquire_write("did:key:z6MkF5Cont", "contended")
            .await
            .unwrap();

        let spinner = {
            let s = store.clone();
            tokio::spawn(async move { s.acquire_write("did:key:z6MkF5Cont", "contended").await })
        };

        // Sample across >2 backoff cycles. `held` accounts for exactly one
        // checked-out connection throughout, so every sample above that is the
        // spinner sitting on a slot it is not using.
        let mut spinner_idle = 0;
        let mut samples = 0;
        for _ in 0..50 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let checked_out = lock_pool.size() as usize - lock_pool.num_idle();
            if checked_out == 1 {
                spinner_idle += 1;
            }
            samples += 1;
        }
        assert!(
            spinner_idle * 10 >= samples * 7,
            "a spinner must hold no lock-pool slot through its backoff: only {spinner_idle}/{samples} \
             samples showed just the held guard checked out"
        );

        let unrelated = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            store.acquire_write("did:key:z6MkF5Other", "innocent"),
        )
        .await
        .expect("an unrelated repo must not wait on someone else's contention")
        .expect("and must acquire");
        let _ = unrelated.release(true).await;

        spinner.abort();
        let _ = held.release(true).await;
    }

    /// Lock contention that runs out the acquire deadline must surface as a
    /// retryable 503 with a fixed body, not a 500 carrying the owner slug and repo
    /// name. The deadline is a field so this does not wait out the 90s default.
    #[sqlx::test]
    async fn contended_acquire_sheds_as_repo_busy_not_internal_error(pool: PgPool) {
        use axum::response::IntoResponse;

        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 4).await;
        let store = RepoStore::for_testing(PathBuf::from("/tmp/gitlawb-busy"), lock_pool)
            .with_lock_acquire_deadline(std::time::Duration::from_millis(300));

        let held = store
            .acquire_write("did:key:z6MkBusyOwner", "busyrepo")
            .await
            .expect("first writer acquires");

        // Not `expect_err`: the guard is not Debug, and a guard obtained here must be
        // released rather than dropped on a panic path.
        let err = match store
            .acquire_write("did:key:z6MkBusyOwner", "busyrepo")
            .await
        {
            Err(e) => e,
            Ok(second) => {
                let _ = second.release(false).await;
                panic!("a second writer must be shed once the deadline expires");
            }
        };

        // The internal chain keeps the operator detail...
        let chain = format!("{err:#}");
        assert!(
            chain.contains("busyrepo"),
            "the log-side error must name the repo, got {chain}"
        );

        // ...and the client-visible mapping must carry neither it nor a 500.
        let resp = crate::error::AppError::from(err).into_response();
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "contention is transient and must be retryable"
        );
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("body");
        let body = String::from_utf8_lossy(&body);
        assert!(
            body.contains("repo_busy") && !body.contains("busyrepo"),
            "the 503 body must be fixed and must not name the repo, got {body}"
        );

        let _ = held.release(true).await;
    }

    /// An under-lock refresh refusal must surface as a retryable 503 with a fixed
    /// body, not a 500 carrying the owner slug and repo name. Built directly from
    /// the typed error so it needs no database; the `.context()` layer is kept
    /// deliberately, because the real raise path wraps one and this proves anyhow
    /// preserves downcastability through it.
    #[tokio::test]
    async fn repo_unavailable_maps_to_retryable_503_with_fixed_body() {
        use axum::response::IntoResponse;

        let err = anyhow::Error::new(RepoUnavailable)
            .context("tigris HEAD failed before a write for did_key_z6MkTest/secret-repo");

        let resp = crate::error::AppError::from(err).into_response();
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "a storage blip is transient and must be retryable, not a 500"
        );
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("body");
        let body = String::from_utf8_lossy(&body);
        assert!(
            body.contains("repo_unavailable"),
            "the 503 must carry the repo_unavailable code, got {body}"
        );
        assert!(
            !body.contains("secret-repo"),
            "the 503 body must be fixed and must not name the repo, got {body}"
        );
        assert!(
            !body.contains("did_key_z6MkTest"),
            "the 503 body must be fixed and must not name the owner, got {body}"
        );
    }

    /// The new downcast rung must be additive: an unrelated anyhow error still
    /// falls through to the internal 500.
    #[tokio::test]
    async fn repo_unavailable_rung_does_not_swallow_unrelated_errors() {
        use axum::response::IntoResponse;

        let resp =
            crate::error::AppError::from(anyhow::anyhow!("some other failure")).into_response();
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "an unrelated failure must not be reclassified as retryable"
        );
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("body");
        let body = String::from_utf8_lossy(&body);
        assert!(
            body.contains("internal_error"),
            "an unrelated failure must keep the internal_error code, got {body}"
        );
    }

    /// A Tigris client aimed at a closed port, so every call fails at the
    /// transport layer promptly and `exists()` returns `Err` rather than
    /// `Ok(false)`.
    #[cfg(feature = "s3")]
    #[cfg(test)]
    fn unreachable_tigris() -> RepoArchive {
        RepoArchive::for_testing_s3_endpoint("test-bucket", "http://127.0.0.1:1")
    }

    /// The under-lock sibling of the above. `acquire_write` already refuses on
    /// this condition; this proves the `RefreshFailure::Unknown` arm end to end
    /// against a real failing HEAD rather than by reading the code.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn acquire_write_refuses_when_the_head_check_fails(pool: PgPool) {
        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 2).await;
        let store = RepoStore::for_testing_with_tigris(
            PathBuf::from("/tmp/gitlawb-headfail-write"),
            lock_pool,
            unreachable_tigris(),
        );

        // Not `expect_err`: the guard is not Debug, and a guard obtained here
        // must be released rather than dropped on a panic path.
        let err = match store
            .acquire_write("did:key:z6MkHeadFail", "writerepo")
            .await
        {
            Err(e) => e,
            Ok(guard) => {
                let _ = guard.release(false).await;
                panic!("a failed HEAD must refuse the write rather than proceed on a stale tree");
            }
        };
        assert!(
            err.downcast_ref::<RepoUnavailable>().is_some(),
            "the refusal must be typed so the handler layer maps it to a retryable 503, got {err:#}"
        );
    }

    /// #300. The read-side sibling: on a cache miss there is no local copy to
    /// serve, so a HEAD that cannot be answered must refuse retryably. Folding
    /// the error into "not stored" handed out a path that does not exist, which
    /// the read endpoints rendered as a missing or empty repo.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn acquire_refuses_a_cold_miss_when_the_head_check_fails(pool: PgPool) {
        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 2).await;
        let repos = TempDir::new().unwrap();
        let store = RepoStore::for_testing_with_tigris(
            repos.path().to_path_buf(),
            lock_pool,
            unreachable_tigris(),
        );

        let err = store
            .acquire("did:key:z6MkColdHeadFail", "readrepo")
            .await
            .expect_err("a failed HEAD on a cache miss must not hand out an absent path");
        assert!(
            err.downcast_ref::<RepoUnavailable>().is_some(),
            "the refusal must be typed so the handler layer maps it to a retryable 503, got {err:#}"
        );
    }

    /// #300: a HEAD that finds the archive followed by a download that fails is
    /// the same storage outage, so the cold read refuses with the same typed,
    /// retryable error instead of an untyped 500.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn acquire_refuses_a_cold_miss_when_the_download_fails(pool: PgPool) {
        use axum::response::IntoResponse;

        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any(|method: axum::http::Method| async move {
                if method == axum::http::Method::HEAD {
                    axum::http::StatusCode::OK.into_response()
                } else {
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 2).await;
        let repos = TempDir::new().unwrap();
        let store = RepoStore::for_testing_with_tigris(
            repos.path().to_path_buf(),
            lock_pool,
            RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint),
        );

        let err = store
            .acquire("did:key:z6MkColdGetFail", "readrepo")
            .await
            .expect_err("a failed download on a cache miss has nothing to serve");
        assert!(
            err.downcast_ref::<RepoUnavailable>().is_some(),
            "the refusal must be typed so the handler layer maps it to a retryable 503, got {err:#}"
        );
        server.abort();
    }

    /// #300, the other half: a HEAD that answers "not stored" is a definite
    /// absence, not a storage failure, so the cold read still hands out the
    /// (absent) path rather than refusing.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn acquire_hands_out_the_absent_path_on_a_cold_miss_when_nothing_is_stored(pool: PgPool) {
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 2).await;
        let repos = TempDir::new().unwrap();
        let store = RepoStore::for_testing_with_tigris(
            repos.path().to_path_buf(),
            lock_pool,
            mock_tigris(&mock),
        );

        let path = store
            .acquire("did:key:z6MkColdAbsent", "readrepo")
            .await
            .expect("a definite absence is not a storage failure");
        assert!(
            !path.exists(),
            "nothing is stored, so nothing may be materialized"
        );
        mock.shutdown();
    }

    /// P2 (cold-cache): the under-lock refresh's HEAD succeeds but the GET fails
    /// on a node with no local copy. The download arm must refuse as
    /// `RepoUnavailable` (retryable 503), matching the HEAD arm and the
    /// `acquire_fresh` sibling, not a bare anyhow error that the handler layer
    /// maps to a permanent 500.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn acquire_write_refuses_when_the_download_fails_and_no_local_copy_exists(pool: PgPool) {
        use axum::response::IntoResponse;

        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any(|method: axum::http::Method| async move {
                if method == axum::http::Method::HEAD {
                    // A real Tigris HEAD 200 carries the generation ETag. Without
                    // it `head_etag` errors and the test would exercise the HEAD
                    // arm, not the download arm this test exists for.
                    let mut resp = axum::http::StatusCode::OK.into_response();
                    resp.headers_mut()
                        .insert("etag", axum::http::HeaderValue::from_static("\"gen-1\""));
                    resp
                } else {
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 2).await;
        let store = RepoStore::for_testing_with_tigris(
            PathBuf::from("/tmp/gitlawb-getfail-write"),
            lock_pool,
            RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint),
        );

        let err = match store
            .acquire_write("did:key:z6MkGetFailWrite", "writerepo")
            .await
        {
            Err(e) => e,
            Ok(guard) => {
                let _ = guard.release(false).await;
                panic!("a failed download with no local copy must refuse the write");
            }
        };
        assert!(
            err.downcast_ref::<RepoUnavailable>().is_some(),
            "the refusal must be typed so the handler layer maps it to a retryable 503, got {err:#}"
        );

        server.abort();
    }

    /// A failed under-lock GET must refuse even when a local copy exists. HEAD
    /// only establishes the stored generation, not that the cached tree matches
    /// it, so writing against stale-local + new commits can overwrite a newer
    /// archive when the GET fails transiently.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn acquire_write_refuses_when_the_download_fails_with_a_local_copy(pool: PgPool) {
        use axum::response::IntoResponse;

        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any(|method: axum::http::Method| async move {
                if method == axum::http::Method::HEAD {
                    let mut resp = axum::http::StatusCode::OK.into_response();
                    resp.headers_mut()
                        .insert("etag", axum::http::HeaderValue::from_static("\"gen-1\""));
                    resp
                } else {
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let owner = "did:key:z6MkStaleLocalWrite";
        let repo_name = "writerepo";
        let owner_slug = crate::db::normalize_owner_key(owner);
        let base = tempfile::TempDir::new().unwrap();
        let repo_path = base
            .path()
            .join(owner_slug)
            .join(format!("{repo_name}.git"));
        std::fs::create_dir_all(repo_path.parent().unwrap()).unwrap();
        crate::git::store::init_bare(&repo_path).expect("seed bare repo");

        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 2).await;
        let store = RepoStore::for_testing_with_tigris(
            base.path().to_path_buf(),
            lock_pool,
            RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint),
        );

        let err = match store.acquire_write(owner, repo_name).await {
            Err(e) => e,
            Ok(guard) => {
                let _ = guard.release(false).await;
                panic!(
                    "a failed download with a local copy must refuse rather than write against an unverified tree"
                );
            }
        };
        assert!(
            err.downcast_ref::<RepoUnavailable>().is_some(),
            "the refusal must be typed so the handler layer maps it to a retryable 503, got {err:#}"
        );

        server.abort();
    }

    /// The transfer bound is a knob, so it gets the same parse/default/reject-zero
    /// coverage its sibling lock-pool-size knob has.
    #[test]
    fn lock_held_transfer_timeout_defaults_and_rejects_zero() {
        use clap::Parser;
        assert_eq!(
            crate::config::Config::parse_from(["twigpine-node"]).lock_held_transfer_timeout_secs,
            300
        );
        assert!(crate::config::Config::try_parse_from([
            "twigpine-node",
            "--lock-held-transfer-timeout-secs",
            "0"
        ])
        .is_err());
    }

    /// P1a: the non-owner pre-check must refresh from a NON-MUTATING snapshot.
    /// A snapshot download must unpack into a throwaway temp dir and leave the
    /// live repo path untouched, so an unlocked pre-check cannot delete or swap
    /// the directory under a concurrent guarded write.
    ///
    /// Real S3 server (not a mock): upload an archive, then `read_snapshot` it,
    /// and assert the snapshot path is a fresh temp dir distinct from the live
    /// path, that the live path was never created, and that the snapshot reads
    /// the same content.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn read_snapshot_is_non_mutating(pool: PgPool) {
        use axum::response::IntoResponse;

        // A real in-process S3-compatible server via the SDK against an axum
        // router is more plumbing than this test needs; instead, upload through
        // the real Tigris client against an axum server that stores the object
        // in memory, then snapshot through the same store.
        //
        // Simpler and equally load-bearing: build the archive bytes, serve them
        // with a real HTTP server that answers HEAD 200 and GET with the bytes,
        // then call read_snapshot and assert the live path is untouched and the
        // snapshot content matches.
        let mut archive_bytes = Vec::new();
        {
            let dir =
                std::env::temp_dir().join(format!("gitlawb-snap-src-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(dir.join("objects/info")).unwrap();
            std::fs::create_dir_all(dir.join("refs/heads")).unwrap();
            std::fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(dir.join("objects/info/packs"), "").unwrap();
            let encoder = zstd::stream::Encoder::new(&mut archive_bytes, 3).unwrap();
            let mut tar = tar::Builder::new(encoder);
            tar.append_dir_all(".", &dir).unwrap();
            tar.into_inner().unwrap().finish().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }
        let archive = std::sync::Arc::new(archive_bytes);

        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any(move |method: axum::http::Method| {
                let archive = archive.clone();
                async move {
                    match method {
                        axum::http::Method::HEAD => axum::http::StatusCode::OK.into_response(),
                        axum::http::Method::GET => {
                            use axum::body::Body;
                            (
                                [(axum::http::header::CONTENT_TYPE, "application/zstd")],
                                Body::from(archive.as_ref().clone()),
                            )
                                .into_response()
                        }
                        _ => axum::http::StatusCode::METHOD_NOT_ALLOWED.into_response(),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 2).await;
        let store = RepoStore::for_testing_with_tigris(
            PathBuf::from("/tmp/gitlawb-snapshot-nonmut"),
            lock_pool,
            RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint),
        );

        let owner_did = "did:key:z6MkSnap";
        let (owner_slug, live_path) = store.local_path(owner_did, "snaprepo").unwrap();
        assert!(
            !live_path.exists(),
            "the live path must not exist before the snapshot"
        );

        let snap = store
            .read_snapshot(owner_did, "snaprepo")
            .await
            .expect("snapshot reads the archive");
        let snap_path = snap.path().to_path_buf();
        let live_path_buf = live_path.as_path().to_path_buf();
        assert_ne!(
            snap_path, live_path_buf,
            "the snapshot must unpack into a temp dir, not the live path"
        );
        assert!(
            snap_path.starts_with(live_path.parent().unwrap()),
            "the snapshot temp dir must live under the repo parent"
        );
        assert!(
            !live_path.exists(),
            "the live path must remain untouched by a snapshot read"
        );
        assert_eq!(
            std::fs::read_to_string(snap_path.join("HEAD")).unwrap(),
            "ref: refs/heads/main\n",
            "the snapshot must contain the archive's content"
        );
        drop(snap);
        assert!(
            !snap_path.exists(),
            "dropping the snapshot must clean up its temp dir"
        );
        let _ = owner_slug;

        server.abort();
    }

    /// An archive over the configured byte ceiling is permanent for that object
    /// at that cap. It must stay typed out of `read_snapshot`: wrapping it in
    /// `RepoUnavailable` would make push advertisement answer a retryable 503
    /// for a download that cannot succeed on retry.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn read_snapshot_preserves_archive_too_large_as_non_retryable(pool: PgPool) {
        use axum::response::IntoResponse;

        let mut archive_bytes = Vec::new();
        {
            let dir = tempfile::TempDir::new().unwrap();
            std::fs::create_dir_all(dir.path().join("objects/info")).unwrap();
            std::fs::create_dir_all(dir.path().join("refs/heads")).unwrap();
            std::fs::write(dir.path().join("HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(dir.path().join("objects/info/packs"), "").unwrap();
            let encoder = zstd::stream::Encoder::new(&mut archive_bytes, 3).unwrap();
            let mut tar = tar::Builder::new(encoder);
            tar.append_dir_all(".", dir.path()).unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }
        let cap = archive_bytes.len() as u64 - 1;
        let archive = std::sync::Arc::new(archive_bytes);

        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any(move |method: axum::http::Method| {
                let archive = archive.clone();
                async move {
                    match method {
                        axum::http::Method::HEAD => axum::http::StatusCode::OK.into_response(),
                        axum::http::Method::GET => {
                            axum::body::Body::from(archive.as_ref().clone()).into_response()
                        }
                        _ => axum::http::StatusCode::METHOD_NOT_ALLOWED.into_response(),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 2).await;
        let base = tempfile::TempDir::new().unwrap();
        let store = RepoStore::for_testing_with_tigris(
            base.path().to_path_buf(),
            lock_pool,
            RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint)
                .with_max_archive_bytes(cap),
        );

        let err = match store
            .read_snapshot("did:key:z6MkOverCap", "overcaprepo")
            .await
        {
            Err(e) => e,
            Ok(snapshot) => {
                drop(snapshot);
                panic!("an archive over the configured byte ceiling must fail the snapshot");
            }
        };
        let typed = err
            .downcast_ref::<crate::storage::archive::ArchiveTooLarge>()
            .expect("the byte-ceiling rejection must survive read_snapshot as its typed error");
        assert_eq!(typed.limit, cap);
        assert!(
            err.downcast_ref::<RepoUnavailable>().is_none(),
            "a permanent byte-ceiling rejection must not classify as a transient acquire failure: {err:#}"
        );
        let chain = format!("{err:#}");
        assert!(
            chain.contains("read_snapshot") && chain.contains("did_key_z6MkOverCap/overcaprepo"),
            "the operator-facing chain must still identify the failed snapshot read, got {chain}"
        );

        server.abort();
    }

    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn write_and_cold_acquire_preserve_archive_too_large_as_non_retryable(pool: PgPool) {
        use axum::http::{Method, StatusCode};
        use axum::response::IntoResponse;

        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any(|method: Method| async move {
                match method {
                    Method::HEAD => ([("etag", "\"gen-1\"")], "").into_response(),
                    Method::GET => "oversized".into_response(),
                    _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let base = tempfile::TempDir::new().unwrap();
        let cap = 4;
        let store = RepoStore::for_testing_with_tigris(
            base.path().to_path_buf(),
            no_reap_pool(&pool.connect_options(), 2).await,
            RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint)
                .with_max_archive_bytes(cap),
        );
        let owner = "did:key:z6MkOverCap";
        let repo = "overcaprepo";

        let cold_err = store.acquire(owner, repo).await.unwrap_err();
        let write_err = match store.acquire_write(owner, repo).await {
            Err(err) => err,
            Ok(guard) => {
                let _ = guard.release(false).await;
                panic!("a write refresh over the archive ceiling must refuse the write");
            }
        };
        for (err, operation) in [(&cold_err, "acquire"), (&write_err, "acquire_write")] {
            assert_eq!(err.downcast_ref::<ArchiveTooLarge>().unwrap().limit, cap);
            assert!(!err.is::<RepoUnavailable>(), "{err:#}");
            assert!(
                err.to_string().contains(&format!(
                    "during {operation} for did_key_z6MkOverCap/{repo}"
                )),
                "{err:#}"
            );
        }
        assert!(matches!(
            crate::api::repos::acquire_write_app_error(&write_err, repo),
            crate::error::AppError::Git(_)
        ));
        assert!(matches!(
            crate::api::repos::acquire_app_error(cold_err),
            crate::error::AppError::Git(_)
        ));

        server.abort();
    }

    // ---- Cold-download lock map ----

    #[tokio::test]
    async fn a_cancelled_cold_lock_waiter_does_not_strand_the_entry() {
        let locks = ColdDownloadLocks::default();
        let guard = locks.lock("owner/repo").await;
        let waiter = tokio::spawn({
            let locks = locks.clone();
            async move { locks.lock("owner/repo").await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !waiter.is_finished(),
            "the waiter must park behind the holder"
        );
        waiter.abort();
        let _ = waiter.await;
        drop(guard);
        assert_eq!(
            locks.len(),
            0,
            "a waiter cancelled while parked left its reference behind"
        );
    }

    #[tokio::test]
    async fn cold_locks_for_different_repos_do_not_wait_on_each_other() {
        let locks = ColdDownloadLocks::default();
        let _a = locks.lock("owner/a").await;
        let b = tokio::time::timeout(Duration::from_millis(500), locks.lock("owner/b")).await;
        assert!(
            b.is_ok(),
            "a lock on one repo must not block a different repo"
        );
    }

    #[tokio::test]
    async fn one_repo_never_has_two_cold_lock_holders() {
        let locks = ColdDownloadLocks::default();
        let guard = locks.lock("owner/repo").await;
        let waiter = tokio::spawn({
            let locks = locks.clone();
            async move { locks.lock("owner/repo").await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !waiter.is_finished(),
            "a second holder got the lock while the first still held it"
        );
        assert_eq!(locks.len(), 1, "holder and waiter share one entry");
        drop(guard);
        let second = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("the waiter gets the lock once the holder drops")
            .unwrap();
        assert_eq!(locks.len(), 1, "the waiter reuses the same entry");
        drop(second);
        assert_eq!(locks.len(), 0);
    }

    /// #487: concurrent cold reads of one repo must share a single archive
    /// download. Without single-flight every caller runs its own GET, buffers the
    /// whole archive and unpacks it, so N anonymous readers cost N archives.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn concurrent_cold_acquires_share_one_download(pool: PgPool) {
        use axum::response::IntoResponse;
        use std::sync::atomic::AtomicUsize;

        let mut archive_bytes = Vec::new();
        {
            let dir = TempDir::new().unwrap();
            seed_bare_repo(dir.path());
            let encoder = zstd::stream::Encoder::new(&mut archive_bytes, 3).unwrap();
            let mut tar = tar::Builder::new(encoder);
            tar.append_dir_all(".", dir.path()).unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }
        let archive = Arc::new(archive_bytes);
        let gets = Arc::new(AtomicUsize::new(0));

        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any({
                let gets = gets.clone();
                move |method: axum::http::Method| {
                    let archive = archive.clone();
                    let gets = gets.clone();
                    async move {
                        match method {
                            axum::http::Method::HEAD => axum::http::StatusCode::OK.into_response(),
                            axum::http::Method::GET => {
                                gets.fetch_add(1, Ordering::SeqCst);
                                // Hold the body long enough that every caller
                                // is in flight before the first one finishes.
                                tokio::time::sleep(Duration::from_millis(300)).await;
                                axum::body::Body::from(archive.as_ref().clone()).into_response()
                            }
                            _ => axum::http::StatusCode::METHOD_NOT_ALLOWED.into_response(),
                        }
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = Arc::new(RepoStore::for_testing_with_tigris(
            repos.path().to_path_buf(),
            no_reap_pool(&opts, 2).await,
            RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint),
        ));
        let owner = "did:key:z6MkColdFlightAAAAAAAAAAAAAAAAAAAAAAAAA";
        let repo = "cold-flight-repo";

        const CALLERS: usize = 8;
        let mut tasks = Vec::new();
        for _ in 0..CALLERS {
            let store = store.clone();
            tasks.push(tokio::spawn(
                async move { store.acquire(owner, repo).await },
            ));
        }
        for t in tasks {
            let path = t.await.unwrap().expect("every cold reader gets the repo");
            assert!(
                path.join("HEAD").exists(),
                "the downloaded tree is installed"
            );
        }

        assert_eq!(
            gets.load(Ordering::SeqCst),
            1,
            "{CALLERS} concurrent cold acquires of one repo must share one archive download"
        );
        server.abort();
    }

    // ---- Single-flight cold download: failure, cancellation and bound paths ----

    /// How one GET of the cold-download mock answers.
    #[derive(Clone)]
    #[cfg(feature = "s3")]
    enum ColdGet {
        /// The whole archive after `delay`.
        Whole(Duration),
        /// HTTP 500.
        Fail,
        /// Half the archive, then no further progress.
        HalfThenStall,
    }

    /// An object-store mock for cold reads. GET number `i` answers per
    /// `gets[i]` (the last plan repeats). Every HEAD answers 200, or 404 once
    /// `hold_heads` is released when one is given. Counts both.
    #[cfg(feature = "s3")]
    struct ColdMock {
        endpoint: String,
        heads: Arc<std::sync::atomic::AtomicUsize>,
        gets: Arc<std::sync::atomic::AtomicUsize>,
        peak_in_flight: Arc<std::sync::atomic::AtomicUsize>,
        server: tokio::task::JoinHandle<()>,
    }

    /// Decrements the mock's in-flight GET count when a response is done.
    #[cfg(feature = "s3")]
    struct InFlight(Arc<std::sync::atomic::AtomicUsize>);

    #[cfg(feature = "s3")]
    impl Drop for InFlight {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[cfg(feature = "s3")]
    impl ColdMock {
        async fn start(
            gets: Vec<ColdGet>,
            hold_heads: Option<Arc<tokio::sync::Semaphore>>,
        ) -> Self {
            use axum::response::IntoResponse;
            let archive = {
                let dir = TempDir::new().unwrap();
                seed_bare_repo(dir.path());
                Arc::new(crate::storage::archive::compress_repo(dir.path()).unwrap())
            };
            let heads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let get_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let peak_in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let plans = Arc::new(gets);
            let app = axum::Router::new().route(
                "/{*key}",
                axum::routing::any({
                    let heads = heads.clone();
                    let get_count = get_count.clone();
                    let in_flight = in_flight.clone();
                    let peak_in_flight = peak_in_flight.clone();
                    move |method: axum::http::Method| {
                        let (archive, heads, get_count, plans, hold_heads) = (
                            archive.clone(),
                            heads.clone(),
                            get_count.clone(),
                            plans.clone(),
                            hold_heads.clone(),
                        );
                        let (in_flight, peak_in_flight) =
                            (in_flight.clone(), peak_in_flight.clone());
                        async move {
                            if method == axum::http::Method::HEAD {
                                heads.fetch_add(1, Ordering::SeqCst);
                                return match hold_heads {
                                    Some(release) => {
                                        let _permit = release.acquire().await;
                                        axum::http::StatusCode::NOT_FOUND.into_response()
                                    }
                                    None => [("etag", "\"gen-1\"")].into_response(),
                                };
                            }
                            let n = get_count.fetch_add(1, Ordering::SeqCst);
                            let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                            peak_in_flight.fetch_max(now, Ordering::SeqCst);
                            let _in_flight = InFlight(in_flight);
                            let plan = plans[n.min(plans.len() - 1)].clone();
                            let bytes = bytes::Bytes::from(archive.as_ref().clone());
                            match plan {
                                ColdGet::Whole(delay) => {
                                    tokio::time::sleep(delay).await;
                                    axum::body::Body::from(bytes).into_response()
                                }
                                ColdGet::Fail => {
                                    axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
                                }
                                ColdGet::HalfThenStall => {
                                    let first = bytes.slice(..bytes.len() / 2);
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
                                    axum::body::Body::from_stream(stream).into_response()
                                }
                            }
                        }
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
            let server = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            Self {
                endpoint,
                heads,
                gets: get_count,
                peak_in_flight,
                server,
            }
        }

        fn client(&self) -> RepoArchive {
            RepoArchive::for_testing_s3_endpoint("test-bucket", &self.endpoint)
        }

        fn gets(&self) -> usize {
            self.gets.load(Ordering::SeqCst)
        }

        fn heads(&self) -> usize {
            self.heads.load(Ordering::SeqCst)
        }

        fn peak_gets(&self) -> usize {
            self.peak_in_flight.load(Ordering::SeqCst)
        }
    }

    #[cfg(feature = "s3")]
    impl Drop for ColdMock {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    #[cfg(feature = "s3")]
    async fn cold_store(pool: &PgPool, repos: &Path, client: RepoArchive) -> Arc<RepoStore> {
        let opts = (*pool.connect_options()).clone();
        Arc::new(RepoStore::for_testing_with_tigris(
            repos.to_path_buf(),
            no_reap_pool(&opts, 2).await,
            client,
        ))
    }

    #[cfg(feature = "s3")]
    async fn wait_for(mut cond: impl FnMut() -> bool) -> bool {
        for _ in 0..300 {
            if cond() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    #[cfg(feature = "s3")]
    const COLD_OWNER: &str = "did:key:z6MkColdPathAAAAAAAAAAAAAAAAAAAAAAAAAA";

    /// A leader cancelled while its GET body is still arriving releases the
    /// repo: the next caller downloads on its own and gets the tree, and
    /// nothing is left behind.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_leader_cancelled_mid_get_hands_the_repo_to_the_next_caller(pool: PgPool) {
        let mock = ColdMock::start(
            vec![ColdGet::HalfThenStall, ColdGet::Whole(Duration::ZERO)],
            None,
        )
        .await;
        let repos = TempDir::new().unwrap();
        let store = cold_store(&pool, repos.path(), mock.client()).await;
        let repo = "cancel-get";

        let leader = tokio::spawn({
            let store = store.clone();
            async move { store.acquire(COLD_OWNER, repo).await }
        });
        assert!(
            wait_for(|| mock.gets() == 1).await,
            "the leader never sent its GET"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        leader.abort();
        let _ = leader.await;

        let path = tokio::time::timeout(Duration::from_secs(5), store.acquire(COLD_OWNER, repo))
            .await
            .expect("the next caller must not stay blocked behind a cancelled leader")
            .expect("the next caller downloads the repo itself");
        assert!(path.join("HEAD").exists());
        assert_eq!(
            mock.gets(),
            2,
            "one GET for the cancelled leader, one for the next caller"
        );
        let parent = path.parent().unwrap();
        let spools = std::fs::read_dir(parent)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-download."))
            .count();
        assert_eq!(spools, 0, "the cancelled leader left its spool behind");
        assert_eq!(store.cold_downloads.len(), 0, "the lock map kept an entry");
    }

    /// A leader cancelled while its extraction runs keeps the repo until that
    /// extraction returns: a second caller does not start a second download
    /// beside it, and gets the tree the first extraction installs.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_leader_cancelled_mid_extract_keeps_the_repo_until_the_extract_returns(pool: PgPool) {
        let mock = ColdMock::start(vec![ColdGet::Whole(Duration::ZERO)], None).await;
        let gate = Arc::new(crate::storage::archive::BlockingGate::shut());
        let repos = TempDir::new().unwrap();
        let store = cold_store(
            &pool,
            repos.path(),
            mock.client().with_extract_gate(gate.clone()),
        )
        .await;
        let repo = "cancel-extract";

        let leader = tokio::spawn({
            let store = store.clone();
            async move { store.acquire(COLD_OWNER, repo).await }
        });
        assert!(
            wait_for(|| mock.gets() == 1).await,
            "the leader never sent its GET"
        );
        // The body is tiny, so the leader is parked at the extraction gate well
        // before this.
        tokio::time::sleep(Duration::from_millis(300)).await;
        leader.abort();
        let _ = leader.await;

        let second = tokio::spawn({
            let store = store.clone();
            async move { store.acquire(COLD_OWNER, repo).await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        let gets_while_extracting = mock.gets();
        gate.open();
        let path = tokio::time::timeout(Duration::from_secs(5), second)
            .await
            .expect("the second caller finishes once the extraction returns")
            .unwrap()
            .expect("the second caller gets the repo");
        assert_eq!(
            gets_while_extracting, 1,
            "a second download started while the cancelled leader's extraction still ran"
        );
        assert!(path.join("HEAD").exists());
        assert_eq!(
            mock.gets(),
            1,
            "the installed tree must be reused, not downloaded again"
        );
    }

    /// Issue #583: `try_lock_repo` must normalize full `did:key:<key>` and bare
    /// `<key>` owners to the same Postgres advisory lock key so mirror ingest
    /// and canonical create/purge mutually exclude on the same logical repo.
    #[sqlx::test]
    async fn advisory_lock_normalizes_full_and_bare_did_key_owners(pool: PgPool) {
        let dir = TempDir::new().unwrap();
        let store = RepoStore::for_testing(dir.path().to_path_buf(), pool.clone());
        let full_owner = "did:key:z6MkNormLockFixtureAAAAAAAAAAAAAAAAAAAAA";
        let bare_owner = "z6MkNormLockFixtureAAAAAAAAAAAAAAAAAAAAA";
        let repo = "norm-lock";

        let g1 = store
            .try_lock_repo(full_owner, repo)
            .await
            .unwrap()
            .expect("first lock on full did:key succeeds");
        assert!(
            store
                .try_lock_repo(bare_owner, repo)
                .await
                .unwrap()
                .is_none(),
            "bare owner must contend with full did:key lock on the same repo"
        );
        g1.release().await;

        let g2 = store
            .try_lock_repo(bare_owner, repo)
            .await
            .unwrap()
            .expect("bare owner acquires lock once full did:key releases");
        assert!(
            store
                .try_lock_repo(full_owner, repo)
                .await
                .unwrap()
                .is_none(),
            "full did:key must contend with bare owner lock on the same repo"
        );
        assert!(
            store
                .try_lock_repo("did:web:example.com", repo)
                .await
                .unwrap()
                .is_some(),
            "distinct DID methods must remain independent"
        );
        g2.release().await;
    }

    /// Issue #583: an in-flight cache-miss download in `RepoStore::acquire`
    /// must not publish a live tree on disk if a concurrent purge deletes the
    /// archive (or replaces its generation) before publish.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn cold_acquire_fences_publish_against_concurrent_archive_purge(pool: PgPool) {
        use axum::response::IntoResponse;

        let archive = {
            let dir = TempDir::new().unwrap();
            seed_bare_repo(dir.path());
            Arc::new(crate::storage::archive::compress_repo(dir.path()).unwrap())
        };
        let state = Arc::new(std::sync::Mutex::new(Some("\"gen-1\"".to_string())));

        let gets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any({
                let archive = archive.clone();
                let state = state.clone();
                let gets = gets.clone();
                move |method: axum::http::Method| {
                    let archive = archive.clone();
                    let state = state.clone();
                    let gets = gets.clone();
                    async move {
                        let current = state.lock().unwrap().clone();
                        match method {
                            axum::http::Method::HEAD => match current {
                                Some(etag) => [("etag", etag)].into_response(),
                                None => axum::http::StatusCode::NOT_FOUND.into_response(),
                            },
                            axum::http::Method::GET => {
                                gets.fetch_add(1, Ordering::SeqCst);
                                match current {
                                    Some(etag) => (
                                        [("etag", etag)],
                                        axum::body::Body::from(archive.as_ref().clone()),
                                    )
                                        .into_response(),
                                    None => axum::http::StatusCode::NOT_FOUND.into_response(),
                                }
                            }
                            _ => axum::http::StatusCode::METHOD_NOT_ALLOWED.into_response(),
                        }
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let gate = Arc::new(crate::storage::archive::BlockingGate::shut());
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint)
            .with_extract_gate(gate.clone());
        let repos = TempDir::new().unwrap();
        let store = cold_store(&pool, repos.path(), client).await;
        let repo = "purged-mid-cold-acquire";

        // 1. Archive is deleted while the reader's download is paused at extract.
        let reader = tokio::spawn({
            let store = store.clone();
            async move { store.acquire(COLD_OWNER, repo).await }
        });
        assert!(
            wait_for(|| gets.load(Ordering::SeqCst) == 1).await,
            "cold reader never sent GET"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        *state.lock().unwrap() = None;
        gate.open();

        let path = reader
            .await
            .unwrap()
            .expect("purged cold acquire returns absent path without error");
        assert!(
            !path.exists(),
            "in-flight cold acquire must NOT publish a live tree after archive purge"
        );

        // 2. Archive generation moves ("gen-1" -> "gen-2") while paused: stale
        // download must fail retryably without publishing the old tree.
        let gate2 = Arc::new(crate::storage::archive::BlockingGate::shut());
        *state.lock().unwrap() = Some("\"gen-1\"".to_string());
        let client2 = RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint)
            .with_extract_gate(gate2.clone());
        let store2 = cold_store(&pool, repos.path(), client2).await;
        let repo2 = "generation-moved-mid-cold-acquire";

        let reader2 = tokio::spawn({
            let store = store2.clone();
            async move { store.acquire(COLD_OWNER, repo2).await }
        });
        assert!(
            wait_for(|| gets.load(Ordering::SeqCst) == 2).await,
            "second cold reader never sent GET"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        *state.lock().unwrap() = Some("\"gen-2\"".to_string());
        gate2.open();

        let err = reader2
            .await
            .unwrap()
            .expect_err("generation-moved cold acquire must fail retryably");
        assert!(
            err.is::<RepoUnavailable>(),
            "expected RepoUnavailable, got: {err:#}"
        );
        let (_, expected_path) = store2.local_path(COLD_OWNER, repo2).unwrap();
        assert!(
            !expected_path.exists(),
            "stale generation download must NOT be published on disk"
        );

        server.abort();
    }

    /// A failed download is the failing caller's alone: a caller waiting behind
    /// it downloads for itself and succeeds.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_failed_leader_does_not_fail_the_waiting_caller(pool: PgPool) {
        let mock = ColdMock::start(vec![ColdGet::Fail, ColdGet::Whole(Duration::ZERO)], None).await;
        let repos = TempDir::new().unwrap();
        let store = cold_store(&pool, repos.path(), mock.client()).await;
        let repo = "failed-leader";

        let first = tokio::spawn({
            let store = store.clone();
            async move { store.acquire(COLD_OWNER, repo).await }
        });
        let second = tokio::spawn({
            let store = store.clone();
            async move { store.acquire(COLD_OWNER, repo).await }
        });
        let results = [first.await.unwrap(), second.await.unwrap()];
        let ok: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
        assert_eq!(
            ok.len(),
            1,
            "exactly one caller hit the failing GET: {results:?}"
        );
        assert!(ok[0].join("HEAD").exists(), "the other caller got the tree");
        assert_eq!(mock.gets(), 2);
    }

    /// A leader with no timeout of its own whose GET stalls gives the repo up
    /// after the stall bound, and reports an error rather than an absent repo;
    /// a bounded caller behind it still gets the tree within its budget.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_stalled_leader_releases_the_repo_after_the_stall_bound(pool: PgPool) {
        let mock = ColdMock::start(
            vec![ColdGet::HalfThenStall, ColdGet::Whole(Duration::ZERO)],
            None,
        )
        .await;
        let repos = TempDir::new().unwrap();
        let store = cold_store(
            &pool,
            repos.path(),
            mock.client()
                .with_get_stall_timeout(Duration::from_millis(300)),
        )
        .await;
        let repo = "stalled-leader";

        let leader = tokio::spawn({
            let store = store.clone();
            async move { store.acquire(COLD_OWNER, repo).await }
        });
        assert!(
            wait_for(|| mock.gets() == 1).await,
            "the leader never sent its GET"
        );
        let second = tokio::time::timeout(Duration::from_secs(3), store.acquire(COLD_OWNER, repo))
            .await
            .expect("a bounded caller behind a stalled leader must get the repo within its budget")
            .expect("the bounded caller downloads the repo");
        assert!(second.join("HEAD").exists());
        let led = tokio::time::timeout(Duration::from_secs(3), leader)
            .await
            .expect("the stalled leader must give up")
            .unwrap();
        assert!(
            led.is_err(),
            "a stalled download must surface as an error, not as an absent repo: {led:?}"
        );
    }

    /// A name with no stored archive never creates lock state, even while its
    /// existence check is still in flight.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn absent_names_create_no_cold_lock_state(pool: PgPool) {
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let mock = ColdMock::start(vec![ColdGet::Fail], Some(release.clone())).await;
        let repos = TempDir::new().unwrap();
        let store = cold_store(&pool, repos.path(), mock.client()).await;

        let mut calls = Vec::new();
        for i in 0..20 {
            let store = store.clone();
            calls.push(tokio::spawn(async move {
                store.acquire(COLD_OWNER, &format!("absent-{i}")).await
            }));
        }
        assert!(
            wait_for(|| mock.heads() == 20).await,
            "every caller should be parked in its existence check"
        );
        assert_eq!(
            store.cold_downloads.len(),
            0,
            "a caller took cold-download lock state before learning the repo exists"
        );
        release.add_permits(64);
        for call in calls {
            let path = call
                .await
                .unwrap()
                .expect("an absent repo resolves to its path");
            assert!(!path.exists(), "nothing is installed for an absent repo");
        }
        assert_eq!(store.cold_downloads.len(), 0);
        assert_eq!(mock.gets(), 0);
    }

    /// Cold reads of two different repos run side by side.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn cold_reads_of_different_repos_do_not_serialize(pool: PgPool) {
        let mock = ColdMock::start(vec![ColdGet::Whole(Duration::from_millis(400))], None).await;
        let repos = TempDir::new().unwrap();
        let store = cold_store(&pool, repos.path(), mock.client()).await;

        let a = tokio::spawn({
            let store = store.clone();
            async move { store.acquire(COLD_OWNER, "parallel-a").await }
        });
        let b = tokio::spawn({
            let store = store.clone();
            async move { store.acquire(COLD_OWNER, "parallel-b").await }
        });
        a.await.unwrap().expect("repo a");
        b.await.unwrap().expect("repo b");
        assert!(
            mock.peak_gets() >= 2,
            "two repos' cold downloads never overlapped (peak in-flight GETs: {})",
            mock.peak_gets()
        );
    }

    /// A tree left by an abandoned write (a marker naming no attempt) is
    /// discarded and replaced by one shared download, and every caller is
    /// served.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn an_abandoned_write_tree_is_replaced_by_one_shared_download(pool: PgPool) {
        let mock = ColdMock::start(vec![ColdGet::Whole(Duration::from_millis(300))], None).await;
        let repos = TempDir::new().unwrap();
        let store = cold_store(&pool, repos.path(), mock.client()).await;
        let repo = "abandoned-write";
        let path = validated_repo_disk_path(repos.path(), COLD_OWNER, repo).unwrap();
        seed_bare_repo(&path);
        std::fs::write(path.join("MARKER"), "abandoned").unwrap();
        quarantine_local_tree(&path, repo, None);

        let mut calls = Vec::new();
        for _ in 0..4 {
            let store = store.clone();
            calls.push(tokio::spawn(async move {
                store.acquire(COLD_OWNER, repo).await
            }));
        }
        for call in calls {
            call.await.unwrap().expect("every caller is served");
        }
        assert!(!path.join("MARKER").exists());
        assert!(!live_tree_publish_unresolved(&path));
        assert_eq!(
            mock.gets(),
            1,
            "the replacement tree must be downloaded once"
        );
    }

    /// Build a store whose release-side upload lands on `mock` and gives up
    /// after 200ms, so a parked PUT reliably exceeds the bound. One lock-pool
    /// connection on purpose: with a single slot the backend pid is a direct
    /// observable for whether `release` pooled its session or closed it.
    #[cfg(feature = "s3")]
    async fn timed_out_upload_store(
        mock: &S3Mock,
        opts: &sqlx::postgres::PgConnectOptions,
        repos_dir: &Path,
    ) -> RepoStore {
        RepoStore::new(
            repos_dir.to_path_buf(),
            Some(RepoArchive::for_testing_s3_endpoint(
                "test-bucket",
                mock.endpoint(),
            )),
            no_reap_pool(opts, 1).await,
            std::time::Duration::from_millis(200),
        )
    }

    /// Seed the minimum bare-repo shape so the upload has something to archive.
    pub(crate) fn seed_bare_repo(path: &Path) {
        std::fs::create_dir_all(path.join("objects/info")).unwrap();
        std::fs::create_dir_all(path.join("refs/heads")).unwrap();
        std::fs::write(path.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    }

    /// A timed-out release upload must still unlock on its OWN session and hand
    /// that session back to the pool. The timeout says nothing about the lock:
    /// holding it cannot fence a late PUT (`release` takes `mut self`, so the
    /// guard drops and `Drop` frees the session the moment `release` returns),
    /// and what actually protects a successor is the conditional PUT.
    ///
    /// Observable: the backend pid. On a one-connection pool a session that was
    /// closed forces the next checkout onto a fresh backend, while a confirmed
    /// unlock returns the same one. So an equal pid is the proof that the unlock
    /// ran, returned true, and the connection was pooled rather than torn down.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn timed_out_release_upload_unlocks_on_its_own_session(pool: PgPool) {
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = timed_out_upload_store(&mock, &opts, repos.path()).await;

        let mut guard = store
            .acquire_write("did:key:z6MkU4TimeoutSess", "timedrepo")
            .await
            .expect("acquire");
        seed_bare_repo(&guard.local_path);
        let pid_before = guard.backend_pid_for_test().await;

        // Park the upload so it is still in flight when the 200ms bound fires.
        mock.park_next_put();
        let _ = guard.release(true).await;
        assert_eq!(
            mock.put_attempts().len(),
            1,
            "the release upload must have reached the mock and parked, got {:?}",
            mock.put_attempts()
        );

        let pid_after = {
            let mut c = store.lock_pool.acquire().await.unwrap();
            let pid: (i32,) = sqlx::query_as("SELECT pg_backend_pid()")
                .fetch_one(&mut *c)
                .await
                .unwrap();
            pid.0
        };
        assert_eq!(
            pid_before, pid_after,
            "a timed-out upload must not change the unlock decision: the guard must \
             unlock on its own session and return that connection to the pool, so the \
             next checkout lands on the same backend"
        );

        mock.open_gate();
        mock.shutdown();
    }

    /// P2: the lock-acquire deadline must bound EVERY await in the retry loop,
    /// not just the sleep between attempts. A pool checkout that would exceed
    /// the deadline must shed as `RepoBusy` rather than wait out the pool's own
    /// acquire timeout past the promised wall-clock cap.
    ///
    /// Observable: hold every lock-pool slot from an independent store, then
    /// acquire with a short deadline. The pool checkout will not complete within
    /// the deadline, so `acquire_write` must refuse as `RepoBusy` once the
    /// deadline fires — not hang for the pool's 5s acquire timeout.
    #[sqlx::test]
    async fn pool_checkout_past_the_deadline_sheds_as_repo_busy(pool: PgPool) {
        let opts = (*pool.connect_options()).clone();

        // Exhaust every slot of the lock pool. The checkouts must come from the
        // pool the store will use, not from independent connections: a separate
        // `PgConnection::connect_with` consumes no slot, so the store's checkout
        // would succeed immediately and the deadline would never be reached.
        const N: u32 = 2;
        let lock_pool = no_reap_pool(&opts, N).await;
        let mut holders = Vec::new();
        for _ in 0..N {
            holders.push(lock_pool.acquire().await.expect("hold a lock-pool slot"));
        }

        // The store shares that exhausted pool (`PgPool` is a handle to one
        // inner pool, so the clone is the same set of slots).
        let store =
            RepoStore::for_testing(PathBuf::from("/tmp/gitlawb-deadline"), lock_pool.clone())
                .with_lock_acquire_deadline(std::time::Duration::from_millis(400));

        // The pool is exhausted, so the checkout cannot complete within the
        // deadline; the deadline must fire and shed as RepoBusy rather than let
        // the pool's own 5s acquire timeout run.
        let started = std::time::Instant::now();
        let err = match store
            .acquire_write("did:key:z6MkDeadline", "deadline-repo")
            .await
        {
            Err(e) => e,
            Ok(guard) => {
                let _ = guard.release(false).await;
                panic!("with the pool exhausted, the deadline must shed, not succeed");
            }
        };
        assert!(
            err.downcast_ref::<RepoBusy>().is_some(),
            "a checkout past the deadline must shed as RepoBusy, got {err:#}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the refusal must come from the deadline, not the pool's own 5s acquire timeout"
        );

        // Release the holders so the test's pool can be torn down cleanly.
        drop(holders);
    }

    // ── conditional-semantics S3 mock (#279) ───────────────────────────────

    /// A captured PUT: the body and the conditional headers as they arrived.
    ///
    /// Capture is deliberately separate from evaluation. When tokio drops an
    /// SDK future the client can tear the TCP connection down and the server
    /// side handler task is cancelled with it, so a parked handler that resumes
    /// on its own is not something a test can depend on. Replaying what arrived
    /// models the real S3 arm we care about (body fully transmitted, commit
    /// decided later) with no timing in it.
    #[cfg(feature = "s3")]
    #[derive(Clone, Debug)]
    pub(crate) struct CapturedPut {
        key: String,
        body: Vec<u8>,
        if_match: Option<String>,
        if_none_match: Option<String>,
        attempt: Option<String>,
    }

    /// One stored object.
    #[cfg(feature = "s3")]
    #[derive(Clone, Debug)]
    pub(crate) struct MockObject {
        body: Vec<u8>,
        etag: String,
        /// The `x-amz-meta-gitlawb-attempt` it was written with. This is what
        /// makes "are the published bytes MINE" answerable, and the mock has to
        /// model it or no reconciliation test proves anything.
        attempt: Option<String>,
    }

    /// One PUT as the mock judged it, for tests that assert on attempt counts.
    /// `status` is `None` while a PUT is parked: it arrived and was logged, but
    /// no precondition has been evaluated for it yet.
    #[cfg(feature = "s3")]
    #[derive(Clone, Debug, PartialEq)]
    pub(crate) struct PutAttempt {
        if_match: Option<String>,
        if_none_match: Option<String>,
        status: Option<u16>,
    }

    #[cfg(feature = "s3")]
    #[derive(Default)]
    pub(crate) struct MockState {
        /// Keyed by request path. A single-slot store was enough while every test
        /// drove one repo; fork creation touches the SOURCE key and the FORK key
        /// in one request, and collapsing them would make an assertion about one
        /// silently read the other.
        objects: HashMap<String, MockObject>,
        /// The key the last successful PUT wrote, so the single-key accessors
        /// below keep meaning what they meant when this mock served one key.
        last_key: Option<String>,
        next_etag: u64,
        puts: Vec<PutAttempt>,
        /// Set by `park_next_put`, consumed by the next arriving PUT.
        park_next_put: bool,
        /// Set by `park_next_delete`, consumed by the next arriving DELETE.
        park_next_delete: bool,
        /// Number of DELETEs that reached the mock while parked.
        parked_deletes: u32,
        /// The response-loss arm, set by `commit_then_lose_next_put_response` /
        /// `fail_next_put_after_delivery`. The request is fully delivered and the
        /// client is told it failed; `Some(true)` also COMMITS it first, which is
        /// the state that makes the failure a lie rather than a truth.
        lose_next_response: Option<bool>,
        /// Set by `roll_generation_after_next_heads`, decremented per HEAD.
        roll_after_heads: u32,
        captured: Option<CapturedPut>,
        /// Conditional DELETEs the mock accepted, so a compensation test can
        /// assert that a guarded delete did NOT run.
        deletes: u32,
        /// Set by `fail_next_head_for`, decremented per HEAD and answering 500
        /// while positive. Keyed by request path rather than globally, so a
        /// test can fail the reconciliation HEAD for ONE repo without also
        /// failing the lazy-migration HEAD another key answers.
        fail_heads_for: HashMap<String, u32>,
        /// Set by `fail_next_delete_for`, decremented per DELETE and answering
        /// 500 while positive, so a test can drive archive-cleanup failure.
        fail_deletes_for: HashMap<String, u32>,
    }

    /// An in-process S3-compatible server with REAL conditional semantics.
    ///
    /// The fence tests downstream are only worth anything if a precondition can
    /// actually fail here, so this helper carries its own semantics tests below.
    #[cfg(feature = "s3")]
    pub(crate) struct S3Mock {
        endpoint: String,
        state: Arc<std::sync::Mutex<MockState>>,
        gate: Arc<tokio::sync::Notify>,
        server: tokio::task::JoinHandle<()>,
    }

    /// S3 quotes ETags. Compare unquoted so a value that round-tripped through
    /// the SDK (which surfaces `e_tag()` with the quotes intact) matches what
    /// the mock minted.
    #[cfg(feature = "s3")]
    fn unquote_etag(raw: &str) -> &str {
        raw.trim().trim_matches('"')
    }

    /// The conditional evaluation, in one place so a live PUT and a replayed
    /// one cannot drift apart. Returns the status, and on success the fresh
    /// ETag. Preconditions are read against the state passed in, which is
    /// always the state as of the CALL, never as of capture.
    #[cfg(feature = "s3")]
    fn evaluate_put(
        st: &mut MockState,
        key: &str,
        body: Vec<u8>,
        if_match: Option<&str>,
        if_none_match: Option<&str>,
        attempt: Option<&str>,
    ) -> (u16, Option<String>) {
        let refuse = |st: &mut MockState| {
            st.puts.push(PutAttempt {
                if_match: if_match.map(str::to_string),
                if_none_match: if_none_match.map(str::to_string),
                status: Some(412),
            });
            (412u16, None)
        };

        if let Some(want) = if_match {
            // An absent object matches nothing, so If-Match cannot pass.
            match st.objects.get(key).map(|o| o.etag.as_str()) {
                Some(have) if unquote_etag(have) == unquote_etag(want) => {}
                _ => return refuse(st),
            }
        }
        if if_none_match.map(str::trim) == Some("*") && st.objects.contains_key(key) {
            return refuse(st);
        }

        // A fresh ETag per successful PUT, from a counter rather than a content
        // hash: two writers can publish byte-identical archives, and an ETag
        // that repeated across them would let a fence pass on a generation it
        // never observed.
        st.next_etag += 1;
        let etag = format!("\"mock-etag-{}\"", st.next_etag);
        st.objects.insert(
            key.to_string(),
            MockObject {
                body,
                etag: etag.clone(),
                attempt: attempt.map(str::to_string),
            },
        );
        st.last_key = Some(key.to_string());
        st.puts.push(PutAttempt {
            if_match: if_match.map(str::to_string),
            if_none_match: if_none_match.map(str::to_string),
            status: Some(200),
        });
        (200, Some(etag))
    }

    #[cfg(feature = "s3")]
    impl S3Mock {
        pub(crate) async fn start() -> Self {
            use axum::response::IntoResponse;

            let state = Arc::new(std::sync::Mutex::new(MockState::default()));
            let gate = Arc::new(tokio::sync::Notify::new());

            let app = axum::Router::new().route(
                "/{*key}",
                axum::routing::any({
                    let state = state.clone();
                    let gate = gate.clone();
                    move |method: axum::http::Method,
                          uri: axum::http::Uri,
                          headers: axum::http::HeaderMap,
                          body: axum::body::Bytes| {
                        let state = state.clone();
                        let gate = gate.clone();
                        async move {
                            let key = uri.path().trim_start_matches('/').to_string();
                            let header = |name: &str| {
                                headers
                                    .get(name)
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_string)
                            };
                            match method {
                                axum::http::Method::PUT => {
                                    let if_match = header("if-match");
                                    let if_none_match = header("if-none-match");
                                    let attempt =
                                        header(&format!("x-amz-meta-{ATTEMPT_METADATA_KEY}"));

                                    // A parked PUT records what arrived and then
                                    // waits. The client will usually be gone by
                                    // the time the gate opens, which is exactly
                                    // why the deterministic arm is the replay.
                                    let parked = {
                                        let mut st = state.lock().unwrap();
                                        if st.park_next_put {
                                            st.park_next_put = false;
                                            st.puts.push(PutAttempt {
                                                if_match: if_match.clone(),
                                                if_none_match: if_none_match.clone(),
                                                status: None,
                                            });
                                            st.captured = Some(CapturedPut {
                                                key: key.clone(),
                                                body: body.to_vec(),
                                                if_match: if_match.clone(),
                                                if_none_match: if_none_match.clone(),
                                                attempt: attempt.clone(),
                                            });
                                            true
                                        } else {
                                            false
                                        }
                                    };
                                    if parked {
                                        gate.notified().await;
                                        return axum::http::StatusCode::OK.into_response();
                                    }

                                    let (status, etag, lost_response) = {
                                        #[allow(clippy::needless_late_init)]
                                        let mut st = state.lock().unwrap();
                                        let lost_response = st.lose_next_response.take();
                                        if lost_response == Some(false) {
                                            st.puts.push(PutAttempt {
                                                if_match: if_match.clone(),
                                                if_none_match: if_none_match.clone(),
                                                status: Some(500),
                                            });
                                            return axum::http::StatusCode::INTERNAL_SERVER_ERROR
                                                .into_response();
                                        }
                                        let (status, etag) = evaluate_put(
                                            &mut st,
                                            &key,
                                            body.to_vec(),
                                            if_match.as_deref(),
                                            if_none_match.as_deref(),
                                            attempt.as_deref(),
                                        );
                                        (status, etag, lost_response)
                                    };
                                    // The response-loss arm: the write is COMMITTED
                                    // above and the client is told it failed. This
                                    // is the state an S3-compatible store reaches
                                    // when it durably records a conditional PUT and
                                    // then loses or corrupts the response.
                                    if lost_response == Some(true) && status == 200 {
                                        return axum::http::StatusCode::INTERNAL_SERVER_ERROR
                                            .into_response();
                                    }
                                    match etag {
                                        Some(etag) => (
                                            axum::http::StatusCode::OK,
                                            [(axum::http::header::ETAG, etag)],
                                        )
                                            .into_response(),
                                        None => axum::http::StatusCode::from_u16(status)
                                            .unwrap()
                                            .into_response(),
                                    }
                                }
                                axum::http::Method::DELETE => {
                                    let parked = {
                                        let mut st = state.lock().unwrap();
                                        if st.park_next_delete {
                                            st.park_next_delete = false;
                                            st.parked_deletes += 1;
                                            true
                                        } else {
                                            false
                                        }
                                    };
                                    if parked {
                                        gate.notified().await;
                                    }
                                    let if_match = header("if-match");
                                    let mut st = state.lock().unwrap();
                                    if let Some(n) =
                                        st.fail_deletes_for.get_mut(&key).filter(|n| **n > 0)
                                    {
                                        *n -= 1;
                                        return axum::http::StatusCode::INTERNAL_SERVER_ERROR
                                            .into_response();
                                    }
                                    let Some(existing) = st.objects.get(&key).cloned() else {
                                        return axum::http::StatusCode::NO_CONTENT.into_response();
                                    };
                                    let stale = if_match.as_deref().is_some_and(|want| {
                                        unquote_etag(&existing.etag) != unquote_etag(want)
                                    });
                                    if stale {
                                        return axum::http::StatusCode::PRECONDITION_FAILED
                                            .into_response();
                                    }
                                    st.objects.remove(&key);
                                    st.deletes += 1;
                                    axum::http::StatusCode::NO_CONTENT.into_response()
                                }
                                axum::http::Method::HEAD | axum::http::Method::GET => {
                                    let mut st = state.lock().unwrap();
                                    // Fault injection for the reconciliation
                                    // HEAD, which is the one request that turns
                                    // "is the stored archive ours" from a
                                    // decision into a non-answer. GET is left
                                    // alone so a download still works.
                                    if method == axum::http::Method::HEAD {
                                        if let Some(n) =
                                            st.fail_heads_for.get_mut(&key).filter(|n| **n > 0)
                                        {
                                            *n -= 1;
                                            return axum::http::StatusCode::INTERNAL_SERVER_ERROR
                                                .into_response();
                                        }
                                    }
                                    let answered = st.objects.get(&key).cloned();
                                    // Fault injection for the two-consecutive-
                                    // losses arm, and the only deterministic way
                                    // to sit BETWEEN a caller's HEAD and the
                                    // conditional PUT it derives from it. The
                                    // gate cannot do this: a parked PUT is
                                    // captured rather than evaluated and answers
                                    // 200, so it can never produce a refusal.
                                    //
                                    // Only the generation moves, not the bytes,
                                    // which is a real state a store reaches (two
                                    // writers can publish byte-identical
                                    // archives) and keeps the stored object a
                                    // valid archive for whoever downloads next.
                                    // `evaluate_put` is untouched, and this logs
                                    // no PutAttempt, so attempt counts still
                                    // count only the caller's own PUTs.
                                    if method == axum::http::Method::HEAD
                                        && st.roll_after_heads > 0
                                        && st.objects.contains_key(&key)
                                    {
                                        st.roll_after_heads -= 1;
                                        st.next_etag += 1;
                                        let rolled = format!("\"mock-etag-{}\"", st.next_etag);
                                        if let Some(obj) = st.objects.get_mut(&key) {
                                            obj.etag = rolled;
                                        }
                                    }
                                    match answered {
                                        Some(obj) => {
                                            let mut resp = (
                                                axum::http::StatusCode::OK,
                                                [(axum::http::header::ETAG, obj.etag)],
                                                axum::body::Body::from(obj.body),
                                            )
                                                .into_response();
                                            if let Some(attempt) = obj.attempt {
                                                resp.headers_mut().insert(
                                                    axum::http::HeaderName::from_static(
                                                        "x-amz-meta-gitlawb-attempt",
                                                    ),
                                                    axum::http::HeaderValue::from_str(&attempt)
                                                        .expect("attempt id is ascii"),
                                                );
                                            }
                                            resp
                                        }
                                        None => axum::http::StatusCode::NOT_FOUND.into_response(),
                                    }
                                }
                                _ => axum::http::StatusCode::METHOD_NOT_ALLOWED.into_response(),
                            }
                        }
                    }
                }),
            );

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
            let server = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            Self {
                endpoint,
                state,
                gate,
                server,
            }
        }

        pub(crate) fn endpoint(&self) -> &str {
            &self.endpoint
        }

        /// The object the last successful PUT wrote. Every test that uses this
        /// drives a single key; a test touching two keys reads them by key.
        fn last(&self) -> Option<MockObject> {
            let st = self.state.lock().unwrap();
            let key = st.last_key.clone()?;
            st.objects.get(&key).cloned()
        }

        fn current_etag(&self) -> Option<String> {
            self.last().map(|o| o.etag)
        }

        fn object(&self) -> Option<Vec<u8>> {
            self.last().map(|o| o.body)
        }

        /// The stored object under a specific repo key.
        pub(crate) fn object_for(&self, owner_slug: &str, repo_name: &str) -> Option<MockObject> {
            let key = format!("test-bucket/repos/v1/{owner_slug}/{repo_name}.tar.zst");
            self.state.lock().unwrap().objects.get(&key).cloned()
        }

        fn put_attempts(&self) -> Vec<PutAttempt> {
            self.state.lock().unwrap().puts.clone()
        }

        /// Answer each of the next `n` HEADs from the current state, then
        /// immediately move the object to a new generation. A caller that HEADs
        /// to pick up a precondition and then PUTs on it is therefore fencing
        /// on a generation that is already gone, which is the only way to drive
        /// two consecutive lost preconditions deterministically.
        pub(crate) fn roll_generation_after_next_heads(&self, n: u32) {
            self.state.lock().unwrap().roll_after_heads = n;
        }

        /// Park the next arriving PUT so the caller's transfer bound elapses
        /// with the request in flight (the abandoned-writer arm).
        fn park_next_put(&self) {
            self.state.lock().unwrap().park_next_put = true;
        }

        /// Park the next DELETE until the gate is opened, then let it run.
        fn park_next_delete(&self) {
            self.state.lock().unwrap().park_next_delete = true;
        }

        fn parked_deletes(&self) -> u32 {
            self.state.lock().unwrap().parked_deletes
        }

        fn open_delete_gate(&self) {
            self.gate.notify_one();
        }

        /// Accept and COMMIT the next PUT, then answer 500. The response-loss
        /// arm: the write is durable and the client is told it failed.
        fn commit_then_lose_next_put_response(&self) {
            self.state.lock().unwrap().lose_next_response = Some(true);
        }

        /// Deliver the next PUT in full and then fail it WITHOUT committing. The
        /// client's knowledge is identical to the arm above — that is the whole
        /// point — so only asking the store can tell the two apart.
        pub(crate) fn fail_next_put_after_delivery(&self) {
            self.state.lock().unwrap().lose_next_response = Some(false);
        }

        /// The attempt id stamped on whatever the last successful PUT stored.
        fn stored_attempt(&self) -> Option<String> {
            self.last().and_then(|o| o.attempt)
        }

        /// Fail the next HEAD for ONE repo key with a 500, so a caller's
        /// reconciliation cannot be answered either way.
        pub(crate) fn fail_next_head_for(&self, owner_slug: &str, repo_name: &str) {
            let key = format!("test-bucket/repos/v1/{owner_slug}/{repo_name}.tar.zst");
            *self
                .state
                .lock()
                .unwrap()
                .fail_heads_for
                .entry(key)
                .or_insert(0) += 1;
        }

        /// Fail the next DELETE for ONE repo key with a 500, so a caller's
        /// archive cleanup cannot be confirmed.
        pub(crate) fn fail_next_delete_for(&self, owner_slug: &str, repo_name: &str) {
            let key = format!("test-bucket/repos/v1/{owner_slug}/{repo_name}.tar.zst");
            *self
                .state
                .lock()
                .unwrap()
                .fail_deletes_for
                .entry(key)
                .or_insert(0) += 1;
        }

        /// How many DELETEs the mock actually carried out.
        pub(crate) fn deletes(&self) -> u32 {
            self.state.lock().unwrap().deletes
        }

        /// Let a parked handler go. Only the socket-level arm needs this; the
        /// deterministic assertion is `replay_captured`.
        fn open_gate(&self) {
            self.gate.notify_waiters();
        }

        fn captured_put(&self) -> Option<CapturedPut> {
            self.state.lock().unwrap().captured.clone()
        }

        /// Re-run the captured PUT through the SAME evaluation the handler uses,
        /// against the state as it is NOW.
        fn replay_captured(&self) -> u16 {
            let mut st = self.state.lock().unwrap();
            let captured = st.captured.clone().expect("a PUT was captured");
            evaluate_put(
                &mut st,
                &captured.key,
                captured.body,
                captured.if_match.as_deref(),
                captured.if_none_match.as_deref(),
                captured.attempt.as_deref(),
            )
            .0
        }

        pub(crate) fn shutdown(&self) {
            self.server.abort();
        }
    }

    /// An SDK client aimed at the mock. Built here rather than through
    /// `TigrisClient` because these tests exercise raw conditional PUTs, which
    /// the storage client does not expose.
    #[cfg(feature = "s3")]
    fn mock_s3_client(endpoint: &str) -> aws_sdk_s3::Client {
        use aws_sdk_s3::config::{retry::RetryConfig, Credentials, Region};

        let config = aws_sdk_s3::config::Config::builder()
            .endpoint_url(endpoint)
            .credentials_provider(Credentials::new("test", "test", None, None, "test"))
            .region(Region::new("auto"))
            .retry_config(RetryConfig::disabled())
            .behavior_version_latest()
            .build();
        aws_sdk_s3::Client::from_conf(config)
    }

    /// PUT through the SDK, returning either the fresh ETag or the HTTP status
    /// the mock refused with.
    #[cfg(feature = "s3")]
    async fn mock_put(
        client: &aws_sdk_s3::Client,
        body: &[u8],
        if_match: Option<&str>,
        if_none_match: Option<&str>,
    ) -> Result<String, u16> {
        mock_put_as(client, body, if_match, if_none_match, None).await
    }

    /// The same, stamped with an attempt id, so a test can seed an object that
    /// belongs to a NAMED attempt (its own, or a foreign one).
    #[cfg(feature = "s3")]
    async fn mock_put_as(
        client: &aws_sdk_s3::Client,
        body: &[u8],
        if_match: Option<&str>,
        if_none_match: Option<&str>,
        attempt: Option<&str>,
    ) -> Result<String, u16> {
        let mut req = client
            .put_object()
            .bucket("test-bucket")
            .key("repos/v1/owner/repo.tar.zst")
            .body(aws_sdk_s3::primitives::ByteStream::from(body.to_vec()));
        if let Some(attempt) = attempt {
            req = req.metadata(ATTEMPT_METADATA_KEY, attempt);
        }
        if let Some(v) = if_match {
            req = req.if_match(v);
        }
        if let Some(v) = if_none_match {
            req = req.if_none_match(v);
        }
        match req.send().await {
            Ok(out) => Ok(out
                .e_tag()
                .expect("a successful PUT returns an ETag")
                .to_string()),
            Err(e) => Err(e
                .raw_response()
                .map(|r| r.status().as_u16())
                .unwrap_or_else(|| panic!("expected an HTTP response from the mock, got {e:?}"))),
        }
    }

    /// HEAD through the SDK, reported the way `TigrisClient::exists` reports it:
    /// `Ok(false)` for a not-found, `Ok(true)` for a hit whose ETag is present.
    #[cfg(feature = "s3")]
    async fn mock_head(client: &aws_sdk_s3::Client) -> Result<bool, String> {
        match client
            .head_object()
            .bucket("test-bucket")
            .key("repos/v1/owner/repo.tar.zst")
            .send()
            .await
        {
            Ok(out) => {
                out.e_tag().ok_or("a HEAD hit must carry an ETag")?;
                Ok(true)
            }
            Err(e) if e.as_service_error().is_some_and(|e| e.is_not_found()) => Ok(false),
            Err(e) => Err(format!("unexpected HEAD failure: {e}")),
        }
    }

    /// 1. A stale If-Match must be refused, and the refusal must not write.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn mock_refuses_a_wrong_if_match_and_leaves_the_object_unchanged() {
        let mock = S3Mock::start().await;
        let client = mock_s3_client(mock.endpoint());

        let etag = mock_put(&client, b"first", None, None)
            .await
            .expect("the seeding PUT succeeds");

        let status = mock_put(&client, b"second", Some("\"not-the-current-etag\""), None)
            .await
            .expect_err("a stale If-Match must be refused");
        assert_eq!(status, 412, "a stale If-Match must answer 412");
        assert_eq!(
            mock.object().as_deref(),
            Some(b"first".as_slice()),
            "a refused PUT must leave the stored object unchanged"
        );
        assert_eq!(
            mock.current_etag().as_deref().map(unquote_etag),
            Some(unquote_etag(&etag)),
            "a refused PUT must leave the ETag unchanged"
        );

        mock.shutdown();
    }

    /// 2. The matching If-Match is the write that must go through.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn mock_accepts_a_matching_if_match_and_rotates_the_etag() {
        let mock = S3Mock::start().await;
        let client = mock_s3_client(mock.endpoint());

        let first = mock_put(&client, b"first", None, None).await.expect("seed");
        let second = mock_put(&client, b"second", Some(&first), None)
            .await
            .expect("a matching If-Match must succeed");

        assert_ne!(
            unquote_etag(&first),
            unquote_etag(&second),
            "a successful conditional PUT must mint a fresh ETag"
        );
        assert_eq!(
            mock.object().as_deref(),
            Some(b"second".as_slice()),
            "the accepted body must be what is stored"
        );
        assert_eq!(
            mock.current_etag().as_deref().map(unquote_etag),
            Some(unquote_etag(&second)),
            "HEAD/GET must report the ETag the PUT returned"
        );

        mock.shutdown();
    }

    /// 3. If-None-Match `*` is the create-only fence, so an existing object
    /// must refuse it.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn mock_refuses_if_none_match_star_against_an_existing_object() {
        let mock = S3Mock::start().await;
        let client = mock_s3_client(mock.endpoint());

        mock_put(&client, b"first", None, None).await.expect("seed");
        let status = mock_put(&client, b"second", None, Some("*"))
            .await
            .expect_err("create-only against an existing object must be refused");

        assert_eq!(status, 412, "If-None-Match * on an existing object is 412");
        assert_eq!(
            mock.object().as_deref(),
            Some(b"first".as_slice()),
            "the refused create-only PUT must not overwrite"
        );

        mock.shutdown();
    }

    /// 4. The same fence must ADMIT the first writer, or the fresh-repo path
    /// could never publish.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn mock_accepts_if_none_match_star_against_an_empty_store() {
        let mock = S3Mock::start().await;
        let client = mock_s3_client(mock.endpoint());

        // HEAD both ways, because `exists()` reads a not-found as "fresh repo"
        // and any other status as a hard refusal. A mock that answered 200 on
        // an empty store would send every fresh-repo test down the wrong arm.
        assert!(
            !mock_head(&client).await.expect("HEAD on an empty store"),
            "an absent object must HEAD 404"
        );

        let etag = mock_put(&client, b"first", None, Some("*"))
            .await
            .expect("create-only against an empty store must succeed");
        assert_eq!(mock.object().as_deref(), Some(b"first".as_slice()));
        assert_eq!(
            mock.current_etag().as_deref().map(unquote_etag),
            Some(unquote_etag(&etag))
        );
        assert!(
            mock_head(&client).await.expect("HEAD after the create"),
            "a stored object must HEAD 200 with the ETag the PUT returned"
        );

        mock.shutdown();
    }

    /// 5. Identical bytes must still produce a new ETag. Without this, an
    /// If-Match fence would pass on a generation it never observed.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn mock_mints_a_distinct_etag_per_successful_put() {
        let mock = S3Mock::start().await;
        let client = mock_s3_client(mock.endpoint());

        let first = mock_put(&client, b"same", None, None).await.expect("first");
        let second = mock_put(&client, b"same", Some(&first), None)
            .await
            .expect("second");

        assert_ne!(
            unquote_etag(&first),
            unquote_etag(&second),
            "successive successful PUTs of identical bytes must still differ in ETag"
        );

        mock.shutdown();
    }

    /// 6. The whole point of capture-and-replay: the commit is judged when it
    /// is replayed, not when the bytes arrived. A capture that was valid on
    /// arrival must lose to a write that landed in between.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn mock_judges_a_replayed_put_against_the_state_at_replay_time() {
        let mock = S3Mock::start().await;
        let client = mock_s3_client(mock.endpoint());

        let first = mock_put(&client, b"first", None, None).await.expect("seed");

        // Park the abandoned writer's PUT. Its If-Match is valid at ARRIVAL.
        mock.park_next_put();
        let parked = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            mock_put(&client, b"abandoned", Some(&first), None),
        )
        .await;
        assert!(
            parked.is_err(),
            "the parked PUT must still be in flight when the caller's bound elapses"
        );
        let captured = mock
            .captured_put()
            .expect("the parked PUT must be captured at arrival");
        assert_eq!(captured.body, b"abandoned".to_vec());
        assert_eq!(
            captured.if_match.as_deref().map(unquote_etag),
            Some(unquote_etag(&first)),
            "the capture must record the conditional headers as they arrived"
        );
        assert_eq!(captured.if_none_match, None);

        // A successor commits while the capture sits parked.
        let second = mock_put(&client, b"successor", Some(&first), None)
            .await
            .expect("the successor's PUT is the one that lands");

        // Replaying now must be judged against the successor's state.
        assert_eq!(
            mock.replay_captured(),
            412,
            "a replayed PUT must be evaluated against the state at replay time, \
             not the state it was captured against"
        );
        assert_eq!(
            mock.object().as_deref(),
            Some(b"successor".as_slice()),
            "the refused replay must not clobber the successor's object"
        );
        assert_eq!(
            mock.current_etag().as_deref().map(unquote_etag),
            Some(unquote_etag(&second))
        );
        // Seed, parked, successor, replay. The log is what later tests assert
        // attempt counts against, so it is checked here rather than trusted.
        let attempts = mock.put_attempts();
        assert_eq!(
            attempts.len(),
            4,
            "every PUT attempt must be logged, got {attempts:?}"
        );
        assert_eq!(
            attempts.iter().map(|a| a.status).collect::<Vec<_>>(),
            vec![Some(200), None, Some(200), Some(412)],
            "the parked attempt is logged undecided; the replay is the 412"
        );
        assert_eq!(
            attempts[1].if_match.as_deref().map(unquote_etag),
            Some(unquote_etag(&first)),
            "the parked attempt must be logged with the headers it arrived with"
        );

        mock.open_gate();
        mock.shutdown();
    }

    // ── conditional upload through TigrisClient (#279) ─────────────────────

    /// A tiny directory for `upload` to compress. What is inside does not
    /// matter to a precondition test, only that a PUT carrying a body happens.
    #[cfg(feature = "s3")]
    fn payload_dir(marker: &str) -> TempDir {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("HEAD"), marker.as_bytes()).unwrap();
        dir
    }

    /// A router that answers every request with one fixed status. This is NOT a
    /// second semantics mock: it exists only to pin how a status the real mock
    /// never produces (409, 404, 500) is classified.
    #[cfg(feature = "s3")]
    async fn start_fixed_status_stub(status: u16) -> (String, tokio::task::JoinHandle<()>) {
        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any(
                move || async move { axum::http::StatusCode::from_u16(status).unwrap() },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (endpoint, server)
    }

    /// The one place the header itself is asserted: a matching If-Match must
    /// succeed AND must actually have travelled as an If-Match header. The
    /// store-level tests deliberately assert behavior rather than headers, so
    /// if this assertion is not here, nothing pins the wire format.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn upload_if_match_with_the_current_etag_publishes_and_sends_the_header() {
        let mock = S3Mock::start().await;
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", mock.endpoint());
        let seeded = mock_put(&mock_s3_client(mock.endpoint()), b"seed", None, None)
            .await
            .expect("seeding PUT");

        let dir = payload_dir("winner");
        client
            .upload(
                "owner",
                "repo",
                dir.path(),
                UploadPrecondition::IfMatch(seeded.clone()),
            )
            .await
            .expect("a matching If-Match must publish");

        let last = mock
            .put_attempts()
            .last()
            .cloned()
            .expect("the upload must reach the mock");
        assert_eq!(
            last.if_match.as_deref().map(unquote_etag),
            Some(unquote_etag(&seeded)),
            "the upload must carry the ETag it was fenced on as If-Match"
        );
        assert_eq!(last.if_none_match, None);
        assert_eq!(last.status, Some(200));

        mock.shutdown();
    }

    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn upload_if_match_with_a_stale_etag_is_precondition_lost() {
        let mock = S3Mock::start().await;
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", mock.endpoint());
        mock_put(&mock_s3_client(mock.endpoint()), b"seed", None, None)
            .await
            .expect("seeding PUT");

        let dir = payload_dir("loser");
        let err = client
            .upload(
                "owner",
                "repo",
                dir.path(),
                UploadPrecondition::IfMatch("\"stale\"".to_string()),
            )
            .await
            .expect_err("a stale If-Match must be refused");
        assert!(
            matches!(err, UploadError::PreconditionLost { status: 412 }),
            "a stale If-Match must classify as a lost precondition, got {err:?}"
        );
        assert_eq!(
            mock.object().as_deref(),
            Some(b"seed".as_slice()),
            "the refused upload must not have written"
        );

        mock.shutdown();
    }

    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn upload_if_absent_into_an_empty_store_publishes() {
        let mock = S3Mock::start().await;
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", mock.endpoint());

        let dir = payload_dir("first");
        client
            .upload("owner", "repo", dir.path(), UploadPrecondition::IfAbsent)
            .await
            .expect("create-only into an empty store must publish");

        let last = mock.put_attempts().last().cloned().expect("one attempt");
        assert_eq!(last.if_none_match.as_deref(), Some("*"));
        assert_eq!(last.if_match, None);
        assert!(mock.object().is_some(), "the create must have stored bytes");

        mock.shutdown();
    }

    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn upload_if_absent_over_an_existing_object_is_precondition_lost() {
        let mock = S3Mock::start().await;
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", mock.endpoint());
        mock_put(&mock_s3_client(mock.endpoint()), b"seed", None, None)
            .await
            .expect("seeding PUT");

        let dir = payload_dir("late-backfill");
        let err = client
            .upload("owner", "repo", dir.path(), UploadPrecondition::IfAbsent)
            .await
            .expect_err("create-only over an existing object must be refused");
        assert!(
            matches!(err, UploadError::PreconditionLost { status: 412 }),
            "got {err:?}"
        );
        assert_eq!(
            mock.object().as_deref(),
            Some(b"seed".as_slice()),
            "a refused backfill must not clobber what is already published"
        );

        mock.shutdown();
    }

    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn upload_unconditional_overwrites_regardless() {
        let mock = S3Mock::start().await;
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", mock.endpoint());
        mock_put(&mock_s3_client(mock.endpoint()), b"seed", None, None)
            .await
            .expect("seeding PUT");

        let dir = payload_dir("overwrite");
        client
            .upload(
                "owner",
                "repo",
                dir.path(),
                UploadPrecondition::Unconditional,
            )
            .await
            .expect("an unconditional upload must succeed regardless of state");

        let last = mock.put_attempts().last().cloned().expect("one attempt");
        assert_eq!(last.if_match, None, "no precondition may be sent");
        assert_eq!(last.if_none_match, None);
        assert_ne!(
            mock.object().as_deref(),
            Some(b"seed".as_slice()),
            "the unconditional upload must have replaced the seed"
        );

        mock.shutdown();
    }

    /// The P1 raw-response case: a conditional PUT refused with an UNPARSABLE
    /// 409/412 body (malformed XML, premature close). The SDK cannot map that to
    /// a modeled service error, so it surfaces as `SdkError::ResponseError`, and
    /// the status has to be read off the raw response, not off a
    /// `ServiceError`-only match. A lost precondition reported as `Other` here
    /// would make `RepoWriteGuard::release` log-and-succeed instead of taking the
    /// supersede retry, acknowledging a write that was definitively not
    /// published. Tigris answers a create-only conflict with 409, not 412.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn upload_classifies_an_unparsable_409_as_precondition_lost() {
        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any(|| async {
                (
                    axum::http::StatusCode::CONFLICT,
                    "this is not xml, so the sdk cannot model an error from it",
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint);
        let dir = payload_dir("unparsable-conflict");

        let err = client
            .upload("owner", "repo", dir.path(), UploadPrecondition::IfAbsent)
            .await
            .expect_err("409 must be an error");
        assert!(
            matches!(err, UploadError::PreconditionLost { status: 409 }),
            "an unparsable 409 under IfAbsent is still a lost precondition, got {err:?}"
        );

        server.abort();
    }

    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn upload_classifies_an_unparsable_412_as_precondition_lost() {
        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any(|| async {
                (axum::http::StatusCode::PRECONDITION_FAILED, "also not xml")
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint);
        let dir = payload_dir("unparsable-stale");

        let err = client
            .upload(
                "owner",
                "repo",
                dir.path(),
                UploadPrecondition::IfMatch("\"stale\"".to_string()),
            )
            .await
            .expect_err("412 must be an error");
        assert!(
            matches!(err, UploadError::PreconditionLost { status: 412 }),
            "an unparsable 412 is a lost precondition, got {err:?}"
        );

        server.abort();
    }

    /// P2 (fork orphan): `release_after_write` must surface a refused create-only
    /// upload as `PreconditionLost`, not swallow it as success. The fork handler
    /// relies on that to refuse creating a DB record whose archive is shadowed by
    /// an orphan (a failed `create_repo` left bytes under the key, or another
    /// writer got there first). Without the propagation, the fork reports success
    /// and every other node fetches the unrelated archive.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn release_after_write_refuses_when_the_key_already_exists() {
        let mock = S3Mock::start().await;
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", mock.endpoint());
        // Seed an orphan under the fork's would-be key.
        mock_put(&mock_s3_client(mock.endpoint()), b"orphan", None, None)
            .await
            .expect("seeding the orphan archive");

        let tmp = tempfile::TempDir::new().unwrap();
        let repos_dir = tmp.path().join("repos");
        // release_after_write("owner", "repo") uploads from local_path =
        // <repos_dir>/owner/repo.git, so the bare repo must exist there for the
        // compress to have anything to read.
        let local = repos_dir.join("owner").join("repo.git");
        std::fs::create_dir_all(local.parent().unwrap()).unwrap();
        store::init_bare(&local).expect("a bare repo to upload");

        let store = RepoStore::new(
            repos_dir,
            Some(client),
            sqlx::PgPool::connect_lazy(&std::env::var("DATABASE_URL").unwrap()).unwrap(),
            Duration::from_secs(300),
        );
        // The upload key is owner-slug/repo: mock_put seeded
        // "repos/v1/owner/repo.tar.zst", and an owner_did of "owner" has no
        // colons so its slug is exactly "owner" and the IfAbsent upload is
        // refused against the seeded key.
        let err = store
            .release_after_write("owner", "repo", &PublishAttemptId::new())
            .await
            .expect_err("a create-only upload over an existing key must be refused");
        assert!(
            matches!(err, UploadError::PreconditionLost { .. }),
            "the fork upload must surface the lost precondition, got {err:?}"
        );
        assert_eq!(
            mock.object().as_deref(),
            Some(b"orphan".as_slice()),
            "the refused upload must not have replaced the orphan"
        );

        mock.shutdown();
    }

    /// MUST-NOT. A 404 is permanent (no such bucket, a misrouted endpoint), so
    /// reporting it as a lost precondition would tell a client to retry
    /// something that can never succeed. Archive keys are never deleted by the
    /// write path, so a racing delete cannot produce this.
    ///
    /// It must land as `NotPublished` rather than `Ambiguous`: a 4xx is an answer
    /// the server gave BEFORE storing anything, so it does prove the write did
    /// not commit, which is what licenses a caller to compensate.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn upload_classifies_404_as_a_definite_non_publication() {
        let (endpoint, server) = start_fixed_status_stub(404).await;
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint);

        for precondition in [
            UploadPrecondition::IfAbsent,
            UploadPrecondition::IfMatch("\"whatever\"".to_string()),
        ] {
            let dir = payload_dir("gone");
            let err = client
                .upload("owner", "repo", dir.path(), precondition.clone())
                .await
                .expect_err("404 must be an error");
            assert!(
                matches!(err, UploadError::NotPublished(_)),
                "404 under {precondition:?} must NOT be a lost precondition, got {err:?}"
            );
            assert!(
                err.proves_not_published(),
                "a 404 is a definite refusal, so compensation is licensed"
            );
        }

        server.abort();
    }

    /// THE P2 SPLIT. A 5xx says the server FAILED, not that it did not commit:
    /// an S3-compatible store can accept and durably record a conditional PUT and
    /// then fail while producing the response. Classifying that as a definite
    /// failure is what let guarded writes invalidate their cache and fork
    /// creation drop its only local clone for a write that had landed.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn upload_classifies_500_as_ambiguous_not_definite_failure() {
        let (endpoint, server) = start_fixed_status_stub(500).await;
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint);

        for precondition in [
            UploadPrecondition::IfAbsent,
            UploadPrecondition::IfMatch("\"whatever\"".to_string()),
            UploadPrecondition::Unconditional,
        ] {
            let dir = payload_dir("boom");
            let err = client
                .upload("owner", "repo", dir.path(), precondition.clone())
                .await
                .expect_err("500 must be an error");
            assert!(
                matches!(err, UploadError::Ambiguous { .. }),
                "500 under {precondition:?} must be ambiguous, got {err:?}"
            );
            assert!(
                !err.proves_not_published(),
                "a 5xx must never license destructive compensation, got {err:?}"
            );
        }

        server.abort();
    }

    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn head_etag_reports_the_current_etag_and_none_when_absent() {
        let mock = S3Mock::start().await;
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", mock.endpoint());

        assert_eq!(
            client.head_etag("owner", "repo").await.expect("HEAD"),
            None,
            "an absent object must read as None, not an error"
        );

        let seeded = mock_put(&mock_s3_client(mock.endpoint()), b"seed", None, None)
            .await
            .expect("seeding PUT");
        let got = client
            .head_etag("owner", "repo")
            .await
            .expect("HEAD")
            .expect("a present object must report an ETag");
        assert_eq!(
            unquote_etag(&got),
            unquote_etag(&seeded),
            "head_etag must report the ETag the last successful PUT minted"
        );

        mock.shutdown();
    }

    // ── the fenced release publish (#279) ──────────────────────────────────

    /// A store whose acquire-side refresh and release-side publish both land on
    /// `mock`. The transfer bound is generous on purpose: these tests are about
    /// the fence arms, and a short bound would let the timeout arm answer first.
    #[cfg(feature = "s3")]
    async fn fenced_store(
        mock: &S3Mock,
        opts: &sqlx::postgres::PgConnectOptions,
        repos_dir: &Path,
    ) -> RepoStore {
        RepoStore::new(
            repos_dir.to_path_buf(),
            Some(RepoArchive::for_testing_s3_endpoint(
                "test-bucket",
                mock.endpoint(),
            )),
            no_reap_pool(opts, 2).await,
            std::time::Duration::from_secs(30),
        )
    }

    /// A client aimed at the same key the store under test publishes to, so a
    /// test can seed the archive or land an interfering publish of its own.
    #[cfg(feature = "s3")]
    pub(crate) fn mock_tigris(mock: &S3Mock) -> RepoArchive {
        RepoArchive::for_testing_s3_endpoint("test-bucket", mock.endpoint())
    }

    /// The slug `local_path` derives from a DID, needed because a test seeds
    /// and reads the archive key directly.
    #[cfg(feature = "s3")]
    pub(crate) fn owner_slug_of(owner_did: &str) -> String {
        owner_did.replace([':', '/'], "_")
    }

    /// A bare-repo-shaped directory carrying `marker`, so a test can tell whose
    /// tree is stored without comparing compressed bytes.
    #[cfg(feature = "s3")]
    pub(crate) fn marked_repo(path: &Path, marker: &str) {
        seed_bare_repo(path);
        std::fs::write(path.join("MARKER"), marker).unwrap();
    }

    /// The marker inside whatever archive is currently stored under the key.
    #[cfg(feature = "s3")]
    pub(crate) async fn stored_marker(mock: &S3Mock, owner_slug: &str, repo_name: &str) -> String {
        let out = TempDir::new().unwrap();
        let validated = super::validated_repo_disk_path(out.path(), "did:key:stored", "stored")
            .expect("test repo path must validate");
        mock_tigris(mock)
            .download(owner_slug, repo_name, &validated, None)
            .await
            .expect("the stored archive must be readable");
        std::fs::read_to_string(validated.join("MARKER"))
            .expect("the stored archive must be marked")
    }

    /// A process-wide sink for warn-level tracing output, installed once.
    ///
    /// Global rather than per test on purpose. `tracing`'s scoped default is
    /// thread-local, and these events fire inside futures the test runtime may
    /// move between threads, so a scoped subscriber would drop them silently
    /// and every log assertion would go vacuous. Tests instead give their repo
    /// a unique name and read back only the lines carrying it.
    fn log_sink() -> Arc<std::sync::Mutex<Vec<u8>>> {
        static LOG_SINK: std::sync::OnceLock<Arc<std::sync::Mutex<Vec<u8>>>> =
            std::sync::OnceLock::new();
        LOG_SINK
            .get_or_init(|| {
                let sink = Arc::new(std::sync::Mutex::new(Vec::new()));
                let writer = sink.clone();
                // `try_init`, because another test may already have installed a
                // subscriber; the assertions below fail loudly if nothing was
                // captured, so a silent no-op here cannot pass for a green run.
                let _ = tracing_subscriber::fmt()
                    .with_writer(move || SinkWriter(writer.clone()))
                    .with_ansi(false)
                    .with_max_level(tracing::Level::WARN)
                    .try_init();
                sink
            })
            .clone()
    }

    struct SinkWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for SinkWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Captured warn lines naming `repo_name`, joined back into one string.
    #[cfg(feature = "s3")]
    fn warn_lines_for(repo_name: &str) -> String {
        let raw = log_sink().lock().unwrap().clone();
        String::from_utf8_lossy(&raw)
            .lines()
            .filter(|l| l.contains(repo_name))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// An uncontended write publishes, and what lands is the writer's tree.
    ///
    /// This is the must-not-spuriously-fence negative, so it asserts ONLY the
    /// outcome and the stored bytes, never which precondition header travelled.
    /// Forcing the carried precondition back to `Unconditional` has to leave it
    /// green, or it is a second copy of the fix rather than a guard against it;
    /// the header itself is pinned by
    /// `upload_if_match_with_the_current_etag_publishes_and_sends_the_header`.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn uncontended_write_publishes_the_writers_tree(pool: PgPool) {
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = fenced_store(&mock, &opts, repos.path()).await;
        let owner = "did:key:z6MkFenceUncontended";
        let slug = owner_slug_of(owner);

        // Seed an archive so the acquire takes the download arm, which is the
        // ordinary case: the repo already exists in object storage.
        let seed = TempDir::new().unwrap();
        marked_repo(seed.path(), "seed");
        mock_tigris(&mock)
            .upload(
                &slug,
                "repo",
                seed.path(),
                UploadPrecondition::Unconditional,
            )
            .await
            .expect("seeding the archive");

        let guard = store.acquire_write(owner, "repo").await.expect("acquire");
        std::fs::write(guard.local_path.join("MARKER"), "writer").unwrap();
        guard
            .release(true)
            .await
            .into_result()
            .expect("an uncontended write must publish");

        assert_eq!(
            stored_marker(&mock, &slug, "repo").await,
            "writer",
            "an uncontended write must publish the writer's tree"
        );

        mock.shutdown();
    }

    /// The first write to an empty bucket, the absent-at-acquire path. Nothing
    /// is stored when the lock is taken, so the publish is the one that creates
    /// the key, and the writer's tree is what lands.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn first_write_to_an_empty_bucket_publishes_the_writers_tree(pool: PgPool) {
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = fenced_store(&mock, &opts, repos.path()).await;
        let owner = "did:key:z6MkFenceFirstWrite";
        let slug = owner_slug_of(owner);

        let guard = store.acquire_write(owner, "repo").await.expect("acquire");
        marked_repo(&guard.local_path, "writer");
        guard
            .release(true)
            .await
            .into_result()
            .expect("the first write into an empty key must publish");

        assert_eq!(
            stored_marker(&mock, &slug, "repo").await,
            "writer",
            "the first write must publish the writer's tree into the empty key"
        );

        mock.shutdown();
    }

    /// THE INIT RACE, and the reason the fence needs a supersede-retry at all.
    ///
    /// `init` uploads a freshly created EMPTY repo create-only in the
    /// background. A user who pushes immediately after creating a repo takes
    /// the lock, sees nothing stored, and is fenced create-only too; the
    /// background upload then wins the empty key and the push's publish loses.
    /// A fence with no retry would turn every such push into a refusal.
    ///
    /// The retry is sound because the loss is DEFINITE and this writer still
    /// holds the lock: what landed underneath was published without it, so this
    /// tree supersedes it.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_lost_fence_republishes_once_and_the_writers_tree_wins(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = fenced_store(&mock, &opts, repos.path()).await;
        let owner = "did:key:z6MkFenceInitRace";
        let repo = "fence-init-race-repo";
        let slug = owner_slug_of(owner);

        // Nothing is stored yet, so the acquire records the absent case.
        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        marked_repo(&guard.local_path, "writer");

        // init's create-only background upload lands after that observation.
        let empty = TempDir::new().unwrap();
        marked_repo(empty.path(), "empty-init");
        mock_tigris(&mock)
            .upload(&slug, repo, empty.path(), UploadPrecondition::IfAbsent)
            .await
            .expect("the background init upload wins the empty key");
        let before = mock.put_attempts().len();
        assert_eq!(before, 1, "only the init upload has run so far");

        guard
            .release(true)
            .await
            .into_result()
            .expect("the supersede-retry must leave the release reporting success");

        let attempts = mock.put_attempts();
        assert_eq!(
            attempts.len(),
            before + 2,
            "the release must attempt exactly twice, the fenced publish and one \
             supersede-retry, got {attempts:?}"
        );
        assert_eq!(
            attempts[before].status,
            Some(412),
            "the create-only publish must lose to what landed underneath, got {attempts:?}"
        );
        assert_eq!(
            attempts[before + 1].status,
            Some(200),
            "the supersede-retry must publish, got {attempts:?}"
        );
        assert_eq!(
            stored_marker(&mock, &slug, repo).await,
            "writer",
            "the lock holder's tree must be what is stored after the retry"
        );
        assert!(
            warn_lines_for(repo).contains("republishing"),
            "the fired fence must be visible in the log, got {:?}",
            warn_lines_for(repo)
        );

        mock.shutdown();
    }

    /// Two consecutive definite losses: the retry is bounded at ONE, so the
    /// release refuses instead of escalating, and the refusal reaches the
    /// caller rather than being logged and swallowed.
    ///
    /// The second loss is arranged by replacing the object right after the
    /// re-HEAD answers, so the retry fences on a generation that is already
    /// gone. That is fault injection at the only point where it can be
    /// deterministic; the mock's PUT gate cannot do it, because a parked PUT is
    /// captured rather than evaluated and answers 200.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_second_consecutive_loss_refuses_and_never_attempts_a_third(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = fenced_store(&mock, &opts, repos.path()).await;
        let owner = "did:key:z6MkFenceDoubleLoss";
        let repo = "fence-double-loss-repo";
        let slug = owner_slug_of(owner);

        let seed = TempDir::new().unwrap();
        marked_repo(seed.path(), "seed");
        mock_tigris(&mock)
            .upload(&slug, repo, seed.path(), UploadPrecondition::Unconditional)
            .await
            .expect("seeding the archive");

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        std::fs::write(guard.local_path.join("MARKER"), "writer").unwrap();

        // An unlocked publish lands after the acquire, so the carried fence is
        // already stale before the release runs.
        let orphan = TempDir::new().unwrap();
        marked_repo(orphan.path(), "orphan");
        mock_tigris(&mock)
            .upload(
                &slug,
                repo,
                orphan.path(),
                UploadPrecondition::Unconditional,
            )
            .await
            .expect("an unconditional publish always lands");
        let before = mock.put_attempts().len();
        assert_eq!(before, 2, "the seed and the orphan have run so far");

        // ... and the generation the retry HEADs for moves on before its PUT
        // can use it, so the second attempt loses too.
        mock.roll_generation_after_next_heads(1);
        let local_path = guard.local_path.clone();
        let outcome = guard.release(true).await;

        assert!(
            matches!(outcome, ReleaseOutcome::Fenced),
            "a publish refused twice must be reported to the caller, got {outcome:?}"
        );
        assert!(
            !local_path.exists(),
            "a fenced publish must invalidate the local read cache"
        );
        let attempts = mock.put_attempts();
        assert_eq!(
            attempts.len(),
            before + 2,
            "a release must attempt at most TWO publishes, never a third, got {attempts:?}"
        );
        assert_eq!(
            (attempts[before].status, attempts[before + 1].status),
            (Some(412), Some(412)),
            "both attempts must have been refused by the store, got {attempts:?}"
        );
        let logged = warn_lines_for(repo);
        assert!(
            logged.contains("republishing"),
            "the first loss must log the retry, got {logged:?}"
        );
        assert!(
            logged.contains("refusing the write"),
            "the second loss must log its own distinct refusal, got {logged:?}"
        );

        mock.shutdown();
    }

    /// Driven from the client side at a publishing site: a refused publish must
    /// render as the retryable 503 and never as a success body.
    ///
    /// `create_issue` bumps the author's trust score AFTER releasing the guard,
    /// so an unchanged score is what proves the short-circuit actually precedes
    /// the post-release effects rather than merely being written above them. A
    /// `?` placed after the bump would leave the status assertion green and
    /// this one red.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_fenced_publish_renders_as_503_and_skips_the_post_release_effects(pool: PgPool) {
        use tower::ServiceExt;

        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let owner = "did:key:z6MkFenceHandlerAuthor";
        let repo = "fence-handler-repo";
        let slug = owner_slug_of(owner);

        let mut state = crate::test_support::test_state(pool.clone()).await;
        state.repo_store = fenced_store(&mock, &opts, repos.path()).await;
        let now = chrono::Utc::now();
        state
            .db
            .create_repo(&crate::db::RepoRecord {
                id: uuid::Uuid::new_v4().to_string(),
                name: repo.to_string(),
                owner_did: owner.to_string(),
                description: None,
                is_public: true,
                default_branch: "main".to_string(),
                created_at: now,
                updated_at: now,
                disk_path: format!("/tmp/{repo}"),
                forked_from: None,
                machine_id: None,
            })
            .await
            .expect("seed repo");
        // The trust bump only moves a row that already exists, so the author has
        // to be registered or the observable would be vacuously unchanged.
        state
            .db
            .register_agent(owner, &[])
            .await
            .expect("register the author");
        let score_before = state.db.get_trust_score(owner).await.expect("trust score");

        // A real bare repo, on disk and published, so the acquire refresh has a
        // valid archive to download and the handler's git work succeeds.
        let local = repos.path().join(&slug).join(format!("{repo}.git"));
        store::init_bare(&local).expect("init the bare repo");
        mock_tigris(&mock)
            .upload(&slug, repo, &local, UploadPrecondition::Unconditional)
            .await
            .expect("publish the archive");

        // Move the generation on after BOTH of the handler's HEADs: the one in
        // `acquire_write`, so the fence it carries is stale by the time it
        // publishes, and the one the supersede-retry does, so the retry loses
        // too and the release refuses.
        mock.roll_generation_after_next_heads(2);

        let router = axum::Router::new()
            .route(
                "/api/v1/repos/{owner}/{repo}/issues",
                axum::routing::post(crate::api::issues::create_issue),
            )
            .with_state(state.clone());
        let resp = router
            .oneshot(crate::test_support::signed_request_as(
                owner,
                axum::http::Method::POST,
                &format!("/api/v1/repos/{owner}/{repo}/issues"),
                axum::body::Body::from(r#"{"title":"t","body":"b"}"#),
            ))
            .await
            .unwrap();

        assert_eq!(
            resp.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "a publish the store refused must be a retryable 503, not a success"
        );
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("body");
        let body = String::from_utf8_lossy(&body);
        assert!(
            body.contains("repo_write_fenced"),
            "the 503 must carry its own code so a client can tell it from contention, got {body}"
        );
        assert!(
            !body.contains(repo) && !body.contains(&slug),
            "the body must be fixed and must not name the repo or owner, got {body}"
        );
        assert_eq!(
            state.db.get_trust_score(owner).await.expect("trust score"),
            score_before,
            "the post-release trust bump must not run when the publish was refused"
        );

        mock.shutdown();
    }

    // ── the abandoned writer's late PUT (#279) ─────────────────────────────

    /// A store whose under-lock transfer bound is short, so a parked PUT
    /// actually runs the release past its budget instead of making the test sit
    /// out `fenced_store`'s 30s. The acquire-side refresh shares the bound,
    /// which is fine here: it moves a few KiB against an in-process mock.
    #[cfg(feature = "s3")]
    async fn fenced_store_with_bound(
        mock: &S3Mock,
        opts: &sqlx::postgres::PgConnectOptions,
        repos_dir: &Path,
        bound: std::time::Duration,
    ) -> RepoStore {
        RepoStore::new(
            repos_dir.to_path_buf(),
            Some(RepoArchive::for_testing_s3_endpoint(
                "test-bucket",
                mock.endpoint(),
            )),
            no_reap_pool(opts, 2).await,
            bound,
        )
    }

    /// The statuses of every logged PUT attempt, which is what the
    /// abandoned-writer tests assert their attempt counts on.
    #[cfg(feature = "s3")]
    fn attempt_statuses(mock: &S3Mock) -> Vec<Option<u16>> {
        mock.put_attempts().iter().map(|a| a.status).collect()
    }

    /// THE HEADLINE ARM. An abandoned writer's PUT that lands after a successor
    /// has published must be refused by the store, and the successor's archive
    /// must survive it.
    ///
    /// This is the whole point of the change. Dropping the future of an
    /// in-flight PUT does not cancel the request the server is already
    /// processing, so the advisory lock cannot fence it: A's release returns,
    /// the lock frees, B acquires and publishes, and A's bytes are still on
    /// their way to a store that has already moved on. Only the conditional PUT
    /// decides that race, and it decides it at COMMIT time, not at arrival.
    ///
    /// The mock models that by capturing A's PUT when it arrives and evaluating
    /// it on replay, against the state as of the replay. That is deliberately
    /// not a timing test: a parked handler whose client has gone away is
    /// cancelled with the connection, so a test that waited for it to resume on
    /// its own would be waiting on nothing.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn an_abandoned_writers_late_put_loses_to_the_successor(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let bound = std::time::Duration::from_millis(750);
        let store = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;
        let owner = "did:key:z6MkFenceLatePut";
        let repo = "fence-late-put-repo";
        let slug = owner_slug_of(owner);

        // Seed the key, so A's acquire observes a generation and carries
        // If-Match on it. This is the ordinary case: the repo already exists.
        let seed = TempDir::new().unwrap();
        marked_repo(seed.path(), "seed");
        mock_tigris(&mock)
            .upload(&slug, repo, seed.path(), UploadPrecondition::Unconditional)
            .await
            .expect("seeding the archive");
        let seeded = mock.current_etag().expect("the seed minted an ETag");

        // Writer A takes the lock, writes its tree, and has its publish parked
        // past the transfer bound.
        let guard_a = store.acquire_write(owner, repo).await.expect("A acquires");
        std::fs::write(guard_a.local_path.join("MARKER"), "writer-a").unwrap();
        mock.park_next_put();
        let started = std::time::Instant::now();
        let outcome_a = guard_a.release(true).await;
        assert!(
            started.elapsed() >= bound,
            "A's release must have run out its transfer bound with the PUT in flight"
        );
        // A timeout is UNKNOWABLE rather than failed, so the release frees the
        // lock but must not report durability to the caller. That is exactly why
        // the fence has to live in the store: nothing here knows A's bytes are
        // still coming.
        assert!(
            matches!(outcome_a, ReleaseOutcome::UploadUnknowable),
            "an abandoned publish must report unknowable durability, got {outcome_a:?}"
        );
        assert!(
            outcome_a.into_result().is_err(),
            "unknowable upload must not report success to the caller"
        );

        assert!(
            mock.captured_put().is_some(),
            "A's PUT must have arrived and been captured before the bound elapsed"
        );

        // Writer B acquires the freed lock and publishes for real.
        let b_started = std::time::Instant::now();
        let guard_b = store
            .acquire_write(owner, repo)
            .await
            .expect("B must acquire once A's release frees the lock");
        assert!(
            b_started.elapsed() < std::time::Duration::from_secs(5),
            "B's acquire must be prompt, not blocked behind A's abandoned transfer"
        );
        std::fs::write(guard_b.local_path.join("MARKER"), "writer-b").unwrap();
        guard_b
            .release(true)
            .await
            .into_result()
            .expect("B's publish is the one that must land");
        let after_b = mock.current_etag().expect("B's publish minted an ETag");
        assert_ne!(
            unquote_etag(&after_b),
            unquote_etag(&seeded),
            "B's publish must have moved the generation on"
        );

        // NOW A's bytes reach the store's commit point.
        assert_eq!(
            mock.replay_captured(),
            412,
            "A's late PUT must be refused: the generation it fenced on is gone"
        );
        assert_eq!(
            stored_marker(&mock, &slug, repo).await,
            "writer-b",
            "the successor's archive must survive the abandoned writer's late PUT"
        );
        assert_eq!(
            mock.current_etag().as_deref().map(unquote_etag),
            Some(unquote_etag(&after_b)),
            "a refused PUT must not rotate the generation either"
        );

        // Seed, A's parked PUT, B's publish, the deliberate replay. A never
        // attempted a second PUT of its own: the timeout arm takes no
        // compensating action precisely because the outcome is unknowable.
        assert_eq!(
            attempt_statuses(&mock),
            vec![Some(200), None, Some(200), Some(412)],
            "got {:?}",
            mock.put_attempts()
        );

        // The header detail comes LAST on purpose. Asserting it up front would
        // make a lost fence red here, on a wire-format check, rather than on the
        // outcome above, and the outcome is what this test is for.
        let captured = mock.captured_put().expect("A's PUT was captured");
        assert_eq!(
            captured.if_match.as_deref().map(unquote_etag),
            Some(unquote_etag(&seeded)),
            "A's in-flight PUT must carry the generation it observed under the lock"
        );
        assert_eq!(captured.if_none_match, None);

        mock.open_gate();
        mock.shutdown();
    }

    /// The create-only arm of the same race, and the one whose real-world
    /// failure mode is SILENT: an ignored If-None-Match just returns 200, so a
    /// publish that should have been fenced lands with no error anywhere.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn an_abandoned_writers_late_create_only_put_loses_to_the_successor(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let bound = std::time::Duration::from_millis(750);
        let store = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;
        let owner = "did:key:z6MkFenceLateCreate";
        let repo = "fence-late-create-repo";
        let slug = owner_slug_of(owner);

        // Nothing stored, so A's acquire records the absent case and is fenced
        // create-only.
        let guard_a = store.acquire_write(owner, repo).await.expect("A acquires");
        marked_repo(&guard_a.local_path, "writer-a");
        mock.park_next_put();
        let outcome_a = guard_a.release(true).await;
        assert!(
            matches!(outcome_a, ReleaseOutcome::UploadUnknowable),
            "an abandoned publish must report unknowable durability, got {outcome_a:?}"
        );

        assert!(
            mock.captured_put().is_some(),
            "A's PUT must have arrived and been captured before the bound elapsed"
        );

        // A's local tree is fenced. B runs on another node with an independent
        // cache but the same advisory lock and object-store key.
        let other_repos = TempDir::new().unwrap();
        let other_store = fenced_store_with_bound(&mock, &opts, other_repos.path(), bound).await;
        let guard_b = other_store
            .acquire_write(owner, repo)
            .await
            .expect("B must acquire once A's release frees the lock");
        marked_repo(&guard_b.local_path, "writer-b");
        guard_b
            .release(true)
            .await
            .into_result()
            .expect("B's create must land");

        assert_eq!(
            mock.replay_captured(),
            412,
            "A's late create-only PUT must be refused now that the key exists"
        );
        assert_eq!(
            stored_marker(&mock, &slug, repo).await,
            "writer-b",
            "the successor's archive must survive the abandoned create-only PUT"
        );
        assert_eq!(
            attempt_statuses(&mock),
            vec![None, Some(200), Some(412)],
            "got {:?}",
            mock.put_attempts()
        );

        // Last, for the same reason as the If-Match arm: the outcome is the
        // claim, the header is the detail.
        let captured = mock.captured_put().expect("A's PUT was captured");
        assert_eq!(
            captured.if_none_match.as_deref(),
            Some("*"),
            "A's in-flight PUT must carry the create-only fence it observed"
        );
        assert_eq!(captured.if_match, None);

        mock.open_gate();
        mock.shutdown();
    }

    /// THE CONTROL, and it is what makes the two arms above attributable.
    ///
    /// Same abandonment, same replay, but no successor publishes in between, so
    /// the generation A fenced on is still current when its bytes commit and
    /// the PUT must LAND. Without this, a green headline test would prove only
    /// that replays are rejected, not that STALENESS is what rejects them.
    ///
    /// It must therefore stay green when the carried precondition is forced
    /// back to `Unconditional`: it asserts an outcome the fence does not
    /// change, which is the whole reason it can attribute the others' red.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn an_abandoned_put_still_on_the_current_generation_lands(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let bound = std::time::Duration::from_millis(750);
        let store = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;
        let owner = "did:key:z6MkFenceControl";
        let repo = "fence-control-repo";
        let slug = owner_slug_of(owner);

        let seed = TempDir::new().unwrap();
        marked_repo(seed.path(), "seed");
        mock_tigris(&mock)
            .upload(&slug, repo, seed.path(), UploadPrecondition::Unconditional)
            .await
            .expect("seeding the archive");

        let guard_a = store.acquire_write(owner, repo).await.expect("A acquires");
        std::fs::write(guard_a.local_path.join("MARKER"), "writer-a").unwrap();
        mock.park_next_put();
        let outcome_a = guard_a.release(true).await;
        assert!(
            matches!(outcome_a, ReleaseOutcome::UploadUnknowable),
            "an abandoned publish must report unknowable durability, got {outcome_a:?}"
        );

        assert_eq!(
            mock.replay_captured(),
            200,
            "with nothing published in between, the abandoned PUT is still current \
             and must be accepted"
        );
        assert_eq!(
            stored_marker(&mock, &slug, repo).await,
            "writer-a",
            "the accepted late PUT must be what is stored"
        );
        assert_eq!(
            attempt_statuses(&mock),
            vec![Some(200), None, Some(200)],
            "got {:?}",
            mock.put_attempts()
        );

        mock.open_gate();
        mock.shutdown();
    }

    // ── attempt identity and publication stage (#285) ──────────────────────

    /// The mock has to MODEL attempt metadata or every reconciliation test below
    /// is vacuous: a HEAD that never echoes what the PUT stamped would make
    /// `attempt_landed` answer `false` unconditionally and the fix would look
    /// like it worked by doing nothing.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn mock_round_trips_the_attempt_metadata_a_put_stamped() {
        let mock = S3Mock::start().await;
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", mock.endpoint());

        let dir = payload_dir("stamped");
        let attempt = PublishAttemptId::new();
        let receipt = client
            .upload_tracked(
                "owner",
                "repo",
                dir.path(),
                UploadPrecondition::IfAbsent,
                attempt.clone(),
                None,
            )
            .await
            .expect("the create must publish");
        assert_eq!(receipt.attempt, attempt);
        assert!(
            receipt.etag.is_some(),
            "an acknowledged PUT carries the generation it minted"
        );
        assert_eq!(mock.stored_attempt().as_deref(), Some(attempt.as_str()));

        let stored = client
            .head_generation("owner", "repo")
            .await
            .expect("HEAD")
            .expect("an object is stored");
        assert!(
            stored.belongs_to(&attempt),
            "HEAD must report the attempt the PUT stamped, got {stored:?}"
        );
        assert!(
            !stored.belongs_to(&PublishAttemptId::new()),
            "a different attempt must not match"
        );
        assert!(client
            .attempt_landed("owner", "repo", &attempt)
            .await
            .expect("reconcile"));

        mock.shutdown();
    }

    /// P2 FINDING 4, THE HEADLINE. A server that accepts the COMPLETE conditional
    /// PUT, commits it, and then loses or corrupts the response before the SDK
    /// can return success.
    ///
    /// Classifying that as a definite failure is what made fork creation drop its
    /// only local clone and skip the DB insert for a write that HAD landed, after
    /// which every retry saw the orphan object under `If-None-Match: *` and
    /// returned `RepoExists` — the fork name unusable until an operator cleaned
    /// up. The outcome must be ambiguous, and it must be RECONCILABLE: the
    /// attempt id travelled with the bytes, so the client can ask the store what
    /// it holds.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn a_put_that_commits_and_loses_its_response_is_ambiguous_and_reconcilable() {
        let mock = S3Mock::start().await;
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", mock.endpoint());

        let dir = payload_dir("committed-but-unreported");
        let attempt = PublishAttemptId::new();
        mock.commit_then_lose_next_put_response();
        let stage = PublishStageCell::new();
        let err = client
            .upload_tracked(
                "owner",
                "repo",
                dir.path(),
                UploadPrecondition::IfAbsent,
                attempt.clone(),
                Some(&stage),
            )
            .await
            .expect_err("the client never saw a success response");

        assert!(
            matches!(err, UploadError::Ambiguous { .. }),
            "a lost response is not proof of failure, got {err:?}"
        );
        assert!(
            !err.proves_not_published(),
            "compensating this would delete a write that landed"
        );
        assert_eq!(
            stage.get(),
            PublishStage::Ambiguous {
                attempt: attempt.clone()
            },
            "the stage must record the attempt whose fate is unresolved"
        );

        // The write IS durable, and the attempt id is what proves it.
        assert!(
            client
                .attempt_landed("owner", "repo", &attempt)
                .await
                .expect("reconcile"),
            "the store committed this attempt's bytes, so reconciliation must recover it"
        );
        assert_eq!(mock.stored_attempt().as_deref(), Some(attempt.as_str()));

        mock.shutdown();
    }

    /// The other half of "closes or corrupts": a peer that reads the whole
    /// request and then drops the socket without answering at all. There is no
    /// HTTP status to classify on, so the SdkError variant is all there is — and
    /// only a construction failure proves the request never left.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn a_closed_response_with_no_http_status_is_ambiguous() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    // Consume what the client sends — the request IS delivered —
                    // then hang up without a response.
                    let mut buf = vec![0u8; 64 * 1024];
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(250),
                        sock.read(&mut buf),
                    )
                    .await;
                    drop(sock);
                });
            }
        });

        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint);
        let dir = payload_dir("no-answer");
        let err = client
            .upload("owner", "repo", dir.path(), UploadPrecondition::IfAbsent)
            .await
            .expect_err("a dropped connection must not read as success");
        assert!(
            matches!(err, UploadError::Ambiguous { .. }),
            "a request delivered with no response read must stay ambiguous, got {err:?}"
        );
        assert!(!err.proves_not_published());

        server.abort();
    }

    /// The conditional delete must be atomic, not merely narrowed. A successor
    /// publishing between the ownership HEAD and the DELETE is the exact race a
    /// "look it up again first" guard leaves open, and `roll_generation_after_
    /// next_heads` is the seam that sits in that window deterministically.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn a_generation_that_moves_between_the_head_and_the_delete_is_not_deleted() {
        let mock = S3Mock::start().await;
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", mock.endpoint());
        let attempt = PublishAttemptId::new();

        mock_put_as(
            &mock_s3_client(mock.endpoint()),
            b"ours",
            None,
            None,
            Some(attempt.as_str()),
        )
        .await
        .expect("seed this attempt's object");

        // The ownership HEAD sees our attempt and our ETag; the store then moves
        // on before the DELETE fenced on that ETag arrives.
        mock.roll_generation_after_next_heads(1);
        let outcome = client
            .delete_if_attempt_matches("owner", "repo", &attempt)
            .await
            .expect("a refused conditional delete is an outcome, not an error");
        assert_eq!(
            outcome,
            AttemptDelete::NotOurs,
            "a delete whose generation moved under it must be refused, not retried blind"
        );
        assert_eq!(mock.deletes(), 0, "nothing may have been deleted");
        assert!(mock.object().is_some(), "the object must survive");

        mock.shutdown();
    }

    /// The must-do direction: an attempt's OWN orphan is still cleanable, or a
    /// failed fork would tombstone its name forever.
    #[cfg(feature = "s3")]
    #[tokio::test]
    async fn an_attempts_own_object_is_deleted_and_a_foreign_one_is_not() {
        let mock = S3Mock::start().await;
        let client = RepoArchive::for_testing_s3_endpoint("test-bucket", mock.endpoint());
        let mine = PublishAttemptId::new();
        let theirs = PublishAttemptId::new();

        assert_eq!(
            client
                .delete_if_attempt_matches("owner", "repo", &mine)
                .await
                .expect("delete"),
            AttemptDelete::Absent,
            "an empty key is nothing to clean up"
        );

        mock_put_as(
            &mock_s3_client(mock.endpoint()),
            b"theirs",
            None,
            None,
            Some(theirs.as_str()),
        )
        .await
        .expect("seed a foreign object");
        assert_eq!(
            client
                .delete_if_attempt_matches("owner", "repo", &mine)
                .await
                .expect("delete"),
            AttemptDelete::NotOurs
        );
        assert!(mock.object().is_some(), "a foreign object must survive");

        mock_put_as(
            &mock_s3_client(mock.endpoint()),
            b"mine",
            None,
            None,
            Some(mine.as_str()),
        )
        .await
        .expect("replace it with ours");
        assert_eq!(
            client
                .delete_if_attempt_matches("owner", "repo", &mine)
                .await
                .expect("delete"),
            AttemptDelete::Deleted
        );
        assert!(mock.object().is_none(), "our own orphan must be removable");

        mock.shutdown();
    }

    /// P2 FINDING 4, the fork path. `release_after_write` is fork creation's
    /// publish, and a lost response there must reach the handler as ambiguous so
    /// it can recover the committed attempt instead of dropping its clone.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn fork_publish_that_loses_its_response_stays_recoverable(pool: PgPool) {
        let mock = S3Mock::start().await;
        let tmp = TempDir::new().unwrap();
        let repos_dir = tmp.path().join("repos");
        let local = repos_dir.join("owner").join("repo.git");
        std::fs::create_dir_all(local.parent().unwrap()).unwrap();
        store::init_bare(&local).expect("a bare repo to upload");

        let store = RepoStore::new(
            repos_dir,
            Some(mock_tigris(&mock)),
            pool.clone(),
            Duration::from_secs(30),
        );
        let attempt = PublishAttemptId::new();
        mock.commit_then_lose_next_put_response();
        let err = store
            .release_after_write("owner", "repo", &attempt)
            .await
            .expect_err("the client saw no success");
        assert!(
            !err.proves_not_published(),
            "the fork must not treat a lost response as licence to delete its clone, got {err:?}"
        );
        assert!(
            store
                .fork_attempt_landed("owner", "repo", &attempt)
                .await
                .expect("reconcile"),
            "the archive IS published under this attempt, so the fork must be recoverable \
             rather than fenced behind its own orphan"
        );

        mock.shutdown();
    }

    /// P1 FINDING 3, the object half, driven through the REAL recovery path.
    ///
    /// The interleaving: the background recovery observed no row for this fork
    /// name (the DB below has none), a successor then committed and published
    /// under that name, and only afterwards did the recovery resume its cleanup.
    /// Before the attempt guard, that cleanup deleted the successor's archive and
    /// directory after the successor had already answered 201.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn fork_recovery_resuming_after_a_successor_deletes_neither_object_nor_path(
        pool: PgPool,
    ) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let tmp = TempDir::new().unwrap();
        let repos_dir = tmp.path().join("repos");
        let store = RepoStore::new(
            repos_dir.clone(),
            Some(mock_tigris(&mock)),
            pool.clone(),
            Duration::from_secs(30),
        );

        let failed = PublishAttemptId::new();
        let successor = PublishAttemptId::new();

        // The successor owns both resources by the time cleanup resumes.
        mock_put_as(
            &mock_s3_client(mock.endpoint()),
            b"successor-archive",
            None,
            None,
            Some(successor.as_str()),
        )
        .await
        .expect("the successor published");
        let disk_path = repos_dir.join("owner").join("repo.git");
        std::fs::create_dir_all(&disk_path).unwrap();
        std::fs::write(disk_path.join("HEAD"), b"successor").unwrap();
        claim_fork_disk_path(&disk_path, &successor).unwrap();

        // The failed attempt resumes its compensation.
        store
            .compensate_fork_archive("owner", "repo", &disk_path, &failed)
            .await;

        assert_eq!(
            mock.deletes(),
            0,
            "a failed attempt must not delete the successor's archive"
        );
        assert_eq!(
            mock.stored_attempt().as_deref(),
            Some(successor.as_str()),
            "the successor's object must still be what is stored"
        );
        assert!(
            disk_path.exists(),
            "a failed attempt must not delete the successor's repository directory"
        );
        assert_eq!(
            std::fs::read_to_string(disk_path.join("HEAD")).unwrap(),
            "successor"
        );

        mock.shutdown();
    }

    /// The must-do direction of the same guard: an attempt that still owns both
    /// resources must be able to clean up after itself, or a failed fork leaves
    /// an orphan that fences its own name.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn fork_compensation_removes_what_this_attempt_still_owns(pool: PgPool) {
        let mock = S3Mock::start().await;
        let tmp = TempDir::new().unwrap();
        let repos_dir = tmp.path().join("repos");
        let store = RepoStore::new(
            repos_dir.clone(),
            Some(mock_tigris(&mock)),
            pool.clone(),
            Duration::from_secs(30),
        );

        let attempt = PublishAttemptId::new();
        mock_put_as(
            &mock_s3_client(mock.endpoint()),
            b"my-orphan",
            None,
            None,
            Some(attempt.as_str()),
        )
        .await
        .expect("this attempt published");
        let disk_path = repos_dir.join("owner").join("repo.git");
        std::fs::create_dir_all(&disk_path).unwrap();
        claim_fork_disk_path(&disk_path, &attempt).unwrap();

        store
            .compensate_fork_archive("owner", "repo", &disk_path, &attempt)
            .await;

        assert!(
            mock.object().is_none(),
            "this attempt's orphan must be gone"
        );
        assert!(!disk_path.exists(), "this attempt's clone must be gone");

        mock.shutdown();
    }

    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn lazy_backfill_waits_for_the_writer_before_archiving(pool: PgPool) {
        let mock = S3Mock::start().await;
        let repos = TempDir::new().unwrap();
        let store = RepoStore::for_testing_with_tigris(
            repos.path().to_path_buf(),
            pool,
            mock_tigris(&mock),
        );
        let owner = "did:key:z6MkBackfillWait";
        let repo = "repo";
        let writer = store.acquire_write(owner, repo).await.expect("writer lock");
        marked_repo(&writer.local_path, "mid-write");

        store.acquire(owner, repo).await.expect("local read");
        let published_during_write = tokio::time::timeout(Duration::from_secs(1), async {
            while mock.object().is_none() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .is_ok();
        std::fs::write(writer.local_path.join("MARKER"), "finished").unwrap();
        writer.release(false).await.into_result().unwrap();

        assert!(
            !published_during_write,
            "backfill published while the writer held the lock"
        );
        wait_until(|| mock.object().is_some(), "backfill publication").await;
        assert_eq!(
            stored_marker(&mock, &owner_slug_of(owner), repo).await,
            "finished"
        );
        mock.shutdown();
    }

    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn lazy_backfill_holds_the_lock_only_through_archive_capture(pool: PgPool) {
        let mock = S3Mock::start().await;
        let repos = TempDir::new().unwrap();
        let gate = Arc::new(crate::storage::archive::BlockingGate::shut());
        let store = RepoStore::for_testing_with_tigris(
            repos.path().to_path_buf(),
            pool,
            mock_tigris(&mock).with_compress_gate(gate.clone()),
        );
        let owner = "did:key:z6MkBackfillCapture";
        let repo = "repo";
        let (slug, local_path) = store.local_path(owner, repo).unwrap();
        marked_repo(&local_path, "legacy");
        mock.park_next_put();
        store.acquire(owner, repo).await.expect("local read");

        let entered = tokio::time::timeout(RELEASE_POLL_DEADLINE, gate.wait_until_entered()).await;
        let during_capture = if entered.is_ok() {
            store.try_lock_repo(owner, repo).await
        } else {
            Ok(None)
        };
        gate.open();
        entered.expect("backfill began compressing");
        assert!(
            during_capture.unwrap().is_none(),
            "backfill compressed without the writer lock"
        );

        wait_until(|| mock.captured_put().is_some(), "parked backfill PUT").await;
        let writer = store
            .try_lock_repo(owner, repo)
            .await
            .unwrap()
            .expect("lock released before PUT");
        std::fs::write(local_path.join("MARKER"), "new writer").unwrap();
        mock_tigris(&mock)
            .upload(&slug, repo, &local_path, UploadPrecondition::IfAbsent)
            .await
            .expect("writer publishes first");
        writer.release().await;

        assert_eq!(
            mock.captured_put().unwrap().if_none_match.as_deref(),
            Some("*")
        );
        assert_eq!(mock.replay_captured(), 412);
        assert_eq!(stored_marker(&mock, &slug, repo).await, "new writer");
        mock.open_gate();
        mock.shutdown();
    }

    // ── the quarantined generation (#285 finding 2) ────────────────────────

    /// A store whose Tigris compression parks on `gate`, so a publish can be
    /// stalled at `PublishStage::PreparingArchive` — the window in which no
    /// request has been constructed, let alone sent.
    #[cfg(feature = "s3")]
    async fn compression_gated_store(
        mock: &S3Mock,
        opts: &sqlx::postgres::PgConnectOptions,
        repos_dir: &Path,
        bound: std::time::Duration,
        gate: Arc<crate::storage::archive::BlockingGate>,
    ) -> RepoStore {
        RepoStore::new(
            repos_dir.to_path_buf(),
            Some(mock_tigris(mock).with_compress_gate(gate)),
            no_reap_pool(opts, 2).await,
            bound,
        )
    }

    /// P1 FINDING 1, at the release boundary. A publish whose bound expires while
    /// the archive is still being COMPRESSED never constructed a request, so it
    /// is a definite non-publication — not the unknowable in-flight PUT the
    /// timeout arm used to report for every stall alike.
    ///
    /// The observable is the mock's PUT log: zero attempts. That is what
    /// distinguishes this from the parked-PUT tests above, where exactly one
    /// request arrived.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_bound_that_expires_before_dispatch_is_a_definite_failure(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let gate = Arc::new(crate::storage::archive::BlockingGate::shut());
        let owner = "did:key:z6MkStageCompress";
        let repo = "stage-compress-repo";

        // The acquire-side refresh must run BEFORE the gate closes: it does no
        // compression of its own, but the store is shared and holding the gate
        // early would prove nothing about the release.
        let store = compression_gated_store(
            &mock,
            &opts,
            repos.path(),
            std::time::Duration::from_millis(600),
            Arc::clone(&gate),
        )
        .await;
        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        marked_repo(&guard.local_path, "writer");
        let local_path = guard.local_path.clone();

        let outcome = guard.release(true).await;

        assert!(
            matches!(outcome, ReleaseOutcome::UploadFailed),
            "a bound that expired before any PUT was dispatched is a DEFINITE failure, \
             got {outcome:?}"
        );
        assert!(
            mock.put_attempts().is_empty(),
            "no request may have reached the store, got {:?}",
            mock.put_attempts()
        );
        assert!(
            !local_path.exists(),
            "a definite non-publication must invalidate the local write cache; only an \
             unresolved dispatch may leave the tree in place"
        );
        assert!(
            warn_lines_for(repo).contains("before any PUT was dispatched"),
            "the distinct verdict must be visible in the log, got {:?}",
            warn_lines_for(repo)
        );

        // Let the parked blocking thread finish so it is not stranded.
        gate.open();
        mock.shutdown();
    }

    /// P1 FINDING 2. A bounded release whose PUT is in flight leaves the writer's
    /// tree at the ORDINARY live path with no confirmed generation behind it. The
    /// writer gets its 503 — and then a same-node read must not hand that tree
    /// out as an ordinary successful read.
    ///
    /// Deleting the tree is deliberately not the fix and is asserted against: the
    /// PUT may have landed, and this can be the only local copy of it.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn an_unresolved_publish_quarantines_the_tree_and_a_later_read_refuses(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let bound = std::time::Duration::from_millis(750);
        let store = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;
        let owner = "did:key:z6MkQuarantineRead";
        let repo = "quarantine-read-repo";
        let slug = owner_slug_of(owner);

        let seed = TempDir::new().unwrap();
        marked_repo(seed.path(), "seed");
        mock_tigris(&mock)
            .upload(&slug, repo, seed.path(), UploadPrecondition::Unconditional)
            .await
            .expect("seeding the archive");

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        std::fs::write(guard.local_path.join("MARKER"), "unresolved").unwrap();
        let local_path = guard.local_path.clone();
        mock.park_next_put();
        let outcome = guard.release(true).await;

        assert!(
            matches!(outcome, ReleaseOutcome::UploadUnknowable),
            "the PUT was consumed and left unresolved, got {outcome:?}"
        );
        assert!(
            outcome.into_result().is_err(),
            "the writer must get a retryable refusal, not a 2xx"
        );
        assert!(
            local_path.exists(),
            "the tree must NOT be deleted: the PUT may have landed and this could be the \
             only local copy"
        );

        // THE READ. Pre-fix this returned the live path on filesystem existence
        // alone and served the unresolved refs indefinitely.
        let read = store.acquire(owner, repo).await;
        let err = read.expect_err("an unconfirmed tree must not be served as an ordinary read");
        assert!(
            err.downcast_ref::<RepoUnavailable>().is_some(),
            "the refusal must be the retryable one, got {err:#}"
        );
        assert!(
            local_path.exists(),
            "refusing must not delete the tree either"
        );

        mock.open_gate();
        mock.shutdown();
    }

    /// Leave the tree the way a killed process does: no `Drop`, its database
    /// session gone, and a marker written by a process that is not this one.
    #[cfg(feature = "s3")]
    async fn kill_writer(guard: RepoWriteGuard, pool: &PgPool) {
        let live = guard.local_path.to_path_buf();
        std::mem::forget(guard);
        sqlx::query(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE datname = current_database() AND pid <> pg_backend_pid()",
        )
        .execute(pool)
        .await
        .unwrap();
        let sidecar = quarantine_path(&live).unwrap();
        if let Ok(body) = std::fs::read(&sidecar) {
            let mut marker: QuarantineMarker = serde_json::from_slice(&body).unwrap();
            assert_eq!(marker.writer.as_deref(), Some(this_process()));
            marker.writer = Some("a process that is gone".into());
            std::fs::write(&sidecar, serde_json::to_vec(&marker).unwrap()).unwrap();
        }
    }

    /// A process killed after git moved the refs and before the upload leaves
    /// refs nobody published. The next process must serve the stored archive.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_write_killed_before_its_upload_is_not_served(pool: PgPool) {
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let bound = std::time::Duration::from_secs(5);
        let owner = "did:key:z6MkKilledWriter";
        let repo = "killed-writer-repo";
        let seed = TempDir::new().unwrap();
        marked_repo(seed.path(), "seed");
        mock_tigris(&mock)
            .upload(
                &owner_slug_of(owner),
                repo,
                seed.path(),
                UploadPrecondition::Unconditional,
            )
            .await
            .expect("seeding the archive");

        let store = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;
        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        let live = guard.path().to_path_buf();
        std::fs::write(live.join("MARKER"), "unpublished").unwrap();
        assert_eq!(
            store.acquire(owner, repo).await.expect("read mid-write"),
            live,
            "a running write must not refuse this process's own reads"
        );
        kill_writer(guard, &pool).await;

        let restarted = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;
        assert!(
            live_tree_publish_unresolved(&live),
            "readers that only check the path must refuse the tree too"
        );
        let served = restarted.acquire(owner, repo).await.expect("read");
        assert_eq!(
            std::fs::read_to_string(served.join("MARKER")).unwrap(),
            "seed"
        );
        assert!(!quarantine_path(&live).unwrap().exists());
        mock.shutdown();
    }

    /// With nothing in object storage the local tree is the only copy, so a
    /// killed write must not take the repo offline.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_killed_write_with_no_stored_archive_stays_readable(pool: PgPool) {
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let bound = std::time::Duration::from_secs(5);
        let (owner, repo) = ("did:key:z6MkKilledFirst", "killed-first-repo");
        let store = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;
        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        marked_repo(guard.path(), "only copy");
        kill_writer(guard, &pool).await;

        let restarted = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;
        let served = restarted.acquire(owner, repo).await.expect("read");
        assert_eq!(
            std::fs::read_to_string(served.join("MARKER")).unwrap(),
            "only copy"
        );
        mock.shutdown();
    }

    /// Every ordinary end of a write leaves no start marker: published, failed,
    /// and dropped before the tree was touched. A write dropped after it took
    /// the tree leaves the quarantine instead, for this process as well.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_finished_write_removes_its_start_marker(pool: PgPool) {
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let bound = std::time::Duration::from_secs(5);
        let (owner, repo) = ("did:key:z6MkFinishedWriter", "finished-writer-repo");
        let seed = TempDir::new().unwrap();
        marked_repo(seed.path(), "seed");
        mock_tigris(&mock)
            .upload(
                &owner_slug_of(owner),
                repo,
                seed.path(),
                UploadPrecondition::Unconditional,
            )
            .await
            .expect("seeding the archive");
        let store = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;

        for success in [true, false] {
            let guard = store.acquire_write(owner, repo).await.expect("acquire");
            let sidecar = quarantine_path(guard.path()).unwrap();
            assert!(sidecar.exists(), "marked while the write runs");
            guard.release(success).await.into_result().unwrap();
            assert!(!sidecar.exists(), "release({success}) left the marker");
        }

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        let live = guard.local_path.to_path_buf();
        drop(guard);
        assert!(!quarantine_path(&live).unwrap().exists());

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        let _ = guard.path();
        drop(guard);
        assert!(live_tree_publish_unresolved(&live));
        mock.shutdown();
    }

    /// A quarantine that could not be written over the start marker is held in
    /// memory, and the start marker must not hide it.
    #[test]
    fn a_start_marker_does_not_hide_an_unwritten_quarantine() {
        let dir = TempDir::new().unwrap();
        let live = dir.path().join("repo.git");
        mark_write_started(&live).unwrap();
        assert!(!live_tree_publish_unresolved(&live));
        let sidecar = quarantine_path(&live).unwrap();
        unwritten_quarantines().lock().unwrap().insert(
            sidecar,
            QuarantineMarker {
                attempt: None,
                at: chrono::Utc::now(),
                writer: None,
            },
        );
        assert!(live_tree_publish_unresolved(&live));
        clear_quarantine(&live, "repo");
        assert!(!live_tree_publish_unresolved(&live));
    }

    /// The release valve, and what keeps the quarantine from being a permanent
    /// outage: once the abandoned PUT actually commits, the stored object carries
    /// THIS attempt's id, reconciliation says so, and the read is served.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_quarantined_tree_is_served_once_the_store_confirms_the_attempt(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let bound = std::time::Duration::from_millis(750);
        let store = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;
        let owner = "did:key:z6MkQuarantineLift";
        let repo = "quarantine-lift-repo";

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        marked_repo(&guard.local_path, "unresolved");
        let local_path = guard.local_path.clone();
        mock.park_next_put();
        assert!(matches!(
            guard.release(true).await,
            ReleaseOutcome::UploadUnknowable
        ));
        assert!(
            store.acquire(owner, repo).await.is_err(),
            "refused while unresolved"
        );

        // The abandoned PUT reaches the store's commit point and lands.
        assert_eq!(mock.replay_captured(), 200);

        // A matching HEAD must not clear a marker while a writer owns the key.
        let lock = store
            .try_lock_repo(owner, repo)
            .await
            .unwrap()
            .expect("lock must be free after the timed-out PUT");
        let err = store.acquire(owner, repo).await.unwrap_err();
        assert!(err.is::<RepoUnavailable>(), "{err:#}");
        assert!(live_tree_publish_unresolved(&local_path));
        lock.release().await;

        let served = store
            .acquire(owner, repo)
            .await
            .expect("a confirmed attempt must lift the quarantine");
        assert_eq!(served, local_path.as_path());
        assert!(
            store.acquire(owner, repo).await.is_ok(),
            "the marker must have been cleared, not re-evaluated on every read"
        );

        mock.open_gate();
        mock.shutdown();
    }

    /// THE CONTROL. An ordinary confirmed write must leave no quarantine behind,
    /// or every read after every push would refuse. It asserts an outcome the
    /// quarantine does not change, which is what lets the two tests above
    /// attribute their red.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_confirmed_publish_leaves_the_tree_readable(pool: PgPool) {
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = fenced_store(&mock, &opts, repos.path()).await;
        let owner = "did:key:z6MkQuarantineControl";
        let repo = "quarantine-control-repo";

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        marked_repo(&guard.local_path, "clean");
        guard
            .release(true)
            .await
            .into_result()
            .expect("an uncontended publish lands");

        store
            .acquire(owner, repo)
            .await
            .expect("a confirmed write must be readable with no reconciliation at all");

        mock.shutdown();
    }

    /// P2 FINDING 4, at a GUARDED WRITE. The review names this arm explicitly:
    /// "guarded issue/push writes also take definite-failure cache and
    /// compensation paths despite not knowing whether their generation landed."
    ///
    /// The store here accepts the complete PUT, commits it, and then loses the
    /// response. Pre-fix that arrived as `UploadError::Other`, which `release`
    /// read as `UploadFailed` and answered by deleting the local tree and running
    /// the caller's compensator (`create_issue` deletes the issue ref it just
    /// wrote) — undoing a write that IS durable in object storage, so the next
    /// reader downloads an archive containing the "undone" work.
    ///
    /// The correct outcome is a retryable refusal with the tree kept and
    /// quarantined, and — because the attempt id travelled with the bytes — a
    /// later read that RECONCILES and is served.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_guarded_write_whose_response_is_lost_is_not_compensated(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = fenced_store(&mock, &opts, repos.path()).await;
        let owner = "did:key:z6MkLostResponseWrite";
        let repo = "lost-response-repo";

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        marked_repo(&guard.local_path, "writer");
        let local_path = guard.local_path.clone();

        let compensated = Arc::new(std::sync::atomic::AtomicBool::new(false));
        mock.commit_then_lose_next_put_response();
        let outcome = {
            let compensated = Arc::clone(&compensated);
            guard
                .release_compensating(true, move |_path| {
                    compensated.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok(())
                })
                .await
        };

        assert!(
            matches!(outcome, ReleaseOutcome::UploadUnknowable),
            "a lost response is not a definite failure, got {outcome:?}"
        );
        assert!(
            outcome.into_result().is_err(),
            "the writer still must not be told it succeeded"
        );
        assert!(
            !compensated.load(std::sync::atomic::Ordering::SeqCst),
            "RED: the caller's undo ran for a write that IS published — create_issue would \
             have deleted the issue ref that other nodes will fetch"
        );
        assert!(
            local_path.exists(),
            "RED: the local tree was invalidated for a write that landed"
        );

        // ...and because the attempt travelled with the bytes, the quarantine is
        // answerable rather than a standing outage.
        store
            .acquire(owner, repo)
            .await
            .expect("the committed attempt must reconcile and be served");

        mock.shutdown();
    }

    /// A write that follows an unresolved one heals the path: the under-lock
    /// refresh replaces the tree with the stored generation, so the quarantine it
    /// inherited is answered rather than carried forever.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn the_next_write_clears_an_inherited_quarantine(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let bound = std::time::Duration::from_millis(750);
        let store = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;
        let owner = "did:key:z6MkQuarantineHeal";
        let repo = "quarantine-heal-repo";
        let slug = owner_slug_of(owner);

        let seed = TempDir::new().unwrap();
        marked_repo(seed.path(), "seed");
        mock_tigris(&mock)
            .upload(&slug, repo, seed.path(), UploadPrecondition::Unconditional)
            .await
            .expect("seeding the archive");

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        std::fs::write(guard.local_path.join("MARKER"), "unresolved").unwrap();
        mock.park_next_put();
        assert!(matches!(
            guard.release(true).await,
            ReleaseOutcome::UploadUnknowable
        ));
        assert!(store.acquire(owner, repo).await.is_err());

        // A successor takes the freed lock; its refresh downloads the confirmed
        // archive over the quarantined tree.
        let successor = store.acquire_write(owner, repo).await.expect("successor");
        std::fs::write(successor.local_path.join("MARKER"), "successor").unwrap();
        successor
            .release(true)
            .await
            .into_result()
            .expect("the successor publishes");

        store
            .acquire(owner, repo)
            .await
            .expect("the healed path must read normally again");

        mock.open_gate();
        mock.shutdown();
    }

    // ── fork creation through the handler (#285 findings 3 and 4) ──────────

    /// A state whose repo store publishes to `mock`, plus a PUBLIC source repo
    /// that is already on disk and already in object storage — so the fork's own
    /// create-only PUT is the first and only PUT the handler makes, and a
    /// one-shot response-loss flag can be aimed at it.
    #[cfg(feature = "s3")]
    async fn fork_state(
        mock: &S3Mock,
        pool: &PgPool,
        repos_dir: &Path,
        source_owner: &str,
        source_name: &str,
    ) -> crate::state::AppState {
        let opts = (*pool.connect_options()).clone();
        let mut state = crate::test_support::test_state(pool.clone()).await;
        state.repo_store = fenced_store(mock, &opts, repos_dir).await;
        // `fork_repo` derives the clone's destination from `config.repos_dir`,
        // not from the store, so the two have to agree or the validated join
        // rejects the default (relative) config path.
        let mut config = (*state.config).clone();
        config.repos_dir = repos_dir.to_path_buf();
        state.config = Arc::new(config);

        let now = chrono::Utc::now();
        state
            .db
            .create_repo(&crate::db::RepoRecord {
                id: uuid::Uuid::new_v4().to_string(),
                name: source_name.to_string(),
                owner_did: source_owner.to_string(),
                description: None,
                is_public: true,
                default_branch: "main".to_string(),
                created_at: now,
                updated_at: now,
                disk_path: format!("/unused/{source_name}"),
                forked_from: None,
                machine_id: None,
            })
            .await
            .expect("seed the source repo row");

        let slug = owner_slug_of(source_owner);
        let source_path = repos_dir.join(&slug).join(format!("{source_name}.git"));
        store::init_bare(&source_path).expect("a real bare source repo");
        // Publish the SOURCE key so `acquire` finds it already migrated and does
        // not lazily upload it; the fork's PUT must be the only one.
        mock_tigris(mock)
            .upload(
                &slug,
                source_name,
                &source_path,
                UploadPrecondition::Unconditional,
            )
            .await
            .expect("seed the source archive");
        state
    }

    #[cfg(feature = "s3")]
    async fn do_fork(
        state: &crate::state::AppState,
        source_owner: &str,
        source_name: &str,
        forker: &str,
        fork_name: &str,
    ) -> std::result::Result<(axum::http::StatusCode, String), crate::error::AppError> {
        do_fork_with_headers(
            state,
            source_owner,
            source_name,
            forker,
            fork_name,
            axum::http::HeaderMap::new(),
        )
        .await
    }

    #[cfg(feature = "s3")]
    async fn do_fork_with_headers(
        state: &crate::state::AppState,
        source_owner: &str,
        source_name: &str,
        forker: &str,
        fork_name: &str,
        headers: axum::http::HeaderMap,
    ) -> std::result::Result<(axum::http::StatusCode, String), crate::error::AppError> {
        crate::api::repos::fork_repo(
            axum::extract::State(state.clone()),
            axum::Extension(crate::auth::AuthenticatedDid(forker.to_string())),
            axum::extract::Path((
                crate::db::normalize_owner_key(source_owner).to_string(),
                source_name.to_string(),
            )),
            headers,
            axum::Json(crate::api::repos::ForkRepoRequest {
                name: Some(fork_name.to_string()),
            }),
        )
        .await
        .map(|(status, body)| (status, body.0.id))
    }

    /// P2 FINDING 4, THE USER-VISIBLE FAILURE MODE. The fork's create-only PUT
    /// commits, and the response is lost before the SDK can report success.
    ///
    /// Pre-fix that arrived as a definite failure: `ForkCloneGuard` removed the
    /// only local clone and no DB row was inserted, leaving an orphan object
    /// under the fork's key. Every retry then sent `If-None-Match: *`, saw the
    /// orphan and answered `RepoExists` — the fork name unusable until an
    /// operator cleaned up. The attempt id stamped into the object is what turns
    /// "did my request succeed" (undecidable) into "are the published bytes mine"
    /// (decidable), so the committed attempt is RECOVERED.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_fork_whose_publish_lost_its_response_is_recovered_not_fenced(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let repos = TempDir::new().unwrap();
        let source_owner = "did:key:z6MkForkSourceAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let forker = "did:key:z6MkForkerLostRespAAAAAAAAAAAAAAAAAAAAA";
        let state = fork_state(&mock, &pool, repos.path(), source_owner, "src").await;

        mock.commit_then_lose_next_put_response();
        let (status, id) = do_fork(&state, source_owner, "src", forker, "recovered")
            .await
            .expect("a committed publish must not be reported as a failure");

        assert_eq!(status, axum::http::StatusCode::CREATED);
        let row = state
            .db
            .get_repo(crate::db::normalize_owner_key(forker), "recovered")
            .await
            .expect("lookup")
            .expect("the fork row must have been inserted");
        assert_eq!(row.id, id);

        // The object is the fork's, stamped with the row that owns it.
        let stored = mock
            .object_for(&owner_slug_of(forker), "recovered")
            .expect("the fork archive is published");
        assert_eq!(
            stored.attempt.as_deref(),
            Some(row.id.as_str()),
            "the published archive must name the row that owns it"
        );
        assert!(
            repos
                .path()
                .join(owner_slug_of(forker))
                .join("recovered.git")
                .exists(),
            "the fork's clone must still be on disk"
        );

        // ...and the name is NOT fenced: it resolves to a real repository.
        assert!(state
            .db
            .get_repo_by_id(&row.id)
            .await
            .expect("lookup")
            .is_some());

        mock.shutdown();
    }

    /// The other half of the ambiguity, where the client's knowledge is
    /// IDENTICAL: the PUT was delivered in full and failed, and this time it did
    /// not commit.
    ///
    /// Nothing may be destroyed on this path either — the request could still be
    /// in flight — so the answer is a retryable refusal with the only local clone
    /// left in place, not a deletion.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_fork_whose_publish_is_unresolved_keeps_its_clone_and_refuses_retryably(
        pool: PgPool,
    ) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let repos = TempDir::new().unwrap();
        let source_owner = "did:key:z6MkForkSourceBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let forker = "did:key:z6MkForkerUnresolvedAAAAAAAAAAAAAAAAAAA";
        let state = fork_state(&mock, &pool, repos.path(), source_owner, "src").await;

        mock.fail_next_put_after_delivery();
        let err = do_fork(&state, source_owner, "src", forker, "unresolved")
            .await
            .expect_err("an unresolved publish must not report success");
        assert!(
            matches!(err, crate::error::AppError::RepoUnavailable),
            "the refusal must be the retryable one, got {err:?}"
        );

        assert!(
            repos
                .path()
                .join(owner_slug_of(forker))
                .join("unresolved.git")
                .exists(),
            "RED: the only local copy of a write that MAY have landed was deleted"
        );
        assert_eq!(
            mock.deletes(),
            0,
            "nothing may be deleted while the outcome is unresolved"
        );
        assert!(
            state
                .db
                .get_repo(crate::db::normalize_owner_key(forker), "unresolved")
                .await
                .expect("lookup")
                .is_none(),
            "no row may be inserted for a publish that is not confirmed"
        );

        mock.shutdown();
    }

    /// A fork whose unresolved stamp cannot be written is refused BEFORE the
    /// upload starts, so the untouched clone is removed and no archive can be
    /// left behind under the fork's key.
    #[cfg(all(feature = "s3", unix))]
    #[sqlx::test]
    async fn a_fork_that_cannot_mark_its_clone_unresolved_refuses_before_upload(pool: PgPool) {
        let mock = S3Mock::start().await;
        let repos = TempDir::new().unwrap();
        let source_owner = "did:key:z6MkForkSourceEEEEEEEEEEEEEEEEEEEEEEEEEE";
        let forker = "did:key:z6MkForkerStampFailAAAAAAAAAAAAAAAAAAAAAAA";
        let mut state = fork_state(&mock, &pool, repos.path(), source_owner, "src").await;
        state.repo_store = state
            .repo_store
            .clone()
            .with_fork_mark_unresolved_failure(true);

        let clone = repos
            .path()
            .join(owner_slug_of(forker))
            .join("unstamped.git");

        let err = do_fork(&state, source_owner, "src", forker, "unstamped")
            .await
            .expect_err("a fork that cannot mark its clone unresolved must fail");
        assert!(
            matches!(err, crate::error::AppError::Internal(_)),
            "{err:?}"
        );
        assert!(
            err.to_string()
                .contains("could not mark the fork clone as unresolved"),
            "the refusal must come from the unresolved mark, after the clone: {err}"
        );
        assert!(
            !clone.exists(),
            "the untouched clone is removed when the stamp cannot be written"
        );
        assert!(
            mock.object_for(&owner_slug_of(forker), "unstamped")
                .is_none(),
            "nothing may be uploaded before the clone is marked unresolved"
        );
        mock.shutdown();
    }

    /// A fork whose initial attempt stamp cannot be written must refuse before
    /// cloning, rather than create an unstamped mirror.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_fork_that_cannot_claim_its_clone_refuses_before_clone(pool: PgPool) {
        let mock = S3Mock::start().await;
        let repos = TempDir::new().unwrap();
        let source_owner = "did:key:z6MkForkSourceFFFFFFFFFFFFFFFFFFFFFFFFFF";
        let forker = "did:key:z6MkForkerClaimFailAAAAAAAAAAAAAAAAAAAAA";
        let state = fork_state(&mock, &pool, repos.path(), source_owner, "src").await;

        let clone = repos
            .path()
            .join(owner_slug_of(forker))
            .join("unclaimed.git");
        let stamp = fork_attempt_path(&clone).unwrap();
        std::fs::create_dir_all(&stamp).unwrap();

        let err = do_fork(&state, source_owner, "src", forker, "unclaimed")
            .await
            .expect_err("a fork that cannot stamp its clone must fail");
        assert!(
            matches!(err, crate::error::AppError::Internal(_)),
            "{err:?}"
        );
        assert!(!clone.exists(), "the clone must not be started");
        assert!(
            mock.object_for(&owner_slug_of(forker), "unclaimed")
                .is_none(),
            "nothing may be uploaded for an unstamped clone"
        );
        mock.shutdown();
    }

    /// A retry must not commit while the absent-row compensation DELETE is
    /// still in flight, and the committed fork must keep its archive.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_retry_waits_for_the_failed_fork_compensation_to_finish(pool: PgPool) {
        let mock = S3Mock::start().await;
        let repos = TempDir::new().unwrap();
        let source_owner = "did:key:z6MkForkSourceGGGGGGGGGGGGGGGGGGGGGGGGGG";
        let forker = "did:key:z6MkForkerDeletedMidwayAAAAAAAAAAAAAAAAAAA";
        let mut state = fork_state(&mock, &pool, repos.path(), source_owner, "src").await;

        sqlx::query(
            "CREATE FUNCTION refuse_fork_insert() RETURNS trigger AS $$
             BEGIN RAISE EXCEPTION 'fork insert blocked'; END; $$ LANGUAGE plpgsql",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TRIGGER refuse_fork_insert BEFORE INSERT ON repos
             FOR EACH ROW WHEN (NEW.name = 'paused') EXECUTE FUNCTION refuse_fork_insert()",
        )
        .execute(&pool)
        .await
        .unwrap();

        mock.park_next_delete();
        let first = do_fork(&state, source_owner, "src", forker, "paused").await;
        assert!(first.is_err(), "the first insert fails");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while mock.parked_deletes() == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "compensation must reach the DELETE"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            mock.object_for(&owner_slug_of(forker), "paused").is_some(),
            "the archive exists before the delete settles"
        );

        sqlx::query("DROP TRIGGER refuse_fork_insert ON repos")
            .execute(&pool)
            .await
            .unwrap();
        let contended = Arc::new(tokio::sync::Notify::new());
        state.repo_store = state
            .repo_store
            .clone()
            .with_lock_contended_gate(Arc::clone(&contended));
        let retry = {
            let state = state.clone();
            tokio::spawn(
                async move { do_fork(&state, source_owner, "src", forker, "paused").await },
            )
        };
        tokio::time::timeout(Duration::from_secs(5), contended.notified())
            .await
            .expect("the retry must reach the held fork name lock");
        assert!(
            !retry.is_finished(),
            "a retry must wait for the compensation to finish"
        );
        mock.open_delete_gate();

        let (status, id) = retry
            .await
            .unwrap()
            .expect("the retry forks once compensation finishes");
        assert_eq!(status, axum::http::StatusCode::CREATED);
        assert_eq!(mock.deletes(), 1, "the old archive was deleted");
        let stored = mock
            .object_for(&owner_slug_of(forker), "paused")
            .expect("the committed fork keeps its archive");
        assert_eq!(stored.attempt.as_deref(), Some(id.as_str()));
        mock.shutdown();
    }

    /// If the discarded clone cannot be removed, the retry refuses instead of
    /// cloning into the occupied path.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_failed_discard_removal_does_not_clone_over_the_kept_clone(pool: PgPool) {
        let mut fork = UnresolvedFork::with_source(&pool, true).await;
        fork.state.repo_store = fork
            .state
            .repo_store
            .clone()
            .with_fork_clone_removal_failure(true);
        let source = source_repo(&fork.state).await;

        fork.state
            .db
            .remove_visibility_rule(&source.id, "/")
            .await
            .unwrap();
        let err = fork
            .retry()
            .await
            .expect_err("the discarded clone is still on disk");
        assert!(
            matches!(err, crate::error::AppError::RepoUnavailable),
            "{err:?}"
        );
        assert!(
            fork.clone.join("marker").exists(),
            "the handler must not clone over the kept clone"
        );
        assert!(
            fork.mock
                .object_for(&owner_slug_of(UNRESOLVED_FORKER), "kept")
                .is_none(),
            "no new archive was published"
        );

        fork.mock.shutdown();
    }

    /// A fork of `src` whose publish outcome is unknown, so its clone was kept.
    /// `marker` is a file only that clone has: a re-clone would not carry it.
    #[cfg(feature = "s3")]
    struct UnresolvedFork {
        mock: S3Mock,
        _repos: TempDir,
        state: crate::state::AppState,
        clone: PathBuf,
        attempt: String,
    }

    #[cfg(feature = "s3")]
    const UNRESOLVED_SOURCE: &str = "did:key:z6MkForkSourceDDDDDDDDDDDDDDDDDDDDDDDDDD";
    #[cfg(feature = "s3")]
    const UNRESOLVED_FORKER: &str = "did:key:z6MkForkerRetryAAAAAAAAAAAAAAAAAAAAAAAA";

    #[cfg(feature = "s3")]
    async fn source_repo(state: &crate::state::AppState) -> crate::db::RepoRecord {
        state
            .db
            .get_repo(crate::db::normalize_owner_key(UNRESOLVED_SOURCE), "src")
            .await
            .unwrap()
            .unwrap()
    }

    #[cfg(feature = "s3")]
    impl UnresolvedFork {
        async fn new(pool: &PgPool) -> Self {
            Self::with_source(pool, false).await
        }

        /// `private` makes the source readable by the forker only.
        async fn with_source(pool: &PgPool, private: bool) -> Self {
            let mock = S3Mock::start().await;
            let repos = TempDir::new().unwrap();
            let state = fork_state(&mock, pool, repos.path(), UNRESOLVED_SOURCE, "src").await;
            if private {
                let source = source_repo(&state).await;
                state
                    .db
                    .set_visibility_rule(
                        &source.id,
                        "/",
                        crate::db::VisibilityMode::A,
                        &[UNRESOLVED_FORKER.to_string()],
                        UNRESOLVED_SOURCE,
                    )
                    .await
                    .unwrap();
            }
            mock.fail_next_put_after_delivery();
            let err = do_fork(&state, UNRESOLVED_SOURCE, "src", UNRESOLVED_FORKER, "kept")
                .await
                .expect_err("the first attempt is unresolved");
            assert!(matches!(err, crate::error::AppError::RepoUnavailable));
            let clone = repos
                .path()
                .join(owner_slug_of(UNRESOLVED_FORKER))
                .join("kept.git");
            std::fs::write(clone.join("marker"), "first attempt").unwrap();
            let stamp = std::fs::read_to_string(fork_attempt_path(&clone).unwrap()).unwrap();
            let attempt = stamp.lines().next().unwrap().to_string();
            Self {
                mock,
                _repos: repos,
                state,
                clone,
                attempt,
            }
        }

        async fn retry(
            &self,
        ) -> std::result::Result<(axum::http::StatusCode, String), crate::error::AppError> {
            do_fork(
                &self.state,
                UNRESOLVED_SOURCE,
                "src",
                UNRESOLVED_FORKER,
                "kept",
            )
            .await
        }

        /// Put an object under the fork's key as `attempt`, the way a write that
        /// was still in flight lands after its client gave up.
        fn land_as(&self, attempt: &str) {
            let key = format!(
                "test-bucket/repos/v1/{}/kept.tar.zst",
                owner_slug_of(UNRESOLVED_FORKER)
            );
            let (status, _) = evaluate_put(
                &mut self.mock.state.lock().unwrap(),
                &key,
                b"landed late".to_vec(),
                None,
                Some("*"),
                Some(attempt),
            );
            assert_eq!(status, 200);
        }

        fn assert_kept(&self, why: &str) {
            assert!(self.clone.join("marker").exists(), "{why}");
        }

        async fn assert_retry_completes(&self) {
            let (status, id) = self.retry().await.expect("the retry completes the fork");
            assert_eq!(status, axum::http::StatusCode::CREATED);
            assert_eq!(id, self.attempt, "the row belongs to the first attempt");
            self.assert_kept("the fork is the clone the first attempt kept");
            let stored = self
                .mock
                .object_for(&owner_slug_of(UNRESOLVED_FORKER), "kept")
                .expect("the archive is published");
            assert_eq!(stored.attempt.as_deref(), Some(self.attempt.as_str()));
            assert!(
                !fork_attempt_path(&self.clone).unwrap().exists(),
                "a committed fork carries no attempt stamp"
            );
        }
    }

    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn retrying_an_unresolved_fork_finishes_it_from_the_kept_clone(pool: PgPool) {
        let fork = UnresolvedFork::new(&pool).await;
        fork.assert_retry_completes().await;
        fork.mock.shutdown();
    }

    /// The first attempt's write can land after its caller was refused.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn retrying_an_unresolved_fork_accepts_its_own_late_archive(pool: PgPool) {
        let fork = UnresolvedFork::new(&pool).await;
        fork.land_as(&fork.attempt);
        fork.assert_retry_completes().await;
        fork.mock.shutdown();
    }

    /// Every way a retry can end without an answer leaves the clone for the next.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_retry_that_does_not_settle_the_fork_keeps_the_clone(pool: PgPool) {
        let fork = UnresolvedFork::new(&pool).await;

        fork.mock.fail_next_put_after_delivery();
        fork.retry().await.expect_err("unresolved again");
        fork.assert_kept("a second unknown outcome");

        fork.mock.park_next_put();
        tokio::time::timeout(Duration::from_secs(3), fork.retry())
            .await
            .expect_err("the caller went away during the upload");
        assert!(
            fork.mock.captured_put().is_some(),
            "the upload was in flight"
        );
        fork.assert_kept("a caller that disconnected");

        fork.land_as(&fork.attempt);
        fork.mock
            .fail_next_head_for(&owner_slug_of(UNRESOLVED_FORKER), "kept");
        let err = fork.retry().await.expect_err("the store cannot be asked");
        assert!(matches!(err, crate::error::AppError::RepoUnavailable));
        fork.assert_kept("an archive that may be this fork's own");

        fork.assert_retry_completes().await;
        fork.mock.shutdown();
    }

    /// Another writer's archive under the key means the kept clone can never be
    /// published, so it is removed instead of holding the name.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn retrying_an_unresolved_fork_yields_to_a_foreign_archive(pool: PgPool) {
        let fork = UnresolvedFork::new(&pool).await;
        fork.land_as("someone-else");
        let err = fork.retry().await.expect_err("the name is taken");
        assert!(
            matches!(err, crate::error::AppError::RepoExists(_)),
            "{err:?}"
        );
        assert!(
            !fork.clone.exists(),
            "a clone that lost the name is removed"
        );
        assert_eq!(fork.mock.deletes(), 0, "the other archive is untouched");
        fork.mock.shutdown();
    }

    /// The kept clone holds the FIRST source's content. A fork of another repo
    /// under the same name must neither publish it nor delete it.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn an_unresolved_fork_is_not_reused_for_another_source(pool: PgPool) {
        let fork = UnresolvedFork::new(&pool).await;
        sqlx::query("UPDATE repos SET id = 'recreated-source' WHERE name = 'src'")
            .execute(&pool)
            .await
            .unwrap();
        let err = fork.retry().await.expect_err("a different source");
        assert!(
            matches!(err, crate::error::AppError::Conflict(_)),
            "{err:?}"
        );
        fork.assert_kept("the first source's clone");
        assert!(fork
            .state
            .db
            .get_repo(crate::db::normalize_owner_key(UNRESOLVED_FORKER), "kept")
            .await
            .unwrap()
            .is_none());
        fork.mock.shutdown();
    }

    /// The kept clone was taken while the source was private. Its owner has since
    /// made the source public, maybe after removing content, so the fork must be
    /// taken again: the old clone and archive would expose what was private.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn an_unresolved_fork_is_taken_again_after_a_visibility_change(pool: PgPool) {
        let fork = UnresolvedFork::with_source(&pool, true).await;
        fork.land_as(&fork.attempt);
        let source = source_repo(&fork.state).await;
        fork.state
            .db
            .remove_visibility_rule(&source.id, "/")
            .await
            .unwrap();

        let (status, id) = fork.retry().await.expect("a fresh fork");
        assert_eq!(status, axum::http::StatusCode::CREATED);
        assert!(
            !fork.clone.join("marker").exists(),
            "the clone taken while the source was private was published"
        );
        assert!(fork.clone.is_dir(), "the source was cloned again");
        assert_ne!(id, fork.attempt);
        let stored = fork
            .mock
            .object_for(&owner_slug_of(UNRESOLVED_FORKER), "kept")
            .expect("the fresh archive is published");
        assert_eq!(stored.attempt.as_deref(), Some(id.as_str()));
        fork.mock.shutdown();
    }

    /// The source is private when it is cloned and public before the fork's row is
    /// written. The fork would take the new visibility with the old content.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_fork_is_refused_when_visibility_changes_during_its_upload(pool: PgPool) {
        // Settle the setup's unresolved attempt so the next fork is a plain one.
        let fork = UnresolvedFork::with_source(&pool, true).await;
        remove_fork_clone_if_ours(
            &fork.clone,
            &PublishAttemptId::from_owned(fork.attempt.clone()),
            "test",
        );
        let source = source_repo(&fork.state).await;

        fork.mock.park_next_put();
        let publish_source = async {
            while fork.mock.captured_put().is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            fork.state
                .db
                .remove_visibility_rule(&source.id, "/")
                .await
                .unwrap();
            assert_eq!(fork.mock.replay_captured(), 200, "the archive is stored");
            loop {
                fork.mock.open_gate();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let result = tokio::select! {
            result = fork.retry() => result,
            () = publish_source => unreachable!("the gate loop never ends"),
        };
        let err = result.expect_err("the clone predates the source's visibility");
        assert!(
            matches!(err, crate::error::AppError::RepoUnavailable),
            "{err:?}"
        );
        assert!(!fork.clone.exists(), "the clone is removed");
        assert_eq!(fork.mock.deletes(), 1, "the archive is removed");

        let (status, _) = fork.retry().await.expect("the name is free again");
        assert_eq!(status, axum::http::StatusCode::CREATED);
        fork.mock.shutdown();
    }

    /// A failed archive delete must not discard the kept clone and stamp while
    /// the old archive may still sit under the key: a fresh fork would collide
    /// with it and be refused as RepoExists. Keep the clone so the next retry
    /// repeats the discard.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn an_unresolved_fork_keeps_its_clone_when_the_archive_delete_fails(pool: PgPool) {
        let fork = UnresolvedFork::with_source(&pool, true).await;
        fork.land_as(&fork.attempt);
        let source = source_repo(&fork.state).await;
        fork.state
            .db
            .remove_visibility_rule(&source.id, "/")
            .await
            .unwrap();
        fork.mock
            .fail_next_delete_for(&owner_slug_of(UNRESOLVED_FORKER), "kept");

        let err = fork
            .retry()
            .await
            .expect_err("the old archive cannot be deleted");
        assert!(
            matches!(err, crate::error::AppError::RepoUnavailable),
            "{err:?}"
        );
        assert!(
            fork.clone.join("marker").exists(),
            "the kept clone must survive a failed discard"
        );
        let stamp = fork_attempt_path(&fork.clone).expect("a clone has a stamp path");
        assert!(
            unresolved_fork(&fork.clone).is_some(),
            "the stamp must stay in place, got {:?}",
            std::fs::read_to_string(&stamp)
        );
        let leftover = fork
            .mock
            .object_for(&owner_slug_of(UNRESOLVED_FORKER), "kept")
            .expect("the old archive was not deleted");
        assert_eq!(leftover.attempt.as_deref(), Some(fork.attempt.as_str()));
        assert!(
            fork.state
                .db
                .get_repo(crate::db::normalize_owner_key(UNRESOLVED_FORKER), "kept")
                .await
                .unwrap()
                .is_none(),
            "no row is inserted while the discard is unconfirmed"
        );

        // Once the store answers, the retry discards the old archive and clone
        // and takes a fresh clone for the new attempt.
        let (status, id) = fork.retry().await.expect("a fresh fork");
        assert_eq!(status, axum::http::StatusCode::CREATED);
        assert_ne!(id, fork.attempt);
        assert!(
            !fork.clone.join("marker").exists(),
            "the discarded clone was not published"
        );
        assert!(fork.clone.is_dir(), "the source was cloned again");
        let stored = fork
            .mock
            .object_for(&owner_slug_of(UNRESOLVED_FORKER), "kept")
            .expect("the fresh archive is published");
        assert_eq!(stored.attempt.as_deref(), Some(id.as_str()));
        assert_eq!(fork.mock.deletes(), 1, "the old archive was deleted");
        fork.mock.shutdown();
    }

    /// A visibility change that lands while the retry is waiting on the fork
    /// name lock must still discard the kept clone: the policy epoch is read
    /// after the lock, not before the request's acquire work.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn an_unresolved_fork_is_taken_again_after_a_visibility_change_during_the_retry(
        pool: PgPool,
    ) {
        let mut fork = UnresolvedFork::with_source(&pool, true).await;
        fork.land_as(&fork.attempt);
        let source = source_repo(&fork.state).await;

        let contended = Arc::new(tokio::sync::Notify::new());
        fork.state.repo_store = fork
            .state
            .repo_store
            .clone()
            .with_lock_contended_gate(Arc::clone(&contended));
        let held = fork
            .state
            .repo_store
            .try_lock_repo(UNRESOLVED_FORKER, "kept")
            .await
            .unwrap()
            .expect("the fork name lock is free");
        let state = fork.state.clone();
        let retry = tokio::spawn(async move {
            do_fork(&state, UNRESOLVED_SOURCE, "src", UNRESOLVED_FORKER, "kept").await
        });
        // Wait until the retry has passed source acquire and found the fork
        // name lock held.
        tokio::time::timeout(Duration::from_secs(5), contended.notified())
            .await
            .expect("the retry must reach the fork name lock");

        fork.state
            .db
            .remove_visibility_rule(&source.id, "/")
            .await
            .unwrap();
        held.release().await;

        let (status, id) = retry
            .await
            .unwrap()
            .expect("a fresh fork after the visibility change");
        assert_eq!(status, axum::http::StatusCode::CREATED);
        assert!(
            !fork.clone.join("marker").exists(),
            "the clone taken while the source was private was published"
        );
        assert!(fork.clone.is_dir(), "the source was cloned again");
        assert_ne!(id, fork.attempt);
        assert_eq!(fork.mock.deletes(), 1, "the old archive is removed");
        let stored = fork
            .mock
            .object_for(&owner_slug_of(UNRESOLVED_FORKER), "kept")
            .expect("the fresh archive is published");
        assert_eq!(stored.attempt.as_deref(), Some(id.as_str()));
        fork.mock.shutdown();
    }

    /// A visibility change that lands while the retry is spending its iCaptcha
    /// proof must still discard the kept clone: the policy epoch is read after
    /// `proof.consume`, not before it.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn an_unresolved_fork_is_taken_again_after_a_visibility_change_during_proof_spend(
        pool: PgPool,
    ) {
        let mut fork = UnresolvedFork::with_source(&pool, true).await;
        fork.land_as(&fork.attempt);
        let source = source_repo(&fork.state).await;
        // A verified proof would otherwise apply the default agent-age gate.
        std::sync::Arc::make_mut(&mut fork.state.config).repo_creation_min_age_secs = Some(0);

        let jti = format!("fork-proof-{}", uuid::Uuid::new_v4());
        // Hold an uncommitted ledger row on a dedicated connection so the
        // handler's single-use proof insert blocks inside `proof.consume`
        // without consuming a connection from the test pool.
        use sqlx::Connection as _;
        let mut proof_conn = sqlx::PgConnection::connect_with(&pool.connect_options())
            .await
            .unwrap();
        let mut proof_tx = proof_conn.begin().await.unwrap();
        sqlx::query("INSERT INTO icaptcha_consumed_proofs (jti, expires_at) VALUES ($1, $2)")
            .bind(&jti)
            .bind(9_999_999_999_i64)
            .execute(&mut *proof_tx)
            .await
            .unwrap();

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(crate::icaptcha::TEST_PROOF_JTI_HEADER, jti.parse().unwrap());
        let state = fork.state.clone();
        let retry = tokio::spawn(async move {
            do_fork_with_headers(
                &state,
                UNRESOLVED_SOURCE,
                "src",
                UNRESOLVED_FORKER,
                "kept",
                headers,
            )
            .await
        });

        // Wait until the handler's proof insert is blocked on the held row.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                     SELECT 1 FROM pg_stat_activity
                     WHERE datname = current_database()
                       AND pid <> pg_backend_pid()
                       AND wait_event_type = 'Lock'
                       AND query ILIKE '%icaptcha_consumed_proofs%'
                 )",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if blocked {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the retry must block inside proof.consume"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        fork.state
            .db
            .remove_visibility_rule(&source.id, "/")
            .await
            .unwrap();
        proof_tx.rollback().await.unwrap();

        let (status, id) = retry
            .await
            .unwrap()
            .expect("a fresh fork after the visibility change");
        assert_eq!(status, axum::http::StatusCode::CREATED);
        assert!(
            !fork.clone.join("marker").exists(),
            "the clone taken while the source was private was published"
        );
        assert!(fork.clone.is_dir(), "the source was cloned again");
        assert_ne!(id, fork.attempt);
        assert_eq!(fork.mock.deletes(), 1, "the old archive is removed");
        let stored = fork
            .mock
            .object_for(&owner_slug_of(UNRESOLVED_FORKER), "kept")
            .expect("the fresh archive is published");
        assert_eq!(stored.attempt.as_deref(), Some(id.as_str()));
        fork.mock.shutdown();
    }

    /// With the database gone, background recovery owns the attempt and may delete
    /// its clone and archive, so a later retry must not resume the same attempt.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_resumed_fork_handed_to_recovery_is_not_resumed_again(pool: PgPool) {
        let fork = UnresolvedFork::new(&pool).await;
        assert!(unresolved_fork(&fork.clone).is_some());
        fork.mock.park_next_put();
        let lose_database = async {
            while fork.mock.captured_put().is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            pool.close().await;
            loop {
                fork.mock.open_gate();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let result = tokio::select! {
            result = fork.retry() => result,
            () = lose_database => unreachable!("the gate loop never ends"),
        };
        let err = result.expect_err("the row could not be written");
        assert!(
            matches!(err, crate::error::AppError::RepoUnavailable),
            "{err:?}"
        );
        assert!(unresolved_fork(&fork.clone).is_none());
        fork.mock.shutdown();
    }

    /// If the unresolved stamp cannot be reset before scheduling recovery, the
    /// earlier mark stays on disk. A later retry could then resume this attempt
    /// while recovery is deleting its clone and archive, so the handler must
    /// refuse without starting recovery.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_stamp_reset_failure_does_not_schedule_recovery(pool: PgPool) {
        let fork = UnresolvedFork::new(&pool).await;
        let stamp = fork_attempt_path(&fork.clone).unwrap();
        fork.land_as(&fork.attempt);

        fork.mock.park_next_put();
        let hide_database = async {
            while fork.mock.captured_put().is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // The clone is already marked unresolved before the upload starts;
            // make the later plain-stamp reset fail while the upload is parked.
            // A directory fails the write for every user, including root.
            std::fs::remove_file(&stamp).unwrap();
            std::fs::create_dir(&stamp).unwrap();
            sqlx::query("ALTER TABLE repos RENAME TO repos_hidden_for_test")
                .execute(&pool)
                .await
                .unwrap();
            loop {
                fork.mock.open_gate();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let result = tokio::select! {
            result = fork.retry() => result,
            () = hide_database => unreachable!("the gate loop never ends"),
        };
        sqlx::query("ALTER TABLE repos_hidden_for_test RENAME TO repos")
            .execute(&pool)
            .await
            .unwrap();

        let err = result.expect_err("the row could not be written");
        assert!(
            matches!(err, crate::error::AppError::RepoUnavailable),
            "{err:?}"
        );

        // A scheduled recovery would now delete the archive and clone.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while fork.mock.deletes() == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            fork.mock.deletes(),
            0,
            "recovery must not be scheduled when the stamp reset fails"
        );
        assert!(
            fork.clone.join("marker").exists(),
            "the kept clone must survive"
        );
        assert!(
            fork.mock
                .object_for(&owner_slug_of(UNRESOLVED_FORKER), "kept")
                .is_some(),
            "the stored archive must survive"
        );
        fork.mock.shutdown();
    }

    /// A failed stamp claim must leave an existing unresolved mark intact, so a
    /// retry can still resume the kept clone instead of starting a new attempt
    /// over an archive it can no longer finish.
    #[test]
    fn a_failed_stamp_claim_preserves_the_unresolved_stamp() {
        let repos = TempDir::new().unwrap();
        let disk = repos.path().join("owner").join("kept.git");
        std::fs::create_dir_all(&disk).unwrap();
        let stamp = fork_attempt_path(&disk).unwrap();
        let original = format!("first-attempt\n{UNRESOLVED_FORK_SOURCE}source-id 7\n");
        std::fs::write(&stamp, &original).unwrap();
        // A directory at the staged path makes the write fail for every user.
        std::fs::create_dir(stamp.with_extension("fork-attempt.new")).unwrap();

        let attempt = PublishAttemptId::new();
        assert!(claim_fork_disk_path(&disk, &attempt).is_err());
        assert_eq!(
            std::fs::read_to_string(&stamp).unwrap(),
            original,
            "a failed claim must not truncate the existing unresolved stamp"
        );
    }

    /// Only a clone marked unresolved is resumed. A stamp alone can also mean a
    /// clone that a crash cut short.
    #[test]
    fn only_a_marked_clone_that_still_exists_is_resumable() {
        let dir = TempDir::new().unwrap();
        let disk = dir.path().join("fork.git");
        let attempt = PublishAttemptId::new();
        claim_fork_disk_path(&disk, &attempt).unwrap();
        let kept = UnresolvedForkClone {
            attempt: attempt.clone(),
            source_id: "source-id".to_string(),
            source_policy: 7,
        };
        mark_fork_unresolved(&disk, &kept).unwrap();
        assert!(unresolved_fork(&disk).is_none(), "no clone on disk");

        std::fs::create_dir_all(&disk).unwrap();
        assert_eq!(unresolved_fork(&disk), Some(kept));
        assert!(fork_clone_is_ours(&disk, &attempt));
        assert!(!fork_clone_is_ours(&disk, &PublishAttemptId::new()));

        claim_fork_disk_path(&disk, &attempt).unwrap();
        assert!(unresolved_fork(&disk).is_none(), "a plain stamp");
        remove_fork_clone_if_ours(&disk, &attempt, "test");
        assert!(!disk.exists());
        assert!(unresolved_fork(&disk).is_none(), "no stamp");
    }

    /// THE CONTROL. An ordinary fork must still work end to end, or the two
    /// assertions above would pass on a handler that simply never forks.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn an_ordinary_fork_publishes_and_commits(pool: PgPool) {
        let mock = S3Mock::start().await;
        let repos = TempDir::new().unwrap();
        let source_owner = "did:key:z6MkForkSourceCCCCCCCCCCCCCCCCCCCCCCCCCC";
        let forker = "did:key:z6MkForkerPlainAAAAAAAAAAAAAAAAAAAAAAAA";
        let state = fork_state(&mock, &pool, repos.path(), source_owner, "src").await;

        let (status, id) = do_fork(&state, source_owner, "src", forker, "plain")
            .await
            .expect("an uncontended fork must succeed");
        assert_eq!(status, axum::http::StatusCode::CREATED);
        let stored = mock
            .object_for(&owner_slug_of(forker), "plain")
            .expect("the fork archive is published");
        assert_eq!(stored.attempt.as_deref(), Some(id.as_str()));

        mock.shutdown();
    }

    // ── Cycle 1 RED: the residual cache-contract and attempt-identity gaps ──

    /// U1 / gap C. The under-lock refresh clears the quarantine whenever the
    /// HEAD answered, including when it answered "nothing stored" and therefore
    /// swapped no tree at all. Only an event that REPLACES the live tree with a
    /// confirmed generation may lift the marker.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_create_only_refresh_does_not_lift_a_quarantine_it_did_not_answer(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let bound = std::time::Duration::from_millis(750);
        let store = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;
        let owner = "did:key:z6MkRefreshNoSwapAAAAAAAAAAAAAAAAAAAAAA";
        let repo = "refresh-no-swap-repo";

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        marked_repo(&guard.local_path, "unresolved");
        mock.park_next_put();
        assert!(matches!(
            guard.release(true).await,
            ReleaseOutcome::UploadUnknowable
        ));
        assert!(
            store.acquire(owner, repo).await.is_err(),
            "refused while unresolved"
        );

        // A successor whose refresh downloads NOTHING: the parked PUT never
        // committed, so the HEAD answers absent and no swap replaces the tree.
        let Err(err) = store.acquire_write(owner, repo).await else {
            panic!("a writer must not reuse a quarantined tree when the archive is absent");
        };
        assert!(err.is::<RepoUnavailable>(), "{err:#}");

        let err = store.acquire(owner, repo).await.expect_err(
            "a refresh that downloaded nothing must not lift a quarantine: the live tree \
             still carries the unresolved write",
        );
        assert!(
            err.downcast_ref::<RepoUnavailable>().is_some(),
            "the refusal must be the retryable one, got {err:#}"
        );

        // The control: the abandoned PUT reaches the commit point and the
        // marker is answered by the store, not by a writer that swapped nothing.
        assert_eq!(mock.replay_captured(), 200);
        store.acquire(owner, repo).await.expect(
            "once the store holds the attempt the quarantine lifts through reconciliation, \
             not through the write",
        );

        mock.open_gate();
        mock.shutdown();
    }

    /// U1 / gap D. A marker can outlive the tree it describes (a crash between
    /// an invalidation's `remove_dir_all` and its clear, or a swap that removed
    /// the live tree and then failed to rename). The cache-miss download
    /// installs a CONFIRMED archive at that path, so it must clear the marker.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_quarantine_marker_with_no_tree_does_not_fence_the_downloaded_archive(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let bound = std::time::Duration::from_millis(750);
        let store = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;
        let owner = "did:key:z6MkMarkerNoTreeAAAAAAAAAAAAAAAAAAAAAAA";
        let repo = "marker-no-tree-repo";
        let slug = owner_slug_of(owner);

        let seed = TempDir::new().unwrap();
        marked_repo(seed.path(), "seed");
        mock_tigris(&mock)
            .upload(&slug, repo, seed.path(), UploadPrecondition::Unconditional)
            .await
            .expect("seeding the archive");

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        std::fs::write(guard.local_path.join("MARKER"), "unresolved").unwrap();
        let local_path = guard.local_path.clone();
        mock.park_next_put();
        assert!(matches!(
            guard.release(true).await,
            ReleaseOutcome::UploadUnknowable
        ));

        std::fs::remove_dir_all(&local_path).unwrap();

        store.acquire(owner, repo).await.expect(
            "a cache-miss download of the confirmed archive must not be refused by a marker \
             left by a tree that no longer exists",
        );
        assert!(
            !quarantine_path(&local_path).unwrap().exists(),
            "the swap that installed the confirmed archive must have cleared the stale marker"
        );
        store.acquire(owner, repo).await.expect(
            "a tree downloaded from the confirmed archive must not 503 on a later read either",
        );

        mock.open_gate();
        mock.shutdown();
    }

    /// U1 / review open question 2. `init` installs a tree nothing has ever
    /// published from, so a marker left by a deleted predecessor at the same
    /// path describes nothing and must not fence the new repo.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn init_clears_a_predecessors_quarantine(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = fenced_store(&mock, &opts, repos.path()).await;
        let owner = "did:key:z6MkInitClearsAAAAAAAAAAAAAAAAAAAAAAAAA";
        let repo = "init-clears-repo";

        let path = validated_repo_disk_path(repos.path(), owner, repo).expect("path validates");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        quarantine_local_tree(&path, repo, Some(&PublishAttemptId::new()));

        store.init(owner, repo).await.expect("init");

        store.acquire(owner, repo).await.expect(
            "a freshly initialised repo must not inherit a deleted predecessor's quarantine",
        );

        mock.shutdown();
    }

    /// U2 / gap B. `acquire` reconciles the quarantine; `read_snapshot`'s
    /// live-path fallback does not, so the same unconfirmed tree one reader
    /// refuses the other hands out.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn read_snapshot_refuses_a_quarantined_tree_when_nothing_is_stored(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let bound = std::time::Duration::from_millis(750);
        let store = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;
        let owner = "did:key:z6MkSnapshotRefuseAAAAAAAAAAAAAAAAAAAAA";
        let repo = "snapshot-refuse-repo";

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        marked_repo(&guard.local_path, "unresolved");
        let local_path = guard.local_path.clone();
        mock.park_next_put();
        assert!(matches!(
            guard.release(true).await,
            ReleaseOutcome::UploadUnknowable
        ));

        // `let ... else` rather than `expect_err`: `RepoSnapshot` is not `Debug`,
        // and deriving it just to phrase an assertion is not this cycle's work.
        let Err(err) = store.read_snapshot(owner, repo).await else {
            panic!(
                "read_snapshot must not hand out a quarantined live tree as a snapshot when \
                 the store cannot confirm it"
            );
        };
        assert!(
            err.downcast_ref::<RepoUnavailable>().is_some(),
            "the refusal must be the retryable one, got {err:#}"
        );

        // The control. Once the attempt is in the store the read is served, and
        // it is served from the store rather than from the live path.
        assert_eq!(mock.replay_captured(), 200);
        let snapshot = store.read_snapshot(owner, repo).await.expect(
            "a confirmed attempt must let read_snapshot serve, from the store, not the live path",
        );
        assert_ne!(
            snapshot.path(),
            local_path.as_path(),
            "a confirmed attempt must let read_snapshot serve, from the store, not the live path"
        );

        mock.open_gate();
        mock.shutdown();
    }

    /// U2 / gap B, the degenerate half. With no backend configured nothing can
    /// ever confirm the tree, so the fallback is the ONLY path and it is the
    /// one that serves.
    #[sqlx::test]
    async fn read_snapshot_refuses_a_quarantined_tree_with_no_backend(pool: PgPool) {
        let _sink = log_sink();
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = RepoStore::new(
            repos.path().to_path_buf(),
            None,
            no_reap_pool(&opts, 2).await,
            std::time::Duration::from_secs(30),
        );
        let owner = "did:key:z6MkSnapshotNoBackendAAAAAAAAAAAAAAAAAA";
        let repo = "snapshot-no-backend-repo";

        let path = validated_repo_disk_path(repos.path(), owner, repo).expect("path validates");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        seed_bare_repo(&path);
        quarantine_local_tree(&path, repo, Some(&PublishAttemptId::new()));

        let Err(err) = store.read_snapshot(owner, repo).await else {
            panic!(
                "with no backend nothing can confirm a quarantined tree, so read_snapshot \
                 must refuse rather than serve it"
            );
        };
        assert!(
            err.downcast_ref::<RepoUnavailable>().is_some(),
            "the refusal must be the retryable one, got {err:#}"
        );
    }

    /// A state whose store publishes to `mock`, plus a PUBLIC repo row whose
    /// bare tree lives on local disk and is NOT in object storage, so a parked
    /// write can leave it quarantined with nothing stored to confirm it.
    #[cfg(feature = "s3")]
    async fn quarantined_advert_state(
        mock: &S3Mock,
        pool: &PgPool,
        repos_dir: &Path,
        owner: &str,
        name: &str,
        bound: std::time::Duration,
    ) -> crate::state::AppState {
        let opts = (*pool.connect_options()).clone();
        let mut state = crate::test_support::test_state(pool.clone()).await;
        state.repo_store = fenced_store_with_bound(mock, &opts, repos_dir, bound).await;
        let mut config = (*state.config).clone();
        config.repos_dir = repos_dir.to_path_buf();
        state.config = Arc::new(config);

        let now = chrono::Utc::now();
        state
            .db
            .create_repo(&crate::db::RepoRecord {
                id: uuid::Uuid::new_v4().to_string(),
                name: name.to_string(),
                owner_did: owner.to_string(),
                description: None,
                is_public: true,
                default_branch: "main".to_string(),
                created_at: now,
                updated_at: now,
                disk_path: format!("/unused/{name}"),
                forked_from: None,
                machine_id: None,
            })
            .await
            .expect("seed the repo row");
        state
    }

    #[cfg(feature = "s3")]
    async fn advertise_receive_pack(
        state: &crate::state::AppState,
        owner: &str,
        name: &str,
    ) -> std::result::Result<axum::response::Response, crate::error::AppError> {
        crate::api::repos::git_info_refs(
            axum::extract::State(state.clone()),
            axum::extract::Path((
                crate::db::normalize_owner_key(owner).to_string(),
                name.to_string(),
            )),
            axum::extract::Query(crate::api::repos::InfoRefsQuery {
                service: Some("git-receive-pack".to_string()),
            }),
            crate::rate_limit::PeerAddr(Some("203.0.113.201:5000".parse().unwrap())),
            axum::http::HeaderMap::new(),
            None,
        )
        .await
    }

    /// U2 / gap B at the handler. The receive-pack advertisement reads through
    /// `read_snapshot`, so an unconfirmed tree is advertised to a pushing client
    /// as the base its push will be built on.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn info_refs_for_receive_pack_refuses_a_quarantined_tree_with_503(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let repos = TempDir::new().unwrap();
        let owner = "did:key:z6MkAdvertQuarantineAAAAAAAAAAAAAAAAAAA";
        let repo = "advert-quarantine-repo";
        let bound = std::time::Duration::from_millis(750);
        let state = quarantined_advert_state(&mock, &pool, repos.path(), owner, repo, bound).await;

        let guard = state
            .repo_store
            .acquire_write(owner, repo)
            .await
            .expect("acquire");
        // A REAL bare repo, not the minimal marked shape: this tree is what git
        // advertises from, both on the live path and out of the archive.
        store::init_bare(&guard.local_path).expect("a real bare repo");
        mock.park_next_put();
        assert!(matches!(
            guard.release(true).await,
            ReleaseOutcome::UploadUnknowable
        ));

        let err = advertise_receive_pack(&state, owner, repo)
            .await
            .expect_err(
                "info/refs for receive-pack must refuse a quarantined tree the store cannot \
             confirm, not advertise its refs",
            );
        assert!(
            matches!(err, crate::error::AppError::RepoUnavailable),
            "the refusal must be the retryable one, got {err:?}"
        );

        assert_eq!(mock.replay_captured(), 200);
        advertise_receive_pack(&state, owner, repo)
            .await
            .expect("once confirmed, the advertisement serves");

        mock.open_gate();
        mock.shutdown();
    }

    /// U3 / gap A. `release`'s unknowable arm quarantines; the guard's own
    /// `Drop` does not, so a handler cancelled with its PUT on the wire leaves
    /// exactly the same state unmarked and servable.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_write_guard_dropped_with_its_put_in_flight_quarantines_the_tree(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = fenced_store(&mock, &opts, repos.path()).await;
        let owner = "did:key:z6MkDropInFlightAAAAAAAAAAAAAAAAAAAAAAA";
        let repo = "drop-in-flight-repo";

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        marked_repo(&guard.local_path, "in-flight");
        let local_path = guard.local_path.clone();
        mock.park_next_put();

        let mut fut = Box::pin(guard.release(true));
        let mut dispatched = false;
        for _ in 0..1000 {
            let step = tokio::time::timeout(std::time::Duration::from_millis(10), &mut fut).await;
            assert!(
                step.is_err(),
                "the release must park on the in-flight PUT, not return"
            );
            if mock.captured_put().is_some() {
                dispatched = true;
                break;
            }
        }
        assert!(dispatched, "the PUT must reach the store before the drop");

        // THE DISCONNECT, with the request on the wire.
        drop(fut);

        let err = store.acquire(owner, repo).await.expect_err(
            "a write guard dropped with its PUT in flight must leave the tree quarantined, \
             not servable",
        );
        assert!(
            err.downcast_ref::<RepoUnavailable>().is_some(),
            "the refusal must be the retryable one, got {err:#}"
        );
        assert!(
            local_path.exists(),
            "the abandoned path must not delete a tree whose PUT may have landed"
        );

        // The control. The marker has to name the attempt, or a PUT that does
        // land can never lift it.
        assert_eq!(mock.replay_captured(), 200);
        store.acquire(owner, repo).await.expect(
            "the quarantine a Drop writes must carry the attempt so a landed PUT can lift it",
        );

        mock.open_gate();
        mock.shutdown();
    }

    /// U3 / gap A, the definite half. A cancellation inside the compression
    /// window dispatched nothing at all, so the abandoned refs must not be what
    /// the next read serves.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_write_guard_dropped_during_compression_leaves_reads_served_from_the_store(
        pool: PgPool,
    ) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let owner = "did:key:z6MkDropCompressAAAAAAAAAAAAAAAAAAAAAAA";
        let repo = "drop-compress-repo";
        let slug = owner_slug_of(owner);

        // Seeded through an ungated client, so the seeding upload's own
        // compression does not park.
        let seed = TempDir::new().unwrap();
        marked_repo(seed.path(), "seed");
        mock_tigris(&mock)
            .upload(&slug, repo, seed.path(), UploadPrecondition::Unconditional)
            .await
            .expect("seeding the archive");

        let gate = Arc::new(crate::storage::archive::BlockingGate::shut());
        let store = compression_gated_store(
            &mock,
            &opts,
            repos.path(),
            std::time::Duration::from_secs(30),
            Arc::clone(&gate),
        )
        .await;

        // Snapshot AFTER seeding: the fixture published the seed archive through this
        // same mock, so the recorded PUTs are never empty. The property under test is
        // that THIS guard's abandoned release dispatched nothing, not that the mock
        // never saw a PUT at all.
        let puts_before = mock.put_attempts().len();

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        std::fs::write(guard.local_path.join("MARKER"), "abandoned").unwrap();
        let local_path = guard.local_path.clone();
        let stage = guard.publish_stage();

        let mut fut = Box::pin(guard.release(true));
        let mut parked = false;
        for _ in 0..1000 {
            let step = tokio::time::timeout(std::time::Duration::from_millis(10), &mut fut).await;
            assert!(
                step.is_err(),
                "the release must park inside the compression, not return"
            );
            if stage.get() == PublishStage::PreparingArchive {
                parked = true;
                break;
            }
        }
        assert!(parked, "the release must reach the compression stage");

        drop(fut);
        gate.open();

        let served = store.acquire(owner, repo).await.expect(
            "a write abandoned before any PUT was dispatched is a definite non-publication: \
             the next read must serve the stored generation, not the abandoned refs",
        );
        assert_eq!(
            std::fs::read_to_string(served.join("MARKER")).unwrap_or_default(),
            "seed",
            "a write abandoned before any PUT was dispatched is a definite non-publication: \
             the next read must serve the stored generation, not the abandoned refs"
        );
        assert!(
            !quarantine_path(&local_path).unwrap().exists(),
            "a no-attempt marker must resolve on the next read, never stand as a permanent 503"
        );
        assert_eq!(
            mock.put_attempts().len(),
            puts_before,
            "nothing was dispatched, so nothing may have been published"
        );

        mock.shutdown();
    }

    /// U3 / gap A, the same cancellation on a repo with nothing stored. There
    /// is no confirmed generation to fall back to, so fence rather than
    /// deleting or publishing the only copy.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_write_guard_dropped_during_compression_with_nothing_stored_preserves_the_only_copy(
        pool: PgPool,
    ) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let owner = "did:key:z6MkDropCompressBareAAAAAAAAAAAAAAAAAAA";
        let repo = "drop-compress-bare-repo";
        let local_path = validated_repo_disk_path(repos.path(), owner, repo).unwrap();
        store::init_bare(&local_path).expect("seed pre-Tigris repo");
        std::fs::write(local_path.join("MARKER"), "last durable copy").unwrap();
        let parent = local_path.parent().unwrap();
        let staged = parent.join(format!(".{repo}.git.recovery"));
        store::init_bare(&staged).expect("stage known-good backup");
        std::fs::copy(local_path.join("MARKER"), staged.join("MARKER")).unwrap();

        let gate = Arc::new(crate::storage::archive::BlockingGate::shut());
        let store = compression_gated_store(
            &mock,
            &opts,
            repos.path(),
            std::time::Duration::from_secs(30),
            Arc::clone(&gate),
        )
        .await;

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        std::fs::write(guard.path().join("MARKER"), "abandoned").unwrap();
        let stage = guard.publish_stage();

        let mut fut = Box::pin(guard.release(true));
        let mut parked = false;
        for _ in 0..1000 {
            let step = tokio::time::timeout(std::time::Duration::from_millis(10), &mut fut).await;
            assert!(
                step.is_err(),
                "the release must park inside the compression, not return"
            );
            if stage.get() == PublishStage::PreparingArchive {
                parked = true;
                break;
            }
        }
        assert!(parked, "the release must reach the compression stage");

        drop(fut);
        gate.open();

        let err = store.acquire(owner, repo).await.unwrap_err();
        assert!(err.is::<RepoUnavailable>(), "{err:#}");
        let Err(err) = store.read_snapshot(owner, repo).await else {
            panic!("a snapshot must not serve the abandoned tree");
        };
        assert!(err.is::<RepoUnavailable>(), "{err:#}");
        let Err(err) = store.acquire_write(owner, repo).await else {
            panic!("a writer must not publish the abandoned tree");
        };
        assert!(err.is::<RepoUnavailable>(), "{err:#}");
        assert_eq!(
            std::fs::read_to_string(local_path.join("MARKER")).unwrap(),
            "abandoned"
        );
        assert!(live_tree_publish_unresolved(&local_path));
        assert!(mock.put_attempts().is_empty());

        let lock = store.try_lock_repo(owner, repo).await.unwrap().unwrap();
        let err = store
            .recover_quarantined_repo(owner, repo)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("repository is locked"));
        assert!(staged.exists());
        assert!(live_tree_publish_unresolved(&local_path));
        lock.release().await;

        store.recover_quarantined_repo(owner, repo).await.unwrap();
        assert!(!staged.exists());
        assert!(!live_tree_publish_unresolved(&local_path));
        let saved = std::fs::read_dir(parent)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(&format!(".{repo}.git.quarantined-"))
            })
            .expect("preserved quarantined tree");
        assert_eq!(
            std::fs::read_to_string(saved.join("repo.git/MARKER")).unwrap(),
            "abandoned"
        );
        let snapshot = store.read_snapshot(owner, repo).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(snapshot.path().join("MARKER")).unwrap(),
            "last durable copy"
        );
        let successor = store.acquire_write(owner, repo).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(successor.path().join("MARKER")).unwrap(),
            "last durable copy"
        );
        successor.release(false).await.into_result().unwrap();
        assert!(mock.put_attempts().is_empty());

        mock.shutdown();
    }

    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn quarantined_readers_leave_a_guarded_live_tree_untouched(pool: PgPool) {
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = fenced_store(&mock, &opts, repos.path()).await;
        let owner = "did:key:z6MkQuarantineReaders";
        let repo = "guarded-tree";
        let seed = TempDir::new().unwrap();
        marked_repo(seed.path(), "stored");
        mock_tigris(&mock)
            .upload(
                &owner_slug_of(owner),
                repo,
                seed.path(),
                UploadPrecondition::Unconditional,
            )
            .await
            .expect("seed confirmed archive");

        let writer = store
            .acquire_write(owner, repo)
            .await
            .expect("take write lock");
        let live = writer.path().to_path_buf();
        marked_repo(&live, "in-flight write");
        quarantine_local_tree(&live, repo, None);
        let (live_read, snapshot) =
            tokio::join!(store.acquire(owner, repo), store.read_snapshot(owner, repo));
        let err = live_read.unwrap_err();
        assert!(err.is::<RepoUnavailable>(), "{err:#}");
        let snapshot = snapshot.expect("stored generation remains available");
        assert_ne!(snapshot.path(), live);
        assert_eq!(
            std::fs::read_to_string(snapshot.path().join("MARKER")).unwrap(),
            "stored"
        );
        assert_eq!(
            std::fs::read_to_string(live.join("MARKER")).unwrap(),
            "in-flight write"
        );
        assert!(live_tree_publish_unresolved(&live));
        writer.release(false).await.into_result().unwrap();

        let writer = store
            .acquire_write(owner, repo)
            .await
            .expect("install confirmed replacement");
        assert_eq!(
            std::fs::read_to_string(writer.path().join("MARKER")).unwrap(),
            "stored"
        );
        assert!(!live_tree_publish_unresolved(&live));
        writer.release(false).await.into_result().unwrap();
        mock.shutdown();
    }

    /// U3 / gap A at stage `Idle`: the receive-pack disconnect. The refs are
    /// already applied to the live tree and the guard is dropped by the reaper
    /// before `release` is ever entered, so no stage past `Idle` is reached and
    /// nothing records that the tree was written.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_write_guard_dropped_at_idle_after_handing_out_its_path_quarantines_the_tree(
        pool: PgPool,
    ) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = fenced_store(&mock, &opts, repos.path()).await;
        let owner = "did:key:z6MkDropIdleHandedAAAAAAAAAAAAAAAAAAAAA";
        let repo = "drop-idle-handed-repo";
        let slug = owner_slug_of(owner);

        let seed = TempDir::new().unwrap();
        marked_repo(seed.path(), "seed");
        mock_tigris(&mock)
            .upload(&slug, repo, seed.path(), UploadPrecondition::Unconditional)
            .await
            .expect("seeding the archive");

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        let p = guard.path().to_path_buf();
        std::fs::write(p.join("MARKER"), "applied").unwrap();
        let local_path = guard.local_path.clone();
        drop(guard);

        let marker_path = quarantine_path(&local_path).expect("the marker path");
        assert!(
            marker_path.exists(),
            "a guard dropped after its tree was handed out for writing must mark the tree, \
             whatever stage the publish reached"
        );
        let body: serde_json::Value = serde_json::from_slice(&std::fs::read(&marker_path).unwrap())
            .expect("the marker is JSON");
        assert_eq!(
            body["attempt"],
            serde_json::Value::Null,
            "a guard dropped after its tree was handed out for writing must mark the tree, \
             whatever stage the publish reached"
        );

        let served = store
            .acquire(owner, repo)
            .await
            .expect("refs applied by a write that never reached release must not be served");
        assert_eq!(
            std::fs::read_to_string(served.join("MARKER")).unwrap_or_default(),
            "seed",
            "refs applied by a write that never reached release must not be served"
        );

        mock.shutdown();
    }

    /// THE CONTROL for the arm above. Every production writer obtains the tree
    /// through `path()`, so a guard that never handed it out cannot have been
    /// written through and has nothing to settle.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_write_guard_dropped_at_idle_without_handing_out_its_path_leaves_no_marker(
        pool: PgPool,
    ) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = fenced_store(&mock, &opts, repos.path()).await;
        let owner = "did:key:z6MkDropIdleUntouchedAAAAAAAAAAAAAAAAAA";
        let repo = "drop-idle-untouched-repo";

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        let local_path = guard.local_path.clone();
        drop(guard);

        assert!(
            !quarantine_path(&local_path).unwrap().exists(),
            "a guard that never handed out its tree has nothing to settle"
        );

        mock.shutdown();
    }

    /// THE CONTROL that pins the settlement to the ABANDONED path only. A
    /// release that ended in a definite refusal already deleted the tree and
    /// cleared the marker; the guard's Drop must not then write one back.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_definite_refusal_leaves_no_marker_beside_the_deleted_tree(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = fenced_store(&mock, &opts, repos.path()).await;
        let owner = "did:key:z6MkDefiniteRefusalAAAAAAAAAAAAAAAAAAAA";
        let repo = "definite-refusal-repo";
        let slug = owner_slug_of(owner);

        let seed = TempDir::new().unwrap();
        marked_repo(seed.path(), "seed");
        mock_tigris(&mock)
            .upload(&slug, repo, seed.path(), UploadPrecondition::Unconditional)
            .await
            .expect("seeding the archive");

        // Both of the release's HEADs lose their generation, so the fence and
        // its one supersede-retry are both refused.
        mock.roll_generation_after_next_heads(2);

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        std::fs::write(guard.local_path.join("MARKER"), "writer").unwrap();
        let local_path = guard.local_path.clone();
        let outcome = guard.release(true).await;

        assert!(
            matches!(outcome, ReleaseOutcome::Fenced),
            "the write must be definitively refused, got {outcome:?}"
        );
        assert!(
            !local_path.exists(),
            "a definite refusal invalidates the local write cache"
        );
        assert!(
            !quarantine_path(&local_path).unwrap().exists(),
            "a release that already settled the tree must not be re-settled by Drop: no \
             marker may exist beside a tree the definite refusal deleted"
        );

        mock.shutdown();
    }

    /// The POST-CLASSIFY CANCEL WINDOW. `release` classifies the tree and only
    /// then awaits the connection-affine unlock. The receive-pack handler holds
    /// the settlement token across that await and disarms it after `release`
    /// returns, so a disconnect inside the unlock gap drops a still-armed token
    /// on a tree the definite refusal has already deleted. The second settle
    /// would write a marker beside nothing, and every later `acquire` on that
    /// path would take the refuse/reconcile branch for a write that definitively
    /// did not publish.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_cancel_in_the_unlock_gap_after_a_definite_refusal_leaves_no_marker(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = fenced_store(&mock, &opts, repos.path()).await;
        let owner = "did:key:z6MkCancelAfterRefusalAAAAAAAAAAAAAAAAA";
        let repo = "cancel-after-refusal-repo";
        let slug = owner_slug_of(owner);

        let seed = TempDir::new().unwrap();
        marked_repo(seed.path(), "seed");
        mock_tigris(&mock)
            .upload(&slug, repo, seed.path(), UploadPrecondition::Unconditional)
            .await
            .expect("seeding the archive");

        // Both of the release's HEADs lose their generation, so the fence and
        // its one supersede-retry are both refused: a DEFINITE refusal.
        mock.roll_generation_after_next_heads(2);

        let mut guard = store.acquire_write(owner, repo).await.expect("acquire");
        std::fs::write(guard.local_path.join("MARKER"), "writer").unwrap();
        let local_path = guard.local_path.clone();
        // Exactly what `git_receive_pack` does: the handler takes the token so
        // the marker can land at the disconnect instant rather than after the
        // detached reaper frees the lock.
        let settlement = guard.take_settlement();
        assert!(
            settlement.is_some(),
            "the handler must be able to take the settlement out of a fresh guard"
        );
        // Park `release` at its pre-unlock point: classification has happened,
        // the unlock has not.
        let gate = Arc::new(tokio::sync::Notify::new());
        guard.test_pre_unlock_gate = Some(gate);

        let mut fut = Box::pin(guard.release(true));
        let parked = tokio::time::timeout(std::time::Duration::from_secs(20), fut.as_mut()).await;
        assert!(
            parked.is_err(),
            "release must park on the pre-unlock gate, not complete"
        );
        assert!(
            !local_path.exists(),
            "release must have reached its definite-refusal arm and deleted the tree before \
             parking on the unlock"
        );

        // The disconnect. Handler locals drop in reverse declaration order, so
        // the release future goes first and the settlement token after it.
        drop(fut);
        drop(settlement);

        assert!(
            !quarantine_path(&local_path).unwrap().exists(),
            "a cancel in the unlock gap must not settle a tree release already classified: no \
             marker may exist beside a tree the definite refusal deleted"
        );

        mock.shutdown();
    }

    /// The OTHER half of the hand-off, and the one property `tree_settled` still
    /// carries on its own. Once the handler has taken the settlement out, the
    /// guard has given up responsibility for the tree: on a receive-pack
    /// disconnect the guard's last copy rides `KillGroupOnDrop`'s detached
    /// reaper, so a guard that still settled from its own `Drop` would put the
    /// marker on disk at reaper exit and reopen the window U3 closed. The shared
    /// arm alone does not answer this: it is still armed at this point, so
    /// whichever of the two dropped first would win the race.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_guard_that_handed_off_its_settlement_does_not_settle_when_it_drops(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = fenced_store(&mock, &opts, repos.path()).await;
        let owner = "did:key:z6MkHandedOffSettlementAAAAAAAAAAAAAAAA";
        let repo = "handed-off-settlement-repo";

        let mut guard = store.acquire_write(owner, repo).await.expect("acquire");
        // The hand-out is what makes an Idle abandonment worth settling at all.
        let handed_out = guard.path().to_path_buf();
        marked_repo(&handed_out, "writer");
        let local_path = guard.local_path.clone();
        let marker = quarantine_path(&local_path).unwrap();
        let mut settlement = guard
            .take_settlement()
            .expect("a fresh guard hands out its token");

        drop(guard);
        assert!(
            !marker.exists(),
            "a guard that handed its settlement to the handler must not be re-settled by Drop: \
             on a disconnect that Drop is the detached reaper's, which is the whole window the \
             hand-off exists to close"
        );

        // THE CONTROL: the token that took the responsibility still discharges it.
        settlement.settle();
        assert!(
            marker.exists(),
            "the token that took the settlement must classify the tree it took"
        );

        mock.shutdown();
    }

    /// U4 / gap E. The whole withholding contract rests on one `fs::write`. A
    /// full disk or a read-only mount fails it, and the tree is then served as
    /// an ordinary read.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn an_unwritable_quarantine_marker_still_refuses_reads(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let bound = std::time::Duration::from_millis(750);
        let store = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;
        let owner = "did:key:z6MkUnwritableMarkerAAAAAAAAAAAAAAAAAAA";
        let repo = "unwritable-marker-repo";

        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        marked_repo(&guard.local_path, "unresolved");
        let local_path = guard.local_path.clone();
        // A directory at the marker path makes `fs::write` fail with EISDIR
        // regardless of privilege; a chmod is silently ineffective as root.
        std::fs::create_dir(quarantine_path(&local_path).unwrap()).unwrap();
        mock.park_next_put();
        assert!(matches!(
            guard.release(true).await,
            ReleaseOutcome::UploadUnknowable
        ));

        let err = store.acquire(owner, repo).await.expect_err(
            "an unwritable quarantine marker must still refuse reads: the contract cannot \
             rest on one fs::write",
        );
        assert!(
            err.downcast_ref::<RepoUnavailable>().is_some(),
            "the refusal must be the retryable one, got {err:#}"
        );

        // The control: the in-memory half must lift the same way the on-disk
        // half does, or it is a permanent outage instead of a withholding.
        assert_eq!(mock.replay_captured(), 200);
        store.acquire(owner, repo).await.expect(
            "the in-memory quarantine must lift through the same reconciliation as the \
             on-disk one",
        );

        mock.open_gate();
        mock.shutdown();
    }

    /// THE CONTROL for the two media. A marker that reaches disk has to replace
    /// the in-memory shadow an earlier failed write left, or clearing the file
    /// leaves the shadow refusing forever.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_marker_that_reaches_disk_replaces_its_in_memory_shadow(pool: PgPool) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let bound = std::time::Duration::from_millis(750);
        let store = fenced_store_with_bound(&mock, &opts, repos.path(), bound).await;
        let owner = "did:key:z6MkMarkerShadowAAAAAAAAAAAAAAAAAAAAAAA";
        let repo = "marker-shadow-repo";

        // First unresolved write: the marker path is a directory, so the write
        // fails and only the in-memory half can hold the quarantine.
        let guard = store.acquire_write(owner, repo).await.expect("acquire");
        marked_repo(&guard.local_path, "first");
        let local_path = guard.local_path.clone();
        let marker_path = quarantine_path(&local_path).unwrap();
        std::fs::create_dir(&marker_path).unwrap();
        mock.park_next_put();
        assert!(matches!(
            guard.release(true).await,
            ReleaseOutcome::UploadUnknowable
        ));

        // The path becomes writable and a marker can now reach disk. Exercise
        // the sidecar write directly: another repo write must stay fenced.
        std::fs::remove_dir(&marker_path).unwrap();
        quarantine_local_tree(&local_path, repo, Some(&PublishAttemptId::new()));
        assert!(
            marker_path.exists(),
            "the second quarantine must reach disk once the path is writable"
        );
        // THE PROPERTY, observed BEFORE any clear. `clear_quarantine` drops the
        // map entry ahead of the file, so an assertion taken after one passes
        // whatever the successful-write arm did with the shadow. This is the
        // only point where the shadow is observable.
        assert!(
            !unwritten_quarantines()
                .lock()
                .expect("quarantine map poisoned")
                .contains_key(&marker_path),
            "a marker that reached disk left the in-memory shadow of the earlier failed \
             write behind it, so the disk marker is no longer the authority for this path"
        );

        // Nothing may still be refusing after the disk marker is cleared.
        clear_quarantine(&local_path, repo);
        assert!(
            read_quarantine(&local_path).is_none(),
            "a marker that reached disk must have replaced the in-memory shadow, or the \
             shadow keeps refusing after the disk marker was cleared"
        );

        mock.open_gate();
        mock.shutdown();
    }

    // ── U5: fork clone removal claims the stamp (#285 gap F) ───────────────

    /// U5 / gap F. The removal reads ownership and then unlinks the LIVE stamp
    /// path, so a successor that clones and stamps between the two loses its
    /// stamp and its clone becomes unowned.
    #[test]
    fn fork_cleanup_after_the_directory_is_freed_leaves_a_successors_stamp_alone() {
        let repos = TempDir::new().unwrap();
        let disk = repos.path().join("owner").join("forked.git");
        std::fs::create_dir_all(&disk).unwrap();
        let failed = PublishAttemptId::new();
        let successor = PublishAttemptId::new();
        claim_fork_disk_path(&disk, &failed).unwrap();

        let claim = begin_fork_removal(&disk, &failed, "test").expect("A owns the clone");
        assert!(claim.remove_tree(), "the tree removal must succeed");

        // The successor clones into the freed name and stamps it before the
        // failed attempt finishes its cleanup.
        std::fs::create_dir_all(&disk).unwrap();
        claim_fork_disk_path(&disk, &successor).unwrap();

        claim.finish();

        let stamp = fork_attempt_path(&disk).unwrap();
        assert_eq!(
            std::fs::read_to_string(&stamp).unwrap_or_default().trim(),
            successor.as_str(),
            "a failed attempt's cleanup must not remove the stamp a successor wrote after \
             the directory was freed"
        );
        assert!(
            disk.exists(),
            "the successor's clone must survive the failed attempt's cleanup"
        );
    }

    /// U5 / gap F, the protocol itself. Ownership has to be claimed by RENAME
    /// before the tree is touched; a read leaves a window a successor can land
    /// in.
    #[test]
    fn fork_cleanup_claims_the_stamp_by_rename_before_touching_the_tree() {
        let repos = TempDir::new().unwrap();
        let disk = repos.path().join("owner").join("claimed.git");
        std::fs::create_dir_all(&disk).unwrap();
        let attempt = PublishAttemptId::new();
        claim_fork_disk_path(&disk, &attempt).unwrap();

        let _claim = begin_fork_removal(&disk, &attempt, "test").expect("this attempt owns it");

        let live = fork_attempt_path(&disk).unwrap();
        let renamed = fork_removal_stamp_path(&disk, &attempt).unwrap();
        assert!(
            !live.exists() && renamed.exists(),
            "ownership must be claimed by rename before the tree is touched, or a successor \
             can re-stamp between the read and the unlink"
        );
    }

    /// U5 / gap F, the F1 arm. The directory-absent early return unlinks the
    /// live stamp unconditionally, on an `exists()` that is already stale.
    #[test]
    fn fork_cleanup_with_the_directory_absent_leaves_a_successors_stamp_alone() {
        let repos = TempDir::new().unwrap();
        let disk = repos.path().join("owner").join("absent.git");
        std::fs::create_dir_all(disk.parent().unwrap()).unwrap();
        let failed = PublishAttemptId::new();
        let successor = PublishAttemptId::new();
        claim_fork_disk_path(&disk, &successor).unwrap();

        remove_fork_clone_if_ours(&disk, &failed, "test");

        let stamp = fork_attempt_path(&disk).unwrap();
        assert_eq!(
            std::fs::read_to_string(&stamp).unwrap_or_default().trim(),
            successor.as_str(),
            "a cleanup that finds no directory must not unlink a stamp that is not its own"
        );
    }

    /// THE CONTROL. A refusal must be a pure read: renaming a foreign stamp and
    /// renaming it back is not equivalent, because the rightful owner's own
    /// cleanup can look during the window and find nothing.
    #[cfg(unix)]
    #[test]
    fn fork_cleanup_refuses_a_foreign_stamp_without_touching_it() {
        use std::os::unix::fs::MetadataExt;

        let repos = TempDir::new().unwrap();
        let disk = repos.path().join("owner").join("foreign.git");
        std::fs::create_dir_all(&disk).unwrap();
        let successor = PublishAttemptId::new();
        let failed = PublishAttemptId::new();
        claim_fork_disk_path(&disk, &successor).unwrap();

        let stamp = fork_attempt_path(&disk).unwrap();
        let ctime_before = std::fs::metadata(&stamp).unwrap().ctime();
        let ctime_ns_before = std::fs::metadata(&stamp).unwrap().ctime_nsec();

        assert!(
            begin_fork_removal(&disk, &failed, "test").is_none(),
            "a stamp naming another attempt must refuse the claim"
        );

        let meta = std::fs::metadata(&stamp).unwrap();
        assert!(
            std::fs::read_to_string(&stamp).unwrap_or_default().trim() == successor.as_str()
                && meta.ctime() == ctime_before
                && meta.ctime_nsec() == ctime_ns_before,
            "a refused cleanup must not move the successor's stamp even briefly, or the \
             owner's own cleanup can miss it"
        );
    }

    // ── U6: a failed reconciliation HEAD on the fork path (#285 gap G) ─────

    /// Seed a FOREIGN archive under the fork's key, so the fork's create-only
    /// PUT is refused and the handler has to reconcile.
    #[cfg(feature = "s3")]
    async fn seed_foreign_fork_archive(mock: &S3Mock, forker: &str, fork_name: &str) {
        let foreign = TempDir::new().unwrap();
        marked_repo(foreign.path(), "someone-else");
        mock_tigris(mock)
            .upload_tracked(
                &owner_slug_of(forker),
                fork_name,
                foreign.path(),
                UploadPrecondition::Unconditional,
                PublishAttemptId::from_owned("someone-else"),
                None,
            )
            .await
            .expect("seed the foreign archive under the fork key");
    }

    /// U6 / gap G. A reconciliation HEAD that FAILS is collapsed into "the
    /// archive is not ours" and answered with a permanent name conflict, so a
    /// storage blip burns the fork name.
    ///
    /// The clone was durably marked unresolved before the upload, so it must
    /// survive the unanswered reconciliation: dropping it would discard the only
    /// local copy under an attempt id the stamp just recorded. Once the store can
    /// answer again, a retry resumes that attempt and finishes the fork.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_fork_whose_reconciliation_head_fails_after_a_lost_precondition_is_refused_retryably(
        pool: PgPool,
    ) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let repos = TempDir::new().unwrap();
        let source_owner = "did:key:z6MkForkSourceHeadFailAAAAAAAAAAAAAAAA";
        let forker = "did:key:z6MkForkerHeadFailAAAAAAAAAAAAAAAAAAAAA";
        let state = fork_state(&mock, &pool, repos.path(), source_owner, "src").await;

        seed_foreign_fork_archive(&mock, forker, "headfail").await;
        // Keyed by object key, so the source repo's lazy-migration HEAD is not
        // the one that fails.
        mock.fail_next_head_for(&owner_slug_of(forker), "headfail");

        let err = do_fork(&state, source_owner, "src", forker, "headfail")
            .await
            .expect_err("an unanswered reconciliation must not report a definite conflict");
        assert!(
            matches!(err, crate::error::AppError::RepoUnavailable),
            "a fork whose reconciliation HEAD failed must be refused retryably, not \
             reported as a permanent name conflict, got {err:?}"
        );
        let clone = repos
            .path()
            .join(owner_slug_of(forker))
            .join("headfail.git");
        assert!(
            clone.is_dir(),
            "the durably stamped clone must survive an unanswered reconciliation"
        );
        let stamp = fork_attempt_path(&clone).expect("a clone has a stamp path");
        let stamp_text = std::fs::read_to_string(&stamp).expect("the unresolved stamp survives");
        assert!(
            unresolved_fork(&clone).is_some(),
            "the multi-line unresolved stamp must remain resumable, got {stamp_text:?}"
        );
        assert_eq!(
            mock.deletes(),
            0,
            "nothing may be compensated on an unanswered reconciliation"
        );

        // Once the store can answer again, the object under the key turns out to
        // be this attempt's own archive: the retry resumes the kept clone and
        // completes the fork under the same attempt id.
        let attempt = stamp_text
            .lines()
            .next()
            .expect("the first stamp line is the attempt id");
        let landed = TempDir::new().unwrap();
        marked_repo(landed.path(), "first attempt");
        mock_tigris(&mock)
            .upload_tracked(
                &owner_slug_of(forker),
                "headfail",
                landed.path(),
                UploadPrecondition::Unconditional,
                PublishAttemptId::from_owned(attempt),
                None,
            )
            .await
            .expect("seed this attempt's landed archive");

        let (status, id) = do_fork(&state, source_owner, "src", forker, "headfail")
            .await
            .expect("the retry resumes and completes the fork");
        assert_eq!(status, axum::http::StatusCode::CREATED);
        assert_eq!(id, attempt, "the row belongs to the resumed attempt");
        assert!(
            !fork_attempt_path(&clone).unwrap().exists(),
            "a committed fork carries no attempt stamp"
        );

        mock.shutdown();
    }

    /// THE CONTROL. A reconciliation that ANSWERS, and answers "not ours", is a
    /// real name conflict and stays a permanent refusal.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn a_fork_whose_precondition_is_lost_to_a_foreign_archive_is_refused_as_exists(
        pool: PgPool,
    ) {
        let _sink = log_sink();
        let mock = S3Mock::start().await;
        let repos = TempDir::new().unwrap();
        let source_owner = "did:key:z6MkForkSourceForeignAAAAAAAAAAAAAAAAA";
        let forker = "did:key:z6MkForkerForeignAAAAAAAAAAAAAAAAAAAAAA";
        let state = fork_state(&mock, &pool, repos.path(), source_owner, "src").await;

        seed_foreign_fork_archive(&mock, forker, "foreign").await;

        let err = do_fork(&state, source_owner, "src", forker, "foreign")
            .await
            .expect_err("an archive that is not ours under the fork name refuses the fork");
        assert!(
            matches!(err, crate::error::AppError::RepoExists(_)),
            "a stored archive that is not ours under the fork name is a real conflict, \
             got {err:?}"
        );

        mock.shutdown();
    }

    /// Release a hand-built guard over a SEEDED bare repo against a mock store
    /// that answers 200 to everything, with the given lock-hold deadline.
    /// Returns the outcome and how many PUTs reached the mock.
    ///
    /// The repo is seeded so archive preparation succeeds: without it a
    /// publish that wrongly started would still fail before any PUT and read
    /// as `UploadFailed`, which is the outcome the expired case asserts.
    #[cfg(feature = "s3")]
    async fn release_with_lock_hold_deadline(
        pool: &sqlx::PgPool,
        repo_name: &str,
        lock_key: i64,
        lock_hold_deadline: Instant,
    ) -> (ReleaseOutcome, usize, TreeAfterRelease) {
        use axum::response::IntoResponse;

        let puts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let puts_in = Arc::clone(&puts);
        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any(move |method: axum::http::Method| {
                let puts = Arc::clone(&puts_in);
                async move {
                    if method == axum::http::Method::PUT {
                        puts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    axum::http::StatusCode::OK.into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let dir = tempfile::TempDir::new().unwrap();
        let local_path = validated_repo_disk_path(dir.path(), "did:key:z6MkHoldExpired", repo_name)
            .expect("test path");
        seed_bare_repo(&local_path);
        let tree_path = local_path.clone();
        let guard = RepoWriteGuard {
            owner_slug: "did_key_z6MkHoldExpired".to_string(),
            repo_name: repo_name.to_string(),
            local_path,
            lock_key,
            conn: Some(pool.acquire().await.unwrap()),
            tigris: Some(RepoArchive::for_testing_s3_endpoint(
                "test-bucket",
                &endpoint,
            )),
            lock_held_transfer_timeout: Duration::from_secs(300),
            lock_hold_deadline: Some(lock_hold_deadline),
            publish_fence: UploadPrecondition::Unconditional,
            refresh_swap_authority: None,
            publish_stage: Arc::new(PublishStageCell::new()),
            tree_settled: false,
            settlement_armed: Arc::new(AtomicBool::new(true)),
            path_handed_out: Arc::new(AtomicBool::new(true)),
            #[cfg(test)]
            test_pre_unlock_gate: None,
            #[cfg(test)]
            pre_unlock_gate_reached: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            upload_site_reached: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };

        let outcome = guard.release(true).await;
        let put_count = puts.load(std::sync::atomic::Ordering::SeqCst);
        server.abort();
        let tree = TreeAfterRelease {
            on_disk: tree_path.exists(),
            quarantined_without_attempt: matches!(
                read_quarantine(&tree_path),
                Some(Quarantine::Marker(ref m)) if m.attempt.is_none()
            ),
        };
        (outcome, put_count, tree)
    }

    /// What `release` left at the live path, read before the fixture's temp
    /// dir is dropped.
    #[cfg(feature = "s3")]
    struct TreeAfterRelease {
        on_disk: bool,
        quarantined_without_attempt: bool,
    }

    /// #282: every phase under the lock consumes the guard's one lock-hold
    /// deadline. A guard whose deadline has already passed must not START a
    /// publish the bound cannot finish, and no PUT is dispatched.
    ///
    /// The write itself already landed on the live tree (`success == true`), so
    /// the skip must not run the under-lock `remove_dir_all` that a definite
    /// refusal runs: that recursive delete would hold the lock-pool session
    /// past the very deadline that caused the skip. The outcome is
    /// `UploadUnknowable`, which leaves the tree on disk behind a no-attempt
    /// quarantine marker; the read path resolves that marker outside the lock.
    ///
    /// Load-bearing on the clamp: the repo is seeded and the mock accepts
    /// every PUT, so without the `hold_bounded` deadline the publish would
    /// succeed (`Released`) and the counter would move. The sibling test
    /// below proves that same fixture does publish when the deadline is live.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn release_after_lock_hold_deadline_starts_no_publish(pool: sqlx::PgPool) {
        // Already past: the publish's budget must clamp to zero.
        let (outcome, puts, tree) = release_with_lock_hold_deadline(
            &pool,
            "expired-hold",
            995_777,
            Instant::now() - Duration::from_secs(1),
        )
        .await;
        assert_eq!(
            outcome,
            ReleaseOutcome::UploadUnknowable,
            "an expired lock-hold deadline after a landed write is quarantined, not \
             deleted under the lock, got {outcome:?}"
        );
        assert_eq!(
            puts, 0,
            "no PUT may be dispatched once the lock-hold deadline has passed"
        );
        assert!(
            tree.on_disk,
            "the landed tree must not be removed inside release"
        );
        assert!(
            tree.quarantined_without_attempt,
            "the tree must sit behind a no-attempt quarantine marker so a read \
             resolves it outside the lock"
        );
    }

    /// Control for the test above: the same fixture with a live lock-hold
    /// deadline publishes. Without it, a fixture that could never publish
    /// would make the expired case pass for the wrong reason.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn release_before_lock_hold_deadline_publishes(pool: sqlx::PgPool) {
        let (outcome, puts, _tree) = release_with_lock_hold_deadline(
            &pool,
            "live-hold",
            995_778,
            Instant::now() + Duration::from_secs(300),
        )
        .await;
        assert_eq!(
            outcome,
            ReleaseOutcome::Released,
            "a live lock-hold deadline lets the publish run to completion, got {outcome:?}"
        );
        assert!(
            puts > 0,
            "the publish must reach the store while the lock-hold deadline is live"
        );
    }

    /// #282: merge never consults the hold deadline, so its guard carries
    /// none (`acquire_write_without_hold_deadline`). Under a
    /// zero-length operator timeout such a guard still refreshes and
    /// publishes on each phase's own bound, while the same store's
    /// `acquire_write` stamps the already-expired deadline and dies at the
    /// under-lock refresh. The release-side refusal a stamped deadline would
    /// deal a completed write is pinned by
    /// `release_after_lock_hold_deadline_starts_no_publish`.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn write_without_hold_deadline_publishes_after_the_hold_expires(pool: PgPool) {
        let mock = S3Mock::start().await;
        let opts = (*pool.connect_options()).clone();
        let repos = TempDir::new().unwrap();
        let store = fenced_store(&mock, &opts, repos.path())
            .await
            .with_lock_hold_timeout(Duration::ZERO);
        let owner = "did:key:z6MkNoHoldDeadline";

        let guard = store
            .acquire_write_without_hold_deadline(owner, "repo")
            .await
            .expect("acquire");
        let _ = guard.path();
        seed_bare_repo(&guard.local_path);
        let outcome = guard.release(true).await;
        assert_eq!(
            outcome,
            ReleaseOutcome::Released,
            "a guard carrying no hold deadline must publish, got {outcome:?}"
        );
        assert!(
            !mock.put_attempts().is_empty(),
            "the publish must reach the store"
        );

        // Control: on the same store a guard that DOES stamp the zero
        // deadline cannot even start its under-lock refresh, which is exactly
        // why these writers take no deadline at all.
        let refused = store.acquire_write(owner, "repo").await;
        assert!(
            refused.is_err(),
            "a stamped-and-expired hold deadline must refuse the write"
        );

        mock.shutdown();
    }

    /// #282: the unlock is also a phase under the deadline. A release entered
    /// after the deadline has passed leaves no budget to await the wire, so
    /// the session must close rather than return to the pool, freeing lock
    /// AND slot even though `pg_advisory_unlock` never ran.
    ///
    /// The observable is the backend identity on a one-connection pool: a
    /// returned connection is handed back as the same session; a closed one
    /// forces the next acquire onto a fresh backend. The identity carries
    /// `backend_start` alongside the pid because the kernel recycles pids, so
    /// an equal pid alone cannot separate same-session from new-backend.
    /// Load-bearing on the clamp: without it the unlock succeeds, the
    /// connection returns, and the identity repeats.
    #[sqlx::test]
    async fn release_after_lock_hold_deadline_closes_the_session(pool: sqlx::PgPool) {
        let opts = (*pool.connect_options()).clone();
        let lock_pool = no_reap_pool(&opts, 1).await;
        let dir = tempfile::TempDir::new().unwrap();
        let store = RepoStore::for_testing(dir.path().to_path_buf(), lock_pool.clone())
            .with_lock_hold_timeout(Duration::from_millis(200));

        let owner = "did:key:z6MkHoldDeadlineSessionAAAAAAAAAAAAAAAAA";
        let name = "holddeadline";
        let mut guard = store.acquire_write(owner, name).await.expect("acquire");
        let identity_before = guard.backend_identity_for_test().await;

        // Let the deadline pass, then release: the unlock gets no budget.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = guard.release(false).await;

        let mut next = store
            .acquire_write(owner, name)
            .await
            .expect("the lock must be free once the expired session closes");
        let identity_after = next.backend_identity_for_test().await;
        assert_ne!(
            identity_before, identity_after,
            "an expired-deadline release must close the session, not pool it"
        );
        let _ = next.release(false).await;
    }
}
