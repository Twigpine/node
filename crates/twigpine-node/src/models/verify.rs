//! Release verification: rebuild every chunk-stored file, hash it against
//! the manifest, check the declared format against detected bytes, and only
//! then mark the release published (and pin the hidden ref). Rejection frees
//! the quota reservation and drops the block refs.

use futures::StreamExt;
use sha2::Digest;
use std::io::Write;
use twigpine_core::model::manifest::{detect_format, StorageKind};
use twigpine_core::model::reconstruction::Reconstruction;

use crate::error::AppError;
use crate::state::AppState;

/// Sink hashing rebuilt bytes and keeping the head for format detection.
struct VerifySink {
    hasher: sha2::Sha256,
    head: Vec<u8>,
}

impl Write for VerifySink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.hasher.update(buf);
        if self.head.len() < 64 {
            let take = (64 - self.head.len()).min(buf.len());
            self.head.extend_from_slice(&buf[..take]);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Wait for `repo_store.acquire` up to `git_acquire_timeout_secs`, letting the
/// acquisition keep running if the wait expires.
///
/// Dropping the acquire future would abort a cold archive GET and delete its
/// spool, so a download slower than the deadline could never finish. The
/// acquisition runs on its own task and concurrent callers for the same repo
/// share it; only the worker wait is bounded. Expiry returns `RepoUnavailable`
/// so `verify_pass` applies outage backoff rather than counting an error
/// against the release.
async fn acquire_release_repo(
    state: &AppState,
    owner_did: &str,
    repo_name: &str,
) -> Result<std::path::PathBuf, AppError> {
    let deadline = std::time::Duration::from_secs(state.config.git_acquire_timeout_secs);
    let mut acquire = state.repo_store.acquire_inflight(owner_did, repo_name);
    let outcome = tokio::time::timeout(deadline, acquire.wait_for(|result| result.is_some())).await;
    match outcome {
        Ok(Ok(result)) => match result.as_ref() {
            Some(Ok(path)) => Ok(path.clone()),
            Some(Err(failure)) => Err(failure.clone().into_app_error()),
            None => Err(AppError::Internal(anyhow::anyhow!(
                "model verify repo acquire finished without a result"
            ))),
        },
        Ok(Err(_)) => Err(AppError::Internal(anyhow::anyhow!(
            "model verify repo acquire task ended without a result"
        ))),
        Err(_elapsed) => {
            tracing::warn!(
                repo = %repo_name,
                "repo acquire timed out during model verification or cleanup; treating as unavailable"
            );
            Err(AppError::RepoUnavailable)
        }
    }
}

/// Verify one release end to end. Idempotent: a release no longer in
/// `verifying` returns immediately.
pub async fn verify_release(state: &AppState, release_id: i64) -> Result<(), AppError> {
    let Some(release) = state.db.model_release_by_id(release_id).await? else {
        return Ok(());
    };
    if release.state != "verifying" {
        return Ok(());
    }

    // The repo must still be fully public: a repo turned private or given
    // visibility rules mid-verification never publishes.
    let record = state
        .db
        .get_repo_by_id(&release.repo_id)
        .await?
        .ok_or_else(|| AppError::NotFound("repo gone".into()))?;
    // mirror-rows-handled: a slash-form id fails closed in the condition
    // below; the vacuous pair never admits a mirror for publishing.
    let rules = state.db.list_visibility_rules(&record.id).await?;
    // A mirror row (slash-form id) has a vacuous publicity pair, so it can
    // never prove full publicity here either.
    if !record.is_public || !rules.is_empty() || record.id.contains('/') {
        return reject_release(state, release_id, "repository is no longer fully public").await;
    }

    let disk_path = acquire_release_repo(state, &record.owner_did, &record.name).await?;
    let (manifest_bytes, manifest) = match super::claim::read_verified_manifest(
        &state.git_bin,
        &disk_path,
        &release.commit_sha,
        &record.owner_did,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            // An internal failure (git spawn, IO) is transient: propagate so
            // the worker's bounded retry applies. Deterministic errors (a
            // bad signature, a missing file, malformed input) settle here.
            if matches!(e, AppError::Internal(_)) {
                return Err(e);
            }
            return reject_release(state, release_id, &format!("manifest re-check failed: {e}"))
                .await;
        }
    };
    if twigpine_core::cid::sha256_hex(&manifest_bytes) != release.manifest_sha256 {
        return reject_release(state, release_id, "manifest digest changed since claim").await;
    }

    let rec = match &manifest.reconstruction {
        Some(rec_ref) => {
            let store = state
                .block_store
                .clone()
                .ok_or_else(|| AppError::Internal(anyhow::anyhow!("block store gone")))?;
            let rec_bytes = match super::read_block(&store, &rec_ref.sha256, rec_ref.size).await {
                Ok(b) => b,
                Err(e) if e.is_transient() => return Err(store_error(e)),
                Err(e) => {
                    return reject_release(
                        state,
                        release_id,
                        &format!("reconstruction object unreadable: {e}"),
                    )
                    .await;
                }
            };
            match Reconstruction::parse(&rec_bytes) {
                Ok(r) => Some(r),
                Err(e) => {
                    return reject_release(
                        state,
                        release_id,
                        &format!("reconstruction object invalid: {e}"),
                    )
                    .await;
                }
            }
        }
        None => None,
    };
    // An all-Git release legitimately carries no reconstruction object; a
    // manifest naming chunked files without one is self-contradictory.
    if rec.is_none()
        && manifest
            .files
            .iter()
            .any(|f| matches!(f.storage, StorageKind::Chunked))
    {
        return reject_release(
            state,
            release_id,
            "chunked files declared but the manifest has no reconstruction object",
        )
        .await;
    }

    // Commit ⊆ manifest: a committed file the manifest does not name as
    // git-stored slipped past the publish scan; refuse it rather than
    // release bytes the manifest never described.
    let tree = crate::git::store::run_git_bounded(
        &state.git_bin,
        &disk_path,
        &["ls-tree", "-rz", "--name-only", &release.commit_sha],
        b"",
        std::time::Duration::from_secs(30),
        "git ls-tree",
    )
    .await
    .map_err(AppError::Internal)?;
    // A failed ls-tree must not read as an empty tree: its stdout is only
    // trustworthy when the command succeeded.
    if !tree.status.success() {
        return Err(AppError::Internal(anyhow::anyhow!(
            "git ls-tree failed: {}",
            String::from_utf8_lossy(&tree.stderr)
                .chars()
                .take(256)
                .collect::<String>()
        )));
    }
    let manifest_git_paths: std::collections::HashSet<&[u8]> = manifest
        .files
        .iter()
        .filter(|f| f.storage == StorageKind::Git)
        .map(|f| f.path.as_bytes())
        .collect();
    // -z, not line-splitting: with core.quotePath on, a non-ASCII path is
    // printed as escaped octal and could never match a manifest path.
    // Raw bytes: a lossy decode would let an invalid-UTF-8 name match a
    // manifest entry spelled with U+FFFD and skip the read and hash.
    for path in tree
        .stdout
        .split(|b| *b == 0)
        .filter(|p| !p.is_empty() && !p.starts_with(b".twigpine/"))
    {
        if !manifest_git_paths.contains(path) {
            return reject_release(
                state,
                release_id,
                &format!(
                    "{} is committed but not in the manifest",
                    String::from_utf8_lossy(path)
                ),
            )
            .await;
        }
    }

    let rec_by_path: std::collections::HashMap<&str, _> = rec
        .as_ref()
        .map(|r| r.files.iter().map(|f| (f.path.as_str(), f)).collect())
        .unwrap_or_default();
    for file in &manifest.files {
        match file.storage {
            StorageKind::Chunked => {
                let Some(&entry) = rec_by_path.get(file.path.as_str()) else {
                    return reject_release(
                        state,
                        release_id,
                        &format!("reconstruction object has no entry for {}", file.path),
                    )
                    .await;
                };
                if entry.sha256 != file.sha256 || entry.size != file.size {
                    return reject_release(
                        state,
                        release_id,
                        &format!("{}: reconstruction disagrees with the manifest", file.path),
                    )
                    .await;
                }
                // Rebuild by ordered range reads, fully async: a sync walker
                // would force block_on, which has no reactor under the S3
                // backend. Blocks were hash-verified at write, so the
                // whole-file digest is the check that matters here.
                let rec = rec.as_ref().expect("entry implies rec");
                let slices = match twigpine_core::model::reconstruction::map_file_range(
                    entry, rec, 0, file.size,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        return reject_release(
                            state,
                            release_id,
                            &format!("{}: rebuild failed: {e}", file.path),
                        )
                        .await;
                    }
                };
                let mut sink = VerifySink {
                    hasher: sha2::Sha256::new(),
                    head: Vec::new(),
                };
                let store = state
                    .block_store
                    .clone()
                    .ok_or_else(|| AppError::Internal(anyhow::anyhow!("block store gone")))?;
                let jobs = slices
                    .iter()
                    .map(|s| (s.block.clone(), s.offset, s.len))
                    .collect::<Vec<_>>();
                // Ordered prefetch: `buffered` preserves order while
                // overlapping the store's per-slice round trips. Consume
                // as slices land: collecting first would hold the whole
                // rebuilt file in memory.
                let mut fetched =
                    futures::stream::iter(jobs.into_iter().map(|(block, offset, len)| {
                        let store = store.clone();
                        async move { super::read_range(&store, &block, offset, len).await }
                    }))
                    .buffered(4);
                while let Some(bytes) = fetched.next().await {
                    let bytes = match bytes {
                        Ok(b) => b,
                        Err(e) if e.is_transient() => return Err(store_error(e)),
                        Err(e) => {
                            return reject_release(
                                state,
                                release_id,
                                &format!("{}: rebuild failed: {e}", file.path),
                            )
                            .await;
                        }
                    };
                    if sink.write_all(&bytes).is_err() {
                        return Err(AppError::Internal(anyhow::anyhow!("verify sink write")));
                    }
                }
                let digest = hex::encode(sink.hasher.finalize());
                if digest != file.sha256 {
                    return reject_release(
                        state,
                        release_id,
                        &format!("{}: rebuilt bytes hash to {digest}", file.path),
                    )
                    .await;
                }
                let detected = detect_format(&sink.head, &file.path);
                if detected != file.format {
                    return reject_release(
                        state,
                        release_id,
                        &format!(
                            "{}: declared format {:?} but bytes detect as {:?}",
                            file.path, file.format, detected
                        ),
                    )
                    .await;
                }
            }
            StorageKind::Git => {
                let spec = format!("{}:{}", release.commit_sha, file.path);
                match crate::git::store::run_git_blob_digest(
                    &state.git_bin,
                    &disk_path,
                    &spec,
                    std::time::Duration::from_secs(120),
                    64,
                )
                .await
                .map_err(AppError::Internal)?
                {
                    Some(blob) => {
                        if blob.sha256_hex != file.sha256 || blob.size != file.size {
                            return reject_release(
                                state,
                                release_id,
                                &format!("{}: git blob does not match the manifest", file.path),
                            )
                            .await;
                        }
                        let detected = detect_format(&blob.head, &file.path);
                        if detected != file.format {
                            return reject_release(
                                state,
                                release_id,
                                &format!(
                                    "{}: declared format {:?} but bytes detect as {:?}",
                                    file.path, file.format, detected
                                ),
                            )
                            .await;
                        }
                    }
                    None => {
                        return reject_release(
                            state,
                            release_id,
                            &format!("{}: not present in the claimed commit", file.path),
                        )
                        .await;
                    }
                }
            }
        }
    }

    // Publish: hidden ref first, then the state flip, so a crash leaves a
    // verifying row the worker retries rather than a dangling ref.
    // A long pass (chunk rebuild, block reads, acquire) can overlap a settle
    // that rejects the row in the database first. Re-read the state right
    // before the irreversible ref write: a rejected release must not have its
    // hidden pin re-created after cleanup may already have dropped it.
    let still_verifying = state
        .db
        .model_release_by_id(release_id)
        .await?
        .is_some_and(|r| r.state == "verifying");
    if !still_verifying {
        tracing::info!(
            release_id,
            "release is no longer verifying before the publish ref write; skipping it"
        );
        return Ok(());
    }
    write_release_ref(&state.git_bin, &disk_path, &release.commit_sha).await?;
    let publish = match state
        .db
        .model_publish_if_public(release_id, &release.repo_id)
        .await
    {
        Ok(outcome) => outcome,
        Err(e) => {
            // The row may have been settled as rejected after the fence above
            // while this pass wrote the ref. Make sure the rejected row's pin
            // stays eligible for the sweep's cleanup instead of leaking.
            if let Err(mark_err) = state
                .db
                .model_mark_rejected_ref_cleanup_pending(release_id)
                .await
            {
                tracing::warn!(
                    release_id,
                    err = %mark_err,
                    "could not re-arm rejected release ref cleanup after a publish error"
                );
            }
            return Err(AppError::from(e));
        }
    };
    match publish {
        crate::db::model_queries::PublishOutcome::Published => {}
        crate::db::model_queries::PublishOutcome::NoLongerPublic => {
            reject_release(state, release_id, "repository is no longer fully public").await?;
            return Ok(());
        }
        crate::db::model_queries::PublishOutcome::NotVerifying => {
            // The row settled while this pass ran: a rejected release's ref
            // must go, but a concurrently published one owns its ref. Re-arm
            // rejected cleanup before the state re-read, so a database error
            // while reading still leaves this pass's pin on the sweep's list.
            if let Err(mark_err) = state
                .db
                .model_mark_rejected_ref_cleanup_pending(release_id)
                .await
            {
                tracing::warn!(
                    release_id,
                    err = %mark_err,
                    "could not re-arm rejected release ref cleanup after a non-publishing outcome"
                );
            }
            let rejected = state
                .db
                .model_release_by_id(release_id)
                .await?
                .is_some_and(|r| r.state == "rejected");
            if rejected
                && !remove_release_ref(&state.git_bin, &disk_path, &release.commit_sha).await
            {
                // The reject's first cleanup may already have cleared the
                // pending flag; put the pin back on the sweep's work list.
                if let Err(mark_err) = state
                    .db
                    .model_mark_rejected_ref_cleanup_pending(release_id)
                    .await
                {
                    tracing::warn!(
                        release_id,
                        err = %mark_err,
                        "could not re-arm rejected release ref cleanup after a failed removal"
                    );
                }
            }
            return Ok(());
        }
    }
    // Published: enqueue the pin + anchor job set. Idempotent, so a
    // verify retry after a crash re-runs this harmlessly, and the worker
    // drains it under the durability budget.
    crate::models::durability::enqueue_for_release(state, release_id).await?;
    Ok(())
}

/// Drop the hidden release ref written for `commit`. Best-effort like the
/// write it undoes: a failure leaves an advertised ref, which is a
/// leak of a commit, not a correctness wedge. Returns whether the ref is
/// known to be gone so a caller can retry a failed cleanup.
async fn remove_release_ref(git_bin: &str, disk_path: &std::path::Path, commit: &str) -> bool {
    let ref_name = format!("refs/gitlawb/releases/{commit}");
    match crate::git::store::run_git_bounded(
        git_bin,
        disk_path,
        &["update-ref", "-d", &ref_name],
        b"",
        std::time::Duration::from_secs(30),
        "git update-ref",
    )
    .await
    {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            tracing::warn!(
                ref_name = %ref_name,
                stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                "rejected release's hidden pin could not be removed"
            );
            false
        }
        Err(e) => {
            tracing::warn!(
                ref_name = %ref_name,
                err = %e,
                "rejected release's hidden pin removal failed"
            );
            false
        }
    }
}

/// `refs/gitlawb/releases/<commit>` -> the release commit itself: reachable,
/// so `gc` never prunes it, and hidden under the gitlawb ref namespace.
/// Idempotently add the release-ref hideRefs config: repos created before
/// the namespace existed only get it via the push-path prereq, which is
/// warn-and-proceed, so a failed write there would leave release commits
/// advertised to every clone.
async fn ensure_release_refs_hidden(
    git_bin: &str,
    disk_path: &std::path::Path,
) -> Result<(), AppError> {
    for &(key, value) in crate::git::store::HIDDEN_REFS
        .iter()
        .filter(|(_, v)| v.contains("releases/"))
    {
        let have = crate::git::store::run_git_bounded(
            git_bin,
            disk_path,
            &["config", "--get-all", key],
            b"",
            std::time::Duration::from_secs(30),
            "git config --get-all",
        )
        .await
        .map_err(AppError::Internal)?;
        if String::from_utf8_lossy(&have.stdout)
            .lines()
            .any(|l| l.trim() == value)
        {
            continue;
        }
        let out = crate::git::store::run_git_bounded(
            git_bin,
            disk_path,
            &["config", "--add", key, value],
            b"",
            std::time::Duration::from_secs(30),
            "git config --add",
        )
        .await
        .map_err(AppError::Internal)?;
        // A failed add (e.g. a stale config.lock) still reports Ok from
        // run_git_bounded; without this the release ref is written to a repo
        // that advertises it to every clone.
        if !out.status.success() {
            return Err(AppError::Internal(anyhow::anyhow!(
                "git config --add {key} failed: {}",
                String::from_utf8_lossy(&out.stderr)
                    .chars()
                    .take(256)
                    .collect::<String>()
            )));
        }
    }
    Ok(())
}

pub async fn write_release_ref(
    git_bin: &str,
    disk_path: &std::path::Path,
    commit: &str,
) -> Result<(), AppError> {
    ensure_release_refs_hidden(git_bin, disk_path).await?;
    let out = crate::git::store::run_git_bounded(
        git_bin,
        disk_path,
        &[
            "update-ref",
            &format!("refs/gitlawb/releases/{commit}"),
            commit,
        ],
        b"",
        std::time::Duration::from_secs(30),
        "git update-ref",
    )
    .await
    .map_err(AppError::Internal)?;
    if !out.status.success() {
        return Err(AppError::Internal(anyhow::anyhow!(
            "git update-ref failed: {}",
            String::from_utf8_lossy(&out.stderr)
                .chars()
                .take(256)
                .collect::<String>()
        )));
    }
    Ok(())
}

/// Reject a release: drop its block refs, release the quota it reserved for
/// blocks no other live release still references, and record the reason.
///
/// The database row settles first and independently of repository access.
/// A successful reject marks the hidden-pin cleanup pending in the same
/// update, so a busy, unavailable or corrupt repo tree cannot keep the
/// verifying slot or the quota reserved. The cleanup is attempted right
/// away and retried by the sweep while the flag remains set; only a
/// database error fails this function.
pub async fn reject_release(
    state: &AppState,
    release_id: i64,
    reason: &str,
) -> Result<(), AppError> {
    let Some(release) = state.db.model_release_by_id(release_id).await? else {
        return Ok(());
    };
    // Only a release that is (or becomes) rejected carries the pin-removal
    // duty; a published one keeps its ref.
    let cleanup_ref = matches!(release.state.as_str(), "verifying" | "rejected");
    state.db.model_reject_release(release_id, reason).await?;
    tracing::info!(release_id, %reason, "model release rejected");
    if !cleanup_ref {
        return Ok(());
    }
    // A concurrent publish can win the `verifying` row; never touch a
    // published release's pin.
    let Some(settled) = state.db.model_release_by_id(release_id).await? else {
        return Ok(());
    };
    if settled.state != "rejected" {
        return Ok(());
    }
    if let Some(record) = state.db.get_repo_by_id(&settled.repo_id).await? {
        cleanup_rejected_release_ref(
            state,
            release_id,
            &record.owner_did,
            &record.name,
            &settled.commit_sha,
        )
        .await;
    }
    Ok(())
}

/// Try to drop a rejected release's hidden pin and clear its pending flag.
/// Any failure leaves the flag set so the sweep retries after recovery.
pub(crate) async fn cleanup_rejected_release_ref(
    state: &AppState,
    release_id: i64,
    owner_did: &str,
    repo_name: &str,
    commit: &str,
) {
    // Stamp the attempt before touching the repo so entries whose cleanup keeps
    // failing (or stalls) rotate behind unattempted and older entries instead
    // of holding the front of the sweep's batch forever. Keep the stamped value
    // as the token for the completion update: a newer re-arm changes it, and
    // then this cleanup must not clear the newer request.
    let cleanup_token = match state
        .db
        .model_release_ref_cleanup_attempted(release_id)
        .await
    {
        Ok(token) => token,
        Err(e) => {
            tracing::warn!(
                release_id,
                err = %e,
                "could not record a rejected release's ref-cleanup attempt"
            );
            return;
        }
    };
    // A stalled archive HEAD/GET can hold acquire for minutes, and the sweep
    // runs this cleanup serially before reclamation: bound the wait (and the
    // repo-slug lock below) by the configured acquire timeout and retry on a
    // later sweep instead of delaying the whole pass. The acquisition keeps
    // running past the wait, so a slow download is not restarted on every sweep.
    let acquire_budget = std::time::Duration::from_secs(state.config.git_acquire_timeout_secs);
    let disk_path = match acquire_release_repo(state, owner_did, repo_name).await {
        Ok(path) => path,
        Err(e) => {
            tracing::warn!(
                release_id,
                err = %e,
                "could not reach the repo to drop a rejected release's ref; cleanup stays pending"
            );
            return;
        }
    };
    // The tuple captured by the sweep can be stale: if the release row is gone
    // (its repo was purged) or settled as something other than rejected, the
    // repository now reached by this owner/name may not own this commit's pin.
    // Validate under the repo-slug lock that purge and repo creation take, so
    // neither can interleave between the check and the deletion. The reads run
    // on the lock's own transaction so a saturated pool cannot stall the check.
    let mut tx = match state
        .db
        .lock_repo_slug_tx(owner_did, repo_name, acquire_budget)
        .await
    {
        Ok(tx) => tx,
        Err(e) => {
            tracing::warn!(
                release_id,
                err = %e,
                "could not lock the rejected release's repository for ref cleanup; cleanup stays pending"
            );
            return;
        }
    };
    let release = match crate::db::Db::model_release_by_id_tx(&mut tx, release_id).await {
        Ok(Some(release)) => release,
        Ok(None) => {
            let _ = tx.rollback().await;
            tracing::warn!(
                release_id,
                "ref-cleanup release row is gone; leaving the current repo's pin alone"
            );
            return;
        }
        Err(e) => {
            let _ = tx.rollback().await;
            tracing::warn!(
                release_id,
                err = %e,
                "could not re-read the rejected release before ref cleanup; cleanup stays pending"
            );
            return;
        }
    };
    if release.state != "rejected" {
        let _ = tx.rollback().await;
        tracing::warn!(
            release_id,
            state = %release.state,
            "release is no longer rejected; preserving the repository's hidden pin"
        );
        if let Err(e) = state
            .db
            .model_release_ref_cleanup_done(release_id, &cleanup_token)
            .await
        {
            tracing::warn!(
                release_id,
                err = %e,
                "could not clear a rejected release's ref-cleanup flag"
            );
        }
        return;
    }
    match crate::db::Db::get_repo_by_id_tx(&mut tx, &release.repo_id).await {
        Ok(Some(repo)) if repo.owner_did == owner_did && repo.name == repo_name => {}
        Ok(_) => {
            let _ = tx.rollback().await;
            tracing::warn!(
                release_id,
                "rejected release's repository no longer matches the captured owner/name; cleanup stays pending"
            );
            return;
        }
        Err(e) => {
            let _ = tx.rollback().await;
            tracing::warn!(
                release_id,
                err = %e,
                "could not re-read the rejected release's repository; cleanup stays pending"
            );
            return;
        }
    }
    if !remove_release_ref(&state.git_bin, &disk_path, commit).await {
        let _ = tx.rollback().await;
        return;
    }
    let _ = tx.commit().await;
    if let Err(e) = state
        .db
        .model_release_ref_cleanup_done(release_id, &cleanup_token)
        .await
    {
        tracing::warn!(
            release_id,
            err = %e,
            "could not clear a rejected release's ref-cleanup flag"
        );
    }
}

/// Releases taken up per pass, on top of those waiting to be retried.
const VERIFY_BATCH: i64 = 4;

/// Errors a release gets before it is rejected. A persistent internal error
/// would otherwise hold the publisher's one-verifying slot until the stale
/// sweep. Storage outages do not count: they say nothing about the release, and
/// the sweep bounds them.
const MAX_ERRORS: u32 = 5;

/// Consecutive failures of one release.
struct Failing {
    errors: u32,
    outages: u32,
    retry_at: std::time::Instant,
    /// Reason for a reject that reached the limit but has not settled yet.
    /// Kept so the next pass retries the rejection instead of re-verifying.
    rejection: Option<String>,
}

fn backoff_delay(f: &mut Failing) -> std::time::Duration {
    f.outages += 1;
    std::time::Duration::from_secs(2 << f.outages.min(7))
}

fn store_error(e: crate::blockstore::BlockStoreError) -> AppError {
    let message = format!("block store read failed: {e}");
    AppError::Internal(anyhow::Error::new(e).context(message))
}

/// Whether verification stopped because storage or repo-store contention did
/// not answer. Only pool/transport database failures are outages; a query
/// error still counts toward the reject limit.
fn is_storage_outage(e: &AppError) -> bool {
    match e {
        AppError::RepoBusy | AppError::RepoUnavailable => true,
        AppError::Db(e) => crate::error::db_unavailable(e),
        AppError::Internal(e) => e.is::<crate::blockstore::BlockStoreError>(),
        _ => false,
    }
}

/// Poll for `verifying` releases and verify them in order. Spawned once per
/// node when model hosting is enabled; exits on node shutdown.
pub async fn run_verify_worker(state: AppState) {
    let mut shutdown_rx = state.subscribe_shutdown();
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
    let mut failing = std::collections::HashMap::new();
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = shutdown_rx.changed() => return,
        }
        verify_pass(&state, &mut failing).await;
    }
}

async fn verify_pass(state: &AppState, failing: &mut std::collections::HashMap<i64, Failing>) {
    // Waiting rows are among the oldest, so read past them.
    let limit = VERIFY_BATCH + failing.len() as i64;
    let ids = match state.db.model_verifying_ids(limit).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("model verify worker query failed: {e}");
            return;
        }
    };
    // A rejection that hit the error limit but failed to settle (for example
    // a transient database error) must be retried before any further
    // verification: the release already earned a rejection. It can fall
    // outside the oldest `limit` verifying rows when the backlog is larger
    // than the batch window, so drive it from the map rather than from `ids`,
    // and never drop it while the rejection is pending.
    let pending_rejects: Vec<i64> = {
        let mut v: Vec<i64> = failing
            .iter()
            .filter(|(_, f)| f.rejection.is_some())
            .map(|(id, _)| *id)
            .collect();
        v.sort_unstable();
        v
    };
    for id in pending_rejects {
        let now = std::time::Instant::now();
        if failing.get(&id).is_some_and(|f| now < f.retry_at) {
            continue;
        }
        let Some(reason) = failing.get(&id).and_then(|f| f.rejection.clone()) else {
            continue;
        };
        if let Err(re) = reject_release(state, id, &reason).await {
            tracing::warn!("model release {id} pending reject failed: {re}");
            if let Some(f) = failing.get_mut(&id) {
                f.retry_at = std::time::Instant::now() + backoff_delay(f);
            }
        } else {
            failing.remove(&id);
        }
    }
    // Rows that left `verifying` by another path (publish, stale sweep) carry
    // no counter forward. A pending rejection stays regardless of this batch's
    // `ids` window until it settles, and a release still in outage backoff
    // keeps its deadline even if a larger backlog pushes it off the page.
    let now = std::time::Instant::now();
    failing.retain(|id, f| {
        ids.contains(id) || f.rejection.is_some() || (f.outages > 0 && now < f.retry_at)
    });
    for id in ids {
        let now = std::time::Instant::now();
        if failing
            .get(&id)
            .is_some_and(|f| f.rejection.is_some() || now < f.retry_at)
        {
            continue;
        }
        let Err(e) = verify_release(state, id).await else {
            failing.remove(&id);
            continue;
        };
        tracing::warn!("model release {id} verification errored: {e}");
        let f = failing.entry(id).or_insert(Failing {
            errors: 0,
            outages: 0,
            retry_at: now,
            rejection: None,
        });
        if is_storage_outage(&e) {
            // Back off to about four minutes: a retry re-reads the release.
            f.retry_at = std::time::Instant::now() + backoff_delay(f);
            continue;
        }
        f.errors += 1;
        if f.errors >= MAX_ERRORS {
            let reason = format!("verification failed repeatedly: {e}");
            if let Err(re) = reject_release(state, id, &reason).await {
                tracing::warn!("model release {id} reject after repeated failures failed: {re}");
                if let Some(f) = failing.get_mut(&id) {
                    f.rejection = Some(reason);
                    f.retry_at = std::time::Instant::now() + backoff_delay(f);
                }
            } else {
                failing.remove(&id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockstore::{BlockId, BlockStore, BlockStoreError};
    use twigpine_core::model::manifest::{
        FileFormat, Manifest, ManifestFile, ReconstructionRef, StorageKind, MANIFEST_SCHEMA_V1,
    };

    fn git(dir: &std::path::Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// Only pool/transport database failures are outages: a permanent SQL
    /// error must still count toward the reject limit.
    #[test]
    fn is_storage_outage_counts_only_unavailable_db_errors() {
        assert!(is_storage_outage(&AppError::Db(sqlx::Error::PoolTimedOut)));
        assert!(is_storage_outage(&AppError::Db(sqlx::Error::PoolClosed)));
        assert!(is_storage_outage(&AppError::RepoBusy));
        assert!(is_storage_outage(&AppError::RepoUnavailable));
        assert!(is_storage_outage(&store_error(BlockStoreError::Backend(
            "store is down".into()
        ))));
        assert!(
            !is_storage_outage(&AppError::Db(sqlx::Error::Protocol(
                "error returned from database: column does not exist".into()
            ))),
            "a query error must count toward the reject limit"
        );
        assert!(!is_storage_outage(&AppError::Db(sqlx::Error::RowNotFound)));
        assert!(!is_storage_outage(&AppError::Git("git exited 128".into())));
    }

    /// A `verifying` release whose publish step fails every pass (a stale
    /// `config.lock` refuses the hideRefs `git config --add`) is rejected by
    /// the worker after a bounded run of errors, and the publisher's
    /// one-verifying slot is then free for a new claim.
    #[sqlx::test]
    async fn a_persistently_failing_verify_is_rejected_and_frees_the_claim_slot(
        pool: sqlx::PgPool,
    ) {
        let mut state = crate::test_support::test_state(pool.clone()).await;
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let owner_did =
            twigpine_core::did::Did::from_verifying_key(&signing.verifying_key()).to_string();

        // The claim at the end reads the repo through `repo_store.acquire`,
        // so the tree must sit at the store's managed path, not any tempdir.
        let repos_root = tempfile::tempdir().expect("repos root");
        state.repo_store = crate::git::repo_store::RepoStore::for_testing(
            repos_root.path().to_path_buf(),
            pool.clone(),
        );
        let dir = crate::git::repo_store::validated_repo_disk_path(
            repos_root.path(),
            &owner_did,
            "model",
        )
        .expect("repo path")
        .into_path_buf();
        std::fs::create_dir_all(&dir).expect("repo dir");

        // A real commit: a.txt rides as a git-stored manifest file, so the
        // whole verify path runs and only the ref-pin step fails.
        git(&dir, &["init", "-q", "-b", "main"]);
        std::fs::create_dir_all(dir.join(".twigpine")).expect("mkdir");
        std::fs::write(dir.join("a.txt"), b"hello\n").expect("a.txt");
        let manifest = Manifest {
            schema: MANIFEST_SCHEMA_V1.to_string(),
            repo: format!("{}/model", crate::db::canonical_did(&owner_did)),
            publisher_did: owner_did.clone(),
            license: "mit".to_string(),
            parent: None,
            files: vec![ManifestFile {
                path: "a.txt".to_string(),
                size: 6,
                sha256: twigpine_core::cid::sha256_hex(b"hello\n"),
                format: FileFormat::Text,
                storage: StorageKind::Git,
            }],
            reconstruction: None,
        };
        let manifest_bytes = manifest.to_bytes().expect("manifest bytes");
        let sig = twigpine_core::model::manifest::sign(&signing, &manifest_bytes);
        std::fs::write(dir.join(".twigpine/model-release.json"), &manifest_bytes)
            .expect("manifest");
        std::fs::write(dir.join(".twigpine/model-release.sig"), sig).expect("sig");
        git(&dir, &["add", "a.txt", ".twigpine"]);
        git(
            &dir,
            &[
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-qm",
                "r1",
            ],
        );
        let commit = git(&dir, &["rev-parse", "HEAD"]);

        sqlx::query(
            "INSERT INTO repos (id, name, owner_did, is_public, default_branch,
                                created_at, updated_at, disk_path)
             VALUES ('r1', 'model', $1, TRUE, 'main', $2, $2, $3)",
        )
        .bind(&owner_did)
        .bind(chrono::Utc::now().to_rfc3339())
        .bind(dir.to_str().expect("utf-8 path"))
        .execute(&pool)
        .await
        .expect("repo row");
        sqlx::query(
            "INSERT INTO model_releases
                 (repo_id, commit_sha, branch, publisher_did, state, manifest_sha256,
                  claim_signature, claim_signature_input, claim_signing_string,
                  claim_body, claim_request_digest, created_at)
             VALUES ('r1', $1, 'main', $2, 'verifying', $3, 's', 'i', 'ss',
                     decode('00','hex'), 'd1', $4)
             RETURNING id",
        )
        .bind(&commit)
        .bind(&owner_did)
        .bind(twigpine_core::cid::sha256_hex(&manifest_bytes))
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(&pool)
        .await
        .expect("release row");

        // A stale lock makes `git config --add` fail every pass; the pin
        // step then errors instead of writing an advertised release ref.
        std::fs::write(dir.join(".git/config.lock"), b"").expect("config.lock");

        let worker = tokio::spawn(run_verify_worker(state.clone()));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let state_str = loop {
            let s: String =
                sqlx::query_scalar("SELECT state FROM model_releases WHERE commit_sha = $1")
                    .bind(&commit)
                    .fetch_one(&pool)
                    .await
                    .expect("release state");
            if s != "verifying" {
                break s;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "release never settled"
            );
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        };
        worker.abort();
        assert_eq!(state_str, "rejected");
        let reason: String =
            sqlx::query_scalar("SELECT failure_reason FROM model_releases WHERE commit_sha = $1")
                .bind(&commit)
                .fetch_one(&pool)
                .await
                .expect("failure_reason");
        assert!(
            reason.contains("verification failed repeatedly"),
            "got: {reason}"
        );

        // The slot is free: a claim on a new commit is accepted.
        std::fs::write(dir.join("a.txt"), b"hello again\n").expect("a.txt v2");
        git(&dir, &["add", "a.txt"]);
        git(
            &dir,
            &[
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-qm",
                "r2",
            ],
        );
        let commit2 = git(&dir, &["rev-parse", "HEAD"]);
        let record = state
            .db
            .get_repo_by_id("r1")
            .await
            .expect("repo read")
            .expect("repo row");
        let material = super::super::claim::ClaimMaterial {
            request_digest: "d2".to_string(),
            signature: "s".to_string(),
            signature_input: "i".to_string(),
            signing_string: "ss".to_string(),
            body: Vec::new(),
        };
        let row = super::super::claim::claim_release(
            &state, &record, &owner_did, &commit2, "main", &material,
        )
        .await
        .expect("claim after rejection is accepted");
        assert_eq!(row.state, "verifying");
    }

    /// One verifying release over a real repo holding `files`: the manifest
    /// names `manifest_paths` of them as git-stored; any committed file the
    /// manifest does not name is extra. Returns (state, release_id, commit).
    async fn verify_fixture(
        pool: &sqlx::PgPool,
        worktree: &std::path::Path,
        files: &[(&str, &[u8])],
        manifest_paths: &[&str],
    ) -> (crate::state::AppState, i64, String) {
        verify_fixture_with(pool, worktree, files, manifest_paths, None).await
    }

    /// [`verify_fixture`] plus one block-stored file, given as its manifest
    /// entry and the reconstruction object that describes it.
    async fn verify_fixture_with(
        pool: &sqlx::PgPool,
        worktree: &std::path::Path,
        files: &[(&str, &[u8])],
        manifest_paths: &[&str],
        chunked: Option<(ManifestFile, ReconstructionRef)>,
    ) -> (crate::state::AppState, i64, String) {
        let mut state = crate::test_support::test_state(pool.clone()).await;
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let owner_did =
            twigpine_core::did::Did::from_verifying_key(&signing.verifying_key()).to_string();
        git(worktree, &["init", "-q", "-b", "main"]);
        std::fs::create_dir_all(worktree.join(".twigpine")).expect("mkdir");
        let mut entries = Vec::new();
        let mut add = vec![".twigpine".to_string()];
        for (path, bytes) in files {
            std::fs::write(worktree.join(path), bytes).expect("worktree file");
            add.push(path.to_string());
            entries.push(ManifestFile {
                path: path.to_string(),
                size: bytes.len() as u64,
                sha256: twigpine_core::cid::sha256_hex(bytes),
                format: FileFormat::Text,
                storage: StorageKind::Git,
            });
        }
        entries.retain(|f| manifest_paths.contains(&f.path.as_str()));
        let (chunked_file, reconstruction) = chunked.unzip();
        entries.extend(chunked_file);
        let manifest = Manifest {
            schema: MANIFEST_SCHEMA_V1.to_string(),
            repo: format!("{}/model", crate::db::canonical_did(&owner_did)),
            publisher_did: owner_did.clone(),
            license: "mit".to_string(),
            parent: None,
            files: entries,
            reconstruction,
        };
        let manifest_bytes = manifest.to_bytes().expect("manifest bytes");
        let sig = twigpine_core::model::manifest::sign(&signing, &manifest_bytes);
        std::fs::write(
            worktree.join(".twigpine/model-release.json"),
            &manifest_bytes,
        )
        .expect("manifest");
        std::fs::write(worktree.join(".twigpine/model-release.sig"), sig).expect("sig");
        let add_refs: Vec<&str> = add.iter().map(String::as_str).collect();
        git(worktree, &[&["add"][..], &add_refs].concat());
        git(
            worktree,
            &[
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-qm",
                "r1",
            ],
        );
        let commit = git(worktree, &["rev-parse", "HEAD"]);
        sqlx::query(
            "INSERT INTO repos (id, name, owner_did, is_public, default_branch,
                                created_at, updated_at, disk_path)
             VALUES ('r1', 'model', $1, TRUE, 'main', $2, $2, '/nonexistent/model')",
        )
        .bind(&owner_did)
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(pool)
        .await
        .expect("repo row");
        crate::test_support::serve_repo_from(&mut state, pool, &owner_did, "model", worktree);
        let release_id: i64 = sqlx::query_scalar(
            "INSERT INTO model_releases
                 (repo_id, commit_sha, branch, publisher_did, state, manifest_sha256,
                  claim_signature, claim_signature_input, claim_signing_string,
                  claim_body, claim_request_digest, created_at)
             VALUES ('r1', $1, 'main', $2, 'verifying', $3, 's', 'i', 'ss',
                     decode('00','hex'), 'd1', $4)
             RETURNING id",
        )
        .bind(&commit)
        .bind(&owner_did)
        .bind(twigpine_core::cid::sha256_hex(&manifest_bytes))
        .bind(chrono::Utc::now().to_rfc3339())
        .fetch_one(pool)
        .await
        .expect("release row");
        (state, release_id, commit)
    }

    async fn release_state(pool: &sqlx::PgPool, release_id: i64) -> (String, Option<String>) {
        sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT state, failure_reason FROM model_releases WHERE id = $1",
        )
        .bind(release_id)
        .fetch_one(pool)
        .await
        .expect("release row")
    }

    /// A block store whose reads of one block fail as if the backend were down.
    struct OutageStore {
        inner: std::sync::Arc<dyn BlockStore>,
        down: std::sync::Mutex<Option<String>>,
    }

    #[async_trait::async_trait]
    impl BlockStore for OutageStore {
        async fn put_verified(
            &self,
            id: &BlockId,
            body: futures::stream::BoxStream<'static, std::io::Result<bytes::Bytes>>,
            max_len: u64,
        ) -> Result<crate::blockstore::PutOutcome, BlockStoreError> {
            self.inner.put_verified(id, body, max_len).await
        }
        async fn get_range(
            &self,
            id: &BlockId,
            start: u64,
            end_exclusive: u64,
        ) -> Result<
            futures::stream::BoxStream<'static, std::io::Result<bytes::Bytes>>,
            BlockStoreError,
        > {
            let down = self.down.lock().unwrap().clone();
            if down.is_some_and(|sha| BlockId::parse(&sha).unwrap() == *id) {
                return Err(BlockStoreError::Backend("store is down".into()));
            }
            self.inner.get_range(id, start, end_exclusive).await
        }
        async fn size(&self, id: &BlockId) -> Result<Option<u64>, BlockStoreError> {
            self.inner.size(id).await
        }
        async fn delete(&self, id: &BlockId) -> Result<(), BlockStoreError> {
            self.inner.delete(id).await
        }
        fn backend_name(&self) -> &'static str {
            "outage"
        }
    }

    /// A verifying release with one block-stored file. Returns the state, its
    /// store, the release id, and the shas of the reconstruction and the block.
    async fn chunked_fixture(
        pool: &sqlx::PgPool,
        root: &std::path::Path,
    ) -> (
        crate::state::AppState,
        std::sync::Arc<OutageStore>,
        i64,
        [String; 2],
    ) {
        use twigpine_core::model::reconstruction::{BlockEntry, ChunkMeta, FileEntry, Term};
        let data = b"block-stored text\n";
        let sha = twigpine_core::cid::sha256_hex(data);
        let size = data.len() as u64;
        let mut rec = Reconstruction::new();
        rec.blocks.push(BlockEntry {
            sha256: sha.clone(),
            size,
            chunks: vec![ChunkMeta {
                sha256: sha.clone(),
                len: size,
            }],
        });
        rec.files.push(FileEntry {
            path: "big.txt".to_string(),
            size,
            sha256: sha.clone(),
            terms: vec![Term {
                block: sha.clone(),
                chunk_start: 0,
                chunk_end: 1,
                length: size,
            }],
        });
        let rec_bytes = rec.to_bytes().expect("reconstruction bytes");
        let rec_sha = twigpine_core::cid::sha256_hex(&rec_bytes);

        let worktree = root.join("tree");
        std::fs::create_dir_all(&worktree).expect("worktree");
        let (mut state, release_id, _commit) = verify_fixture_with(
            pool,
            &worktree,
            &[("a.txt", b"hi\n")],
            &["a.txt"],
            Some((
                ManifestFile {
                    path: "big.txt".to_string(),
                    size,
                    sha256: sha.clone(),
                    format: FileFormat::Text,
                    storage: StorageKind::Chunked,
                },
                ReconstructionRef {
                    sha256: rec_sha.clone(),
                    size: rec_bytes.len() as u64,
                },
            )),
        )
        .await;
        let store = std::sync::Arc::new(OutageStore {
            inner: std::sync::Arc::new(
                crate::blockstore::fs::FsBlockStore::new(root.join("blocks")).expect("store"),
            ),
            down: std::sync::Mutex::new(None),
        });
        for (sha, bytes) in [(&sha, data.to_vec()), (&rec_sha, rec_bytes)] {
            store
                .put_verified(
                    &BlockId::parse(sha).unwrap(),
                    futures::stream::iter([Ok(bytes::Bytes::from(bytes))]).boxed(),
                    u64::MAX,
                )
                .await
                .expect("put block");
        }
        state.block_store = Some(store.clone());
        (state, store, release_id, [rec_sha, sha])
    }

    /// Lock contention in the repo store says nothing about the release, so it
    /// stays `verifying` with backoff and publishes after the contention clears.
    #[sqlx::test]
    async fn repo_busy_does_not_reject_the_release(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, release_id, _commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;
        state.repo_store = state.repo_store.clone().with_acquire_busy(true);
        let mut failing = std::collections::HashMap::new();
        for _ in 0..2 * MAX_ERRORS {
            verify_pass(&state, &mut failing).await;
            assert_eq!(release_state(&pool, release_id).await.0, "verifying");
            let f = failing.get_mut(&release_id).expect("failure recorded");
            assert_eq!(
                f.errors, 0,
                "repo contention must not count as a release error"
            );
            assert!(f.retry_at > std::time::Instant::now(), "retries back off");
            f.retry_at = std::time::Instant::now();
        }
        state.repo_store = state.repo_store.clone().with_acquire_busy(false);
        verify_pass(&state, &mut failing).await;
        let (state_str, reason) = release_state(&pool, release_id).await;
        assert_eq!(state_str, "published", "{reason:?}");
    }

    /// A release in outage backoff that falls outside the oldest batch window
    /// must keep its backoff and must not retry before its deadline.
    #[sqlx::test]
    async fn outage_backoff_survives_leaving_the_batch_window(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, release_id, _commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;
        state.repo_store = state.repo_store.clone().with_acquire_busy(true);

        let mut failing = std::collections::HashMap::new();
        verify_pass(&state, &mut failing).await;
        let retry_at = failing
            .get(&release_id)
            .expect("outage backoff recorded")
            .retry_at;
        assert!(retry_at > std::time::Instant::now(), "retries back off");

        // Fill the oldest batch window with rows older than the backoff release.
        for i in 0..=VERIFY_BATCH {
            sqlx::query(
                "INSERT INTO model_releases
                     (repo_id, commit_sha, branch, publisher_did, state, manifest_sha256,
                      claim_signature, claim_signature_input, claim_signing_string,
                      claim_body, claim_request_digest, created_at)
                 VALUES ('r1', $1, 'main', $1, 'verifying', 'x', 's', 'i', 'ss',
                         decode('00','hex'), $1, $2)",
            )
            .bind(format!("older-outage-{i}"))
            .bind(format!("2019-01-01T00:00:{i:02}Z"))
            .execute(&pool)
            .await
            .expect("older verifying row");
        }
        let ids = state
            .db
            .model_verifying_ids(VERIFY_BATCH + failing.len() as i64)
            .await
            .expect("selected verifying ids");
        assert!(
            !ids.contains(&release_id),
            "the release left the batch window"
        );

        verify_pass(&state, &mut failing).await;
        let f = failing
            .get(&release_id)
            .expect("outage backoff must survive leaving the batch window");
        assert_eq!(f.outages, 1, "no new outage was recorded");
        assert_eq!(f.retry_at, retry_at, "the backoff deadline is unchanged");

        // Bring the release back into the selection before its deadline: it
        // must still be skipped, not retried.
        sqlx::query(
            "UPDATE model_releases SET state = 'published' WHERE commit_sha LIKE 'older-outage-%'",
        )
        .execute(&pool)
        .await
        .expect("retire older rows");
        verify_pass(&state, &mut failing).await;
        let f = failing
            .get(&release_id)
            .expect("outage backoff is still held");
        assert_eq!(f.outages, 1, "the release was not retried early");
        assert_eq!(f.retry_at, retry_at, "the backoff deadline is unchanged");
    }

    /// An unreachable block store says nothing about the release, so it stays
    /// `verifying` for as long as the outage lasts and publishes afterwards.
    #[sqlx::test]
    async fn a_block_store_outage_does_not_reject_the_release(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (state, store, release_id, shas) = chunked_fixture(&pool, dir.path()).await;
        let mut failing = std::collections::HashMap::new();
        for sha in shas {
            *store.down.lock().unwrap() = Some(sha);
            for _ in 0..2 * MAX_ERRORS {
                verify_pass(&state, &mut failing).await;
                assert_eq!(release_state(&pool, release_id).await.0, "verifying");
                let f: &mut Failing = failing.get_mut(&release_id).expect("failure recorded");
                assert!(f.retry_at > std::time::Instant::now(), "retries back off");
                f.retry_at = std::time::Instant::now();
            }
        }
        *store.down.lock().unwrap() = None;
        verify_pass(&state, &mut failing).await;
        let (state_str, reason) = release_state(&pool, release_id).await;
        assert_eq!(state_str, "published", "{reason:?}");
    }

    /// A block the store does not have is the release's own fault.
    #[sqlx::test]
    async fn a_missing_block_rejects_the_release(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (state, store, release_id, [_rec, block]) = chunked_fixture(&pool, dir.path()).await;
        store
            .delete(&BlockId::parse(&block).unwrap())
            .await
            .expect("delete block");
        verify_release(&state, release_id).await.expect("verify");
        assert_eq!(release_state(&pool, release_id).await.0, "rejected");
    }

    /// Releases waiting out an outage are the oldest rows, and must not use up
    /// the batch that newer releases are picked from.
    #[sqlx::test]
    async fn waiting_releases_do_not_hold_up_newer_ones(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (state, release_id, _commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;
        let mut failing = std::collections::HashMap::new();
        for i in 0..VERIFY_BATCH {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO model_releases
                     (repo_id, commit_sha, branch, publisher_did, state, manifest_sha256,
                      claim_signature, claim_signature_input, claim_signing_string,
                      claim_body, claim_request_digest, created_at)
                 VALUES ('r1', $1, 'main', $1, 'verifying', 'x', 's', 'i', 'ss',
                         decode('00','hex'), $1, '2020-01-01T00:00:00Z')
                 RETURNING id",
            )
            .bind(format!("waiting-{i}"))
            .fetch_one(&pool)
            .await
            .expect("waiting row");
            let retry_at = std::time::Instant::now() + std::time::Duration::from_secs(3600);
            failing.insert(
                id,
                Failing {
                    errors: 0,
                    outages: 1,
                    retry_at,
                    rejection: None,
                },
            );
        }
        verify_pass(&state, &mut failing).await;
        assert_eq!(release_state(&pool, release_id).await.0, "published");
        assert_eq!(
            failing.len() as i64,
            VERIFY_BATCH,
            "waiting rows keep waiting"
        );
    }

    /// A nonzero `git ls-tree` must not read as an empty tree and publish:
    /// the failure propagates as Internal and the release stays `verifying`.
    #[sqlx::test]
    async fn a_failed_ls_tree_does_not_reach_publication(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, release_id, _commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;

        // A git shim that fails only `ls-tree`; everything else execs real git.
        let real_git = std::process::Command::new("which")
            .arg("git")
            .output()
            .expect("which git");
        let real_git = String::from_utf8(real_git.stdout).expect("utf-8");
        let shim = dir.path().join("fake-git");
        // Fails only the commit-listing `ls-tree -rz --name-only`; the
        // per-blob `ls-tree -z` probe and every other git call pass through,
        // so only the exit-status check under test can stop publication.
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do if [ \"$a\" = \"--name-only\" ]; then echo boom >&2; exit 129; fi; done\nexec {} \"$@\"\n",
                real_git.trim()
            ),
        )
        .expect("shim");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        state.git_bin = shim.to_str().expect("utf-8 path").to_string();

        let err = verify_release(&state, release_id)
            .await
            .expect_err("a failed ls-tree is internal, not empty");
        assert!(matches!(err, AppError::Internal(_)), "{err:?}");
        let (state_str, _) = release_state(&pool, release_id).await;
        assert_eq!(state_str, "verifying");
    }

    /// A transient manifest read failure (git spawn) must propagate as
    /// Internal so the worker retries, leaving the release `verifying`; a
    /// deterministic failure like a rejected signature still rejects.
    #[sqlx::test]
    async fn an_internal_read_retries_but_a_bad_signature_rejects(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, release_id, _commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;

        // Forced internal failure: the git binary cannot spawn.
        state.git_bin = "/nonexistent/git".to_string();
        let err = verify_release(&state, release_id)
            .await
            .expect_err("an internal read failure propagates");
        assert!(matches!(err, AppError::Internal(_)), "{err:?}");
        let (state_str, _) = release_state(&pool, release_id).await;
        assert_eq!(
            state_str, "verifying",
            "a retryable failure must not settle the row"
        );

        // A deterministic failure still rejects: a second commit carrying
        // a signature that does not verify. The first row stays `verifying`
        // (that is the point of the leg above), but the one-verifying-per-
        // publisher index admits no second row until it settles.
        sqlx::query("UPDATE model_releases SET state = 'rejected' WHERE id = $1")
            .bind(release_id)
            .execute(&pool)
            .await
            .expect("settle first row for leg two");
        state.git_bin = "git".to_string();
        std::fs::write(dir.path().join(".twigpine/model-release.sig"), "AAAA").expect("bad sig");
        git(dir.path(), &["add", ".twigpine/model-release.sig"]);
        git(
            dir.path(),
            &[
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-qm",
                "r2",
            ],
        );
        let commit2 = git(dir.path(), &["rev-parse", "HEAD"]);
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let owner_did =
            twigpine_core::did::Did::from_verifying_key(&signing.verifying_key()).to_string();
        let manifest_sha = twigpine_core::cid::sha256_hex(
            &std::fs::read(dir.path().join(".twigpine/model-release.json")).expect("manifest"),
        );
        let release_id2: i64 = sqlx::query_scalar(
            "INSERT INTO model_releases
                 (repo_id, commit_sha, branch, publisher_did, state, manifest_sha256,
                  claim_signature, claim_signature_input, claim_signing_string,
                  claim_body, claim_request_digest, created_at)
             VALUES ('r1', $1, 'main', $2, 'verifying', $3, 's', 'i', 'ss',
                     decode('00','hex'), 'd2', $4)
             RETURNING id",
        )
        .bind(&commit2)
        .bind(&owner_did)
        .bind(manifest_sha)
        .bind(chrono::Utc::now().to_rfc3339())
        .fetch_one(&pool)
        .await
        .expect("release row");
        verify_release(&state, release_id2)
            .await
            .expect("verify call");
        let (state_str, reason) = release_state(&pool, release_id2).await;
        assert_eq!(state_str, "rejected");
        assert!(reason
            .expect("failure_reason")
            .contains("manifest re-check failed"),);
    }

    /// A git-stored manifest file whose name needs quoting under
    /// core.quotePath (`README-é.md`) still verifies: ls-tree -z must not
    /// quote it into a phantom mismatch.
    #[sqlx::test]
    async fn a_non_ascii_git_file_verifies(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (state, release_id, _commit) = verify_fixture(
            &pool,
            dir.path(),
            &[("README-é.md", b"hi\n")],
            &["README-é.md"],
        )
        .await;
        verify_release(&state, release_id).await.expect("verify");
        let (state_str, _) = release_state(&pool, release_id).await;
        assert_eq!(state_str, "published");
    }

    /// The same committed-but-unlisted check must still fire on a non-ASCII
    /// path the manifest does not name.
    #[sqlx::test]
    async fn an_unlisted_non_ascii_commit_is_still_rejected(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (state, release_id, _commit) = verify_fixture(
            &pool,
            dir.path(),
            &[("README-é.md", b"hi\n"), ("extra-é.bin", b"x")],
            &["README-é.md"],
        )
        .await;
        verify_release(&state, release_id)
            .await
            .expect("verify call");
        let (state_str, reason) = release_state(&pool, release_id).await;
        assert_eq!(state_str, "rejected");
        let reason = reason.expect("failure_reason");
        assert!(
            reason.contains("committed but not in the manifest"),
            "{reason}"
        );
        assert!(reason.contains("extra-é.bin"), "{reason}");
    }
    async fn ref_exists(dir: &std::path::Path, commit: &str) -> bool {
        std::process::Command::new("git")
            .args(["show-ref", "--verify", "-q"])
            .arg(format!("refs/gitlawb/releases/{commit}"))
            .current_dir(dir)
            .status()
            .expect("git runs")
            .success()
    }

    /// Repository contention does not hold the reject: the row settles and the
    /// hidden pin stays flagged for retry, and the sweep removes it once the
    /// repo store answers again.
    #[sqlx::test]
    async fn a_busy_repo_settles_the_reject_and_defers_the_pin_cleanup(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, release_id, commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;
        write_release_ref(&state.git_bin, dir.path(), &commit)
            .await
            .expect("write ref");
        assert!(ref_exists(dir.path(), &commit).await);

        state.repo_store = state.repo_store.clone().with_acquire_busy(true);
        reject_release(&state, release_id, "test")
            .await
            .expect("a busy repo must not undo the reject");
        assert_eq!(release_state(&pool, release_id).await.0, "rejected");
        assert!(
            ref_exists(dir.path(), &commit).await,
            "the pin waits for the repo store"
        );
        let pending: bool =
            sqlx::query_scalar("SELECT ref_cleanup_pending FROM model_releases WHERE id = $1")
                .bind(release_id)
                .fetch_one(&pool)
                .await
                .expect("cleanup flag");
        assert!(pending, "cleanup must stay pending while the repo is busy");

        crate::models::sweep::sweep_once(&state)
            .await
            .expect("sweep while still busy");
        assert!(
            ref_exists(dir.path(), &commit).await,
            "still busy, cleanup still pending"
        );

        state.repo_store = state.repo_store.clone().with_acquire_busy(false);
        crate::models::sweep::sweep_once(&state)
            .await
            .expect("sweep retries the pending cleanup");
        assert!(!ref_exists(dir.path(), &commit).await, "pin must be gone");
        let pending: bool =
            sqlx::query_scalar("SELECT ref_cleanup_pending FROM model_releases WHERE id = $1")
                .bind(release_id)
                .fetch_one(&pool)
                .await
                .expect("cleanup flag");
        assert!(!pending, "cleanup flag clears after removal");
    }

    /// The six-hour sweep must bound a stale release even when its repo stays
    /// contended: the row settles now and the hidden-pin cleanup waits for the
    /// repo store without holding the verifying slot or quota.
    #[sqlx::test]
    async fn the_stale_sweep_settles_a_release_while_its_repo_is_busy(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, release_id, commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;
        write_release_ref(&state.git_bin, dir.path(), &commit)
            .await
            .expect("write ref");
        sqlx::query("UPDATE model_releases SET created_at = $2 WHERE id = $1")
            .bind(release_id)
            .bind((chrono::Utc::now() - chrono::Duration::hours(7)).to_rfc3339())
            .execute(&pool)
            .await
            .expect("age release");

        state.repo_store = state.repo_store.clone().with_acquire_busy(true);
        crate::models::sweep::sweep_once(&state)
            .await
            .expect("sweep");
        let (state_str, reason) = release_state(&pool, release_id).await;
        assert_eq!(
            state_str, "rejected",
            "the sweep must settle without the repo store"
        );
        assert_eq!(reason.as_deref(), Some("verification timed out"));
        assert!(
            ref_exists(dir.path(), &commit).await,
            "cleanup is pending until the repo store answers"
        );
        let pending: bool =
            sqlx::query_scalar("SELECT ref_cleanup_pending FROM model_releases WHERE id = $1")
                .bind(release_id)
                .fetch_one(&pool)
                .await
                .expect("cleanup flag");
        assert!(pending);

        state.repo_store = state.repo_store.clone().with_acquire_busy(false);
        crate::models::sweep::sweep_once(&state)
            .await
            .expect("sweep retries cleanup");
        assert!(!ref_exists(dir.path(), &commit).await);
        let pending: bool =
            sqlx::query_scalar("SELECT ref_cleanup_pending FROM model_releases WHERE id = $1")
                .bind(release_id)
                .fetch_one(&pool)
                .await
                .expect("cleanup flag");
        assert!(!pending);
    }

    /// Pending ref-cleanup rotates by last attempt, so more than a full
    /// sweep batch of entries that keep failing cannot hold the front of the
    /// batch and starve later releases of their retry.
    #[sqlx::test]
    async fn ref_cleanup_rotation_reaches_later_pending_releases(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (state, release_id, _commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;
        let owner_did = state
            .db
            .get_repo_by_id("r1")
            .await
            .unwrap()
            .unwrap()
            .owner_did;
        // One more than a full sweep batch, so the highest id is outside the
        // batch window until the lower ids are credited with an attempt.
        let total = crate::models::sweep::REF_CLEANUP_BATCH + 1;
        let mut ids = vec![release_id];
        for i in 2..=total {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO model_releases
                     (repo_id, commit_sha, branch, publisher_did, state, manifest_sha256,
                      claim_signature, claim_signature_input, claim_signing_string,
                      claim_body, claim_request_digest, created_at,
                      ref_cleanup_pending)
                 VALUES ('r1', $1, 'main', $2, 'rejected', 'm', 's', 'i', 'ss',
                         decode('00','hex'), $3, $4, TRUE)
                 RETURNING id",
            )
            .bind(format!("commit-{i}"))
            .bind(&owner_did)
            .bind(format!("d{i}"))
            .bind(chrono::Utc::now().to_rfc3339())
            .fetch_one(&pool)
            .await
            .expect("release row");
            ids.push(id);
        }
        sqlx::query(
            "UPDATE model_releases SET state = 'rejected', ref_cleanup_pending = TRUE
             WHERE id = $1",
        )
        .bind(release_id)
        .execute(&pool)
        .await
        .expect("mark pending");

        let first: Vec<i64> = state
            .db
            .model_releases_pending_ref_cleanup(crate::models::sweep::REF_CLEANUP_BATCH)
            .await
            .unwrap()
            .into_iter()
            .map(|(id, _, _, _)| id)
            .collect();
        let batch = crate::models::sweep::REF_CLEANUP_BATCH as usize;
        assert_eq!(first, ids[0..batch].to_vec(), "oldest first");
        assert!(
            !first.contains(&ids[batch]),
            "the newest pending release starts outside the batch window"
        );
        for id in &first {
            state
                .db
                .model_release_ref_cleanup_attempted(*id)
                .await
                .unwrap();
        }
        let second: Vec<i64> = state
            .db
            .model_releases_pending_ref_cleanup(crate::models::sweep::REF_CLEANUP_BATCH)
            .await
            .unwrap()
            .into_iter()
            .map(|(id, _, _, _)| id)
            .collect();
        assert_eq!(
            second[0], ids[batch],
            "an unattempted later release must enter the batch once older ones are attempted: {second:?}"
        );
        assert_eq!(
            second[1], ids[0],
            "the earliest attempted entry stays next in line: {second:?}"
        );
        assert!(
            !second.contains(&ids[batch - 1]),
            "the most recently attempted entry rotates behind the rest: {second:?}"
        );
    }

    /// Cleanup re-validates the release before deleting: a published release's
    /// commit-keyed pin must survive even if a stale cleanup tuple named it.
    #[sqlx::test]
    async fn ref_cleanup_preserves_a_pin_that_is_no_longer_rejected(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, release_id, commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;
        write_release_ref(&state.git_bin, dir.path(), &commit)
            .await
            .expect("write ref");
        let owner_did = state
            .db
            .get_repo_by_id("r1")
            .await
            .unwrap()
            .unwrap()
            .owner_did;

        state.repo_store = state.repo_store.clone().with_acquire_busy(true);
        reject_release(&state, release_id, "test")
            .await
            .expect("reject");
        assert!(ref_exists(dir.path(), &commit).await);

        sqlx::query("UPDATE model_releases SET state = 'published' WHERE id = $1")
            .bind(release_id)
            .execute(&pool)
            .await
            .expect("publish row");
        state.repo_store = state.repo_store.clone().with_acquire_busy(false);
        cleanup_rejected_release_ref(&state, release_id, &owner_did, "model", &commit).await;

        assert!(
            ref_exists(dir.path(), &commit).await,
            "a published release keeps its pin"
        );
        let pending: bool =
            sqlx::query_scalar("SELECT ref_cleanup_pending FROM model_releases WHERE id = $1")
                .bind(release_id)
                .fetch_one(&pool)
                .await
                .expect("cleanup flag");
        assert!(
            !pending,
            "the stale cleanup flag clears instead of retrying forever"
        );
    }

    /// If the release row is gone (its repo was purged and the name reused),
    /// the commit-keyed ref belongs to the replacement repo and must survive.
    #[sqlx::test]
    async fn ref_cleanup_leaves_a_replacement_repos_pin_when_the_release_row_is_gone(
        pool: sqlx::PgPool,
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, release_id, commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;
        write_release_ref(&state.git_bin, dir.path(), &commit)
            .await
            .expect("write ref");
        let owner_did = state
            .db
            .get_repo_by_id("r1")
            .await
            .unwrap()
            .unwrap()
            .owner_did;
        state.repo_store = state.repo_store.clone().with_acquire_busy(true);
        reject_release(&state, release_id, "test")
            .await
            .expect("reject");
        assert!(ref_exists(dir.path(), &commit).await);

        sqlx::query("DELETE FROM model_releases WHERE id = $1")
            .bind(release_id)
            .execute(&pool)
            .await
            .expect("delete release row");
        state.repo_store = state.repo_store.clone().with_acquire_busy(false);
        cleanup_rejected_release_ref(&state, release_id, &owner_did, "model", &commit).await;

        assert!(
            ref_exists(dir.path(), &commit).await,
            "the replacement repo's pin must survive"
        );
    }

    /// A slow repo store must not hold the sweep past the configured acquire
    /// timeout: cleanup gives up for this sweep and stays pending for a later one.
    #[sqlx::test]
    async fn ref_cleanup_bounds_repo_acquisition_to_the_configured_timeout(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, release_id, commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;
        write_release_ref(&state.git_bin, dir.path(), &commit)
            .await
            .expect("write ref");
        let owner_did = state
            .db
            .get_repo_by_id("r1")
            .await
            .unwrap()
            .unwrap()
            .owner_did;
        state.repo_store = state.repo_store.clone().with_acquire_busy(true);
        reject_release(&state, release_id, "test")
            .await
            .expect("reject");

        let mut cfg = (*state.config).clone();
        cfg.git_acquire_timeout_secs = 1;
        state.config = std::sync::Arc::new(cfg);
        state.repo_store = state
            .repo_store
            .clone()
            .with_acquire_busy(false)
            .with_acquire_delay(std::time::Duration::from_secs(5));
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            cleanup_rejected_release_ref(&state, release_id, &owner_did, "model", &commit),
        )
        .await
        .expect("acquisition must be bounded by git_acquire_timeout_secs");
        assert!(
            ref_exists(dir.path(), &commit).await,
            "cleanup stays pending after the acquire timeout"
        );
        let pending: bool =
            sqlx::query_scalar("SELECT ref_cleanup_pending FROM model_releases WHERE id = $1")
                .bind(release_id)
                .fetch_one(&pool)
                .await
                .expect("cleanup flag");
        assert!(pending);

        wait_for_no_inflight_acquires(&state).await;
        state.repo_store = state
            .repo_store
            .clone()
            .with_acquire_busy(false)
            .with_acquire_delay(std::time::Duration::from_millis(0));
        cleanup_rejected_release_ref(&state, release_id, &owner_did, "model", &commit).await;
        assert!(
            !ref_exists(dir.path(), &commit).await,
            "cleanup completes once the repo answers"
        );
    }

    /// A stalled repository acquire during verification must shed with the
    /// repo-unavailable outage after git_acquire_timeout_secs instead of
    /// holding the verify pass forever or counting an error against the release.
    #[sqlx::test]
    async fn verify_release_bounds_repo_acquisition_without_rejecting(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, release_id, _commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;

        let mut cfg = (*state.config).clone();
        cfg.git_acquire_timeout_secs = 1;
        state.config = std::sync::Arc::new(cfg);
        state.repo_store = state
            .repo_store
            .clone()
            .with_acquire_delay(std::time::Duration::from_secs(2));

        let err = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            verify_release(&state, release_id),
        )
        .await
        .expect("verification acquire must be bounded by git_acquire_timeout_secs")
        .expect_err("a stalled acquire is an outage");
        assert!(
            matches!(err, AppError::RepoUnavailable),
            "expected RepoUnavailable, got {err:?}"
        );
        assert_eq!(
            release_state(&pool, release_id).await.0,
            "verifying",
            "an outage must not reject the release"
        );
        // Let the detached acquisition (and its pool clone) finish before the
        // test database is torn down.
        wait_for_no_inflight_acquires(&state).await;
    }

    /// Wait until every detached acquisition started by `state` has finished.
    async fn wait_for_no_inflight_acquires(state: &crate::state::AppState) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(8);
        while state.repo_store.inflight_acquire_len() > 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the detached acquisition must finish on its own"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// A holder of the repo-slug advisory lock must not stall ref cleanup past
    /// the configured acquire budget; cleanup stays pending and a later sweep
    /// removes the pin once the lock is free.
    #[sqlx::test]
    async fn ref_cleanup_bounds_the_repo_slug_lock_wait(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, release_id, commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;
        write_release_ref(&state.git_bin, dir.path(), &commit)
            .await
            .expect("write ref");
        let owner_did = state
            .db
            .get_repo_by_id("r1")
            .await
            .unwrap()
            .unwrap()
            .owner_did;
        state.repo_store = state.repo_store.clone().with_acquire_busy(true);
        reject_release(&state, release_id, "test")
            .await
            .expect("reject");
        state.repo_store = state.repo_store.clone().with_acquire_busy(false);

        let mut cfg = (*state.config).clone();
        cfg.git_acquire_timeout_secs = 1;
        state.config = std::sync::Arc::new(cfg);
        let held = state
            .db
            .lock_repo_slug_tx(&owner_did, "model", std::time::Duration::from_secs(60))
            .await
            .expect("hold the repo-slug lock");
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            cleanup_rejected_release_ref(&state, release_id, &owner_did, "model", &commit),
        )
        .await
        .expect("the repo-slug lock wait must be bounded by git_acquire_timeout_secs");
        held.rollback().await.expect("release the repo-slug lock");
        assert!(
            ref_exists(dir.path(), &commit).await,
            "cleanup stays pending after the lock timeout"
        );
        let pending: bool =
            sqlx::query_scalar("SELECT ref_cleanup_pending FROM model_releases WHERE id = $1")
                .bind(release_id)
                .fetch_one(&pool)
                .await
                .expect("cleanup flag");
        assert!(pending);
        cleanup_rejected_release_ref(&state, release_id, &owner_did, "model", &commit).await;
        assert!(
            !ref_exists(dir.path(), &commit).await,
            "cleanup completes once the repo-slug lock is free"
        );
    }

    /// A cleanup completion from before a newer re-arm must not clear the
    /// newly armed pending flag.
    #[sqlx::test]
    async fn a_newer_cleanup_rearm_is_not_erased_by_an_older_completion(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (state, release_id, commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;
        write_release_ref(&state.git_bin, dir.path(), &commit)
            .await
            .expect("write ref");
        state
            .db
            .model_reject_release(release_id, "test")
            .await
            .expect("reject");

        let old_token = state
            .db
            .model_release_ref_cleanup_attempted(release_id)
            .await
            .expect("attempt token");
        state
            .db
            .model_mark_rejected_ref_cleanup_pending(release_id)
            .await
            .expect("newer re-arm");
        state
            .db
            .model_release_ref_cleanup_done(release_id, &old_token)
            .await
            .expect("older completion");
        let pending: bool =
            sqlx::query_scalar("SELECT ref_cleanup_pending FROM model_releases WHERE id = $1")
                .bind(release_id)
                .fetch_one(&pool)
                .await
                .expect("cleanup flag");
        assert!(
            pending,
            "the newer re-arm must survive the older completion"
        );

        let owner_did = state
            .db
            .get_repo_by_id("r1")
            .await
            .unwrap()
            .unwrap()
            .owner_did;
        cleanup_rejected_release_ref(&state, release_id, &owner_did, "model", &commit).await;
        assert!(
            !ref_exists(dir.path(), &commit).await,
            "the re-armed cleanup removes the pin"
        );
    }

    /// A cleanup that deletes the pin and then races a newer re-arm must not
    /// clear the re-armed pending flag.
    #[cfg(unix)]
    #[sqlx::test]
    async fn a_cleanup_completion_does_not_erase_a_late_rearm_after_deletion(pool: sqlx::PgPool) {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, release_id, commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;
        write_release_ref(&state.git_bin, dir.path(), &commit)
            .await
            .expect("write ref");
        let owner_did = state
            .db
            .get_repo_by_id("r1")
            .await
            .unwrap()
            .unwrap()
            .owner_did;
        state.repo_store = state.repo_store.clone().with_acquire_busy(true);
        reject_release(&state, release_id, "test")
            .await
            .expect("reject");
        state.repo_store = state.repo_store.clone().with_acquire_busy(false);

        let real_git = String::from_utf8(
            std::process::Command::new("which")
                .arg("git")
                .output()
                .expect("which git")
                .stdout,
        )
        .expect("utf-8");
        let deleted = dir.path().join("ref-deleted");
        let resume = dir.path().join("resume-cleanup");
        let shim = dir.path().join("fake-git");
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"update-ref\" ] && [ \"$2\" = \"-d\" ]; then\n  {git} \"$@\" || exit $?\n  : > '{deleted}'\n  while [ ! -e '{resume}' ]; do sleep 0.01; done\n  exit 0\nfi\nexec {git} \"$@\"\n",
                git = real_git.trim(),
                deleted = deleted.display(),
                resume = resume.display(),
            ),
        )
        .expect("shim");
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        state.git_bin = shim.to_str().expect("utf-8 path").to_string();

        let task = {
            let state = state.clone();
            let owner_did = owner_did.clone();
            let commit = commit.clone();
            tokio::spawn(async move {
                cleanup_rejected_release_ref(&state, release_id, &owner_did, "model", &commit).await
            })
        };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while !deleted.exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "cleanup must reach the ref delete"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        // The verifier wrote its pin late and then re-armed cleanup on a
        // publish error, while this cleanup is paused after deleting the ref.
        write_release_ref(&state.git_bin, dir.path(), &commit)
            .await
            .expect("late ref write");
        state
            .db
            .model_mark_rejected_ref_cleanup_pending(release_id)
            .await
            .expect("late re-arm");
        std::fs::write(&resume, "go").expect("resume cleanup");
        tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("cleanup finishes")
            .expect("cleanup task");

        assert!(
            ref_exists(dir.path(), &commit).await,
            "the late-written pin is still there"
        );
        let pending: bool =
            sqlx::query_scalar("SELECT ref_cleanup_pending FROM model_releases WHERE id = $1")
                .bind(release_id)
                .fetch_one(&pool)
                .await
                .expect("cleanup flag");
        assert!(
            pending,
            "the older cleanup completion must not clear the newer re-arm"
        );

        state.git_bin = "git".to_string();
        cleanup_rejected_release_ref(&state, release_id, &owner_did, "model", &commit).await;
        assert!(
            !ref_exists(dir.path(), &commit).await,
            "the re-armed cleanup removes the late pin"
        );
    }

    /// If a rejection that reached the error limit cannot settle (e.g. a
    /// transient database failure), its reason stays pending and the next pass
    /// retries the reject instead of restarting verification.
    #[sqlx::test]
    async fn a_failed_reject_is_retried_before_verification(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, release_id, commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;
        write_release_ref(&state.git_bin, dir.path(), &commit)
            .await
            .expect("write ref");
        state.git_bin = "/nonexistent/git".to_string();

        sqlx::query(
            "CREATE FUNCTION refuse_reject() RETURNS trigger AS $$
             BEGIN RAISE EXCEPTION 'reject blocked'; END; $$ LANGUAGE plpgsql",
        )
        .execute(&pool)
        .await
        .expect("refuse_reject function");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE TRIGGER refuse_reject BEFORE UPDATE OF state ON model_releases
             FOR EACH ROW WHEN (OLD.id = {release_id}) EXECUTE FUNCTION refuse_reject()"
        )))
        .execute(&pool)
        .await
        .expect("refuse_reject trigger");

        let mut failing = std::collections::HashMap::new();
        failing.insert(
            release_id,
            Failing {
                errors: MAX_ERRORS - 1,
                outages: 0,
                retry_at: std::time::Instant::now(),
                rejection: None,
            },
        );
        verify_pass(&state, &mut failing).await;
        assert_eq!(
            release_state(&pool, release_id).await.0,
            "verifying",
            "the failed settle leaves the row verifying"
        );
        let f = failing
            .get(&release_id)
            .expect("the pending rejection must be kept");
        assert!(
            f.rejection.is_some(),
            "the rejection reason must survive a failed settle"
        );

        sqlx::query("DROP TRIGGER refuse_reject ON model_releases")
            .execute(&pool)
            .await
            .expect("drop trigger");
        state.git_bin = "git".to_string();
        failing
            .get_mut(&release_id)
            .expect("pending rejection entry")
            .retry_at = std::time::Instant::now();
        verify_pass(&state, &mut failing).await;
        assert_eq!(
            release_state(&pool, release_id).await.0,
            "rejected",
            "the retried reject must settle before any further verification"
        );
        assert!(
            !failing.contains_key(&release_id),
            "a settled rejection leaves the retry map"
        );
        assert!(
            !ref_exists(dir.path(), &commit).await,
            "the hidden pin is removed once the reject settles"
        );
    }

    /// A long verification pass that overlaps a rejection must not recreate
    /// the rejected release's hidden ref, even transiently.
    #[sqlx::test]
    async fn a_rejection_during_a_pass_skips_the_publish_ref(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, release_id, commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;

        // Log every `update-ref` while otherwise behaving like git, so a
        // transient ref write followed by the NotVerifying cleanup is still
        // caught.
        let real_git = String::from_utf8(
            std::process::Command::new("which")
                .arg("git")
                .output()
                .expect("which git")
                .stdout,
        )
        .expect("utf-8");
        let log = dir.path().join("ref-writes.log");
        let shim = dir.path().join("fake-git");
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"update-ref\" ]; then printf '%s\\n' \"$*\" >> '{}'\nfi\nexec {} \"$@\"\n",
                log.display(),
                real_git.trim()
            ),
        )
        .expect("shim");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        state.git_bin = shim.to_str().expect("utf-8 path").to_string();
        state.repo_store = state
            .repo_store
            .clone()
            .with_acquire_delay(std::time::Duration::from_secs(3));

        let task = {
            let state = state.clone();
            tokio::spawn(async move { verify_release(&state, release_id).await })
        };
        // Let the pass park on acquire, then settle the reject in the database
        // (as the worker, stale sweep or manifest failure path can).
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        state
            .db
            .model_reject_release(release_id, "concurrent reject")
            .await
            .expect("settle reject during the pass");

        task.await
            .expect("verify task joins")
            .expect("verify returns without recreating the pin");
        assert_eq!(release_state(&pool, release_id).await.0, "rejected");
        assert!(
            !ref_exists(dir.path(), &commit).await,
            "a rejected release's pin must stay gone"
        );
        let writes = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(
            !writes.contains("refs/gitlawb/releases/"),
            "a rejected release's ref must not be written: {writes}"
        );
    }

    /// A pending rejection that falls outside the oldest verifying batch
    /// window must still be retried, not dropped and re-verified.
    #[sqlx::test]
    async fn a_pending_reject_outside_the_batch_window_is_still_retried(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut state, _release_id, _commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;
        state.git_bin = "/nonexistent/git".to_string();

        // Fill the oldest batch window with rows strictly older than the
        // pending rejection so the pending reject sits outside `ids`.
        for i in 0..=VERIFY_BATCH {
            sqlx::query(
                "INSERT INTO model_releases
                     (repo_id, commit_sha, branch, publisher_did, state, manifest_sha256,
                      claim_signature, claim_signature_input, claim_signing_string,
                      claim_body, claim_request_digest, created_at)
                 VALUES ('r1', $1, 'main', $1, 'verifying', 'x', 's', 'i', 'ss',
                         decode('00','hex'), $1, $2)",
            )
            .bind(format!("older-{i}"))
            .bind(format!("2019-01-01T00:00:{i:02}Z"))
            .execute(&pool)
            .await
            .expect("older verifying row");
        }
        let pending_id: i64 = sqlx::query_scalar(
            "INSERT INTO model_releases
                 (repo_id, commit_sha, branch, publisher_did, state, manifest_sha256,
                  claim_signature, claim_signature_input, claim_signing_string,
                  claim_body, claim_request_digest, created_at)
             VALUES ('r1', 'pending', 'main', 'pending', 'verifying', 'x', 's', 'i', 'ss',
                     decode('00','hex'), 'pending', '2020-01-01T00:00:00Z')
             RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .expect("pending reject row");

        let mut failing = std::collections::HashMap::new();
        failing.insert(
            pending_id,
            Failing {
                errors: MAX_ERRORS,
                outages: 0,
                retry_at: std::time::Instant::now(),
                rejection: Some("verification failed repeatedly".to_string()),
            },
        );
        let selected = state
            .db
            .model_verifying_ids(VERIFY_BATCH + failing.len() as i64)
            .await
            .expect("selected verifying ids");
        assert!(
            !selected.contains(&pending_id),
            "the pending reject must start outside the selection window: {selected:?}"
        );
        verify_pass(&state, &mut failing).await;
        assert_eq!(
            release_state(&pool, pending_id).await.0,
            "rejected",
            "a pending reject outside the batch window must still settle"
        );
        assert!(
            !failing.contains_key(&pending_id),
            "a settled rejection leaves the retry map"
        );
    }

    /// Rejecting a release removes the hidden pin a failed pass left behind,
    /// and leaves the ref of a release that is actually published alone.
    #[sqlx::test]
    async fn rejecting_a_release_drops_its_pin_but_not_a_published_ones(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let (state, release_id, commit) =
            verify_fixture(&pool, dir.path(), &[("a.txt", b"hi\n")], &["a.txt"]).await;
        write_release_ref(&state.git_bin, dir.path(), &commit)
            .await
            .expect("write ref");
        assert!(ref_exists(dir.path(), &commit).await);
        reject_release(&state, release_id, "test")
            .await
            .expect("reject");
        assert_eq!(release_state(&pool, release_id).await.0, "rejected");
        assert!(!ref_exists(dir.path(), &commit).await, "pin must be gone");

        sqlx::query("UPDATE model_releases SET state = 'published' WHERE id = $1")
            .bind(release_id)
            .execute(&pool)
            .await
            .expect("publish");
        write_release_ref(&state.git_bin, dir.path(), &commit)
            .await
            .expect("write ref");
        reject_release(&state, release_id, "late")
            .await
            .expect("no-op reject");
        assert_eq!(release_state(&pool, release_id).await.0, "published");
        assert!(
            ref_exists(dir.path(), &commit).await,
            "published keeps its pin"
        );
    }

    /// A git-stored file past the metadata read cap still verifies: the
    /// blob is hashed as a stream, never held whole.
    #[sqlx::test]
    async fn a_9_mib_git_file_verifies(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let big = vec![b'a'; 9 * 1024 * 1024];
        let (state, release_id, _commit) =
            verify_fixture(&pool, dir.path(), &[("big.txt", &big)], &["big.txt"]).await;
        verify_release(&state, release_id).await.expect("verify");
        let (state_str, reason) = release_state(&pool, release_id).await;
        assert_eq!(state_str, "published", "{reason:?}");
    }

    #[sqlx::test]
    async fn a_9_mib_git_file_with_a_wrong_hash_is_rejected(pool: sqlx::PgPool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let big = vec![b'a'; 9 * 1024 * 1024];
        let (state, release_id, _commit) =
            verify_fixture(&pool, dir.path(), &[("big.txt", &big)], &["big.txt"]).await;
        // Rewrite the manifest with a wrong sha256 for the same file.
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let raw = std::fs::read(dir.path().join(".twigpine/model-release.json")).expect("read");
        let mut manifest: Manifest = serde_json::from_slice(&raw).expect("manifest");
        manifest.files[0].sha256 = twigpine_core::cid::sha256_hex(b"other");
        let bytes = manifest.to_bytes().expect("bytes");
        let sig = twigpine_core::model::manifest::sign(&signing, &bytes);
        std::fs::write(dir.path().join(".twigpine/model-release.json"), &bytes).expect("m");
        std::fs::write(dir.path().join(".twigpine/model-release.sig"), sig).expect("s");
        git(dir.path(), &["add", ".twigpine"]);
        git(
            dir.path(),
            &[
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-q",
                "--amend",
                "-m",
                "r1",
            ],
        );
        let commit = git(dir.path(), &["rev-parse", "HEAD"]);
        sqlx::query("UPDATE model_releases SET commit_sha = $1 WHERE id = $2")
            .bind(&commit)
            .bind(release_id)
            .execute(&pool)
            .await
            .expect("update");
        sqlx::query("UPDATE model_releases SET manifest_sha256 = $1 WHERE id = $2")
            .bind(twigpine_core::cid::sha256_hex(&bytes))
            .bind(release_id)
            .execute(&pool)
            .await
            .expect("update");
        verify_release(&state, release_id)
            .await
            .expect("verify call");
        let (state_str, reason) = release_state(&pool, release_id).await;
        assert_eq!(state_str, "rejected", "{reason:?}");
        assert!(reason
            .expect("reason")
            .contains("git blob does not match the manifest"));
    }

    /// Distinct invalid-UTF-8 names must not collapse onto a manifest entry
    /// named with U+FFFD: the committed-subset check compares raw bytes.
    #[sqlx::test]
    async fn an_invalid_utf8_name_does_not_match_a_replacement_char_name(pool: sqlx::PgPool) {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let (state, release_id, _commit) = verify_fixture(
            &pool,
            dir.path(),
            &[("\u{FFFD}.bin", b"x")],
            &["\u{FFFD}.bin"],
        )
        .await;
        let bad = std::ffi::OsStr::from_bytes(b"\xFF.bin");
        std::fs::write(dir.path().join(bad), b"smuggled").expect("bad name");
        git(dir.path(), &["add", "-A"]);
        git(
            dir.path(),
            &[
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-q",
                "--amend",
                "-m",
                "r1",
            ],
        );
        let commit = git(dir.path(), &["rev-parse", "HEAD"]);
        sqlx::query("UPDATE model_releases SET commit_sha = $1 WHERE id = $2")
            .bind(&commit)
            .bind(release_id)
            .execute(&pool)
            .await
            .expect("update");
        verify_release(&state, release_id)
            .await
            .expect("verify call");
        let (state_str, reason) = release_state(&pool, release_id).await;
        assert_eq!(state_str, "rejected", "{reason:?}");
        assert!(reason
            .expect("reason")
            .contains("committed but not in the manifest"));
    }
}
