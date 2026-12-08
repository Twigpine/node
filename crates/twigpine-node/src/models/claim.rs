//! Release claim: the commit point. The ordered checks from KTD5 run here;
//! the check-then-act tail (other-verifying probe, quota reservation, release
//! insert) runs inside one transaction under the claim advisory lock.

use twigpine_core::model::manifest::{Manifest, StorageKind};

use crate::db::model_queries::ClaimPersist;
use crate::db::RepoRecord;
use crate::error::AppError;
use crate::state::AppState;

use super::{ReleaseRow, CLAIM_LOCK_KEY};

/// Everything the handler verified about the signed request, threaded so the
/// release row is the replay ledger: a replayed claim resolves by request
/// digest to the original row instead of writing a second one.
pub struct ClaimMaterial {
    pub request_digest: String,
    pub signature: String,
    pub signature_input: String,
    pub signing_string: String,
    pub body: Vec<u8>,
}

fn bad_request(msg: impl Into<String>) -> AppError {
    AppError::BadRequest(msg.into())
}

/// Hard cap on the bytes a `git show` of release metadata may return: a
/// manifest listing every file of a large model is still a few hundred KiB,
/// so 8 MiB is generous and a blob beyond it cannot be a real manifest.
const MAX_RELEASE_METADATA_BYTES: usize = 8 * 1024 * 1024;

pub(crate) async fn git_show(
    git_bin: &str,
    disk_path: &std::path::Path,
    commit: &str,
    path: &str,
) -> Result<Option<Vec<u8>>, AppError> {
    let spec = format!("{commit}:{path}");
    let out = crate::git::store::run_git_bounded_capped(
        git_bin,
        disk_path,
        &["show", &spec],
        b"",
        std::time::Duration::from_secs(30),
        "git show",
        MAX_RELEASE_METADATA_BYTES,
    )
    .await
    .map_err(
        |e| match e.downcast_ref::<crate::git::store::OutputTooLarge>() {
            Some(big) => bad_request(format!(
                "{path} exceeds the {} byte limit for release metadata",
                big.limit
            )),
            None => AppError::Internal(e),
        },
    )?;
    if out.status.success() {
        return Ok(Some(out.stdout));
    }
    match out.status.code() {
        // Path missing inside a real commit: honest absence.
        Some(128) => Ok(None),
        _ => Err(AppError::Internal(anyhow::anyhow!(
            "git show {spec} failed: {}",
            String::from_utf8_lossy(&out.stderr)
                .chars()
                .take(256)
                .collect::<String>()
        ))),
    }
}

pub async fn commit_exists(
    git_bin: &str,
    disk_path: &std::path::Path,
    sha: &str,
) -> Result<bool, AppError> {
    let out = crate::git::store::run_git_bounded(
        git_bin,
        disk_path,
        &["cat-file", "-e", &format!("{sha}^{{commit}}")],
        b"",
        std::time::Duration::from_secs(30),
        "git cat-file",
    )
    .await
    .map_err(AppError::Internal)?;
    Ok(out.status.success())
}

/// Read and anchor-verify the release manifest at `commit`. The verifying key
/// comes from the repo owner DID (the independent anchor), never the artifact.
pub(crate) async fn read_verified_manifest(
    git_bin: &str,
    disk_path: &std::path::Path,
    commit: &str,
    owner_did: &str,
) -> Result<(Vec<u8>, Manifest), AppError> {
    let manifest_bytes = git_show(
        git_bin,
        disk_path,
        commit,
        crate::models::RELEASE_MANIFEST_PATH,
    )
    .await?
    .ok_or_else(|| bad_request("commit carries no .twigpine/model-release.json"))?;
    let sig_text = git_show(git_bin, disk_path, commit, crate::models::RELEASE_SIG_PATH)
        .await?
        .ok_or_else(|| bad_request("commit carries no .twigpine/model-release.sig"))?;
    let sig_text =
        String::from_utf8(sig_text).map_err(|_| bad_request("model-release.sig is not utf-8"))?;
    let did: twigpine_core::did::Did = crate::db::canonical_did(owner_did)
        .parse()
        .map_err(|_| bad_request("repo owner DID does not resolve"))?;
    let manifest = twigpine_core::model::manifest::verify(&manifest_bytes, &sig_text, &did)
        .map_err(|e| bad_request(format!("manifest signature rejected: {e}")))?;
    Ok((manifest_bytes, manifest))
}

/// Claim `commit` on `branch` as a model release. The handler has already
/// proven the feature flag, the owner gate, and full publicity; everything
/// from the manifest read down runs here.
pub async fn claim_release(
    state: &AppState,
    record: &RepoRecord,
    caller: &str,
    commit: &str,
    branch: &str,
    material: &ClaimMaterial,
) -> Result<ReleaseRow, AppError> {
    let db = &state.db;
    // Git reads run against the checkout the RepoStore manages for this
    // repo, the same path acquire() hands every other handler; the row's
    // disk_path string is not the source of truth.
    let disk_path = state
        .repo_store
        .acquire(&record.owner_did, &record.name)
        .await
        .map_err(crate::api::repos::acquire_app_error)?;

    if !commit_exists(&state.git_bin, &disk_path, commit).await? {
        return Err(bad_request("commit not found in this repository"));
    }
    let (manifest_bytes, manifest) =
        read_verified_manifest(&state.git_bin, &disk_path, commit, &record.owner_did).await?;
    let expected_repo = format!(
        "{}/{}",
        crate::db::canonical_did(&record.owner_did),
        record.name
    );
    if manifest.repo != expected_repo {
        return Err(bad_request("manifest names a different repository"));
    }
    if manifest.reconstruction.is_none()
        && manifest
            .files
            .iter()
            .any(|f| matches!(f.storage, StorageKind::Chunked))
    {
        return Err(bad_request(
            "chunked files declared but the manifest has no reconstruction object",
        ));
    }
    let m_sha = twigpine_core::cid::sha256_hex(&manifest_bytes);
    let rec_sha = manifest.reconstruction.as_ref().map(|r| r.sha256.clone());
    let blocks = super::referenced_blocks(state, &manifest).await?;

    // Exact replay resolves before the parent publicity check: a parent made
    // private since the first claim must not turn the recorded row into a
    // rejection. The lookup repeats under the claim lock below, before any
    // insert, so a first claim still serializes correctly.
    if let Some(existing) = db.model_release_by_digest(&material.request_digest).await? {
        return Ok(existing);
    }

    // Resolve the declared parent before the transaction: the repo lookup
    // uses its own pool connection and must not sit behind the global
    // advisory lock, where pool pressure would stall every claim.
    let parent = match &manifest.parent {
        None => None,
        Some(parent) => {
            let (powner, pname) = parent
                .repo
                .split_once('/')
                .ok_or_else(|| bad_request("declared parent repo is not owner/name"))?;
            // A parent only confers blocks while its repo is fully public:
            // a withdrawn parent cannot launder references.
            let (precord, prules) =
                crate::api::authorize_repo_read(state, powner, pname, Some(caller), "/").await?;
            // A mirror parent row fails closed the same way: its publicity
            // pair is vacuous.
            if !precord.is_public || !prules.is_empty() || precord.id.contains('/') {
                return Err(bad_request(
                    "declared parent's repo is no longer fully public",
                ));
            }
            Some((precord.id, parent.commit.clone()))
        }
    };

    let mut tx = db.model_begin().await?;
    db.model_tx_advisory_lock(&mut tx, CLAIM_LOCK_KEY).await?;
    // The claim's node-cap check must serialize against the admission-side
    // ledger writes the PUT path takes under MODEL_ADMIT_LOCK.
    db.model_tx_advisory_lock(&mut tx, crate::db::model_queries::MODEL_ADMIT_LOCK)
        .await?;

    // Replay by request digest, then idempotent re-claim by (repo, commit):
    // both return the original row, whatever its state. A rejected release
    // is final for that commit: verification judges the pinned, immutable
    // commit, so a retry would re-run the same checks, and the publisher
    // retries by minting a new commit.
    if let Some(existing) = db
        .model_tx_release_by_digest(&mut tx, &material.request_digest)
        .await?
    {
        tx.commit().await?;
        return Ok(existing);
    }
    if let Some(existing) = db
        .model_tx_release_by_commit(&mut tx, &record.id, commit)
        .await?
    {
        tx.commit().await?;
        return Ok(existing);
    }

    // Lock the referenced block rows so a racing sweep cannot delete one
    // mid-claim, and require each to exist.
    if !blocks.is_empty() {
        let present: std::collections::HashSet<String> = db
            .model_tx_lock_present_blocks(&mut tx, &blocks)
            .await?
            .into_iter()
            .collect();
        if let Some(missing) = blocks.iter().find(|b| !present.contains(b.as_str())) {
            return Err(bad_request(format!(
                "manifest references block {} which is not stored on this node",
                missing.get(..16).unwrap_or(missing)
            )));
        }
    }

    // Authorization: every referenced block must arrive through the caller's
    // open session, a live release of the caller's, or the declared parent.
    let caller_session_blocks: std::collections::HashSet<String> = db
        .model_tx_session_blocks(&mut tx, caller)
        .await?
        .into_iter()
        .collect();
    let caller_release_blocks: std::collections::HashSet<String> = db
        .model_tx_publisher_release_blocks(&mut tx, caller)
        .await?
        .into_iter()
        .collect();
    let parent_blocks: std::collections::HashSet<String> = match &parent {
        None => std::collections::HashSet::new(),
        Some((prepo_id, pcommit)) => {
            // Existence of a published parent release is the check, not its
            // block links: an all-Git parent links no blocks yet still
            // stands as a parent.
            // The pre-transaction check can go stale: a rule committed since
            // then must not let the claim admit parent-only blocks.
            if !db.model_tx_parent_still_public(&mut tx, prepo_id).await? {
                return Err(bad_request(
                    "declared parent's repo is no longer fully public",
                ));
            }
            let published = db
                .model_tx_release_by_commit(&mut tx, prepo_id, pcommit)
                .await?
                .is_some_and(|r| r.state == "published");
            if !published {
                return Err(bad_request(
                    "declared parent is not a published release on this node",
                ));
            }
            db.model_tx_release_blocks_at_commit(&mut tx, prepo_id, pcommit)
                .await?
                .into_iter()
                .collect()
        }
    };
    for b in &blocks {
        let allowed = caller_session_blocks.contains(b)
            || caller_release_blocks.contains(b)
            || parent_blocks.contains(b);
        if !allowed {
            return Err(bad_request(format!(
                "block {} is not reachable through an open session, a prior \
                 release, or the declared parent",
                b.get(..16).unwrap_or(b)
            )));
        }
    }

    // One verifying release per publisher.
    if db.model_tx_has_verifying(&mut tx, caller).await? {
        return Err(AppError::Conflict(
            "another release is still verifying; wait for it to settle".into(),
        ));
    }

    // New bytes are the distinct blocks not already claimed by any live
    // release anywhere: first claimer pays, dedup stays free.
    let new_bytes = db.model_tx_unclaimed_bytes(&mut tx, &blocks).await?;

    // Per-identity quota, atomically.
    let did_cap = state.config.model_quota_bytes as i64;
    let admitted = db
        .model_tx_reserve_quota(&mut tx, caller, new_bytes, did_cap)
        .await?;
    if new_bytes > 0 && admitted.is_none() {
        return Err(bad_request(format!(
            "per-publisher model quota ({did_cap} bytes) would be exceeded"
        )));
    }

    let persist = ClaimPersist {
        signature: material.signature.clone(),
        signature_input: material.signature_input.clone(),
        signing_string: material.signing_string.clone(),
        body: material.body.clone(),
        request_digest: material.request_digest.clone(),
    };
    let row = db
        .model_tx_insert_release(
            &mut tx,
            &record.id,
            commit,
            branch,
            caller,
            &m_sha,
            rec_sha.as_deref(),
            &persist,
        )
        .await?;
    let release_id = row.id;

    // Claimed blocks leave the caller's open sessions' charge: the
    // release now carries them. This must precede the node-cap check or
    // the just-claimed bytes count twice (once under quota, once under
    // the sessions they still appear linked to).
    db.model_tx_link_release_blocks(&mut tx, release_id, caller, &blocks)
        .await?;

    // Node-wide quota in the same transaction: claimed bytes plus open
    // session bytes.
    let node_cap = state.config.model_node_quota_bytes as i64;
    let node_total = db.model_tx_node_used(&mut tx).await?;
    if node_total > node_cap {
        return Err(AppError::TooManyRequests(format!(
            "node model storage cap ({node_cap} bytes) would be exceeded"
        )));
    }

    tx.commit().await?;

    // Pin the commit under the hidden release ref now: between claim and
    // publish a force-push plus gc could drop the commit the verifier
    // needs. Best-effort; the publish path writes it again.
    if let Err(e) = super::verify::write_release_ref(&state.git_bin, &disk_path, commit).await {
        tracing::warn!(%commit, "release ref write at claim failed: {e}");
    }
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &std::path::Path, args: &[&str]) {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git runs");
        assert!(out.status.success(), "git {args:?} failed");
    }

    #[tokio::test]
    async fn an_oversized_metadata_blob_is_a_bad_request() {
        let dir = tempfile::tempdir().expect("tempdir");
        git(dir.path(), &["init", "-q", "-b", "main"]);
        std::fs::create_dir_all(dir.path().join(".twigpine")).expect("mkdir");
        std::fs::write(
            dir.path().join(".twigpine/model-release.json"),
            vec![b' '; 9 * 1024 * 1024],
        )
        .expect("write");
        git(dir.path(), &["add", "."]);
        git(
            dir.path(),
            &[
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-qm",
                "c",
            ],
        );
        let out = git_show("git", dir.path(), "HEAD", ".twigpine/model-release.json").await;
        assert!(matches!(out, Err(AppError::BadRequest(_))), "{out:?}");
    }

    #[tokio::test]
    async fn a_missing_git_binary_stays_internal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out = git_show("/nonexistent/git", dir.path(), "HEAD", "x").await;
        assert!(matches!(out, Err(AppError::Internal(_))), "{out:?}");
    }
}
