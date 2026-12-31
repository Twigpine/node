//! Issue API endpoints — issues stored as git refs.

use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::AuthenticatedDid;
use crate::db::IssueComment;
use crate::error::{AppError, Result};
use crate::git::issues as git_issues;
use crate::state::AppState;
#[derive(Debug, Default, Deserialize)]
pub struct ListIssuesQuery {
    pub limit: Option<usize>,
    pub after: Option<String>,
}

const DEFAULT_ISSUE_PAGE_LIMIT: usize = 200;
const MAX_ISSUE_PAGE_LIMIT: usize = 200;

#[derive(Debug, Deserialize)]
pub struct CreateIssueRequest {
    pub title: String,
    pub body: Option<String>,
    /// Signed JSON payload (optional — if provided, stored as-is for verification)
    pub signed_payload: Option<serde_json::Value>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IssueRecord {
    pub id: String,
    pub title: String,
    pub body: Option<String>,
    pub author: Option<String>,
    pub created_at: String,
    pub status: String,
    pub signed_payload: Option<serde_json::Value>,
}

/// POST /api/v1/repos/{owner}/{repo}/issues
pub async fn create_issue(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthenticatedDid>,
    Path((owner, repo)): Path<(String, String)>,
    Json(req): Json<CreateIssueRequest>,
) -> Result<(StatusCode, Json<IssueRecord>)> {
    // Authorize the caller as a reader before accepting an issue: a non-reader
    // must not be able to file an issue against a private repo they cannot read.
    // Mirrors create_issue_comment / create_review / create_bounty.
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &repo, Some(auth.0.as_str()), "/").await?;

    let issue_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    let issue = IssueRecord {
        id: issue_id.clone(),
        title: req.title.clone(),
        body: req.body.clone(),
        author: Some(auth.0),
        created_at: now,
        status: "open".to_string(),
        signed_payload: req.signed_payload.clone(),
    };

    let json_str = serde_json::to_string(&issue)
        .map_err(|e| AppError::BadRequest(format!("serialization error: {e}")))?;

    let guard = state
        .repo_store
        .acquire_write(&record.owner_did, &record.name)
        .await
        .map_err(|e| crate::api::repos::acquire_write_app_error(&e, &repo))?;

    let git_timeout = std::time::Duration::from_secs(state.config.git_service_timeout_secs);
    // The guard's lock-hold deadline funds the ref write: an expired one
    // refuses before the ref is touched, and the write itself runs through
    // the bounded runner so a hung git child cannot outlive the hold.
    let Some(write_deadline) = guard.hold_deadline(git_timeout) else {
        let _ = guard.release(false).await;
        tracing::warn!(repo = %repo, "lock-hold deadline expired before the issue write; refusing");
        return Err(AppError::RepoUnavailable);
    };
    let git_bin = state.git_bin.clone();
    let write_id = issue_id.clone();
    let write_repo = repo.clone();
    let (guard, write) = guard
        .run_blocking(Some(write_deadline), move |guard| {
            let result = git_issues::create_issue_bounded(
                &git_bin,
                guard.path(),
                &write_id,
                &json_str,
                write_deadline,
            );
            let publish_compensation_deadline = std::time::Instant::now() + git_timeout;
            // A killed update-ref may already have committed. Undo it before
            // unlocking, using only the remaining hold budget. If the delete
            // fails, dropping the unreleased guard quarantines the live tree.
            let removed = result.is_err()
                && guard.hold_deadline(git_timeout).is_some_and(|deadline| {
                    git_issues::delete_issue_ref(&git_bin, guard.path(), &write_id, deadline)
                        .map_err(|e| {
                            tracing::warn!(repo = %write_repo, err = %e, "could not remove the issue ref after a failed create");
                        })
                        .is_ok()
                });
            (result, removed, publish_compensation_deadline)
        })
        .await
        .map_err(|e| {
            tracing::error!(repo = %repo, err = %e, "issue write task failed");
            AppError::GitClientMessage("issue write task failed")
        })?;
    let Some((create_result, removed, deadline)) = write else {
        let _ = guard.release(false).await;
        tracing::warn!(repo = %repo, "lock-hold deadline expired while waiting for the issue write worker; refusing");
        return Err(AppError::RepoUnavailable);
    };

    if create_result.is_ok() {
        let git_bin = state.git_bin.clone();
        guard
            .release_compensating(true, move |path| {
                git_issues::delete_issue_ref(&git_bin, path, &issue_id, deadline)
            })
            .await
            .into_result()?;
    } else if removed {
        guard.release(false).await.into_result()?;
    } else {
        tracing::warn!(repo = %repo, "failed-create cleanup did not finish inside the lock-hold budget; quarantining the tree");
        drop(guard);
    }

    create_result.map_err(|e| AppError::Git(e.to_string()))?;

    // Bump trust score for the issue author
    if let Some(ref author_did) = issue.author {
        let _ = state.db.add_trust(author_did, 0.05).await;
    }

    Ok((StatusCode::CREATED, Json(issue)))
}

fn issue_git_read_error(err: anyhow::Error) -> AppError {
    if err.is::<crate::git::smart_http::GitServiceTimeout>() {
        AppError::Timeout("git service timed out".into())
    } else {
        AppError::Git(err.to_string())
    }
}

/// GET /api/v1/repos/{owner}/{repo}/issues
pub async fn list_issues(
    State(state): State<AppState>,
    Path((owner, repo)): Path<(String, String)>,
    query: std::result::Result<Query<ListIssuesQuery>, axum::extract::rejection::QueryRejection>,
    auth: Option<Extension<AuthenticatedDid>>,
    crate::rate_limit::PeerAddr(peer): crate::rate_limit::PeerAddr,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let caller = auth.as_ref().map(|e| e.0 .0.as_str());
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &repo, caller, "/").await?;

    // The query is deserialized only after the read gate. Axum's `Query`
    // extractor rejects a malformed query before the handler runs, which would
    // answer 400 for a repo the caller may not read: a status the gate exists
    // to keep uniform. Capturing the rejection keeps the gate first.
    let Query(query) = query.map_err(|rejection| AppError::BadRequest(rejection.body_text()))?;

    let raw_limit = query.limit.unwrap_or(DEFAULT_ISSUE_PAGE_LIMIT);
    if raw_limit < 1 {
        return Err(AppError::BadRequest("limit must be at least 1".into()));
    }
    let limit = raw_limit.min(MAX_ISSUE_PAGE_LIMIT);

    let after = query.after.filter(|value| !value.is_empty());

    if let Some(after) = after.as_deref() {
        if !git_issues::is_valid_issue_id(after) {
            return Err(AppError::BadRequest("invalid issue cursor".into()));
        }
    }

    let (issues, next_cursor, skipped) = super::repos::run_repo_git_read(
        &state,
        &headers,
        peer,
        &record,
        "issues",
        move |git_bin, path, deadline| {
            let (raw_issues, next_cursor, skipped) =
                git_issues::list_issues_page(git_bin, path, deadline, limit, after.as_deref())
                    .map_err(issue_git_read_error)?;

            let issues: Vec<serde_json::Value> = raw_issues
                .into_iter()
                .filter_map(|raw| serde_json::from_str(&raw).ok())
                .collect();

            Ok((issues, next_cursor, skipped))
        },
    )
    .await?;

    Ok(Json(serde_json::json!({
        "issues": issues,
        "next_cursor": next_cursor,
        "skipped": skipped
    })))
}

/// GET /api/v1/repos/{owner}/{repo}/issues/{id}
pub async fn get_issue(
    State(state): State<AppState>,
    Path((owner, repo, issue_id)): Path<(String, String, String)>,
    auth: Option<Extension<AuthenticatedDid>>,
    crate::rate_limit::PeerAddr(peer): crate::rate_limit::PeerAddr,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let caller = auth.as_ref().map(|e| e.0 .0.as_str());
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &repo, caller, "/").await?;

    let lookup_id = issue_id.clone();
    let (_, raw) = super::repos::run_repo_git_read(
        &state,
        &headers,
        peer,
        &record,
        "issue",
        move |git_bin, path, deadline| {
            git_issues::get_issue_with_id_bounded(git_bin, path, &lookup_id, deadline)
                .map_err(issue_git_read_error)
        },
    )
    .await?
    .ok_or_else(|| AppError::RepoNotFound(format!("issue {issue_id} not found")))?;

    let issue: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| AppError::BadRequest(format!("invalid issue data: {e}")))?;

    Ok(Json(issue))
}

#[derive(Debug, Deserialize)]
pub struct CreateIssueCommentRequest {
    pub body: String,
}

/// POST /api/v1/repos/{owner}/{repo}/issues/{id}/comments
pub async fn create_issue_comment(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthenticatedDid>,
    Path((owner, repo, issue_id)): Path<(String, String, String)>,
    headers: axum::http::HeaderMap,
    crate::rate_limit::PeerAddr(peer): crate::rate_limit::PeerAddr,
    ticket: crate::auth::LedgerTicket,
    Json(req): Json<CreateIssueCommentRequest>,
) -> Result<(StatusCode, Json<IssueComment>)> {
    if req.body.trim().is_empty() {
        return Err(AppError::BadRequest(
            "comment body must not be empty".into(),
        ));
    }

    // Read-gate: a commenter must be able to read the repo, but need not own it.
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &repo, Some(auth.0.as_str()), "/").await?;

    // Shared per-IP write brake, debited AFTER the read gate so a 429 cannot
    // distinguish a hidden repo from a missing one (INV-12 — the same
    // placement close_issue uses for its brake). The route group carries no
    // outer brake for exactly this reason.
    let key = state.client_key(&headers, peer);
    if let Some(retry_after) = state.write_rate_limiter.check_retry(&key).await {
        tracing::warn!(repo = %repo, key = %key, "create_issue_comment rate limited");
        return Err(AppError::RateLimited(retry_after));
    }

    // Spend the signature only now. The route group has no outer brake, so a row
    // committed in the layer would land before the read gate and the debit above,
    // and a source rotating keys against missing repos would grow the ledger at
    // request rate. Still ahead of every write, so replay arbitration is intact.
    ticket.spend(&state).await?;

    let lookup_id = issue_id.clone();
    // The path may carry a unique prefix. Store the full id, which is what the
    // listing looks up.
    let (full_id, _) = super::repos::run_repo_git_read(
        &state,
        &headers,
        peer,
        &record,
        "issue comment",
        move |git_bin, path, deadline| {
            git_issues::get_issue_with_id_bounded(git_bin, path, &lookup_id, deadline)
                .map_err(issue_git_read_error)
        },
    )
    .await?
    .ok_or_else(|| AppError::NotFound(format!("issue {issue_id} not found")))?;

    let comment = IssueComment {
        id: Uuid::new_v4().to_string(),
        issue_id: full_id,
        author_did: auth.0,
        body: req.body,
        created_at: Utc::now().to_rfc3339(),
    };

    state.db.create_issue_comment(&record.id, &comment).await?;
    Ok((StatusCode::CREATED, Json(comment)))
}

/// GET /api/v1/repos/{owner}/{repo}/issues/{id}/comments
pub async fn list_issue_comments(
    State(state): State<AppState>,
    Path((owner, repo, issue_id)): Path<(String, String, String)>,
    auth: Option<Extension<AuthenticatedDid>>,
    crate::rate_limit::PeerAddr(peer): crate::rate_limit::PeerAddr,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let caller = auth.as_ref().map(|e| e.0 .0.as_str());
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &repo, caller, "/").await?;

    // Resolve the full issue ID (accepts 8-char prefix) so the DB fetch
    // below uses the same canonical id as the git ref.
    let lookup_id = issue_id.clone();
    let full_id = super::repos::run_repo_git_read(
        &state,
        &headers,
        peer,
        &record,
        "issue comments",
        move |git_bin, path, deadline| {
            git_issues::resolve_issue_id_bounded(git_bin, path, &lookup_id, deadline)
                .map_err(issue_git_read_error)
        },
    )
    .await?
    .ok_or_else(|| AppError::RepoNotFound(format!("issue {issue_id} not found")))?;

    let comments = state.db.list_issue_comments(&record.id, &full_id).await?;
    Ok(Json(serde_json::json!({ "comments": comments })))
}

/// POST /api/v1/repos/{owner}/{repo}/issues/{id}/close
pub async fn close_issue(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthenticatedDid>,
    Path((owner, repo, issue_id)): Path<(String, String, String)>,
    headers: axum::http::HeaderMap,
    crate::rate_limit::PeerAddr(peer): crate::rate_limit::PeerAddr,
    ticket: crate::auth::LedgerTicket,
) -> Result<Json<serde_json::Value>> {
    // READ-GATE before any snapshot work or rate charging, through the shared
    // authorize_repo_read gate so quarantined repos are opaque here too. The
    // author fallback below needs the issue blob, which needs the repo tree, so
    // authorship cannot be established without a download; but a caller who
    // cannot even READ the repo must be stopped here, cheaply, before any
    // Tigris transfer or extraction happens. Without this, any signed non-owner
    // could issue parallel close requests for arbitrary issue ids and drive
    // unbounded downloads and blocking extraction (a disposable-identity DoS),
    // because the route has no other pre-authorization.
    //
    // Rate limiting runs AFTER this gate so a 429 cannot distinguish a hidden
    // repo from a missing one (INV-12 read-denial status contract).
    //
    // mirror-rows-handled: a repo row synced from a peer is stored public and
    // carries none of the owner's visibility rules, so for such a row this gate
    // can only return allow. That is deliberate rather than overlooked, and it
    // is the same verdict every other read gate in this API reaches for one.
    // Refusing instead would deny the repo's real owner and the issue's real
    // author on any node whose only copy of the repo is a synced one, which is
    // an ordinary state here, and it would not buy the protection it appears
    // to, because a synced row's recorded owner comes from the peer that sent
    // it. The expensive work this check guards is bounded ahead of it by the
    // per-IP limiter and the read pool slot taken below, and the authoritative
    // owner-or-author decision still runs below and again under the write lock.
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &repo, Some(auth.0.as_str()), "/").await?;

    // Per-IP flood brake, layered on the same shared limiter and trusted-proxy
    // policy as the push advertisement. The pre-lock snapshot downloads the
    // whole archive and runs a blocking extraction, so an unlimited route would
    // let disposable identities drive unbounded transfer/CPU/disk with parallel
    // close requests for arbitrary issue ids. Applied after the read gate so a
    // denied reader still sees 404, not 429.
    let key = state.client_key(&headers, peer);
    // Both buckets debit here, after the read gate (INV-12): the shared
    // per-IP write brake (the route group deliberately carries no outer
    // brake) and this route's own close budget.
    //
    // A close refused by either cap spends nothing from the other bucket.
    // The write bucket is debited first, and refunded when the close cap
    // then refuses, so the guarantee holds even when a concurrent close
    // takes the last close slot between the two checks. A write-bucket
    // refusal advertises its window's Retry-After; the close-cap refusal
    // keeps the plain 429 it has always returned.
    if let Some(retry_after) = state.write_rate_limiter.check_retry(&key).await {
        tracing::warn!(repo = %repo, key = %key, "close_issue rate limited");
        return Err(AppError::RateLimited(retry_after));
    }
    if !state.close_issue_rate_limiter.check(&key).await {
        state.write_rate_limiter.refund(&key).await;
        tracing::warn!(repo = %repo, key = %key, "close_issue rate limited");
        return Err(AppError::TooManyRequests(
            crate::rate_limit::RATE_LIMIT_MESSAGE.into(),
        ));
    }

    // Spend the signature only now, after the read gate and both debits, for the
    // reason given in `create_issue_comment`. Still ahead of the author fallback,
    // the write lock and every mutation.
    ticket.spend(&state).await?;

    // AUTHORIZE BEFORE ACQUIRING. The per-repo advisory lock genuinely excludes
    // now, so taking it first would hand any caller with read access a way to hold
    // that lock on demand and be refused afterwards, while a legitimate writer
    // burned its retry budget against it. On a public repo that is every
    // permissionless identity. The lock must not be reachable by a caller who is
    // about to be refused the write.
    let is_owner = crate::api::require_repo_owner(&record, &auth.0).is_ok();
    if !is_owner {
        // Cap concurrent snapshot work on the shared read pool. The hourly rate
        // bucket above is not a concurrent-work brake; without this, parallel close
        // attempts from read-capable callers could each drive a full archive
        // download and blocking extraction before the author denial below.
        let read_permit = state
            .git_read_semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                tracing::warn!(
                    repo = %repo,
                    "close_issue snapshot refused — git read pool at capacity"
                );
                AppError::Overloaded("git service at capacity, retry shortly".into())
            })?;

        // Not the owner, so the author fallback decides it, and the author lives in
        // the issue's git-JSON blob rather than a DB column.
        //
        // Read it WITHOUT the write lock, from a NON-MUTATING SNAPSHOT. The
        // justification is NOT that authorship is immutable — it is not:
        // `refs/gitlawb/**` is pushable, so a forged author blob can be pushed
        // (tracked separately; it is what makes this fallback only as trustworthy
        // as push authorization). The justification is that this read is only a
        // PRE-CHECK, deciding whether to take the lock at all. It is NOT the
        // authorization decision: `acquire_write` re-downloads the archive after
        // locking, so the tree that gets mutated is routinely not this one, and the
        // authoritative owner-or-author check runs again under the guard below.
        // Refusing here early just keeps a caller who is already visibly
        // unauthorized from reaching the lock.
        //
        // `read_snapshot`, not `acquire_fresh`: acquire's fast path returns as soon
        // as the directory exists and never contacts object storage, so on a node
        // with a stale copy the author's own issue would be invisible and the
        // cannot-establish-authorship arm below would 403 a legitimate author.
        // read_snapshot refreshes the same way, but unpacks into a throwaway temp
        // dir instead of publishing into the live repo path — an unlocked
        // pre-check must not delete or swap the directory under a concurrent
        // guarded write on the same path.
        // Pre-lock authorization only: bound with the read acquire budget, not the
        // under-lock transfer timeout a guarded write may hold for minutes.
        let snapshot_bound_secs = state.config.git_acquire_timeout_secs;
        let snapshot = tokio::time::timeout(
            std::time::Duration::from_secs(snapshot_bound_secs),
            state
                .repo_store
                .read_snapshot(&record.owner_did, &record.name),
        )
        .await
        .map_err(|_elapsed| {
            tracing::warn!(
                repo = %repo,
                bound_secs = snapshot_bound_secs,
                "close_issue snapshot exceeded the read acquire bound — shedding as a retryable refusal"
            );
            AppError::RepoUnavailable
        })??;
        // The permit and the snapshot move into the worker, so both last as long
        // as its git children even if the caller disconnects.
        let git_bin = state.git_bin.clone();
        let lookup_id = issue_id.clone();
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_secs(state.config.git_service_timeout_secs);
        let task = tokio::task::spawn_blocking(move || {
            let _read_permit = read_permit;
            if std::time::Instant::now() >= deadline {
                return Err(crate::git::smart_http::GitServiceTimeout.into());
            }
            git_issues::get_issue_with_id_bounded(&git_bin, snapshot.path(), &lookup_id, deadline)
        });
        // One deadline bounds both the git children and the wait for a blocking
        // slot, as in `run_repo_git_read`: a saturated pool must not hold the read
        // permit and the request past the git budget. A timeout decides nothing
        // about the caller, so it is retryable.
        let found = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), task)
            .await
            .map_err(|_elapsed| {
                tracing::warn!(
                    repo = %repo,
                    "close_issue author check exceeded the git deadline waiting for a blocking slot"
                );
                AppError::RepoUnavailable
            })?
            .map_err(|e| AppError::Internal(e.into()))?;

        let author_did: Option<String> = match found {
            Ok(Some((_, raw))) => serde_json::from_str::<IssueRecord>(&raw)
                .ok()
                .and_then(|i| i.author),
            // Cannot establish authorship, so fail closed. Deliberately 403 rather
            // than 404 for a non-owner: a caller who is not authorized to write
            // should not learn from this route whether the issue exists. Both arms
            // below return None; they are split only so a read failure is visible
            // to operators, since a genuinely absent issue and an unreadable one
            // are the same answer to the client but not the same event.
            Ok(None) => None,
            Err(e) => {
                tracing::warn!(
                    repo = %repo,
                    issue = %issue_id,
                    err = %e,
                    "get_issue failed during close_issue authorship pre-check"
                );
                // A timeout decides nothing about the caller, so it is retryable.
                if e.is::<crate::git::smart_http::GitServiceTimeout>() {
                    return Err(AppError::RepoUnavailable);
                }
                None
            }
        };
        let is_author = author_did
            .as_deref()
            .is_some_and(|a| crate::api::did_matches(&auth.0, a));
        if !is_author {
            return Err(AppError::Forbidden(
                "only the repo owner or the issue author can close this issue".into(),
            ));
        }
    }

    // Authorized. Only now is the lock taken.
    // Propagate rather than stringify: AppError's From<anyhow::Error> downcasts to
    // sqlx::Error so a pool timeout or a database outage surfaces as a retryable
    // 503. Calling .to_string() first destroys that and reports both as a 500.
    let guard = state
        .repo_store
        .acquire_write(&record.owner_did, &record.name)
        .await
        .map_err(|e| crate::api::repos::acquire_write_app_error(&e, &repo))?;
    let disk_path = guard.path().to_path_buf();

    // ONE lock-hold deadline funds every git child under the guard: the
    // re-authorize read (which also supplies the rollback snapshot), the close
    // itself and the failed-close or publish-refusal rollback. An expired
    // deadline at lock-take refuses before anything runs; if it expires during
    // the guarded re-read, the close child is not re-checked first and is
    // reaped by the watchdog (bounded by its 1-second term grace). A child
    // killed at the deadline surfaces as GitServiceTimeout, which the arms
    // below map to the retryable 503 rather than a 500 git_error.
    let git_timeout = std::time::Duration::from_secs(state.config.git_service_timeout_secs);
    let Some(hold_deadline) = guard.hold_deadline(git_timeout) else {
        let _ = guard.release(false).await;
        tracing::warn!(repo = %repo, "lock-hold deadline expired before the issue close; refusing");
        return Err(AppError::RepoUnavailable);
    };
    let git_bin = state.git_bin.clone();

    // Re-read under the guard and RE-AUTHORIZE against what we read, rather than
    // only confirming the issue still exists. The pre-lock read decided whether to
    // take the lock; it cannot be the authorization decision, because acquire_write
    // re-downloads the archive after locking, so this is frequently a different tree
    // than the one the author was read from. Checking existence alone would leave the
    // whole decision resting on the earlier read of a tree we are no longer looking
    // at. The blob is already in hand here, so this costs a deserialize.
    //
    // The same read is the rollback snapshot: it yields the canonical full id
    // (the path id may be an 8-char prefix) and the pre-close JSON. The close
    // and every compensating rewrite below use that pair, so they land on the
    // SAME ref the authorization decision was made against, and no separate
    // snapshot read can fail and leave a close without a rollback.
    let (full_issue_id, prior_json) =
        match git_issues::get_issue_with_id_bounded(&git_bin, &disk_path, &issue_id, hold_deadline)
        {
            Ok(Some((full_id, raw))) => {
                let author_now: Option<String> = serde_json::from_str::<IssueRecord>(&raw)
                    .ok()
                    .and_then(|i| i.author);
                let is_author_now = author_now
                    .as_deref()
                    .is_some_and(|a| crate::api::did_matches(&auth.0, a));
                if !is_owner && !is_author_now {
                    // Consumed, NOT propagated, and that is deliberate at all three
                    // `release(false)` sites below. These release without
                    // publishing, so there is nothing for the store to refuse, and
                    // mapping the outcome here would let a 503 shadow the
                    // authorization answer this route exists to give.
                    let _ = guard.release(false).await;
                    return Err(AppError::Forbidden(
                        "only the repo owner or the issue author can close this issue".into(),
                    ));
                }
                (full_id, raw)
            }
            Ok(None) => {
                let _ = guard.release(false).await;
                // The owner keeps the informative 404; a non-owner must not learn from
                // this route whether the issue exists, matching the pre-check above.
                return Err(if is_owner {
                    AppError::NotFound(format!("issue {issue_id} not found"))
                } else {
                    AppError::Forbidden(
                        "only the repo owner or the issue author can close this issue".into(),
                    )
                });
            }
            Err(e) => {
                let _ = guard.release(false).await;
                // A re-read that could not answer is not an authorization answer:
                // a child killed at the hold deadline is the retryable refusal,
                // never the 403/404 an unanswered check would otherwise fall into.
                return Err(close_git_app_error(e));
            }
        };

    let close_result = git_issues::close_issue_bounded(
        &git_bin,
        &disk_path,
        &full_issue_id,
        &prior_json,
        hold_deadline,
    );

    // Always release the advisory lock, even on error; upload to Tigris only on
    // success. Same short-circuit as create_issue, and before the 200 body
    // below. On a definite publish refusal, `release_compensating` first
    // invalidates (removes) the local cache so the next read re-downloads from
    // object storage; the compensator rewrites the pre-close ref as a fallback
    // only if removing the live tree fails.
    let release_result = if close_result.is_ok() {
        guard
            .release_compensating(true, move |path| {
                // Same bounded-write strategy create_issue's compensator
                // uses, funded by the SAME hold deadline the close ran on:
                // the rollback rewrites the ref with the pre-close content
                // through the deadline-aware runner, so a hung git cannot
                // stall the guard past the lock hold.
                git_issues::create_issue_bounded(
                    &git_bin,
                    path,
                    &full_issue_id,
                    &prior_json,
                    hold_deadline,
                )
            })
            .await
            .into_result()
    } else {
        // A bounded close that erred may have committed its update-ref before
        // failing. Rewrite the pre-close JSON on the guard's remaining hold
        // budget, never a fresh git timeout, before releasing: that restore
        // runs only for failures before the deadline (under boot-valid config
        // where hold <= git_timeout, a child killed at the deadline leaves no
        // remaining budget). When the hold is spent or the rewrite fails, drop
        // the guard unreleased: on an object-store node this quarantines the
        // live tree; on a local-only node (`NoBackend`) the committed close is
        // the durable copy and the 503 means the outcome is unknown (a retry
        // resolves it).
        let restored = guard.hold_deadline(git_timeout).is_some_and(|deadline| {
            git_issues::create_issue_bounded(
                &git_bin,
                &disk_path,
                &full_issue_id,
                &prior_json,
                deadline,
            )
            .map_err(|e| {
                tracing::warn!(repo = %repo, err = %e, "could not restore the issue ref after a failed close");
            })
            .is_ok()
        });
        if restored {
            guard.release(false).await.into_result()
        } else {
            tracing::warn!(repo = %repo, "failed-close rollback did not finish inside the lock-hold budget; quarantining the tree");
            drop(guard);
            Ok(())
        }
    };
    release_result?;

    let updated = close_result.map_err(close_git_app_error)?;

    let issue: serde_json::Value = serde_json::from_str(&updated)
        .map_err(|e| AppError::BadRequest(format!("invalid issue data: {e}")))?;

    tracing::info!(repo = %repo, issue = %issue_id, "issue closed");

    Ok(Json(issue))
}

/// Map a bounded-git failure under the close guard to the error the client
/// should see: a child killed at the lock-hold deadline is the retryable 503
/// the refresh path uses, anything else keeps the git 500 it has always been.
fn close_git_app_error(e: anyhow::Error) -> AppError {
    if e.downcast_ref::<crate::git::smart_http::GitServiceTimeout>()
        .is_some()
    {
        AppError::RepoUnavailable
    } else {
        AppError::Git(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::PgPool;

    /// U7: once the advisory lock actually excludes, taking it BEFORE authorizing
    /// turns close_issue into a wedge primitive. Any caller with repo read access
    /// (on a public repo, any permissionless identity) could take the per-repo
    /// write lock on demand and be refused the write afterwards, while the owner's
    /// push burned its retry budget against a lock held by someone with no write
    /// authorization.
    ///
    /// The observable: hold the lock from an independent session, then call the
    /// handler as a stranger. If it authorizes first it refuses immediately; if it
    /// acquires first it sits in the 60-attempt retry loop and the deadline fires.
    #[sqlx::test]
    async fn stranger_is_refused_without_waiting_on_the_write_lock(pool: PgPool) {
        use sqlx::Connection;
        let opts = (*pool.connect_options()).clone();
        let state = crate::test_support::test_state(pool.clone()).await;

        let owner = "did:key:z6MkU7Owner";
        state
            .db
            .upsert_mirror_repo("z6MkU7Owner", "u7repo", "/tmp/u7repo", None, true)
            .await
            .expect("seed repo");
        let record = state
            .db
            .get_repo("z6MkU7Owner", "u7repo")
            .await
            .expect("get_repo")
            .expect("repo exists");
        // upsert_mirror_repo seeds the row quarantined, and the read gate now
        // hides quarantined rows as opaque 404 before the owner-or-author check
        // this test names. Release it so the stranger is refused by the 403, not
        // by the quarantine short-circuit.
        state
            .db
            .set_repo_quarantine(&record.id, false)
            .await
            .expect("release seed quarantine");

        // An independent session holds the repo's write lock for the whole call.
        let key = crate::git::repo_store::advisory_lock_key_for_test(
            &record.owner_did.replace([':', '/'], "_"),
            &record.name,
        );
        let mut holder = sqlx::PgConnection::connect_with(&opts).await.unwrap();
        let held: (bool,) = sqlx::query_as("SELECT pg_try_advisory_lock($1)")
            .bind(key)
            .fetch_one(&mut holder)
            .await
            .unwrap();
        assert!(
            held.0,
            "the test must hold the lock for this to mean anything"
        );
        let _ = owner;

        let stranger = crate::auth::AuthenticatedDid("did:key:z6MkU7Stranger".to_string());
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            close_issue(
                axum::extract::State(state.clone()),
                axum::Extension(stranger),
                axum::extract::Path((
                    "z6MkU7Owner".to_string(),
                    "u7repo".to_string(),
                    "1".to_string(),
                )),
                axum::http::HeaderMap::new(),
                crate::rate_limit::PeerAddr(Some("203.0.113.64:5000".parse().unwrap())),
                crate::auth::LedgerTicket::already_spent(),
            ),
        )
        .await;

        let refused = outcome.expect(
            "a caller with no write authorization must be refused WITHOUT waiting on the \
             write lock; hitting this deadline means the handler tried to acquire first, \
             which is the wedge primitive",
        );
        assert!(
            matches!(refused, Err(AppError::Forbidden(_))),
            "expected 403 Forbidden for a stranger, got {:?}",
            refused.err().map(|e| format!("{e:?}"))
        );
    }

    /// The read-gate's blind spot, pinned rather than left to be rediscovered.
    ///
    /// A repo row synced from a peer is stored public and carries none of the
    /// owner's visibility rules, so the gate's own inputs can only produce allow
    /// for it. The gate above therefore does not carry this class of row, and the
    /// test that does cover it (`non_reader_is_refused_before_the_snapshot`) seeds
    /// a locally created repo, which cannot observe this: a passing test there is
    /// not coverage here.
    ///
    /// Two things are asserted, and the second is why the first is acceptable.
    /// The gate's verdict for such a row is allow for an arbitrary caller, and the
    /// handler still refuses that caller afterwards, because the decision that
    /// matters is the owner-or-author check rather than this one. If a later change
    /// makes the gate the load-bearing decision for this route, the first assertion
    /// breaks and this comment is where to start.
    #[sqlx::test]
    async fn a_synced_row_is_not_gated_by_its_own_visibility(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;

        // Only a synced row exists for this repo, with no locally created twin.
        state
            .db
            .upsert_mirror_repo("z6MkSyncOwner", "syncrepo", "/tmp/syncrepo", None, false)
            .await
            .expect("seed synced repo"); // false = not quarantined, the ordinary case
        let record = state
            .db
            .get_repo("z6MkSyncOwner", "syncrepo")
            .await
            .expect("get_repo")
            .expect("repo exists")
            .clone();
        assert!(
            record.id.contains('/'),
            "this test is only meaningful against a synced row; got id {}",
            record.id
        );

        // The gate's two inputs, and what they force.
        let rules = state
            .db
            .list_visibility_rules(&record.id)
            .await
            .expect("list rules");
        assert!(rules.is_empty(), "a synced row carries no rules of its own");
        assert!(record.is_public, "a synced row is stored public");
        assert_eq!(
            crate::visibility::visibility_check(
                &rules,
                record.is_public,
                &record.owner_did,
                Some("did:key:z6MkSyncStranger"),
                "/",
            ),
            crate::visibility::Decision::Allow,
            "the gate can only allow for a synced row, which is the property the \
             handler's mirror-rows-handled note records",
        );

        // So the refusal has to come from the decision that is actually load-bearing.
        let stranger = crate::auth::AuthenticatedDid("did:key:z6MkSyncStranger".to_string());
        let outcome = close_issue(
            axum::extract::State(state.clone()),
            axum::Extension(stranger),
            axum::extract::Path((
                "z6MkSyncOwner".to_string(),
                "syncrepo".to_string(),
                "1".to_string(),
            )),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(Some("203.0.113.99:5000".parse().unwrap())),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        assert!(
            outcome.is_err(),
            "a stranger must still be refused on a synced row, gate or no gate",
        );
        let body = format!("{:?}", outcome.err().unwrap());
        assert!(
            !body.contains("syncrepo/") && !body.to_lowercase().contains("issue body"),
            "the refusal must not leak repo contents: {body}",
        );
    }

    /// The read-gate added for the pre-lock snapshot: a caller who cannot READ
    /// the repo (private repo, no rule granting them access) must be refused with
    /// a not-found BEFORE any snapshot download or extraction happens. The
    /// observable is the refusal itself; the cheaper part (no Tigris work) is
    /// structural (the gate precedes the snapshot call in the handler).
    #[sqlx::test]
    async fn non_reader_is_refused_before_the_snapshot(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let now = chrono::Utc::now();
        state
            .db
            .create_repo(&crate::db::RepoRecord {
                id: uuid::Uuid::new_v4().to_string(),
                name: "priv-close".to_string(),
                owner_did: "z6MkT3Owner".to_string(),
                description: None,
                is_public: false,
                default_branch: "main".to_string(),
                created_at: now,
                updated_at: now,
                disk_path: "/tmp/priv-close".to_string(),
                forked_from: None,
                machine_id: None,
            })
            .await
            .expect("seed private repo");

        let stranger = crate::auth::AuthenticatedDid("did:key:z6MkT3Stranger".to_string());
        let res = close_issue(
            axum::extract::State(state.clone()),
            axum::Extension(stranger),
            axum::extract::Path((
                "z6MkT3Owner".to_string(),
                "priv-close".to_string(),
                "1".to_string(),
            )),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(Some("203.0.113.67:5000".parse().unwrap())),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        assert!(
            matches!(res, Err(AppError::RepoNotFound(_))),
            "a non-reader must be refused as not-found, got {:?}",
            res.err().map(|e| format!("{e:?}"))
        );
    }

    async fn seed_repo_with_issue(
        state: &crate::state::AppState,
        owner_slug: &str,
        owner_did: &str,
        repo: &str,
        issue_id: &str,
        author_did: &str,
    ) -> std::path::PathBuf {
        state
            .db
            .upsert_mirror_repo(owner_slug, repo, "/unused", None, true)
            .await
            .expect("seed repo row");
        // Seed at the path the HANDLER will resolve. upsert_mirror_repo stores the
        // bare slug in owner_did, and close_issue resolves from record.owner_did, so
        // seeding from the full did:key would create the repo in a different
        // directory and the handler would find nothing.
        let record = state
            .db
            .get_repo(owner_slug, repo)
            .await
            .expect("get_repo")
            .expect("seeded repo exists");
        // upsert_mirror_repo seeds the admission flag as quarantined, but the
        // gate now hides quarantined rows from every caller class. Release it
        // so these tests exercise what they name: the owner-or-author check
        // after the read gate, not the quarantine short-circuit.
        state
            .db
            .set_repo_quarantine(&record.id, false)
            .await
            .expect("release seed quarantine");
        let _ = owner_did;
        let path = state
            .repo_store
            .acquire(&record.owner_did, &record.name)
            .await
            .expect("resolve disk path");
        let _ = std::fs::remove_dir_all(&path);
        crate::git::store::init_bare(&path).expect("init bare repo");
        // Must deserialize as a real IssueRecord: `created_at` and `status` are
        // required, and a parse failure would silently drop the author (the
        // `.ok()` on from_str), which reads as a 403 rather than as a broken fixture.
        let json = serde_json::to_string(&IssueRecord {
            id: issue_id.to_string(),
            title: "seeded".to_string(),
            body: Some(String::new()),
            author: Some(author_did.to_string()),
            created_at: chrono::Utc::now().to_rfc3339(),
            status: "open".to_string(),
            signed_payload: None,
        })
        .expect("serialize seeded issue");
        crate::git::issues::create_issue(&path, issue_id, &json).expect("seed issue blob");
        path
    }

    /// The read gate blocks the owner (and any caller) before the
    /// owner-or-author checks: even the owner gets the opaque 404 on a
    /// quarantined repo, and the seeded row's quarantined flag is left set
    /// deliberately. The released-mirror variants above exercise the
    /// owner-or-author path.
    #[sqlx::test]
    async fn quarantined_repo_close_is_opaque_404(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let owner_did = "did:key:z6MkT1Owner";
        state
            .db
            .upsert_mirror_repo("z6MkT1Owner", "tquar", "/unused", None, true)
            .await
            .expect("seed repo row");

        let res = close_issue(
            axum::extract::State(state.clone()),
            axum::Extension(crate::auth::AuthenticatedDid(owner_did.to_string())),
            axum::extract::Path((
                "z6MkT1Owner".to_string(),
                "tquar".to_string(),
                "1".to_string(),
            )),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(Some("203.0.113.70:5000".parse().unwrap())),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        assert!(
            matches!(res, Err(crate::error::AppError::RepoNotFound(_))),
            "a quarantined repo must 404 close_issue for every caller: {:?}",
            res.ok().map(|_| "unexpected success")
        );
    }

    /// INV-21(c) positive twin 1: the OWNER can still close. The reorder moved the
    /// owner check above the lock, so this is the arm most likely to have broken,
    /// and the deny test alone could not see it.
    ///
    /// The issue is seeded with a THIRD party as its author, deliberately. Seeding
    /// the owner as their own author made this test unable to fail: with the owner
    /// check disabled, the author fallback granted the close anyway and the test
    /// stayed green. Only the owner arm can grant here now.
    #[sqlx::test]
    async fn owner_can_still_close_after_the_reorder(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let owner_did = "did:key:z6MkT1Owner";
        seed_repo_with_issue(
            &state,
            "z6MkT1Owner",
            owner_did,
            "t1repo",
            "1",
            "did:key:z6MkT1Stranger",
        )
        .await;

        let res = close_issue(
            axum::extract::State(state.clone()),
            axum::Extension(crate::auth::AuthenticatedDid(owner_did.to_string())),
            axum::extract::Path((
                "z6MkT1Owner".to_string(),
                "t1repo".to_string(),
                "1".to_string(),
            )),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(Some("203.0.113.65:5000".parse().unwrap())),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        assert!(
            res.is_ok(),
            "the owner must still be able to close: {:?}",
            res.err().map(|e| format!("{e:?}"))
        );
    }

    /// INV-21(c) positive twin 2: the non-owner AUTHOR can still close, through both
    /// the pre-lock check and the re-assertion under the guard.
    ///
    /// It does NOT cover the acquire-vs-acquire_fresh distinction, despite that being
    /// the reason the call changed. `RepoStore::for_testing` hardcodes `tigris: None`,
    /// which makes `acquire` and `acquire_fresh` identical in every test here, so
    /// reverting that line leaves this green. Separating them needs an object-storage
    /// seam, which is out of scope for this change and tracked separately. Claiming
    /// the coverage here would be worse than admitting the gap.
    #[sqlx::test]
    async fn issue_author_who_is_not_the_owner_can_still_close(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let owner_did = "did:key:z6MkT2Owner";
        let author_did = "did:key:z6MkT2Author";
        seed_repo_with_issue(&state, "z6MkT2Owner", owner_did, "t2repo", "1", author_did).await;

        let res = close_issue(
            axum::extract::State(state.clone()),
            axum::Extension(crate::auth::AuthenticatedDid(author_did.to_string())),
            axum::extract::Path((
                "z6MkT2Owner".to_string(),
                "t2repo".to_string(),
                "1".to_string(),
            )),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(Some("203.0.113.66:5000".parse().unwrap())),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        assert!(
            res.is_ok(),
            "the issue author, who is NOT the repo owner, must still be able to close: {:?}",
            res.err().map(|e| format!("{e:?}"))
        );
    }
}

/// #173 F1 follow-up: issue write paths reach `acquire_write` with no admission
/// permit, so an exhausted write-lock pool must shed 503 + Retry-After.
#[cfg(test)]
mod lock_pool_shed_tests {
    use super::*;
    use axum::response::IntoResponse;
    use sqlx::PgPool;

    fn seed_repo(owner_did: &str, name: &str) -> crate::db::RepoRecord {
        let now = Utc::now();
        crate::db::RepoRecord {
            id: Uuid::new_v4().to_string(),
            name: name.to_string(),
            owner_did: owner_did.to_string(),
            description: None,
            is_public: true,
            default_branch: "main".to_string(),
            created_at: now,
            updated_at: now,
            disk_path: format!("/tmp/{name}"),
            forked_from: None,
            machine_id: None,
        }
    }

    async fn one_connection_lock_pool_state(pool: &PgPool) -> AppState {
        let mut state = crate::test_support::test_state(pool.clone()).await;
        state.repo_store = crate::git::repo_store::RepoStore::new(
            std::path::PathBuf::from("/tmp/gitlawb-issues-lockpool"),
            None,
            crate::git::repo_store::build_lock_pool(pool, 1, std::time::Duration::from_secs(1)),
            std::time::Duration::from_secs(300),
        );
        state
    }

    fn assert_sheds_503_with_retry_after(err: AppError, what: &str) {
        let resp = err.into_response();
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{what}: an exhausted write-lock pool must shed 503, not a 500 git error"
        );
        assert_eq!(
            resp.headers()
                .get("retry-after")
                .map(|v| v.to_str().unwrap()),
            Some("1"),
            "{what}: a capacity shed must tell the client when to retry"
        );
    }

    #[sqlx::test]
    async fn create_issue_lock_pool_exhaustion_sheds_503_not_500(pool: PgPool) {
        let owner = "did:key:zISSUECREATELOCKPOOLAAAAAAAAAAAAAAAAAAAA";
        let state = one_connection_lock_pool_state(&pool).await;
        state
            .db
            .create_repo(&seed_repo(owner, "lp-create"))
            .await
            .expect("seed repo");

        let held = state
            .repo_store
            .acquire_write(owner, "other-repo")
            .await
            .expect("the first write takes the only lock-pool connection");

        let shed = create_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), "lp-create".to_string())),
            Json(CreateIssueRequest {
                title: "t".to_string(),
                body: None,
                signed_payload: None,
            }),
        )
        .await;
        let err = shed.expect_err("an exhausted lock pool must fail the call");
        assert_sheds_503_with_retry_after(err, "create_issue");

        let _ = held.release(false).await;
        let admitted = create_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), "lp-create".to_string())),
            Json(CreateIssueRequest {
                title: "t".to_string(),
                body: None,
                signed_payload: None,
            }),
        )
        .await;
        assert!(
            !matches!(admitted, Err(AppError::Overloaded(_))),
            "with the lock pool free, create_issue must not be shed as capacity; got {:?}",
            admitted.err()
        );
    }

    #[sqlx::test]
    async fn close_issue_read_pool_exhaustion_sheds_before_snapshot(pool: PgPool) {
        use std::sync::Arc;
        let owner = "did:key:zISSUECLOSEREADPOOLBBBBBBBBBBBBBBBBBBBBB";
        let mut state = crate::test_support::test_state(pool.clone()).await;
        state.git_read_semaphore = Arc::new(tokio::sync::Semaphore::new(0));
        state
            .db
            .create_repo(&seed_repo(owner, "read-cap"))
            .await
            .expect("seed repo");

        let shed = close_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(
                "did:key:zISSUECLOSEREADSTRANGER".to_string(),
            )),
            Path((
                owner.to_string(),
                "read-cap".to_string(),
                "deadbeef".to_string(),
            )),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(None),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        assert!(
            matches!(shed, Err(AppError::Overloaded(_))),
            "an exhausted read pool must shed before snapshot work; got {shed:?}"
        );
    }

    /// #285 U2, gap-driving. `close_issue` decides authorship out of a
    /// `read_snapshot`, and on a node whose only copy is the live tree that
    /// snapshot IS the live tree. When a write left that tree carrying refs the
    /// store never confirmed, the pre-check reads authorship out of state no
    /// other node can see, so it must be refused as retryable rather than
    /// answered.
    ///
    /// No backend is configured here, which is the sharpest form: nothing can
    /// ever confirm the marked tree, so serving it is not a race, it is a
    /// standing wrong answer.
    #[sqlx::test]
    async fn close_issue_refuses_a_quarantined_snapshot_before_authorization(pool: PgPool) {
        let tmp = tempfile::TempDir::new().unwrap();
        let owner = "did:key:zISSUECLOSEQUARANTINEBBBBBBBBBBBBBBBBBBB";
        let mut state = crate::test_support::test_state(pool.clone()).await;
        state.repo_store =
            crate::git::repo_store::RepoStore::for_testing(tmp.path().to_path_buf(), pool.clone());
        state
            .db
            .create_repo(&seed_repo(owner, "quar-close"))
            .await
            .expect("seed repo");

        // A live tree with an unresolved publish beside it.
        let live = state
            .repo_store
            .acquire(owner, "quar-close")
            .await
            .expect("resolve the live path");
        let _ = std::fs::remove_dir_all(&live);
        crate::git::store::init_bare(&live).expect("init bare repo");
        crate::git::repo_store::quarantine_local_tree(
            &live,
            "quar-close",
            Some(&crate::git::publish::PublishAttemptId::new()),
        );

        let refused = close_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(
                "did:key:zISSUECLOSEQUARSTRANGER".to_string(),
            )),
            Path((
                owner.to_string(),
                "quar-close".to_string(),
                "deadbeef".to_string(),
            )),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(None),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        assert!(
            matches!(refused, Err(AppError::RepoUnavailable)),
            "close_issue must not read authorship out of a quarantined tree the store cannot confirm"
        );
    }

    /// The author pre-check runs git for any caller with read access, so it has
    /// to stop at the git deadline and answer as retryable.
    #[cfg(unix)]
    #[sqlx::test]
    async fn close_issue_author_check_stops_at_the_git_deadline(pool: PgPool) {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let owner = "did:key:zISSUECLOSEDEADLINEBBBBBBBBBBBBBBBBBBBBB";
        let mut state = crate::test_support::test_state_with(pool.clone(), |cfg| {
            cfg.git_service_timeout_secs = 1;
        })
        .await;
        state.repo_store =
            crate::git::repo_store::RepoStore::for_testing(tmp.path().to_path_buf(), pool.clone());
        state
            .db
            .create_repo(&seed_repo(owner, "slow-close"))
            .await
            .expect("seed repo");
        let live = state
            .repo_store
            .acquire(owner, "slow-close")
            .await
            .expect("resolve the live path");
        crate::git::store::init_bare(&live).expect("init bare repo");
        let slow_git = tmp.path().join("slow-git");
        std::fs::write(&slow_git, "#!/bin/sh\nexec sleep 60\n").unwrap();
        std::fs::set_permissions(&slow_git, std::fs::Permissions::from_mode(0o755)).unwrap();
        state.git_bin = slow_git.to_str().unwrap().to_string();

        let started = std::time::Instant::now();
        let refused = close_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(
                "did:key:zISSUECLOSEDEADLINESTRANGER".to_string(),
            )),
            Path((
                owner.to_string(),
                "slow-close".to_string(),
                "deadbeef".to_string(),
            )),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(None),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        assert!(
            matches!(refused, Err(AppError::RepoUnavailable)),
            "a git timeout is retryable, not a refusal; got {refused:?}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "the check must stop near the one-second git deadline, took {:?}",
            started.elapsed()
        );
    }

    /// The author pre-check's blocking join is bounded by the same git
    /// deadline as its git children: a saturated blocking pool must not hold
    /// the request (and the read permit) past it.
    #[sqlx::test]
    async fn close_issue_author_check_times_out_waiting_for_a_blocking_slot(pool: PgPool) {
        let tmp = tempfile::TempDir::new().unwrap();
        let owner = "did:key:zISSUECLOSEBLOCKEDBBBBBBBBBBBBBBBBBBBBBB";
        let mut state = crate::test_support::test_state_with(pool.clone(), |cfg| {
            cfg.git_service_timeout_secs = 1;
        })
        .await;
        state.repo_store =
            crate::git::repo_store::RepoStore::for_testing(tmp.path().to_path_buf(), pool.clone());
        state
            .db
            .create_repo(&seed_repo(owner, "blocked-close"))
            .await
            .expect("seed repo");
        let live = state
            .repo_store
            .acquire(owner, "blocked-close")
            .await
            .expect("resolve the live path");
        crate::git::store::init_bare(&live).expect("init bare repo");

        tokio::task::spawn_blocking(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .max_blocking_threads(1)
                .build()
                .unwrap()
                .block_on(async move {
                    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
                    let (release_tx, release_rx) = std::sync::mpsc::channel();
                    let blocker = tokio::task::spawn_blocking(move || {
                        started_tx.send(()).unwrap();
                        let _ = release_rx.recv_timeout(std::time::Duration::from_secs(10));
                    });
                    started_rx.await.unwrap();
                    let started = std::time::Instant::now();
                    let refused = tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        close_issue(
                            State(state.clone()),
                            Extension(AuthenticatedDid(
                                "did:key:zISSUECLOSEBLOCKEDSTRANGER".to_string(),
                            )),
                            Path((
                                owner.to_string(),
                                "blocked-close".to_string(),
                                "deadbeef".to_string(),
                            )),
                            axum::http::HeaderMap::new(),
                            crate::rate_limit::PeerAddr(None),
                            crate::auth::LedgerTicket::already_spent(),
                        ),
                    )
                    .await
                    .expect(
                        "the author check must stop at the git deadline while the blocking pool is busy",
                    );
                    assert!(
                        matches!(refused, Err(AppError::RepoUnavailable)),
                        "a busy blocking pool is retryable, not a refusal; got {refused:?}"
                    );
                    assert!(
                        started.elapsed() < std::time::Duration::from_secs(10),
                        "the check must stop near the one-second git deadline, took {:?}",
                        started.elapsed()
                    );
                    release_tx.send(()).unwrap();
                    blocker.await.unwrap();
                });
        })
        .await
        .unwrap();
    }

    #[sqlx::test]
    async fn close_issue_lock_pool_exhaustion_sheds_503_not_500(pool: PgPool) {
        let owner = "did:key:zISSUECLOSELOCKPOOLBBBBBBBBBBBBBBBBBBBBB";
        let state = one_connection_lock_pool_state(&pool).await;
        state
            .db
            .create_repo(&seed_repo(owner, "lp-close"))
            .await
            .expect("seed repo");

        let held = state
            .repo_store
            .acquire_write(owner, "other-repo")
            .await
            .expect("the first write takes the only lock-pool connection");

        let shed = close_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((
                owner.to_string(),
                "lp-close".to_string(),
                "deadbeef".to_string(),
            )),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(None),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        let err = shed.expect_err("an exhausted lock pool must fail the call");
        assert_sheds_503_with_retry_after(err, "close_issue");

        let _ = held.release(false).await;
        let admitted = close_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((
                owner.to_string(),
                "lp-close".to_string(),
                "deadbeef".to_string(),
            )),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(None),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        assert!(
            !matches!(admitted, Err(AppError::Overloaded(_))),
            "with the lock pool free, close_issue must not be shed as capacity; got {:?}",
            admitted.err()
        );
    }

    async fn assert_retryable_repo_acquire(err: AppError, what: &str, code: &str) {
        let resp = err.into_response();
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{what}: a transient acquire refusal must shed 503, not a 500 git error"
        );
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("body");
        let body = String::from_utf8_lossy(&body);
        assert!(
            body.contains(code),
            "{what}: the 503 must carry the {code} code, got {body}"
        );
    }

    /// Advisory-lock contention on a non-push mutation must map through the shared
    /// `acquire_write_app_error` classifier to `repo_busy`, not a 500 git_error.
    #[sqlx::test]
    async fn create_issue_contention_sheds_repo_busy_not_500(pool: PgPool) {
        let owner = "did:key:zISSUECREATEBUSYAAAAAAAAAAAAAAAAAAAAA";
        let repo_name = "busy-create";
        let state = crate::test_support::test_state(pool.clone()).await;
        state
            .db
            .create_repo(&seed_repo(owner, repo_name))
            .await
            .expect("seed repo");

        let held = state
            .repo_store
            .acquire_write(owner, repo_name)
            .await
            .expect("the first writer takes the advisory lock");

        let shed = create_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string())),
            Json(CreateIssueRequest {
                title: "t".to_string(),
                body: None,
                signed_payload: None,
            }),
        )
        .await;
        let err = shed.expect_err("contention must refuse the second writer");
        assert_retryable_repo_acquire(err, "create_issue", "repo_busy").await;

        let _ = held.release(false).await;
    }

    /// A refused under-lock refresh on a non-push mutation must map to
    /// `repo_unavailable`, not expose the storage error as a 500 git_error.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn create_issue_unavailable_sheds_repo_unavailable_not_500(pool: PgPool) {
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

        let owner = "did:key:zISSUEUNAVAILAAAAAAAAAAAAAAAAAAAAAAA";
        let repo_name = "unavail-create";
        let mut state = crate::test_support::test_state(pool.clone()).await;
        state.repo_store = crate::git::repo_store::RepoStore::for_testing_with_tigris(
            std::path::PathBuf::from("/tmp/gitlawb-issue-unavail"),
            crate::git::repo_store::build_lock_pool(&pool, 2, std::time::Duration::from_secs(1)),
            crate::storage::archive::RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint),
        );
        state
            .db
            .create_repo(&seed_repo(owner, repo_name))
            .await
            .expect("seed repo");

        let shed = create_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string())),
            Json(CreateIssueRequest {
                title: "t".to_string(),
                body: None,
                signed_payload: None,
            }),
        )
        .await;
        let err = shed.expect_err("a failed archive download must refuse the write");
        assert_retryable_repo_acquire(err, "create_issue", "repo_unavailable").await;

        server.abort();
    }

    /// A denied reader on a private repo must see 404 even when the caller's rate
    /// bucket is exhausted. Rate limiting runs after the read gate.
    #[sqlx::test]
    async fn close_issue_rate_limit_runs_after_the_read_gate(pool: PgPool) {
        use std::net::SocketAddr;
        use std::time::Duration;

        let owner = "did:key:zCLOSERATEOWNERAAAAAAAAAAAAAAAAAAAAAAA";
        let stranger = "did:key:zCLOSERATESTRANGERBBBBBBBBBBBBBBBBBB";
        let mut state = crate::test_support::test_state(pool).await;
        state.close_issue_rate_limiter =
            crate::rate_limit::RateLimiter::new(1, Duration::from_secs(60));
        state.push_limiter_trust = crate::rate_limit::TrustedProxy::None;

        let mut repo = seed_repo(owner, "priv-close");
        repo.is_public = false;
        state.db.create_repo(&repo).await.expect("seed repo");

        let peer: SocketAddr = "203.0.113.88:7000".parse().unwrap();
        assert!(
            state
                .close_issue_rate_limiter
                .check(&peer.ip().to_string())
                .await,
            "exhaust the close_issue bucket before close_issue"
        );

        let res = close_issue(
            State(state),
            Extension(AuthenticatedDid(stranger.to_string())),
            Path((owner.to_string(), "priv-close".to_string(), "1".to_string())),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(Some(peer)),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;

        assert!(
            matches!(res, Err(AppError::RepoNotFound(_))),
            "a non-reader must see 404, not 429, even when rate limited: {:?}",
            res
        );
    }

    /// A close refused by its own cap must not spend the shared write budget:
    /// the 429 completed no close, so stars/comments/GraphQL keep their slot.
    #[sqlx::test]
    async fn close_issue_refused_by_close_cap_does_not_debit_write_bucket(pool: PgPool) {
        use std::net::SocketAddr;
        use std::time::Duration;

        let owner = "did:key:zCLOSEDUALOWNERAAAAAAAAAAAAAAAAAAAAAAA";
        let mut state = crate::test_support::test_state(pool).await;
        state.close_issue_rate_limiter =
            crate::rate_limit::RateLimiter::new(1, Duration::from_secs(60));
        state.write_rate_limiter = crate::rate_limit::RateLimiter::new(1, Duration::from_secs(60));
        state.push_limiter_trust = crate::rate_limit::TrustedProxy::None;
        state
            .db
            .create_repo(&seed_repo(owner, "dual-close"))
            .await
            .expect("seed repo");

        let peer: SocketAddr = "203.0.113.77:7000".parse().unwrap();
        let key = peer.ip().to_string();
        assert!(
            state.close_issue_rate_limiter.check(&key).await,
            "exhaust only the close bucket"
        );

        let res = close_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), "dual-close".to_string(), "1".to_string())),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(Some(peer)),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        assert!(
            matches!(
                &res,
                Err(AppError::TooManyRequests(msg)) if msg == crate::rate_limit::RATE_LIMIT_MESSAGE
            ),
            "close cap exhausted must 429 with the shared rate-limit message: {:?}",
            res
        );
        assert!(
            state.write_rate_limiter.check(&key).await,
            "a close refused by the close cap must leave the write bucket untouched"
        );
    }

    /// A close refused by the shared write cap must not spend the close budget.
    #[sqlx::test]
    async fn close_issue_refused_by_write_cap_does_not_debit_close_bucket(pool: PgPool) {
        use std::net::SocketAddr;
        use std::time::Duration;

        let owner = "did:key:zCLOSEDUALOWNERBBBBBBBBBBBBBBBBBBBBBBB";
        let mut state = crate::test_support::test_state(pool).await;
        state.close_issue_rate_limiter =
            crate::rate_limit::RateLimiter::new(1, Duration::from_secs(60));
        state.write_rate_limiter = crate::rate_limit::RateLimiter::new(1, Duration::from_secs(60));
        state.push_limiter_trust = crate::rate_limit::TrustedProxy::None;
        state
            .db
            .create_repo(&seed_repo(owner, "dual-write"))
            .await
            .expect("seed repo");

        let peer: SocketAddr = "203.0.113.78:7000".parse().unwrap();
        let key = peer.ip().to_string();
        assert!(
            state.write_rate_limiter.check(&key).await,
            "exhaust only the write bucket"
        );

        let res = close_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), "dual-write".to_string(), "1".to_string())),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(Some(peer)),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        let resp = res
            .expect_err("write cap exhausted must refuse")
            .into_response();
        assert_eq!(
            resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "write cap exhausted must 429"
        );
        assert!(
            state.close_issue_rate_limiter.check(&key).await,
            "a close refused by the write cap must leave the close bucket untouched"
        );
    }

    /// 429 from the shared write bucket must advertise a window-derived
    /// Retry-After, as the outer-middleware 429s on the other write routes do.
    fn assert_429_with_window_retry_after(err: AppError, what: &str) {
        let resp = err.into_response();
        assert_eq!(
            resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "{what}: an exhausted write bucket must 429"
        );
        let secs: u64 = resp
            .headers()
            .get("retry-after")
            .unwrap_or_else(|| panic!("{what}: the write-bucket 429 must carry retry-after"))
            .to_str()
            .unwrap()
            .parse()
            .expect("retry-after must be integer seconds");
        assert!(
            (1..=3600).contains(&secs),
            "{what}: retry-after {secs}s must fall inside the 3600s window, not a constant"
        );
    }

    #[sqlx::test]
    async fn close_issue_write_cap_429_carries_retry_after(pool: PgPool) {
        use std::net::SocketAddr;
        use std::time::Duration;

        let owner = "did:key:zCLOSERETRYOWNERAAAAAAAAAAAAAAAAAAAAAA";
        let mut state = crate::test_support::test_state(pool).await;
        state.write_rate_limiter =
            crate::rate_limit::RateLimiter::new(1, Duration::from_secs(3600));
        state.push_limiter_trust = crate::rate_limit::TrustedProxy::None;
        state
            .db
            .create_repo(&seed_repo(owner, "retry-close"))
            .await
            .expect("seed repo");

        let peer: SocketAddr = "203.0.113.61:7000".parse().unwrap();
        assert!(state.write_rate_limiter.check(&peer.ip().to_string()).await);

        let res = close_issue(
            State(state),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((
                owner.to_string(),
                "retry-close".to_string(),
                "1".to_string(),
            )),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(Some(peer)),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        assert_429_with_window_retry_after(
            res.expect_err("write cap exhausted must refuse"),
            "close_issue",
        );
    }

    #[sqlx::test]
    async fn create_issue_comment_write_cap_429_carries_retry_after(pool: PgPool) {
        use std::net::SocketAddr;
        use std::time::Duration;

        let owner = "did:key:zCOMMENTRETRYOWNERAAAAAAAAAAAAAAAAAAAA";
        let mut state = crate::test_support::test_state(pool).await;
        state.write_rate_limiter =
            crate::rate_limit::RateLimiter::new(1, Duration::from_secs(3600));
        state.push_limiter_trust = crate::rate_limit::TrustedProxy::None;
        state
            .db
            .create_repo(&seed_repo(owner, "retry-comment"))
            .await
            .expect("seed repo");

        let peer: SocketAddr = "203.0.113.62:7000".parse().unwrap();
        assert!(state.write_rate_limiter.check(&peer.ip().to_string()).await);

        let res = create_issue_comment(
            State(state),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((
                owner.to_string(),
                "retry-comment".to_string(),
                "1".to_string(),
            )),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(Some(peer)),
            crate::auth::LedgerTicket::already_spent(),
            Json(CreateIssueCommentRequest {
                body: "x".to_string(),
            }),
        )
        .await;
        assert_429_with_window_retry_after(
            res.expect_err("write cap exhausted must refuse"),
            "create_issue_comment",
        );
    }

    /// close_issue and receive-pack must not share one per-IP bucket.
    #[sqlx::test]
    async fn close_issue_rate_limit_does_not_drain_push_bucket(pool: PgPool) {
        use std::net::SocketAddr;
        use std::time::Duration;

        let mut state = crate::test_support::test_state(pool).await;
        state.close_issue_rate_limiter =
            crate::rate_limit::RateLimiter::new(1, Duration::from_secs(60));
        state.push_rate_limiter = crate::rate_limit::RateLimiter::new(1, Duration::from_secs(60));
        state.push_limiter_trust = crate::rate_limit::TrustedProxy::None;

        let peer: SocketAddr = "203.0.113.99:7000".parse().unwrap();
        let key = peer.ip().to_string();
        assert!(
            state.close_issue_rate_limiter.check(&key).await,
            "exhaust only the close_issue bucket"
        );
        assert!(
            state.push_rate_limiter.check(&key).await,
            "push traffic must keep its own bucket after close_issue is exhausted"
        );
    }

    /// A refused publish must roll back the local issue ref so a retry does not
    /// mint a second id for the same logical filing attempt.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn create_issue_rolls_back_local_ref_when_publish_refuses(pool: PgPool) {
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

        let owner = "did:key:zISSUEROLLBACKAAAAAAAAAAAAAAAAAAAAAAA";
        let repo_name = "rollback-create";
        let mut state = crate::test_support::test_state(pool.clone()).await;
        let disk = tempfile::TempDir::new().unwrap();
        crate::git::store::init_bare(&disk.path().join("repo.git")).expect("bare repo");
        let mut seeded = seed_repo(owner, repo_name);
        seeded.disk_path = disk.path().join("repo.git").to_string_lossy().to_string();
        state.db.create_repo(&seeded).await.expect("seed repo");
        state.repo_store = crate::git::repo_store::RepoStore::for_testing_with_tigris(
            disk.path().to_path_buf(),
            crate::git::repo_store::build_lock_pool(&pool, 2, std::time::Duration::from_secs(1)),
            crate::storage::archive::RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint),
        );

        let shed = create_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string())),
            Json(CreateIssueRequest {
                title: "t".to_string(),
                body: None,
                signed_payload: None,
            }),
        )
        .await;
        assert!(
            shed.is_err(),
            "a failed archive upload must refuse the write"
        );

        let issues = git_issues::list_issues(
            "git",
            &disk.path().join("repo.git"),
            std::time::Instant::now() + std::time::Duration::from_secs(30),
        )
        .expect("list issues");
        assert!(
            issues.is_empty(),
            "the local issue ref must be rolled back after a refused publish, got {issues:?}"
        );

        server.abort();
    }

    /// #282: issue writes keep the lock-hold deadline. `create_issue` is
    /// reachable by any signed DID on a public repo, and its git is one small
    /// ref write, so the stamped deadline is what bounds its refresh and
    /// publish. Under a zero-length operator timeout the create must refuse,
    /// and no issue ref may be left on disk.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn create_issue_keeps_the_lock_hold_deadline(pool: PgPool) {
        use crate::git::repo_store::tests as rs_tests;

        let mock = rs_tests::S3Mock::start().await;
        let owner = "did:key:zISSUENOHOLDAAAAAAAAAAAAAAAAAAAAAAAA";
        let repo_name = "nohold-create";
        let mut state = crate::test_support::test_state(pool.clone()).await;
        let disk = tempfile::TempDir::new().unwrap();
        let mut seeded = seed_repo(owner, repo_name);
        let live = crate::git::repo_store::validated_repo_disk_path(disk.path(), owner, repo_name)
            .expect("repo path");
        seeded.disk_path = live.to_string_lossy().to_string();
        state.db.create_repo(&seeded).await.expect("seed repo");
        crate::git::store::init_bare(&live).expect("init bare repo");
        state.repo_store = crate::git::repo_store::RepoStore::for_testing_with_tigris(
            disk.path().to_path_buf(),
            crate::git::repo_store::build_lock_pool(&pool, 2, std::time::Duration::from_secs(1)),
            rs_tests::mock_tigris(&mock),
        )
        .with_lock_hold_timeout(std::time::Duration::ZERO);

        let res = create_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string())),
            Json(CreateIssueRequest {
                title: "t".to_string(),
                body: None,
                signed_payload: None,
            }),
        )
        .await;
        assert!(
            res.is_err(),
            "a stamped-and-expired hold deadline must refuse the create"
        );
        let issues = git_issues::list_issues(
            "git",
            &live,
            std::time::Instant::now() + std::time::Duration::from_secs(30),
        )
        .expect("list issues");
        assert!(
            issues.is_empty(),
            "no issue ref may be left on disk after the refused create, got {issues:?}"
        );

        mock.shutdown();
    }

    /// Fixture for the pre-mutation hold-deadline tests: a repo store with NO
    /// object store, so acquisition has no refresh that could refuse an
    /// expired deadline. The only thing left to refuse the write is the
    /// handler's own check of the guard's deadline.
    async fn nostore_zero_hold_state(
        pool: &PgPool,
        owner: &str,
        repo_name: &str,
    ) -> (AppState, std::path::PathBuf, tempfile::TempDir) {
        let mut state = crate::test_support::test_state(pool.clone()).await;
        let disk = tempfile::TempDir::new().unwrap();
        let mut seeded = seed_repo(owner, repo_name);
        let live = crate::git::repo_store::validated_repo_disk_path(disk.path(), owner, repo_name)
            .expect("repo path");
        seeded.disk_path = live.to_string_lossy().to_string();
        state.db.create_repo(&seeded).await.expect("seed repo");
        crate::git::store::init_bare(&live).expect("init bare repo");
        state.repo_store = crate::git::repo_store::RepoStore::for_testing(
            disk.path().to_path_buf(),
            crate::git::repo_store::build_lock_pool(pool, 2, std::time::Duration::from_secs(1)),
        )
        .with_lock_hold_timeout(std::time::Duration::ZERO);
        (state, live.to_path_buf(), disk)
    }

    /// #282: a guard whose hold deadline expired before the handler's ref write
    /// refuses the create instead of writing under a lock it no longer has the
    /// budget to hold. No object store, so only the handler's own check can
    /// refuse; the issue ref must not exist afterwards.
    #[sqlx::test]
    async fn create_issue_refuses_when_the_hold_deadline_expired_before_the_write(pool: PgPool) {
        let owner = "did:key:zISSUEPRECHECKCREATEAAAAAAAAAAAAAAAAA";
        let repo_name = "precheck-create";
        let (state, live, _disk) = nostore_zero_hold_state(&pool, owner, repo_name).await;

        let res = create_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string())),
            Json(CreateIssueRequest {
                title: "t".to_string(),
                body: None,
                signed_payload: None,
            }),
        )
        .await;
        let err = res.expect_err("an expired hold deadline must refuse the create");
        assert_eq!(
            err.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "the refusal is the retryable 503 the refresh path uses"
        );
        let issues = git_issues::list_issues(
            "git",
            &live,
            std::time::Instant::now() + std::time::Duration::from_secs(30),
        )
        .expect("list issues");
        assert!(
            issues.is_empty(),
            "no issue ref may be written once the hold deadline expired, got {issues:?}"
        );
    }

    #[cfg(unix)]
    mod issue_write_workers {
        use super::*;
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, SystemTime};

        const OWNER: &str = "did:key:z6MkIssueWriteWorkers";
        const REPO: &str = "issue-write-workers";
        const ISSUE: &str = "abc12345-0000-0000-0000-000000000000";

        async fn fixture(
            pool: &PgPool,
            script: &str,
        ) -> (AppState, std::path::PathBuf, tempfile::TempDir) {
            let (mut state, live, disk) = nostore_zero_hold_state(pool, OWNER, REPO).await;
            state.repo_store = crate::git::repo_store::RepoStore::for_testing(
                disk.path().to_path_buf(),
                crate::git::repo_store::build_lock_pool(pool, 2, Duration::from_secs(1)),
            )
            .with_lock_hold_timeout(Duration::from_secs(10));
            let shim = disk.path().join("git-shim");
            std::fs::write(&shim, script).unwrap();
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o700)).unwrap();
            state.git_bin = shim.to_str().unwrap().to_string();
            (state, live, disk)
        }

        async fn slow_git(
            pool: &PgPool,
            subcommand: &str,
        ) -> (AppState, std::path::PathBuf, tempfile::TempDir) {
            fixture(
                pool,
                &format!(
                    r#"#!/bin/sh
dir=$(dirname "$0")
if [ "$1" = "{subcommand}" ]; then
  : > "$dir/started"
  for i in $(seq 100); do
    [ -e "$dir/probe" ] && break
    sleep 0.02
  done
  : > "$dir/finished"
fi
exec git "$@"
"#
                ),
            )
            .await
        }

        async fn wait_for_git(disk: &tempfile::TempDir, handler: &str) {
            let started = disk.path().join("started");
            tokio::time::timeout(Duration::from_secs(5), async {
                while !started.exists() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the handler must reach the slow Git command");
            let elapsed = SystemTime::now()
                .duration_since(started.metadata().unwrap().modified().unwrap())
                .unwrap();
            eprintln!("{handler}: Tokio probe ran {elapsed:?} after slow Git started");
            assert!(
                !disk.path().join("finished").exists(),
                "{handler}: the Tokio probe was blocked until Git finished"
            );
        }

        async fn create(state: AppState) -> Result<(StatusCode, Json<IssueRecord>)> {
            create_issue(
                State(state),
                Extension(AuthenticatedDid(OWNER.to_string())),
                Path((OWNER.to_string(), REPO.to_string())),
                Json(CreateIssueRequest {
                    title: "test issue".to_string(),
                    body: None,
                    signed_payload: None,
                }),
            )
            .await
        }

        async fn comment(state: AppState, issue: &str) -> Result<(StatusCode, Json<IssueComment>)> {
            create_issue_comment(
                State(state),
                Extension(AuthenticatedDid(OWNER.to_string())),
                Path((OWNER.to_string(), REPO.to_string(), issue.to_string())),
                axum::http::HeaderMap::new(),
                crate::rate_limit::PeerAddr(Some("203.0.113.62:7000".parse().unwrap())),
                crate::auth::LedgerTicket::already_spent(),
                Json(CreateIssueCommentRequest {
                    body: "test comment".to_string(),
                }),
            )
            .await
        }

        async fn saved_comments(state: &AppState, issue: &str) -> Vec<IssueComment> {
            let repo = state.db.get_repo(OWNER, REPO).await.unwrap().unwrap();
            state.db.list_issue_comments(&repo.id, issue).await.unwrap()
        }

        #[sqlx::test]
        async fn slow_create_git_leaves_the_runtime_responsive(pool: PgPool) {
            let (state, live, disk) = slow_git(&pool, "hash-object").await;
            let write = tokio::spawn(create(state));
            wait_for_git(&disk, "create").await;
            std::fs::write(disk.path().join("probe"), []).unwrap();
            let (status, Json(issue)) = write.await.unwrap().expect("create issue");
            assert_eq!(status, StatusCode::CREATED);
            assert!(git_issues::get_issue(&live, &issue.id).unwrap().is_some());
        }

        async fn list(state: &AppState, issue: &str) -> Vec<String> {
            let Json(body) = list_issue_comments(
                State(state.clone()),
                Path((OWNER.to_string(), REPO.to_string(), issue.to_string())),
                None,
                crate::rate_limit::PeerAddr(Some("203.0.113.62:7000".parse().unwrap())),
                axum::http::HeaderMap::new(),
            )
            .await
            .expect("list comments");
            body["comments"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c["id"].as_str().unwrap().to_string())
                .collect()
        }

        /// Issue lookups accept a unique prefix, so a comment posted through one
        /// belongs to the issue it resolved to.
        #[sqlx::test]
        async fn a_comment_posted_by_short_issue_id_is_listed(pool: PgPool) {
            let (state, live, _disk) = fixture(&pool, "#!/bin/sh\nexec git \"$@\"\n").await;
            let target = "abc12345-0000-4000-8000-000000000001";
            let sibling = "abc12399-0000-4000-8000-000000000002";
            for id in [target, sibling] {
                git_issues::create_issue(&live, id, "{}").unwrap();
            }

            let mut posted = Vec::new();
            for id in [target, "abc12345", "abc1234"] {
                let (status, Json(saved)) = comment(state.clone(), id).await.expect("comment");
                assert_eq!(status, StatusCode::CREATED);
                assert_eq!(saved.issue_id, target, "posted as {id}");
                posted.push(saved.id);
            }
            assert_eq!(list(&state, target).await, posted);
            assert_eq!(list(&state, "abc12345").await, posted);
            assert!(list(&state, sibling).await.is_empty());

            // A prefix of both issues names neither, so nothing is stored.
            assert!(comment(state.clone(), "abc123").await.is_err());
            let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM issue_comments")
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(stored, 3);
        }

        #[sqlx::test]
        async fn slow_comment_git_leaves_the_runtime_responsive(pool: PgPool) {
            let (state, live, disk) = slow_git(&pool, "for-each-ref").await;
            git_issues::create_issue(&live, ISSUE, "{}").unwrap();
            let write = tokio::spawn(comment(state.clone(), ISSUE));
            wait_for_git(&disk, "comment").await;
            std::fs::write(disk.path().join("probe"), []).unwrap();
            let (status, Json(saved)) = write.await.unwrap().expect("create comment");
            assert_eq!(status, StatusCode::CREATED);
            let comments = saved_comments(&state, ISSUE).await;
            assert_eq!(comments.len(), 1);
            assert_eq!(comments[0].id, saved.id);

            let missing = "absent00";
            assert!(matches!(
                comment(state.clone(), missing).await,
                Err(AppError::NotFound(_))
            ));
            assert!(saved_comments(&state, missing).await.is_empty());
        }

        #[sqlx::test]
        async fn cancelled_create_keeps_the_lock_until_git_finishes(pool: PgPool) {
            use sqlx::Connection;

            let (state, _live, disk) = slow_git(&pool, "update-ref").await;
            let mut probe = sqlx::PgConnection::connect_with(&pool.connect_options())
                .await
                .unwrap();
            let key = crate::git::repo_store::advisory_lock_key_for_test(
                &OWNER.replace([':', '/'], "_"),
                REPO,
            );
            let write = tokio::spawn(create(state));
            wait_for_git(&disk, "cancelled create").await;
            write.abort();
            assert!(write.await.unwrap_err().is_cancelled());
            let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
                .bind(key)
                .fetch_one(&mut probe)
                .await
                .unwrap();
            assert!(!acquired, "cancellation must not unlock a running write");
            assert!(!disk.path().join("finished").exists());
            std::fs::write(disk.path().join("probe"), []).unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                sqlx::query("SELECT pg_advisory_lock($1)")
                    .bind(key)
                    .execute(&mut probe)
                    .await
            })
            .await
            .expect("the lock must be freed after Git finishes")
            .unwrap();
            assert!(disk.path().join("finished").exists());
        }

        #[sqlx::test]
        async fn failed_create_removes_a_ref_that_landed_before_git_failed(pool: PgPool) {
            let (state, live, disk) = fixture(
                &pool,
                r#"#!/bin/sh
if [ "$1" = "update-ref" ] && [ "$2" != "-d" ]; then
  git "$@" || exit 2
  : > "$(dirname "$0")/committed"
  exit 1
fi
exec git "$@"
"#,
            )
            .await;
            assert!(matches!(create(state).await, Err(AppError::Git(_))));
            assert!(disk.path().join("committed").exists());
            assert!(git_issues::list_issues(
                "git",
                &live,
                std::time::Instant::now() + Duration::from_secs(5)
            )
            .unwrap()
            .is_empty());
        }

        #[sqlx::test]
        async fn queued_create_expires_without_starting_git(pool: PgPool) {
            use sqlx::Connection;

            let (mut state, _live, disk) = slow_git(&pool, "hash-object").await;
            std::sync::Arc::make_mut(&mut state.config).git_service_timeout_secs = 1;
            let mut probe = sqlx::PgConnection::connect_with(&pool.connect_options())
                .await
                .unwrap();
            let key = crate::git::repo_store::advisory_lock_key_for_test(
                &OWNER.replace([':', '/'], "_"),
                REPO,
            );
            state
                .repo_store
                .acquire_write(OWNER, REPO)
                .await
                .unwrap()
                .release(false)
                .await
                .into_result()
                .unwrap();
            tokio::task::spawn_blocking(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .max_blocking_threads(1)
                    .build()
                    .unwrap()
                    .block_on(async {
                        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
                        let (release_tx, release_rx) = std::sync::mpsc::channel();
                        let blocker = tokio::task::spawn_blocking(move || {
                            started_tx.send(()).unwrap();
                            let _ = release_rx.recv_timeout(Duration::from_secs(10));
                        });
                        started_rx.await.unwrap();
                        let result =
                            tokio::time::timeout(Duration::from_secs(5), create(state.clone()))
                                .await
                                .expect(
                                    "queued create must refuse before the blocking pool drains",
                                );
                        assert!(matches!(result, Err(AppError::RepoUnavailable)));
                        let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
                            .bind(key)
                            .fetch_one(&mut probe)
                            .await
                            .unwrap();
                        assert!(
                            acquired,
                            "the queue deadline must free the lock before the blocking pool drains"
                        );
                        release_tx.send(()).unwrap();
                        blocker.await.unwrap();
                        tokio::task::spawn_blocking(|| {}).await.unwrap();
                        assert!(!disk.path().join("started").exists());
                    });
            })
            .await
            .unwrap();
        }

        #[sqlx::test]
        async fn comment_lookup_timeout_does_not_insert_a_comment(pool: PgPool) {
            let (mut state, live, disk) = fixture(
                &pool,
                r#"#!/bin/sh
if [ "$1" = "for-each-ref" ]; then
  : > "$(dirname "$0")/started"
  exec sleep 30
fi
exec git "$@"
"#,
            )
            .await;
            std::sync::Arc::make_mut(&mut state.config).git_service_timeout_secs = 1;
            git_issues::create_issue(&live, ISSUE, "{}").unwrap();
            let result =
                tokio::time::timeout(Duration::from_secs(5), comment(state.clone(), ISSUE))
                    .await
                    .expect("the Git lookup deadline must bound the comment request");
            assert!(matches!(result, Err(AppError::Timeout(_))));
            assert!(disk.path().join("started").exists());
            assert!(saved_comments(&state, ISSUE).await.is_empty());
        }
    }

    /// Same refusal on the close path: the seeded issue must stay open.
    #[sqlx::test]
    async fn close_issue_refuses_when_the_hold_deadline_expired_before_the_write(pool: PgPool) {
        let owner = "did:key:zISSUEPRECHECKCLOSEAAAAAAAAAAAAAAAAAA";
        let repo_name = "precheck-close";
        let (state, live, _disk) = nostore_zero_hold_state(&pool, owner, repo_name).await;
        let full_id = "abc12345-0000-0000-0000-000000000000";
        let open_json = serde_json::to_string(&IssueRecord {
            id: full_id.to_string(),
            title: "seeded".to_string(),
            body: Some(String::new()),
            author: Some(owner.to_string()),
            created_at: chrono::Utc::now().to_rfc3339(),
            status: "open".to_string(),
            signed_payload: None,
        })
        .expect("serialize seeded issue");
        git_issues::create_issue(&live, full_id, &open_json).expect("seed issue");

        let res = close_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((
                owner.to_string(),
                repo_name.to_string(),
                full_id.to_string(),
            )),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(None),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        let err = res.expect_err("an expired hold deadline must refuse the close");
        assert_eq!(
            err.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "the refusal is the retryable 503 the refresh path uses"
        );
        assert_eq!(
            git_issues::get_issue(&live, full_id)
                .expect("read the ref")
                .as_deref(),
            Some(open_json.as_str()),
            "the issue must still be open: the close may not write past the deadline"
        );
    }

    /// #282: a git child of the close that hangs is torn down at the lock-hold
    /// deadline instead of pinning the lock-pool connection for the shim's own
    /// 30s sleep. The handler must answer the retryable 503 inside the bound,
    /// the session must come back (a second write on a one-connection lock pool
    /// succeeds), and the issue ref must still be open.
    #[sqlx::test]
    async fn close_issue_bounded_git_cannot_outlive_the_lock_hold(pool: PgPool) {
        use crate::test_support::git_shim;

        let owner = "did:key:zISSUEHANGCLOSEAAAAAAAAAAAAAAAAAAAA";
        let repo_name = "hangclose";
        let mut state = crate::test_support::test_state(pool.clone()).await;
        let disk = tempfile::TempDir::new().unwrap();
        let live = crate::git::repo_store::validated_repo_disk_path(disk.path(), owner, repo_name)
            .expect("repo path");
        let mut seeded = seed_repo(owner, repo_name);
        seeded.disk_path = live.to_string_lossy().to_string();
        state.db.create_repo(&seeded).await.expect("seed repo");
        crate::git::store::init_bare(&live).expect("init bare repo");
        let full_id = "abc12345-0000-0000-0000-000000000000";
        let open_json = serde_json::to_string(&IssueRecord {
            id: full_id.to_string(),
            title: "seeded".to_string(),
            body: Some(String::new()),
            author: Some(owner.to_string()),
            created_at: chrono::Utc::now().to_rfc3339(),
            status: "open".to_string(),
            signed_payload: None,
        })
        .expect("serialize seeded issue");
        git_issues::create_issue(&live, full_id, &open_json).expect("seed issue");

        // One lock-pool connection, so a session still pinned by the wedged
        // close would shed or stall the probe write below.
        state.repo_store = crate::git::repo_store::RepoStore::for_testing(
            disk.path().to_path_buf(),
            crate::git::repo_store::build_lock_pool(&pool, 1, std::time::Duration::from_secs(1)),
        )
        .with_lock_hold_timeout(std::time::Duration::from_secs(2));
        // Every bounded git child the close spawns has the live repo as its
        // cwd, so a repo-scoped hang stalls the first one under the guard.
        let shim = git_shim::create(
            "gl-close-hang-git",
            git_shim::Behavior::HangRepo("hangclose.git"),
        );
        state.git_bin = shim.to_str().unwrap().to_string();

        let started = std::time::Instant::now();
        let res = close_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((
                owner.to_string(),
                repo_name.to_string(),
                full_id.to_string(),
            )),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(None),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        let elapsed = started.elapsed();

        let err = res.expect_err("a hung under-lock git must refuse the close");
        assert_eq!(
            err.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "a child killed at the hold deadline is the retryable 503, not a 500"
        );
        // The shim leaves no marker that its child ran, so the hang path is
        // proven by timing: a 503 that came back before the 2s hold elapsed
        // would mean the close refused without ever running a git child. The
        // guard is released inside the handler before it returns and there is
        // no object store, so acquisition is immediate and handler elapsed
        // bounds the hold interval: the hold (2s) plus the watchdog's term
        // grace (1s) plus 3s of slack.
        assert!(
            elapsed >= std::time::Duration::from_millis(1500),
            "the hung child must have held the close until the hold deadline (took {elapsed:?})"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(2 + 1 + 3),
            "the close must stop at the 2s hold deadline plus teardown, not run the shim's 30s hang (took {elapsed:?})"
        );

        // The lock-pool session came back: a fresh write on the one-connection
        // pool acquires instead of shedding as busy.
        let second = state
            .repo_store
            .acquire_write(owner, repo_name)
            .await
            .expect("the hung close must not keep the lock-pool slot");
        second
            .release(false)
            .await
            .into_result()
            .expect("probe release");

        assert_eq!(
            git_issues::get_issue(&live, full_id)
                .expect("read the ref")
                .as_deref(),
            Some(open_json.as_str()),
            "the issue must still be open: the killed child wrote nothing"
        );
    }

    /// Fixture for the failed-close restore tests: a repo with one open issue
    /// and a git wrapper whose FIRST ref write commits and then runs
    /// `after_commit` (for example `"exit 1"` for a pre-deadline non-timeout
    /// failure, or `"exec sleep 30"` so the bounded runner kills it at the
    /// deadline). Every later git call, the restore included, passes through to
    /// real git.
    #[cfg(unix)]
    async fn failed_close_fixture(
        pool: &PgPool,
        owner: &str,
        repo_name: &str,
        hold: std::time::Duration,
        git_timeout_secs: u64,
        tigris: Option<crate::storage::archive::RepoArchive>,
        after_commit: &str,
    ) -> (
        AppState,
        std::path::PathBuf,
        String,
        String,
        tempfile::TempDir,
        tempfile::TempDir,
    ) {
        use std::os::unix::fs::PermissionsExt;

        let mut state = crate::test_support::test_state_with(pool.clone(), |c| {
            c.git_service_timeout_secs = git_timeout_secs
        })
        .await;
        let disk = tempfile::TempDir::new().unwrap();
        let live = crate::git::repo_store::validated_repo_disk_path(disk.path(), owner, repo_name)
            .expect("repo path");
        let mut seeded = seed_repo(owner, repo_name);
        seeded.disk_path = live.to_string_lossy().to_string();
        state.db.create_repo(&seeded).await.expect("seed repo");
        crate::git::store::init_bare(&live).expect("init bare repo");
        let full_id = "abc12345-0000-0000-0000-000000000000".to_string();
        let open_json = serde_json::to_string(&IssueRecord {
            id: full_id.clone(),
            title: "seeded".to_string(),
            body: Some(String::new()),
            author: Some(owner.to_string()),
            created_at: chrono::Utc::now().to_rfc3339(),
            status: "open".to_string(),
            signed_payload: None,
        })
        .expect("serialize seeded issue");
        git_issues::create_issue(&live, &full_id, &open_json).expect("seed issue");

        let lock_pool =
            crate::git::repo_store::build_lock_pool(pool, 1, std::time::Duration::from_secs(1));
        state.repo_store = match tigris {
            Some(tigris) => crate::git::repo_store::RepoStore::for_testing_with_tigris(
                disk.path().to_path_buf(),
                lock_pool,
                tigris,
            ),
            None => {
                crate::git::repo_store::RepoStore::for_testing(disk.path().to_path_buf(), lock_pool)
            }
        }
        .with_lock_hold_timeout(hold);

        let bin_dir = tempfile::TempDir::new().unwrap();
        let wrapper = bin_dir.path().join("git-wrapper");
        let script = format!(
            r#"#!/bin/sh
dir=$(dirname "$0")
if [ "$1" = "update-ref" ] && [ "$2" != "-d" ] && [ ! -e "$dir/seen" ]; then
  git "$@" || exit 1
  : > "$dir/seen"
  {after_commit}
fi
exec git "$@"
"#
        );
        std::fs::write(&wrapper, script).unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
        state.git_bin = wrapper.to_str().unwrap().to_string();
        (state, live.to_path_buf(), full_id, open_json, disk, bin_dir)
    }

    /// #282: under a boot-valid config pair (`hold <= git_timeout`), a close
    /// whose update-ref committed and then failed before the hold deadline is
    /// rewritten back to the pre-close JSON on the guard's remaining hold
    /// budget, returning 500 and releasing the tree clean rather than
    /// quarantining it.
    #[cfg(feature = "s3")]
    #[cfg(unix)]
    #[sqlx::test]
    async fn failed_close_restores_the_issue_when_hold_budget_remains(pool: PgPool) {
        let owner = "did:key:zISSUERESTOREOKAAAAAAAAAAAAAAAAAAAAA";
        let repo_name = "restore-ok";
        use crate::git::repo_store::tests as rs_tests;

        // Run with an object store behind the guard so the clean-release
        // (non-quarantine) assertion below is non-vacuous.
        let mock = rs_tests::S3Mock::start().await;
        let (state, live, full_id, open_json, _disk, bin_dir) = failed_close_fixture(
            &pool,
            owner,
            repo_name,
            std::time::Duration::from_secs(10),
            25,
            Some(rs_tests::mock_tigris(&mock)),
            "exit 1",
        )
        .await;

        let res = close_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string(), full_id.clone())),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(None),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        let err = res.expect_err("a close whose ref write failed must error");
        assert_eq!(
            err.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(
            bin_dir.path().join("seen").exists(),
            "the ref write must have committed before failing, or this proves nothing"
        );
        assert_eq!(
            git_issues::get_issue(&live, &full_id)
                .expect("read the ref")
                .as_deref(),
            Some(open_json.as_str()),
            "the possibly-committed close must be rewritten to the pre-close JSON"
        );
        assert!(
            !crate::git::repo_store::live_tree_publish_unresolved(&live),
            "a restored tree is released clean, not quarantined"
        );

        mock.shutdown();
    }

    /// #282: when the hold budget is spent by the time the failed close would
    /// be restored, no fresh git timeout is started: the guard is dropped
    /// unreleased and the tree is quarantined.
    #[cfg(feature = "s3")]
    #[cfg(unix)]
    #[sqlx::test]
    async fn failed_close_quarantines_when_the_hold_is_spent_before_the_restore(pool: PgPool) {
        let owner = "did:key:zISSUERESTORESPENTAAAAAAAAAAAAAAAAAA";
        let repo_name = "restore-spent";
        use crate::git::repo_store::tests as rs_tests;

        // Quarantine is a store-level outcome, so this one runs with an
        // object store behind the guard.
        let mock = rs_tests::S3Mock::start().await;
        let (state, live, full_id, _open_json, _disk, bin_dir) = failed_close_fixture(
            &pool,
            owner,
            repo_name,
            std::time::Duration::from_secs(1),
            25,
            Some(rs_tests::mock_tigris(&mock)),
            "exec sleep 30",
        )
        .await;

        let res = close_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string(), full_id.clone())),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(None),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        let err = res.expect_err("a close whose ref write was killed must fail");
        assert_eq!(
            err.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(
            bin_dir.path().join("seen").exists(),
            "the ref write must have committed before the kill, or this proves nothing"
        );
        assert!(
            crate::git::repo_store::live_tree_publish_unresolved(&live),
            "a tree whose close could not be restored inside the hold must be quarantined"
        );

        mock.shutdown();
    }

    /// #282: on a local-only node (`NoBackend`), a close whose update-ref
    /// committed and was then killed at the hold deadline has no remaining hold
    /// budget to restore, drops the guard unreleased without writing a
    /// quarantine marker, leaves the committed close as the durable ref, and
    /// returns 503.
    #[cfg(unix)]
    #[sqlx::test]
    async fn failed_close_local_only_killed_after_commit_leaves_closed_ref_and_503(pool: PgPool) {
        let owner = "did:key:zISSUELOCALONLYKILLEDAAAAAAAAAAAAAAA";
        let repo_name = "local-killed";
        let (state, live, full_id, _open_json, _disk, bin_dir) = failed_close_fixture(
            &pool,
            owner,
            repo_name,
            std::time::Duration::from_secs(1),
            25,
            None,
            "exec sleep 30",
        )
        .await;

        let res = close_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string(), full_id.clone())),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(None),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        let err = res.expect_err("a close whose ref write was killed must fail");
        assert_eq!(
            err.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(
            bin_dir.path().join("seen").exists(),
            "the ref write must have committed before the kill, or this proves nothing"
        );
        let raw = git_issues::get_issue(&live, &full_id)
            .expect("read the ref")
            .expect("the committed issue ref must still exist");
        let stored: serde_json::Value =
            serde_json::from_str(&raw).expect("stored issue ref must be valid JSON");
        assert_eq!(
            stored["status"], "closed",
            "on a local-only node, the committed close remains the durable copy"
        );
        assert!(
            !crate::git::repo_store::live_tree_publish_unresolved(&live),
            "no quarantine marker is written on a local-only (NoBackend) node"
        );
    }

    /// The positive twin of the hold tests: a normal close on a store whose
    /// hold deadline is generous still runs to completion and returns the
    /// closed issue.
    #[sqlx::test]
    async fn close_issue_under_a_generous_hold_deadline_still_closes(pool: PgPool) {
        let owner = "did:key:zISSUECLOSEBOUNDOKAAAAAAAAAAAAAAAAA";
        let repo_name = "boundclose-ok";
        let mut state = crate::test_support::test_state(pool.clone()).await;
        let disk = tempfile::TempDir::new().unwrap();
        let live = crate::git::repo_store::validated_repo_disk_path(disk.path(), owner, repo_name)
            .expect("repo path");
        let mut seeded = seed_repo(owner, repo_name);
        seeded.disk_path = live.to_string_lossy().to_string();
        state.db.create_repo(&seeded).await.expect("seed repo");
        crate::git::store::init_bare(&live).expect("init bare repo");
        let full_id = "def99999-0000-0000-0000-000000000000";
        let open_json = serde_json::to_string(&IssueRecord {
            id: full_id.to_string(),
            title: "seeded".to_string(),
            body: Some(String::new()),
            author: Some(owner.to_string()),
            created_at: chrono::Utc::now().to_rfc3339(),
            status: "open".to_string(),
            signed_payload: None,
        })
        .expect("serialize seeded issue");
        git_issues::create_issue(&live, full_id, &open_json).expect("seed issue");
        state.repo_store = crate::git::repo_store::RepoStore::for_testing(
            disk.path().to_path_buf(),
            crate::git::repo_store::build_lock_pool(&pool, 2, std::time::Duration::from_secs(1)),
        )
        .with_lock_hold_timeout(std::time::Duration::from_secs(60));

        let res = close_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((
                owner.to_string(),
                repo_name.to_string(),
                full_id.to_string(),
            )),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(None),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        let Json(issue) = res.expect("a normal close must succeed under the hold bound");
        assert_eq!(issue["status"], "closed");
        let stored: serde_json::Value = serde_json::from_str(
            &git_issues::get_issue(&live, full_id)
                .expect("read the ref")
                .expect("ref still present"),
        )
        .expect("stored issue parses");
        assert_eq!(stored["status"], "closed");
    }

    /// The compensating rewrite after a refused publish must land on the ref the
    /// close actually mutated. A close addressed by an 8-char prefix resolves to
    /// the full id and closes `refs/gitlawb/issues/{full_id}`; a compensator
    /// that rewrites the path id verbatim mints `refs/gitlawb/issues/{prefix}`
    /// with the pre-close content and leaves the canonical ref closed while the
    /// client saw a 5xx.
    ///
    /// Reaching the compensator observably takes one contrivance: a definite
    /// refusal invalidates (deletes) the live tree BEFORE the closure runs, so
    /// the ref it writes exists only when that deletion cannot complete. The
    /// fixture makes the tree read-only except the two directories the close
    /// and its rollback write (`refs/gitlawb/issues/` and its reflog), and
    /// pre-stores the closed blob so the mutation's `hash-object -w` needs no
    /// write either. Without the contrivance the compensator runs against a
    /// path that is already gone and there is nothing to assert on.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    #[cfg(unix)]
    async fn close_via_prefix_restores_the_full_ref_when_publish_refuses(pool: PgPool) {
        use axum::response::IntoResponse;
        use std::os::unix::fs::PermissionsExt;

        // Nothing is stored under the key (404 on HEAD: no under-lock download,
        // a create-only publish fence) and the PUT is refused outright (a 4xx
        // classifies as provably never dispatched), so release reaches the
        // definite-refusal arm that invalidates the tree and runs the
        // compensator.
        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any(|method: axum::http::Method| async move {
                if method == axum::http::Method::HEAD {
                    axum::http::StatusCode::NOT_FOUND.into_response()
                } else {
                    axum::http::StatusCode::FORBIDDEN.into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let owner = "did:key:zISSUECLOSEROLLBACKBBBBBBBBBBBBBBB";
        let repo_name = "rollback-close-prefix";
        let mut state = crate::test_support::test_state(pool.clone()).await;
        let disk = tempfile::TempDir::new().unwrap();
        state.repo_store = crate::git::repo_store::RepoStore::for_testing_with_tigris(
            disk.path().to_path_buf(),
            crate::git::repo_store::build_lock_pool(&pool, 2, std::time::Duration::from_secs(1)),
            crate::storage::archive::RepoArchive::for_testing_s3_endpoint("test-bucket", &endpoint),
        );
        state
            .db
            .create_repo(&seed_repo(owner, repo_name))
            .await
            .expect("seed repo");

        // Seed the live tree at the path the store resolves, with the issue
        // under its full id so the route can be addressed by the 8-char prefix.
        let live = state
            .repo_store
            .acquire(owner, repo_name)
            .await
            .expect("resolve live path");
        crate::git::store::init_bare(&live).expect("init bare repo");
        let full_id = "abc12345-0000-0000-0000-000000000000";
        let prefix = "abc12345";
        let open_json = serde_json::to_string(&IssueRecord {
            id: full_id.to_string(),
            title: "seeded".to_string(),
            body: Some(String::new()),
            author: Some(owner.to_string()),
            created_at: chrono::Utc::now().to_rfc3339(),
            status: "open".to_string(),
            signed_payload: None,
        })
        .expect("serialize seeded issue");
        git_issues::create_issue(&live, full_id, &open_json).expect("seed issue blob");

        // Pre-store the blob `git_issues::close_issue` will write: the same
        // parse/set-status/serialize sequence, so the bytes are identical and
        // the mutation's `hash-object -w` is a no-op against read-only objects/.
        let mut closed_value: serde_json::Value =
            serde_json::from_str(&open_json).expect("parse seeded issue");
        closed_value["status"] = serde_json::Value::String("closed".into());
        let closed_json = serde_json::to_string(&closed_value).expect("closed issue json");
        {
            use std::io::Write;
            let mut child = std::process::Command::new("git")
                .args(["hash-object", "--stdin", "-w"])
                .current_dir(&live)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("spawn hash-object");
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(closed_json.as_bytes())
                .expect("write blob");
            assert!(
                child.wait().expect("hash-object").success(),
                "pre-storing the closed blob must succeed"
            );
        }

        // Stand the tree through the refusal's remove_dir_all: read-only
        // everywhere, then write restored only where the close mutation and its
        // rollback actually land (the ref and its reflog).
        fn make_readonly(path: &std::path::Path) -> std::io::Result<()> {
            let mut p = path.metadata()?.permissions();
            p.set_readonly(true);
            std::fs::set_permissions(path, p)?;
            if path.is_dir() {
                for entry in std::fs::read_dir(path)? {
                    make_readonly(&entry?.path())?;
                }
            }
            Ok(())
        }
        make_readonly(&live).expect("make the live tree unremovable");
        for dir in [
            live.join("refs/gitlawb/issues"),
            live.join("logs/refs/gitlawb/issues"),
        ] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))
                .expect("restore write where the rollback lands");
        }

        let shed = close_issue(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string(), prefix.to_string())),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(None),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        let err = shed.expect_err("a refused publish must not report a closed issue");
        assert!(
            err.into_response().status().is_server_error(),
            "a definite publish refusal must surface as a 5xx"
        );

        let restored = git_issues::get_issue(&live, full_id).expect("read the full ref");
        assert_eq!(
            restored.as_deref(),
            Some(open_json.as_str()),
            "the compensator must restore the pre-close content on the FULL ref, \
             not on refs/gitlawb/issues/{prefix}"
        );
        assert_eq!(
            git_issues::resolve_issue_id(&live, prefix).expect("resolve the prefix"),
            Some(full_id.to_string()),
            "no stray refs/gitlawb/issues/{{prefix}} may be minted beside the \
             canonical ref: the prefix must still resolve to the full id"
        );
        let issues = git_issues::list_issues(
            "git",
            &live,
            std::time::Instant::now() + std::time::Duration::from_secs(30),
        )
        .expect("list issues");
        assert_eq!(
            issues.len(),
            1,
            "exactly one issue ref may survive the rollback: {issues:?}"
        );

        // Restore writability so the TempDir can clean itself up.
        let _ = std::process::Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&live)
            .output();
        server.abort();
    }
    /// INV-12 ordering: both issue write routes debit the shared write bucket
    /// AFTER authorize_repo_read, so an exhausted bucket cannot answer 429 to a
    /// caller the gate must 404 — that status difference would leak the repo's
    /// existence. The route group carries no outer brake for this reason.
    #[sqlx::test]
    async fn an_exhausted_write_bucket_cannot_preempt_the_read_gate(pool: PgPool) {
        let mut state = crate::test_support::test_state(pool.clone()).await;
        state.write_rate_limiter =
            crate::rate_limit::RateLimiter::new(1, std::time::Duration::from_secs(3600));
        state
            .db
            .create_repo(&crate::db::RepoRecord {
                id: "rid-write-brake-order".to_string(),
                name: "priv".to_string(),
                owner_did: "did:key:z6MkWriteBrakeOwner".to_string(),
                description: None,
                is_public: false,
                default_branch: "main".to_string(),
                created_at: chrono::Utc::now(),
                updated_at: chrono::Utc::now(),
                disk_path: "/tmp/write-brake-order".to_string(),
                forked_from: None,
                machine_id: None,
            })
            .await
            .unwrap();

        let headers = axum::http::HeaderMap::new();
        let peer = || crate::rate_limit::PeerAddr(Some("203.0.113.77:5000".parse().unwrap()));
        let key = state.client_key(&headers, peer().0);
        assert!(state.write_rate_limiter.check(&key).await);
        assert!(
            !state.write_rate_limiter.check(&key).await,
            "the shared write bucket is empty for this caller"
        );

        let stranger = || crate::auth::AuthenticatedDid("did:key:z6MkStranger".to_string());
        let path = || {
            (
                "did:key:z6MkWriteBrakeOwner".to_string(),
                "priv".to_string(),
                "1".to_string(),
            )
        };

        let res = close_issue(
            axum::extract::State(state.clone()),
            axum::Extension(stranger()),
            axum::extract::Path(path()),
            headers.clone(),
            peer(),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await;
        assert!(
            matches!(res, Err(AppError::RepoNotFound(_))),
            "close on an unreadable repo must reach the read gate, not the empty write bucket: {res:?}"
        );

        let res = create_issue_comment(
            axum::extract::State(state),
            axum::Extension(stranger()),
            axum::extract::Path(path()),
            headers,
            peer(),
            crate::auth::LedgerTicket::already_spent(),
            axum::Json(CreateIssueCommentRequest {
                body: "x".to_string(),
            }),
        )
        .await;
        assert!(
            matches!(res, Err(AppError::RepoNotFound(_))),
            "comment on an unreadable repo must reach the read gate, not the empty write bucket: {res:?}"
        );
    }
}

/// #426: end-to-end at the handler seam. A corrupt object store behind a
/// resolving issue ref used to look identical to an absent issue: get returned
/// a fake 404, close returned a fake 404 after releasing the write guard, and
/// list silently under-reported. All three must now surface a git error.
#[cfg(test)]
mod corrupt_store_tests {
    use super::*;
    use axum::response::IntoResponse;
    use sqlx::PgPool;
    use tempfile::TempDir;

    fn seed_repo(owner_did: &str, name: &str) -> crate::db::RepoRecord {
        let now = Utc::now();
        crate::db::RepoRecord {
            id: Uuid::new_v4().to_string(),
            name: name.to_string(),
            owner_did: owner_did.to_string(),
            description: None,
            is_public: true,
            default_branch: "main".to_string(),
            created_at: now,
            updated_at: now,
            disk_path: format!("/tmp/{name}"),
            forked_from: None,
            machine_id: None,
        }
    }

    /// A state whose repo store roots in `repos_dir`, so the test can lay down
    /// a real repo and then corrupt it without touching /tmp.
    async fn state_with_repos_dir(pool: &PgPool, repos_dir: &std::path::Path) -> AppState {
        let mut state = crate::test_support::test_state(pool.clone()).await;
        state.repo_store =
            crate::git::repo_store::RepoStore::for_testing(repos_dir.to_path_buf(), pool.clone());
        state
    }

    /// Bare repo at the store's expected path, holding one issue ref.
    fn bare_repo_with_issue(
        repos_dir: &std::path::Path,
        owner: &str,
        name: &str,
    ) -> (std::path::PathBuf, String) {
        let repo_path = repos_dir
            .join(owner.replace([':', '/'], "_"))
            .join(format!("{name}.git"));
        std::fs::create_dir_all(&repo_path).unwrap();
        let out = std::process::Command::new("git")
            .args(["init", "--bare"])
            .arg(&repo_path)
            .output()
            .unwrap();
        assert!(out.status.success());
        let issue_id = "aaaabbbb-0000-0000-0000-000000000000".to_string();
        git_issues::create_issue(
            &repo_path,
            &issue_id,
            &serde_json::json!({
                "id": issue_id,
                "title": "t",
                "status": "open",
            })
            .to_string(),
        )
        .unwrap();
        (repo_path, issue_id)
    }

    /// Delete the blob object behind the issue ref and put garbage in its
    /// place: `cat-file` fails while `rev-parse` still resolves the ref.
    fn corrupt_issue_object(repo_path: &std::path::Path, issue_id: &str) {
        let out = std::process::Command::new("git")
            .args(["rev-parse", &format!("refs/gitlawb/issues/{issue_id}")])
            .current_dir(repo_path)
            .output()
            .unwrap();
        let oid = String::from_utf8(out.stdout).unwrap().trim().to_string();
        let obj = repo_path.join("objects").join(&oid[..2]).join(&oid[2..]);
        std::fs::remove_file(&obj).unwrap();
        std::fs::write(&obj, b"garbage").unwrap();
    }

    /// The regression: closing over a corrupt store used to return a fake 404
    /// (or panic deeper in). It must reach the caller as a git 500, and the
    /// handler must return rather than unwind.
    #[sqlx::test]
    async fn close_issue_on_corrupt_store_returns_git_error_not_panic(pool: PgPool) {
        let owner = "did:key:zISSUECORRUPTCCCCCCCCCCCCCCCCCCCCCCCCC";
        let dir = TempDir::new().unwrap();
        let state = state_with_repos_dir(&pool, dir.path()).await;
        state
            .db
            .create_repo(&seed_repo(owner, "corrupt-close"))
            .await
            .expect("seed repo");
        let (repo_path, issue_id) = bare_repo_with_issue(dir.path(), owner, "corrupt-close");
        corrupt_issue_object(&repo_path, &issue_id);

        let err = close_issue(
            State(state),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), "corrupt-close".to_string(), issue_id)),
            axum::http::HeaderMap::new(),
            crate::rate_limit::PeerAddr(Some("203.0.113.64:5000".parse().unwrap())),
            crate::auth::LedgerTicket::already_spent(),
        )
        .await
        .expect_err("a corrupt store must error, not panic or 404");
        assert_eq!(
            err.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "a read failure is a git 500, not a fake not-found"
        );
    }

    /// get on a corrupt store: 500, not the 404 the fold used to produce.
    #[sqlx::test]
    async fn get_issue_on_corrupt_store_returns_500_not_404(pool: PgPool) {
        let owner = "did:key:zISSUECORRUPTGETDDDDDDDDDDDDDDDDDDDDDDD";
        let dir = TempDir::new().unwrap();
        let state = state_with_repos_dir(&pool, dir.path()).await;
        state
            .db
            .create_repo(&seed_repo(owner, "corrupt-get"))
            .await
            .expect("seed repo");
        let (repo_path, issue_id) = bare_repo_with_issue(dir.path(), owner, "corrupt-get");
        corrupt_issue_object(&repo_path, &issue_id);

        let err = get_issue(
            State(state),
            Path((owner.to_string(), "corrupt-get".to_string(), issue_id)),
            None,
            crate::rate_limit::PeerAddr(None),
            axum::http::HeaderMap::new(),
        )
        .await
        .expect_err("a corrupt store must error, not 404");
        assert_eq!(
            err.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }

    /// list on a corrupt store must fail outright; a 200 that silently drops
    /// the unreadable issue is the other half of the fold.
    #[sqlx::test]
    async fn list_issues_on_corrupt_store_returns_git_error(pool: PgPool) {
        let owner = "did:key:zISSUECORRUPTLISTEEEEEEEEEEEEEEEEEEEEEE";
        let dir = TempDir::new().unwrap();
        let state = state_with_repos_dir(&pool, dir.path()).await;
        state
            .db
            .create_repo(&seed_repo(owner, "corrupt-list"))
            .await
            .expect("seed repo");
        let (repo_path, issue_id) = bare_repo_with_issue(dir.path(), owner, "corrupt-list");
        corrupt_issue_object(&repo_path, &issue_id);

        let err = list_issues(
            State(state),
            Path((owner.to_string(), "corrupt-list".to_string())),
            Ok(Query(ListIssuesQuery::default())),
            None,
            crate::rate_limit::PeerAddr(None),
            axum::http::HeaderMap::new(),
        )
        .await
        .expect_err("a corrupt store must error, not under-report");
        assert_eq!(
            err.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }

    #[sqlx::test]
    async fn list_issues_skips_malformed_json_and_preserves_ref_order(pool: PgPool) {
        let owner = "did:key:zISSUELISTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let dir = TempDir::new().unwrap();
        let state = state_with_repos_dir(&pool, dir.path()).await;
        state
            .db
            .create_repo(&seed_repo(owner, "list"))
            .await
            .unwrap();
        let (path, id) = bare_repo_with_issue(dir.path(), owner, "list");
        git_issues::create_issue(&path, "bbbb", "invalid json").unwrap();
        git_issues::create_issue(&path, "cccc", r#"{"title":"second"}"#).unwrap();

        let Json(body) = list_issues(
            State(state),
            Path((owner.to_string(), "list".to_string())),
            Ok(Query(ListIssuesQuery::default())),
            None,
            crate::rate_limit::PeerAddr(None),
            axum::http::HeaderMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "issues": [
                    {"id": id, "title": "t", "status": "open"},
                    {"title": "second"},
                    ],
                    "next_cursor": null,
                    "skipped": 0
            })
        );
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn list_issues_timed_out_batch_is_504_not_empty(pool: PgPool) {
        use std::os::unix::fs::PermissionsExt;

        let owner = "did:key:zISSUELISTBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let dir = TempDir::new().unwrap();
        let mut state = state_with_repos_dir(&pool, dir.path()).await;
        std::sync::Arc::make_mut(&mut state.config).git_service_timeout_secs = 5;
        state
            .db
            .create_repo(&seed_repo(owner, "slow"))
            .await
            .unwrap();
        let (path, _) = bare_repo_with_issue(dir.path(), owner, "slow");
        let shim = dir.path().join("git-shim");
        std::fs::write(
            &shim,
            "#!/bin/sh\nif [ \"$1\" = cat-file ]; then echo $$ > batch.pid; exec sleep 30; fi\nexec git \"$@\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o700)).unwrap();
        state.git_bin = shim.to_str().unwrap().to_string();

        let err = list_issues(
            State(state),
            Path((owner.to_string(), "slow".to_string())),
            Ok(Query(ListIssuesQuery::default())),
            None,
            crate::rate_limit::PeerAddr(None),
            axum::http::HeaderMap::new(),
        )
        .await
        .expect_err("a timed out batch must not return an empty issue list");
        assert_eq!(err.into_response().status(), StatusCode::GATEWAY_TIMEOUT);
        let pid: libc::pid_t = std::fs::read_to_string(path.join("batch.pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while unsafe { libc::kill(pid, 0) } == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("git child must be reaped after the response");
        assert_eq!(
            unsafe { libc::kill(pid, 0) },
            -1,
            "git child must be reaped"
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn issue_detail_and_comments_git_timeout_returns_504(pool: PgPool) {
        let owner = "did:key:zISSUESLOWDETAILAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let dir = TempDir::new().unwrap();
        let mut state = state_with_repos_dir(&pool, dir.path()).await;
        std::sync::Arc::make_mut(&mut state.config).git_service_timeout_secs = 2;
        state
            .db
            .create_repo(&seed_repo(owner, "slow"))
            .await
            .unwrap();
        let (path, issue_id) = bare_repo_with_issue(dir.path(), owner, "slow");
        let shim = dir.path().join("git-shim");
        crate::test_support::write_fake_git(
            &shim,
            "#!/bin/sh\nif [ \"$1\" = for-each-ref ]; then echo started >> git-started; exec sleep 30; fi\nexec git \"$@\"\n",
        );
        state.git_bin = shim.to_str().unwrap().to_owned();
        let route = (owner.to_string(), "slow".to_string(), issue_id);
        let (issue, comments) = tokio::join!(
            get_issue(
                State(state.clone()),
                Path(route.clone()),
                None,
                crate::rate_limit::PeerAddr(None),
                axum::http::HeaderMap::new(),
            ),
            list_issue_comments(
                State(state),
                Path(route),
                None,
                crate::rate_limit::PeerAddr(None),
                axum::http::HeaderMap::new(),
            ),
        );

        let status = |result: Result<Json<serde_json::Value>>| {
            result
                .map(IntoResponse::into_response)
                .unwrap_or_else(IntoResponse::into_response)
                .status()
        };
        assert_eq!(
            (status(issue), status(comments)),
            (StatusCode::GATEWAY_TIMEOUT, StatusCode::GATEWAY_TIMEOUT),
        );
        assert_eq!(
            std::fs::read_to_string(path.join("git-started")).unwrap(),
            "started\nstarted\n",
        );
    }

    /// Must-not direction: a genuinely absent issue still gets the 404.
    #[sqlx::test]
    async fn get_issue_on_absent_ref_still_returns_404(pool: PgPool) {
        let owner = "did:key:zISSUEABSENTFFFFFFFFFFFFFFFFFFFFFFFFFFF";
        let dir = TempDir::new().unwrap();
        let state = state_with_repos_dir(&pool, dir.path()).await;
        state
            .db
            .create_repo(&seed_repo(owner, "absent-get"))
            .await
            .expect("seed repo");
        bare_repo_with_issue(dir.path(), owner, "absent-get");

        let err = get_issue(
            State(state),
            Path((
                owner.to_string(),
                "absent-get".to_string(),
                "ffffffff-0000-0000-0000-000000000000".to_string(),
            )),
            None,
            crate::rate_limit::PeerAddr(None),
            axum::http::HeaderMap::new(),
        )
        .await
        .expect_err("a missing issue is still not-found");
        assert_eq!(err.into_response().status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test]
    async fn list_issues_rejects_malformed_cursor(pool: PgPool) {
        let owner = "did:key:zISSUECURSORAAAAAAAAAAAAAAAAAAAAAAAA";
        let dir = TempDir::new().unwrap();
        let state = state_with_repos_dir(&pool, dir.path()).await;

        state
            .db
            .create_repo(&seed_repo(owner, "cursor"))
            .await
            .unwrap();

        let err = list_issues(
            State(state),
            Path((owner.to_string(), "cursor".to_string())),
            Ok(Query(ListIssuesQuery {
                limit: Some(10),
                after: Some("invalid cursor!".to_string()),
            })),
            None,
            crate::rate_limit::PeerAddr(None),
            axum::http::HeaderMap::new(),
        )
        .await
        .expect_err("malformed cursor must be rejected");

        assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);
    }

    async fn list_page(
        state: &AppState,
        owner: &str,
        repo: &str,
        limit: Option<usize>,
        after: Option<&str>,
    ) -> Result<serde_json::Value> {
        list_issues(
            State(state.clone()),
            Path((owner.to_string(), repo.to_string())),
            Ok(Query(ListIssuesQuery {
                limit,
                after: after.map(str::to_string),
            })),
            None,
            crate::rate_limit::PeerAddr(None),
            axum::http::HeaderMap::new(),
        )
        .await
        .map(|Json(body)| body)
    }

    fn issue_ids(body: &serde_json::Value) -> Vec<&str> {
        body["issues"]
            .as_array()
            .unwrap()
            .iter()
            .map(|issue| issue["id"].as_str().unwrap())
            .collect()
    }

    #[sqlx::test]
    async fn list_issues_follows_next_cursor_to_the_last_page(pool: PgPool) {
        let owner = "did:key:zISSUEPAGEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let dir = TempDir::new().unwrap();
        let state = state_with_repos_dir(&pool, dir.path()).await;
        state
            .db
            .create_repo(&seed_repo(owner, "page"))
            .await
            .unwrap();
        let (path, first) = bare_repo_with_issue(dir.path(), owner, "page");
        for id in ["bbbb", "cccc"] {
            git_issues::create_issue(&path, id, &format!(r#"{{"id":"{id}"}}"#)).unwrap();
        }

        let page = list_page(&state, owner, "page", Some(2), None)
            .await
            .unwrap();
        assert_eq!(issue_ids(&page), [first.as_str(), "bbbb"]);
        assert_eq!(page["next_cursor"], "bbbb");

        let page = list_page(&state, owner, "page", Some(2), Some("bbbb"))
            .await
            .unwrap();
        assert_eq!(issue_ids(&page), ["cccc"]);
        assert_eq!(page["next_cursor"], serde_json::Value::Null);
    }

    #[sqlx::test]
    async fn list_issues_treats_an_empty_after_as_the_first_page(pool: PgPool) {
        let owner = "did:key:zISSUEEMPTYAFTERAAAAAAAAAAAAAAAAAAAAAAAAA";
        let dir = TempDir::new().unwrap();
        let state = state_with_repos_dir(&pool, dir.path()).await;
        state
            .db
            .create_repo(&seed_repo(owner, "empty-after"))
            .await
            .unwrap();
        let (_, first) = bare_repo_with_issue(dir.path(), owner, "empty-after");

        let page = list_page(&state, owner, "empty-after", None, Some(""))
            .await
            .unwrap();
        assert_eq!(issue_ids(&page), [first.as_str()]);
    }

    #[sqlx::test]
    async fn list_issues_rejects_a_zero_limit(pool: PgPool) {
        let owner = "did:key:zISSUEZEROLIMITAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let dir = TempDir::new().unwrap();
        let state = state_with_repos_dir(&pool, dir.path()).await;
        state
            .db
            .create_repo(&seed_repo(owner, "zero"))
            .await
            .unwrap();
        bare_repo_with_issue(dir.path(), owner, "zero");

        let err = list_page(&state, owner, "zero", Some(0), None)
            .await
            .expect_err("a zero limit must be rejected");
        assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);
    }

    #[sqlx::test]
    async fn list_issues_clamps_an_over_cap_limit_to_the_maximum(pool: PgPool) {
        let owner = "did:key:zISSUEOVERCAPAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let dir = TempDir::new().unwrap();
        let state = state_with_repos_dir(&pool, dir.path()).await;
        state
            .db
            .create_repo(&seed_repo(owner, "overcap"))
            .await
            .unwrap();
        let (path, _) = bare_repo_with_issue(dir.path(), owner, "overcap");
        for n in 0..MAX_ISSUE_PAGE_LIMIT {
            let id = format!("i{n:04}");
            git_issues::create_issue(&path, &id, &format!(r#"{{"id":"{id}"}}"#)).unwrap();
        }

        let page = list_page(&state, owner, "overcap", Some(10_000), None)
            .await
            .unwrap();
        assert_eq!(issue_ids(&page).len(), MAX_ISSUE_PAGE_LIMIT);
        assert!(
            page["next_cursor"].is_string(),
            "201 issues must not fit in one capped page"
        );
    }

    /// The read gate runs before the query is looked at: an anonymous caller on
    /// a private repo gets the same not-found whether `limit` and `after` are
    /// valid or not, so the parameters are not an existence oracle.
    #[sqlx::test]
    async fn list_issues_on_a_private_repo_is_not_found_for_any_query(pool: PgPool) {
        let owner = "did:key:zISSUEPRIVATEAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let dir = TempDir::new().unwrap();
        let state = state_with_repos_dir(&pool, dir.path()).await;
        let mut repo = seed_repo(owner, "private");
        repo.is_public = false;
        state.db.create_repo(&repo).await.unwrap();
        bare_repo_with_issue(dir.path(), owner, "private");

        for (limit, after) in [
            (None, None),
            (Some(10), Some("aaaabbbb-0000-0000-0000-000000000000")),
            (Some(0), Some("not a cursor!")),
        ] {
            let err = list_page(&state, owner, "private", limit, after)
                .await
                .expect_err("an anonymous caller must not read a private repo");
            assert_eq!(
                err.into_response().status(),
                StatusCode::NOT_FOUND,
                "limit={limit:?} after={after:?}"
            );
        }
    }

    /// Through the real router: a malformed query must not answer before the
    /// read gate. An anonymous caller on a private repo still gets the gate's
    /// 404, while a readable repo gets the 400 for the bad parameter.
    #[sqlx::test]
    async fn list_issues_malformed_query_is_not_an_existence_oracle(pool: PgPool) {
        let owner = "did:key:zISSUEQUERYGATEAAAAAAAAAAAAAAAAAAAAAAAA";
        let dir = TempDir::new().unwrap();
        let state = state_with_repos_dir(&pool, dir.path()).await;
        let mut private = seed_repo(owner, "private");
        private.is_public = false;
        state.db.create_repo(&private).await.unwrap();
        state
            .db
            .create_repo(&seed_repo(owner, "public"))
            .await
            .unwrap();
        bare_repo_with_issue(dir.path(), owner, "private");
        bare_repo_with_issue(dir.path(), owner, "public");

        let router = crate::server::build_router(state);

        for (repo, expected) in [
            ("private", StatusCode::NOT_FOUND),
            ("public", StatusCode::BAD_REQUEST),
        ] {
            let request =
                axum::http::Request::get(format!("/api/v1/repos/{owner}/{repo}/issues?limit=abc"))
                    .body(axum::body::Body::empty())
                    .unwrap();
            let response = tower::ServiceExt::oneshot(router.clone(), request)
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{repo}");
        }
    }
}
