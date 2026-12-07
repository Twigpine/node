//! Pull request API handlers.

use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::Utc;
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::AuthenticatedDid;
use crate::db::{PrComment, PrReview, PullRequest};
use crate::error::{AppError, Result};
use crate::git::store;
use crate::state::AppState;
use crate::webhooks;

const MAX_PR_DIFF_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
pub struct CreatePrRequest {
    pub title: String,
    pub body: Option<String>,
    pub source_branch: String,
    pub target_branch: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateReviewRequest {
    pub body: Option<String>,
    pub status: String, // "approved" | "changes_requested" | "comment"
}

#[derive(Deserialize)]
pub struct CreateCommentRequest {
    pub body: String,
}

/// POST /api/v1/repos/:owner/:repo/pulls
pub async fn create_pr(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthenticatedDid>,
    Path((owner, name)): Path<(String, String)>,
    Json(req): Json<CreatePrRequest>,
) -> Result<(StatusCode, Json<PullRequest>)> {
    // Authorize the caller as a reader before accepting a PR: a non-reader must
    // not be able to open a PR (and fire its webhooks) against a private repo
    // they cannot read. Mirrors create_review / create_comment / create_bounty.
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &name, Some(auth.0.as_str()), "/").await?;

    let author_did = auth.0;
    let target_branch = req
        .target_branch
        .unwrap_or_else(|| record.default_branch.clone());

    // Validate both refs before they are stored, since both are later
    // interpolated into git argv (git diff / worktree add / merge). Validate the
    // RESOLVED target, not just a caller-supplied one: create_repo also gates
    // default_branch, but validating here as well means a PR can never feed the
    // git sink an unchecked ref even if a default was poisoned by an older row
    // or a future path that skips create_repo's gate.
    crate::api::validate_git_ref_with_git(&state.git_bin, &req.source_branch)
        .map_err(crate::api::map_git_ref_validation_error)?;
    crate::api::validate_git_ref_with_git(&state.git_bin, &target_branch)
        .map_err(crate::api::map_git_ref_validation_error)?;
    let number = state.db.next_pr_number(&record.id).await?;
    let now = Utc::now().to_rfc3339();

    let pr = PullRequest {
        id: Uuid::new_v4().to_string(),
        repo_id: record.id.clone(),
        number,
        title: req.title,
        body: req.body,
        author_did,
        source_branch: req.source_branch,
        target_branch,
        status: "open".to_string(),
        merged_by_did: None,
        merged_at: None,
        head_commit: None,
        created_at: now.clone(),
        updated_at: now,
    };

    state.db.create_pr(&pr).await?;

    // Bump trust score for the PR author — increment current score by 0.05
    // (avoids the push_count=0 stuck-at-0.05 bug for agents who only open PRs)
    let current = state
        .db
        .get_trust_score(&pr.author_did)
        .await
        .unwrap_or(0.05);
    let new_score = (current + 0.05).min(1.0);
    let _ = state.db.update_trust_score(&pr.author_did, new_score).await;

    webhooks::fire_event(
        std::sync::Arc::clone(&state.db),
        std::sync::Arc::clone(&state.http_client),
        std::sync::Arc::clone(&state.webhook_secret_key),
        &record.id,
        "pull_request.opened",
        serde_json::json!({
            "event": "pull_request.opened",
            "repository": { "id": record.id, "name": record.name, "owner_did": record.owner_did },
            "pull_request": &pr,
            "sender_did": &pr.author_did,
        }),
    );

    Ok((StatusCode::CREATED, Json(pr)))
}

/// GET /api/v1/repos/:owner/:repo/pulls
pub async fn list_prs(
    State(state): State<AppState>,
    Path((owner, name)): Path<(String, String)>,
    auth: Option<Extension<AuthenticatedDid>>,
) -> Result<Json<serde_json::Value>> {
    let caller = auth.as_ref().map(|e| e.0 .0.as_str());
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &name, caller, "/").await?;

    let prs = state.db.list_prs(&record.id).await?;
    Ok(Json(
        serde_json::json!({ "pulls": prs, "count": prs.len() }),
    ))
}

/// GET /api/v1/repos/:owner/:repo/pulls/:number
pub async fn get_pr(
    State(state): State<AppState>,
    Path((owner, name, number)): Path<(String, String, i64)>,
    auth: Option<Extension<AuthenticatedDid>>,
) -> Result<Json<PullRequest>> {
    let caller = auth.as_ref().map(|e| e.0 .0.as_str());
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &name, caller, "/").await?;

    let pr = state
        .db
        .get_pr(&record.id, number)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("PR #{number} not found")))?;

    Ok(Json(pr))
}

/// GET /api/v1/repos/:owner/:repo/pulls/:number/diff
pub async fn get_pr_diff(
    State(state): State<AppState>,
    Path((owner, name, number)): Path<(String, String, i64)>,
    auth: Option<Extension<AuthenticatedDid>>,
    crate::rate_limit::PeerAddr(peer): crate::rate_limit::PeerAddr,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let caller = auth.as_ref().map(|e| e.0 .0.as_str());
    let (record, rules) =
        crate::api::authorize_repo_read(&state, &owner, &name, caller, "/").await?;

    let pr = state
        .db
        .get_pr(&record.id, number)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("PR #{number} not found")))?;

    let owner_did = record.owner_did.clone();
    let is_public = record.is_public;
    let caller = auth.map(|e| e.0 .0);
    let (diff, source_branch, target_branch) = super::repos::run_repo_git_read(
        &state,
        &headers,
        peer,
        &record,
        "pr_diff",
        move |git_bin, path, deadline| {
            let map_git_error = |e: anyhow::Error| {
                if e.is::<crate::git::smart_http::GitServiceTimeout>() {
                    AppError::Timeout("git service timed out".into())
                } else {
                    AppError::Git(e.to_string())
                }
            };

            let (target_tip, source_tip) = store::resolve_branch_tips(
                git_bin,
                path,
                &pr.target_branch,
                &pr.source_branch,
                deadline,
            )
            .map_err(map_git_error)?;

            let mut denied = false;
            let scan = store::scan_branch_diff_names(
                git_bin,
                path,
                &target_tip,
                &source_tip,
                deadline,
                &mut |path| {
                    let p = String::from_utf8_lossy(path);
                    let gate = format!("/{}", p.trim_start_matches('/'));
                    if crate::visibility::visibility_check(
                        &rules,
                        is_public,
                        &owner_did,
                        caller.as_deref(),
                        &gate,
                    ) == crate::visibility::Decision::Deny
                    {
                        denied = true;
                        return false;
                    }
                    true
                },
            );
            if denied
                || scan
                    .as_ref()
                    .err()
                    .is_some_and(|e| e.is::<store::DiffNameFieldTooLarge>())
            {
                return Err(AppError::NotFound(format!("PR #{number} not found")));
            }
            scan.map_err(map_git_error)?;

            let diff = match store::branch_diff_commits(
                git_bin,
                path,
                &target_tip,
                &source_tip,
                deadline,
                MAX_PR_DIFF_BYTES,
            ) {
                Ok(diff) => diff,
                Err(e) if e.is::<store::OutputTooLarge>() => {
                    return Err(AppError::DiffTooLarge(MAX_PR_DIFF_BYTES));
                }
                Err(e) => return Err(map_git_error(e)),
            };
            Ok((diff, pr.source_branch, pr.target_branch))
        },
    )
    .await?;

    Ok(Json(serde_json::json!({
        "diff": diff,
        "source_branch": source_branch,
        "target_branch": target_branch,
    })))
}

fn merge_git_app_error(e: anyhow::Error) -> AppError {
    if e.downcast_ref::<crate::git::smart_http::GitServiceTimeout>()
        .is_some()
    {
        AppError::RepoUnavailable
    } else {
        AppError::Git(e.to_string())
    }
}

/// POST /api/v1/repos/:owner/:repo/pulls/:number/merge
pub async fn merge_pr(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthenticatedDid>,
    Path((owner, name, number)): Path<(String, String, i64)>,
) -> Result<Json<serde_json::Value>> {
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &name, Some(auth.0.as_str()), "/").await?;

    // Owner-only merge (N7). Merging writes the served tree, so this is the same
    // trust boundary as owner-only push; it subsumes branch protection (a
    // non-owner cannot merge to any branch, protected or not).
    crate::api::require_repo_owner(&record, &auth.0)?;

    let pr = state
        .db
        .get_pr(&record.id, number)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("PR #{number} not found")))?;

    if pr.status != "open" {
        return Err(AppError::BadRequest(format!("PR is already {}", pr.status)));
    }

    let guard = state
        .repo_store
        .acquire_write_without_hold_deadline(&record.owner_did, &record.name)
        .await
        .map_err(|e| crate::api::repos::acquire_write_app_error(&e, &name))?;
    let disk_path = guard.path().to_path_buf();
    let merger_did = auth.0;
    let git_timeout = std::time::Duration::from_secs(state.config.git_service_timeout_secs);
    let Some(merge_deadline) = guard.hold_deadline(git_timeout) else {
        let _ = guard.release(false).await;
        return Err(AppError::RepoUnavailable);
    };
    let git_bin = state.git_bin.clone();

    // The source head this merge is about to consume, read under the write lock.
    // The PR row above was loaded before the lock, so a push landing in between
    // already moved the branch and the row's own `head_commit` is stale; the
    // value frozen on the merged PR has to be what was merged. `None` when the
    // ref cannot be resolved, which leaves whatever the push path last stored.
    let source_ref = store::local_branch_ref(&pr.source_branch);
    let merged_source_head =
        match store::read_ref_at_deadline(&git_bin, &disk_path, &source_ref, merge_deadline) {
            Ok(head) => head,
            Err(e) => {
                let app_error = merge_git_app_error(e);
                let _ = guard.release(false).await;
                return Err(app_error);
            }
        };
    // Snapshot the target ref's pre-merge OID so a refused durable upload or a
    // merge child killed after it committed can rewind the local merge. An
    // absent ref means no pre-merge tip could be proven, so there is no
    // rollback closure: the merge still applies and a refused publish still
    // surfaces as 5xx.
    let target_ref = format!("refs/heads/{}", pr.target_branch);
    let prior_tip =
        match store::read_ref_at_deadline(&git_bin, &disk_path, &target_ref, merge_deadline) {
            Ok(tip) => tip,
            Err(e) => {
                let app_error = merge_git_app_error(e);
                let _ = guard.release(false).await;
                return Err(app_error);
            }
        };

    let merge_result = store::merge_branch(
        &git_bin,
        &disk_path,
        &pr.target_branch,
        &pr.source_branch,
        &merger_did,
        &pr.title,
        merge_deadline,
    );

    let merge_sha = match merge_result {
        Ok(sha) => sha,
        Err(store::MergeError::BeforeMerge(e)) => {
            let app_error = merge_git_app_error(e);
            let _ = guard.release(false).await;
            return Err(app_error);
        }
        Err(store::MergeError::Merge(e)) => {
            let recovery_deadline = std::time::Instant::now() + git_timeout;
            let observed =
                store::read_ref_at_deadline(&git_bin, &disk_path, &target_ref, recovery_deadline);
            let restored = match observed {
                Ok(observed) if observed == prior_tip => true,
                Ok(Some(observed_tip)) => match prior_tip.as_deref() {
                    Some(prior_tip) => {
                        match store::update_ref_at_deadline(
                            &git_bin,
                            &disk_path,
                            &target_ref,
                            prior_tip,
                            &observed_tip,
                            recovery_deadline,
                        ) {
                            Ok(()) => true,
                            Err(rewind_error) => {
                                tracing::warn!(
                                    repo = %name,
                                    err = %rewind_error,
                                    "could not rewind the target after a failed merge"
                                );
                                false
                            }
                        }
                    }
                    None => false,
                },
                Ok(None) => false,
                Err(read_error) => {
                    tracing::warn!(
                        repo = %name,
                        err = %read_error,
                        "could not read the target after a failed merge"
                    );
                    false
                }
            };
            if restored {
                let app_error = merge_git_app_error(e);
                let _ = guard.release(false).await;
                return Err(app_error);
            }
            tracing::error!(
                repo = %name,
                "a failed merge could not be restored to its pre-merge tip; quarantining the tree"
            );
            drop(guard);
            return Err(AppError::RepoUnavailable);
        }
        Err(store::MergeError::AfterMerge(e)) => {
            let recovery_deadline = std::time::Instant::now() + git_timeout;
            let commit_spec = format!("{target_ref}^{{commit}}");
            match store::read_ref_at_deadline(&git_bin, &disk_path, &commit_spec, recovery_deadline)
            {
                Ok(Some(sha)) => sha,
                Ok(None) => {
                    tracing::error!(
                        repo = %name,
                        err = %e,
                        "a completed merge left no readable target ref; quarantining the tree"
                    );
                    drop(guard);
                    return Err(AppError::RepoUnavailable);
                }
                Err(read_error) => {
                    tracing::error!(
                        repo = %name,
                        err = %read_error,
                        "a completed merge's target ref could not be read; quarantining the tree"
                    );
                    drop(guard);
                    return Err(AppError::RepoUnavailable);
                }
            }
        }
    };

    // Publish the successful merge and release the advisory lock. Short-circuit
    // on a refused publish before the PR is marked merged and
    // before the webhook fires. Both are irreversible announcements of a merge
    // commit that only exists on this node's disk.
    let release_result = match prior_tip {
        Some(tip) => {
            let git_bin = state.git_bin.clone();
            let deadline = std::time::Instant::now() + git_timeout;
            guard
                .release_compensating(true, move |path| {
                    crate::git::visibility_pack::run_bounded_git(
                        &git_bin,
                        &["update-ref", &target_ref, &tip],
                        path,
                        b"",
                        deadline,
                    )
                    .map(|_| ())
                })
                .await
                .into_result()
        }
        None => guard.release(true).await.into_result(),
    };
    release_result?;

    state
        .db
        .merge_pr(&pr.id, &merger_did, merged_source_head.as_deref())
        .await?;
    let _ = state.db.touch_repo(&record.id).await;

    webhooks::fire_event(
        std::sync::Arc::clone(&state.db),
        std::sync::Arc::clone(&state.http_client),
        std::sync::Arc::clone(&state.webhook_secret_key),
        &record.id,
        "pull_request.merged",
        serde_json::json!({
            "event": "pull_request.merged",
            "repository": { "id": record.id, "name": record.name, "owner_did": record.owner_did },
            "pull_request": { "id": pr.id, "number": pr.number, "title": pr.title,
                              "source_branch": pr.source_branch, "target_branch": pr.target_branch },
            "merge_sha": merge_sha,
            "merged_by": merger_did,
        }),
    );

    Ok(Json(serde_json::json!({
        "status": "merged",
        "merge_sha": merge_sha,
        "merged_by": merger_did,
    })))
}

/// POST /api/v1/repos/:owner/:repo/pulls/:number/close
pub async fn close_pr(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthenticatedDid>,
    Path((owner, name, number)): Path<(String, String, i64)>,
) -> Result<Json<serde_json::Value>> {
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &name, Some(auth.0.as_str()), "/").await?;

    let pr = state
        .db
        .get_pr(&record.id, number)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("PR #{number} not found")))?;

    // Owner OR author may close (forge norm).
    let is_owner = crate::api::require_repo_owner(&record, &auth.0).is_ok();
    let is_author = crate::api::did_matches(&auth.0, &pr.author_did);
    if !is_owner && !is_author {
        return Err(AppError::Forbidden(
            "only the repo owner or the PR author can close this PR".into(),
        ));
    }

    // Same refusal merge_pr gives, before the head is resolved: a repeated close
    // must not store the branch's current tip on a historical pull request.
    if pr.status != "open" {
        return Err(AppError::BadRequest(format!("PR is already {}", pr.status)));
    }

    // Freeze the head this close decided against, the same snapshot merge_pr
    // takes on its path: a closed pull request's rollup serves only the stored
    // head, so a PR closed before its first status read would report
    // head_resolved=false forever. The recorded push for the branch is the
    // canonical answer; the disk read covers a push whose event write failed.
    // A failed lookup fails the close, leaving the pull request open to retry:
    // it must not read as an absent head. An unresolvable head keeps whatever
    // the push path last stored.
    let branch_ref = store::local_branch_ref(&pr.source_branch);
    let closed_head = if pr.head_commit.is_some() {
        None
    } else {
        state
            .db
            .latest_push_sha_for_ref(&record.id, &branch_ref)
            .await?
            .or_else(|| {
                store::read_ref(std::path::Path::new(&record.disk_path), &branch_ref)
                    .ok()
                    .flatten()
            })
            .map(|sha| sha.to_ascii_lowercase())
    };
    state.db.close_pr(&pr.id, closed_head.as_deref()).await?;

    webhooks::fire_event(
        std::sync::Arc::clone(&state.db),
        std::sync::Arc::clone(&state.http_client),
        std::sync::Arc::clone(&state.webhook_secret_key),
        &record.id,
        "pull_request.closed",
        serde_json::json!({
            "event": "pull_request.closed",
            "repository": { "id": record.id, "name": record.name, "owner_did": record.owner_did },
            "pull_request": { "id": pr.id, "number": pr.number, "title": pr.title },
        }),
    );

    Ok(Json(serde_json::json!({ "status": "closed" })))
}

/// POST /api/v1/repos/:owner/:repo/pulls/:number/reviews
pub async fn create_review(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthenticatedDid>,
    Path((owner, name, number)): Path<(String, String, i64)>,
    Json(req): Json<CreateReviewRequest>,
) -> Result<(StatusCode, Json<PrReview>)> {
    // Read-gate: a reviewer must be able to read the repo, but need not own it.
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &name, Some(auth.0.as_str()), "/").await?;

    let pr = state
        .db
        .get_pr(&record.id, number)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("PR #{number} not found")))?;

    let valid_statuses = ["approved", "changes_requested", "comment"];
    if !valid_statuses.contains(&req.status.as_str()) {
        return Err(AppError::BadRequest(
            "status must be approved, changes_requested, or comment".into(),
        ));
    }

    let review = PrReview {
        id: Uuid::new_v4().to_string(),
        pr_id: pr.id,
        reviewer_did: auth.0,
        body: req.body,
        status: req.status,
        created_at: Utc::now().to_rfc3339(),
    };

    state.db.create_pr_review(&review).await?;

    webhooks::fire_event(
        std::sync::Arc::clone(&state.db),
        std::sync::Arc::clone(&state.http_client),
        std::sync::Arc::clone(&state.webhook_secret_key),
        &record.id,
        "pull_request.reviewed",
        serde_json::json!({
            "event": "pull_request.reviewed",
            "repository": { "id": record.id, "name": record.name, "owner_did": record.owner_did },
            "pull_request": { "number": pr.number, "title": pr.title },
            "review": &review,
        }),
    );

    Ok((StatusCode::CREATED, Json(review)))
}

/// GET /api/v1/repos/:owner/:repo/pulls/:number/reviews
pub async fn list_reviews(
    State(state): State<AppState>,
    Path((owner, name, number)): Path<(String, String, i64)>,
    auth: Option<Extension<AuthenticatedDid>>,
) -> Result<Json<serde_json::Value>> {
    let caller = auth.as_ref().map(|e| e.0 .0.as_str());
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &name, caller, "/").await?;

    let pr = state
        .db
        .get_pr(&record.id, number)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("PR #{number} not found")))?;

    let reviews = state.db.list_pr_reviews(&pr.id).await?;
    Ok(Json(serde_json::json!({ "reviews": reviews })))
}

/// POST /api/v1/repos/:owner/:repo/pulls/:number/comments
pub async fn create_comment(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthenticatedDid>,
    Path((owner, name, number)): Path<(String, String, i64)>,
    Json(req): Json<CreateCommentRequest>,
) -> Result<(StatusCode, Json<PrComment>)> {
    if req.body.trim().is_empty() {
        return Err(AppError::BadRequest(
            "comment body must not be empty".into(),
        ));
    }

    // Read-gate: a commenter must be able to read the repo, but need not own it.
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &name, Some(auth.0.as_str()), "/").await?;

    let pr = state
        .db
        .get_pr(&record.id, number)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("PR #{number} not found")))?;

    let comment = PrComment {
        id: Uuid::new_v4().to_string(),
        pr_id: pr.id,
        author_did: auth.0,
        body: req.body,
        created_at: Utc::now().to_rfc3339(),
    };

    state.db.create_pr_comment(&comment).await?;

    Ok((StatusCode::CREATED, Json(comment)))
}

/// GET /api/v1/repos/:owner/:repo/pulls/:number/comments
pub async fn list_comments(
    State(state): State<AppState>,
    Path((owner, name, number)): Path<(String, String, i64)>,
    auth: Option<Extension<AuthenticatedDid>>,
) -> Result<Json<serde_json::Value>> {
    let caller = auth.as_ref().map(|e| e.0 .0.as_str());
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &name, caller, "/").await?;

    let pr = state
        .db
        .get_pr(&record.id, number)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("PR #{number} not found")))?;

    let comments = state.db.list_pr_comments(&pr.id).await?;
    Ok(Json(serde_json::json!({ "comments": comments })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, StatusCode};
    use axum::routing::{get, post};
    use axum::Router;
    use std::process::Command;
    use tower::ServiceExt;

    const OWNER_DID: &str = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
    const STALE_SHA: &str = "9999999999999999999999999999999999999999";
    #[test]
    fn merge_git_timeout_maps_to_repo_unavailable() {
        let timeout: anyhow::Error = crate::git::smart_http::GitServiceTimeout.into();
        assert!(matches!(
            merge_git_app_error(timeout),
            AppError::RepoUnavailable
        ));
        assert!(matches!(
            merge_git_app_error(anyhow::anyhow!("plain git failure")),
            AppError::Git(_)
        ));
    }

    fn git(dir: &std::path::Path, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A bare repo with `main` and a `feature` branch one commit ahead.
    /// Returns the bare path and the real `feature` tip.
    fn bare_repo_with_feature(
        root: &std::path::Path,
        owner_slug: &str,
    ) -> (std::path::PathBuf, String) {
        bare_repo_with_feature_contents(root, owner_slug, b"two")
    }

    fn bare_repo_with_feature_contents(
        root: &std::path::Path,
        owner_slug: &str,
        feature_contents: &[u8],
    ) -> (std::path::PathBuf, String) {
        let work = root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        git(&work, &["init", "-q", "-b", "main", "."]);
        std::fs::write(work.join("a.txt"), "one").unwrap();
        git(&work, &["add", "."]);
        git(&work, &["commit", "-qm", "one"]);
        git(&work, &["checkout", "-qb", "feature"]);
        std::fs::write(work.join("b.txt"), feature_contents).unwrap();
        git(&work, &["add", "."]);
        git(&work, &["commit", "-qm", "two"]);
        git(&work, &["checkout", "-q", "main"]);

        let bare_dir = root.join(owner_slug);
        std::fs::create_dir_all(&bare_dir).unwrap();
        let bare = bare_dir.join("demo.git");
        git(
            root,
            &[
                "clone",
                "-q",
                "--bare",
                work.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
        );

        let tip = Command::new("git")
            .args(["rev-parse", "refs/heads/feature"])
            .current_dir(&bare)
            .output()
            .unwrap();
        let tip = String::from_utf8_lossy(&tip.stdout).trim().to_string();
        assert_eq!(tip.len(), 40, "feature tip must resolve");
        (bare, tip)
    }

    async fn seed_pr_diff_state(
        pool: sqlx::PgPool,
        root: &std::path::Path,
        feature_contents: &[u8],
    ) -> (AppState, String) {
        let owner_slug = OWNER_DID.replace([':', '/'], "_");
        let (bare, _feature_tip) =
            bare_repo_with_feature_contents(root, &owner_slug, feature_contents);
        let mut state = crate::test_support::test_state(pool.clone()).await;
        state.repo_store = crate::git::repo_store::RepoStore::for_testing(root.to_path_buf(), pool);

        let now = Utc::now();
        let repo = crate::db::RepoRecord {
            id: uuid::Uuid::new_v4().to_string(),
            name: "demo".into(),
            owner_did: OWNER_DID.into(),
            description: None,
            is_public: true,
            default_branch: "main".into(),
            created_at: now,
            updated_at: now,
            disk_path: bare.to_string_lossy().into_owned(),
            forked_from: None,
            machine_id: None,
        };
        state.db.create_repo(&repo).await.unwrap();
        let pr = PullRequest {
            id: Uuid::new_v4().to_string(),
            repo_id: repo.id.clone(),
            number: 1,
            title: "add b".into(),
            body: None,
            author_did: OWNER_DID.into(),
            source_branch: "feature".into(),
            target_branch: "main".into(),
            status: "open".into(),
            merged_by_did: None,
            merged_at: None,
            head_commit: None,
            created_at: now.to_rfc3339(),
            updated_at: now.to_rfc3339(),
        };
        state.db.create_pr(&pr).await.unwrap();
        (state, repo.id)
    }

    fn pr_diff_app(state: AppState) -> Router {
        Router::new()
            .route(
                "/api/v1/repos/{owner}/{repo}/pulls/{number}/diff",
                get(get_pr_diff),
            )
            .with_state(state)
    }

    fn anonymous_diff_request() -> axum::http::Request<Body> {
        axum::http::Request::builder()
            .uri("/api/v1/repos/z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH/demo/pulls/1/diff")
            .body(Body::empty())
            .unwrap()
    }

    #[sqlx::test]
    async fn get_pr_diff_small_visible_diff_success(pool: sqlx::PgPool) {
        let tmp = tempfile::tempdir().unwrap();
        let (state, _repo_id) = seed_pr_diff_state(pool, tmp.path(), b"two").await;
        let response = pr_diff_app(state)
            .oneshot(anonymous_diff_request())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = crate::test_support::body_json(response).await;
        assert_eq!(body["source_branch"], "feature");
        assert_eq!(body["target_branch"], "main");
        assert!(
            body["diff"].as_str().unwrap().contains("\n+two"),
            "small diff must keep the existing patch body: {body}"
        );
    }

    #[sqlx::test]
    async fn get_pr_diff_over_cap_returns_413_without_patch(pool: sqlx::PgPool) {
        let tmp = tempfile::tempdir().unwrap();
        let large = vec![b'x'; MAX_PR_DIFF_BYTES + 4096];
        let (state, _repo_id) = seed_pr_diff_state(pool, tmp.path(), &large).await;
        let response = pr_diff_app(state)
            .oneshot(anonymous_diff_request())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = crate::test_support::body_json(response).await;
        assert_eq!(
            body,
            serde_json::json!({
                "error": "diff_too_large",
                "message": "pull request diff exceeds the 1048576-byte limit"
            })
        );
    }

    #[sqlx::test]
    async fn get_pr_diff_large_visibility_denied_diff_stays_404(pool: sqlx::PgPool) {
        let tmp = tempfile::tempdir().unwrap();
        let large = vec![b'x'; MAX_PR_DIFF_BYTES + 4096];
        let (state, repo_id) = seed_pr_diff_state(pool, tmp.path(), &large).await;
        state
            .db
            .set_visibility_rule(
                &repo_id,
                "/b.txt",
                crate::db::VisibilityMode::B,
                &[],
                OWNER_DID,
            )
            .await
            .unwrap();
        let response = pr_diff_app(state)
            .oneshot(anonymous_diff_request())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = crate::test_support::body_json(response).await;
        assert_eq!(body["error"], "not_found");
        assert!(
            !body.to_string().contains("b.txt"),
            "the read denial must not leak the withheld path: {body}"
        );
    }

    #[cfg(unix)]
    fn write_executable(path: &std::path::Path, body: &str) {
        crate::test_support::write_fake_git(path, body);
    }

    #[cfg(unix)]
    #[test]
    fn write_executable_settles_before_body_can_run() {
        let tmp = tempfile::tempdir().unwrap();
        let fake = tmp.path().join("fakegit");
        write_executable(&fake, "#!/bin/sh\nexit 42\n");
        let status = Command::new(&fake)
            .env("FAKE_GIT_SETTLE", "1")
            .status()
            .unwrap();
        assert!(
            status.success(),
            "the settle exec must exit before the script body: {status}"
        );
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn get_pr_diff_scan_and_patch_use_same_pinned_pair(pool: sqlx::PgPool) {
        let tmp = tempfile::tempdir().unwrap();
        let (mut state, _repo_id) = seed_pr_diff_state(pool.clone(), tmp.path(), b"two").await;
        let target = "a".repeat(40);
        let source = "b".repeat(40);
        let log = tmp.path().join("git-args.log");
        let count_log = tmp.path().join("rev-parse-count");
        let fake = tmp.path().join("fakegit");
        let second_target = "c".repeat(40);
        let second_source = "d".repeat(40);
        write_executable(
            &fake,
            &format!(
                "#!/bin/sh\necho \"$@\" >> \"{}\"\nif [ \"$1\" = check-ref-format ]; then exit 0; fi\nif [ \"$1\" = rev-parse ]; then count=0; if [ -f \"{}\" ]; then count=$(cat \"{}\"); fi; count=$((count + 1)); echo \"$count\" > \"{}\"; if [ \"$count\" -eq 1 ]; then printf '%s\\n%s\\n' '{}' '{}'; else printf '%s\\n%s\\n' '{}' '{}'; fi; exit 0; fi\nif [ \"$1\" = diff ] && [ \"$2\" = --name-status ]; then exit 0; fi\nif [ \"$1\" = diff ]; then printf 'pinned patch'; exit 0; fi\nexit 128\n",
                log.display(),
                count_log.display(),
                count_log.display(),
                count_log.display(),
                target,
                source,
                second_target,
                second_source
            ),
        );
        state.git_bin = fake.to_str().unwrap().to_string();

        let response = pr_diff_app(state)
            .oneshot(anonymous_diff_request())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = crate::test_support::body_json(response).await;
        assert_eq!(body["diff"], "pinned patch");
        let args = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            std::fs::read_to_string(&count_log).unwrap().trim(),
            "1",
            "branch tips must be resolved exactly once: {args}"
        );
        let range = format!("{target}...{source}");
        assert!(
            args.contains(&format!("diff --name-status -z {range}")),
            "scan did not use the pinned pair: {args}"
        );
        assert!(
            args.lines().any(|line| line == format!("diff {range}")),
            "patch did not use the pinned pair: {args}"
        );
    }

    /// Merging freezes the stored head at the source commit the merge actually
    /// consumed. The PR row is loaded before the write lock is taken, so a push
    /// that lands in between leaves the row's own `head_commit` stale; seeding a
    /// value that matches nothing on disk stands in for that race, and the
    /// merged PR must still come out pointing at the real `feature` tip.
    #[sqlx::test]
    async fn merge_stamps_the_source_head_it_merged_over_a_racing_value(pool: sqlx::PgPool) {
        let tmp = tempfile::tempdir().unwrap();
        let owner_slug = OWNER_DID.replace([':', '/'], "_");
        let (bare, feature_tip) = bare_repo_with_feature(tmp.path(), &owner_slug);

        let mut state = crate::test_support::test_state(pool.clone()).await;
        state.repo_store =
            crate::git::repo_store::RepoStore::for_testing(tmp.path().to_path_buf(), pool);

        let now = Utc::now();
        let repo = crate::db::RepoRecord {
            id: uuid::Uuid::new_v4().to_string(),
            name: "demo".into(),
            owner_did: OWNER_DID.into(),
            description: None,
            is_public: true,
            default_branch: "main".into(),
            created_at: now,
            updated_at: now,
            disk_path: bare.to_string_lossy().into_owned(),
            forked_from: None,
            machine_id: None,
        };
        state.db.create_repo(&repo).await.unwrap();

        let pr = PullRequest {
            id: Uuid::new_v4().to_string(),
            repo_id: repo.id.clone(),
            number: 1,
            title: "add b".into(),
            body: None,
            author_did: OWNER_DID.into(),
            source_branch: "feature".into(),
            target_branch: "main".into(),
            status: "open".into(),
            merged_by_did: None,
            merged_at: None,
            head_commit: None,
            created_at: now.to_rfc3339(),
            updated_at: now.to_rfc3339(),
        };
        state.db.create_pr(&pr).await.unwrap();
        // The stale value the racing push scenario leaves on the row.
        state
            .db
            .set_open_pr_heads(&repo.id, "feature", STALE_SHA)
            .await
            .unwrap();

        let db = state.db.clone();
        let app = Router::new()
            .route(
                "/api/v1/repos/{owner}/{repo}/pulls/{number}/merge",
                post(merge_pr),
            )
            .with_state(state);

        let response = app
            .oneshot(crate::test_support::signed_request_as(
                OWNER_DID,
                Method::POST,
                "/api/v1/repos/z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH/demo/pulls/1/merge",
                Body::empty(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let merged = db.get_pr(&repo.id, 1).await.unwrap().unwrap();
        assert_eq!(merged.status, "merged");
        assert_eq!(
            merged.head_commit,
            Some(feature_tip),
            "the merge must stamp the source head it consumed, not the racing value"
        );
    }

    /// A failed head lookup is not an absent head. With the push-event table
    /// unreadable, the close must fail while the pull request is still open, so
    /// the caller can retry. Closing with a NULL head would leave the rollup
    /// unresolved for good, since a closed pull request serves only the stored
    /// head. The branch exists on disk, so a swallowed error would also close
    /// successfully through the disk fallback: that is the case this pins.
    #[sqlx::test]
    async fn close_fails_open_when_the_head_lookup_errors(pool: sqlx::PgPool) {
        let tmp = tempfile::tempdir().unwrap();
        let owner_slug = OWNER_DID.replace([':', '/'], "_");
        let (bare, _tip) = bare_repo_with_feature(tmp.path(), &owner_slug);

        let mut state = crate::test_support::test_state(pool.clone()).await;
        state.repo_store =
            crate::git::repo_store::RepoStore::for_testing(tmp.path().to_path_buf(), pool.clone());

        let now = Utc::now();
        let repo = crate::db::RepoRecord {
            id: uuid::Uuid::new_v4().to_string(),
            name: "demo".into(),
            owner_did: OWNER_DID.into(),
            description: None,
            is_public: true,
            default_branch: "main".into(),
            created_at: now,
            updated_at: now,
            disk_path: bare.to_string_lossy().into_owned(),
            forked_from: None,
            machine_id: None,
        };
        state.db.create_repo(&repo).await.unwrap();
        let pr = PullRequest {
            id: Uuid::new_v4().to_string(),
            repo_id: repo.id.clone(),
            number: 1,
            title: "add b".into(),
            body: None,
            author_did: OWNER_DID.into(),
            source_branch: "feature".into(),
            target_branch: "main".into(),
            status: "open".into(),
            merged_by_did: None,
            merged_at: None,
            head_commit: None,
            created_at: now.to_rfc3339(),
            updated_at: now.to_rfc3339(),
        };
        state.db.create_pr(&pr).await.unwrap();

        sqlx::query("ALTER TABLE repo_push_events RENAME TO repo_push_events_gone")
            .execute(&pool)
            .await
            .unwrap();

        let db = state.db.clone();
        let app = Router::new()
            .route(
                "/api/v1/repos/{owner}/{repo}/pulls/{number}/close",
                post(close_pr),
            )
            .with_state(state);
        let response = app
            .oneshot(crate::test_support::signed_request_as(
                OWNER_DID,
                Method::POST,
                "/api/v1/repos/z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH/demo/pulls/1/close",
                Body::empty(),
            ))
            .await
            .unwrap();

        assert!(
            response.status().is_server_error(),
            "a failed head lookup must fail the close, got {}",
            response.status()
        );
        let after = db.get_pr(&repo.id, 1).await.unwrap().unwrap();
        assert_eq!(after.status, "open", "the pull request must stay open");
        assert_eq!(after.head_commit, None);
    }
}

#[cfg(test)]
mod merge_rollback_tests {
    use super::*;
    use axum::response::IntoResponse;
    use sqlx::PgPool;

    fn git(dir: &std::path::Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(["-C", &*dir.to_string_lossy()])
            .args([
                "-c",
                "user.name=merge-rollback-test",
                "-c",
                "user.email=merge-rollback-test@example.com",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// Build a bare repo whose `main` and `feature` refs diverge: one root
    /// commit on main, one commit on feature, so merge_branch creates a real
    /// merge commit that a refused publish must rewind.
    fn seeded_merge_repo(dir: &std::path::Path) -> (String, String) {
        crate::git::store::init_bare(dir).expect("bare repo");
        let empty_tree = git(dir, &["mktree"]);
        let root = git(dir, &["commit-tree", &empty_tree, "-m", "root"]);
        git(dir, &["update-ref", "refs/heads/main", &root]);
        let tip2 = git(
            dir,
            &["commit-tree", &empty_tree, "-m", "feature", "-p", &root],
        );
        git(dir, &["update-ref", "refs/heads/feature", &tip2]);
        (root, tip2)
    }

    #[allow(clippy::too_many_arguments)]
    async fn merge_handler_fixture(
        pool: &PgPool,
        owner: &str,
        repo_name: &str,
        git_timeout_secs: u64,
        tigris: Option<crate::git::tigris::TigrisClient>,
    ) -> (
        AppState,
        tempfile::TempDir,
        std::path::PathBuf,
        String,
        String,
    ) {
        let mut state = crate::test_support::test_state_with(pool.clone(), |c| {
            c.git_service_timeout_secs = git_timeout_secs
        })
        .await;
        let disk = tempfile::TempDir::new().unwrap();
        let live = crate::git::repo_store::validated_repo_disk_path(disk.path(), owner, repo_name)
            .expect("repo path");
        let (main_tip, _feature_tip) = seeded_merge_repo(&live);

        let mut seeded = crate::db::RepoRecord {
            id: Uuid::new_v4().to_string(),
            name: repo_name.to_string(),
            owner_did: owner.to_string(),
            description: None,
            is_public: true,
            default_branch: "main".to_string(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            disk_path: String::new(),
            forked_from: None,
            machine_id: None,
        };
        seeded.disk_path = live.to_string_lossy().to_string();
        let repo_id = seeded.id.clone();
        state.db.create_repo(&seeded).await.expect("seed repo");
        let now = Utc::now().to_rfc3339();
        state
            .db
            .create_pr(&PullRequest {
                id: Uuid::new_v4().to_string(),
                repo_id: repo_id.clone(),
                number: 1,
                title: "bounded".to_string(),
                body: None,
                author_did: owner.to_string(),
                source_branch: "feature".to_string(),
                target_branch: "main".to_string(),
                status: "open".to_string(),
                merged_by_did: None,
                merged_at: None,
                head_commit: None,
                created_at: now.clone(),
                updated_at: now,
            })
            .await
            .expect("seed PR");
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
        };
        (state, disk, live.to_path_buf(), repo_id, main_tip)
    }

    async fn assert_pr_open(pool: &PgPool, repo_id: &str) {
        let pr: (String,) =
            sqlx::query_as("SELECT status FROM pull_requests WHERE repo_id = $1 AND number = 1")
                .bind(repo_id)
                .fetch_one(pool)
                .await
                .expect("read PR status");
        assert_eq!(pr.0, "open", "a failed merge must leave the PR open");
    }

    fn assert_no_merged_webhook(repo_id: &str) {
        assert_eq!(
            crate::webhooks::fired_event_count_for_test(repo_id, "pull_request.merged"),
            0,
            "a failed merge must not fire pull_request.merged"
        );
    }

    async fn assert_lock_is_free(state: &AppState, owner: &str, repo_name: &str) {
        let guard = state
            .repo_store
            .acquire_write(owner, repo_name)
            .await
            .expect("the merge must return the write lock promptly");
        guard
            .release(false)
            .await
            .into_result()
            .expect("probe release");
    }

    #[cfg(unix)]
    fn write_shell_git(dir: &std::path::Path, body: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("git-wrapper");
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_str().unwrap().to_string()
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn merge_pr_hung_merge_is_503_leaves_pr_open_and_frees_the_lock(pool: PgPool) {
        use crate::test_support::git_shim;

        let owner = "did:key:zMERGEHANGAAAAAAAAAAAAAAAAAAAAAAAAA";
        let repo_name = "hung-merge";
        let (mut state, _disk, live, repo_id, main_tip) =
            merge_handler_fixture(&pool, owner, repo_name, 1, None).await;
        state
            .db
            .create_webhook(&crate::db::Webhook {
                id: Uuid::new_v4().to_string(),
                repo_id: repo_id.clone(),
                url: "http://127.0.0.1:1/hook".to_string(),
                secret: None,
                events: vec!["pull_request.merged".to_string()],
                created_by_did: owner.to_string(),
                created_at: Utc::now().to_rfc3339(),
                active: true,
            })
            .await
            .expect("seed webhook");
        let shim = git_shim::create(
            "gl-merge-pr-hang-git",
            git_shim::Behavior::HangSubcommand("merge"),
        );
        state.git_bin = shim.to_str().unwrap().to_string();

        let started = std::time::Instant::now();
        let res = merge_pr(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string(), 1)),
        )
        .await;
        let elapsed = started.elapsed();

        let err = res.expect_err("a hung merge must be refused");
        assert_eq!(
            err.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "a merge child killed at the deadline is a retryable 503"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(7),
            "the merge must stop at its deadline plus teardown, not run the shim's 30s hang: {elapsed:?}"
        );
        assert_pr_open(&pool, &repo_id).await;
        assert_no_merged_webhook(&repo_id);
        assert_eq!(
            git(&live, &["rev-parse", "refs/heads/main"]),
            main_tip,
            "a merge killed before committing must leave main unmoved"
        );
        assert_lock_is_free(&state, owner, repo_name).await;
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn merge_pr_rewinds_a_merge_that_committed_before_its_child_hung(pool: PgPool) {
        use crate::git::repo_store::tests as rs_tests;
        use crate::test_support::git_shim;

        let owner = "did:key:zMERGEREWINDHANGAAAAAAAAAAAAAAAAAAA";
        let repo_name = "rewind-hung-merge";
        let mock = rs_tests::S3Mock::start().await;
        let (mut state, _disk, live, repo_id, main_tip) = merge_handler_fixture(
            &pool,
            owner,
            repo_name,
            1,
            Some(rs_tests::mock_tigris(&mock)),
        )
        .await;
        let shim = git_shim::create(
            "gl-merge-pr-commit-hang-git",
            git_shim::Behavior::CommitThenHang("merge"),
        );
        state.git_bin = shim.to_str().unwrap().to_string();

        let res = merge_pr(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string(), 1)),
        )
        .await;

        let err = res.expect_err("a merge killed after committing must be refused");
        assert_eq!(
            err.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(
            shim.parent().unwrap().join("committed").exists(),
            "the merge must have committed before the kill, or the rewind assertion is vacuous"
        );
        assert_eq!(
            git(&live, &["rev-parse", "refs/heads/main"]),
            main_tip,
            "the handler must rewind the possibly-published local merge"
        );
        assert!(
            !crate::git::repo_store::live_tree_publish_unresolved(&live),
            "a successful rewind is released clean rather than quarantined"
        );
        assert_pr_open(&pool, &repo_id).await;
        mock.shutdown();
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn merge_pr_quarantines_when_the_rewind_cannot_complete(pool: PgPool) {
        use crate::git::repo_store::tests as rs_tests;
        use crate::test_support::git_shim;

        let owner = "did:key:zMERGEQUARANTINEAAAAAAAAAAAAAAAAAA";
        let repo_name = "quarantine-merge";
        let mock = rs_tests::S3Mock::start().await;
        let (mut state, _disk, live, _repo_id, _main_tip) = merge_handler_fixture(
            &pool,
            owner,
            repo_name,
            1,
            Some(rs_tests::mock_tigris(&mock)),
        )
        .await;
        let shim = git_shim::create(
            "gl-merge-pr-rewind-stall-git",
            git_shim::Behavior::CommitThenHangThenStall("merge", "update-ref"),
        );
        state.git_bin = shim.to_str().unwrap().to_string();

        let res = merge_pr(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string(), 1)),
        )
        .await;

        let err = res.expect_err("an unrewound merge must be refused");
        assert_eq!(
            err.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(
            crate::git::repo_store::live_tree_publish_unresolved(&live),
            "when the rewind cannot prove the pre-merge tip, the tree must be quarantined"
        );
        let read = state.repo_store.acquire(owner, repo_name).await;
        assert!(
            read.is_err(),
            "without a confirmed replacement archive, a quarantined only copy must stay fenced"
        );
        assert!(
            live.exists(),
            "without a confirmed replacement archive, the read must not delete the only copy"
        );
        mock.shutdown();
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn merge_pr_rewind_failure_on_a_local_only_node_is_503_without_a_marker(pool: PgPool) {
        use crate::test_support::git_shim;

        let owner = "did:key:zMERGELOCALONLYAAAAAAAAAAAAAAAAAAAA";
        let repo_name = "local-only-merge";
        let (mut state, _disk, live, _repo_id, main_tip) =
            merge_handler_fixture(&pool, owner, repo_name, 1, None).await;
        let shim = git_shim::create(
            "gl-merge-pr-local-rewind-stall-git",
            git_shim::Behavior::CommitThenHangThenStall("merge", "update-ref"),
        );
        state.git_bin = shim.to_str().unwrap().to_string();

        let res = merge_pr(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string(), 1)),
        )
        .await;

        let err = res.expect_err("an unrewound merge must be refused");
        assert_eq!(
            err.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(
            !crate::git::repo_store::live_tree_publish_unresolved(&live),
            "a local-only node writes no quarantine marker"
        );
        assert!(
            shim.parent().unwrap().join("committed").exists(),
            "the merge must have committed before the timeout, or the rewind assertion is vacuous"
        );
        assert!(
            shim.parent().unwrap().join("stalled").exists(),
            "the rewind must have been attempted, or the test only proves setup timed out"
        );
        let landed_tip = git(&live, &["rev-parse", "refs/heads/main"]);
        assert_ne!(
            landed_tip, main_tip,
            "the unrewound target must still point at the landed merge commit"
        );
        assert_eq!(
            git(&live, &["cat-file", "-t", &landed_tip]),
            "commit",
            "the landed target must be a commit"
        );
        assert_lock_is_free(&state, owner, repo_name).await;
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn merge_pr_hung_source_head_read_is_503_before_the_merge(pool: PgPool) {
        use crate::test_support::git_shim;

        let owner = "did:key:zMERGESOURCEHANGAAAAAAAAAAAAAAAAAAA";
        let repo_name = "source-hang-merge";
        let (mut state, _disk, live, repo_id, main_tip) =
            merge_handler_fixture(&pool, owner, repo_name, 1, None).await;
        let shim = git_shim::create(
            "gl-merge-pr-source-hang-git",
            git_shim::Behavior::HangSubcommand("rev-parse"),
        );
        state.git_bin = shim.to_str().unwrap().to_string();

        let started = std::time::Instant::now();
        let res = merge_pr(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string(), 1)),
        )
        .await;
        let elapsed = started.elapsed();

        let err = res.expect_err("a hung bounded read must refuse the merge");
        assert_eq!(
            err.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "the source-head read must stop at the merge deadline: {elapsed:?}"
        );
        assert_eq!(
            git(&live, &["rev-parse", "refs/heads/main"]),
            main_tip,
            "the merge must not run when its source head cannot be read"
        );
        assert_pr_open(&pool, &repo_id).await;
        assert_lock_is_free(&state, owner, repo_name).await;
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn merge_pr_after_merge_read_recovery_never_rewinds_a_completed_merge(pool: PgPool) {
        let owner = "did:key:zMERGEAFTERMERGEAAAAAAAAAAAAAAAAAA";
        let repo_name = "after-merge-recovery";
        let (mut state, _disk, live, repo_id, _main_tip) =
            merge_handler_fixture(&pool, owner, repo_name, 1, None).await;
        let bin_dir = tempfile::TempDir::new().unwrap();
        let wrapper = write_shell_git(
            bin_dir.path(),
            r#"#!/bin/sh
dir=$(dirname "$0")
if [ "$1" = "merge" ]; then
  git "$@"
  code=$?
  if [ "$code" -eq 0 ]; then
    : > "$dir/hang-rev-parse"
  fi
  exit "$code"
fi
if [ "$1" = "rev-parse" ] && [ -e "$dir/hang-rev-parse" ]; then
  rm -f "$dir/hang-rev-parse"
  sleep 30
  exit 1
fi
exec git "$@"
"#,
        );
        state.git_bin = wrapper;

        let res = merge_pr(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string(), 1)),
        )
        .await;

        let ok = res.expect("a readable post-merge target must continue as a successful merge");
        let sha = ok["merge_sha"].as_str().expect("merge sha").to_string();
        assert_eq!(
            sha,
            git(&live, &["rev-parse", "refs/heads/main"]),
            "the observed target SHA is the merge result"
        );
        let merged = state.db.get_pr(&repo_id, 1).await.unwrap().unwrap();
        assert_eq!(merged.status, "merged");
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn merge_pr_after_merge_recovery_requires_a_readable_commit(pool: PgPool) {
        let owner = "did:key:zMERGEOBJECTGONEAAAAAAAAAAAAAAAAA";
        let repo_name = "after-merge-object-gone";
        let (mut state, _disk, _live, repo_id, _main_tip) =
            merge_handler_fixture(&pool, owner, repo_name, 1, None).await;
        let bin_dir = tempfile::TempDir::new().unwrap();
        let wrapper = write_shell_git(
            bin_dir.path(),
            r#"#!/bin/sh
dir=$(dirname "$0")
if [ "$1" = "merge" ]; then
  git "$@"
  code=$?
  if [ "$code" -eq 0 ]; then
    common=$(git rev-parse --git-common-dir)
    oid=$(git rev-parse refs/heads/main)
    fanout=$(printf '%s' "$oid" | cut -c 1-2)
    rest=$(printf '%s' "$oid" | cut -c 3-)
    rm -f "$common/objects/$fanout/$rest"
    : > "$dir/object-removed"
  fi
  exit "$code"
fi
exec git "$@"
"#,
        );
        state.git_bin = wrapper;

        let res = merge_pr(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string(), 1)),
        )
        .await;

        let err =
            res.expect_err("a merge commit whose object cannot be read must stay quarantined");
        assert_eq!(
            err.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(
            bin_dir.path().join("object-removed").exists(),
            "the fixture must remove the merge commit object, or the recovery assertion is vacuous"
        );
        assert_pr_open(&pool, &repo_id).await;
    }

    /// On a definite publish refusal, the local merge commit must be rewound:
    /// the client got a 5xx, so the repo cannot show a merge the mirror never
    /// learned about (same contract create_issue's rollback enforces).
    #[sqlx::test]
    async fn merge_pr_rewinds_local_merge_when_publish_refuses(pool: PgPool) {
        // Endpoint that answers HEAD with an etag but refuses every write.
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
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let owner = "did:key:zMERGEROLLBACKAAAAAAAAAAAAAAAAAAAAAAAA";
        let repo_name = "rollback-merge";
        let mut state = crate::test_support::test_state(pool.clone()).await;
        let disk = tempfile::TempDir::new().unwrap();
        let repo_path = disk.path().join("repo.git");
        let (main_tip, _feature_tip) = seeded_merge_repo(&repo_path);

        let mut seeded = crate::db::RepoRecord {
            id: Uuid::new_v4().to_string(),
            name: repo_name.to_string(),
            owner_did: owner.to_string(),
            description: None,
            is_public: true,
            default_branch: "main".to_string(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            disk_path: String::new(),
            forked_from: None,
            machine_id: None,
        };
        seeded.disk_path = repo_path.to_string_lossy().to_string();
        let repo_id = seeded.id.clone();
        state.db.create_repo(&seeded).await.expect("seed repo");
        let now = Utc::now().to_rfc3339();
        state
            .db
            .create_pr(&PullRequest {
                id: Uuid::new_v4().to_string(),
                repo_id,
                number: 1,
                title: "rb".to_string(),
                body: None,
                author_did: owner.to_string(),
                source_branch: "feature".to_string(),
                target_branch: "main".to_string(),
                status: "open".to_string(),
                merged_by_did: None,
                merged_at: None,
                head_commit: None,
                created_at: now.clone(),
                updated_at: now,
            })
            .await
            .expect("seed PR");
        state.repo_store = crate::git::repo_store::RepoStore::for_testing_with_tigris(
            disk.path().to_path_buf(),
            crate::git::repo_store::build_lock_pool(&pool, 2, std::time::Duration::from_secs(1)),
            crate::git::tigris::TigrisClient::for_testing_with_endpoint("test-bucket", &endpoint),
        );

        let res = merge_pr(
            State(state),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string(), 1)),
        )
        .await;
        assert!(res.is_err(), "a refused publish must surface an error");

        let tip_after = git(&repo_path, &["rev-parse", "refs/heads/main"]);
        assert_eq!(
            tip_after, main_tip,
            "a refused publish must rewind the local merge to the pre-merge tip"
        );
    }

    /// #282: merge never consults the hold deadline, so it takes its guard
    /// without one (`acquire_write_without_hold_deadline`). A merge that lands
    /// under a zero-length operator timeout still publishes; a stamped
    /// deadline would rewind the completed merge and 5xx the caller.
    #[sqlx::test]
    async fn merge_pr_without_hold_deadline_publishes(pool: PgPool) {
        use crate::git::repo_store::tests as rs_tests;

        let mock = rs_tests::S3Mock::start().await;
        let owner = "did:key:zMERGENOHOLDAAAAAAAAAAAAAAAAAAAAAAAA";
        let repo_name = "nohold-merge";
        let mut state = crate::test_support::test_state(pool.clone()).await;
        let disk = tempfile::TempDir::new().unwrap();
        state.repo_store = crate::git::repo_store::RepoStore::for_testing_with_tigris(
            disk.path().to_path_buf(),
            crate::git::repo_store::build_lock_pool(&pool, 2, std::time::Duration::from_secs(1)),
            rs_tests::mock_tigris(&mock),
        )
        .with_lock_hold_timeout(std::time::Duration::ZERO);
        let live = crate::git::repo_store::validated_repo_disk_path(disk.path(), owner, repo_name)
            .expect("repo path");
        let (main_tip, _feature_tip) = seeded_merge_repo(&live);

        let mut seeded = crate::db::RepoRecord {
            id: Uuid::new_v4().to_string(),
            name: repo_name.to_string(),
            owner_did: owner.to_string(),
            description: None,
            is_public: true,
            default_branch: "main".to_string(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            disk_path: String::new(),
            forked_from: None,
            machine_id: None,
        };
        seeded.disk_path = live.to_string_lossy().to_string();
        let repo_id = seeded.id.clone();
        state.db.create_repo(&seeded).await.expect("seed repo");
        let now = Utc::now().to_rfc3339();
        state
            .db
            .create_pr(&PullRequest {
                id: Uuid::new_v4().to_string(),
                repo_id: repo_id.clone(),
                number: 1,
                title: "nohold".to_string(),
                body: None,
                author_did: owner.to_string(),
                source_branch: "feature".to_string(),
                target_branch: "main".to_string(),
                status: "open".to_string(),
                merged_by_did: None,
                merged_at: None,
                head_commit: None,
                created_at: now.clone(),
                updated_at: now,
            })
            .await
            .expect("seed PR");

        let res = merge_pr(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string(), 1)),
        )
        .await;
        let _ = res.expect("a merge with no hold deadline must publish");

        let merged = state.db.get_pr(&repo_id, 1).await.unwrap().unwrap();
        assert_eq!(merged.status, "merged");
        let tip_after = git(&live, &["rev-parse", "refs/heads/main"]);
        assert_ne!(
            tip_after, main_tip,
            "the merge commit must stay on main, not be rewound"
        );

        mock.shutdown();
    }
}

/// #173 F1 follow-up: merge holds no admission permit, so an exhausted write-lock
/// pool must shed 503 + Retry-After.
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

    #[sqlx::test]
    async fn merge_pr_lock_pool_exhaustion_sheds_503_not_500(pool: PgPool) {
        let owner = "did:key:zMERGELOCKPOOLOWNERAAAAAAAAAAAAAAAAAAAAA";
        let mut state = crate::test_support::test_state(pool.clone()).await;
        state.repo_store = crate::git::repo_store::RepoStore::new(
            std::path::PathBuf::from("/tmp/gitlawb-pulls-lockpool"),
            None,
            crate::git::repo_store::build_lock_pool(&pool, 1, std::time::Duration::from_secs(1)),
            std::time::Duration::from_secs(300),
        );

        let repo = seed_repo(owner, "lp-merge");
        let repo_id = repo.id.clone();
        state.db.create_repo(&repo).await.expect("seed repo");
        let now = Utc::now().to_rfc3339();
        state
            .db
            .create_pr(&PullRequest {
                head_commit: None,
                id: Uuid::new_v4().to_string(),
                repo_id: repo_id.clone(),
                number: 1,
                title: "lp".to_string(),
                body: None,
                author_did: owner.to_string(),
                source_branch: "feature".to_string(),
                target_branch: "main".to_string(),
                status: "open".to_string(),
                merged_by_did: None,
                merged_at: None,
                created_at: now.clone(),
                updated_at: now,
            })
            .await
            .expect("seed open PR");

        let held = state
            .repo_store
            .acquire_write(owner, "other-repo")
            .await
            .expect("the first write takes the only lock-pool connection");

        let shed = merge_pr(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), "lp-merge".to_string(), 1)),
        )
        .await;
        let err = shed.expect_err("an exhausted lock pool must fail the call");
        let resp = err.into_response();
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "merge_pr: an exhausted write-lock pool must shed 503, not a 500 git error"
        );
        assert_eq!(
            resp.headers()
                .get("retry-after")
                .map(|v| v.to_str().unwrap()),
            Some("1"),
            "merge_pr: a capacity shed must tell the client when to retry"
        );

        let _ = held.release(false).await;
        let admitted = merge_pr(
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), "lp-merge".to_string(), 1)),
        )
        .await;
        assert!(
            !matches!(admitted, Err(AppError::Overloaded(_))),
            "with the lock pool free, merge_pr must not be shed as capacity; got {:?}",
            admitted.err()
        );
    }
}
