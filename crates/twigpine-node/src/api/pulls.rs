//! Pull request API handlers.

use axum::extract::{Extension, Path, Query, State};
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
pub const DEFAULT_PR_PAGE_LIMIT: i64 = 50;
pub const MAX_PR_PAGE_LIMIT: i64 = 200;

#[derive(Debug, Default, Deserialize)]
pub struct ListPrsQuery {
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub before: Option<i64>,
}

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
    let now = Utc::now().to_rfc3339();

    let mut pr = PullRequest {
        id: Uuid::new_v4().to_string(),
        repo_id: record.id.clone(),
        number: 0,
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

    let Some(number) = state.db.create_pr_next_number(&pr).await? else {
        return Err(AppError::RepoNotFound(format!("{owner}/{name}")));
    };
    pr.number = number;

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

/// GET /api/v1/repos/:owner/:repo/pulls[?limit=N&before=NUMBER]
///
/// Without pagination parameters, returns every PR in descending `number`
/// order with the legacy `{"pulls", "count"}` shape. Passing `limit` and/or
/// `before` opts into keyset pagination on `(repo_id, number)` descending and
/// adds `"limit"`, `"has_more"`, and `"next_before"` to the response.
pub async fn list_prs(
    State(state): State<AppState>,
    Path((owner, name)): Path<(String, String)>,
    Query(query): Query<ListPrsQuery>,
    auth: Option<Extension<AuthenticatedDid>>,
) -> Result<Json<serde_json::Value>> {
    let caller = auth.as_ref().map(|e| e.0 .0.as_str());
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &name, caller, "/").await?;

    if query.limit.is_none() && query.before.is_none() {
        let prs = state.db.list_prs(&record.id).await?;
        return Ok(Json(
            serde_json::json!({ "pulls": prs, "count": prs.len() }),
        ));
    }

    let raw_limit = query.limit.unwrap_or(DEFAULT_PR_PAGE_LIMIT);
    if raw_limit < 1 {
        return Err(AppError::BadRequest("limit must be at least 1".into()));
    }
    if let Some(before) = query.before {
        if before < 1 {
            return Err(AppError::BadRequest("before must be at least 1".into()));
        }
    }
    let limit = raw_limit.min(MAX_PR_PAGE_LIMIT);
    let (prs, has_more) = state
        .db
        .list_prs_page(&record.id, query.before, limit)
        .await?;
    let next_before = if has_more {
        prs.last().map(|pr| pr.number)
    } else {
        None
    };
    Ok(Json(serde_json::json!({
        "pulls": prs,
        "count": prs.len(),
        "limit": limit,
        "has_more": has_more,
        "next_before": next_before,
    })))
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
    // Once Git starts, a disconnected client must not cancel publication or
    // leave the PR row open after its target has advanced.
    let tasks = state.pr_merge_tasks.clone();
    tasks
        .spawn(merge_locked(state, record, pr, auth.0, guard))
        .await
        .map_err(|err| AppError::Internal(err.into()))?
}

async fn merge_locked(
    state: AppState,
    record: crate::db::RepoRecord,
    pr: PullRequest,
    merger_did: String,
    guard: crate::git::repo_store::RepoWriteGuard,
) -> Result<Json<serde_json::Value>> {
    let git_timeout = std::time::Duration::from_secs(state.config.git_service_timeout_secs);
    let git_bin = state.git_bin.clone();
    let target_ref = store::local_branch_ref(&pr.target_branch);
    let target = pr.target_branch.clone();
    let source = pr.source_branch.clone();
    let author = merger_did.clone();
    let title = pr.title.clone();
    let deadline = std::time::Instant::now() + git_timeout;
    // Own the guard in the blocking task, not in the future awaiting it.
    let (guard, merged) = tokio::task::spawn_blocking(move || {
        let merged = store::merge_branch(
            &git_bin,
            guard.path(),
            &target,
            &source,
            &author,
            &title,
            deadline,
        );
        (guard, merged)
    })
    .await
    .map_err(|err| AppError::Internal(err.into()))?;
    let store::BranchMerge {
        previous_tip,
        source_tip,
        merge_tip: merge_sha,
    } = match merged {
        Ok(merged) => merged,
        // Do not declare failure or publish when the ref can't be observed.
        // Dropping an unsettled guard quarantines a mirrored local tree.
        Err(err) if err.is::<store::MergeOutcomeUnknown>() => {
            return Err(AppError::RepoUnavailable);
        }
        Err(err) => {
            guard.release(false).await.into_result()?;
            return Err(if err.is::<crate::git::smart_http::GitServiceTimeout>() {
                AppError::Timeout("pull request merge".into())
            } else {
                AppError::Git(err.to_string())
            });
        }
    };

    let git_bin = state.git_bin.clone();
    let landed = merge_sha.clone();
    guard
        .release_compensating(true, move |path| {
            if previous_tip == landed || !path.exists() {
                return Ok(());
            }
            crate::git::visibility_pack::run_bounded_git(
                &git_bin,
                &["update-ref", &target_ref, &previous_tip, &landed],
                path,
                b"",
                std::time::Instant::now() + git_timeout,
            )
            .map(|_| ())
        })
        .await
        .into_result()?;

    state
        .db
        .merge_pr(&pr.id, &merger_did, Some(&source_tip))
        .await?;
    let _ = state.db.touch_repo(&record.id).await;

    webhooks::fire_tracked_pr_merge(
        &state,
        &record.id,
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
                "#!/bin/sh\necho \"$@\" >> \"{}\"\nif [ \"$1\" = check-ref-format ]; then exec git \"$@\"; fi\nif [ \"$1\" = rev-parse ]; then count=0; if [ -f \"{}\" ]; then count=$(cat \"{}\"); fi; count=$((count + 1)); echo \"$count\" > \"{}\"; if [ \"$count\" -eq 1 ]; then printf '%s\\n%s\\n' '{}' '{}'; else printf '%s\\n%s\\n' '{}' '{}'; fi; exit 0; fi\nif [ \"$1\" = diff ] && [ \"$2\" = --name-status ]; then exit 0; fi\nif [ \"$1\" = diff ]; then printf 'pinned patch'; exit 0; fi\nexit 128\n",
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

    #[cfg(unix)]
    const MERGE_OWNER: &str = "did:key:zMERGESTALLAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[cfg(unix)]
    async fn stalled_merge_fixture(
        pool: PgPool,
        disk: &std::path::Path,
        command: &str,
        land_first: bool,
    ) -> (AppState, crate::db::RepoRecord, String, String) {
        use crate::git::repo_store::{build_lock_pool, validated_repo_disk_path, RepoStore};

        let repo_path = validated_repo_disk_path(disk, MERGE_OWNER, "demo").unwrap();
        let (main_tip, source_tip) = seeded_merge_repo(&repo_path);
        let mut state = crate::test_support::test_state_with(pool.clone(), |config| {
            config.git_service_timeout_secs = 2;
        })
        .await;
        state.repo_store = RepoStore::for_testing(
            disk.to_path_buf(),
            build_lock_pool(&pool, 2, std::time::Duration::from_secs(2)),
        );
        let now = Utc::now();
        let repo = crate::db::RepoRecord {
            id: Uuid::new_v4().to_string(),
            name: "demo".into(),
            owner_did: MERGE_OWNER.into(),
            description: None,
            is_public: true,
            default_branch: "main".into(),
            created_at: now,
            updated_at: now,
            disk_path: repo_path.to_string_lossy().into_owned(),
            forked_from: None,
            machine_id: None,
        };
        state.db.create_repo(&repo).await.unwrap();
        let now = now.to_rfc3339();
        state
            .db
            .create_pr(&PullRequest {
                id: Uuid::new_v4().to_string(),
                repo_id: repo.id.clone(),
                number: 1,
                title: "bounded merge".into(),
                body: None,
                author_did: MERGE_OWNER.into(),
                source_branch: "feature".into(),
                target_branch: "main".into(),
                status: "open".into(),
                merged_by_did: None,
                merged_at: None,
                head_commit: None,
                created_at: now.clone(),
                updated_at: now,
            })
            .await
            .unwrap();
        let git_bin = disk.join("fake-git");
        let pid = disk.join("git-pid");
        let land = if land_first {
            "git \"$@\" || exit $?"
        } else {
            ":"
        };
        crate::test_support::write_fake_git(
            &git_bin,
            &format!(
                "#!/bin/sh\nif {command}; then\n{land}\ntrap '' TERM\necho $$ > '{}'\nexec sleep 60\nfi\nexec git \"$@\"\n",
                pid.display()
            ),
        );
        state.git_bin = git_bin.to_string_lossy().into_owned();
        (state, repo, main_tip, source_tip)
    }

    #[cfg(unix)]
    async fn call_merge(state: AppState) -> Result<Json<serde_json::Value>> {
        merge_pr(
            State(state),
            Extension(AuthenticatedDid(MERGE_OWNER.into())),
            Path((MERGE_OWNER.into(), "demo".into(), 1)),
        )
        .await
    }

    #[cfg(unix)]
    fn assert_git_reaped(disk: &std::path::Path) {
        let pid: i32 = std::fs::read_to_string(disk.join("git-pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "Git child survived");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn stalled_merge_reaps_git_before_returning_timeout(pool: PgPool) {
        let disk = tempfile::tempdir().unwrap();
        let (state, repo, main_tip, _) =
            stalled_merge_fixture(pool, disk.path(), "[ \"$1\" = merge ]", false).await;

        let merge = tokio::spawn(call_merge(state.clone()));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !disk.path().join("git-pid").exists() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("fake merge never started");
        // The single async worker can poll the test while Git is stalled.
        assert!(!merge.is_finished());
        let next_guard = state
            .repo_store
            .acquire_write(MERGE_OWNER, "demo")
            .await
            .unwrap();
        assert_git_reaped(disk.path());
        let err = merge
            .await
            .unwrap()
            .expect_err("stalled merge must not succeed");
        assert_eq!(err.into_response().status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(git(next_guard.path(), &["rev-parse", "main"]), main_tip);
        assert!(!next_guard.path().join("_merge_worktree").exists());
        next_guard.release(false).await.into_result().unwrap();
        assert_eq!(
            state.db.get_pr(&repo.id, 1).await.unwrap().unwrap().status,
            "open"
        );
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn merge_ref_that_landed_before_timeout_is_reported_merged(pool: PgPool) {
        let disk = tempfile::tempdir().unwrap();
        let (state, repo, main_tip, source_tip) =
            stalled_merge_fixture(pool, disk.path(), "[ \"$1\" = update-ref ]", true).await;

        let Json(body) = call_merge(state.clone()).await.unwrap();
        assert_git_reaped(disk.path());
        let landed = git(
            std::path::Path::new(&repo.disk_path),
            &["rev-parse", "main"],
        );
        assert_ne!(landed, main_tip);
        assert_eq!(body["merge_sha"], landed);
        let stored = state.db.get_pr(&repo.id, 1).await.unwrap().unwrap();
        assert_eq!(stored.status, "merged");
        assert_eq!(stored.head_commit.as_deref(), Some(source_tip.as_str()));
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn shutdown_drains_landed_merge_and_webhook_after_handler_cancellation(pool: PgPool) {
        use std::{sync::Arc, time::Duration};

        let disk = tempfile::tempdir().unwrap();
        let (mut state, repo, main_tip, source_tip) =
            stalled_merge_fixture(pool, disk.path(), "[ \"$1\" = update-ref ]", true).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        state.http_client = Arc::new(
            reqwest::Client::builder()
                .no_proxy()
                .resolve("webhook.example", addr)
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap(),
        );
        state
            .db
            .create_webhook(&crate::db::Webhook {
                id: Uuid::new_v4().to_string(),
                repo_id: repo.id.clone(),
                url: format!("http://webhook.example:{}", addr.port()),
                secret: None,
                events: vec!["pull_request.merged".into()],
                created_by_did: MERGE_OWNER.into(),
                created_at: Utc::now().to_rfc3339(),
                active: true,
            })
            .await
            .unwrap();

        let (delivery_tx, mut deliveries) = tokio::sync::mpsc::channel(1);
        let respond = Arc::new(tokio::sync::Notify::new());
        let app = axum::Router::new().route(
            "/",
            axum::routing::post({
                let respond = respond.clone();
                move |Json(payload): Json<serde_json::Value>| {
                    let respond = respond.clone();
                    let delivery_tx = delivery_tx.clone();
                    async move {
                        delivery_tx.send(payload).await.unwrap();
                        respond.notified().await;
                        StatusCode::NO_CONTENT
                    }
                }
            }),
        );
        let webhook_server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let handler = tokio::spawn(call_merge(state.clone()));
        tokio::time::timeout(Duration::from_secs(5), async {
            while !disk.path().join("git-pid").exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("fake git never advanced the target ref");
        let landed = git(
            std::path::Path::new(&repo.disk_path),
            &["rev-parse", "main"],
        );
        assert_ne!(landed, main_tip);
        handler.abort();
        assert!(handler.await.unwrap_err().is_cancelled());
        assert_eq!(
            state.db.get_pr(&repo.id, 1).await.unwrap().unwrap().status,
            "open"
        );

        let drain = crate::drain_pr_merges(&state.pr_merge_tasks, Duration::ZERO);
        tokio::pin!(drain);
        let payload = tokio::select! {
            () = &mut drain => panic!("shutdown finished before webhook delivery"),
            result = tokio::time::timeout(Duration::from_secs(10), deliveries.recv()) => {
                result.expect("no merge webhook arrived").unwrap()
            }
        };
        assert!(futures::poll!(&mut drain).is_pending());
        assert_eq!(payload["event"], "pull_request.merged");
        assert_eq!(payload["merge_sha"], landed);
        let stored = state.db.get_pr(&repo.id, 1).await.unwrap().unwrap();
        assert_eq!(stored.status, "merged");
        assert_eq!(stored.head_commit.as_deref(), Some(source_tip.as_str()));
        respond.notify_one();
        tokio::time::timeout(Duration::from_secs(5), drain)
            .await
            .expect("shutdown did not finish after webhook delivery");
        assert_git_reaped(disk.path());
        webhook_server.abort();
    }

    /// A definite publish refusal must discard the landed local tree and
    /// leave the PR open.
    #[sqlx::test]
    async fn merge_pr_discards_local_merge_when_publish_refuses(pool: PgPool) {
        // No remote archive yet, and both conditional PUTs are refused.
        let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = writes.clone();
        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any(move |method: axum::http::Method| {
                let observed = observed.clone();
                async move {
                    if method == axum::http::Method::HEAD {
                        axum::http::StatusCode::NOT_FOUND.into_response()
                    } else {
                        if method == axum::http::Method::PUT {
                            observed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        axum::http::StatusCode::PRECONDITION_FAILED.into_response()
                    }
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
        let repo_path =
            crate::git::repo_store::validated_repo_disk_path(disk.path(), owner, repo_name)
                .unwrap();
        seeded_merge_repo(&repo_path);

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
                repo_id: repo_id.clone(),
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
            State(state.clone()),
            Extension(AuthenticatedDid(owner.to_string())),
            Path((owner.to_string(), repo_name.to_string(), 1)),
        )
        .await;
        assert!(matches!(res, Err(AppError::RepoWriteFenced)));

        assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), 2);
        assert!(
            !repo_path.exists(),
            "refused publication must invalidate the local tree"
        );
        assert_eq!(
            state.db.get_pr(&repo_id, 1).await.unwrap().unwrap().status,
            "open"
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

#[cfg(test)]
mod create_pr_concurrency_tests {
    use super::*;
    use axum::body::Body;
    use axum::Router;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use tokio::sync::Barrier;
    use tower::ServiceExt;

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
            disk_path: format!("/tmp/gitlawb-pr-race/{name}"),
            forked_from: None,
            machine_id: None,
        }
    }

    #[sqlx::test]
    async fn create_pr_concurrent_requests_allocate_distinct_numbers(pool: sqlx::PgPool) {
        let owner = "did:key:zPRRACEOWNERAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let state = crate::test_support::test_state(pool).await;
        let repo = seed_repo(owner, "pr-race");
        let repo_id = repo.id.clone();
        state.db.create_repo(&repo).await.expect("seed repo");

        let n = 16usize;
        let barrier = Arc::new(Barrier::new(n));
        let mut handles = Vec::with_capacity(n);

        for i in 0..n {
            let state = state.clone();
            let barrier = Arc::clone(&barrier);
            let uri = format!("/api/v1/repos/{owner}/pr-race/pulls");
            handles.push(tokio::spawn(async move {
                let router = Router::new()
                    .route(
                        "/api/v1/repos/{owner}/{repo}/pulls",
                        axum::routing::post(create_pr),
                    )
                    .with_state(state);
                let payload = serde_json::json!({
                    "title": format!("concurrent pr {i}"),
                    "source_branch": format!("feature-{i}"),
                })
                .to_string();
                let req = crate::test_support::signed_request_as(
                    owner,
                    axum::http::Method::POST,
                    &uri,
                    Body::from(payload),
                );
                barrier.wait().await;
                let resp = router.oneshot(req).await.unwrap();
                let status = resp.status();
                let body = crate::test_support::body_json(resp).await;
                (status, body)
            }));
        }

        let mut numbers = BTreeSet::new();
        let mut failures = Vec::new();
        for handle in handles {
            let (status, body) = handle.await.unwrap();
            if status != StatusCode::CREATED {
                failures.push((status, body));
            } else {
                let num = body["number"].as_i64().expect("numeric PR number");
                assert!(
                    numbers.insert(num),
                    "duplicate PR number {num} returned by concurrent creates"
                );
            }
        }

        assert!(
            failures.is_empty(),
            "all {n} concurrent PR creates must return 201 Created, got {} failure(s): {failures:?}",
            failures.len()
        );
        let expected: BTreeSet<i64> = (1..=(n as i64)).collect();
        assert_eq!(numbers, expected, "PR numbers must be contiguous 1..={n}");

        let stored = state.db.list_prs(&repo_id).await.unwrap();
        assert_eq!(stored.len(), n);
    }

    #[sqlx::test]
    async fn create_pr_allocator_lock_is_per_repo(pool: sqlx::PgPool) {
        use std::time::Duration;

        let owner = "did:key:zPRLOCKOWNERAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let state = crate::test_support::test_state(pool.clone()).await;
        let repo_held = seed_repo(owner, "repo-held");
        let repo_free = seed_repo(owner, "repo-free");
        state.db.create_repo(&repo_held).await.expect("seed held");
        state.db.create_repo(&repo_free).await.expect("seed free");

        let mut holder = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM repos WHERE id = $1 FOR NO KEY UPDATE")
            .bind(&repo_held.id)
            .execute(&mut *holder)
            .await
            .unwrap();

        let post_pr = |repo_name: &str, branch: &str| {
            let state = state.clone();
            let uri = format!("/api/v1/repos/{owner}/{repo_name}/pulls");
            let payload = serde_json::json!({
                "title": format!("pr on {repo_name}"),
                "source_branch": branch,
            })
            .to_string();
            async move {
                let router = Router::new()
                    .route(
                        "/api/v1/repos/{owner}/{repo}/pulls",
                        axum::routing::post(create_pr),
                    )
                    .with_state(state);
                let req = crate::test_support::signed_request_as(
                    owner,
                    axum::http::Method::POST,
                    &uri,
                    Body::from(payload),
                );
                let resp = router.oneshot(req).await.unwrap();
                let status = resp.status();
                let body = crate::test_support::body_json(resp).await;
                (status, body)
            }
        };

        // An unrelated repo must not wait on repo-held's allocator lock.
        let (free_status, free_body) =
            tokio::time::timeout(Duration::from_secs(10), post_pr("repo-free", "feat-free"))
                .await
                .expect("create_pr on unrelated repo must not block on repo-held's lock");
        assert_eq!(free_status, StatusCode::CREATED);
        assert_eq!(free_body["number"], 1);

        // Same repo must wait while its repo row lock is held, then succeed once released.
        let mut held_task = tokio::spawn(post_pr("repo-held", "feat-held"));
        let still_blocked = tokio::time::timeout(Duration::from_millis(250), &mut held_task).await;
        assert!(
            still_blocked.is_err(),
            "create_pr on repo-held must wait while its row lock is held"
        );

        holder.commit().await.unwrap();

        let (held_status, held_body) = tokio::time::timeout(Duration::from_secs(10), held_task)
            .await
            .expect("create_pr on repo-held must finish once lock is released")
            .unwrap();
        assert_eq!(held_status, StatusCode::CREATED);
        assert_eq!(held_body["number"], 1);
    }

    #[sqlx::test]
    async fn create_pr_next_number_returns_none_when_repo_missing(pool: sqlx::PgPool) {
        let db = crate::db::Db::for_testing(pool);
        db.run_migrations().await.unwrap();
        let now = Utc::now().to_rfc3339();
        let pr = PullRequest {
            id: Uuid::new_v4().to_string(),
            repo_id: "nonexistent-repo-id".to_string(),
            number: 0,
            title: "orphan".to_string(),
            body: None,
            author_did: "did:key:zORPHANAUTHORAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            source_branch: "feature".to_string(),
            target_branch: "main".to_string(),
            status: "open".to_string(),
            merged_by_did: None,
            merged_at: None,
            head_commit: None,
            created_at: now.clone(),
            updated_at: now,
        };
        let allocated = db.create_pr_next_number(&pr).await.unwrap();
        assert_eq!(allocated, None);
        assert!(db.list_prs("nonexistent-repo-id").await.unwrap().is_empty());
    }
}

#[cfg(test)]
mod list_prs_pagination_tests {
    use super::*;
    use axum::body::Body;
    use axum::routing::get;
    use axum::Router;
    use sqlx::PgPool;
    use tower::ServiceExt;

    const OWNER_DID: &str = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";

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

    fn list_prs_app(state: AppState) -> Router {
        Router::new()
            .route("/api/v1/repos/{owner}/{repo}/pulls", get(list_prs))
            .with_state(state)
    }

    async fn seed_n_prs(state: &AppState, repo_id: &str, owner: &str, count: i64) {
        let now = Utc::now().to_rfc3339();
        for number in 1..=count {
            state
                .db
                .create_pr(&PullRequest {
                    id: Uuid::new_v4().to_string(),
                    repo_id: repo_id.to_string(),
                    number,
                    title: format!("PR #{number}"),
                    body: Some(format!("body for PR #{number}")),
                    author_did: owner.to_string(),
                    source_branch: format!("branch-{number}"),
                    target_branch: "main".to_string(),
                    status: "open".to_string(),
                    merged_by_did: None,
                    merged_at: None,
                    head_commit: None,
                    created_at: now.clone(),
                    updated_at: now.clone(),
                })
                .await
                .expect("seed PR");
        }
    }

    #[sqlx::test]
    async fn list_prs_without_params_is_byte_identical_to_legacy_shape(pool: PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let repo = seed_repo(OWNER_DID, "legacy-shape");
        state.db.create_repo(&repo).await.unwrap();
        seed_n_prs(&state, &repo.id, OWNER_DID, 5).await;

        let expected_prs = state.db.list_prs(&repo.id).await.unwrap();
        let expected_bytes = serde_json::to_vec(&serde_json::json!({
            "pulls": expected_prs,
            "count": expected_prs.len(),
        }))
        .unwrap();

        let resp = list_prs_app(state)
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!("/api/v1/repos/{OWNER_DID}/legacy-shape/pulls"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let raw_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            raw_bytes.as_ref(),
            expected_bytes.as_slice(),
            "no-parameter response must be byte-identical to legacy shape"
        );
    }

    #[sqlx::test]
    async fn list_prs_paginates_across_full_set_and_exact_multiple(pool: PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let repo = seed_repo(OWNER_DID, "paged-repo");
        let other_repo = seed_repo(OWNER_DID, "other-repo");
        state.db.create_repo(&repo).await.unwrap();
        state.db.create_repo(&other_repo).await.unwrap();
        seed_n_prs(&state, &repo.id, OWNER_DID, 6).await;
        seed_n_prs(&state, &other_repo.id, OWNER_DID, 4).await;

        let app = list_prs_app(state.clone());

        // Exact multiple: 6 PRs, limit=2 -> 3 pages; last page has_more=false, next_before=null.
        let mut collected_numbers = Vec::new();
        let mut cursor: Option<i64> = None;
        let mut pages = 0;
        loop {
            let uri = match cursor {
                Some(b) => format!("/api/v1/repos/{OWNER_DID}/paged-repo/pulls?limit=2&before={b}"),
                None => format!("/api/v1/repos/{OWNER_DID}/paged-repo/pulls?limit=2"),
            };
            let resp = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body = crate::test_support::body_json(resp).await;
            pages += 1;
            assert_eq!(body["limit"], 2);
            let pulls = body["pulls"].as_array().unwrap();
            assert_eq!(body["count"], pulls.len());
            for pr in pulls {
                assert_eq!(pr["repo_id"], repo.id);
                collected_numbers.push(pr["number"].as_i64().unwrap());
            }
            if body["has_more"].as_bool().unwrap() {
                cursor = Some(body["next_before"].as_i64().unwrap());
            } else {
                assert!(body["next_before"].is_null());
                break;
            }
        }
        assert_eq!(pages, 3);
        assert_eq!(collected_numbers, vec![6, 5, 4, 3, 2, 1]);

        // Non-multiple: 6 PRs, limit=4 -> [6,5,4,3] then [2,1].
        let p1 = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!(
                        "/api/v1/repos/{OWNER_DID}/paged-repo/pulls?limit=4"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let b1 = crate::test_support::body_json(p1).await;
        assert_eq!(b1["count"], 4);
        assert_eq!(b1["has_more"], true);
        assert_eq!(b1["next_before"], 3);

        let p2 = app
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!(
                        "/api/v1/repos/{OWNER_DID}/paged-repo/pulls?limit=4&before=3"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let b2 = crate::test_support::body_json(p2).await;
        assert_eq!(b2["count"], 2);
        assert_eq!(b2["has_more"], false);
        assert!(b2["next_before"].is_null());
        let p2_nums: Vec<i64> = b2["pulls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["number"].as_i64().unwrap())
            .collect();
        assert_eq!(p2_nums, vec![2, 1]);
    }

    #[sqlx::test]
    async fn list_prs_paging_edges(pool: PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let empty_repo = seed_repo(OWNER_DID, "empty-pr-repo");
        let small_repo = seed_repo(OWNER_DID, "small-pr-repo");
        state.db.create_repo(&empty_repo).await.unwrap();
        state.db.create_repo(&small_repo).await.unwrap();
        seed_n_prs(&state, &small_repo.id, OWNER_DID, 3).await;

        let app = list_prs_app(state);

        // Empty repo with ?limit=10.
        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!(
                        "/api/v1/repos/{OWNER_DID}/empty-pr-repo/pulls?limit=10"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = crate::test_support::body_json(resp).await;
        assert_eq!(body["count"], 0);
        assert_eq!(body["limit"], 10);
        assert_eq!(body["has_more"], false);
        assert!(body["next_before"].is_null());
        assert_eq!(body["pulls"].as_array().unwrap().len(), 0);

        // before=1 (past lowest PR) returns empty page.
        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!(
                        "/api/v1/repos/{OWNER_DID}/small-pr-repo/pulls?limit=10&before=1"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = crate::test_support::body_json(resp).await;
        assert_eq!(body["count"], 0);
        assert_eq!(body["has_more"], false);
        assert!(body["next_before"].is_null());

        // before without limit defaults to DEFAULT_PR_PAGE_LIMIT.
        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!(
                        "/api/v1/repos/{OWNER_DID}/small-pr-repo/pulls?before=3"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = crate::test_support::body_json(resp).await;
        assert_eq!(body["limit"], DEFAULT_PR_PAGE_LIMIT);
        assert_eq!(body["count"], 2);
        assert_eq!(body["has_more"], false);
        let nums: Vec<i64> = body["pulls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["number"].as_i64().unwrap())
            .collect();
        assert_eq!(nums, vec![2, 1]);

        // limit above MAX_PR_PAGE_LIMIT clamps and echoes the applied cap.
        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!(
                        "/api/v1/repos/{OWNER_DID}/small-pr-repo/pulls?limit=9999"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = crate::test_support::body_json(resp).await;
        assert_eq!(body["limit"], MAX_PR_PAGE_LIMIT);
        assert_eq!(body["count"], 3);
        assert_eq!(body["has_more"], false);

        // Invalid limit / before values return 400.
        for qs in [
            "limit=0",
            "limit=-5",
            "before=0",
            "before=-1",
            "limit=abc",
            "before=abc",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri(format!(
                            "/api/v1/repos/{OWNER_DID}/small-pr-repo/pulls?{qs}"
                        ))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "expected 400 for query ?{qs}"
            );
        }
    }

    #[sqlx::test]
    async fn list_prs_keyset_handles_concurrent_insert_without_duplicates(pool: PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let repo = seed_repo(OWNER_DID, "concurrent-pr-repo");
        state.db.create_repo(&repo).await.unwrap();
        seed_n_prs(&state, &repo.id, OWNER_DID, 4).await;

        let app = list_prs_app(state.clone());

        let resp1 = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!(
                        "/api/v1/repos/{OWNER_DID}/concurrent-pr-repo/pulls?limit=2"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let b1 = crate::test_support::body_json(resp1).await;
        assert_eq!(b1["next_before"], 3);

        // Insert PR #5 while the caller is walking older pages.
        let now = Utc::now().to_rfc3339();
        state
            .db
            .create_pr(&PullRequest {
                id: Uuid::new_v4().to_string(),
                repo_id: repo.id.clone(),
                number: 5,
                title: "PR #5".to_string(),
                body: Some("new pr".to_string()),
                author_did: OWNER_DID.to_string(),
                source_branch: "branch-5".to_string(),
                target_branch: "main".to_string(),
                status: "open".to_string(),
                merged_by_did: None,
                merged_at: None,
                head_commit: None,
                created_at: now.clone(),
                updated_at: now,
            })
            .await
            .unwrap();

        let resp2 = app
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!(
                        "/api/v1/repos/{OWNER_DID}/concurrent-pr-repo/pulls?limit=2&before=3"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let b2 = crate::test_support::body_json(resp2).await;
        let nums: Vec<i64> = b2["pulls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["number"].as_i64().unwrap())
            .collect();
        assert_eq!(nums, vec![2, 1]);
        assert_eq!(b2["has_more"], false);
    }

    #[sqlx::test]
    async fn list_prs_paged_private_repo_denies_with_404_before_param_validation(pool: PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let mut repo = seed_repo(OWNER_DID, "private-paged");
        repo.is_public = false;
        state.db.create_repo(&repo).await.unwrap();
        seed_n_prs(&state, &repo.id, OWNER_DID, 3).await;

        let app = list_prs_app(state);

        // Anonymous caller gets 404 even with invalid limit=0 (no existence oracle).
        for qs in ["limit=2", "limit=0"] {
            let resp = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri(format!(
                            "/api/v1/repos/{OWNER_DID}/private-paged/pulls?{qs}"
                        ))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "anonymous caller must get 404 for private repo with ?{qs}"
            );
        }

        // Unauthorized signed caller also gets 404.
        let mut req = axum::http::Request::builder()
            .uri(format!(
                "/api/v1/repos/{OWNER_DID}/private-paged/pulls?limit=2"
            ))
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(AuthenticatedDid("did:key:zOTHERCALLER".to_string()));
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}
