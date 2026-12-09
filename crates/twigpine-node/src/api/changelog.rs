//! Changelog endpoint — unified timeline of commits, merged PRs, and closed issues.

use std::cmp::Reverse;

use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::DateTime;
use serde::Deserialize;

use crate::auth::AuthenticatedDid;
use crate::error::{AppError, Result};
use crate::git::store;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct ChangelogQuery {
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    20
}

/// GET /api/v1/repos/:owner/:repo/changelog[?limit=N]
///
/// Returns a unified, time-sorted list of recent events:
///   - git commits (type: "commit")
///   - merged pull requests (type: "pr_merged")
pub async fn get_changelog(
    State(state): State<AppState>,
    Path((owner, repo)): Path<(String, String)>,
    Query(query): Query<ChangelogQuery>,
    auth: Option<Extension<AuthenticatedDid>>,
    crate::rate_limit::PeerAddr(peer): crate::rate_limit::PeerAddr,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let caller = auth.as_ref().map(|e| e.0 .0.as_str());
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &repo, caller, "/").await?;

    let limit = query.limit.min(100);

    // ── Commits from git log ─────────────────────────────────────────────
    let default_branch = record.default_branch.clone();
    let commits = super::repos::run_repo_git_read(
        &state,
        &headers,
        peer,
        &record,
        "changelog",
        move |git_bin, path, deadline| {
            // A read failure is not an empty history (#400).
            store::changelog_log_bounded(git_bin, path, &default_branch, limit, deadline).map_err(
                |err| {
                    if err.is::<crate::git::smart_http::GitServiceTimeout>() {
                        AppError::Timeout("git service timed out".into())
                    } else {
                        AppError::Git(err.to_string())
                    }
                },
            )
        },
    )
    .await?;

    let mut events: Vec<_> = commits
        .into_iter()
        .map(|c| {
            let event = serde_json::json!({
                "type": "commit",
                "sha": c.hash,
                "message": c.subject,
                "author": c.author_name,
                "timestamp": c.timestamp,
                "branch": record.default_branch,
            });
            (Some((c.timestamp, 0)), event)
        })
        .collect();

    // ── Merged PRs ───────────────────────────────────────────────────────
    // Same for the DB half: an outage must surface as an error (503 when the
    // pool is unreachable), not an empty timeline (#400).
    let prs = state.db.list_changelog_prs(&record.id).await?;
    for pr in prs {
        let timestamp = pr.merged_at.as_deref().unwrap_or(&pr.updated_at);
        let sort_key = DateTime::parse_from_rfc3339(timestamp)
            .ok()
            .map(|ts| (ts.timestamp(), ts.timestamp_subsec_nanos()));
        let event = serde_json::json!({
            "type": "pr_merged",
            "number": pr.number,
            "title": pr.title,
            "author": pr.author_did,
            "merged_by": pr.merged_by_did,
            "timestamp": timestamp,
            "source_branch": pr.source_branch,
            "target_branch": pr.target_branch,
        });
        events.push((sort_key, event));
    }

    // ── Sort by timestamp descending, take limit ─────────────────────────
    events.sort_by_key(|(timestamp, _)| Reverse(*timestamp));
    events.truncate(limit);
    let events: Vec<_> = events.into_iter().map(|(_, event)| event).collect();

    Ok(Json(serde_json::json!({
        "repo": format!("{owner}/{repo}"),
        "events": events,
        "count": events.len(),
    })))
}

/// #400: endpoint-level proof that a degraded store or DB reaches the caller
/// as an error, not a 200 with an empty timeline.
#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use axum::http::StatusCode;
    use axum::Router;
    use sqlx::PgPool;
    use tempfile::TempDir;
    use tower::ServiceExt;

    const COMMIT_TIMESTAMP: i64 = 1_735_689_600;

    fn seed_repo(owner_did: &str, name: &str) -> crate::db::RepoRecord {
        let now = chrono::Utc::now();
        crate::db::RepoRecord {
            id: uuid::Uuid::new_v4().to_string(),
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

    /// A state whose repo store roots in `repos_dir` so the test controls the
    /// on-disk repo, with the repo record already inserted.
    async fn seeded_state(
        pool: &PgPool,
        repos_dir: &std::path::Path,
        owner: &str,
        name: &str,
    ) -> AppState {
        let mut state = crate::test_support::test_state(pool.clone()).await;
        state.repo_store =
            crate::git::repo_store::RepoStore::for_testing(repos_dir.to_path_buf(), pool.clone());
        state
            .db
            .create_repo(&seed_repo(owner, name))
            .await
            .expect("seed repo");
        state
    }

    fn repo_disk_path(repos_dir: &std::path::Path, owner: &str, name: &str) -> std::path::PathBuf {
        repos_dir
            .join(owner.replace([':', '/'], "_"))
            .join(format!("{name}.git"))
    }

    fn init_bare(path: &std::path::Path) {
        std::fs::create_dir_all(path).unwrap();
        let out = std::process::Command::new("git")
            .args(["init", "--bare"])
            .arg(path)
            .output()
            .unwrap();
        assert!(out.status.success());
    }

    /// A bare repo with one real commit on HEAD.
    fn bare_repo_with_commit(
        repos_dir: &std::path::Path,
        owner: &str,
        name: &str,
    ) -> std::path::PathBuf {
        let scratch = repos_dir.join(format!("scratch-{name}"));
        let out = std::process::Command::new("git")
            .args(["init"])
            .arg(&scratch)
            .output()
            .unwrap();
        assert!(out.status.success());
        let out = std::process::Command::new("git")
            .env("GIT_AUTHOR_DATE", format!("@{COMMIT_TIMESTAMP} +0000"))
            .env("GIT_COMMITTER_DATE", format!("@{COMMIT_TIMESTAMP} +0000"))
            .args([
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "--allow-empty",
                "-m",
                "initial",
            ])
            .current_dir(&scratch)
            .output()
            .unwrap();
        assert!(out.status.success());
        let repo_path = repo_disk_path(repos_dir, owner, name);
        std::fs::create_dir_all(repo_path.parent().unwrap()).unwrap();
        let out = std::process::Command::new("git")
            .args(["clone", "--bare"])
            .arg(&scratch)
            .arg(&repo_path)
            .output()
            .unwrap();
        assert!(out.status.success());
        repo_path
    }

    /// Delete the object behind HEAD and leave garbage: `git log` fails while
    /// `rev-parse` still resolves the ref.
    fn corrupt_head_object(repo_path: &std::path::Path) {
        let out = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(repo_path)
            .output()
            .unwrap();
        let oid = String::from_utf8(out.stdout).unwrap().trim().to_string();
        let obj = repo_path.join("objects").join(&oid[..2]).join(&oid[2..]);
        std::fs::remove_file(&obj).unwrap();
        std::fs::write(&obj, b"garbage").unwrap();
    }

    async fn oneshot_changelog(
        state: AppState,
        owner: &str,
        name: &str,
    ) -> axum::response::Response {
        request_changelog(state, &format!("/api/v1/repos/{owner}/{name}/changelog")).await
    }

    async fn request_changelog(state: AppState, uri: &str) -> axum::response::Response {
        Router::new()
            .route(
                "/api/v1/repos/{owner}/{repo}/changelog",
                axum::routing::get(get_changelog),
            )
            .with_state(state)
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn changelog_gates_reads_before_git_admission(pool: PgPool) {
        let owner = "did:key:zCHANGELOGADMISSIONAAAAAAAAAAAAAAAAAAA";
        let dir = TempDir::new().unwrap();
        let state = seeded_state(&pool, dir.path(), owner, "at-capacity").await;
        init_bare(&repo_disk_path(dir.path(), owner, "at-capacity"));
        let permits = state.git_read_semaphore.available_permits();
        let _held = state
            .git_read_semaphore
            .clone()
            .try_acquire_many_owned(permits.try_into().unwrap())
            .unwrap();

        let response = oneshot_changelog(state.clone(), owner, "at-capacity").await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(response
            .headers()
            .contains_key(axum::http::header::RETRY_AFTER));

        let missing = oneshot_changelog(state, owner, "missing").await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test]
    async fn changelog_limit_keeps_newer_commit_over_older_merged_pr(pool: PgPool) {
        let owner = "did:key:zCHANGELOGORDERAAAAAAAAAAAAAAAAAAAAAA";
        let name = "with-merged-pr";
        let merged_at = "2024-12-31T23:59:59.999999+00:00";
        let dir = TempDir::new().unwrap();
        let state = seeded_state(&pool, dir.path(), owner, name).await;
        bare_repo_with_commit(dir.path(), owner, name);
        let repo = state.db.get_repo(owner, name).await.unwrap().unwrap();
        sqlx::query(
            "INSERT INTO pull_requests
             (id, repo_id, number, title, author_did, source_branch, status,
              merged_by_did, merged_at, created_at, updated_at)
             VALUES ($1, $2, 1, 'Older PR', $3, 'feature', 'merged', $3, $4, $4, $4)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&repo.id)
        .bind(owner)
        .bind(merged_at)
        .execute(&pool)
        .await
        .unwrap();

        let resp = oneshot_changelog(state.clone(), owner, name).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["count"], 2);
        let events = v["events"].as_array().unwrap();
        let commit = events.iter().find(|e| e["type"] == "commit").unwrap();
        let pr = events.iter().find(|e| e["type"] == "pr_merged").unwrap();
        assert_eq!(commit["timestamp"], COMMIT_TIMESTAMP);
        assert_eq!(pr["timestamp"], merged_at);

        let uri = format!("/api/v1/repos/{owner}/{name}/changelog?limit=1");
        let resp = request_changelog(state, &uri).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["count"], 1);
        assert_eq!(v["events"][0]["type"], "commit");
        assert_eq!(&v["events"][0], commit);
    }

    #[sqlx::test]
    async fn changelog_preserves_response_bytes_at_ordering_edges(pool: PgPool) {
        let owner = "did:key:zCHANGELOGPARITYAAAAAAAAAAAAAAAAAAAAA";
        let name = "ordering-edges";
        let dir = TempDir::new().unwrap();
        let state = seeded_state(&pool, dir.path(), owner, name).await;
        let repo_path = bare_repo_with_commit(dir.path(), owner, name);
        let head = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(repo_path)
            .output()
            .unwrap();
        assert!(head.status.success());
        let head = std::str::from_utf8(&head.stdout).unwrap().trim();
        let repo = state.db.get_repo(owner, name).await.unwrap().unwrap();

        let tied = "2025-01-01T00:00:00Z";
        let offset_tied = "2024-12-31T19:00:00-05:00";
        let one_ns = "2025-01-01T00:00:00.000000001Z";
        let two_ns = "2025-01-01T00:00:00.000000002Z";
        let later = "2025-02-01T00:00:00Z";
        for (number, status, merged_at, updated_at) in [
            (1_i64, "merged", Some(two_ns), later),
            (2, "merged", Some(offset_tied), later),
            (3, "merged", None, tied),
            (4, "merged", Some(one_ns), later),
            (5, "merged", Some("bad merge time"), later),
            (6, "merged", None, "bad update time"),
            (7, "open", Some(later), later),
            (8, "closed", Some(later), later),
        ] {
            sqlx::query(
                "INSERT INTO pull_requests
                 (id, repo_id, number, title, body, author_did, source_branch, target_branch,
                  status, merged_by_did, merged_at, created_at, updated_at)
                 VALUES ($1, $2, $3, 'PR title', 'Not part of the changelog', $4, 'feature',
                         'release', $5, $6, $7, $8, $8)",
            )
            .bind(format!("pr-{number}"))
            .bind(&repo.id)
            .bind(number)
            .bind(owner)
            .bind(status)
            .bind(merged_at.map(|_| owner))
            .bind(merged_at)
            .bind(updated_at)
            .execute(&pool)
            .await
            .unwrap();
        }

        let pr_event = |number, timestamp, merged_by: Option<&str>| {
            serde_json::json!({
                "type": "pr_merged", "number": number, "title": "PR title", "author": owner,
                "merged_by": merged_by, "timestamp": timestamp, "source_branch": "feature",
                "target_branch": "release",
            })
        };
        let events = [
            pr_event(1, two_ns, Some(owner)),
            pr_event(4, one_ns, Some(owner)),
            serde_json::json!({
                "type": "commit", "sha": head, "message": "initial", "author": "t",
                "timestamp": COMMIT_TIMESTAMP, "branch": "main",
            }),
            pr_event(3, tied, None),
            pr_event(2, offset_tied, Some(owner)),
            pr_event(6, "bad update time", None),
            pr_event(5, "bad merge time", Some(owner)),
        ];
        for limit in [0, 1, 3, 4, 6, 20, 101] {
            let uri = format!("/api/v1/repos/{owner}/{name}/changelog?limit={limit}");
            let response = request_changelog(state.clone(), &uri).await;
            assert_eq!(response.status(), StatusCode::OK, "limit={limit}");
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let visible = &events[..limit.min(events.len())];
            let expected = serde_json::to_vec(&serde_json::json!({
                "repo": format!("{owner}/{name}"), "count": visible.len(), "events": visible,
            }))
            .unwrap();
            assert_eq!(bytes.as_ref(), expected.as_slice(), "limit={limit}");
        }
    }

    /// The git half of the fold: a repo whose HEAD resolves but whose object
    /// store is corrupt must be a 500, not a 200 with zero events.
    #[sqlx::test]
    async fn changelog_on_corrupt_object_store_returns_500_not_empty_200(pool: PgPool) {
        let owner = "did:key:zCHANGELOGCORRUPTAAAAAAAAAAAAAAAAAAAA";
        let dir = TempDir::new().unwrap();
        let state = seeded_state(&pool, dir.path(), owner, "corrupt-log").await;
        let repo_path = bare_repo_with_commit(dir.path(), owner, "corrupt-log");
        corrupt_head_object(&repo_path);

        let resp = oneshot_changelog(state, owner, "corrupt-log").await;
        assert_eq!(
            resp.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "a resolving ref whose objects cannot be read is a git error"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "error": "git_error",
                "message": crate::error::GIT_SERVICE_FAILED_MESSAGE,
            })
        );
    }

    /// A damaged branch ref (objects intact) must be a 500: `rev-parse
    /// --verify --quiet` exits 1 for it just as for an unborn branch, so the
    /// endpoint cannot treat that exit as an empty history.
    #[sqlx::test]
    async fn changelog_on_damaged_branch_ref_returns_500_not_empty_200(pool: PgPool) {
        let owner = "did:key:zCHANGELOGBADREFAAAAAAAAAAAAAAAAAAAAAA";
        let dir = TempDir::new().unwrap();
        let state = seeded_state(&pool, dir.path(), owner, "bad-ref").await;
        let repo_path = bare_repo_with_commit(dir.path(), owner, "bad-ref");
        let out = std::process::Command::new("git")
            .args(["symbolic-ref", "HEAD"])
            .current_dir(&repo_path)
            .output()
            .unwrap();
        let head_ref = String::from_utf8(out.stdout).unwrap().trim().to_string();
        let ref_file = repo_path.join(&head_ref);
        std::fs::create_dir_all(ref_file.parent().unwrap()).unwrap();
        std::fs::write(&ref_file, b"garbage\n").unwrap();

        let resp = oneshot_changelog(state, owner, "bad-ref").await;
        assert_eq!(
            resp.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "a malformed branch ref is a git error, not an empty timeline"
        );
    }

    /// The DB half of the fold: with the pull_requests table gone, the query
    /// fails and the endpoint must surface it (500) rather than answering a
    /// 200 with only the git-derived events.
    #[sqlx::test]
    async fn changelog_on_pr_table_failure_returns_error_not_empty_200(pool: PgPool) {
        let owner = "did:key:zCHANGELOGDBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let dir = TempDir::new().unwrap();
        let state = seeded_state(&pool, dir.path(), owner, "db-fail").await;
        init_bare(&repo_disk_path(dir.path(), owner, "db-fail"));
        sqlx::query("DROP TABLE pull_requests")
            .execute(&pool)
            .await
            .unwrap();

        let resp = oneshot_changelog(state, owner, "db-fail").await;
        assert!(
            resp.status().is_server_error(),
            "a DB failure must not answer a 200 empty timeline; got {}",
            resp.status()
        );
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            bytes.as_ref(),
            br#"{"error":"db_error","message":"a database error occurred"}"#
        );
    }

    /// Must-not direction: a healthy repo with a commit still returns the
    /// event; an empty repo is still a valid empty timeline.
    #[sqlx::test]
    async fn changelog_still_serves_commit_and_empty_repo(pool: PgPool) {
        let owner = "did:key:zCHANGELOGOKCCCCCCCCCCCCCCCCCCCCCCCCCCC";
        let dir = TempDir::new().unwrap();
        let state = seeded_state(&pool, dir.path(), owner, "with-commit").await;
        bare_repo_with_commit(dir.path(), owner, "with-commit");

        let resp = oneshot_changelog(state, owner, "with-commit").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["count"], 1, "the seeded commit must appear");
        assert_eq!(v["events"][0]["type"], "commit");

        let state = seeded_state(&pool, dir.path(), owner, "empty-repo").await;
        init_bare(&repo_disk_path(dir.path(), owner, "empty-repo"));
        let resp = oneshot_changelog(state, owner, "empty-repo").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["count"], 0, "a genuinely empty repo is still 200/empty");
    }
}
