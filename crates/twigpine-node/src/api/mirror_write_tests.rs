//! A mirror of a peer's repo takes no writes to its git data. The next sync
//! fetches the origin's refs over the local ones, so a push, merge or issue
//! accepted here would vanish after the caller was told it landed. Every refusal
//! is paired with the same request against a hosted repo, which must succeed.

use std::path::{Path, PathBuf};
use std::process::Command;

use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use twigpine_core::identity::Keypair;

use crate::state::AppState;

const ISSUE: &str = "3f1c2b4a-1111-4222-8333-444455556666";

fn bare_key(key: &Keypair) -> String {
    key.did()
        .to_string()
        .strip_prefix("did:key:")
        .unwrap()
        .to_string()
}

fn git(dir: &Path, args: &[&str]) -> String {
    // allow-unbounded-git: test helper reading a local tempdir repo, no request or permit involved
    let out = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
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

fn refs(repo: &Path) -> String {
    git(repo, &["for-each-ref", "--format=%(refname) %(objectname)"])
}

struct Node {
    state: AppState,
    _dir: tempfile::TempDir,
    owner: Keypair,
    issue_author: Keypair,
    repo: PathBuf,
}

impl Node {
    /// A node holding `src` with `main`, a `feature` branch one commit ahead and
    /// one open issue, either as a hosted repo or as a mirror.
    async fn new(pool: PgPool, mirror: bool) -> Self {
        let dir = tempfile::TempDir::new().unwrap();
        let repos_dir = dir.path().to_path_buf();
        let mut state = crate::test_support::test_state_with(pool.clone(), |c| {
            c.repos_dir = repos_dir.clone();
        })
        .await;
        state.repo_store = crate::git::repo_store::RepoStore::for_testing(repos_dir.clone(), pool);
        let owner = Keypair::generate();
        let issue_author = Keypair::generate();
        let row_owner = if mirror {
            bare_key(&owner)
        } else {
            owner.did().to_string()
        };
        let repo = crate::git::repo_store::validated_repo_disk_path(&repos_dir, &row_owner, "src")
            .unwrap()
            .into_path_buf();

        let work = tempfile::TempDir::new().unwrap();
        git(work.path(), &["init", "-q", "-b", "main"]);
        git(work.path(), &["commit", "-q", "--allow-empty", "-m", "one"]);
        git(work.path(), &["checkout", "-q", "-b", "feature"]);
        std::fs::write(work.path().join("a.txt"), "a").unwrap();
        git(work.path(), &["add", "a.txt"]);
        git(work.path(), &["commit", "-q", "-m", "two"]);
        git(work.path(), &["checkout", "-q", "main"]);
        std::fs::create_dir_all(repo.parent().unwrap()).unwrap();
        git(
            work.path(),
            &["clone", "-q", "--bare", ".", repo.to_str().unwrap()],
        );
        let issue = json!({
            "id": ISSUE, "title": "t", "body": null, "status": "open",
            "author": issue_author.did().to_string(),
            "created_at": "2026-01-01T00:00:00Z",
        });
        crate::git::issues::create_issue(&repo, ISSUE, &issue.to_string()).unwrap();

        let disk_path = repo.to_str().unwrap();
        if mirror {
            state
                .db
                .upsert_mirror_repo(&row_owner, "src", disk_path, None, false)
                .await
                .unwrap();
        } else {
            crate::test_support::seed_hosted_row(&state.db, &row_owner, "src", disk_path).await;
        }
        let row = state
            .db
            .get_repo(&bare_key(&owner), "src")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.is_mirror_row(), mirror);
        Self {
            state,
            _dir: dir,
            owner,
            issue_author,
            repo,
        }
    }

    async fn raw(
        &self,
        key: &Keypair,
        method: &str,
        uri: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> (u16, String) {
        let signed = twigpine_core::http_sig::sign_request(key, method, uri, &body);
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", content_type)
            .header("content-digest", signed.content_digest)
            .header("signature-input", signed.signature_input)
            .header("signature", signed.signature)
            .body(Body::from(body))
            .unwrap();
        let response = crate::server::build_router(self.state.clone())
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn api(&self, key: &Keypair, method: &str, path: &str, body: Value) -> (u16, String) {
        let body = if method == "GET" {
            Vec::new()
        } else {
            serde_json::to_vec(&body).unwrap()
        };
        let uri = format!("/api/v1/repos/{}/src{path}", bare_key(&self.owner));
        self.raw(key, method, &uri, "application/json", body).await
    }

    async fn advertisement(&self, service: &str) -> (u16, String) {
        let uri = format!(
            "/{}/src.git/info/refs?service={service}",
            bare_key(&self.owner)
        );
        self.raw(&self.owner, "GET", &uri, "", Vec::new()).await
    }

    /// Push a deletion of `feature`, which needs no pack.
    async fn push_delete(&self, key: &Keypair) -> (u16, String) {
        let tip = git(&self.repo, &["rev-parse", "refs/heads/feature"]);
        let line = format!(
            "{tip} {} refs/heads/feature\0report-status delete-refs\n",
            "0".repeat(40)
        );
        let body = format!("{:04x}{line}0000", line.len() + 4).into_bytes();
        let uri = format!("/{}/src.git/git-receive-pack", bare_key(&self.owner));
        self.raw(
            key,
            "POST",
            &uri,
            "application/x-git-receive-pack-request",
            body,
        )
        .await
    }
}

fn assert_refused((status, body): (u16, String)) {
    assert_eq!(status, 409, "{body}");
    assert!(
        body.contains(crate::api::MIRROR_READ_ONLY_MESSAGE),
        "{body}"
    );
}

#[sqlx::test]
async fn a_mirror_refuses_a_new_issue(pool: PgPool) {
    let node = Node::new(pool, true).await;
    let before = refs(&node.repo);
    for key in [&node.owner, &Keypair::generate()] {
        assert_refused(
            node.api(key, "POST", "/issues", json!({"title": "lost"}))
                .await,
        );
    }
    assert_eq!(refs(&node.repo), before);
}

#[sqlx::test]
async fn a_hosted_repo_takes_a_new_issue(pool: PgPool) {
    let node = Node::new(pool, false).await;
    let before = refs(&node.repo);
    let (status, body) = node
        .api(
            &Keypair::generate(),
            "POST",
            "/issues",
            json!({"title": "kept"}),
        )
        .await;
    assert_eq!(status, 201, "{body}");
    assert_ne!(refs(&node.repo), before);
}

#[sqlx::test]
async fn a_mirror_refuses_to_close_an_issue(pool: PgPool) {
    let node = Node::new(pool, true).await;
    let before = refs(&node.repo);
    for key in [&node.owner, &node.issue_author, &Keypair::generate()] {
        assert_refused(
            node.api(key, "POST", &format!("/issues/{ISSUE}/close"), json!({}))
                .await,
        );
    }
    assert_eq!(refs(&node.repo), before);
}

#[sqlx::test]
async fn a_hosted_repo_closes_an_issue_for_its_author(pool: PgPool) {
    let node = Node::new(pool, false).await;
    let (status, body) = node
        .api(
            &node.issue_author,
            "POST",
            &format!("/issues/{ISSUE}/close"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{body}");
}

#[sqlx::test]
async fn a_mirror_refuses_a_push(pool: PgPool) {
    let node = Node::new(pool, true).await;
    let before = refs(&node.repo);
    assert_refused(node.advertisement("git-receive-pack").await);
    // A client can skip the advertisement, so the write itself is refused too.
    assert_refused(node.push_delete(&node.owner).await);
    assert_eq!(refs(&node.repo), before);

    let intents: i64 = sqlx::query_scalar("SELECT count(*) FROM receive_pack_requests")
        .fetch_one(node.state.db.pool())
        .await
        .unwrap();
    assert_eq!(intents, 0, "a refused push must leave no intent behind");
}

#[sqlx::test]
async fn a_hosted_repo_takes_a_push(pool: PgPool) {
    let node = Node::new(pool, false).await;
    let (status, body) = node.advertisement("git-receive-pack").await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = node.push_delete(&node.owner).await;
    assert_eq!(status, 200, "{body}");
    assert!(!refs(&node.repo).contains("refs/heads/feature"));
}

#[sqlx::test]
async fn a_mirror_refuses_a_merge(pool: PgPool) {
    let node = Node::new(pool, true).await;
    let before = refs(&node.repo);
    let (status, body) = node
        .api(
            &node.owner,
            "POST",
            "/pulls",
            json!({"title": "p", "source_branch": "feature", "target_branch": "main"}),
        )
        .await;
    assert_eq!(status, 201, "{body}");
    assert_refused(
        node.api(&node.owner, "POST", "/pulls/1/merge", json!({}))
            .await,
    );
    assert_eq!(refs(&node.repo), before);
    let (_, body) = node.api(&node.owner, "GET", "/pulls/1", json!({})).await;
    assert!(body.contains("\"status\":\"open\""), "{body}");
}

#[sqlx::test]
async fn a_hosted_repo_merges(pool: PgPool) {
    let node = Node::new(pool, false).await;
    let (status, body) = node
        .api(
            &node.owner,
            "POST",
            "/pulls",
            json!({"title": "p", "source_branch": "feature", "target_branch": "main"}),
        )
        .await;
    assert_eq!(status, 201, "{body}");
    let (status, body) = node
        .api(&node.owner, "POST", "/pulls/1/merge", json!({}))
        .await;
    assert_eq!(status, 200, "{body}");
}

#[sqlx::test]
async fn a_mirror_still_serves_reads(pool: PgPool) {
    let node = Node::new(pool, true).await;
    let (status, body) = node.advertisement("git-upload-pack").await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = node.api(&node.owner, "GET", "/issues", json!({})).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(ISSUE), "{body}");
}

/// The refusal comes after the gates, so it tells a caller nothing the older
/// answers withheld.
#[sqlx::test]
async fn a_denied_caller_gets_the_denial_not_the_mirror_refusal(pool: PgPool) {
    let node = Node::new(pool, true).await;
    let (status, body) = node.push_delete(&Keypair::generate()).await;
    assert_eq!(status, 403, "{body}");

    let id = format!("{}/src", bare_key(&node.owner));
    sqlx::query("UPDATE repos SET quarantined = TRUE WHERE id = $1")
        .bind(&id)
        .execute(node.state.db.pool())
        .await
        .unwrap();
    let (status, body) = node.advertisement("git-receive-pack").await;
    assert_eq!(status, 404, "{body}");
    let (status, body) = node.push_delete(&node.owner).await;
    assert_eq!(status, 404, "{body}");
    for path in [
        "/issues".to_string(),
        format!("/issues/{ISSUE}/close"),
        "/pulls/1/merge".to_string(),
    ] {
        let (status, body) = node
            .api(&node.owner, "POST", &path, json!({"title": "t"}))
            .await;
        assert_eq!(status, 404, "{path}: {body}");
    }
}
