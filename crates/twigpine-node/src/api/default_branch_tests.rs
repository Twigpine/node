//! A repo's git HEAD has to name the default branch its owner chose, because
//! file, tree, commit and changelog reads, clones and forks all follow HEAD.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use twigpine_core::identity::Keypair;

use crate::state::AppState;

const ZERO: &str = "0000000000000000000000000000000000000000";

struct Node {
    state: AppState,
    dir: tempfile::TempDir,
    owner: Keypair,
}

impl Node {
    async fn new(pool: PgPool) -> Self {
        let dir = tempfile::TempDir::new().unwrap();
        let repos_dir = dir.path().to_path_buf();
        let mut state = crate::test_support::test_state_with(pool.clone(), |c| {
            c.repos_dir = repos_dir.clone();
        })
        .await;
        state.repo_store = crate::git::repo_store::RepoStore::for_testing(repos_dir, pool);
        Self {
            state,
            dir,
            owner: Keypair::generate(),
        }
    }

    fn short(&self) -> String {
        let did = self.owner.did().to_string();
        did.rsplit(':').next().unwrap().to_string()
    }

    fn path(&self, name: &str) -> PathBuf {
        crate::git::store::repo_disk_path(self.dir.path(), &self.owner.did().to_string(), name)
    }

    async fn send(
        &self,
        method: &str,
        uri: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> (u16, String) {
        let signed = twigpine_core::http_sig::sign_request(&self.owner, method, uri, &body);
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

    async fn create(&self, name: &str, body: Value) {
        let (status, text) = self
            .send(
                "POST",
                "/api/v1/repos",
                "application/json",
                serde_json::to_vec(&body).unwrap(),
            )
            .await;
        assert_eq!(status, 201, "create {name}: {text}");
    }

    async fn get(&self, name: &str, rest: &str) -> String {
        let uri = format!("/api/v1/repos/{}/{name}{rest}", self.short());
        let (status, text) = self.send("GET", &uri, "application/json", Vec::new()).await;
        assert_eq!(status, 200, "GET {uri}: {text}");
        text
    }

    /// Push one new branch through the real receive-pack handler.
    async fn push(&self, name: &str, branch: &str, text: &str) {
        let (work, sha) = commit(branch, text);
        // allow-unbounded-git: test helper, compiled only under cfg(test)
        let mut child = Command::new("git")
            .current_dir(work.path())
            .args(["pack-objects", "--revs", "--stdout", "--quiet"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{sha}\n").as_bytes())
            .unwrap();
        let pack = child.wait_with_output().unwrap();
        assert!(pack.status.success());
        let line = format!("{ZERO} {sha} refs/heads/{branch}\0report-status\n");
        let mut body = format!("{:04x}{line}0000", line.len() + 4).into_bytes();
        body.extend_from_slice(&pack.stdout);
        let uri = format!("/{}/{name}.git/git-receive-pack", self.short());
        let (status, reply) = self
            .send("POST", &uri, "application/x-git-receive-pack-request", body)
            .await;
        assert_eq!(status, 200, "push {branch}: {reply}");
        assert!(
            reply.contains(&format!("ok refs/heads/{branch}")),
            "push {branch}: {reply}"
        );
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    // allow-unbounded-git: test helper, compiled only under cfg(test)
    let out = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// A work tree holding one commit on `branch`, whose f.txt and subject are `text`.
fn commit(branch: &str, text: &str) -> (tempfile::TempDir, String) {
    let work = tempfile::TempDir::new().unwrap();
    git(work.path(), &["init", "-q", "-b", branch]);
    std::fs::write(work.path().join("f.txt"), text).unwrap();
    git(work.path(), &["add", "."]);
    git(work.path(), &["commit", "-q", "-m", text]);
    let sha = git(work.path(), &["rev-parse", "HEAD"]);
    (work, sha)
}

/// Put a branch straight into the bare repo, as an older node left it.
fn seed(bare: &Path, branch: &str, text: &str) {
    let (work, _) = commit(branch, text);
    let refspec = format!("{branch}:{branch}");
    git(
        work.path(),
        &["push", "-q", bare.to_str().unwrap(), &refspec],
    );
}

fn head(bare: &Path) -> String {
    git(bare, &["symbolic-ref", "HEAD"])
}

#[sqlx::test]
async fn reads_and_clones_stay_on_the_chosen_default_branch(pool: PgPool) {
    let node = Node::new(pool).await;
    node.create("r", json!({"name": "r", "default_branch": "develop"}))
        .await;
    node.push("r", "develop", "from-develop").await;
    node.push("r", "main", "from-main").await;

    for rest in ["/blob/f.txt", "/commits", "/changelog"] {
        let body = node.get("r", rest).await;
        assert!(
            body.contains("from-develop") && !body.contains("from-main"),
            "{rest} must read develop: {body}"
        );
    }

    let out = tempfile::TempDir::new().unwrap();
    git(
        out.path(),
        &["clone", "-q", node.path("r").to_str().unwrap(), "c"],
    );
    assert_eq!(
        std::fs::read_to_string(out.path().join("c/f.txt")).unwrap(),
        "from-develop"
    );
}

/// Creation has to get HEAD right by itself: a repo can be cloned or forked
/// before the push that would repair it.
#[sqlx::test]
async fn an_empty_repo_already_names_the_chosen_default_branch(pool: PgPool) {
    let node = Node::new(pool).await;
    node.create("r", json!({"name": "r", "default_branch": "develop"}))
        .await;
    assert_eq!(head(&node.path("r")), "refs/heads/develop");
}

#[sqlx::test]
async fn a_repo_created_without_a_default_branch_uses_main(pool: PgPool) {
    let node = Node::new(pool).await;
    node.create("r", json!({"name": "r"})).await;
    assert_eq!(head(&node.path("r")), "refs/heads/main");
}

/// Repos made before HEAD followed the chosen branch all name main. The push
/// that adds main is the moment their reads used to switch.
#[sqlx::test]
async fn a_push_repairs_the_head_of_an_older_repo(pool: PgPool) {
    let node = Node::new(pool).await;
    node.create("r", json!({"name": "r", "default_branch": "develop"}))
        .await;
    let bare = node.path("r");
    std::fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    seed(&bare, "develop", "from-develop");

    node.push("r", "main", "from-main").await;

    assert_eq!(head(&bare), "refs/heads/develop");
    let body = node.get("r", "/blob/f.txt").await;
    assert!(body.contains("from-develop"), "{body}");
}

/// Every HEAD the repair can meet, and what it must leave behind.
#[tokio::test]
async fn the_repair_only_moves_a_head_that_is_wrong() {
    // (HEAD before, branches present, default branch, HEAD after)
    let cases: &[(&str, &[&str], &str, &str)] = &[
        ("main", &["develop", "main"], "develop", "develop"),
        ("main", &["develop"], "develop", "develop"),
        ("main", &[], "develop", "develop"),
        ("main", &["main"], "develop", "main"),
        ("main", &["main"], "main", "main"),
        ("develop", &["develop", "main"], "develop", "develop"),
        // A fork of a mirror: the row says main, HEAD came from the origin.
        ("develop", &["develop", "main"], "main", "develop"),
        // An operator chose this one by hand.
        ("release", &["develop", "release"], "develop", "release"),
        ("main", &["feature/x"], "feature/x", "feature/x"),
        // A prefix of an existing branch is not that branch.
        ("main", &["main", "develop/a"], "develop", "main"),
    ];
    for case @ (before, branches, default_branch, after) in cases {
        let dir = tempfile::TempDir::new().unwrap();
        let bare = dir.path().join("r.git");
        crate::git::store::init_bare(&bare).unwrap();
        for branch in *branches {
            seed(&bare, branch, branch);
        }
        std::fs::write(bare.join("HEAD"), format!("ref: refs/heads/{before}\n")).unwrap();
        repair("git", &bare, default_branch).await.unwrap();
        assert_eq!(head(&bare), format!("refs/heads/{after}"), "{case:?}");
    }
}

#[tokio::test]
async fn the_repair_leaves_head_alone_when_it_cannot_be_sure() {
    let dir = tempfile::TempDir::new().unwrap();
    let bare = dir.path().join("r.git");
    crate::git::store::init_bare(&bare).unwrap();

    // Rows written before branch names were validated.
    for name in ["HEAD", "", "--output=x", "refs/heads/x", "a..b"] {
        assert!(repair("git", &bare, name).await.is_err(), "{name:?}");
        assert_eq!(head(&bare), "refs/heads/main", "{name:?}");
    }

    // Detached: HEAD names a commit, not a branch.
    seed(&bare, "develop", "x");
    let sha = git(&bare, &["rev-parse", "refs/heads/develop"]);
    std::fs::write(bare.join("HEAD"), format!("{sha}\n")).unwrap();
    repair("git", &bare, "develop").await.unwrap();
    assert_eq!(
        std::fs::read_to_string(bare.join("HEAD")).unwrap().trim(),
        sha
    );
}

/// Each git child is allowed most of the budget, but the sequence shares one.
#[cfg(unix)]
#[tokio::test]
async fn the_repair_shares_one_time_budget() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::TempDir::new().unwrap();
    let slow = dir.path().join("git");
    std::fs::write(
        &slow,
        "#!/bin/sh\nsleep 1\n[ \"$1\" = symbolic-ref ] && echo refs/heads/main\nexit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&slow, std::fs::Permissions::from_mode(0o755)).unwrap();
    let result = crate::git::store::repair_head_bounded(
        slow.to_str().unwrap(),
        dir.path(),
        "develop",
        std::time::Duration::from_millis(1500),
    )
    .await;
    // On a loaded machine the first child alone can outlast the shared
    // budget, and then its own bounded timeout is the one that fires. Both
    // error messages say "timed out"; what the test guards is that children
    // each under the 1.5s budget still cannot finish the sequence.
    let err = result
        .expect_err("the sequence must be stopped by the shared budget")
        .to_string();
    assert!(
        err.contains("timed out"),
        "expected a timeout from the shared budget, got: {err}"
    );
}

async fn repair(git_bin: &str, bare: &Path, default_branch: &str) -> anyhow::Result<()> {
    crate::git::store::repair_head_bounded(
        git_bin,
        bare,
        default_branch,
        std::time::Duration::from_secs(30),
    )
    .await
}
