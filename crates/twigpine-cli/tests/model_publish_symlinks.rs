//! `model publish` writes its release metadata at fixed paths inside the
//! checkout, and a cloned repository controls what sits at those paths. A
//! symlink there must never redirect the write outside the checkout.
#![cfg(unix)]

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const OWNER: &str = "did:key:z6MkrXD8DGkXkMFiBEFhCbc5MTva86zLsFQ3sjxpaoPFvYb8";
const ORIGINAL: &str = "original";

struct Sandbox {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    identity: PathBuf,
    repo: PathBuf,
    outside: PathBuf,
}

fn isolated(program: &str, home: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("XDG_CONFIG_HOME");
    cmd
}

fn git(sb: &Sandbox, args: &[&str]) {
    let out = isolated("git", &sb.home)
        .args(args)
        .current_dir(&sb.repo)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A repo with one file and an identity; `plant` shapes `.twigpine` before the
/// commit, as a cloned repository would.
fn sandbox(plant: impl FnOnce(&Path, &Path)) -> Sandbox {
    let tmp = tempfile::TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let identity = tmp.path().join("id");
    let repo = tmp.path().join("repo");
    let outside = tmp.path().join("outside");
    for dir in [&home, &repo, &outside] {
        std::fs::create_dir(dir).unwrap();
    }
    let out = isolated(env!("CARGO_BIN_EXE_twigpine"), &home)
        .args(["identity", "new", "--dir"])
        .arg(&identity)
        .output()
        .expect("run identity new");
    assert!(out.status.success(), "identity new failed");

    let sb = Sandbox {
        _tmp: tmp,
        home,
        identity,
        repo,
        outside,
    };
    git(&sb, &["init", "-q", "-b", "main"]);
    git(&sb, &["config", "user.email", "test@example.invalid"]);
    git(&sb, &["config", "user.name", "test"]);
    std::fs::write(sb.repo.join("README.md"), "hi").unwrap();
    plant(&sb.repo, &sb.outside);
    git(&sb, &["add", "-A"]);
    git(&sb, &["commit", "-qm", "init"]);
    let url = format!("twigpine://{OWNER}/m");
    git(&sb, &["remote", "add", "origin", &url]);
    sb
}

fn publish(sb: &Sandbox, node: &str) -> Output {
    isolated(env!("CARGO_BIN_EXE_twigpine"), &sb.home)
        .args(["model", "publish", "--yes", "--node", node, "--dir"])
        .arg(&sb.identity)
        .current_dir(&sb.repo)
        .output()
        .expect("run model publish")
}

/// A node that opens a session and knows no prior release.
fn node(session_requests: usize) -> (mockito::ServerGuard, Vec<mockito::Mock>) {
    let mut server = mockito::Server::new();
    let session = server
        .mock("POST", mockito::Matcher::Regex("/models/sessions$".into()))
        .with_status(200)
        .with_body(r#"{"session_id":"s1"}"#)
        .expect(session_requests)
        .create();
    let priors = server
        .mock("GET", mockito::Matcher::Any)
        .with_status(404)
        .create();
    (server, vec![session, priors])
}

fn assert_refused(out: &Output, path: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "publish must fail: {stderr}");
    assert!(
        stderr.contains(&format!("{path} is a symlink")),
        "publish must refuse {path}: {stderr}"
    );
}

/// Publish a repo shaped by `plant`: refused naming `path`, before the node is
/// asked for anything.
fn refused_before_any_upload(path: &str, plant: impl FnOnce(&Path, &Path)) -> Sandbox {
    let sb = sandbox(plant);
    let (server, mocks) = node(0);
    let out = publish(&sb, &server.url());
    assert_refused(&out, path);
    mocks[0].assert();
    sb
}

fn link_file(name: &'static str) -> impl FnOnce(&Path, &Path) {
    move |repo, outside| {
        std::fs::write(outside.join("victim"), ORIGINAL).unwrap();
        std::fs::create_dir(repo.join(".twigpine")).unwrap();
        symlink(outside.join("victim"), repo.join(".twigpine").join(name)).unwrap();
    }
}

fn victim(sb: &Sandbox, name: &str) -> String {
    std::fs::read_to_string(sb.outside.join(name)).unwrap()
}

#[test]
fn a_symlinked_release_manifest_is_refused() {
    let path = ".twigpine/model-release.json";
    let sb = refused_before_any_upload(path, link_file("model-release.json"));
    assert_eq!(victim(&sb, "victim"), ORIGINAL);
}

#[test]
fn a_symlinked_release_signature_is_refused() {
    let path = ".twigpine/model-release.sig";
    let sb = refused_before_any_upload(path, link_file("model-release.sig"));
    assert_eq!(victim(&sb, "victim"), ORIGINAL);
}

#[test]
fn a_dangling_release_manifest_symlink_creates_nothing_outside() {
    let sb = refused_before_any_upload(".twigpine/model-release.json", |repo, outside| {
        std::fs::create_dir(repo.join(".twigpine")).unwrap();
        symlink(
            outside.join("created"),
            repo.join(".twigpine/model-release.json"),
        )
        .unwrap();
    });
    assert!(!sb.outside.join("created").exists());
}

#[test]
fn a_symlinked_release_directory_is_refused() {
    let sb = refused_before_any_upload(".twigpine", |repo, outside| {
        std::fs::write(outside.join("model-release.json"), ORIGINAL).unwrap();
        symlink(outside, repo.join(".twigpine")).unwrap();
    });
    assert_eq!(victim(&sb, "model-release.json"), ORIGINAL);
    assert!(!sb.outside.join("model-release.sig").exists());
}

/// Uploads can run for a long time, so the check at the start is not enough:
/// a link that appears during them is refused at the write.
#[test]
fn a_symlink_that_appears_during_upload_is_refused_at_the_write() {
    let sb = sandbox(|_, _| {});
    let (link, outside) = (sb.repo.join(".twigpine"), sb.outside.clone());
    let mut server = mockito::Server::new();
    let session = server
        .mock("POST", mockito::Matcher::Regex("/models/sessions$".into()))
        .with_status(200)
        .with_body_from_request(move |_| {
            symlink(&outside, &link).unwrap();
            br#"{"session_id":"s1"}"#.to_vec()
        })
        .create();

    let out = publish(&sb, &server.url());

    session.assert();
    assert_refused(&out, ".twigpine");
    assert!(!sb.outside.join("model-release.json").exists());
    assert!(!sb.outside.join("model-release.sig").exists());
}

/// The refusals above must not be a refusal of publishing itself.
#[test]
fn a_plain_release_directory_still_receives_the_metadata() {
    let sb = sandbox(|repo, _| {
        std::fs::create_dir(repo.join(".twigpine")).unwrap();
        std::fs::write(
            repo.join(".twigpine/model-release.json"),
            "stale".repeat(4096),
        )
        .unwrap();
    });
    let (server, mocks) = node(1);

    // The push has no remote helper here, so the run fails after the commit.
    let out = publish(&sb, &server.url());

    mocks[0].assert();
    let manifest = std::fs::read(sb.repo.join(".twigpine/model-release.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_slice(&manifest).unwrap_or_else(|e| {
        panic!(
            "manifest not rewritten: {e}: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    assert_eq!(manifest["repo"], format!("{OWNER}/m"));
    assert!(sb.repo.join(".twigpine/model-release.sig").is_file());
}
