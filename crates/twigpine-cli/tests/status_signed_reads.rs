//! `twigpine status` reads the current repo's pull requests and issues as the
//! caller, so the owner of a private repo sees them.

use std::process::Command;
use twigpine_core::identity::Keypair;

fn git(dir: &std::path::Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {:?}", out.stderr);
}

/// Run `twigpine status` in a clone of `owner/demo`, with `identity.pem` present
/// only when `signed`.
fn status(node: &str, signed: bool, proxy: Option<&str>) -> String {
    let dir = tempfile::tempdir().unwrap();
    let kp = Keypair::generate();
    if signed {
        std::fs::write(dir.path().join("identity.pem"), kp.to_pem().unwrap()).unwrap();
    }
    git(dir.path(), &["init", "-q"]);
    git(
        dir.path(),
        &[
            "remote",
            "add",
            "origin",
            "twigpine://did:key:z6MkOwner/demo",
        ],
    );
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_twigpine"));
    if let Some(proxy) = proxy {
        cmd.env("http_proxy", proxy)
            .env_remove("no_proxy")
            .env_remove("NO_PROXY");
    }
    let out = cmd
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env_remove("TWIGPINE_ALLOW_INSECURE_HTTP")
        .args(["status", "--node", node, "--dir"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// A node holding a private repo: 404 without a signature, the data with one.
async fn private_repo_node() -> mockito::ServerGuard {
    let mut server = mockito::Server::new_async().await;
    for (path, body) in [
        (
            "/api/v1/repos/z6MkOwner/demo/pulls",
            r#"{"pulls":[{"number":7,"title":"private pull","status":"open"}]}"#,
        ),
        (
            "/api/v1/repos/z6MkOwner/demo/issues",
            r#"{"issues":[{"id":"abcdef123456","title":"private issue","status":"open"}],"next_cursor":null}"#,
        ),
    ] {
        server
            .mock("GET", path)
            .match_query(mockito::Matcher::Any)
            .match_header("signature", mockito::Matcher::Missing)
            .with_status(404)
            .with_body(r#"{"message":"repository not found"}"#)
            .create_async()
            .await;
        server
            .mock("GET", path)
            .match_query(mockito::Matcher::Any)
            .match_header("signature", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .create_async()
            .await;
    }
    server
}

#[tokio::test]
async fn status_shows_a_private_repos_open_work_to_its_reader() {
    let server = private_repo_node().await;
    let out = status(&server.url(), true, None);
    assert!(out.contains("private pull"), "{out}");
    assert!(out.contains("private issue"), "{out}");
}

#[tokio::test]
async fn status_without_an_identity_still_reads_unsigned() {
    let server = private_repo_node().await;
    let out = status(&server.url(), false, None);
    assert!(!out.contains("private pull"), "{out}");
    assert_eq!(out.matches("unavailable (404").count(), 2, "{out}");
}

/// Signing to a plain-http node on another machine is refused, which must not
/// cost the caller the unsigned view of a public repo.
#[tokio::test]
async fn status_reads_a_plain_http_remote_node_unsigned() {
    let server = private_repo_node().await;
    let out = status("http://node.example", true, Some(&server.url()));
    assert_eq!(out.matches("unavailable (404").count(), 2, "{out}");
}
