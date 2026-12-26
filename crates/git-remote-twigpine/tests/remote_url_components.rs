//! The owner and repository in a remote URL become path segments of signed
//! requests, so a URL whose parts are not plain names must be refused before
//! the helper contacts the node.

use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use twigpine_core::identity::Keypair;

/// Run a push against a recording node. Returns the helper's output and one
/// `<signed|unsigned> <path and query>` line per request the node received.
fn push(remote_url: &str) -> (Output, Vec<String>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&seen);
    let mut node = mockito::Server::new();
    let _any = node
        .mock("GET", mockito::Matcher::Any)
        .match_request(move |req| {
            let signed = if req.has_header("signature") {
                "signed"
            } else {
                "unsigned"
            };
            recorder
                .lock()
                .unwrap()
                .push(format!("{signed} {}", req.path_and_query()));
            true
        })
        .with_status(403)
        .create();

    let home = tempfile::tempdir().unwrap();
    let key = home.path().join("identity.pem");
    std::fs::write(&key, Keypair::generate().to_pem().unwrap().as_bytes()).unwrap();

    let mut helper = Command::new(env!("CARGO_BIN_EXE_git-remote-twigpine"))
        .args(["origin", remote_url])
        .current_dir(home.path())
        .env_remove("GITLAWB_KEY")
        .env_remove("GITLAWB_NODE")
        .env_remove("TWIGPINE_LOG")
        .env("HOME", home.path())
        .env("TWIGPINE_KEY", &key)
        .env("TWIGPINE_NODE", node.url())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A helper that refuses the URL may exit before reading this.
    let _ = helper
        .stdin
        .take()
        .unwrap()
        .write_all(b"connect git-receive-pack\n\n");
    let output = helper.wait_with_output().unwrap();
    let requests = seen.lock().unwrap().clone();
    (output, requests)
}

#[test]
fn unsafe_remote_url_parts_send_no_request() {
    let mut reached = Vec::new();
    for url in [
        // Owner carrying extra path structure.
        "twigpine://did:key:zOwner/../../api/v1/repo",
        "twigpine://did:key:zOwner/extra/repo",
        "twigpine://did:key:../repo",
        "twigpine://did:key:%2e%2e/repo",
        "twigpine://did:key:zOwner?x=/repo",
        "twigpine://did:key:zOwner#/repo",
        "twigpine://did:key:zOwner\\..\\other/repo",
        "twigpine://did:key:/repo",
        "twigpine:///repo",
        // Repository carrying a dot segment, a delimiter or an escape.
        "twigpine://did:key:zOwner/..",
        "twigpine://did:key:zOwner/.",
        "twigpine://did:key:zOwner/%2e%2e",
        "twigpine://did:key:zOwner/..\\other",
        "twigpine://did:key:zOwner/repo?x=",
        "twigpine://did:key:zOwner/repo#",
        "twigpine://did:key:zOwner/a%2fb",
        "twigpine://did:key:zOwner/re\tpo",
        "twigpine://did:key:zOwner/",
        "twigpine://did:key:zOwner/.git",
        // The spelling from before the rename takes the same path.
        "gitlawb://did:key:zOwner/..",
    ] {
        let (output, requests) = push(url);
        for request in requests {
            reached.push(format!("{url:?} -> {request}"));
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.success() || !stderr.contains("in remote URL") {
            reached.push(format!("{url:?} was not refused: {stderr}"));
        }
    }
    assert!(
        reached.is_empty(),
        "unsafe remote URLs got through:\n{}",
        reached.join("\n")
    );
}

/// The control for the test above: the same harness does see a signed request
/// for ordinary names, at exactly the path the URL names.
#[test]
fn ordinary_remote_urls_reach_the_named_repository() {
    for (url, path) in [
        ("twigpine://did:key:zOwner/repo", "/zOwner/repo"),
        ("gitlawb://did:key:zOwner/repo.git", "/zOwner/repo.git"),
        ("twigpine://zOwner/foo.git.git", "/zOwner/foo.git.git"),
        (
            "twigpine://did:web:example.com/a-b_c.d",
            "/example.com/a-b_c.d",
        ),
    ] {
        let (_, requests) = push(url);
        assert_eq!(
            requests,
            [format!("signed {path}/info/refs?service=git-receive-pack")],
            "{url}"
        );
    }
}

/// A remote URL can come from a repository's `.gitmodules`, so the refusal must
/// not replay its control characters to the terminal.
#[test]
fn refusal_escapes_the_rejected_part() {
    let (output, requests) = push("twigpine://did:key:zOwner/a\u{1b}[31m\u{202e}b");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(requests.is_empty(), "{requests:?}");
    assert!(stderr.contains("in remote URL"), "{stderr}");
    assert!(
        !stderr.contains('\u{1b}') && !stderr.contains('\u{202e}'),
        "{stderr:?}"
    );
}
