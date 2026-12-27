//! A node answers `GET /api/v1/repos` with one page and the full count in
//! `X-Total-Count`. The CLI must not present that page as the whole list.

use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::process::Command;
use twigpine_core::identity::Keypair;

fn rows(range: std::ops::Range<usize>) -> String {
    let rows: Vec<Value> = range
        .map(|n| json!({"id": format!("id-{n}"), "name": format!("repo-{n}"), "is_public": true}))
        .collect();
    json!(rows).to_string()
}

async fn twigpine(args: &[&str]) -> (bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_twigpine"))
        .args(args)
        .output()
        .await
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

/// Runs `repo list` against a node whose first page is rows 0..200 of `total`,
/// with `second` as the answer to the next page.
async fn repo_list(total: &str, second: (usize, String)) -> (bool, String) {
    let dir = TempDir::new().unwrap();
    let keypair = Keypair::generate();
    std::fs::write(dir.path().join("identity.pem"), keypair.to_pem().unwrap()).unwrap();
    let base = format!("/api/v1/repos?owner={}", keypair.did().method_id());
    let mut server = mockito::Server::new_async().await;
    let _first = server
        .mock("GET", base.as_str())
        .with_header("X-Total-Count", total)
        .with_body(rows(0..200))
        .create_async()
        .await;
    let _second = server
        .mock("GET", format!("{base}&limit=200&offset=200").as_str())
        .match_header("signature", mockito::Matcher::Any)
        .with_status(second.0)
        .with_header("X-Total-Count", total)
        .with_body(second.1)
        .create_async()
        .await;
    twigpine(&[
        "repo",
        "list",
        "--node",
        &server.url(),
        "--dir",
        dir.path().to_str().unwrap(),
    ])
    .await
}

#[tokio::test]
async fn repo_list_reads_every_page_once() {
    // Row 199 repeats, as it does when a push reorders the list between pages.
    let (ok, out) = repo_list("203", (200, rows(199..203))).await;
    assert!(ok, "{out}");
    for n in [0, 199, 200, 202] {
        let line = format!("  repo-{n} ");
        assert_eq!(out.matches(&line).count(), 1, "repo-{n} in {out}");
    }
}

#[tokio::test]
async fn repo_list_fails_when_a_later_page_is_refused() {
    let body = json!({"message": "rate limit exceeded"}).to_string();
    let (ok, out) = repo_list("203", (429, body)).await;
    assert!(!ok, "a partial list must not look complete: {out}");
    assert!(out.contains("429"), "{out}");
    assert!(!out.contains("repo-0 "), "{out}");
}

#[tokio::test]
async fn repo_list_stops_when_the_count_overstates() {
    let (ok, out) = repo_list("999999", (200, "[]".to_string())).await;
    assert!(ok, "{out}");
    assert!(out.contains("repo-199 "), "{out}");
}

#[tokio::test]
async fn repo_list_keeps_the_last_count_when_a_later_page_omits_it() {
    // A page without X-Total-Count must not read as "nothing left": the count
    // from the previous page still says there are 600 rows, so the CLI must
    // fetch the third page instead of returning the first 400 as the whole list.
    let dir = TempDir::new().unwrap();
    let keypair = Keypair::generate();
    std::fs::write(dir.path().join("identity.pem"), keypair.to_pem().unwrap()).unwrap();
    let base = format!("/api/v1/repos?owner={}", keypair.did().method_id());
    let mut server = mockito::Server::new_async().await;
    let _first = server
        .mock("GET", base.as_str())
        .with_header("X-Total-Count", "600")
        .with_body(rows(0..200))
        .create_async()
        .await;
    let _second = server
        .mock("GET", format!("{base}&limit=200&offset=200").as_str())
        .match_header("signature", mockito::Matcher::Any)
        .with_body(rows(200..400))
        .create_async()
        .await;
    let _third = server
        .mock("GET", format!("{base}&limit=200&offset=400").as_str())
        .match_header("signature", mockito::Matcher::Any)
        .with_header("X-Total-Count", "600")
        .with_body(rows(400..600))
        .create_async()
        .await;
    let (ok, out) = twigpine(&[
        "repo",
        "list",
        "--node",
        &server.url(),
        "--dir",
        dir.path().to_str().unwrap(),
    ])
    .await;
    assert!(ok, "{out}");
    for n in [0, 199, 200, 399, 400, 599] {
        assert!(
            out.contains(&format!("  repo-{n} ")),
            "repo-{n} missing from {out}"
        );
    }
}

#[tokio::test]
async fn node_status_counts_repos_beyond_the_first_page() {
    let mut server = mockito::Server::new_async().await;
    let _info = server
        .mock("GET", "/")
        .with_body(json!({"did": "did:key:zNode"}).to_string())
        .create_async()
        .await;
    let _repos = server
        .mock("GET", "/api/v1/repos")
        .with_header("X-Total-Count", "3400")
        .with_body(rows(0..200))
        .create_async()
        .await;
    let dir = TempDir::new().unwrap();
    let (ok, out) = twigpine(&[
        "node",
        "status",
        "--node",
        &server.url(),
        "--dir",
        dir.path().to_str().unwrap(),
    ])
    .await;
    assert!(ok, "{out}");
    assert!(out.contains("Count:    3400 repos"), "{out}");
    assert!(out.contains("and 3395 more"), "{out}");
}
