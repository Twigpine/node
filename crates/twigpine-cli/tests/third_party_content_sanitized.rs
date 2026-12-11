//! Text another user wrote must not reach the reader's terminal as control
//! sequences (#303).
//!
//! Issue titles and bodies, pull request text, review and comment bodies,
//! diffs and profile fields are authored by any registered user of a public
//! node and stored as sent. Each test here runs the real `twigpine` binary
//! against a mock node that plants ANSI/OSC escapes, a bare carriage return,
//! a C1 CSI and a right-to-left override in every string it returns, and
//! asserts that none of them reaches the output while the visible text does.
//!
//! The clean-input tests pin the layout these commands printed before the
//! sanitizer went in, so the fix cannot change what an ordinary user sees,
//! CRLF line endings in a diff included.

use serde_json::{json, Value};
use std::process::Stdio;
use tempfile::TempDir;
use tokio::process::Command;
use twigpine_core::sanitize::is_bidi_format;

/// Appended to every planted string: an OSC title rewrite ended by BEL, an
/// erase-line CSI, a bare CR that would overwrite the line, a C1 CSI, and a
/// right-to-left override.
const HOSTILE: &str = "\u{1b}]0;pwned\u{7}\u{1b}[2K\r\u{9b}31m\u{202e}evil";

/// A one-line field that tries to forge the next line of the layout.
const FORGED_STATUS: &str = "\n  Status:  merged";

fn bad(marker: &str) -> String {
    format!("{marker}{HOSTILE}")
}

/// For a field the CLI cuts to a few characters (a timestamp): the controls
/// come first, so a missing sanitizer leaves them inside the cut, and they
/// strip to nothing, so the marker still fits once they are gone.
fn bad_lead(marker: &str) -> String {
    format!("\u{1b}\u{9b}\u{202e}{marker}{HOSTILE}")
}

fn bad_multiline(marker: &str) -> String {
    format!("{marker}{HOSTILE}\nsecond line\twith tab")
}

struct Run {
    ok: bool,
    stdout: String,
    stderr: String,
}

async fn identity() -> TempDir {
    let dir = TempDir::new().unwrap();
    let kp = twigpine_core::identity::Keypair::generate();
    std::fs::write(dir.path().join("identity.pem"), kp.to_pem().unwrap()).unwrap();
    dir
}

/// The owner segment `twigpine pr` derives from the identity in `dir`.
async fn owner_short(dir: &TempDir) -> String {
    let pem = tokio::fs::read_to_string(dir.path().join("identity.pem"))
        .await
        .unwrap();
    let did = twigpine_core::identity::Keypair::from_pem(&pem)
        .unwrap()
        .did()
        .to_string();
    did.rsplit(':').next().unwrap().to_string()
}

async fn twigpine(args: &[&str], home: &TempDir) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_twigpine"))
        .args(args)
        .current_dir(home.path())
        .env("HOME", home.path())
        .env("NO_COLOR", "1")
        .env_remove("TWIGPINE_NODE")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .expect("failed to spawn twigpine");
    Run {
        ok: out.status.success(),
        stdout: String::from_utf8(out.stdout).expect("stdout is not UTF-8"),
        stderr: String::from_utf8(out.stderr).expect("stderr is not UTF-8"),
    }
}

async fn serve(server: &mut mockito::ServerGuard, method: &str, path: &str, body: Value) {
    server
        .mock(method, path)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body.to_string())
        .create_async()
        .await;
}

/// No control character other than `\n`, `\t` and a CRLF pair, and no bidi
/// reordering character, may reach the terminal.
fn assert_terminal_safe(what: &str, text: &str) {
    let chars: Vec<char> = text.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        let allowed = match c {
            '\n' | '\t' => true,
            '\r' => chars.get(i + 1) == Some(&'\n'),
            _ => !c.is_control() && !is_bidi_format(c),
        };
        assert!(
            allowed,
            "{what}: U+{:04X} reached the terminal unsanitized:\n{text:?}",
            c as u32
        );
    }
}

fn assert_shows(what: &str, text: &str, markers: &[&str]) {
    for m in markers {
        assert!(
            text.contains(m),
            "{what}: the visible text {m:?} is missing:\n{text:?}"
        );
    }
}

fn assert_no_forged_line(what: &str, text: &str) {
    assert!(
        !text
            .lines()
            .any(|l| l.trim_start().starts_with("Status:  merged")),
        "{what}: a newline in a one-line field forged a layout line:\n{text}"
    );
}

#[tokio::test]
async fn terminal_agent_list_sanitizes_model_and_capabilities() {
    let dir = TempDir::new().unwrap();
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "GET",
        "/api/v1/agents",
        json!({ "agents": [{
            "did": "did:key:agent",
            "model": bad("list-model"),
            "capabilities": [bad("code:review"), "git:push"],
        }]}),
    )
    .await;

    let r = twigpine(&["agent", "list", "--node", &node.url()], &dir).await;
    assert!(r.ok, "agent list failed: {}", r.stderr);
    assert_terminal_safe("agent list", &r.stdout);
    assert_shows(
        "agent list",
        &r.stdout,
        &["list-model", "code:review", "git:push"],
    );
}

#[tokio::test]
async fn terminal_agent_show_sanitizes_model_and_capabilities() {
    let dir = TempDir::new().unwrap();
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "GET",
        "/api/v1/agents/agent",
        json!({
            "did": "did:key:agent",
            "model": bad("show-model"),
            "capabilities": [bad("code:review"), "git:push"],
        }),
    )
    .await;

    let r = twigpine(&["agent", "show", "agent", "--node", &node.url()], &dir).await;
    assert!(r.ok, "agent show failed: {}", r.stderr);
    assert_terminal_safe("agent show", &r.stdout);
    assert_shows(
        "agent show",
        &r.stdout,
        &["show-model", "code:review", "git:push"],
    );
}

#[tokio::test]
async fn terminal_bounty_list_sanitizes_title() {
    let dir = TempDir::new().unwrap();
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "GET",
        "/api/v1/bounties",
        json!({ "bounties": [{
            "id": "abc",
            "title": format!("{}{FORGED_STATUS}", bad("list-title")),
            "status": "open",
            "amount": 21,
        }]}),
    )
    .await;

    let r = twigpine(&["bounty", "list", "--node", &node.url()], &dir).await;
    assert!(r.ok, "bounty list failed: {}", r.stderr);
    assert_terminal_safe("bounty list", &r.stdout);
    assert_shows("bounty list", &r.stdout, &["list-title"]);
    assert_no_forged_line("bounty list", &r.stdout);
}

#[tokio::test]
async fn terminal_bounty_show_sanitizes_output_without_breaking_json() {
    let dir = TempDir::new().unwrap();
    let mut node = mockito::Server::new_async().await;
    let description = format!("first line\nsecond line {}", "a".repeat(250));
    serve(
        &mut node,
        "GET",
        "/api/v1/bounties/abc",
        json!({
            "id": "abc",
            "title": "fix \u{202e}weird \u{200d}text",
            "description": format!("\u{202e}{description}"),
            "amount": 21,
        }),
    )
    .await;

    let r = twigpine(&["bounty", "show", "abc", "--node", &node.url()], &dir).await;
    assert!(r.ok, "bounty show failed: {}", r.stderr);
    assert_terminal_safe("bounty show", &r.stdout);
    assert_eq!(
        serde_json::from_str::<Value>(&r.stdout).unwrap(),
        json!({
            "id": "abc",
            "title": "fix weird \u{200d}text",
            "description": description,
            "amount": 21,
        })
    );
}

#[tokio::test]
async fn issue_create_sanitizes_the_node_returned_id() {
    let dir = identity().await;
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "POST",
        "/api/v1/repos/own/repo/issues",
        json!({ "id": bad("ISSUEID1") }),
    )
    .await;
    let d = dir.path().to_str().unwrap();
    let r = twigpine(
        &[
            "issue",
            "create",
            "own/repo",
            "--title",
            "t",
            "--node",
            &node.url(),
            "--dir",
            d,
        ],
        &dir,
    )
    .await;
    assert!(r.ok, "issue create failed: {}", r.stderr);
    assert_terminal_safe("issue create", &r.stdout);
    assert_shows("issue create", &r.stdout, &["ISSUEID1"]);
}

#[tokio::test]
async fn issue_list_sanitizes_every_field() {
    let dir = identity().await;
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "GET",
        "/api/v1/repos/own/repo/issues?limit=200",
        json!({ "issues": [{
            "id": bad("LSTID1"),
            "title": format!("{}{FORGED_STATUS}", bad("LISTTITLE")),
            "status": "open",
            "created_at": bad_lead("2026-01-02"),
        }]}),
    )
    .await;
    let d = dir.path().to_str().unwrap();
    let r = twigpine(
        &[
            "issue",
            "list",
            "own/repo",
            "--node",
            &node.url(),
            "--dir",
            d,
        ],
        &dir,
    )
    .await;
    assert!(r.ok, "issue list failed: {}", r.stderr);
    assert_terminal_safe("issue list", &r.stdout);
    assert_shows(
        "issue list",
        &r.stdout,
        &["LSTID1", "LISTTITLE", "2026-01-02"],
    );
    assert_no_forged_line("issue list", &r.stdout);
}

#[tokio::test]
async fn issue_show_sanitizes_every_field() {
    let dir = identity().await;
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "GET",
        "/api/v1/repos/own/repo/issues/abc",
        json!({
            "title": format!("{}{FORGED_STATUS}", bad("SHOWTITLE")),
            "status": bad("SHOWSTATUS"),
            "author": bad("SHOWAUTHOR"),
            "created_at": bad("SHOWCREATED"),
            "body": bad_multiline("SHOWBODY"),
        }),
    )
    .await;
    let d = dir.path().to_str().unwrap();
    let r = twigpine(
        &[
            "issue",
            "show",
            "own/repo",
            "abc",
            "--node",
            &node.url(),
            "--dir",
            d,
        ],
        &dir,
    )
    .await;
    assert!(r.ok, "issue show failed: {}", r.stderr);
    assert_terminal_safe("issue show", &r.stdout);
    assert_shows(
        "issue show",
        &r.stdout,
        &[
            "SHOWTITLE",
            "SHOWSTATUS",
            "SHOWAUTHOR",
            "SHOWCREATED",
            "SHOWBODY",
            "second line\twith tab",
        ],
    );
    assert_no_forged_line("issue show", &r.stdout);
}

#[tokio::test]
async fn issue_comments_sanitizes_every_field() {
    let dir = identity().await;
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "GET",
        "/api/v1/repos/own/repo/issues/abc/comments",
        json!({ "comments": [{
            "author_did": format!("did:key:{}", bad("ICAUTH")),
            "body": bad_multiline("ICBODY"),
            "created_at": bad_lead("2026-03-04"),
        }]}),
    )
    .await;
    let d = dir.path().to_str().unwrap();
    let r = twigpine(
        &[
            "issue",
            "comments",
            "own/repo",
            "abc",
            "--node",
            &node.url(),
            "--dir",
            d,
        ],
        &dir,
    )
    .await;
    assert!(r.ok, "issue comments failed: {}", r.stderr);
    assert_terminal_safe("issue comments", &r.stdout);
    assert_shows(
        "issue comments",
        &r.stdout,
        &["ICAUTH", "ICBODY", "2026-03-04"],
    );
}

#[tokio::test]
async fn pr_list_sanitizes_every_field() {
    let dir = identity().await;
    let owner = owner_short(&dir).await;
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "GET",
        &format!("/api/v1/repos/{owner}/repo/pulls"),
        json!({ "pulls": [{
            "number": 1,
            "title": format!("{}{FORGED_STATUS}", bad("PLTITLE")),
            "status": "open",
            "source_branch": bad("PLSRC"),
            "target_branch": bad("PLDST"),
            "author_did": format!("did:key:{}", bad("PLAUTH")),
        }]}),
    )
    .await;
    let d = dir.path().to_str().unwrap();
    let r = twigpine(
        &["pr", "list", "repo", "--node", &node.url(), "--dir", d],
        &dir,
    )
    .await;
    assert!(r.ok, "pr list failed: {}", r.stderr);
    assert_terminal_safe("pr list", &r.stdout);
    assert_shows(
        "pr list",
        &r.stdout,
        &["PLTITLE", "PLSRC", "PLDST", "PLAUTH"],
    );
    assert_no_forged_line("pr list", &r.stdout);
}

#[tokio::test]
async fn pr_view_sanitizes_header_reviews_and_comments() {
    let dir = identity().await;
    let owner = owner_short(&dir).await;
    let mut node = mockito::Server::new_async().await;
    let base = format!("/api/v1/repos/{owner}/repo/pulls/1");
    serve(
        &mut node,
        "GET",
        &base,
        json!({
            "title": format!("{}{FORGED_STATUS}", bad("PVTITLE")),
            "status": bad("PVSTATUS"),
            "source_branch": bad("PVSRC"),
            "target_branch": bad("PVDST"),
            "author_did": bad("PVAUTHOR"),
            "body": bad_multiline("PVBODY"),
        }),
    )
    .await;
    serve(
        &mut node,
        "GET",
        &format!("{base}/reviews"),
        json!({ "reviews": [{
            "reviewer_did": format!("did:key:{}", bad("PVREV")),
            "status": bad("PVRSTATUS"),
            "body": bad_multiline("PVRBODY"),
        }]}),
    )
    .await;
    serve(
        &mut node,
        "GET",
        &format!("{base}/comments"),
        json!({ "comments": [{
            "author_did": format!("did:key:{}", bad("PVCAUTH")),
            "body": bad_multiline("PVCBODY"),
            "created_at": bad_lead("2026-05-06"),
        }]}),
    )
    .await;
    let d = dir.path().to_str().unwrap();
    let r = twigpine(
        &["pr", "view", "repo", "1", "--node", &node.url(), "--dir", d],
        &dir,
    )
    .await;
    assert!(r.ok, "pr view failed: {}", r.stderr);
    assert_terminal_safe("pr view", &r.stdout);
    assert_shows(
        "pr view",
        &r.stdout,
        &[
            "PVTITLE",
            "PVSTATUS",
            "PVSRC",
            "PVDST",
            "PVAUTHOR",
            "PVBODY",
            "PVREV",
            "PVRSTATUS",
            "PVRBODY",
            "PVCAUTH",
            "PVCBODY",
            "2026-05-06",
        ],
    );
    assert_no_forged_line("pr view", &r.stdout);
}

#[tokio::test]
async fn pr_diff_sanitizes_the_diff() {
    let dir = identity().await;
    let owner = owner_short(&dir).await;
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "GET",
        &format!("/api/v1/repos/{owner}/repo/pulls/1/diff"),
        json!({ "diff": format!("+{}\n-removed\tline", bad("DIFFADD")) }),
    )
    .await;
    let d = dir.path().to_str().unwrap();
    let r = twigpine(
        &["pr", "diff", "repo", "1", "--node", &node.url(), "--dir", d],
        &dir,
    )
    .await;
    assert!(r.ok, "pr diff failed: {}", r.stderr);
    assert_terminal_safe("pr diff", &r.stdout);
    assert_shows("pr diff", &r.stdout, &["+DIFFADD", "\n-removed\tline"]);
}

#[tokio::test]
async fn pr_comments_sanitizes_every_field() {
    let dir = identity().await;
    let owner = owner_short(&dir).await;
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "GET",
        &format!("/api/v1/repos/{owner}/repo/pulls/1/comments"),
        json!({ "comments": [{
            "author_did": format!("did:key:{}", bad("PCAUTH")),
            "body": bad_multiline("PCBODY"),
            "created_at": bad_lead("2026-07-08"),
        }]}),
    )
    .await;
    let d = dir.path().to_str().unwrap();
    let r = twigpine(
        &[
            "pr",
            "comments",
            "repo",
            "1",
            "--node",
            &node.url(),
            "--dir",
            d,
        ],
        &dir,
    )
    .await;
    assert!(r.ok, "pr comments failed: {}", r.stderr);
    assert_terminal_safe("pr comments", &r.stdout);
    assert_shows(
        "pr comments",
        &r.stdout,
        &["PCAUTH", "PCBODY", "2026-07-08"],
    );
}

#[tokio::test]
async fn pr_merge_sanitizes_the_merge_sha() {
    let dir = identity().await;
    let owner = owner_short(&dir).await;
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "POST",
        &format!("/api/v1/repos/{owner}/repo/pulls/1/merge"),
        json!({ "merge_sha": bad("SHAMK1") }),
    )
    .await;
    let d = dir.path().to_str().unwrap();
    let r = twigpine(
        &[
            "pr",
            "merge",
            "repo",
            "1",
            "--node",
            &node.url(),
            "--dir",
            d,
        ],
        &dir,
    )
    .await;
    assert!(r.ok, "pr merge failed: {}", r.stderr);
    assert_terminal_safe("pr merge", &r.stdout);
    assert_shows("pr merge", &r.stdout, &["SHAMK1"]);
}

fn hostile_profile() -> Value {
    json!({
        "did": bad("PGDID"),
        "display_name": format!("{}{FORGED_STATUS}", bad("PGNAME")),
        "bio": bad_multiline("PGBIO"),
        "avatar_url": bad("PGAVATAR"),
        "website": bad("PGSITE"),
        "socials": {
            "twitter": bad("PGTW"),
            "github": bad("PGGH"),
            "farcaster": bad("PGFC"),
            "telegram": bad("PGTG"),
        },
        "profile_cid": bad("PGCID"),
        "updated_at": bad("PGUPDATED"),
    })
}

#[tokio::test]
async fn profile_get_sanitizes_every_field() {
    let home = TempDir::new().unwrap();
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "GET",
        "/api/v1/agents/zAgent/profile",
        hostile_profile(),
    )
    .await;
    let r = twigpine(&["profile", "get", "zAgent", "--node", &node.url()], &home).await;
    assert!(r.ok, "profile get failed: {}", r.stderr);
    assert_terminal_safe("profile get", &r.stdout);
    assert_shows(
        "profile get",
        &r.stdout,
        &[
            "PGDID",
            "PGNAME",
            "PGBIO",
            "PGAVATAR",
            "PGSITE",
            "PGTW",
            "PGGH",
            "PGFC",
            "PGTG",
            "PGCID",
            "PGUPDATED",
        ],
    );
    assert_no_forged_line("profile get", &r.stdout);
}

#[tokio::test]
async fn profile_set_sanitizes_the_echoed_profile() {
    let dir = identity().await;
    let mut node = mockito::Server::new_async().await;
    serve(&mut node, "PUT", "/api/v1/profile", hostile_profile()).await;
    let d = dir.path().to_str().unwrap();
    let r = twigpine(
        &[
            "profile",
            "set",
            "--name",
            "n",
            "--node",
            &node.url(),
            "--dir",
            d,
        ],
        &dir,
    )
    .await;
    assert!(r.ok, "profile set failed: {}", r.stderr);
    assert_terminal_safe("profile set", &r.stdout);
    assert_shows(
        "profile set",
        &r.stdout,
        &["PGNAME", "PGBIO", "PGAVATAR", "PGCID"],
    );
}

async fn serve_failure(node: &mut mockito::ServerGuard, path: &str, marker: &str) {
    node.mock("GET", path)
        .with_status(500)
        .with_header("content-type", "application/json")
        .with_body(json!({ "message": bad(marker) }).to_string())
        .create_async()
        .await;
}

#[tokio::test]
async fn profile_get_failure_message_is_sanitized() {
    let home = TempDir::new().unwrap();
    let mut node = mockito::Server::new_async().await;
    serve_failure(&mut node, "/api/v1/agents/zAgent/profile", "PGERR").await;
    let r = twigpine(&["profile", "get", "zAgent", "--node", &node.url()], &home).await;
    assert!(!r.ok, "a 500 must fail the command");
    assert_terminal_safe("profile get failure", &r.stderr);
    assert_shows("profile get failure", &r.stderr, &["PGERR"]);
}

#[tokio::test]
async fn profile_export_failure_message_is_sanitized() {
    let dir = identity().await;
    let owner = owner_short(&dir).await;
    let mut node = mockito::Server::new_async().await;
    serve_failure(
        &mut node,
        &format!("/api/v1/agents/{owner}/profile"),
        "PXERR",
    )
    .await;
    let d = dir.path().to_str().unwrap();
    let r = twigpine(
        &["profile", "export", "--node", &node.url(), "--dir", d],
        &dir,
    )
    .await;
    assert!(!r.ok, "a 500 must fail the command");
    assert_terminal_safe("profile export failure", &r.stderr);
    assert_shows("profile export failure", &r.stderr, &["PXERR"]);
}

// Clean input: the layout and placeholders these commands printed before the
// sanitizer went in must not change.

#[tokio::test]
async fn clean_issue_output_is_unchanged() {
    let dir = identity().await;
    let d = dir.path().to_str().unwrap();
    let mut node = mockito::Server::new_async().await;
    serve(&mut node, "GET", "/api/v1/repos/own/repo/issues?limit=200", json!({ "issues": [
        { "id": "0123456789ab", "title": "Fix the thing", "status": "open", "created_at": "2026-01-02T03:04:05Z" },
        { "id": "ffff", "status": "closed" },
    ]}))
    .await;
    serve(
        &mut node,
        "GET",
        "/api/v1/repos/own/repo/issues/abc",
        json!({
            "title": "Fix the thing", "status": "open", "author": "did:key:zA",
            "created_at": "2026-01-02", "body": "line one\r\nline two\n\tindented",
        }),
    )
    .await;
    serve(&mut node, "GET", "/api/v1/repos/own/repo/issues/abc/comments", json!({ "comments": [
        { "author_did": "did:key:z6MkAuthorKey", "body": "looks good", "created_at": "2026-01-02T00:00:00Z" },
    ]}))
    .await;
    serve(
        &mut node,
        "GET",
        "/api/v1/repos/own/repo/issues/missing",
        json!({}),
    )
    .await;

    let url = node.url();
    let list = twigpine(
        &["issue", "list", "own/repo", "--node", &url, "--dir", d],
        &dir,
    )
    .await;
    assert_eq!(
        list.stdout,
        "Issues for own/repo\n\n  ○ 01234567  2026-01-02  Fix the thing\n  ✗ ffff  ?  (no title)\n"
    );
    let show = twigpine(
        &[
            "issue", "show", "own/repo", "abc", "--node", &url, "--dir", d,
        ],
        &dir,
    )
    .await;
    assert_eq!(
        show.stdout,
        "Issue: abc\n  Title:   Fix the thing\n  Status:  open\n  Author:  did:key:zA\n  Created: 2026-01-02\n\nline one\r\nline two\n\tindented\n"
    );
    let empty = twigpine(
        &[
            "issue", "show", "own/repo", "missing", "--node", &url, "--dir", d,
        ],
        &dir,
    )
    .await;
    assert_eq!(
        empty.stdout,
        "Issue: missing\n  Title:   (no title)\n  Status:  ?\n  Author:  unknown\n  Created: ?\n"
    );
    let comments = twigpine(
        &[
            "issue", "comments", "own/repo", "abc", "--node", &url, "--dir", d,
        ],
        &dir,
    )
    .await;
    assert_eq!(
        comments.stdout,
        "Comments on issue abc (1 total)\n\n  · z6MkAuth (2026-01-02)\n    looks good\n\n"
    );
}

#[tokio::test]
async fn clean_pr_output_is_unchanged() {
    let dir = identity().await;
    let d = dir.path().to_str().unwrap();
    let owner = owner_short(&dir).await;
    let base = format!("/api/v1/repos/{owner}/repo/pulls");
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "GET",
        &base,
        json!({ "pulls": [{
            "number": 7, "title": "Add X", "status": "merged", "source_branch": "feat",
            "target_branch": "main", "author_did": "did:key:z6MkAuthorKey",
        }]}),
    )
    .await;
    serve(
        &mut node,
        "GET",
        &format!("{base}/7"),
        json!({
            "title": "Add X", "status": "open", "source_branch": "feat", "target_branch": "main",
            "author_did": "did:key:zA", "body": "Why:\r\n\tbecause",
        }),
    )
    .await;
    serve(
        &mut node,
        "GET",
        &format!("{base}/7/reviews"),
        json!({ "reviews": [
            { "reviewer_did": "did:key:z6MkReviewer", "status": "approved", "body": "ship it" },
        ]}),
    )
    .await;
    serve(&mut node, "GET", &format!("{base}/7/comments"), json!({ "comments": [
        { "author_did": "did:key:z6MkAuthorKey", "body": "nit", "created_at": "2026-02-03T00:00:00Z" },
    ]}))
    .await;
    node.mock("POST", format!("{base}/7/merge").as_str())
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"merge_sha":"abc123def456789"}"#)
        .create_async()
        .await;

    let url = node.url();
    let list = twigpine(&["pr", "list", "repo", "--node", &url, "--dir", d], &dir).await;
    assert_eq!(
        list.stdout,
        "Pull requests for repo (1 total)\n\n  ✓ #7  Add X\n     feat → main  by z6MkAuth\n\n"
    );
    let view = twigpine(
        &["pr", "view", "repo", "7", "--node", &url, "--dir", d],
        &dir,
    )
    .await;
    assert_eq!(
        view.stdout,
        "PR #7: Add X\n  Status: open\n  Branch: feat → main\n  Author: did:key:zA\n\nWhy:\r\n\tbecause\n\nReviews (1):\n  ✓ z6MkRevi: approved\n    ship it\n\nComments (1):\n  · z6MkAuth (2026-02-03)\n    nit\n"
    );
    let comments = twigpine(
        &["pr", "comments", "repo", "7", "--node", &url, "--dir", d],
        &dir,
    )
    .await;
    assert_eq!(
        comments.stdout,
        "Comments on PR #7 (1 total)\n\n  · z6MkAuth (2026-02-03)\n    nit\n\n"
    );
    let merge = twigpine(
        &["pr", "merge", "repo", "7", "--node", &url, "--dir", d],
        &dir,
    )
    .await;
    assert_eq!(
        merge.stdout,
        "✓ Merged PR #7\n  Merge commit: abc123def456\n"
    );
}

#[tokio::test]
async fn clean_profile_output_is_unchanged() {
    let home = TempDir::new().unwrap();
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "GET",
        "/api/v1/agents/zAgent/profile",
        json!({
            "did": "did:key:zAgent", "display_name": "Ada", "bio": "Builds things",
            "website": "https://ada.example", "socials": { "github": "ada" },
            "updated_at": "2026-04-05",
        }),
    )
    .await;
    serve(&mut node, "GET", "/api/v1/agents/zEmpty/profile", json!({})).await;
    let url = node.url();
    let get = twigpine(&["profile", "get", "zAgent", "--node", &url], &home).await;
    assert_eq!(
        get.stdout,
        "Agent Profile\n  DID:     did:key:zAgent\n  Name:    Ada\n  Bio:     Builds things\n  Website: https://ada.example\n  Socials:\n    GitHub:    ada\n  Updated: 2026-04-05\n"
    );
    let empty = twigpine(&["profile", "get", "zEmpty", "--node", &url], &home).await;
    assert_eq!(
        empty.stdout,
        "Agent Profile\n  DID:     zEmpty\n  Name:    (not set)\n  Bio:     (not set)\n  Updated: unknown\n"
    );
}

#[tokio::test]
async fn clean_crlf_diff_prints_byte_for_byte() {
    let dir = identity().await;
    let d = dir.path().to_str().unwrap();
    let owner = owner_short(&dir).await;
    let mut node = mockito::Server::new_async().await;
    let crlf_diff = "diff --git a/f.txt b/f.txt\r\n--- a/f.txt\r\n+++ b/f.txt\r\n@@ -1 +1 @@\r\n-old\r\n+new\r\n";
    serve(
        &mut node,
        "GET",
        &format!("/api/v1/repos/{owner}/repo/pulls/7/diff"),
        json!({ "diff": crlf_diff }),
    )
    .await;
    let diff = twigpine(
        &["pr", "diff", "repo", "7", "--node", &node.url(), "--dir", d],
        &dir,
    )
    .await;
    assert_eq!(
        diff.stdout,
        format!("{crlf_diff}\n"),
        "a CRLF diff must print byte for byte"
    );
}

#[tokio::test]
async fn remaining_status_sanitizes_node_version_and_open_work() {
    let dir = TempDir::new().unwrap();
    for args in [
        &["init", "-q"][..],
        &["remote", "add", "origin", "gitlawb://did:key:owner/project"][..],
    ] {
        assert!(Command::new("git")
            .args(args)
            .current_dir(dir.path())
            .status()
            .await
            .unwrap()
            .success());
    }
    let mut node = mockito::Server::new_async().await;
    serve(&mut node, "GET", "/", json!({"version": bad("Release")})).await;
    serve(
        &mut node,
        "GET",
        "/api/v1/repos/owner/project/pulls",
        json!({"pulls": [{"number": 42, "status": "open", "title": bad("Open PR")}]}),
    )
    .await;
    serve(
        &mut node,
        "GET",
        "/api/v1/repos/owner/project/issues?limit=200",
        json!({"issues": [{"id": bad_lead("issue-42"), "status": "open", "title": bad("Open issue")}]}),
    )
    .await;

    let result = twigpine(&["status", "--node", &node.url()], &dir).await;
    assert!(result.ok, "{}", result.stderr);
    assert_shows(
        "status",
        &result.stdout,
        &["vRelease", "#42  Open PR", "issue-42  Open issue"],
    );
    assert_terminal_safe("status", &result.stdout);
}

/// A scratch git repo whose `origin` points at `owner/project`, which is where
/// `twigpine status` finds the repo to report on.
async fn status_repo() -> TempDir {
    let dir = TempDir::new().unwrap();
    for args in [
        &["init", "-q"][..],
        &["remote", "add", "origin", "gitlawb://did:key:owner/project"][..],
    ] {
        assert!(Command::new("git")
            .args(args)
            .current_dir(dir.path())
            .status()
            .await
            .unwrap()
            .success());
    }
    dir
}

#[tokio::test]
async fn status_counts_open_issues_across_every_page() {
    let dir = status_repo().await;
    let mut node = mockito::Server::new_async().await;
    serve(&mut node, "GET", "/", json!({"version": "1"})).await;
    serve(
        &mut node,
        "GET",
        "/api/v1/repos/owner/project/pulls",
        json!({"pulls": []}),
    )
    .await;
    serve(
        &mut node,
        "GET",
        "/api/v1/repos/owner/project/issues?limit=200",
        json!({"issues": [
            {"id": "aaaaaaaa", "status": "open", "title": "one"},
            {"id": "bbbbbbbb", "status": "closed", "title": "two"},
            {"id": "cccccccc", "status": "open", "title": "three"},
        ], "next_cursor": "cccccccc"}),
    )
    .await;
    serve(
        &mut node,
        "GET",
        "/api/v1/repos/owner/project/issues?limit=200&after=cccccccc",
        json!({"issues": [
            {"id": "dddddddd", "status": "open", "title": "four"},
            {"id": "eeeeeeee", "status": "open", "title": "five"},
        ], "next_cursor": null}),
    )
    .await;

    let result = twigpine(&["status", "--node", &node.url()], &dir).await;
    assert!(result.ok, "{}", result.stderr);
    assert_shows(
        "status",
        &result.stdout,
        &["issues    4 open", "and 1 more"],
    );
}

#[tokio::test]
async fn status_never_summarizes_a_list_it_could_not_finish() {
    for (first_page, expected) in [
        (
            json!({"issues": [{"id": "aaaaaaaa", "status": "open", "title": "one"}], "next_cursor": 42}),
            "unavailable (invalid pagination cursor)",
        ),
        (
            json!({"issues": [{"id": "aaaaaaaa", "status": "open", "title": "one"}], "next_cursor": "same"}),
            "list truncated (repeated cursor)",
        ),
    ] {
        let dir = status_repo().await;
        let mut node = mockito::Server::new_async().await;
        serve(&mut node, "GET", "/", json!({"version": "1"})).await;
        serve(
            &mut node,
            "GET",
            "/api/v1/repos/owner/project/pulls",
            json!({"pulls": []}),
        )
        .await;
        serve(
            &mut node,
            "GET",
            "/api/v1/repos/owner/project/issues?limit=200",
            first_page,
        )
        .await;
        serve(
            &mut node,
            "GET",
            "/api/v1/repos/owner/project/issues?limit=200&after=same",
            json!({"issues": [], "next_cursor": "same"}),
        )
        .await;

        let result = twigpine(&["status", "--node", &node.url()], &dir).await;
        assert!(result.ok, "{}", result.stderr);
        assert_shows("status", &result.stdout, &[expected]);
        assert!(
            !result.stdout.contains("open\n") && !result.stdout.contains("no open issues"),
            "a partial list must not print a count: {}",
            result.stdout
        );
    }
}

#[tokio::test]
async fn remaining_changelog_sanitizes_each_event_shape() {
    let dir = TempDir::new().unwrap();
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "GET",
        "/api/v1/repos/owner/project/changelog?limit=20",
        json!({"events": [
            {"type": "commit", "timestamp": bad_lead("2026-12-07"), "sha": bad_lead("abcdef01"), "message": bad_multiline("Commit subject")},
            {"type": "pr_merged", "number": 42, "title": bad("Merged title")},
            {"type": bad("Other event")}
        ]}),
    )
    .await;
    let result = twigpine(
        &[
            "changelog",
            "owner/project",
            "--limit",
            "20",
            "--node",
            &node.url(),
        ],
        &dir,
    )
    .await;
    assert!(result.ok, "{}", result.stderr);
    assert_shows(
        "changelog",
        &result.stdout,
        &[
            "2026-12-07",
            "abcdef01  Commit subject",
            "#42  Merged title",
            "Other event",
        ],
    );
    assert_terminal_safe("changelog", &result.stdout);
    assert!(!result.stdout.contains("second line"));
}

#[tokio::test]
async fn remaining_doctor_sanitizes_saved_registration_and_node_metadata() {
    let dir = identity().await;
    let mut node = mockito::Server::new_async().await;
    std::fs::write(
        dir.path().join("ucan.json"),
        json!({"node": bad("Saved node")}).to_string(),
    )
    .unwrap();
    serve(
        &mut node,
        "GET",
        "/",
        json!({
            "version": bad("99.0.0"),
            "did": format!("did:key:{}", bad_lead("node-fixture"))
        }),
    )
    .await;
    let out = Command::new(env!("CARGO_BIN_EXE_twigpine"))
        .args(["doctor", "--dir"])
        .arg(dir.path())
        .env("TWIGPINE_NODE", node.url())
        .env("TWIGPINE_GITHUB_API_URL", node.url())
        .env("TWIGPINE_ICAPTCHA_URL", node.url())
        .env_remove("TWIGPINE_KEY")
        .env("HOME", dir.path())
        .output()
        .await
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_shows(
        "doctor",
        &stdout,
        &[
            "registered with Saved node",
            "v99.0.0",
            "did:key:node-fixture",
            "node is v99.0.0",
        ],
    );
    assert_terminal_safe("doctor", &stdout);
}

#[tokio::test]
async fn remaining_node_dashboard_sanitizes_node_and_repository_fields() {
    let dir = TempDir::new().unwrap();
    let mut node = mockito::Server::new_async().await;
    serve(
        &mut node,
        "GET",
        "/",
        json!({
            "did": bad("Node DID"), "version": bad("Node version"), "network": bad("Node network")
        }),
    )
    .await;
    serve(
        &mut node,
        "GET",
        "/api/v1/p2p/info",
        json!({
            "enabled": true, "peer_id": bad("Peer ID"), "topics": [bad("Topic")]
        }),
    )
    .await;
    serve(
        &mut node,
        "GET",
        "/api/v1/repos",
        json!([
            {"name": bad("Repo name")}
        ]),
    )
    .await;
    serve(&mut node, "GET", "/api/v1/events/ref-updates?limit=5", json!([
        {"repo": bad("Event repo"), "ref": bad("Event ref"), "timestamp": bad_lead("2026-12-07")}
    ])).await;

    let result = twigpine(&["node", "status", "--node", &node.url()], &dir).await;
    assert!(result.ok, "{}", result.stderr);
    assert_shows(
        "node status",
        &result.stdout,
        &[
            "Node DID",
            "Node version",
            "Node network",
            "Peer ID",
            "Topic",
            "Repo name",
            "Event repo",
            "Event ref",
            "2026-12-07",
        ],
    );
    assert_terminal_safe("node status", &result.stdout);
}

#[tokio::test]
async fn remaining_task_json_is_terminal_safe_without_changing_values() {
    let dir = TempDir::new().unwrap();
    let mut node = mockito::Server::new_async().await;
    let task = json!({"id": "task-1", "description": bad_multiline("Task description")});
    serve(&mut node, "GET", "/api/v1/tasks/task-1", task.clone()).await;

    let result = twigpine(&["task", "view", "task-1", "--node", &node.url()], &dir).await;
    assert!(result.ok, "{}", result.stderr);
    assert_terminal_safe("task view", &result.stdout);
    assert_eq!(serde_json::from_str::<Value>(&result.stdout).unwrap(), task);
}
