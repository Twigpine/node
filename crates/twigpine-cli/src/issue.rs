//! `twigpine issue` — issue management commands.

use anyhow::{Context, Result};
use chrono::Utc;
use clap::{Args, Subcommand};
use serde_json::{json, Value};
use std::path::PathBuf;
use uuid::Uuid;

use crate::http::{json_or_denial, path_segment, repo_api_path, NodeClient};
use crate::identity::load_keypair_from_dir;
use crate::repo::resolve_owner_repo_pair;
use twigpine_core::sanitize::{
    strip_terminal_controls as one_line, strip_terminal_controls_multiline as multi_line,
};

fn signed_client(node: &str, dir: Option<&std::path::Path>) -> NodeClient {
    NodeClient::new(node, load_keypair_from_dir(dir).ok())
}

#[derive(Args)]
pub struct IssueArgs {
    #[command(subcommand)]
    pub cmd: IssueCmd,
}

#[derive(Subcommand)]
pub enum IssueCmd {
    /// Create a new issue
    Create {
        /// Repository in <owner>/<repo> or <repo> format
        repo: String,
        /// Issue title
        #[arg(long, short)]
        title: String,
        /// Issue body (optional)
        #[arg(long, short)]
        body: Option<String>,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// List issues for a repository
    List {
        /// Repository in <owner>/<repo> or <repo> format
        repo: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Show a specific issue
    Show {
        /// Repository in <owner>/<repo> or <repo> format
        repo: String,
        /// Issue ID
        id: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Close an issue
    Close {
        /// Repository in <owner>/<repo> or <repo> format
        repo: String,
        /// Issue ID
        id: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Post a comment on an issue
    Comment {
        repo: String,
        id: String,
        #[arg(long, short)]
        body: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// List comments on an issue
    Comments {
        repo: String,
        id: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

pub async fn run(args: IssueArgs) -> Result<()> {
    match args.cmd {
        IssueCmd::Create {
            repo,
            title,
            body,
            node,
            dir,
        } => cmd_create(repo, title, body, node, dir).await,
        IssueCmd::List { repo, node, dir } => cmd_list(repo, node, dir).await,
        IssueCmd::Show {
            repo,
            id,
            node,
            dir,
        } => cmd_show(repo, id, node, dir).await,
        IssueCmd::Close {
            repo,
            id,
            node,
            dir,
        } => cmd_close(repo, id, node, dir).await,
        IssueCmd::Comment {
            repo,
            id,
            body,
            node,
            dir,
        } => cmd_issue_comment(repo, id, body, node, dir).await,
        IssueCmd::Comments {
            repo,
            id,
            node,
            dir,
        } => cmd_issue_comments(repo, id, node, dir).await,
    }
}

async fn cmd_create(
    repo: String,
    title: String,
    body: Option<String>,
    node: String,
    dir: Option<PathBuf>,
) -> Result<()> {
    let (owner, name) = resolve_owner_repo_pair(&repo, dir.as_deref())?;
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    let did = keypair.did().to_string();

    let issue_id = Uuid::new_v4().to_string();
    let payload = json!({
        "id": issue_id,
        "title": title,
        "body": body,
        "author": did,
        "created_at": Utc::now().to_rfc3339(),
        "status": "open",
    });

    let payload_bytes = serde_json::to_vec(&payload)?;
    let signature = keypair.sign_b64(&payload_bytes);

    let signed = json!({
        "payload": payload,
        "signer": did,
        "signature": signature,
    });

    let request_body = serde_json::to_vec(&json!({
        "title": title,
        "body": body,
        "signed_payload": signed,
    }))?;

    let client = NodeClient::new(&node, Some(keypair));
    let path = format!("{}/issues", repo_api_path(&owner, &name)?);
    let resp = client
        .post(&path, &request_body)
        .await
        .context("failed to connect to node")?;
    let result: Value = json_or_denial("create issue", resp).await?;

    let id = one_line(result["id"].as_str().unwrap_or("?"));
    println!("✓ Created issue #{id}");
    println!("  Title:  {title}");
    if let Some(b) = &body {
        println!("  Body:   {b}");
    }
    println!("  Author: {did}");
    Ok(())
}

/// Keep only the fields `issue list` renders. A page can carry megabytes of
/// body text and the walk holds every page in memory, so retaining the full
/// issue objects would multiply the memory cost for data nothing prints.
fn display_row(issue: &Value) -> Value {
    json!({
        "id": issue["id"].clone(),
        "title": issue["title"].clone(),
        "status": issue["status"].clone(),
        "created_at": issue["created_at"].clone(),
    })
}

async fn cmd_list(repo: String, node: String, dir: Option<PathBuf>) -> Result<()> {
    let (owner, name) = resolve_owner_repo_pair(&repo, dir.as_deref())?;

    let client = signed_client(&node, dir.as_deref());
    let base_path = format!("{}/issues", repo_api_path(&owner, &name)?);

    const MAX_PAGES: usize = 100;
    let mut issues = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen_cursors = std::collections::HashSet::new();
    let mut incomplete = false;
    // Sticky: a later page that reports no skips must not clear an earlier
    // omission, or the listing would read as complete when it is not.
    let mut skipped_any = false;

    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        for page_number in 0..MAX_PAGES {
            let path = crate::http::issue_page_path(&base_path, 200, cursor.as_deref());

            let resp = crate::http::read_json(client.get_authed(&path).await?, "issues").await?;

            // A page without an `issues` array is not an empty page: treating
            // it as one would silently truncate the listing at that point.
            // An explicit empty array stays a valid last page.
            let page = resp["issues"]
                .as_array()
                .context("issue list response is missing the 'issues' array")?;
            issues.extend(page.iter().map(display_row));
            skipped_any |= crate::http::skipped_issues(&resp) > 0;

            // A paginated node always sends `next_cursor` (null on the last
            // page). A legacy node omits it, which is fine on the first page
            // but after a cursor a missing key would silently truncate the
            // listing, so only an explicit null may end it there.
            if page_number > 0 {
                anyhow::ensure!(
                    resp.get("next_cursor").is_some(),
                    "continuation page is missing 'next_cursor'; the node may not support issue pagination"
                );
            }

            match crate::http::decode_next_cursor(&resp)? {
                Some(next) => {
                    if !seen_cursors.insert(next.clone()) {
                        anyhow::bail!("issue pagination returned a repeated cursor");
                    }

                    if page_number + 1 == MAX_PAGES {
                        incomplete = true;
                        break;
                    }

                    cursor = Some(next);
                }
                None => break,
            }
        }

        anyhow::Ok(())
    })
    .await
    .context("issue pagination exceeded the 60-second deadline")??;

    if incomplete {
        eprintln!("Warning: issue list is truncated after {MAX_PAGES} pages.");
    }
    if skipped_any {
        eprintln!(
            "Warning: issue list is incomplete: the node skipped one or more issues that exceed the page budget."
        );
    }

    if issues.is_empty() {
        if skipped_any {
            println!("No listable issues for {owner}/{name} (the node skipped one or more oversized issues).");
        } else if incomplete {
            println!("No issues found in the first {MAX_PAGES} pages of {owner}/{name}.");
        } else {
            println!("No issues for {owner}/{name}");
        }
        return Ok(());
    }

    println!("Issues for {owner}/{name}");
    println!();

    for issue in &issues {
        let id = one_line(issue["id"].as_str().unwrap_or("?"));
        let title = one_line(issue["title"].as_str().unwrap_or("(no title)"));
        let status = issue["status"].as_str().unwrap_or("?");
        let created = issue["created_at"].as_str().map(one_line);
        let created = created
            .as_deref()
            .map(|s| crate::text::truncate(s, 10))
            .unwrap_or("?");

        let icon = match status {
            "open" => "○",
            "closed" => "✗",
            _ => "?",
        };

        println!("  {icon} {id:.8}  {created}  {title}");
    }

    Ok(())
}

async fn cmd_show(repo: String, id: String, node: String, dir: Option<PathBuf>) -> Result<()> {
    let (owner, name) = resolve_owner_repo_pair(&repo, dir.as_deref())?;

    let client = signed_client(&node, dir.as_deref());
    let path = format!(
        "{}/issues/{}",
        repo_api_path(&owner, &name)?,
        path_segment(&id)?
    );
    let resp = client
        .get_authed(&path)
        .await
        .context("failed to connect to node")?;
    let issue: Value = json_or_denial("show", resp).await?;

    let title = one_line(issue["title"].as_str().unwrap_or("(no title)"));
    let status = one_line(issue["status"].as_str().unwrap_or("?"));
    let author = one_line(issue["author"].as_str().unwrap_or("unknown"));
    let created = one_line(issue["created_at"].as_str().unwrap_or("?"));
    let body = multi_line(issue["body"].as_str().unwrap_or(""));

    println!("Issue: {id}");
    println!("  Title:   {title}");
    println!("  Status:  {status}");
    println!("  Author:  {author}");
    println!("  Created: {created}");
    if !body.is_empty() {
        println!();
        println!("{body}");
    }
    Ok(())
}

async fn cmd_close(repo: String, id: String, node: String, dir: Option<PathBuf>) -> Result<()> {
    let (owner, name) = resolve_owner_repo_pair(&repo, dir.as_deref())?;
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    let client = NodeClient::new(&node, Some(keypair));

    let body = serde_json::to_vec(&json!({ "status": "closed" }))?;
    let path = format!(
        "{}/issues/{}",
        repo_api_path(&owner, &name)?,
        path_segment(&id)?
    );
    let resp = client
        .post(&format!("{path}/close"), &body)
        .await
        .context("failed to connect to node")?;
    // Parsed only to reject a denial; the success body carries nothing to print.
    json_or_denial::<Value>("close issue", resp).await?;

    println!("✗ Closed issue {id}");
    Ok(())
}

async fn cmd_issue_comment(
    repo: String,
    id: String,
    body: String,
    node: String,
    dir: Option<PathBuf>,
) -> Result<()> {
    let (owner, name) = resolve_owner_repo_pair(&repo, dir.as_deref())?;
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    let client = NodeClient::new(&node, Some(keypair));

    let payload = serde_json::to_vec(&serde_json::json!({ "body": body }))?;
    let resp = client
        .post(
            &format!(
                "{}/issues/{}/comments",
                repo_api_path(&owner, &name)?,
                path_segment(&id)?
            ),
            &payload,
        )
        .await
        .context("failed to connect to node")?;
    json_or_denial::<Value>("comment", resp).await?;

    println!("· Comment posted on issue {id}");
    Ok(())
}

async fn cmd_issue_comments(
    repo: String,
    id: String,
    node: String,
    dir: Option<PathBuf>,
) -> Result<()> {
    let (owner, name) = resolve_owner_repo_pair(&repo, dir.as_deref())?;
    let client = signed_client(&node, dir.as_deref());

    let resp = crate::http::read_json(
        client
            .get_authed(&format!(
                "{}/issues/{}/comments",
                repo_api_path(&owner, &name)?,
                path_segment(&id)?,
            ))
            .await?,
        "issue comments",
    )
    .await?;

    let comments = resp["comments"].as_array().cloned().unwrap_or_default();
    if comments.is_empty() {
        println!("No comments on issue {id}");
        return Ok(());
    }

    println!("Comments on issue {id} ({} total)\n", comments.len());
    for c in &comments {
        let author = one_line(c["author_did"].as_str().unwrap_or("?"));
        let author_short = author
            .split(':')
            .next_back()
            .map(|s| crate::text::truncate(s, 8))
            .unwrap_or("?");
        let cbody = multi_line(c["body"].as_str().unwrap_or(""));
        let created = c["created_at"].as_str().map(one_line);
        let created = created
            .as_deref()
            .map(|s| crate::text::truncate(s, 10))
            .unwrap_or("?");
        println!("  · {author_short} ({created})");
        println!("    {cbody}");
        println!();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write_identity(dir: &TempDir) {
        let kp = twigpine_core::identity::Keypair::generate();
        let pem = kp.to_pem().unwrap();
        std::fs::write(dir.path().join("identity.pem"), pem.as_bytes()).unwrap();
    }

    /// A failed listing must be a command error, never the "No issues" success
    /// path (#426): the node's error body carries no `issues` key.
    #[tokio::test]
    async fn test_cmd_list_http_error_is_command_error() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/issues\?limit=200$".to_string(),
                ),
            )
            .with_status(500)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error":"git_error","message":"unreadable issue object"}"#)
            .create_async()
            .await;

        let err = cmd_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("500"), "status missing from error: {msg}");
        assert!(
            msg.contains("unreadable issue object"),
            "node message missing from error: {msg}"
        );
    }

    /// A non-success status with a non-JSON body must fail too, so body
    /// parsing cannot turn an HTTP failure into an empty listing.
    #[tokio::test]
    async fn test_cmd_list_http_error_non_json_body_is_command_error() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/issues\?limit=200$".to_string(),
                ),
            )
            .with_status(502)
            .with_header("content-type", "text/html")
            .with_body("<html>bad gateway</html>")
            .create_async()
            .await;

        let err = cmd_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("502"),
            "status missing from error: {err:#}"
        );
    }

    #[tokio::test]
    async fn test_cmd_list_empty() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/issues\?limit=200$".to_string(),
                ),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"issues":[]}"#)
            .create_async()
            .await;

        cmd_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_list_with_issues() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/issues\?limit=200$".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"issues":[{"id":"abc-123","title":"Bug report","status":"open","created_at":"2026-03-18T00:00:00Z"}]}"#)
            .create_async()
            .await;

        cmd_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_list_survives_malformed_timestamps() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        // A short timestamp used to panic on `&s[..10]`; a timestamp whose
        // byte 10 is mid-char panics even with a len() guard.
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/issues\?limit=200$".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"issues":[{"id":"a","title":"short ts","status":"open","created_at":"2026"},{"id":"b","title":"mb ts","status":"open","created_at":"2026-08-1é5T00:00:00Z"},{"id":"c","title":"empty ts","status":"open","created_at":""}]}"#)
            .create_async()
            .await;

        cmd_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    async fn mock_issue_page(
        server: &mut mockito::ServerGuard,
        query: &str,
        body: &str,
    ) -> mockito::Mock {
        server
            .mock(
                "GET",
                mockito::Matcher::Regex(format!(r"^/api/v1/repos/[^/]+/myrepo/issues\?{query}$")),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .expect(1)
            .create_async()
            .await
    }

    #[tokio::test]
    async fn test_cmd_list_follows_next_cursor_to_the_last_page() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        let first = mock_issue_page(
            &mut server,
            "limit=200",
            r#"{"issues":[{"id":"a","title":"one","status":"open"}],"next_cursor":"c1"}"#,
        )
        .await;
        let second = mock_issue_page(
            &mut server,
            "limit=200&after=c1",
            r#"{"issues":[{"id":"b","title":"two","status":"open"}],"next_cursor":null}"#,
        )
        .await;

        cmd_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();

        first.assert_async().await;
        second.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_list_continuation_page_without_next_cursor_is_an_error() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        let _first = mock_issue_page(
            &mut server,
            "limit=200",
            r#"{"issues":[{"id":"a","title":"one","status":"open"}],"next_cursor":"c1"}"#,
        )
        .await;
        let _second = mock_issue_page(
            &mut server,
            "limit=200&after=c1",
            r#"{"issues":[{"id":"b","title":"two","status":"open"}]}"#,
        )
        .await;

        let err = cmd_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .expect_err("a continuation page without next_cursor must not read as complete");
        assert!(err.to_string().contains("missing 'next_cursor'"), "{err:#}");
    }

    #[tokio::test]
    async fn test_cmd_list_repeated_cursor_is_a_command_error() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        let _first = mock_issue_page(
            &mut server,
            "limit=200",
            r#"{"issues":[],"next_cursor":"c1"}"#,
        )
        .await;
        let _second = mock_issue_page(
            &mut server,
            "limit=200&after=c1",
            r#"{"issues":[],"next_cursor":"c1"}"#,
        )
        .await;

        let err = cmd_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .expect_err("a cursor that never advances must stop the walk");
        assert!(err.to_string().contains("repeated cursor"), "{err:#}");
    }

    #[tokio::test]
    async fn test_cmd_list_malformed_cursor_is_a_command_error() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        let _page = mock_issue_page(
            &mut server,
            "limit=200",
            r#"{"issues":[],"next_cursor":42}"#,
        )
        .await;

        let err = cmd_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .expect_err("a non-string cursor must not read as a complete empty list");
        assert!(
            err.to_string().contains("invalid issue pagination cursor"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn test_cmd_list_missing_issues_array_is_a_command_error() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        let first = mock_issue_page(
            &mut server,
            "limit=200",
            r#"{"issues":[{"id":"a","title":"one","status":"open"}],"next_cursor":"c1"}"#,
        )
        .await;
        let second =
            mock_issue_page(&mut server, "limit=200&after=c1", r#"{"next_cursor":null}"#).await;

        let err = cmd_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .expect_err("a continuation page without an issues array must not read as empty");
        assert!(
            err.to_string().contains("'issues' array"),
            "unexpected error: {err:#}"
        );

        first.assert_async().await;
        second.assert_async().await;
    }

    #[test]
    fn display_row_drops_fields_the_list_does_not_print() {
        let row = display_row(&json!({
            "id": "a",
            "title": "one",
            "status": "open",
            "created_at": "2026-01-01T00:00:00Z",
            "body": "x".repeat(1024),
            "signed_payload": { "signature": "sig" },
        }));
        assert_eq!(row["id"], "a");
        assert_eq!(row["title"], "one");
        assert_eq!(row["status"], "open");
        assert_eq!(row["created_at"], "2026-01-01T00:00:00Z");
        assert!(row.get("body").is_none());
        assert!(row.get("signed_payload").is_none());
    }

    #[tokio::test]
    async fn test_cmd_list_stops_at_the_page_cap() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        let served = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = served.clone();
        let pages = server
            .mock(
                "GET",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/issues\?limit=200(&after=c\d+)?$".to_string(),
                ),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |_| {
                let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                format!(r#"{{"issues":[],"next_cursor":"c{n}"}}"#).into_bytes()
            })
            .expect(100)
            .create_async()
            .await;

        cmd_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();

        pages.assert_async().await;
        assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 100);
    }

    #[tokio::test]
    async fn test_cmd_create_success() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "POST",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/issues$".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"id":"uuid-1234","title":"Test issue"}"#)
            .create_async()
            .await;

        cmd_create(
            "myrepo".to_string(),
            "Test issue".to_string(),
            None,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_create_server_error() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "POST",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/issues$".to_string()),
            )
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repo not found"}"#)
            .expect(1)
            .create_async()
            .await;

        let result = cmd_create(
            "myrepo".to_string(),
            "Test issue".to_string(),
            None,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await;

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("repo not found"));
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_show_renders() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/issues/abc-123$".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"id":"abc-123","title":"Bug report","status":"open","author":"did:key:z6MkTest","created_at":"2026-03-18T00:00:00Z","body":"steps to reproduce..."}"#)
            .create_async()
            .await;

        cmd_show(
            "myrepo".to_string(),
            "abc-123".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_show_not_found_errors() {
        // BUG-6 regression test: cmd_show must check HTTP status and bail,
        // not silently show empty fields from a 404 error body.
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/issues/missing-id$".to_string(),
                ),
            )
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"issue not found"}"#)
            .expect(1)
            .create_async()
            .await;

        let err = cmd_show(
            "myrepo".to_string(),
            "missing-id".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("show failed"), "got: {err}");
        assert!(err.to_string().contains("issue not found"), "got: {err}");
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy the error assertion vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_close_success() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "POST",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/issues/abc-123/close$".to_string(),
                ),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"id":"abc-123","status":"closed"}"#)
            .create_async()
            .await;

        cmd_close(
            "myrepo".to_string(),
            "abc-123".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_close_not_found_errors() {
        // BUG-5 regression test: close must not EOF on a 404 with no JSON body.
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "POST",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/issues/bad-id/close$".to_string(),
                ),
            )
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"issue not found"}"#)
            .expect(1)
            .create_async()
            .await;

        let err = cmd_close(
            "myrepo".to_string(),
            "bad-id".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("close issue failed"), "got: {err}");
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy the error assertion vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_issue_comment_success() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "POST",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/issues/abc123/comments$".to_string()),
            )
            .with_status(201)
            .with_header("content-type", "application/json")
            .with_body(r#"{"id":"c1","issue_id":"abc123","author_did":"did:key:z6Mk","body":"looks good","created_at":"2026-03-24T00:00:00Z"}"#)
            .create_async()
            .await;

        cmd_issue_comment(
            "myrepo".to_string(),
            "abc123".to_string(),
            "looks good".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_issue_comment_server_error() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "POST",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/issues/bad-id/comments$".to_string(),
                ),
            )
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"issue not found"}"#)
            .expect(1)
            .create_async()
            .await;

        let err = cmd_issue_comment(
            "myrepo".to_string(),
            "bad-id".to_string(),
            "hello".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("issue not found"), "got: {err}");
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy the error assertion vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_issue_comments_empty() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/issues/abc123/comments$".to_string(),
                ),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"comments":[]}"#)
            .create_async()
            .await;

        cmd_issue_comments(
            "myrepo".to_string(),
            "abc123".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_issue_comments_with_results() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/issues/abc123/comments$".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"comments":[{"id":"c1","issue_id":"abc123","author_did":"did:key:z6MkTest","body":"triage: needs more info","created_at":"2026-03-24T00:00:00Z"}]}"#)
            .create_async()
            .await;

        cmd_issue_comments(
            "myrepo".to_string(),
            "abc123".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cmd_list_surfaces_denial_not_empty() {
        // A gated 404 on the issue-list read must Err, not print "No issues".
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/alice/secret/issues\?limit=200$".to_string(),
                ),
            )
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repository 'alice/secret' not found"}"#)
            .expect(1)
            .create_async()
            .await;
        let result = cmd_list("alice/secret".to_string(), server.url(), None).await;
        assert!(result.is_err(), "issue list must Err on a gated 404");
        // Prove the gated issues path was actually requested: without this, an
        // unmatched route (mockito's 501, also non-2xx) would satisfy is_err().
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn bare_repo_without_identity_requires_owner() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let node_info = server
            .mock("GET", "/")
            .with_header("content-type", "application/json")
            .with_body(r#"{"did":"did:key:zNode"}"#)
            .expect(0)
            .create_async()
            .await;
        let result = cmd_list(
            "noslash".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await;
        node_info.assert_async().await;
        let err = result.unwrap_err();
        assert!(err.to_string().contains("pass `owner/name`"), "got: {err}");
    }
}
