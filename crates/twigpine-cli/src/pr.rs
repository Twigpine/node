//! `twigpine pr` — pull request management.

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use serde_json::Value;
use std::path::PathBuf;

use crate::http::{json_or_denial, NodeClient};
use crate::identity::load_keypair_from_dir;
use twigpine_core::identity::Keypair;
use twigpine_core::sanitize::{
    strip_terminal_controls as one_line, strip_terminal_controls_multiline as multi_line,
};

#[derive(Args)]
pub struct PrArgs {
    #[command(subcommand)]
    pub cmd: PrCmd,
}

#[derive(Subcommand)]
pub enum PrCmd {
    /// Create a pull request
    Create {
        /// Repository name
        repo: String,
        /// Source branch (the branch with your changes)
        #[arg(long)]
        head: String,
        /// Target branch to merge into (default: main)
        #[arg(long, default_value = "main")]
        base: String,
        /// PR title
        #[arg(long, short)]
        title: String,
        /// PR body/description
        #[arg(long, short)]
        body: Option<String>,
        /// Repo owner DID short key (defaults to your DID — use when opening a PR on another user's repo)
        #[arg(long)]
        owner: Option<String>,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// List pull requests for a repo
    List {
        /// Repository name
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
    /// Show a pull request
    View {
        /// Repository name
        repo: String,
        /// PR number
        number: u64,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Show the diff for a pull request
    Diff {
        /// Repository name
        repo: String,
        /// PR number
        number: u64,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Merge a pull request
    Merge {
        /// Repository name
        repo: String,
        /// PR number
        number: u64,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Review a pull request
    Review {
        /// Repository name
        repo: String,
        /// PR number
        number: u64,
        /// Review status: approved, changes_requested, or comment
        #[arg(long, default_value = "comment")]
        status: String,
        /// Review body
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
    /// Post a comment on a pull request
    Comment {
        /// Repository name
        repo: String,
        /// PR number
        number: u64,
        /// Comment body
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
    /// List comments on a pull request
    Comments {
        /// Repository name
        repo: String,
        /// PR number
        number: u64,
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

pub async fn run(args: PrArgs) -> Result<()> {
    match args.cmd {
        PrCmd::Create {
            repo,
            head,
            base,
            title,
            body,
            owner,
            node,
            dir,
        } => cmd_create(repo, head, base, title, body, owner, node, dir).await,
        PrCmd::List { repo, node, dir } => cmd_list(repo, node, dir).await,
        PrCmd::View {
            repo,
            number,
            node,
            dir,
        } => cmd_view(repo, number, node, dir).await,
        PrCmd::Diff {
            repo,
            number,
            node,
            dir,
        } => cmd_diff(repo, number, node, dir).await,
        PrCmd::Merge {
            repo,
            number,
            node,
            dir,
        } => cmd_merge(repo, number, node, dir).await,
        PrCmd::Review {
            repo,
            number,
            status,
            body,
            node,
            dir,
        } => cmd_review(repo, number, status, body, node, dir).await,
        PrCmd::Comment {
            repo,
            number,
            body,
            node,
            dir,
        } => cmd_comment(repo, number, body, node, dir).await,
        PrCmd::Comments {
            repo,
            number,
            node,
            dir,
        } => cmd_comments(repo, number, node, dir).await,
    }
}

fn resolve_owner(keypair: &Keypair) -> String {
    let did = keypair.did().to_string();
    did.split(':').next_back().unwrap_or(&did).to_string()
}

/// Try to read the owner DID short key from the current git repo's origin remote.
/// Parses `gitlawb://did:key:z6Mk.../repo-name` → `z6Mk...`
fn detect_remote_owner() -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["remote", "get-url", "origin"])
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    owner_from_remote_url(&String::from_utf8(out.stdout).ok()?)
}

/// `twigpine://did:key:z6Mk.../repo` (or `gitlawb://...`) → `z6Mk...`.
fn owner_from_remote_url(url: &str) -> Option<String> {
    let rest = twigpine_core::url_scheme::strip_scheme(url.trim())?;
    let slash = rest.rfind('/')?;
    let did = &rest[..slash];
    Some(did.split(':').next_back().unwrap_or(did).to_string())
}

fn pr_client(
    node: &str,
    keypair: Keypair,
    owner: &str,
    repo: &str,
) -> Result<(NodeClient, String)> {
    // URL parsers normalize standalone dot segments even when percent-encoded.
    anyhow::ensure!(
        !matches!(owner, "." | "..") && !matches!(repo, "." | ".."),
        "PR owner and repository must not be '.' or '..'"
    );
    let node = url::Url::parse(node).context("invalid PR node URL")?;
    anyhow::ensure!(
        node.query().is_none() && node.fragment().is_none(),
        "PR node URL must not contain a query or fragment"
    );
    let pulls = format!(
        "{}/api/v1/repos/{}/{}/pulls",
        node.path().trim_end_matches('/'),
        urlencoding::encode(owner),
        urlencoding::encode(repo),
    );
    // Include the node's mount path in the target NodeClient signs.
    let client = NodeClient::new(&node[..url::Position::BeforePath], Some(keypair));
    Ok((client, pulls))
}

#[allow(clippy::too_many_arguments)]
async fn cmd_create(
    repo: String,
    head: String,
    base: String,
    title: String,
    body: Option<String>,
    owner_override: Option<String>,
    node: String,
    dir: Option<PathBuf>,
) -> Result<()> {
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    // Priority: --owner flag > git remote origin > caller's own DID
    let owner = owner_override
        .or_else(detect_remote_owner)
        .unwrap_or_else(|| resolve_owner(&keypair));
    let (client, pulls) = pr_client(&node, keypair, &owner, &repo)?;

    let payload = serde_json::to_vec(&serde_json::json!({
        "title": title,
        "body": body,
        "source_branch": head,
        "target_branch": base,
    }))?;

    let resp = client
        .post(&pulls, &payload)
        .await
        .context("failed to connect to node")?;
    let pr: Value = json_or_denial("create PR", resp).await?;

    let number = pr["number"].as_i64().unwrap_or(0);
    println!("✓ Opened PR #{number}: {title}");
    println!("  {} → {}", head, base);
    println!("  View: twigpine pr view {repo} {number}");
    println!("  Diff: twigpine pr diff {repo} {number}");
    Ok(())
}

async fn cmd_list(repo: String, node: String, dir: Option<PathBuf>) -> Result<()> {
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    let owner = resolve_owner(&keypair);
    let (client, pulls) = pr_client(&node, keypair, &owner, &repo)?;

    let resp =
        crate::http::read_json(client.get_maybe_signed(&pulls).await?, "pull requests").await?;

    let prs = resp["pulls"].as_array().cloned().unwrap_or_default();
    if prs.is_empty() {
        println!("No pull requests for {repo}");
        return Ok(());
    }

    println!("Pull requests for {repo} ({} total)\n", prs.len());
    for pr in &prs {
        let number = pr["number"].as_i64().unwrap_or(0);
        let title = one_line(pr["title"].as_str().unwrap_or("?"));
        let status = pr["status"].as_str().unwrap_or("?");
        let source = one_line(pr["source_branch"].as_str().unwrap_or("?"));
        let target = one_line(pr["target_branch"].as_str().unwrap_or("?"));
        let author = one_line(pr["author_did"].as_str().unwrap_or("?"));
        let author_short = author
            .split(':')
            .next_back()
            .map(|s| crate::text::truncate(s, 8))
            .unwrap_or("?");
        let status_icon = match status {
            "open" => "○",
            "merged" => "✓",
            "closed" => "✗",
            _ => "?",
        };
        println!("  {status_icon} #{number}  {title}");
        println!("     {source} → {target}  by {author_short}");
        println!();
    }
    Ok(())
}

async fn cmd_view(repo: String, number: u64, node: String, dir: Option<PathBuf>) -> Result<()> {
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    let owner = resolve_owner(&keypair);
    let (client, pulls) = pr_client(&node, keypair, &owner, &repo)?;
    let pull = format!("{pulls}/{number}");

    let pr = crate::http::read_json(client.get_maybe_signed(&pull).await?, "pull request").await?;

    let title = one_line(pr["title"].as_str().unwrap_or("?"));
    let status = one_line(pr["status"].as_str().unwrap_or("?"));
    let source = one_line(pr["source_branch"].as_str().unwrap_or("?"));
    let target = one_line(pr["target_branch"].as_str().unwrap_or("?"));
    let author = one_line(pr["author_did"].as_str().unwrap_or("?"));
    let body = multi_line(pr["body"].as_str().unwrap_or(""));

    println!("PR #{number}: {title}");
    println!("  Status: {status}");
    println!("  Branch: {source} → {target}");
    println!("  Author: {author}");
    if !body.is_empty() {
        println!("\n{body}");
    }

    // Show reviews
    // A denied sub-fetch degrades this section rather than aborting: the header
    // above has already printed, so a bare `?` here leaves a half-rendered PR and
    // skips the comments below it. Mirrors `twigpine status`'s unavailable-section line.
    let reviews = match crate::http::read_json(
        client.get_maybe_signed(&format!("{pull}/reviews")).await?,
        "reviews",
    )
    .await
    {
        Ok(v) => v["reviews"].as_array().cloned().unwrap_or_default(),
        Err(e) => {
            println!("\nReviews unavailable ({e})");
            Vec::new()
        }
    };
    if !reviews.is_empty() {
        println!("\nReviews ({}):", reviews.len());
        for r in &reviews {
            let reviewer = one_line(r["reviewer_did"].as_str().unwrap_or("?"));
            let reviewer_short = reviewer
                .split(':')
                .next_back()
                .map(|s| crate::text::truncate(s, 8))
                .unwrap_or("?");
            let rstatus = one_line(r["status"].as_str().unwrap_or("?"));
            let rbody = multi_line(r["body"].as_str().unwrap_or(""));
            let icon = match rstatus.as_str() {
                "approved" => "✓",
                "changes_requested" => "✗",
                _ => "·",
            };
            println!("  {icon} {reviewer_short}: {rstatus}");
            if !rbody.is_empty() {
                println!("    {rbody}");
            }
        }
    }

    // Show comments
    let comments = match crate::http::read_json(
        client.get_maybe_signed(&format!("{pull}/comments")).await?,
        "comments",
    )
    .await
    {
        Ok(v) => v["comments"].as_array().cloned().unwrap_or_default(),
        Err(e) => {
            println!("\nComments unavailable ({e})");
            Vec::new()
        }
    };
    if !comments.is_empty() {
        println!("\nComments ({}):", comments.len());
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
        }
    }
    Ok(())
}

async fn cmd_diff(repo: String, number: u64, node: String, dir: Option<PathBuf>) -> Result<()> {
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    let owner = resolve_owner(&keypair);
    let (client, pulls) = pr_client(&node, keypair, &owner, &repo)?;

    let resp = crate::http::read_json(
        client
            .get_maybe_signed(&format!("{pulls}/{number}/diff"))
            .await?,
        "diff",
    )
    .await?;

    let diff = multi_line(resp["diff"].as_str().unwrap_or(""));
    if diff.is_empty() {
        println!("No diff (branches may be identical or branches not found)");
    } else {
        println!("{diff}");
    }
    Ok(())
}

async fn cmd_merge(repo: String, number: u64, node: String, dir: Option<PathBuf>) -> Result<()> {
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    let owner = resolve_owner(&keypair);
    let (client, pulls) = pr_client(&node, keypair, &owner, &repo)?;

    let body = serde_json::to_vec(&serde_json::json!({}))?;
    let resp = client
        .post(&format!("{pulls}/{number}/merge"), &body)
        .await
        .context("failed to connect to node")?;
    let result: Value = json_or_denial("merge", resp).await?;

    let sha = one_line(result["merge_sha"].as_str().unwrap_or("?"));
    println!("✓ Merged PR #{number}");
    println!("  Merge commit: {}", crate::text::truncate(&sha, 12));
    Ok(())
}

async fn cmd_review(
    repo: String,
    number: u64,
    status: String,
    body: Option<String>,
    node: String,
    dir: Option<PathBuf>,
) -> Result<()> {
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    let owner = resolve_owner(&keypair);
    let (client, pulls) = pr_client(&node, keypair, &owner, &repo)?;

    let payload = serde_json::to_vec(&serde_json::json!({
        "status": status,
        "body": body,
    }))?;

    let resp = client
        .post(&format!("{pulls}/{number}/reviews"), &payload)
        .await
        .context("failed to connect to node")?;
    json_or_denial::<Value>("review", resp).await?;

    let icon = match status.as_str() {
        "approved" => "✓",
        "changes_requested" => "✗",
        _ => "·",
    };
    println!("{icon} Review submitted: {status} on PR #{number}");
    Ok(())
}

async fn cmd_comment(
    repo: String,
    number: u64,
    body: String,
    node: String,
    dir: Option<PathBuf>,
) -> Result<()> {
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    let owner = resolve_owner(&keypair);
    let (client, pulls) = pr_client(&node, keypair, &owner, &repo)?;

    let payload = serde_json::to_vec(&serde_json::json!({ "body": body }))?;
    let resp = client
        .post(&format!("{pulls}/{number}/comments"), &payload)
        .await
        .context("failed to connect to node")?;
    json_or_denial::<Value>("comment", resp).await?;

    println!("· Comment posted on PR #{number}");
    Ok(())
}

async fn cmd_comments(repo: String, number: u64, node: String, dir: Option<PathBuf>) -> Result<()> {
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    let owner = resolve_owner(&keypair);
    let (client, pulls) = pr_client(&node, keypair, &owner, &repo)?;

    let resp = crate::http::read_json(
        client
            .get_maybe_signed(&format!("{pulls}/{number}/comments"))
            .await?,
        "comments",
    )
    .await?;

    let comments = resp["comments"].as_array().cloned().unwrap_or_default();
    if comments.is_empty() {
        println!("No comments on PR #{number}");
        return Ok(());
    }

    println!("Comments on PR #{number} ({} total)\n", comments.len());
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
mod remote_url_tests {
    use super::owner_from_remote_url;

    #[test]
    fn either_scheme() {
        assert_eq!(
            owner_from_remote_url("twigpine://did:key:z6MkA/repo\n").as_deref(),
            Some("z6MkA")
        );
        assert_eq!(
            owner_from_remote_url("gitlawb://did:key:z6MkA/repo").as_deref(),
            Some("z6MkA")
        );
        assert_eq!(owner_from_remote_url("https://x/repo"), None);
    }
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

    #[test]
    fn test_resolve_owner_extracts_key_segment() {
        let kp = twigpine_core::identity::Keypair::generate();
        let owner = resolve_owner(&kp);
        assert!(!owner.contains(':'));
        assert!(owner.starts_with('z'));
    }

    #[tokio::test]
    async fn test_cmd_list_no_prs() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/pulls$".to_string()),
            )
            // An identity is supplied, so get_maybe_signed must sign the request.
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"pulls":[]}"#)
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
    async fn test_cmd_list_with_prs() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/pulls$".to_string()),
            )
            // An identity is supplied, so get_maybe_signed must sign the request.
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"pulls":[{"number":1,"title":"Add feature","status":"open","source_branch":"feat","target_branch":"main","author_did":"did:key:z6MkTest"}]}"#)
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

    /// A repo argument carrying `/` must stay one path segment on the signed
    /// request, not retarget it to a different endpoint.
    #[tokio::test]
    async fn test_cmd_list_encodes_the_repo_segment() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo%2Fhooks%3Fx%3D/pulls$".to_string(),
                ),
            )
            .match_request(crate::http::signature_binds_wire_target)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"pulls":[]}"#)
            .expect(1)
            .create_async()
            .await;

        cmd_list(
            "myrepo/hooks?x=".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_create_signs_encoded_pr_segments() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let m = server
            .mock(
                "POST",
                "/api/v1/repos/team%20caf%C3%A9/demo%3Frepo%23%25%2Fnotes/pulls",
            )
            .match_request(crate::http::signature_binds_wire_target)
            .with_status(200)
            .with_body(r#"{"number":3}"#)
            .create_async()
            .await;

        cmd_create(
            "demo?repo#%/notes".to_string(),
            "feat/demo".to_string(),
            "main".to_string(),
            "My PR".to_string(),
            None,
            Some("team café".to_string()),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
        m.assert_async().await;
    }

    #[test]
    fn test_pr_client_rejects_dot_segments() {
        for (owner, repo) in [
            (".", "repo"),
            ("..", "repo"),
            ("owner", "."),
            ("owner", ".."),
        ] {
            let keypair = Keypair::generate();
            assert!(pr_client("https://node.twigpine.com", keypair, owner, repo).is_err());
        }
    }

    #[tokio::test]
    async fn test_cmd_merge_signs_encoded_pr_segments() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let keypair = load_keypair_from_dir(Some(dir.path())).unwrap();
        let owner = resolve_owner(&keypair);

        let mut server = mockito::Server::new_async().await;
        let m = server
            .mock(
                "POST",
                format!("/mount/api/v1/repos/{owner}/demo%20repo/pulls/3/merge").as_str(),
            )
            .match_request(crate::http::signature_binds_wire_target)
            .with_status(200)
            .with_body(r#"{"merge_sha":"0123456789abcdef"}"#)
            .create_async()
            .await;

        cmd_merge(
            "demo repo".to_string(),
            3,
            format!("{}/mount", server.url()),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
        m.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_create_success() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "POST",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/pulls$".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"number":3,"title":"My PR"}"#)
            .create_async()
            .await;

        cmd_create(
            "myrepo".to_string(),
            "feat".to_string(),
            "main".to_string(),
            "My PR".to_string(),
            None,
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
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/pulls$".to_string()),
            )
            .with_status(422)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"branch not found"}"#)
            .expect(1)
            .create_async()
            .await;

        let result = cmd_create(
            "myrepo".to_string(),
            "missing-branch".to_string(),
            "main".to_string(),
            "My PR".to_string(),
            None,
            None,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await;

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("branch not found"));
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_view_shows_pr() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m1 = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/pulls/1$".to_string()),
            )
            // An identity is supplied, so get_maybe_signed must sign the request.
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"number":1,"title":"Fix it","status":"open","source_branch":"fix","target_branch":"main","author_did":"did:key:z6MkTest","body":"some body"}"#)
            .create_async()
            .await;
        let _m2 = server
            .mock(
                "GET",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/pulls/1/reviews$".to_string(),
                ),
            )
            // An identity is supplied, so get_maybe_signed must sign the request.
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"reviews":[]}"#)
            .create_async()
            .await;
        let _m3 = server
            .mock(
                "GET",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/pulls/1/comments$".to_string(),
                ),
            )
            // An identity is supplied, so get_maybe_signed must sign the request.
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"comments":[]}"#)
            .create_async()
            .await;

        cmd_view(
            "myrepo".to_string(),
            1,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
        // cmd_view tolerates a failed sub-fetch, so success alone proves nothing
        // about whether the reviews and comments requests were signed.
        _m2.assert_async().await;
        _m3.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_comment_success() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "POST",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/pulls/1/comments$".to_string()),
            )
            .with_status(201)
            .with_header("content-type", "application/json")
            .with_body(r#"{"id":"c1","pr_id":"pr1","author_did":"did:key:z6MkTest","body":"looks good","created_at":"2026-03-23T00:00:00Z"}"#)
            .create_async()
            .await;

        cmd_comment(
            "myrepo".to_string(),
            1,
            "looks good".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_comment_server_error() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "POST",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/pulls/99/comments$".to_string(),
                ),
            )
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"PR not found"}"#)
            .expect(1)
            .create_async()
            .await;

        let err = cmd_comment(
            "myrepo".to_string(),
            99,
            "hello".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("PR not found"), "got: {err}");
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_comments_empty() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/pulls/1/comments$".to_string(),
                ),
            )
            // An identity is supplied, so get_maybe_signed must sign the request.
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"comments":[]}"#)
            .create_async()
            .await;

        cmd_comments(
            "myrepo".to_string(),
            1,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_comments_with_results() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/pulls/2/comments$".to_string()),
            )
            // An identity is supplied, so get_maybe_signed must sign the request.
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"comments":[{"id":"c1","pr_id":"pr1","author_did":"did:key:z6MkTest","body":"nice work","created_at":"2026-03-23T00:00:00Z"}]}"#)
            .create_async()
            .await;

        cmd_comments(
            "myrepo".to_string(),
            2,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_merge_success() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "POST",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/pulls/2/merge$".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"merge_sha":"abc123def456789"}"#)
            .create_async()
            .await;

        cmd_merge(
            "myrepo".to_string(),
            2,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }
    // ── Gated PR reads surface node denials, not empty/stub renders (#123) ──

    #[tokio::test]
    async fn cmd_list_surfaces_denial_not_empty() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", mockito::Matcher::Regex(r"/pulls$".to_string()))
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repository not found"}"#)
            .expect(1)
            .create_async()
            .await;
        let result = cmd_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await;
        assert!(
            result.is_err(),
            "cmd_list must Err on 404, not print 'No pull requests'"
        );
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn cmd_view_surfaces_denial_not_stub() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        // The PR fetch is first; a 404 there errors before the reviews/comments reads.
        let _m = server
            .mock("GET", mockito::Matcher::Regex(r"/pulls/1$".to_string()))
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repository not found"}"#)
            .expect(1)
            .create_async()
            .await;
        let result = cmd_view(
            "myrepo".to_string(),
            1,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await;
        assert!(
            result.is_err(),
            "cmd_view must Err on 404, not print a stub PR"
        );
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn cmd_diff_surfaces_denial_not_empty() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"/pulls/1/diff$".to_string()),
            )
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repository not found"}"#)
            .expect(1)
            .create_async()
            .await;
        let result = cmd_diff(
            "myrepo".to_string(),
            1,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await;
        assert!(
            result.is_err(),
            "cmd_diff must Err on 404, not print 'No diff'"
        );
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn cmd_comments_surfaces_denial_not_empty() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"/pulls/1/comments$".to_string()),
            )
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repository not found"}"#)
            .expect(1)
            .create_async()
            .await;
        let result = cmd_comments(
            "myrepo".to_string(),
            1,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await;
        assert!(result.is_err(), "cmd_comments must Err on a gated 404");
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    // cmd_diff had no signing coverage, so the unsigned read (#115) was invisible
    // here. An identity is supplied, so the request must be signed.
    #[tokio::test]
    async fn test_cmd_diff_signs_request() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/pulls/1/diff$".to_string()),
            )
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"diff":"diff --git a/x b/x"}"#)
            .create_async()
            .await;

        cmd_diff(
            "myrepo".to_string(),
            1,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    /// A denied sub-fetch must not abort `twigpine pr view` after the header has
    /// already printed. The header is fatal; reviews and comments degrade.
    #[tokio::test]
    async fn cmd_view_continues_when_reviews_are_denied() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        let _pr = server
            .mock("GET", mockito::Matcher::Regex(r"/pulls/1$".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"number":1,"title":"T","status":"open","source_branch":"a","target_branch":"main","author_did":"did:key:z6MkTest"}"#)
            .expect(1)
            .create_async()
            .await;
        let _reviews = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"/pulls/1/reviews$".to_string()),
            )
            .with_status(403)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"forbidden"}"#)
            .expect(1)
            .create_async()
            .await;
        // The load-bearing assertion: this mock is only hit if rendering
        // continued past the denied reviews fetch.
        let _comments = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"/pulls/1/comments$".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"comments":[]}"#)
            .expect(1)
            .create_async()
            .await;
        let r = cmd_view(
            "myrepo".to_string(),
            1,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await;
        assert!(
            r.is_ok(),
            "cmd_view must finish rendering when reviews are denied"
        );
        _comments.assert_async().await;
    }

    #[tokio::test]
    async fn cmd_view_continues_when_comments_are_denied() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        let _pr = server
            .mock("GET", mockito::Matcher::Regex(r"/pulls/1$".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"number":1,"title":"T","status":"open","source_branch":"a","target_branch":"main","author_did":"did:key:z6MkTest"}"#)
            .expect(1)
            .create_async()
            .await;
        let _reviews = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"/pulls/1/reviews$".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"reviews":[]}"#)
            .expect(1)
            .create_async()
            .await;
        let _comments = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"/pulls/1/comments$".to_string()),
            )
            .with_status(403)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"forbidden"}"#)
            .expect(1)
            .create_async()
            .await;
        let r = cmd_view(
            "myrepo".to_string(),
            1,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await;
        assert!(
            r.is_ok(),
            "cmd_view must finish rendering when comments are denied"
        );
        _comments.assert_async().await;
    }

    /// The must-not case: with no header there is nothing to render partially,
    /// so a denied header stays fatal. Softening it would resurrect
    /// denial-as-success for the whole command.
    #[tokio::test]
    async fn cmd_view_header_denial_stays_fatal() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        let _pr = server
            .mock("GET", mockito::Matcher::Regex(r"/pulls/1$".to_string()))
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"not found"}"#)
            .expect(1)
            .create_async()
            .await;
        let r = cmd_view(
            "myrepo".to_string(),
            1,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await;
        assert!(r.is_err(), "a denied PR header must stay fatal");
        _pr.assert_async().await;
    }
}
