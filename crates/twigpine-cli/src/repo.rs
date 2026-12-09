//! `twigpine repo` — repository management commands.

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use serde_json::{json, Value};
use std::path::PathBuf;
use twigpine_core::identity::Keypair;

use crate::http::{
    decode_success_json, json_or_denial, path_segment, repo_api_path, sanitize_node_msg,
    NodeClient, API_JSON_BODY_CAP,
};
use crate::identity::load_keypair_from_dir;

#[derive(Args)]
pub struct RepoArgs {
    #[command(subcommand)]
    pub cmd: RepoCmd,
}

#[derive(Subcommand)]
pub enum RepoCmd {
    /// Create a new repository
    Create {
        name: String,
        #[arg(long, short)]
        description: Option<String>,
        #[arg(long)]
        private: bool,
        #[arg(long, default_value = "main")]
        branch: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// List repositories on a node
    List {
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Print the gitlawb:// clone command for a repo
    Clone {
        name: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Show repository metadata
    Info {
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
    /// List commits on a branch
    Commits {
        /// Repository name
        repo: String,
        /// Branch name (default: main)
        #[arg(long, default_value = "main")]
        branch: String,
        /// Max number of commits to show
        #[arg(long, short, default_value = "20")]
        limit: u32,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Fork a repository into your own namespace
    Fork {
        /// Repository in <owner>/<repo> format
        repo: String,
        /// New name for the fork (defaults to source repo name)
        #[arg(long, short)]
        name: Option<String>,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Add a label to a repository
    LabelAdd {
        repo: String,
        label: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Remove a label from a repository
    LabelRemove {
        repo: String,
        label: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// List labels on a repository
    LabelList {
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
    /// Check who owns a repo and whether you can push to protected branches
    Owner {
        /// Repository name or owner/repo
        repo: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Output structured JSON for scripting
        #[arg(long)]
        json: bool,
    },
    /// Register this node as a replica of someone else's repo
    ReplicaRegister {
        /// Repository in owner/repo format
        repo: String,
        /// Publicly-reachable URL of YOUR node (the one hosting the replica)
        #[arg(long)]
        url: String,
        /// URL of the origin node (where the repo lives)
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Unregister this node as a replica
    ReplicaUnregister {
        /// Repository in owner/repo format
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
    /// List nodes currently mirroring a repo
    Replicas {
        /// Repository in owner/repo format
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
}

pub async fn run(args: RepoArgs) -> Result<()> {
    match args.cmd {
        RepoCmd::Create {
            name,
            description,
            private,
            branch,
            node,
            dir,
        } => cmd_create(name, description, !private, branch, node, dir).await,
        RepoCmd::List { node, dir } => cmd_list(node, dir).await,
        RepoCmd::Clone { name, node, dir } => cmd_clone(name, node, dir).await,
        RepoCmd::Info { repo, node, dir } => cmd_info(repo, node, dir).await,
        RepoCmd::Commits {
            repo,
            branch,
            limit,
            node,
            dir,
        } => cmd_commits(repo, branch, limit, node, dir).await,
        RepoCmd::Fork {
            repo,
            name,
            node,
            dir,
        } => cmd_fork(repo, name, node, dir).await,
        RepoCmd::LabelAdd {
            repo,
            label,
            node,
            dir,
        } => cmd_label_add(repo, label, node, dir).await,
        RepoCmd::LabelRemove {
            repo,
            label,
            node,
            dir,
        } => cmd_label_remove(repo, label, node, dir).await,
        RepoCmd::LabelList { repo, node, dir } => cmd_label_list(repo, node, dir).await,
        RepoCmd::Owner {
            repo,
            node,
            dir,
            json,
        } => cmd_owner(repo, node, dir, json).await,
        RepoCmd::ReplicaRegister {
            repo,
            url,
            node,
            dir,
        } => cmd_replica_register(repo, url, node, dir).await,
        RepoCmd::ReplicaUnregister { repo, node, dir } => {
            cmd_replica_unregister(repo, node, dir).await
        }
        RepoCmd::Replicas { repo, node, dir } => cmd_replicas(repo, node, dir).await,
    }
}

fn resolve_owner_did(dir: Option<&std::path::Path>) -> Result<String> {
    Ok(resolve_owner_keypair(dir)?.did().method_id().to_string())
}

fn resolve_owner_keypair(dir: Option<&std::path::Path>) -> Result<Keypair> {
    load_keypair_from_dir(dir).context(
        "no local identity to resolve the repo owner — pass `owner/name`, or run `twigpine identity new`",
    )
}

/// Fetch `GET /` from the node and return the `web_url` if the node advertises one.
///
/// The View: link is a nice-to-have, so every failure mode degrades to `None`
/// rather than failing the enclosing command — but failures are surfaced as
/// stderr warnings (request error, non-success HTTP status with the status,
/// malformed advertised value), since they all mean the node itself is
/// misbehaving or misconfigured, which the user would otherwise never learn.
/// A successful response that lacks a usable `web_url` (field missing or
/// blank) omits the link silently: self-hosted nodes without a web front-end
/// are expected to not advertise one (#370).
///
/// The body is treated like every other caller-chosen node reply (INV-6): the
/// read is capped and an accepted `web_url` must be free of control/bidi bytes
/// — it reaches the terminal verbatim through the View: line.
pub(crate) async fn fetch_node_web_url(node: &str) -> Option<String> {
    let info_client = NodeClient::new(node, None);
    let info_resp = match info_client.get("/").await {
        Ok(resp) => resp,
        Err(err) => {
            eprintln!("warning: node info request failed ({err}); skipping View link");
            return None;
        }
    };
    let status = info_resp.status();
    if !status.is_success() {
        eprintln!("warning: node info request returned {status}; skipping View link");
        return None;
    }
    // An info reply is a DID, a few URLs and counts — 8 KiB is well past what
    // the shape needs; anything longer is hostile or broken (peer.rs precedent).
    let raw_body = crate::http::read_body_capped(info_resp, 8 * 1024).await;
    match web_url_from_info_body(&raw_body) {
        Ok(url) => url,
        Err(reason) => {
            eprintln!("warning: {reason}; skipping View link");
            None
        }
    }
}

/// Classify a capped `GET /` body for the `View:` advertisement. Split out of
/// `fetch_node_web_url` so tests can pin the classification contract directly:
/// a truncated or half-read body is indistinguishable from a node that
/// advertised nothing, so it must warn rather than silently omit the link.
fn web_url_from_info_body(
    raw_body: &crate::http::CappedBody,
) -> std::result::Result<Option<String>, String> {
    if raw_body.truncated || raw_body.read_failed {
        return Err("node info body was oversized or could not be read in full".to_string());
    }
    let info: Value = match serde_json::from_str(&raw_body.text) {
        Ok(json) => json,
        Err(_) => return Err("node info body was not valid JSON".to_string()),
    };
    // Missing field / non-string degrade to None without warning — same contract
    // as before; only transport- and advertisement-level failures warn there.
    let raw = match info["web_url"].as_str() {
        Some(v) => v,
        None => return Ok(None),
    };
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(None);
    }
    // A present-but-malformed value means the node is misconfigured; say so
    // instead of quietly dropping the link. Mirrors the node-side boot
    // validation: must be an absolute http(s) URL with no query or fragment —
    // the link is built by string-appending `/{owner}/{repo}` to it. Control
    // and bidi-format bytes are rejected outright (not stripped): they have no
    // legitimate place in a base URL and would reach the terminal through the
    // View: line — including when they arrive percent-encoded (INV-6).
    let malformed_reason: Option<String> = if trimmed
        .chars()
        .any(|c| c.is_control() || twigpine_core::sanitize::is_bidi_format(c))
    {
        Some("contains control or bidi characters".to_string())
    } else {
        match trimmed.parse::<url::Url>() {
            Err(_) => Some("not an absolute URL".to_string()),
            Ok(parsed) if !matches!(parsed.scheme(), "http" | "https") => {
                Some("not http(s)".to_string())
            }
            Ok(parsed) if parsed.query().is_some() || parsed.fragment().is_some() => {
                Some("contains a query or fragment".to_string())
            }
            // userinfo is rejected because the `View:` line prints the
            // value verbatim; a remote advertisement carrying
            // `user:pass@host` would land that credential in terminal
            // scrollback and CI logs.
            Ok(parsed) if !parsed.username().is_empty() || parsed.password().is_some() => {
                Some("contains a username or password".to_string())
            }
            Ok(parsed)
                if parsed
                    .host_str()
                    .unwrap_or("")
                    .chars()
                    .chain(
                        percent_encoding::percent_decode_str(parsed.path())
                            .decode_utf8_lossy()
                            .chars(),
                    )
                    .any(|c| c.is_control() || twigpine_core::sanitize::is_bidi_format(c)) =>
            {
                Some("contains control or bidi characters, even percent-encoded".to_string())
            }
            Ok(_) => None,
        }
    };
    match malformed_reason {
        // The reason string is ours; the advertised value is not — defang it
        // exactly as it would have been defanged had it been accepted.
        Some(reason) => Err(format!(
            "node advertised a malformed web_url ({:?}, {reason})",
            sanitize_node_msg(trimmed)
        )),
        None => Ok(Some(trimmed.to_string())),
    }
}

async fn cmd_create(
    name: String,
    description: Option<String>,
    is_public: bool,
    default_branch: String,
    node: String,
    dir: Option<PathBuf>,
) -> Result<()> {
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    // Derive owner DID before keypair is moved into the client
    let owner_did = keypair.did().to_string();
    let owner_short = owner_did
        .split(':')
        .next_back()
        .unwrap_or(&owner_did)
        .to_string();
    let client = NodeClient::new(&node, Some(keypair));

    let body = serde_json::to_vec(&json!({
        "name": name,
        "description": description,
        "is_public": is_public,
        "default_branch": default_branch,
    }))?;

    let resp = client
        .post("/api/v1/repos", &body)
        .await
        .context("failed to connect to node")?;
    let payload: Value = json_or_denial("create", resp).await?;

    let clone_url = sanitize_node_msg(payload["clone_url"].as_str().unwrap_or(""));
    let gitlawb_url = format!("gitlawb://{owner_did}/{name}");

    println!("✓ Created repository: {name}");
    println!("  Clone: git clone {gitlawb_url}");
    println!("  HTTP:  {clone_url}");
    // Only print View: when the node advertises a web_url — self-hosted nodes
    // without a web front-end would otherwise produce a 404 link (#370).
    if let Some(web_url) = fetch_node_web_url(&node).await {
        println!("  View:  {web_url}/{owner_short}/{name}");
    }
    if let Some(desc) = payload["description"].as_str().filter(|s| !s.is_empty()) {
        println!("  Desc:  {}", sanitize_node_msg(desc));
    }
    Ok(())
}

async fn cmd_list(node: String, dir: Option<PathBuf>) -> Result<()> {
    let keypair = resolve_owner_keypair(dir.as_deref())?;
    let did = keypair.did();
    let owner = did.method_id();
    let client = NodeClient::new(&node, Some(keypair));

    let url = format!("/api/v1/repos?owner={owner}");
    let repos = crate::http::read_json(client.get_signed(&url).await?, "list repos").await?;
    let repos = repos.as_array().context("expected array")?;

    if repos.is_empty() {
        println!("No repositories found for {owner}");
        return Ok(());
    }

    println!("Repositories ({owner}...)");
    println!();
    for r in repos {
        let name = sanitize_node_msg(r["name"].as_str().unwrap_or("?"));
        let desc = sanitize_node_msg(r["description"].as_str().unwrap_or(""));
        let public = r["is_public"].as_bool().unwrap_or(true);
        let updated = sanitize_node_msg(r["updated_at"].as_str().unwrap_or("?"));
        let updated = crate::text::truncate(&updated, 10);
        let vis = if public { "public" } else { "private" };
        println!("  {name:<24}  {vis:<8}  {updated}  {desc}");
    }
    Ok(())
}

async fn cmd_clone(name: String, node: String, dir: Option<PathBuf>) -> Result<()> {
    // Owner is taken from an explicit `owner/name`, else the LOCAL identity —
    // never the node's own DID. A missing repo then surfaces as the helper's
    // clear 404 rather than a clone under an invented owner.
    let (did, repo_name) = resolve_owner_repo_pair(&name, dir.as_deref())?;
    let url = format!("gitlawb://{did}/{repo_name}");
    println!("  cloning {url}");
    let status = std::process::Command::new("git")
        .arg("clone")
        .arg(&url)
        // Point the remote helper at the same node the user selected.
        .env("TWIGPINE_NODE", &node)
        // The helper on PATH may be a build from before the rename.
        .env("GITLAWB_NODE", &node)
        .status()
        .context("failed to run git clone — is git installed?")?;
    if !status.success() {
        anyhow::bail!("git clone failed — does the repo exist on this node?");
    }
    Ok(())
}

async fn cmd_info(repo: String, node: String, dir: Option<PathBuf>) -> Result<()> {
    // Sign when an identity is available so the read-visibility-gated replica
    // sub-fetch below resolves for a private repo's owner (public repos still
    // work anonymously).
    let client = NodeClient::new(&node, load_keypair_from_dir(dir.as_deref()).ok());

    let (owner, name) = resolve_owner_repo_pair(&repo, dir.as_deref())?;

    let resp = client
        .get_maybe_signed(&repo_api_path(&owner, &name)?)
        .await
        .context("failed to connect to node")?;
    // A non-existent (or unreadable/quarantined) repo is a real 404 from the
    // node — surface it plainly instead of printing a stub card with `?` fields
    // and a placeholder owner DID.
    if resp.status().as_u16() == 404 {
        anyhow::bail!("repository '{owner}/{name}' not found");
    }
    // Every other status routes through read_json: a 2xx yields the parsed body,
    // any other non-2xx yields the node's capped + sanitized message, and
    // the error read is bounded rather than buffering the whole hostile body.
    let r = crate::http::read_json(resp, "repo info").await?;

    let owner_did = sanitize_node_msg(r["owner_did"].as_str().unwrap_or(&owner));
    let gitlawb_url = format!("gitlawb://{owner_did}/{name}");
    let http_url = sanitize_node_msg(r["clone_url"].as_str().unwrap_or("?"));

    println!("Repository: {owner}/{name}");
    println!(
        "  ID:         {}",
        sanitize_node_msg(r["id"].as_str().unwrap_or("?"))
    );
    println!("  Owner DID:  {owner_did}");
    println!("  Public:     {}", r["is_public"].as_bool().unwrap_or(true));
    println!(
        "  Branch:     {}",
        sanitize_node_msg(r["default_branch"].as_str().unwrap_or("main"))
    );
    println!("  Clone:      git clone {gitlawb_url}");
    println!("  HTTP URL:   {http_url}");
    println!(
        "  Updated:    {}",
        sanitize_node_msg(r["updated_at"].as_str().unwrap_or("?"))
    );
    if let Some(desc) = r["description"].as_str().filter(|s| !s.is_empty()) {
        println!("  Desc:       {}", sanitize_node_msg(desc));
    }

    // Replica count — failure to fetch is non-fatal (older nodes don't expose this).
    if let Ok(resp) = client
        .get_maybe_signed(&format!("{}/replicas", repo_api_path(&owner, &name)?))
        .await
    {
        if resp.status().is_success() {
            if let Ok(json) =
                decode_success_json::<Value>(resp, "replicas", API_JSON_BODY_CAP).await
            {
                if let Some(count) = json["replica_count"].as_i64() {
                    println!("  Replicas:   {count}");
                }
            }
        }
    }

    Ok(())
}

async fn cmd_replica_register(
    repo: String,
    url: String,
    node: String,
    dir: Option<PathBuf>,
) -> Result<()> {
    let (owner, name) = repo
        .split_once('/')
        .map(|(o, n)| (o.to_string(), n.to_string()))
        .context("use owner/repo format (e.g. did:key:.../myrepo)")?;

    let kp = load_keypair_from_dir(dir.as_deref())
        .context("identity not found — run `twigpine identity new` first")?;
    let client = NodeClient::new(&node, Some(kp));

    let body = serde_json::to_vec(&json!({ "url": url }))?;
    let resp = client
        .put(
            &format!("{}/replicas", repo_api_path(&owner, &name)?),
            &body,
        )
        .await
        .context("failed to connect to origin node")?;

    let body = crate::http::read_json(resp, "replica register").await?;

    let count = body["replica_count"].as_i64().unwrap_or(0);
    println!("Registered as replica of {owner}/{name}");
    println!("  Your URL:   {url}");
    println!("  Replicas:   {count} total");
    println!();
    println!("Next: ensure your node has a copy of the repo —");
    println!("  git clone gitlawb://{owner}/{name}");
    Ok(())
}

async fn cmd_replica_unregister(repo: String, node: String, dir: Option<PathBuf>) -> Result<()> {
    let (owner, name) = repo
        .split_once('/')
        .map(|(o, n)| (o.to_string(), n.to_string()))
        .context("use owner/repo format")?;

    let kp = load_keypair_from_dir(dir.as_deref())
        .context("identity not found — run `twigpine identity new` first")?;
    let client = NodeClient::new(&node, Some(kp));

    let resp = client
        .delete(&format!("{}/replicas", repo_api_path(&owner, &name)?), b"")
        .await
        .context("failed to connect to origin node")?;

    let body = crate::http::read_json(resp, "replica unregister").await?;

    let count = body["replica_count"].as_i64().unwrap_or(0);
    println!("Unregistered as replica of {owner}/{name}  ({count} replicas remaining)");
    Ok(())
}

async fn cmd_replicas(repo: String, node: String, dir: Option<PathBuf>) -> Result<()> {
    let (owner, name) = repo
        .split_once('/')
        .map(|(o, n)| (o.to_string(), n.to_string()))
        .context("use owner/repo format")?;

    // Read-visibility-gated: public repos list anonymously, private repos need
    // the owner's signature. Sign when an identity is available.
    let client = NodeClient::new(&node, load_keypair_from_dir(dir.as_deref()).ok());
    let resp = client
        .get_maybe_signed(&format!("{}/replicas", repo_api_path(&owner, &name)?))
        .await
        .context("failed to connect to node")?;
    let body = crate::http::read_json(resp, "replicas list").await?;

    let count = body["replica_count"].as_i64().unwrap_or(0);
    println!("{owner}/{name}: {count} replicas");
    if let Some(arr) = body["replicas"].as_array() {
        for r in arr {
            let did = sanitize_node_msg(r["replica_did"].as_str().unwrap_or("?"));
            let url = sanitize_node_msg(r["replica_url"].as_str().unwrap_or("?"));
            let registered = sanitize_node_msg(r["registered_at"].as_str().unwrap_or("?"));
            let registered = crate::text::truncate(&registered, 10);
            println!("  {registered}  {did}  →  {url}");
        }
    }
    Ok(())
}

pub(crate) async fn cmd_commits(
    repo: String,
    branch: String,
    limit: u32,
    node: String,
    dir: Option<PathBuf>,
) -> Result<()> {
    // Sign when an identity is available so a private repo's owner can read their
    // own commits; `owner/name` against a public repo still works anonymously.
    // An absent identity file falls back to an anonymous read; a file that is
    // there but unreadable or unparseable is a local failure and propagates.
    let keypair = match load_keypair_from_dir(dir.as_deref()) {
        Ok(kp) => Some(kp),
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
        {
            None
        }
        Err(e) => return Err(e),
    };
    let client = NodeClient::new(&node, keypair);

    let (owner, name) = resolve_owner_repo_pair(&repo, dir.as_deref())?;

    // Signed as sent, so encode here: reqwest would otherwise percent-encode a
    // non-ASCII branch after signing and the node would reject the signature.
    let url = format!(
        "{}/commits?branch={}&limit={limit}",
        repo_api_path(&owner, &name)?,
        urlencoding::encode(&branch)
    );
    let resp = crate::http::read_json(client.get_maybe_signed(&url).await?, "commits").await?;

    let commits = resp["commits"].as_array().cloned().unwrap_or_default();
    if commits.is_empty() {
        println!("No commits on {branch} in {owner}/{name}");
        return Ok(());
    }

    println!("Commits on {branch} ({owner}/{name})");
    println!();
    for c in &commits {
        let sha = c["hash"]
            .as_str()
            .or_else(|| c["sha"].as_str())
            .or_else(|| c["oid"].as_str())
            .unwrap_or("?");
        let sha = sanitize_node_msg(sha);
        let short_sha = crate::text::truncate(&sha, 10);
        let msg = c["message"].as_str().unwrap_or("(no message)");
        let first_line = sanitize_node_msg(msg.lines().next().unwrap_or(msg));
        let author = c["author_name"]
            .as_str()
            .or_else(|| c["author"].as_str())
            .unwrap_or("?");
        let date = sanitize_node_msg(
            c["date"]
                .as_str()
                .or_else(|| c["committer_date"].as_str())
                .unwrap_or("?"),
        );
        let date = crate::text::truncate(&date, 10);
        println!(
            "  {short_sha}  {date}  {first_line}  ({})",
            sanitize_node_msg(author)
        );
    }
    Ok(())
}

async fn cmd_fork(
    repo: String,
    name: Option<String>,
    node: String,
    dir: Option<PathBuf>,
) -> Result<()> {
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    let client = NodeClient::new(&node, Some(keypair));

    let (owner, repo_name) = if let Some((o, r)) = repo.split_once('/') {
        (o.to_string(), r.to_string())
    } else {
        anyhow::bail!("repo must be in <owner>/<repo> format for fork");
    };

    let body = serde_json::to_vec(&serde_json::json!({ "name": name }))?;
    let resp = client
        .post(
            &format!("{}/fork", repo_api_path(&owner, &repo_name)?),
            &body,
        )
        .await
        .context("failed to connect to node")?;
    // Status before body: a rate-limit brake or any other non-JSON denial must
    // read as the denial, not as "invalid JSON response".
    let result: Value = json_or_denial("fork", resp).await?;

    let fork_name = sanitize_node_msg(result["name"].as_str().unwrap_or(&repo_name));
    let owner_did = sanitize_node_msg(result["owner_did"].as_str().unwrap_or("?"));
    println!("⑂  Forked {owner}/{repo_name} → {fork_name}");
    println!("   Clone: git clone gitlawb://{owner_did}/{fork_name}");
    Ok(())
}

pub(crate) fn split_owner_repo(repo: &str) -> Option<(&str, &str)> {
    repo.split_once('/')
}

/// Split an explicit owner/name, or resolve a bare name using only the local identity.
pub(crate) fn resolve_owner_repo_pair(
    repo: &str,
    dir: Option<&std::path::Path>,
) -> Result<(String, String)> {
    if let Some((o, r)) = split_owner_repo(repo) {
        Ok((o.to_string(), r.to_string()))
    } else {
        let owner = resolve_owner_did(dir)?;
        Ok((owner, repo.to_string()))
    }
}

async fn cmd_label_add(
    repo: String,
    label: String,
    node: String,
    dir: Option<PathBuf>,
) -> Result<()> {
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    let (owner, name) = resolve_owner_repo_pair(&repo, dir.as_deref())?;
    let client = NodeClient::new(&node, Some(keypair));

    let body = serde_json::to_vec(&serde_json::json!({ "label": label }))?;
    let resp = client
        .post(&format!("{}/labels", repo_api_path(&owner, &name)?), &body)
        .await
        .context("failed to connect to node")?;
    let result: Value = json_or_denial("add label", resp).await?;

    let added = result["added"].as_bool().unwrap_or(true);
    if added {
        println!("+ Label added: {label} on {owner}/{name}");
    } else {
        println!("  Label already present: {label} on {owner}/{name}");
    }
    Ok(())
}

async fn cmd_label_remove(
    repo: String,
    label: String,
    node: String,
    dir: Option<PathBuf>,
) -> Result<()> {
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    let (owner, name) = resolve_owner_repo_pair(&repo, dir.as_deref())?;
    let client = NodeClient::new(&node, Some(keypair));

    let resp = client
        .delete(
            &format!(
                "{}/labels/{}",
                repo_api_path(&owner, &name)?,
                path_segment(&label)?
            ),
            &[],
        )
        .await
        .context("failed to connect to node")?;
    // Parsed only to reject a denial; the success body carries nothing to print.
    json_or_denial::<Value>("remove label", resp).await?;

    println!("- Label removed: {label} from {owner}/{name}");
    Ok(())
}

async fn cmd_label_list(repo: String, node: String, dir: Option<PathBuf>) -> Result<()> {
    let (owner, name) = resolve_owner_repo_pair(&repo, dir.as_deref())?;
    // Read-visibility-gated like the sibling read surfaces (replicas, protected
    // branches): sign when an identity is available so a private-repo owner can
    // read their own labels, while public repos stay anonymously listable.
    let client = NodeClient::new(&node, load_keypair_from_dir(dir.as_deref()).ok());

    // Marry both refactors: main's get_maybe_signed (read-visibility gating —
    // public repos stay anon-listable, private-repo owner signs) carrying the
    // PR's read_json status-check-before-parse (#186: bounded error read, no
    // parse-before-status). get_authed from the PR is dropped in favor of
    // get_maybe_signed so the visibility gate is preserved.
    let resp = crate::http::read_json(
        client
            .get_maybe_signed(&format!("{}/labels", repo_api_path(&owner, &name)?))
            .await
            .context("failed to connect to node")?,
        "list labels",
    )
    .await?;

    let labels = resp["labels"].as_array().cloned().unwrap_or_default();
    if labels.is_empty() {
        println!("No labels on {owner}/{name}");
    } else {
        println!("Labels on {owner}/{name}:");
        for l in &labels {
            println!("  · {}", sanitize_node_msg(l.as_str().unwrap_or("?")));
        }
    }
    Ok(())
}

/// Parse the protected-branch list from the node's `GET /branches/protected`
/// response. The endpoint returns `{"protected_branches": [...], "count": N}`
/// (see `crates/twigpine-node/src/api/protect.rs`); each entry may be a plain
/// branch-name string or an object carrying a `name` field.
fn parse_protected_branches(val: &Value) -> Result<Vec<String>> {
    let branches = val
        .get("protected_branches")
        .and_then(Value::as_array)
        .context("protected branches response missing protected_branches array")?;
    branches
        .iter()
        .map(|b| {
            b.as_str()
                .map(String::from)
                .or_else(|| b.get("name").and_then(Value::as_str).map(String::from))
                .context("protected branches response carries an entry without a branch name")
        })
        .collect()
}

async fn cmd_owner(repo: String, node: String, dir: Option<PathBuf>, json_out: bool) -> Result<()> {
    let keypair = load_keypair_from_dir(dir.as_deref())?;
    let my_did = keypair.did().to_string();
    let my_short = my_did.split(':').next_back().unwrap_or(&my_did).to_string();

    let (owner, name) = resolve_owner_repo_pair(&repo, dir.as_deref())?;
    // Sign with the loaded identity so the read-visibility-gated protected-branch
    // fetch below works on the owner's own private repos.
    let client = NodeClient::new(&node, Some(keypair));

    // Fetch repo info (get_repo is read-visibility-gated; sign so the owner can
    // inspect their own private repo).
    let resp = client
        .get_maybe_signed(&repo_api_path(&owner, &name)?)
        .await
        .context("failed to connect to node")?;
    if !resp.status().is_success() {
        anyhow::bail!("repo not found: {owner}/{name}");
    }
    let info: Value = decode_success_json(resp, "repo", API_JSON_BODY_CAP).await?;
    let owner_did = info["owner_did"].as_str().unwrap_or(&owner).to_string();
    let owner_short = owner_did
        .split(':')
        .next_back()
        .unwrap_or(&owner_did)
        .to_string();
    let is_owner = my_did == owner_did || my_short == owner_short;

    // Fetch protected branches (read-visibility-gated; signed via the client).
    let resp = client
        .get_maybe_signed(&format!(
            "{}/branches/protected",
            repo_api_path(&owner, &name)?
        ))
        .await
        .context("failed to connect to node")?;
    let val = crate::http::read_json(resp, "protected branches").await?;
    let protected = parse_protected_branches(&val)?;

    if json_out {
        let out = json!({
            "repo": format!("{owner_short}/{name}"),
            "owner_did": owner_did,
            "my_did": my_did,
            "is_owner": is_owner,
            "protected_branches": protected,
            "can_push_protected": is_owner,
        });
        println!("{}", crate::http::terminal_json(&out)?);
    } else {
        println!("Repo:       {}/{name}", sanitize_node_msg(&owner_short));
        println!("Owner:      {}", sanitize_node_msg(&owner_did));
        println!("You:        {my_did}");
        println!("Is owner:   {}", if is_owner { "yes" } else { "no" });
        if protected.is_empty() {
            println!("Protected:  (none)");
        } else {
            let shown: Vec<_> = protected
                .iter()
                .map(|branch| sanitize_node_msg(branch))
                .collect();
            println!("Protected:  {}", shown.join(", "));
            for branch in &shown {
                let can = if is_owner { "yes" } else { "no (not owner)" };
                println!("Can push:   {branch} → {can}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parse_protected_branches_reads_node_shape() {
        use serde_json::json;
        assert_eq!(
            parse_protected_branches(&json!({"protected_branches":["main","release"],"count":2}))
                .unwrap(),
            vec!["main".to_string(), "release".to_string()]
        );
        assert!(parse_protected_branches(&json!({"count":0})).is_err());
        assert!(
            parse_protected_branches(&json!({"protected_branches":[],"count":0}))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            parse_protected_branches(&json!({"protected_branches":[{"name":"main"}]})).unwrap(),
            vec!["main".to_string()]
        );
        assert!(parse_protected_branches(&json!({"protected_branches":[{}]})).is_err());
    }

    fn write_identity(dir: &TempDir) {
        let kp = twigpine_core::identity::Keypair::generate();
        let pem = kp.to_pem().unwrap();
        std::fs::write(dir.path().join("identity.pem"), pem.as_bytes()).unwrap();
    }

    #[test]
    fn test_resolve_owner_did_uses_keypair() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let owner = resolve_owner_did(Some(dir.path())).unwrap();
        // Should be the key segment of a did:key DID — starts with 'z'
        assert!(owner.starts_with('z'));
        assert!(!owner.contains(':'));
    }

    async fn fork_against(status: usize, headers: &[(&str, &str)], body: &str) -> String {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        let mut m = server
            .mock("POST", "/api/v1/repos/alice/myrepo/fork")
            .with_status(status);
        for (k, v) in headers {
            m = m.with_header(*k, v);
        }
        let _m = m.with_body(body).create_async().await;
        let err = cmd_fork(
            "alice/myrepo".to_string(),
            None,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .expect_err("a 429 must not be reported as success");
        format!("{err:#}")
    }

    /// Same shape as `twigpine profile set`: the fork route gained a per-IP brake, so
    /// a 429 with a non-JSON body has to read as a rate limit rather than as a
    /// parse failure.
    #[tokio::test]
    async fn fork_surfaces_a_rate_limit_brake_not_invalid_json() {
        let err = fork_against(
            429,
            &[("x-twigpine-error", "rate_limited")],
            r#"{"error":"rate_limited","message":"rate limit exceeded — try again later"}"#,
        )
        .await;
        assert!(!err.contains("invalid JSON"), "got: {err}");
        assert!(err.contains("rate_limited"), "got: {err}");

        let err = fork_against(429, &[], "rate limit exceeded — try again later").await;
        assert!(!err.contains("invalid JSON"), "got: {err}");
        assert!(err.contains("429"), "got: {err}");
        assert!(err.contains("rate limit exceeded"), "got: {err}");
    }

    #[tokio::test]
    async fn test_cmd_create_success() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("POST", "/api/v1/repos")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"name":"myrepo","clone_url":"gitlawb://did:key:z6Mk/myrepo","description":null}"#)
            .create_async()
            .await;

        cmd_create(
            "myrepo".to_string(),
            None,
            true,
            "main".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_fetch_node_web_url_with_web_url() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"web_url":"https://example.com","did":"did:key:z6Mk"}"#)
            .create_async()
            .await;

        let web_url = fetch_node_web_url(&server.url()).await;
        assert_eq!(web_url.as_deref(), Some("https://example.com"));
    }

    #[tokio::test]
    async fn test_fetch_node_web_url_trims_trailing_slash() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"web_url":"https://example.com/"}"#)
            .create_async()
            .await;

        let web_url = fetch_node_web_url(&server.url()).await;
        assert_eq!(web_url.as_deref(), Some("https://example.com"));
    }

    #[tokio::test]
    async fn test_fetch_node_web_url_without_web_url() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"did":"did:key:z6Mk"}"#)
            .create_async()
            .await;

        let web_url = fetch_node_web_url(&server.url()).await;
        assert_eq!(web_url, None);
    }

    #[tokio::test]
    async fn test_fetch_node_web_url_empty_string() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"web_url":""}"#)
            .create_async()
            .await;

        let web_url = fetch_node_web_url(&server.url()).await;
        assert_eq!(web_url, None);
    }

    #[tokio::test]
    async fn test_fetch_node_web_url_whitespace_only() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"web_url":"   "}"#)
            .create_async()
            .await;

        let web_url = fetch_node_web_url(&server.url()).await;
        assert_eq!(web_url, None);
    }

    #[tokio::test]
    async fn test_fetch_node_web_url_server_error() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/")
            .with_status(500)
            .create_async()
            .await;

        let web_url = fetch_node_web_url(&server.url()).await;
        assert_eq!(web_url, None);
    }

    /// A node advertising a present-but-malformed web_url (not an absolute
    /// http(s) URL) must not yield a View link — and must warn, since a
    /// malformed advertisement means the node is misconfigured (#370).
    #[tokio::test]
    async fn test_fetch_node_web_url_malformed_value_is_rejected() {
        for bad in [
            "gitlawb.com",
            "not a url",
            "ftp://files.example.com",
            // Query/fragment corrupt the appended /{owner}/{repo} path.
            "https://example.com?a=1",
            "https://example.com/#faq",
        ] {
            let mut server = mockito::Server::new_async().await;
            let _m = server
                .mock("GET", "/")
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(format!(r#"{{"web_url":"{bad}"}}"#))
                .create_async()
                .await;

            let web_url = fetch_node_web_url(&server.url()).await;
            assert_eq!(
                web_url, None,
                "malformed web_url {bad:?} must not render a View link"
            );
        }
    }

    /// A transport-level failure (connection refused) degrades to None but is
    /// no longer silent: the request error is surfaced on stderr so an
    /// unreachable node isn't indistinguishable from one without a web_url.
    #[tokio::test]
    async fn test_fetch_node_web_url_connection_refused_warns() {
        // Port 1 on localhost is reserved (tcpmux) and refuses connections.
        let web_url = fetch_node_web_url("http://127.0.0.1:1").await;
        assert_eq!(web_url, None);
    }

    /// A hostile node can smuggle ANSI/bell/bidi controls inside a web_url that
    /// still passes http(s) URL parsing — those bytes would reach the terminal
    /// verbatim through the View: line. The advertised value must be rejected
    /// outright: no control byte may survive into the returned string.
    #[tokio::test]
    async fn test_fetch_node_web_url_rejects_control_bytes() {
        for bad in [
            "https://example.com/\x1b[31mred",      // ANSI CSI escape in path
            "https://example.com\x07",              // bell
            "https://ex\u{202e}ample.com",          // bidi override (RLO)
            "https://example.com/\u{200f}",         // RLM format char
            "\x1b]0;title\x07https://evil.example", // OSC title-set prefix
        ] {
            let mut server = mockito::Server::new_async().await;
            let _m = server
                .mock("GET", "/")
                .with_status(200)
                .with_header("content-type", "application/json")
                // serde_json escapes the control bytes so the body is VALID
                // JSON — a raw literal would make parse fail and the test
                // would pass without reaching the control check at all.
                .with_body(serde_json::json!({"web_url": bad}).to_string())
                .create_async()
                .await;

            let web_url = fetch_node_web_url(&server.url()).await;
            assert_eq!(
                web_url, None,
                "web_url with control bytes {bad:?} must be rejected"
            );
        }
    }

    /// An oversized or half-read `GET /` body must warn, not silently
    /// classify as "no web front-end": a cut body fails JSON parse, which is
    /// indistinguishable from a node that advertised nothing without the
    /// truncated flag. Removing the flag check makes this test pass
    /// vacuously through the parse-fail arm.
    #[test]
    fn web_url_from_info_body_warns_on_truncated_reads() {
        for (body, label) in [
            (
                crate::http::CappedBody {
                    text: r#"{"web_url":"https://x"#.repeat(2000),
                    truncated: true,
                    read_failed: false,
                },
                "truncated",
            ),
            (
                crate::http::CappedBody {
                    text: r#"{"web_url":"https://x"#.to_string(),
                    truncated: false,
                    read_failed: true,
                },
                "read_failed",
            ),
        ] {
            let err = web_url_from_info_body(&body)
                .expect_err(&format!("{label} body must warn, not silently classify"));
            assert!(
                err.contains("oversized or could not be read"),
                "{label}: got {err}"
            );
        }
        // A clean body missing web_url still classifies as a silent None.
        let clean = crate::http::CappedBody {
            text: r#"{"did":"did:key:x"}"#.to_string(),
            truncated: false,
            read_failed: false,
        };
        assert_eq!(web_url_from_info_body(&clean).unwrap(), None);
    }

    /// Percent-encoded bidi must not slip past the literal scan: a node
    /// advertising `https://example.com/%E2%80%AE` serves wire bytes with no
    /// Cf code point, but a browser decodes it into a reordering character
    /// on the rendered View: link (INV-6).
    #[test]
    fn web_url_from_info_body_rejects_percent_encoded_bidi() {
        let body = crate::http::CappedBody {
            text: r#"{"web_url":"https://example.com/%E2%80%AE"}"#.to_string(),
            truncated: false,
            read_failed: false,
        };
        let err = web_url_from_info_body(&body).expect_err("percent-encoded bidi must be rejected");
        assert!(err.contains("bidi"), "got {err}");
    }

    #[tokio::test]
    async fn test_fetch_node_web_url_validates_after_trimming() {
        // Trailing slash is trimmed before validation; result stays usable.
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"web_url":"http://localhost:8080/ui/"}"#)
            .create_async()
            .await;

        let web_url = fetch_node_web_url(&server.url()).await;
        assert_eq!(web_url.as_deref(), Some("http://localhost:8080/ui"));
    }

    /// A remote node that advertises `web_url` with userinfo (`user@`,
    /// `user:pass@`) must be dropped: the value is reprinted on the `View:`
    /// line, and a credential embedded in the URL would land in terminal
    /// scrollback and CI logs. Mirrors the node-side boot validation.
    #[tokio::test]
    async fn test_fetch_node_web_url_rejects_userinfo() {
        for bad in [
            "https://user@example.com",
            "https://user:secret@example.com",
        ] {
            let mut server = mockito::Server::new_async().await;
            let _m = server
                .mock("GET", "/")
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(format!(r#"{{"web_url":"{}"}}"#, bad))
                .create_async()
                .await;

            let web_url = fetch_node_web_url(&server.url()).await;
            assert_eq!(
                web_url, None,
                "web_url with userinfo {bad:?} must be rejected"
            );
        }
    }

    /// A non-success status must still return None (View link is cosmetic) but
    /// the status surfaces as a user-visible stderr warning instead of being
    /// swallowed silently (#370 review).
    #[tokio::test]
    async fn test_fetch_node_web_url_non_success_warns_with_status() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/")
            .with_status(503)
            .create_async()
            .await;

        let web_url = fetch_node_web_url(&server.url()).await;
        assert_eq!(web_url, None);
        // The warning itself goes to stderr; mockito can't capture it here, so
        // this asserts only the None contract. Manual check: run against a
        // 503-ing node and observe "node info request returned 503" on stderr.
    }

    #[tokio::test]
    async fn test_cmd_create_server_error() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("POST", "/api/v1/repos")
            .with_status(409)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repository already exists"}"#)
            .expect(1)
            .create_async()
            .await;

        let result = cmd_create(
            "myrepo".to_string(),
            None,
            true,
            "main".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await;

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("already exists"));
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_list_empty() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos\?owner=".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"[]"#)
            .create_async()
            .await;

        cmd_list(server.url(), Some(dir.path().to_path_buf()))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_list_with_repos() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", mockito::Matcher::Regex(r"^/api/v1/repos\?owner=".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"[{"name":"testrepo","description":"a test","is_public":true,"updated_at":"2026-03-18T00:00:00Z"}]"#)
            .create_async()
            .await;

        cmd_list(server.url(), Some(dir.path().to_path_buf()))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_list_sends_owner_query_param() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos\?owner=z".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"[{"name":"myrepo","is_public":true,"updated_at":"2026-03-20T00:00:00Z"}]"#,
            )
            .create_async()
            .await;

        cmd_list(server.url(), Some(dir.path().to_path_buf()))
            .await
            .unwrap();
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn cmd_list_repos_surfaces_denial() {
        // A node error must Err with the status, not trip the vague "expected
        // array" fallback that hides the node's actual response.
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos\?owner=".to_string()),
            )
            .with_status(500)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"boom"}"#)
            .expect(1)
            .create_async()
            .await;

        let err = cmd_list(server.url(), Some(dir.path().to_path_buf()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("500"), "got: {err}");
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_commits_empty() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/commits".to_string()),
            )
            // An identity is supplied, so get_maybe_signed must sign the request.
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"commits":[]}"#)
            .create_async()
            .await;

        cmd_commits(
            "myrepo".to_string(),
            "main".to_string(),
            20,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    /// A valid non-ASCII branch name is percent-encoded on the wire by reqwest, so
    /// the signature must be computed over the encoded target or the node 401s it.
    #[tokio::test]
    async fn test_cmd_commits_signs_the_encoded_branch() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let m = server
            .mock(
                "GET",
                "/api/v1/repos/alice/myrepo/commits?branch=caf%C3%A9&limit=20",
            )
            .match_request(crate::http::signature_binds_wire_target)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"commits":[]}"#)
            .expect(1)
            .create_async()
            .await;

        cmd_commits(
            "alice/myrepo".to_string(),
            "café".to_string(),
            20,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
        m.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_commits_with_data() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/commits".to_string()),
            )
            // An identity is supplied, so get_maybe_signed must sign the request.
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"commits":[{"sha":"abc1234567","message":"initial commit","author_name":"alice","date":"2026-03-18T00:00:00Z"}]}"#)
            .create_async()
            .await;

        cmd_commits(
            "myrepo".to_string(),
            "main".to_string(),
            20,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    // An identity file that exists but will not parse is a local failure, not an
    // absent identity: it must surface, not silently downgrade to an anonymous
    // read whose private-repo denial hides the cause.
    #[tokio::test]
    async fn test_cmd_commits_corrupt_identity_is_an_error_not_anonymous() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("identity.pem"), "not a pem").unwrap();

        let mut server = mockito::Server::new_async().await;
        let m = server
            .mock("GET", mockito::Matcher::Any)
            .with_status(200)
            .with_body(r#"{"commits":[]}"#)
            .expect(0)
            .create_async()
            .await;

        let err = cmd_commits(
            "alice/myrepo".to_string(),
            "main".to_string(),
            20,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .expect_err("a corrupt identity must fail the command");
        assert!(
            format!("{err:#}").contains("keypair"),
            "the PEM error must surface, got: {err:#}"
        );
        m.assert_async().await;
    }

    // Empty dir → no identity → get_maybe_signed must fall back to an anonymous
    // GET (the public-repo path). `owner/name` needs no local identity, so this
    // is the negative twin of the #115 signing fix. Assert NO signature header.
    #[tokio::test]
    async fn test_cmd_commits_anonymous_when_no_identity() {
        let dir = TempDir::new().unwrap();

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/owner/pubrepo/commits".to_string()),
            )
            .match_header("signature", mockito::Matcher::Missing)
            .match_header("signature-input", mockito::Matcher::Missing)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"commits":[]}"#)
            .create_async()
            .await;

        cmd_commits(
            "owner/pubrepo".to_string(),
            "main".to_string(),
            20,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_fork_success() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "POST",
                mockito::Matcher::Regex(r"^/api/v1/repos/alice/myrepo/fork$".to_string()),
            )
            .with_status(201)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"id":"fork-1","name":"myrepo","owner_did":"did:key:z6MkMe","is_public":true}"#,
            )
            .create_async()
            .await;

        cmd_fork(
            "alice/myrepo".to_string(),
            None,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_fork_conflict_error() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "POST",
                mockito::Matcher::Regex(r"^/api/v1/repos/alice/myrepo/fork$".to_string()),
            )
            .with_status(400)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"you already have a repo named myrepo"}"#)
            .expect(1)
            .create_async()
            .await;

        let err = cmd_fork(
            "alice/myrepo".to_string(),
            None,
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("already have a repo"),
            "got: {err}"
        );
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_fork_requires_owner_slash_repo() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let err = cmd_fork(
            "myrepo".to_string(), // no owner/ prefix
            None,
            "http://unused".to_string(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("owner>/<repo"), "got: {err}");
    }

    #[tokio::test]
    async fn test_cmd_label_add_success() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "POST",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/labels$".to_string()),
            )
            .with_status(201)
            .with_header("content-type", "application/json")
            .with_body(r#"{"label":"language:rust","added":true}"#)
            .create_async()
            .await;

        cmd_label_add(
            "myrepo".to_string(),
            "language:rust".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn remaining_url_encoding_label_remove() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        let m = server
            .mock(
                "DELETE",
                "/api/v1/repos/alice/demo/labels/topic%2Fnotes%20%23%25",
            )
            .match_request(crate::http::signature_binds_wire_target)
            .with_status(200)
            .with_body("{}")
            .create_async()
            .await;
        cmd_label_remove(
            "alice/demo".into(),
            "topic/notes #%".into(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
        m.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_label_remove_success() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "DELETE",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/labels/language%3Arust$".to_string(),
                ),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"label":"language:rust","removed":true}"#)
            .create_async()
            .await;

        cmd_label_remove(
            "myrepo".to_string(),
            "language:rust".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_label_list_empty() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/labels$".to_string()),
            )
            // Identity is loaded, so get_maybe_signed must sign — requiring the
            // header guards against a regression back to bare get().
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"labels":[]}"#)
            .create_async()
            .await;

        cmd_label_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_label_list_with_labels() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/labels$".to_string()),
            )
            // Identity is loaded, so get_maybe_signed must sign — requiring the
            // header guards against a regression back to bare get().
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"labels":["language:rust","topic:defi"]}"#)
            .create_async()
            .await;

        cmd_label_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_label_list_anonymous_when_no_identity() {
        // Empty dir → no identity → get_maybe_signed must fall back to an
        // anonymous GET (the public-repo path). Assert NO signature header.
        let dir = TempDir::new().unwrap();

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", mockito::Matcher::Regex(r"/labels$".to_string()))
            .match_header("signature", mockito::Matcher::Missing)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"labels":[]}"#)
            .create_async()
            .await;

        cmd_label_list(
            "owner/pubrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_label_list_404_errors() {
        // A non-reader of a private repo gets 404 from the now-gated endpoint.
        // The client must surface that as an error, not print "No labels" and
        // exit 0 (the error body has no `labels` key).
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/labels$".to_string()),
            )
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repo not found"}"#)
            .create_async()
            .await;

        let err = cmd_label_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("list labels failed (404")
                && err.to_string().contains("repo not found"),
            "got: {err}"
        );
    }

    #[tokio::test]
    async fn test_cmd_label_list_non_json_error_surfaces_status() {
        // A non-2xx response with a non-JSON body (e.g. a proxy 502) must still
        // surface the HTTP status, not collapse to a bare JSON-parse error.
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo/labels$".to_string()),
            )
            .with_status(502)
            .with_header("content-type", "text/html")
            .with_body("<html>502 Bad Gateway</html>")
            .create_async()
            .await;

        let err = cmd_label_list(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("list labels failed (502"),
            "got: {err}"
        );
    }

    #[tokio::test]
    async fn test_cmd_owner_is_owner() {
        let dir = TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        let pem = kp.to_pem().unwrap();
        std::fs::write(dir.path().join("identity.pem"), pem.as_bytes()).unwrap();
        let did = kp.did().to_string();
        let short = did.split(':').next_back().unwrap().to_string();

        let mut server = mockito::Server::new_async().await;
        // Both fetches are read-visibility-gated; with an identity loaded they
        // must be signed. Requiring the header guards a regression to get().
        let _repo = server
            .mock(
                "GET",
                mockito::Matcher::Regex(format!(r"^/api/v1/repos/{short}/myrepo$")),
            )
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"name":"myrepo","owner_did":"{did}","is_public":true}}"#
            ))
            .create_async()
            .await;
        let _prot = server
            .mock(
                "GET",
                mockito::Matcher::Regex(format!(
                    r"^/api/v1/repos/{short}/myrepo/branches/protected$"
                )),
            )
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"protected_branches":["main"],"count":1}"#)
            .create_async()
            .await;

        cmd_owner(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
            false,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_owner_not_owner() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _repo = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo$".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"name":"myrepo","owner_did":"did:key:z6MkSomeOtherOwner","is_public":true}"#,
            )
            .create_async()
            .await;
        let _prot = server
            .mock(
                "GET",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/branches/protected$".to_string(),
                ),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"protected_branches":["main","release"],"count":2}"#)
            .create_async()
            .await;

        cmd_owner(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
            false,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_owner_json_output() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _repo = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo$".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"name":"myrepo","owner_did":"did:key:z6MkSomeOtherOwner","is_public":true}"#,
            )
            .create_async()
            .await;
        let _prot = server
            .mock(
                "GET",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/branches/protected$".to_string(),
                ),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"protected_branches":["main"],"count":1}"#)
            .create_async()
            .await;

        cmd_owner(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
            true,
        )
        .await
        .unwrap();
    }

    async fn owner_repo_ok(server: &mut mockito::ServerGuard) -> mockito::Mock {
        server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/myrepo$".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"name":"myrepo","owner_did":"did:key:z6MkSomeOtherOwner","is_public":true}"#,
            )
            .expect(1)
            .create_async()
            .await
    }

    async fn protected_branches_response(
        server: &mut mockito::ServerGuard,
        status: usize,
        body: &'static str,
    ) -> mockito::Mock {
        server
            .mock(
                "GET",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/[^/]+/myrepo/branches/protected$".to_string(),
                ),
            )
            .with_status(status)
            .with_header("content-type", "application/json")
            .with_body(body)
            .expect(1)
            .create_async()
            .await
    }

    #[tokio::test]
    async fn cmd_owner_surfaces_protected_branch_error_in_json() {
        for (status, body, message) in [
            (
                500usize,
                r#"{"message":"database unavailable"}"#,
                "database unavailable",
            ),
            (403, r#"{"message":"forbidden"}"#, "forbidden"),
        ] {
            let dir = TempDir::new().unwrap();
            write_identity(&dir);

            let mut server = mockito::Server::new_async().await;
            let _repo = owner_repo_ok(&mut server).await;
            let _prot = protected_branches_response(&mut server, status, body).await;

            let err = cmd_owner(
                "myrepo".to_string(),
                server.url(),
                Some(dir.path().to_path_buf()),
                true,
            )
            .await
            .unwrap_err();
            assert!(
                err.to_string()
                    .contains(&format!("protected branches failed ({status}")),
                "got: {err}"
            );
            assert!(err.to_string().contains(message), "got: {err}");
            _prot.assert_async().await;
        }
    }

    #[tokio::test]
    async fn cmd_owner_surfaces_malformed_protected_branch_json() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _repo = owner_repo_ok(&mut server).await;
        let _prot = protected_branches_response(&mut server, 200, "not json").await;

        let err = cmd_owner(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid JSON in protected branches response"),
            "got: {err}"
        );
        _prot.assert_async().await;
    }

    #[tokio::test]
    async fn cmd_owner_surfaces_missing_protected_branch_array() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _repo = owner_repo_ok(&mut server).await;
        let _prot = protected_branches_response(&mut server, 200, r#"{"count":0}"#).await;

        let err = cmd_owner(
            "myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("missing protected_branches array"),
            "got: {err}"
        );
        _prot.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_owner_repo_not_found() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _repo = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/[^/]+/ghost$".to_string()),
            )
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"not found"}"#)
            .expect(1)
            .create_async()
            .await;

        let err = cmd_owner(
            "ghost".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
            false,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("not found"), "got: {err}");
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _repo.assert_async().await;
    }

    // ── Gated CLI reads surface node denials, not empty renders (#123) ──

    #[tokio::test]
    async fn cmd_commits_surfaces_denial_not_empty() {
        // A gated 404 must Err, not print "No commits" as if the repo were empty.
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/alice/secret/commits".to_string()),
            )
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repository 'alice/secret' not found"}"#)
            .expect(1)
            .create_async()
            .await;
        let result = cmd_commits(
            "alice/secret".to_string(),
            "main".to_string(),
            20,
            server.url(),
            None,
        )
        .await;
        assert!(result.is_err(), "cmd_commits must Err on 404");
        assert!(result.unwrap_err().to_string().contains("not found"));
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn cmd_label_list_surfaces_denial_not_empty() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/alice/secret/labels".to_string()),
            )
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repository 'alice/secret' not found"}"#)
            .expect(1)
            .create_async()
            .await;
        let result = cmd_label_list("alice/secret".to_string(), server.url(), None).await;
        assert!(result.is_err(), "cmd_label_list must Err on 404");
        // Prove the mocked route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    // cmd_info keeps its bespoke 404 message ahead of read_json...
    #[tokio::test]
    async fn cmd_info_404_keeps_bespoke_message() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/api/v1/repos/alice/secret")
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"gone"}"#)
            .expect(1)
            .create_async()
            .await;
        let err = cmd_info("alice/secret".to_string(), server.url(), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("repository 'alice/secret' not found"),
            "bespoke 404 text lost: {err}"
        );
        _m.assert_async().await;
    }

    // ...and every other non-2xx routes through read_json (capped + sanitized).
    #[tokio::test]
    async fn cmd_info_500_routes_through_read_json() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/api/v1/repos/alice/secret")
            .with_status(500)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"boom"}"#)
            .expect(1)
            .create_async()
            .await;
        let err = cmd_info("alice/secret".to_string(), server.url(), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("repo info failed"),
            "read_json label lost: {err}"
        );
        assert!(err.contains("500"), "status not surfaced: {err}");
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_replicas_signs_when_identity_present() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        // Read-visibility-gated: with an identity the request must be signed.
        let _m = server
            .mock("GET", mockito::Matcher::Regex(r"/replicas$".to_string()))
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"repo":"owner/myrepo","replica_count":0,"replicas":[]}"#)
            .create_async()
            .await;

        cmd_replicas(
            "owner/myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_replicas_anonymous_when_no_identity() {
        // Empty dir → no identity → get_maybe_signed must fall back to an
        // anonymous GET (the public-repo path). Assert NO signature header.
        let dir = TempDir::new().unwrap();

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", mockito::Matcher::Regex(r"/replicas$".to_string()))
            .match_header("signature", mockito::Matcher::Missing)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"repo":"owner/pubrepo","replica_count":0,"replicas":[]}"#)
            .create_async()
            .await;

        cmd_replicas(
            "owner/pubrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_info_signs_repo_and_replica_fetches() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        // Both the primary repo fetch and the replica sub-fetch are
        // read-visibility-gated; with an identity loaded both must be signed.
        let _repo = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/owner/myrepo$".to_string()),
            )
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"id":"r1","name":"myrepo","owner_did":"did:key:zOwner","is_public":false,"default_branch":"main"}"#,
            )
            .create_async()
            .await;
        let _replicas = server
            .mock("GET", mockito::Matcher::Regex(r"/replicas$".to_string()))
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"replica_count":0,"replicas":[]}"#)
            .create_async()
            .await;

        cmd_info(
            "owner/myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_cmd_info_404_surfaces_error_not_fake_repo() {
        // A non-reader of a private repo gets a JSON 404 from the now-gated
        // GET /api/v1/repos/{owner}/{name}. The command must surface that as an
        // error, not parse the error body and print a fabricated repo summary
        // (owner / "?" / public=true / main) before exiting 0.
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _repo = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/owner/myrepo$".to_string()),
            )
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repo not found"}"#)
            .create_async()
            .await;

        let err = cmd_info(
            "owner/myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap_err();
        // The merged cmd_info maps a 404 to a generic "not found" (it does not
        // echo the server's message body on 404), which still surfaces the error
        // rather than fabricating a repo card, and avoids leaking any
        // server-provided detail on a private-repo denial.
        assert!(
            err.to_string()
                .contains("repository 'owner/myrepo' not found"),
            "got: {err}"
        );
    }

    #[tokio::test]
    async fn test_cmd_info_non_json_error_surfaces_status() {
        // A non-2xx response with a non-JSON body (e.g. a proxy 502) must still
        // surface the HTTP status, not collapse to a bare JSON-parse error.
        let dir = TempDir::new().unwrap();
        write_identity(&dir);

        let mut server = mockito::Server::new_async().await;
        let _repo = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/owner/myrepo$".to_string()),
            )
            .with_status(502)
            .with_header("content-type", "text/html")
            .with_body("<html>502 Bad Gateway</html>")
            .create_async()
            .await;

        let err = cmd_info(
            "owner/myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("repo info failed (502"),
            "got: {err}"
        );
    }
}

// Drives the three deny/negative arms that the merge reconciliation changed but
// that no existing test executed (they were only reasoned): resolve_owner_did
// with no identity, cmd_info on an authenticated-but-denied 403, and
// get_maybe_signed with no keypair. Each asserts the must-not case.
#[cfg(test)]
mod vet_merge_deny_arms {
    use super::*;
    use tempfile::TempDir;

    fn write_identity(dir: &TempDir) {
        let kp = twigpine_core::identity::Keypair::generate();
        let pem = kp.to_pem().unwrap();
        std::fs::write(dir.path().join("identity.pem"), pem.as_bytes()).unwrap();
    }

    // No local identity must hard-error, never fall back to the node's own DID.
    // (Load-bearing: #113's pre-merge resolve_owner_did returned Ok via a node
    // fetch here; a reintroduced fallback makes this go red.)
    #[test]
    fn resolve_owner_did_no_identity_errors_not_fallback() {
        let empty = TempDir::new().unwrap(); // no identity.pem written
        let err = resolve_owner_did(Some(empty.path())).unwrap_err();
        assert!(
            err.to_string()
                .contains("no local identity to resolve the repo owner"),
            "got: {err}"
        );
    }

    // An authenticated caller DENIED with a 403 must surface an error, never
    // render a repo card (deny-as-success is the client-contract break).
    #[tokio::test]
    async fn cmd_info_403_denied_surfaces_error_not_card() {
        let dir = TempDir::new().unwrap();
        write_identity(&dir);
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/repos/owner/myrepo$".to_string()),
            )
            .with_status(403)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"forbidden"}"#)
            .create_async()
            .await;
        let err = cmd_info(
            "owner/myrepo".to_string(),
            server.url(),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("repo info failed (403"),
            "got: {err}"
        );
    }

    // No keypair must send an unsigned GET; the mock only matches when the
    // Signature header is absent, so a wrongly-signed request fails to match.
    #[tokio::test]
    async fn get_maybe_signed_no_keypair_sends_unsigned() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/api/v1/repos/owner/pub")
            .match_header("signature", mockito::Matcher::Missing)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body("{}")
            .create_async()
            .await;
        let client = NodeClient::new(server.url(), None);
        let resp = client
            .get_maybe_signed("/api/v1/repos/owner/pub")
            .await
            .unwrap();
        assert!(
            resp.status().is_success(),
            "unsigned GET should match the Missing-signature mock; got {}",
            resp.status()
        );
    }
}
