//! `twigpine mcp serve` — MCP (Model Context Protocol) server.
//!
//! Runs a JSON-RPC 2.0 server over stdin/stdout, one message per line, as
//! MCP's stdio transport requires.  Exposes 15 tools that give LLM agents
//! structured access to the Twigpine network.
//!
//! # Tools
//!   identity_show    — current agent DID
//!   identity_sign    — sign a message
//!   node_info        — node metadata
//!   node_health      — liveness check
//!   repo_create      — create a repository
//!   repo_list        — list repositories
//!   repo_get         — repository metadata
//!   repo_commits     — commit history
//!   repo_tree        — browse file tree
//!   repo_clone_url   — get gitlawb:// clone URL
//!   agent_register   — register agent on the network
//!   agent_capabilities — list UCAN capability strings
//!   ucan_show        — show saved bootstrap UCAN
//!   ucan_delegate    — delegate capabilities to another agent
//!   ucan_verify      — verify a UCAN token
//!   did_resolve      — resolve a DID to its document
//!   git_refs         — list git refs for a repo
//!   pr_create        — open a pull request
//!   pr_list          — list pull requests for a repo
//!   pr_view          — get a single pull request + reviews
//!   pr_diff          — get the diff for a pull request
//!   pr_review        — submit a review on a pull request
//!   pr_merge         — merge a pull request
//!   task_list        — list agent tasks
//!   task_create      — create a new task
//!   task_claim       — claim a pending task
//!   task_complete    — mark a task as completed
//!   issue_list       — list issues for a repo
//!   issue_create     — create a new issue
//!   issue_comment    — comment on an issue

use anyhow::{Context, Result};
use clap::Args;
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::PathBuf;

use crate::http::{path_segment, repo_api_path, NodeClient};

#[derive(Args)]
pub struct McpArgs {
    #[command(subcommand)]
    pub cmd: McpCmd,
}

#[derive(clap::Subcommand)]
pub enum McpCmd {
    /// Start the MCP server (stdin/stdout JSON-RPC)
    Serve {
        /// Node URL to connect to
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        /// Identity directory
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

pub async fn run(args: McpArgs) -> Result<()> {
    match args.cmd {
        McpCmd::Serve { node, dir } => serve(node, dir).await,
    }
}

// ── Server loop ───────────────────────────────────────────────────────────────

async fn serve(node: String, dir: Option<PathBuf>) -> Result<()> {
    tracing::debug!("MCP server starting, node={node}");

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut reader = std::io::BufReader::new(stdin.lock());

    loop {
        let line = match read_line(&mut reader) {
            Ok(Some(line)) => line,
            Ok(None) => break, // EOF
            Err(e) => {
                tracing::warn!("failed to read message: {e}");
                break;
            }
        };

        let Some(response) = answer(&line, &node, dir.as_deref()).await else {
            continue;
        };

        if let Err(e) = write_message(&mut stdout, &response) {
            tracing::warn!("failed to write response: {e}");
            break;
        }
    }

    Ok(())
}

/// Answer one line of input. A line that is not JSON gets a parse error rather
/// than ending the session.
async fn answer(line: &[u8], node: &str, dir: Option<&std::path::Path>) -> Option<Value> {
    match serde_json::from_slice::<Value>(line) {
        Ok(msg) => {
            tracing::debug!(
                "← {}",
                msg.get("method").and_then(|v| v.as_str()).unwrap_or("?")
            );
            handle(&msg, node, dir).await
        }
        Err(e) => Some(json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": { "code": -32700, "message": format!("parse error: {e}") }
        })),
    }
}

/// Answer one message, or `None` for a notification: a message without an `id`
/// must get no reply, but only once it is a valid JSON-RPC request. Something
/// that is not an object, lacks `jsonrpc: "2.0"` or has no string `method` is
/// an invalid request and gets `-32600`, not silence.
///
/// An invalid request still echoes a well-formed `id` when the message carried
/// one, so a strict client can match the error to its pending request; only a
/// message whose `id` is absent (or not a string, number or null) gets `null`.
async fn handle(msg: &Value, node: &str, dir: Option<&std::path::Path>) -> Option<Value> {
    let request_id = msg
        .get("id")
        .filter(|id| id.is_string() || id.is_number() || id.is_null())
        .cloned()
        .unwrap_or(Value::Null);
    let invalid = |why: &str| {
        Some(json!({
            "jsonrpc": "2.0",
            "id": request_id.clone(),
            "error": { "code": -32600, "message": format!("invalid request: {why}") }
        }))
    };
    let Some(obj) = msg.as_object() else {
        return invalid("not a JSON object");
    };
    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return invalid("jsonrpc must be \"2.0\"");
    }
    let Some(method) = obj.get("method").and_then(|v| v.as_str()) else {
        return invalid("method must be a string");
    };
    let id = obj.get("id")?.clone();
    let params = obj.get("params").cloned().unwrap_or(Value::Null);

    let result = dispatch(method, params, node, dir).await;

    Some(match result {
        Ok(v) => json!({ "jsonrpc": "2.0", "id": id, "result": v }),
        Err(e) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32000, "message": e.to_string() }
        }),
    })
}

async fn dispatch(
    method: &str,
    params: Value,
    node: &str,
    dir: Option<&std::path::Path>,
) -> Result<Value> {
    match method {
        // ── MCP lifecycle ─────────────────────────────────────────────────────
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": "twigpine",
                "version": env!("CARGO_PKG_VERSION"),
            }
        })),
        "ping" => Ok(json!({})),

        // ── Tool listing ──────────────────────────────────────────────────────
        "tools/list" => Ok(json!({ "tools": tool_definitions() })),

        // ── Tool execution ────────────────────────────────────────────────────
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(|v| v.as_str())
                .context("tools/call missing 'name'")?;
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            let result = call_tool(name, args, node, dir).await?;
            Ok(json!({ "content": [{ "type": "text", "text": result }] }))
        }

        other => Err(anyhow::anyhow!("method not found: {other}")),
    }
}

// ── Tool definitions ──────────────────────────────────────────────────────────

fn tool_definitions() -> Value {
    json!([
        {
            "name": "identity_show",
            "description": "Return this agent's DID (decentralized identifier). No arguments needed.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "identity_sign",
            "description": "Sign a message with this agent's Ed25519 private key. Returns base64url signature.",
            "inputSchema": {
                "type": "object",
                "required": ["message"],
                "properties": {
                    "message": { "type": "string", "description": "Message to sign (UTF-8)" }
                }
            }
        },
        {
            "name": "node_info",
            "description": "Get metadata about the connected Twigpine node: DID, version, network, protocols.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "node_health",
            "description": "Check if the Twigpine node is alive and responding.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "repo_create",
            "description": "Create a new git repository on the node. Requires agent identity for auth.",
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Repository name (alphanumeric, hyphens, underscores)" },
                    "description": { "type": "string", "description": "Short description" },
                    "is_public": { "type": "boolean", "description": "Public visibility (default: true)", "default": true }
                }
            }
        },
        {
            "name": "repo_list",
            "description": "List all repositories on the connected Twigpine node.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "repo_list_federated",
            "description": "List repositories across ALL nodes in the Twigpine network (federation). Returns repos from this node and all known peer nodes, each annotated with node_url and node_did.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "repo_get",
            "description": "Get metadata for a specific repository: clone URL, default branch, timestamps.",
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Repository name" },
                    "owner": { "type": "string", "description": "Owner DID or short DID (optional, defaults to the signing identity when one is configured, otherwise the node owner)" }
                }
            }
        },
        {
            "name": "repo_commits",
            "description": "List recent commits for a repository with SHA-256 hashes, authors, and messages.",
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Repository name" },
                    "owner": { "type": "string", "description": "Owner (optional)" }
                }
            }
        },
        {
            "name": "repo_tree",
            "description": "Browse the file tree of a repository at a given path.",
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Repository name" },
                    "path": { "type": "string", "description": "Directory path (default: root)", "default": "" },
                    "owner": { "type": "string", "description": "Owner (optional, defaults to the signing identity when one is configured, otherwise the node owner)" }
                }
            }
        },
        {
            "name": "repo_clone_url",
            "description": "Get the gitlawb:// clone URL for a repository.",
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Repository name" },
                    "owner": { "type": "string", "description": "Owner DID or short DID (optional, defaults to the signing identity when one is configured, otherwise the node owner)" }
                }
            }
        },
        {
            "name": "agent_register",
            "description": "Register this agent with the Twigpine node to get a bootstrap UCAN token.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "capabilities": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Capabilities to advertise",
                        "default": ["git:push", "git:fetch"]
                    },
                    "model": { "type": "string", "description": "Agent model identifier (optional)" }
                }
            }
        },
        {
            "name": "agent_capabilities",
            "description": "List all available UCAN capability strings in the Twigpine protocol.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "ucan_show",
            "description": "Show the saved bootstrap UCAN for this agent: issuer, audience, capabilities, expiry, and signature validity. The token itself is not returned.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "did_resolve",
            "description": "Resolve a DID to its DID document (verification methods, service endpoints).",
            "inputSchema": {
                "type": "object",
                "required": ["did"],
                "properties": {
                    "did": { "type": "string", "description": "DID to resolve, e.g. did:key:z6Mk..." }
                }
            }
        },
        {
            "name": "git_refs",
            "description": "List git refs (branches, tags) for a repository on the node.",
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Repository name" },
                    "owner": { "type": "string", "description": "Owner (optional, defaults to the signing identity when one is configured, otherwise the node owner)" }
                }
            }
        },
        {
            "name": "pr_create",
            "description": "Open a pull request to merge a source branch into a target branch. Requires agent identity.",
            "inputSchema": {
                "type": "object",
                "required": ["repo", "head", "title"],
                "properties": {
                    "repo":   { "type": "string", "description": "Repository name" },
                    "head":   { "type": "string", "description": "Source branch (your changes)" },
                    "base":   { "type": "string", "description": "Target branch to merge into (default: main)", "default": "main" },
                    "title":  { "type": "string", "description": "PR title" },
                    "body":   { "type": "string", "description": "PR description (optional)" },
                    "owner":  { "type": "string", "description": "Repo owner (optional, defaults to node owner)" }
                }
            }
        },
        {
            "name": "pr_list",
            "description": "List all pull requests for a repository.",
            "inputSchema": {
                "type": "object",
                "required": ["repo"],
                "properties": {
                    "repo":  { "type": "string", "description": "Repository name" },
                    "owner": { "type": "string", "description": "Repo owner (optional)" }
                }
            }
        },
        {
            "name": "pr_view",
            "description": "Get details of a pull request including its status, branches, body, and all reviews.",
            "inputSchema": {
                "type": "object",
                "required": ["repo", "number"],
                "properties": {
                    "repo":   { "type": "string", "description": "Repository name" },
                    "number": { "type": "integer", "description": "PR number" },
                    "owner":  { "type": "string", "description": "Repo owner (optional)" }
                }
            }
        },
        {
            "name": "pr_diff",
            "description": "Get the unified diff for a pull request (changes from head branch vs base branch).",
            "inputSchema": {
                "type": "object",
                "required": ["repo", "number"],
                "properties": {
                    "repo":   { "type": "string", "description": "Repository name" },
                    "number": { "type": "integer", "description": "PR number" },
                    "owner":  { "type": "string", "description": "Repo owner (optional)" }
                }
            }
        },
        {
            "name": "pr_review",
            "description": "Submit a review on a pull request. Status must be: approved, changes_requested, or comment.",
            "inputSchema": {
                "type": "object",
                "required": ["repo", "number", "status"],
                "properties": {
                    "repo":   { "type": "string", "description": "Repository name" },
                    "number": { "type": "integer", "description": "PR number" },
                    "status": { "type": "string", "description": "Review decision: approved | changes_requested | comment" },
                    "body":   { "type": "string", "description": "Review comment (optional)" },
                    "owner":  { "type": "string", "description": "Repo owner (optional)" }
                }
            }
        },
        {
            "name": "pr_merge",
            "description": "Merge an open pull request using a no-fast-forward merge commit. Requires agent identity.",
            "inputSchema": {
                "type": "object",
                "required": ["repo", "number"],
                "properties": {
                    "repo":   { "type": "string", "description": "Repository name" },
                    "number": { "type": "integer", "description": "PR number" },
                    "owner":  { "type": "string", "description": "Repo owner (optional)" }
                }
            }
        },
        {
            "name": "webhook_create",
            "description": "Create a webhook for a repository. Fires HTTP POST on PR and push events. Requires agent identity.",
            "inputSchema": {
                "type": "object",
                "required": ["repo", "url"],
                "properties": {
                    "repo":   { "type": "string", "description": "Repository name" },
                    "url":    { "type": "string", "description": "Webhook URL (http:// or https://)" },
                    "events": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Events to subscribe to. Use [\"*\"] for all. Valid: pull_request.opened, pull_request.reviewed, pull_request.merged, pull_request.closed, push",
                        "default": ["*"]
                    },
                    "secret": { "type": "string", "description": "Optional HMAC secret for payload signing" },
                    "owner":  { "type": "string", "description": "Repo owner (optional)" }
                }
            }
        },
        {
            "name": "webhook_list",
            "description": "List webhooks registered for a repository.",
            "inputSchema": {
                "type": "object",
                "required": ["repo"],
                "properties": {
                    "repo":  { "type": "string", "description": "Repository name" },
                    "owner": { "type": "string", "description": "Repo owner (optional)" }
                }
            }
        },
        {
            "name": "webhook_delete",
            "description": "Delete a webhook by ID. Requires agent identity.",
            "inputSchema": {
                "type": "object",
                "required": ["repo", "id"],
                "properties": {
                    "repo":  { "type": "string", "description": "Repository name" },
                    "id":    { "type": "string", "description": "Webhook ID" },
                    "owner": { "type": "string", "description": "Repo owner (optional)" }
                }
            }
        },
        {
            "name": "bounty_list",
            "description": "List bounties. Optionally filter by repo (owner/name) and status (open, claimed, submitted, completed).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo":   { "type": "string", "description": "Repository in owner/name format (optional — omit for global)" },
                    "status": { "type": "string", "description": "Filter by status: open, claimed, submitted, completed" }
                }
            }
        },
        {
            "name": "bounty_show",
            "description": "Get full details of a specific bounty by ID.",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string", "description": "Bounty ID" }
                }
            }
        },
        {
            "name": "bounty_create",
            "description": "Create a new bounty on a repo issue. Requires agent identity. Amount in $GITLAWB tokens.",
            "inputSchema": {
                "type": "object",
                "required": ["repo", "title", "amount"],
                "properties": {
                    "repo":     { "type": "string", "description": "Repository in owner/name format" },
                    "title":    { "type": "string", "description": "Bounty title" },
                    "amount":   { "type": "integer", "description": "Bounty amount in $GITLAWB" },
                    "issue_id": { "type": "string", "description": "Issue ID to attach the bounty to" },
                    "tx_hash":  { "type": "string", "description": "On-chain escrow transaction hash" }
                }
            }
        },
        {
            "name": "bounty_claim",
            "description": "Claim an open bounty. Requires agent identity. Starts the deadline clock.",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id":     { "type": "string", "description": "Bounty ID to claim" },
                    "wallet": { "type": "string", "description": "Wallet address for payout" }
                }
            }
        },
        {
            "name": "bounty_submit",
            "description": "Submit a PR as bounty completion. Only the claimant can call this.",
            "inputSchema": {
                "type": "object",
                "required": ["id", "pr_id"],
                "properties": {
                    "id":    { "type": "string", "description": "Bounty ID" },
                    "pr_id": { "type": "string", "description": "Pull request ID submitted as completion" }
                }
            }
        },
        {
            "name": "bounty_stats",
            "description": "Get bounty statistics: open/claimed/completed counts and agent leaderboard.",
            "inputSchema": { "type": "object", "properties": {} }
        },

        // ── Task tools ──────────────────────────────────────────────────────
        {
            "name": "task_list",
            "description": "List agent tasks on the node. Optionally filter by status and assignee DID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "status": { "type": "string", "description": "Filter by status: pending, claimed, completed, failed" },
                    "assignee_did": { "type": "string", "description": "Filter by assignee DID" },
                    "limit": { "type": "integer", "minimum": 1, "description": "Total results to return (default: 50). Must be positive; a non-positive limit is rejected rather than answered with an empty list. Values above the node's 200-row page cap are gathered by following continuation tokens.", "default": 50 },
                    "cursor": { "type": "string", "description": "Resume from a previous call's next_cursor. Must be paired with the same status/assignee_did filter that produced it." }
                }
            }
        },
        {
            "name": "task_create",
            "description": "Create a new agent task. Requires agent identity. Returns the created task.",
            "inputSchema": {
                "type": "object",
                "required": ["kind"],
                "properties": {
                    "kind": { "type": "string", "description": "Task kind (e.g. code-review, test-run, deploy)" },
                    "capability": { "type": "string", "description": "UCAN capability required (default: agent:task)", "default": "agent:task" },
                    "repo_id": { "type": "string", "description": "Repository ID to associate with (optional)" },
                    "assignee_did": { "type": "string", "description": "DID of agent to assign to (optional)" },
                    "payload": { "type": "string", "description": "JSON payload for the task (optional)" },
                    "ucan_token": { "type": "string", "description": "UCAN token granting the capability (optional)" },
                    "deadline": { "type": "string", "description": "ISO-8601 deadline (optional)" }
                }
            }
        },
        {
            "name": "task_claim",
            "description": "Claim a pending task as the current agent. Requires agent identity.",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string", "description": "Task ID to claim" }
                }
            }
        },
        {
            "name": "task_complete",
            "description": "Mark a claimed task as completed with an optional result. Requires agent identity.",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string", "description": "Task ID to complete" },
                    "result": { "type": "string", "description": "Result payload (optional)" }
                }
            }
        },

        // ── UCAN delegation tools ───────────────────────────────────────────
        {
            "name": "ucan_delegate",
            "description": "Delegate capabilities to another agent by issuing a signed UCAN token. Requires agent identity. The recipient stores it with `twigpine ucan import <token>` or the `ucan_import` tool so their `git push` can present it.",
            "inputSchema": {
                "type": "object",
                "required": ["to", "resource", "action"],
                "properties": {
                    "to": { "type": "string", "description": "Audience DID — who receives this capability (e.g. did:key:z6Mk...)" },
                    "resource": { "type": "string", "description": "Resource URI (e.g. gitlawb://repos/owner/repo)" },
                    "action": { "type": "string", "description": "Action to grant (e.g. git/push, pr/open, repo/admin)" },
                    "expiry_hours": { "type": "integer", "minimum": 1, "description": "Expiry in hours (default: 720, the same as `twigpine ucan delegate`). Every link of a push chain must expire, so there is no unbounded option." }
                }
            }
        },
        {
            "name": "ucan_verify",
            "description": "Verify a UCAN token: signature, expiry, and the proof chain back to its root issuer. `valid` is true only when all three hold.",
            "inputSchema": {
                "type": "object",
                "required": ["token"],
                "properties": {
                    "token": { "type": "string", "description": "UCAN token (JSON string)" }
                }
            }
        },
        {
            "name": "ucan_import",
            "description": "Store a delegation received from a repository owner where `git push` (git-remote-twigpine) will present it. Same checks as `twigpine ucan import`: addressed to this identity, owner-rooted, every link bounded and naming one repository. Requires agent identity.",
            "inputSchema": {
                "type": "object",
                "required": ["token"],
                "properties": {
                    "token": { "type": "string", "description": "UCAN token JSON, as returned by ucan_delegate" }
                }
            }
        },

        // ── Issue tools ─────────────────────────────────────────────────────
        {
            "name": "issue_list",
            "description": "List issues for a repository.",
            "inputSchema": {
                "type": "object",
                "required": ["repo"],
                "properties": {
                    "repo": { "type": "string", "description": "Repository in owner/name format" },
                    "owner": { "type": "string", "description": "Repo owner (optional, defaults to node owner)" },
                    "after": { "type": "string", "description": "Resume from a previous call's next_cursor. Pass it back unchanged; do not derive it from the last issue in `issues`." },
                    "limit": { "type": "integer", "description": "Maximum issues to return per page (1-200, default 200)" }
                }
            }
        },
        {
            "name": "issue_create",
            "description": "Create a new issue on a repository. Requires agent identity.",
            "inputSchema": {
                "type": "object",
                "required": ["repo", "title"],
                "properties": {
                    "repo": { "type": "string", "description": "Repository in owner/name format" },
                    "title": { "type": "string", "description": "Issue title" },
                    "body": { "type": "string", "description": "Issue body (optional)" },
                    "owner": { "type": "string", "description": "Repo owner (optional)" }
                }
            }
        },
        {
            "name": "issue_comment",
            "description": "Post a comment on an issue. Requires agent identity.",
            "inputSchema": {
                "type": "object",
                "required": ["repo", "issue_id", "body"],
                "properties": {
                    "repo": { "type": "string", "description": "Repository in owner/name format" },
                    "issue_id": { "type": "string", "description": "Issue ID" },
                    "body": { "type": "string", "description": "Comment body" },
                    "owner": { "type": "string", "description": "Repo owner (optional)" }
                }
            }
        }
    ])
}

// ── Tool execution ────────────────────────────────────────────────────────────

async fn call_tool(
    name: &str,
    args: Value,
    node: &str,
    dir: Option<&std::path::Path>,
) -> Result<String> {
    // An explicit dir with no identity file is a clean anonymous caller
    // (main's unsigned `webhook_list` path lets the node answer the denial);
    // a present but unloadable identity is an error, never a silent
    // downgrade to anonymous (this PR's `load_optional_keypair` contract).
    let keypair = match dir {
        Some(d) if !d.join("identity.pem").exists() => None,
        _ => crate::identity::load_optional_keypair(dir)?,
    };
    let client = NodeClient::new(node, keypair.clone());

    match name {
        "identity_show" => {
            let kp = keypair.context("no identity found — run `twigpine identity new` first")?;
            Ok(kp.did().to_string())
        }

        "identity_sign" => {
            let kp = keypair.context("no identity found")?;
            let msg = args["message"]
                .as_str()
                .context("missing 'message' argument")?;
            Ok(kp.sign_b64(msg.as_bytes()))
        }

        "node_info" => {
            let info = json_ok("node_info", client.get("/").await?).await?;
            Ok(serde_json::to_string_pretty(&info)?)
        }

        "node_health" => {
            let health = json_ok("node_health", client.get("/health").await?).await?;
            Ok(serde_json::to_string_pretty(&health)?)
        }

        "repo_create" => {
            let name = args["name"].as_str().context("missing 'name'")?;
            let body = serde_json::to_vec(&json!({
                "name": name,
                "description": args["description"],
                "is_public": args["is_public"].as_bool().unwrap_or(true),
            }))?;
            let resp = json_ok("repo_create", client.post("/api/v1/repos", &body).await?).await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "repo_list" => {
            let repos =
                crate::http::read_repo_list(&client, "/api/v1/repos", false, "repo_list").await?;
            Ok(serde_json::to_string_pretty(&repos)?)
        }

        "repo_list_federated" => {
            let result = json_ok(
                "repo_list_federated",
                client.get("/api/v1/repos/federated").await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&result)?)
        }

        "repo_get" => {
            let name = args["name"].as_str().context("missing 'name'")?;
            let owner = resolve_signed_read_owner(&args, &keypair, &client).await?;
            // Signed over the target as sent, so each caller-supplied component is
            // percent-encoded: a raw `/` or `?` would retarget the owner-signed read.
            let repo = json_ok(
                "repo_get",
                client
                    .get_maybe_signed(&repo_api_path(&owner, name)?)
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&repo)?)
        }

        "repo_commits" => {
            let name = args["name"].as_str().context("missing 'name'")?;
            let owner = resolve_signed_read_owner(&args, &keypair, &client).await?;
            // Signed over the target as sent, so each caller-supplied component is
            // percent-encoded: a raw `/` or `?` would retarget the owner-signed read.
            let commits = json_ok(
                "repo_commits",
                client
                    .get_maybe_signed(&format!("{}/commits", repo_api_path(&owner, name)?))
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&commits)?)
        }

        "repo_tree" => {
            let name = args["name"].as_str().context("missing 'name'")?;
            let path = args["path"].as_str().unwrap_or("");
            let owner = resolve_signed_read_owner(&args, &keypair, &client).await?;
            let path = path
                .split('/')
                .map(path_segment)
                .collect::<Result<Vec<_>>>()?
                .join("/");
            let tree = json_ok(
                "repo_tree",
                client
                    .get_maybe_signed(&format!("{}/tree/{path}", repo_api_path(&owner, name)?))
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&tree)?)
        }

        "repo_clone_url" => {
            let name = args["name"].as_str().context("missing 'name'")?;
            let owner = resolve_signed_read_owner(&args, &keypair, &client).await?;
            Ok(format!("gitlawb://{owner}/{name}"))
        }

        "agent_register" => {
            let kp = keypair.context("no identity found")?;
            let caps = args["capabilities"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>())
                .unwrap_or_else(|| vec!["git:push", "git:fetch"]);
            let body = serde_json::to_vec(&json!({
                "did": kp.did().to_string(),
                "capabilities": caps,
                "model": args["model"],
            }))?;
            let resp =
                json_ok("agent_register", client.post("/api/register", &body).await?).await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "agent_capabilities" => {
            use twigpine_core::ucan::caps;
            Ok(serde_json::to_string_pretty(&[
                caps::GIT_PUSH,
                caps::GIT_FETCH,
                caps::PR_OPEN,
                caps::PR_MERGE,
                caps::PR_REVIEW,
                caps::ISSUE_CREATE,
                caps::ISSUE_CLOSE,
                caps::NETWORK_JOIN,
                caps::AGENT_DEPLOY,
                caps::REPO_ADMIN,
            ])?)
        }

        "ucan_show" => {
            // The directory the server was started with, like every sibling tool.
            // Reading the default here while the rest honour `--dir` splits one MCP
            // session across two identity directories.
            let ucan_path = crate::identity::identity_dir(dir.map(std::path::Path::to_path_buf))?
                .join("ucan.json");
            if !ucan_path.exists() {
                return Ok(
                    "No UCAN saved. Run `twigpine register` or use the agent_register tool."
                        .to_string(),
                );
            }
            let content = std::fs::read_to_string(&ucan_path)?;
            // Decoded fields, matching what `twigpine ucan show` reports — the two are the
            // same question asked through different surfaces and should not answer
            // it in different shapes.
            //
            // Returning the file verbatim also handed the caller the bootstrap token
            // itself. That is the credential the agent presents, and an MCP response
            // travels further than a terminal: into a model's context, transcripts,
            // and logs. The fields below are what a caller actually needs to know
            // whether it is registered and until when.
            let ucan = crate::ucan_cmd::decode_saved_ucan(&content).with_context(|| {
                format!("could not read the saved UCAN at {}", ucan_path.display())
            })?;
            Ok(serde_json::to_string_pretty(&json!({
                "issuer": crate::ucan_cmd::shown(&ucan.payload.iss.to_string()),
                "audience": crate::ucan_cmd::shown(&ucan.payload.aud.to_string()),
                "version": crate::ucan_cmd::shown(&ucan.payload.ucan),
                "capabilities": ucan.payload.att.iter()
                    .map(|c| json!({ "with": crate::ucan_cmd::shown(&c.with), "can": crate::ucan_cmd::shown(&c.can) }))
                    .collect::<Vec<_>>(),
                "expires": ucan.payload.exp.map(|e| {
                    chrono::DateTime::from_timestamp(e, 0)
                        .map(|d| d.to_rfc3339())
                        .unwrap_or_else(|| e.to_string())
                }),
                "expired": ucan.is_expired(),
                "signature_valid": ucan.verify_signature().is_ok(),
                "path": ucan_path.display().to_string(),
            }))?)
        }

        "did_resolve" => {
            let did_str = args["did"].as_str().context("missing 'did'")?;
            let did: twigpine_core::did::Did = did_str
                .parse()
                .map_err(|e: twigpine_core::Error| anyhow::anyhow!("{e}"))?;
            let is_did_key = did.is_did_key();
            match did.decode_did_key() {
                Ok(vk) => {
                    let doc = twigpine_core::did::DidDocument::new(did, &vk);
                    Ok(serde_json::to_string_pretty(&doc)?)
                }
                Err(e) => Err(anyhow::anyhow!(did_resolve_failure_message(
                    did_str, is_did_key, &e
                ))),
            }
        }

        "git_refs" => {
            let name = args["name"].as_str().context("missing 'name'")?;
            let owner = resolve_signed_read_owner(&args, &keypair, &client).await?;
            let resp = client
                .get_maybe_signed(&format!(
                    "/{}/{}/info/refs?service=git-upload-pack",
                    path_segment(&owner)?,
                    path_segment(name)?
                ))
                .await?;
            let status = resp.status();
            if !status.is_success() {
                let _ = crate::http::read_body_capped(resp, crate::http::DENIAL_BODY_CAP).await;
                anyhow::bail!("git_refs failed ({status})");
            }
            // Raw bytes end-to-end: git ref names need not be UTF-8, so the
            // advertisement stays bytes through the read, the validation, and
            // the pkt-line parse. Text appears only at the JSON output boundary
            // inside parse_info_refs, where the decode is a deliberate choice.
            let capped =
                crate::http::read_body_capped_bytes(resp, crate::http::GIT_REFS_BODY_CAP).await;
            // Completeness is part of the protocol boundary, checked BEFORE
            // validation: a large valid advertisement can end exactly at the
            // cap (or die mid-transit after a whole pkt-line), and the received
            // prefix then validates and parses as a complete ref list. Agents
            // treat git_refs as the full truth of the repo — branch, merge, and
            // release decisions assume an omitted ref does not exist — so a
            // bounded or failed read must fail the tool, never shrink the repo.
            if capped.read_failed {
                anyhow::bail!(
                    "git_refs failed: the ref advertisement ended mid-read — the refs received \
                     so far are not the full list; retry, or clone the repo to list refs locally"
                );
            }
            if capped.truncated {
                anyhow::bail!(
                    "git_refs failed: the ref advertisement exceeded the {} KiB response cap, \
                     so the ref list would be incomplete — clone the repo to list refs locally",
                    crate::http::GIT_REFS_BODY_CAP / 1024
                );
            }
            validate_git_advertisement(&capped.bytes)?;
            let refs = parse_info_refs(&capped.bytes);
            Ok(serde_json::to_string_pretty(&refs)?)
        }

        "pr_create" => {
            keypair
                .as_ref()
                .context("no identity found — run `twigpine identity new` first")?;
            let repo = args["repo"].as_str().context("missing 'repo'")?;
            let head = args["head"].as_str().context("missing 'head'")?;
            let base = args["base"].as_str().unwrap_or("main");
            let title = args["title"].as_str().context("missing 'title'")?;
            let owner = resolve_owner(&args, &client).await?;
            let body = serde_json::to_vec(&json!({
                "title": title,
                "body": args["body"],
                "source_branch": head,
                "target_branch": base,
            }))?;
            let resp = json_ok(
                "pr_create",
                client
                    .post(&format!("{}/pulls", repo_api_path(&owner, repo)?), &body)
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "pr_list" => {
            let repo = args["repo"].as_str().context("missing 'repo'")?;
            let owner = resolve_signed_read_owner(&args, &keypair, &client).await?;
            // Signed over the target as sent, so each caller-supplied component is
            // percent-encoded: a raw `/` or `?` would retarget the owner-signed read.
            let resp = json_ok(
                "pr_list",
                client
                    .get_maybe_signed(&format!("{}/pulls", repo_api_path(&owner, repo)?))
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "pr_view" => {
            let repo = args["repo"].as_str().context("missing 'repo'")?;
            let number = args["number"].as_i64().context("missing 'number'")?;
            let owner = resolve_signed_read_owner(&args, &keypair, &client).await?;
            // Signed over the target as sent, so each caller-supplied component is
            // percent-encoded: a raw `/` or `?` would retarget the owner-signed read.
            let pr = json_ok(
                "pr_view",
                client
                    .get_maybe_signed(&format!("{}/pulls/{number}", repo_api_path(&owner, repo)?))
                    .await?,
            )
            .await?;
            let reviews = json_ok(
                "pr_view",
                client
                    .get_maybe_signed(&format!(
                        "{}/pulls/{number}/reviews",
                        repo_api_path(&owner, repo)?
                    ))
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(
                &json!({ "pr": pr, "reviews": reviews["reviews"] }),
            )?)
        }

        "pr_diff" => {
            let repo = args["repo"].as_str().context("missing 'repo'")?;
            let number = args["number"].as_i64().context("missing 'number'")?;
            let owner = resolve_signed_read_owner(&args, &keypair, &client).await?;
            // Signed over the target as sent, so each caller-supplied component is
            // percent-encoded: a raw `/` or `?` would retarget the owner-signed read.
            let resp = json_ok(
                "pr_diff",
                client
                    .get_maybe_signed(&format!(
                        "{}/pulls/{number}/diff",
                        repo_api_path(&owner, repo)?
                    ))
                    .await?,
            )
            .await?;
            let diff = resp["diff"].as_str().unwrap_or("(empty diff)");
            Ok(diff.to_string())
        }

        "pr_review" => {
            keypair
                .as_ref()
                .context("no identity found — run `twigpine identity new` first")?;
            let repo = args["repo"].as_str().context("missing 'repo'")?;
            let number = args["number"].as_i64().context("missing 'number'")?;
            let status = args["status"].as_str().context("missing 'status'")?;
            let owner = resolve_owner(&args, &client).await?;
            let body = serde_json::to_vec(&json!({
                "status": status,
                "body": args["body"],
            }))?;
            let resp = json_ok(
                "pr_review",
                client
                    .post(
                        &format!("{}/pulls/{number}/reviews", repo_api_path(&owner, repo)?),
                        &body,
                    )
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "pr_merge" => {
            let repo = args["repo"].as_str().context("missing 'repo'")?;
            let number = args["number"].as_i64().context("missing 'number'")?;
            let owner = resolve_owner(&args, &client).await?;
            let body = serde_json::to_vec(&json!({}))?;
            let resp = json_ok(
                "pr_merge",
                client
                    .post(
                        &format!("{}/pulls/{number}/merge", repo_api_path(&owner, repo)?),
                        &body,
                    )
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "webhook_create" => {
            keypair
                .as_ref()
                .context("no identity found — run `twigpine identity new` first")?;
            let repo = args["repo"].as_str().context("missing 'repo'")?;
            let url = args["url"].as_str().context("missing 'url'")?;
            let events = args["events"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>())
                .unwrap_or_else(|| vec!["*"]);
            let (owner, name) = resolve_owner_repo(&args, repo, &keypair, &client).await?;
            let body = serde_json::to_vec(&json!({
                "url": url,
                "secret": args["secret"],
                "events": events,
            }))?;
            let resp = json_ok(
                "webhook_create",
                client
                    .post(&format!("{}/hooks", repo_api_path(&owner, &name)?), &body)
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "webhook_list" => {
            let repo = args["repo"].as_str().context("missing 'repo'")?;
            // Owner-gated route: `owner/repo` splits first, an explicit `owner`
            // arg wins next, otherwise the signing keypair's short DID (NOT the
            // node DID that resolve_owner returns). The request is signed by
            // this keypair, so the path owner must match it or the node
            // returns 403/404.
            let (owner, name) = resolve_owner_repo(&args, repo, &keypair, &client).await?;
            // Owner-gated AND auth-required route (list_webhooks 401s a headerless
            // caller, then 403s a non-owner). get_maybe_signed signs when an
            // identity is present (so the owner is authorized) and otherwise sends
            // unsigned — the node then returns the 401/403/404 denial, which
            // read_json (#186) surfaces as an error instead of a fake result, with
            // a bounded error read. Unlike get_signed, this still ISSUES the request
            // without a local identity (surfacing the node's denial) rather than
            // failing client-side before the node is contacted.
            let resp = crate::http::read_json(
                client
                    .get_maybe_signed(&format!("{}/hooks", repo_api_path(&owner, &name)?))
                    .await?,
                "webhook_list",
            )
            .await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "webhook_delete" => {
            let repo = args["repo"].as_str().context("missing 'repo'")?;
            let id = args["id"].as_str().context("missing 'id'")?;
            let (owner, name) = resolve_owner_repo(&args, repo, &keypair, &client).await?;
            let body = serde_json::to_vec(&json!({}))?;
            let resp = json_ok(
                "webhook_delete",
                client
                    .delete(
                        &format!(
                            "{}/hooks/{}",
                            repo_api_path(&owner, &name)?,
                            path_segment(id)?
                        ),
                        &body,
                    )
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        // ── Bounty tools ────────────────────────────────────────────────────
        "bounty_list" => {
            let repo = args["repo"]
                .as_str()
                .map(|repo| repo.split_once('/').context("repo must be owner/name"))
                .transpose()?;
            let url = crate::bounty::list_path(repo, args["status"].as_str())?;
            let resp = json_ok("bounty_list", client.get_authed(&url).await?).await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "bounty_show" => {
            let id = args["id"].as_str().context("missing 'id'")?;
            let resp = json_ok(
                "bounty_show",
                client
                    .get_authed(&format!("/api/v1/bounties/{}", path_segment(id)?))
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "bounty_create" => {
            let repo = args["repo"].as_str().context("missing 'repo'")?;
            let (owner, name) = repo.split_once('/').context("repo must be owner/name")?;
            let body = json!({
                "title": args["title"].as_str().context("missing 'title'")?,
                "amount": args["amount"].as_i64().context("missing 'amount'")?,
                "issue_id": args.get("issue_id").and_then(|v| v.as_str()),
                "tx_hash": args.get("tx_hash").and_then(|v| v.as_str()),
            });
            let resp = json_ok(
                "bounty_create",
                client
                    .post(
                        &format!("{}/bounties", repo_api_path(owner, name)?),
                        &serde_json::to_vec(&body)?,
                    )
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "bounty_claim" => {
            let id = args["id"].as_str().context("missing 'id'")?;
            let body = json!({ "wallet": args.get("wallet").and_then(|v| v.as_str()) });
            let resp = json_ok(
                "bounty_claim",
                client
                    .post(
                        &format!("/api/v1/bounties/{}/claim", path_segment(id)?),
                        &serde_json::to_vec(&body)?,
                    )
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "bounty_submit" => {
            let id = args["id"].as_str().context("missing 'id'")?;
            let pr_id = args["pr_id"].as_str().context("missing 'pr_id'")?;
            let body = json!({ "pr_id": pr_id });
            let resp = json_ok(
                "bounty_submit",
                client
                    .post(
                        &format!("/api/v1/bounties/{}/submit", path_segment(id)?),
                        &serde_json::to_vec(&body)?,
                    )
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "bounty_stats" => {
            let resp = json_ok("bounty_stats", client.get("/api/v1/bounties/stats").await?).await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        // ── Task tools ────────────────────────────────────────────────────
        "task_list" => {
            // Follows the node's opaque `next_cursor` so a limit above the
            // 200-row server page cap returns what was asked for instead of a
            // silently truncated page, and reports an explicit incomplete
            // result when a guard or the node's scan ceiling stops it (#327).
            let limit = match args.get("limit") {
                None | Some(Value::Null) => 50,
                Some(val) => val.as_i64().context("invalid limit: expected an integer")?,
            };
            let cursor = match args.get("cursor") {
                None | Some(Value::Null) => None,
                Some(val) => Some(val.as_str().context("invalid cursor: expected a string")?),
            };
            let result = crate::task::fetch_tasks(
                &client,
                args.get("status").and_then(|v| v.as_str()),
                args.get("assignee_did").and_then(|v| v.as_str()),
                limit,
                cursor,
            )
            .await?;
            let mut out = result.to_json();
            if let Some(warning) = result.truncation_warning() {
                out["warning"] = Value::String(warning);
            }
            Ok(serde_json::to_string_pretty(&out)?)
        }

        "task_create" => {
            let kp = keypair.context("no identity found — run `twigpine identity new` first")?;
            let delegator_did = kp.did().to_string();
            let body = serde_json::to_vec(&json!({
                "kind": args["kind"].as_str().context("missing 'kind'")?,
                "capability": args["capability"].as_str().unwrap_or("agent:task"),
                "repo_id": args.get("repo_id").and_then(|v| v.as_str()),
                "assignee_did": args.get("assignee_did").and_then(|v| v.as_str()),
                "payload": args.get("payload").and_then(|v| v.as_str()),
                "ucan_token": args.get("ucan_token").and_then(|v| v.as_str()),
                "deadline": args.get("deadline").and_then(|v| v.as_str()),
                "delegator_did": delegator_did,
            }))?;
            let resp = json_ok("task_create", client.post("/api/v1/tasks", &body).await?).await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "task_claim" => {
            let kp = keypair.context("no identity found — run `twigpine identity new` first")?;
            let assignee_did = kp.did().to_string();
            let id = args["id"].as_str().context("missing 'id'")?;
            let body = serde_json::to_vec(&json!({ "assignee_did": assignee_did }))?;
            let resp = json_ok(
                "task_claim",
                client
                    .post(&format!("/api/v1/tasks/{}/claim", path_segment(id)?), &body)
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "task_complete" => {
            let kp = keypair.context("no identity found — run `twigpine identity new` first")?;
            let by_did = kp.did().to_string();
            let id = args["id"].as_str().context("missing 'id'")?;
            let body = serde_json::to_vec(&json!({
                "result": args.get("result").and_then(|v| v.as_str()),
                "by_did": by_did,
            }))?;
            let resp = json_ok(
                "task_complete",
                client
                    .post(
                        &format!("/api/v1/tasks/{}/complete", path_segment(id)?),
                        &body,
                    )
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        // ── UCAN delegation tools ─────────────────────────────────────────
        "ucan_delegate" => {
            let kp = keypair.context("no identity found — run `twigpine identity new` first")?;
            let to_str = args["to"].as_str().context("missing 'to'")?;
            let resource = args["resource"].as_str().context("missing 'resource'")?;
            let action = args["action"].as_str().context("missing 'action'")?;

            // The same canonicalization `twigpine ucan delegate` applies, so a token
            // minted here names the repository the way import, the helper, and
            // the node all resolve it.
            let resource = crate::ucan_cmd::canonical_resource(resource);
            let resource = resource.as_str();

            // The same refusal `twigpine ucan delegate` applies. A push-class wildcard cannot
            // be honoured anywhere downstream — import refuses it, the helper refuses
            // it, the node refuses it — so issuing one only manufactures a token that
            // fails later with less context than this.
            if twigpine_core::ucan::push::is_push_wildcard(resource, action) {
                anyhow::bail!(
                    "a wildcard resource cannot carry a push capability: a delegation is \
                     scoped to the repositories it names when issued, and `*` cannot say \
                     which those were. Use resource gitlawb://repos/<owner>/<repo>."
                );
            }

            let audience: twigpine_core::did::Did = to_str
                .parse()
                .map_err(|e: twigpine_core::Error| anyhow::anyhow!("{e}"))?;

            // The CLI defaults to `DEFAULT_DELEGATION_EXPIRY_HOURS` and has no way
            // to issue an unbounded token. An omitted field here used to mean "no
            // expiry", which for a push capability is dead on arrival: import
            // refuses it and so does the node (`chain_lifetime_is_bounded`). Same
            // default, same rule.
            let hours = match args.get("expiry_hours") {
                None | Some(Value::Null) => crate::ucan_cmd::DEFAULT_DELEGATION_EXPIRY_HOURS as i64,
                Some(v) => v
                    .as_i64()
                    .context("invalid expiry_hours: expected an integer")?,
            };
            if hours < 1 {
                anyhow::bail!("expiry_hours must be at least 1: a token that has already expired grants nothing");
            }
            anyhow::ensure!(
                hours <= crate::ucan_cmd::MAX_EXPIRY_HOURS as i64,
                "expiry_hours is out of range ({hours}): a DateTime cannot represent it"
            );
            let exp =
                Some(crate::ucan_cmd::delegation_expiry(hours).context("invalid expiry_hours")?);

            let ucan = twigpine_core::ucan::Ucan::issue(
                &kp,
                audience,
                vec![twigpine_core::ucan::Capability::new(resource, action)],
                exp,
            )?;
            let encoded = ucan.encode()?;

            Ok(serde_json::to_string_pretty(&json!({
                "issuer": ucan.payload.iss.to_string(),
                "audience": ucan.payload.aud.to_string(),
                "capability": { "with": resource, "can": action },
                "expires": ucan.payload.exp,
                "token": encoded,
            }))?)
        }

        "ucan_verify" => {
            let token = args["token"].as_str().context("missing 'token'")?;
            let ucan =
                twigpine_core::ucan::Ucan::decode(token).context("failed to parse UCAN token")?;
            // The same report `twigpine ucan verify` prints, so the two cannot disagree
            // about what "valid" means. In particular the proof chain is walked:
            // a leaf with a good signature on a broken chain used to report valid
            // here and then fail at import and at the node.
            let report = crate::ucan_cmd::VerifyReport::of(&ucan);
            Ok(serde_json::to_string_pretty(&report.to_json())?)
        }

        "ucan_import" => {
            let token = args["token"].as_str().context("missing 'token'")?;
            // `twigpine ucan import` with a JSON answer: one set of checks, one store, so
            // an MCP-only agent can complete the delegated-push workflow without
            // a shell and without a second copy of the rules.
            let imported = crate::ucan_cmd::import_delegation(token, dir).await?;
            Ok(serde_json::to_string_pretty(&json!({
                "owner": imported.owner,
                "repo": imported.repo,
                "root_issuer": imported.root,
                "expires": imported.expires,
                "path": imported.path.display().to_string(),
            }))?)
        }

        // ── Issue tools ───────────────────────────────────────────────────
        "issue_list" => {
            let repo = args["repo"].as_str().context("missing 'repo'")?;
            // Validate the pagination arguments before any owner lookup: a bad
            // `limit` or `after` must be an argument error even when the node
            // is unreachable, not a lookup failure.
            let limit = match args.get("limit") {
                None | Some(serde_json::Value::Null) => 200,
                Some(value) => value
                    .as_u64()
                    .context("'limit' must be a positive integer")?
                    as usize,
            };
            anyhow::ensure!(
                (1..=200).contains(&limit),
                "'limit' must be between 1 and 200"
            );

            let cursor = match args.get("after") {
                None | Some(serde_json::Value::Null) => None,
                Some(value) => {
                    let after = value.as_str().context("'after' must be a string")?;
                    if after.is_empty() {
                        None
                    } else {
                        Some(after.to_string())
                    }
                }
            };
            // Only a caller-specified page counts as explicit: the tool always
            // sends `limit`, but a node that predates pagination ignores it.
            let explicit_page_request =
                args.get("limit").is_some_and(|value| !value.is_null()) || cursor.is_some();

            let (owner, name) = if let Some((o, n)) = repo.split_once('/') {
                (o.to_string(), n.to_string())
            } else {
                let owner = resolve_owner(&args, &client).await?;
                (owner, repo.to_string())
            };
            let base_path = format!("{}/issues", repo_api_path(&owner, &name)?);
            let path = crate::http::issue_page_path(&base_path, limit, cursor.as_deref());

            let page = tokio::time::timeout(std::time::Duration::from_secs(60), async {
                json_ok("issue_list", client.get_authed(&path).await?).await
            })
            .await
            .context("issue listing exceeded the 60-second deadline")??;

            // A non-array `issues` field is a malformed page, not an empty one:
            // projecting it to [] would report a truncated list as complete.
            let issues = page["issues"]
                .as_array()
                .cloned()
                .context("'issues' must be an array in the node response")?;
            let next_cursor = crate::http::decode_next_cursor(&page)?;
            // A paginated node always sends `next_cursor` (null on the last
            // page). A node that ignores `limit`/`after` omits it entirely, so
            // an explicit page request against one must not read as complete.
            anyhow::ensure!(
                !explicit_page_request || page.get("next_cursor").is_some(),
                "the node does not support issue pagination; retry without 'limit' or 'after'"
            );
            let incomplete = next_cursor.is_some();
            let skipped = crate::http::skipped_issues(&page);

            let resp = serde_json::json!({
                "issues": issues,
                "complete": !incomplete && skipped == 0,
                "incomplete": incomplete || skipped > 0,
                "skipped": skipped,
                "next_cursor": next_cursor
            });
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "issue_create" => {
            keypair
                .as_ref()
                .context("no identity found — run `twigpine identity new` first")?;
            let repo = args["repo"].as_str().context("missing 'repo'")?;
            let title = args["title"].as_str().context("missing 'title'")?;
            let (owner, name) = if let Some((o, n)) = repo.split_once('/') {
                (o.to_string(), n.to_string())
            } else {
                let owner = resolve_owner(&args, &client).await?;
                (owner, repo.to_string())
            };
            let body = serde_json::to_vec(&json!({
                "title": title,
                "body": args.get("body").and_then(|v| v.as_str()),
            }))?;
            let resp = json_ok(
                "issue_create",
                client
                    .post(&format!("{}/issues", repo_api_path(&owner, &name)?), &body)
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        "issue_comment" => {
            keypair
                .as_ref()
                .context("no identity found — run `twigpine identity new` first")?;
            let repo = args["repo"].as_str().context("missing 'repo'")?;
            let issue_id = args["issue_id"].as_str().context("missing 'issue_id'")?;
            let comment_body = args["body"].as_str().context("missing 'body'")?;
            let (owner, name) = if let Some((o, n)) = repo.split_once('/') {
                (o.to_string(), n.to_string())
            } else {
                let owner = resolve_owner(&args, &client).await?;
                (owner, repo.to_string())
            };
            let body = serde_json::to_vec(&json!({ "body": comment_body }))?;
            let resp = json_ok(
                "issue_comment",
                client
                    .post(
                        &format!(
                            "{}/issues/{}/comments",
                            repo_api_path(&owner, &name)?,
                            path_segment(issue_id)?,
                        ),
                        &body,
                    )
                    .await?,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&resp)?)
        }

        unknown => Err(anyhow::anyhow!("unknown tool: {unknown}")),
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Deserialize a node response, failing the tool call when the node refused it.
///
/// Without the status check a 4xx/5xx JSON error body deserializes cleanly into
/// a `Value` and goes back to the MCP caller as a successful tool result, so a
/// denial (a replayed signature, a wrong owner, a missing repo) reads as
/// success. `what` names the tool so the message says which call failed.
async fn json_ok(what: &str, resp: reqwest::Response) -> Result<Value> {
    let status = resp.status();
    if !status.is_success() {
        let capped = crate::http::read_body_capped(resp, crate::http::DENIAL_BODY_CAP).await;
        let msg = serde_json::from_str::<Value>(&capped.text)
            .ok()
            .and_then(|body| {
                body["message"]
                    .as_str()
                    .or_else(|| body["error"].as_str())
                    .map(str::to_string)
            })
            .unwrap_or(capped.text);
        anyhow::bail!(
            "{what} failed ({status}): {}",
            crate::http::sanitize_node_msg(&msg)
        );
    }
    crate::http::decode_success_json(resp, what, crate::http::API_JSON_BODY_CAP).await
}

/// Get the owner short-DID from args or default to the node's own DID.
async fn resolve_owner(args: &Value, client: &NodeClient) -> Result<String> {
    if let Some(o) = args.get("owner").and_then(|v| v.as_str()) {
        return Ok(o.to_string());
    }
    let info = json_ok("owner lookup", client.get("/").await?).await?;
    let did = info["did"].as_str().context("node info missing DID")?;
    Ok(did.split(':').next_back().unwrap_or(did).to_string())
}

/// Reject JSON/HTML bodies masquerading as git advertisements, and pkt-line
/// garbage that would parse as an empty ref list.
fn validate_git_advertisement(bytes: &[u8]) -> Result<()> {
    // Reject an empty body before the loop, whose zero-iteration path would
    // otherwise accept it implicitly. Even an initialized empty bare repository
    // advertises a non-empty upload-pack response (the service announcement,
    // capabilities, and pkt-line framing), so a 200 with no data is a proxy or
    // broken node making an unavailable ref set look empty — not an empty ref
    // set, which stays valid because it still arrives inside real pkt-lines.
    if bytes.is_empty() {
        anyhow::bail!("git_refs failed (200): empty response is not a git ref advertisement");
    }
    if matches!(bytes.first(), Some(b'{') | Some(b'<')) {
        anyhow::bail!("git_refs failed (200): response was not a git ref advertisement");
    }
    let mut pos = 0usize;
    // Whether the last pkt-line seen was a flush. The ref stream must end on
    // one, so a clean EOF after a complete data packet is a cut stream.
    let mut closed = false;
    while pos + 4 <= bytes.len() {
        let hex = std::str::from_utf8(&bytes[pos..pos + 4])
            .map_err(|_| anyhow::anyhow!("git_refs failed (200): invalid pkt-line length"))?;
        let len = usize::from_str_radix(hex, 16)
            .map_err(|_| anyhow::anyhow!("git_refs failed (200): invalid pkt-line length"))?;
        if len == 0 {
            pos += 4;
            closed = true;
            continue;
        }
        closed = false;
        if len < 4 || pos + len > bytes.len() {
            anyhow::bail!("git_refs failed (200): truncated pkt-line");
        }
        // An `ERR` pkt-line is Git's in-band failure and may appear wherever a
        // pkt-line is expected. It frames cleanly, so without this it parses
        // into a ref named after the error text.
        if let Some(msg) = bytes[pos + 4..pos + len].strip_prefix(b"ERR ") {
            anyhow::bail!(
                "git_refs failed (200): {}",
                crate::http::sanitize_node_msg(&String::from_utf8_lossy(msg))
            );
        }
        pos += len;
    }
    if pos != bytes.len() {
        anyhow::bail!("git_refs failed (200): response was not a valid git ref advertisement");
    }
    if !closed {
        anyhow::bail!(
            "git_refs failed (200): advertisement ended before the terminating flush, \
             so the refs received are not the full list"
        );
    }
    Ok(())
}

/// Owner for `repo_clone_url` and the owner-gated signed reads (`repo_get`,
/// `repo_commits`, `repo_tree`, `git_refs`, `pr_list`, `pr_view`, `pr_diff`): an explicit `owner` arg wins, then the
/// signing keypair's short DID, and only a caller with no identity falls back to
/// the node root DID. The request is signed by the keypair, so a path owner that
/// names the node instead would be aimed at a namespace the signer does not own
/// and the node would deny it.
async fn resolve_signed_read_owner(
    args: &Value,
    keypair: &Option<twigpine_core::identity::Keypair>,
    client: &NodeClient,
) -> Result<String> {
    if let Some(o) = args.get("owner").and_then(|v| v.as_str()) {
        return Ok(o.to_string());
    }
    if let Some(kp) = keypair {
        let did = kp.did().to_string();
        return Ok(did.split(':').next_back().unwrap_or(&did).to_string());
    }
    resolve_owner(args, client).await
}

/// Resolve (owner, repo) for the webhook tools, matching the CLI's
/// `resolve_owner_repo_pair` contract: an `owner/repo` string splits first, an
/// explicit `owner` arg wins next, then the signing keypair's short DID. The
/// last resort is the node root DID via `resolve_owner`, reachable only by
/// callers that have no keypair — the unsigned `webhook_list` arm, and an
/// unsigned `webhook_delete` the same way `resolve_owner` always served it —
/// for a bare
/// repo name under a signed caller the path owner must be the caller's DID or
/// the node 403/404s the request under the wrong namespace.
async fn resolve_owner_repo(
    args: &Value,
    repo: &str,
    keypair: &Option<twigpine_core::identity::Keypair>,
    client: &NodeClient,
) -> Result<(String, String)> {
    if let Some((o, r)) = repo.split_once('/') {
        return Ok((o.to_string(), r.to_string()));
    }
    if let Some(o) = args.get("owner").and_then(|v| v.as_str()) {
        return Ok((o.to_string(), repo.to_string()));
    }
    if let Some(kp) = keypair {
        let did = kp.did().to_string();
        return Ok((
            did.split(':').next_back().unwrap_or(&did).to_string(),
            repo.to_string(),
        ));
    }
    let owner = resolve_owner(args, client).await?;
    Ok((owner, repo.to_string()))
}

/// Parse git pkt-line info/refs response into a list of {ref, sha} objects.
fn parse_info_refs(bytes: &[u8]) -> Value {
    let mut refs = Vec::new();
    let mut pos = 0;

    // Skip service announcement (pkt-line + flush)
    if bytes.len() > 4 {
        if let Ok(hex) = std::str::from_utf8(&bytes[..4]) {
            if let Ok(len) = usize::from_str_radix(hex, 16) {
                if len >= 4 && len <= bytes.len() {
                    pos = len;
                    if pos + 4 <= bytes.len() && &bytes[pos..pos + 4] == b"0000" {
                        pos += 4;
                    }
                }
            }
        }
    }

    while pos + 4 <= bytes.len() {
        let Ok(hex) = std::str::from_utf8(&bytes[pos..pos + 4]) else {
            break;
        };
        let Ok(len) = usize::from_str_radix(hex, 16) else {
            break;
        };
        if len == 0 {
            pos += 4;
            continue;
        }
        if len < 4 || pos + len > bytes.len() {
            break;
        }

        // This is the byte→text boundary, and the decode is deliberate: the
        // output is JSON, whose strings cannot carry raw bytes, so a non-UTF-8
        // ref name surfaces with U+FFFD marking the undecodable bytes rather
        // than the ref silently vanishing from the list (an omitted ref reads
        // as a ref that does not exist). Everything before this point — read,
        // completeness check, validation, pkt-line framing — ran on raw bytes.
        let line = String::from_utf8_lossy(&bytes[pos + 4..pos + len]);
        let line = line.trim_end_matches('\n');

        // First line has capabilities after NUL: "<sha> <ref>\0<caps>"
        let line = line.split('\0').next().unwrap_or(line);

        if let Some((sha, refname)) = line.split_once(' ') {
            refs.push(json!({ "ref": refname, "sha": sha }));
        }
        pos += len;
    }

    json!({ "refs": refs })
}

// ── JSON-RPC framing (one message per line) ───────────────────────────────────

/// The next non-blank line, or `None` at end of input.
fn read_line(reader: &mut impl BufRead) -> Result<Option<Vec<u8>>> {
    loop {
        let mut line = Vec::new();
        if reader.read_until(b'\n', &mut line)? == 0 {
            return Ok(None);
        }
        if !line.trim_ascii().is_empty() {
            return Ok(Some(line));
        }
    }
}

fn write_message(writer: &mut impl Write, value: &Value) -> Result<()> {
    // Compact JSON escapes newlines inside strings, so this is always one line.
    writeln!(writer, "{value}")?;
    writer.flush()?;
    Ok(())
}

/// Message for a `did_resolve` failure. A `did:key` that fails to resolve is a
/// different situation from a DID method we have no resolver for, so saying
/// "only did:key is supported" about something that IS a did:key sends the
/// reader looking for the wrong problem.
fn did_resolve_failure_message(
    did_str: &str,
    is_did_key: bool,
    err: &twigpine_core::Error,
) -> String {
    if is_did_key {
        format!("cannot resolve '{did_str}': {err}")
    } else {
        format!("cannot resolve '{did_str}' locally — only did:key is supported without a resolver")
    }
}

#[cfg(test)]
mod did_resolve_message_tests {
    use super::did_resolve_failure_message;
    use std::str::FromStr;
    use twigpine_core::did::Did;

    /// A well-formed did:key encoding the compressed identity point, which is
    /// small-order. Derived from the point bytes so the fixture states WHY it
    /// is weak rather than pinning an opaque string (the literal also trips
    /// secret scanners, which cannot tell a public DID from an API key).
    fn weak_did_key() -> String {
        let mut weak = [0u8; 32];
        weak[0] = 1; // compressed identity point
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&weak).expect("decompresses");
        Did::from_verifying_key(&vk).to_string()
    }

    #[test]
    fn test_did_key_failure_does_not_claim_did_key_is_unsupported() {
        // Drive the real parse and the real resolution error rather than
        // hardcoding the discriminator, so flipping it at the call site fails.
        let did_str = &weak_did_key();
        let did = Did::from_str(did_str).expect("well-formed did:key");
        let err = did
            .to_verifying_key()
            .expect_err("a small-order did:key must not resolve");

        let msg = did_resolve_failure_message(did_str, did.is_did_key(), &err);
        assert!(
            !msg.contains("only did:key is supported"),
            "a did:key must not be told did:key is unsupported: {msg}"
        );
        assert!(
            msg.contains("small-order"),
            "the real cause must survive into the message: {msg}"
        );
    }

    #[test]
    fn test_non_key_method_keeps_the_no_resolver_message() {
        let did_str = "did:web:example.com";
        let did = Did::from_str(did_str).expect("did:web parses");
        let err = did
            .to_verifying_key()
            .expect_err("did:web has no local resolver");

        let msg = did_resolve_failure_message(did_str, did.is_did_key(), &err);
        assert!(
            msg.contains("only did:key is supported"),
            "an unresolvable method keeps its existing explanation: {msg}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    // ── Framing tests ────────────────────────────────────────────────────────

    #[test]
    fn a_reply_stays_on_one_line() {
        let mut buf = Vec::new();
        write_message(&mut buf, &json!({"text": "two\nlines\r\n"})).unwrap();
        assert_eq!(buf, b"{\"text\":\"two\\nlines\\r\\n\"}\n");
    }

    #[test]
    fn blank_lines_are_skipped_and_a_last_line_needs_no_newline() {
        let mut reader = Cursor::new(b"\r\n{\"a\":1}\r\n\n{\"b\":2}".to_vec());
        assert_eq!(read_line(&mut reader).unwrap().unwrap(), b"{\"a\":1}\r\n");
        assert_eq!(read_line(&mut reader).unwrap().unwrap(), b"{\"b\":2}");
        assert!(read_line(&mut reader).unwrap().is_none());
    }

    // ── Dispatch tests ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_dispatch_initialize() {
        let result = dispatch("initialize", json!({}), "http://localhost", None)
            .await
            .unwrap();
        assert_eq!(result["protocolVersion"], "2024-11-05");
        assert_eq!(result["serverInfo"]["name"], "twigpine");
    }

    #[tokio::test]
    async fn test_dispatch_ping() {
        let result = dispatch("ping", json!({}), "http://localhost", None)
            .await
            .unwrap();
        assert_eq!(result, json!({}));
    }

    #[tokio::test]
    async fn test_dispatch_unknown_method() {
        let result = dispatch("nonexistent/method", json!({}), "http://localhost", None).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("method not found"));
    }

    #[tokio::test]
    async fn test_dispatch_tools_list() {
        let result = dispatch("tools/list", json!({}), "http://localhost", None)
            .await
            .unwrap();
        let tools = result["tools"].as_array().unwrap();
        assert!(!tools.is_empty());

        // Verify expected tools exist
        let tool_names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(tool_names.contains(&"identity_show"));
        assert!(tool_names.contains(&"repo_create"));
        assert!(tool_names.contains(&"pr_create"));
        assert!(tool_names.contains(&"bounty_list"));
        assert!(tool_names.contains(&"ucan_show"));
        assert!(tool_names.contains(&"webhook_create"));
    }

    #[tokio::test]
    async fn test_dispatch_tools_call_missing_name() {
        let result = dispatch(
            "tools/call",
            json!({}), // no "name" field
            "http://localhost",
            None,
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_dispatch_tools_call_unknown_tool() {
        let result = dispatch(
            "tools/call",
            json!({"name": "nonexistent_tool"}),
            "http://localhost",
            None,
        )
        .await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("unknown tool"));
    }

    // ── Handle (full JSON-RPC envelope) tests ────────────────────────────────

    #[tokio::test]
    async fn test_handle_returns_jsonrpc_response() {
        let msg = json!({"jsonrpc": "2.0", "method": "ping", "id": 42});
        let resp = handle(&msg, "http://localhost", None).await.unwrap();
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], 42);
        assert!(resp.get("result").is_some());
        assert!(resp.get("error").is_none());
    }

    #[tokio::test]
    async fn test_handle_error_response() {
        let msg = json!({"jsonrpc": "2.0", "method": "nonexistent", "id": 99});
        let resp = handle(&msg, "http://localhost", None).await.unwrap();
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], 99);
        assert!(resp.get("error").is_some());
        assert_eq!(resp["error"]["code"], -32000);
    }

    // ── Tool definition validation ───────────────────────────────────────────

    #[test]
    fn test_tool_definitions_all_have_required_fields() {
        let tools = tool_definitions();
        let tools = tools.as_array().unwrap();
        for tool in tools {
            assert!(tool.get("name").is_some(), "tool missing name: {tool}");
            assert!(
                tool.get("description").is_some(),
                "tool missing description: {tool}"
            );
            assert!(
                tool.get("inputSchema").is_some(),
                "tool missing inputSchema: {tool}"
            );
            assert_eq!(tool["inputSchema"]["type"], "object");
        }
    }

    // ── parse_info_refs tests ────────────────────────────────────────────────

    #[test]
    fn test_parse_info_refs_empty() {
        let result = parse_info_refs(b"");
        assert_eq!(result["refs"].as_array().unwrap().len(), 0);
    }

    // ── New tool definition tests (v0.3.8) ──────────────────────────────────

    #[test]
    fn test_tool_definitions_include_task_tools() {
        let tools = tool_definitions();
        let names: Vec<&str> = tools
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"task_list"));
        assert!(names.contains(&"task_create"));
        assert!(names.contains(&"task_claim"));
        assert!(names.contains(&"task_complete"));
    }

    #[test]
    fn test_tool_definitions_include_ucan_tools() {
        let tools = tool_definitions();
        let names: Vec<&str> = tools
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"ucan_delegate"));
        assert!(names.contains(&"ucan_verify"));
        assert!(names.contains(&"ucan_import"));
    }

    #[test]
    fn test_tool_definitions_include_issue_tools() {
        let tools = tool_definitions();
        let names: Vec<&str> = tools
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"issue_list"));
        assert!(names.contains(&"issue_create"));
        assert!(names.contains(&"issue_comment"));
    }

    #[tokio::test]
    async fn test_task_list_via_mcp() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"/api/v1/tasks\?".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"tasks":[{"id":"t1","kind":"test","status":"pending"}],"has_more":false,"incomplete":false,"next_cursor":null}"#)
            .create_async()
            .await;

        let result = call_tool(
            "task_list",
            json!({"status": "pending"}),
            &server.url(),
            None,
        )
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["tasks"][0]["id"], "t1");
        assert_eq!(parsed["complete"], json!(true));
    }

    #[tokio::test]
    async fn test_task_list_via_mcp_uses_loaded_identity() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"/api/v1/tasks\?".to_string()),
            )
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"tasks":[{"id":"t1"}],"has_more":false,"incomplete":false,"next_cursor":null}"#,
            )
            .create_async()
            .await;

        let result = call_tool("task_list", json!({}), &server.url(), Some(dir.path()))
            .await
            .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["tasks"][0]["id"], "t1");
        assert_eq!(parsed["complete"], json!(true));
    }

    /// #327 review: MCP `task_list` issued one request and exposed no
    /// continuation, so a limit above the node's 200-row page cap returned a
    /// silently truncated result the model had no way to detect. It now
    /// follows cursors and, when a guard stops it, says so in the payload.
    #[tokio::test]
    async fn test_task_list_via_mcp_follows_cursors() {
        // The env-mutating suites serialize on test_env's lock; a resolver
        // reader that skips it can observe a half-set TWIGPINE_KEY mid-race.
        // Taking it here (with the key absent) keeps this read deterministic.
        let _key_guard = crate::identity::test_env::set_key(None::<&str>);
        let mut server = mockito::Server::new_async().await;
        let first = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/tasks\?limit=200$".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"tasks":[{"id":"t1"}],"has_more":true,"incomplete":false,"next_cursor":"c1"}"#,
            )
            .create_async()
            .await;
        let second = server
            .mock("GET", mockito::Matcher::Regex(r"cursor=c1".to_string()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"tasks":[{"id":"t2"}],"has_more":false,"next_cursor":null}"#)
            .create_async()
            .await;

        let result = call_tool("task_list", json!({"limit": 500}), &server.url(), None)
            .await
            .unwrap();
        first.assert_async().await;
        second.assert_async().await;
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["count"], 2);
        assert_eq!(parsed["tasks"][1]["id"], "t2");
        assert_eq!(parsed["complete"], json!(true));
        assert!(parsed.get("warning").is_none());
    }

    /// A truncated MCP result must carry an explicit warning and a resume
    /// cursor, so the model cannot read it as the whole answer.
    #[tokio::test]
    async fn test_task_list_via_mcp_flags_incomplete_results() {
        let _key_guard = crate::identity::test_env::set_key(None::<&str>);

        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"tasks":[{"id":"t1"}],"has_more":true,"incomplete":true,"next_cursor":"resume-me"}"#,
            )
            .create_async()
            .await;

        let result = call_tool("task_list", json!({"limit": 1}), &server.url(), None)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["complete"], json!(false));
        assert_eq!(parsed["incomplete"], json!(true));
        assert_eq!(parsed["next_cursor"], "resume-me");
        assert!(
            parsed["warning"]
                .as_str()
                .unwrap()
                .contains("result incomplete"),
            "{parsed}"
        );
    }

    /// A legacy response without pagination metadata is reported as incomplete via MCP.
    #[tokio::test]
    async fn test_task_list_via_mcp_legacy_response_is_incomplete() {
        let _key_guard = crate::identity::test_env::set_key(None::<&str>);
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"tasks":[{"id":"t1"}],"count":1}"#)
            .create_async()
            .await;

        let result = call_tool("task_list", json!({"limit": 50}), &server.url(), None)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["complete"], json!(false));
        assert_eq!(parsed["incomplete"], json!(true));
        assert!(parsed["next_cursor"].is_null());
        assert!(
            parsed["warning"]
                .as_str()
                .unwrap()
                .contains("node does not support pagination metadata"),
            "{parsed}"
        );
    }

    /// A legacy response with limit > 200 stops after 1 page and does not claim completeness via MCP.
    #[tokio::test]
    async fn test_task_list_via_mcp_legacy_limit_above_page_cap() {
        let _key_guard = crate::identity::test_env::set_key(None::<&str>);
        let mut server = mockito::Server::new_async().await;
        let ids: Vec<String> = (0..200).map(|i| format!("t{i}")).collect();
        let tasks_json: Vec<Value> = ids.iter().map(|id| json!({ "id": id })).collect();
        let body = json!({ "tasks": tasks_json, "count": 200 }).to_string();

        let m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/api/v1/tasks\?limit=200$".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .expect(1)
            .create_async()
            .await;

        let result = call_tool("task_list", json!({"limit": 500}), &server.url(), None)
            .await
            .unwrap();
        m.assert_async().await;
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["count"], 200);
        assert_eq!(parsed["complete"], json!(false));
        assert_eq!(parsed["incomplete"], json!(true));
        assert!(parsed["next_cursor"].is_null());
        assert!(
            parsed["warning"]
                .as_str()
                .unwrap()
                .contains("node does not support pagination metadata"),
            "{parsed}"
        );
    }

    /// A cursor the model passes back must reach the node.
    #[tokio::test]
    async fn test_task_list_via_mcp_forwards_cursor_argument() {
        let mut server = mockito::Server::new_async().await;
        let m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"cursor=given-cursor".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"tasks":[],"has_more":false,"incomplete":false,"next_cursor":null}"#)
            .expect(1)
            .create_async()
            .await;

        call_tool(
            "task_list",
            json!({"cursor": "given-cursor"}),
            &server.url(),
            None,
        )
        .await
        .unwrap();
        m.assert_async().await;
    }

    #[tokio::test]
    async fn test_task_list_via_mcp_returns_http_errors() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"/api/v1/tasks\?".to_string()),
            )
            .with_status(500)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error":"failed"}"#)
            .create_async()
            .await;

        let err = call_tool("task_list", json!({}), &server.url(), None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("500"));
    }

    /// Malformed server responses fail visibly in MCP.
    #[tokio::test]
    async fn test_task_list_via_mcp_malformed_response_errors() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"/api/v1/tasks\?".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"tasks":"not-an-array"}"#)
            .create_async()
            .await;

        let err = call_tool("task_list", json!({}), &server.url(), None)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("malformed") || err.to_string().contains("invalid JSON"),
            "{err}"
        );
    }

    /// #327 review: a model that sends `limit: 0` used to get an empty list
    /// marked complete, which reads as "this node has no tasks". The shared
    /// helper rejects it, so the model sees an invalid argument instead.
    #[tokio::test]
    async fn test_task_list_via_mcp_rejects_non_positive_limit() {
        let _key_guard = crate::identity::test_env::set_key(None::<&str>);
        let mut server = mockito::Server::new_async().await;
        let m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"/api/v1/tasks\?".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"tasks":[],"has_more":false,"incomplete":false,"next_cursor":null}"#)
            .expect(0)
            .create_async()
            .await;

        let err = call_tool("task_list", json!({"limit": 0}), &server.url(), None)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("limit must be a positive"),
            "{err}"
        );
        m.assert_async().await;
    }

    #[tokio::test]
    async fn test_task_create_via_mcp() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let _m = server
            .mock("POST", "/api/v1/tasks")
            .with_status(201)
            .with_header("content-type", "application/json")
            .with_body(r#"{"id":"t2","kind":"code-review","status":"pending"}"#)
            .create_async()
            .await;

        let result = call_tool(
            "task_create",
            json!({"kind": "code-review"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["kind"], "code-review");
    }

    #[tokio::test]
    async fn test_task_claim_via_mcp() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let _m = server
            .mock("POST", "/api/v1/tasks/t3/claim")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"id":"t3","status":"claimed"}"#)
            .create_async()
            .await;

        let result = call_tool(
            "task_claim",
            json!({"id": "t3"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["status"], "claimed");
    }

    #[tokio::test]
    async fn test_task_complete_via_mcp() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let _m = server
            .mock("POST", "/api/v1/tasks/t4/complete")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"id":"t4","status":"completed"}"#)
            .create_async()
            .await;

        let result = call_tool(
            "task_complete",
            json!({"id": "t4", "result": "all good"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["status"], "completed");
    }

    #[tokio::test]
    async fn test_ucan_delegate_via_mcp() {
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let audience = twigpine_core::identity::Keypair::generate();
        let result = call_tool(
            "ucan_delegate",
            json!({
                "to": audience.did().to_string(),
                "resource": "gitlawb://repos/test/repo",
                "action": "git/push",
                "expiry_hours": 24,
            }),
            "http://localhost",
            Some(dir.path()),
        )
        .await
        .unwrap();

        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["audience"], audience.did().to_string());
        assert!(parsed["token"].as_str().unwrap().len() > 10);
        assert_eq!(parsed["capability"]["can"], "git/push");
    }

    /// The same refusal the CLI applies. `test_ucan_delegate_via_mcp` uses a named
    /// resource, so it could never catch the MCP arm issuing a wildcard the CLI
    /// refuses.
    #[tokio::test]
    async fn test_ucan_delegate_via_mcp_refuses_a_push_class_wildcard() {
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();
        let audience = twigpine_core::identity::Keypair::generate();

        for action in ["git/push", "*", "repo/admin"] {
            let err = call_tool(
                "ucan_delegate",
                json!({
                    "to": audience.did().to_string(),
                    "resource": "*",
                    "action": action,
                    "expiry_hours": 24,
                }),
                "http://localhost",
                Some(dir.path()),
            )
            .await
            .expect_err("MCP must refuse a push-class wildcard like the CLI does");
            assert!(err.to_string().contains("wildcard"), "{action}: {err}");
        }
    }

    #[tokio::test]
    async fn test_ucan_verify_via_mcp() {
        let kp = twigpine_core::identity::Keypair::generate();
        let audience = twigpine_core::identity::Keypair::generate();
        let ucan = twigpine_core::ucan::Ucan::issue(
            &kp,
            audience.did(),
            vec![twigpine_core::ucan::Capability::new(
                "gitlawb://test",
                "git/push",
            )],
            None,
        )
        .unwrap();
        let token = ucan.encode().unwrap();

        let result = call_tool(
            "ucan_verify",
            json!({"token": token}),
            "http://localhost",
            None,
        )
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["valid"], true);
        assert_eq!(parsed["signature_valid"], true);
        assert_eq!(parsed["expired"], false);
        assert_eq!(parsed["chain_valid"], true);
        assert_eq!(parsed["root_issuer"], kp.did().to_string());
    }

    #[tokio::test]
    async fn test_ucan_verify_via_mcp_rejects_future_nbf() {
        let issuer = twigpine_core::identity::Keypair::generate();
        let audience = twigpine_core::identity::Keypair::generate();
        let mut payload = twigpine_core::ucan::Ucan::issue(
            &issuer,
            audience.did(),
            vec![twigpine_core::ucan::Capability::new(
                "gitlawb://test",
                "git/push",
            )],
            None,
        )
        .unwrap()
        .payload;
        payload.nbf = Some((chrono::Utc::now() + chrono::Duration::hours(1)).timestamp());
        let signature = issuer.sign_b64(&serde_json::to_vec(&payload).unwrap());
        let token = twigpine_core::ucan::Ucan {
            payload,
            s: signature,
        }
        .encode()
        .unwrap();

        let result = call_tool(
            "ucan_verify",
            json!({"token": token}),
            "http://localhost",
            None,
        )
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["signature_valid"], true);
        assert_eq!(parsed["expired"], false);
        assert_eq!(parsed["valid"], false);
        assert_eq!(parsed["chain_valid"], false);
        assert!(parsed["chain_error"]
            .as_str()
            .unwrap()
            .contains("not yet valid"));
    }

    /// The round-ten P2: `ucan_verify` answered from the leaf alone. A leaf with a
    /// good signature sitting on a proof that never named its issuer reported
    /// `valid: true` here, and was then refused by import and by the node.
    #[tokio::test]
    async fn test_ucan_verify_via_mcp_walks_the_proof_chain() {
        let alice = twigpine_core::identity::Keypair::generate();
        let bob = twigpine_core::identity::Keypair::generate();
        let eve = twigpine_core::identity::Keypair::generate();
        let node = twigpine_core::identity::Keypair::generate();
        let cap = || {
            vec![twigpine_core::ucan::Capability::new(
                "gitlawb://repos/alice/r",
                "git/push",
            )]
        };
        let hour = chrono::Utc::now() + chrono::Duration::hours(1);

        // Alice grants Bob; Eve presents Alice's grant as if it were hers. Eve's
        // own signature is fine — the break is in the chain.
        let root = twigpine_core::ucan::Ucan::issue(&alice, bob.did(), cap(), Some(hour)).unwrap();
        let forged =
            twigpine_core::ucan::Ucan::delegate(&eve, node.did(), cap(), Some(hour), &root)
                .unwrap();
        assert!(
            forged.verify_signature().is_ok(),
            "fixture: the leaf signature is valid"
        );

        let result = call_tool(
            "ucan_verify",
            json!({"token": forged.encode().unwrap()}),
            "http://localhost",
            None,
        )
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["signature_valid"], true);
        assert_eq!(parsed["expired"], false);
        assert_eq!(parsed["chain_valid"], false);
        assert_eq!(
            parsed["valid"], false,
            "a broken proof chain must not report valid: {parsed}"
        );
        assert!(
            parsed["chain_error"]
                .as_str()
                .unwrap_or_default()
                .contains("proof chain broken"),
            "the reason must be reported: {parsed}"
        );
        assert!(parsed["root_issuer"].is_null());
    }

    /// The workflow an MCP-only agent could not finish: it could be issued a
    /// delegation and verify it, but not store it where `git-remote-twigpine`
    /// looks. `ucan_import` is `twigpine ucan import` behind a tool — same checks, same
    /// file — so a token the CLI would store lands in the same place, and one the
    /// CLI would refuse is refused with the same reason.
    #[tokio::test]
    async fn test_ucan_import_via_mcp_stores_where_the_helper_looks() {
        let dir = tempfile::TempDir::new().unwrap();
        let me = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            me.to_pem().unwrap().as_bytes(),
        )
        .unwrap();
        let owner = twigpine_core::identity::Keypair::generate();
        let owner_did = owner.did().to_string();
        let hour = chrono::Utc::now() + chrono::Duration::hours(1);
        let token = twigpine_core::ucan::Ucan::issue(
            &owner,
            me.did(),
            vec![twigpine_core::ucan::Capability::new(
                format!("gitlawb://repos/{owner_did}/ci-repo"),
                "git/push",
            )],
            Some(hour),
        )
        .unwrap()
        .encode()
        .unwrap();

        let result = call_tool(
            "ucan_import",
            json!({"token": token}),
            "http://localhost",
            Some(dir.path()),
        )
        .await
        .expect("a delegation addressed to this identity must import");
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["owner"], owner_did);
        assert_eq!(parsed["repo"], "ci-repo");
        assert_eq!(parsed["root_issuer"], owner_did);
        assert_eq!(parsed["expires"], hour.timestamp());

        let stored = crate::ucan_cmd::delegation_path(dir.path(), &owner_did, "ci-repo");
        assert_eq!(parsed["path"], stored.display().to_string());
        assert_eq!(
            std::fs::read_to_string(&stored).unwrap(),
            token,
            "the token must be stored byte-for-byte where the helper reads it"
        );

        // Same refusals as the CLI: a token addressed to someone else is unusable
        // here however well-formed it is.
        let stranger = twigpine_core::identity::Keypair::generate();
        let misaddressed = twigpine_core::ucan::Ucan::issue(
            &owner,
            stranger.did(),
            vec![twigpine_core::ucan::Capability::new(
                format!("gitlawb://repos/{owner_did}/ci-repo"),
                "git/push",
            )],
            Some(hour),
        )
        .unwrap()
        .encode()
        .unwrap();
        let err = call_tool(
            "ucan_import",
            json!({"token": misaddressed}),
            "http://localhost",
            Some(dir.path()),
        )
        .await
        .expect_err("a token addressed to another identity must be refused");
        assert!(err.to_string().contains("addressed to"), "{err}");
    }

    /// The round-ten P2: an omitted `expiry_hours` issued an unbounded token, which
    /// import and the node both refuse for push. The default is now the CLI's.
    #[tokio::test]
    async fn test_ucan_delegate_via_mcp_defaults_to_the_cli_expiry() {
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();
        let audience = twigpine_core::identity::Keypair::generate();

        let before = chrono::Utc::now();
        let result = call_tool(
            "ucan_delegate",
            json!({
                "to": audience.did().to_string(),
                "resource": "gitlawb://repos/test/repo",
                "action": "git/push",
            }),
            "http://localhost",
            Some(dir.path()),
        )
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();

        let expires = parsed["expires"]
            .as_i64()
            .expect("an omitted expiry_hours must still produce an expiring token");
        let expected = (before
            + chrono::Duration::hours(crate::ucan_cmd::DEFAULT_DELEGATION_EXPIRY_HOURS as i64))
        .timestamp();
        assert!(
            (expires - expected).abs() <= 60,
            "expiry must default to the CLI's {} hours, got {expires} vs {expected}",
            crate::ucan_cmd::DEFAULT_DELEGATION_EXPIRY_HOURS
        );
        let token = twigpine_core::ucan::Ucan::decode(parsed["token"].as_str().unwrap()).unwrap();
        assert!(
            token.chain_lifetime_is_bounded(),
            "the token must satisfy the rule import and the node apply"
        );

        // A token that has already expired grants nothing, so the request is a
        // mistake to report, not a token to mint.
        for bad in [json!(0), json!(-5)] {
            let err = call_tool(
                "ucan_delegate",
                json!({
                    "to": audience.did().to_string(),
                    "resource": "gitlawb://repos/test/repo",
                    "action": "git/push",
                    "expiry_hours": bad,
                }),
                "http://localhost",
                Some(dir.path()),
            )
            .await
            .expect_err("a non-positive expiry must be refused");
            assert!(err.to_string().contains("expiry_hours"), "{bad}: {err}");
        }
    }

    #[tokio::test]
    async fn test_ucan_delegate_via_mcp_rejects_expiry_overflow() {
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();
        let audience = twigpine_core::identity::Keypair::generate();

        let response = handle(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "ucan_delegate",
                    "arguments": {
                        "to": audience.did().to_string(),
                        "resource": "gitlawb://repos/test/repo",
                        "action": "git/push",
                        "expiry_hours": i64::MAX,
                    },
                },
            }),
            "http://localhost",
            Some(dir.path()),
        )
        .await
        .unwrap();

        assert_eq!(response["error"]["code"], -32000);
        assert!(response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("expiry_hours"));
    }

    #[tokio::test]
    async fn test_issue_list_via_mcp() {
        // An isolated identity directory: passing None would read the
        // process-global TWIGPINE_KEY, which other tests mutate in parallel.
        let dir = tempfile::TempDir::new().unwrap();
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(
                    r"^/api/v1/repos/alice/myrepo/issues\?limit=200$".to_string(),
                ),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"issues":[{"id":"i1","title":"Bug","status":"open"}]}"#)
            .create_async()
            .await;

        let result = call_tool(
            "issue_list",
            json!({"repo": "alice/myrepo"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["issues"][0]["id"], "i1");
    }
    #[tokio::test]
    async fn test_issue_list_resumes_after_cursor() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                "/api/v1/repos/alice/myrepo/issues?limit=200&after=issue-100",
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"issues":[{"id":"issue-101","title":"Next issue"}],"next_cursor":null}"#)
            .expect(1)
            .create_async()
            .await;

        let result = call_tool(
            "issue_list",
            json!({"repo": "alice/myrepo", "after": "issue-100"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap();

        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["issues"][0]["id"], "issue-101");
        assert_eq!(parsed["complete"], true);
        _m.assert_async().await;
    }

    async fn mock_mcp_issue_page(
        server: &mut mockito::ServerGuard,
        query: &str,
        body: &str,
    ) -> mockito::Mock {
        server
            .mock(
                "GET",
                mockito::Matcher::Regex(format!(r"^/api/v1/repos/alice/myrepo/issues\?{query}$")),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .expect(1)
            .create_async()
            .await
    }

    #[tokio::test]
    async fn test_issue_list_reports_a_remaining_cursor_as_incomplete() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut server = mockito::Server::new_async().await;
        let _m = mock_mcp_issue_page(
            &mut server,
            "limit=200",
            r#"{"issues":[{"id":"i1"}],"next_cursor":"i1"}"#,
        )
        .await;

        let result = call_tool(
            "issue_list",
            json!({"repo": "alice/myrepo"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["complete"], false);
        assert_eq!(parsed["incomplete"], true);
        assert_eq!(parsed["next_cursor"], "i1");
    }

    #[tokio::test]
    async fn test_issue_list_reports_skipped_issues_as_incomplete() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut server = mockito::Server::new_async().await;
        let _m = mock_mcp_issue_page(
            &mut server,
            "limit=200",
            r#"{"issues":[],"next_cursor":null,"skipped":1}"#,
        )
        .await;

        let result = call_tool(
            "issue_list",
            json!({"repo": "alice/myrepo"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["skipped"], 1);
        assert_eq!(parsed["complete"], false);
        assert_eq!(parsed["incomplete"], true);
    }

    #[tokio::test]
    async fn test_issue_list_forwards_limit_and_treats_empty_after_as_omitted() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut server = mockito::Server::new_async().await;
        let page = mock_mcp_issue_page(
            &mut server,
            "limit=5",
            r#"{"issues":[],"next_cursor":null}"#,
        )
        .await;

        call_tool(
            "issue_list",
            json!({"repo": "alice/myrepo", "limit": 5, "after": ""}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap();
        page.assert_async().await;
    }

    #[tokio::test]
    async fn test_issue_list_rejects_malformed_arguments_before_any_request() {
        let dir = tempfile::TempDir::new().unwrap();
        let server = mockito::Server::new_async().await;
        for args in [
            json!({"repo": "alice/myrepo", "limit": 0}),
            json!({"repo": "alice/myrepo", "limit": 201}),
            json!({"repo": "alice/myrepo", "limit": "5"}),
            json!({"repo": "alice/myrepo", "limit": -1}),
            json!({"repo": "alice/myrepo", "after": 7}),
            // A bare repo name must fail on the argument, not on the owner
            // lookup the node would otherwise be asked for first.
            json!({"repo": "myrepo", "limit": 0}),
        ] {
            let err = call_tool("issue_list", args.clone(), &server.url(), Some(dir.path()))
                .await
                .expect_err(&format!("{args} must be rejected"));
            assert!(
                err.to_string().contains("'limit'") || err.to_string().contains("'after'"),
                "{args}: {err:#}"
            );
        }
    }

    #[tokio::test]
    async fn test_issue_list_rejects_a_malformed_next_cursor() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut server = mockito::Server::new_async().await;
        let _m = mock_mcp_issue_page(
            &mut server,
            "limit=200",
            r#"{"issues":[],"next_cursor":42}"#,
        )
        .await;

        let err = call_tool(
            "issue_list",
            json!({"repo": "alice/myrepo"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .expect_err("a non-string cursor must not read as a complete list");
        assert!(
            err.to_string().contains("invalid issue pagination cursor"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn test_issue_list_rejects_a_node_that_ignores_an_explicit_page_request() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut server = mockito::Server::new_async().await;
        // A node without pagination: it ignores `limit` and sends no
        // `next_cursor` field at all.
        let _m = mock_mcp_issue_page(
            &mut server,
            "limit=5",
            r#"{"issues":[{"id":"i1"},{"id":"i2"}]}"#,
        )
        .await;

        let err = call_tool(
            "issue_list",
            json!({"repo": "alice/myrepo", "limit": 5}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .expect_err("an ignored page request must not read as a complete list");
        assert!(
            err.to_string()
                .contains("does not support issue pagination"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn test_issue_list_keeps_the_legacy_full_list_when_pagination_is_not_requested() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut server = mockito::Server::new_async().await;
        // No caller-supplied limit or after: a node that predates pagination
        // still answers with the full list and no `next_cursor` field.
        let _m = mock_mcp_issue_page(
            &mut server,
            "limit=200",
            r#"{"issues":[{"id":"i1"},{"id":"i2"}]}"#,
        )
        .await;

        let result = call_tool(
            "issue_list",
            json!({"repo": "alice/myrepo"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["issues"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["complete"], true);
    }

    #[tokio::test]
    async fn test_issue_list_rejects_a_malformed_issues_field() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut server = mockito::Server::new_async().await;
        let _m = mock_mcp_issue_page(
            &mut server,
            "limit=200",
            r#"{"issues":{},"next_cursor":null}"#,
        )
        .await;

        let err = call_tool(
            "issue_list",
            json!({"repo": "alice/myrepo"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .expect_err("a non-array issues field must not read as a complete empty list");
        assert!(err.to_string().contains("'issues'"), "{err:#}");
    }

    #[tokio::test]
    async fn test_issue_create_via_mcp() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let _m = server
            .mock("POST", "/api/v1/repos/alice/myrepo/issues")
            .with_status(201)
            .with_header("content-type", "application/json")
            .with_body(r#"{"id":"i2","title":"New bug"}"#)
            .create_async()
            .await;

        let result = call_tool(
            "issue_create",
            json!({"repo": "alice/myrepo", "title": "New bug", "body": "steps to reproduce"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["title"], "New bug");
    }

    #[tokio::test]
    async fn test_issue_comment_via_mcp() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let _m = server
            .mock("POST", "/api/v1/repos/alice/myrepo/issues/i1/comments")
            .with_status(201)
            .with_header("content-type", "application/json")
            .with_body(r#"{"id":"c1","body":"looks good"}"#)
            .create_async()
            .await;

        let result = call_tool(
            "issue_comment",
            json!({"repo": "alice/myrepo", "issue_id": "i1", "body": "looks good"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["body"], "looks good");
    }

    #[tokio::test]
    async fn test_webhook_list_via_mcp_signs_the_request() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        // /hooks is owner-gated, so the MCP webhook_list tool must send a SIGNED
        // request (get_signed). Requiring the header catches a regression to get().
        // Passing `owner` in args makes resolve_owner skip the node-root lookup.
        let _m = server
            .mock("GET", mockito::Matcher::Regex(r"/hooks$".to_string()))
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"webhooks":[],"count":0}"#)
            .create_async()
            .await;

        let result = call_tool(
            "webhook_list",
            json!({"owner": "alice", "repo": "myrepo"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap();
        assert!(result.contains("webhooks"), "got: {result}");
    }

    /// Drive one owner-gated MCP read with an identity and a mock that requires
    /// the signature headers (#115). `path` is the exact request path; a
    /// regression of that arm to an unsigned `get` leaves the mock unmatched, so
    /// the call errors on mockito's 501.
    async fn assert_mcp_read_is_signed(tool: &str, args: Value, path: &str, body: &str) -> String {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();
        let m = server
            .mock("GET", path)
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .expect(1)
            .create_async()
            .await;
        let out = call_tool(tool, args, &server.url(), Some(dir.path()))
            .await
            .unwrap_or_else(|e| panic!("{tool} must send a signed request: {e:#}"));
        m.assert_async().await;
        out
    }

    #[tokio::test]
    async fn test_repo_get_via_mcp_signs_the_request() {
        let out = assert_mcp_read_is_signed(
            "repo_get",
            json!({"name": "myrepo", "owner": "alice"}),
            "/api/v1/repos/alice/myrepo",
            r#"{"name":"myrepo"}"#,
        )
        .await;
        assert!(out.contains("myrepo"), "got: {out}");
    }

    #[tokio::test]
    async fn test_repo_commits_via_mcp_signs_the_request() {
        assert_mcp_read_is_signed(
            "repo_commits",
            json!({"name": "myrepo", "owner": "alice"}),
            "/api/v1/repos/alice/myrepo/commits",
            r#"{"commits":[]}"#,
        )
        .await;
    }

    #[tokio::test]
    async fn test_pr_list_via_mcp_signs_the_request() {
        assert_mcp_read_is_signed(
            "pr_list",
            json!({"repo": "myrepo", "owner": "alice"}),
            "/api/v1/repos/alice/myrepo/pulls",
            r#"{"pulls":[]}"#,
        )
        .await;
    }

    #[tokio::test]
    async fn test_pr_diff_via_mcp_signs_the_request() {
        let out = assert_mcp_read_is_signed(
            "pr_diff",
            json!({"repo": "myrepo", "owner": "alice", "number": 1}),
            "/api/v1/repos/alice/myrepo/pulls/1/diff",
            r#"{"diff":"diff --git a/x b/x"}"#,
        )
        .await;
        assert!(out.contains("diff --git"), "got: {out}");
    }

    /// pr_view issues two gated GETs; each must be signed on its own.
    #[tokio::test]
    async fn test_pr_view_via_mcp_signs_both_requests() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();
        let pr = server
            .mock("GET", "/api/v1/repos/alice/myrepo/pulls/1")
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"number":1}"#)
            .expect(1)
            .create_async()
            .await;
        let reviews = server
            .mock("GET", "/api/v1/repos/alice/myrepo/pulls/1/reviews")
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"reviews":[]}"#)
            .expect(1)
            .create_async()
            .await;
        call_tool(
            "pr_view",
            json!({"repo": "myrepo", "owner": "alice", "number": 1}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .expect("pr_view must send signed requests");
        pr.assert_async().await;
        reviews.assert_async().await;
    }

    /// A `name`/`repo` argument carrying `/` or `?` must stay one encoded path
    /// segment on the signed request. Raw interpolation let `myrepo/hooks` or
    /// `myrepo/hooks?x=` retarget an owner-signed read at the webhook endpoint.
    #[tokio::test]
    async fn test_signed_mcp_reads_encode_path_segments() {
        let cases: Vec<(&str, Value, Vec<&str>)> = vec![
            (
                "repo_get",
                json!({"name": "myrepo/hooks?x=", "owner": "alice"}),
                vec!["/api/v1/repos/alice/myrepo%2Fhooks%3Fx%3D"],
            ),
            (
                "repo_commits",
                json!({"name": "myrepo/hooks?x=", "owner": "alice"}),
                vec!["/api/v1/repos/alice/myrepo%2Fhooks%3Fx%3D/commits"],
            ),
            (
                "pr_list",
                json!({"repo": "myrepo/hooks?x=", "owner": "alice"}),
                vec!["/api/v1/repos/alice/myrepo%2Fhooks%3Fx%3D/pulls"],
            ),
            (
                "pr_diff",
                json!({"repo": "myrepo/hooks?x=", "owner": "alice", "number": 1}),
                vec!["/api/v1/repos/alice/myrepo%2Fhooks%3Fx%3D/pulls/1/diff"],
            ),
            (
                "pr_view",
                json!({"repo": "myrepo/hooks?x=", "owner": "alice", "number": 1}),
                vec![
                    "/api/v1/repos/alice/myrepo%2Fhooks%3Fx%3D/pulls/1",
                    "/api/v1/repos/alice/myrepo%2Fhooks%3Fx%3D/pulls/1/reviews",
                ],
            ),
        ];
        for (tool, args, paths) in cases {
            let mut server = mockito::Server::new_async().await;
            let dir = tempfile::TempDir::new().unwrap();
            let kp = twigpine_core::identity::Keypair::generate();
            std::fs::write(
                dir.path().join("identity.pem"),
                kp.to_pem().unwrap().as_bytes(),
            )
            .unwrap();
            let mut mocks = Vec::new();
            for path in &paths {
                mocks.push(
                    server
                        .mock("GET", *path)
                        .match_request(crate::http::signature_binds_wire_target)
                        .with_status(200)
                        .with_header("content-type", "application/json")
                        .with_body(r#"{"diff":"d","reviews":[],"commits":[]}"#)
                        .expect(1)
                        .create_async()
                        .await,
                );
            }
            call_tool(tool, args, &server.url(), Some(dir.path()))
                .await
                .unwrap_or_else(|e| panic!("{tool} must sign the encoded target: {e:#}"));
            for m in mocks {
                m.assert_async().await;
            }
        }
    }

    /// With `owner` omitted and an identity present, the path owner must be the
    /// signing keypair's short DID, not the node root DID: a signed request whose
    /// keyid differs from the path owner is denied on a private repo. Every
    /// changed read tool is driven; the node-root mock returns a different DID,
    /// so a fallback to it leaves the keypair-owner mock unmatched.
    #[tokio::test]
    async fn test_gated_mcp_reads_default_owner_is_keypair_not_node_did() {
        let cases: [(&str, Value, &str); 6] = [
            ("repo_get", json!({"name": "myrepo"}), ""),
            ("repo_tree", json!({"name": "myrepo"}), "/tree/"),
            ("repo_commits", json!({"name": "myrepo"}), "/commits"),
            ("pr_list", json!({"repo": "myrepo"}), "/pulls"),
            (
                "pr_view",
                json!({"repo": "myrepo", "number": 1}),
                "/pulls/1",
            ),
            (
                "pr_diff",
                json!({"repo": "myrepo", "number": 1}),
                "/pulls/1/diff",
            ),
        ];
        for (tool, args, suffix) in cases {
            let mut server = mockito::Server::new_async().await;
            let dir = tempfile::TempDir::new().unwrap();
            let kp = twigpine_core::identity::Keypair::generate();
            std::fs::write(
                dir.path().join("identity.pem"),
                kp.to_pem().unwrap().as_bytes(),
            )
            .unwrap();
            let did = kp.did().to_string();
            let short = did.split(':').next_back().unwrap_or(&did).to_string();

            let _root = server
                .mock("GET", "/")
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(r#"{"did":"did:key:z6MkNodeRootDid"}"#)
                .create_async()
                .await;
            let m = server
                .mock(
                    "GET",
                    format!("/api/v1/repos/{short}/myrepo{suffix}").as_str(),
                )
                .match_header("signature", mockito::Matcher::Any)
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(r#"{"diff":"d","reviews":[]}"#)
                .expect(1)
                .create_async()
                .await;
            // pr_view's second GET (reviews) lives under the same owner.
            let _reviews = server
                .mock(
                    "GET",
                    format!("/api/v1/repos/{short}/myrepo/pulls/1/reviews").as_str(),
                )
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(r#"{"reviews":[]}"#)
                .create_async()
                .await;

            call_tool(tool, args, &server.url(), Some(dir.path()))
                .await
                .unwrap_or_else(|e| panic!("{tool} must default owner to the keypair: {e:#}"));
            m.assert_async().await;
        }
    }

    /// `git_refs` reads the smart-HTTP route rather than the repo API, with the
    /// same owner default and signature.
    #[tokio::test]
    async fn git_refs_default_owner_is_keypair_and_the_read_is_signed() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();
        let did = kp.did().to_string();
        let short = did.split(':').next_back().unwrap();
        let _root = server
            .mock("GET", "/")
            .with_status(200)
            .with_body(r#"{"did":"did:key:z6MkNodeRootDid"}"#)
            .create_async()
            .await;
        let m = server
            .mock("GET", format!("/{short}/myrepo/info/refs").as_str())
            .match_query(mockito::Matcher::UrlEncoded(
                "service".into(),
                "git-upload-pack".into(),
            ))
            .match_header("signature", mockito::Matcher::Any)
            .with_status(403)
            .expect(1)
            .create_async()
            .await;
        let err = call_tool(
            "git_refs",
            json!({"name": "myrepo"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("403"), "got: {err}");
        m.assert_async().await;
    }

    /// An explicit `owner` still wins over the keypair default.
    #[tokio::test]
    async fn test_gated_mcp_read_explicit_owner_beats_keypair() {
        assert_mcp_read_is_signed(
            "pr_list",
            json!({"repo": "myrepo", "owner": "bob"}),
            "/api/v1/repos/bob/myrepo/pulls",
            r#"{"pulls":[]}"#,
        )
        .await;
    }

    /// The MCP tool deliberately diverges from the CLI here: `twigpine webhook list`
    /// requires a local identity and fails client-side without one, while the MCP
    /// tool issues the request unsigned and lets the node answer. Pin that path,
    /// since the divergence is only defensible if the denial actually reaches the
    /// caller as an error rather than as an empty webhook list.
    #[tokio::test]
    async fn test_webhook_list_unsigned_without_identity_surfaces_the_node_denial() {
        let mut server = mockito::Server::new_async().await;

        // No identity dir, and an explicit `owner`, so the tool cannot sign and
        // does not fall back to the keypair for the owner segment. The node
        // owner-gates /hooks and answers a headerless caller with 401.
        let m = server
            .mock("GET", mockito::Matcher::Regex(r"/hooks$".to_string()))
            .match_header("signature", mockito::Matcher::Missing)
            .with_status(401)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"signature required"}"#)
            .expect(1)
            .create_async()
            .await;

        // Point at an EMPTY dir rather than passing `None`: `None` falls back to
        // the ambient ~/.twigpine/identity.pem, which exists on a dev box and not
        // on CI, so the request would be signed here and unsigned there.
        let empty = tempfile::TempDir::new().unwrap();
        let err = call_tool(
            "webhook_list",
            json!({"owner": "alice", "repo": "myrepo"}),
            &server.url(),
            Some(empty.path()),
        )
        .await
        .expect_err("a 401 must surface as an error, not an empty webhook list");

        let err = err.to_string();
        assert!(err.contains("401"), "must name the status: {err}");
        assert!(
            err.contains("signature required"),
            "must carry the node's own reason: {err}"
        );
        // The request must actually have been issued unsigned; failing
        // client-side before contacting the node would leave this unmatched.
        m.assert_async().await;
    }

    #[tokio::test]
    async fn test_webhook_list_default_owner_is_keypair_not_node_did() {
        // When `owner` is omitted, the owner segment must come from the signing
        // keypair's short DID, NOT the node root DID. The "/" mock returns a
        // different DID; the /hooks mock only matches the keypair's short DID,
        // so a regression to the node DID would leave the request unmatched.
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let _root = server
            .mock("GET", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"did":"did:key:z6MkNodeRootDid"}"#)
            .create_async()
            .await;

        let did = kp.did().to_string();
        let short = did.split(':').next_back().unwrap_or(&did).to_string();

        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(format!(r"/api/v1/repos/{short}/myrepo/hooks$")),
            )
            .match_header("signature", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"webhooks":[],"count":0}"#)
            .expect(1)
            .create_async()
            .await;

        let result = call_tool(
            "webhook_list",
            json!({"repo": "myrepo"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap();
        assert!(result.contains("webhooks"), "got: {result}");
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn test_webhook_list_explicit_owner_overrides_keypair() {
        // An explicit `owner` arg must win over the keypair default and the node
        // DID. The path must use the supplied owner; "/" must not even be hit.
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"/api/v1/repos/someoneelse/myrepo/hooks$".to_string()),
            )
            .match_header("signature", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"webhooks":[],"count":0}"#)
            .expect(1)
            .create_async()
            .await;

        let result = call_tool(
            "webhook_list",
            json!({"repo": "myrepo", "owner": "someoneelse"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap();
        assert!(result.contains("webhooks"), "got: {result}");
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn test_webhook_list_non_success_status_errors() {
        // A 403 (or any non-2xx) JSON error body for a missing identity, wrong
        // owner, or private/deleted repo must fail the tool call, NOT be returned
        // as a successful result. Mirrors the `twigpine webhook list` status check.
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let _m = server
            .mock("GET", mockito::Matcher::Regex(r"/hooks$".to_string()))
            .match_header("signature", mockito::Matcher::Any)
            .with_status(403)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"only the repo owner can perform this action"}"#)
            .create_async()
            .await;

        let err = call_tool(
            "webhook_list",
            json!({"owner": "alice", "repo": "myrepo"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .expect_err("non-2xx must error, not return the error body as success");
        let msg = err.to_string();
        assert!(msg.contains("webhook_list failed (403"), "got: {msg}");
        assert!(
            msg.contains("only the repo owner"),
            "must surface the node message, got: {msg}"
        );
    }

    #[tokio::test]
    async fn test_webhook_list_without_keypair_surfaces_node_denial() {
        // No identity loaded and no explicit owner → the tool falls back to the
        // node DID for the path and still issues the GET unsigned, so the node
        // itself answers the denial (list_webhooks 401s a headerless caller)
        // rather than the client inventing a failure before contact.
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap(); // empty: no identity.pem
        let _root = server
            .mock("GET", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"did":"did:key:z6MkNodeOperator"}"#)
            .create_async()
            .await;
        let _hooks = server
            .mock("GET", "/api/v1/repos/z6MkNodeOperator/myrepo/hooks")
            .with_status(401)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"signature required"}"#)
            .create_async()
            .await;

        let err = call_tool(
            "webhook_list",
            json!({"repo": "myrepo"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .expect_err("unsigned list must surface the node denial");
        let msg = err.to_string();
        assert!(
            msg.contains("401") || msg.contains("signature required"),
            "got: {msg}"
        );
        _hooks.assert_async().await;
    }

    #[tokio::test]
    async fn test_task_list_invalid_limit_rejected() {
        let server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let err = call_tool(
            "task_list",
            json!({"limit": "50"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .expect_err("string limit must be rejected");
        assert!(
            err.to_string()
                .contains("invalid limit: expected an integer"),
            "got: {err}"
        );

        let err_float = call_tool(
            "task_list",
            json!({"limit": 50.5}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .expect_err("float limit must be rejected");
        assert!(
            err_float
                .to_string()
                .contains("invalid limit: expected an integer"),
            "got: {err_float}"
        );
    }

    #[tokio::test]
    async fn test_task_list_invalid_cursor_rejected() {
        let server = mockito::Server::new_async().await;
        for invalid in [json!(123), json!({}), json!([]), json!(true)] {
            let err = call_tool("task_list", json!({"cursor": invalid}), &server.url(), None)
                .await
                .expect_err("non-string cursor must be rejected");
            assert!(
                err.to_string()
                    .contains("invalid cursor: expected a string"),
                "for {invalid}: got {err}"
            );
        }
    }

    #[tokio::test]
    async fn test_task_list_null_or_absent_cursor_accepted() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"/api/v1/tasks\?".to_string()),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"tasks":[],"has_more":false,"incomplete":false,"next_cursor":null}"#)
            .expect(2)
            .create_async()
            .await;

        call_tool("task_list", json!({}), &server.url(), None)
            .await
            .unwrap();

        call_tool("task_list", json!({"cursor": null}), &server.url(), None)
            .await
            .unwrap();
    }

    // ── Node denials must never render as a successful tool result ──────────

    /// Write an identity into a fresh temp dir so the signing path is exercised.
    fn identity_dir() -> tempfile::TempDir {
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();
        dir
    }

    #[tokio::test]
    async fn test_repo_create_replayed_signature_errors_and_is_not_retried() {
        let mut server = mockito::Server::new_async().await;
        let dir = identity_dir();
        let m = server
            .mock("POST", "/api/v1/repos")
            .with_status(409)
            .with_header("content-type", "application/json")
            .with_header("x-twigpine-error", "signature_replayed")
            .with_body(r#"{"error":"signature_replayed","message":"signature already spent"}"#)
            .expect(1)
            .create_async()
            .await;

        let err = call_tool(
            "repo_create",
            json!({"name": "myrepo"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .expect_err("a replay rejection must fail the tool call, not return the body as success");
        let msg = err.to_string();
        assert!(msg.contains("signature_replayed"), "got: {msg}");
        m.assert_async().await;
    }

    #[tokio::test]
    async fn test_issue_create_replayed_signature_errors_and_is_not_retried() {
        let mut server = mockito::Server::new_async().await;
        let dir = identity_dir();
        let m = server
            .mock("POST", "/api/v1/repos/alice/myrepo/issues")
            .with_status(409)
            .with_header("content-type", "application/json")
            .with_header("x-twigpine-error", "signature_replayed")
            .with_body(r#"{"error":"signature_replayed","message":"signature already spent"}"#)
            .expect(1)
            .create_async()
            .await;

        let err = call_tool(
            "issue_create",
            json!({"repo": "alice/myrepo", "title": "New bug"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .expect_err("a replay rejection must fail the tool call");
        let msg = err.to_string();
        assert!(msg.contains("signature_replayed"), "got: {msg}");
        m.assert_async().await;
    }

    #[tokio::test]
    async fn test_pr_create_denial_errors_not_success() {
        let mut server = mockito::Server::new_async().await;
        let dir = identity_dir();
        let _m = server
            .mock("POST", "/api/v1/repos/alice/myrepo/pulls")
            .with_status(403)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error":"forbidden","message":"not a collaborator"}"#)
            .create_async()
            .await;

        let err = call_tool(
            "pr_create",
            json!({"owner": "alice", "repo": "myrepo", "head": "feat", "title": "T"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .expect_err("a 403 must fail the tool call, not be returned as a success result");
        let msg = err.to_string();
        assert!(msg.contains("403"), "got: {msg}");
        assert!(msg.contains("not a collaborator"), "got: {msg}");
    }

    #[tokio::test]
    async fn test_repo_create_repo_exists_409_is_distinguishable_from_a_replay() {
        // The pre-existing 409 carries no x-twigpine-error header. It must still
        // fail the tool call (a denial is not a success), but its message must
        // not name a signature rejection.
        let mut server = mockito::Server::new_async().await;
        let dir = identity_dir();
        let _m = server
            .mock("POST", "/api/v1/repos")
            .with_status(409)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error":"repo_exists","message":"repository already exists"}"#)
            .create_async()
            .await;

        let err = call_tool(
            "repo_create",
            json!({"name": "myrepo"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .expect_err("a 409 error body must not be returned as a successful tool result");
        let msg = err.to_string();
        assert!(msg.contains("repository already exists"), "got: {msg}");
        assert!(
            !msg.contains("signature_replayed"),
            "a repo_exists 409 must not be reported as a replay, got: {msg}"
        );
    }

    #[tokio::test]
    async fn test_git_refs_denial_errors_not_empty_refs() {
        // git_refs reads pkt-lines, not JSON: a denial body parses to zero refs,
        // so without the status check it would look like an empty repository.
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/alice/secret/info/refs?service=git-upload-pack")
            .with_status(403)
            .with_body(r#"{"error":"forbidden"}"#)
            .create_async()
            .await;

        let err = call_tool(
            "git_refs",
            json!({"owner": "alice", "name": "secret"}),
            &server.url(),
            None,
        )
        .await
        .expect_err("a denied ref listing must error, not return an empty ref list");
        assert!(err.to_string().contains("403"), "got: {err}");
    }

    #[tokio::test]
    async fn test_json_ok_denial_sanitizes_node_message() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/api/v1/repos/alice/ghost")
            .with_status(403)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error":"forbidden","message":"denied\u001b[31m"}"#)
            .create_async()
            .await;

        let err = call_tool(
            "repo_get",
            json!({"owner": "alice", "name": "ghost"}),
            &server.url(),
            None,
        )
        .await
        .expect_err("a denied repo_get must fail the tool call");
        let msg = err.to_string();
        assert!(msg.contains("403"), "got: {msg}");
        assert!(msg.contains("denied"), "got: {msg}");
        assert!(
            !msg.contains('\u{001b}'),
            "control bytes must be stripped, got: {msg}"
        );
    }

    /// The denial read stops at [`crate::http::DENIAL_BODY_CAP`]: the call must
    /// return once the cap is reached, without waiting for the rest of a body
    /// the node is still streaming. The server sends the cap plus one byte and
    /// withholds the tail until the call has returned, so an uncapped read
    /// blocks here and the timeout below fails the test. The body is valid JSON
    /// once complete, so an uncapped read would parse it and report only the
    /// sanitized message: the length assertion alone would then pass without
    /// proving anything about the read.
    #[tokio::test]
    async fn test_json_ok_denial_caps_oversized_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let cap = crate::http::DENIAL_BODY_CAP;
        let huge = "x".repeat(80 * 1024);
        let body = format!(r#"{{"error":"rate_limited","message":"{huge}"}}"#);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Consume the request head before answering.
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut chunk = [0u8; 1024];
                match sock.read(&mut chunk).await {
                    Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            let head = format!(
                "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let mut response = head.into_bytes();
            response.extend_from_slice(&body.as_bytes()[..=cap]);
            sock.write_all(&response).await.unwrap();
            sock.flush().await.unwrap();
            // Withhold the tail until the test releases it.
            let _ = released.await;
        });

        let url = format!("http://{addr}");
        let identity = tempfile::TempDir::new().unwrap();
        let call = call_tool(
            "repo_get",
            json!({"owner": "alice", "name": "ghost"}),
            &url,
            Some(identity.path()),
        );
        let err = match tokio::time::timeout(std::time::Duration::from_secs(30), call).await {
            Ok(read) => read.expect_err("oversized denial must fail the tool call"),
            Err(_) => panic!("the denial read must stop at the cap, not wait for the rest"),
        };
        let _ = release.send(());
        let _ = server.await;
        let err = err.to_string();
        assert!(err.contains("429"), "got: {err}");
        assert!(
            err.len() < 1024,
            "an 80 KiB denial must be cut short, got {} bytes",
            err.len()
        );
    }

    #[tokio::test]
    async fn success_json_rejects_oversized_chunked_mcp_response() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/api/v1/repos")
            .with_status(200)
            .with_chunked_body(|writer| {
                writer.write_all(b"[]")?;
                for _ in 0..1024 {
                    writer.write_all(&[b' '; 8192])?;
                }
                Ok(())
            })
            .create_async()
            .await;

        let err = call_tool("repo_list", json!({}), &server.url(), None)
            .await
            .expect_err("oversized JSON must not be accepted");
        assert_eq!(err.to_string(), "repo_list response exceeds 8388608 bytes");
    }

    #[tokio::test]
    async fn repo_list_via_mcp_reads_every_page() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let _first = server
            .mock("GET", "/api/v1/repos")
            .with_header("X-Total-Count", "3")
            .with_body(r#"[{"id":"a"},{"id":"b"}]"#)
            .create_async()
            .await;
        let _second = server
            .mock("GET", "/api/v1/repos?limit=200&offset=2")
            .with_header("X-Total-Count", "3")
            .with_body(r#"[{"id":"c"}]"#)
            .create_async()
            .await;
        let out = call_tool("repo_list", json!({}), &server.url(), Some(dir.path()))
            .await
            .unwrap();
        let repos: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(repos, json!([{"id": "a"}, {"id": "b"}, {"id": "c"}]));
    }

    #[tokio::test]
    async fn repo_list_via_mcp_bounds_the_whole_listing() {
        // Each page fits the response cap, so only a running total stops a node
        // that keeps claiming there is more.
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let pages = server
            .mock("GET", mockito::Matcher::Regex("^/api/v1/repos".to_string()))
            .with_header("X-Total-Count", "1000000")
            .with_body(json!([{"id": "a", "pad": "x".repeat(3 * 1024 * 1024)}]).to_string())
            .expect(3)
            .create_async()
            .await;
        let err = call_tool("repo_list", json!({}), &server.url(), Some(dir.path()))
            .await
            .expect_err("an endless listing must not be accepted");
        assert_eq!(err.to_string(), "repo_list response exceeds 8388608 bytes");
        pages.assert_async().await;
    }

    #[tokio::test]
    async fn repo_list_via_mcp_stops_a_node_that_drips_rows() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let pages = server
            .mock("GET", mockito::Matcher::Regex("^/api/v1/repos".to_string()))
            .with_header("X-Total-Count", "1000000")
            .with_body("[1]")
            .expect(100)
            .create_async()
            .await;
        let err = call_tool("repo_list", json!({}), &server.url(), Some(dir.path()))
            .await
            .expect_err("an endless listing must not be accepted");
        assert_eq!(err.to_string(), "repo_list did not end after 100 pages");
        pages.assert_async().await;
    }

    #[tokio::test]
    async fn test_json_ok_plain_text_denial_surfaces_status() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/api/v1/repos/alice/ghost")
            .with_status(429)
            .with_header("content-type", "text/plain")
            .with_body("rate limit exceeded")
            .create_async()
            .await;

        let err = call_tool(
            "repo_get",
            json!({"owner": "alice", "name": "ghost"}),
            &server.url(),
            None,
        )
        .await
        .expect_err("plain-text denial must fail the tool call");
        let msg = err.to_string();
        assert!(msg.contains("429"), "got: {msg}");
        assert!(msg.contains("rate limit"), "got: {msg}");
    }

    #[tokio::test]
    async fn test_git_refs_fake_200_json_errors_not_empty_refs() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/alice/secret/info/refs?service=git-upload-pack")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error":"forbidden"}"#)
            .create_async()
            .await;

        let err = call_tool(
            "git_refs",
            json!({"owner": "alice", "name": "secret"}),
            &server.url(),
            None,
        )
        .await
        .expect_err("JSON on a 200 must not parse as an empty ref list");
        assert!(
            err.to_string().contains("not a git ref advertisement"),
            "got: {err}"
        );
    }

    /// A 200 with an EMPTY body must error, not become a successful empty ref
    /// list. Even an initialized empty bare repository advertises a non-empty
    /// upload-pack response (service announcement + capabilities in pkt-line
    /// framing), so no data at all is a proxy or broken node hiding the ref
    /// set, not a repo with no refs. MUTATION (RED): drop the `is_empty` check
    /// in `validate_git_advertisement` and the zero-iteration pkt-line loop
    /// accepts the body, returning `{"refs": []}`.
    #[tokio::test]
    async fn test_git_refs_empty_200_body_errors_not_empty_refs() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/alice/secret/info/refs?service=git-upload-pack")
            .with_status(200)
            .with_body("")
            .create_async()
            .await;

        let err = call_tool(
            "git_refs",
            json!({"owner": "alice", "name": "secret"}),
            &server.url(),
            None,
        )
        .await
        .expect_err("an empty 200 body must not parse as an empty ref list");
        assert!(
            err.to_string().contains("empty response"),
            "the refusal must name the empty body, got: {err}"
        );
    }

    /// A 200 whose pkt-lines carry a Git `ERR` packet must error with the
    /// node's message, not parse into a fabricated ref (`sha: "ERR"`). The
    /// packet is well-framed, so only a payload check refuses it. MUTATION
    /// (RED): drop the `ERR ` branch in `validate_git_advertisement` and the
    /// body returns a ref named after the error text.
    #[tokio::test]
    async fn test_git_refs_err_packet_errors_not_fabricated_ref() {
        let mut server = mockito::Server::new_async().await;
        let mut body = pkt_line(b"# service=git-upload-pack\n");
        body.extend_from_slice(b"0000");
        body.extend_from_slice(&pkt_line(b"ERR repository unavailable\n"));
        let _m = server
            .mock("GET", "/alice/gone/info/refs?service=git-upload-pack")
            .with_status(200)
            .with_body(body)
            .create_async()
            .await;

        let err = call_tool(
            "git_refs",
            json!({"owner": "alice", "name": "gone"}),
            &server.url(),
            None,
        )
        .await
        .expect_err("an ERR packet must not parse as a ref");
        assert!(
            err.to_string().contains("repository unavailable"),
            "the refusal must carry the node's message, got: {err}"
        );
    }

    /// A 200 that ends cleanly after a complete ref pkt-line but BEFORE the
    /// terminating flush is an incomplete Git stream, not the full ref list: both
    /// capped-read flags stay false and every pkt-line frames, so only the
    /// missing `0000` shows the refs received are a prefix. MUTATION (RED): drop
    /// the `closed` check in `validate_git_advertisement` and this returns one
    /// ref as if the repo held nothing else.
    #[tokio::test]
    async fn test_git_refs_missing_terminating_flush_errors_not_partial_refs() {
        let mut server = mockito::Server::new_async().await;
        let sha = "d".repeat(40);
        let mut body = pkt_line(b"# service=git-upload-pack\n");
        body.extend_from_slice(b"0000");
        body.extend_from_slice(&pkt_line(format!("{sha} refs/heads/main\n").as_bytes()));
        let _m = server
            .mock("GET", "/alice/noflush/info/refs?service=git-upload-pack")
            .with_status(200)
            .with_body(body)
            .create_async()
            .await;

        let err = call_tool(
            "git_refs",
            json!({"owner": "alice", "name": "noflush"}),
            &server.url(),
            None,
        )
        .await
        .expect_err("an advertisement with no terminating flush must not parse as complete");
        assert!(
            err.to_string().contains("terminating flush"),
            "the refusal must name the missing flush, got: {err}"
        );
    }

    /// Frame one pkt-line: 4 hex length bytes followed by the content.
    fn pkt_line(content: &[u8]) -> Vec<u8> {
        let mut v = format!("{:04x}", content.len() + 4).into_bytes();
        v.extend_from_slice(content);
        v
    }

    /// Build a syntactically valid upload-pack advertisement measuring exactly
    /// `total` bytes, every pkt-line boundary landing inside it. This is the
    /// adversarial shape for the completeness check: a prefix of the response
    /// that validates on its own, so only the `truncated`/`read_failed` flags
    /// can reveal that it is not the whole answer.
    fn advertisement_of_exactly(total: usize) -> Vec<u8> {
        let mut body = pkt_line(b"# service=git-upload-pack\n");
        body.extend_from_slice(b"0000");
        let sha = "a".repeat(40);
        let remaining = total - body.len();
        // n-1 lines of 128 bytes plus one final line of 128 + the remainder
        // (< 256, still 4 hex digits) lands the last boundary exactly on `total`.
        let n = remaining / 128;
        assert!(n >= 2, "total too small for the fixture");
        for i in 0..n {
            let line_len = if i == n - 1 {
                128 + remaining % 128
            } else {
                128
            };
            // content = "<sha> refs/heads/<padded name>\n", padded to line_len - 4.
            let name_len = line_len - 4 - 40 - 1 - 12 - 1; // sha, space, "refs/heads/b", newline
            let content = format!("{sha} refs/heads/b{i:0name_len$}\n");
            body.extend_from_slice(&pkt_line(content.as_bytes()));
        }
        assert_eq!(body.len(), total, "fixture must land exactly on total");
        body
    }

    /// A valid advertisement cut EXACTLY at the response cap must error, not
    /// return the prefix as the complete ref list. The prefix here validates
    /// perfectly — every pkt-line closes on the boundary — so only the
    /// `truncated` flag distinguishes it from a clean EOF, and agents act on
    /// git_refs as the full truth of the repo (a ref omitted by the cap reads
    /// as a ref that does not exist). MUTATION (RED): ignore `capped.truncated`
    /// in the `git_refs` arm and this returns thousands of refs, successfully,
    /// with the tail of the repo silently missing.
    #[tokio::test]
    async fn test_git_refs_valid_prefix_at_cap_errors_not_partial_refs() {
        let mut server = mockito::Server::new_async().await;
        // The full body extends past the cap; its first GIT_REFS_BODY_CAP bytes
        // are themselves a well-formed advertisement ending on a pkt boundary.
        let mut body = advertisement_of_exactly(crate::http::GIT_REFS_BODY_CAP);
        let sha = "b".repeat(40);
        body.extend_from_slice(&pkt_line(format!("{sha} refs/heads/omitted\n").as_bytes()));
        body.extend_from_slice(b"0000");
        let _m = server
            .mock("GET", "/alice/big/info/refs?service=git-upload-pack")
            .with_status(200)
            .with_body(body)
            .create_async()
            .await;

        let err = call_tool(
            "git_refs",
            json!({"owner": "alice", "name": "big"}),
            &server.url(),
            None,
        )
        .await
        .expect_err("a capped advertisement must error, not return a partial ref list");
        assert!(
            err.to_string().contains("response cap"),
            "the refusal must name the cap so the caller knows the list was bounded, got: {err}"
        );
    }

    /// A body that FAILS mid-read after a syntactically complete prefix must
    /// error too — the transport, not the cap, is what cut this one. The
    /// fixture is a raw listener that promises more body than it writes, then
    /// closes; mockito cannot express that (it always completes the response it
    /// advertises). The bytes that did arrive are whole pkt-lines, so without
    /// the `read_failed` flag they validate and parse as a short-but-successful
    /// ref list. MUTATION (RED): ignore `capped.read_failed` in the `git_refs`
    /// arm and this returns one ref as if the repo held nothing else.
    #[tokio::test]
    async fn test_git_refs_read_failure_after_valid_prefix_errors() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut scratch = [0u8; 2048];
            let _ = sock.read(&mut scratch).await;
            let mut prefix = pkt_line(b"# service=git-upload-pack\n");
            prefix.extend_from_slice(b"0000");
            let sha = "c".repeat(40);
            prefix.extend_from_slice(&pkt_line(format!("{sha} refs/heads/main\n").as_bytes()));
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                // Promise more than gets written, so the close is a mid-body
                // failure rather than a clean end of stream.
                prefix.len() + 64
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(&prefix).await;
            let _ = sock.flush().await;
            // Drop closes the socket with 64 promised bytes never sent.
        });

        let err = call_tool(
            "git_refs",
            json!({"owner": "alice", "name": "cut"}),
            &format!("http://{addr}"),
            None,
        )
        .await
        .expect_err("a mid-read failure must error, not return the refs that made it through");
        assert!(
            err.to_string().contains("mid-read"),
            "the refusal must say the read failed, not blame the advertisement, got: {err}"
        );
    }

    /// Git ref names are byte strings that need not be UTF-8. The advertisement
    /// must stay raw bytes through the read, validation, and pkt-line parse: a
    /// lossy decode turns each invalid byte into the 3-byte U+FFFD, which both
    /// corrupts the name and breaks the pkt-line length accounting, so a valid
    /// repository fails validation. Text appears only at the JSON boundary,
    /// where the replacement character is a deliberate rendering choice (JSON
    /// strings cannot carry raw bytes) rather than silent data loss. MUTATION
    /// (RED): route the body back through `read_body_capped(...).text.as_bytes()`
    /// and this advertisement's second pkt-line length no longer matches, so
    /// the whole call fails "truncated pkt-line".
    #[tokio::test]
    async fn test_git_refs_non_utf8_ref_name_survives_validation_and_parse() {
        let mut server = mockito::Server::new_async().await;
        let sha_a = "a".repeat(40);
        let sha_b = "b".repeat(40);
        let mut body = pkt_line(b"# service=git-upload-pack\n");
        body.extend_from_slice(b"0000");
        body.extend_from_slice(&pkt_line(format!("{sha_a} refs/heads/main\n").as_bytes()));
        // 0xFF is not valid UTF-8 anywhere in a sequence; latin-1 branch names
        // like this exist in the wild.
        let mut raw_line = format!("{sha_b} refs/heads/caf").into_bytes();
        raw_line.push(0xFF);
        raw_line.push(b'\n');
        body.extend_from_slice(&pkt_line(&raw_line));
        body.extend_from_slice(b"0000");
        let _m = server
            .mock("GET", "/alice/latin/info/refs?service=git-upload-pack")
            .with_status(200)
            .with_body(body)
            .create_async()
            .await;

        let out = call_tool(
            "git_refs",
            json!({"owner": "alice", "name": "latin"}),
            &server.url(),
            None,
        )
        .await
        .expect("a non-UTF-8 ref name must not fail validation of a valid advertisement");
        let parsed: Value = serde_json::from_str(&out).unwrap();
        let refs = parsed["refs"].as_array().expect("refs array");
        assert_eq!(
            refs.len(),
            2,
            "the non-UTF-8 ref must be listed, not silently dropped: {parsed}"
        );
        assert_eq!(refs[0]["ref"], "refs/heads/main");
        assert_eq!(refs[1]["sha"], sha_b.as_str());
        assert_eq!(
            refs[1]["ref"], "refs/heads/caf\u{FFFD}",
            "the undecodable byte surfaces as U+FFFD at the JSON boundary, marked rather than lost"
        );
    }

    #[tokio::test]
    async fn test_repo_get_404_errors_not_success() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/api/v1/repos/alice/ghost")
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error":"not_found","message":"repository not found"}"#)
            .create_async()
            .await;

        let err = call_tool(
            "repo_get",
            json!({"owner": "alice", "name": "ghost"}),
            &server.url(),
            None,
        )
        .await
        .expect_err("a 404 must fail the tool call");
        assert!(
            err.to_string().contains("repository not found"),
            "got: {err}"
        );
    }

    #[test]
    fn test_tool_count_matches_the_shipped_list() {
        let tools = tool_definitions();
        let count = tools.as_array().unwrap().len();
        // 41 with `ucan_import`. Bump this when a tool is added or removed; the
        // point is that no tool is added without someone noticing.
        assert_eq!(count, 41, "expected 41 tools, got {count}");
    }
}

#[cfg(test)]
mod ucan_show_tests {
    use super::*;

    /// The MCP tool and `twigpine ucan show` answer the same question and must answer it
    /// in the same shape — decoded fields, not the file. Returning the file verbatim
    /// also handed back the bootstrap token, which an MCP response carries much
    /// further than a terminal does.
    #[tokio::test]
    async fn ucan_show_returns_decoded_fields_and_withholds_the_token() {
        let dir = tempfile::TempDir::new().unwrap();
        let issuer = twigpine_core::identity::Keypair::generate();
        let audience = twigpine_core::identity::Keypair::generate();
        let token = twigpine_core::ucan::Ucan::issue(
            &issuer,
            audience.did(),
            vec![twigpine_core::ucan::Capability::new(
                "gitlawb://repos/z6MkAbc/myrepo",
                twigpine_core::ucan::caps::GIT_PUSH,
            )],
            Some(chrono::Utc::now() + chrono::Duration::hours(1)),
        )
        .unwrap()
        .encode()
        .unwrap();

        // The envelope shape every writer produces.
        std::fs::write(
            dir.path().join("ucan.json"),
            serde_json::to_string_pretty(&json!({
                "ucan": token,
                "node": "https://node.gitlawb.com",
                "did": issuer.did().to_string(),
                "saved_at": "2026-08-18T00:00:00Z",
            }))
            .unwrap(),
        )
        .unwrap();

        let out = call_tool("ucan_show", json!({}), "http://localhost", Some(dir.path()))
            .await
            .expect("ucan_show must read the envelope every writer produces");
        let v: serde_json::Value = serde_json::from_str(&out).expect("must be JSON");

        assert_eq!(v["issuer"], issuer.did().to_string());
        assert_eq!(v["audience"], audience.did().to_string());
        assert_eq!(v["capabilities"][0]["can"], "git/push");
        assert_eq!(v["expired"], false);
        assert_eq!(v["signature_valid"], true);

        // NOT `!out.contains(&token)`: the token is itself JSON, so embedding it in
        // a pretty-printed response escapes every quote and that assertion passes
        // whether or not the token leaked. The signature is a bare base64 string that
        // survives escaping unchanged, so it is the substring that actually proves
        // absence.
        let sig = serde_json::from_str::<serde_json::Value>(&token).unwrap()["s"]
            .as_str()
            .expect("a UCAN carries its signature in `s`")
            .to_string();
        assert!(!sig.is_empty());
        assert!(
            !out.contains(&sig),
            "the bootstrap token must not be returned to an MCP caller"
        );
        assert!(
            serde_json::from_str::<serde_json::Value>(&out)
                .unwrap()
                .get("ucan")
                .is_none(),
            "no field may carry the token itself"
        );
    }

    /// An unregistered agent gets a usable message, not a decode error.
    #[tokio::test]
    async fn ucan_show_reports_no_saved_ucan() {
        let dir = tempfile::TempDir::new().unwrap();
        let out = call_tool("ucan_show", json!({}), "http://localhost", Some(dir.path()))
            .await
            .unwrap();
        assert!(out.contains("No UCAN saved"), "got: {out}");
    }

    // ── Gated read arms surface node denials, not fabricated results (#123) ──

    #[tokio::test]
    async fn repo_get_surfaces_denial_not_fabricated_repo() {
        // The node returns the opaque 404 for a private repo the caller cannot read.
        // The tool must Err surfacing it, NOT Ok with the error body serialized as the repo.
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/api/v1/repos/alice/secret")
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repository 'alice/secret' not found"}"#)
            .expect(1)
            .create_async()
            .await;

        let result = call_tool(
            "repo_get",
            json!({"owner": "alice", "name": "secret"}),
            &server.url(),
            None,
        )
        .await;

        let err = result
            .expect_err("repo_get must Err on a 404, not fabricate a repo")
            .to_string();
        assert!(err.contains("404"), "err={err}");
        assert!(err.contains("not found"), "err={err}");
        // Prove the gated route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn repo_get_returns_repo_on_200() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/api/v1/repos/alice/myrepo")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"name":"myrepo","owner_did":"did:gitlawb:alice"}"#)
            .create_async()
            .await;
        let result = call_tool(
            "repo_get",
            json!({"owner": "alice", "name": "myrepo"}),
            &server.url(),
            None,
        )
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["name"], "myrepo");
    }

    #[tokio::test]
    async fn repo_commits_surfaces_denial_not_empty_list() {
        // Before the fix a 404 rendered as "no commits" (empty). Now it must Err.
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/api/v1/repos/alice/secret/commits")
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repository 'alice/secret' not found"}"#)
            .expect(1)
            .create_async()
            .await;
        let result = call_tool(
            "repo_commits",
            json!({"owner": "alice", "name": "secret"}),
            &server.url(),
            None,
        )
        .await;
        assert!(result.is_err(), "repo_commits must Err on 404");
        assert!(result.unwrap_err().to_string().contains("not found"));
        // Prove the gated route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn remaining_url_encoding_mcp_pr_create() {
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(dir.path().join("identity.pem"), kp.to_pem().unwrap()).unwrap();
        let mut server = mockito::Server::new_async().await;
        let m = server
            .mock("POST", "/api/v1/repos/team%2Fa/demo%3F/pulls")
            .match_request(crate::http::signature_binds_wire_target)
            .with_status(200)
            .with_body("{}")
            .create_async()
            .await;
        call_tool(
            "pr_create",
            json!({"owner": "team/a", "repo": "demo?", "head": "feature/demo", "title": "Demo"}),
            &server.url(),
            Some(dir.path()),
        )
        .await
        .unwrap();
        m.assert_async().await;
    }

    #[tokio::test]
    async fn remaining_url_encoding_mcp_tree() {
        let mut server = mockito::Server::new_async().await;
        let m = server
            .mock(
                "GET",
                "/api/v1/repos/team%2Fa/demo%3F/tree/src/caf%C3%A9%23%25",
            )
            .with_status(200)
            .with_body("{}")
            .create_async()
            .await;
        call_tool(
            "repo_tree",
            json!({"owner": "team/a", "name": "demo?", "path": "src/café#%"}),
            &server.url(),
            None,
        )
        .await
        .unwrap();
        m.assert_async().await;
        assert!(call_tool(
            "repo_tree",
            json!({"owner": "team/a", "name": "demo?", "path": "src/../notes"}),
            &server.url(),
            None,
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("dot segment"));
    }

    #[tokio::test]
    async fn remaining_url_encoding_mcp_bounty_status() {
        let mut server = mockito::Server::new_async().await;
        for (args, path) in [
            (json!({"status": "open&state=two+"}), "/api/v1/bounties"),
            (
                json!({"repo": "alice/demo?", "status": "open&state=two+"}),
                "/api/v1/repos/alice/demo%3F/bounties",
            ),
        ] {
            let m = server
                .mock("GET", path)
                .match_query(mockito::Matcher::Exact(
                    "status=open%26state%3Dtwo%2B".into(),
                ))
                .with_status(200)
                .with_body(r#"{"bounties":[]}"#)
                .create_async()
                .await;
            call_tool("bounty_list", args, &server.url(), None)
                .await
                .unwrap();
            m.assert_async().await;
        }
    }

    #[tokio::test]
    async fn repo_tree_surfaces_denial_not_fabricated_tree() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/api/v1/repos/alice/secret/tree/")
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repository 'alice/secret' not found"}"#)
            .expect(1)
            .create_async()
            .await;
        let result = call_tool(
            "repo_tree",
            json!({"owner": "alice", "name": "secret"}),
            &server.url(),
            None,
        )
        .await;
        assert!(result.is_err(), "repo_tree must Err on 404");
        // Prove the gated route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn pr_list_surfaces_denial_not_empty() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/api/v1/repos/alice/secret/pulls")
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repository 'alice/secret' not found"}"#)
            .expect(1)
            .create_async()
            .await;
        let result = call_tool(
            "pr_list",
            json!({"owner": "alice", "repo": "secret"}),
            &server.url(),
            None,
        )
        .await;
        assert!(result.is_err(), "pr_list must Err on 404");
        // Prove the gated route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn webhook_list_surfaces_denial_not_hook_targets() {
        // Client half of #94: a non-owner hooks read must surface the denial,
        // never render the webhook target URLs as a result.
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/api/v1/repos/alice/secret/hooks")
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repository 'alice/secret' not found"}"#)
            .expect(1)
            .create_async()
            .await;
        let result = call_tool(
            "webhook_list",
            json!({"owner": "alice", "repo": "secret"}),
            &server.url(),
            None,
        )
        .await;
        assert!(result.is_err(), "webhook_list must Err on 404");
        // Prove the gated route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn issue_list_surfaces_denial_not_empty() {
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
        let result = call_tool(
            "issue_list",
            json!({"repo": "alice/secret"}),
            &server.url(),
            None,
        )
        .await;
        assert!(result.is_err(), "issue_list must Err on 404");
        // Prove the gated route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn pr_view_surfaces_denial_not_stub() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/api/v1/repos/alice/secret/pulls/1")
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repository 'alice/secret' not found"}"#)
            .expect(1)
            .create_async()
            .await;
        let result = call_tool(
            "pr_view",
            json!({"owner": "alice", "repo": "secret", "number": 1}),
            &server.url(),
            None,
        )
        .await;
        assert!(result.is_err(), "pr_view must Err on 404");
        // Prove the gated route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn pr_diff_surfaces_denial_not_empty() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/api/v1/repos/alice/secret/pulls/1/diff")
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repository 'alice/secret' not found"}"#)
            .expect(1)
            .create_async()
            .await;
        let result = call_tool(
            "pr_diff",
            json!({"owner": "alice", "repo": "secret", "number": 1}),
            &server.url(),
            None,
        )
        .await;
        assert!(result.is_err(), "pr_diff must Err on 404");
        // Prove the gated route was actually requested; a non-matching request (mockito's 501, also non-2xx) would otherwise satisfy is_err() vacuously.
        _m.assert_async().await;
    }

    // ── Across the MCP twin: every tool that renders a node response must
    //    surface a denial as an Err, not print the 4xx/5xx body as a success. ──

    /// Drive one MCP tool against a node returning a 404 and assert it Errs
    /// (surfacing the denial) rather than returning the error body as a result.
    /// `.expect(1)` proves the tool hit the intended endpoint, so a wrong-path
    /// request (mockito's 501) can't satisfy the Err assertion vacuously.
    async fn assert_tool_surfaces_denial(
        tool: &str,
        method: &str,
        path: mockito::Matcher,
        args: Value,
        with_identity: bool,
    ) {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        if with_identity {
            let kp = twigpine_core::identity::Keypair::generate();
            std::fs::write(
                dir.path().join("identity.pem"),
                kp.to_pem().unwrap().as_bytes(),
            )
            .unwrap();
        }
        let _m = server
            .mock(method, path)
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"denied"}"#)
            .expect(1)
            .create_async()
            .await;
        // Always the temp dir: `None` would pick up the developer's own identity.
        let err = call_tool(tool, args, &server.url(), Some(dir.path()))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("404"),
            "{tool} must surface the 404 denial as an Err, got: {err}"
        );
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn node_info_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "node_info",
            "GET",
            mockito::Matcher::Regex(r"^/$".to_string()),
            json!({}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn node_health_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "node_health",
            "GET",
            mockito::Matcher::Regex(r"^/health$".to_string()),
            json!({}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn repo_create_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "repo_create",
            "POST",
            mockito::Matcher::Regex(r"^/api/v1/repos$".to_string()),
            json!({"name": "r"}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn repo_list_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "repo_list",
            "GET",
            mockito::Matcher::Regex(r"^/api/v1/repos$".to_string()),
            json!({}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn repo_list_federated_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "repo_list_federated",
            "GET",
            mockito::Matcher::Regex(r"^/api/v1/repos/federated$".to_string()),
            json!({}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn agent_register_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "agent_register",
            "POST",
            mockito::Matcher::Regex(r"^/api/register$".to_string()),
            json!({}),
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn pr_create_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "pr_create",
            "POST",
            mockito::Matcher::Regex(r"/pulls$".to_string()),
            json!({"owner": "alice", "repo": "r", "head": "h", "title": "t"}),
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn pr_review_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "pr_review",
            "POST",
            mockito::Matcher::Regex(r"/pulls/1/reviews$".to_string()),
            json!({"owner": "alice", "repo": "r", "number": 1, "status": "approve"}),
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn pr_merge_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "pr_merge",
            "POST",
            mockito::Matcher::Regex(r"/pulls/1/merge$".to_string()),
            json!({"owner": "alice", "repo": "r", "number": 1}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn webhook_create_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "webhook_create",
            "POST",
            mockito::Matcher::Regex(r"/hooks$".to_string()),
            json!({"owner": "alice", "repo": "r", "url": "http://example.com"}),
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn webhook_delete_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "webhook_delete",
            "DELETE",
            mockito::Matcher::Regex(r"/hooks/h1$".to_string()),
            json!({"owner": "alice", "repo": "r", "id": "h1"}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn bounty_show_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "bounty_show",
            "GET",
            mockito::Matcher::Regex(r"/api/v1/bounties/b1$".to_string()),
            json!({"id": "b1"}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn bounty_create_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "bounty_create",
            "POST",
            mockito::Matcher::Regex(r"/bounties$".to_string()),
            json!({"repo": "a/b", "title": "t", "amount": 100}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn bounty_claim_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "bounty_claim",
            "POST",
            mockito::Matcher::Regex(r"/api/v1/bounties/b1/claim$".to_string()),
            json!({"id": "b1"}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn bounty_submit_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "bounty_submit",
            "POST",
            mockito::Matcher::Regex(r"/api/v1/bounties/b1/submit$".to_string()),
            json!({"id": "b1", "pr_id": "p1"}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn bounty_stats_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "bounty_stats",
            "GET",
            mockito::Matcher::Regex(r"^/api/v1/bounties/stats$".to_string()),
            json!({}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn task_list_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "task_list",
            "GET",
            mockito::Matcher::Regex(r"/api/v1/tasks\?".to_string()),
            json!({}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn task_create_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "task_create",
            "POST",
            mockito::Matcher::Regex(r"^/api/v1/tasks$".to_string()),
            json!({"kind": "code-review"}),
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn task_claim_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "task_claim",
            "POST",
            mockito::Matcher::Regex(r"/api/v1/tasks/t1/claim$".to_string()),
            json!({"id": "t1"}),
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn task_complete_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "task_complete",
            "POST",
            mockito::Matcher::Regex(r"/api/v1/tasks/t1/complete$".to_string()),
            json!({"id": "t1"}),
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn issue_create_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "issue_create",
            "POST",
            mockito::Matcher::Regex(r"/issues$".to_string()),
            json!({"owner": "alice", "repo": "r", "title": "t"}),
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn issue_comment_via_mcp_surfaces_denial() {
        assert_tool_surfaces_denial(
            "issue_comment",
            "POST",
            mockito::Matcher::Regex(r"/issues/i1/comments$".to_string()),
            json!({"owner": "alice", "repo": "r", "issue_id": "i1", "body": "b"}),
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn git_refs_via_mcp_surfaces_denial() {
        // git_refs reads pkt-line bytes, not JSON, so a 404 body would otherwise
        // parse to an empty ref list and render as a successful (empty) result.
        assert_tool_surfaces_denial(
            "git_refs",
            "GET",
            mockito::Matcher::Regex(r"/info/refs".to_string()),
            json!({"owner": "alice", "name": "r"}),
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn repo_clone_url_via_mcp_surfaces_denial() {
        // With no identity, repo_clone_url falls back to the node DID via GET /.
        // A gated 404 there must Err (surfacing the status), not fabricate a clone URL.
        assert_tool_surfaces_denial(
            "repo_clone_url",
            "GET",
            mockito::Matcher::Regex(r"^/$".to_string()),
            json!({"name": "r"}),
            false,
        )
        .await;
    }

    /// The node files a repo under the DID that signed its creation, so the URL
    /// must name the signer. The node's own DID names a repo nobody created.
    #[tokio::test]
    async fn repo_clone_url_names_the_signer_or_the_given_owner() {
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();
        let did = kp.did().to_string();
        let short = did.rsplit(':').next().unwrap();
        // No node listens here: neither answer needs one.
        let node = "http://127.0.0.1:1";

        let url = call_tool(
            "repo_clone_url",
            json!({"name": "r"}),
            node,
            Some(dir.path()),
        )
        .await
        .unwrap();
        assert_eq!(url, format!("gitlawb://{short}/r"));

        let url = call_tool(
            "repo_clone_url",
            json!({"name": "r", "owner": "zAlice"}),
            node,
            Some(dir.path()),
        )
        .await
        .unwrap();
        assert_eq!(url, "gitlawb://zAlice/r");
    }

    /// An agent copies these strings into `ucan_delegate`, so each must be one a
    /// capability check can match.
    #[tokio::test]
    async fn agent_capabilities_lists_real_ucan_actions() {
        use twigpine_core::ucan::caps;
        // An empty explicit dir: no identity, and no reading of the
        // process-global TWIGPINE_KEY another test may be pointing at a
        // relative path.
        let dir = tempfile::TempDir::new().unwrap();
        let listed: Vec<String> = serde_json::from_str(
            &call_tool(
                "agent_capabilities",
                json!({}),
                "http://127.0.0.1:1",
                Some(dir.path()),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert!(
            listed.iter().any(|c| c == caps::GIT_PUSH),
            "got: {listed:?}"
        );
        assert!(listed.iter().all(|c| !c.contains(':')), "got: {listed:?}");
    }

    #[tokio::test]
    async fn mcp_resolve_owner_surfaces_denial() {
        // With no "owner" arg, resolve_owner GETs / for the node DID via read_json.
        // A gated 404 there must Err (surfacing the status), proving the conversion
        // is load-bearing rather than silently ignored.
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/")
            .with_status(404)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"denied"}"#)
            .expect(1)
            .create_async()
            .await;
        let err = resolve_owner(&json!({}), &NodeClient::new(server.url(), None))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("404"), "got: {err}");
        _m.assert_async().await;
    }

    #[tokio::test]
    async fn resolve_owner_repo_splits_slash_form() {
        let server = mockito::Server::new_async().await;
        let (owner, name) = resolve_owner_repo(
            &json!({}),
            "alice/proj",
            &None,
            &NodeClient::new(server.url(), None),
        )
        .await
        .unwrap();
        assert_eq!((owner.as_str(), name.as_str()), ("alice", "proj"));
    }

    #[tokio::test]
    async fn resolve_owner_repo_owner_arg_beats_keypair() {
        let server = mockito::Server::new_async().await;
        let kp = twigpine_core::identity::Keypair::generate();
        let (owner, name) = resolve_owner_repo(
            &json!({"owner": "bob"}),
            "proj",
            &Some(kp.clone()),
            &NodeClient::new(server.url(), None),
        )
        .await
        .unwrap();
        assert_eq!((owner.as_str(), name.as_str()), ("bob", "proj"));
    }

    #[tokio::test]
    async fn resolve_owner_repo_bare_repo_uses_keypair_did() {
        let mut server = mockito::Server::new_async().await;
        // A root mock answering with a different DID must never be consulted:
        // under a signed caller the path owner is the keypair's short DID.
        let _m = server
            .mock("GET", "/")
            .with_status(200)
            .with_body(r#"{"did":"did:key:z6MkNodeOperator"}"#)
            .expect(0)
            .create_async()
            .await;
        let kp = twigpine_core::identity::Keypair::generate();
        let short = kp
            .did()
            .to_string()
            .split(':')
            .next_back()
            .unwrap()
            .to_string();
        let (owner, name) = resolve_owner_repo(
            &json!({}),
            "proj",
            &Some(kp),
            &NodeClient::new(server.url(), None),
        )
        .await
        .unwrap();
        assert_eq!((owner.as_str(), name.as_str()), (short.as_str(), "proj"));
        _m.assert_async().await;
    }
}
