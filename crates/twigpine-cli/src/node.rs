//! `twigpine node` — node status dashboard, network info, and on-chain PoS ops.

use anyhow::Result;
use clap::{Args, Subcommand};
use serde_json::Value;
use std::path::PathBuf;
use twigpine_core::identity::Keypair;

use crate::http::{
    decode_success_json, path_segment, read_json, sanitize_node_msg, total_count, NodeClient,
    API_JSON_BODY_CAP,
};
use crate::identity::load_keypair_from_dir;
use crate::node_stake;
use crate::secret_file::SigningKeyArgs;

const OPERATOR_KEY_ENV: &str = "TWIGPINE_OPERATOR_PRIVATE_KEY";

#[derive(Args)]
pub struct NodeArgs {
    #[command(subcommand)]
    pub cmd: NodeCmd,
}

#[derive(Subcommand)]
pub enum NodeCmd {
    /// Show a comprehensive status dashboard for the node
    Status {
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        /// Identity directory (default: the parent of $TWIGPINE_KEY, else ~/.twigpine)
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Check trust score for a DID
    Trust {
        did: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
    },
    /// Resolve a DID to node info
    Resolve {
        did: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
    },

    // ── On-chain PoS ──────────────────────────────────────────────────────
    /// Stake $GITLAWB and register this node on-chain (Base L2)
    #[command(after_help = "Set TWIGPINE_OPERATOR_PRIVATE_KEY or pass --private-key-file <PATH>.")]
    Register {
        /// Amount of $GITLAWB to stake (whole tokens, e.g. 10000)
        #[arg(long)]
        stake: u64,
        /// Public HTTP URL of this node
        #[arg(long)]
        http_url: String,
        #[command(flatten)]
        signing_key: SigningKeyArgs,
        /// $GITLAWB ERC20 address
        #[arg(long, env = "TWIGPINE_TOKEN")]
        token: String,
        /// GitlawbNodeStaking contract address
        #[arg(long, env = "TWIGPINE_CONTRACT_NODE_STAKING")]
        contract: String,
        /// Base RPC URL
        #[arg(long, env = "TWIGPINE_CHAIN_RPC_URL", default_value = node_stake::default_rpc_url())]
        rpc_url: String,
        /// Identity dir (reads DID)
        #[arg(long)]
        dir: Option<PathBuf>,
    },

    /// Manually post a heartbeat (usually automatic once the node is running)
    #[command(after_help = "Set TWIGPINE_OPERATOR_PRIVATE_KEY or pass --private-key-file <PATH>.")]
    Heartbeat {
        #[command(flatten)]
        signing_key: SigningKeyArgs,
        #[arg(long, env = "TWIGPINE_CONTRACT_NODE_STAKING")]
        contract: String,
        #[arg(long, env = "TWIGPINE_CHAIN_RPC_URL", default_value = node_stake::default_rpc_url())]
        rpc_url: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },

    /// View your node's on-chain stake, rewards, and active flag
    OnchainStatus {
        #[arg(long, env = "TWIGPINE_CONTRACT_NODE_STAKING")]
        contract: String,
        #[arg(long, env = "TWIGPINE_CHAIN_RPC_URL", default_value = node_stake::default_rpc_url())]
        rpc_url: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },

    /// Claim accumulated PoS rewards without unstaking
    #[command(after_help = "Set TWIGPINE_OPERATOR_PRIVATE_KEY or pass --private-key-file <PATH>.")]
    Claim {
        #[command(flatten)]
        signing_key: SigningKeyArgs,
        #[arg(long, env = "TWIGPINE_CONTRACT_NODE_STAKING")]
        contract: String,
        #[arg(long, env = "TWIGPINE_CHAIN_RPC_URL", default_value = node_stake::default_rpc_url())]
        rpc_url: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },

    /// Request unstake — starts the 7-day cooldown
    #[command(after_help = "Set TWIGPINE_OPERATOR_PRIVATE_KEY or pass --private-key-file <PATH>.")]
    UnstakeRequest {
        #[command(flatten)]
        signing_key: SigningKeyArgs,
        #[arg(long, env = "TWIGPINE_CONTRACT_NODE_STAKING")]
        contract: String,
        #[arg(long, env = "TWIGPINE_CHAIN_RPC_URL", default_value = node_stake::default_rpc_url())]
        rpc_url: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },

    /// Complete unstake after the 7-day cooldown — returns stake + pending rewards
    #[command(after_help = "Set TWIGPINE_OPERATOR_PRIVATE_KEY or pass --private-key-file <PATH>.")]
    Unstake {
        #[command(flatten)]
        signing_key: SigningKeyArgs,
        #[arg(long, env = "TWIGPINE_CONTRACT_NODE_STAKING")]
        contract: String,
        #[arg(long, env = "TWIGPINE_CHAIN_RPC_URL", default_value = node_stake::default_rpc_url())]
        rpc_url: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

pub async fn run(args: NodeArgs) -> Result<()> {
    match args.cmd {
        NodeCmd::Status { node, dir } => cmd_status(node, dir).await,
        NodeCmd::Trust { did, node } => cmd_trust(did, node).await,
        NodeCmd::Resolve { did, node } => cmd_resolve(did, node).await,
        NodeCmd::Register {
            stake,
            http_url,
            signing_key,
            token,
            contract,
            rpc_url,
            dir,
        } => {
            node_stake::cmd_register(
                stake,
                http_url,
                signing_key.load(OPERATOR_KEY_ENV)?,
                token,
                contract,
                rpc_url,
                dir,
            )
            .await
        }
        NodeCmd::Heartbeat {
            signing_key,
            contract,
            rpc_url,
            dir,
        } => {
            node_stake::cmd_heartbeat(signing_key.load(OPERATOR_KEY_ENV)?, contract, rpc_url, dir)
                .await
        }
        NodeCmd::OnchainStatus {
            contract,
            rpc_url,
            dir,
        } => node_stake::cmd_onchain_status(contract, rpc_url, dir).await,
        NodeCmd::Claim {
            signing_key,
            contract,
            rpc_url,
            dir,
        } => {
            node_stake::cmd_claim(signing_key.load(OPERATOR_KEY_ENV)?, contract, rpc_url, dir).await
        }
        NodeCmd::UnstakeRequest {
            signing_key,
            contract,
            rpc_url,
            dir,
        } => {
            node_stake::cmd_unstake_request(
                signing_key.load(OPERATOR_KEY_ENV)?,
                contract,
                rpc_url,
                dir,
            )
            .await
        }
        NodeCmd::Unstake {
            signing_key,
            contract,
            rpc_url,
            dir,
        } => {
            node_stake::cmd_unstake(signing_key.load(OPERATOR_KEY_ENV)?, contract, rpc_url, dir)
                .await
        }
    }
}

/// Attempt a GET and parse JSON; returns None on any error or non-2xx status.
async fn try_get_json(client: &NodeClient, path: &str) -> Option<Value> {
    Some(try_get_json_counted(client, path).await?.0)
}

/// `try_get_json` plus the full row count, for a listing that returns one page.
async fn try_get_json_counted(client: &NodeClient, path: &str) -> Option<(Value, Option<u64>)> {
    let resp = client.get(path).await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let total = total_count(&resp);
    let body = decode_success_json(resp, path, API_JSON_BODY_CAP)
        .await
        .ok()?;
    Some((body, total))
}

/// Outcome of fetching the IPFS pins panel for `twigpine node status`.
///
/// #134 gates `/api/v1/ipfs/pins` behind auth, so this panel signs its request
/// when an identity is available and otherwise reports that the caller must
/// sign in. A pins failure never aborts the dashboard.
#[derive(Debug)]
enum PinsPanel {
    /// Signed read succeeded and returned pins (carries the resolved count).
    Pins(u64),
    /// Signed read succeeded but the node has no pins recorded.
    Empty,
    /// Signed read was rejected (401/other) or errored.
    Unavailable,
    /// No identity available; no request was issued.
    NeedsIdentity,
    /// An explicit `--dir` was given but held no usable identity; carries the dir
    /// so the panel can name it instead of the misleading "sign in" prompt.
    IdentityError(PathBuf),
}

/// Identity resolved for the signed pins read, decided before the request so the
/// dashboard can distinguish "no identity at all" from "an explicit `--dir` that
/// could not be loaded".
enum PinsAuth {
    /// A usable keypair; the read will be signed.
    Keyed(Keypair),
    /// No identity requested and none in the default keystore.
    Anonymous,
    /// An explicit `--dir` was given but held no usable identity (carries the dir).
    DirUnusable(PathBuf),
}

/// Resolve the pins-panel identity from an optional `--dir`. Mirrors `twigpine ipfs
/// list`'s identity selection: an explicit `--dir` that fails to load is reported
/// as `DirUnusable` (so the panel names the bad path) rather than collapsing to
/// the misleading "sign in to view"; a missing default keystore (no `--dir`)
/// degrades quietly to `Anonymous`.
fn resolve_pins_auth(dir: Option<&std::path::Path>) -> PinsAuth {
    match load_keypair_from_dir(dir) {
        Ok(kp) => PinsAuth::Keyed(kp),
        Err(_) => match dir {
            Some(d) => PinsAuth::DirUnusable(d.to_path_buf()),
            None => PinsAuth::Anonymous,
        },
    }
}

/// Fetch the pins panel state. With a keypair, signs the `/api/v1/ipfs/pins`
/// read and maps the outcome; with no identity it returns `NeedsIdentity`, and
/// with an unusable explicit `--dir` it returns `IdentityError` — both without
/// issuing a request. Injectable (node URL + resolved auth) so tests drive it
/// with a mock server and never touch the default keystore.
async fn fetch_pins(node: &str, auth: PinsAuth) -> PinsPanel {
    let kp = match auth {
        PinsAuth::Keyed(kp) => kp,
        PinsAuth::Anonymous => return PinsPanel::NeedsIdentity,
        PinsAuth::DirUnusable(dir) => return PinsPanel::IdentityError(dir),
    };
    let client = NodeClient::new(node, Some(kp));
    let resp = match client.get_signed("/api/v1/ipfs/pins").await {
        Ok(r) => r,
        Err(_) => return PinsPanel::Unavailable,
    };
    if !resp.status().is_success() {
        return PinsPanel::Unavailable;
    }
    let Ok(body) = decode_success_json::<Value>(resp, "pins", API_JSON_BODY_CAP).await else {
        return PinsPanel::Unavailable;
    };
    let count = body["count"]
        .as_u64()
        .unwrap_or_else(|| body["pins"].as_array().map(|a| a.len() as u64).unwrap_or(0));
    if count == 0 {
        PinsPanel::Empty
    } else {
        PinsPanel::Pins(count)
    }
}

/// Render the one-line pins-panel status for the `twigpine node status` dashboard.
fn pins_status_line(panel: &PinsPanel) -> String {
    match panel {
        PinsPanel::Pins(count) => format!("  Pinned CIDs: {count}"),
        PinsPanel::Empty => "  Pinned CIDs: 0".to_string(),
        PinsPanel::Unavailable => "  IPFS pins: unavailable".to_string(),
        PinsPanel::NeedsIdentity => {
            "  IPFS pins: sign in to view (run `twigpine identity new`)".to_string()
        }
        PinsPanel::IdentityError(dir) => {
            format!("  IPFS pins: no usable identity in {}", dir.display())
        }
    }
}

async fn cmd_status(node: String, dir: Option<PathBuf>) -> Result<()> {
    let client = NodeClient::new(&node, None);

    // ── Fetch node info (required — bail if unreachable) ──────────────────
    let info_resp = client
        .get("/")
        .await
        .map_err(|e| anyhow::anyhow!("Cannot reach node at {node}: {e}"))?;
    let info = read_json(info_resp, "node info").await?;

    let did = sanitize_node_msg(info["did"].as_str().unwrap_or("unknown"));
    let version = sanitize_node_msg(info["version"].as_str().unwrap_or("unknown"));
    let network = sanitize_node_msg(info["network"].as_str().unwrap_or("unknown"));

    // The pins panel signs its read (#134 gates /api/v1/ipfs/pins behind auth).
    // `--dir` selects the same identity directory as `twigpine ipfs list` (#146); an
    // explicit --dir that can't be loaded is surfaced in the panel rather than
    // masquerading as "no identity", while a missing default keystore degrades
    // quietly. A pins failure never aborts the dashboard.
    let pins_auth = resolve_pins_auth(dir.as_deref());

    // ── Fetch remaining endpoints in parallel ─────────────────────────────
    // Peers/repos/p2p/events stay anonymous; only pins is signed.
    let (peers_val, repos_val, p2p_val, events_val, pins_panel) = tokio::join!(
        try_get_json(&client, "/api/v1/peers"),
        try_get_json_counted(&client, "/api/v1/repos"),
        try_get_json(&client, "/api/v1/p2p/info"),
        try_get_json(&client, "/api/v1/events/ref-updates?limit=5"),
        fetch_pins(&node, pins_auth),
    );

    // ── Render dashboard ──────────────────────────────────────────────────
    println!("╔══════════════════════════════════════════════╗");
    println!("║  Twigpine node status                        ║");
    println!("╚══════════════════════════════════════════════╝");
    println!();

    // Identity
    println!("Identity");
    println!("  DID:      {did}");
    println!("  Node URL: {node}");
    println!("  Version:  {version}");
    println!("  Network:  {network}");
    println!();

    // Network / Peers
    println!("Network");
    if let Some(ref peers) = peers_val {
        let count = peers["count"].as_u64().unwrap_or_else(|| {
            peers["peers"]
                .as_array()
                .map(|a| a.len() as u64)
                .unwrap_or(0)
        });
        let reachable = peers["peers"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|p| p["reachable"].as_bool().unwrap_or(false))
                    .count()
            })
            .unwrap_or(0);
        println!("  Peers:    {count} known ({reachable} reachable)");
    } else {
        println!("  Peers:    unavailable");
    }

    if let Some(ref p2p) = p2p_val {
        if p2p["enabled"].as_bool().unwrap_or(false) {
            let peer_id = sanitize_node_msg(p2p["peer_id"].as_str().unwrap_or("unknown"));
            println!("  P2P:      enabled — peer_id: {peer_id}");
            if let Some(topics) = p2p["topics"].as_array() {
                let topic_list: Vec<String> = topics
                    .iter()
                    .filter_map(|t| t.as_str().map(sanitize_node_msg))
                    .collect();
                if !topic_list.is_empty() {
                    println!("  Topics:   {}", topic_list.join(", "));
                }
            }
        } else {
            println!("  P2P:      disabled");
        }
    } else {
        println!("  P2P:      unavailable");
    }
    println!();

    // Repositories
    println!("Repositories");
    if let Some((ref repos, total)) = repos_val {
        if let Some(arr) = repos.as_array() {
            let count = total.unwrap_or(arr.len() as u64);
            println!("  Count:    {count} repos");
            for r in arr.iter().take(5) {
                let name = sanitize_node_msg(r["name"].as_str().unwrap_or("?"));
                let public = r["is_public"].as_bool().unwrap_or(true);
                let vis = if public { "public" } else { "private" };
                println!("    - {name}  ({vis})");
            }
            if count > 5 {
                println!("    … and {} more", count - 5);
            }
        } else {
            println!("  (no repos or unexpected format)");
        }
    } else {
        println!("  unavailable");
    }
    println!();

    // Activity (optional — endpoint may not exist yet)
    if let Some(ref events) = events_val {
        println!("Activity (recent ref-updates)");
        // Events may be a top-level array or wrapped in an "events" key
        let items: Option<&Vec<Value>> = events.as_array().or_else(|| events["events"].as_array());

        if let Some(arr) = items {
            if arr.is_empty() {
                println!("  (no recent activity)");
            } else {
                for ev in arr.iter().take(5) {
                    let repo = sanitize_node_msg(ev["repo"].as_str().unwrap_or("?"));
                    let ref_name = sanitize_node_msg(ev["ref"].as_str().unwrap_or("?"));
                    let ts = sanitize_node_msg(ev["timestamp"].as_str().unwrap_or("?"));
                    let ts = crate::text::truncate(&ts, 10);
                    println!("  {ts}  {repo}  {ref_name}");
                }
            }
        } else {
            println!("  (no recent activity)");
        }
        println!();
    }

    // Pins
    println!("Pins");
    println!("{}", pins_status_line(&pins_panel));
    println!();

    Ok(())
}

async fn cmd_trust(did: String, node: String) -> Result<()> {
    let client = NodeClient::new(&node, None);
    let path = format!("/api/v1/agents/{}/trust", path_segment(&did)?);
    let resp = client
        .get(&path)
        .await
        .map_err(|e| anyhow::anyhow!("Cannot reach node at {node}: {e}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        anyhow::bail!("trust query failed ({status}) for {did}");
    }

    let trust: Value = decode_success_json(resp, "trust", API_JSON_BODY_CAP).await?;

    let score = trust["trust_score"].as_f64().unwrap_or(0.0);
    let level = sanitize_node_msg(trust["level"].as_str().unwrap_or("unknown"));
    let pushes = trust["push_count"].as_i64().unwrap_or(0);

    println!("Trust score for {did}");
    println!("  Score:  {score:.2}");
    println!("  Level:  {level}");
    println!("  Pushes: {pushes}");

    Ok(())
}

async fn cmd_resolve(did: String, node: String) -> Result<()> {
    let client = NodeClient::new(&node, None);
    let resp = client
        .get("/")
        .await
        .map_err(|e| anyhow::anyhow!("Cannot reach node at {node}: {e}"))?;
    let info = read_json(resp, "node info").await?;

    let node_did = info["did"].as_str().unwrap_or("unknown");

    // If the requested DID matches this node, show full info
    if node_did == did || did == "self" {
        println!("DID resolution for {did}");
        println!("  DID:      {}", sanitize_node_msg(node_did));
        println!("  Node URL: {node}");
        println!(
            "  Version:  {}",
            sanitize_node_msg(info["version"].as_str().unwrap_or("unknown"))
        );
        println!(
            "  Network:  {}",
            sanitize_node_msg(info["network"].as_str().unwrap_or("unknown"))
        );
        if let Some(peer_id) = info["p2p_peer_id"].as_str() {
            println!("  P2P ID:   {}", sanitize_node_msg(peer_id));
        }
    } else {
        // Check the peer list for the requested DID
        let peers_resp = try_get_json(&client, "/api/v1/peers").await;

        let mut found = false;
        if let Some(ref peers) = peers_resp {
            if let Some(arr) = peers["peers"].as_array() {
                for p in arr {
                    if p["did"].as_str() == Some(did.as_str()) {
                        let http_url =
                            sanitize_node_msg(p["http_url"].as_str().unwrap_or("unknown"));
                        let reachable = p["reachable"].as_bool().unwrap_or(false);
                        let last_seen =
                            sanitize_node_msg(p["last_seen"].as_str().unwrap_or("never"));
                        println!("DID resolution for {did}");
                        println!("  Node URL:   {http_url}");
                        println!("  Reachable:  {reachable}");
                        println!("  Last seen:  {last_seen}");
                        found = true;
                        break;
                    }
                }
            }
        }

        if !found {
            println!("DID not found: {did}");
            println!("  (not this node and not in peer list)");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use twigpine_core::identity::Keypair;

    #[tokio::test]
    async fn bounded_success_body_rejects_oversized_node_json() {
        let mut server = mockito::Server::new_async().await;
        let body = format!(r#"{{"version":"{}"}}"#, "x".repeat(API_JSON_BODY_CAP));
        let mock = server
            .mock("GET", "/")
            .with_status(200)
            .with_body(body)
            .create_async()
            .await;
        let client = NodeClient::new(server.url(), None);
        assert!(try_get_json(&client, "/").await.is_none());
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_fetch_pins_keyed_happy_signs_and_returns_pins() {
        let mut server = mockito::Server::new_async().await;
        let kp = Keypair::generate();

        // A keyed fetch must sign the request (RFC 9421 headers) and, on a
        // populated 200 body, land in the Pins state carrying the pins.
        let m = server
            .mock("GET", "/api/v1/ipfs/pins")
            .match_header("signature", mockito::Matcher::Any)
            .match_header("signature-input", mockito::Matcher::Any)
            .match_header("content-digest", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"pins":[{"cid":"bafyone","sha256_hex":"abc123","pinned_at":"2026-07-02T12:00:00Z"}],"count":1}"#,
            )
            .create_async()
            .await;

        let panel = fetch_pins(&server.url(), PinsAuth::Keyed(kp)).await;
        match panel {
            PinsPanel::Pins(count) => assert_eq!(count, 1),
            other => panic!("expected Pins, got {other:?}"),
        }

        m.assert_async().await;
    }

    #[tokio::test]
    async fn test_fetch_pins_keyed_empty_returns_empty() {
        let mut server = mockito::Server::new_async().await;
        let kp = Keypair::generate();

        let m = server
            .mock("GET", "/api/v1/ipfs/pins")
            .match_header("signature", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"pins":[],"count":0}"#)
            .create_async()
            .await;

        let panel = fetch_pins(&server.url(), PinsAuth::Keyed(kp)).await;
        assert!(
            matches!(panel, PinsPanel::Empty),
            "expected Empty, got {panel:?}"
        );

        m.assert_async().await;
    }

    #[tokio::test]
    async fn test_fetch_pins_keyed_rejected_returns_unavailable() {
        let mut server = mockito::Server::new_async().await;
        let kp = Keypair::generate();

        // Node rejects the signed read (401): the panel must degrade to
        // Unavailable without panicking, so cmd_status still completes.
        let m = server
            .mock("GET", "/api/v1/ipfs/pins")
            .match_header("signature", mockito::Matcher::Any)
            .with_status(401)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error":"unauthorized"}"#)
            .create_async()
            .await;

        let panel = fetch_pins(&server.url(), PinsAuth::Keyed(kp)).await;
        assert!(
            matches!(panel, PinsPanel::Unavailable),
            "expected Unavailable, got {panel:?}"
        );

        m.assert_async().await;
    }

    #[tokio::test]
    async fn test_fetch_pins_unkeyed_needs_identity_without_request() {
        let mut server = mockito::Server::new_async().await;

        // With no keypair the endpoint must never be hit.
        let m = server
            .mock("GET", "/api/v1/ipfs/pins")
            .expect(0)
            .create_async()
            .await;

        let panel = fetch_pins(&server.url(), PinsAuth::Anonymous).await;
        assert!(
            matches!(panel, PinsPanel::NeedsIdentity),
            "expected NeedsIdentity, got {panel:?}"
        );

        m.assert_async().await;
    }

    #[tokio::test]
    async fn test_fetch_pins_malformed_body_returns_unavailable() {
        let mut server = mockito::Server::new_async().await;
        let kp = Keypair::generate();

        // 2xx but the body is not valid JSON: must degrade to Unavailable,
        // never panic.
        let m = server
            .mock("GET", "/api/v1/ipfs/pins")
            .match_header("signature", mockito::Matcher::Any)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body("not json{{{")
            .create_async()
            .await;

        let panel = fetch_pins(&server.url(), PinsAuth::Keyed(kp)).await;
        assert!(
            matches!(panel, PinsPanel::Unavailable),
            "malformed body -> Unavailable, got {panel:?}"
        );

        m.assert_async().await;
    }

    #[tokio::test]
    async fn test_fetch_pins_transport_error_returns_unavailable() {
        // Bind then drop to obtain a definitely-closed port -> connection
        // refused -> get_signed Err -> Unavailable (no panic).
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let kp = Keypair::generate();

        let panel = fetch_pins(&format!("http://127.0.0.1:{port}"), PinsAuth::Keyed(kp)).await;
        assert!(
            matches!(panel, PinsPanel::Unavailable),
            "transport error -> Unavailable, got {panel:?}"
        );
    }

    #[test]
    fn test_pins_status_line_renders_each_state() {
        assert_eq!(pins_status_line(&PinsPanel::Pins(3)), "  Pinned CIDs: 3");
        assert_eq!(pins_status_line(&PinsPanel::Empty), "  Pinned CIDs: 0");
        assert_eq!(
            pins_status_line(&PinsPanel::Unavailable),
            "  IPFS pins: unavailable"
        );
        assert_eq!(
            pins_status_line(&PinsPanel::NeedsIdentity),
            "  IPFS pins: sign in to view (run `twigpine identity new`)"
        );
        assert_eq!(
            pins_status_line(&PinsPanel::IdentityError(PathBuf::from("/tmp/id"))),
            "  IPFS pins: no usable identity in /tmp/id"
        );
    }

    // Adversarial follow-up to jatmn #146 P2: an explicit `--dir` that holds no
    // usable identity must resolve to DirUnusable (which names the path), NOT the
    // Anonymous "sign in to view / run `twigpine identity new`" case — otherwise a user
    // who did supply an identity dir is misdirected to create one they may have.
    #[test]
    fn resolve_pins_auth_reports_explicit_bad_dir_as_unusable() {
        let bad = PathBuf::from("/nonexistent/gl-id-xyz");
        match resolve_pins_auth(Some(&bad)) {
            PinsAuth::DirUnusable(d) => assert_eq!(d, bad),
            _ => panic!("explicit unusable --dir must be DirUnusable, not Anonymous"),
        }
    }

    // Mirror of the above for the absent-`--dir` case: `None` must never resolve to
    // DirUnusable — it degrades to Anonymous (no default keystore) or Keyed (one
    // present). Env-independent: only the None->DirUnusable mapping is guarded, so it
    // holds whether or not the runner has a default `~/.twigpine` identity.
    #[test]
    fn resolve_pins_auth_none_is_never_dir_unusable() {
        assert!(
            !matches!(resolve_pins_auth(None), PinsAuth::DirUnusable(_)),
            "absent --dir must degrade to Anonymous (or Keyed), never DirUnusable"
        );
    }

    // The success wiring for #146: an explicit --dir with a valid identity must
    // load that key (dir -> load_keypair_from_dir -> Keyed), so the pins read is
    // signed with the selected identity rather than the default keystore.
    #[test]
    fn resolve_pins_auth_loads_keyed_identity_from_explicit_dir() {
        let dir = tempfile::TempDir::new().unwrap();
        let kp = Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();
        let PinsAuth::Keyed(loaded) = resolve_pins_auth(Some(dir.path())) else {
            panic!("an explicit --dir with a valid identity must resolve to Keyed");
        };
        // A bare `Keyed(_)` match would also pass if load fell through to the default
        // keystore; assert the loaded identity is the one written to --dir so the pins
        // read signs with the selected key, never the default.
        assert_eq!(
            loaded.did(),
            kp.did(),
            "must sign with the identity from --dir, not the default keystore"
        );
    }

    #[tokio::test]
    async fn test_fetch_pins_dir_unusable_reports_identity_error_without_request() {
        let mut server = mockito::Server::new_async().await;
        // An unusable explicit --dir must render the identity error and never hit
        // the endpoint (no identity to sign with).
        let m = server
            .mock("GET", "/api/v1/ipfs/pins")
            .expect(0)
            .create_async()
            .await;

        let bad = PathBuf::from("/nonexistent/gl-id-xyz");
        let panel = fetch_pins(&server.url(), PinsAuth::DirUnusable(bad.clone())).await;
        match panel {
            PinsPanel::IdentityError(d) => assert_eq!(d, bad),
            other => panic!("expected IdentityError, got {other:?}"),
        }

        m.assert_async().await;
    }

    // jatmn #146 P2: `twigpine node status` must accept the same `--dir` identity
    // selector as `twigpine ipfs list`, so a user who selected an identity via --dir can
    // authenticate the status pins panel instead of seeing "sign in to view".
    #[test]
    fn status_accepts_dir_identity_selector() {
        use clap::Parser;
        #[derive(Parser)]
        struct TestCli {
            #[command(flatten)]
            args: NodeArgs,
        }
        let cli = TestCli::try_parse_from([
            "twigpine",
            "status",
            "--node",
            "http://example",
            "--dir",
            "/tmp/id",
        ])
        .expect("`node status` must accept --dir");
        let NodeCmd::Status { dir, .. } = cli.args.cmd else {
            panic!("expected the Status subcommand");
        };
        assert_eq!(dir, Some(PathBuf::from("/tmp/id")));

        // Absent --dir must stay None so the default keystore path is unchanged.
        let cli =
            TestCli::try_parse_from(["twigpine", "status"]).expect("status parses without --dir");
        let NodeCmd::Status { dir, .. } = cli.args.cmd else {
            panic!("expected the Status subcommand");
        };
        assert_eq!(dir, None);
    }
}
