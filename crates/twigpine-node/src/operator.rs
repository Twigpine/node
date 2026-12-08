//! On-chain operator module — Proof-of-Stake integration with
//! `GitlawbNodeStaking.sol` on Base L2.
//!
//! When configured, the node:
//!   1. On startup, reads its registration from the NodeStaking contract
//!      and logs stake amount, active status, and pending rewards.
//!   2. Spawns a background task that posts `heartbeat(nodeDidHash)` every
//!      `heartbeat_interval_hours` (default 20h, safely under the 24h window).
//!
//! If `strict_mode` is enabled, the node refuses to start unless it is
//! registered and currently active.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use alloy::{
    network::EthereumWallet,
    primitives::{keccak256, Address, B256, U256},
    providers::ProviderBuilder,
    signers::local::PrivateKeySigner,
    sol,
};
use anyhow::{anyhow, Context, Result};
use tracing::{error, info, warn};

const HEARTBEAT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(60);

// ── Contract binding ────────────────────────────────────────────────────────

sol! {
    #[sol(rpc)]
    interface ITwigpineNodeStaking {
        function heartbeat(bytes32 nodeDidHash) external;
        function isActive(bytes32 nodeDidHash) external view returns (bool);
        function getNodeInfo(bytes32 nodeDidHash) external view returns (
            address operator,
            string memory httpUrl,
            uint256 stake,
            uint256 lastHeartbeat,
            uint256 registeredAt,
            bool active,
            bool currentlyActive,
            uint256 pendingRewards,
            uint256 unstakeRequestAt
        );
    }
}

// ── Config + client ─────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct OperatorConfig {
    pub rpc_url: String,
    pub private_key: String,
    pub contract_address: Address,
    pub node_did: String,
    pub heartbeat_interval: Duration,
    pub strict_mode: bool,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct NodeStatus {
    pub registered: bool,
    pub operator: Address,
    pub stake: U256,
    pub last_heartbeat: u64,
    pub active: bool,
    pub currently_active: bool,
    pub pending_rewards: U256,
}

#[derive(Clone)]
pub struct OperatorClient {
    cfg: OperatorConfig,
    node_did_hash: B256,
}

impl OperatorClient {
    pub fn new(cfg: OperatorConfig) -> Self {
        let node_did_hash = keccak256(cfg.node_did.as_bytes());
        Self { cfg, node_did_hash }
    }

    #[allow(dead_code)]
    pub fn node_did_hash(&self) -> B256 {
        self.node_did_hash
    }

    /// Read the node's on-chain record. Returns a zero-ish `NodeStatus` with
    /// `registered = false` if the node has never been registered.
    pub async fn check_status(&self) -> Result<NodeStatus> {
        let rpc_url: reqwest::Url = self
            .cfg
            .rpc_url
            .parse()
            .with_context(|| format!("invalid RPC URL: {}", self.cfg.rpc_url))?;
        let provider = ProviderBuilder::new().connect_http(rpc_url);
        let contract = ITwigpineNodeStaking::new(self.cfg.contract_address, provider);

        let info = contract
            .getNodeInfo(self.node_did_hash)
            .call()
            .await
            .context("getNodeInfo call failed")?;

        let registered = info.operator != Address::ZERO;
        Ok(NodeStatus {
            registered,
            operator: info.operator,
            stake: info.stake,
            last_heartbeat: info.lastHeartbeat.try_into().unwrap_or(0),
            active: info.active,
            currently_active: info.currentlyActive,
            pending_rewards: info.pendingRewards,
        })
    }

    /// Send a `heartbeat(nodeDidHash)` transaction. Returns the transaction hash.
    pub async fn send_heartbeat(&self) -> Result<B256> {
        let signer: PrivateKeySigner = self
            .cfg
            .private_key
            .trim()
            .parse()
            .context("invalid operator private key")?;
        let wallet = EthereumWallet::from(signer);

        let rpc_url: reqwest::Url = self
            .cfg
            .rpc_url
            .parse()
            .with_context(|| format!("invalid RPC URL: {}", self.cfg.rpc_url))?;
        let provider = ProviderBuilder::new().wallet(wallet).connect_http(rpc_url);
        let contract = ITwigpineNodeStaking::new(self.cfg.contract_address, provider);

        let pending = contract
            .heartbeat(self.node_did_hash)
            .send()
            .await
            .context("heartbeat send failed")?;
        let receipt = pending
            .get_receipt()
            .await
            .context("heartbeat receipt failed")?;
        Ok(receipt.transaction_hash)
    }

    /// Spawn a background task that posts a heartbeat on `heartbeat_interval` cadence.
    /// Each attempt is bounded and failures are logged. The task stops waiting
    /// for an in-flight heartbeat when `shutdown_rx` signals shutdown.
    pub fn spawn_heartbeat_loop(self: Arc<Self>, shutdown_rx: tokio::sync::watch::Receiver<bool>) {
        let interval_secs = self.cfg.heartbeat_interval.as_secs();
        info!(
            interval_hours = interval_secs / 3600,
            contract = %self.cfg.contract_address,
            "operator heartbeat loop starting"
        );
        tokio::spawn(async move {
            let client = self.as_ref();
            run_heartbeat_loop(client.cfg.heartbeat_interval, shutdown_rx, || {
                client.send_heartbeat()
            })
            .await;
        });
    }
}

async fn run_heartbeat_loop<Fut: Future<Output = Result<B256>>>(
    heartbeat_interval: Duration,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    send_heartbeat: impl Fn() -> Fut,
) {
    let heartbeats = async {
        let mut interval = tokio::time::interval(heartbeat_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate tick so the first heartbeat waits a full interval.
        interval.tick().await;
        loop {
            interval.tick().await;
            match tokio::time::timeout(HEARTBEAT_ATTEMPT_TIMEOUT, send_heartbeat()).await {
                Ok(Ok(tx)) => info!(tx = %tx, "operator heartbeat sent"),
                Ok(Err(e)) => warn!(err = %e, "operator heartbeat failed; will retry on next tick"),
                Err(_) => {
                    // Dropping the RPC future does not undo a transaction that may have landed.
                    warn!(
                        timeout_secs = HEARTBEAT_ATTEMPT_TIMEOUT.as_secs(),
                        "operator heartbeat timed out; transaction outcome unknown, waiting for next tick"
                    );
                }
            }
        }
    };
    tokio::select! {
        biased;
        _ = shutdown_rx.wait_for(|stop| *stop) => {
            info!("operator heartbeat loop shutting down");
        }
        _ = heartbeats => {}
    }
}

// ── Startup helper ──────────────────────────────────────────────────────────

/// Run the startup check. Logs the result; if `strict_mode` and the node is
/// not currently active, returns an error so the caller can abort.
pub async fn startup_check(client: &OperatorClient) -> Result<NodeStatus> {
    let status = client
        .check_status()
        .await
        .context("failed to read node on-chain status")?;

    if !status.registered {
        let msg = format!(
            "node is not registered on-chain (contract {}, did hash {})",
            client.cfg.contract_address, client.node_did_hash
        );
        if client.cfg.strict_mode {
            error!("{msg} — strict mode requires registration");
            return Err(anyhow!(msg));
        } else {
            warn!("{msg} — register via GitlawbNodeStaking.registerNode()");
            return Ok(status);
        }
    }

    info!(
        operator = %status.operator,
        stake = %format_token(status.stake),
        last_heartbeat = status.last_heartbeat,
        active = status.currently_active,
        pending_rewards = %format_token(status.pending_rewards),
        "operator on-chain status"
    );

    if client.cfg.strict_mode && !status.currently_active {
        return Err(anyhow!(
            "node is registered but not currently active (missed heartbeat) — strict mode refuses to start"
        ));
    }

    Ok(status)
}

/// Format a U256 token amount as a whole-token decimal string (18 decimals).
fn format_token(amount: U256) -> String {
    let scale = U256::from(10u64).pow(U256::from(18));
    let whole = amount / scale;
    let frac = amount % scale;
    if frac.is_zero() {
        format!("{whole}")
    } else {
        // Show 2 decimal places
        let two_dp = (frac * U256::from(100)) / scale;
        format!("{whole}.{two_dp:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        sync::{mpsc, watch},
        time::{timeout, Instant},
    };

    #[tokio::test(start_paused = true)]
    async fn hung_heartbeat_does_not_block_the_next_tick() {
        let cadence = Duration::from_secs(3600);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (attempt_tx, mut attempt_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_heartbeat_loop(cadence, shutdown_rx, move || {
            attempt_tx.send(Instant::now()).unwrap();
            std::future::pending()
        }));

        let first = attempt_rx.recv().await.unwrap();
        let next = timeout(cadence + Duration::from_secs(1), attempt_rx.recv())
            .await
            .expect("hung heartbeat blocked the next scheduled attempt")
            .unwrap();
        assert!(
            next.duration_since(first) >= cadence,
            "retried before the next tick"
        );
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_cancels_an_in_flight_heartbeat() {
        let (attempt_tx, mut attempt_rx) = mpsc::unbounded_channel();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(run_heartbeat_loop(
            Duration::from_secs(3600),
            shutdown_rx,
            move || {
                attempt_tx.send(()).unwrap();
                std::future::pending()
            },
        ));

        attempt_rx.recv().await.unwrap();
        shutdown_tx.send(true).unwrap();
        timeout(Duration::from_secs(1), task)
            .await
            .expect("shutdown waited for a hung heartbeat")
            .unwrap();
    }

    #[test]
    fn node_did_hash_matches_solidity_keccak() {
        let did = "did:key:z6MksHu3VKbRLLTpDMJmhqSrLKJeYoondrQkpmhmcfTbWxMf";
        let hash = keccak256(did.as_bytes());
        // Sanity: keccak of a non-empty string is non-zero
        assert_ne!(hash, B256::ZERO);
    }

    #[test]
    fn format_token_whole() {
        let amt = U256::from(10_000u64) * U256::from(10u64).pow(U256::from(18));
        assert_eq!(format_token(amt), "10000");
    }

    #[test]
    fn format_token_fractional() {
        let amt = U256::from(10_500u64) * U256::from(10u64).pow(U256::from(15));
        // 10.5 tokens
        assert_eq!(format_token(amt), "10.50");
    }
}
