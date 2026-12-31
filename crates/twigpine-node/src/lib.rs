// Crate builds as both a library (`twigpine_node`) and the `twigpine-node` binary.
// The library exposes the boot surface (build_router, AppState, Config,
// migrations) so the out-of-crate deny-harness integration crate can spawn a
// real node; `src/main.rs` is a thin shim over `run()`. Modules the harness
// reaches are `pub`; the rest stay crate-private.
mod admin;
pub mod api;
mod arweave;
mod arweave_v2;
pub mod auth;
pub mod blockstore;
mod bootstrap;
mod cert;
pub mod config;
pub mod db;
mod durable_outbox;
mod encrypted_pin;
pub mod error;
pub mod git;
mod graphql;
mod icaptcha;
mod identity_key;
mod ipfs_pin;
mod key_files;
mod keygraft_log;
mod keygraft_witness;
#[cfg(feature = "metrics")]
mod metrics;
#[cfg(not(feature = "metrics"))]
#[path = "metrics_disabled.rs"]
mod metrics;
mod mirror_visibility;
pub mod models;
#[cfg(feature = "chain")]
mod operator;
#[cfg(feature = "p2p")]
mod p2p;
mod peer_http;
mod pinata;
mod pinning;
mod rate_limit;
mod reconciliation;
mod ref_update_event;
mod resolver_policy;
pub mod server;
pub mod state;
pub mod storage;
mod sync;
#[cfg(feature = "test-harness")]
pub mod test_harness;
#[cfg(any(test, feature = "test-harness"))]
pub mod test_support;
mod upstream_mirror;
mod visibility;
mod webhook_secret;
mod webhooks;

use anyhow::{anyhow, Context, Result};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use futures::{stream, StreamExt};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
#[cfg(feature = "p2p")]
use tracing::error;
use tracing::{info, warn};

use config::Config;
use db::Db;
pub(crate) use identity_key::load_or_create_keypair;
use state::AppState;

#[derive(Clone)]
struct DegradedState {
    node_did: String,
    db_startup: Arc<DbStartupStatus>,
    web_url: Option<String>,
}

/// Two independent counters with no cross-field invariant — atomics, not a
/// lock, so the retry loop and the degraded handlers never contend.
const DB_SCHEMA_CONFLICT_CODE: &str = "db_schema_conflict";
const DB_SCHEMA_CONFLICT_MESSAGE: &str =
    "database schema conflicts with this build; operator action is required";

#[derive(Default)]
struct DbStartupStatus {
    attempts: AtomicU64,
    next_retry_secs: AtomicU64,
    /// Set once the retry loop sees a migration version collision. Latched:
    /// the condition is a code-level numbering bug that cannot heal between
    /// attempts, and it changes what the readiness payload must say.
    schema_conflict: AtomicBool,
}

impl DbStartupStatus {
    fn mark_schema_conflict(&self) {
        self.schema_conflict.store(true, Ordering::Relaxed);
    }

    fn schema_conflict(&self) -> bool {
        self.schema_conflict.load(Ordering::Relaxed)
    }
}

pub async fn run() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("twigpine_node=debug".parse().unwrap())
                .add_directive("tower_http=info".parse().unwrap()),
        )
        .init();

    let mut config = Config::parse_with_sources();

    const PUBLIC_READ: &str = "TWIGPINE_PUBLIC_READ";
    let mut legacy = twigpine_core::legacy_env::report();
    if std::env::var_os(PUBLIC_READ).is_some() || std::env::var_os("GITLAWB_PUBLIC_READ").is_some()
    {
        legacy.legacy_only.retain(|name| name != PUBLIC_READ);
        legacy.conflicts.retain(|name| name != PUBLIC_READ);
        warn!(
            "TWIGPINE_PUBLIC_READ and GITLAWB_PUBLIC_READ were removed and have no effect. Reads follow each repository's visibility."
        );
    }

    // Settings given under their names from before the rename still work
    // (`main` copied them over before anything read a setting). Say which, by
    // name only, so an operator can update the unit file at leisure.
    if !legacy.legacy_only.is_empty() {
        info!(
            settings = %legacy.legacy_only.join(", "),
            "these settings were given under their old GITLAWB_ names, which still work; \
             the names are TWIGPINE_ now"
        );
    }
    if !legacy.conflicts.is_empty() {
        // A warning: the value in use may not be the one the operator meant,
        // for example a GITLAWB_ setting in an override file that a TWIGPINE_
        // default now outranks. (The image's own defaults are not counted.)
        warn!(
            settings = %legacy.conflicts.join(", "),
            "these settings have a different value under their old GITLAWB_ name; \
             the TWIGPINE_ value is used. Remove or rename the GITLAWB_ one"
        );
    }

    // Admin subcommands run out-of-band and exit, never starting the node. The
    // no-subcommand path below is the unchanged daemon startup.
    if let Some(command) = config.command.clone() {
        config.validate_features().map_err(anyhow::Error::msg)?;
        return run_admin_command(command, &config).await;
    }

    arweave_v2::validate_config(&config.bundler_url, &config.arweave_gateway)?;

    let git_bin = twigpine_core::legacy_env::read("GIT_BIN")
        .map(|value| {
            value
                .into_string()
                .map_err(|_| anyhow::anyhow!("TWIGPINE_GIT_BIN must be valid UTF-8"))
        })
        .transpose()?
        .unwrap_or_else(|| "git".to_string());

    // Merge the embedded seed list of public network nodes into the runtime
    // bootstrap peers. Operators can opt out via TWIGPINE_BOOTSTRAP_DISABLE_SEEDS.
    bootstrap::merge_seeds(&mut config);

    // Fail fast on config combinations that are individually in-range but jointly
    // unsafe — notably a DB pool too small for the concurrent-write cap, which
    // would let a push burst starve every other DB path (#174 F1).
    config
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid configuration: {e}"))?;

    // Load or generate the node's identity keypair
    let keypair = Arc::new(load_or_create_keypair(&config)?);

    // The keygraft witness identity is strictly opt-in: unset means the node
    // never issues receipts. A configured but unusable key fails startup rather
    // than silently running unwitnessed, since the operator who set the path
    // expects anchored logs.
    let keygraft_witness = match &config.keygraft_witness_key {
        Some(path) => {
            let witness = keygraft_witness::KeygraftWitness::load(path)
                .with_context(|| format!("loading keygraft witness key {}", path.display()))?;
            info!(
                target: "twigpine_node",
                witness = %witness.public_key(),
                "keygraft witnessing enabled"
            );
            Some(Arc::new(witness))
        }
        None => None,
    };
    // Sealing key for the legacy-scan continuation tokens, DERIVED from the identity
    // just loaded so it is the same key after a restart (see `derive_scan_token_key`).
    let scan_token_key = AppState::derive_scan_token_key(&keypair);
    let webhook_secret_key = AppState::derive_webhook_secret_key(&keypair);
    let node_did = keypair.did();

    // One-time metrics init. Must run before any handler that calls into
    // `metrics::record_*` so the registry exists when the first event fires.
    // Safe to call even when TWIGPINE_METRICS_ADDR is unset — those helpers
    // are simply no-ops until something reads from the registry.
    metrics::init(env!("CARGO_PKG_VERSION"), &node_did.to_string());

    info!("╔══════════════════════════════════════════╗");
    info!(
        "║         Twigpine node v{}            ║",
        env!("CARGO_PKG_VERSION")
    );
    info!("╚══════════════════════════════════════════╝");
    // Process-wide shutdown signal. One sender lives in AppState (cloned
    // into every handler); main() keeps a clone and flips it on SIGINT
    // or SIGTERM. Tasks that hold a watch::Receiver get notified at
    // their next await point.
    let (shutdown_tx, _shutdown_rx_for_main) = watch::channel(false);
    spawn_shutdown_signal(shutdown_tx.clone());

    info!(did = %node_did, "node identity");
    info!(addr = %config.bind_addr(), "binding HTTP listener");

    // Bind HTTP once, before dependency initialization, and keep this socket
    // for the life of the process. The degraded server accepts on a dup of the
    // same socket, so the degraded→full handoff never closes the port: while
    // the full server initializes, connections queue in the shared backlog
    // instead of being refused.
    let listener = TcpListener::bind(config.bind_addr())
        .await
        .with_context(|| format!("failed to bind to {}", config.bind_addr()))?;
    let full_std_listener = listener.into_std()?;
    let degraded_listener = TcpListener::from_std(
        full_std_listener
            .try_clone()
            .context("failed to clone HTTP listener for degraded server")?,
    )?;

    // Metrics must stay observable during a database outage — the degraded
    // window is exactly when dashboards need data — so this listener starts
    // before the DB connects.
    #[cfg(feature = "metrics")]
    let metrics_handle = if !config.metrics_addr.is_empty() {
        match spawn_metrics_server(&config.metrics_addr, shutdown_tx.subscribe()).await {
            Ok(handle) => {
                info!(addr = %config.metrics_addr, "metrics endpoint listening");
                Some(handle)
            }
            Err(e) => {
                warn!(err = %e, addr = %config.metrics_addr, "failed to start metrics endpoint — continuing without");
                None
            }
        }
    } else {
        info!("metrics endpoint disabled (TWIGPINE_METRICS_ADDR not set)");
        None
    };

    let db_startup = Arc::new(DbStartupStatus::default());
    let (db_ready_tx, db_ready_rx) = watch::channel(false);
    let mut degraded_handle = tokio::spawn(run_degraded_server(
        degraded_listener,
        node_did.to_string(),
        Arc::clone(&db_startup),
        config.web_url.clone(),
        db_ready_rx,
        shutdown_tx.subscribe(),
    ));

    // Resolve the p2p identity BEFORE the database connect, both arms of the
    // port gate together.
    //
    // The key load is pure filesystem work with no database dependency, and
    // its failure is deliberately non-fatal. Leaving it behind the DB connect
    // meant the "HTTP up, p2p off" outcome and the port-zero no-IO guarantee
    // were both unobservable whenever the database was unreachable, because
    // `connect_db_with_retry` retries indefinitely and never falls through.
    // Moving only the load would have left the disabled arm stranded, so the
    // whole gate moves and just `p2p::start` stays behind the database.
    #[cfg(feature = "p2p")]
    let p2p_local_key = if config.p2p_port > 0 {
        match key_files::load_or_create_p2p_keypair(&config.resolved_p2p_key_path()) {
            Ok(local_key) => {
                metrics::set_p2p_key_load_failed(false);
                Some(local_key)
            }
            // Non-fatal by policy, and the cost is named rather than hidden:
            // the node keeps serving HTTP with a green /health while it is off
            // the p2p network entirely. Logged at error with a stable event
            // name and mirrored into a metric, so the outage is alertable
            // without reading startup logs by hand.
            Err(e) => {
                error!(
                    err = %format!("{e:#}"),
                    event = "p2p_identity_key_load_failed",
                    "failed to load p2p identity key, continuing without p2p"
                );
                metrics::set_p2p_key_load_failed(true);
                None
            }
        }
    } else {
        info!("p2p disabled (p2p_port = 0)");
        metrics::set_p2p_key_load_failed(false);
        None
    };

    // Connect to PostgreSQL database. A transient outage or bad secret should
    // not crash-loop the process and hammer the database provider; permanent
    // misconfiguration surfaces through error-level logs and the /ready check.
    let db = tokio::select! {
        db = connect_db_with_retry(&config, Arc::clone(&db_startup), shutdown_tx.subscribe()) => {
            match db {
                Some(db) => db,
                None => {
                    // Shutdown requested while waiting for the database. The
                    // degraded server only serves one-shot 503s — abort it
                    // rather than drain, so a slow client can't stall exit.
                    degraded_handle.abort();
                    return Ok(());
                }
            }
        }
        degraded = &mut degraded_handle => {
            if *shutdown_tx.borrow() {
                return Ok(());
            }
            return match degraded {
                Ok(Ok(())) => Err(anyhow!("degraded HTTP server stopped before database became ready")),
                Ok(Err(err)) => Err(err.context("degraded HTTP server failed")),
                Err(err) => Err(anyhow!("degraded HTTP server task failed: {err}")),
            };
        }
    };

    // Flip the degraded server into graceful shutdown, but do NOT await the
    // drain: one slow in-flight request must not delay the full server, and
    // the shared socket means there is no port gap to cover. The drain
    // finishes (and logs) in the background.
    db_ready_tx.send(true).ok();
    tokio::spawn(async move {
        match degraded_handle.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => warn!(err = %err, "degraded HTTP server exited with error"),
            Err(err) => warn!(err = %err, "degraded HTTP server task failed"),
        }
    });
    info!(addr = %config.bind_addr(), "database ready; starting full HTTP server");

    if let Some(public_url) = config.public_url.as_deref() {
        if let Err(e) = twigpine_core::http_sig::authority_from_url(public_url) {
            warn!(err = %e, "ignoring TWIGPINE_PUBLIC_URL for signature authority checks; valid TWIGPINE_SIGNATURE_AUTHORITIES still apply");
        }
    }
    if config.accepted_signature_authorities().is_empty() {
        warn!("no signature authority configured: bound signatures will be refused until TWIGPINE_PUBLIC_URL or TWIGPINE_SIGNATURE_AUTHORITIES names a URL clients use");
    }

    // Prune peer rows that point back at this node (stale self-loop entries)
    if let Some(public_url) = config.public_url.as_deref() {
        match db.prune_self_peers(public_url).await {
            Ok(0) => {}
            Ok(n) => info!(removed = n, "pruned self-loop peer rows"),
            Err(e) => warn!(err = %e, "prune_self_peers failed (non-fatal)"),
        }
    }

    // Prune peer rows with non-public hosts (loopback/private/internal) that
    // were injected via the unauthenticated announce route — they poison the
    // sync-notify fan-out (SSRF + crowding out real peers).
    match db.prune_non_public_peers().await {
        Ok(0) => {}
        Ok(n) => info!(removed = n, "pruned non-public (poisoned) peer rows"),
        Err(e) => warn!(err = %e, "prune_non_public_peers failed (non-fatal)"),
    }

    // Ensure repos directory exists
    std::fs::create_dir_all(&config.repos_dir).context("failed to create repos directory")?;

    // The identity was resolved before the database connect; this is only the
    // swarm start, which genuinely needs the database handle.
    #[cfg(feature = "p2p")]
    let p2p_handle = match p2p_local_key {
        Some(local_key) => {
            let bootstrap_addrs = config
                .p2p_bootstrap
                .iter()
                .filter_map(|s| s.parse().ok())
                .collect();
            let shutdown_rx = shutdown_tx.subscribe();
            match p2p::start(
                local_key,
                config.p2p_port,
                bootstrap_addrs,
                Arc::clone(&db),
                config.auto_sync,
                shutdown_rx,
                Arc::clone(&keypair),
                config.require_signed_peer_writes,
            )
            .await
            {
                Ok(handle) => {
                    info!(port = config.p2p_port, peer_id = %handle.local_peer_id, "libp2p swarm started");
                    Some(Arc::new(handle))
                }
                Err(e) => {
                    tracing::warn!(err = %e, "failed to start libp2p swarm — continuing without p2p");
                    None
                }
            }
        }
        None => None,
    };

    // Shared no-redirect HTTP client. See build_http_client for the SSRF rationale.
    let http_client = Arc::new(build_http_client()?);

    let (ref_update_tx, _) = tokio::sync::broadcast::channel::<state::RefUpdateBroadcast>(256);
    let (task_event_tx, _) = tokio::sync::broadcast::channel::<state::TaskEventBroadcast>(256);

    // Node-keyed, so continuation tokens this node mints are only accepted by
    // this node and survive its restarts without any configured secret.
    let task_cursor_key = api::task_cursor::TaskCursorKey::derive(&keypair.to_seed());

    let graphql_schema = Arc::new(graphql::build_schema(
        Arc::clone(&db),
        ref_update_tx.clone(),
        task_event_tx.clone(),
        task_cursor_key.clone(),
    ));
    let graphql_ws_schema = Arc::new(graphql::build_ws_schema(
        Arc::clone(&db),
        ref_update_tx.clone(),
        task_event_tx.clone(),
        task_cursor_key.clone(),
    ));

    let machine_id = std::env::var("FLY_MACHINE_ID").ok();
    if let Some(ref mid) = machine_id {
        info!("  fly machine: {mid}");
    }

    // Initialize pluggable durable repo-archive storage (`s3` or `fs`). Fail
    // closed on misconfiguration so a broken storage config never silently
    // degrades to local-only mode.
    let archive = init_repo_archive(&config).await?;

    // Content-addressed model block storage. Built only when model hosting is
    // enabled; a misconfigured backend is fatal (fail closed, like purge-spam's
    // object store), because falling back to local disk would silently move a
    // deployment's blocks somewhere they were never meant to live.
    let block_store = crate::blockstore::build(&config)
        .await
        .context("model block storage failed to initialize")?;
    if let Some(ref store) = block_store {
        info!(
            backend = store.backend_name(),
            "model block storage enabled"
        );
    }

    // Advisory-lock connections come from their own pool: a write guard pins one
    // for its whole lifetime, and sharing the application pool would let a push
    // burst starve ordinary request handlers.
    let lock_pool = db::Db::lock_pool(
        &config.database_url,
        config.db_lock_pool_max_connections,
        std::time::Duration::from_secs(config.db_acquire_timeout_secs),
    )?;
    let repo_store = git::repo_store::RepoStore::new(
        config.repos_dir.clone(),
        archive,
        lock_pool,
        std::time::Duration::from_secs(config.lock_held_transfer_timeout_secs),
    )
    .with_lock_hold_timeout(config.write_lock_hold_timeout());

    // Per-DID limiter for the creation endpoints. Keyed on the authenticated
    // DID (attacker-varied), so bound its key set to cap memory. Max and window
    // are operator-configurable via TWIGPINE_RATE_LIMIT_MAX /
    // TWIGPINE_RATE_LIMIT_WINDOW_SECS; both reject 0 at parse time.
    let rate_limiter = rate_limit::RateLimiter::new_bounded(
        config.rate_limit_max_requests as usize,
        std::time::Duration::from_secs(config.rate_limit_window_secs),
        200_000,
    );

    // Per-client-IP flood brake for the creation endpoints. The per-DID limiter
    // above is bypassed by a DID farm (one throwaway did:key per repo), which is
    // exactly how the recurring spam-repo floods get past both it and the
    // iCaptcha gate. Keyed on the resolved client IP so a single-source flood is
    // capped regardless of how many identities it mints. Sized well above any
    // legitimate per-IP creation rate; TWIGPINE_CREATE_RATE_LIMIT overrides, 0
    // disables. Bounded key set — the key is a client-influenced IP.
    let create_ip_rate_limiter = build_ip_limiter("TWIGPINE_CREATE_RATE_LIMIT", 120, "creation");

    // Per-IP brake for the authenticated non-creation write surface (issue/PR
    // comments, issue close, labels, stars, merges, protect, replicas, webhook
    // create/delete, visibility, tasks, bounties, profile, every HTTP /graphql
    // request). Issue comment/close debit it in the handler, after the read
    // gate; the rest via the router-level brake. Its own bucket, separate from the
    // creation brake, so a write flood cannot drain the creation budget and vice
    // versa (same rationale as the sync_trigger / peer_write split). Sized above
    // any legitimate per-IP write rate — real agent automation makes many small
    // writes per hour. TWIGPINE_WRITE_RATE_LIMIT overrides; 0 disables. Bounded
    // key set — the key is a client-influenced IP.
    let write_rate_limiter = build_ip_limiter("TWIGPINE_WRITE_RATE_LIMIT", 600, "write");

    // Push-path flood brake: max git-receive-pack requests per client IP per
    // hour (counts both the info/refs advertisement and the push POST). Sized
    // for heavy agent automation while still stopping flood traffic (the June
    // 2026 attack pushed several times per second per IP). TWIGPINE_PUSH_RATE_LIMIT
    // overrides; 0 disables. Bounded key set — the key is a client-influenced IP.
    let push_rate_limiter = build_ip_limiter("TWIGPINE_PUSH_RATE_LIMIT", 600, "push");

    // close_issue drives a full archive download for non-owner author pre-checks.
    // Keep it on its own bucket so it cannot drain the receive-pack limit.
    let close_issue_rate_limiter =
        build_ip_limiter("TWIGPINE_CLOSE_ISSUE_RATE_LIMIT", 120, "close_issue");

    // Which forwarded header a verified edge peer may assert. Default None
    // (trust nothing, key on the socket peer). The peer allowlist is separate:
    // the header mode alone never proves the connection came from that edge.
    let push_limiter_trust = rate_limit::TrustedProxy::from_env_value(
        &std::env::var("TWIGPINE_TRUSTED_PROXY").unwrap_or_default(),
    );
    let push_limiter_trusted_peers = match rate_limit::TrustedProxyPeers::from_env_value(
        &std::env::var("TWIGPINE_TRUSTED_PROXY_CIDRS").unwrap_or_default(),
    ) {
        Ok(peers) => peers,
        Err(err) => {
            tracing::error!(error = %err, "trusted proxy peer configuration invalid; trusting no proxy peers");
            rate_limit::TrustedProxyPeers::default()
        }
    };
    if push_limiter_trust != rate_limit::TrustedProxy::None && push_limiter_trusted_peers.is_empty()
    {
        tracing::warn!(
            trust = ?push_limiter_trust,
            "TWIGPINE_TRUSTED_PROXY is set but TWIGPINE_TRUSTED_PROXY_CIDRS is empty; forwarded headers are ignored and clients share the proxy peer bucket"
        );
    }
    tracing::info!(trust = ?push_limiter_trust, trusted_proxy_peers_empty = push_limiter_trusted_peers.is_empty(), "push rate limiter trust configured");

    // Peer-sync flood brakes, keyed on the resolved client IP (per-DID is useless
    // here — a did:key farm self-registers). Two buckets so an unsigned notify
    // flood can't drain the signed trigger caller's quota (#82). Bounded key sets
    // (the key is a client-influenced IP); 0 disables each.
    let sync_trigger_rate_limiter = rate_limit::RateLimiter::new_bounded(
        config.sync_trigger_rate_limit,
        std::time::Duration::from_secs(3600),
        200_000,
    );
    let peer_write_rate_limiter = rate_limit::RateLimiter::new_bounded(
        config.peer_write_rate_limit,
        std::time::Duration::from_secs(3600),
        200_000,
    );
    let federated_rate_limiter =
        rate_limit::RateLimiter::new_bounded(12, std::time::Duration::from_secs(60), 10_000);
    if config.sync_trigger_rate_limit == 0 {
        tracing::warn!(
            "TWIGPINE_SYNC_TRIGGER_RATE_LIMIT=0 — /sync/trigger IP rate limiting disabled"
        );
    }
    if config.peer_write_rate_limit == 0 {
        tracing::warn!("TWIGPINE_PEER_WRITE_RATE_LIMIT=0 — peer-write IP rate limiting disabled");
    }

    // Initialize the iCaptcha proof gate (inert unless ICAPTCHA_MODE is set).
    icaptcha::init().await;

    let advert_reserve = rate_limit::push_advert_reservation(config.max_concurrent_git_pushes);
    let state = AppState {
        config: Arc::new(config.clone()),
        db,
        node_did: node_did.clone(),
        node_keypair: keypair,
        task_cursor_key,
        #[cfg(feature = "p2p")]
        p2p: p2p_handle,
        http_client,
        ref_update_tx,
        task_event_tx,
        graphql_schema,
        graphql_ws_schema,
        machine_id,
        repo_store,
        rate_limiter,
        create_ip_rate_limiter,
        write_rate_limiter,
        push_rate_limiter,
        close_issue_rate_limiter,
        ipfs_max_history_walks: crate::api::ipfs::MAX_HISTORY_WALKS_PER_REQUEST,
        ipfs_max_legacy_probes: AppState::ipfs_legacy_probe_budget(&config),
        ipfs_legacy_scan_page_rows: crate::api::ipfs::LEGACY_SCAN_PAGE_ROWS,
        ipfs_max_legacy_scan_rows: AppState::ipfs_legacy_scan_row_budget(&config),
        ipfs_max_legacy_scan_rule_bytes: crate::api::ipfs::MAX_LEGACY_SCAN_RULE_BYTES_PER_REQUEST,
        ipfs_scan_token_key: Arc::new(scan_token_key),
        webhook_secret_key: Arc::new(webhook_secret_key),
        webhook_dispatch: Arc::default(),
        ipfs_max_served_object_bytes: crate::api::ipfs::MAX_SERVED_OBJECT_BYTES,
        push_limiter_trust,
        push_limiter_trusted_peers,
        sync_trigger_rate_limiter,
        peer_write_rate_limiter,
        federated_rate_limiter,
        shutdown_tx: shutdown_tx.clone(),
        pr_merge_tasks: Default::default(),
        git_read_semaphore: Arc::new(tokio::sync::Semaphore::new(config.max_concurrent_git_ops)),
        git_write_semaphore: Arc::new(tokio::sync::Semaphore::new(
            config.max_concurrent_git_pushes,
        )),
        git_push_advert_semaphore: Arc::new(tokio::sync::Semaphore::new(
            config.max_concurrent_git_pushes - advert_reserve,
        )),
        git_push_advert_owner_semaphore: Arc::new(tokio::sync::Semaphore::new(advert_reserve)),
        // Bounds concurrent detached post-push encryption walks, sized from the push
        // pool (no separate knob — Q1): completed pushes cannot outnumber active
        // encryption walks past this (#174 P1-e).
        git_encrypt_semaphore: Arc::new(tokio::sync::Semaphore::new(
            config.max_concurrent_git_pushes,
        )),
        // Bounds concurrent post-push pin batches, including the object lists
        // they resolve and hold (#174 F6, #296).
        pin_semaphore: Arc::new(tokio::sync::Semaphore::new(config.max_concurrent_pin_tasks)),
        // Coalesces the DETACHED post-push encryption tasks per repo so a rapid pusher
        // cannot grow the outstanding parked-waiter set past one task per repo (#174
        // P2-2). No knob: it is a natural cap (one entry per distinct repo), not a
        // sized pool.
        encrypt_inflight: crate::state::EncryptInflight::new(),
        blob_path_cache: Default::default(),
        // Per-repo in-process write-lease serializer (#174 U2/F3): supplements the pg
        // advisory lock so a disconnected push's still-reaping git group can't be raced
        // by a second same-node push. The map is naturally capped (one entry per contended
        // repo, freed when unreferenced); the sized knob is how many pushes may PARK on
        // one repo, since each parked push holds a fully buffered pack.
        repo_write_leases: crate::state::RepoWriteLeases::new(config.repo_lease_max_waiters),
        git_read_per_caller: rate_limit::PerCallerConcurrency::with_default_max_keys(
            config.max_concurrent_reads_per_caller,
        ),
        git_push_advert_per_caller: rate_limit::PerCallerConcurrency::with_default_max_keys(
            rate_limit::per_source_push_cap(config.max_concurrent_git_pushes - advert_reserve),
        ),
        git_push_advert_owner_per_caller: rate_limit::PerCallerConcurrency::with_default_max_keys(
            rate_limit::per_source_push_cap(advert_reserve),
        ),
        // Per-source cap on the authenticated receive-pack POST, sized like the advert
        // cap: one resolved client key can hold at most this many write-pool slots, so
        // monopolizing the pool takes multiple distinct keys (#174 P1-d).
        git_write_per_caller: rate_limit::PerCallerConcurrency::with_default_max_keys(
            rate_limit::per_source_push_cap(config.max_concurrent_git_pushes),
        ),
        // Bounds concurrent /ipfs visibility walks — a distinct public cost center, so
        // its own pool + per-source sub-cap + per-IP rate limiter, never a git pool
        // (#174 P1-3). The per-source map is bounded (reject-before-insert, INV-15).
        git_ipfs_walk_semaphore: Arc::new(tokio::sync::Semaphore::new(
            config.max_concurrent_ipfs_walks,
        )),
        git_ipfs_walk_per_caller: rate_limit::PerCallerConcurrency::with_default_max_keys(
            config.ipfs_walk_per_source,
        ),
        ipfs_rate_limiter: rate_limit::RateLimiter::new_bounded(
            config.ipfs_rate_limit,
            std::time::Duration::from_secs(3600),
            200_000,
        ),
        ipfs_work_rate_limiter: rate_limit::RateLimiter::new_bounded(
            AppState::ipfs_work_budget(&config),
            std::time::Duration::from_secs(3600),
            200_000,
        ),
        task_read_rate_limiter: rate_limit::RateLimiter::new_bounded(
            config.task_read_rate_limit,
            std::time::Duration::from_secs(3600),
            200_000,
        ),
        // A per-minute window, not hourly like its siblings: the limiter keeps a
        // timestamp per request, and this budget is much larger than theirs.
        read_rate_limiter: rate_limit::RateLimiter::new_bounded(
            config.read_rate_limit,
            std::time::Duration::from_secs(60),
            200_000,
        ),
        graphql_ws_rate_limiter: rate_limit::RateLimiter::new_bounded(
            config.graphql_ws_rate_limit,
            std::time::Duration::from_secs(60),
            10_000,
        ),
        graphql_ws_per_client: rate_limit::PerCallerConcurrency::with_default_max_keys(
            config.max_graphql_ws_connections_per_client,
        ),
        encrypted_serve_semaphore: Arc::new(tokio::sync::Semaphore::new(
            crate::api::encrypted::MAX_CONCURRENT_ENCRYPTED_SERVES,
        )),
        encrypted_serve_per_caller: crate::rate_limit::PerCallerConcurrency::with_default_max_keys(
            crate::api::encrypted::ENCRYPTED_SERVES_PER_SOURCE,
        ),
        encrypted_blob_rate_limiter: crate::rate_limit::RateLimiter::new_bounded(
            crate::api::encrypted::ENCRYPTED_BLOB_RATE_PER_MINUTE,
            std::time::Duration::from_secs(60),
            200_000,
        ),
        hf_read_rate_limiter: rate_limit::RateLimiter::new_bounded(
            config.hf_read_rate_limit,
            std::time::Duration::from_secs(3600),
            200_000,
        ),
        resolve_rate_limiter: rate_limit::RateLimiter::new_bounded(
            api::resolve::RESOLVE_RATE_LIMIT_PER_HOUR,
            std::time::Duration::from_secs(3600),
            200_000,
        ),
        git_bin,
        block_store,
        model_download_semaphore: Arc::new(tokio::sync::Semaphore::new(
            config.model_download_permits.max(1),
        )),
        keygraft_witness,
    };

    // One-time re-encryption of any webhook HMAC secrets still resting as
    // plaintext (written before at-rest encryption shipped). A SQL migration
    // cannot do it — Postgres never sees the node-held key — so it runs here.
    match state
        .db
        .reencrypt_legacy_webhook_secrets(state.webhook_secret_key.as_ref())
        .await
    {
        Ok(0) => {}
        Ok(n) => info!(
            count = n,
            "re-encrypted legacy webhook HMAC secrets at rest"
        ),
        Err(e) => warn!(err = %e, "failed to re-encrypt legacy webhook secrets"),
    }

    if config.ipfs_rate_limit == 0 {
        tracing::warn!("TWIGPINE_IPFS_RATE_LIMIT=0 — per-IP /ipfs rate limiting disabled");
    }
    if config.task_read_rate_limit == 0 {
        tracing::warn!("TWIGPINE_TASK_READ_RATE_LIMIT=0 — per-IP task read rate limiting disabled");
    }
    if config.read_rate_limit == 0 {
        tracing::warn!("TWIGPINE_READ_RATE_LIMIT=0: per-IP REST read rate limiting disabled");
    }
    if config.hf_read_rate_limit == 0 {
        tracing::warn!("TWIGPINE_HF_READ_RATE_LIMIT=0: per-IP HF read rate limiting disabled");
    }

    // Periodic peer-count poll for the metrics gauge. If p2p is disabled
    // we still set the gauge to 0 so dashboards don't show "no data".
    #[cfg(feature = "metrics")]
    let _peer_count_poll = spawn_peer_count_poll(&state);

    // Periodic cleanup of expired rate limit entries + consumed-proof and
    // spent-signature ledgers
    {
        // Clone the whole state so the sweep uses AppState::cleanup_rate_limiters
        // (the single source of truth that reaps EVERY limiter, including
        // write_rate_limiter) rather than a hand-maintained list that can omit one.
        let state = state.clone();
        let db = state.db.clone();
        let mut shutdown_rx = state.subscribe_shutdown();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(300)) => {
                        state.cleanup_rate_limiters().await;
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        sweep_expired_ledgers(&db, now).await;
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });
    }

    let _legacy_cid_sweep = spawn_legacy_cid_sweep(&state, &config);
    let _queue_lifecycle_sweep = spawn_queue_lifecycle_sweep(&state, &config);
    // NOTE: the due-request worker is spawned AFTER the one-shot startup
    // reconcile/drain below, not here: its 5s interval would otherwise tick
    // during operator/PoS setup and interleave with boot recovery on backlog
    // rows (state gates prevent data loss, but the interleave costs recovery
    // latency and widens the reconcile/drain race window).
    let _marker_cleanup_worker = spawn_marker_cleanup_worker(&state);

    let router = server::build_router(state.clone());
    // Re-register the socket bound at startup — same fd, so there was never a
    // moment with the port closed between the degraded and full servers.
    let listener = TcpListener::from_std(full_std_listener)
        .context("failed to re-register HTTP listener with the runtime")?;

    info!("✓ node started — did:{}", node_did);
    info!("  repos dir: {}", config.repos_dir.display());
    info!(
        "  database:  PostgreSQL ({})",
        &config.database_url.split('@').next_back().unwrap_or("?")
    );

    // Publish our DID record to the Kademlia DHT shortly after startup
    #[cfg(feature = "p2p")]
    if let Some(p2p) = &state.p2p {
        let record_did = node_did.to_string();
        let record_url = config.public_url.clone().unwrap_or_default();
        let record_peer = p2p.local_peer_id.to_string();
        let record_port = config.p2p_port;
        let p2p_clone = Arc::clone(p2p);
        let mut shutdown_rx = state.subscribe_shutdown();
        tokio::spawn(async move {
            // Small delay so Kademlia can find peers first
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                _ = shutdown_rx.changed() => return,
            }
            // Stamp the record when it is sent, not when it was queued, so the
            // delay does not make it look older than what peers already hold.
            let did_record = p2p::DidRecord {
                did: record_did,
                http_url: record_url,
                peer_id: record_peer,
                p2p_port: record_port,
                timestamp: chrono::Utc::now().to_rfc3339(),
            };
            p2p_clone.put_did(did_record).await;
            info!("DID record published to Kademlia DHT");
        });
    }

    // Spawn background gossip: announce to bootstrap peers, then ping known peers periodically
    {
        let gossip_state = state.clone();
        let bootstrap_peers = config.bootstrap_peers.clone();
        let shutdown_rx = state.subscribe_shutdown();
        tokio::spawn(async move {
            gossip_task(gossip_state, bootstrap_peers, shutdown_rx).await;
        });
    }

    mirror_visibility::start(state.db.clone(), state.subscribe_shutdown());
    // Start multi-node sync worker if auto_sync is enabled
    if config.auto_sync {
        sync::start(state.clone(), state.subscribe_shutdown());
        info!("auto-sync worker started");
    }

    // External-forge mirroring is a separate, default-off worker. Startup
    // validation already requires owner-only pushes when it is enabled; the
    // worker additionally verifies the Git runtime can pin DNS answers before
    // any URL reaches `git fetch`.
    if config.upstream_mirror_enabled {
        upstream_mirror::start(
            Arc::clone(&state.db),
            Arc::clone(&state.config),
            state.repo_store.clone(),
            state.repo_write_leases.clone(),
            Arc::clone(&state.git_write_semaphore),
            state.subscribe_shutdown(),
        )
        .context("starting upstream mirror worker")?;
    }

    // Periodic reconciliation sweep: re-derives pin/seal sets and fills gaps
    // so a dropped replication job never means data loss.
    {
        let db = state.db.clone();
        let config = Arc::clone(&state.config);
        // The sweep only talks to operator-configured endpoints (Pinata,
        // Irys, Kubo), which may legitimately be private: it gets the
        // operator client, not the peer-traffic policy client.
        let http_client = Arc::new(operator_http_client().clone());
        let node_keypair = Arc::clone(&state.node_keypair);
        let pin_sem = Arc::clone(&state.pin_semaphore);
        let shutdown_rx = state.subscribe_shutdown();
        if reconciliation::spawn(
            db,
            config,
            http_client,
            node_keypair,
            pin_sem,
            shutdown_rx,
            Some(state.repo_store.clone()),
        ) {
            info!("reconciliation sweep worker started");
        }
    }

    // On-chain operator setup: verify stake + spawn heartbeat loop
    #[cfg(feature = "chain")]
    if !state.config.contract_node_staking.is_empty()
        && !state.config.operator_private_key.is_empty()
    {
        match build_operator_client(&state.config, &state.node_did.to_string()) {
            Ok(client) => match operator::startup_check(&client).await {
                Ok(_) => {
                    let arc_client = Arc::new(client);
                    arc_client.spawn_heartbeat_loop(state.subscribe_shutdown());
                }
                Err(e) => {
                    if state.config.operator_strict_mode {
                        return Err(e.context("strict-mode operator check failed"));
                    }
                    tracing::warn!(err = %e, "operator startup check failed — continuing without heartbeat loop");
                }
            },
            Err(e) => {
                if state.config.operator_strict_mode {
                    return Err(e.context("strict-mode: failed to build operator client"));
                }
                tracing::warn!(err = %e, "operator client could not be built — continuing without PoS");
            }
        }
    } else {
        info!("on-chain PoS disabled (TWIGPINE_CONTRACT_NODE_STAKING or TWIGPINE_OPERATOR_PRIVATE_KEY unset)");
    }

    // Axum drains in-flight requests once the shutdown signal fires.
    let shutdown_signal_for_axum = state.subscribe_shutdown();
    let grace = std::time::Duration::from_secs(config.shutdown_grace_secs);
    info!(grace_secs = config.shutdown_grace_secs, "axum server ready");

    // #26 Split PR 1: drain any `applied` rows left by a previous
    // process that crashed after Git applied a ref but before the
    // bookkeeping landed. Runs once, BEFORE the server accepts new
    // pushes, so a recovery re-derivation does not race a fresh push.
    // Non-fatal: a transient drain failure is logged and the rows
    // remain `applied` for the next startup to pick up.
    //
    // P1-A: the reconcile step runs FIRST and promotes any `prepared`
    // or `uncertain` row whose target SHA actually landed on disk.
    // This is the path that recovers a ref when the post-receive
    // `mark_pending_ref_transitions_applied` call errored or was
    // interrupted after `receive_pack` returned Ok, or when
    // receive-pack returned Err but some refs may have landed
    // (the `uncertain` state). Without this step, the drain (gated
    // on `state = 'applied'`) would never see those rows.
    //
    // P2 (reviewer-1/2 round 3): use the multi-pass reconcile so
    // prepared/uncertain rows beyond the first 1000-row page are
    // processed in the same startup, rather than waiting for the
    // next restart (where they might age out of MAX_RECONCILE_AGE).
    match durable_outbox::reconcile_prepared_from_disk_all(
        state.clone(),
        durable_outbox::DRAIN_PER_PASS_LIMIT,
        durable_outbox::DRAIN_MAX_PASSES,
    )
    .await
    {
        Ok(0) => {}
        Ok(n) => info!(
            n,
            "reconciled prepared/uncertain -> applied via on-disk ref match"
        ),
        Err(e) => warn!(
            err = %e,
            "pending ref transition reconcile failed at startup (non-fatal; will retry on next start)"
        ),
    }
    match durable_outbox::drain_receive_pack_requests_all(
        state.clone(),
        durable_outbox::DRAIN_PER_PASS_LIMIT,
        durable_outbox::DRAIN_MAX_PASSES,
    )
    .await
    {
        Ok(0) => {}
        Ok(n) => info!(n, "drained pending ref transitions from prior run"),
        Err(e) => warn!(
            err = %e,
            "pending ref transition drain failed at startup (non-fatal; will retry on next start)"
        ),
    }

    // Start the due-request worker only now that boot recovery is done (see
    // the note at the other spawns above): its first tick must not interleave
    // with the one-shot reconcile/drain on backlog rows.
    let _due_request_worker = spawn_due_request_worker(&state);
    if !state.config.bundler_url.is_empty() {
        tokio::spawn(arweave_v2::run_worker(state.clone()));
    }

    // Model hosting workers (verify + sweep) only run while the operator
    // flag is on; the block store is the flag's live form.
    if state.block_store.is_some() {
        let _model_verify_worker = tokio::spawn(models::verify::run_verify_worker(state.clone()));
        let _model_sweep_worker = tokio::spawn(models::sweep::run_sweep_worker(state.clone()));
        let _model_durability_worker =
            tokio::spawn(models::durability::run_durability_worker(state.clone()));
    }

    // `into_make_service_with_connect_info` exposes the socket peer address as
    // `ConnectInfo<SocketAddr>` so the push limiter can key on the real client
    // when no trusted proxy header applies (see `rate_limit::client_key`).
    let serve_result = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let mut rx = shutdown_signal_for_axum;
        // Wait until the watcher flips to true, then return so axum
        // can begin draining.
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                // Sender dropped — treat as shutdown.
                break;
            }
        }
    })
    .await;

    // Server has stopped accepting new connections and drained in-flight
    // requests. Tear the rest of the system down.
    info!("HTTP server stopped, beginning process shutdown");
    drain_pr_merges(&state.pr_merge_tasks, grace).await;
    #[cfg(feature = "metrics")]
    if let Some(h) = metrics_handle {
        h.abort();
    }
    serve_result?;
    info!("clean exit");
    Ok(())
}

#[cfg(feature = "metrics")]
fn spawn_peer_count_poll(state: &AppState) -> tokio::task::JoinHandle<()> {
    #[cfg(feature = "p2p")]
    let p2p = state.p2p.clone();
    let mut shutdown_rx = state.subscribe_shutdown();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    #[cfg(feature = "p2p")]
                    let count = match &p2p {
                        Some(h) => h.status().await.map(|s| s.connected_peers).unwrap_or(0),
                        None => 0,
                    };
                    #[cfg(not(feature = "p2p"))]
                    let count = 0usize;
                    metrics::set_peers_connected(count as i64);
                }
                result = shutdown_rx.changed() => {
                    if result.is_err() || *shutdown_rx.borrow() {
                        return;
                    }
                }
            }
        }
    })
}

async fn drain_pr_merges(tasks: &state::PrMergeTasks, grace: std::time::Duration) {
    let drain = tasks.wait();
    tokio::pin!(drain);
    if tokio::time::timeout(grace, &mut drain).await.is_err() {
        // Aborting here could strand a landed ref without its merged PR row.
        tracing::warn!("PR merge drain exceeded shutdown grace; waiting for finalization");
        drain.await;
    }
}

/// Pure resolver for a usize rate-limit env value. Returns `(resolved, invalid)`:
/// an absent or empty value resolves to `default` and is NOT invalid; a non-empty
/// value that fails to parse resolves to `default` and IS invalid (so the caller
/// warns rather than silently disabling the intended, usually stricter, brake).
fn resolve_rate_limit(raw: Option<&str>, default: usize) -> (usize, bool) {
    match raw.map(str::trim) {
        None | Some("") => (default, false),
        Some(t) => match t.parse::<usize>() {
            Ok(n) => (n, false),
            Err(_) => (default, true),
        },
    }
}

/// Read a rate-limit env var, warning on a present-but-unparseable value. A typo
/// like `TWIGPINE_WRITE_RATE_LIMIT=5O` must not silently revert to the default and
/// leave the operator believing a stricter cap is in force.
fn rate_limit_from_env(var: &str, default: usize) -> usize {
    let raw = std::env::var(var).ok();
    let (value, invalid) = resolve_rate_limit(raw.as_deref(), default);
    if invalid {
        tracing::warn!(
            var,
            value = raw.as_deref().unwrap_or(""),
            default,
            "invalid rate-limit value — using default; the intended brake is NOT applied"
        );
    }
    value
}

/// Build a bounded per-client-IP rate limiter from an env var: resolve the limit
/// (honoring the present-but-unparseable warning in `rate_limit_from_env`), build
/// the limiter with the shared 1-hour window and 200k-key cap, and warn when the
/// limit is 0 (disabled). Collapses the identical per-limiter setup.
fn build_ip_limiter(var: &str, default: usize, label: &str) -> rate_limit::RateLimiter {
    let limit = rate_limit_from_env(var, default);
    let limiter =
        rate_limit::RateLimiter::new_bounded(limit, std::time::Duration::from_secs(3600), 200_000);
    if limit == 0 {
        tracing::warn!("{var}=0 — per-IP {label} rate limiting disabled");
    } else {
        tracing::info!(%var, limit, "per-IP {label} rate limiter configured");
    }
    limiter
}

/// Build the configured durable repo-archive storage layer, failing closed on
/// misconfiguration so neither daemon startup nor admin commands silently
/// degrade to local-only mode.
async fn init_repo_archive(
    config: &Config,
) -> Result<Option<crate::storage::archive::RepoArchive>> {
    crate::storage::build(config)
        .await
        .context("repo object storage failed to initialize")
        .map(|opt| {
            opt.map(|store| {
                crate::storage::archive::RepoArchive::new(
                    store,
                    config.max_tigris_archive_bytes,
                    std::time::Duration::from_secs(config.git_acquire_timeout_secs),
                )
            })
        })
}

/// Dispatch an admin subcommand. Connects the database directly (no server, no
/// p2p, no metrics) and runs the requested tool to completion, then exits.
async fn run_admin_command(command: config::Command, config: &Config) -> Result<()> {
    match command {
        config::Command::RecoverQuarantinedRepo {
            owner_did,
            repo_name,
        } => {
            let archive = init_repo_archive(config)
                .await
                .context("initializing repo object storage for repository recovery")?
                .context("recover-quarantined-repo requires configured repo object storage")?;
            let lock_pool = Db::lock_pool(
                &config.database_url,
                config.db_lock_pool_max_connections,
                std::time::Duration::from_secs(config.db_acquire_timeout_secs),
            )?;
            let repo_store = git::repo_store::RepoStore::new(
                config.repos_dir.clone(),
                Some(archive),
                lock_pool,
                std::time::Duration::from_secs(config.lock_held_transfer_timeout_secs),
            );
            repo_store
                .recover_quarantined_repo(&owner_did, &repo_name)
                .await
        }
        config::Command::PurgeSpam { execute } => {
            let acquire_timeout = std::time::Duration::from_secs(config.db_acquire_timeout_secs);
            let db = Db::connect(
                &config.database_url,
                config.db_max_connections,
                acquire_timeout,
            )
            .await
            .context("connecting to database for purge-spam")?;
            // Build the configured object store so purge is authoritative
            // against remote state: the emptiness recheck consults the archive
            // (not just possibly-stale local disk) and a successful purge
            // deletes the archive too. Fail closed if configured storage fails
            // to initialize so we never run a local-only purge on a remote
            // deployment.
            let object_store = init_repo_archive(config).await.context(
                "purge-spam: configured repo object storage failed to initialize; \
                 refusing to run a local-only purge",
            )?;
            // Give the purge-spam store a dedicated advisory-lock pool, separate
            // from `db`'s app pool. The guard then holds a lock-pool connection
            // while `delete_repo_by_id` runs on the app pool, so a purge at
            // TWIGPINE_DB_MAX_CONNECTIONS=1 does not self-deadlock (KTD3).
            let lock_pool = Db::lock_pool(
                &config.database_url,
                config.db_lock_pool_max_connections,
                acquire_timeout,
            )?;
            let repo_store = git::repo_store::RepoStore::new(
                config.repos_dir.clone(),
                object_store,
                lock_pool,
                std::time::Duration::from_secs(config.lock_held_transfer_timeout_secs),
            )
            .with_lock_hold_timeout(config.write_lock_hold_timeout());
            admin::run_purge_spam(&db, &repo_store, &config.repos_dir, execute)
                .await
                .map(|_| ())
        }
    }
}

/// U4 (#173): spawn the periodic legacy provider-CID repair sweep. Releases before this
/// version stored the PROVIDER CID (Kubo dag-pb / Pinata CIDv0) in `pinned_cids.cid`,
/// and this version's `/ipfs/{cid}` resolver withholds any row whose stored key is not
/// the raw-content CID. The opportunistic repair on the pin path only fires when a push
/// re-carries the object, which normal git negotiation makes it not do, so those rows
/// need a walk. DETACHED, never on the boot path: the caller keeps serving while this
/// runs, and the sweep's own batch bound plus inter-batch delay keep it off the DB's
/// critical path. Its cursor is durable, so a restart mid-walk resumes instead of
/// rewinding. It re-arms after every run, including a failed one, so it never returns
/// and there is no awaited value to log here; the shutdown watcher below is what ends
/// it.
///
/// A named function rather than an inline block in `main` so the WIRING has a seam a
/// test can call: that the task is spawned at all, that it reads its batch and delay
/// from the config knobs rather than some other field, that the caller is not blocked
/// on it, and that the shutdown watcher actually ends it mid-walk. The sweep's own
/// behavior is covered elsewhere; this is the boot-path half.
fn spawn_legacy_cid_sweep(state: &AppState, config: &Config) -> tokio::task::JoinHandle<()> {
    let db = state.db.clone();
    let repos_dir = config.repos_dir.clone();
    let git_bin = state.git_bin.clone();
    let git_timeout = std::time::Duration::from_secs(config.git_service_timeout_secs);
    let batch = config.pin_repair_sweep_batch;
    let delay = std::time::Duration::from_secs(config.pin_repair_sweep_delay_secs);
    let mut shutdown_rx = state.subscribe_shutdown();
    tokio::spawn(async move {
        tokio::select! {
            _ = ipfs_pin::run_sweep_rearmed(
                &repos_dir, &git_bin, git_timeout, batch, delay,
                ipfs_pin::SWEEP_REARM_DELAY, &db,
            ) => {}
            // Shutdown mid-walk simply drops the run; the persisted cursor means the
            // next boot picks up where this one stopped.
            _ = shutdown_rx.changed() => {}
        }
    })
}

/// #26 Split PR 1 step 4 — periodic queue-lifecycle purge. Runs on
/// the same detached task pattern as `spawn_legacy_cid_sweep`:
/// tokio::spawn with a shutdown watcher, never on the boot path. The
/// interval is fixed at 24 hours (the spec calls for "one per
/// cluster per day"); the inter-batch delay is implicit in the
/// batch size plus the wall-clock cost of each pass. The drain
/// (`drain_receive_pack_requests_all`) and the purge
/// (`purge_request_queue`) share the same `DRAIN_PER_PASS_LIMIT`
/// budget so a 1000-row purge pass takes roughly the same time as
/// a 1000-row drain pass.
fn spawn_queue_lifecycle_sweep(state: &AppState, config: &Config) -> tokio::task::JoinHandle<()> {
    let app_state = state.clone();
    let retention_days = config.queue_retention_days;
    let batch = config.queue_purge_batch;
    let git_timeout = std::time::Duration::from_secs(config.git_service_timeout_secs.min(30));
    let mut shutdown_rx = state.subscribe_shutdown();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(24 * 3600));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick: Tokio intervals fire
        // immediately on creation, which would run the purge
        // concurrently with startup reconcile/drain. The child purge
        // is terminal-parent-gated in SQL, but delaying the first
        // sweep a full period removes the race entirely.
        interval.tick().await;
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if let Err(e) = durable_outbox::purge_request_queue(
                        &app_state.db,
                        retention_days,
                        batch,
                    ).await {
                        tracing::warn!(err = %e, "queue lifecycle purge failed; will retry on next tick");
                    }
                    // Drain marker tombstones with the bounded deleter;
                    // failures retain the tombstone for the next tick.
                    if let Err(e) = durable_outbox::drain_marker_cleanup_queue(
                        &app_state,
                        batch,
                        git_timeout,
                    ).await {
                        tracing::warn!(err = %e, "marker cleanup drain failed");
                    }
                }
                _ = shutdown_rx.changed() => {
                    break;
                }
            }
        }
    })
}

/// Shutdown-aware background due-request loop. The startup drain runs
/// once; without this, `effects_pending` rows with a future
/// `next_attempt_at` would wait until the next process restart.
/// Polls the indexed due query with bounded batches and failure
/// isolation (one request's error never aborts the batch).
fn spawn_due_request_worker(state: &AppState) -> tokio::task::JoinHandle<()> {
    let app_state = state.clone();
    let mut shutdown_rx = state.subscribe_shutdown();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    match durable_outbox::drain_receive_pack_requests(
                        app_state.clone(),
                        durable_outbox::DRAIN_PER_PASS_LIMIT,
                    )
                    .await
                    {
                        Ok((0, _)) => {}
                        Ok((n, _)) => tracing::info!(n, "due request worker drained"),
                        Err(e) => tracing::warn!(err = %e, "due request worker drain failed"),
                    }
                }
                _ = shutdown_rx.changed() => break,
            }
        }
    })
}

/// Dedicated marker-tombstone worker at a shorter cadence than the
/// daily purge, so external Git refs do not linger a full period
/// after their SQL owner is gone.
fn spawn_marker_cleanup_worker(state: &AppState) -> tokio::task::JoinHandle<()> {
    let app_state = state.clone();
    let git_timeout =
        std::time::Duration::from_secs(app_state.config.git_service_timeout_secs.min(30));
    let mut shutdown_rx = state.subscribe_shutdown();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if let Err(e) = durable_outbox::drain_marker_cleanup_queue(
                        &app_state,
                        durable_outbox::DRAIN_PER_PASS_LIMIT,
                        git_timeout,
                    )
                    .await
                    {
                        tracing::warn!(err = %e, "marker cleanup worker failed");
                    }
                }
                _ = shutdown_rx.changed() => break,
            }
        }
    })
}

fn spawn_shutdown_signal(tx: watch::Sender<bool>) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal as unix_signal, SignalKind};
            let mut sigterm =
                unix_signal(SignalKind::terminate()).expect("install SIGTERM handler");
            let mut sigint = unix_signal(SignalKind::interrupt()).expect("install SIGINT handler");
            tokio::select! {
                _ = sigterm.recv() => info!("SIGTERM received, shutting down"),
                _ = sigint.recv()  => info!("SIGINT received, shutting down"),
            }
        }
        #[cfg(not(unix))]
        {
            use tokio::signal;
            let _ = signal::ctrl_c().await;
            info!("Ctrl-C received, shutting down");
        }
        tx.send(true).ok();
    });
}

async fn connect_db_with_retry(
    config: &Config,
    db_startup: Arc<DbStartupStatus>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Option<Arc<Db>> {
    let initial_retry_secs = config.db_retry_initial_secs.max(1);
    let max_retry_secs = config.db_retry_max_secs.max(initial_retry_secs);
    let acquire_timeout = std::time::Duration::from_secs(config.db_acquire_timeout_secs);
    let attempt_timeout = std::time::Duration::from_secs(config.db_connect_timeout_secs);
    let mut attempts = 0_u64;

    loop {
        if *shutdown_rx.borrow() {
            return None;
        }

        attempts = attempts.saturating_add(1);
        db_startup.attempts.store(attempts, Ordering::Relaxed);

        // Bound the whole attempt, not just the pool connect: migrations
        // block on a cross-instance advisory lock, and an unbounded wait
        // there would wedge this loop — no retries, no logs, no recovery.
        // Timing out and retrying is safe; migrations are idempotent.
        let attempt = tokio::select! {
            biased;
            _ = shutdown_rx.wait_for(|stop| *stop) => {
                return None;
            }
            res = tokio::time::timeout(
                attempt_timeout,
                Db::connect(
                    &config.database_url,
                    config.db_max_connections,
                    acquire_timeout,
                ),
            ) => match res {
                Ok(result) => result,
                Err(_) => Err(anyhow!(
                    "connect + migrate attempt exceeded {}s (TWIGPINE_DB_CONNECT_TIMEOUT_SECS); \
                     is another instance holding the migration lock?",
                    attempt_timeout.as_secs()
                )),
            },
        };

        match attempt {
            Ok(db) => {
                info!(attempts, "database connection established");
                return Some(Arc::new(db));
            }
            Err(err) => {
                // A bad DATABASE_URL or rejected credentials won't heal on
                // their own. Still retry (exiting would crash-loop and hammer
                // the provider — and take liveness down with it), but log at
                // error level and skip straight to the maximum backoff; the
                // /ready health check is what surfaces this to deploys.
                // One call decides the backoff, the log level and the readiness
                // signal, and applies the latch. Everything below reads from
                // its result, so the branch cannot drift away from the latch.
                let fault = record_db_startup_failure(&err, &db_startup);
                let DbStartupFault {
                    permanent,
                    schema_conflict,
                } = fault;
                let retry_secs = if permanent {
                    max_retry_secs
                } else {
                    database_retry_delay_secs(initial_retry_secs, max_retry_secs, attempts)
                };
                db_startup
                    .next_retry_secs
                    .store(retry_secs, Ordering::Relaxed);
                if schema_conflict {
                    tracing::error!(
                        attempts,
                        retry_secs,
                        err = %err,
                        "database schema conflicts with this build's migration catalogue; this will not heal on retry; operator action is required"
                    );
                } else if permanent {
                    tracing::error!(
                        attempts,
                        retry_secs,
                        err = %err,
                        "database rejected our configuration (bad DATABASE_URL or credentials?) — retrying, but operator action is likely required"
                    );
                } else {
                    warn!(
                        attempts,
                        retry_secs,
                        err = %err,
                        "database unavailable during startup; retrying"
                    );
                }

                tokio::select! {
                    biased;
                    _ = shutdown_rx.wait_for(|stop| *stop) => {
                        return None;
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_secs(retry_secs)) => {}
                }
            }
        }
    }
}

/// Classified failure of one DB connection attempt, so the retry loop can
/// distinguish a transient outage from faults that retrying cannot heal.
struct DbStartupFault {
    /// The error class says retry cannot fix it (bad URL, auth refusal).
    permanent: bool,
    /// A migration version collision, latched on DbStartupStatus so the
    /// readiness payload reports the real reason the DB never comes up.
    schema_conflict: bool,
}

fn record_db_startup_failure(err: &anyhow::Error, db_startup: &DbStartupStatus) -> DbStartupFault {
    let schema_conflict = err
        .downcast_ref::<db::MigrationVersionCollision>()
        .is_some();
    if schema_conflict {
        db_startup.mark_schema_conflict();
    }
    DbStartupFault {
        permanent: is_likely_permanent_db_error(err),
        schema_conflict,
    }
}

/// Errors that indicate misconfiguration rather than a transient outage: a
/// malformed DATABASE_URL, or a server that answered and rejected us —
/// Postgres error class 28xxx (invalid authorization) or 3D000 (database
/// does not exist). Best-effort: an error that anyhow can't downcast back to
/// sqlx just counts as transient.
fn is_likely_permanent_db_error(err: &anyhow::Error) -> bool {
    // A migration version collision cannot heal on its own, so the caller
    // takes the permanent branch: max backoff, error-level log, and (through
    // record_db_startup_failure's latch) a readiness payload that stops saying
    // "database unavailable, retrying".
    if err
        .downcast_ref::<db::MigrationVersionCollision>()
        .is_some()
    {
        return true;
    }
    match err.downcast_ref::<sqlx::Error>() {
        Some(sqlx::Error::Configuration(_)) => true,
        Some(sqlx::Error::Database(db)) => db
            .code()
            .map(|c| c.starts_with("28") || c.starts_with("3D"))
            .unwrap_or(false),
        _ => false,
    }
}

fn database_retry_delay_secs(initial_secs: u64, max_secs: u64, attempts: u64) -> u64 {
    // The exponent bound only keeps the u32 cast safe — max_secs is the real
    // (operator-configurable) cap, and saturating math handles overflow.
    let floor = initial_secs.max(1);
    let ceiling = max_secs.max(1);
    let exponent = attempts.saturating_sub(1).min(63) as u32;
    floor
        .saturating_mul(2_u64.saturating_pow(exponent))
        .min(ceiling)
}

async fn run_degraded_server(
    listener: TcpListener,
    node_did: String,
    db_startup: Arc<DbStartupStatus>,
    web_url: Option<String>,
    mut db_ready_rx: watch::Receiver<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let addr = listener.local_addr().ok();
    let router = build_degraded_router(node_did, db_startup, web_url);
    info!(?addr, "degraded HTTP server ready");

    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            // wait_for resolves on predicate-true or sender-drop; either way
            // this phase is over.
            tokio::select! {
                _ = db_ready_rx.wait_for(|ready| *ready) => {}
                _ = shutdown_rx.wait_for(|stop| *stop) => {}
            }
        })
        .await?;

    Ok(())
}

fn build_degraded_router(
    node_did: String,
    db_startup: Arc<DbStartupStatus>,
    web_url: Option<String>,
) -> Router {
    let state = DegradedState {
        node_did,
        db_startup,
        web_url,
    };
    // Everything answers 503 with the same body — including /health and
    // /ready, so peer readiness probes and uptime monitors correctly see a
    // node that cannot serve traffic.
    // `/` additionally carries the node identity for probing peers.
    Router::new()
        .route("/", get(degraded_node_info))
        .fallback(degraded_unavailable)
        .layer(axum::middleware::from_fn(server::send_legacy_header_names))
        .with_state(state)
}

/// One source of truth for the degraded 503 body, sharing the error
/// vocabulary with error.rs so clients see the same code/message for
/// "database unavailable" regardless of which phase produced it.
fn degraded_body(db_startup: &DbStartupStatus) -> serde_json::Value {
    // A schema conflict is not a database that is still coming up. Saying
    // "initializing" for it hides a permanent, operator-actionable fault behind
    // a status that reads as "wait longer".
    let (state, code, message) = if db_startup.schema_conflict() {
        (
            "schema_conflict",
            DB_SCHEMA_CONFLICT_CODE,
            DB_SCHEMA_CONFLICT_MESSAGE,
        )
    } else {
        (
            "initializing",
            error::DB_UNAVAILABLE_CODE,
            error::DB_UNAVAILABLE_MESSAGE,
        )
    };
    serde_json::json!({
        "status": "degraded",
        "database": state,
        "error": code,
        "message": message,
        "db_attempts": db_startup.attempts.load(Ordering::Relaxed),
        "db_next_retry_secs": db_startup.next_retry_secs.load(Ordering::Relaxed),
    })
}

async fn degraded_node_info(State(state): State<DegradedState>) -> impl IntoResponse {
    let mut body = degraded_body(&state.db_startup);
    if let Some(obj) = body.as_object_mut() {
        obj.insert("name".into(), "twigpine-node".into());
        obj.insert("version".into(), env!("CARGO_PKG_VERSION").into());
        obj.insert("did".into(), state.node_did.clone().into());
        if let Some(web_url) = &state.web_url {
            obj.insert("web_url".into(), web_url.clone().into());
        }
    }
    (StatusCode::SERVICE_UNAVAILABLE, Json(body))
}

async fn degraded_unavailable(State(state): State<DegradedState>) -> impl IntoResponse {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(degraded_body(&state.db_startup)),
    )
}

/// Spawn a small axum router that exposes only `GET /metrics` on its own
/// listener. Returns the JoinHandle so `main()` can abort it on shutdown.
/// This is deliberately separate from the main router so the metrics port
/// can be firewalled differently from the API port — bind to localhost
/// or a private interface only.
#[cfg(feature = "metrics")]
async fn spawn_metrics_server(
    addr: &str,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>> {
    use axum::{response::IntoResponse, routing::get, Router};

    async fn metrics_handler() -> impl IntoResponse {
        match metrics::encode() {
            Ok(body) => (
                axum::http::StatusCode::OK,
                [(
                    axum::http::header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                )],
                body,
            ),
            Err(e) => (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                [(
                    axum::http::header::CONTENT_TYPE,
                    "text/plain; charset=utf-8",
                )],
                format!("metrics encode error: {e}"),
            ),
        }
    }

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind metrics listener to {addr}"))?;
    let app = Router::new().route("/metrics", get(metrics_handler));

    let handle = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                while !*shutdown_rx.borrow_and_update() {
                    if shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
        {
            warn!(err = %e, "metrics server exited with error");
        }
    });
    Ok(handle)
}

#[cfg(feature = "chain")]
fn build_operator_client(
    config: &config::Config,
    node_did: &str,
) -> Result<operator::OperatorClient> {
    use alloy::primitives::Address;
    use std::str::FromStr;

    let contract_address = Address::from_str(&config.contract_node_staking)
        .with_context(|| format!("invalid contract address: {}", config.contract_node_staking))?;

    let cfg = operator::OperatorConfig {
        rpc_url: config.chain_rpc_url.clone(),
        private_key: config.operator_private_key.clone(),
        contract_address,
        node_did: node_did.to_string(),
        heartbeat_interval: std::time::Duration::from_secs(config.heartbeat_interval_hours * 3600),
        strict_mode: config.operator_strict_mode,
    };
    Ok(operator::OperatorClient::new(cfg))
}

/// Outcome of one announce POST, richer than a bool so the announce path can
/// surface a peer's machine-readable rejection code (e.g. spent signature)
/// instead of only logging "rejected".
enum AnnounceOutcome {
    Accepted,
    Rejected {
        status: u16,
        error_code: Option<String>,
    },
}

fn classify_announce_response(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
) -> AnnounceOutcome {
    if status.is_success() {
        return AnnounceOutcome::Accepted;
    }
    AnnounceOutcome::Rejected {
        status: status.as_u16(),
        error_code: api::peers::peer_error_code(headers).map(str::to_string),
    }
}

/// One pass of the periodic expiry sweep over the durable replay ledgers.
async fn sweep_expired_ledgers(db: &Db, now: i64) {
    if let Err(e) = db.sweep_expired_proofs(now).await {
        tracing::warn!(err = %e, "failed to sweep expired iCaptcha proofs");
    }
    if let Err(e) = db.sweep_expired_signatures(now).await {
        tracing::warn!(err = %e, "failed to sweep expired spent signatures");
    }
}

/// Announce to bootstrap peers on startup, then periodically ping all known peers.
async fn gossip_task(
    state: AppState,
    bootstrap_peers: Vec<String>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    // If shutdown arrives during the initial delay, exit before announcing.
    tokio::select! {
        _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
        _ = shutdown_rx.changed() => {
            if *shutdown_rx.borrow() {
                info!("gossip: shutdown during startup delay, exiting");
                return;
            }
        }
    }

    // Announce through the shared no-redirect client; the periodic peer /ready
    // ping has its own, built the same way (`build_gossip_ping_client`). Peer URLs
    // are attacker-influenceable, so a 3xx to a private address must not be followed.
    // Do NOT fall back to reqwest::Client::new(): its default follows redirects
    // and would reintroduce the SSRF closed here (#93).
    let client = state.http_client.clone();
    let my_did = state.node_did.to_string();
    let my_url = state.config.public_url.clone().unwrap_or_default();

    // Announce ourselves to each bootstrap peer
    for peer_url in &bootstrap_peers {
        // Cooperative shutdown between peers — a slow peer shouldn't
        // block the node exiting.
        if *shutdown_rx.borrow() {
            info!("gossip: shutdown signalled during peer announce, exiting");
            return;
        }
        let path = "/api/v1/peers/announce";
        let announce_url = format!("{}{}", peer_url.trim_end_matches('/'), path);
        let body = serde_json::json!({
            "did": my_did.clone(),
            "http_url": my_url.clone(),
        });
        let body_bytes = match serde_json::to_vec(&body) {
            Ok(bytes) => bytes,
            Err(e) => {
                tracing::warn!(err = %e, "failed to serialize peer announce body");
                continue;
            }
        };
        match peer_http::send_signed_json(
            client
                .post(&announce_url)
                .timeout(std::time::Duration::from_secs(5)),
            state.node_keypair.as_ref(),
            body_bytes,
        )
        .await
        {
            Ok(resp) => match classify_announce_response(resp.status(), resp.headers()) {
                AnnounceOutcome::Accepted => {
                    if let Ok(json) = resp.json::<serde_json::Value>().await {
                        // Add them back to our peer list
                        if let (Some(their_did), Some(their_url)) = (
                            json.get("node_did").and_then(|v| v.as_str()),
                            json.get("node_url").and_then(|v| v.as_str()),
                        ) {
                            if !their_url.is_empty() {
                                // Unproven, unconditionally: their_did and
                                // their_url come straight out of the contacted
                                // peer's JSON response body, with no signature
                                // and no proof the claimed DID belongs to the
                                // peer we reached. This path therefore seeds
                                // new peers and can never repoint an existing
                                // row. The upsert's result is matched rather
                                // than discarded, because "bootstrap peer
                                // added" printed over a refused write is a
                                // denial rendering as success. Non-fatal to the
                                // loop either way.
                                match state
                                    .db
                                    .upsert_peer(
                                        their_did,
                                        their_url,
                                        db::PeerWriteAuthority::Unproven,
                                    )
                                    .await
                                {
                                    Ok(()) => {
                                        tracing::info!(did = %their_did, url = %their_url, "bootstrap peer added")
                                    }
                                    Err(e) => {
                                        tracing::warn!(did = %their_did, url = %their_url, err = %e, "bootstrap peer announce-back rejected")
                                    }
                                }
                            }
                        }
                    }
                }
                // Without this arm a refused announce produced no log line at
                // all, so a node whose peers reject it looked identical to one
                // succeeding. Same shape as the two sibling signed calls
                // (sync.rs replica registration, repos.rs peer sync notify).
                AnnounceOutcome::Rejected { status, error_code } => {
                    warn!(
                        url = %announce_url,
                        status = status,
                        error_code = error_code.as_deref().unwrap_or("none"),
                        "bootstrap peer announce rejected"
                    );
                }
            },
            Err(e) => {
                tracing::warn!(url = %announce_url, err = %e, "failed to announce to bootstrap peer")
            }
        }
    }

    // Periodic ping every 5 minutes — exit on shutdown.
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut failed_once: HashSet<String> = HashSet::new();
    let ping_client = build_gossip_ping_client().expect("failed to build gossip ping client");
    loop {
        tokio::select! {
            _ = interval.tick() => {
                let peers = match state.db.list_peers().await {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                gossip_ping_round(
                    state.db.as_ref(),
                    &ping_client,
                    &mut failed_once,
                    peers,
                    crate::api::peers::mirror_upstream_ip_permitted,
                )
                .await;
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("gossip task: shutdown signal received, exiting");
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod rate_limiter_sweep_tests {
    use crate::rate_limit::RateLimiter;
    use std::time::Duration;

    // Every per-key limiter the router mounts must be swept by the periodic
    // task, the `/ipfs` one included: a limiter left out keeps expired keys
    // until its map fills and the inline capacity sweep fires. Fails on the
    // pre-fix sweeper, which skipped `ipfs_rate_limiter`.
    #[tokio::test]
    async fn sweep_evicts_expired_keys_from_every_limiter() {
        let window = Duration::from_millis(30);
        let mut state = crate::test_support::test_state_lazy();
        state.rate_limiter = RateLimiter::new(10, window);
        state.create_ip_rate_limiter = RateLimiter::new(10, window);
        state.write_rate_limiter = RateLimiter::new(10, window);
        state.push_rate_limiter = RateLimiter::new(10, window);
        state.close_issue_rate_limiter = RateLimiter::new(10, window);
        state.sync_trigger_rate_limiter = RateLimiter::new(10, window);
        state.peer_write_rate_limiter = RateLimiter::new(10, window);
        state.federated_rate_limiter = RateLimiter::new(10, window);
        state.ipfs_rate_limiter = RateLimiter::new(10, window);
        state.ipfs_work_rate_limiter = RateLimiter::new(10, window);
        state.task_read_rate_limiter = RateLimiter::new(10, window);
        state.read_rate_limiter = RateLimiter::new(10, window);
        state.graphql_ws_rate_limiter = RateLimiter::new(10, window);
        state.hf_read_rate_limiter = RateLimiter::new(10, window);
        state.resolve_rate_limiter = RateLimiter::new(10, window);

        let limiters = |s: &crate::state::AppState| {
            [
                s.rate_limiter.clone(),
                s.create_ip_rate_limiter.clone(),
                s.write_rate_limiter.clone(),
                s.push_rate_limiter.clone(),
                s.close_issue_rate_limiter.clone(),
                s.sync_trigger_rate_limiter.clone(),
                s.peer_write_rate_limiter.clone(),
                s.federated_rate_limiter.clone(),
                s.ipfs_rate_limiter.clone(),
                s.ipfs_work_rate_limiter.clone(),
                s.task_read_rate_limiter.clone(),
                s.read_rate_limiter.clone(),
                s.graphql_ws_rate_limiter.clone(),
                s.hf_read_rate_limiter.clone(),
                s.resolve_rate_limiter.clone(),
            ]
        };
        for l in limiters(&state) {
            assert!(l.check("1.2.3.4").await);
            assert_eq!(l.tracked_keys().await, 1);
        }

        tokio::time::sleep(window * 3).await;
        state.cleanup_rate_limiters().await;

        for (i, l) in limiters(&state).into_iter().enumerate() {
            assert_eq!(l.tracked_keys().await, 0, "limiter {i} was not swept");
        }
    }
}

/// it.
fn peer_ping_db_update(failed_once: &mut HashSet<String>, did: &str, ready: bool) -> Option<bool> {
    if ready {
        failed_once.remove(did);
        Some(true)
    } else if failed_once.insert(did.to_owned()) {
        None
    } else {
        Some(false)
    }
}

/// Build the shared node HTTP client used for every outbound fan-out (sync
/// trigger, profile/repo fetches, gossip announce).
///
/// The gossip round's peer `/ready` pings do not use this client: they use one
/// built by [`build_gossip_ping_client`], with its own name lookup limit, so
/// stalled peer lookups cannot use up the slots this client shares.
///
/// No redirects: peer URLs are attacker-influenceable, so a `3xx` to a private
/// address must not be followed (SSRF guard, #78/#93). Do NOT replace with
/// `reqwest::Client::new()` — its default follows redirects. Kept as a named
/// builder so tests bind the redirect guarantee to the real client the node
/// runs, not a hand-rolled equivalent.
///
/// Two more guarantees sit next to the redirect one. Hostnames resolve through
/// the resolver policy, which refuses any answer that is empty, oversized or
/// holds a non-public address, so a name that points at loopback, a private
/// range or cloud metadata never gets a connection. And environment proxies
/// are ignored: a proxy would receive the hostname and resolve it itself,
/// which skips the policy.
fn build_http_client() -> reqwest::Result<reqwest::Client> {
    build_http_client_with(resolver_policy::ResolverPolicy::production())
}

/// `build_http_client` for the gossip round, with its own limit on name lookups.
/// A timed-out lookup keeps its slot until the system call returns, so on the
/// shared limit a batch of peers with stalled DNS would make webhooks, push
/// notifications and sync fail.
fn build_gossip_ping_client() -> reqwest::Result<reqwest::Client> {
    build_http_client_with(resolver_policy::ResolverPolicy::with_own_slots(
        GOSSIP_PING_LOOKUPS,
    ))
}

/// Name lookups all push notifications together may have open. More than one
/// push has in flight, because a stalled lookup outlives its request.
const PEER_NOTIFY_LOOKUPS: usize = 64;

/// Process-wide client for push notifications: `build_http_client` with its own
/// limit on name lookups, for the same reason as `build_gossip_ping_client`.
pub(crate) fn peer_notify_http_client() -> &'static reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| {
        build_http_client_with(resolver_policy::ResolverPolicy::with_own_slots(
            PEER_NOTIFY_LOOKUPS,
        ))
        .expect("failed to build peer notify http client")
    })
}

/// `build_http_client` over a caller-supplied resolver, so tests can inject the
/// lookup. Production code passes `ResolverPolicy::production()`.
pub(crate) fn build_http_client_with(
    resolver: resolver_policy::ResolverPolicy,
) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(OUTBOUND_HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(std::sync::Arc::new(resolver))
        .build()
}

/// Build the HTTP client for the operator's own endpoints (the Kubo API).
///
/// It has the same timeout and no-redirect settings as `build_http_client`, no
/// address policy on resolved hosts, and it keeps the system proxy settings. The
/// Kubo endpoint is documented as co-located, so its hostname may legitimately
/// resolve to a loopback or private address. Only URLs the operator configured
/// belong on this client. Never hand it a URL that a peer, a repo owner or any
/// other remote party chose; those go through `build_http_client`.
fn build_operator_http_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(OUTBOUND_HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

/// Process-wide operator client. See `build_operator_http_client`.
pub(crate) fn operator_http_client() -> &'static reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| build_operator_http_client().expect("failed to build operator http client"))
}

const OUTBOUND_HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether a request never left because every name lookup slot was taken, which
/// says nothing about the peer.
pub(crate) fn refused_for_lookup_slots(error: &reqwest::Error) -> bool {
    std::iter::successors(std::error::Error::source(error), |e| e.source()).any(|e| {
        matches!(
            e.downcast_ref::<resolver_policy::Denial>(),
            Some(resolver_policy::Denial::Busy)
        )
    })
}

/// Ping a peer's DB-aware `/ready` endpoint and report whether it answered 2xx.
///
/// A 404 falls back to `/health` for compatibility with nodes released before
/// `/ready` existed. Other readiness failures, including 503 during a database
/// outage, fail closed and must not use the liveness-only endpoint. The complete
/// `/ready`-then-`/health` probe shares one timeout budget. `None` means this node
/// could not try the peer, see [`refused_for_lookup_slots`].
///
/// Takes the client by reference so callers supply a no-redirect one from
/// `build_http_client_with`. Peer URLs are attacker-influenceable, so a `3xx` to a
/// private address must not be followed. Do NOT call this with a bare
/// `reqwest::Client::new()`: its default follows redirects and would
/// reintroduce the SSRF this guards against (#93).
async fn probe_peer_readiness(
    client: &reqwest::Client,
    http_url: &str,
    timeout: std::time::Duration,
) -> Option<bool> {
    let base_url = http_url.trim_end_matches('/');
    let result = tokio::time::timeout(timeout, async {
        let readiness = client.get(format!("{base_url}/ready")).send().await;

        match readiness {
            Ok(response) if response.status().is_success() => Some(true),
            Ok(response) if response.status() == reqwest::StatusCode::NOT_FOUND => {
                info!(
                    peer_url = %http_url,
                    "peer has no readiness endpoint; falling back to legacy health probe"
                );
                match client.get(format!("{base_url}/health")).send().await {
                    Ok(response) if response.status().is_success() => Some(true),
                    Ok(response) => {
                        warn!(
                            peer_url = %http_url,
                            status = %response.status(),
                            "legacy peer health probe reported unhealthy"
                        );
                        Some(false)
                    }
                    Err(error) if refused_for_lookup_slots(&error) => None,
                    Err(error) => {
                        warn!(
                            peer_url = %http_url,
                            err = %error,
                            "legacy peer health probe failed"
                        );
                        Some(false)
                    }
                }
            }
            Ok(response) => {
                warn!(
                    peer_url = %http_url,
                    status = %response.status(),
                    "peer readiness probe reported unready"
                );
                Some(false)
            }
            Err(error) if refused_for_lookup_slots(&error) => None,
            Err(error) => {
                warn!(
                    peer_url = %http_url,
                    err = %error,
                    "peer readiness probe failed"
                );
                Some(false)
            }
        }
    })
    .await;

    match result {
        Ok(ready) => ready,
        Err(_) => {
            warn!(
                peer_url = %http_url,
                timeout_ms = timeout.as_millis(),
                "peer readiness probe timed out"
            );
            Some(false)
        }
    }
}

// reqwest dials an IP-literal host without calling the resolver, so the
// resolver policy never sees it. Classify literals here; hostnames pass on to
// the policy. An unparseable URL is refused too.
fn peer_url_literal_permitted(http_url: &str, permit: fn(std::net::IpAddr) -> bool) -> bool {
    let Ok(parsed) = url::Url::parse(http_url) else {
        return false;
    };
    match parsed.host() {
        Some(url::Host::Ipv4(v4)) => permit(std::net::IpAddr::V4(v4)),
        Some(url::Host::Ipv6(v6)) => permit(std::net::IpAddr::V6(v6)),
        Some(url::Host::Domain(_)) => true,
        None => false,
    }
}

/// How many peers one gossip round probes at a time.
const GOSSIP_PING_CONCURRENCY: usize = 16;

/// Name lookups the gossip round may have open. More than it probes at once,
/// because a stalled lookup outlives its probe.
const GOSSIP_PING_LOOKUPS: usize = 4 * GOSSIP_PING_CONCURRENCY;

/// How long an outbound call waits before it asks again for a lookup slot.
pub(crate) const LOOKUP_SLOT_RETRY: std::time::Duration = std::time::Duration::from_millis(500);

/// How long into a round a peer probe may keep retrying for a busy lookup slot.
/// A system lookup that is stuck holds its slot past the resolver deadline, so
/// without a bound a round could wait forever, holding up the next tick and
/// shutdown polling in `gossip_task`. Peers left by the bound keep their row
/// and are tried again next round.
const GOSSIP_PING_SLOT_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

async fn gossip_ping_round(
    db: &Db,
    client: &reqwest::Client,
    failed_once: &mut HashSet<String>,
    peers: Vec<db::PeerRecord>,
    permit: fn(std::net::IpAddr) -> bool,
) {
    gossip_ping_round_with_slot_wait(
        db,
        client,
        failed_once,
        peers,
        permit,
        GOSSIP_PING_SLOT_WAIT,
    )
    .await;
}

async fn gossip_ping_round_with_slot_wait(
    db: &Db,
    client: &reqwest::Client,
    failed_once: &mut HashSet<String>,
    peers: Vec<db::PeerRecord>,
    permit: fn(std::net::IpAddr) -> bool,
    slot_wait: std::time::Duration,
) {
    {
        let current_dids: HashSet<&str> = peers.iter().map(|peer| peer.did.as_str()).collect();
        failed_once.retain(|did| current_dids.contains(did.as_str()));
    }
    let slot_deadline = tokio::time::Instant::now() + slot_wait;
    let skipped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // One result is recorded at a time, so a round holds at most one database
    // connection however many probes finish together.
    let failed_once = &tokio::sync::Mutex::new(failed_once);
    stream::iter(peers)
        .for_each_concurrent(GOSSIP_PING_CONCURRENCY, |peer| {
            let skipped = Arc::clone(&skipped);
            async move {
                // A refused URL counts as a failed probe, like a connection error.
                let ok = if peer_url_literal_permitted(&peer.http_url, permit) {
                    // Wait for a lookup slot rather than skip the peer: skipping is
                    // instant, so a few stalled names would cost everyone after them
                    // their probe. Slots free up as the system calls return, up to
                    // the round's wait bound.
                    loop {
                        let probe =
                            probe_peer_readiness(client, &peer.http_url, OUTBOUND_HTTP_TIMEOUT);
                        if let Some(ok) = probe.await {
                            break ok;
                        }
                        let now = tokio::time::Instant::now();
                        if now >= slot_deadline {
                            // A busy slot says nothing about the peer, so leave its
                            // row untouched for the next round.
                            skipped.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        tokio::time::sleep(LOOKUP_SLOT_RETRY.min(slot_deadline - now)).await;
                    }
                } else {
                    warn!(did = %peer.did, "peer url refused by address policy; not pinging");
                    false
                };
                let mut failed_once = failed_once.lock().await;
                match peer_ping_db_update(&mut failed_once, &peer.did, ok) {
                    Some(reachable) => {
                        if let Err(error) = db.mark_peer_ping(&peer.did, reachable).await {
                            warn!(did = %peer.did, err = %error, "failed to persist peer readiness");
                        }
                    }
                    None => warn!(
                        did = %peer.did,
                        "peer readiness probe failed once; preserving previous federation status"
                    ),
                }
            }
        })
        .await;
    let skipped = skipped.load(Ordering::SeqCst);
    if skipped > 0 {
        warn!(
            skipped,
            "gossip lookup slots stayed busy; left peers for the next round"
        );
    }
}

#[cfg(test)]
mod ledger_sweep_tests {
    use super::sweep_expired_ledgers;
    use crate::db::{ConsumeSignature, Db};
    use sqlx::PgPool;
    use std::sync::LazyLock;

    // The ledger's CHECK requires a 64-char sig_hash.
    static OLD_SIG: LazyLock<String> = LazyLock::new(|| "a".repeat(64));
    static FRESH_SIG: LazyLock<String> = LazyLock::new(|| "b".repeat(64));

    // The periodic task must age out BOTH replay ledgers. The spent-signature
    // ledger shipped with a sweep function nothing in production called, so its
    // table grew with every signed write and never shrank.
    #[sqlx::test]
    async fn periodic_sweep_ages_out_both_replay_ledgers(pool: PgPool) {
        let db = Db::for_testing(pool);
        db.run_migrations().await.unwrap();

        db.consume_proof_jti("old-proof", 100).await.unwrap();
        db.consume_proof_jti("fresh-proof", 500).await.unwrap();
        for (hash, exp) in [(OLD_SIG.as_str(), 100i64), (FRESH_SIG.as_str(), 500)] {
            assert_eq!(
                db.consume_signature(hash, "did:key:zAlice", 0, exp)
                    .await
                    .unwrap(),
                ConsumeSignature::Inserted
            );
        }

        sweep_expired_ledgers(&db, 200).await;

        assert!(
            db.consume_proof_jti("old-proof", 600).await.unwrap(),
            "an expired proof row must have been swept (free to insert again)"
        );
        assert!(
            !db.consume_proof_jti("fresh-proof", 600).await.unwrap(),
            "an unexpired proof row must survive the sweep"
        );
        assert_eq!(
            db.consume_signature(&OLD_SIG, "did:key:zAlice", 200, 530)
                .await
                .unwrap(),
            ConsumeSignature::Inserted,
            "an expired signature row must have been swept"
        );
        assert_eq!(
            db.consume_signature(&FRESH_SIG, "did:key:zAlice", 200, 530)
                .await
                .unwrap(),
            ConsumeSignature::Replayed,
            "an unexpired signature row must survive the sweep"
        );
    }
}

#[cfg(test)]
mod rate_limit_env_tests {
    use super::resolve_rate_limit;

    #[test]
    fn absent_uses_default_without_warning() {
        assert_eq!(resolve_rate_limit(None, 600), (600, false));
    }

    #[test]
    fn empty_or_whitespace_uses_default_without_warning() {
        assert_eq!(resolve_rate_limit(Some(""), 600), (600, false));
        assert_eq!(resolve_rate_limit(Some("   "), 600), (600, false));
    }

    #[test]
    fn valid_value_parses() {
        assert_eq!(resolve_rate_limit(Some("50"), 600), (50, false));
        assert_eq!(resolve_rate_limit(Some(" 50 "), 600), (50, false));
        // 0 is a VALID value (disables the brake); the ==0 warning is handled
        // separately at the call site. It must NOT be flagged invalid here.
        assert_eq!(resolve_rate_limit(Some("0"), 600), (0, false));
    }

    #[test]
    fn present_but_unparseable_defaults_and_flags_invalid() {
        // The L8 case: a fat-fingered stricter cap ("5O", letter O) must default
        // AND be flagged so the caller warns, not silently disable the brake.
        assert_eq!(resolve_rate_limit(Some("5O"), 600), (600, true));
        assert_eq!(resolve_rate_limit(Some("abc"), 600), (600, true));
        assert_eq!(resolve_rate_limit(Some("-1"), 600), (600, true));
    }
}

#[cfg(test)]
mod gossip_ssrf_tests {
    use super::{
        gossip_ping_round, peer_ping_db_update, peer_url_literal_permitted, probe_peer_readiness,
        GOSSIP_PING_CONCURRENCY,
    };
    use axum::{http::StatusCode, routing::get, Router};
    use sqlx::PgPool;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    // Build the client exactly as production does (super::build_http_client) so
    // these tests bind the redirect guarantee to the real shared client the
    // node runs. A regression that makes build_http_client follow redirects
    // fails ping_peer_readiness_does_not_follow_redirect.
    fn production_http_client() -> reqwest::Client {
        super::build_http_client().expect("failed to build production http client")
    }

    async fn ping_peer_readiness(client: &reqwest::Client, http_url: &str) -> bool {
        probe_peer_readiness(client, http_url, super::OUTBOUND_HTTP_TIMEOUT)
            .await
            .expect("a literal address needs no lookup slot")
    }

    // Lets tests that use a loopback mock exercise the round itself.
    fn permit_all(_: std::net::IpAddr) -> bool {
        true
    }

    #[sqlx::test]
    async fn peer_authority_binds_bootstrap_announce(pool: PgPool) {
        let mut server = mockito::Server::new_async().await;
        let announce = server
            .mock("POST", "/api/v1/peers/announce")
            .match_header(
                "signature-input",
                mockito::Matcher::Regex(r#""@authority""#.to_owned()),
            )
            .with_status(200)
            .with_body(r#"{"node_did":"did:key:zPeer","node_url":"https://peer.example"}"#)
            .create_async()
            .await;
        let mut state = crate::test_support::test_state(pool).await;
        state.http_client = Arc::new(reqwest::Client::new());
        let (shutdown, receiver) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(super::gossip_task(state, vec![server.url()], receiver));

        tokio::time::timeout(Duration::from_secs(10), async {
            while !announce.matched_async().await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .ok();
        shutdown.send(true).unwrap();
        task.await.unwrap();
        announce.assert_async().await;
    }

    #[test]
    fn peer_ping_requires_two_failures_before_marking_unreachable() {
        let mut failed_once = HashSet::new();
        let did = "did:key:z6MkPeer";

        assert_eq!(
            peer_ping_db_update(&mut failed_once, did, false),
            None,
            "one transient failure must preserve the persisted federation gate"
        );
        assert_eq!(
            peer_ping_db_update(&mut failed_once, did, false),
            Some(false),
            "a sustained failure must mark the peer unreachable"
        );
        assert_eq!(
            peer_ping_db_update(&mut failed_once, did, true),
            Some(true),
            "a success must restore reachability immediately"
        );
        assert_eq!(
            peer_ping_db_update(&mut failed_once, did, false),
            None,
            "a success must reset the consecutive-failure state"
        );
    }

    #[sqlx::test]
    async fn gossip_ping_round_requires_two_failures_before_persisting_unreachable(pool: PgPool) {
        let mut server = mockito::Server::new_async().await;
        let ready = server
            .mock("GET", "/ready")
            .with_status(503)
            .expect(2)
            .create_async()
            .await;
        let state = crate::test_support::test_state(pool.clone()).await;
        let did = "did:key:z6MkGossipHysteresis";
        let now = chrono::Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO peers (did, http_url, last_seen, last_ping_ok, announced_at)
             VALUES ($1, $2, $3, TRUE, $3)",
        )
        .bind(did)
        .bind(server.url())
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();

        let mut failed_once = HashSet::from(["did:key:z6MkRemovedPeer".to_owned()]);
        gossip_ping_round(
            state.db.as_ref(),
            &production_http_client(),
            &mut failed_once,
            state.db.list_peers().await.unwrap(),
            permit_all,
        )
        .await;
        assert!(
            !failed_once.contains("did:key:z6MkRemovedPeer"),
            "failure tracking must prune peers outside the current snapshot"
        );
        assert!(
            failed_once.contains(did),
            "the first failed sample must be retained for the next round"
        );
        assert!(
            state
                .db
                .list_peers()
                .await
                .unwrap()
                .into_iter()
                .find(|peer| peer.did == did)
                .unwrap()
                .last_ping_ok,
            "one transient failure must preserve the persisted federation gate"
        );

        gossip_ping_round(
            state.db.as_ref(),
            &production_http_client(),
            &mut failed_once,
            state.db.list_peers().await.unwrap(),
            permit_all,
        )
        .await;
        assert!(
            !state
                .db
                .list_peers()
                .await
                .unwrap()
                .into_iter()
                .find(|peer| peer.did == did)
                .unwrap()
                .last_ping_ok,
            "two consecutive failed rounds must persist the peer as unreachable"
        );
        ready.assert_async().await;
    }

    async fn seed_gossip_peer(pool: &PgPool, did: &str, url: &str) {
        sqlx::query(
            "INSERT INTO peers (did, http_url, last_seen, last_ping_ok, announced_at)
             VALUES ($1, $2, $3, FALSE, $3)",
        )
        .bind(did)
        .bind(url)
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(pool)
        .await
        .unwrap();
    }

    // Most peers of a live node are dead, and each can cost the whole probe
    // timeout. The mock answers nobody until a full batch is connected, so a
    // round that waits for one peer before the next never finishes. Odd peers
    // answer 503, so a result credited to the wrong peer shows up too.
    #[sqlx::test]
    async fn gossip_ping_round_probes_a_bounded_batch_at_once(pool: PgPool) {
        const PEERS: usize = GOSSIP_PING_CONCURRENCY + 8;
        let state = crate::test_support::test_state(pool.clone()).await;
        let started = Arc::new(AtomicUsize::new(0));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let app = Router::new().route(
            "/{peer}/ready",
            get({
                let (started, in_flight, peak) = (started, in_flight, peak.clone());
                move |axum::extract::Path(peer): axum::extract::Path<usize>| async move {
                    started.fetch_add(1, Ordering::SeqCst);
                    let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    while started.load(Ordering::SeqCst) < GOSSIP_PING_CONCURRENCY {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    // Long enough for a round with no limit to connect the rest.
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    if peer % 2 == 0 {
                        StatusCode::OK
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let did = |peer: usize| format!("did:key:z6MkGossipBatch{peer:03}");
        for peer in 0..PEERS {
            seed_gossip_peer(&pool, &did(peer), &format!("http://{addr}/{peer}")).await;
        }

        let mut failed_once = HashSet::new();
        tokio::time::timeout(
            Duration::from_secs(9),
            gossip_ping_round(
                state.db.as_ref(),
                &production_http_client(),
                &mut failed_once,
                state.db.list_peers().await.unwrap(),
                permit_all,
            ),
        )
        .await
        .expect("the round must not wait for one peer before probing the next");

        assert_eq!(peak.load(Ordering::SeqCst), GOSSIP_PING_CONCURRENCY);
        let odd: HashSet<String> = (1..PEERS).step_by(2).map(did).collect();
        assert_eq!(failed_once, odd, "each failure belongs to its own peer");
        for peer in state.db.list_peers().await.unwrap() {
            assert_eq!(
                peer.last_ping_ok,
                !odd.contains(&peer.did),
                "wrong result stored for {}",
                peer.did
            );
        }
    }

    // With no lookup slot free the peer has not been tried, so the round must
    // neither count a failure nor move on without it.
    #[sqlx::test]
    async fn gossip_ping_round_waits_for_a_lookup_slot(pool: PgPool) {
        use crate::resolver_policy::{Denial, ResolverPolicy};
        let state = crate::test_support::test_state(pool.clone()).await;
        let did = "did:key:z6MkGossipNoSlot";
        let url = format!("http://{WITNESS_HOST}");
        seed_gossip_peer(&pool, did, &url).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let policy = ResolverPolicy::new(
            move |_| {
                let busy = counter.fetch_add(1, Ordering::SeqCst) < 2;
                Box::pin(async move {
                    Err(if busy {
                        Denial::Busy
                    } else {
                        Denial::LookupError
                    })
                })
            },
            Duration::from_secs(5),
            32,
        );
        let client = super::build_http_client_with(policy).unwrap();

        let mut failed_once = HashSet::new();
        gossip_ping_round(
            state.db.as_ref(),
            &client,
            &mut failed_once,
            state.db.list_peers().await.unwrap(),
            permit_all,
        )
        .await;

        assert_eq!(calls.load(Ordering::SeqCst), 3, "two waits, then a probe");
        assert!(failed_once.contains(did), "the real probe failed once");
    }

    // When every lookup slot stays busy, the round must still finish and leave
    // the peer's row alone: a busy slot says nothing about the peer.
    #[sqlx::test]
    async fn gossip_ping_round_leaves_a_peer_after_the_lookup_slot_wait(pool: PgPool) {
        use crate::resolver_policy::{Denial, ResolverPolicy};
        let state = crate::test_support::test_state(pool.clone()).await;
        let did = "did:key:z6MkGossipBusySlots";
        let url = format!("http://{WITNESS_HOST}");
        seed_gossip_peer(&pool, did, &url).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let policy = ResolverPolicy::new(
            move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move { Err(Denial::Busy) })
            },
            Duration::from_secs(5),
            32,
        );
        let client = super::build_http_client_with(policy).unwrap();

        let mut failed_once = HashSet::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            super::gossip_ping_round_with_slot_wait(
                state.db.as_ref(),
                &client,
                &mut failed_once,
                state.db.list_peers().await.unwrap(),
                permit_all,
                Duration::from_millis(30),
            ),
        )
        .await
        .expect("a round must not wait forever for lookup slots");

        assert!(
            calls.load(Ordering::SeqCst) >= 2,
            "the peer was retried before the wait ran out"
        );
        assert!(
            failed_once.is_empty(),
            "a busy lookup slot must not count as a failed probe"
        );
    }

    // A peer answering `/ready` with a 302 toward an internal address must not
    // be followed: the redirect target must never be requested (#93).
    #[tokio::test]
    async fn ping_peer_readiness_does_not_follow_redirect() {
        let mut server = mockito::Server::new_async().await;
        let internal = server
            .mock("GET", "/internal-metadata")
            .with_status(200)
            .expect(0)
            .create_async()
            .await;
        let _ready = server
            .mock("GET", "/ready")
            .with_status(302)
            .with_header("location", &format!("{}/internal-metadata", server.url()))
            .create_async()
            .await;

        let ok = ping_peer_readiness(&production_http_client(), &server.url()).await;

        assert!(!ok, "a 302 must not count as a healthy peer");
        // expect(0) is enforced only at assert time; this fails if the redirect
        // was followed to the internal target.
        internal.assert_async().await;
    }

    #[tokio::test]
    async fn ping_peer_readiness_reports_success_on_200() {
        let mut server = mockito::Server::new_async().await;
        let _ready = server
            .mock("GET", "/ready")
            .with_status(200)
            .create_async()
            .await;

        let ok = ping_peer_readiness(&production_http_client(), &server.url()).await;

        assert!(ok, "a 200 /ready must count as a ready peer");
    }

    #[tokio::test]
    async fn ping_peer_readiness_ignores_liveness_only_health() {
        let mut server = mockito::Server::new_async().await;
        let health = server
            .mock("GET", "/health")
            .with_status(200)
            .expect(0)
            .create_async()
            .await;
        let ready = server
            .mock("GET", "/ready")
            .with_status(503)
            .expect(1)
            .create_async()
            .await;

        let ok = ping_peer_readiness(&production_http_client(), &server.url()).await;

        assert!(!ok, "a peer with an unavailable database must not be ready");
        health.assert_async().await;
        ready.assert_async().await;
    }

    #[tokio::test]
    async fn ping_peer_readiness_falls_back_for_legacy_peer() {
        let mut server = mockito::Server::new_async().await;
        let ready = server
            .mock("GET", "/ready")
            .with_status(404)
            .expect(1)
            .create_async()
            .await;
        let health = server
            .mock("GET", "/health")
            .with_status(200)
            .expect(1)
            .create_async()
            .await;

        let ok = ping_peer_readiness(&production_http_client(), &server.url()).await;

        assert!(
            ok,
            "a legacy peer with a healthy /health must remain reachable"
        );
        ready.assert_async().await;
        health.assert_async().await;
    }

    #[tokio::test]
    async fn ping_peer_readiness_legacy_fallback_shares_deadline() {
        let health_requests = Arc::new(AtomicUsize::new(0));
        let health_requests_for_route = Arc::clone(&health_requests);
        let app = Router::new()
            .route(
                "/ready",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    StatusCode::NOT_FOUND
                }),
            )
            .route(
                "/health",
                get(move || {
                    let health_requests = Arc::clone(&health_requests_for_route);
                    async move {
                        health_requests.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        StatusCode::OK
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind delayed legacy peer");
        let peer_url = format!(
            "http://{}",
            listener
                .local_addr()
                .expect("delayed legacy peer has no local address")
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("delayed legacy peer failed");
        });

        let ok = probe_peer_readiness(
            &production_http_client(),
            &peer_url,
            // Each response arrives within 350 ms, but the two serial requests
            // cannot both finish within one 350 ms probe budget.
            Duration::from_millis(350),
        )
        .await;

        assert_eq!(
            ok,
            Some(false),
            "the fallback must not start a fresh timeout budget"
        );
        assert_eq!(
            health_requests.load(Ordering::Relaxed),
            1,
            "the delayed 404 should reach the legacy fallback"
        );
        server.abort();
    }

    #[tokio::test]
    async fn ping_peer_readiness_legacy_fallback_does_not_follow_redirect() {
        let mut server = mockito::Server::new_async().await;
        let internal = server
            .mock("GET", "/internal-metadata")
            .with_status(200)
            .expect(0)
            .create_async()
            .await;
        let _ready = server
            .mock("GET", "/ready")
            .with_status(404)
            .create_async()
            .await;
        let _health = server
            .mock("GET", "/health")
            .with_status(302)
            .with_header("location", &format!("{}/internal-metadata", server.url()))
            .create_async()
            .await;

        let ok = ping_peer_readiness(&production_http_client(), &server.url()).await;

        assert!(!ok, "the legacy fallback must not follow redirects");
        internal.assert_async().await;
    }

    // A transport error (nothing listening) must map to unhealthy, never a
    // spurious healthy — the .unwrap_or(false) arm.
    #[tokio::test]
    async fn ping_peer_readiness_reports_unready_on_connection_error() {
        let ok = ping_peer_readiness(&production_http_client(), "http://127.0.0.1:1").await;
        assert!(!ok, "a connection error must count as an unready peer");
    }

    // A loopback listener that counts accepted connections and answers 200, so
    // a refused request shows as a zero count and a leak shows as a hit.
    async fn counting_listener() -> (u16, Arc<AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            }
        });
        (port, accepted)
    }

    // A loopback listener on a plain std thread, for the parent arm of an
    // isolated-child test: the tokio listener above cannot be polled while
    // `run_isolated` blocks the current-thread runtime waiting on the child.
    fn std_counting_listener() -> (u16, Arc<AtomicUsize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        std::thread::spawn(move || {
            for _ in listener.incoming() {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
        (port, accepted)
    }

    // A policy client whose lookup answers `answers` for every host, plus the
    // count of lookups it was asked to make.
    fn fake_policy_client(answers: Vec<std::net::IpAddr>) -> (reqwest::Client, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let policy = crate::resolver_policy::ResolverPolicy::new(
            move |_host| {
                counter.fetch_add(1, Ordering::SeqCst);
                let answers = answers.clone();
                Box::pin(async move { Ok(answers) })
            },
            Duration::from_secs(5),
            32,
        );
        let client =
            super::build_http_client_with(policy).expect("failed to build policy http client");
        (client, calls)
    }

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    // The witness host passes the string gate, so only resolution can refuse it.
    const WITNESS_HOST: &str = "rebind.invalid";

    #[tokio::test]
    async fn shared_client_refuses_a_name_that_resolves_to_loopback() {
        let (port, accepted) = counting_listener().await;
        let url = format!("http://{WITNESS_HOST}:{port}/");
        assert!(crate::api::peers::is_public_http_url(&url));
        let (client, calls) = fake_policy_client(vec![ip("127.0.0.1")]);

        let res = client.get(&url).send().await;

        assert!(res.is_err(), "a loopback answer must be refused");
        assert_eq!(accepted.load(Ordering::SeqCst), 0);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "the policy was not asked");
    }

    #[tokio::test]
    async fn shared_client_refuses_each_non_public_answer_shape() {
        let cases: [(&str, Vec<std::net::IpAddr>); 4] = [
            ("link-local metadata", vec![ip("169.254.169.254")]),
            ("rfc1918", vec![ip("10.0.0.1")]),
            ("mapped loopback", vec![ip("::ffff:127.0.0.1")]),
            (
                "public plus loopback",
                vec![ip("93.184.216.34"), ip("127.0.0.1")],
            ),
        ];
        for (label, answers) in cases {
            let (port, accepted) = counting_listener().await;
            let url = format!("http://{WITNESS_HOST}:{port}/");
            assert!(crate::api::peers::is_public_http_url(&url));
            let (client, calls) = fake_policy_client(answers);

            let res = client.get(&url).send().await;

            assert!(res.is_err(), "{label}: the request must be refused");
            assert_eq!(accepted.load(Ordering::SeqCst), 0, "{label}: leaked");
            assert_eq!(calls.load(Ordering::SeqCst), 1, "{label}: not consulted");
        }
    }

    // Drives the real production lookup: localhost resolves from /etc/hosts
    // with no network query. Run in a child so a proxy in the runner's
    // environment cannot intercept the request.
    #[tokio::test]
    async fn production_client_refuses_localhost() {
        use crate::isolated_child::{in_child, run_isolated};
        if !in_child() {
            run_isolated(
                "gossip_ssrf_tests::production_client_refuses_localhost",
                &[],
            );
            return;
        }
        let (port, accepted) = counting_listener().await;

        let res = production_http_client()
            .get(format!("http://localhost:{port}/"))
            .send()
            .await;

        assert!(res.is_err(), "the production client must refuse localhost");
        assert_eq!(accepted.load(Ordering::SeqCst), 0);
    }

    // A configured proxy receives the target hostname and resolves it itself,
    // which bypasses the resolver policy, so the shared client must ignore
    // proxy env vars. The parent binds the decoy "proxy" listener and points
    // HTTP_PROXY/ALL_PROXY at it; the child requests an IP-literal URL on a
    // second listener, which needs no resolution. If the client honored the
    // proxy, the decoy sees a connection.
    #[tokio::test]
    async fn shared_client_ignores_env_proxy() {
        use crate::isolated_child::{in_child, run_isolated};
        if !in_child() {
            let (proxy_port, proxy_hits) = std_counting_listener();
            let proxy = format!("http://127.0.0.1:{proxy_port}");
            run_isolated(
                "gossip_ssrf_tests::shared_client_ignores_env_proxy",
                &[
                    ("HTTP_PROXY", proxy.as_str()),
                    ("ALL_PROXY", proxy.as_str()),
                ],
            );
            assert_eq!(
                proxy_hits.load(Ordering::SeqCst),
                0,
                "the client must not dial the configured proxy"
            );
            return;
        }
        let (port, accepted) = counting_listener().await;
        production_http_client()
            .get(format!("http://127.0.0.1:{port}/"))
            .send()
            .await
            .expect("an IP-literal request must succeed");
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    // The announce funnel stores a hostname the string gate accepts. The ping
    // rounds must then never reach the listener it resolves to.
    #[sqlx::test]
    async fn gossip_ping_round_never_reaches_a_name_that_resolves_to_loopback(pool: PgPool) {
        let (port, accepted) = counting_listener().await;
        let state = crate::test_support::test_state(pool.clone()).await;
        let did = "did:key:z6Mkrmsd28nDTPBjk55EJCSjtJLVJDZffyczjBEHvywhutM4";
        let url = format!("http://{WITNESS_HOST}:{port}");
        state
            .db
            .upsert_peer(did, &url, crate::db::PeerWriteAuthority::Unproven)
            .await
            .expect("the string gate accepts the witness host");
        // Start reachable so the final false is a change the rounds caused.
        state.db.mark_peer_ping(did, true).await.unwrap();
        let (client, calls) = fake_policy_client(vec![ip("127.0.0.1")]);

        let mut failed_once = HashSet::new();
        for _ in 0..2 {
            gossip_ping_round(
                state.db.as_ref(),
                &client,
                &mut failed_once,
                state.db.list_peers().await.unwrap(),
                crate::api::peers::mirror_upstream_ip_permitted,
            )
            .await;
        }

        assert_eq!(accepted.load(Ordering::SeqCst), 0);
        assert!(calls.load(Ordering::SeqCst) >= 2);
        let peer = state
            .db
            .list_peers()
            .await
            .unwrap()
            .into_iter()
            .find(|p| p.did == did)
            .unwrap();
        assert!(!peer.last_ping_ok, "a refused peer must end up unreachable");
    }

    // A pre-gate row can hold an IP literal, which reqwest dials without the
    // resolver. The round must refuse it before any request is sent.
    #[sqlx::test]
    async fn gossip_ping_round_never_dials_a_refused_ip_literal(pool: PgPool) {
        let (port, accepted) = counting_listener().await;
        let state = crate::test_support::test_state(pool.clone()).await;
        let did = "did:key:z6MkGossipLiteralRefused";
        let now = chrono::Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO peers (did, http_url, last_seen, last_ping_ok, announced_at)
             VALUES ($1, $2, $3, TRUE, $3)",
        )
        .bind(did)
        .bind(format!("http://127.0.0.1:{port}"))
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();

        let mut failed_once = HashSet::new();
        for _ in 0..2 {
            gossip_ping_round(
                state.db.as_ref(),
                &production_http_client(),
                &mut failed_once,
                state.db.list_peers().await.unwrap(),
                crate::api::peers::mirror_upstream_ip_permitted,
            )
            .await;
        }

        assert_eq!(accepted.load(Ordering::SeqCst), 0);
        let peer = state
            .db
            .list_peers()
            .await
            .unwrap()
            .into_iter()
            .find(|p| p.did == did)
            .unwrap();
        assert!(
            !peer.last_ping_ok,
            "a refused literal must end up unreachable"
        );
    }

    #[test]
    fn peer_url_literal_classifier_refuses_non_public_literals() {
        let permit = crate::api::peers::mirror_upstream_ip_permitted;
        for url in [
            "http://127.0.0.1:8080",
            "http://10.0.0.1",
            "http://203.0.113.10",
            "http://[::1]:8080",
            "http://[fd00::1]",
            "http://[::ffff:127.0.0.1]",
            "not a url",
        ] {
            assert!(
                !peer_url_literal_permitted(url, permit),
                "{url} must be refused"
            );
        }
        for url in [
            "http://8.8.8.8",
            "http://[2606:4700::1111]",
            "https://peer.example.com",
        ] {
            assert!(peer_url_literal_permitted(url, permit), "{url} must pass");
        }
    }
}

/// Test helper for tests that must not see the runner's proxy environment.
///
/// Environment variables are shared by every test thread in the process, so a
/// test cannot clear them in place. `run_isolated` instead re-runs the current
/// test binary as a child process, filtered to one test by exact name, with all
/// eight proxy variables removed and a marker set. The test body calls
/// `in_child()` and runs its real assertions only when it is true; in the parent
/// it calls `run_isolated` and returns.
#[cfg(test)]
pub(crate) mod isolated_child {
    const MARKER: &str = "TWIGPINE_ISOLATED_CHILD";

    const PROXY_VARS: [&str; 8] = [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ];

    /// True inside the child process started by `run_isolated`.
    pub(crate) fn in_child() -> bool {
        std::env::var_os(MARKER).is_some()
    }

    /// Re-run `test_name` (the full path as `cargo test` lists it, for example
    /// `some_tests::some_test`) in a child process with no proxy variables, then
    /// set `extra_env` on top. Panics unless the child exits with success and
    /// reports that exactly one test ran, so a misspelled name cannot pass by
    /// matching nothing.
    pub(crate) fn run_isolated(test_name: &str, extra_env: &[(&str, &str)]) {
        let exe = std::env::current_exe().expect("current test binary path");
        let mut cmd = std::process::Command::new(exe);
        cmd.args([test_name, "--exact", "--nocapture", "--test-threads=1"]);
        for var in PROXY_VARS {
            cmd.env_remove(var);
        }
        cmd.env(MARKER, "1");
        for (key, value) in extra_env {
            cmd.env(key, value);
        }
        let out = cmd
            .output()
            .expect("failed to start the child test process");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "child test {test_name} failed with {:?}\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
            out.status
        );
        assert!(
            stdout.contains("1 passed"),
            "child test {test_name} did not run exactly one test\n--- stdout ---\n{stdout}"
        );
    }
}

#[cfg(test)]
mod operator_client_tests {
    use super::isolated_child::{in_child, run_isolated};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // The operator's Kubo endpoint is documented as co-located, so a hostname
    // that resolves to loopback must stay reachable through this client.
    #[tokio::test]
    async fn operator_client_reaches_a_hostname_that_resolves_to_loopback() {
        if !in_child() {
            run_isolated(
                "operator_client_tests::operator_client_reaches_a_hostname_that_resolves_to_loopback",
                &[],
            );
            return;
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            }
        });

        let resp = super::operator_http_client()
            .get(format!("http://localhost:{port}/"))
            .send()
            .await
            .expect("the operator client must reach a loopback hostname");
        assert_eq!(resp.status(), 200);
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn operator_client_does_not_follow_a_redirect() {
        if !in_child() {
            run_isolated(
                "operator_client_tests::operator_client_does_not_follow_a_redirect",
                &[],
            );
            return;
        }
        let mut server = mockito::Server::new_async().await;
        let target = server
            .mock("GET", "/landed")
            .with_status(200)
            .expect(0)
            .create_async()
            .await;
        let redirect = server
            .mock("GET", "/start")
            .with_status(302)
            .with_header("location", &format!("{}/landed", server.url()))
            .expect(1)
            .create_async()
            .await;

        let resp = super::operator_http_client()
            .get(format!("{}/start", server.url()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 302);
        redirect.assert_async().await;
        target.assert_async().await;
    }
}

#[cfg(test)]
mod degraded_lifecycle_tests {
    use super::{
        build_degraded_router, connect_db_with_retry, database_retry_delay_secs,
        is_likely_permanent_db_error, record_db_startup_failure, run_degraded_server,
        DbStartupStatus, DB_SCHEMA_CONFLICT_CODE, DB_SCHEMA_CONFLICT_MESSAGE,
    };
    use crate::config::Config;
    use crate::db::MigrationVersionCollision;
    use crate::error::{DB_UNAVAILABLE_CODE, DB_UNAVAILABLE_MESSAGE};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use clap::Parser;
    use serde_json::Value;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::net::TcpListener;
    use tokio::sync::{oneshot, watch};
    use tower::ServiceExt;

    fn test_config(database_url: String) -> Config {
        let mut cfg = Config::parse_from(["twigpine-node"]);
        cfg.database_url = database_url;
        cfg
    }

    async fn read_json(resp: axum::response::Response) -> Value {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        serde_json::from_slice(&bytes).expect("json body")
    }

    #[test]
    fn database_retry_delay_doubles_clamps_never_busy_spins_and_never_overflows() {
        assert_eq!(database_retry_delay_secs(5, 60, 1), 5);
        assert_eq!(database_retry_delay_secs(5, 60, 2), 10);
        assert_eq!(database_retry_delay_secs(5, 60, 3), 20);
        assert_eq!(database_retry_delay_secs(5, 60, 4), 40);
        assert_eq!(database_retry_delay_secs(5, 60, 5), 60);
        assert_eq!(database_retry_delay_secs(5, 60, 6), 60);

        // Zero attempts stays at initial delay.
        assert_eq!(database_retry_delay_secs(5, 60, 0), 5);

        // Zero inputs never produce a 0s busy-spin.
        assert!(database_retry_delay_secs(0, 60, 1) >= 1);
        assert!(database_retry_delay_secs(0, 0, 1) >= 1);
        assert!(database_retry_delay_secs(5, 0, 1) >= 1);

        // Clamps when initial exceeds max.
        assert_eq!(database_retry_delay_secs(100, 10, 1), 10);

        // High attempt counts and u64::MAX never overflow.
        for attempts in [63_u64, 64, 65, 1000, u64::MAX] {
            let delay = database_retry_delay_secs(5, 60, attempts);
            assert!(delay >= 1);
            assert_eq!(delay, 60);
        }
        assert_eq!(database_retry_delay_secs(u64::MAX, 60, u64::MAX), 60);
        assert_eq!(
            database_retry_delay_secs(u64::MAX, u64::MAX, u64::MAX),
            u64::MAX
        );
    }

    #[test]
    fn permanent_db_error_classification_and_schema_conflict_latch() {
        let status = DbStartupStatus::default();

        let transient_pool = anyhow::Error::from(sqlx::Error::PoolTimedOut).context("connect");
        let fault = record_db_startup_failure(&transient_pool, &status);
        assert!(!fault.permanent);
        assert!(!fault.schema_conflict);
        assert!(!status.schema_conflict());

        let transient_io = anyhow::Error::from(sqlx::Error::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused",
        )));
        assert!(!is_likely_permanent_db_error(&transient_io));

        let plain = anyhow::anyhow!("connect timed out");
        assert!(!is_likely_permanent_db_error(&plain));

        let bad_cfg = anyhow::Error::from(sqlx::Error::Configuration("bad url".into()))
            .context("connecting to postgres");
        let fault = record_db_startup_failure(&bad_cfg, &status);
        assert!(fault.permanent);
        assert!(!fault.schema_conflict);
        assert!(!status.schema_conflict());

        let collision = anyhow::Error::new(MigrationVersionCollision {
            version: 42,
            recorded_name: "042_old".into(),
            build_name: "042_new",
        })
        .context("running migrations");
        let fault = record_db_startup_failure(&collision, &status);
        assert!(fault.permanent);
        assert!(fault.schema_conflict);
        assert!(status.schema_conflict());
    }

    #[tokio::test]
    async fn connect_db_with_retry_returns_none_immediately_when_shutdown_already_set() {
        let config = test_config("postgres://not-a-valid-url".into());
        let db_startup = Arc::new(DbStartupStatus::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(true);
        let _keep_tx = shutdown_tx;

        let started = Instant::now();
        let result = connect_db_with_retry(&config, Arc::clone(&db_startup), shutdown_rx).await;
        assert!(result.is_none());
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(db_startup.attempts.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn connect_db_with_retry_returns_none_promptly_on_shutdown_during_backoff() {
        let mut config = test_config("not-a-postgres-url".into());
        config.db_retry_initial_secs = 60;
        config.db_retry_max_secs = 60;
        config.db_acquire_timeout_secs = 5;
        config.db_connect_timeout_secs = 5;

        let db_startup = Arc::new(DbStartupStatus::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = tokio::spawn({
            let db_startup = Arc::clone(&db_startup);
            async move { connect_db_with_retry(&config, db_startup, shutdown_rx).await }
        });

        tokio::time::timeout(Duration::from_secs(2), async {
            while db_startup.next_retry_secs.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("first attempt should fail fast and enter backoff");

        assert_eq!(db_startup.attempts.load(Ordering::Relaxed), 1);
        assert_eq!(db_startup.next_retry_secs.load(Ordering::Relaxed), 60);

        let started = Instant::now();
        shutdown_tx.send(true).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("shutdown during backoff must return promptly")
            .expect("retry task did not panic");
        assert!(result.is_none());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn connect_db_with_retry_returns_none_promptly_on_shutdown_during_stalled_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (accepted_tx, accepted_rx) = oneshot::channel();
        let hold_server = tokio::spawn(async move {
            if let Ok((_socket, _)) = listener.accept().await {
                let _ = accepted_tx.send(());
                // Hold the TCP socket open without sending a Postgres handshake.
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        });

        let mut config = test_config(format!(
            "postgres://postgres:postgres@127.0.0.1:{port}/gitlawb_test?sslmode=disable"
        ));
        config.db_acquire_timeout_secs = 30;
        config.db_connect_timeout_secs = 30;
        config.db_retry_initial_secs = 30;
        config.db_retry_max_secs = 30;

        let db_startup = Arc::new(DbStartupStatus::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = tokio::spawn({
            let db_startup = Arc::clone(&db_startup);
            async move { connect_db_with_retry(&config, db_startup, shutdown_rx).await }
        });

        tokio::time::timeout(Duration::from_secs(2), accepted_rx)
            .await
            .expect("connect attempt should reach the stalled listener")
            .expect("listener signaled accept");

        let started = Instant::now();
        shutdown_tx.send(true).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("shutdown during stalled connect must return promptly, not wait 30s")
            .expect("retry task did not panic");
        hold_server.abort();
        assert!(result.is_none());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn connect_db_with_retry_ignores_false_shutdown_update_during_backoff() {
        let mut config = test_config("not-a-postgres-url".into());
        config.db_retry_initial_secs = 30;
        config.db_retry_max_secs = 30;

        let db_startup = Arc::new(DbStartupStatus::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = tokio::spawn({
            let db_startup = Arc::clone(&db_startup);
            async move { connect_db_with_retry(&config, db_startup, shutdown_rx).await }
        });

        tokio::time::timeout(Duration::from_secs(2), async {
            while db_startup.next_retry_secs.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("first attempt should fail fast and enter backoff");

        shutdown_tx.send(false).unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            db_startup.attempts.load(Ordering::Relaxed),
            1,
            "a false watch update must not break out of backoff sleep early"
        );

        shutdown_tx.send(true).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("shutdown must end retry loop")
            .expect("retry task did not panic");
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn connect_db_with_retry_keeps_retrying_during_persistent_outage() {
        let unused_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = unused_listener.local_addr().unwrap().port();
        drop(unused_listener);

        let mut config = test_config(format!(
            "postgres://postgres:postgres@127.0.0.1:{closed_port}/gitlawb_test?sslmode=disable"
        ));
        config.db_retry_initial_secs = 1;
        config.db_retry_max_secs = 2;
        config.db_acquire_timeout_secs = 1;
        config.db_connect_timeout_secs = 2;

        let db_startup = Arc::new(DbStartupStatus::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = tokio::spawn({
            let db_startup = Arc::clone(&db_startup);
            async move { connect_db_with_retry(&config, db_startup, shutdown_rx).await }
        });

        tokio::time::timeout(Duration::from_secs(6), async {
            while db_startup.attempts.load(Ordering::Relaxed) < 2 {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("retry loop should keep retrying across multiple attempts");

        assert!(
            !handle.is_finished(),
            "persistent outage must keep retrying rather than returning"
        );
        let next_retry = db_startup.next_retry_secs.load(Ordering::Relaxed);
        assert!((1..=2).contains(&next_retry));

        shutdown_tx.send(true).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("shutdown must stop persistent retry loop")
            .expect("retry task did not panic");
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn degraded_router_returns_503_for_root_health_ready_and_api_routes() {
        let db_startup = Arc::new(DbStartupStatus::default());
        db_startup.attempts.store(3, Ordering::Relaxed);
        db_startup.next_retry_secs.store(20, Ordering::Relaxed);

        let router = build_degraded_router(
            "did:key:zTestDegraded".into(),
            Arc::clone(&db_startup),
            Some("https://web.example".into()),
        );

        let root_resp = router
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(root_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let root_json = read_json(root_resp).await;
        assert_eq!(root_json["status"], "degraded");
        assert_eq!(root_json["database"], "initializing");
        assert_eq!(root_json["error"], DB_UNAVAILABLE_CODE);
        assert_eq!(root_json["message"], DB_UNAVAILABLE_MESSAGE);
        assert_eq!(root_json["db_attempts"], 3);
        assert_eq!(root_json["db_next_retry_secs"], 20);
        assert_eq!(root_json["name"], "twigpine-node");
        assert_eq!(root_json["did"], "did:key:zTestDegraded");
        assert_eq!(root_json["web_url"], "https://web.example");

        for (method, path) in [
            ("GET", "/health"),
            ("GET", "/ready"),
            ("GET", "/api/v1/repos"),
            ("POST", "/api/v1/repos"),
        ] {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "{method} {path}"
            );
            let body = read_json(resp).await;
            assert_eq!(body["status"], "degraded");
            assert_eq!(body["database"], "initializing");
            assert_eq!(body["error"], DB_UNAVAILABLE_CODE);
            assert_eq!(body["db_attempts"], 3);
            assert_eq!(body["db_next_retry_secs"], 20);
            assert!(body.get("did").is_none());
        }

        // Without web_url, the field is omitted on `/`.
        let router_no_web = build_degraded_router(
            "did:key:zTestDegraded".into(),
            Arc::clone(&db_startup),
            None,
        );
        let root_no_web = read_json(
            router_no_web
                .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
                .await
                .unwrap(),
        )
        .await;
        assert!(root_no_web.get("web_url").is_none());

        // Latching schema conflict flips the degraded payload on both `/` and fallback routes.
        db_startup.mark_schema_conflict();
        for path in ["/", "/ready", "/health"] {
            let resp = router
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
            let body = read_json(resp).await;
            assert_eq!(body["status"], "degraded");
            assert_eq!(body["database"], "schema_conflict");
            assert_eq!(body["error"], DB_SCHEMA_CONFLICT_CODE);
            assert_eq!(body["message"], DB_SCHEMA_CONFLICT_MESSAGE);
        }
    }

    #[tokio::test]
    async fn run_degraded_server_serves_503_and_hands_off_shared_socket_on_db_ready() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let full_std_listener = listener.into_std().unwrap();
        let degraded_listener =
            TcpListener::from_std(full_std_listener.try_clone().unwrap()).unwrap();

        let db_startup = Arc::new(DbStartupStatus::default());
        let (db_ready_tx, db_ready_rx) = watch::channel(false);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        let degraded_handle = tokio::spawn(run_degraded_server(
            degraded_listener,
            "did:key:zHandoff".into(),
            Arc::clone(&db_startup),
            None,
            db_ready_rx,
            shutdown_rx,
        ));

        let client = reqwest::Client::new();
        let resp = client
            .get(format!("http://{addr}/ready"))
            .send()
            .await
            .expect("degraded server should respond");
        assert_eq!(resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"], DB_UNAVAILABLE_CODE);

        db_ready_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), degraded_handle)
            .await
            .expect("degraded server must exit promptly on db_ready")
            .expect("degraded task did not panic")
            .expect("degraded server exited cleanly");

        let full_listener = TcpListener::from_std(full_std_listener).unwrap();
        let (full_stop_tx, mut full_stop_rx) = watch::channel(false);
        let full_router = Router::new().route("/ready", get(|| async { StatusCode::OK }));
        let full_handle = tokio::spawn(async move {
            axum::serve(full_listener, full_router)
                .with_graceful_shutdown(async move {
                    let _ = full_stop_rx.wait_for(|stop| *stop).await;
                })
                .await
                .unwrap();
        });

        let full_resp = client
            .get(format!("http://{addr}/ready"))
            .send()
            .await
            .expect("full server should accept on the same bound socket");
        assert_eq!(full_resp.status(), reqwest::StatusCode::OK);

        full_stop_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), full_handle)
            .await
            .expect("full server must exit promptly")
            .expect("full task did not panic");
    }

    #[tokio::test]
    async fn run_degraded_server_exits_promptly_on_shutdown() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let db_startup = Arc::new(DbStartupStatus::default());
        let (_db_ready_tx, db_ready_rx) = watch::channel(false);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let degraded_handle = tokio::spawn(run_degraded_server(
            listener,
            "did:key:zShutdown".into(),
            db_startup,
            None,
            db_ready_rx,
            shutdown_rx,
        ));

        let resp = reqwest::Client::new()
            .get(format!("http://{addr}/health"))
            .send()
            .await
            .expect("degraded server should respond");
        assert_eq!(resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), degraded_handle)
            .await
            .expect("degraded server must exit promptly on shutdown")
            .expect("degraded task did not panic")
            .expect("degraded server exited cleanly");
    }

    #[tokio::test]
    async fn init_repo_archive_fails_closed_on_storage_error() {
        use clap::Parser;

        let mut cfg = crate::config::Config::parse_from(["twigpine-node"]);
        cfg.storage_backend = "s3".to_string();
        cfg.s3_bucket.clear();
        cfg.tigris_bucket.clear();
        cfg.storage_fs_dir.clear();
        let err = crate::init_repo_archive(&cfg)
            .await
            .err()
            .expect("daemon startup archive init must fail closed on storage::build error");
        assert!(
            format!("{err:#}").contains("repo object storage failed to initialize"),
            "unexpected error: {err:#}"
        );

        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("unmounted-fs-root");
        let mut cfg = crate::config::Config::parse_from(["twigpine-node"]);
        cfg.storage_backend = "fs".to_string();
        cfg.s3_bucket.clear();
        cfg.tigris_bucket.clear();
        cfg.storage_fs_dir = missing.to_str().unwrap().to_string();
        assert!(
            crate::init_repo_archive(&cfg).await.is_err(),
            "missing fs root must fail closed in init_repo_archive"
        );
    }

    #[tokio::test]
    async fn recover_quarantined_repo_uses_pluggable_storage_and_fails_closed() {
        use clap::Parser;

        let cmd = crate::config::Command::RecoverQuarantinedRepo {
            owner_did: "did:key:z6MkRecover".to_string(),
            repo_name: "demo".to_string(),
        };

        // No storage configured -> refuses cleanly.
        let mut cfg = crate::config::Config::parse_from(["twigpine-node"]);
        cfg.storage_backend.clear();
        cfg.s3_bucket.clear();
        cfg.tigris_bucket.clear();
        cfg.storage_fs_dir.clear();
        let err = crate::run_admin_command(cmd.clone(), &cfg)
            .await
            .expect_err("recovery without configured storage must fail closed");
        assert!(
            format!("{err:#}").contains("requires configured repo object storage"),
            "unexpected error: {err:#}"
        );

        // Configured fs storage passes storage init without requiring tigris_bucket,
        // only failing afterward on the intentionally invalid database_url.
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = crate::config::Config::parse_from(["twigpine-node"]);
        cfg.storage_backend.clear();
        cfg.s3_bucket.clear();
        cfg.tigris_bucket.clear();
        cfg.storage_fs_dir = dir.path().to_str().unwrap().to_string();
        cfg.database_url = "not-a-valid-postgres-url".to_string();
        let err = crate::run_admin_command(cmd, &cfg)
            .await
            .expect_err("invalid database_url should fail after storage init");
        let msg = format!("{err:#}");
        assert!(
            !msg.contains("repo object storage") && !msg.contains("Tigris"),
            "fs storage must be accepted by recover-quarantined-repo; got: {msg}"
        );
    }
}
