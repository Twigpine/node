use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};

/// Upper bound on git, IPFS, and GraphQL WebSocket timeout settings, in seconds
/// (100 years).
///
/// The IPFS and WebSocket settings only derive an `Instant` deadline, not the
/// lease-steal multiply below, but they share the same representability ceiling.
///
/// The knob is not just stored, it is arithmetic input: the write path derives the
/// per-repo lease steal bound from it (`* 2 + 60`), and #174 routed it into
/// `build_filtered_pack` and `blob_paths`, which each build a deadline as
/// `Instant::now() + Duration::from_secs(this)`. That addition panics on overflow in
/// RELEASE as well as debug, so an unbounded `u64` here turns an operator typo into a
/// serve-path crash rather than a very long timeout. Bounding at parse time keeps every
/// derived duration in range at once, instead of hardening each site as it is found.
///
/// The ceiling is representability, NOT a policy view of a sane timeout, and that
/// distinction is what sets the number. The help text has always told operators to set
/// this very large to disable the bound, so values like `999999999` (~31 years) are
/// working production "off" settings; a tighter, tidier cap would fail those nodes at
/// boot on upgrade over a value that was never the defect. 100 years clears every such
/// setting while staying a factor of about 5.85 under the ~584-year ceiling of a
/// `u64`-nanosecond `Instant`, which is the tightest representation on any platform we
/// build for. Every value that worked before still parses; only the ones that would have
/// panicked are rejected.
pub const GIT_SERVICE_TIMEOUT_SECS_MAX: u64 = 100 * 365 * 24 * 60 * 60;

/// Most distinct `@authority` values a node accepts (public URL plus aliases).
/// The verifier tries each one, so this bounds the signature checks a single
/// request can cost.
pub const MAX_SIGNATURE_AUTHORITIES: usize = 8;

/// Optional admin subcommands. When none is given, the binary runs the node
/// daemon as before — the default (no-subcommand) startup path is unchanged.
#[derive(Subcommand, Debug, Clone)]
pub enum Command {
    /// Restore an operator-verified bare backup for a quarantined repo with no stored archive.
    RecoverQuarantinedRepo {
        owner_did: String,
        repo_name: String,
    },
    /// Dry-run (default) or, with --execute, delete empty spam-burst repos owned
    /// by the known burst DID. Never touches the hard-excluded DIDs, and verifies
    /// each repo is empty (zero git refs) per repo before selecting it.
    PurgeSpam {
        /// Actually delete the candidates. Omit for a dry-run that prints the
        /// candidate list and deletes nothing.
        #[arg(long, default_value_t = false)]
        execute: bool,
    },
}

#[derive(Parser, Debug, Clone)]
#[command(name = "twigpine-node", about = "Twigpine node daemon", version)]
pub struct Config {
    /// Admin subcommand to run instead of the node daemon. Absent = run the node.
    #[command(subcommand)]
    pub command: Option<Command>,

    /// True when `--key-path` / `TWIGPINE_KEY` was given, even with the same
    /// text as the default. A path someone wrote is taken as written; only an
    /// omitted one goes through the default-folder rule. Set by
    /// [`Config::parse_with_sources`].
    #[arg(skip)]
    pub key_path_given: bool,

    /// The same, for `--p2p-key-path` / `TWIGPINE_P2P_KEY`.
    #[arg(skip)]
    pub p2p_key_path_given: bool,

    /// Directory where bare git repositories are stored. `global` so it can
    /// follow a subcommand (e.g. `twigpine-node purge-spam --repos-dir …`).
    #[arg(
        long,
        env = "TWIGPINE_REPOS_DIR",
        default_value = "./data/repos",
        global = true
    )]
    pub repos_dir: PathBuf,

    /// PostgreSQL connection URL (Supabase or any Postgres instance). `global` so
    /// admin subcommands accept it in either position.
    #[arg(
        long,
        env = "DATABASE_URL",
        default_value = "postgresql://localhost/gitlawb",
        global = true
    )]
    pub database_url: String,

    /// Host to bind to
    #[arg(long, env = "TWIGPINE_HOST", default_value = "127.0.0.1")]
    pub host: String,

    /// Port to listen on
    #[arg(long, env = "TWIGPINE_PORT", default_value_t = 7545)]
    pub port: u16,

    /// Path to the node's Ed25519 identity PEM key
    #[arg(long, env = "TWIGPINE_KEY", default_value = DEFAULT_KEY_PATH)]
    pub key_path: String,

    /// Public URL of this node (for peer announcements)
    #[arg(long, env = "TWIGPINE_PUBLIC_URL")]
    pub public_url: Option<String>,

    /// Base URL for the web view of repos on this node (e.g. https://gitlawb.com).
    /// When set, `GET /` advertises it as `web_url` so the CLI can print a
    /// working `View:` link.  Omit for nodes that have no web front-end.
    #[arg(long, env = "TWIGPINE_WEB_URL")]
    pub web_url: Option<String>,

    /// Comma-separated list of bootstrap peer URLs to announce to on startup
    #[arg(long, env = "TWIGPINE_BOOTSTRAP_PEERS", value_delimiter = ',')]
    pub bootstrap_peers: Vec<String>,

    /// Comma-separated base URLs of the nodes this node accepts new mirrors
    /// from, for example `https://node.example.com`. The first sync of a repo
    /// records the peer that every later sync must come from, so it is refused
    /// unless the peer's announced URL is listed here, that URL answers with the
    /// peer's DID, and that node hosts the repo rather than mirroring it.
    /// Entries must be `https`. The embedded seed list adds the Twigpine-run nodes unless
    /// `TWIGPINE_BOOTSTRAP_DISABLE_SEEDS` is set. Being a bootstrap peer does not
    /// list a node here. Mirrors that already have a recorded origin are not
    /// affected.
    #[arg(long, env = "TWIGPINE_MIRROR_ORIGINS", value_delimiter = ',')]
    pub mirror_origins: Vec<String>,

    /// Require a peer write to prove its DID on any transport: RFC 9421
    /// signatures on the peer announce/sync write routes, and a payload
    /// signature on gossip ref-update events.
    /// Keep false during rolling upgrades so existing live nodes can still gossip.
    /// An unsigned gossip ref-update is a sync hint only: it queues a sync only
    /// when TWIGPINE_AUTO_SYNC is on, and it is never recorded in the ref-update
    /// feeds. HTTP /api/v1/sync/notify is separate: an unsigned notify can always
    /// queue a sync hint, without a feed row, regardless of TWIGPINE_AUTO_SYNC.
    #[arg(
        long,
        env = "TWIGPINE_REQUIRE_SIGNED_PEER_WRITES",
        default_value_t = false
    )]
    pub require_signed_peer_writes: bool,

    /// Require an RFC 9421 `nonce` of at least 16 characters on signatures
    /// that authorize a mutation. This checks length, not entropy or uniqueness.
    /// Keep false until every client signs a nonce that meets the floor. Until
    /// then, absent and short nonces fall back to the signing-string hash.
    /// Enforced on write routes only, so signed reads are never affected.
    #[arg(
        long,
        env = "TWIGPINE_REQUIRE_SIGNATURE_NONCE",
        default_value_t = false
    )]
    pub require_signature_nonce: bool,

    /// Comma-separated `http://` or `https://` URLs clients use to reach this
    /// node. Accepted alongside or instead of `TWIGPINE_PUBLIC_URL` for
    /// `@authority`. Default ports (80 for HTTP, 443 for HTTPS) are omitted.
    /// List only names that reach this node: a name another node serves lets
    /// that node's operator replay its clients' signatures here.
    #[arg(long, env = "TWIGPINE_SIGNATURE_AUTHORITIES", value_delimiter = ',')]
    pub signature_authorities: Vec<String>,

    /// Refuse, on every signed route, a signature that does not cover
    /// `@authority`. Keep false until every client and every peer node signs
    /// it: older binaries send unbound signatures, including for peer writes.
    /// This node always binds the peer writes it sends.
    #[arg(
        long,
        env = "TWIGPINE_REQUIRE_SIGNATURE_AUTHORITY",
        default_value_t = false
    )]
    pub require_signature_authority: bool,

    /// Refuse classical Ed25519 HTTP signatures. Actors must publish a keygraft
    /// log and authenticate with a quantum-resistant algorithm. Off by default
    /// while the ecosystem transitions.
    ///
    /// There is no hybrid mode: while this is on, Ed25519 is refused
    /// everywhere, and routes that persist a signed body (repo status writes
    /// and model release claims) refuse post-quantum signatures too, because
    /// the stored row could not be re-verified after a key rotation. Those two
    /// write workflows are unavailable until the historical-provenance format
    /// lands; publishing a keygraft log does not restore them.
    #[arg(long, env = "TWIGPINE_REQUIRE_PQ_AUTH", default_value_t = false)]
    pub require_pq_auth: bool,

    /// Require the authenticated pusher to be the repo owner on `git-receive-pack`.
    /// Authentication (a valid did:key signature) is not authorization on its own:
    /// any party can mint a did:key and sign as it, so with this off every signed
    /// caller may push to every repository, private ones included. On by default.
    ///
    /// Turn it off only for a rolling upgrade whose pushers are not yet the repo
    /// owner. Both `TWIGPINE_ENFORCE_OWNER_PUSH=false` and `--enforce-owner-push
    /// false` disable it, and the bare `--enforce-owner-push` form still means
    /// `true`.
    ///
    /// The value-taking action is what makes the CLI form parse at all: as a
    /// presence-only flag, `--enforce-owner-push false` is an "unexpected argument"
    /// error. The env form resolved correctly either way, so it is the CLI escape
    /// hatch this buys, not the environment one.
    #[arg(
        long,
        env = "TWIGPINE_ENFORCE_OWNER_PUSH",
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_value_t = true,
        default_missing_value = "true"
    )]
    pub enforce_owner_push: bool,

    /// URL of local IPFS/Kubo node HTTP API (e.g. http://127.0.0.1:5001)
    #[arg(long, env = "TWIGPINE_IPFS_API", default_value = "")]
    pub ipfs_api: String,

    /// Pinata JWT for IPFS warm storage. Leave empty to disable (default).
    #[arg(long, env = "TWIGPINE_PINATA_JWT", default_value = "")]
    pub pinata_jwt: String,

    /// Pinata v3 upload URL
    #[arg(
        long,
        env = "TWIGPINE_PINATA_UPLOAD_URL",
        default_value = "https://uploads.pinata.cloud/v3/files"
    )]
    pub pinata_upload_url: String,

    /// libp2p QUIC/UDP port (0 = disabled)
    #[arg(long, env = "TWIGPINE_P2P_PORT", default_value_t = if cfg!(feature = "p2p") { 7546 } else { 0 })]
    pub p2p_port: u16,

    /// Path to the persistent libp2p identity key. A value that cannot name a
    /// securable key file (a bare filename, `..` traversal, a trailing
    /// separator, the filesystem root, or a `~/` path that escapes home) is
    /// refused before the node binds. A problem with the storage itself leaves
    /// p2p off while HTTP keeps serving, logged as p2p_identity_key_load_failed.
    /// With a relative path the node verifies the working directory (ownership
    /// and write permissions) before using it. A 0755 key directory is tightened
    /// on start; rotate the key only if the directory was group/world-writable
    /// or the key was group/world-readable.
    #[arg(long, env = "TWIGPINE_P2P_KEY", default_value = DEFAULT_P2P_KEY_PATH)]
    pub p2p_key_path: String,

    /// Path to a keygraft witness key file in the `keygraft-witness` JSON
    /// format (`{"public": "ukS...", "secret_b64": "..."}`). When set, this
    /// node signs ML-DSA-65 witness receipts for accepted keygraft identity
    /// logs and serves them for pre-break anchoring. Never auto-generated:
    /// the key IS the witness identity verifiers pin, so the operator opts in
    /// explicitly and backs the file up. Startup fails if the file is missing,
    /// malformed, group/other accessible, a symlink, not ML-DSA-65, or its
    /// seed does not match the advertised public key.
    #[arg(long, env = "TWIGPINE_KEYGRAFT_WITNESS_KEY")]
    pub keygraft_witness_key: Option<PathBuf>,

    /// libp2p bootstrap multiaddrs (comma-separated)
    /// Example: /ip4/1.2.3.4/udp/7546/quic-v1/p2p/12D3KooW...
    #[arg(long, env = "TWIGPINE_P2P_BOOTSTRAP", value_delimiter = ',')]
    pub p2p_bootstrap: Vec<String>,

    /// Automatically mirror repos from peers when ref-update events arrive via Gossipsub.
    #[arg(long, env = "TWIGPINE_AUTO_SYNC", default_value_t = false)]
    pub auto_sync: bool,

    /// Periodically fetch configured INBOUND repositories from their external
    /// HTTPS upstream. Disabled by default: enabling this also requires
    /// `TWIGPINE_ENFORCE_OWNER_PUSH=true`, so an upstream-authoritative mirror
    /// cannot accept writes from arbitrary signed identities between fetches.
    #[arg(
        long,
        env = "TWIGPINE_UPSTREAM_MIRROR_ENABLED",
        default_value_t = false
    )]
    pub upstream_mirror_enabled: bool,

    /// Pause between complete upstream-mirror scans. A scan is sequential and
    /// paginated; the pause begins only after the prior scan has finished, so a
    /// slow forge cannot create overlapping worker cycles.
    #[arg(
        long,
        env = "TWIGPINE_UPSTREAM_MIRROR_INTERVAL_SECS",
        default_value_t = 300,
        value_parser = clap::value_parser!(u64).range(5..=86_400)
    )]
    pub upstream_mirror_interval_secs: u64,

    /// Maximum wall-clock time for one external `git fetch`. The child runs in
    /// its own process group and is fully reaped on timeout. The preflight
    /// URL-rewrite and local-config probes run on their own short bounds and
    /// do not consume this budget.
    #[arg(
        long,
        env = "TWIGPINE_UPSTREAM_MIRROR_FETCH_TIMEOUT_SECS",
        default_value_t = 600,
        value_parser = clap::value_parser!(u64).range(1..=GIT_SERVICE_TIMEOUT_SECS_MAX)
    )]
    pub upstream_mirror_fetch_timeout_secs: u64,

    /// Number of durable INBOUND rows read per database page. Every page is
    /// processed before the scan sleeps; this bounds query memory without
    /// permanently starving repositories beyond the first page.
    #[arg(
        long,
        env = "TWIGPINE_UPSTREAM_MIRROR_PAGE_SIZE",
        default_value_t = 100,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..=1_000)
    )]
    pub upstream_mirror_page_size: usize,
    /// Enable the periodic reconciliation sweep that re-derives pin/seal sets
    /// and fills durability gaps.  Defaults to true; set to false to disable
    /// the sweep even when a pin backend (IPFS/Pinata) is configured.
    #[arg(
        long,
        env = "TWIGPINE_RECONCILIATION_SWEEP",
        default_value_t = true,
        action = clap::ArgAction::Set
    )]
    pub reconciliation_sweep: bool,

    /// Irys URL for model-release and encrypted-manifest anchoring.
    /// Leave empty to disable. Use https://devnet.irys.xyz for free devnet.
    #[arg(long, env = "TWIGPINE_IRYS_URL", default_value = "")]
    pub irys_url: String,

    /// Full ANS-104 ref-anchor upload endpoint. Empty disables ref anchoring.
    #[arg(long, env = "TWIGPINE_BUNDLER_URL", default_value = "")]
    pub bundler_url: String,

    /// Gateway used for ref-anchor links.
    #[arg(long, env = "TWIGPINE_ARWEAVE_GATEWAY", default_value = twigpine_core::ref_anchor::DEFAULT_GATEWAY)]
    pub arweave_gateway: String,

    /// Base L2 DID registry contract address (0x...)
    #[arg(long, env = "TWIGPINE_CONTRACT_DID_REGISTRY", default_value = "")]
    pub contract_did_registry: String,

    /// Base L2 name registry contract address (0x...)
    #[arg(long, env = "TWIGPINE_CONTRACT_NAME_REGISTRY", default_value = "")]
    pub contract_name_registry: String,

    /// Base L2 RPC URL
    #[arg(
        long,
        env = "TWIGPINE_CHAIN_RPC_URL",
        default_value = if cfg!(feature = "chain") { "https://sepolia.base.org" } else { "" }
    )]
    pub chain_rpc_url: String,

    /// Base L2 node staking contract address (GitlawbNodeStaking). When set
    /// along with `operator_private_key`, the node verifies its stake on
    /// startup and posts a heartbeat on a fixed cadence.
    #[arg(long, env = "TWIGPINE_CONTRACT_NODE_STAKING", default_value = "")]
    pub contract_node_staking: String,

    /// Hex-encoded (0x-prefixed) private key for the operator wallet that
    /// posts heartbeats. Not required unless on-chain PoS is enabled.
    #[arg(long, env = "TWIGPINE_OPERATOR_PRIVATE_KEY", default_value = "")]
    pub operator_private_key: String,

    /// If true, the node refuses to start when it is not registered on-chain
    /// or is currently inactive (missed heartbeats). Use once your network is
    /// live and every operator is expected to have stake.
    #[arg(long, env = "TWIGPINE_OPERATOR_STRICT_MODE", default_value_t = false)]
    pub operator_strict_mode: bool,

    /// How often to post the operator heartbeat, in hours. Must be less than
    /// the contract's HEARTBEAT_WINDOW (24h) with headroom. Default: 20h.
    #[arg(
        long,
        env = "TWIGPINE_HEARTBEAT_INTERVAL_HOURS",
        default_value_t = 20,
        value_parser = clap::value_parser!(u64).range(1..=23)
    )]
    pub heartbeat_interval_hours: u64,

    /// Legacy alias for `TWIGPINE_S3_BUCKET` (S3/Tigris repo archive bucket).
    /// Leave both empty to disable S3 repo storage.
    #[arg(
        long,
        env = "TWIGPINE_TIGRIS_BUCKET",
        default_value = "",
        global = true
    )]
    pub tigris_bucket: String,

    /// Durable repo-archive storage backend: `s3` or `fs`.
    /// Empty auto-detects `s3` when a bucket is set, else `fs` when
    /// `TWIGPINE_STORAGE_FS_DIR` is set, else local-only.
    #[arg(
        long,
        env = "TWIGPINE_STORAGE_BACKEND",
        default_value = "",
        global = true
    )]
    pub storage_backend: String,

    /// Bucket name for the `s3` repo-archive backend. Requires an S3-compatible
    /// endpoint that enforces conditional `PutObject` (`If-Match`,
    /// `If-None-Match: *`) and conditional `DeleteObject` (`If-Match`) (e.g.,
    /// AWS S3, or Tigris / S3-compatible stores verified with the live probe;
    /// endpoints like Cloudflare R2 that ignore `If-Match` on `DeleteObject`
    /// cannot enforce guarded archive deletion fences). Takes precedence over
    /// legacy `TWIGPINE_TIGRIS_BUCKET`.
    #[arg(long, env = "TWIGPINE_S3_BUCKET", default_value = "", global = true)]
    pub s3_bucket: String,

    /// Optional S3 endpoint URL override for the `s3` repo-archive backend.
    /// Leave empty to use `AWS_ENDPOINT_URL_S3`.
    #[arg(long, env = "TWIGPINE_S3_ENDPOINT", default_value = "", global = true)]
    pub s3_endpoint: String,

    /// Use path-style S3 addressing for the `s3` repo-archive backend
    /// (required by MinIO and some S3-compatible providers).
    #[arg(
        long,
        env = "TWIGPINE_S3_FORCE_PATH_STYLE",
        default_value_t = false,
        global = true
    )]
    pub s3_force_path_style: bool,

    /// Pre-existing directory for the `fs` (local/mounted filesystem)
    /// repo-archive backend. Must already exist at startup: the node refuses
    /// to create it and fails closed, so point it at a pre-created directory
    /// inside the mounted volume and an unmounted volume stops startup instead
    /// of writing archives to local disk.
    #[arg(
        long,
        env = "TWIGPINE_STORAGE_FS_DIR",
        default_value = "",
        global = true
    )]
    pub storage_fs_dir: String,

    /// Maximum compressed Tigris repo archive size accepted on download, in bytes.
    /// Independent of the per-push pack ceiling: a repository accumulated over
    /// many pushes can be larger than any one push. Default: 2 GiB. `global` so
    /// admin subcommands accept it wherever they accept `--tigris-bucket`.
    #[arg(
        long,
        env = "TWIGPINE_MAX_TIGRIS_ARCHIVE_BYTES",
        default_value_t = crate::storage::archive::DEFAULT_MAX_ARCHIVE_BYTES,
        global = true
    )]
    pub max_tigris_archive_bytes: u64,

    /// Maximum pack body size for git-receive-pack and git-upload-pack, in bytes.
    /// Applies only to git smart-HTTP routes — all other API routes keep the 2 MB default.
    /// Default: 2 GB.  Set lower on resource-constrained nodes.
    #[arg(long, env = "TWIGPINE_MAX_PACK_BYTES", default_value_t = 2_147_483_648)]
    pub max_pack_bytes: usize,

    /// Enable open-weight model hosting: signed release manifests on public
    /// repos, with weights stored as content-addressed blocks outside git.
    /// Off by default; when off the node behaves exactly as before.
    #[arg(long, env = "TWIGPINE_MODEL_HOSTING_ENABLED", default_value_t = false)]
    pub model_hosting_enabled: bool,

    /// Per-identity storage quota for claimed model blocks, in bytes.
    /// Default: 256 GiB, enough for a 70B-class bf16 model.
    #[arg(
        long,
        env = "TWIGPINE_MODEL_QUOTA_BYTES",
        default_value_t = 274_877_906_944
    )]
    pub model_quota_bytes: u64,

    /// Total model bytes this node will hold, in bytes: claimed blocks plus
    /// blocks still sitting in open upload sessions. Default: 1 TiB.
    #[arg(
        long,
        env = "TWIGPINE_MODEL_NODE_QUOTA_BYTES",
        default_value_t = 1_099_511_627_776
    )]
    pub model_node_quota_bytes: u64,

    /// Seconds an uploaded block may sit unclaimed (referenced by no accepted
    /// release) before the sweep deletes it. Must exceed the session TTL so an
    /// in-progress upload is never swept under its publisher. Default: 86400.
    #[arg(
        long,
        env = "TWIGPINE_MODEL_UNCLAIMED_TTL_SECS",
        default_value_t = 86_400
    )]
    pub model_unclaimed_ttl_secs: u64,

    /// Base lifetime of an upload session, in seconds. The expiry slides: each
    /// accepted block renews it, so a slow upload that keeps making progress
    /// never loses its session. Default: 43200 (12 h).
    #[arg(
        long,
        env = "TWIGPINE_MODEL_SESSION_TTL_SECS",
        default_value_t = 43_200
    )]
    pub model_session_ttl_secs: u64,

    /// Cap, in bytes, on the sum of one identity's open upload sessions.
    /// Unset means "use the per-identity quota".
    #[arg(long, env = "TWIGPINE_MODEL_MAX_SESSION_BYTES")]
    pub model_max_session_bytes: Option<u64>,

    /// Directory where model content blocks are stored when the filesystem
    /// backend is in use. Sibling of the repos directory under the node data
    /// dir by default.
    #[arg(
        long,
        env = "TWIGPINE_BLOCKSTORE_DIR",
        default_value = "./data/model-blocks",
        global = true
    )]
    pub blockstore_dir: PathBuf,

    /// S3-compatible bucket for model content blocks. Empty means the
    /// filesystem backend at TWIGPINE_BLOCKSTORE_DIR. Uses the same endpoint
    /// and credential environment the Tigris bucket uses
    /// (AWS_ENDPOINT_URL_S3, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY), so a
    /// node already backed by Tigris needs only a bucket name here.
    #[arg(
        long,
        env = "TWIGPINE_BLOCKSTORE_S3_BUCKET",
        default_value = "",
        global = true
    )]
    pub blockstore_s3_bucket: String,

    /// Per-client-IP rate limit for `POST /api/v1/sync/trigger`, in requests per
    /// hour. `/sync/trigger` requires a signature and drives an O(peers) outbound
    /// fan-out per call, so it gets a tight bucket. `0` disables. Default: 60.
    #[arg(long, env = "TWIGPINE_SYNC_TRIGGER_RATE_LIMIT", default_value_t = 60)]
    pub sync_trigger_rate_limit: usize,

    /// Per-client-IP rate limit for the peer-write routes (`/peers/announce`,
    /// `/sync/notify`), in requests per hour. These accept unsigned requests from
    /// known peers and run at higher frequency, so the bucket is generous. Keeping
    /// it separate from the trigger bucket stops an unsigned notify flood from
    /// draining the signed trigger caller's quota. `0` disables. Default: 600.
    #[arg(long, env = "TWIGPINE_PEER_WRITE_RATE_LIMIT", default_value_t = 600)]
    pub peer_write_rate_limit: usize,

    /// Optional address to bind a Prometheus `/metrics` exposition endpoint on.
    /// Example: `127.0.0.1:9091`. Leave empty (default) to disable.
    /// Bind to localhost or a private interface — the metrics endpoint is
    /// unauthenticated.
    #[arg(long, env = "TWIGPINE_METRICS_ADDR", default_value = "")]
    pub metrics_addr: String,

    /// Seconds before logging that PR merge finalization is delaying shutdown.
    /// Axum and PR merges continue draining rather than aborting. Default: 30s.
    #[arg(long, env = "TWIGPINE_SHUTDOWN_GRACE_SECS", default_value_t = 30)]
    pub shutdown_grace_secs: u64,

    /// Maximum number of creation requests (repo create, issue create, PR
    /// create, register, fork) allowed per DID within the rate-limit window.
    /// 0 is rejected at parse time: it would silently disable the limiter
    /// (RateLimiter treats max_requests == 0 as allow-all), not block every
    /// creation request.
    #[arg(
        long,
        env = "TWIGPINE_RATE_LIMIT_MAX",
        default_value_t = 10,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub rate_limit_max_requests: u32,

    /// Rate-limit window size, in seconds, over which
    /// `rate_limit_max_requests` applies. 0 is rejected at parse time: every
    /// timestamp would prune immediately, silently disabling the limiter.
    #[arg(
        long,
        env = "TWIGPINE_RATE_LIMIT_WINDOW_SECS",
        default_value_t = 3600,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub rate_limit_window_secs: u64,

    /// Minimum age in seconds of an active local registration for repo create
    /// and fork. Unset uses 86400 in iCaptcha enforce mode and 0 otherwise.
    /// Set 0 to disable the registration requirement.
    #[arg(long, env = "TWIGPINE_REPO_CREATION_MIN_AGE_SECS")]
    pub repo_creation_min_age_secs: Option<u32>,

    /// Maximum wall-clock time a single served git operation (upload-pack /
    /// receive-pack through `run_git_service`) may run before it is aborted and
    /// its process group torn down, in seconds. Bounds a git that neither
    /// finishes nor disconnects. Must be positive and at most
    /// [`GIT_SERVICE_TIMEOUT_SECS_MAX`] (100 years, the largest value every derived
    /// deadline can represent); setting it very large is still the way to disable the
    /// bound. Default: 600s (10 min), generous for large clones. Also bounds the ref
    /// advertisement
    /// (`info/refs`) and the withheld-blob pack build (`upload_pack_excluding`'s
    /// pack-objects stage), which now share the same timeout + process-group
    /// teardown (#174).
    #[arg(
        long,
        env = "TWIGPINE_GIT_SERVICE_TIMEOUT_SECS",
        default_value_t = 600,
        value_parser = clap::value_parser!(u64).range(1..=GIT_SERVICE_TIMEOUT_SECS_MAX)
    )]
    pub git_service_timeout_secs: u64,

    /// Maximum wall-clock time the storage-acquisition phase of a served git
    /// operation may run before the request is shed with a 503, in seconds. This
    /// bounds `RepoStore::{acquire,acquire_fresh,acquire_write}` — the Tigris
    /// HEAD/GET on a read/advert acquire and the advisory-lock retry loop (incl. a
    /// per-iteration `pg_try_advisory_lock` that can block on a hung Postgres pool)
    /// on a write acquire. A concurrency permit is taken BEFORE this phase, and
    /// `git_service_timeout_secs` only starts once git spawns, so without this the
    /// acquire phase is unbounded: a stalled backend pins the permit and drains the
    /// pool until every later request 503s. On expiry the permit is released and a
    /// bounded 503 + Retry-After is returned (fail-closed). Kept separate from
    /// `git_service_timeout_secs` because acquisition and git execution are distinct
    /// cost centers — one shared budget would let a slow acquire starve git. Must be
    /// positive; set it very large to effectively disable the bound. Default: 30s.
    #[arg(
        long,
        env = "TWIGPINE_GIT_ACQUIRE_TIMEOUT_SECS",
        default_value_t = 30,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub git_acquire_timeout_secs: u64,

    /// Seconds a push may run without sending the client a byte before the node
    /// writes a side-band keepalive. A push answers only after its lock wait,
    /// under-lock refresh, git run and publish finish, which can take far longer
    /// than the idle timeout of a proxy in front of the node (Fly closes
    /// connections idle for 120s), so a client that negotiated `side-band-64k`
    /// gets an empty band-1 packet this often once its push has run this long.
    /// The response is committed to 200 at that point, so a push that fails
    /// later reports its error on band 3, which git prints as `remote: <message>`.
    /// Keep it well under every proxy's idle timeout. Default: 15s.
    #[arg(
        long,
        env = "TWIGPINE_GIT_WRITE_KEEPALIVE_SECS",
        default_value_t = 15,
        value_parser = clap::value_parser!(u64).range(1..=3600)
    )]
    pub git_write_keepalive_secs: u64,

    /// Maximum connections in the PostgreSQL pool. This is a cap, not a floor
    /// (connections open lazily). Size against the database server's
    /// max_connections, remembering admin tooling opens its own pool. Writes pin
    /// the dedicated lock pool, not this one; this pool still needs enough headroom
    /// for ordinary request handlers and metadata paths (`DB_POOL_APP_HEADROOM`).
    #[arg(
        long,
        env = "TWIGPINE_DB_MAX_CONNECTIONS",
        default_value_t = 48,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub db_max_connections: u32,

    /// Maximum connections in the dedicated advisory-lock pool, which is separate
    /// from the main pool above.
    ///
    /// Size this against the expected peak number of concurrent distinct-repo
    /// writers, NOT small. Every in-flight repo write pins one connection here for
    /// its whole duration (the write, its metadata tail, and the bounded archive
    /// upload), so this value is a hard ceiling on simultaneous writes node-wide.
    /// Keeping it separate from TWIGPINE_DB_MAX_CONNECTIONS is what stops a push
    /// burst from starving ordinary request handlers; the cost is that
    /// (main pool + lock pool) must fit inside the database server's
    /// max_connections, times the number of nodes, plus admin tooling.
    #[arg(
        long,
        env = "TWIGPINE_DB_LOCK_POOL_MAX_CONNECTIONS",
        default_value_t = 40,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub db_lock_pool_max_connections: u32,

    /// Upper bound, in seconds, on any single object-storage transfer that runs
    /// while the per-repo advisory lock is HELD.
    ///
    /// Two bounded spans exist, and the bound applies per span. The acquire-side
    /// refresh in `acquire_write` covers the existence HEAD and the download
    /// together under ONE budget (it runs after the lock is taken and before the
    /// guard is constructed), and the archive upload in `release` gets its own.
    /// Worst-case slot occupancy is therefore about twice this value plus the git
    /// work between them, not one times this value. Both used to be free, because the lock's
    /// connection was returned to the pool immediately; now that a write guard
    /// pins a lock-pool connection for its whole lifetime, an unbounded transfer
    /// holds that slot, and enough stalled transfers deny every write on the node.
    /// This is the bound that keeps a stall from becoming an outage.
    #[arg(
        long,
        env = "TWIGPINE_LOCK_HELD_TRANSFER_TIMEOUT_SECS",
        default_value_t = 300,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub lock_held_transfer_timeout_secs: u64,

    /// Maximum wall-clock time a `RepoWriteGuard` may hold its advisory-lock
    /// pool connection, measured from the instant `pg_try_advisory_lock`
    /// succeeds, in seconds. Every phase that runs while the lock is held
    /// (the under-lock Tigris refresh, the caller's own under-lock work; for a
    /// push, the whole `receive-pack` subprocess, clamped to the lesser of
    /// `git_service_timeout_secs` and the remaining budget, and `release`'s
    /// bounded upload/unlock) consumes this one deadline, so a slow or
    /// stalled push cannot pin a lock-pool slot for the sum of every
    /// per-phase bound (~1500s worst case before this knob existed). On
    /// expiry the in-flight git op is torn down and the write fails rather
    /// than publishing late. Does NOT bound the acquire-side wait for the
    /// lock (`git_acquire_timeout_secs`), the post-git outcome bookkeeping on
    /// the main pool, the ~2-4s the detached reaper holds the session while
    /// the process group dies, or merge writes, which take their guards
    /// without this deadline and run unbounded git under them. Issue writes
    /// keep the deadline: an expired one refuses the write before the ref is
    /// touched, and the create's ref write and every git child of the close
    /// are clamped to it. Create's rollback after a refused publish keeps its
    /// own git-timeout budget. Must be positive and at most
    /// `git_service_timeout_secs` (a hold bound above the git timeout can
    /// never bind before it). Unset (the default) the effective bound is
    /// `git_service_timeout_secs` itself (600s shipped), so every push keeps
    /// its stated budget and lowering the git timeout lowers the hold bound
    /// with it; set explicitly only to tighten the hold below the git budget.
    #[arg(
        long,
        env = "TWIGPINE_WRITE_LOCK_HOLD_TIMEOUT_SECS",
        value_parser = clap::value_parser!(u64).range(1..=GIT_SERVICE_TIMEOUT_SECS_MAX)
    )]
    pub write_lock_hold_timeout_secs: Option<u64>,

    /// Maximum time a request waits for a pool connection before failing with
    /// 503, in seconds. Bounds queueing when the database is slow or down.
    #[arg(
        long,
        env = "TWIGPINE_DB_ACQUIRE_TIMEOUT_SECS",
        default_value_t = 5,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub db_acquire_timeout_secs: u64,

    /// Upper bound on each startup connect-and-migrate attempt, in seconds.
    /// Migrations wait on a cross-instance advisory lock, so this must be
    /// generous enough for a peer instance to finish migrating; on expiry the
    /// attempt is retried (migrations are idempotent).
    #[arg(
        long,
        env = "TWIGPINE_DB_CONNECT_TIMEOUT_SECS",
        default_value_t = 60,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub db_connect_timeout_secs: u64,

    /// First retry delay when the database is unavailable at startup, in
    /// seconds. Doubles each attempt up to --db-retry-max-secs.
    #[arg(
        long,
        env = "TWIGPINE_DB_RETRY_INITIAL_SECS",
        default_value_t = 5,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub db_retry_initial_secs: u64,

    /// Ceiling on the startup retry delay, in seconds.
    #[arg(
        long,
        env = "TWIGPINE_DB_RETRY_MAX_SECS",
        default_value_t = 60,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub db_retry_max_secs: u64,

    /// Maximum number of served git operations (upload-pack / receive-pack /
    /// info-refs) allowed to run concurrently. Beyond this the node sheds the
    /// request with a clean 503 + Retry-After instead of spawning another git
    /// subprocess and risking PID/thread exhaustion. Portable backstop: the
    /// compose `pids_limit` is not present on Fly, whose connection-concurrency
    /// cap is a different axis (500 connections each fan out to git +
    /// pack-objects + threads). Size below the process budget with headroom.
    ///
    /// This is the READ pool (`git_read_semaphore`): upload-pack and the UPLOAD-PACK
    /// `info/refs` advertisement only. The authenticated push POST draws from a
    /// separate write pool (`max_concurrent_git_pushes`) that anonymous reads can
    /// never reach, and each read caller is additionally bounded by
    /// `max_concurrent_reads_per_caller`, so an anonymous flood cannot shed the actual
    /// push nor monopolize reads (#174). The anon-reachable RECEIVE-PACK `info/refs`
    /// advertisement draws from its OWN dedicated pool (sized like the write pool but
    /// disjoint), so an advertisement flood can never occupy a permit the
    /// authenticated push POST needs at admission (#174).
    ///
    /// A permit is held for the whole op. Every git subprocess that STREAMS is
    /// duration-bounded and reaps its process group on disconnect: upload-pack,
    /// receive-pack, and both info/refs advertisements run under
    /// `git_service_timeout_secs` with `process_group(0)` teardown, and the
    /// withheld-blob (`upload_pack_excluding`) pack-objects stage plus the push-side
    /// candidate-discovery children (`rev-list` / `cat-file`) now run under the same
    /// bounded runner with process-group teardown, so a stuck git child no longer
    /// holds its slot indefinitely (#174 closed the duration/cancellation gaps this
    /// comment previously tracked).
    ///
    /// Default: 128. Must be between 1 and 1_048_576; the ceiling keeps the value
    /// well under tokio's `Semaphore` permit limit so an oversized value is a
    /// clean CLI error rather than a boot-time panic.
    #[arg(
        long,
        env = "TWIGPINE_MAX_CONCURRENT_GIT_OPS",
        default_value_t = 128,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..=1_048_576)
    )]
    pub max_concurrent_git_ops: usize,

    /// Maximum number of concurrent `git-receive-pack` (push) operations. The
    /// authenticated push POST draws from this dedicated pool, separate from
    /// `max_concurrent_git_ops` (reads), so a flood of anonymous reads cannot shed an
    /// authenticated push at admission (#174). The anon-reachable receive-pack
    /// `info/refs` advertisement runs in a SEPARATE pool of the same size (derived
    /// from this knob), disjoint from this one. A quarter of advertisement capacity
    /// (rounded down, at least one when the size is two or more) is reserved for
    /// signed repository owners. At size one the single advert slot stays shared.
    /// Beyond capacity a request sheds a clean 503 + Retry-After.
    ///
    /// Default: 32. Must be between 1 and 1_048_576 (the ceiling keeps the value
    /// under tokio's `Semaphore` permit limit so an oversized value is a clean CLI
    /// error rather than a boot-time panic).
    ///
    /// CONNECTION BUDGET. A push holds a Postgres connection from the node's separate
    /// advisory-lock pool (`TWIGPINE_DB_LOCK_POOL_MAX_CONNECTIONS`, default 40) for
    /// the whole receive-pack. That pool must be at least this value plus
    /// `DB_LOCK_POOL_NON_PUSH_HEADROOM` so admitted pushes and non-push mutations
    /// can each pin a lock-pool connection for their whole duration. Size BOTH
    /// pools against the database server's `max_connections`: the main pool
    /// (`TWIGPINE_DB_MAX_CONNECTIONS`, default 48) serves ordinary handlers, and the
    /// lock pool serves writes. Raising this knob does not raise the lock pool;
    /// set `TWIGPINE_DB_LOCK_POOL_MAX_CONNECTIONS` explicitly.
    #[arg(
        long,
        env = "TWIGPINE_MAX_CONCURRENT_GIT_PUSHES",
        default_value_t = 32,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..=1_048_576)
    )]
    pub max_concurrent_git_pushes: usize,

    /// Maximum number of waiters that may be PARKED on one repo's in-process write lease,
    /// and maximum number of parked pushes from one source across all repos.
    /// Same-repo pushes are serialized (block-and-wait), and a parked push has
    /// already had its entire pack buffered by axum, so an unbounded queue on a contended
    /// repo is unbounded buffered memory held for up to `git_service_timeout_secs * 2 +
    /// 60` (1260s at defaults). Past this cap the newest push sheds a clean 503 +
    /// Retry-After instead of joining the queue.
    ///
    /// The trade: raising it lets more same-repo pushes wait their turn (fewer 503s for a
    /// hot repo, more memory pinned by waiters); lowering it sheds sooner. A source is
    /// a resolved IPv4 address or IPv6 /64, so clients sharing a NAT or an untrusted proxy
    /// also share its waiter budget. Uncontended repos do not spend this budget and
    /// parked pushes do not spend write admission permits. Lease holders are not counted.
    ///
    /// Default: 8, a quarter of the default `max_concurrent_git_pushes` (32). Raising the
    /// push pool does not raise this; set it explicitly. Must be between 1 and 1_048_576.
    #[arg(
        long,
        env = "TWIGPINE_REPO_LEASE_MAX_WAITERS",
        default_value_t = 8,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..=1_048_576)
    )]
    pub repo_lease_max_waiters: usize,

    /// Max concurrent post-push pin loops (`ipfs_pin` and `pinata`
    /// `pin_new_objects`) across all repos. Workers resolve and hold the full
    /// object-id list only under a permit (#174 F6, #296). When the pool is full,
    /// workers defer without retaining that list. This caps live object lists,
    /// not the count of waiting repos.
    ///
    /// Default: 8. Must be between 1 and 1_048_576.
    #[arg(
        long,
        env = "TWIGPINE_MAX_CONCURRENT_PIN_TASKS",
        default_value_t = 8,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..=1_048_576)
    )]
    pub max_concurrent_pin_tasks: usize,

    /// Maximum concurrent read operations (`upload-pack` and the upload-pack
    /// `info/refs` advertisement) a single caller may hold at once, so one caller
    /// cannot monopolize the `max_concurrent_git_ops` read pool (#174). Callers are
    /// keyed on the resolved IPv4 address or IPv6 /64, never the DID. A signature does not move a
    /// caller off this cap, so an authenticated client cannot mint DIDs to escape it.
    /// IMPORTANT: the source-IP key is only as granular as the verified
    /// `TWIGPINE_TRUSTED_PROXY` plus `TWIGPINE_TRUSTED_PROXY_CIDRS` pair.
    /// Without a verified proxy peer, a node behind an edge/NAT keys all callers on the
    /// edge IP, so this cap collapses to a single global cap rather than per-client.
    /// Configure both settings to key on the real client; a high-fanout caller (a
    /// CI fleet behind one NAT) then needs the operator to raise this. Over-cap for a
    /// caller sheds a clean 503 + Retry-After.
    ///
    /// Default: 16. Must be between 1 and 1_048_576.
    #[arg(
        long,
        env = "TWIGPINE_MAX_CONCURRENT_READS_PER_CALLER",
        default_value_t = 16,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..=1_048_576)
    )]
    pub max_concurrent_reads_per_caller: usize,

    /// Maximum number of concurrent `GET /ipfs/{cid}` requests that may run their
    /// visibility walk at once. The publicly-reachable `/ipfs/{cid}` route runs
    /// `allowed_blob_set_for_caller_bounded` in `spawn_blocking` — a full-history
    /// git walk (up to `git_service_timeout_secs`) — for each candidate repo. It
    /// draws from THIS pool, not any served-git pool: a distinct public cost center
    /// on a distinct surface, so sharing a git pool would let anonymous /ipfs
    /// traffic shed authenticated git ops (the auth-boundary trap). A permit is
    /// held for the whole request (across the repo loop) so it reflects real
    /// blocking-thread occupancy, not merely the tokio wait. Beyond this the request
    /// sheds a clean 503 + Retry-After. Must be between 1 and 1_048_576; the ceiling
    /// keeps the value under tokio's `Semaphore` permit limit so an oversized value
    /// is a clean CLI error rather than a boot-time panic. Default: 32.
    #[arg(
        long,
        env = "TWIGPINE_MAX_CONCURRENT_IPFS_WALKS",
        default_value_t = 32,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..=1_048_576)
    )]
    pub max_concurrent_ipfs_walks: usize,

    /// Maximum concurrent `/ipfs/{cid}` walk requests a single source may hold at
    /// once, so one source cannot monopolize `max_concurrent_ipfs_walks` (#174).
    /// Callers share a budget per resolved IPv4 host (including mapped IPv6) or native
    /// IPv6 /64 after proxy verification. The DID is not the key: `/ipfs` accepts any `did:key` via
    /// `optional_signature` with no admission step, so keying on the DID would let one
    /// host mint disposable DIDs to multiply its budget. A request with no verifiable
    /// socket peer shares the reserved unknown-peer bucket under this sub-cap. Over-cap sheds a
    /// clean 503 + Retry-After. Must be between 1 and 1_048_576. Default: 4.
    #[arg(
        long,
        env = "TWIGPINE_IPFS_WALK_PER_SOURCE",
        default_value_t = 4,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..=1_048_576)
    )]
    pub ipfs_walk_per_source: usize,

    /// Per-request ceiling on the number of legacy (NULL-provenance) repos the
    /// `/ipfs/{cid}` resolver's scan fallback will PROBE (`acquire` + `git cat-file
    /// -t`) before giving up. The provenance path targets its recorded sources; the
    /// legacy scan, absent this bound, fans one anonymous request out to O(repos)
    /// subprocess spawns and cold-cache fetches for a CID enumerable from the public
    /// pins index. A truncated scan surfaces as a retryable 503, never a false 404.
    /// Wired into `AppState::ipfs_max_legacy_probes` at construction. This knob does
    /// not govern the history-walk ceiling; see `ipfs_max_repos_walked` for that.
    /// Must be between 1 and 1_048_576. Default: 256.
    #[arg(
        long,
        env = "TWIGPINE_IPFS_MAX_LEGACY_PROBES",
        default_value_t = crate::api::ipfs::MAX_LEGACY_PROBES_PER_REQUEST as usize,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..=1_048_576)
    )]
    pub ipfs_max_legacy_probes: usize,

    /// Per-request ceiling on how many repo ROWS the `/ipfs/{cid}` resolver's legacy
    /// scan may fetch from the database. The probe ceiling above only starts counting
    /// once a probe runs, and the two denial classes that dominate a hostile inventory
    /// (quarantine, and a root-scope visibility deny) return before a probe or a visit
    /// is spent, so without this an all-denying node paged its ENTIRE repo table for one
    /// anonymous request while holding a scarce walk permit.
    ///
    /// Reach bound: a holder buried past the ceiling is servable in
    /// `ceil(repos / ceiling) + 1` token-echoing retries. A truncated scan sheds a
    /// retryable 503 carrying a sealed continuation token; the caller echoes it as
    /// `?scan=` and the scan resumes where it stopped. No server-side scan state.
    ///
    /// Floor coupling: raising this knob raises every caller's per-window `/ipfs` work
    /// allowance whenever the route limit sits below the derived floor, because the
    /// floor must fit one full deep scan's page toll (see `AppState::ipfs_work_budget`).
    ///
    /// Tuning DOWN trade: token presence is a coarse inventory-size oracle. A ceiling
    /// truncation emits a token and a wrapped scan does not, so laddering to the
    /// `scan-wrapped` taint tells an anonymous caller the node's total repo count,
    /// private and quarantined included, to within one ceiling. Tolled and coarse at
    /// the 2048 default; it sharpens as the ceiling is lowered.
    ///
    /// Must be between 1 and 1_048_576. Default: 2048.
    #[arg(
        long,
        env = "TWIGPINE_IPFS_MAX_LEGACY_SCAN_ROWS",
        default_value_t = crate::api::ipfs::MAX_LEGACY_SCAN_ROWS_PER_REQUEST,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..=1_048_576)
    )]
    pub ipfs_max_legacy_scan_rows: usize,

    /// Upper bound on the number of EXPENSIVE visibility walks
    /// (`allowed_blob_set_for_caller_bounded`, a full-history git walk in a
    /// blocking thread) a single `/ipfs/{cid}` request may run. Only a blob in a
    /// path-scoped repo costs a walk, so the cap counts exactly those candidates
    /// — cheap probe-only visits are bounded by `ipfs_max_repo_visits` instead
    /// (counting them here would starve a plain public copy past the cap out of
    /// its 200). On exhaustion the walk-needing repo is skipped WITHOUT a verdict
    /// and the scan continues; if the request then finds the object nowhere it
    /// sheds a retryable 503 + Retry-After rather than misreport existing content
    /// absent with a 404. The handler still short-circuits the moment it serves.
    /// Must be between 1 and 1_048_576. Default: 64.
    ///
    /// The effective ceiling is the TIGHTER of this knob and the node's internal
    /// history-walk ceiling, `MAX_PIN_SOURCES + 1` = 17 (see
    /// `api::ipfs::MAX_HISTORY_WALKS_PER_REQUEST` and the `min()` that combines the
    /// two in the resolver). Setting this above 17 changes nothing, because the
    /// internal ceiling already binds. Setting it below 17 does lower the cap: the
    /// constant side of the `min()` is what keeps a request from being truncated
    /// before its whole bounded provenance source set has been tried, so an operator
    /// who goes under it is choosing a tighter cap that can 503 a provenanced
    /// request, which is allowed.
    ///
    /// That combined cap is charged PER PHASE, not per request: the provenance phase and
    /// the legacy-scan fallback each get their own equal budget, so one request can run
    /// up to twice it in total (see `MAX_HISTORY_WALKS_PER_REQUEST`, which explains why
    /// the split is what keeps the fallback from inheriting a provenance phase's spent
    /// remainder).
    #[arg(
        long,
        env = "TWIGPINE_IPFS_MAX_REPOS_WALKED",
        default_value_t = 64,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..=1_048_576)
    )]
    pub ipfs_max_repos_walked: usize,

    /// Ceiling on the number of repos a single `/ipfs/{cid}` request may VISIT —
    /// pass the repo-level visibility gate into the acquire + `cat-file` probe.
    /// Each visit costs a `RepoStore::acquire` (on a Tigris cache miss that is a
    /// full repo-archive download from object storage, so the worst-case
    /// object-store fetch count for one request equals this ceiling) plus a git
    /// probe subprocess. On exhaustion the scan STOPS — unlike
    /// `ipfs_max_repos_walked`, which skips just the walk-needing repo, there is
    /// no cheaper way to keep scanning — and the request sheds a retryable 503 +
    /// Retry-After rather than a false 404. Must be between 1 and 1_048_576.
    /// Default: 1024.
    #[arg(
        long,
        env = "TWIGPINE_IPFS_MAX_REPO_VISITS",
        default_value_t = 1024,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..=1_048_576)
    )]
    pub ipfs_max_repo_visits: usize,

    /// Absolute wall-clock budget for one admitted `GET /ipfs/{cid}` request's
    /// acquire+walk lifetime, in seconds. `max_concurrent_ipfs_walks` bounds how
    /// MANY requests hold walk slots; this bounds how LONG one admitted request
    /// may keep its slot. Without it, each repo iteration draws a fresh
    /// `git_acquire_timeout_secs` and each expensive walk a fresh
    /// `git_service_timeout_secs`, so one request scanning many repos could hold
    /// a scarce walk slot for hours. Every stage (acquire, `cat-file` probe,
    /// visibility walk, content read) starts only while budget remains, and the
    /// acquire wait and walk deadline are clamped to `min(their own timeout,
    /// remaining budget)`; a stage is never started with zero remaining. On
    /// exhaustion the scan stops without a verdict and the request sheds a
    /// retryable 503 + Retry-After rather than a false 404. The clamps bound
    /// only the acquire and walk stages (overshoot there is the walk watchdog's
    /// SIGTERM grace + SIGKILL settle); the `object_type` /
    /// `read_object_content` probe subprocesses are budget-checked before they
    /// start AND each run under their own deadline (the lesser of
    /// `git_service_timeout_secs` and the remaining budget), reaped by
    /// process-group teardown, so a hung `cat-file` cannot hold the request's walk
    /// slot past it. Still unbounded: the probe's `object_store_readable` check is a
    /// synchronous filesystem sweep with nothing to reap, so a wedged filesystem can
    /// hold the slot past the deadline.
    /// Must be positive, and no larger than `GIT_SERVICE_TIMEOUT_SECS_MAX`. The ceiling is
    /// representability, NOT a policy view of a sane budget: `get_by_cid` derives the
    /// request deadline as `Instant::now() + Duration::from_secs(this)`, and that addition
    /// is an explicit overflow check rather than a debug-only one, so a value near the top
    /// of the `u64` range aborts every `/ipfs/{cid}` request in a release build instead of
    /// setting a very long budget. The ceiling sits well below where that starts, about a
    /// factor of 5.85 (see the constant's own note), so it is a conservative margin rather than the
    /// exact overflow point; rejecting at parse time keeps the unrepresentable values out
    /// of every reachable configuration. Setting it very large is still the way to
    /// effectively disable the budget, and the documented sentinels (`999999999`,
    /// `1000000000`) are well inside the range.
    /// Default: 600s (10 min), matching `git_service_timeout_secs` so a single full-length
    /// walk still fits.
    #[arg(
        long,
        env = "TWIGPINE_IPFS_REQUEST_BUDGET_SECS",
        default_value_t = 600,
        value_parser = clap::value_parser!(u64).range(1..=GIT_SERVICE_TIMEOUT_SECS_MAX)
    )]
    pub ipfs_request_budget_secs: u64,

    /// Budget for the PRE-WALK CID resolve inside `get_by_cid`, in seconds: the
    /// `oids_for_cid` lookup that maps the requested CID to its git oid(s), which runs
    /// while the scarce walk admission (the global pool permit plus the per-source
    /// sub-permit) is already held.
    ///
    /// It exists because that one await decides whether the request does any admitted
    /// work at all. A syntactically valid CID with no `pinned_cids` row runs zero probes
    /// and zero walks, so under a stalled or saturated pool it would otherwise occupy a
    /// walk slot for the whole `ipfs_request_budget_secs` window (600s by default) while
    /// nothing is walking, and enough distinct source keys doing that reject every real
    /// `/ipfs` retrieval at admission. The other repair, resolving the CID before taking
    /// admission, was rejected: admission stays FIRST so an anonymous flood sheds before
    /// touching the database at all, and moving the read ahead of it would let arbitrarily
    /// many unadmitted permissionless callers stack concurrent DB queries.
    ///
    /// The effective deadline is the lesser of this and the remaining request budget, so a
    /// value larger than `ipfs_request_budget_secs` degrades to the request budget rather
    /// than extending it. Only the resolve is on this clock; every later stage stays on the
    /// full request budget, because from the second oid candidate on those run after real
    /// probe and walk work and a short deadline anchored at admission would shed a
    /// legitimately slow but progressing scan.
    ///
    /// Must be positive, and no larger than `GIT_SERVICE_TIMEOUT_SECS_MAX`, for the same
    /// representability reason as the request budget above: `get_by_cid` derives the
    /// resolve deadline as `Instant::now() + Duration::from_secs(this)`, and that addition
    /// panics on overflow in release builds too. Default: 10s.
    #[arg(
        long,
        env = "TWIGPINE_IPFS_RESOLVE_BUDGET_SECS",
        default_value_t = 10,
        value_parser = clap::value_parser!(u64).range(1..=GIT_SERVICE_TIMEOUT_SECS_MAX)
    )]
    pub ipfs_resolve_budget_secs: u64,

    /// Per-client-IP rate limit for `GET /ipfs/{cid}`, in requests per hour. The
    /// route is publicly reachable (`optional_signature`) and each request can drive
    /// a full-history git walk, so it carries a per-IP flood brake in addition to the
    /// concurrency cap above (a rate limit bounds request *rate*, the semaphore
    /// bounds concurrent slow holds, different axes). Keyed on the client IP resolved
    /// through the verified trusted-proxy configuration. `0` disables. Default: 600.
    ///
    /// This is the pure once-per-request ROUTE brake. The resolver's internal
    /// per-probe/per-walk WORK budget is a SEPARATE bucket whose capacity is DERIVED
    /// from this value (`AppState::ipfs_work_budget`), not a knob of its own; `0` here
    /// disables that derived bucket too.
    #[arg(long, env = "TWIGPINE_IPFS_RATE_LIMIT", default_value_t = 600)]
    pub ipfs_rate_limit: usize,

    /// Rows the legacy provider-CID repair sweep reads per batch (U4, #173).
    ///
    /// The sweep walks every `pinned_cids` row on the node once, repairing rows that
    /// releases before this branch keyed on a PROVIDER CID (Kubo dag-pb / Pinata CIDv0)
    /// instead of the raw-content resolver key. This bounds one batch, so the sweep can
    /// never turn into a single unbounded table scan competing with request traffic.
    /// Conservative on purpose: paired with the inter-batch delay below the default is
    /// ~64 rows per minute, which finishes a large pin set in hours of idle background
    /// work rather than one expensive burst. Must be between 1 and 100_000.
    #[arg(
        long,
        env = "TWIGPINE_PIN_REPAIR_SWEEP_BATCH",
        default_value_t = 64,
        value_parser = clap::builder::RangedU64ValueParser::<i64>::new().range(1..=100_000)
    )]
    pub pin_repair_sweep_batch: i64,

    /// Seconds the legacy provider-CID repair sweep sleeps between batches (U4, #173).
    ///
    /// Each batch costs an indexed range scan plus, for the legacy rows in it, a
    /// `git cat-file` per row. The delay is what keeps that off the DB's and the disk's
    /// critical path: the sweep is repairing rows that have been unresolvable since the
    /// upgrade, so finishing slowly is fine and finishing fast at the cost of live
    /// traffic is not. `0` disables the pause (test and one-off operational use only).
    /// Must be between 0 and 86_400.
    #[arg(
        long,
        env = "TWIGPINE_PIN_REPAIR_SWEEP_DELAY_SECS",
        default_value_t = 60,
        value_parser = clap::builder::RangedU64ValueParser::<u64>::new().range(0..=86_400)
    )]
    pub pin_repair_sweep_delay_secs: u64,

    /// #26 Split PR 1 step 4 — receive-pack queue retention window.
    /// Terminal `complete` and `rejected_at_git` rows older than
    /// this are eligible for the periodic purge. `quarantined`
    /// rows are never purged on a timer. The v30 partial index
    /// `idx_receive_pack_requests_completed_at` keeps the scan
    /// cheap regardless of the value.
    #[arg(
        long,
        env = "TWIGPINE_QUEUE_RETENTION_DAYS",
        default_value_t = 7,
        value_parser = clap::builder::RangedU64ValueParser::<i64>::new().range(1..=365)
    )]
    pub queue_retention_days: i64,

    /// #26 Split PR 1 step 4 — receive-pack queue purge batch size.
    /// Each periodic purge pass deletes at most this many terminal
    /// rows per batch. The drain and the purge share the same
    /// `DRAIN_PER_PASS_LIMIT` budget; see the spawn function in
    /// `main.rs` for the wiring.
    #[arg(
        long,
        env = "TWIGPINE_QUEUE_PURGE_BATCH",
        default_value_t = 1000,
        value_parser = clap::builder::RangedU64ValueParser::<i64>::new().range(1..=100_000)
    )]
    pub queue_purge_batch: i64,

    /// #26 Split PR 1 step 5 — effects-executor retry bound. The
    /// drain flips a request to `quarantined` after this many
    /// `EffectsOutcome::Retry` returns, closing the
    /// infinite-retry DoS window. Default 8 matches the spec; set
    /// lower in tests.
    #[arg(
        long,
        env = "TWIGPINE_EFFECTS_MAX_ATTEMPTS",
        default_value_t = 8,
        value_parser = clap::builder::RangedU64ValueParser::<i32>::new().range(1..=1000)
    )]
    pub effects_max_attempts: i32,
    /// Per-client-IP rate limit for the anonymous task read routes
    /// (`GET /api/v1/tasks`, `GET /api/v1/tasks/{id}`), in requests per hour.
    /// Both are publicly reachable (`optional_signature`). `GET /api/v1/tasks`
    /// runs `collect_visible_tasks` and returns a visibility-filtered page;
    /// `GET /api/v1/tasks/{id}` runs `get_visible_task` and returns an opaque 404
    /// when the task is hidden or missing. These reads can require task,
    /// repository, and visibility-rule queries even when no task is returned,
    /// so the brake bounds the cost of anonymous probes. Keyed on the client IP resolved
    /// through the verified trusted-proxy configuration. `0` disables. Default: 1200 (a list page
    /// followed by per-task reads is a normal client pattern, so this sits above
    /// the `/ipfs` budget). GraphQL `tasks` / `task` queries, including WebSocket
    /// operations, share this per-IP budget with REST task reads.
    #[arg(long, env = "TWIGPINE_TASK_READ_RATE_LIMIT", default_value_t = 1200)]
    pub task_read_rate_limit: usize,

    /// Per-client-IP rate limit for the public REST reads without a brake of
    /// their own (repo, issue, pull request, agent, event and peer reads), in
    /// requests per minute. Keyed on the client IP resolved through the
    /// verified trusted-proxy configuration, so clients behind one NAT, or a
    /// web frontend that calls the node from its server, share a budget.
    /// `0` disables. Default: 300.
    #[arg(long, env = "TWIGPINE_READ_RATE_LIMIT", default_value_t = 300)]
    pub read_rate_limit: usize,

    /// Maximum open GraphQL WebSocket connections per resolved client IP.
    /// Excess upgrades receive HTTP 503. Default: 8.
    #[arg(
        long,
        env = "TWIGPINE_MAX_GRAPHQL_WS_CONNECTIONS_PER_CLIENT",
        default_value_t = 8,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..=1_048_576)
    )]
    pub max_graphql_ws_connections_per_client: usize,

    /// Close a GraphQL WebSocket after this many seconds without an inbound
    /// message, including before GraphQL initialization. Clients can send
    /// heartbeats to keep quiet subscriptions open. Default: 120s.
    #[arg(
        long,
        env = "TWIGPINE_GRAPHQL_WS_IDLE_TIMEOUT_SECS",
        default_value_t = 120,
        value_parser = clap::value_parser!(u64).range(1..=GIT_SERVICE_TIMEOUT_SECS_MAX)
    )]
    pub graphql_ws_idle_timeout_secs: u64,

    /// GraphQL WebSocket upgrade requests per minute per resolved client IP.
    /// Excess requests receive HTTP 429. `0` disables the rate limit. Default: 60.
    #[arg(long, env = "TWIGPINE_GRAPHQL_WS_RATE_LIMIT", default_value_t = 60)]
    pub graphql_ws_rate_limit: usize,

    /// Per-client-IP rate limit for the HF-compatible model read routes
    /// (`/hf/api/models/...` and `/hf/.../resolve/...`), in requests per hour.
    /// These reads run the publicity gate plus release and manifest lookups
    /// before any answer, so the brake bounds the cost of anonymous probes.
    /// Keyed on the client IP resolved through the verified trusted-proxy configuration.
    /// `0` disables. Default: 600.
    #[arg(long, env = "TWIGPINE_HF_READ_RATE_LIMIT", default_value_t = 600)]
    pub hf_read_rate_limit: usize,

    /// Maximum concurrent model `resolve` body streams. A chunked download
    /// holds block-store connections for the life of the response, so this
    /// bounds how many slow readers can run before later requests defer.
    /// Default: 16.
    #[arg(long, env = "TWIGPINE_MODEL_DOWNLOAD_PERMITS", default_value_t = 16)]
    pub model_download_permits: usize,
}

/// Default for `--key-path`. Resolved through [`default_key_location`].
pub const DEFAULT_KEY_PATH: &str = "~/.twigpine/identity.pem";

/// Default for `--p2p-key-path`. Resolved through [`default_key_location`].
pub const DEFAULT_P2P_KEY_PATH: &str = "~/.twigpine/p2p.key";

/// Where a key path left at its default lives: in `~/.twigpine`, or in an
/// existing `~/.gitlawb` from before the rename when there is no `~/.twigpine`
/// (see `twigpine_core::identity_path::default_dir`). `None` for any other
/// value, including an explicit `~/.gitlawb/...`, which is taken as written.
fn default_key_location(value: &str, default: &str) -> Option<PathBuf> {
    if value != default {
        return None;
    }
    let file = Path::new(default).file_name()?;
    let home = dirs_next::home_dir()?;
    Some(twigpine_core::identity_path::default_dir(&home).join(file))
}

impl Config {
    /// `Config::parse()`, plus a record of which key paths were actually
    /// given. Clap fills an omitted option with its default text, so the
    /// parsed value alone cannot tell "left at the default" from "set to the
    /// same text"; the value's source can.
    pub fn parse_with_sources() -> Self {
        use clap::parser::ValueSource;
        use clap::{CommandFactory, FromArgMatches};
        let matches = Self::command().get_matches();
        let mut config = Self::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
        let given = |id: &str| {
            matches
                .value_source(id)
                .is_some_and(|source| source != ValueSource::DefaultValue)
        };
        config.key_path_given = given("key_path");
        config.p2p_key_path_given = given("p2p_key_path");
        config
    }

    /// Decide once where key paths left at their default live, and write the
    /// answer back, so every later read agrees even if a folder appears while
    /// the node is starting.
    ///
    /// Refuses to go on when the default folder is `~/.twigpine`, a key is
    /// missing from it, and that key exists in `~/.gitlawb`. Starting anyway
    /// would generate a new node identity or PeerId beside the real one.
    fn settle_default_key_paths(&mut self) -> Result<(), String> {
        let home = dirs_next::home_dir();
        // With p2p off (port 0) its key is never read, so a missing one must
        // not stop the node.
        let p2p_on = self.p2p_port > 0;
        for (value, default, in_use) in [
            (&mut self.key_path, DEFAULT_KEY_PATH, !self.key_path_given),
            (
                &mut self.p2p_key_path,
                DEFAULT_P2P_KEY_PATH,
                !self.p2p_key_path_given && p2p_on,
            ),
        ] {
            if !in_use {
                continue;
            }
            let Some(path) = default_key_location(value, default) else {
                continue;
            };
            if let Some(legacy) =
                twigpine_core::identity_path::stranded_legacy_key(&path, home.as_deref())
            {
                return Err(twigpine_core::identity_path::stranded_legacy_key_message(
                    &path, &legacy,
                ));
            }
            // A home that is not valid UTF-8 cannot be written back into the
            // string setting; it keeps resolving through the default each time.
            if let Some(settled) = path.to_str() {
                *value = settled.to_string();
            }
        }
        Ok(())
    }

    pub fn bind_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Effective cap on the sum of one identity's open model upload sessions:
    /// the explicit cap when set, else the per-identity quota (open sessions
    /// may never exceed what the identity could claim).
    pub fn effective_model_max_session_bytes(&self) -> u64 {
        self.model_max_session_bytes
            .unwrap_or(self.model_quota_bytes)
    }

    /// Resolve ~ in key_path
    pub fn resolved_key_path(&self) -> PathBuf {
        if !self.key_path_given {
            if let Some(path) = default_key_location(&self.key_path, DEFAULT_KEY_PATH) {
                return path;
            }
        }
        if self.key_path.starts_with("~/") {
            let suffix = &self.key_path[2..];
            if !crate::key_files::tilde_suffix_escapes_home(suffix) {
                if let Some(home) = dirs_next::home_dir() {
                    return home.join(suffix);
                }
            }
        }
        PathBuf::from(&self.key_path)
    }

    /// Resolve ~ in p2p_key_path
    pub fn resolved_p2p_key_path(&self) -> PathBuf {
        if !self.p2p_key_path_given {
            if let Some(path) = default_key_location(&self.p2p_key_path, DEFAULT_P2P_KEY_PATH) {
                return path;
            }
        }
        if self.p2p_key_path.starts_with("~/") {
            let suffix = &self.p2p_key_path[2..];
            if !crate::key_files::tilde_suffix_escapes_home(suffix) {
                if let Some(home) = dirs_next::home_dir() {
                    return home.join(suffix);
                }
            }
        }
        PathBuf::from(&self.p2p_key_path)
    }

    /// DB connections reserved for everything other than held write-locks: auth
    /// lookups, visibility-rule reads, the post-receive tail's own DB writes, and
    /// admin tooling. A write pins one pooled connection for its whole duration, so
    /// the pool must clear the concurrent-write cap by at least this margin.
    pub const DB_POOL_APP_HEADROOM: u32 = 8;

    /// Lock-pool slots reserved for non-push `acquire_write` callers (issue create,
    /// close, merge) so a saturated push budget cannot turn ordinary mutations into
    /// lock-pool exhaustion on unrelated repositories.
    pub const DB_LOCK_POOL_NON_PUSH_HEADROOM: u32 = 8;

    /// Effective write-lock hold bound: the explicit knob when set, else
    /// `git_service_timeout_secs`, so an unset bound always tracks the push
    /// budget (and a lowered git timeout lowers it too).
    pub fn write_lock_hold_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(
            self.write_lock_hold_timeout_secs
                .unwrap_or(self.git_service_timeout_secs),
        )
    }

    /// The `@authority` values a signature may be bound to on this node: the
    /// authority of `public_url` plus each alias, normalized and deduplicated.
    /// A `public_url` that does not parse contributes nothing (the node still
    /// starts; see `validate`), while a bad alias is refused at start.
    pub fn accepted_signature_authorities(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let urls = self.public_url.iter().chain(self.signature_aliases());
        for authority in urls.filter_map(|u| twigpine_core::http_sig::authority_from_url(u).ok()) {
            if !out.contains(&authority) {
                out.push(authority);
            }
        }
        out
    }

    /// The configured aliases, skipping blank entries so an empty
    /// `TWIGPINE_SIGNATURE_AUTHORITIES` means none.
    fn signature_aliases(&self) -> impl Iterator<Item = &String> {
        self.signature_authorities
            .iter()
            .filter(|a| !a.trim().is_empty())
    }

    pub(crate) fn validate_features(&self) -> Result<(), String> {
        for (enabled, feature, settings) in [
            (
                cfg!(feature = "p2p"),
                "p2p",
                &[
                    (self.p2p_port != 0, "TWIGPINE_P2P_PORT"),
                    (
                        self.p2p_bootstrap
                            .iter()
                            .any(|addr| !addr.trim().is_empty()),
                        "TWIGPINE_P2P_BOOTSTRAP",
                    ),
                ][..],
            ),
            (
                cfg!(feature = "chain"),
                "chain",
                &[
                    (!self.chain_rpc_url.is_empty(), "TWIGPINE_CHAIN_RPC_URL"),
                    (
                        !self.contract_did_registry.is_empty(),
                        "TWIGPINE_CONTRACT_DID_REGISTRY",
                    ),
                    (
                        !self.contract_name_registry.is_empty(),
                        "TWIGPINE_CONTRACT_NAME_REGISTRY",
                    ),
                    (
                        !self.contract_node_staking.is_empty(),
                        "TWIGPINE_CONTRACT_NODE_STAKING",
                    ),
                    (
                        !self.operator_private_key.is_empty(),
                        "TWIGPINE_OPERATOR_PRIVATE_KEY",
                    ),
                    (self.operator_strict_mode, "TWIGPINE_OPERATOR_STRICT_MODE"),
                ],
            ),
            (
                cfg!(feature = "s3"),
                "s3",
                &[
                    (
                        self.storage_backend.trim().eq_ignore_ascii_case("s3"),
                        "TWIGPINE_STORAGE_BACKEND=s3",
                    ),
                    (!self.s3_bucket.is_empty(), "TWIGPINE_S3_BUCKET"),
                    (!self.tigris_bucket.is_empty(), "TWIGPINE_TIGRIS_BUCKET"),
                    (
                        !self.blockstore_s3_bucket.is_empty(),
                        "TWIGPINE_BLOCKSTORE_S3_BUCKET",
                    ),
                ],
            ),
            (
                cfg!(feature = "ipfs"),
                "ipfs",
                &[
                    (!self.ipfs_api.is_empty(), "TWIGPINE_IPFS_API"),
                    (!self.pinata_jwt.is_empty(), "TWIGPINE_PINATA_JWT"),
                ],
            ),
            (
                cfg!(feature = "metrics"),
                "metrics",
                &[(!self.metrics_addr.is_empty(), "TWIGPINE_METRICS_ADDR")],
            ),
        ] {
            if !enabled {
                if let Some((_, setting)) = settings.iter().find(|(configured, _)| *configured) {
                    return Err(format!("{setting} requires the Cargo feature `{feature}`"));
                }
            }
        }
        Ok(())
    }

    /// Cross-field boot validation. Single-field ranges are enforced by clap; this
    /// catches combinations that ship a denial-of-service under otherwise-valid
    /// values. Call once at startup and fail fast on `Err`.
    ///
    /// `&mut self` is required so the validator can normalize `web_url` to
    /// its canonical form after validation: the configured value is
    /// advertised on public `GET /`, and any consumer reading
    /// `config.web_url` later must see the same string that was actually
    /// validated.
    pub fn validate(&mut self) -> Result<(), String> {
        self.validate_features()?;
        self.settle_default_key_paths()?;
        for alias in self.signature_aliases() {
            twigpine_core::http_sig::authority_from_url(alias)
                .map_err(|e| format!("TWIGPINE_SIGNATURE_AUTHORITIES: {e}"))?;
        }
        let accepted = self.accepted_signature_authorities();
        if accepted.len() > MAX_SIGNATURE_AUTHORITIES {
            return Err(format!(
                "TWIGPINE_PUBLIC_URL and TWIGPINE_SIGNATURE_AUTHORITIES name {} distinct \
                 authorities; at most {MAX_SIGNATURE_AUTHORITIES} are allowed, because a node \
                 checks a signature against each one",
                accepted.len()
            ));
        }
        if self.require_signature_authority && accepted.is_empty() {
            return Err(
                "TWIGPINE_REQUIRE_SIGNATURE_AUTHORITY is on but the node has no authority to \
                 check signatures against: set TWIGPINE_PUBLIC_URL or \
                 TWIGPINE_SIGNATURE_AUTHORITIES to a URL clients use"
                    .to_string(),
            );
        }
        // The origin check trusts whatever answers at a listed URL. Blank entries
        // are an unset variable passed through docker-compose.yml. Refuse here the
        // forms `NetworkGit::prepare` refuses later, so a bad entry fails startup
        // instead of failing every first sync it happens to match.
        for origin in self.mirror_origins.iter().map(|url| url.trim()) {
            if origin.is_empty() {
                continue;
            }
            let plain_https = !origin.contains('\\')
                && url::Url::parse(origin).is_ok_and(|url| {
                    url.scheme() == "https"
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.query().is_none()
                        && url.fragment().is_none()
                });
            if !plain_https {
                return Err(
                    "TWIGPINE_MIRROR_ORIGINS: every entry must be an https:// URL without \
                     credentials, query, or fragment"
                        .into(),
                );
            }
        }
        // Byte caps land in an i64 quota ledger (`as i64` at claim/session
        // admission); above i64::MAX the cast wraps negative and every admit
        // fails.
        for (name, value) in [
            ("TWIGPINE_MODEL_QUOTA_BYTES", Some(self.model_quota_bytes)),
            (
                "TWIGPINE_MODEL_NODE_QUOTA_BYTES",
                Some(self.model_node_quota_bytes),
            ),
            (
                "TWIGPINE_MODEL_MAX_SESSION_BYTES",
                self.model_max_session_bytes,
            ),
        ] {
            if let Some(v) = value {
                if v > i64::MAX as u64 {
                    return Err(format!(
                        "{name} ({v}) exceeds {i64max}, the largest value the \
                         signed quota ledger can hold",
                        i64max = i64::MAX
                    ));
                }
            }
        }
        if self.model_unclaimed_ttl_secs <= self.model_session_ttl_secs {
            return Err(format!(
                "TWIGPINE_MODEL_UNCLAIMED_TTL_SECS ({}) must exceed \
                 TWIGPINE_MODEL_SESSION_TTL_SECS ({}) so an in-progress upload \
                 is never swept under its publisher",
                self.model_unclaimed_ttl_secs, self.model_session_ttl_secs
            ));
        }
        // Concurrent git writes pin the dedicated lock pool for their whole
        // duration (connection-affine advisory lock in acquire_write). The main
        // pool no longer carries that occupancy.
        let lock_floor = self
            .max_concurrent_git_pushes
            .saturating_add(Self::DB_LOCK_POOL_NON_PUSH_HEADROOM as usize);
        if (self.db_lock_pool_max_connections as usize) < lock_floor {
            return Err(format!(
                "TWIGPINE_DB_LOCK_POOL_MAX_CONNECTIONS ({}) must be at least \
                 max_concurrent_git_pushes ({}) plus {} for non-push mutations \
                 that share the lock pool",
                self.db_lock_pool_max_connections,
                self.max_concurrent_git_pushes,
                Self::DB_LOCK_POOL_NON_PUSH_HEADROOM
            ));
        }
        if let Some(hold) = self.write_lock_hold_timeout_secs {
            if hold > self.git_service_timeout_secs {
                return Err(format!(
                    "TWIGPINE_WRITE_LOCK_HOLD_TIMEOUT_SECS ({}) must not exceed \
                     TWIGPINE_GIT_SERVICE_TIMEOUT_SECS ({}): a hold bound above the \
                     git timeout can never bind before it",
                    hold, self.git_service_timeout_secs
                ));
            }
        }
        if self.upstream_mirror_enabled && !self.enforce_owner_push {
            return Err(
                "TWIGPINE_UPSTREAM_MIRROR_ENABLED requires TWIGPINE_ENFORCE_OWNER_PUSH=true: \
                 an upstream-authoritative mirror must not accept writes from arbitrary signed identities"
                    .to_string(),
            );
        }
        let main_floor = Self::DB_POOL_APP_HEADROOM as u64;
        if (self.db_max_connections as u64) < main_floor {
            return Err(format!(
                "TWIGPINE_DB_MAX_CONNECTIONS ({}) must be at least {} for non-git \
                 database paths",
                self.db_max_connections, main_floor
            ));
        }

        // Identity is always loaded, so a directory-valued or escaping spelling
        // is boot-fatal here. Bare `identity.pem` stays legal; the p2p "must
        // include a dedicated directory" rule is not imported.
        if self.key_path.starts_with("~/") {
            let suffix = &self.key_path[2..];
            if crate::key_files::tilde_suffix_escapes_home(suffix) {
                return Err(format!(
                    "TWIGPINE_KEY ({}) must stay inside the home directory after `~/` \
                     expansion; rooted suffixes such as `~//etc/identity.pem`, drive-prefixed \
                     suffixes, and `..` traversal are refused",
                    self.key_path
                ));
            }
        }
        let identity_key_path = self.resolved_key_path();
        if self.key_path.starts_with("~/") && identity_key_path == Path::new(&self.key_path) {
            return Err(format!(
                "TWIGPINE_KEY ({}) starts with `~/` but no home directory could be resolved, \
                 so it would name a literal `~` directory relative to the working directory. \
                 Set an absolute path such as /data/keys/identity.pem.",
                self.key_path
            ));
        }
        if crate::key_files::path_denotes_a_directory(&identity_key_path, Some(&self.key_path))
            || identity_key_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!(
                "TWIGPINE_KEY ({}) must name a key file, not a directory; a trailing separator, \
                 a final `.` or `..` component, and `..` traversal are refused so the path \
                 cannot retarget a parent",
                self.key_path
            ));
        }

        // P2P is optional: an HTTP-only node with TWIGPINE_P2P_PORT=0 never loads
        // or creates this key, so refusing startup on an unused path would be a
        // silent outage with no security benefit.
        #[cfg(feature = "p2p")]
        if self.p2p_port > 0 {
            // A p2p key path naming no directory puts the node's private key in
            // whatever directory the process was started from. The node cannot
            // protect that: `ensure_key_dir` would have to chmod a directory the
            // operator never nominated as a key directory, and a directory it
            // cannot secure is one where any local user with write access can
            // replace the key and choose the node's libp2p identity. Refuse it here,
            // where the denial actually stops the process, rather than in the p2p
            // start path, where main.rs logs the error and keeps serving with a
            // green /health.
            //
            // Decided lexically on the resolved path: `canonicalize` would fail on a
            // parent that does not exist yet (the shipped `~/.twigpine` default, and
            // every container's first boot), and comparing against the process
            // working directory would reject `/data/p2p.key` under the image's
            // WORKDIR, an absolute directory the operator did name.
            // `resolved_p2p_key_path` expands a leading `~/` only when a home
            // directory is resolvable, and otherwise hands back the literal string.
            // That would leave the shipped default naming a directory called `~`
            // relative to wherever the process started, which is a real directory
            // the node would create and chmod, and whose location moves with the
            // working directory. It passes the check below because `~` is an
            // ordinary path component, so it has to be caught separately.
            if self.p2p_key_path.starts_with("~/") {
                let suffix = &self.p2p_key_path[2..];
                if crate::key_files::tilde_suffix_escapes_home(suffix) {
                    return Err(format!(
                        "TWIGPINE_P2P_KEY ({}) must stay inside the home directory after `~/` \
                         expansion; rooted suffixes such as `~//etc/p2p.key`, drive-prefixed \
                         suffixes, and `..` traversal are refused",
                        self.p2p_key_path
                    ));
                }
            }
            let p2p_key_path = self.resolved_p2p_key_path();
            if self.p2p_key_path.starts_with("~/") && p2p_key_path == Path::new(&self.p2p_key_path)
            {
                return Err(format!(
                    "TWIGPINE_P2P_KEY ({}) starts with `~/` but no home directory could be resolved, \
                     so it would name a literal `~` directory relative to the working directory. \
                     Set an absolute path such as /data/keys/p2p.key.",
                    self.p2p_key_path
                ));
            }
            // Lexical only: this runs before the listener binds and its
            // failure stops the node, so it must not decide anything about
            // live filesystem objects. Storage faults belong to the load path,
            // which degrades instead of exiting.
            let _ =
                crate::key_files::validate_p2p_key_config(&p2p_key_path, Some(&self.p2p_key_path))
                    .map_err(|e| e.to_string())?;
        }

        // TWIGPINE_WEB_URL is advertised in GET / so the CLI can print a working
        // View: link. Clap maps "" to Some("") which would produce a broken URL;
        // reject early instead of serving a malformed link. Non-blank values must
        // additionally parse as an absolute http(s) URL — the CLI appends
        // `/{owner}/{repo}` to it, so scheme-less hosts ("gitlawb.com") and other
        // garbage would render links no browser can follow.
        if let Some(raw) = &self.web_url {
            match validate_web_url(raw) {
                Ok(()) => {}
                Err(reason) => {
                    return Err(format!(
                        "TWIGPINE_WEB_URL {reason} — \
                         set it to an absolute URL like https://gitlawb.com or leave it unset."
                    ));
                }
            }
            // Normalize to one canonical form so every consumer (the regular
            // and degraded `GET /` handlers, anyone who reads
            // `config.web_url` directly) sees the same string that was
            // actually validated. The CLI's own defensive trim would paper
            // over the divergence on the `View:` line, but that hides the
            // bug from any other consumer that parses the value verbatim.
            let canonical = raw
                .trim()
                .parse::<url::Url>()
                .map(|u| u.to_string())
                .map_err(|_| "is not a valid absolute URL".to_string())?;
            if canonical != *raw {
                self.web_url = Some(canonical);
            }
        }

        Ok(())
    }
}

/// Validate a `web_url` value for use as a browser-reachable base URL.
/// Blank values are rejected (clap maps `--web-url ""` to `Some("")`), and
/// non-blank values must parse as absolute `http`/`https` URLs with no
/// query, fragment, or userinfo — the CLI treats this as a string prefix
/// to append paths to, so anything else produces links no browser can
/// follow (`?a=1/owner/repo` puts the repo path inside the query string);
/// and userinfo is rejected outright because the configured value is
/// published on public `GET /` and reprinted on the CLI's `View:` line,
/// so an accidentally configured password would land in public metadata,
/// terminal scrollback, and CI logs.
pub(crate) fn validate_web_url(raw: &str) -> Result<(), String> {
    if raw.trim().is_empty() {
        return Err("must not be empty or whitespace-only".into());
    }
    let parsed: url::Url = raw
        .trim()
        .parse()
        .map_err(|_| "is not a valid absolute URL".to_string())?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => return Err(format!("must use http or https, got '{other}:'")),
    }
    // url::Url cannot represent a URL without a host for http/https schemes, so
    // reaching here guarantees an absolute browser-usable base.
    if parsed.query().is_some() {
        return Err(
            "must not contain a query string — it is used as a path prefix for View links".into(),
        );
    }
    if parsed.fragment().is_some() {
        return Err(
            "must not contain a fragment — it is used as a path prefix for View links".into(),
        );
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "must not contain a username or password — it is advertised publicly and printed on the View: line"
                .into(),
        );
    }
    // Bidi/control bytes can hide behind percent-encoding: a literal scan of
    // the wire form misses `.../%E2%80%AE` even though a browser decodes it
    // into a reordering character on the rendered View: link. Check the
    // decoded host and path before the value is advertised on GET / (INV-6).
    let host = parsed.host_str().unwrap_or("");
    let decoded_path = percent_encoding::percent_decode_str(parsed.path()).decode_utf8_lossy();
    if host
        .chars()
        .chain(decoded_path.chars())
        .any(|c| c.is_control() || twigpine_core::sanitize::is_bidi_format(c))
    {
        return Err(
            "must not contain control or bidi characters, even percent-encoded — the View: line is terminal output"
                .into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_interval_hours_enforces_contract_window() {
        assert_eq!(
            Config::parse_from(["twigpine-node"]).heartbeat_interval_hours,
            20
        );
        for (value, hours) in [("1", 1), ("23", 23)] {
            assert_eq!(
                Config::parse_from(["twigpine-node", "--heartbeat-interval-hours", value])
                    .heartbeat_interval_hours,
                hours
            );
        }
        for value in ["0", "24"] {
            assert!(
                Config::try_parse_from(["twigpine-node", "--heartbeat-interval-hours", value])
                    .is_err(),
                "heartbeat interval of {value} hours must be rejected"
            );
        }
    }

    #[test]
    fn model_hosting_is_off_by_default_with_expected_budgets() {
        let config = Config::parse_from(["twigpine-node"]);
        assert!(!config.model_hosting_enabled);
        assert_eq!(config.model_quota_bytes, 256 << 30);
        assert_eq!(config.model_node_quota_bytes, 1 << 40);
        assert_eq!(config.model_unclaimed_ttl_secs, 86_400);
        assert_eq!(config.model_session_ttl_secs, 43_200);
        assert_eq!(config.model_max_session_bytes, None);
        assert_eq!(
            config.effective_model_max_session_bytes(),
            config.model_quota_bytes
        );
        assert_eq!(config.blockstore_dir, PathBuf::from("./data/model-blocks"));
        assert_eq!(config.blockstore_s3_bucket, "");
    }

    #[test]
    fn model_hosting_flags_parse() {
        let config = Config::parse_from([
            "twigpine-node",
            "--model-hosting-enabled",
            "--model-quota-bytes",
            "1024",
            "--model-node-quota-bytes",
            "4096",
            "--model-unclaimed-ttl-secs",
            "60",
            "--model-session-ttl-secs",
            "30",
            "--model-max-session-bytes",
            "2048",
            "--blockstore-dir",
            "/var/lib/node/blocks",
            "--blockstore-s3-bucket",
            "model-blocks",
        ]);
        assert!(config.model_hosting_enabled);
        assert_eq!(config.model_quota_bytes, 1024);
        assert_eq!(config.model_node_quota_bytes, 4096);
        assert_eq!(config.model_unclaimed_ttl_secs, 60);
        assert_eq!(config.model_session_ttl_secs, 30);
        assert_eq!(config.effective_model_max_session_bytes(), 2048);
        assert_eq!(config.blockstore_dir, PathBuf::from("/var/lib/node/blocks"));
        assert_eq!(config.blockstore_s3_bucket, "model-blocks");
    }

    #[test]
    fn model_unclaimed_ttl_must_exceed_session_ttl() {
        let parse = |unclaimed: &str, session: &str| {
            let mut config = Config::parse_from([
                "twigpine-node",
                "--model-unclaimed-ttl-secs",
                unclaimed,
                "--model-session-ttl-secs",
                session,
            ]);
            config.validate()
        };
        // Reversed and equal both let the sweep delete blocks under an open
        // upload session.
        let reversed = parse("30", "60").unwrap_err();
        assert!(
            reversed.contains("TWIGPINE_MODEL_UNCLAIMED_TTL_SECS"),
            "{reversed}"
        );
        assert!(parse("60", "60").is_err());
        assert!(parse("61", "60").is_ok());
        // The shipped defaults satisfy the rule.
        let mut defaults = Config::parse_from(["twigpine-node"]);
        defaults.validate().unwrap();
    }

    #[test]
    fn tigris_archive_cap_defaults_and_parses() {
        assert_eq!(
            Config::parse_from(["twigpine-node"]).max_tigris_archive_bytes,
            crate::storage::archive::DEFAULT_MAX_ARCHIVE_BYTES
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--max-tigris-archive-bytes", "12345"])
                .max_tigris_archive_bytes,
            12_345
        );
        // The bucket is global for admin subcommands, so its archive ceiling is too.
        assert_eq!(
            Config::parse_from([
                "twigpine-node",
                "purge-spam",
                "--max-tigris-archive-bytes",
                "12345",
            ])
            .max_tigris_archive_bytes,
            12_345
        );
    }

    #[test]
    fn upstream_mirror_worker_is_default_off_and_bounded() {
        let mut config = Config::parse_from(["twigpine-node"]);
        assert!(!config.upstream_mirror_enabled);
        assert_eq!(config.upstream_mirror_interval_secs, 300);
        assert_eq!(config.upstream_mirror_fetch_timeout_secs, 600);
        assert_eq!(config.upstream_mirror_page_size, 100);
        config.validate().unwrap();

        assert!(
            Config::try_parse_from(["twigpine-node", "--upstream-mirror-interval-secs", "4",])
                .is_err()
        );
        assert!(
            Config::try_parse_from(["twigpine-node", "--upstream-mirror-page-size", "0",]).is_err()
        );
    }

    #[test]
    fn upstream_mirror_worker_requires_owner_push_enforcement() {
        // enforce_owner_push defaults true on main, so the only unsafe shape
        // is the explicit opt-out: mirror enabled plus enforcement refused.
        let mut unsafe_config = Config::parse_from([
            "twigpine-node",
            "--upstream-mirror-enabled",
            "--enforce-owner-push",
            "false",
        ]);
        let error = unsafe_config.validate().unwrap_err();
        assert!(error.contains("TWIGPINE_ENFORCE_OWNER_PUSH=true"));

        Config::parse_from([
            "twigpine-node",
            "--upstream-mirror-enabled",
            "--enforce-owner-push",
            "true",
        ])
        .validate()
        .unwrap();
        // The default posture alone also validates: enforcement is on.
        Config::parse_from(["twigpine-node", "--upstream-mirror-enabled"])
            .validate()
            .unwrap();
    }

    #[test]
    fn lock_pool_size_defaults_to_40_and_rejects_zero() {
        assert_eq!(
            Config::parse_from(["twigpine-node"]).db_lock_pool_max_connections,
            40
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--db-lock-pool-max-connections", "8"])
                .db_lock_pool_max_connections,
            8
        );
        // A zero-sized lock pool would deny every write, so clap must reject it
        // rather than let a node boot into a state where no repo can be written.
        assert!(
            Config::try_parse_from(["twigpine-node", "--db-lock-pool-max-connections", "0"])
                .is_err()
        );
    }

    #[test]
    fn git_service_timeout_defaults_to_600_and_rejects_zero() {
        assert_eq!(
            Config::parse_from(["twigpine-node"]).git_service_timeout_secs,
            600
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--git-service-timeout-secs", "30"])
                .git_service_timeout_secs,
            30
        );
        // 0 is a footgun (immediate-504 on every request); clap must reject it.
        assert!(
            Config::try_parse_from(["twigpine-node", "--git-service-timeout-secs", "0"]).is_err()
        );
    }

    #[test]
    fn write_lock_hold_timeout_defaults_to_git_budget_and_rejects_zero() {
        let default = Config::parse_from(["twigpine-node"]);
        assert_eq!(default.write_lock_hold_timeout_secs, None);
        assert_eq!(
            default.write_lock_hold_timeout(),
            std::time::Duration::from_secs(default.git_service_timeout_secs),
            "an unset hold bound tracks the git service budget so every push keeps its stated budget"
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--write-lock-hold-timeout-secs", "120"])
                .write_lock_hold_timeout_secs,
            Some(120)
        );
        // 0 would expire every write guard the instant its lock lands; clap
        // must reject it rather than boot a node that can never write.
        assert!(
            Config::try_parse_from(["twigpine-node", "--write-lock-hold-timeout-secs", "0"])
                .is_err()
        );
        // Above the 100-year ceiling every derived deadline can represent.
        assert!(Config::try_parse_from([
            "twigpine-node",
            "--write-lock-hold-timeout-secs",
            "3153600001"
        ])
        .is_err());
    }

    /// An unset hold bound must not turn a lowered git timeout into a boot
    /// failure: the effective bound simply tracks the configured git budget
    /// down with it.
    #[test]
    fn write_lock_hold_timeout_unset_tracks_a_lowered_git_budget() {
        let mut config = Config::parse_from(["twigpine-node", "--git-service-timeout-secs", "120"]);
        config
            .validate()
            .expect("a lowered git timeout with the hold bound unset must validate");
        assert_eq!(
            config.write_lock_hold_timeout(),
            std::time::Duration::from_secs(120)
        );
    }

    /// `validate()` rejects a hold bound above the git service timeout: such a
    /// bound can never bind before the git op's own timeout, so accepting it
    /// would let an operator believe a bound exists that never fires.
    #[test]
    fn write_lock_hold_timeout_must_not_exceed_the_git_budget() {
        // Equality is legal: the bound fires exactly at the git timeout.
        Config::parse_from([
            "twigpine-node",
            "--git-service-timeout-secs",
            "600",
            "--write-lock-hold-timeout-secs",
            "600",
        ])
        .validate()
        .expect("hold bound equal to the git budget must validate");

        Config::parse_from([
            "twigpine-node",
            "--git-service-timeout-secs",
            "600",
            "--write-lock-hold-timeout-secs",
            "120",
        ])
        .validate()
        .expect("hold bound below the git budget must validate");

        let mut over = Config::parse_from([
            "twigpine-node",
            "--git-service-timeout-secs",
            "60",
            "--write-lock-hold-timeout-secs",
            "61",
        ]);
        assert!(
            over.validate().is_err(),
            "a hold bound above the git service timeout must be rejected at boot"
        );
    }

    #[test]
    fn model_byte_caps_stop_at_the_i64_ledger_bound() {
        let mut ok = Config::parse_from(["twigpine-node"]);
        ok.validate().expect("defaults validate");
        let mut at_max = Config::parse_from([
            "twigpine-node",
            "--model-quota-bytes",
            "9223372036854775807",
            "--model-node-quota-bytes",
            "9223372036854775807",
            "--model-max-session-bytes",
            "9223372036854775807",
        ]);
        assert!(at_max.validate().is_ok(), "i64::MAX is the last valid cap");
        for flag in [
            "--model-quota-bytes",
            "--model-node-quota-bytes",
            "--model-max-session-bytes",
        ] {
            let mut over = Config::parse_from(["twigpine-node", flag, "9223372036854775808"]);
            assert!(over.validate().is_err(), "{flag} above i64::MAX");
        }
    }

    #[test]
    fn require_signature_authority_ships_off() {
        assert!(
            !Config::parse_from(["twigpine-node"]).require_signature_authority,
            "the staged flag must default to false"
        );
        assert!(
            Config::parse_from(["twigpine-node", "--require-signature-authority"])
                .require_signature_authority
        );
    }

    #[test]
    fn require_pq_auth_ships_off() {
        // The DECLARED default, read off the parser: `parse_from` consults the
        // process environment, so an operator's `TWIGPINE_REQUIRE_PQ_AUTH`
        // would decide this assertion instead of the crate.
        use clap::CommandFactory;
        let cmd = Config::command();
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "require_pq_auth")
            .expect("the argument must exist");
        assert_eq!(
            arg.get_default_values(),
            ["false"],
            "post-quantum authentication is opt-in while Ed25519 clients transition"
        );
        assert!(Config::parse_from(["twigpine-node", "--require-pq-auth"]).require_pq_auth);
    }

    fn authority_config(public_url: Option<&str>, aliases: &[&str], require: bool) -> Config {
        let mut c = Config::parse_from(["twigpine-node"]);
        c.public_url = public_url.map(str::to_string);
        c.signature_authorities = aliases.iter().map(|s| s.to_string()).collect();
        c.require_signature_authority = require;
        c
    }

    #[test]
    fn accepted_signature_authorities_normalize_and_dedupe() {
        let c = authority_config(
            Some("https://Node.Example:443"),
            &["https://node.fly.dev", "https://NODE.example"],
            false,
        );
        assert_eq!(
            c.accepted_signature_authorities(),
            ["node.example", "node.fly.dev"]
        );
    }

    #[test]
    fn an_unparseable_public_url_contributes_nothing_and_does_not_block_start() {
        let mut c = authority_config(Some("not a url"), &[], false);
        assert!(c.accepted_signature_authorities().is_empty());
        assert!(
            c.validate().is_ok(),
            "a public_url accepted before this change must not stop the node starting"
        );
    }

    /// #885: over plain http anyone on the path could answer as a listed origin.
    #[test]
    fn mirror_origins_must_be_https() {
        let with = |origins: &str| {
            Config::try_parse_from(["twigpine-node", "--mirror-origins", origins])
                .unwrap()
                .validate()
        };
        // docker-compose.yml passes an empty value when the variable is unset.
        for ok in [
            "",
            "https://a.example",
            "https://a.example/, https://b.example:8443",
            "https://a.example/some/path",
        ] {
            assert_eq!(with(ok), Ok(()), "{ok:?}");
        }
        for bad in [
            "http://a.example",
            "https://a.example, http://b.example",
            "http://127.0.0.1:7545",
            "a.example",
            // Forms `NetworkGit::prepare` refuses: accepting them here would
            // fail every first sync that matched the entry.
            "https://user:pw@a.example",
            "https://a.example/?token=x",
            "https://a.example/#frag",
            "https://a.example\\evil.test",
        ] {
            let err = with(bad).expect_err(bad);
            assert!(err.contains("TWIGPINE_MIRROR_ORIGINS"), "{bad}: {err}");
        }
    }

    #[test]
    fn requiring_authority_with_no_accepted_authority_refuses_start() {
        let mut none = authority_config(None, &[], true);
        let err = none.validate().unwrap_err();
        assert!(
            err.contains("set TWIGPINE_PUBLIC_URL or TWIGPINE_SIGNATURE_AUTHORITIES"),
            "{err}"
        );
        let mut garbage = authority_config(Some("not a url"), &[], true);
        assert!(garbage.validate().is_err());
        let mut alias_only = authority_config(None, &["https://node.example"], true);
        assert!(alias_only.validate().is_ok());
        let mut url_only = authority_config(Some("https://node.example"), &[], true);
        assert!(url_only.validate().is_ok());
    }

    #[test]
    fn the_accepted_authority_set_is_capped_at_eight() {
        let eight: Vec<String> = (0..8).map(|i| format!("https://a{i}.example")).collect();
        let eight: Vec<&str> = eight.iter().map(String::as_str).collect();
        let mut over = authority_config(Some("https://node.example"), &eight, false);
        assert!(over.validate().is_err(), "public_url plus 8 aliases is 9");
        let mut at_cap = authority_config(Some("https://a0.example"), &eight, false);
        assert!(
            at_cap.validate().is_ok(),
            "duplicates of public_url do not count twice"
        );
    }

    #[test]
    fn an_alias_that_is_not_an_http_url_refuses_start() {
        for alias in [
            "not a url",
            "node.example",
            "https://u@node.example",
            "https://[not-an-ip]",
        ] {
            let mut c = authority_config(Some("https://node.example"), &[alias], false);
            assert!(c.validate().is_err(), "{alias:?}");
        }
    }

    #[test]
    fn invalid_authority_alias_diagnostic_does_not_echo_credentials() {
        let mut c = authority_config(
            None,
            &["https://example-user:example-pass@node.example"],
            true,
        );
        let err = c.validate().unwrap_err();
        assert!(err.starts_with("TWIGPINE_SIGNATURE_AUTHORITIES:"), "{err}");
        assert!(err.contains("userinfo is not allowed"), "{err}");
        assert!(!err.contains("example-user"), "{err}");
        assert!(!err.contains("example-pass"), "{err}");
    }

    /// `TWIGPINE_SIGNATURE_AUTHORITIES=` (set but empty) means no aliases, not
    /// a malformed one that stops the node starting.
    #[test]
    fn an_empty_alias_entry_is_ignored() {
        let mut c = authority_config(Some("https://node.example"), &["", " "], false);
        assert!(c.validate().is_ok());
        assert_eq!(c.accepted_signature_authorities(), ["node.example"]);
    }

    #[test]
    fn require_signature_nonce_ships_off() {
        assert!(
            !Config::parse_from(["twigpine-node"]).require_signature_nonce,
            "the staged flag must default to false"
        );
        assert!(
            Config::parse_from(["twigpine-node", "--require-signature-nonce"])
                .require_signature_nonce
        );
    }

    /// Child half of [`nonce_flag_env_values_never_silently_enforce`]. It runs in
    /// a subprocess with `TWIGPINE_REQUIRE_SIGNATURE_NONCE` set, because setting
    /// that variable in-process would race every other test that parses a
    /// `Config` and would take the whole binary down if the value were invalid.
    #[test]
    #[ignore = "driven as a subprocess by nonce_flag_env_values_never_silently_enforce"]
    fn nonce_flag_env_probe() {
        match Config::try_parse_from(["twigpine-node"]) {
            Ok(config) => println!("PROBE:ok:{}", config.require_signature_nonce),
            Err(_) => println!("PROBE:err"),
        }
    }

    /// The flag is read as a boolean, not as "is the variable present". An
    /// operator writing `TWIGPINE_REQUIRE_SIGNATURE_NONCE=0` (or leaving it
    /// empty) must never end up enforcing.
    #[test]
    fn nonce_flag_env_values_never_silently_enforce() {
        fn probe(value: &str) -> String {
            let out = std::process::Command::new(
                std::env::current_exe().expect("path to the test binary"),
            )
            .args([
                "--exact",
                "config::tests::nonce_flag_env_probe",
                "--ignored",
                "--nocapture",
            ])
            .env("TWIGPINE_REQUIRE_SIGNATURE_NONCE", value)
            .output()
            .expect("run the env probe");
            let stdout = String::from_utf8_lossy(&out.stdout);
            stdout
                .lines()
                .find(|l| l.starts_with("PROBE:"))
                .unwrap_or("PROBE:missing")
                .to_string()
        }

        // The probe can observe enforcement, so a "never true" assertion below
        // is not vacuous.
        assert_eq!(probe("true"), "PROBE:ok:true");

        for value in ["false", "0", ""] {
            let observed = probe(value);
            assert_ne!(
                observed, "PROBE:ok:true",
                "TWIGPINE_REQUIRE_SIGNATURE_NONCE={value:?} must not enforce, got {observed}"
            );
        }
        assert_eq!(
            probe("false"),
            "PROBE:ok:false",
            "the documented disable value must parse to false, not error"
        );
    }

    /// #174 (RED-before/GREEN-after): the upper bound is what keeps every duration
    /// derived from this knob in range — the lease steal bound's `* 2 + 60` on the write
    /// path, and the `Instant::now() + Duration::from_secs(..)` deadlines in
    /// `build_filtered_pack` / `blob_paths` on the serve path, which panic on overflow in
    /// release builds too. Checked at parse time so no reachable configuration can carry a
    /// value those sites cannot represent.
    ///
    /// The pre-existing "set it very large to disable the bound" settings are asserted
    /// alongside the rejections on purpose. The bound exists to exclude unrepresentable
    /// values, not to impose a view of a reasonable timeout, so a node that has been
    /// running on ~31 years must not start failing at boot on upgrade.
    #[test]
    fn git_service_timeout_rejects_values_no_derived_duration_can_represent() {
        let parse = |secs: u64| {
            Config::try_parse_from([
                "twigpine-node",
                "--git-service-timeout-secs",
                &secs.to_string(),
            ])
        };

        // Large "disable the bound" values that predate the ceiling still parse.
        for disable in [1_000_000_000, 999_999_999] {
            assert_eq!(
                parse(disable)
                    .unwrap_or_else(|e| panic!("{disable} was a working setting: {e}"))
                    .git_service_timeout_secs,
                disable
            );
        }

        // At the ceiling: accepted, and every derived duration still fits.
        let at_max =
            parse(GIT_SERVICE_TIMEOUT_SECS_MAX).expect("the documented maximum must parse");
        assert_eq!(
            at_max.git_service_timeout_secs,
            GIT_SERVICE_TIMEOUT_SECS_MAX
        );
        assert!(at_max
            .git_service_timeout_secs
            .checked_mul(2)
            .and_then(|v| v.checked_add(60))
            .is_some());
        assert!(std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(
                at_max.git_service_timeout_secs
            ))
            .is_some());

        // Past the ceiling, and the top of the u64 range clap used to accept — the value
        // that panics `Instant::now() + Duration::from_secs(..)` outright.
        for over in [GIT_SERVICE_TIMEOUT_SECS_MAX + 1, u64::MAX] {
            assert!(
                parse(over).is_err(),
                "{over} is past the representable ceiling and must be rejected at parse time"
            );
        }
        assert!(std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(u64::MAX))
            .is_none());
    }

    #[test]
    fn max_concurrent_pin_tasks_defaults_and_rejects_out_of_range() {
        assert_eq!(
            Config::parse_from(["twigpine-node"]).max_concurrent_pin_tasks,
            8
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--max-concurrent-pin-tasks", "2"])
                .max_concurrent_pin_tasks,
            2
        );
        assert!(
            Config::try_parse_from(["twigpine-node", "--max-concurrent-pin-tasks", "0"]).is_err()
        );
        assert!(
            Config::try_parse_from(["twigpine-node", "--max-concurrent-pin-tasks", "1048577"])
                .is_err()
        );
    }

    #[test]
    fn max_concurrent_git_ops_defaults_and_rejects_out_of_range() {
        assert_eq!(
            Config::parse_from(["twigpine-node"]).max_concurrent_git_ops,
            128
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--max-concurrent-git-ops", "8"])
                .max_concurrent_git_ops,
            8
        );
        // 0 permits would shed every served-git request with a 503; clap must reject it.
        assert!(
            Config::try_parse_from(["twigpine-node", "--max-concurrent-git-ops", "0"]).is_err()
        );
        // Above the ceiling would panic tokio's Semaphore::new at boot (permits >
        // usize::MAX >> 3); clap must reject it as a clean CLI error instead.
        assert!(
            Config::try_parse_from(["twigpine-node", "--max-concurrent-git-ops", "1048577"])
                .is_err()
        );
        // The ceiling itself is accepted.
        assert_eq!(
            Config::parse_from(["twigpine-node", "--max-concurrent-git-ops", "1048576"])
                .max_concurrent_git_ops,
            1_048_576
        );
    }

    #[test]
    fn max_concurrent_git_pushes_defaults_and_rejects_out_of_range() {
        assert_eq!(
            Config::parse_from(["twigpine-node"]).max_concurrent_git_pushes,
            32
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--max-concurrent-git-pushes", "8"])
                .max_concurrent_git_pushes,
            8
        );
        // 0 permits would shed every push with a 503; clap must reject it.
        assert!(
            Config::try_parse_from(["twigpine-node", "--max-concurrent-git-pushes", "0"]).is_err()
        );
        // Above the ceiling would panic tokio's Semaphore::new at boot; clap rejects it.
        assert!(Config::try_parse_from([
            "twigpine-node",
            "--max-concurrent-git-pushes",
            "1048577"
        ])
        .is_err());
        assert_eq!(
            Config::parse_from(["twigpine-node", "--max-concurrent-git-pushes", "1048576"])
                .max_concurrent_git_pushes,
            1_048_576
        );
    }

    #[test]
    fn max_concurrent_ipfs_walks_defaults_and_rejects_out_of_range() {
        assert_eq!(
            Config::parse_from(["twigpine-node"]).max_concurrent_ipfs_walks,
            32
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--max-concurrent-ipfs-walks", "4"])
                .max_concurrent_ipfs_walks,
            4
        );
        // 0 permits would shed every /ipfs walk with a 503; clap must reject it.
        assert!(
            Config::try_parse_from(["twigpine-node", "--max-concurrent-ipfs-walks", "0"]).is_err()
        );
        // Above the ceiling would panic tokio's Semaphore::new at boot; clap rejects it.
        assert!(Config::try_parse_from([
            "twigpine-node",
            "--max-concurrent-ipfs-walks",
            "1048577"
        ])
        .is_err());
        assert_eq!(
            Config::parse_from(["twigpine-node", "--max-concurrent-ipfs-walks", "1048576"])
                .max_concurrent_ipfs_walks,
            1_048_576
        );
    }

    /// U4 (#173): the repair sweep's bounds are conservative by default and a batch of
    /// 0 (a sweep that walks nothing and never terminates) is a CLI error, not a
    /// runtime hang. The delay does accept 0, for tests and one-off operational runs.
    #[test]
    fn pin_repair_sweep_knobs_default_conservatively() {
        let c = Config::parse_from(["twigpine-node"]);
        assert_eq!(c.pin_repair_sweep_batch, 64);
        assert_eq!(c.pin_repair_sweep_delay_secs, 60);

        assert!(
            Config::try_parse_from(["twigpine-node", "--pin-repair-sweep-batch", "0"]).is_err()
        );
        assert!(
            Config::try_parse_from(["twigpine-node", "--pin-repair-sweep-batch", "100001"])
                .is_err()
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--pin-repair-sweep-batch", "8"])
                .pin_repair_sweep_batch,
            8
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--pin-repair-sweep-delay-secs", "0"])
                .pin_repair_sweep_delay_secs,
            0
        );
        assert!(Config::try_parse_from([
            "twigpine-node",
            "--pin-repair-sweep-delay-secs",
            "86401"
        ])
        .is_err());
    }

    #[test]
    fn queue_lifecycle_knobs_default_conservatively() {
        let c = Config::parse_from(["twigpine-node"]);
        // 7-day retention matches the v30 partial index comment
        // and the spec at .gravirei/plans/state-model-durable-post-receive.md.
        assert_eq!(c.queue_retention_days, 7);
        // 1000 rows per pass matches DRAIN_PER_PASS_LIMIT in durable_outbox.
        assert_eq!(c.queue_purge_batch, 1000);

        assert_eq!(
            Config::parse_from(["twigpine-node", "--queue-retention-days", "30"])
                .queue_retention_days,
            30
        );
        assert!(Config::try_parse_from(["twigpine-node", "--queue-retention-days", "0"]).is_err());
        assert!(
            Config::try_parse_from(["twigpine-node", "--queue-retention-days", "366"]).is_err()
        );

        assert_eq!(
            Config::parse_from(["twigpine-node", "--queue-purge-batch", "500"]).queue_purge_batch,
            500
        );
        assert!(Config::try_parse_from(["twigpine-node", "--queue-purge-batch", "0"]).is_err());
    }

    #[test]
    fn ipfs_walk_per_source_defaults_and_rejects_out_of_range() {
        assert_eq!(
            Config::parse_from(["twigpine-node"]).ipfs_walk_per_source,
            4
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--ipfs-walk-per-source", "2"])
                .ipfs_walk_per_source,
            2
        );
        // 0 would shed every /ipfs walk from a keyed source; clap must reject it.
        assert!(Config::try_parse_from(["twigpine-node", "--ipfs-walk-per-source", "0"]).is_err());
        assert!(
            Config::try_parse_from(["twigpine-node", "--ipfs-walk-per-source", "1048577"]).is_err()
        );
    }

    /// The legacy-probe budget and the expensive-walk cap are SEPARATE knobs with
    /// different defaults. They were one field until the probe budget and the walk cap
    /// were split apart, so assert both defaults here: a future collapse back into one
    /// field silently gives one of the two the other's default.
    #[test]
    fn ipfs_probe_and_walk_knobs_default_apart_and_reject_out_of_range() {
        let default = Config::parse_from(["twigpine-node"]);
        assert_eq!(default.ipfs_max_legacy_probes, 256, "legacy-probe budget");
        assert_eq!(default.ipfs_max_repos_walked, 64, "expensive-walk cap");

        assert_eq!(
            Config::parse_from(["twigpine-node", "--ipfs-max-legacy-probes", "8"])
                .ipfs_max_legacy_probes,
            8
        );
        // 0 would probe no repos (serve nothing); clap must reject it.
        assert!(
            Config::try_parse_from(["twigpine-node", "--ipfs-max-legacy-probes", "0"]).is_err()
        );
        assert!(
            Config::try_parse_from(["twigpine-node", "--ipfs-max-legacy-probes", "1048577"])
                .is_err()
        );
        assert!(Config::try_parse_from(["twigpine-node", "--ipfs-max-repos-walked", "0"]).is_err());
    }

    /// The `TWIGPINE_IPFS_MAX_LEGACY_PROBES` knob must actually reach the legacy-probe
    /// budget it advertises: production seeds `ipfs_max_legacy_probes` from this helper,
    /// so the knob is a no-op unless the helper reflects it. RED while the helper returns
    /// the hardcoded `MAX_LEGACY_PROBES_PER_REQUEST` (256 regardless of the knob), GREEN
    /// once it reads the knob.
    #[test]
    fn ipfs_max_legacy_probes_wires_the_legacy_probe_budget() {
        use crate::state::AppState;
        // Knob set to 1 → a one-probe legacy budget.
        let one = Config::parse_from(["twigpine-node", "--ipfs-max-legacy-probes", "1"]);
        assert_eq!(
            AppState::ipfs_legacy_probe_budget(&one),
            1,
            "the knob must control the legacy-probe budget, not be ignored"
        );
        // Unset knob preserves the shipped 256-probe behaviour.
        let default = Config::parse_from(["twigpine-node"]);
        assert_eq!(
            AppState::ipfs_legacy_probe_budget(&default),
            256,
            "the default knob keeps the shipped 256-probe budget"
        );
        assert_eq!(
            AppState::ipfs_legacy_probe_budget(&default),
            crate::api::ipfs::MAX_LEGACY_PROBES_PER_REQUEST,
            "the default budget equals the constant it replaced"
        );
        // Ceiling guard: the knob never governs the history-walk ceiling, which must
        // stay at MAX_PIN_SOURCES + 1 or a provenanced full source set false-503s.
        assert!(
            crate::api::ipfs::MAX_HISTORY_WALKS_PER_REQUEST > crate::db::MAX_PIN_SOURCES as u32,
            "the history-walk ceiling is independent of the repos-walked knob"
        );
    }

    /// The `/ipfs` work-budget capacity is DERIVED from the route limit (R6, KTD6), with
    /// a hard floor of one complete COMBINED resolution per window: the provenance
    /// phase's walk term plus a full legacy search (the effective
    /// `ipfs_max_legacy_probes` plus the row ceiling's page toll). This guards the
    /// derived default so a single default-config deep search never self-throttles
    /// mid-scan and recreates the F6 admit-then-429 for a legitimate caller. A
    /// `RateLimiter` sized to the derived budget must admit the whole budget back to
    /// back.
    #[test]
    fn ipfs_work_budget_derives_from_route_limit_and_clears_the_probe_floor() {
        use crate::state::AppState;

        // Default config: derived work budget = max(route 600, probe budget 256) = 600,
        // comfortably above the 256-probe floor.
        let default = Config::parse_from(["twigpine-node"]);
        let budget = AppState::ipfs_work_budget(&default);
        assert_eq!(budget, 600, "default derives max(route 600, probe 256)");
        assert!(
            budget >= AppState::ipfs_legacy_probe_budget(&default) as usize,
            "the work budget must clear one full legacy search per window"
        );

        // Tight route limit (1): the floor lifts the work budget to one complete
        // COMBINED resolution, the 256-probe budget PLUS the page toll a 2048-row
        // ceiling costs at 128 rows per page (16) PLUS the provenance phase's walk term
        // min(17, 64) = 17, so 289, NOT down to 1. The provenance walks come off the
        // same bucket before the fallback runs, so a floor without that term hands the
        // legacy search a bucket the provenance phase already spent from. This case
        // also carries the walk term's ABOVE-constant direction: the repos-walked knob
        // is at its default 64, so `MAX_HISTORY_WALKS_PER_REQUEST` (17) is what binds.
        let tight = Config::parse_from(["twigpine-node", "--ipfs-rate-limit", "1"]);
        assert_eq!(
            AppState::ipfs_work_budget(&tight),
            289,
            "a tight route limit is floored at probes + pages + walks \
             (256 + 16 + min(17, 64) = 17), not clamped to 1"
        );

        // The walk term's BELOW-constant direction: a repos-walked knob under the
        // history-walk constant is what the resolver's own `walk_cap` min() selects, so
        // it is what the floor must carry too. 256 + 16 + min(17, 3) = 275.
        let narrow_walk = Config::parse_from([
            "twigpine-node",
            "--ipfs-rate-limit",
            "1",
            "--ipfs-max-repos-walked",
            "3",
        ]);
        assert_eq!(
            AppState::ipfs_work_budget(&narrow_walk),
            275,
            "the walk term takes min(17, repos-walked 3) = 3, the resolver's own \
             walk_cap, so the floor is 256 + 16 + 3"
        );

        // Raised probe budget lifts the floor with it (the work budget tracks the
        // effective probe budget, not the constant). The walk cap here is a SECOND
        // below-constant proof at a different pair of values: min(17, 7) = 7, and the
        // probe knob is raised at the same time so a floor that folded the two terms
        // together (they were one field before the split) reads visibly wrong rather
        // than plausibly right.
        let raised = Config::parse_from([
            "twigpine-node",
            "--ipfs-rate-limit",
            "10",
            "--ipfs-max-legacy-probes",
            "1000",
            "--ipfs-max-repos-walked",
            "7",
        ]);
        assert_eq!(
            AppState::ipfs_work_budget(&raised),
            1023,
            "the floor tracks the operator-raised legacy-probe budget (1000) plus the \
             default row ceiling's page toll (16) plus the walk term min(17, 7) = 7"
        );

        // The scan-rows knob is coupled to the floor too, and this EXECUTES the coupling
        // rather than describing it: every page the ceiling permits is charged to the
        // caller's work bucket, so a raised ceiling that did not lift the floor would
        // 429 an honest caller part-way down their own token ladder. 4096 rows at 128
        // rows per page is 32 pages, so the floor is 256 + 32 + the default walk term
        // of 17.
        let wide_scan = Config::parse_from([
            "twigpine-node",
            "--ipfs-rate-limit",
            "10",
            "--ipfs-max-legacy-scan-rows",
            "4096",
        ]);
        assert_eq!(
            AppState::ipfs_work_budget(&wide_scan),
            305,
            "raising the row ceiling must raise the work floor by the pages it buys \
             (256 probes + 4096/128 = 32 pages + min(17, 64) = 17 walks), or a full \
             deep scan self-throttles"
        );

        // 0 route limit disables the derived bucket too (a 0-capacity limiter admits all).
        let disabled = Config::parse_from(["twigpine-node", "--ipfs-rate-limit", "0"]);
        assert_eq!(
            AppState::ipfs_work_budget(&disabled),
            0,
            "route limit 0 disables the derived work bucket alongside the route brake"
        );

        // Behavioral floor: a limiter sized to the derived (tight-route) budget admits
        // a whole combined resolution's worth of charges back to back for one source,
        // then sheds the next.
        let budget = AppState::ipfs_work_budget(&tight);
        let limiter =
            crate::rate_limit::RateLimiter::new(budget, std::time::Duration::from_secs(3600));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            for i in 0..budget {
                assert!(
                    limiter.check("1.2.3.4").await,
                    "charge {i} of one full combined resolution must be admitted (no mid-scan throttle)"
                );
            }
            assert!(
                !limiter.check("1.2.3.4").await,
                "the probe past the derived budget is shed"
            );
        });
    }

    #[test]
    fn ipfs_max_repos_walked_defaults_and_rejects_out_of_range() {
        assert_eq!(
            Config::parse_from(["twigpine-node"]).ipfs_max_repos_walked,
            64
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--ipfs-max-repos-walked", "8"])
                .ipfs_max_repos_walked,
            8
        );
        // 0 would walk no repos (serve nothing); clap must reject it.
        assert!(Config::try_parse_from(["twigpine-node", "--ipfs-max-repos-walked", "0"]).is_err());
        assert!(
            Config::try_parse_from(["twigpine-node", "--ipfs-max-repos-walked", "1048577"])
                .is_err()
        );
    }

    #[test]
    fn ipfs_max_repo_visits_defaults_and_rejects_out_of_range() {
        assert_eq!(
            Config::parse_from(["twigpine-node"]).ipfs_max_repo_visits,
            1024
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--ipfs-max-repo-visits", "8"])
                .ipfs_max_repo_visits,
            8
        );
        // 0 would visit no repos (serve nothing); clap must reject it.
        assert!(Config::try_parse_from(["twigpine-node", "--ipfs-max-repo-visits", "0"]).is_err());
        assert!(
            Config::try_parse_from(["twigpine-node", "--ipfs-max-repo-visits", "1048577"]).is_err()
        );
    }

    #[test]
    fn ipfs_request_budget_secs_defaults_to_600_and_rejects_zero() {
        assert_eq!(
            Config::parse_from(["twigpine-node"]).ipfs_request_budget_secs,
            600
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--ipfs-request-budget-secs", "30"])
                .ipfs_request_budget_secs,
            30
        );
        // 0 would expire every /ipfs request at its first stage (unconditional
        // 503); clap must reject it.
        assert!(
            Config::try_parse_from(["twigpine-node", "--ipfs-request-budget-secs", "0"]).is_err()
        );
    }

    #[test]
    fn ipfs_resolve_budget_secs_defaults_to_10_and_rejects_zero() {
        assert_eq!(
            Config::parse_from(["twigpine-node"]).ipfs_resolve_budget_secs,
            10
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--ipfs-resolve-budget-secs", "3"])
                .ipfs_resolve_budget_secs,
            3
        );
        // 0 would shed every /ipfs request at the pre-walk resolve (unconditional
        // 503); clap must reject it.
        assert!(
            Config::try_parse_from(["twigpine-node", "--ipfs-resolve-budget-secs", "0"]).is_err()
        );
        // The ceiling is shared with the request budget: at the max it parses and the
        // derived deadline is still representable, past it clap rejects.
        let at_max = Config::try_parse_from([
            "twigpine-node",
            "--ipfs-resolve-budget-secs",
            &GIT_SERVICE_TIMEOUT_SECS_MAX.to_string(),
        ])
        .expect("the documented maximum must parse");
        assert_eq!(
            at_max.ipfs_resolve_budget_secs,
            GIT_SERVICE_TIMEOUT_SECS_MAX
        );
        assert!(std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(
                at_max.ipfs_resolve_budget_secs
            ))
            .is_some());
        for over in [GIT_SERVICE_TIMEOUT_SECS_MAX + 1, u64::MAX] {
            assert!(
                Config::try_parse_from([
                    "twigpine-node",
                    "--ipfs-resolve-budget-secs",
                    &over.to_string(),
                ])
                .is_err(),
                "{over} is past the representable ceiling and must be rejected at parse time"
            );
        }
    }

    /// #174 (RED-before/GREEN-after): the upper bound is what keeps the deadline derived
    /// from this knob in range. `get_by_cid` builds the request budget as
    /// `Instant::now() + Duration::from_secs(this)` (api/ipfs.rs), and that addition is an
    /// explicit overflow check rather than a debug-only one, so an oversized value aborts
    /// every `/ipfs/{cid}` request in a release build instead of setting a very long budget.
    /// The route is anon-reachable, so the failure is operator-triggered but publicly felt.
    /// Checked at parse time so no reachable configuration can carry a value the deadline
    /// cannot represent.
    ///
    /// The large "disable the bound" settings are asserted alongside the rejections on
    /// purpose, the same way the `git_service_timeout_secs` sibling does it. The ceiling
    /// exists to exclude unrepresentable values, not to impose a view of a reasonable
    /// budget, so a node already running on such a value must not start failing at boot on
    /// upgrade. A test that only checked the boundary would pass with a far tighter cap.
    #[test]
    fn ipfs_request_budget_rejects_values_no_derived_duration_can_represent() {
        let parse = |secs: u64| {
            Config::try_parse_from([
                "twigpine-node",
                "--ipfs-request-budget-secs",
                &secs.to_string(),
            ])
        };

        // Large "disable the bound" values that predate the ceiling still parse.
        for disable in [1_000_000_000, 999_999_999] {
            assert_eq!(
                parse(disable)
                    .unwrap_or_else(|e| panic!("{disable} was a working setting: {e}"))
                    .ipfs_request_budget_secs,
                disable
            );
        }

        // At the ceiling: accepted, and the derived deadline still fits. This knob feeds
        // only the `Instant` addition (no multiply derivation like the lease steal bound),
        // so there is no `checked_mul` clause to carry over from the sibling test.
        let at_max =
            parse(GIT_SERVICE_TIMEOUT_SECS_MAX).expect("the documented maximum must parse");
        assert_eq!(
            at_max.ipfs_request_budget_secs,
            GIT_SERVICE_TIMEOUT_SECS_MAX
        );
        assert!(std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(
                at_max.ipfs_request_budget_secs
            ))
            .is_some());

        // Past the ceiling, and the top of the u64 range clap used to accept. Only the
        // latter actually panics `Instant::now() + Duration::from_secs(..)`; the ceiling
        // sits well below that, which is the conservative margin the constant documents.
        for over in [GIT_SERVICE_TIMEOUT_SECS_MAX + 1, u64::MAX] {
            assert!(
                parse(over).is_err(),
                "{over} is past the representable ceiling and must be rejected at parse time"
            );
        }
        assert!(std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(u64::MAX))
            .is_none());
    }

    #[test]
    fn max_concurrent_reads_per_caller_defaults_and_rejects_out_of_range() {
        assert_eq!(
            Config::parse_from(["twigpine-node"]).max_concurrent_reads_per_caller,
            16
        );
        assert_eq!(
            Config::parse_from(["twigpine-node", "--max-concurrent-reads-per-caller", "4"])
                .max_concurrent_reads_per_caller,
            4
        );
        // 0 would shed every read from a keyed caller; clap must reject it.
        assert!(Config::try_parse_from([
            "twigpine-node",
            "--max-concurrent-reads-per-caller",
            "0"
        ])
        .is_err());
        assert!(Config::try_parse_from([
            "twigpine-node",
            "--max-concurrent-reads-per-caller",
            "1048577"
        ])
        .is_err());
        assert_eq!(
            Config::parse_from([
                "twigpine-node",
                "--max-concurrent-reads-per-caller",
                "1048576"
            ])
            .max_concurrent_reads_per_caller,
            1_048_576
        );
    }

    #[test]
    fn fly_deploy_wait_covers_db_startup() {
        use clap::CommandFactory;

        fn seconds(item: &toml_edit::Item) -> u64 {
            item.as_str()
                .and_then(|value| value.strip_suffix('s'))
                .and_then(|value| value.parse().ok())
                .expect("Fly duration must be in seconds")
        }

        let command = Config::command();
        let default_secs = |id: &str| {
            command
                .get_arguments()
                .find(|arg| arg.get_id() == id)
                .unwrap()
                .get_default_values()[0]
                .to_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
        };
        let connect_default = default_secs("db_connect_timeout_secs");
        let first_backoff = default_secs("db_retry_initial_secs");

        for (name, source, retry) in [
            (
                "fly.toml",
                include_str!("../../../infra/fly/fly.toml"),
                true,
            ),
            (
                "gitlawb-node-2.fly.toml",
                include_str!("../../../infra/fly/gitlawb-node-2.fly.toml"),
                false,
            ),
            (
                "gitlawb-node-3.fly.toml",
                include_str!("../../../infra/fly/gitlawb-node-3.fly.toml"),
                false,
            ),
        ] {
            let config = source.parse::<toml_edit::DocumentMut>().unwrap();
            let attempt = config["env"]
                .get("TWIGPINE_DB_CONNECT_TIMEOUT_SECS")
                .map_or(connect_default, |item| {
                    item.as_str().unwrap().parse().unwrap()
                });
            let startup = if retry {
                let backoff = config["env"]
                    .get("TWIGPINE_DB_RETRY_INITIAL_SECS")
                    .map_or(first_backoff, |item| {
                        item.as_str().unwrap().parse().unwrap()
                    });
                attempt * 2 + backoff
            } else {
                attempt
            };
            let check = config["http_service"]["checks"]
                .as_array_of_tables()
                .unwrap()
                .iter()
                .find(|check| check["path"].as_str() == Some("/ready"))
                .unwrap_or_else(|| panic!("{name} must check /ready"));
            let grace = seconds(&check["grace_period"]);
            assert!(grace <= 60, "{name}: Fly caps grace at 60s");

            let minimum_wait =
                startup.max(grace) + seconds(&check["interval"]) + seconds(&check["timeout"]);
            assert!(
                seconds(&config["deploy"]["wait_timeout"]) > minimum_wait,
                "{name}: deploy wait must cover {minimum_wait}s of startup and probe time"
            );
        }
    }

    /// #174 F1: concurrent git writes pin the dedicated lock pool, not the main
    /// pool. `validate()` must reject an under-sized lock pool at boot.
    #[test]
    fn db_pool_must_clear_the_git_push_cap() {
        // Shipped defaults validate (lock pool 40 >= pushes 32 + non-push headroom 8).
        Config::parse_from(["twigpine-node"])
            .validate()
            .expect("default config must validate");

        // An under-sized lock pool relative to the push cap is rejected.
        let mut under_lock = Config::parse_from([
            "twigpine-node",
            "--db-lock-pool-max-connections",
            "16",
            "--max-concurrent-git-pushes",
            "32",
        ]);
        assert!(
            under_lock.validate().is_err(),
            "db_lock_pool_max_connections below max_concurrent_git_pushes + headroom must be rejected"
        );

        // Exactly at the push cap without non-push headroom is rejected.
        let mut push_only = Config::parse_from([
            "twigpine-node",
            "--db-lock-pool-max-connections",
            "32",
            "--max-concurrent-git-pushes",
            "32",
        ]);
        assert!(
            push_only.validate().is_err(),
            "db_lock_pool_max_connections equal to max_concurrent_git_pushes must be rejected"
        );

        // Main pool can be smaller than pushes + headroom when the lock pool carries writes.
        let mut split = Config::parse_from([
            "twigpine-node",
            "--db-max-connections",
            "16",
            "--db-lock-pool-max-connections",
            "40",
            "--max-concurrent-git-pushes",
            "32",
        ]);
        assert!(
            split.validate().is_ok(),
            "a small main pool with a large lock pool must validate"
        );

        // Main pool still needs the app headroom floor.
        let mut under_main = Config::parse_from(["twigpine-node", "--db-max-connections", "4"]);
        assert!(
            under_main.validate().is_err(),
            "db_max_connections below DB_POOL_APP_HEADROOM must be rejected"
        );
    }

    #[test]
    fn web_url_rejects_empty_and_whitespace() {
        // Unset is fine.
        Config::parse_from(["twigpine-node"])
            .validate()
            .expect("no web_url must validate");

        // A real URL validates.
        let mut cfg = Config::parse_from(["twigpine-node"]);
        cfg.web_url = Some("https://gitlawb.com".into());
        assert!(cfg.validate().is_ok());

        // Empty string is rejected.
        let mut cfg = Config::parse_from(["twigpine-node"]);
        cfg.web_url = Some("".into());
        assert!(cfg.validate().is_err(), "empty web_url must be rejected");

        // Whitespace-only is rejected.
        let mut cfg = Config::parse_from(["twigpine-node"]);
        cfg.web_url = Some("   ".into());
        assert!(
            cfg.validate().is_err(),
            "whitespace-only web_url must be rejected"
        );
    }

    #[test]
    fn web_url_rejects_non_absolute_or_non_browser_urls() {
        // Scheme-less host: parses nowhere, renders a broken View: link.
        for bad in [
            "gitlawb.com",
            "not a url",
            "ftp://files.example.com",
            "javascript:alert(1)",
            "https://", // no host
        ] {
            let mut cfg = Config::parse_from(["twigpine-node"]);
            cfg.web_url = Some(bad.into());
            assert!(cfg.validate().is_err(), "web_url {bad:?} must be rejected");
        }

        // Query strings and fragments corrupt the appended repo path, since
        // web_url is used as a raw string prefix (`?a=1` would swallow
        // `/{owner}/{repo}` into the query).
        for bad in [
            "https://gitlawb.com?a=1",
            "https://gitlawb.com/?utm_source=docs",
            "https://gitlawb.com#section",
            "https://gitlawb.com/#faq",
        ] {
            let mut cfg = Config::parse_from(["twigpine-node"]);
            cfg.web_url = Some(bad.into());
            assert!(
                cfg.validate().is_err(),
                "web_url {bad:?} (query or fragment) must be rejected"
            );
        }

        // Surrounding whitespace around a valid URL is tolerated.
        let mut cfg = Config::parse_from(["twigpine-node"]);
        cfg.web_url = Some("  https://gitlawb.com  ".into());
        assert!(
            cfg.validate().is_ok(),
            "padded-but-valid web_url must validate"
        );

        // Percent-encoded bidi must not boot: the wire form carries no Cf
        // code point, but a browser decodes %E2%80%AE into a reordering
        // character on the rendered View: link (INV-6). Literal bidi and
        // control bytes are rejected the same way.
        for bad in [
            "https://example.com/%E2%80%AE",
            "https://example.com/\u{202e}spoof",
            "https://example.com/%1b[31m",
        ] {
            let mut cfg = Config::parse_from(["twigpine-node"]);
            cfg.web_url = Some(bad.into());
            assert!(
                cfg.validate().is_err(),
                "web_url {bad:?} (control or bidi, even encoded) must be rejected"
            );
        }

        // Non-default ports and paths are fine.
        let mut cfg = Config::parse_from(["twigpine-node"]);
        cfg.web_url = Some("http://localhost:8080/ui".into());
        assert!(cfg.validate().is_ok(), "port+path web_url must validate");

        // Userinfo must be rejected: `web_url` is published on public
        // `GET /` and reprinted on the CLI's `View:` line, so an
        // accidentally configured password would land in public metadata,
        // terminal scrollback, and CI logs. Reject username-only and
        // user+password forms.
        for bad in [
            "https://user@example.com",
            "https://user:secret@example.com",
            "https://:secret@example.com",
        ] {
            let mut cfg = Config::parse_from(["twigpine-node"]);
            cfg.web_url = Some(bad.into());
            assert!(
                cfg.validate().is_err(),
                "web_url {bad:?} (userinfo) must be rejected"
            );
        }
    }

    /// `validate()` accepts whitespace-padded input but the stored value
    /// must match the canonical form actually validated, so every consumer
    /// (the regular and degraded `GET /` handlers, anyone who reads
    /// `config.web_url` directly) sees the same string. Without this, an
    /// operator that sets `TWIGPINE_WEB_URL="  https://git.example  "` boots
    /// a node that advertises `"  https://git.example  "` on public
    /// metadata — different from what was validated, different from what
    /// any other consumer would parse.
    #[test]
    fn web_url_is_normalized_to_canonical_form_after_validation() {
        // Padded input is rewritten to the canonical form. `url::Url`'s
        // own `to_string` is what we use for the canonicalization, and
        // it always appends a path-separator slash to a bare-host URL,
        // so the stored value is `https://git.example/` (which is also
        // what every browser would normalize the operator-typed form to).
        let mut cfg = Config::parse_from(["twigpine-node"]);
        cfg.web_url = Some("  https://git.example  ".into());
        cfg.validate().unwrap();
        assert_eq!(
            cfg.web_url.as_deref(),
            Some("https://git.example/"),
            "stored web_url must be the canonical form, not the operator-typed one"
        );

        // Already-canonical input is left alone after a no-op
        // re-normalization — same form comes back out, so any consumer
        // reading the stored value sees a stable string across calls.
        let mut cfg = Config::parse_from(["twigpine-node"]);
        cfg.web_url = Some("https://git.example/".into());
        cfg.validate().unwrap();
        assert_eq!(cfg.web_url.as_deref(), Some("https://git.example/"));
    }

    /// The DECLARED default, read off the parser rather than out of a parse.
    ///
    /// `Config::parse_from` consults the process environment, so on a host that
    /// exports `TWIGPINE_ENFORCE_OWNER_PUSH=false` a parse-based assertion says
    /// nothing about what this crate declares — it reports the operator's setting.
    /// Asserting the declaration is the env-independent form, and it is the one that
    /// actually fails if someone flips `default_value_t` back.
    #[test]
    fn enforce_owner_push_is_declared_true_independent_of_the_environment() {
        use clap::CommandFactory;
        let cmd = Config::command();
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "enforce_owner_push")
            .expect("the argument must exist");
        assert_eq!(
            arg.get_default_values(),
            ["true"],
            "owner-only push must be the declared default; a node started with no \
             configuration cannot accept a push from a self-minted key"
        );
    }

    #[test]
    fn public_read_flag_is_not_accepted() {
        let error = Config::try_parse_from(["twigpine-node", "--public-read"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[cfg(not(feature = "p2p"))]
    #[test]
    #[ignore = "driven as a subprocess by blank_p2p_bootstrap_env_is_accepted_without_p2p"]
    fn blank_p2p_bootstrap_env_probe() {
        let config = Config::try_parse_from(["twigpine-node"]).unwrap();
        assert_eq!(config.p2p_port, 0);
        assert_eq!(config.validate_features(), Ok(()));
    }

    #[cfg(not(feature = "p2p"))]
    #[test]
    fn blank_p2p_bootstrap_env_is_accepted_without_p2p() {
        for value in ["", " , "] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "config::tests::blank_p2p_bootstrap_env_probe",
                    "--ignored",
                ])
                .env("TWIGPINE_P2P_BOOTSTRAP", value)
                .env("TWIGPINE_P2P_PORT", "0")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "TWIGPINE_P2P_BOOTSTRAP={value:?}: {stdout}{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn integration_settings_require_their_build_features() {
        assert_eq!(
            Config::parse_from(["twigpine-node"]).validate_features(),
            Ok(())
        );
        for (args, expected, enabled) in [
            (&["--p2p-port", "7546"][..], "p2p", cfg!(feature = "p2p")),
            (
                &["--contract-node-staking", "0x1"],
                "chain",
                cfg!(feature = "chain"),
            ),
            (
                &["--chain-rpc-url", "https://sepolia.base.org"],
                "chain",
                cfg!(feature = "chain"),
            ),
            (
                &["--contract-did-registry", "0x1"],
                "chain",
                cfg!(feature = "chain"),
            ),
            (
                &["--contract-name-registry", "0x2"],
                "chain",
                cfg!(feature = "chain"),
            ),
            (
                &["--p2p-bootstrap", "/ip4/127.0.0.1/udp/7546/quic-v1"],
                "p2p",
                cfg!(feature = "p2p"),
            ),
            (
                &["--operator-private-key", "0x1"],
                "chain",
                cfg!(feature = "chain"),
            ),
            (
                &["--operator-strict-mode"],
                "chain",
                cfg!(feature = "chain"),
            ),
            (&["--s3-bucket", "archives"], "s3", cfg!(feature = "s3")),
            (&["--tigris-bucket", "archives"], "s3", cfg!(feature = "s3")),
            (&["--storage-backend", "s3"], "s3", cfg!(feature = "s3")),
            (
                &["--blockstore-s3-bucket", "blocks"],
                "s3",
                cfg!(feature = "s3"),
            ),
            (
                &["--ipfs-api", "http://localhost:5001"],
                "ipfs",
                cfg!(feature = "ipfs"),
            ),
            (
                &["--pinata-jwt", "test-jwt"],
                "ipfs",
                cfg!(feature = "ipfs"),
            ),
            (
                &["--metrics-addr", "127.0.0.1:9000"],
                "metrics",
                cfg!(feature = "metrics"),
            ),
        ] {
            let config =
                Config::parse_from(std::iter::once("twigpine-node").chain(args.iter().copied()));
            let result = config.validate_features();
            if enabled {
                assert_eq!(result, Ok(()), "{args:?}");
            } else {
                let setting = args[0]
                    .trim_start_matches("--")
                    .replace('-', "_")
                    .to_uppercase();
                let suffix = if args[0] == "--storage-backend" {
                    "=s3"
                } else {
                    ""
                };
                assert_eq!(
                    result,
                    Err(format!(
                        "TWIGPINE_{setting}{suffix} requires the Cargo feature `{expected}`"
                    )),
                    "{args:?}"
                );
            }
        }
    }

    /// The flip must not strand an operator mid-upgrade.
    ///
    /// Turning the gate on is a breaking change for any deployment whose pushers are
    /// not yet the repo owner, so the escape hatch has to keep working. As a
    /// presence-only flag `--enforce-owner-push false` is not "false", it is an
    /// "unexpected argument" error; the value-taking action is what makes that form
    /// parse.
    ///
    /// This pins the CLI form only. The environment form resolved to `false` under
    /// the presence-only declaration too, so it is not what this change fixed, and it
    /// is not exercised here because the process environment is global and these
    /// tests run in parallel.
    #[test]
    fn enforce_owner_push_stays_disableable_for_rolling_upgrades() {
        assert!(
            !Config::parse_from(["twigpine-node", "--enforce-owner-push", "false"])
                .enforce_owner_push,
            "operators must still be able to opt out during a rolling upgrade"
        );
        assert!(
            Config::parse_from(["twigpine-node", "--enforce-owner-push", "true"])
                .enforce_owner_push
        );
    }

    fn config_with_p2p_key(path: &str) -> Config {
        Config::parse_from(["twigpine-node", "--p2p-key-path", path])
    }

    fn config_with_key(path: &str) -> Config {
        Config::parse_from(["twigpine-node", "--key-path", path])
    }

    #[cfg(feature = "p2p")]
    fn config_with_p2p_port_and_key(port: u16, path: &str) -> Config {
        Config::parse_from([
            "twigpine-node",
            "--p2p-port",
            &port.to_string(),
            "--p2p-key-path",
            path,
        ])
    }

    /// The configuration half of the key-storage contract matrix: enabled
    /// versus disabled p2p, crossed with the path spellings the contract
    /// rules on. The filesystem-object half (which objects at and around the
    /// key path boot or are refused) lives in `p2p::tests::
    /// p2p_key_storage_contract_matrix`; nothing there runs unless this gate
    /// lets a config through.
    ///
    /// Rule 1 is proven through its own rejections: every disabled row uses a
    /// path that an enabled row shows to be invalid, so `Ok` on the disabled
    /// row is direct evidence the validator never resolved or inspected the
    /// unused key storage.
    #[cfg(feature = "p2p")]
    #[test]
    fn p2p_key_storage_contract_config_matrix() {
        enum Expect {
            Accepted,
            Rejected(&'static str),
        }

        struct Row {
            port: u16,
            path: &'static str,
            expect: Expect,
            /// Skip when no home directory resolves: the row's outcome is
            /// about `~/` expansion, which then legitimately fails earlier
            /// with the no-home error instead.
            needs_home: bool,
        }

        let rows = [
            // Rule 1: disabled p2p leaves its unused key storage alone.
            Row {
                port: 0,
                path: "p2p.key",
                expect: Expect::Accepted,
                needs_home: false,
            },
            Row {
                port: 0,
                path: "~/",
                expect: Expect::Accepted,
                needs_home: false,
            },
            Row {
                port: 0,
                path: "~//etc/p2p.key",
                expect: Expect::Accepted,
                needs_home: false,
            },
            Row {
                port: 0,
                path: "~/../etc/p2p.key",
                expect: Expect::Accepted,
                needs_home: false,
            },
            Row {
                port: 0,
                path: "",
                expect: Expect::Accepted,
                needs_home: false,
            },
            // Enabled: ordinary absolute and home-relative paths pass, a
            // doubled separator in an absolute path is harmless (it does not
            // re-root anything), and the shipped default resolves beneath
            // home (asserted separately below).
            Row {
                port: 7546,
                path: "/data/keys/p2p.key",
                expect: Expect::Accepted,
                needs_home: false,
            },
            Row {
                port: 7546,
                path: "/data//keys/p2p.key",
                expect: Expect::Accepted,
                needs_home: false,
            },
            Row {
                port: 7546,
                path: "~/.twigpine/p2p.key",
                expect: Expect::Accepted,
                needs_home: true,
            },
            // Rule 2: a `~/` suffix that would re-root or walk out of home is
            // refused at parse time, before any join. These fire whether or
            // not a home directory resolves, because the suffix is judged
            // before expansion.
            Row {
                port: 7546,
                path: "~//etc/p2p.key",
                expect: Expect::Rejected("inside the home directory"),
                needs_home: false,
            },
            Row {
                port: 7546,
                path: "~/../etc/p2p.key",
                expect: Expect::Rejected("inside the home directory"),
                needs_home: false,
            },
            // Rule 3's lexical pre-checks, still gated on the port.
            Row {
                port: 7546,
                path: "p2p.key",
                expect: Expect::Rejected("directory"),
                needs_home: false,
            },
            Row {
                port: 7546,
                path: "~/",
                expect: Expect::Rejected("must name a key file"),
                needs_home: true,
            },
            Row {
                port: 7546,
                path: "/data/keys/.",
                expect: Expect::Rejected("must name a key file"),
                needs_home: false,
            },
            Row {
                port: 7546,
                path: "/data/keys/./.",
                expect: Expect::Rejected("must name a key file"),
                needs_home: false,
            },
            Row {
                port: 7546,
                path: "~/.twigpine/.",
                expect: Expect::Rejected("must name a key file"),
                needs_home: true,
            },
        ];

        let have_home = dirs_next::home_dir().is_some();
        for row in rows {
            if row.needs_home && !have_home {
                continue;
            }
            let result = config_with_p2p_port_and_key(row.port, row.path).validate();
            match row.expect {
                Expect::Accepted => assert!(
                    result.is_ok(),
                    "[port={} path={:?}] must be accepted, got: {result:?}",
                    row.port,
                    row.path
                ),
                Expect::Rejected(needle) => {
                    let err = result.expect_err(&format!(
                        "[port={} path={:?}] must be rejected",
                        row.port, row.path
                    ));
                    assert!(
                        err.contains(needle),
                        "[port={} path={:?}] rejection must mention {needle:?}, got: {err}",
                        row.port,
                        row.path
                    );
                }
            }
        }
    }

    /// Rule 1's absence-of-IO half against a real on-disk trap: a disabled
    /// node pointed at a key path whose parent is a symlink — a shape the
    /// enabled path refuses and must never chmod — validates clean and leaves
    /// the trap directory exactly as it was.
    #[cfg(unix)]
    #[test]
    fn p2p_disabled_key_storage_is_never_inspected_or_mutated() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        let target = base.path().join("real");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = base.path().join("keys");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let key_path = link.join("p2p.key");

        let mut config = Config::parse_from([
            "twigpine-node",
            "--p2p-port",
            "0",
            "--p2p-key-path",
            key_path.to_str().unwrap(),
        ]);
        assert!(
            config.validate().is_ok(),
            "a disabled node must not validate the unused key path"
        );

        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "the symlink target's mode must stay unchanged");
        assert_eq!(
            std::fs::read_dir(&target).unwrap().count(),
            0,
            "nothing may be created behind the symlink"
        );
    }

    /// The other half of the scoping pair: p2p ENABLED, hostile resource on
    /// disk, and `validate` still passes.
    ///
    /// This is the finding-2 boundary. A symlinked parent, a regular file
    /// where the key directory should be, and an unreadable parent are live
    /// storage facts, not properties of the configured value, so they belong
    /// to the load path, which degrades. Deciding them here made the node exit
    /// before binding for exactly the cases README and `.env.example` promise
    /// leave HTTP up. Each row also proves validate touched nothing: an
    /// inspection is still an observation, and the port-zero test above is the
    /// disabled half of the same pair.
    #[cfg(feature = "p2p")]
    #[cfg(unix)]
    #[test]
    fn enabled_p2p_does_not_treat_live_storage_faults_as_configuration_errors() {
        use std::os::unix::fs::PermissionsExt;

        fn snapshot(root: &std::path::Path) -> Vec<String> {
            let mut out = Vec::new();
            if let Ok(entries) = std::fs::read_dir(root) {
                for e in entries.flatten() {
                    let md = std::fs::symlink_metadata(e.path()).unwrap();
                    out.push(format!(
                        "{} dir={} link={} mode={:04o}",
                        e.path().display(),
                        md.is_dir(),
                        md.is_symlink(),
                        md.permissions().mode() & 0o7777
                    ));
                }
            }
            out.sort();
            out
        }

        /// Builds a trap under `base` and returns the key path inside it.
        type BuildTrap = Box<dyn Fn(&std::path::Path) -> std::path::PathBuf>;

        // (label, build the trap, the key path inside it)
        let cases: Vec<(&str, BuildTrap)> = vec![
            (
                "symlinked parent",
                Box::new(|base: &std::path::Path| {
                    let target = base.join("real");
                    std::fs::create_dir(&target).unwrap();
                    let link = base.join("keys");
                    std::os::unix::fs::symlink(&target, &link).unwrap();
                    link.join("p2p.key")
                }),
            ),
            (
                "regular file as the key directory",
                Box::new(|base: &std::path::Path| {
                    let file = base.join("keys");
                    std::fs::write(&file, b"not a directory").unwrap();
                    file.join("p2p.key")
                }),
            ),
            (
                "unreadable parent",
                Box::new(|base: &std::path::Path| {
                    let locked = base.join("locked");
                    std::fs::create_dir(&locked).unwrap();
                    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
                        .unwrap();
                    locked.join("keys").join("p2p.key")
                }),
            ),
        ];

        for (label, build) in cases {
            let base = tempfile::tempdir().unwrap();
            let key_path = build(base.path());
            let before = snapshot(base.path());

            let mut config = Config::parse_from([
                "twigpine-node",
                "--p2p-port",
                "7546",
                "--p2p-key-path",
                key_path.to_str().unwrap(),
            ]);
            let verdict = config.validate();
            assert!(
                verdict.is_ok(),
                "{label}: a live storage fault is not a configuration error, got: {verdict:?}"
            );
            assert_eq!(
                snapshot(base.path()),
                before,
                "{label}: validation must not mutate the key tree"
            );

            // Leave the tempdir removable.
            let locked = base.path().join("locked");
            if locked.exists() {
                let _ = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700));
            }
        }
    }

    /// Rule 2's positive direction: the shipped `~/` default resolves to a
    /// path beneath the selected home, and suffixes that would escape are
    /// left unexpanded (and then rejected by `validate`, as the matrix above
    /// asserts) rather than joined and repaired after.
    #[test]
    fn a_key_path_that_was_given_is_taken_as_written_even_when_it_equals_the_default() {
        let Some(home) = dirs_next::home_dir() else {
            return;
        };
        // Left at the default: the folder rule decides (this machine may have
        // a `~/.gitlawb` from before the rename).
        let omitted = config_with_p2p_key(DEFAULT_P2P_KEY_PATH);
        assert_eq!(
            omitted.resolved_p2p_key_path(),
            twigpine_core::identity_path::default_dir(&home).join("p2p.key")
        );
        // The same text, but the operator wrote it: no redirect.
        let mut given = config_with_p2p_key(DEFAULT_P2P_KEY_PATH);
        given.p2p_key_path_given = true;
        assert_eq!(
            given.resolved_p2p_key_path(),
            home.join(".twigpine").join("p2p.key")
        );
    }

    #[test]
    fn p2p_tilde_expansion_stays_beneath_home() {
        let Some(home) = dirs_next::home_dir() else {
            return;
        };

        let resolved = config_with_p2p_key("~/.twigpine/p2p.key").resolved_p2p_key_path();
        assert!(
            resolved.starts_with(&home),
            "the resolved default must stay beneath home"
        );
        // The default folder is `~/.twigpine`, or an existing `~/.gitlawb` from
        // before the rename, whichever this machine has.
        assert_eq!(
            resolved,
            twigpine_core::identity_path::default_dir(&home).join("p2p.key"),
            "the resolved default must be the key file in the default folder"
        );
        // A path that is not the default keeps its own suffix.
        assert_eq!(
            config_with_p2p_key("~/keys/p2p.key").resolved_p2p_key_path(),
            home.join("keys/p2p.key")
        );
        assert_eq!(
            config_with_p2p_key("~/.gitlawb/p2p.key").resolved_p2p_key_path(),
            home.join(".gitlawb/p2p.key"),
            "an explicit old folder is taken as written"
        );

        for path in ["~//etc/p2p.key", "~/../etc/p2p.key"] {
            assert_eq!(
                config_with_p2p_key(path).resolved_p2p_key_path(),
                Path::new(path),
                "an escaping suffix must never be joined onto home"
            );
        }
    }

    /// A p2p key path that names no directory component would put the node's
    /// private key in whatever directory the process happens to be started from,
    /// which `ensure_key_dir` cannot protect without tightening a directory the
    /// operator never nominated. Reject it at boot instead.
    #[cfg(feature = "p2p")]
    #[test]
    fn p2p_key_path_without_a_directory_component_is_rejected() {
        for path in [
            // No directory component at all.
            "p2p.key",
            "./p2p.key",
            "././p2p.key",
            "p2p.key/",
            "",
            // Looks like it names a directory and does not: each of these
            // resolves back to the working directory or above it, so accepting
            // them would defeat the check and chmod an unnominated directory.
            "a/../p2p.key",
            "./keys/../p2p.key",
            "../p2p.key",
            // Absolute too: the lexical parent is what gets chmodded, so these
            // would tighten /data and / rather than the named directory.
            "/data/keys/../p2p.key",
            "/data/../p2p.key",
        ] {
            let err = config_with_p2p_key(path)
                .validate()
                .expect_err(&format!("{path:?} names no directory and must be rejected"));
            assert!(
                err.contains("directory"),
                "{path:?} must be rejected for naming no directory, got: {err}"
            );
        }
    }

    /// The mirror of the above, and the case that stops the predicate widening
    /// into "reject every relative path". The shipped default is included on
    /// purpose: a predicate that rejects it is a boot failure for every node.
    #[cfg(feature = "p2p")]
    #[test]
    fn p2p_key_path_naming_a_directory_is_accepted() {
        for path in [
            "keys/p2p.key",
            "./keys/p2p.key",
            "/data/keys/p2p.key",
            "/data/p2p.key",
            "~/.twigpine/p2p.key",
        ] {
            assert!(
                config_with_p2p_key(path).validate().is_ok(),
                "{path:?} names a directory and must be accepted"
            );
        }

        Config::parse_from(["twigpine-node"])
            .validate()
            .expect("the shipped default p2p key path must validate");
    }

    /// `~/` expands to the home directory itself, which is a directory rather
    /// than a key file, so it must be rejected before its parent is chmodded.
    #[cfg(feature = "p2p")]
    #[test]
    fn p2p_key_path_is_checked_after_tilde_expansion() {
        if dirs_next::home_dir().is_none() {
            panic!("this test needs a home directory to distinguish raw from resolved");
        }
        let err = config_with_p2p_key("~/")
            .validate()
            .expect_err("`~/` must name a key file, not a directory");
        assert!(
            err.contains("must name a key file"),
            "`~/` must be rejected before chmodding its parent, got: {err}"
        );
    }

    #[cfg(feature = "p2p")]
    #[test]
    fn p2p_key_path_trailing_directory_separator_is_rejected() {
        let err = config_with_p2p_key("/data/keys/")
            .validate()
            .expect_err("a trailing directory separator must be rejected");
        assert!(
            err.contains("must name a key file"),
            "trailing `/` must be rejected before chmod, got: {err}"
        );
    }

    /// A terminal `.` is a directory-valued spelling. Rust's Path drops it, so
    /// `/data/keys/.` would otherwise be stored as the file `keys` under `/data`.
    #[cfg(feature = "p2p")]
    #[test]
    fn p2p_key_path_terminal_dot_is_rejected() {
        for path in ["/data/keys/.", "/data/keys/./.", "/data/keys/.//."] {
            let err = config_with_p2p_key(path)
                .validate()
                .expect_err("a terminal `.` must be rejected as a directory");
            assert!(
                err.contains("must name a key file"),
                "{path:?} must be refused before Path can retarget it, got: {err}"
            );
        }
    }

    /// Identity allows a bare filename; it does not allow a directory spelling
    /// that Path would retarget onto a parent.
    #[test]
    fn identity_key_path_terminal_dot_is_rejected() {
        for path in ["/data/keys/.", "/data/keys/./.", "/data/keys/.//."] {
            let err = config_with_key(path)
                .validate()
                .expect_err("a terminal `.` must be rejected as a directory");
            assert!(
                err.contains("TWIGPINE_KEY") && err.contains("must name a key file"),
                "{path:?} must be refused before Path can retarget it, got: {err}"
            );
        }
    }

    #[test]
    fn identity_key_path_trailing_directory_separator_is_rejected() {
        let err = config_with_key("/data/keys/")
            .validate()
            .expect_err("a trailing directory separator must be rejected");
        assert!(
            err.contains("must name a key file"),
            "trailing `/` must be rejected, got: {err}"
        );
    }

    #[test]
    fn identity_key_path_tilde_directory_is_rejected() {
        let err = config_with_key("~/")
            .validate()
            .expect_err("`~/` must name a key file, not a directory");
        assert!(
            err.contains("must name a key file"),
            "`~/` must be rejected, got: {err}"
        );
    }

    #[test]
    fn identity_key_path_tilde_escape_is_rejected() {
        let err = config_with_key("~//etc/identity.pem")
            .validate()
            .expect_err("a `~/` spelling that escapes home must be rejected");
        assert!(
            err.contains("must stay inside the home directory"),
            "tilde escape must be refused, got: {err}"
        );
    }

    #[test]
    fn identity_key_path_parent_dir_component_is_rejected() {
        let err = config_with_key("/data/keys/../identity.pem")
            .validate()
            .expect_err("`..` in an identity path must be rejected");
        assert!(
            err.contains("..") || err.contains("must name a key file"),
            "`..` must be refused so the parent cannot retarget, got: {err}"
        );
    }

    #[test]
    fn identity_key_path_bare_filename_is_accepted() {
        for path in ["identity.pem", "./identity.pem", "/identity.pem"] {
            config_with_key(path)
                .validate()
                .unwrap_or_else(|e| panic!("{path:?} is a legal identity path, got: {e}"));
        }
        Config::parse_from(["twigpine-node"])
            .validate()
            .expect("the shipped default identity path must validate");
    }
}
