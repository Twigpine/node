//! Multi-node repo sync worker.
//!
//! When `TWIGPINE_AUTO_SYNC=true`, this background task polls the `sync_queue`
//! table and mirrors repos from peer nodes after receiving Gossipsub ref-update
//! events. Each sync item represents one ref update that arrived from a peer.
//!
//! For each pending item:
//!   1. Look up the origin node's HTTP URL from the peer table.
//!   2. If the repo doesn't exist locally → `git clone --mirror`.
//!   3. If it exists → `git fetch --prune` from the origin.
//!   4. Mark done or failed.
//!   5. On success, register ourselves as a replica with the origin node so
//!      its `replica_count` reflects reality (best-effort, idempotent).

use std::collections::HashMap;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use chrono::{DateTime, Utc};
use tracing::{error, info, warn};
use twigpine_core::identity::Keypair;

use crate::db::Db;
use crate::git::dns_pin::resolve_pins;
use crate::git::version::{parse_git_version, MIN_CURL_OPT_RESOLVE_GIT};
use crate::resolver_policy::Denial;

const MAX_WITHHELD_PATHS_JSON_BYTES: usize = 1024 * 1024;
const MAX_ICAPTCHA_PROOF_JSON_BYTES: usize = 16 * 1024;
const MAX_ORIGIN_JSON_BYTES: usize = 64 * 1024;
/// The repo detail answer is a whole `RepoResponse`, and its `description` is
/// bounded only by the 2 MB signed request body the create route accepts, so
/// the node-info ceiling would reject a valid repo and leave its first sync
/// pending forever. Keep a ceiling, but one that fits the largest valid answer.
const MAX_ORIGIN_REPO_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_REPLICATION_LIST_JSON_BYTES: usize = 16 * 1024 * 1024;

/// How to mirror a repo, decided from the origin's `withheld-paths` answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MirrorMode {
    /// No withheld content: a normal full mirror.
    Plain,
    /// Withheld content present: a promisor mirror that tolerates the blobs the
    /// origin omits for an anonymous caller.
    Promisor,
}

/// The on-disk promisor state of an existing mirror, read from
/// `remote.origin.promisor`. Three-valued so a git error is not mistaken for a
/// definitive "not a promisor": `git config --get` collapses "key absent" and
/// "git failed" into the same non-zero exit otherwise, and treating an errored
/// probe as `NotPromisor` would let a transient failure downgrade a still-withheld
/// mirror (issue #48).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromisorProbe {
    /// `remote.origin.promisor` is `"true"`.
    Promisor,
    /// The key is absent (git exit 1) or set to a non-`true` value.
    NotPromisor,
    /// The probe itself failed (git spawn error or other non-zero exit).
    Unknown,
}

/// The result of reading a ref's tip from a local mirror, three-valued so a
/// failed read is not mistaken for a confirmed-absent ref. A ref is `Absent`
/// when [`MirrorRefCursor`]'s byte-ordered `for-each-ref` stream passes its
/// position or ends with exit 0; a stream that fails before reaching it is
/// `Unknown`, so a transient error cannot satisfy the deletion arm of the lag
/// observation gate and make the mirror report a deletion it never proved.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TipProbe {
    /// The `for-each-ref` stream listed the ref at this sha.
    Tip(String),
    /// The read completed and the ref definitively does not resolve.
    Absent,
    /// The read itself failed (spawn error, timeout, or an exit status that is
    /// neither "resolved" nor "absent"); nothing about the ref was proven.
    Unknown,
}

/// Decide the mirror mode from the origin's `withheld-paths` response plus, when
/// the response is unknown, the existing mirror's on-disk promisor state.
///
/// `Some(non-empty)` → the repo has a private subtree → `Promisor`.
/// `Some(empty)`     → fully public → `Plain`.
/// `None`            → the lookup 404'd or failed; the answer is *unknown*, which
///                     is not the same as "public". For a fresh clone this stays
///                     `Plain` (a mode-A repo also 404s the git read endpoint, so
///                     the clone fails and nothing is mirrored — fail-closed at the
///                     git layer — while a public repo on a peer that predates the
///                     `withheld-paths` route still gets mirrored). For an existing
///                     mirror it *biases toward preserving* the promisor state: a
///                     genuine public transition returns `Some(empty)`, so on
///                     `None` we cannot distinguish "still withheld, unreachable"
///                     from "newly public, unreachable" and prefer the recoverable
///                     choice over destroying the partial-clone config. An
///                     indeterminate probe (`Unknown`) preserves for the same
///                     reason (defense-in-depth, #48).
fn resolve_mirror_mode(
    withheld: Option<Vec<String>>,
    exists: bool,
    promisor: PromisorProbe,
) -> MirrorMode {
    match withheld {
        Some(globs) if !globs.is_empty() => MirrorMode::Promisor,
        Some(_) => MirrorMode::Plain,
        None if exists && promisor != PromisorProbe::NotPromisor => MirrorMode::Promisor,
        None => MirrorMode::Plain,
    }
}

/// One encrypted blob as advertised by an origin's `encrypted-blobs/replicate`
/// endpoint (Option B2). Ciphertext metadata only; recipient identities are
/// withheld from peers, so a re-seal is detected by the CID changing.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
struct ReplicaBlob {
    oid: String,
    cid: String,
}

/// The shape of the `encrypted-blobs/replicate` JSON response.
#[derive(Debug, serde::Deserialize)]
struct ReplicateResponse {
    #[serde(default)]
    blobs: Vec<ReplicaBlob>,
}

/// Decide which of the origin's encrypted blobs this mirror must (re)replicate.
///
/// `have` maps each already-stored blob's oid to the CID the mirror pinned. A
/// remote blob is returned when the mirror has no row for that oid, or when the
/// stored CID differs from the advertised one. A re-seal regenerates the
/// envelope (new content key, nonce, and per-recipient wraps), so the CID
/// changes while the OID stays stable; comparing CIDs detects a re-seal without
/// the mirror ever holding recipient identities.
fn blobs_needing_replication(
    remote: &[ReplicaBlob],
    have: &HashMap<String, String>,
) -> Vec<ReplicaBlob> {
    remote
        .iter()
        .filter(|b| match have.get(&b.oid) {
            None => true,
            Some(stored_cid) => stored_cid != &b.cid,
        })
        .cloned()
        .collect()
}

/// Start the background sync worker. Returns immediately; the worker runs
/// as a detached tokio task that exits cleanly when `shutdown_rx` flips
/// to `true`.
pub fn start(state: crate::state::AppState, mut shutdown_rx: tokio::sync::watch::Receiver<bool>) {
    tokio::spawn(async move {
        run(state, &mut shutdown_rx).await;
    });
}

/// Build the sync worker's HTTP client.
///
/// Peer URLs are attacker-influenceable, so the client follows no redirects
/// (a 3xx to a loopback or private address must not be followed), ignores
/// proxy environment variables (a proxy would resolve the peer's name itself,
/// past the address check), and connects only to addresses the resolver policy
/// has checked. Each call is bounded at 30 seconds so a stalled peer cannot
/// hang the worker.
///
/// Panics rather than falling back to `reqwest::Client::new()`: the default
/// builder follows redirects and honors proxies, which would silently
/// reintroduce the SSRF vector this builder closes.
pub(crate) fn build_sync_http_client() -> reqwest::Client {
    build_sync_http_client_with(crate::resolver_policy::ResolverPolicy::production())
}

fn build_sync_http_client_with(
    resolver: crate::resolver_policy::ResolverPolicy,
) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(resolver))
        .build()
        .expect("failed to build sync HTTP client")
}

async fn run(state: crate::state::AppState, shutdown_rx: &mut tokio::sync::watch::Receiver<bool>) {
    let machine_id = std::env::var("FLY_MACHINE_ID").ok();
    let client = build_sync_http_client();
    let git_source = GitSource::production();
    info!("sync worker started (auto_sync=true)");
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
    loop {
        tokio::select! {
            _ = interval.tick() => {
                process_batch(
                    &state,
                    machine_id.as_deref(),
                    &client,
                    &git_source,
                    &FirstSyncOrigins::Configured,
                )
                .await;
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("sync worker: shutdown signal received, exiting");
                    return;
                }
            }
        }
    }
}

/// Find the origin node's base HTTP URL for a sync item, trimming any trailing
/// slash so callers can append `/{path}` cleanly. Returns `None` when no peer
/// row matches the item's origin DID. Kept pure (no DB) so the per-batch peer
/// resolution can be unit-tested without a database.
fn resolve_origin_url(peers: &[crate::db::PeerRecord], node_did: &str) -> Option<String> {
    peers
        .iter()
        .find(|p| p.did == node_did)
        .map(|p| p.http_url.trim_end_matches('/').to_string())
}

/// Convert a sender-supplied ref-update timestamp into an observable lag.
/// Missing and malformed timestamps never reach here:
/// `Db::stream_sync_lag_candidates` parses and drops them in SQL. A future
/// timestamp yields `None`, so clock-skewed peers cannot create fabricated
/// observations.
const MAX_SYNC_LAG_OBSERVATION: Duration = Duration::from_secs(86_400);

fn sync_lag_from_datetime(origin: DateTime<Utc>, visible_at: DateTime<Utc>) -> Option<Duration> {
    let lag = visible_at.signed_duration_since(origin).to_std().ok()?;
    // The origin timestamp is unauthenticated input from a known-but-not-proofed
    // peer: an absurd age (a 1970 date, a stale clock) would park a fabricated
    // observation in the histogram's tail buckets, so past a day the value is
    // ignored rather than sampled.
    (lag <= MAX_SYNC_LAG_OBSERVATION).then_some(lag)
}

/// Which peers may create a mirror this node does not hold yet.
///
/// A peer row proves nothing about who hosts a repo: anyone can announce a
/// fresh DID, or an unseen DID that is not theirs, with any public URL. The
/// first sync also records the origin that every later sync must match, so it
/// is limited to `Config::mirror_origins`. Re-syncs use the recorded origin
/// and never consult this.
enum FirstSyncOrigins {
    Configured,
    /// Worker tests about something else. No production code can build this.
    #[cfg(test)]
    AnyPeer,
}

impl FirstSyncOrigins {
    /// Cheap check, made before any contact with the peer.
    fn lists(&self, mirror_origins: &[String], origin_url: &str) -> bool {
        match self {
            FirstSyncOrigins::Configured => mirror_origins
                .iter()
                .any(|url| url.trim().trim_end_matches('/') == origin_url),
            #[cfg(test)]
            FirstSyncOrigins::AnyPeer => true,
        }
    }

    /// Why the listed node must not become the origin of this repo, if it must
    /// not. An error means it gave no usable answer, so the sync is retried.
    ///
    /// The URL has to answer as `node_did`. Without that, a peer that announced
    /// its own DID with a listed node's URL would be recorded as the origin, and
    /// could then move its row to a server it controls. The node also has to
    /// host the repo: a listed node serves the mirrors it holds too, and an
    /// unsigned notify can name any known node.
    ///
    /// `origin_dids` keeps the first answer of each URL for the batch, `None`
    /// for no usable answer, so a dead origin costs one request, not one per
    /// queued repo.
    async fn refusal(
        &self,
        client: &reqwest::Client,
        origin_url: &str,
        node_did: &str,
        repo_slug: &str,
        origin_dids: &mut HashMap<String, Option<String>>,
    ) -> anyhow::Result<Option<&'static str>> {
        #[derive(serde::Deserialize)]
        struct NodeInfo {
            did: String,
        }
        #[derive(serde::Deserialize)]
        struct RepoInfo {
            id: String,
        }

        match self {
            FirstSyncOrigins::Configured => {}
            #[cfg(test)]
            FirstSyncOrigins::AnyPeer => return Ok(None),
        }
        if !origin_dids.contains_key(origin_url) {
            let answer = async {
                let resp = client.get(format!("{origin_url}/")).send().await?;
                let resp = resp.error_for_status()?;
                read_peer_json::<NodeInfo>(resp, MAX_ORIGIN_JSON_BYTES).await
            }
            .await;
            if let Err(e) = &answer {
                warn!(origin = %origin_url, err = %e, "mirror origin did not report its DID");
            }
            origin_dids.insert(origin_url.to_string(), answer.ok().map(|info| info.did));
        }
        let Some(origin_did) = &origin_dids[origin_url] else {
            anyhow::bail!("mirror origin did not report its DID");
        };
        if origin_did != node_did {
            return Ok(Some("mirror origin does not answer as the queued peer DID"));
        }

        let resp = client
            .get(format!("{origin_url}/api/v1/repos/{repo_slug}"))
            .send()
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(Some("mirror origin does not serve this repo"));
        }
        let resp = resp.error_for_status()?;
        let repo: RepoInfo = read_peer_json(resp, MAX_ORIGIN_REPO_JSON_BYTES).await?;
        // The id shape of a mirror row, as in `RepoRecord::is_mirror_row`.
        if repo.id.contains('/') {
            return Ok(Some("mirror origin only holds a mirror of this repo"));
        }
        Ok(None)
    }
}

enum GitSource {
    Hardened {
        resolver: crate::resolver_policy::ResolverPolicy,
        git_bin: String,
    },
    /// Local-path and file:// tests only. No production code can build this.
    #[cfg(test)]
    Unhardened,
    /// Same local-path test lane, with a test-controlled git binary.
    #[cfg(test)]
    UnhardenedWithGit(String),
}

impl GitSource {
    fn production() -> Self {
        GitSource::Hardened {
            resolver: crate::resolver_policy::ResolverPolicy::production(),
            git_bin: "git".to_string(),
        }
    }

    async fn prepare(&self, origin_url: &str, repo: &str) -> anyhow::Result<NetworkGit> {
        match self {
            GitSource::Hardened { resolver, git_bin } => {
                NetworkGit::prepare(origin_url, repo, resolver, git_bin).await
            }
            #[cfg(test)]
            GitSource::Unhardened => Ok(NetworkGit::unhardened(&format!("{origin_url}/{repo}"))),
            #[cfg(test)]
            GitSource::UnhardenedWithGit(git_bin) => Ok(NetworkGit::unhardened_with_git(
                &format!("{origin_url}/{repo}"),
                git_bin,
            )),
        }
    }
}

/// Oldest git that reads config from the environment (`GIT_CONFIG_COUNT`).
const MIN_ENV_CONFIG_GIT: (u64, u64) = (2, 31);
const GIT_VERSION_TIMEOUT: Duration = Duration::from_secs(10);

/// Versions already read, by binary path. Only a successful read is cached, so
/// a transient spawn failure is retried on the next row instead of sticking.
static GIT_VERSIONS: std::sync::LazyLock<std::sync::Mutex<HashMap<String, (u64, u64)>>> =
    std::sync::LazyLock::new(Default::default);

async fn git_version(git_bin: &str) -> Option<(u64, u64)> {
    if let Some(v) = GIT_VERSIONS.lock().ok()?.get(git_bin) {
        return Some(*v);
    }
    let mut cmd = tokio::process::Command::new(git_bin);
    scrub_ambient_git_env(&mut cmd);
    cmd.arg("--version").kill_on_drop(true);
    let out = tokio::time::timeout(GIT_VERSION_TIMEOUT, cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let version = parse_git_version(&String::from_utf8_lossy(&out.stdout))?;
    GIT_VERSIONS
        .lock()
        .ok()?
        .insert(git_bin.to_string(), version);
    Some(version)
}

/// Git config for a peer fetch of `url`, as environment key/value entries.
/// Copied from `fetch_command` in `upstream_mirror.rs`, except that both
/// `protocol.http.allow` and `protocol.https.allow` are `always` because peer
/// URLs may be plain http. URL-scoped config outranks the generic keys, so each
/// http and credential control is repeated at the exact URL.
fn peer_git_config(url: &str, pins: &[String]) -> Vec<(String, String)> {
    let http_scope = |name: &str| format!("http.{url}.{name}");
    let mut config = vec![
        ("http.proxy".to_string(), "".to_string()),
        // A mirror's own `remote.origin.proxy` outranks `http.proxy`.
        ("remote.origin.proxy".to_string(), "".to_string()),
        ("http.followRedirects".to_string(), "false".to_string()),
        // Reset inherited multi-valued resolver entries before the pins.
        ("http.curloptResolve".to_string(), "".to_string()),
        ("http.extraHeader".to_string(), "".to_string()),
        ("http.cookieFile".to_string(), "".to_string()),
        ("http.saveCookies".to_string(), "false".to_string()),
        ("http.sslVerify".to_string(), "true".to_string()),
        (http_scope("proxy"), "".to_string()),
        (http_scope("followRedirects"), "false".to_string()),
        (http_scope("curloptResolve"), "".to_string()),
        (http_scope("extraHeader"), "".to_string()),
        (http_scope("cookieFile"), "".to_string()),
        (http_scope("saveCookies"), "false".to_string()),
        (http_scope("sslVerify"), "true".to_string()),
    ];
    for pin in pins {
        config.extend([
            ("http.curloptResolve".to_string(), pin.clone()),
            (http_scope("curloptResolve"), pin.clone()),
        ]);
    }
    config.extend([
        ("credential.helper".to_string(), "".to_string()),
        (format!("credential.{url}.helper"), "".to_string()),
        ("credential.interactive".to_string(), "false".to_string()),
        ("core.askPass".to_string(), "false".to_string()),
        ("fetch.recurseSubmodules".to_string(), "false".to_string()),
        // No second, unchecked pack or bundle URL from the peer.
        ("fetch.uriprotocols".to_string(), "".to_string()),
        ("fetch.bundleURI".to_string(), "".to_string()),
        ("protocol.allow".to_string(), "never".to_string()),
        ("protocol.http.allow".to_string(), "always".to_string()),
        ("protocol.https.allow".to_string(), "always".to_string()),
    ]);
    config
}

/// Drop inherited Git environment a peer fetch must not honor. Config files
/// are already redirected to `/dev/null`, but these variables still reach a
/// spawned git: `GIT_DIR`/`GIT_WORK_TREE` retarget it at a different repo,
/// `GIT_COMMON_DIR` and the object-directory variables retarget its refs and
/// objects, `GIT_CONFIG_PARAMETERS`/`GIT_CONFIG`/`GIT_CONFIG_COUNT` inject
/// config that bypasses the file redirects, `GIT_EXEC_PATH` swaps the transport helpers git runs,
/// `GIT_SSL_NO_VERIFY` relaxes TLS, and the askpass/ssh variables run
/// operator-chosen programs or block on a prompt.
fn scrub_ambient_git_env(cmd: &mut tokio::process::Command) {
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_SYSTEM",
        "GIT_EXEC_PATH",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_SSL_NO_VERIFY",
    ] {
        cmd.env_remove(var);
    }
}

/// A local `git` command with the ambient git environment scrubbed. Every
/// sync git spawn on the default binary goes through here.
fn local_git() -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new("git");
    scrub_ambient_git_env(&mut cmd);
    cmd
}

/// A git handle for one peer row: the git binary, one canonical remote string
/// and the hardened config for it. Built per row by [`NetworkGit::prepare`],
/// which refuses the peer before any git process starts.
struct NetworkGit {
    git_bin: String,
    remote: String,
    config: Vec<(String, String)>,
}

impl NetworkGit {
    /// Parse the stored origin once and build the handle from its canonical
    /// form. Refuses a URL git could read differently from `reqwest::Url`
    /// (userinfo, a backslash, a fragment, a query, a scheme other than http or
    /// https), a git too old to take environment config, and a hostname that
    /// fails the resolver policy or that git cannot pin. The checked addresses
    /// of a hostname are pinned with `http.curloptResolve`, so git dials the
    /// addresses that were checked. An IP-literal origin gets the same
    /// classification a resolved answer gets, the same hardening, and no pin.
    async fn prepare(
        origin_url: &str,
        repo: &str,
        resolver: &crate::resolver_policy::ResolverPolicy,
        git_bin: &str,
    ) -> anyhow::Result<Self> {
        // The URL parser turns a backslash into a slash and git does not, so
        // `http://a.example\@127.0.0.1:1/x` has host a.example for one and
        // 127.0.0.1 for the other. Refuse it outright.
        if origin_url.contains('\\') || repo.contains('\\') {
            anyhow::bail!("peer URL contains a backslash");
        }
        let url = reqwest::Url::parse(origin_url)
            .map_err(|e| anyhow::anyhow!("peer URL is not a valid URL: {e}"))?;
        if !matches!(url.scheme(), "http" | "https") {
            anyhow::bail!("peer URL scheme {:?} is not http or https", url.scheme());
        }
        if !url.username().is_empty() || url.password().is_some() {
            anyhow::bail!("peer URL carries credentials");
        }
        if url.fragment().is_some() || url.query().is_some() {
            anyhow::bail!("peer URL carries a fragment or query");
        }
        let host = url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("peer URL has no host"))?
            .to_ascii_lowercase();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| anyhow::anyhow!("peer URL has no known port"))?;
        let literal = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .ok();

        // The only string git sees: the canonical serialization plus the repo.
        let remote = format!("{}/{repo}", url.as_str().trim_end_matches('/'));
        let remote_url = reqwest::Url::parse(&remote)
            .map_err(|e| anyhow::anyhow!("peer remote is not a valid URL: {e}"))?;
        if remote_url.query().is_some()
            || remote_url.fragment().is_some()
            || remote_url
                .host_str()
                .map(str::to_ascii_lowercase)
                .as_deref()
                != Some(host.as_str())
            || remote_url.port_or_known_default() != Some(port)
            || remote_url.path() != format!("{}/{}", url.path().trim_end_matches('/'), repo)
        {
            anyhow::bail!("repo path changes how the peer URL is read");
        }

        // A failed version read can be transient (spawn error, timeout), so
        // the row is deferred, not failed. A version below a floor is final.
        let Some(version) = git_version(git_bin).await else {
            return Err(anyhow::Error::new(SyncDeferred(
                "cannot read the git version, refusing the peer fetch".to_string(),
            )));
        };
        if version < MIN_ENV_CONFIG_GIT {
            anyhow::bail!(
                "peer sync requires Git 2.31+ for hardened config; found {}.{}",
                version.0,
                version.1
            );
        }
        if literal.is_none() && version < MIN_CURL_OPT_RESOLVE_GIT {
            anyhow::bail!(
                "peer sync requires Git 2.37+ to pin a hostname; found {}.{}",
                version.0,
                version.1
            );
        }

        let pins = if let Some(ip) = literal {
            // No lookup happens for a literal, so there is nothing to pin,
            // but the address still gets the same classification a resolved
            // answer gets: the stored-URL gate is the only other check on
            // this arm, and a row that predates it must still refuse here.
            if !crate::api::peers::mirror_upstream_ip_permitted(ip) {
                anyhow::bail!("peer host {host} is not a public address");
            }
            Vec::new()
        } else {
            let addrs = resolver.resolve_host(&host).await.map_err(|denial| {
                let message = format!("peer host {host} refused: {denial}");
                match denial {
                    Denial::Deadline | Denial::LookupError | Denial::Busy => {
                        SyncDeferred(message).into()
                    }
                    Denial::NonPublic | Denial::Empty | Denial::TooMany => {
                        anyhow::Error::msg(message)
                    }
                }
            })?;
            resolve_pins(&host, port, addrs)
        };

        Ok(Self {
            git_bin: git_bin.to_string(),
            config: peer_git_config(&remote, &pins),
            remote,
        })
    }

    /// A handle with no hardening, for the tests that clone local paths and
    /// `file://` URLs. It does not exist outside test builds.
    #[cfg(test)]
    fn unhardened(remote: &str) -> Self {
        Self::unhardened_with_git(remote, "git")
    }

    #[cfg(test)]
    fn unhardened_with_git(remote: &str, git_bin: &str) -> Self {
        Self {
            git_bin: git_bin.to_string(),
            remote: remote.to_string(),
            config: Vec::new(),
        }
    }

    fn remote(&self) -> &str {
        &self.remote
    }

    fn pins(&self) -> impl Iterator<Item = &str> {
        self.config
            .iter()
            .filter(|(k, v)| k == "http.curloptResolve" && !v.is_empty())
            .map(|(_, v)| v.as_str())
    }

    /// A git command carrying this handle's config, with the ambient git
    /// config scrubbed so an operator's own proxy, header or credential helper
    /// is never sent to a peer-chosen host.
    fn command(&self) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(&self.git_bin);
        scrub_ambient_git_env(&mut cmd);
        cmd.env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_COUNT", self.config.len().to_string());
        for (i, (key, value)) in self.config.iter().enumerate() {
            cmd.env(format!("GIT_CONFIG_KEY_{i}"), key)
                .env(format!("GIT_CONFIG_VALUE_{i}"), value);
        }
        cmd
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SyncOriginRowVerdict {
    FirstSync,
    PinnedOrigin,
    Denied(&'static str),
}

pub(crate) async fn sync_origin_row_verdict(
    db: &Db,
    canonical_owner_short: &str,
    repo_name: &str,
    node_did: &str,
) -> anyhow::Result<(SyncOriginRowVerdict, crate::db::MirrorOriginState)> {
    let mirror_id = format!("{canonical_owner_short}/{repo_name}");
    let mirror_state = db.mirror_origin_state(&mirror_id).await?;
    if db
        .canonical_repo_blocks_sync_owner(canonical_owner_short, repo_name)
        .await?
    {
        return Ok((
            SyncOriginRowVerdict::Denied(
                "refusing to sync peer content into a canonical local repo",
            ),
            mirror_state,
        ));
    }
    let verdict = match &mirror_state {
        crate::db::MirrorOriginState::Pinned(_, pin) if pin != node_did => {
            SyncOriginRowVerdict::Denied("sync peer does not match the mirror's recorded origin")
        }
        crate::db::MirrorOriginState::Pinned(_, _) => SyncOriginRowVerdict::PinnedOrigin,
        crate::db::MirrorOriginState::Unpinned(row) => {
            match db.repair_mirror_origin_from_history(&row.id).await? {
                Some(pin) if pin == node_did => SyncOriginRowVerdict::PinnedOrigin,
                Some(_) => SyncOriginRowVerdict::Denied(
                    "sync peer does not match the mirror's recorded origin",
                ),
                None => SyncOriginRowVerdict::Denied("mirror has no recorded sync origin"),
            }
        }
        crate::db::MirrorOriginState::Ambiguous => {
            SyncOriginRowVerdict::Denied("mirror identity has conflicting recorded spellings")
        }
        crate::db::MirrorOriginState::NoMirror => SyncOriginRowVerdict::FirstSync,
    };
    Ok((verdict, mirror_state))
}

const SYNC_LAG_OBSERVATION_TIMEOUT: Duration = Duration::from_secs(10);
const SYNC_SETTLE_CHUNK_SIZE: i64 = 1000;

struct CoalescedSyncGroup {
    canonical_repo_slug: String,
    owner_short: String,
    repo_name: String,
    node_did: String,
    origin_url: String,
    raw_repos: Vec<String>,
    row_count: usize,
}

fn record_sync_processed_many(status: &str, count: usize) {
    for _ in 0..count {
        crate::metrics::record_sync_processed(status);
    }
}

async fn settle_sync_rows(
    db: &Db,
    repos: &[&str],
    repo_label: &str,
    node_did: &str,
    attempt_ts: &str,
    db_status: &str,
    metric_status: Option<&str>,
) {
    let outcome = db
        .settle_attempted_sync_rows(
            repos,
            node_did,
            attempt_ts,
            db_status,
            SYNC_SETTLE_CHUNK_SIZE,
        )
        .await;
    if let Some(metric) = metric_status {
        record_sync_processed_many(
            metric,
            usize::try_from(outcome.settled).unwrap_or(usize::MAX),
        );
    }
    if let Some(err) = outcome.error {
        warn!(
            repo = %repo_label,
            node_did = %node_did,
            status = db_status,
            settled = outcome.settled,
            err = %err,
            "sync row settlement incomplete; remaining rows stay pending for retry"
        );
    }
}

fn sync_staging_path(owner_dir: &Path, repo_name: &str, node_did: &str) -> PathBuf {
    use sha2::{Digest, Sha256};
    let origin_tag = hex::encode(&Sha256::digest(node_did.as_bytes())[..8]);
    owner_dir.join(format!(".{repo_name}.sync-{origin_tag}.git"))
}

/// Remove crash-stale staging directories for `repo_name` inside `owner_dir`
/// before starting a first-sync clone. Clearing the deterministic target
/// `staging_path` is mandatory (and works even in write+execute-only `0300`
/// owner directories where listing is denied), since the clone writes there.
/// The sweep of legacy per-row staging paths (`.{repo_name}.sync-<tag>.git`)
/// is best-effort: those paths never receive the clone, so a listing or
/// removal failure is logged and skipped rather than deferring the sync.
/// Sibling repositories' staging paths are left untouched.
fn remove_stale_staging_paths(
    owner_dir: &Path,
    repo_name: &str,
    staging_path: &Path,
) -> std::io::Result<()> {
    remove_staging_path(staging_path)?;
    let prefix = format!(".{repo_name}.sync-");
    let entries = match std::fs::read_dir(owner_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            warn!(
                repo = %repo_name,
                path = %owner_dir.display(),
                err = %e,
                "cannot list owner directory; skipped legacy staging sweep after clearing deterministic staging path"
            );
            return Ok(());
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                warn!(repo = %repo_name, path = %owner_dir.display(), err = %e, "legacy staging sweep stopped early");
                break;
            }
        };
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(tag) = name_str
            .strip_prefix(&prefix)
            .and_then(|rest| rest.strip_suffix(".git"))
        {
            if !tag.is_empty() && !tag.contains('.') {
                if let Err(e) = remove_staging_path(&entry.path()) {
                    warn!(repo = %repo_name, path = %entry.path().display(), err = %e, "cannot remove legacy staging path; continuing");
                }
            }
        }
    }
    Ok(())
}

fn mirror_origin_row(state: &crate::db::MirrorOriginState) -> Option<&crate::db::MirrorOriginRow> {
    match state {
        crate::db::MirrorOriginState::Unpinned(row)
        | crate::db::MirrorOriginState::Pinned(row, _) => Some(row),
        _ => None,
    }
}

fn mirror_disk_path<'a>(
    row: Option<&'a crate::db::MirrorOriginRow>,
    canonical: &'a Path,
) -> &'a Path {
    row.map(|row| Path::new(&row.disk_path))
        .filter(|path| path.symlink_metadata().is_ok())
        .unwrap_or(canonical)
}

async fn lock_sync_publication(
    state: &crate::state::AppState,
    owner: &str,
    repo: &str,
    first_sync: bool,
) -> anyhow::Result<(
    crate::state::RepoWriteLease,
    crate::git::repo_store::RepoLockGuard,
)> {
    use anyhow::Context as _;
    let key = crate::state::repo_identity_key(owner, repo);
    let lease = state
        .repo_write_leases
        .try_acquire(&key)
        .await
        .context("repo write lease is busy")?;
    // First publication also excludes canonical create/fork, whose owner
    // spelling can differ from the bare-owner mirror's writer key.
    let store = &state.repo_store;
    let write_lock = if first_sync {
        store
            .try_lock_repo_with_namespace(owner, &crate::db::canonical_did(owner), repo)
            .await?
    } else {
        store.try_lock_repo(owner, repo).await?
    }
    .context("repo advisory lock is busy")?;
    Ok((lease, write_lock))
}

#[tracing::instrument(skip_all, fields(items = tracing::field::Empty))]
async fn process_batch(
    state: &crate::state::AppState,
    machine_id: Option<&str>,
    client: &reqwest::Client,
    git_source: &GitSource,
    first_sync_origins: &FirstSyncOrigins,
) {
    let db = &state.db;
    let config = &state.config;
    let batch = match db.dequeue_pending_sync_targets(10).await {
        Ok(v) => v,
        Err(e) => {
            warn!(err = %e, "sync_queue fetch failed");
            return;
        }
    };
    tracing::Span::current().record("items", batch.targets.len());

    // Nothing queued — the common case on the 30s idle poll. Bail before the
    // peer lookup so an empty batch costs zero extra DB round-trips.
    if batch.targets.is_empty() {
        return;
    }

    let attempt_ts = batch.attempt_ts;
    let mut origin_dids = HashMap::new();
    let total_rows: usize = batch
        .targets
        .iter()
        .map(|t| usize::try_from(t.row_count).unwrap_or(usize::MAX))
        .fold(0usize, usize::saturating_add);

    // Resolve the peer table once per batch — every target only needs a lookup.
    // A transient DB error here defers the stamped batch (just like the origin
    // authorization read below) instead of permanently failing up to 10 repos.
    let peers = match db.list_peers().await {
        Ok(p) => p,
        Err(e) => {
            warn!(err = %e, targets = batch.targets.len(), rows = total_rows, "failed to list peers for sync; leaving sync rows pending");
            record_sync_processed_many("deferred", total_rows);
            return;
        }
    };

    // Validate peer/slug per target and coalesce valid targets by
    // `(canonical_repo_slug, node_did)` so a multi-ref push, duplicate
    // notifications, or mixed legacy/canonical spellings for one repo perform
    // at most one mirror clone/fetch per batch while keeping distinct origins
    // uncoalesced.
    let mut groups: Vec<CoalescedSyncGroup> = Vec::new();
    let mut group_index: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();

    for target in batch.targets {
        let row_count = usize::try_from(target.row_count).unwrap_or(usize::MAX);
        let origin_url = match resolve_origin_url(&peers, &target.node_did) {
            Some(url) => url,
            None => {
                warn!(node_did = %target.node_did, repo = %target.repo, count = row_count, "no peer URL found for sync origin — skipping");
                settle_sync_rows(
                    db,
                    &[target.repo.as_str()],
                    &target.repo,
                    &target.node_did,
                    &attempt_ts,
                    "failed",
                    None,
                )
                .await;
                continue;
            }
        };

        // Validate the slug before deriving any path from it. The row may have
        // been queued before this check existed, or by the gossip/trigger
        // writers, so the worker does not trust it (issue #272). This has to run
        // ahead of the repos_dir join: PathBuf::join does not normalize, and an
        // absolute second component discards the root entirely, which put a
        // mirror outside repos_dir.
        let (owner_short, repo_name) = match crate::git::repo_store::validate_repo_slug(
            &target.repo,
        ) {
            Ok(pair) => pair,
            Err(e) => {
                warn!(repo = %target.repo, count = row_count, err = %e, "sync target has an invalid repo slug, skipping");
                settle_sync_rows(
                    db,
                    &[target.repo.as_str()],
                    &target.repo,
                    &target.node_did,
                    &attempt_ts,
                    "failed",
                    Some("rejected"),
                )
                .await;
                continue;
            }
        };
        let owner_short = crate::db::normalize_owner_key(owner_short).to_string();
        let repo_name = repo_name.to_string();
        let canonical_repo_slug = format!("{owner_short}/{repo_name}");
        let key = (canonical_repo_slug.clone(), target.node_did.clone());
        if let Some(&idx) = group_index.get(&key) {
            groups[idx].raw_repos.push(target.repo);
            groups[idx].row_count = groups[idx].row_count.saturating_add(row_count);
        } else {
            let idx = groups.len();
            groups.push(CoalescedSyncGroup {
                canonical_repo_slug,
                owner_short,
                repo_name,
                node_did: target.node_did,
                origin_url,
                raw_repos: vec![target.repo],
                row_count,
            });
            group_index.insert(key, idx);
        }
    }

    for group in groups {
        let item_count = group.row_count;
        let raw_repos: Vec<&str> = group.raw_repos.iter().map(String::as_str).collect();
        let owner_short = group.owner_short.as_str();
        let repo_name = group.repo_name.as_str();
        let canonical_repo_slug = group.canonical_repo_slug.as_str();
        let origin_url = group.origin_url.as_str();
        let node_did = group.node_did.as_str();

        // Local disk path matching the repo_disk_path convention:
        // {repos_dir}/{owner_slug}/{name}.git
        let canonical_local_path = config
            .repos_dir
            .join(owner_short)
            .join(format!("{repo_name}.git"));

        let (row_verdict, mirror_state) = match sync_origin_row_verdict(
            db,
            owner_short,
            repo_name,
            node_did,
        )
        .await
        {
            Ok(authorized) => authorized,
            Err(e) => {
                warn!(repo = %canonical_repo_slug, count = item_count, err = %e, "cannot read sync origin authorization; leaving sync rows pending");
                record_sync_processed_many("deferred", item_count);
                continue;
            }
        };
        let mirror_row = mirror_origin_row(&mirror_state);
        let local_path = mirror_disk_path(mirror_row, &canonical_local_path);
        let registration_id = mirror_row
            .map(|row| row.id.clone())
            .unwrap_or_else(|| canonical_repo_slug.to_string());
        let first_sync = row_verdict == SyncOriginRowVerdict::FirstSync;
        let origin_rejection = match row_verdict {
            SyncOriginRowVerdict::Denied(reason) => Some(reason),
            SyncOriginRowVerdict::FirstSync if local_path.exists() => {
                Some("existing mirror path has no recorded sync origin")
            }
            SyncOriginRowVerdict::FirstSync
                if !first_sync_origins.lists(&config.mirror_origins, origin_url) =>
            {
                Some("peer is not a configured mirror origin; see TWIGPINE_MIRROR_ORIGINS")
            }
            SyncOriginRowVerdict::FirstSync | SyncOriginRowVerdict::PinnedOrigin => None,
        };
        if let Some(reason) = origin_rejection {
            // Denied rows deliberately make no peer contact. The
            // non-disclosure contract covers the HTTP acceptance response;
            // network-indistinguishable denial would require attacker-controlled
            // decoy fetches and would break the pre-contact authorization boundary.
            warn!(repo = %canonical_repo_slug, node_did = %node_did, count = item_count, reason, "rejecting unauthorized sync origin");
            settle_sync_rows(
                db,
                &raw_repos,
                canonical_repo_slug,
                node_did,
                &attempt_ts,
                "failed",
                Some("rejected"),
            )
            .await;
            continue;
        }

        // Third layer, after the slug's character rules and the component walk:
        // prove the resolved mirror path really sits inside repos_dir. Only this
        // sees a symlink standing between the root and the target, at either the
        // owner directory or the mirror itself (#272). The owner directory is
        // created first so the clone branch has a parent to canonicalize, and
        // the check then covers clone and fetch alike.
        let owner_dir = local_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| config.repos_dir.join(owner_short));
        if let Err(e) = std::fs::create_dir_all(&owner_dir) {
            // Split by whether retrying could ever change the answer. A
            // read-only or briefly unmounted repos_dir is transient, so the row
            // stays pending and is retried. A path that is simply not creatable
            // is not going to become creatable on the next poll, so leaving it
            // pending would retry it forever for nothing. `dequeue_pending_sync_targets`
            // stamps what it hands out, so such a target rotates rather than pins
            // the batch, but a target that can never succeed still should not sit
            // in the queue consuming a slot every rotation.
            //
            // AlreadyExists is in this set because create_dir_all only reports
            // it when something that is not a directory occupies the path — a
            // regular file, a dangling symlink, a link loop. The concurrent
            // mkdir race that looks like a false positive resolves to Ok
            // instead, since the implementation falls back to is_dir() on
            // EEXIST and a racing mkdir leaves a directory there. Clearing it
            // takes an operator (or, for a dangling link, its target appearing),
            // never a retry. This is also what the pre-#272 code did: the same
            // state failed the clone and hit the terminal Err arm below.
            let permanent = matches!(
                e.kind(),
                std::io::ErrorKind::AlreadyExists
                    | std::io::ErrorKind::InvalidFilename
                    | std::io::ErrorKind::InvalidInput
                    | std::io::ErrorKind::NotADirectory
            );
            error!(
                repo = %canonical_repo_slug, count = item_count, path = %owner_dir.display(), err = %e,
                permanent, "cannot create the owner directory for a mirror"
            );
            if permanent {
                settle_sync_rows(
                    db,
                    &raw_repos,
                    canonical_repo_slug,
                    node_did,
                    &attempt_ts,
                    "failed",
                    Some("rejected"),
                )
                .await;
            } else {
                record_sync_processed_many("deferred", item_count);
            }
            continue;
        }
        match crate::git::repo_store::path_within_root(local_path, &config.repos_dir) {
            crate::git::repo_store::Containment::Contained => {}
            crate::git::repo_store::Containment::Outside => {
                warn!(
                    repo = %canonical_repo_slug, count = item_count, path = %local_path.display(),
                    "mirror path resolves outside repos_dir, skipping"
                );
                settle_sync_rows(
                    db,
                    &raw_repos,
                    canonical_repo_slug,
                    node_did,
                    &attempt_ts,
                    "failed",
                    Some("rejected"),
                )
                .await;
                continue;
            }
            crate::git::repo_store::Containment::IoError(e) => {
                // Pending, so it is retried when the condition clears. This is
                // the deferral the error-kind split above cannot reach: an
                // owner directory that exists but denies traversal lets
                // create_dir_all succeed and fails here instead, and it is
                // per-repo rather than a whole-repos_dir outage.
                //
                // No stamping is needed at this branch. `dequeue_pending_sync_targets`
                // stamps every row it hands out, so this target already sorts to
                // the back and cannot hold the batch against healthy repos.
                // There is still deliberately no attempt cap: bounding retries
                // needs an attempts column, which is its own change. The metric
                // is what makes a queue stalled on an operator condition
                // distinguishable from an idle one.
                error!(
                    repo = %canonical_repo_slug, count = item_count, path = %local_path.display(), err = %e,
                    "cannot resolve the mirror path against repos_dir; leaving sync rows pending"
                );
                record_sync_processed_many("deferred", item_count);
                continue;
            }
        }

        // The remote matches twigpine-node git smart HTTP route: /{owner}/{repo}
        // (no .git suffix, the server routes don't include it). Git is handed the
        // canonical form built here, never the stored peer string. A refusal
        // takes the same failure path as a failed clone or fetch. It runs before
        // any peer HTTP request: the HTTP client dials an IP literal without the
        // resolver policy, so the literal check here has to come first.
        let net = match git_source.prepare(origin_url, canonical_repo_slug).await {
            Ok(net) => net,
            Err(e) => {
                handle_sync_target_error(db, &group, &raw_repos, &attempt_ts, e).await;
                continue;
            }
        };

        if first_sync {
            match first_sync_origins
                .refusal(
                    client,
                    origin_url,
                    node_did,
                    canonical_repo_slug,
                    &mut origin_dids,
                )
                .await
            {
                Ok(None) => {}
                Ok(Some(reason)) => {
                    warn!(repo = %canonical_repo_slug, node_did = %node_did, origin = %origin_url, count = item_count, reason, "rejecting first sync");
                    settle_sync_rows(
                        db,
                        &raw_repos,
                        canonical_repo_slug,
                        node_did,
                        &attempt_ts,
                        "failed",
                        Some("rejected"),
                    )
                    .await;
                    continue;
                }
                Err(e) => {
                    warn!(repo = %canonical_repo_slug, node_did = %node_did, origin = %origin_url, count = item_count, err = %e, "cannot confirm the mirror origin; leaving sync rows pending");
                    record_sync_processed_many("deferred", item_count);
                    continue;
                }
            }
        }

        let visibility_blocked = if first_sync {
            crate::mirror_visibility::probe(client, origin_url, node_did, canonical_repo_slug)
                .await
                .unwrap_or(false)
        } else {
            let refreshed = async {
                let targets = db
                    .mirror_visibility_targets(&registration_id, true, 1)
                    .await?;
                if let Some(target) = targets.first().filter(|target| {
                    target.origin_node_did == node_did
                        && target.http_url.trim_end_matches('/') == origin_url
                }) {
                    crate::mirror_visibility::refresh(db, client, target).await?;
                }
                Ok::<_, anyhow::Error>(())
            }
            .await;
            if let Err(err) = refreshed {
                warn!(repo = %canonical_repo_slug, %err, "cannot update mirror visibility; leaving sync rows pending");
                record_sync_processed_many("deferred", item_count);
                continue;
            }
            false
        };
        let mut withheld = fetch_withheld(client, origin_url, owner_short, repo_name).await;
        // A path that appears during peer contact must not turn a first clone
        // into a fetch into the newly installed live repo.
        let exists = local_path.exists() && !first_sync;
        let staging_path = sync_staging_path(&owner_dir, repo_name, node_did);
        let mut quarantined = false;
        if !exists {
            if let Err(e) = remove_stale_staging_paths(&owner_dir, repo_name, &staging_path) {
                warn!(repo = %canonical_repo_slug, count = item_count, path = %staging_path.display(), err = %e, "cannot clear stale mirror staging; leaving sync rows pending");
                record_sync_processed_many("deferred", item_count);
                continue;
            }
            let mode = resolve_mirror_mode(withheld.take(), false, PromisorProbe::NotPromisor);
            if let Err(e) = clone_repo(&net, &staging_path, mode).await {
                let _ = remove_staging_path(&staging_path);
                handle_sync_target_error(db, &group, &raw_repos, &attempt_ts, e).await;
                continue;
            }

            // Admission is only persisted on insert. Do peer HTTP work
            // before acquiring the live-repo locks.
            if db
                .get_repo(owner_short, repo_name)
                .await
                .map(|r| r.is_none())
                .unwrap_or(true)
            {
                let proof = fetch_icaptcha_proof(client, origin_url, owner_short, repo_name).await;
                if let crate::icaptcha::MirrorAdmission::Quarantine(reason) =
                    crate::icaptcha::admit_mirror(db, proof.as_deref(), owner_short).await
                {
                    warn!(repo = %canonical_repo_slug, origin = %origin_url, reason, "quarantining mirrored repo: failed iCaptcha propagation gate");
                    quarantined = true;
                }
            }
        }

        let writer_owner = mirror_row.map_or(owner_short, |row| row.owner_did.as_str());
        let (lease, write_lock) = match lock_sync_publication(
            state,
            writer_owner,
            repo_name,
            first_sync,
        )
        .await
        {
            Ok(guards) => guards,
            Err(e) => {
                warn!(repo = %canonical_repo_slug, count = item_count, err = %e, "cannot lock mirror publication; leaving sync rows pending");
                if !exists {
                    let _ = remove_staging_path(&staging_path);
                }
                record_sync_processed_many("deferred", item_count);
                continue;
            }
        };

        let published = async {
            let current_state = match sync_origin_row_verdict(db, owner_short, repo_name, node_did)
                .await
            {
                Ok((SyncOriginRowVerdict::Denied(reason), _)) => {
                    warn!(repo = %canonical_repo_slug, node_did = %node_did, count = item_count, reason, "sync origin authorization changed before publication");
                    settle_sync_rows(
                        db,
                        &raw_repos,
                        canonical_repo_slug,
                        node_did,
                        &attempt_ts,
                        "failed",
                        Some("rejected"),
                    )
                    .await;
                    return false;
                }
                Ok((_, current_state)) => current_state,
                Err(e) => {
                    warn!(repo = %canonical_repo_slug, count = item_count, err = %e, "cannot re-read sync origin authorization; leaving sync rows pending");
                    record_sync_processed_many("deferred", item_count);
                    return false;
                }
            };
            let current_row = mirror_origin_row(&current_state);
            if current_row != mirror_row
                || mirror_disk_path(current_row, &canonical_local_path) != local_path
            {
                warn!(repo = %canonical_repo_slug, count = item_count, "mirror owner or path changed before publication; leaving sync rows pending");
                record_sync_processed_many("deferred", item_count);
                return false;
            }
            if first_sync && local_path.exists() {
                warn!(repo = %canonical_repo_slug, count = item_count, "unproven mirror path appeared before publication; rejecting first sync");
                settle_sync_rows(
                    db,
                    &raw_repos,
                    canonical_repo_slug,
                    node_did,
                    &attempt_ts,
                    "failed",
                    Some("rejected"),
                )
                .await;
                return false;
            }
            if local_path.exists() != exists {
                warn!(repo = %canonical_repo_slug, count = item_count, "mirror presence changed before publication; leaving sync rows pending");
                record_sync_processed_many("deferred", item_count);
                return false;
            }

            if exists {
                let lookup_unknown = withheld.is_none();
                let promisor = if lookup_unknown {
                    existing_promisor_state(local_path.to_str().unwrap_or(".")).await
                } else {
                    PromisorProbe::NotPromisor
                };
                let mode = resolve_mirror_mode(withheld, true, promisor);
                if lookup_unknown && mode == MirrorMode::Promisor {
                    warn!(
                        repo = %canonical_repo_slug,
                        origin = %origin_url,
                        "withheld-paths lookup unavailable; using promisor mirror mode to avoid an unsafe full-clone downgrade"
                    );
                }
                if let Err(e) = fetch_repo(local_path, &net, mode).await {
                    handle_sync_target_error(db, &group, &raw_repos, &attempt_ts, e).await;
                    return false;
                }
            } else if let Err(e) = std::fs::rename(&staging_path, local_path) {
                warn!(repo = %canonical_repo_slug, count = item_count, path = %local_path.display(), err = %e, "failed to install staged mirror clone; leaving sync rows pending");
                record_sync_processed_many("deferred", item_count);
                return false;
            }

            if let Err(e) = db
                .upsert_mirror_repo_with_origin_id(
                    &registration_id,
                    local_path.to_str().unwrap_or(""),
                    machine_id,
                    quarantined,
                    Some(node_did),
                    visibility_blocked,
                )
                .await
            {
                warn!(repo = %canonical_repo_slug, count = item_count, err = %e, "failed to register mirror repo; leaving sync rows pending");
                if !exists {
                    let _ = remove_staging_path(local_path);
                }
                record_sync_processed_many("deferred", item_count);
                return false;
            }
            true
        }
        .await;
        write_lock.release().await;
        drop(lease);
        if !published {
            if !exists {
                let _ = remove_staging_path(&staging_path);
            }
            continue;
        }

        info!(repo = %canonical_repo_slug, origin = %origin_url, coalesced_rows = item_count, "synced repo from peer");
        // Sample visibility at registration, before the replication tail.
        // Re-sync preserves the persisted quarantine flag.
        let withheld = db
            .is_repo_quarantined(&registration_id)
            .await
            .unwrap_or(true);
        observe_sync_lag_for_target(
            db,
            local_path,
            &raw_repos,
            node_did,
            &attempt_ts,
            withheld,
            crate::metrics::observe_sync_lag,
        )
        .await;
        replicate_encrypted_blobs(
            client,
            origin_url,
            owner_short,
            repo_name,
            db,
            &registration_id,
            &config.ipfs_api,
        )
        .await;
        settle_sync_rows(
            db,
            &raw_repos,
            canonical_repo_slug,
            node_did,
            &attempt_ts,
            "done",
            Some("done"),
        )
        .await;

        register_replica_with_origin(
            client,
            &state.node_keypair,
            config.public_url.as_deref(),
            origin_url,
            owner_short,
            repo_name,
        )
        .await;
    }
}

pub(crate) async fn read_peer_json<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> anyhow::Result<T> {
    anyhow::ensure!(
        response
            .content_length()
            .is_none_or(|len| len <= max_bytes as u64),
        "peer JSON exceeds the {max_bytes} byte ceiling"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(
            chunk.len() <= max_bytes - body.len(),
            "peer JSON exceeds the {max_bytes} byte ceiling"
        );
        let needed = body.len() + chunk.len();
        if needed > body.capacity() {
            let capacity = body.capacity().saturating_mul(2).max(needed).min(max_bytes);
            body.reserve_exact(capacity - body.len());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&body)?)
}

/// Query the origin's anonymous `withheld-paths` endpoint. Returns the withheld
/// glob list on a valid, in-budget 2xx response, or `None` (treated as "unknown"
/// by `resolve_mirror_mode`).
async fn fetch_withheld(
    client: &reqwest::Client,
    origin_url: &str,
    owner: &str,
    repo: &str,
) -> Option<Vec<String>> {
    let url = format!("{origin_url}/api/v1/repos/{owner}/{repo}/withheld-paths");
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = read_peer_json(resp, MAX_WITHHELD_PATHS_JSON_BYTES)
        .await
        .ok()?;
    let globs = body
        .get("withheld")?
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    Some(globs)
}

/// Fetch the iCaptcha proof token the origin recorded for this repo, used by the
/// mirror-admission gate. Returns `None` on any failed or oversized response,
/// or when the origin has no proof for the repo (treated as "no proof" by
/// `icaptcha::admit_mirror`, which quarantines in enforce mode).
async fn fetch_icaptcha_proof(
    client: &reqwest::Client,
    origin_url: &str,
    owner: &str,
    repo: &str,
) -> Option<String> {
    let url = format!("{origin_url}/api/v1/repos/{owner}/{repo}/icaptcha-proof");
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = read_peer_json(resp, MAX_ICAPTCHA_PROOF_JSON_BYTES)
        .await
        .ok()?;
    body.get("proof")?.as_str().map(str::to_string)
}

/// Signed request path for replica registration on the origin node.
fn replica_registration_path(owner: &str, repo: &str) -> String {
    format!("/api/v1/repos/{owner}/{repo}/replicas")
}

/// Best-effort `PUT /api/v1/repos/{owner}/{repo}/replicas` against the origin
/// node after a successful mirror, signed with our node keypair. The origin
/// records (our DID, our public URL) and exposes it via its public replica
/// list. PUT is idempotent there (201 on first registration, 200 after), so
/// re-registering on every successful sync is safe and self-healing.
///
/// Skipped when we have no public URL to advertise. Failures are logged and
/// never affect the sync result. Reuses the worker's shared `client` with
/// a 10s timeout.
async fn register_replica_with_origin(
    client: &reqwest::Client,
    keypair: &Keypair,
    public_url: Option<&str>,
    origin_url: &str,
    owner: &str,
    repo: &str,
) {
    let self_url = match public_url {
        Some(u) if !u.is_empty() => u,
        _ => return,
    };

    let path = replica_registration_path(owner, repo);
    let body = serde_json::json!({ "url": self_url });
    let body_bytes = match serde_json::to_vec(&body) {
        Ok(b) => b,
        Err(e) => {
            warn!(owner, repo, err = %e, "failed to serialize replica registration");
            return;
        }
    };

    match crate::peer_http::send_signed_json(
        client
            .put(format!("{origin_url}{path}"))
            .timeout(Duration::from_secs(10)),
        keypair,
        body_bytes,
    )
    .await
    {
        Ok(r) if r.status().is_success() => {
            info!(owner, repo, origin = %origin_url, "registered as replica with origin");
        }
        Ok(r) => {
            warn!(owner, repo, origin = %origin_url, status = %r.status(), "replica registration rejected by origin");
        }
        Err(e) => {
            warn!(owner, repo, origin = %origin_url, err = %e, "replica registration request failed");
        }
    }
}

/// Replicate the origin's encrypted withheld blobs onto this mirror (Option B2).
///
/// After the git objects are mirrored, fetch the origin's replication listing,
/// then for each blob the mirror does not already hold (or whose CID changed,
/// i.e. the origin re-sealed) pull the ciphertext envelope over IPFS, pin it
/// locally, and record the `encrypted_blobs` row keyed by this mirror's local
/// `repo_id`. The mirror stores no recipient identities.
///
/// Best-effort and idempotent: any per-blob failure is logged and skipped, to be
/// retried on the next sync. Confidentiality is never at risk; the mirror only
/// ever handles ciphertext and never decrypts. Cleanly a no-op when IPFS is
/// unconfigured, the origin reports no encrypted blobs, or the replicate endpoint
/// is absent (older peer) or unreachable.
async fn replicate_encrypted_blobs(
    client: &reqwest::Client,
    origin_url: &str,
    owner: &str,
    repo: &str,
    db: &Db,
    repo_id: &str,
    ipfs_api: &str,
) {
    if ipfs_api.is_empty() {
        return;
    }

    let url = format!("{origin_url}/api/v1/repos/{owner}/{repo}/encrypted-blobs/replicate");
    let resp = match client.get(&url).send().await {
        Ok(r) if r.status().is_success() => r,
        // A peer that predates the replicate route answers 404: expected and
        // quiet. Anything else is the route existing and refusing or failing,
        // which should be observable rather than read as route-absent.
        Ok(r) if r.status().as_u16() == 404 => return,
        Ok(r) => {
            tracing::warn!(repo = %repo, status = %r.status(), "encrypted-blobs replicate refused; skipping");
            return;
        }
        Err(e) => {
            tracing::warn!(repo = %repo, error = %e, "encrypted-blobs replicate request failed; skipping");
            return;
        }
    };
    let parsed: ReplicateResponse = match read_peer_json(resp, MAX_REPLICATION_LIST_JSON_BYTES)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            warn!(repo = %repo, err = %e, "failed to decode encrypted-blobs/replicate response");
            return;
        }
    };
    if parsed.blobs.is_empty() {
        return;
    }

    let have: HashMap<String, String> = match db.list_all_encrypted_blobs(repo_id).await {
        Ok(rows) => rows.into_iter().collect(),
        Err(e) => {
            warn!(repo = %repo, err = %e, "failed to list local encrypted blobs for replication");
            return;
        }
    };

    for blob in blobs_needing_replication(&parsed.blobs, &have) {
        let envelope = match crate::ipfs_pin::cat(
            ipfs_api,
            &blob.cid,
            crate::api::encrypted::MAX_SERVED_ENVELOPE_BYTES,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(e) => {
                warn!(oid = %blob.oid, cid = %blob.cid, err = %e, "failed to fetch encrypted envelope over IPFS; will retry next sync");
                continue;
            }
        };
        match crate::ipfs_pin::pin_git_object(ipfs_api, &blob.oid, &envelope, None).await {
            Ok(cid) if !cid.is_empty() => {
                if cid != blob.cid {
                    warn!(oid = %blob.oid, expected = %blob.cid, got = %cid, "replicated envelope CID mismatch; skipping record");
                    continue;
                }
                if let Err(e) = db.record_encrypted_blob(repo_id, &blob.oid, &cid, "").await {
                    warn!(oid = %blob.oid, err = %e, "failed to record replicated encrypted blob");
                }
            }
            _ => {
                warn!(oid = %blob.oid, "failed to pin replicated encrypted envelope; will retry next sync");
            }
        }
    }
}

/// Run a git subprocess, returning an error with stderr on non-zero exit.
async fn git_output(mut cmd: tokio::process::Command, args: &[&str]) -> anyhow::Result<()> {
    let out = cmd
        .args(args)
        .output()
        .await
        .map_err(|e| anyhow::anyhow!("git failed to spawn: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow::anyhow!("git {args:?} failed: {stderr}"));
    }
    Ok(())
}

async fn git_run(args: &[&str]) -> anyhow::Result<()> {
    git_output(local_git(), args).await
}

async fn git_run_net(net: &NetworkGit, args: &[&str]) -> anyhow::Result<()> {
    git_run_net_command(net.command(), net.remote(), args).await
}

#[derive(Debug, thiserror::Error)]
#[error("git {args} failed: {stderr}")]
struct GitTransferFailed {
    args: String,
    stderr: String,
}

async fn git_run_net_command(
    mut command: tokio::process::Command,
    remote: &str,
    args: &[&str],
) -> anyhow::Result<()> {
    let out = command
        .env("LC_ALL", "C")
        .env("GIT_HTTP_MAX_RETRIES", "0")
        .args(args)
        .output()
        .await
        .map_err(|err| {
            let message = format!("git failed to run: {err}");
            let transient = matches!(
                err.kind(),
                std::io::ErrorKind::Interrupted
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::OutOfMemory
            );
            #[cfg(unix)]
            let transient = transient || err.raw_os_error() == Some(libc::ETXTBSY);
            if transient {
                SyncDeferred(message).into()
            } else {
                anyhow::Error::msg(message)
            }
        })?;
    if out.status.success() {
        return Ok(());
    }
    let failure = GitTransferFailed {
        args: format!("{args:?}"),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    if retryable_origin_diagnostic(remote, &failure.stderr) {
        return Err(SyncDeferred(failure.to_string()).into());
    }
    Err(failure.into())
}

fn retryable_origin_diagnostic(remote: &str, stderr: &str) -> bool {
    if !remote.starts_with("https://") && !remote.starts_with("http://") {
        return false;
    }
    let retryable_status = |raw: &str| {
        raw.parse::<reqwest::StatusCode>().is_ok_and(|status| {
            status.is_server_error()
                || matches!(
                    status,
                    reqwest::StatusCode::REQUEST_TIMEOUT | reqwest::StatusCode::TOO_MANY_REQUESTS
                )
        })
    };
    stderr.lines().any(|line| {
        // Git exposes numeric HTTP and libcurl codes for smart HTTP RPC errors.
        if let Some(rpc) = line.strip_prefix("error: RPC failed; ") {
            let mut fields = rpc.split_ascii_whitespace();
            return match (fields.next(), fields.next()) {
                (Some("HTTP"), Some(status)) => retryable_status(status),
                (Some("curl"), Some(code)) => matches!(
                    code,
                    // Connect, HTTP/2, partial response, timeout, empty response,
                    // send/receive failures, and HTTP/2 stream errors.
                    "7" | "16" | "18" | "28" | "52" | "55" | "56" | "92"
                ),
                _ => false,
            };
        }

        // Initial ref discovery exposes no libcurl code. Match only known
        // C-locale diagnostics for this URL, never arbitrary remote messages.
        let suffix = |prefix| {
            let rest = line.strip_prefix(prefix)?.strip_prefix(remote)?;
            Some(rest.strip_prefix('/').unwrap_or(rest))
        };
        if suffix("fatal: rate limited by '")
            .is_some_and(|rest| rest.starts_with("', please try again "))
        {
            return true;
        }
        let Some(detail) =
            suffix("fatal: unable to access '").and_then(|rest| rest.strip_prefix("': "))
        else {
            return false;
        };
        if let Some(status) = detail.strip_prefix("The requested URL returned error: ") {
            return status
                .split_ascii_whitespace()
                .next()
                .is_some_and(retryable_status);
        }
        [
            "Failed to connect to ",
            "Couldn't connect to server",
            "Operation timed out",
            "Operation too slow.",
            "Connection timed out",
            "Resolving timed out",
            "Timeout was reached",
            "Empty reply from server",
            "Recv failure:",
            "Send failure:",
            "HTTP/2 stream ",
            "transfer closed with ",
        ]
        .iter()
        .any(|prefix| detail.starts_with(prefix))
    })
}

/// Streaming byte-ordered cursor over `git -C <repo> for-each-ref` output.
///
/// Uses metadata-only ref enumeration (`for-each-ref --sort=refname
/// --format=%(objectname) %(refname)`) in O(1) Rust memory and one git
/// subprocess without looking up objects (so promisor mirrors never trigger
/// lazy fetches and an unrelated ref pointing to a missing object cannot abort
/// enumeration of healthy refs). Paired with `Db::stream_sync_lag_candidates`
/// (`ORDER BY ref_name COLLATE "C" ASC`), this resolves arbitrarily many
/// distinct refs in one pass with complete coverage while preserving
/// three-valued [`TipProbe`] semantics.
struct MirrorRefCursor {
    child: tokio::process::Child,
    reader: Option<tokio::io::BufReader<tokio::process::ChildStdout>>,
    line_buf: Vec<u8>,
    current: Option<(String, Vec<u8>)>,
    eof_valid_repo: Option<bool>,
}

// Test-only cost counter: how many `for-each-ref` subprocesses
// `MirrorRefCursor::spawn` started. One cursor per observation and one per
// candidate emit the same samples, so only the spawn count can tell them
// apart. Thread-local because `#[sqlx::test]` drives each test on its own
// current-thread runtime.
#[cfg(test)]
thread_local! {
    static MIRROR_REF_CURSOR_SPAWNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl MirrorRefCursor {
    fn spawn(local_path: &Path) -> Option<Self> {
        // allow-unbounded-git: bounded by the tokio::time::timeout wrapping
        // `observe_sync_lag_for_target`, plus kill_on_drop and explicit reap.
        let mut cmd = local_git();
        cmd.kill_on_drop(true);
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .arg("-C")
            .arg(local_path)
            .args([
                "for-each-ref",
                "--sort=refname",
                "--format=%(objectname) %(refname)",
            ]);
        let mut child = cmd.spawn().ok()?;
        #[cfg(test)]
        MIRROR_REF_CURSOR_SPAWNS.with(|c| c.set(c.get() + 1));
        let stdout = child.stdout.take()?;
        Some(Self {
            child,
            reader: Some(tokio::io::BufReader::new(stdout)),
            line_buf: Vec::new(),
            current: None,
            eof_valid_repo: None,
        })
    }

    async fn advance(&mut self) {
        use tokio::io::AsyncBufReadExt;
        loop {
            let Some(reader) = self.reader.as_mut() else {
                self.current = None;
                return;
            };
            self.line_buf.clear();
            match reader.read_until(b'\n', &mut self.line_buf).await {
                Ok(0) => {
                    self.reader = None;
                    let valid =
                        matches!(self.child.wait().await.ok().and_then(|s| s.code()), Some(0));
                    self.eof_valid_repo = Some(valid);
                    self.current = None;
                    return;
                }
                Ok(_) => {
                    while matches!(self.line_buf.last(), Some(b'\n' | b'\r')) {
                        self.line_buf.pop();
                    }
                    match show_ref_entry(&self.line_buf) {
                        Ok(None) => continue,
                        Ok(Some((sha, raw_ref))) => {
                            self.current = Some((sha.to_string(), raw_ref.to_vec()));
                            return;
                        }
                        Err(_) => {
                            self.reader = None;
                            self.current = None;
                            self.eof_valid_repo = Some(false);
                            return;
                        }
                    }
                }
                Err(_) => {
                    self.reader = None;
                    self.current = None;
                    self.eof_valid_repo = Some(false);
                    return;
                }
            }
        }
    }

    async fn probe(&mut self, target_ref: &[u8]) -> TipProbe {
        loop {
            if let Some((sha, cur_ref)) = self.current.as_ref() {
                match cur_ref.as_slice().cmp(target_ref) {
                    std::cmp::Ordering::Less => {
                        self.current = None;
                        self.advance().await;
                        continue;
                    }
                    std::cmp::Ordering::Equal => {
                        return TipProbe::Tip(sha.clone());
                    }
                    std::cmp::Ordering::Greater => {
                        return TipProbe::Absent;
                    }
                }
            }
            if let Some(valid_repo) = self.eof_valid_repo {
                return if valid_repo {
                    TipProbe::Absent
                } else {
                    TipProbe::Unknown
                };
            }
            self.advance().await;
        }
    }

    async fn finish(mut self) {
        drop(self.reader.take());
        if self.eof_valid_repo.is_none() {
            let _ = self.child.kill().await;
            let _ = self.child.wait().await;
        }
    }
}

/// Observe `gitlawb_sync_lag_seconds` for a coalesced target via a single
/// streaming SQL scan of distinct `(ref_name, new_sha)` candidates whose
/// `origin_timestamp` falls within the usable lag window, merge-joined against
/// a single byte-ordered `git for-each-ref` stream. Covers arbitrarily many
/// distinct visible refs in O(1) Rust memory and at most one git subprocess,
/// bounded by [`SYNC_LAG_OBSERVATION_TIMEOUT`].
async fn observe_sync_lag_for_target(
    db: &Db,
    local_path: &Path,
    repos: &[&str],
    node_did: &str,
    attempt_ts: &str,
    withheld: bool,
    mut observe: impl FnMut(Duration),
) {
    use futures::TryStreamExt;
    if withheld || repos.is_empty() {
        return;
    }
    let now = Utc::now();
    let max_lag = chrono::Duration::from_std(MAX_SYNC_LAG_OBSERVATION)
        .expect("MAX_SYNC_LAG_OBSERVATION fits in chrono::Duration");
    let min_origin_ts = now - max_lag;
    let work = async {
        let mut stream = std::pin::pin!(db.stream_sync_lag_candidates(
            repos,
            node_did,
            attempt_ts,
            min_origin_ts,
            now,
        ));
        let mut cursor: Option<MirrorRefCursor> = None;
        loop {
            let candidate = match stream.try_next().await {
                Ok(Some(candidate)) => candidate,
                Ok(None) => break,
                Err(e) => {
                    warn!(node_did = %node_did, err = %e, "failed to stream sync lag candidates");
                    break;
                }
            };
            if !candidate.ref_name.starts_with("refs/") {
                continue;
            }
            let Some(lag) = sync_lag_from_datetime(candidate.origin_timestamp, now) else {
                continue;
            };
            let mirror = match cursor.as_mut() {
                Some(c) => c,
                None => match MirrorRefCursor::spawn(local_path) {
                    Some(c) => cursor.insert(c),
                    None => break,
                },
            };
            let probe = mirror.probe(candidate.ref_name.as_bytes()).await;
            let outcome_visible = match probe {
                TipProbe::Tip(sha) => sha == candidate.new_sha,
                // `new_sha` is the all-zero sentinel on a delete row: the queued
                // outcome is visible only once the mirror proves the ref is gone.
                TipProbe::Absent => candidate.new_sha.bytes().all(|b| b == b'0'),
                TipProbe::Unknown => break,
            };
            if outcome_visible {
                observe(lag);
            }
        }
        if let Some(c) = cursor {
            c.finish().await;
        }
    };
    if tokio::time::timeout(SYNC_LAG_OBSERVATION_TIMEOUT, work)
        .await
        .is_err()
    {
        warn!(node_did = %node_did, "timed out observing sync lag for target");
    }
}

/// Run a git subprocess, ignoring a non-zero exit. Used for idempotent
/// `config --unset`, which exits non-zero when the key is already absent.
async fn git_run_lenient(args: &[&str]) {
    let _ = local_git().args(args).output().await;
}

async fn unset_mirror_config(repo: &str, key: &str) -> anyhow::Result<()> {
    let output = local_git()
        .args(["-C", repo, "config", "--unset-all", key])
        .output()
        .await?;
    if output.status.success() || output.status.code() == Some(5) {
        return Ok(());
    }
    anyhow::bail!(
        "git config could not unset {key}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Read a single git config value; `None` if unset or on error.
async fn git_config_get(repo: &str, key: &str) -> Option<String> {
    let out = local_git()
        .args(["-C", repo, "config", "--get", key])
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!value.is_empty()).then_some(value)
}

/// Write the fetch-time hardening into the mirror's own config, so a git
/// child that later only reads the repo (a promisor lazy fetch from a
/// serving read, an operator's manual fetch) still gets the checked pin, a
/// blanked proxy, and the protocol rules instead of whatever the ambient
/// environment hands it. URL-scoped entries stay env-only: the generic keys
/// cover the stored remote, which is the same URL. A pin gone stale on a
/// legitimately rotated host fails the lazy fetch until the next sync
/// refresh, which is the fail-closed side.
async fn persist_peer_git_config(net: &NetworkGit, local_str: &str) -> anyhow::Result<()> {
    persist_generic_git_config(net, local_str).await?;
    if net.pins().next().is_none() {
        git_run_lenient(&[
            "-C",
            local_str,
            "config",
            "--unset-all",
            "http.curloptResolve",
        ])
        .await;
    } else {
        publish_peer_pins(net, local_str, PinUpdate::Replace).await?;
    }
    Ok(())
}

enum PinUpdate {
    RetainExisting,
    Replace,
}

/// Publish the entire ordered set at once. A lazy fetch must never read an
/// intermediate config containing only a list that its libcurl rejects.
async fn publish_peer_pins(
    net: &NetworkGit,
    local_str: &str,
    update: PinUpdate,
) -> anyhow::Result<()> {
    let pins: Vec<_> = net.pins().map(str::to_owned).collect();
    if pins.is_empty() {
        return Ok(());
    }
    let config = Path::new(local_str).join("config");
    tokio::task::spawn_blocking(move || {
        let lock = config.with_extension("lock");
        // Git config writers also acquire config.lock before touching a bare
        // mirror's config. Git edits the staged copy, not the live file.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock)
            .with_context(|| format!("locking {}", config.display()))?;
        let result = (|| {
            std::fs::copy(&config, &lock)?;
            let edit = |args: &[&str], allow_missing| -> anyhow::Result<()> {
                let out = local_git()
                    .as_std_mut()
                    .args(["config", "--file"])
                    .arg(&lock)
                    .args(args)
                    .output()?;
                if !out.status.success() && !(allow_missing && out.status.code() == Some(5)) {
                    anyhow::bail!(
                        "git config failed: {}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                }
                Ok(())
            };
            let key = "http.curloptResolve";
            match update {
                PinUpdate::RetainExisting => {
                    // Only hostname peers have pins, so the second colon ends
                    // the host:port prefix even when the address itself is IPv6.
                    let (end, _) = pins[0]
                        .match_indices(':')
                        .nth(1)
                        .context("pin is missing its host:port prefix")?;
                    let mut endpoint = String::with_capacity(end);
                    for ch in pins[0][..end].chars() {
                        if r"\.^$*+?()[{|".contains(ch) {
                            endpoint.push('\\');
                        }
                        endpoint.push(ch);
                    }
                    let pattern = format!("^([+-]?{endpoint}:|-{endpoint}$)");
                    edit(&["--unset-all", key, &pattern], true)?;
                }
                PinUpdate::Replace => edit(&["--unset-all", key], true)?,
            }
            for pin in &pins {
                edit(&["--add", key, pin], false)?;
            }
            std::fs::rename(&lock, &config)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&lock);
        }
        result
    })
    .await?
}

/// The non-pin, non-URL-scoped part of [`persist_peer_git_config`].
async fn persist_generic_git_config(net: &NetworkGit, local_str: &str) -> anyhow::Result<()> {
    for (key, value) in net.config.iter().filter(|(k, _)| !k.contains("://")) {
        if key == "http.curloptResolve" {
            continue;
        }
        git_run(&["-C", local_str, "config", "--replace-all", key, value]).await?;
    }
    Ok(())
}

/// Probe an existing mirror's `remote.origin.promisor` config as a three-valued
/// state. Unlike [`git_config_get`], this distinguishes a definitively-absent key
/// from a probe failure so a transient git error cannot be read as "not a
/// promisor" and trigger a downgrade (issue #48).
///
/// `git config --get` exits 0 when the key is set, 1 when it is absent (or the
/// directory is not a git repo) — both definitive `NotPromisor` — and other
/// non-zero codes (e.g. 128 for a bad path or unreadable config) on error. A spawn
/// failure or any non-{0,1} exit is `Unknown`.
async fn existing_promisor_state(repo: &str) -> PromisorProbe {
    let out = match local_git()
        .args(["-C", repo, "config", "--get", "remote.origin.promisor"])
        .output()
        .await
    {
        Ok(out) => out,
        Err(_) => return PromisorProbe::Unknown,
    };
    match out.status.code() {
        Some(0) => {
            let value = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if value == "true" {
                PromisorProbe::Promisor
            } else {
                PromisorProbe::NotPromisor
            }
        }
        Some(1) => PromisorProbe::NotPromisor,
        _ => PromisorProbe::Unknown,
    }
}

/// Byte-prefix check for the two node-managed blob namespaces exempt from
/// the fail-closed commit walk (`visibility_pack.rs`): request markers
/// (`refs/gitlawb/requests/`) and issue records (`refs/gitlawb/issues/`).
/// Bytewise so non-UTF-8 refnames (which git accepts) are classified, not
/// lossy-decoded into a false exempt match. Extracted so the predicate is
/// unit-testable; [`prune_non_exempt_gitlawb_refs`] enforces it on import.
fn gitlawb_ref_is_exempt(raw_refname: &[u8]) -> bool {
    raw_refname.starts_with(b"refs/gitlawb/requests/")
        || raw_refname.starts_with(b"refs/gitlawb/issues/")
}

/// Parse one `git show-ref` output line into `(<hex-sha>, <refname-bytes>)`:
/// `<hex-sha>` (40-hex SHA-1 or 64-hex SHA-256, which a sha256 mirror inherits
/// from its origin), one space, then the refname. Empty lines (trailing
/// newline) yield `Ok(None)`; anything else-shaped is an anomaly the caller
/// fails on rather than skips.
fn show_ref_entry(line: &[u8]) -> anyhow::Result<Option<(&str, &[u8])>> {
    if line.is_empty() {
        return Ok(None);
    }
    let Some(sp) = line.iter().position(|b| *b == b' ') else {
        return Err(anyhow::anyhow!("git show-ref emitted an unparsable line"));
    };
    let (sha_bytes, raw) = (&line[..sp], &line[sp + 1..]);
    let sha_ok = (sha_bytes.len() == 40 || sha_bytes.len() == 64)
        && sha_bytes.iter().all(|b| b.is_ascii_hexdigit());
    if !sha_ok || raw.is_empty() {
        return Err(anyhow::anyhow!("git show-ref emitted an unparsable line"));
    }
    let sha = std::str::from_utf8(sha_bytes)
        .map_err(|_| anyhow::anyhow!("git show-ref emitted an unparsable line"))?;
    Ok(Some((sha, raw)))
}

/// Parse one `git show-ref` output line into its refname bytes. Extracted so
/// malformed input is unit-testable without git.
fn show_ref_refname(line: &[u8]) -> anyhow::Result<Option<&[u8]>> {
    Ok(show_ref_entry(line)?.map(|(_, raw)| raw))
}

/// Delete imported `refs/gitlawb/*` refs outside the two exempt subtrees.
///
/// Mirrors import whatever the origin advertises (`+refs/*:refs/*`), and
/// `transfer.hideRefs` is a serve-side knob: a repo's own `git fetch` never
/// consults local hideRefs, and origins hide only `requests/` anyway. So a
/// planted `refs/gitlawb/<other>` blob ref — creatable on any pre-gate node —
/// lands on every mirror and then trips `assert_all_refs_are_commits` closed,
/// wedging serving on each one. Prune at import instead: after clone/fetch,
/// list `refs/gitlawb` and delete every ref outside the exempt subtrees
/// (negative refspecs cannot re-include them, so post-import deletion is the
/// mechanism that works).
///
/// Callers map a transient prune error to [`PruneFailed`] so the batch
/// defers the row (stays `pending`, retried next tick) instead of failing
/// it: a failed row would leave a possibly-wedged mirror unretried until
/// the next peer announcement. Deterministic refusals (identity mismatch,
/// malformed enumeration) map to [`PruneInvalid`], which fails terminally
/// since no retry can clear them.
///
/// Enumeration is `git show-ref` (no pattern), parsed as raw bytes: refnames
/// cannot contain newlines, so one line per ref is lossless even for
/// non-UTF-8 names, which a lossy decode would miss. The `<sha> SP <refname>`
/// structure (not `for-each-ref --format=%(refname)`, which carries no object
/// id) is what lets the parser width-check 40-hex SHA-1 vs 64-hex SHA-256
/// and reject anything else-shaped instead of skipping it.
///
/// Fail-closed throughout: the exit code is classified (only `1` with empty
/// output means "no refs"; anything else non-zero, e.g. 128 on a missing
/// repo, is fatal, since a silent skip would leave an imported evil ref in
/// place while the sync reports success), and any line that is not
/// `<hex-sha> SP <refname>` — 40-hex SHA-1 or 64-hex SHA-256, which a sha256
/// mirror inherits from its origin — fails the sync rather than being
/// skipped into an unpruned wedge.
/// Bounded git spawn for the prune below: `kill_on_drop` plus a hard timeout
/// so a wedged child cannot stall a mirror import or sweep forever. The
/// refname delete runs on exact bytes, so args arrive as `OsStr`, not `str`.
/// Non-PruneInvalid failures (including a timeout) wrap as PruneFailed and
/// defer for retry, matching the transient classification below.
async fn prune_git(
    local_path: &Path,
    args: &[&std::ffi::OsStr],
    label: &str,
) -> anyhow::Result<std::process::Output> {
    let fut = async {
        // allow-unbounded-git: bounded by the tokio::time::timeout wrapping
        // this future below, plus kill_on_drop.
        let mut cmd = local_git();
        cmd.kill_on_drop(true);
        cmd.arg("-C").arg(local_path).args(args);
        cmd.output().await
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), fut)
        .await
        .map_err(|_| anyhow::anyhow!("{label} timed out"))?
        .map_err(|e| anyhow::anyhow!("{label} failed to spawn: {e}"))
}

async fn prune_non_exempt_gitlawb_refs(local_path: &Path) -> anyhow::Result<()> {
    let local_str = local_path.to_str().unwrap_or(".");
    // Prove the path is itself a repo before trusting the enumeration:
    // `git -C` walks up to the nearest ancestor repo, so inside a non-repo
    // child (a partially-created mirror) `show-ref` would exit 0 with the
    // ANCESTOR's refs and `update-ref -d` would then run against that repo.
    // Require `rev-parse --absolute-git-dir` to resolve to the path itself
    // (mirrors are bare repos, where the git dir IS the path).
    let git_dir_out = prune_git(
        local_path,
        &[
            std::ffi::OsStr::new("rev-parse"),
            std::ffi::OsStr::new("--absolute-git-dir"),
        ],
        "git rev-parse",
    )
    .await?;
    if !git_dir_out.status.success() {
        let stderr = String::from_utf8_lossy(&git_dir_out.stderr);
        return Err(anyhow::anyhow!(PruneInvalid(format!(
            "mirror path is not a git repo (rev-parse failed): {stderr}"
        ))));
    }
    let actual_dir = PathBuf::from(
        String::from_utf8_lossy(&git_dir_out.stdout)
            .trim()
            .to_string(),
    );
    let canonical_path = local_path
        .canonicalize()
        .map_err(|e| anyhow::anyhow!(PruneInvalid(format!("mirror path does not resolve: {e}"))))?;
    let canonical_git_dir = actual_dir
        .canonicalize()
        .map_err(|e| anyhow::anyhow!(PruneInvalid(format!("git dir does not resolve: {e}"))))?;
    if canonical_git_dir != canonical_path {
        return Err(anyhow::anyhow!(PruneInvalid(format!(
            "mirror path {local_str} is not itself a repo (git dir resolves elsewhere); refusing to enumerate"
        ))));
    }
    let out = prune_git(
        local_path,
        &[std::ffi::OsStr::new("show-ref")],
        "git show-ref",
    )
    .await?;
    // Classify on the exit code (the `existing_promisor_state` precedent):
    // 0 parses, 1 with empty output is an empty repo, anything else is a
    // fatal enumeration failure that must not read as "nothing to prune".
    match out.status.code() {
        Some(0) => {}
        Some(1) if out.stdout.is_empty() => return Ok(()),
        _ => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(anyhow::anyhow!(
                "git show-ref failed with code {:?}: {stderr}",
                out.status.code()
            ));
        }
    }
    for line in out.stdout.split(|b| *b == b'\n') {
        // Malformed lines are deterministic (same git, same output every
        // tick): fail terminally via PruneInvalid, not transiently.
        let Some(raw) =
            show_ref_refname(line).map_err(|e| anyhow::anyhow!(PruneInvalid(e.to_string())))?
        else {
            continue;
        };
        if !(raw == b"refs/gitlawb" || raw.starts_with(b"refs/gitlawb/"))
            || gitlawb_ref_is_exempt(raw)
        {
            continue;
        }
        // Delete by exact bytes (not the lossy display string below): a
        // non-UTF-8 refname would otherwise survive the prune.
        let refname_os = os_from_raw_refname(raw);
        let shown = refname_os.to_string_lossy().into_owned();
        let delete = prune_git(
            local_path,
            &[
                std::ffi::OsStr::new("update-ref"),
                std::ffi::OsStr::new("-d"),
                refname_os.as_os_str(),
                std::ffi::OsStr::new("--no-deref"),
            ],
            "git update-ref -d",
        )
        .await?;
        if !delete.status.success() {
            let stderr = String::from_utf8_lossy(&delete.stderr);
            return Err(anyhow::anyhow!(
                "git update-ref -d {shown} failed (mirror still carries a non-exempt refs/gitlawb ref): {stderr}"
            ));
        }
        tracing::info!(
            gitlawb_ref = %shown,
            "mirror: pruned non-exempt refs/gitlawb ref on import"
        );
    }
    Ok(())
}

/// Lossless bytes → OsString for `update-ref -d`: non-UTF-8 refnames must be
/// deleted by exact bytes. Unix is the serving platform; elsewhere fall back
/// to a lossy decode (best effort where exact bytes are unrepresentable).
#[cfg(unix)]
fn os_from_raw_refname(raw: &[u8]) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt;
    std::ffi::OsString::from_vec(raw.to_vec())
}

#[cfg(not(unix))]
fn os_from_raw_refname(raw: &[u8]) -> std::ffi::OsString {
    String::from_utf8_lossy(raw).into_owned().into()
}

/// Marker for mirror-prune failures: the clone/fetch succeeded, so the
/// mirror is on disk, but a non-exempt `refs/gitlawb/*` ref may still be
/// imported. Local-git conditions are transient (a retry can succeed), while
/// `mark_sync_failed` is terminal until the next peer announcement — and a
/// failed row would leave a possibly-wedged mirror unretried in the
/// meantime. The batch error arm downcasts to this and defers the row
/// (stays `pending`, retried on the next 30s tick, where fetch+prune are
/// idempotent) instead of failing it.
#[derive(Debug)]
struct PruneFailed(String);

impl std::fmt::Display for PruneFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "mirror prune failed: {}", self.0)
    }
}

impl std::error::Error for PruneFailed {}

/// Marker for a failure a retry can clear that is not a prune: a transient
/// DNS lookup, origin transfer, `git --version` read, or local mirror config write.
/// Handled like [`PruneFailed`]: the row stays `pending`.
#[derive(Debug)]
struct SyncDeferred(String);

impl std::fmt::Display for SyncDeferred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sync deferred: {}", self.0)
    }
}

impl std::error::Error for SyncDeferred {}

/// Wrap a local mirror config write failure as [`SyncDeferred`].
fn defer_config_write(e: anyhow::Error) -> anyhow::Error {
    anyhow::Error::new(SyncDeferred(format!("mirror config write failed: {e}")))
}

/// Marker for deterministic mirror-prune refusals: the identity check (path
/// is not itself a repo) and malformed `show-ref` output cannot clear on
/// retry — re-running fetch+prune every tick would spin forever on a
/// permanently bad path. Unlike [`PruneFailed`], these fail the row
/// terminally so the condition surfaces instead of looping silently.
#[derive(Debug)]
struct PruneInvalid(String);

/// Preserve a deterministic prune refusal through the clone/fetch call
/// sites: `prune_non_exempt_gitlawb_refs` already returns `PruneInvalid`
/// for identity mismatches and malformed enumeration, and re-wrapping
/// every error as `PruneFailed` would stringify that type away before
/// `handle_sync_target_error` downcasts it — leaving a permanently invalid
/// mirror deferred (fetch+prune every tick) instead of failed. Transient
/// failures keep the `PruneFailed` deferral.
fn wrap_prune_error(e: anyhow::Error) -> anyhow::Error {
    match e.downcast::<PruneInvalid>() {
        Ok(invalid) => anyhow::Error::new(invalid),
        Err(other) => anyhow::anyhow!(PruneFailed(other.to_string())),
    }
}

impl std::fmt::Display for PruneInvalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "mirror prune refused: {}", self.0)
    }
}

impl std::error::Error for PruneInvalid {}

enum SyncErrorDisposition {
    DeferPrune,
    DeferOther,
    Fail,
}

fn classify_sync_error(err: &anyhow::Error) -> SyncErrorDisposition {
    if err.downcast_ref::<PruneFailed>().is_some() {
        SyncErrorDisposition::DeferPrune
    } else if err.downcast_ref::<SyncDeferred>().is_some() {
        SyncErrorDisposition::DeferOther
    } else {
        SyncErrorDisposition::Fail
    }
}

/// Classify a mirror sync failure for a coalesced target. Transient prune
/// failures ([`PruneFailed`]) and [`SyncDeferred`] defer every row in the
/// target (`pending` for retry on the next tick). Deterministic refusals
/// ([`PruneInvalid`]) and errors not marked [`SyncDeferred`] fail every stamped
/// row in the target terminally in bounded chunks.
async fn handle_sync_target_error(
    db: &Db,
    group: &CoalescedSyncGroup,
    raw_repos: &[&str],
    attempt_ts: &str,
    err: anyhow::Error,
) {
    match classify_sync_error(&err) {
        SyncErrorDisposition::DeferPrune => {
            warn!(repo = %group.canonical_repo_slug, origin = %group.origin_url, count = group.row_count, err = %err, "mirror prune failed; leaving sync rows pending for retry");
            record_sync_processed_many("deferred", group.row_count);
        }
        SyncErrorDisposition::DeferOther => {
            warn!(repo = %group.canonical_repo_slug, origin = %group.origin_url, count = group.row_count, err = %err, "sync deferred; leaving sync rows pending for retry");
            record_sync_processed_many("deferred", group.row_count);
        }
        SyncErrorDisposition::Fail => {
            warn!(repo = %group.canonical_repo_slug, origin = %group.origin_url, count = group.row_count, err = %err, "repo sync failed");
            settle_sync_rows(
                db,
                raw_repos,
                &group.canonical_repo_slug,
                &group.node_did,
                attempt_ts,
                "failed",
                Some("failed"),
            )
            .await;
        }
    }
}

fn remove_staging_path(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            std::fs::remove_dir_all(path)
        }
        Ok(_) => std::fs::remove_file(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Mirror-clone a repo from a remote URL into a local bare repo.
/// `Promisor` mode adds `--filter=blob:limit=10g`, which marks the repo a git
/// promisor (so a pack with origin-omitted withheld blobs is accepted) while
/// the huge size limit means every blob the origin *does* send is kept.
async fn clone_repo(net: &NetworkGit, local_path: &Path, mode: MirrorMode) -> anyhow::Result<()> {
    let local_str = local_path.to_str().unwrap_or(".");
    let mut args = vec!["clone", "--mirror"];
    if mode == MirrorMode::Promisor {
        args.push("--filter=blob:limit=10g");
    }
    args.push("--");
    args.push(net.remote());
    args.push(local_str);

    git_run_net(net, &args).await?;
    // The transfer is done; a local config write failing here is retryable.
    persist_peer_git_config(net, local_str)
        .await
        .map_err(defer_config_write)?;
    // A fresh mirror imports everything the origin advertises, including any
    // planted non-exempt `refs/gitlawb/*` ref; prune before serving from it.
    // Prune outcome flows through `wrap_prune_error`: transient failures
    // defer (stays pending), deterministic refusals fail terminally.
    prune_non_exempt_gitlawb_refs(local_path)
        .await
        .map_err(wrap_prune_error)?;
    Ok(())
}

/// Fetch all refs from the remote into an existing mirror repo. Refreshes the
/// stored `origin` URL (the peer's URL may have changed) and fetches via the
/// `origin` remote so any stored promisor settings are honored.
///
/// `Promisor` applies the promisor config first (covers a repo that became
/// mode-B after a plain initial mirror). `Plain` on a mirror that was previously
/// a promisor (the repo went private -> public) refetches without a filter
/// before clearing the partial-clone config, so once-withheld blobs are backfilled
/// rather than left permanently missing.
async fn fetch_repo(local_path: &Path, net: &NetworkGit, mode: MirrorMode) -> anyhow::Result<()> {
    let local_str = local_path.to_str().unwrap_or(".");

    // Publish the hardening and the new pins before the new URL, so a lazy
    // fetch that reads the mirror config between the two never sees the new
    // origin without its pin. Pins for other endpoints stay until the
    // post-fetch persist below replaces them with the new set.
    persist_generic_git_config(net, local_str)
        .await
        .map_err(defer_config_write)?;
    publish_peer_pins(net, local_str, PinUpdate::RetainExisting)
        .await
        .map_err(defer_config_write)?;

    git_run(&[
        "-C",
        local_str,
        "remote",
        "set-url",
        "origin",
        "--",
        net.remote(),
    ])
    .await
    .map_err(defer_config_write)?;

    // The fetch imports whatever the origin advertises via the stored
    // `+refs/*:refs/*` refspec; prune non-exempt `refs/gitlawb/*` refs after
    // every fetch so one planted origin ref cannot wedge serving on the
    // mirror (see `prune_non_exempt_gitlawb_refs`).
    let fetch_result = match mode {
        MirrorMode::Promisor => {
            for (key, value) in [
                ("remote.origin.promisor", "true"),
                ("remote.origin.partialclonefilter", "blob:limit=10g"),
            ] {
                git_run(&["-C", local_str, "config", key, value])
                    .await
                    .map_err(defer_config_write)?;
            }
            git_run_net(
                net,
                &[
                    "-C",
                    local_str,
                    "fetch",
                    "--no-auto-maintenance",
                    "--prune",
                    "origin",
                ],
            )
            .await
        }
        MirrorMode::Plain => {
            let was_promisor = git_config_get(local_str, "remote.origin.promisor")
                .await
                .as_deref()
                == Some("true");
            if was_promisor {
                let mut command = net.command();
                command.env("GIT_NO_LAZY_FETCH", "1");
                git_run_net_command(
                    command,
                    net.remote(),
                    &[
                        "-C",
                        local_str,
                        "fetch",
                        "--refetch",
                        "--no-filter",
                        "--no-auto-maintenance",
                        "--prune",
                        "origin",
                    ],
                )
                .await?;
                // Keep the retry marker until the backfill and filter cleanup succeed.
                for key in ["remote.origin.partialclonefilter", "remote.origin.promisor"] {
                    unset_mirror_config(local_str, key)
                        .await
                        .map_err(defer_config_write)?;
                }
                Ok(())
            } else {
                git_run_net(
                    net,
                    &[
                        "-C",
                        local_str,
                        "fetch",
                        "--no-auto-maintenance",
                        "--prune",
                        "origin",
                    ],
                )
                .await
            }
        }
    };
    fetch_result?;
    persist_peer_git_config(net, local_str)
        .await
        .map_err(defer_config_write)?;
    // Prune after every fetch (see above); outcome flows through
    // `wrap_prune_error` like the clone path.
    prune_non_exempt_gitlawb_refs(local_path)
        .await
        .map_err(wrap_prune_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::PgPool;
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn peer_metadata_withheld_rejects_oversize_but_accepts_at_limit() {
        let client = reqwest::Client::new();
        let mut peer = mockito::Server::new_async().await;
        for (len, expected) in [
            (1024 * 1024, Some(vec!["/secret/**".to_string()])),
            (1024 * 1024 + 1, None),
        ] {
            let mut body = br#"{"withheld":["/secret/**"]}"#.to_vec();
            body.resize(len, b' ');
            let mock = peer
                .mock("GET", "/api/v1/repos/o/r/withheld-paths")
                .with_status(200)
                .with_body(body)
                .create_async()
                .await;
            assert_eq!(
                fetch_withheld(&client, &peer.url(), "o", "r").await,
                expected,
                "withheld-paths response of {len} bytes"
            );
            mock.assert_async().await;
        }
    }

    #[tokio::test]
    async fn peer_metadata_proof_rejects_oversize_chunked_body() {
        let mut peer = mockito::Server::new_async().await;
        let mock = peer
            .mock("GET", "/api/v1/repos/o/r/icaptcha-proof")
            .with_status(200)
            .with_chunked_body(|w| {
                w.write_all(br#"{"proof":"token"}"#)?;
                for _ in 0..4 {
                    w.write_all(&[b' '; 4096])?;
                }
                Ok(())
            })
            .create_async()
            .await;
        let result = fetch_icaptcha_proof(&reqwest::Client::new(), &peer.url(), "o", "r").await;
        mock.assert_async().await;
        assert!(result.is_none(), "oversized proof response was accepted");
    }

    #[sqlx::test]
    async fn peer_metadata_replication_rejects_oversize_listing(pool: PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let mut peer = mockito::Server::new_async().await;
        let mut body = serde_json::json!({
            "blobs": [{
                "oid": "blob",
                "cid": "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            }]
        })
        .to_string()
        .into_bytes();
        body.resize(16 * 1024 * 1024 + 1, b' ');
        let advert = peer
            .mock("GET", "/api/v1/repos/o/r/encrypted-blobs/replicate")
            .with_status(200)
            .with_body(body)
            .create_async()
            .await;
        let cat = peer
            .mock("POST", mockito::Matcher::Regex("^/api/v0/cat".to_string()))
            .with_status(500)
            .expect(0)
            .create_async()
            .await;
        replicate_encrypted_blobs(
            &reqwest::Client::new(),
            &peer.url(),
            "o",
            "r",
            &state.db,
            "unused-repo-id",
            &peer.url(),
        )
        .await;
        advert.assert_async().await;
        cat.assert_async().await;
    }

    #[test]
    fn resolve_promisor_when_withheld_nonempty() {
        let mode = resolve_mirror_mode(
            Some(vec!["/secret/**".to_string()]),
            true,
            PromisorProbe::NotPromisor,
        );
        assert!(matches!(mode, MirrorMode::Promisor));
    }

    #[test]
    fn resolve_plain_when_withheld_empty() {
        // A genuine public transition returns Some(empty) and still downgrades,
        // regardless of whether the mirror exists or was a promisor.
        for exists in [true, false] {
            for probe in [
                PromisorProbe::Promisor,
                PromisorProbe::NotPromisor,
                PromisorProbe::Unknown,
            ] {
                let mode = resolve_mirror_mode(Some(vec![]), exists, probe);
                assert!(matches!(mode, MirrorMode::Plain));
            }
        }
    }

    #[test]
    fn resolve_preserves_promisor_on_unknown_lookup_for_existing_mirror() {
        // Regression for #48: a transient withheld-paths outage (None) must NOT
        // downgrade a still-withheld promisor mirror to a full clone.
        let mode = resolve_mirror_mode(None, true, PromisorProbe::Promisor);
        assert!(matches!(mode, MirrorMode::Promisor));
    }

    #[test]
    fn resolve_preserves_promisor_on_indeterminate_probe() {
        // Defense-in-depth (#48): if the config probe itself fails (Unknown) in the
        // same cycle as a withheld-paths outage, bias toward preserving rather than
        // firing the destructive downgrade.
        let mode = resolve_mirror_mode(None, true, PromisorProbe::Unknown);
        assert!(matches!(mode, MirrorMode::Promisor));
    }

    #[test]
    fn resolve_plain_when_unknown_lookup_for_non_promisor_mirror() {
        // An existing non-promisor mirror is unaffected by the preserve branch.
        let mode = resolve_mirror_mode(None, true, PromisorProbe::NotPromisor);
        assert!(matches!(mode, MirrorMode::Plain));
    }

    #[test]
    fn resolve_plain_when_unknown_lookup_for_fresh_clone() {
        // No local mirror yet: None stays Plain (fail-closed at the git layer).
        for probe in [
            PromisorProbe::Promisor,
            PromisorProbe::NotPromisor,
            PromisorProbe::Unknown,
        ] {
            let mode = resolve_mirror_mode(None, false, probe);
            assert!(matches!(mode, MirrorMode::Plain));
        }
    }

    fn rb(oid: &str, cid: &str) -> ReplicaBlob {
        ReplicaBlob {
            oid: oid.to_string(),
            cid: cid.to_string(),
        }
    }

    #[test]
    fn replicate_stores_new_blob() {
        let remote = vec![rb("oid1", "cidA")];
        let have = HashMap::new();
        assert_eq!(blobs_needing_replication(&remote, &have), remote);
    }

    #[test]
    fn replicate_skips_already_present_same_cid() {
        let remote = vec![rb("oid1", "cidA")];
        let mut have = HashMap::new();
        have.insert("oid1".to_string(), "cidA".to_string());
        assert!(blobs_needing_replication(&remote, &have).is_empty());
    }

    #[test]
    fn replicate_restores_on_cid_change() {
        // The origin re-sealed: same oid, new envelope, new cid.
        let remote = vec![rb("oid1", "cidB")];
        let mut have = HashMap::new();
        have.insert("oid1".to_string(), "cidA".to_string());
        assert_eq!(blobs_needing_replication(&remote, &have), remote);
    }

    #[test]
    fn replicate_response_parses() {
        // An older origin may still send a recipients field; it must be ignored.
        let json = r#"{"blobs":[{"oid":"o1","cid":"c1","recipients":["did:key:zA"]}]}"#;
        let parsed: ReplicateResponse = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.blobs.len(), 1);
        assert_eq!(parsed.blobs[0].oid, "o1");
        assert_eq!(parsed.blobs[0].cid, "c1");
    }

    fn g(args: &[&str], dir: &Path) {
        assert!(Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .unwrap()
            .success());
    }

    /// Build a bare remote containing `files`, committed on one branch.
    /// Returns (tempdir, file:// url). file:// makes git honor --filter.
    fn bare_remote(files: &[(&str, &[u8])]) -> (TempDir, String) {
        let td = TempDir::new().unwrap();
        let origin = td.path().join("origin");
        let bare = td.path().join("bare.git");
        for (path, contents) in files {
            let full = origin.join(path);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, contents).unwrap();
        }
        g(&["init", "-q"], &origin);
        g(&["config", "user.email", "t@t"], &origin);
        g(&["config", "user.name", "t"], &origin);
        g(&["add", "."], &origin);
        g(&["commit", "-qm", "init"], &origin);
        g(
            &[
                "clone",
                "-q",
                "--bare",
                origin.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
            td.path(),
        );
        let url = format!("file://{}", bare.display());
        (td, url)
    }

    fn git_config(repo: &Path, key: &str) -> String {
        let out = Command::new("git")
            .args(["-C", repo.to_str().unwrap(), "config", "--get", key])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn object_count(repo: &Path) -> usize {
        let out = Command::new("git")
            .args([
                "-C",
                repo.to_str().unwrap(),
                "cat-file",
                "--batch-all-objects",
                "--batch-check=%(objectname)",
            ])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count()
    }

    fn rev_parse(repo: &Path, rev: &str) -> String {
        let out = Command::new("git")
            .args(["-C", repo.to_str().unwrap(), "rev-parse", rev])
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[tokio::test]
    async fn promisor_clone_marks_promisor_and_keeps_objects() {
        let (td, url) = bare_remote(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
        let dest = td.path().join("mirror.git");
        clone_repo(&NetworkGit::unhardened(&url), &dest, MirrorMode::Promisor)
            .await
            .unwrap();

        assert_eq!(git_config(&dest, "remote.origin.promisor"), "true");
        assert_eq!(git_config(&dest, "remote.origin.mirror"), "true");
        // No withholding on a plain bare origin, so every object is present:
        // 1 commit + 1 root tree + 2 subtrees + 2 blobs = 6.
        assert_eq!(object_count(&dest), 6);
    }

    #[tokio::test]
    async fn plain_clone_is_not_promisor() {
        let (td, url) = bare_remote(&[("public/a.txt", b"pub\n")]);
        let dest = td.path().join("mirror.git");
        clone_repo(&NetworkGit::unhardened(&url), &dest, MirrorMode::Plain)
            .await
            .unwrap();

        assert_eq!(git_config(&dest, "remote.origin.promisor"), "");
        assert_eq!(git_config(&dest, "remote.origin.mirror"), "true");
    }

    #[tokio::test]
    async fn probe_reports_promisor_for_promisor_mirror() {
        let (td, url) = bare_remote(&[("public/a.txt", b"pub\n")]);
        let dest = td.path().join("mirror.git");
        clone_repo(&NetworkGit::unhardened(&url), &dest, MirrorMode::Promisor)
            .await
            .unwrap();

        let probe = existing_promisor_state(dest.to_str().unwrap()).await;
        assert_eq!(probe, PromisorProbe::Promisor);
    }

    #[tokio::test]
    async fn probe_reports_not_promisor_when_key_absent() {
        // A plain mirror never sets remote.origin.promisor, so `git config --get`
        // exits 1 (key absent) — the probe must read that as NotPromisor, never
        // Unknown (which would wrongly preserve and upgrade a plain mirror).
        let (td, url) = bare_remote(&[("public/a.txt", b"pub\n")]);
        let dest = td.path().join("mirror.git");
        clone_repo(&NetworkGit::unhardened(&url), &dest, MirrorMode::Plain)
            .await
            .unwrap();

        let probe = existing_promisor_state(dest.to_str().unwrap()).await;
        assert_eq!(probe, PromisorProbe::NotPromisor);
    }

    /// #374: `clone_repo` interpolates the peer's origin URL into a `git
    /// clone --mirror` argument list. Without a `--` delimiter git parses a
    /// remote beginning with `-` as an option instead of a repository.
    ///
    /// The delimiter is what forces the same string to be a repository, and
    /// git says so in its own words: it reports the whole argument as a
    /// repository it cannot find. Undelimited, git consumes it as an option
    /// and fails against the *destination* instead (`fatal: repository '<dest>' does not exist`),
    /// never naming the injected string — which is why this assertion is RED
    /// before the fix and GREEN after.
    ///
    /// The payload is deliberately free of `:` and spaces: a colon would make
    /// git read the argument as an ssh-style `host:path` URL and report a
    /// hostname rather than a repository, which is a different code path.
    #[tokio::test]
    async fn clone_never_parses_a_remote_as_a_git_option() {
        let td = TempDir::new().unwrap();
        let dest = td.path().join("mirror.git");
        let injected = "--upload-pack=false";

        let err = clone_repo(&NetworkGit::unhardened(injected), &dest, MirrorMode::Plain)
            .await
            .expect_err("a remote that is not a repository must fail the clone");
        let failure = err
            .downcast_ref::<GitTransferFailed>()
            .expect("git clone failed");

        assert!(
            failure
                .stderr
                .contains(&format!("repository '{injected}' does not exist")),
            "git must report the argument as a repository, not consume it as an option: {}",
            failure.stderr
        );
    }

    /// #374: `fetch_repo` interpolates the peer's origin URL into
    /// `git remote set-url`, a second argv construction with the same contract as
    /// the clone. It needs its own proof: the clone test cannot reach this path.
    ///
    /// The assertion is on stored state rather than on the error string, and that
    /// is deliberate. `git_run` formats its failure as `git {args:?} failed:
    /// {stderr}`, so the injected value is in the message via the debug-printed
    /// argv whether or not the delimiter is present — asserting on containment
    /// would pass with `--` deleted. Delimited, `set-url` succeeds and stores the
    /// value verbatim; undelimited, git exits 129 with `unknown option` and leaves
    /// the previous URL in place, so this goes red without the fix.
    ///
    /// The fetch that follows the rewrite fails, because the stored URL is not a
    /// repository. That is expected and ignored: the property under test is what
    /// `set-url` wrote, not whether the subsequent fetch could succeed.
    #[tokio::test]
    async fn fetch_never_parses_a_remote_as_a_git_option() {
        let td = TempDir::new().unwrap();
        let local = td.path().join("mirror.git");
        let local_str = local.to_str().unwrap();
        let placeholder = "http://example.invalid/x.git";

        assert!(Command::new("git")
            .args(["init", "-q", "--bare", local_str])
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["-C", local_str, "remote", "add", "origin", placeholder])
            .status()
            .unwrap()
            .success());

        let injected = "--upload-pack=false";
        let _ = fetch_repo(&local, &NetworkGit::unhardened(injected), MirrorMode::Plain).await;

        assert_eq!(
            git_config_get(local_str, "remote.origin.url")
                .await
                .as_deref(),
            Some(injected),
            "set-url must store an option-shaped remote verbatim, not reject it as an option"
        );
    }

    #[tokio::test]
    async fn probe_reports_unknown_on_git_error() {
        // A path git cannot resolve as a repo at all (exit 128) is an indeterminate
        // probe, not a definitive "not a promisor" — it must map to Unknown so the
        // caller preserves rather than downgrades (#48 defense-in-depth).
        let probe = existing_promisor_state("/nonexistent/gitlawb-probe-xyz").await;
        assert_eq!(probe, PromisorProbe::Unknown);
    }

    #[tokio::test]
    async fn promisor_fetch_updates_existing_mirror() {
        let (td, url) = bare_remote(&[("public/a.txt", b"pub\n")]);
        let dest = td.path().join("mirror.git");
        clone_repo(&NetworkGit::unhardened(&url), &dest, MirrorMode::Promisor)
            .await
            .unwrap();
        let before = object_count(&dest);

        // Add a second commit to the origin working tree and push to the bare
        // (the working repo has no named remote, so push via the file:// URL).
        let origin = td.path().join("origin");
        std::fs::write(origin.join("public/c.txt"), b"more\n").unwrap();
        g(&["add", "."], &origin);
        g(&["commit", "-qm", "second"], &origin);
        g(&["push", "-q", &url, "HEAD"], &origin);

        fetch_repo(&dest, &NetworkGit::unhardened(&url), MirrorMode::Promisor)
            .await
            .unwrap();

        assert_eq!(git_config(&dest, "remote.origin.promisor"), "true");
        assert!(object_count(&dest) > before, "fetch pulled the new commit");
    }

    #[tokio::test]
    async fn plain_fetch_clears_promisor_config_on_transition() {
        // Repo started mode-B (promisor mirror), then went fully public, so the
        // next sync classifies Plain. fetch_repo must drop the partial-clone
        // config and refetch instead of leaving the mirror a promisor forever.
        let (td, url) = bare_remote(&[("public/a.txt", b"pub\n")]);
        let dest = td.path().join("mirror.git");
        clone_repo(&NetworkGit::unhardened(&url), &dest, MirrorMode::Promisor)
            .await
            .unwrap();
        assert_eq!(git_config(&dest, "remote.origin.promisor"), "true");

        fetch_repo(&dest, &NetworkGit::unhardened(&url), MirrorMode::Plain)
            .await
            .unwrap();

        assert_eq!(git_config(&dest, "remote.origin.promisor"), "");
        assert_eq!(git_config(&dest, "remote.origin.partialclonefilter"), "");
    }

    #[test]
    fn registration_path_matches_replicas_route() {
        // Must stay in sync with the route in api/mod.rs:
        // PUT /api/v1/repos/:owner/:repo/replicas
        assert_eq!(
            replica_registration_path("z6MkOwner", "my-repo"),
            "/api/v1/repos/z6MkOwner/my-repo/replicas"
        );
    }

    #[tokio::test]
    async fn peer_authority_binds_replica_registration() {
        let mut server = mockito::Server::new_async().await;
        let registration = server
            .mock("PUT", "/api/v1/repos/owner/repo/replicas")
            .match_header(
                "signature-input",
                mockito::Matcher::Regex(r#""@authority""#.to_owned()),
            )
            .with_status(201)
            .create_async()
            .await;
        register_replica_with_origin(
            &reqwest::Client::new(),
            &Keypair::generate(),
            Some("https://mirror.example"),
            &server.url(),
            "owner",
            "repo",
        )
        .await;
        registration.assert_async().await;
    }

    #[tokio::test]
    async fn peer_authority_replica_registration_is_not_resent_unbound() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (seen, mut attempts) = tokio::sync::mpsc::unbounded_channel();
        let app = axum::Router::new().route(
            "/api/v1/repos/owner/repo/replicas",
            axum::routing::put(move |headers: axum::http::HeaderMap| {
                let seen = seen.clone();
                async move {
                    let bound = headers["signature-input"]
                        .to_str()
                        .unwrap()
                        .contains("\"@authority\"");
                    seen.send(bound).unwrap();
                    (
                        axum::http::StatusCode::BAD_REQUEST,
                        r#"{"error":"signing_string_error","message":"missing component '@authority'"}"#,
                    )
                }
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        register_replica_with_origin(
            &reqwest::Client::new(),
            &Keypair::generate(),
            Some("https://mirror.example"),
            &format!("http://{addr}"),
            "owner",
            "repo",
        )
        .await;

        server.abort();
        assert_eq!(attempts.try_recv(), Ok(true), "bound request sent");
        assert!(attempts.try_recv().is_err(), "unbound resend sent");
    }

    #[tokio::test]
    async fn registration_skipped_without_public_url() {
        let mut server = mockito::Server::new_async().await;
        let registration = server
            .mock("PUT", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let client = reqwest::Client::new();
        let keypair = Keypair::generate();
        for public_url in [None, Some("")] {
            register_replica_with_origin(
                &client,
                &keypair,
                public_url,
                &server.url(),
                "owner",
                "repo",
            )
            .await;
        }
        registration.assert_async().await;
    }

    fn peer(did: &str, http_url: &str) -> crate::db::PeerRecord {
        crate::db::PeerRecord {
            did: did.to_string(),
            http_url: http_url.to_string(),
            last_seen: None,
            last_ping_ok: false,
            announced_at: String::new(),
        }
    }

    #[test]
    fn resolve_origin_url_matches_and_trims_trailing_slash() {
        let peers = vec![
            peer("did:key:a", "https://a.example/"),
            peer("did:key:b", "https://b.example"),
        ];
        // Trailing slash is trimmed so callers can append `/{path}` cleanly.
        assert_eq!(
            resolve_origin_url(&peers, "did:key:a").as_deref(),
            Some("https://a.example")
        );
        // Already-trimmed URLs pass through unchanged.
        assert_eq!(
            resolve_origin_url(&peers, "did:key:b").as_deref(),
            Some("https://b.example")
        );
    }

    #[test]
    fn resolve_origin_url_returns_none_for_unknown_did() {
        let peers = vec![peer("did:key:a", "https://a.example")];
        assert_eq!(resolve_origin_url(&peers, "did:key:unknown"), None);
    }

    #[test]
    fn resolve_origin_url_returns_none_for_empty_peer_list() {
        assert_eq!(resolve_origin_url(&[], "did:key:a"), None);
    }

    // ── worker-side slug validation (issue #272) ─────────────────────────────

    /// Build a rooted remote: one bare repo per entry in `rels`, each at
    /// `root/{rel}`, and return the `file://` URL of `root` itself.
    ///
    /// `process_batch` composes the remote as `{peer_url}/{item.repo}`, so a
    /// peer URL has to be a root under which the slug resolves to the bare
    /// repo. `bare_remote` above returns a URL pointing straight at `bare.git`
    /// and cannot serve as a peer URL as is.
    ///
    /// `root` sits two directories deep inside the tempdir so that a `rel`
    /// carrying `..` (a hostile slug composed onto the root) still resolves
    /// inside the tempdir instead of somewhere in the real filesystem.
    fn rooted_remote(rels: &[&str]) -> (TempDir, String) {
        let td = TempDir::new().unwrap();
        let origin = td.path().join("origin");
        std::fs::create_dir_all(&origin).unwrap();
        std::fs::write(origin.join("a.txt"), b"hi\n").unwrap();
        g(&["init", "-q"], &origin);
        g(&["config", "user.email", "t@t"], &origin);
        g(&["config", "user.name", "t"], &origin);
        g(&["add", "."], &origin);
        g(&["commit", "-qm", "init"], &origin);

        let root = td.path().join("r1").join("r2").join("root");
        std::fs::create_dir_all(&root).unwrap();
        for rel in rels {
            let bare = root.join(rel);
            std::fs::create_dir_all(bare.parent().unwrap()).unwrap();
            g(
                &[
                    "clone",
                    "-q",
                    "--bare",
                    origin.to_str().unwrap(),
                    bare.to_str().unwrap(),
                ],
                td.path(),
            );
        }
        let url = format!("file://{}", root.display());
        (td, url)
    }

    /// Insert a peer row directly.
    ///
    /// `Db::upsert_peer` runs the URL through `crate::api::peers::is_public_http_url`
    /// and bails on anything that is not public http/https, which rules out both
    /// `file://` and `http://127.0.0.1:PORT`. A worker test needs a locally
    /// reachable origin, so the row goes in with the same column list
    /// `upsert_peer` uses. Do not "fix" this back to the helper. Seeding a DID
    /// again moves its row to the new URL.
    async fn seed_local_peer(pool: &PgPool, did: &str, http_url: &str) {
        sqlx::query(
            "INSERT INTO peers (did, http_url, last_seen, last_ping_ok, announced_at)
             VALUES ($1, $2, $3, FALSE, $3)
             ON CONFLICT (did) DO UPDATE SET http_url = EXCLUDED.http_url",
        )
        .bind(did)
        .bind(http_url)
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(pool)
        .await
        .unwrap();
    }

    async fn sync_status(pool: &PgPool, repo: &str) -> String {
        let row: (String,) = sqlx::query_as("SELECT status FROM sync_queue WHERE repo = $1")
            .bind(repo)
            .fetch_one(pool)
            .await
            .unwrap();
        row.0
    }

    async fn sync_status_for(pool: &PgPool, repo: &str, did: &str) -> String {
        sqlx::query_scalar("SELECT status FROM sync_queue WHERE repo = $1 AND node_did = $2")
            .bind(repo)
            .bind(did)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn enqueue(db: &Db, repo: &str, did: &str) {
        db.enqueue_sync(repo, did, "refs/heads/main", &"0".repeat(40), None, None)
            .await
            .unwrap();
    }

    /// Insert a queue row without the write-side validation choke point. The
    /// malformed-slug and legacy full-DID worker tests use this to model rows
    /// written before the choke point existed; current writers must keep going
    /// through `enqueue`.
    async fn enqueue_raw(pool: &PgPool, repo: &str, did: &str) {
        sqlx::query(
            "INSERT INTO sync_queue (id, repo, node_did, ref_name, new_sha, cid, status, enqueued_at)
             VALUES ($1, $2, $3, $4, $5, NULL, 'pending', $6)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(repo)
        .bind(did)
        .bind("refs/heads/main")
        .bind("0".repeat(40))
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(pool)
        .await
        .unwrap();
    }

    #[test]
    fn sync_lag_uses_origin_timestamp_only_when_it_is_in_the_past() {
        let visible_at = chrono::DateTime::parse_from_rfc3339("2026-08-16T00:00:12Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let past = chrono::DateTime::parse_from_rfc3339("2026-08-16T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let at_cap = visible_at - chrono::Duration::seconds(86_400);
        let too_old = visible_at - chrono::Duration::seconds(86_401);
        let future = chrono::DateTime::parse_from_rfc3339("2026-08-16T00:00:13Z")
            .unwrap()
            .with_timezone(&chrono::Utc);

        assert_eq!(
            sync_lag_from_datetime(past, visible_at),
            Some(Duration::from_secs(12))
        );
        assert_eq!(
            sync_lag_from_datetime(at_cap, visible_at),
            Some(MAX_SYNC_LAG_OBSERVATION)
        );
        assert_eq!(sync_lag_from_datetime(too_old, visible_at), None);
        assert_eq!(sync_lag_from_datetime(future, visible_at), None);
    }

    async fn probe_mirror_ref(repo: &Path, ref_name: &str) -> TipProbe {
        let Some(mut cursor) = MirrorRefCursor::spawn(repo) else {
            return TipProbe::Unknown;
        };
        let probe = cursor.probe(ref_name.as_bytes()).await;
        cursor.finish().await;
        probe
    }

    fn head_symbolic_ref(repo: &Path) -> String {
        let out = Command::new("git")
            .args(["-C"])
            .arg(repo)
            .args(["symbolic-ref", "HEAD"])
            .output()
            .unwrap();
        assert!(out.status.success(), "symbolic-ref HEAD failed");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// The production ref cursor probe is three-valued: a resolved ref, a
    /// confirmed-absent ref (either missing from a populated repo or an empty
    /// valid bare repo), and a failed read (exit 128 on a path that is not a
    /// repo) must not collapse into each other.
    #[tokio::test]
    async fn tip_probe_reports_tip_absent_and_unknown_distinctly() {
        let (td, _url) = bare_remote(&[("a.txt", b"hi\n")]);
        let repo = td.path().join("bare.git");
        let head_ref = head_symbolic_ref(&repo);
        let expected = rev_parse(&repo, "HEAD");

        assert_eq!(
            probe_mirror_ref(&repo, &head_ref).await,
            TipProbe::Tip(expected)
        );
        assert_eq!(
            probe_mirror_ref(&repo, "refs/heads/never-pushed").await,
            TipProbe::Absent
        );
        let empty = td.path().join("empty.git");
        std::fs::create_dir_all(&empty).unwrap();
        g(&["init", "-q", "--bare"], &empty);
        assert_eq!(
            probe_mirror_ref(&empty, "refs/heads/main").await,
            TipProbe::Absent
        );
        // A failed read proves nothing about the ref; it is not absent.
        assert_eq!(
            probe_mirror_ref(
                Path::new("/nonexistent/gitlawb-tip-probe-xyz"),
                "refs/heads/main"
            )
            .await,
            TipProbe::Unknown
        );
    }

    /// Regression for the #580 review finding: a zero `new_sha` is the delete
    /// sentinel, and a FAILED tip read must not satisfy the deletion arm. The
    /// mirror never proved the ref is gone, so no `gitlawb_sync_lag_seconds`
    /// sample may be emitted. `git -C` on a path that is not a repo exits 128
    /// (Unknown); under the old `tip.is_none()` gate that read satisfied the
    /// arm and sampled a deletion nobody proved.
    #[sqlx::test]
    async fn lag_gate_skips_the_sample_when_the_tip_read_fails(pool: PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let ts = (Utc::now() - Duration::from_secs(60)).to_rfc3339();
        let did = "did:key:z6MkOrigin";
        state
            .db
            .enqueue_sync(
                "z6Mkfoo/hello",
                did,
                "refs/heads/main",
                &"0".repeat(40),
                None,
                Some(&ts),
            )
            .await
            .unwrap();
        let batch = state.db.dequeue_pending_sync_targets(10).await.unwrap();

        observe_sync_lag_for_target(
            &state.db,
            Path::new("/nonexistent/gitlawb-tip-probe-xyz"),
            &["z6Mkfoo/hello"],
            did,
            &batch.attempt_ts,
            false,
            |_| panic!("a failed tip read must not emit a lag sample for a delete row"),
        )
        .await;
    }

    /// The live controls around the skip: a confirmed-absent ref on a delete
    /// row does sample (the skip above is not vacuously green), while a
    /// still-resolving ref and a hidden or unregistered mirror do not.
    #[sqlx::test]
    async fn lag_gate_samples_only_when_the_queued_outcome_is_proven(pool: PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let (td, _url) = bare_remote(&[("a.txt", b"hi\n")]);
        let repo = td.path().join("bare.git");
        let head_ref = head_symbolic_ref(&repo);
        let tip = rev_parse(&repo, "HEAD");
        let ts = (Utc::now() - Duration::from_secs(60)).to_rfc3339();
        let did = "did:key:z6MkOrigin";

        let run_case = |repo_slug: &'static str, ref_name: String, sha: String, withheld: bool| {
            let db = state.db.clone();
            let repo_path = repo.clone();
            let ts = ts.clone();
            async move {
                db.enqueue_sync(repo_slug, did, &ref_name, &sha, None, Some(&ts))
                    .await
                    .unwrap();
                let batch = db.dequeue_pending_sync_targets(10).await.unwrap();
                let mut count = 0usize;
                observe_sync_lag_for_target(
                    &db,
                    &repo_path,
                    &[repo_slug],
                    did,
                    &batch.attempt_ts,
                    withheld,
                    |_| count += 1,
                )
                .await;
                db.settle_attempted_sync_rows(&[repo_slug], did, &batch.attempt_ts, "done", 10)
                    .await;
                count
            }
        };

        // Confirmed absent on a delete-sentinel row: samples.
        assert_eq!(
            run_case(
                "z6Mkfoo/gone",
                "refs/heads/never-pushed".to_string(),
                "0".repeat(40),
                false,
            )
            .await,
            1
        );

        // The ref still resolves, so the mirror carries a different state than
        // the queued deletion: no sample.
        assert_eq!(
            run_case(
                "z6Mkfoo/still-there",
                head_ref.clone(),
                "0".repeat(40),
                false
            )
            .await,
            0
        );

        // A non-delete row samples only when the tip equals the queued sha.
        assert_eq!(
            run_case("z6Mkfoo/landed", head_ref.clone(), tip, false).await,
            1
        );
        assert_eq!(
            run_case("z6Mkfoo/wrong-sha", head_ref, "f".repeat(40), false).await,
            0
        );

        // A quarantined mirror never samples.
        assert_eq!(
            run_case(
                "z6Mkfoo/withheld",
                "refs/heads/never-pushed".to_string(),
                "0".repeat(40),
                true,
            )
            .await,
            0
        );
    }

    fn dir_entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Every `*.git` directory anywhere under `dir`.
    ///
    /// The property the escape tests actually protect is "no mirror was
    /// planted", not "the tree is untouched". `process_batch` creates the owner
    /// directory before it can canonicalize a parent for the containment check,
    /// so an empty `repos_dir/<owner>` is expected debris on a rejected row and
    /// asserting on it measures that side effect instead of the escape.
    fn mirrors_under(dir: &Path) -> Vec<String> {
        let mut found = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(next) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&next) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|e| e == "git") {
                    found.push(path.to_string_lossy().into_owned());
                } else if path.is_dir() && !path.is_symlink() {
                    stack.push(path);
                }
            }
        }
        found.sort();
        found
    }

    /// Run one `process_batch` against `repos_dir`, cloning the test config and
    /// overriding only the repo root.
    async fn run_batch(state: &crate::state::AppState, repos_dir: &Path) {
        run_batch_with(
            state,
            repos_dir,
            &reqwest::Client::new(),
            &GitSource::Unhardened,
        )
        .await;
    }

    async fn run_batch_with(
        state: &crate::state::AppState,
        repos_dir: &Path,
        client: &reqwest::Client,
        git_source: &GitSource,
    ) {
        let mut state = state.clone();
        Arc::make_mut(&mut state.config).repos_dir = repos_dir.to_path_buf();
        process_batch(&state, None, client, git_source, &FirstSyncOrigins::AnyPeer).await;
    }

    /// Run one batch with the production first-sync rule.
    async fn run_batch_listing(
        state: &crate::state::AppState,
        repos_dir: &Path,
        mirror_origins: &[&str],
    ) {
        let mut state = state.clone();
        let config = Arc::make_mut(&mut state.config);
        config.repos_dir = repos_dir.to_path_buf();
        config.mirror_origins = mirror_origins.iter().map(|u| u.to_string()).collect();
        // The timeout makes a wrongly contacted silent peer a failure, not a hang.
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        process_batch(
            &state,
            None,
            &client,
            &GitSource::Unhardened,
            &FirstSyncOrigins::Configured,
        )
        .await;
    }

    /// A node over HTTP: `GET /` answers with `info`, the repo detail route with
    /// `repo`, and repos are served over git's dumb protocol from `root`.
    async fn http_node(
        root: &Path,
        info: (u16, String),
        repo: (u16, String),
    ) -> (String, tokio::task::AbortHandle) {
        use axum::response::IntoResponse as _;
        let root = root.to_path_buf();
        let answer = |(status, body): (u16, String)| {
            let status = axum::http::StatusCode::from_u16(status).unwrap();
            axum::routing::get(move || async move { (status, body) })
        };
        let app = axum::Router::new()
            .route("/", answer(info))
            .route("/api/v1/repos/{owner}/{repo}", answer(repo))
            .fallback(move |uri: axum::http::Uri| async move {
                match std::fs::read(root.join(uri.path().trim_start_matches('/'))) {
                    Ok(bytes) => bytes.into_response(),
                    Err(_) => axum::http::StatusCode::NOT_FOUND.into_response(),
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, task.abort_handle())
    }

    fn node_info(did: &str) -> (u16, String) {
        (200, serde_json::json!({ "did": did }).to_string())
    }

    /// The repo detail answer of the node that hosts the repo.
    fn hosted_repo() -> (u16, String) {
        repo_info("7c9e6679-7425-40de-944b-e07fc1f90ae7")
    }

    fn repo_info(id: &str) -> (u16, String) {
        (200, serde_json::json!({ "id": id }).to_string())
    }

    /// Use a rooted path without a Windows drive prefix in the remote fixture.
    /// The destination still resolves on the temp directory's current drive,
    /// while the remote's relative path contains no illegal colon component.
    fn absolute_slug_path(path: &Path) -> String {
        assert!(path.is_absolute());
        path.components()
            .filter(|part| !matches!(part, std::path::Component::Prefix(_)))
            .collect::<std::path::PathBuf>()
            .to_string_lossy()
            .replace('\\', "/")
    }

    /// A peer can advertise any CID. The replicate loop reads each envelope
    /// through the ceiling, so an over-cap one is dropped before it is re-pinned
    /// and the next blob still replicates.
    #[cfg(feature = "ipfs")]
    #[sqlx::test]
    async fn replicate_skips_an_envelope_over_the_ceiling(pool: PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let now = chrono::Utc::now();
        let repo_id = uuid::Uuid::new_v4().to_string();
        state
            .db
            .create_repo(&crate::db::RepoRecord {
                id: repo_id.clone(),
                name: "mirror".into(),
                owner_did: "did:key:zReplicateCeiling".into(),
                description: None,
                is_public: true,
                default_branch: "main".into(),
                created_at: now,
                updated_at: now,
                disk_path: "/tmp/mirror".into(),
                forked_from: None,
                machine_id: None,
            })
            .await
            .unwrap();

        let big_cid = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy";
        let small_cid = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
        // One mock is both the origin peer and the local Kubo.
        let mut node = mockito::Server::new_async().await;
        let _advert = node
            .mock("GET", "/api/v1/repos/o/r/encrypted-blobs/replicate")
            .with_status(200)
            .with_body(
                serde_json::json!({ "blobs": [
                    { "oid": "bigoid", "cid": big_cid },
                    { "oid": "smalloid", "cid": small_cid },
                ]})
                .to_string(),
            )
            .create_async()
            .await;
        let _big = node
            .mock(
                "POST",
                mockito::Matcher::Regex(format!("^/api/v0/cat\\?arg={big_cid}")),
            )
            .with_status(200)
            .with_body(vec![
                b'Z';
                crate::api::encrypted::MAX_SERVED_ENVELOPE_BYTES + 1
            ])
            .create_async()
            .await;
        let _small = node
            .mock(
                "POST",
                mockito::Matcher::Regex(format!("^/api/v0/cat\\?arg={small_cid}")),
            )
            .with_status(200)
            .with_body(b"small envelope")
            .create_async()
            .await;
        let add = node
            .mock("POST", mockito::Matcher::Regex("^/api/v0/add".to_string()))
            .with_status(200)
            .with_body(serde_json::json!({ "Hash": small_cid }).to_string())
            .expect(1)
            .create_async()
            .await;

        replicate_encrypted_blobs(
            &reqwest::Client::new(),
            &node.url(),
            "o",
            "r",
            &state.db,
            &repo_id,
            &node.url(),
        )
        .await;

        add.assert_async().await;
        let have: Vec<String> = state
            .db
            .list_all_encrypted_blobs(&repo_id)
            .await
            .unwrap()
            .into_iter()
            .map(|(oid, _)| oid)
            .collect();
        assert_eq!(have, vec!["smalloid".to_string()]);
    }

    #[sqlx::test]
    async fn process_batch_rejects_slug_escaping_repos_dir(pool: PgPool) {
        // The verified escape from #272: `PathBuf::join` discards everything
        // accumulated before an absolute component, so `repos_dir/a` joined with
        // `/…/nest/escape.git` resolves to `/…/nest/escape.git`, outside the root.
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        // `nest` does not exist yet, so both it and the mirror inside it are
        // proof the write left repos_dir. git clone removes the destination it
        // fails on but leaves the parent it created, so assert on both.
        let outside = TempDir::new().unwrap();
        let escape_dir = outside.path().join("nest");
        let escape_path = absolute_slug_path(&escape_dir);
        let slug = format!("a/{escape_path}/escape");
        let escape_target = escape_dir.join("escape.git");

        // Serve the composed URL for real, so a run without the guard genuinely
        // clones outside the root rather than merely failing at git.
        let rel = format!("a{escape_path}/escape");
        let (_remote, peer_url) = rooted_remote(&[&rel]);

        let did = "did:key:z6MkAttacker";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue_raw(&pool, &slug, did).await;

        run_batch(&state, &repos_dir).await;

        assert!(
            !escape_target.exists(),
            "mirror written outside repos_dir at {}",
            escape_target.display()
        );
        assert!(
            !escape_dir.exists(),
            "parent directory created outside repos_dir at {}",
            escape_dir.display()
        );
        assert_eq!(sync_status(&pool, &slug).await, "failed");
        // What this test measures, verified by mutation rather than assumed: the
        // slug rule and the containment check are each independently sufficient
        // for this input, so removing either one alone leaves it green, and it
        // goes red only when both are gone (observed: "mirror written outside
        // repos_dir"). It is the end-to-end property, not a probe for one layer.
        // Each layer has its own witness elsewhere: `./hello` in
        // process_batch_rejects_malformed_slugs isolates the slug rule (it
        // resolves back inside repos_dir, so containment approves it), and the
        // two symlink tests isolate containment (no character rule can see a
        // symlink). Assert on mirrors rather than on an empty repos_dir, because
        // the owner directory is created before containment has a parent to
        // canonicalize, so its presence is expected debris on a rejected row and
        // asserting on it would make this flip on a side effect instead.
        assert!(
            mirrors_under(&repos_dir).is_empty(),
            "no mirror may be planted inside repos_dir"
        );
    }

    #[sqlx::test]
    async fn process_batch_rejects_malformed_slugs(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        // Every slug's composed remote URL is served as a real bare repo, so a
        // run without the guard actually writes the mirror instead of dying at
        // git. `demo` has no separator and is caught by the pre-existing arm.
        let slugs = ["../hello", "./hello", "../../etc/evil", "a/../../x", "demo"];
        let (_remote, peer_url) = rooted_remote(&slugs);

        let did = "did:key:z6MkAttacker";
        seed_local_peer(&pool, did, &peer_url).await;
        for slug in slugs {
            enqueue_raw(&pool, slug, did).await;
        }

        run_batch(&state, &repos_dir).await;

        for slug in slugs {
            assert_eq!(sync_status(&pool, slug).await, "failed", "slug {slug}");
        }
        // `./hello` lands inside repos_dir; the other three land beside it.
        assert!(
            dir_entries(&repos_dir).is_empty(),
            "repos_dir must stay empty"
        );
        assert_eq!(dir_entries(home.path()), vec!["repos".to_string()]);
    }

    #[sqlx::test]
    async fn process_batch_still_fails_row_without_a_peer(pool: PgPool) {
        // The pre-existing no-peer arm still fires first. Without a peer row a
        // slug test would be green before the guard exists and prove nothing.
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        enqueue(&state.db, "z6Mkfoo/hello", "did:key:z6MkNoPeer").await;

        run_batch(&state, &repos_dir).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "failed");
        assert!(dir_entries(&repos_dir).is_empty());
    }

    #[sqlx::test]
    async fn process_batch_mirrors_a_valid_slug(pool: PgPool) {
        // Must-not-break, and the control that keeps the rejection tests above
        // from passing vacuously: this harness can mirror successfully.
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        run_batch(&state, &repos_dir).await;

        let mirror = repos_dir.join("z6Mkfoo").join("hello.git");
        assert!(mirror.is_dir(), "mirror missing at {}", mirror.display());
        assert!(object_count(&mirror) > 0, "mirror has no objects");
        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");

        let disk: (String,) = sqlx::query_as("SELECT disk_path FROM repos WHERE id = $1")
            .bind("z6Mkfoo/hello")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(disk.0, mirror.to_str().unwrap());
        let pin: Option<String> =
            sqlx::query_scalar("SELECT origin_node_did FROM repos WHERE id = 'z6Mkfoo/hello'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            pin.as_deref(),
            Some(did),
            "first mirror registration must persist its successful origin"
        );
        assert_eq!(
            dir_entries(&repos_dir.join("z6Mkfoo")),
            vec!["hello.git".to_string()],
            "a successful first sync must not leave staging debris"
        );
    }

    async fn publication_fixture(pool: PgPool) -> (crate::state::AppState, TempDir, TempDir) {
        let mut state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        state.repo_store =
            crate::git::repo_store::RepoStore::for_testing(home.path().to_path_buf(), pool.clone());
        let (remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;
        run_batch(&state, home.path()).await;
        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");
        sqlx::query("UPDATE sync_queue SET status = 'pending'")
            .execute(&pool)
            .await
            .unwrap();
        (state, home, remote)
    }

    #[sqlx::test]
    async fn sync_publication_existing_fetch_waits_for_writer_lock(pool: PgPool) {
        let (state, home, _remote) = publication_fixture(pool.clone()).await;
        let row = state
            .db
            .get_repo("z6Mkfoo", "hello")
            .await
            .unwrap()
            .unwrap();
        let writer = state
            .repo_store
            .acquire_write(&row.owner_did, &row.name)
            .await
            .unwrap();
        let mirror = home.path().join("z6Mkfoo/hello.git");
        assert_eq!(writer.path(), mirror);
        assert_eq!(Path::new(&row.disk_path), mirror);
        let local_ref = "refs/heads/local-write";
        g(&["update-ref", local_ref, "HEAD"], &mirror);
        let tip = rev_parse(&mirror, local_ref);
        let original_config = std::fs::read(mirror.join("config")).unwrap();

        run_batch(&state, home.path()).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "pending");
        assert_eq!(
            std::fs::read(mirror.join("config")).unwrap(),
            original_config
        );
        assert_eq!(rev_parse(&mirror, local_ref), tip);
        let _ = writer.release(false).await;

        run_batch(&state, home.path()).await;
        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");
        assert_eq!(probe_mirror_ref(&mirror, local_ref).await, TipProbe::Absent);
    }

    #[sqlx::test]
    async fn sync_publication_staged_repair_waits_for_writer_lease(pool: PgPool) {
        let (state, home, _remote) = publication_fixture(pool.clone()).await;
        let row = state
            .db
            .get_repo("z6Mkfoo", "hello")
            .await
            .unwrap()
            .unwrap();
        let mirror = PathBuf::from(row.disk_path);
        std::fs::remove_dir_all(&mirror).unwrap();
        let key = crate::state::repo_identity_key(&row.owner_did, &row.name);
        let lease = state
            .repo_write_leases
            .acquire(&key, std::time::Duration::from_secs(30))
            .await
            .unwrap();

        run_batch(&state, home.path()).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "pending");
        assert!(dir_entries(mirror.parent().unwrap()).is_empty());
        drop(lease);

        run_batch(&state, home.path()).await;
        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");
        assert!(mirror.is_dir());
    }

    // ── canonical containment before the git call (issue #272) ───────────────

    /// Every ref in `repo`, as one string, for a before/after comparison.
    #[cfg(unix)]
    fn refs_of(repo: &Path) -> String {
        let out = Command::new("git")
            .args(["-C", repo.to_str().unwrap(), "for-each-ref"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    async fn requeue(pool: &PgPool, repo: &str) {
        sqlx::query("UPDATE sync_queue SET status = 'pending' WHERE repo = $1")
            .bind(repo)
            .execute(pool)
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn process_batch_rejects_a_symlinked_owner_directory(pool: PgPool) {
        // The slug is textually valid, so U1's character rules pass it. The
        // escape is on disk: repos_dir/z6Mkfoo is a symlink out of the root, so
        // the clone would land outside repos_dir. Only canonical containment
        // sees this.
        use std::os::unix::fs::symlink;
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let outside = TempDir::new().unwrap();
        let target = outside.path().join("owner");
        std::fs::create_dir_all(&target).unwrap();
        symlink(&target, repos_dir.join("z6Mkfoo")).unwrap();

        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkAttacker";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        run_batch(&state, &repos_dir).await;

        assert!(
            dir_entries(&target).is_empty(),
            "wrote through the owner symlink into {}",
            target.display()
        );
        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "failed");
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn process_batch_rejects_a_symlinked_mirror_path(pool: PgPool) {
        // The leaf case a parent-only canonicalize misses: the owner directory
        // is real and canonicalizes clean, but the mirror itself is a symlink to
        // a bare repo outside repos_dir. `local_path.exists()` follows the link,
        // so the fetch branch would run `git -C <link>` and overwrite the linked
        // repo's refs under the mirror refspec.
        use std::os::unix::fs::symlink;
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        let owner_dir = repos_dir.join("z6Mkfoo");
        std::fs::create_dir_all(&owner_dir).unwrap();

        // The victim is a mirror clone, which is what this node's own mirrors
        // are: `remote.origin.fetch = +refs/*:refs/*`, so a fetch through the
        // link force-overwrites every ref. Its content differs from the peer's
        // repo, so the overwrite is visible.
        let (outside_td, outside_url) = bare_remote(&[("outside.txt", b"outside\n")]);
        let outside_bare = outside_td.path().join("victim.git");
        g(
            &[
                "clone",
                "-q",
                "--mirror",
                &outside_url,
                outside_bare.to_str().unwrap(),
            ],
            outside_td.path(),
        );
        let refs_before = refs_of(&outside_bare);
        assert!(
            !refs_before.is_empty(),
            "outside repo has no refs to protect"
        );
        symlink(&outside_bare, owner_dir.join("hello.git")).unwrap();

        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkAttacker";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        run_batch(&state, &repos_dir).await;

        // The ref is the property under protection, so assert it before status.
        assert_eq!(
            refs_of(&outside_bare),
            refs_before,
            "refs of the linked-to repo outside repos_dir were rewritten"
        );
        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "failed");
    }

    #[sqlx::test]
    async fn process_batch_clones_when_the_owner_directory_is_missing(pool: PgPool) {
        // Must-not-break, first clone: the mirror path does not exist yet, which
        // is the case a candidate-only canonicalize would reject outright. That
        // rejection is total loss of mirroring, so it gets its own test.
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        assert!(
            !repos_dir.join("z6Mkfoo").exists(),
            "owner dir must be absent"
        );

        run_batch(&state, &repos_dir).await;

        let mirror = repos_dir.join("z6Mkfoo").join("hello.git");
        assert!(mirror.is_dir(), "mirror missing at {}", mirror.display());
        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");
    }

    #[sqlx::test]
    async fn process_batch_fetches_into_an_existing_mirror(pool: PgPool) {
        // Must-not-break, fetch: the second sync of the same repo takes the
        // exists() branch and must still pull new objects through it.
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let (remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        run_batch(&state, &repos_dir).await;
        let mirror = repos_dir.join("z6Mkfoo").join("hello.git");
        assert!(mirror.is_dir(), "first sync did not clone");
        let before = object_count(&mirror);

        // Add a commit to the peer's bare repo so the fetch has work to do.
        let origin = remote.path().join("origin");
        let bare = remote
            .path()
            .join("r1")
            .join("r2")
            .join("root")
            .join("z6Mkfoo")
            .join("hello");
        std::fs::write(origin.join("b.txt"), b"second\n").unwrap();
        g(&["add", "."], &origin);
        g(&["commit", "-qm", "second"], &origin);
        g(&["push", "-q", bare.to_str().unwrap(), "HEAD"], &origin);

        requeue(&pool, "z6Mkfoo/hello").await;
        run_batch(&state, &repos_dir).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");
        assert!(
            object_count(&mirror) > before,
            "fetch pulled nothing into the existing mirror"
        );
    }

    #[sqlx::test]
    async fn process_batch_origin_clone_retries_after_503(pool: PgPool) {
        process_batch_origin_http_failure(pool, false, 503, "pending", false).await;
    }

    #[sqlx::test]
    async fn process_batch_origin_fetch_retries_after_429(pool: PgPool) {
        process_batch_origin_http_failure(pool, true, 429, "pending", false).await;
    }

    #[sqlx::test]
    async fn process_batch_origin_missing_repo_stays_failed(pool: PgPool) {
        process_batch_origin_http_failure(pool, false, 404, "failed", false).await;
    }

    #[sqlx::test]
    async fn process_batch_origin_refetch_backfills_after_defer_with_config_locked(pool: PgPool) {
        process_batch_origin_http_failure(pool, true, 503, "pending", true).await;
    }

    #[test]
    fn origin_diagnostics_distinguish_transient_and_terminal_failures() {
        let remote = "https://peer.example/owner/repo";
        for diagnostic in [
            "error: RPC failed; HTTP 408 curl 22",
            "error: RPC failed; HTTP 502 curl 22",
            "error: RPC failed; curl 28 Operation timed out",
            "error: RPC failed; curl 56 Recv failure: Connection reset by peer",
            "fatal: unable to access 'https://peer.example/owner/repo/': HTTP/2 stream 1 was not closed cleanly: INTERNAL_ERROR (err 2)",
        ] {
            assert!(
                retryable_origin_diagnostic(remote, diagnostic),
                "{diagnostic}"
            );
        }
        for diagnostic in [
            "error: RPC failed; HTTP 401 curl 56",
            "error: RPC failed; HTTP 403 curl 22",
            "fatal: unable to access 'https://peer.example/owner/repo/': SSL certificate problem",
            "fatal: unable to access 'https://other.example/owner/repo/': HTTP/2 stream 1 was not closed cleanly: INTERNAL_ERROR (err 2)",
            "fatal: protocol error: bad line length character",
            "remote: error: RPC failed; HTTP 503",
        ] {
            assert!(
                !retryable_origin_diagnostic(remote, diagnostic),
                "{diagnostic}"
            );
        }
    }

    #[tokio::test]
    async fn origin_clone_defers_a_refused_connection() {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let remote = format!("http://{}/owner/repo", socket.local_addr().unwrap());
        let net = NetworkGit {
            config: peer_git_config(&remote, &[]),
            ..NetworkGit::unhardened(&remote)
        };
        let dir = TempDir::new().unwrap();
        let err = clone_repo(&net, &dir.path().join("mirror.git"), MirrorMode::Plain)
            .await
            .unwrap_err();
        assert!(err.is::<SyncDeferred>(), "{err:#}");
    }

    #[tokio::test]
    async fn origin_clone_defers_a_transport_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = format!("http://{}/owner/repo", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let mut config = peer_git_config(&remote, &[]);
        config.push(("http.lowSpeedLimit".to_string(), "1".to_string()));
        config.push(("http.lowSpeedTime".to_string(), "1".to_string()));
        let net = NetworkGit {
            config,
            ..NetworkGit::unhardened(&remote)
        };
        let dir = TempDir::new().unwrap();
        let err = tokio::time::timeout(
            Duration::from_secs(10),
            clone_repo(&net, &dir.path().join("mirror.git"), MirrorMode::Plain),
        )
        .await
        .unwrap()
        .unwrap_err();
        server.abort();
        assert!(err.is::<SyncDeferred>(), "{err:#}");
    }

    async fn process_batch_origin_http_failure(
        pool: PgPool,
        fetch: bool,
        status: u16,
        expected: &str,
        backfill: bool,
    ) {
        use axum::http::StatusCode;

        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir(&repos_dir).unwrap();
        let repo = "z6Mkfoo/hello";
        let did = "did:key:z6MkOrigin";
        let (origin, _) = rooted_remote(&[repo]);
        let origin_root = origin.path().join("r1/r2/root");
        let bare = origin_root.join(repo);
        let mirror = repos_dir.join("z6Mkfoo/hello.git");
        let config_lock = mirror.join("config.lock");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_url = format!("http://{}", listener.local_addr().unwrap());
        let response = Arc::new(AtomicUsize::new(200));
        let hits = Arc::new(AtomicUsize::new(0));
        let app = axum::Router::new()
            .route(
                "/api/v1/repos/z6Mkfoo/hello/withheld-paths",
                axum::routing::get(|| async { axum::Json(serde_json::json!({"withheld": []})) }),
            )
            .route(
                "/z6Mkfoo/hello/{*path}",
                axum::routing::any({
                    let response = response.clone();
                    let hits = hits.clone();
                    let config_lock = config_lock.clone();
                    move |request| {
                        let origin_root = origin_root.clone();
                        let config_lock = config_lock.clone();
                        let response = response.clone();
                        let hits = hits.clone();
                        async move {
                            hits.fetch_add(1, Ordering::SeqCst);
                            let status = response.load(Ordering::SeqCst) as u16;
                            if status != 200 {
                                if backfill {
                                    std::fs::write(&config_lock, b"locked during the outage")
                                        .unwrap();
                                }
                                return (
                                    StatusCode::from_u16(status).unwrap(),
                                    [(axum::http::header::CONTENT_TYPE, "text/plain".to_string())],
                                    Vec::new(),
                                );
                            }
                            serve_sync_test_git(origin_root, request).await
                        }
                    }
                }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, repo, did).await;
        if fetch {
            run_batch(&state, &repos_dir).await;
            assert_eq!(sync_status(&pool, repo).await, "done");
            if backfill {
                g(&["config", "uploadpack.allowFilter", "true"], &bare);
                let partial = home.path().join("partial.git");
                g(
                    &[
                        "clone",
                        "--mirror",
                        "--filter=blob:none",
                        &format!("file://{}", bare.display()),
                        partial.to_str().unwrap(),
                    ],
                    home.path(),
                );
                std::fs::remove_dir_all(mirror.join("objects")).unwrap();
                std::fs::rename(partial.join("objects"), mirror.join("objects")).unwrap();
                assert!(!Command::new("git")
                    .current_dir(&mirror)
                    .args(["cat-file", "-e", "HEAD:a.txt"])
                    .output()
                    .unwrap()
                    .status
                    .success());
            }
            g(&["config", "remote.origin.promisor", "true"], &mirror);
            g(
                &[
                    "config",
                    "remote.origin.partialclonefilter",
                    "blob:limit=10g",
                ],
                &mirror,
            );
            if !backfill {
                let worktree = origin.path().join("origin");
                std::fs::write(worktree.join("b.txt"), b"second\n").unwrap();
                g(&["add", "."], &worktree);
                g(&["commit", "-qm", "second"], &worktree);
                g(&["push", "-q", bare.to_str().unwrap(), "HEAD"], &worktree);
            }
            requeue(&pool, repo).await;
        }

        let before = hits.load(Ordering::SeqCst);
        response.store(usize::from(status), Ordering::SeqCst);
        run_batch(&state, &repos_dir).await;
        let after = hits.load(Ordering::SeqCst);
        assert!(after > before, "git did not contact the origin");
        assert_eq!(sync_status(&pool, repo).await, expected);
        if backfill {
            std::fs::remove_file(config_lock).unwrap();
        }
        if fetch {
            assert_eq!(git_config(&mirror, "remote.origin.promisor"), "true");
            assert_eq!(
                git_config(&mirror, "remote.origin.partialclonefilter"),
                "blob:limit=10g"
            );
        }

        response.store(200, Ordering::SeqCst);
        run_batch(&state, &repos_dir).await;
        if expected == "pending" {
            assert_eq!(sync_status(&pool, repo).await, "done");
            let upstream = rev_parse(&bare, "HEAD");
            assert_eq!(rev_parse(&mirror, "HEAD"), upstream);
            if fetch {
                assert_eq!(git_config(&mirror, "remote.origin.promisor"), "");
                assert_eq!(git_config(&mirror, "remote.origin.partialclonefilter"), "");
            }
            if backfill {
                g(&["cat-file", "-e", "HEAD:a.txt"], &mirror);
            }
        } else {
            assert_eq!(sync_status(&pool, repo).await, "failed");
            assert_eq!(hits.load(Ordering::SeqCst), after);
            assert!(!mirror.exists());
        }
        server.abort();
    }

    async fn serve_sync_test_git(
        origin_root: PathBuf,
        request: axum::extract::Request,
    ) -> (
        axum::http::StatusCode,
        [(axum::http::HeaderName, String); 1],
        Vec<u8>,
    ) {
        use axum::http::{header::CONTENT_TYPE, StatusCode};
        let (parts, body) = request.into_parts();
        let body = axum::body::to_bytes(body, 64 * 1024).await.unwrap();
        let mut child = tokio::process::Command::new("git")
            .arg("http-backend")
            .env("GIT_PROJECT_ROOT", origin_root)
            .env("GIT_HTTP_EXPORT_ALL", "1")
            .env("PATH_INFO", parts.uri.path())
            .env("QUERY_STRING", parts.uri.query().unwrap_or_default())
            .env("REQUEST_METHOD", parts.method.as_str())
            .env(
                "CONTENT_TYPE",
                parts
                    .headers
                    .get(CONTENT_TYPE)
                    .map_or("", |v| v.to_str().unwrap()),
            )
            .env("CONTENT_LENGTH", body.len().to_string())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&body).await.unwrap();
        let out = child.wait_with_output().await.unwrap();
        assert!(out.status.success());
        let boundary = out
            .stdout
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap();
        let headers = std::str::from_utf8(&out.stdout[..boundary]).unwrap();
        let content_type = headers
            .lines()
            .find_map(|line| line.strip_prefix("Content-Type: "))
            .unwrap_or_default();
        (
            StatusCode::OK,
            [(CONTENT_TYPE, content_type.to_string())],
            out.stdout[boundary + 4..].to_vec(),
        )
    }

    #[sqlx::test]
    async fn mirror_visibility_hides_cached_repo_even_when_fetch_fails(pool: PgPool) {
        use axum::extract::Query;
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use twigpine_core::identity::Signed;

        let state = crate::test_support::test_state(pool.clone()).await;
        let origin = Keypair::generate();
        let did = origin.did().to_string();
        let repo = "z6Mkfoo/hello";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_url = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new()
            .route(
                "/api/v1/repos/z6Mkfoo/hello/mirror-visibility",
                axum::routing::get(move |Query(q): Query<HashMap<String, String>>| {
                    let origin = origin.clone();
                    async move {
                        let payload = serde_json::json!({
                            "nonce": q["nonce"],
                            "repo": repo,
                            "restricted": true,
                            "version": 1,
                        });
                        (
                            StatusCode::NOT_FOUND,
                            axum::Json(Signed::new(payload, &origin).unwrap()),
                        )
                    }
                }),
            )
            .route(
                "/z6Mkfoo/hello/{*path}",
                axum::routing::any(|| async { StatusCode::NOT_FOUND }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        seed_local_peer(&pool, &did, &peer_url).await;
        let home = TempDir::new().unwrap();
        let mirror_path = home.path().join("z6Mkfoo/hello.git");
        let (_origin_disk, origin_url) = rooted_remote(&[repo]);
        g(
            &[
                "clone",
                "--mirror",
                &format!("{origin_url}/{repo}"),
                mirror_path.to_str().unwrap(),
            ],
            home.path(),
        );
        g(&["cat-file", "-e", "HEAD:a.txt"], &mirror_path);
        state
            .db
            .upsert_mirror_repo_with_origin(
                "z6Mkfoo",
                "hello",
                mirror_path.to_str().unwrap(),
                None,
                false,
                Some(&did),
            )
            .await
            .unwrap();
        assert!(
            crate::api::authorize_repo_read(&state, "z6Mkfoo", "hello", None, "/a.txt")
                .await
                .is_ok()
        );

        enqueue(&state.db, repo, &did).await;
        run_batch(&state, home.path()).await;
        assert_eq!(sync_status(&pool, repo).await, "failed");
        let denial = crate::api::authorize_repo_read(&state, "z6Mkfoo", "hello", None, "/a.txt")
            .await
            .expect_err("mirror still serves cached content after the origin's signed denial")
            .into_response();
        assert_eq!(denial.status(), StatusCode::NOT_FOUND);
        server.abort();
    }

    #[sqlx::test]
    async fn process_batch_refuses_to_repoint_an_existing_mirror(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let (victim_remote, victim_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let (attacker_remote, attacker_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let victim_did = "did:key:z6MkVictimOrigin";
        let attacker_did = "did:key:z6MkAttackerOrigin";
        seed_local_peer(&pool, victim_did, &victim_url).await;
        seed_local_peer(&pool, attacker_did, &attacker_url).await;

        enqueue(&state.db, "z6Mkfoo/hello", victim_did).await;
        run_batch(&state, &repos_dir).await;
        let mirror = repos_dir.join("z6Mkfoo").join("hello.git");
        assert!(mirror.is_dir(), "first sync did not clone");
        let victim_tip = rev_parse(&mirror, "HEAD");
        sqlx::query("DELETE FROM sync_queue WHERE repo = 'z6Mkfoo/hello'")
            .execute(&pool)
            .await
            .unwrap();

        let attacker_origin = attacker_remote.path().join("origin");
        let attacker_bare = attacker_remote
            .path()
            .join("r1")
            .join("r2")
            .join("root")
            .join("z6Mkfoo")
            .join("hello");
        std::fs::write(attacker_origin.join("attacker.txt"), b"attacker\n").unwrap();
        g(&["add", "."], &attacker_origin);
        g(&["commit", "-qm", "attacker"], &attacker_origin);
        g(
            &["push", "-q", attacker_bare.to_str().unwrap(), "HEAD"],
            &attacker_origin,
        );
        let attacker_tip = rev_parse(&attacker_bare, "HEAD");
        assert_ne!(victim_tip, attacker_tip, "fixture tips must differ");

        enqueue(&state.db, "z6Mkfoo/hello", attacker_did).await;
        run_batch(&state, &repos_dir).await;

        assert_eq!(
            rev_parse(&mirror, "HEAD"),
            victim_tip,
            "attacker peer rewrote the existing mirror"
        );
        assert_eq!(
            sync_status_for(&pool, "z6Mkfoo/hello", attacker_did).await,
            "failed"
        );

        let victim_origin = victim_remote.path().join("origin");
        let victim_bare = victim_remote
            .path()
            .join("r1")
            .join("r2")
            .join("root")
            .join("z6Mkfoo")
            .join("hello");
        std::fs::write(victim_origin.join("victim-second.txt"), b"victim\n").unwrap();
        g(&["add", "."], &victim_origin);
        g(&["commit", "-qm", "victim second"], &victim_origin);
        g(
            &["push", "-q", victim_bare.to_str().unwrap(), "HEAD"],
            &victim_origin,
        );
        let updated_victim_tip = rev_parse(&victim_bare, "HEAD");
        enqueue(&state.db, "z6Mkfoo/hello", victim_did).await;
        run_batch(&state, &repos_dir).await;

        assert_eq!(rev_parse(&mirror, "HEAD"), updated_victim_tip);
        assert_eq!(
            sync_status_for(&pool, "z6Mkfoo/hello", victim_did).await,
            "done"
        );

        std::fs::write(victim_origin.join("victim-third.txt"), b"victim third\n").unwrap();
        g(&["add", "."], &victim_origin);
        g(&["commit", "-qm", "victim third"], &victim_origin);
        g(
            &["push", "-q", victim_bare.to_str().unwrap(), "HEAD"],
            &victim_origin,
        );
        let third_victim_tip = rev_parse(&victim_bare, "HEAD");
        enqueue_raw(&pool, "did:key:z6Mkfoo/hello", victim_did).await;
        run_batch(&state, &repos_dir).await;

        assert_eq!(
            rev_parse(&mirror, "HEAD"),
            third_victim_tip,
            "the full-DID spelling of the recorded origin must update the canonical mirror"
        );
        assert_eq!(
            sync_status_for(&pool, "did:key:z6Mkfoo/hello", victim_did).await,
            "done"
        );
        let mirror_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM repos WHERE name = 'hello' AND position('/' in id) > 0",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            mirror_rows, 1,
            "alternate spellings must not fork mirror rows"
        );
    }

    #[sqlx::test]
    async fn process_batch_reuses_a_legacy_full_did_mirror_row_and_path(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let (victim_remote, victim_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let (attacker_remote, attacker_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let victim_did = "did:key:z6MkVictimOrigin";
        let attacker_did = "did:key:z6MkAttackerOrigin";
        seed_local_peer(&pool, victim_did, &victim_url).await;
        seed_local_peer(&pool, attacker_did, &attacker_url).await;

        let victim_bare = victim_remote
            .path()
            .join("r1")
            .join("r2")
            .join("root")
            .join("z6Mkfoo")
            .join("hello");
        let legacy_mirror = repos_dir.join("did:key:z6Mkfoo").join("hello.git");
        std::fs::create_dir_all(legacy_mirror.parent().unwrap()).unwrap();
        g(
            &[
                "clone",
                "-q",
                "--mirror",
                victim_bare.to_str().unwrap(),
                legacy_mirror.to_str().unwrap(),
            ],
            victim_remote.path(),
        );
        let victim_tip = rev_parse(&legacy_mirror, "HEAD");
        let now = chrono::Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO repos (id, name, owner_did, description, is_public, default_branch,
                                created_at, updated_at, disk_path, machine_id, quarantined, origin_node_did)
             VALUES ('did:key:z6Mkfoo/hello', 'hello', 'did:key:z6Mkfoo', 'mirrored', TRUE, 'main',
                     $1, $1, $2, NULL, FALSE, $3)",
        )
        .bind(&now)
        .bind(legacy_mirror.to_str().unwrap())
        .bind(victim_did)
        .execute(&pool)
        .await
        .unwrap();

        let attacker_origin = attacker_remote.path().join("origin");
        let attacker_bare = attacker_remote
            .path()
            .join("r1")
            .join("r2")
            .join("root")
            .join("z6Mkfoo")
            .join("hello");
        std::fs::write(attacker_origin.join("attacker.txt"), b"attacker\n").unwrap();
        g(&["add", "."], &attacker_origin);
        g(&["commit", "-qm", "attacker"], &attacker_origin);
        g(
            &["push", "-q", attacker_bare.to_str().unwrap(), "HEAD"],
            &attacker_origin,
        );
        enqueue(&state.db, "z6Mkfoo/hello", attacker_did).await;
        run_batch(&state, &repos_dir).await;

        assert_eq!(rev_parse(&legacy_mirror, "HEAD"), victim_tip);
        assert_eq!(
            sync_status_for(&pool, "z6Mkfoo/hello", attacker_did).await,
            "failed"
        );

        let victim_origin = victim_remote.path().join("origin");
        std::fs::write(victim_origin.join("victim-second.txt"), b"victim\n").unwrap();
        g(&["add", "."], &victim_origin);
        g(&["commit", "-qm", "victim second"], &victim_origin);
        g(
            &["push", "-q", victim_bare.to_str().unwrap(), "HEAD"],
            &victim_origin,
        );
        let updated_victim_tip = rev_parse(&victim_bare, "HEAD");
        enqueue(&state.db, "z6Mkfoo/hello", victim_did).await;
        run_batch(&state, &repos_dir).await;

        assert_eq!(rev_parse(&legacy_mirror, "HEAD"), updated_victim_tip);
        assert_eq!(
            sync_status_for(&pool, "z6Mkfoo/hello", victim_did).await,
            "done"
        );
        assert!(
            !repos_dir.join("z6Mkfoo").join("hello.git").exists(),
            "the canonical spelling must not fork a second mirror"
        );
        let row: (String, String) = sqlx::query_as(
            "SELECT id, disk_path FROM repos WHERE name = 'hello' AND position('/' in id) > 0",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.0, "did:key:z6Mkfoo/hello");
        assert_eq!(row.1, legacy_mirror.to_str().unwrap());
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn process_batch_full_did_attacker_cannot_fork_the_mirror(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let (_victim_remote, victim_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let (attacker_remote, attacker_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let victim_did = "did:key:z6MkVictimOrigin";
        let attacker_did = "did:key:z6MkAttackerOrigin";
        seed_local_peer(&pool, victim_did, &victim_url).await;
        seed_local_peer(&pool, attacker_did, &attacker_url).await;

        enqueue(&state.db, "z6Mkfoo/hello", victim_did).await;
        run_batch(&state, &repos_dir).await;
        let mirror = repos_dir.join("z6Mkfoo").join("hello.git");
        let victim_tip = rev_parse(&mirror, "HEAD");

        let attacker_origin = attacker_remote.path().join("origin");
        let attacker_bare = attacker_remote
            .path()
            .join("r1")
            .join("r2")
            .join("root")
            .join("z6Mkfoo")
            .join("hello");
        std::fs::write(attacker_origin.join("attacker.txt"), b"attacker\n").unwrap();
        g(&["add", "."], &attacker_origin);
        g(&["commit", "-qm", "attacker"], &attacker_origin);
        g(
            &["push", "-q", attacker_bare.to_str().unwrap(), "HEAD"],
            &attacker_origin,
        );
        let full_parent = attacker_remote
            .path()
            .join("r1")
            .join("r2")
            .join("root")
            .join("did:key:z6Mkfoo");
        std::fs::create_dir_all(&full_parent).unwrap();
        g(
            &[
                "clone",
                "-q",
                "--bare",
                attacker_bare.to_str().unwrap(),
                full_parent.join("hello").to_str().unwrap(),
            ],
            attacker_remote.path(),
        );

        enqueue_raw(&pool, "did:key:z6Mkfoo/hello", attacker_did).await;
        run_batch(&state, &repos_dir).await;

        assert_eq!(rev_parse(&mirror, "HEAD"), victim_tip);
        assert_eq!(
            sync_status_for(&pool, "did:key:z6Mkfoo/hello", attacker_did).await,
            "failed"
        );
        assert!(
            !repos_dir.join("did:key:z6Mkfoo").join("hello.git").exists(),
            "the alternate spelling must not fork a parallel mirror"
        );
    }

    #[sqlx::test]
    async fn process_batch_denies_canonical_disk_collision_before_peer_contact(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let now = chrono::Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO repos (id, name, owner_did, description, is_public, default_branch,
                                created_at, updated_at, disk_path)
             VALUES ($1, 'hello', 'did:key:z6Mkfoo', 'canonical', TRUE, 'main', $2, $2, '/canonical/hello.git')",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&now)
        .execute(&pool)
        .await
        .unwrap();

        let git_dir = TempDir::new().unwrap();
        let (bin, record) = fake_git(git_dir.path(), "git version 2.43.0");
        let (resolver, calls) = loopback_resolver();
        let (port, accepted) = counting_listener().await;
        let did = "did:key:z6MkCollision";
        seed_local_peer(&pool, did, &format!("http://rebind.invalid:{port}")).await;
        enqueue(&state.db, "did_key_z6Mkfoo/hello", did).await;

        let source = GitSource::Hardened {
            resolver: resolver.clone(),
            git_bin: bin,
        };
        run_batch_with(
            &state,
            &repos_dir,
            &build_sync_http_client_with(resolver),
            &source,
        )
        .await;

        assert_eq!(sync_status(&pool, "did_key_z6Mkfoo/hello").await, "failed");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "denial happened after resolver use"
        );
        assert_eq!(
            read_record(&record).invocations,
            0,
            "denial happened after git use"
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "denial happened after peer contact"
        );
        assert!(mirrors_under(&repos_dir).is_empty());
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn process_batch_rechecks_first_sync_namespace_before_registration(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let (remote, _fixture_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let fixture_bare = remote
            .path()
            .join("r1")
            .join("r2")
            .join("root")
            .join("z6Mkfoo")
            .join("hello");
        let did = "did:key:z6MkOrigin";

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        seed_local_peer(&pool, did, &format!("http://127.0.0.1:{port}")).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        let git_dir = TempDir::new().unwrap();
        let request_seen = git_dir.path().join("request-seen");
        let release_response = git_dir.path().join("release-response");
        let server_seen = request_seen.clone();
        let server_release = release_response.clone();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();
            std::fs::write(&server_seen, b"request").unwrap();
            for _ in 0..400 {
                if server_release.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            socket
                .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n")
                .await
                .unwrap();
        });

        let bin = git_dir.path().join("git-under-test");
        let record = git_dir.path().join("record");
        write_fake_git(
            &bin,
            &format!(
                r##"#!/bin/sh
echo "INVOKED $*" >> '{}'
if [ "$1" = "clone" ]; then
for last; do :; done
git clone --mirror -- '{}' "$last"
exit $?
fi
git "$@"
"##,
                record.display(),
                fixture_bare.display()
            ),
        );

        let insert_pool = pool.clone();
        let mirror = repos_dir.join("z6Mkfoo").join("hello.git");
        let racer_mirror = mirror.clone();
        let racer_fixture = fixture_bare.clone();
        let racer_seen = request_seen.clone();
        let racer_release = release_response.clone();
        let racer_repos_dir = repos_dir.clone();
        let racer = tokio::spawn(async move {
            for _ in 0..200 {
                if racer_seen.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                racer_seen.exists(),
                "the withheld lookup did not reach the injected race window"
            );
            g(
                &[
                    "clone",
                    "-q",
                    "--mirror",
                    racer_fixture.to_str().unwrap(),
                    racer_mirror.to_str().unwrap(),
                ],
                &racer_repos_dir,
            );
            let now = chrono::Utc::now().to_rfc3339();
            sqlx::query(
                "INSERT INTO repos (id, name, owner_did, description, is_public, default_branch,
                                    created_at, updated_at, disk_path)
                 VALUES ($1, 'hello', 'z6Mkfoo', 'canonical', TRUE, 'main', $2, $2, $3)",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&now)
            .bind(racer_mirror.to_str().unwrap())
            .execute(&insert_pool)
            .await
            .unwrap();
            std::fs::write(&racer_release, b"created").unwrap();
        });

        run_batch_with(
            &state,
            &repos_dir,
            &reqwest::Client::new(),
            &GitSource::UnhardenedWithGit(bin.to_str().unwrap().to_string()),
        )
        .await;
        racer.await.unwrap();
        server.await.unwrap();

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "failed");
        let invoked = std::fs::read_to_string(&record).unwrap();
        assert!(
            invoked.contains("INVOKED clone"),
            "the first sync must keep its staged-clone decision: {invoked}"
        );
        assert!(
            !invoked.lines().any(|line| line.contains(" fetch")),
            "a canonical path that appears during peer contact must not be fetched into: {invoked}"
        );
        let mirror_rows: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM repos WHERE id = 'z6Mkfoo/hello'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            mirror_rows, 0,
            "the first sync must be re-authorized before mirror registration"
        );
        let owner_entries = dir_entries(&repos_dir.join("z6Mkfoo"));
        assert_eq!(
            owner_entries,
            vec!["hello.git".to_string()],
            "the rejected race must remove its staged clone and leave only the canonical path"
        );
    }

    #[sqlx::test]
    async fn process_batch_registration_failure_leaves_first_sync_recoverable(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        sqlx::query(
            "ALTER TABLE repos ADD CONSTRAINT reject_this_test_mirror CHECK (id <> 'z6Mkfoo/hello')",
        )
        .execute(&pool)
        .await
        .unwrap();

        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        run_batch(&state, &repos_dir).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "pending");
        let owner_entries = dir_entries(&repos_dir.join("z6Mkfoo"));
        assert!(
            owner_entries.is_empty(),
            "registration failure must leave neither final nor staged mirror debris: {owner_entries:?}"
        );

        sqlx::query("ALTER TABLE repos DROP CONSTRAINT reject_this_test_mirror")
            .execute(&pool)
            .await
            .unwrap();
        run_batch(&state, &repos_dir).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");
        assert!(
            repos_dir.join("z6Mkfoo").join("hello.git").is_dir(),
            "the pending first sync must recover and install on retry"
        );
    }

    #[sqlx::test]
    async fn process_batch_replaces_crash_stale_staging_on_first_sync(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;
        let item_id: String =
            sqlx::query_scalar("SELECT id FROM sync_queue WHERE repo = 'z6Mkfoo/hello'")
                .fetch_one(&pool)
                .await
                .unwrap();
        let owner_dir = repos_dir.join("z6Mkfoo");
        std::fs::create_dir_all(&owner_dir).unwrap();
        let stale = owner_dir.join(format!(".hello.sync-{item_id}.git"));
        std::fs::create_dir_all(&stale).unwrap();
        std::fs::write(stale.join("stale"), b"partial\n").unwrap();

        run_batch(&state, &repos_dir).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");
        assert!(repos_dir.join("z6Mkfoo").join("hello.git").is_dir());
        assert!(
            !stale.exists(),
            "crash-stale staging must not survive beside the installed mirror"
        );
    }

    #[sqlx::test]
    async fn process_batch_registers_a_first_sync_only_after_its_clone_is_installed(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;
        // Fail the registration insert, the step that now runs after install.
        sqlx::query(
            "CREATE FUNCTION fail_mirror_registration() RETURNS trigger AS $$
             BEGIN RAISE EXCEPTION 'registration refused by test'; END $$ LANGUAGE plpgsql",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TRIGGER fail_mirror_registration BEFORE INSERT ON repos
             FOR EACH ROW EXECUTE FUNCTION fail_mirror_registration()",
        )
        .execute(&pool)
        .await
        .unwrap();

        run_batch(&state, &repos_dir).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "pending");
        let local_path = repos_dir.join("z6Mkfoo").join("hello.git");
        assert!(
            local_path.symlink_metadata().is_err(),
            "a clone installed for a registration that failed must be removed, or the retry reads it as an unproven path"
        );

        sqlx::query("DROP TRIGGER fail_mirror_registration ON repos")
            .execute(&pool)
            .await
            .unwrap();
        run_batch(&state, &repos_dir).await;
        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");
        assert!(
            local_path.is_dir(),
            "the retried first sync installs and registers"
        );
    }

    #[sqlx::test]
    async fn process_batch_repairs_an_unpinned_mirror_only_for_its_completed_origin(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let (victim_remote, victim_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let (_attacker_remote, attacker_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let victim_did = "did:key:z6MkVictimOrigin";
        let attacker_did = "did:key:z6MkAttackerOrigin";
        seed_local_peer(&pool, victim_did, &victim_url).await;
        seed_local_peer(&pool, attacker_did, &attacker_url).await;

        let victim_bare = victim_remote
            .path()
            .join("r1")
            .join("r2")
            .join("root")
            .join("z6Mkfoo")
            .join("hello");
        let mirror = repos_dir.join("z6Mkfoo").join("hello.git");
        std::fs::create_dir_all(mirror.parent().unwrap()).unwrap();
        g(
            &[
                "clone",
                "-q",
                "--mirror",
                victim_bare.to_str().unwrap(),
                mirror.to_str().unwrap(),
            ],
            victim_remote.path(),
        );
        let victim_tip = rev_parse(&mirror, "HEAD");
        state
            .db
            .upsert_mirror_repo("z6Mkfoo", "hello", mirror.to_str().unwrap(), None, false)
            .await
            .unwrap();
        state
            .db
            .enqueue_sync(
                "z6Mkfoo/hello",
                victim_did,
                "refs/heads/main",
                &"0".repeat(40),
                None,
                None,
            )
            .await
            .unwrap();
        sqlx::query(
            "UPDATE sync_queue SET status = 'done', processed_at = $1 WHERE repo = 'z6Mkfoo/hello'",
        )
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(&pool)
        .await
        .unwrap();

        enqueue(&state.db, "z6Mkfoo/hello", attacker_did).await;
        run_batch(&state, &repos_dir).await;

        assert_eq!(
            rev_parse(&mirror, "HEAD"),
            victim_tip,
            "the attacker must not fetch through a mirror repaired to the victim origin"
        );
        assert_eq!(
            sync_status_for(&pool, "z6Mkfoo/hello", attacker_did).await,
            "failed"
        );

        let victim_origin = victim_remote.path().join("origin");
        std::fs::write(victim_origin.join("victim-second.txt"), b"victim\n").unwrap();
        g(&["add", "."], &victim_origin);
        g(&["commit", "-qm", "victim second"], &victim_origin);
        g(
            &["push", "-q", victim_bare.to_str().unwrap(), "HEAD"],
            &victim_origin,
        );
        let updated_victim_tip = rev_parse(&victim_bare, "HEAD");
        enqueue(&state.db, "z6Mkfoo/hello", victim_did).await;
        run_batch(&state, &repos_dir).await;

        assert_eq!(rev_parse(&mirror, "HEAD"), updated_victim_tip);
        assert_eq!(
            sync_status_for(&pool, "z6Mkfoo/hello", victim_did).await,
            "done"
        );
    }

    #[sqlx::test]
    async fn process_batch_fails_closed_for_an_unpinned_existing_mirror(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkUnknownOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        state
            .db
            .upsert_mirror_repo("z6Mkfoo", "hello", "/mirror/hello.git", None, false)
            .await
            .unwrap();
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        run_batch(&state, &repos_dir).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "failed");
        assert!(
            !repos_dir.join("z6Mkfoo").join("hello.git").exists(),
            "an unpinned mirror row must not authorize a fetch"
        );
    }

    #[sqlx::test]
    async fn process_batch_fails_closed_for_a_disk_mirror_without_a_row(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        let mirror = repos_dir.join("z6Mkfoo").join("hello.git");
        std::fs::create_dir_all(&mirror).unwrap();
        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkUnknownOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        run_batch(&state, &repos_dir).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "failed");
        assert!(
            object_count(&mirror) == 0,
            "an unproven disk mirror must not be populated"
        );
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn process_batch_leaves_the_row_pending_when_the_mirror_cannot_be_inspected(
        pool: PgPool,
    ) {
        // An I/O failure is transient, not hostile. `dequeue_pending_syncs`
        // selects only pending rows, so marking failed here would permanently
        // retire a legitimate repo over one EACCES.
        use std::os::unix::fs::PermissionsExt;
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        let owner_dir = repos_dir.join("z6Mkfoo");
        std::fs::create_dir_all(&owner_dir).unwrap();
        std::fs::set_permissions(&owner_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Probe by trying to CREATE inside the unreadable directory. Probing with
        // symlink_metadata on a child that was never created returns Err for
        // every user (ENOENT unprivileged, ENOENT as root), so that branch could
        // never fire and the guard it looks like was not there at all.
        if std::fs::create_dir(owner_dir.join("probe")).is_ok() {
            std::fs::set_permissions(&owner_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            panic!(
                "this test needs a user the mode bits actually restrict; it is the only \
                 coverage for leaving the row pending on an I/O error, and passing it as \
                 root would prove nothing. Run the suite unprivileged."
            );
        }

        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        run_batch(&state, &repos_dir).await;
        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "pending");

        // The condition clears and the very same row syncs on the next pass.
        std::fs::set_permissions(&owner_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        run_batch(&state, &repos_dir).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");
        assert!(owner_dir.join("hello.git").is_dir());
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn process_batch_leaves_the_row_pending_when_the_owner_dir_cannot_be_created(
        pool: PgPool,
    ) {
        // Same reasoning for the create_dir_all at the call site: a read-only
        // repos_dir is an operator condition, not a hostile slug.
        use std::os::unix::fs::PermissionsExt;
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        std::fs::set_permissions(&repos_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::create_dir(repos_dir.join("probe")).is_ok() {
            std::fs::set_permissions(&repos_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::remove_dir(repos_dir.join("probe")).unwrap();
            // Fail rather than return: cargo swallows stderr for a passing test,
            // so an early return here would report "ok" on a root runner while
            // exercising nothing, and the pending-vs-failed contract would ship
            // unverified from that point on.
            panic!(
                "this test needs a user the mode bits actually restrict; \
                 run the suite unprivileged."
            );
        }

        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        run_batch(&state, &repos_dir).await;
        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "pending");

        std::fs::set_permissions(&repos_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        run_batch(&state, &repos_dir).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");
        assert!(repos_dir.join("z6Mkfoo").join("hello.git").is_dir());
    }

    #[sqlx::test]
    async fn process_batch_terminally_fails_when_a_file_occupies_the_owner_path(pool: PgPool) {
        // A plain file at `repos_dir/<owner>` makes `create_dir_all` fail with
        // `AlreadyExists`, and retrying cannot change that. Before this was
        // classified permanent the row stayed pending and, because
        // `dequeue_pending_syncs` is oldest-first over a fixed batch, ten such
        // rows held the whole window and starved every healthy repo behind them.
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let owner_path = repos_dir.join("z6Mkfoo");
        std::fs::write(&owner_path, b"not a directory\n").unwrap();

        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        run_batch(&state, &repos_dir).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "failed");
        // Terminal, not merely skipped: the row leaves the pending set, so it
        // can never come back as a poison item.
        assert!(state.db.dequeue_pending_syncs(10).await.unwrap().is_empty());
        run_batch(&state, &repos_dir).await;
        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "failed");

        // The occupied path is left exactly as it was, and no mirror landed.
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            b"not a directory\n".to_vec()
        );
        assert!(mirrors_under(home.path()).is_empty());
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn process_batch_terminally_fails_when_a_dangling_symlink_occupies_the_owner_path(
        pool: PgPool,
    ) {
        // Same `AlreadyExists` classification through a different filesystem
        // state: `mkdir` returns EEXIST and `is_dir()` is false because the
        // link resolves to nothing.
        use std::os::unix::fs::symlink;
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let owner_path = repos_dir.join("z6Mkfoo");
        symlink(home.path().join("no-such-target"), &owner_path).unwrap();

        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        run_batch(&state, &repos_dir).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "failed");
        assert!(state.db.dequeue_pending_syncs(10).await.unwrap().is_empty());
        run_batch(&state, &repos_dir).await;
        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "failed");

        // The link is untouched and its target was never created on our behalf.
        assert!(owner_path.is_symlink());
        assert!(!home.path().join("no-such-target").exists());
        assert!(mirrors_under(home.path()).is_empty());
    }

    /// Enqueue a row and pin its `enqueued_at`, so batch ordering in the
    /// starvation tests is fixed rather than dependent on how fast the loop
    /// runs. Two rows enqueued in the same microsecond would otherwise order
    /// arbitrarily.
    #[cfg(unix)]
    async fn enqueue_at(db: &Db, pool: &PgPool, repo: &str, did: &str, enqueued_at: &str) {
        enqueue(db, repo, did).await;
        sqlx::query("UPDATE sync_queue SET enqueued_at = $1 WHERE repo = $2")
            .bind(enqueued_at)
            .bind(repo)
            .execute(pool)
            .await
            .unwrap();
    }

    /// An owner directory that exists but denies traversal. `create_dir_all`
    /// returns Ok (mkdir gets EEXIST and `is_dir()` succeeds, since that stat
    /// only needs +x on repos_dir), so this defers at `path_within_root`
    /// instead — the stall path that survives the AlreadyExists
    /// classification, which is what keeps the starvation tests load-bearing.
    #[cfg(unix)]
    fn make_stuck_owner(repos_dir: &Path, owner: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = repos_dir.join(owner);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::create_dir(dir.join("probe")).is_ok() {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            // Fail rather than return: cargo swallows stderr for a passing
            // test, so an early return would report "ok" on a root runner while
            // exercising nothing, and the head-of-line contract would ship
            // unverified from that point on.
            panic!(
                "this test needs a user the mode bits actually restrict; it is the only \
                 coverage for a stuck batch yielding to a healthy row, and passing it as \
                 root would prove nothing. Run the suite unprivileged."
            );
        }
        dir
    }

    #[cfg(unix)]
    fn unstick(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn a_full_batch_of_stuck_rows_does_not_starve_a_healthy_one(pool: PgPool) {
        // Ten rows that defer forever, exactly filling the batch, with one
        // healthy row queued behind them. Ordering by enqueued_at alone means
        // the stuck ten are permanently the oldest and the healthy row is never
        // dequeued at all, on any number of polls.
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let stuck = make_stuck_owner(&repos_dir, "z6Mkstuck");

        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        for i in 0..10 {
            enqueue_at(
                &state.db,
                &pool,
                &format!("z6Mkstuck/r{i}"),
                did,
                &format!("2026-07-29T00:00:{i:02}Z"),
            )
            .await;
        }
        enqueue_at(
            &state.db,
            &pool,
            "z6Mkfoo/hello",
            did,
            "2026-07-29T00:01:00Z",
        )
        .await;

        run_batch(&state, &repos_dir).await;
        // Pin the premise before the yield: the stuck rows must actually fill
        // the first batch. Without this the test would still pass if the batch
        // size ever grew past the stuck set, having quietly stopped exercising
        // head-of-line yield at all.
        assert_eq!(
            sync_status(&pool, "z6Mkfoo/hello").await,
            "pending",
            "the first poll must be consumed by the stuck rows"
        );
        run_batch(&state, &repos_dir).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");
        assert!(repos_dir.join("z6Mkfoo").join("hello.git").is_dir());
        // The stuck rows yielded their slot; they did not get retired for it.
        assert_eq!(sync_status(&pool, "z6Mkstuck/r0").await, "pending");

        unstick(&stuck);
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn a_stuck_set_larger_than_the_batch_still_yields(pool: PgPool) {
        // 25 stuck rows against a batch size of 10. The healthy row lands
        // within ceil(26/10) = 3 polls, which is the bound the PR claims;
        // the batch-sized case above is the easiest one and would pass under a
        // fix that only rotated a single full window.
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let stuck = make_stuck_owner(&repos_dir, "z6Mkstuck");

        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        for i in 0..25 {
            enqueue_at(
                &state.db,
                &pool,
                &format!("z6Mkstuck/r{i}"),
                did,
                &format!("2026-07-29T00:00:{i:02}Z"),
            )
            .await;
        }
        enqueue_at(
            &state.db,
            &pool,
            "z6Mkfoo/hello",
            did,
            "2026-07-29T00:01:00Z",
        )
        .await;

        // Two polls cannot reach it: 25 stuck rows are ahead of it and the
        // batch is 10. Asserting that keeps the ceil(N/10) claim honest rather
        // than just asserting it eventually lands.
        run_batch(&state, &repos_dir).await;
        run_batch(&state, &repos_dir).await;
        assert_eq!(
            sync_status(&pool, "z6Mkfoo/hello").await,
            "pending",
            "25 stuck rows must still be ahead of it after two polls"
        );
        run_batch(&state, &repos_dir).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");
        // Rotated, not retired: yielding the slot must not settle the row.
        assert_eq!(sync_status(&pool, "z6Mkstuck/r0").await, "pending");
        assert_eq!(sync_status(&pool, "z6Mkstuck/r24").await, "pending");

        unstick(&stuck);
    }

    #[sqlx::test]
    async fn process_batch_does_not_repick_a_failed_row(pool: PgPool) {
        // `mark_sync_failed` is terminal: `dequeue_pending_syncs` selects only
        // pending rows, so a rejected slug never becomes a poison item.
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let (_remote, peer_url) = rooted_remote(&["../hello"]);
        let did = "did:key:z6MkAttacker";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue_raw(&pool, "../hello", did).await;

        run_batch(&state, &repos_dir).await;
        assert_eq!(sync_status(&pool, "../hello").await, "failed");
        assert!(state.db.dequeue_pending_syncs(10).await.unwrap().is_empty());

        run_batch(&state, &repos_dir).await;
        assert_eq!(sync_status(&pool, "../hello").await, "failed");
        assert_eq!(dir_entries(home.path()), vec!["repos".to_string()]);
    }

    // ── committed attack probes from the #272 investigation ──────────────────

    #[sqlx::test]
    async fn queued_escape_slug_cannot_plant_a_mirror_outside_repos_dir(pool: PgPool) {
        // The worker half of #272, committed in its attack form. The row goes
        // into sync_queue directly because current writers validate before
        // enqueueing; the fixture models rows written before that choke point
        // existed. `a/<abs>/gitlawb-probe` used to reach
        // PathBuf::join, whose absolute second component discards repos_dir and
        // puts the mirror at /<abs>/gitlawb-probe.git.
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let outside = TempDir::new().unwrap();
        let escape_dir = outside.path().join("nest");
        let escape_path = absolute_slug_path(&escape_dir);
        let slug = format!("a/{escape_path}/gitlawb-probe");
        let escape_target = escape_dir.join("gitlawb-probe.git");

        // Two things this fixture must get right or the test is green for the
        // wrong reason. The peer row is mandatory: process_batch resolves the
        // origin URL before it looks at the slug, so an unseeded row dies at the
        // no-peer arm and would pass with the worker guard reverted. And the
        // composed remote {peer_url}/{slug} is served as a real bare repo, so a
        // run without the guard genuinely clones outside the root instead of
        // just failing at git. Db::upsert_peer cannot seed this row: it gates on
        // is_public_http_url, which rejects file://.
        let rel = format!("a{escape_path}/gitlawb-probe");
        let (_remote, peer_url) = rooted_remote(&[&rel]);
        let did = "did:key:z6MkAttacker";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue_raw(&pool, &slug, did).await;

        run_batch(&state, &repos_dir).await;

        assert!(
            !escape_target.exists(),
            "mirror written outside repos_dir at {}",
            escape_target.display()
        );
        // git clone removes the destination when the clone fails but leaves the
        // parent it created, so the .git path alone can pass vacuously.
        assert!(
            !escape_dir.exists(),
            "parent directory created outside repos_dir at {}",
            escape_dir.display()
        );
        // Mirrors, not entries: the owner directory is created before the
        // containment check has a parent to canonicalize, so it is expected
        // debris on a rejected row. Asserting repos_dir is empty would make this
        // flip on that side effect rather than on an escape.
        //
        // Like its sibling above, this is the end-to-end property. The slug rule
        // and containment are each sufficient here, so it goes red only when
        // both are removed; that was observed, with the mirror written outside
        // repos_dir. Per-layer isolation lives in the `./hello` case and the two
        // symlink tests.
        assert!(
            mirrors_under(&repos_dir).is_empty(),
            "no mirror may be planted inside repos_dir"
        );
        assert_eq!(sync_status(&pool, &slug).await, "failed");
    }

    #[sqlx::test]
    async fn notify_to_mirror_still_works_end_to_end_for_a_valid_slug(pool: PgPool) {
        // Positive control for the two #272 attack tests: the same unsigned
        // notify route an attacker reaches still carries a well-formed slug all
        // the way to a mirror on disk. Without it, both attack tests could be
        // green because the chain is broken rather than because the guards hold.
        use tower::ServiceExt as _;

        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        // Direct insert for the same reason as above: upsert_peer rejects file://.
        seed_local_peer(&pool, did, &peer_url).await;

        let body = serde_json::json!({
            "repo": "z6Mkfoo/hello",
            "ref_name": "refs/heads/main",
            "new_sha": "0".repeat(40),
            "node_did": did,
        })
        .to_string();
        let mut req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/api/v1/sync/notify")
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body))
            .unwrap();
        req.extensions_mut().insert(axum::extract::ConnectInfo(
            "198.51.100.50:5000"
                .parse::<std::net::SocketAddr>()
                .unwrap(),
        ));
        let resp = crate::server::build_router(state.clone())
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        run_batch(&state, &repos_dir).await;

        let mirror = repos_dir.join("z6Mkfoo").join("hello.git");
        assert!(mirror.is_dir(), "mirror missing at {}", mirror.display());
        assert!(object_count(&mirror) > 0, "mirror has no objects");
        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");
    }

    /// `rooted_remote`, prepared for git's dumb HTTP protocol, with its root.
    fn dumb_http_remote(rel: &str) -> (TempDir, PathBuf) {
        let (td, url) = rooted_remote(&[rel]);
        let root = PathBuf::from(url.strip_prefix("file://").unwrap());
        g(&["update-server-info"], &root.join(rel));
        (td, root)
    }

    async fn unsigned_notify(state: &crate::state::AppState, repo: &str, did: &str) {
        use tower::ServiceExt as _;

        let body = serde_json::json!({
            "repo": repo,
            "ref_name": "refs/heads/main",
            "new_sha": "0".repeat(40),
            "node_did": did,
        })
        .to_string();
        let mut req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/api/v1/sync/notify")
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(body))
            .unwrap();
        req.extensions_mut().insert(axum::extract::ConnectInfo(
            "198.51.100.50:5000"
                .parse::<std::net::SocketAddr>()
                .unwrap(),
        ));
        let resp = crate::server::build_router(state.clone())
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    async fn recorded_origin(pool: &PgPool, id: &str) -> Option<String> {
        sqlx::query_scalar("SELECT origin_node_did FROM repos WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await
            .unwrap()
            .flatten()
    }

    /// #885: a peer that registered itself unsigned must not become the recorded
    /// origin of somebody else's repo by notifying first. That includes a peer
    /// row squatting the repo owner's DID or the genuine node's DID.
    #[sqlx::test]
    async fn unsigned_first_sync_cannot_claim_another_owners_origin(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let repo = "z6Mkfoo/hello";
        let genuine = "did:key:z6MkGenuine";
        let (_remote, root) = dumb_http_remote(repo);
        let (genuine_url, _server) = http_node(&root, node_info(genuine), hosted_repo()).await;

        for squatted in ["did:key:z6MkAttacker", "did:key:z6Mkfoo", genuine] {
            let attacker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            attacker.set_nonblocking(true).unwrap();
            let attacker_url = format!("http://{}", attacker.local_addr().unwrap());
            seed_local_peer(&pool, squatted, &attacker_url).await;
            unsigned_notify(&state, repo, squatted).await;
            run_batch_listing(&state, &repos_dir, &[&genuine_url]).await;

            assert_eq!(recorded_origin(&pool, repo).await, None, "{squatted}");
            assert_eq!(sync_status_for(&pool, repo, squatted).await, "failed");
            assert!(mirrors_under(&repos_dir).is_empty());
            assert_eq!(
                attacker.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock,
                "an unlisted peer must not be contacted"
            );
        }

        // The genuine node's signed announce repoints its row; its sync lands.
        seed_local_peer(&pool, genuine, &genuine_url).await;
        sqlx::query("DELETE FROM sync_queue")
            .execute(&pool)
            .await
            .unwrap();
        unsigned_notify(&state, repo, genuine).await;
        run_batch_listing(&state, &repos_dir, &[&genuine_url]).await;
        assert_eq!(sync_status(&pool, repo).await, "done");
        assert_eq!(recorded_origin(&pool, repo).await.as_deref(), Some(genuine));
        assert!(object_count(&repos_dir.join("z6Mkfoo/hello.git")) > 0);
    }

    /// #885: announcing your own DID with a listed node's URL gets genuine
    /// content but would record your DID, which you can later repoint.
    #[sqlx::test]
    async fn first_sync_refuses_a_foreign_did_on_a_listed_url(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let repo = "z6Mkfoo/hello";
        let attacker = "did:key:z6MkAttacker";
        let (_remote, root) = dumb_http_remote(repo);
        let genuine = "did:key:z6MkGenuine";
        let (url, _server) = http_node(&root, node_info(genuine), hosted_repo()).await;
        seed_local_peer(&pool, attacker, &url).await;
        enqueue(&state.db, repo, attacker).await;

        run_batch_listing(&state, &repos_dir, &[&url]).await;

        assert_eq!(
            recorded_origin(&pool, repo).await,
            None,
            "foreign DID recorded as origin"
        );
        assert_eq!(sync_status(&pool, repo).await, "failed");
        assert!(mirrors_under(&repos_dir).is_empty());

        // Both DIDs in one batch: refusing one does not refuse the other.
        sqlx::query("DELETE FROM sync_queue")
            .execute(&pool)
            .await
            .unwrap();
        seed_local_peer(&pool, genuine, &url).await;
        enqueue(&state.db, repo, attacker).await;
        enqueue(&state.db, repo, genuine).await;
        run_batch_listing(&state, &repos_dir, &[&url]).await;
        assert_eq!(sync_status_for(&pool, repo, attacker).await, "failed");
        assert_eq!(sync_status_for(&pool, repo, genuine).await, "done");
        assert_eq!(recorded_origin(&pool, repo).await.as_deref(), Some(genuine));
    }

    /// #885: a listed node also serves the mirrors it holds. An unsigned notify
    /// naming it must not record it as the origin of a repo hosted elsewhere.
    #[sqlx::test]
    async fn first_sync_refuses_a_listed_node_that_does_not_host_the_repo(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let repo = "z6Mkfoo/hello";
        let (_remote, root) = dumb_http_remote(repo);
        let mirror = "did:key:z6MkMirror";
        let absent = "did:key:z6MkAbsent";
        let host = "did:key:z6MkHost";
        let (mirror_url, _m) = http_node(&root, node_info(mirror), repo_info(repo)).await;
        let (absent_url, _a) = http_node(&root, node_info(absent), (404, "{}".into())).await;
        let (host_url, _h) = http_node(&root, node_info(host), hosted_repo()).await;
        let listed = [mirror_url.as_str(), &absent_url, &host_url];

        for (did, url) in [(mirror, &mirror_url), (absent, &absent_url)] {
            seed_local_peer(&pool, did, url).await;
            unsigned_notify(&state, repo, did).await;
            run_batch_listing(&state, &repos_dir, &listed).await;
            assert_eq!(
                recorded_origin(&pool, repo).await,
                None,
                "recorded a node that does not host the repo: {did}"
            );
            assert_eq!(sync_status_for(&pool, repo, did).await, "failed");
            assert!(mirrors_under(&repos_dir).is_empty());
        }

        seed_local_peer(&pool, host, &host_url).await;
        unsigned_notify(&state, repo, host).await;
        run_batch_listing(&state, &repos_dir, &listed).await;
        assert_eq!(sync_status_for(&pool, repo, host).await, "done");
        assert_eq!(recorded_origin(&pool, repo).await.as_deref(), Some(host));
    }

    /// #885: a listed origin that is down costs one request per batch, however
    /// many repo names an unsigned caller queued under it.
    #[sqlx::test]
    async fn first_syncs_ask_an_unanswering_origin_once_per_batch(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let did = "did:key:z6MkGenuine";
        let mut node = mockito::Server::new_async().await;
        let info = node
            .mock("GET", "/")
            .with_status(503)
            .expect(1)
            .create_async()
            .await;
        seed_local_peer(&pool, did, &node.url()).await;
        let repos = ["z6Mkfoo/one", "z6Mkfoo/two", "z6Mkfoo/three"];
        for repo in repos {
            unsigned_notify(&state, repo, did).await;
        }
        run_batch_listing(&state, &repos_dir, &[&node.url()]).await;
        info.assert_async().await;
        for repo in repos {
            assert_eq!(sync_status(&pool, repo).await, "pending", "{repo}");
        }
    }

    #[test]
    fn mirror_origins_match_whole_urls() {
        let listed = ["https://a.example".into(), " https://b.example/ ".into()];
        let lists = |url| FirstSyncOrigins::Configured.lists(&listed, url);
        assert!(lists("https://a.example"));
        assert!(lists("https://b.example"));
        for url in [
            "http://a.example",
            "https://a.example.evil.test",
            "https://a.example/x",
            "https://c.example",
        ] {
            assert!(!lists(url), "{url}");
        }
    }

    /// #885: no usable answer from a listed origin is an outage, not a denial.
    /// The row waits, nothing is recorded, and the next good answer completes it.
    #[sqlx::test]
    async fn first_sync_waits_for_a_listed_origin_to_answer(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let repo = "z6Mkfoo/hello";
        let did = "did:key:z6MkGenuine";
        let (_remote, root) = dumb_http_remote(repo);
        enqueue(&state.db, repo, did).await;

        let oversized = serde_json::json!({
            "did": did,
            "pad": "x".repeat(MAX_ORIGIN_JSON_BYTES),
        });
        let info = node_info(did);
        let oversized_repo = serde_json::json!({
            "id": "x",
            "pad": "x".repeat(MAX_ORIGIN_REPO_JSON_BYTES),
        });
        // A description may fill the whole 2 MB signed create body; the detail
        // answer for such a repo must still be readable.
        let largest_repo = serde_json::json!({
            "id": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
            "description": "x".repeat(crate::server::SIGNED_BODY_LIMIT),
        });
        for (case, info, detail) in [
            ("degraded", (503, info.1.clone()), hosted_repo()),
            ("not json", (200, "hello".to_string()), hosted_repo()),
            ("no did", (200, "{}".to_string()), hosted_repo()),
            ("oversized", (200, oversized.to_string()), hosted_repo()),
            ("repo degraded", info.clone(), (503, hosted_repo().1)),
            ("repo not json", info.clone(), (200, "hello".to_string())),
            ("repo without id", info.clone(), (200, "{}".to_string())),
            (
                "repo too large",
                info.clone(),
                (200, oversized_repo.to_string()),
            ),
            ("down", info.clone(), hosted_repo()),
            ("answers", info.clone(), (200, largest_repo.to_string())),
        ] {
            let (url, server) = http_node(&root, info, detail).await;
            if case == "down" {
                server.abort();
                while tokio::net::TcpStream::connect(url.strip_prefix("http://").unwrap())
                    .await
                    .is_ok()
                {
                    tokio::task::yield_now().await;
                }
            }
            seed_local_peer(&pool, did, &format!("{url}/")).await;
            run_batch_listing(&state, &repos_dir, &[&format!("{url}/")]).await;
            let (status, origin) = if case == "answers" {
                ("done", Some(did))
            } else {
                ("pending", None)
            };
            assert_eq!(sync_status(&pool, repo).await, status, "{case}");
            assert_eq!(
                recorded_origin(&pool, repo).await.as_deref(),
                origin,
                "{case}"
            );
        }
    }

    /// #885: the list limits new mirrors only. A mirror with a recorded origin
    /// keeps syncing from it when that origin is not listed.
    #[sqlx::test]
    async fn recorded_origin_keeps_syncing_when_unlisted(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let repo = "z6Mkfoo/hello";
        let did = "did:key:z6MkOrigin";
        let (_remote, url) = rooted_remote(&[repo]);
        seed_local_peer(&pool, did, &url).await;
        enqueue(&state.db, repo, did).await;
        run_batch(&state, &repos_dir).await;
        assert_eq!(sync_status(&pool, repo).await, "done");

        requeue(&pool, repo).await;
        assert_eq!(sync_status(&pool, repo).await, "pending");
        run_batch_listing(&state, &repos_dir, &[]).await;
        assert_eq!(sync_status(&pool, repo).await, "done");
    }

    /// The import-exemption predicate is bytewise over both node-managed
    /// namespaces and nothing else. Non-UTF-8 bytes never match (git accepts
    /// them, so a lossy decode could false-exempt). Narrowing either prefix
    /// turns these red.
    #[test]
    fn gitlawb_import_exemption_covers_both_namespaces_by_bytes() {
        for exempt in [
            &b"refs/gitlawb/requests/550e8400-e29b-41d4-a716-446655440000"[..],
            &b"refs/gitlawb/issues/abc123"[..],
        ] {
            assert!(
                gitlawb_ref_is_exempt(exempt),
                "import must keep {}",
                String::from_utf8_lossy(exempt)
            );
        }
        for pruned in [
            &b"refs/gitlawb/evil"[..],
            &b"refs/gitlawb"[..],
            &b"refs/gitlawbfoo"[..],
            &b"refs/heads/main"[..],
            &b""[..],
            // Raw 0xFF byte: never an exempt prefix, always pruned.
            &b"refs/gitlawb/\xffvil"[..],
        ] {
            assert!(
                !gitlawb_ref_is_exempt(pruned),
                "import must prune {}",
                String::from_utf8_lossy(pruned)
            );
        }
    }

    /// End-to-end prune on a scratch bare repo: a planted non-exempt
    /// `refs/gitlawb/*` blob ref is deleted, exempt `requests/`/`issues/`
    /// blob refs and content refs survive. Removing the prune call from
    /// `clone_repo`/`fetch_repo` leaves the evil ref in place, which is what
    /// wedges serving on mirrors — this test plants exactly that state and
    /// proves the prune removes it.
    #[test]
    fn prune_removes_non_exempt_gitlawb_refs_and_keeps_exempt() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        rt.block_on(async {
            let td = TempDir::new().unwrap();
            let work = td.path().join("work");
            let bare = td.path().join("m.git");
            std::fs::create_dir_all(&work).unwrap();
            // A real commit for the content branch (branch refs must point
            // at commits; the evil/exempt refs below point at blobs).
            std::fs::write(work.join("f.txt"), b"x\n").unwrap();
            let run_work = |args: &[&str]| {
                assert!(
                    Command::new("git")
                        .args(args)
                        .current_dir(&work)
                        .status()
                        .unwrap()
                        .success(),
                    "git {args:?} failed"
                );
            };
            run_work(&["init", "-q"]);
            run_work(&["config", "user.email", "t@t"]);
            run_work(&["config", "user.name", "t"]);
            run_work(&["add", "f.txt"]);
            run_work(&["commit", "-qm", "init"]);
            assert!(
                Command::new("git")
                    .args([
                        "clone",
                        "-q",
                        "--bare",
                        work.to_str().unwrap(),
                        bare.to_str().unwrap()
                    ])
                    .current_dir(td.path())
                    .status()
                    .unwrap()
                    .success(),
                "git clone --bare failed"
            );
            let run = |args: &[&str]| {
                assert!(
                    Command::new("git")
                        .args(args)
                        .current_dir(&bare)
                        .status()
                        .unwrap()
                        .success(),
                    "git {args:?} failed"
                );
            };
            let run_out = |args: &[&str]| {
                let out = Command::new("git")
                    .args(args)
                    .current_dir(&bare)
                    .output()
                    .unwrap();
                assert!(out.status.success(), "git {args:?} failed");
                out.stdout
            };
            run(&["init", "-q", "--bare", "."]);
            std::fs::write(bare.join("blob-body"), b"marker\n").unwrap();
            let blob = String::from_utf8_lossy(&run_out(&["hash-object", "-w", "blob-body"]))
                .trim()
                .to_string();
            // The clone carries the content branch; plant the evil ref and
            // both exempt refs (all blob-pointing, like node metadata).
            run(&["update-ref", "refs/gitlawb/evil", &blob]);
            run(&["update-ref", "refs/gitlawb/requests/r1", &blob]);
            run(&["update-ref", "refs/gitlawb/issues/i1", &blob]);

            prune_non_exempt_gitlawb_refs(&bare)
                .await
                .expect("prune succeeds");

            let raw_refs = run_out(&["for-each-ref", "--format=%(refname)"]);
            let refs = String::from_utf8_lossy(&raw_refs);
            let set: std::collections::HashSet<&str> = refs
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            assert!(
                !set.contains("refs/gitlawb/evil"),
                "non-exempt blob ref must be pruned, still present: {set:?}"
            );
            for keep in ["refs/gitlawb/requests/r1", "refs/gitlawb/issues/i1"] {
                assert!(set.contains(keep), "{keep} must survive the prune: {set:?}");
            }
            assert!(
                set.iter().any(|r| r.starts_with("refs/heads/")),
                "content branch ref must survive the prune: {set:?}"
            );
        });
    }

    /// `show-ref` line parser: 40-hex SHA-1 and 64-hex SHA-256 lines yield
    /// the refname, empty lines yield None, and anything else-shaped errors
    /// (the caller fails the sync rather than skipping into an unpruned
    /// wedge). Reverting to a 40-only width check turns the sha256 case red.
    #[test]
    fn show_ref_line_parser_accepts_both_hash_widths_and_rejects_junk() {
        // 40-hex SHA-1 line.
        let sha1_line = format!("{} refs/gitlawb/evil", "a".repeat(40));
        assert_eq!(
            show_ref_refname(sha1_line.as_bytes()).unwrap(),
            Some(b"refs/gitlawb/evil".as_slice())
        );
        // 64-hex SHA-256 line (a sha256 mirror inherits the width).
        let sha256_line = format!("{} refs/gitlawb/evil", "b".repeat(64));
        assert_eq!(
            show_ref_refname(sha256_line.as_bytes()).unwrap(),
            Some(b"refs/gitlawb/evil".as_slice())
        );
        // Non-UTF-8 refname passes through as exact bytes.
        let mut raw = vec![b'c'; 40];
        raw.extend_from_slice(b" refs/gitlawb/\xffvil");
        assert_eq!(
            show_ref_refname(&raw).unwrap(),
            Some(b"refs/gitlawb/\xffvil".as_slice())
        );
        // Trailing newline residue.
        assert_eq!(show_ref_refname(b"").unwrap(), None);
        // No space, short sha, non-hex sha, empty refname: all errors.
        let bads: Vec<Vec<u8>> = vec![
            b"nospaceshere".to_vec(),
            format!("{}refs/x", "a".repeat(40)).into_bytes(),
            [b'z'; 40]
                .iter()
                .chain(b" refs/x".iter())
                .copied()
                .collect(),
            format!("{} ", "a".repeat(40)).into_bytes(),
            format!("{} refs/x", "a".repeat(41)).into_bytes(),
        ];
        for bad in &bads {
            assert!(
                show_ref_refname(bad).is_err(),
                "malformed show-ref line must error, not skip"
            );
        }
    }

    /// Pruning a path that is not a repo errors. Two shapes: a missing path
    /// fails `rev-parse` outright (exit 128), while a plain subdirectory of
    /// a repo would otherwise enumerate the ancestor's refs — covered by the
    /// identity test below. Either way the prune refuses instead of pruning
    /// the wrong repo or silently skipping an evil ref.
    #[test]
    fn prune_on_non_repo_path_errors() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        rt.block_on(async {
            let err =
                prune_non_exempt_gitlawb_refs(Path::new("/tmp/gitlawb-definitely-not-a-repo-xyz"))
                    .await
                    .expect_err("non-repo path must fail the prune, not skip it");
            assert!(
                err.to_string().contains("not a git repo")
                    || err.to_string().contains("does not resolve"),
                "unexpected error shape: {err:#}"
            );
        });
    }

    /// Identity check: pruning a plain subdirectory of a repo refuses instead
    /// of enumerating the ancestor. `git -C` on the child exits 0 from
    /// `show-ref` with the ANCESTOR's refs, so without the
    /// `rev-parse --absolute-git-dir` identity check the delete loop would
    /// enumerate and delete the wrong repository's refs. Deleting the check
    /// makes the prune succeed and removes the ancestor's evil ref — both
    /// assertions go red.
    #[test]
    fn prune_on_non_repo_child_of_repo_refuses_and_touches_nothing() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        rt.block_on(async {
            let td = TempDir::new().unwrap();
            let ancestor = td.path().join("ancestor.git");
            std::fs::create_dir_all(&ancestor).unwrap();
            let run_ancestor = |args: &[&str]| {
                assert!(
                    Command::new("git")
                        .args(args)
                        .current_dir(&ancestor)
                        .status()
                        .unwrap()
                        .success(),
                    "git {args:?} failed"
                );
            };
            run_ancestor(&["init", "-q", "--bare", "."]);
            // Blob target for the planted ref (mirrors the node-metadata shape).
            std::fs::write(ancestor.join("blob-body"), b"marker\n").unwrap();
            let out = Command::new("git")
                .args(["hash-object", "-w", "blob-body"])
                .current_dir(&ancestor)
                .output()
                .unwrap();
            assert!(out.status.success(), "git hash-object failed");
            let blob = String::from_utf8_lossy(&out.stdout).trim().to_string();
            run_ancestor(&["update-ref", "refs/gitlawb/evil", &blob]);

            // A plain child directory: not itself a repo.
            let child = ancestor.join("not-a-repo");
            std::fs::create_dir_all(&child).unwrap();

            let err = prune_non_exempt_gitlawb_refs(&child)
                .await
                .expect_err("pruning a non-repo child must refuse, not enumerate the ancestor");
            assert!(
                err.to_string().contains("not itself a repo"),
                "refusal must name the identity mismatch, got: {err:#}"
            );

            // The ancestor's evil ref is untouched.
            let refs_out = Command::new("git")
                .args(["for-each-ref", "--format=%(refname)"])
                .current_dir(&ancestor)
                .output()
                .unwrap();
            let refs = String::from_utf8_lossy(&refs_out.stdout);
            assert!(
                refs.lines().any(|l| l.trim() == "refs/gitlawb/evil"),
                "ancestor evil ref must survive the refused prune"
            );
        });
    }

    /// sha256 mirror: a 64-hex `show-ref` line parses and the planted ref is
    /// pruned. A 40-only parser skips every line and leaves the evil ref.
    #[test]
    fn prune_parses_sha256_show_ref_and_prunes() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        rt.block_on(async {
            let td = TempDir::new().unwrap();
            let bare = td.path().join("m256.git");
            std::fs::create_dir_all(&bare).unwrap();
            let run = |args: &[&str]| {
                assert!(
                    Command::new("git")
                        .args(args)
                        .current_dir(&bare)
                        .status()
                        .unwrap()
                        .success(),
                    "git {args:?} failed"
                );
            };
            let run_out = |args: &[&str]| {
                let out = Command::new("git")
                    .args(args)
                    .current_dir(&bare)
                    .output()
                    .unwrap();
                assert!(out.status.success(), "git {args:?} failed");
                out.stdout
            };
            run(&["init", "-q", "--bare", "--object-format=sha256", "."]);
            std::fs::write(bare.join("blob-body"), b"marker\n").unwrap();
            let blob = String::from_utf8_lossy(&run_out(&["hash-object", "-w", "blob-body"]))
                .trim()
                .to_string();
            assert_eq!(
                blob.len(),
                64,
                "sanity: sha256 repo must mint 64-hex objects"
            );
            run(&["update-ref", "refs/gitlawb/evil", &blob]);
            run(&["update-ref", "refs/gitlawb/issues/i1", &blob]);

            prune_non_exempt_gitlawb_refs(&bare)
                .await
                .expect("prune succeeds on a sha256 repo");

            let raw_refs = run_out(&["for-each-ref", "--format=%(refname)"]);
            let refs = String::from_utf8_lossy(&raw_refs);
            let set: std::collections::HashSet<&str> = refs
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            assert!(
                !set.contains("refs/gitlawb/evil"),
                "evil ref must be pruned from sha256 mirror: {set:?}"
            );
            assert!(
                set.contains("refs/gitlawb/issues/i1"),
                "exempt ref must survive: {set:?}"
            );
        });
    }

    /// Prune failures defer the queue row (stays `pending` for the next
    /// tick); deterministic prune refusals and any other sync error fail it
    /// terminally. Deleting the `downcast_ref::<PruneFailed>` arm (or making
    /// `DeferPrune` terminal in `handle_sync_target_error`) restores terminal
    /// failure and turns the first assertion red.
    ///
    /// The wrapper below is what the clone/fetch call sites run through:
    /// a `PruneInvalid` from the helper must still downcast as
    /// `PruneInvalid` afterwards (not stringified into `PruneFailed`),
    /// and anything else must arrive as `PruneFailed`.
    #[test]
    fn wrap_prune_error_preserves_deterministic_type() {
        let invalid = wrap_prune_error(anyhow::anyhow!(PruneInvalid("x".to_string())));
        assert!(
            invalid.downcast_ref::<PruneInvalid>().is_some(),
            "deterministic refusal must survive the call-site wrap"
        );
        assert!(
            invalid.downcast_ref::<PruneFailed>().is_none(),
            "deterministic refusal must not also read as transient"
        );
        let transient = wrap_prune_error(anyhow::anyhow!("boom"));
        assert!(
            transient.downcast_ref::<PruneFailed>().is_some(),
            "generic failure must arrive as transient"
        );
        assert!(
            transient.downcast_ref::<PruneInvalid>().is_none(),
            "generic failure must not read as deterministic"
        );
    }

    #[sqlx::test]
    async fn prune_failure_defers_row_other_failures_fail_it(pool: PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let origin_did = "did:key:z6MkOrigin";
        let make_group = |repo_name: &str, row_count: usize| CoalescedSyncGroup {
            canonical_repo_slug: format!("z6Mkfoo/{repo_name}"),
            owner_short: "z6Mkfoo".to_string(),
            repo_name: repo_name.to_string(),
            node_did: origin_did.to_string(),
            origin_url: "http://origin.example".to_string(),
            raw_repos: vec![format!("z6Mkfoo/{repo_name}")],
            row_count,
        };
        async fn status_of(pool: &sqlx::PgPool, id: &str) -> String {
            let row: (String,) = sqlx::query_as("SELECT status FROM sync_queue WHERE id = $1")
                .bind(id)
                .fetch_one(pool)
                .await
                .unwrap();
            row.0
        }
        // Seed one target per disposition (including a 1-row group for
        // PruneFailed and a 2-row group for PruneInvalid) and stamp them via
        // the production dequeue path so `handle_sync_target_error` settles
        // through `settle_attempted_sync_rows`.
        let seeded = [
            ("sync-prune-defer", "z6Mkfoo/prune-defer"),
            ("sync-other-fail", "z6Mkfoo/other-fail"),
            ("sync-prune-invalid-1", "z6Mkfoo/prune-invalid"),
            ("sync-prune-invalid-2", "z6Mkfoo/prune-invalid"),
        ];
        for (id, repo) in seeded {
            sqlx::query(
                "INSERT INTO sync_queue (id, repo, node_did, ref_name, new_sha, cid, status, enqueued_at)
                 VALUES ($1, $2, $3, $4, $5, NULL, 'pending', $6)",
            )
            .bind(id)
            .bind(repo)
            .bind(origin_did)
            .bind("refs/heads/main")
            .bind("0".repeat(40))
            .bind(chrono::Utc::now().to_rfc3339())
            .execute(state.db.pool())
            .await
            .unwrap();
        }
        let batch = state.db.dequeue_pending_sync_targets(10).await.unwrap();
        assert_eq!(batch.targets.len(), 3);

        let defer_group = make_group("prune-defer", 1);
        handle_sync_target_error(
            &state.db,
            &defer_group,
            &["z6Mkfoo/prune-defer"],
            &batch.attempt_ts,
            anyhow::anyhow!(PruneFailed("boom".to_string())),
        )
        .await;
        assert_eq!(
            status_of(state.db.pool(), "sync-prune-defer").await,
            "pending",
            "prune failure must leave the target's row pending for retry"
        );

        let other_group = make_group("other-fail", 1);
        handle_sync_target_error(
            &state.db,
            &other_group,
            &["z6Mkfoo/other-fail"],
            &batch.attempt_ts,
            anyhow::anyhow!("boom"),
        )
        .await;
        assert_eq!(
            status_of(state.db.pool(), "sync-other-fail").await,
            "failed",
            "non-prune failure must settle the target's row as failed"
        );

        // Deterministic refusal: no retry can clear it, so it fails every
        // stamped row in the target terminally instead of spinning every tick.
        let invalid_group = make_group("prune-invalid", 2);
        handle_sync_target_error(
            &state.db,
            &invalid_group,
            &["z6Mkfoo/prune-invalid"],
            &batch.attempt_ts,
            anyhow::anyhow!(PruneInvalid("not itself a repo".to_string())),
        )
        .await;
        assert_eq!(
            status_of(state.db.pool(), "sync-prune-invalid-1").await,
            "failed",
            "deterministic prune refusal must fail the target's rows, not defer forever"
        );
        assert_eq!(
            status_of(state.db.pool(), "sync-prune-invalid-2").await,
            "failed",
            "deterministic prune refusal must settle every coalesced row in the target"
        );
    }

    /// A resolver whose lookup answers `127.0.0.1` for every name, plus a
    /// counter of how many lookups it served.
    fn loopback_resolver() -> (
        crate::resolver_policy::ResolverPolicy,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = calls.clone();
        let policy = crate::resolver_policy::ResolverPolicy::new(
            move |_host| {
                c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::pin(async { Ok(vec!["127.0.0.1".parse().unwrap()]) })
            },
            Duration::from_secs(5),
            32,
        );
        (policy, calls)
    }

    /// Bind a loopback listener and count the connections it accepts.
    async fn counting_listener() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let a = accepted.clone();
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                a.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        (port, accepted)
    }

    /// A loopback listener on a plain std thread, for the parent arm of an
    /// isolated-child test: the tokio listener above cannot be polled while
    /// `run_isolated` blocks the current-thread runtime waiting on the child.
    fn std_counting_listener() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let a = accepted.clone();
        std::thread::spawn(move || {
            for _ in listener.incoming() {
                a.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        (port, accepted)
    }

    #[tokio::test]
    async fn sync_client_refuses_a_name_that_resolves_to_loopback_in_fetch_withheld() {
        let (resolver, calls) = loopback_resolver();
        let client = build_sync_http_client_with(resolver);
        let (port, accepted) = counting_listener().await;
        let origin = format!("http://rebind.invalid:{port}");
        assert!(
            crate::api::peers::is_public_http_url(&origin),
            "the witness URL must pass the string gate so only resolution can refuse it"
        );

        let out = fetch_withheld(&client, &origin, "owner", "repo").await;

        assert!(out.is_none());
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    // Same proxy-bypass guard as the shared client: a configured proxy would
    // resolve the peer's hostname itself, skipping the resolver policy. The
    // parent binds the decoy proxy listener and sets HTTP_PROXY/ALL_PROXY on
    // the child; the child requests an IP-literal URL on a second listener.
    #[tokio::test]
    async fn sync_client_ignores_env_proxy() {
        use crate::isolated_child::{in_child, run_isolated};
        if !in_child() {
            let (proxy_port, proxy_hits) = std_counting_listener();
            let proxy = format!("http://127.0.0.1:{proxy_port}");
            run_isolated(
                "sync::tests::sync_client_ignores_env_proxy",
                &[
                    ("HTTP_PROXY", proxy.as_str()),
                    ("ALL_PROXY", proxy.as_str()),
                ],
            );
            assert_eq!(
                proxy_hits.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "the client must not dial the configured proxy"
            );
            return;
        }
        let (port, accepted) = counting_listener().await;
        let _ = build_sync_http_client()
            .get(format!("http://127.0.0.1:{port}/"))
            .send()
            .await;
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    // Same end-to-end check as the shared client: the production sync client
    // builder must wire the real resolver policy, not just the injected one
    // the other tests use. Run in a child so a proxy in the runner's
    // environment cannot intercept the request.
    #[tokio::test]
    async fn sync_production_client_refuses_localhost() {
        use crate::isolated_child::{in_child, run_isolated};
        if !in_child() {
            run_isolated("sync::tests::sync_production_client_refuses_localhost", &[]);
            return;
        }
        let (port, accepted) = counting_listener().await;

        let res = build_sync_http_client()
            .get(format!("http://localhost:{port}/"))
            .send()
            .await;

        assert!(
            res.is_err(),
            "the production sync client must refuse localhost"
        );
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn sync_client_refuses_a_name_that_resolves_to_loopback_in_register_replica() {
        let (resolver, calls) = loopback_resolver();
        let client = build_sync_http_client_with(resolver);
        let (port, accepted) = counting_listener().await;
        let origin = format!("http://rebind.invalid:{port}");
        assert!(
            crate::api::peers::is_public_http_url(&origin),
            "the witness URL must pass the string gate so only resolution can refuse it"
        );

        register_replica_with_origin(
            &client,
            &Keypair::generate(),
            Some("https://mirror.example"),
            &origin,
            "owner",
            "repo",
        )
        .await;

        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    // ── hardened git for peer clone and fetch ────────────────────────────────

    /// Write an executable fake git. The body must start with a shebang line.
    /// Written, flushed and closed, then exec'd once before use, so a test
    /// never races ETXTBSY (same approach as `git/store.rs`).
    fn write_fake_git(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        // std has no stable `ErrorKind` for ETXTBSY. EAGAIN is a transient spawn
        // failure under process pressure; neither means the script ran.
        const ETXTBSY: i32 = 26;
        const EAGAIN: i32 = 11;
        let (shebang, rest) = body
            .split_once('\n')
            .expect("a fake git body starts with a shebang line");
        let body = format!("{shebang}\nif [ -n \"$FAKE_GIT_SETTLE\" ]; then exit 0; fi\n{rest}");
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        for _ in 0..100 {
            match Command::new(path).env("FAKE_GIT_SETTLE", "1").status() {
                Ok(_) => return,
                Err(e) if matches!(e.raw_os_error(), Some(ETXTBSY | EAGAIN)) => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("settle exec of fake git failed: {}: {e}", path.display()),
            }
        }
        panic!(
            "fake git still ETXTBSY after 100 attempts: {}",
            path.display()
        );
    }

    /// A fake git that prints `version_text` for `--version` and otherwise
    /// appends its argv and environment to a record file, then exits 0.
    /// Returns (binary path, record path).
    fn fake_git(dir: &Path, version_text: &str) -> (String, PathBuf) {
        let bin = dir.join("fake-git");
        let record = dir.join("record");
        write_fake_git(
            &bin,
            &format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = \"--version\" ]; then echo '{version_text}'; exit 0; fi\n\
                 {{\n\
                 echo INVOKED\n\
                 for a in \"$@\"; do echo \"ARG=$a\"; done\n\
                 env | sed 's/^/ENV:/'\n\
                 }} >> '{}'\n\
                 exit 0\n",
                record.display()
            ),
        );
        (bin.to_str().unwrap().to_string(), record)
    }

    #[derive(Default)]
    struct Recorded {
        invocations: usize,
        args: Vec<String>,
        env: HashMap<String, String>,
    }

    fn read_record(record: &Path) -> Recorded {
        let Ok(text) = std::fs::read_to_string(record) else {
            return Recorded::default();
        };
        let mut out = Recorded::default();
        for line in text.lines() {
            if line == "INVOKED" {
                out.invocations += 1;
            } else if let Some(arg) = line.strip_prefix("ARG=") {
                out.args.push(arg.to_string());
            } else if let Some(var) = line.strip_prefix("ENV:") {
                if let Some((k, v)) = var.split_once('=') {
                    out.env.insert(k.to_string(), v.to_string());
                }
            }
        }
        out
    }

    /// The `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n` pairs the fake git saw.
    fn recorded_config(rec: &Recorded) -> Vec<(String, String)> {
        let count: usize = rec
            .env
            .get("GIT_CONFIG_COUNT")
            .expect("GIT_CONFIG_COUNT is set")
            .parse()
            .unwrap();
        (0..count)
            .map(|i| {
                (
                    rec.env[&format!("GIT_CONFIG_KEY_{i}")].clone(),
                    rec.env[&format!("GIT_CONFIG_VALUE_{i}")].clone(),
                )
            })
            .collect()
    }

    fn answering(answers: &[&str]) -> (crate::resolver_policy::ResolverPolicy, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let answers: Vec<std::net::IpAddr> = answers.iter().map(|a| a.parse().unwrap()).collect();
        let policy = crate::resolver_policy::ResolverPolicy::new(
            move |_host| {
                c.fetch_add(1, Ordering::SeqCst);
                let a = answers.clone();
                Box::pin(async move { Ok(a) })
            },
            Duration::from_secs(5),
            32,
        );
        (policy, calls)
    }

    /// Run `clone_repo` through `net` into a scratch directory. The fake git
    /// creates nothing, so the call itself is expected to fail afterwards.
    async fn clone_through(net: &NetworkGit) {
        let td = TempDir::new().unwrap();
        let _ = clone_repo(net, &td.path().join("m.git"), MirrorMode::Plain).await;
    }

    const PUBLIC_V4: &str = "93.184.216.34";
    const PUBLIC_V6: &str = "2606:2800:220:1::1";

    #[tokio::test]
    async fn git_refuses_a_hostname_that_resolves_to_loopback() {
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "git version 2.43.0");
        let (resolver, calls) = answering(&["127.0.0.1"]);

        let res = NetworkGit::prepare("http://rebind.example", "owner/repo", &resolver, &bin).await;

        assert!(res.is_err(), "a loopback answer must be refused");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(read_record(&record).invocations, 0);
    }

    #[tokio::test]
    async fn git_refuses_a_mixed_answer() {
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "git version 2.43.0");
        let (resolver, _) = answering(&[PUBLIC_V4, "169.254.169.254"]);

        let res = NetworkGit::prepare("http://mixed.example", "owner/repo", &resolver, &bin).await;

        assert!(res.is_err(), "one non-public answer refuses the whole peer");
        assert_eq!(read_record(&record).invocations, 0);
    }

    /// `git ls-remote 'http://a.example\@127.0.0.1:1/x'` dials 127.0.0.1 while
    /// the URL parser reads the host as `a.example`. The origin must be refused
    /// before any lookup or git process, and nothing may connect.
    #[tokio::test]
    async fn git_refuses_a_backslash_origin_before_lookup_or_spawn() {
        let (port, accepted) = counting_listener().await;
        let (resolver, calls) = answering(&[PUBLIC_V4]);
        let origin = format!("http://a.example\\@127.0.0.1:{port}");

        let res = NetworkGit::prepare(&origin, "owner/repo", &resolver, "git").await;
        if let Ok(net) = &res {
            // Reached only on a regression: real git shows whether it connects.
            clone_through(net).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        assert!(res.is_err(), "a backslash origin must be refused");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "no lookup before refusal");
        assert_eq!(accepted.load(Ordering::SeqCst), 0, "nothing may connect");
    }

    #[tokio::test]
    async fn git_refuses_origins_git_would_read_differently() {
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "git version 2.43.0");
        let (resolver, calls) = answering(&[PUBLIC_V4]);

        for origin in [
            "http://user:pw@a.example",
            "http://user@a.example",
            "http://a.example#frag",
            "http://a.example#",
            "http://a.example?q=1",
            "http://a.example?",
            "http://a.example\\x",
            "git://a.example",
            "ssh://a.example",
            "file:///tmp/x",
            "ext::sh -c id",
            "ftp://a.example",
            "a.example",
        ] {
            let res = NetworkGit::prepare(origin, "owner/repo", &resolver, &bin).await;
            assert!(res.is_err(), "{origin:?} must be refused");
        }
        for repo in ["owner/repo?x=1", "owner/repo#f", "owner\\repo"] {
            let res = NetworkGit::prepare("http://a.example", repo, &resolver, &bin).await;
            assert!(res.is_err(), "repo {repo:?} must be refused");
        }

        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(read_record(&record).invocations, 0);
    }

    #[tokio::test]
    async fn git_pins_a_public_answer_with_a_resolve_entry() {
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "git version 2.43.0");
        let (resolver, _) = answering(&[PUBLIC_V4]);

        let net = NetworkGit::prepare("http://a.example", "owner/repo", &resolver, &bin)
            .await
            .expect("a public answer is accepted");
        clone_through(&net).await;

        let rec = read_record(&record);
        assert_eq!(rec.invocations, 1);
        let config = recorded_config(&rec);
        let pin = format!("a.example:80:{PUBLIC_V4}");
        let scoped = "http.http://a.example/owner/repo.curloptResolve".to_string();
        assert!(config.contains(&("http.curloptResolve".to_string(), pin.clone())));
        assert!(config.contains(&(scoped.clone(), pin.clone())));
        // The reset has to come before the pin, or it would erase it.
        for key in ["http.curloptResolve", scoped.as_str()] {
            let reset = config
                .iter()
                .position(|(k, v)| k == key && v.is_empty())
                .expect("reset entry");
            let set = config
                .iter()
                .position(|(k, v)| k == key && *v == pin)
                .unwrap();
            assert!(reset < set, "reset of {key} must precede its pin");
        }
    }

    #[tokio::test]
    async fn git_pins_every_checked_address_with_bracketed_ipv6() {
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "git version 2.43.0");
        let (resolver, _) = answering(&[PUBLIC_V6, PUBLIC_V4, PUBLIC_V4]);

        let net = NetworkGit::prepare("https://b.example:8443", "owner/repo", &resolver, &bin)
            .await
            .unwrap();
        clone_through(&net).await;

        let config = recorded_config(&read_record(&record));
        let pin = format!("b.example:8443:{PUBLIC_V4},[{PUBLIC_V6}]");
        assert!(config.contains(&("http.curloptResolve".to_string(), pin.clone())));
        let single = format!("b.example:8443:{PUBLIC_V4}");
        for key in [
            "http.curloptResolve",
            "http.https://b.example:8443/owner/repo.curloptResolve",
        ] {
            let values: Vec<_> = config
                .iter()
                .filter(|(k, _)| k == key)
                .map(|(_, value)| value.as_str())
                .collect();
            assert_eq!(values, ["", &pin, &single, &pin], "{key}");
        }
    }

    #[tokio::test]
    async fn git_pins_an_ipv6_only_answer_without_brackets() {
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "git version 2.37.0");
        let (resolver, _) = answering(&[PUBLIC_V6]);

        let net = NetworkGit::prepare("https://v6.example", "owner/repo", &resolver, &bin)
            .await
            .unwrap();
        clone_through(&net).await;

        let config = recorded_config(&read_record(&record));
        let pin = format!("v6.example:443:{PUBLIC_V6}");
        for key in [
            "http.curloptResolve",
            "http.https://v6.example/owner/repo.curloptResolve",
        ] {
            let values: Vec<_> = config
                .iter()
                .filter(|(k, _)| k == key)
                .map(|(_, value)| value.as_str())
                .collect();
            assert_eq!(values, ["", &pin], "{key}");
        }
    }

    #[tokio::test]
    async fn git_pins_persist_the_full_compatible_sequence() {
        let td = TempDir::new().unwrap();
        let (bin, _) = fake_git(td.path(), "git version 2.37.0");
        let (resolver, _) = answering(&[PUBLIC_V4, PUBLIC_V6]);
        let net = NetworkGit::prepare("https://b.example", "owner/repo", &resolver, &bin)
            .await
            .unwrap();
        let mirror = td.path().join("m.git");
        g(
            &["init", "-q", "--bare", mirror.to_str().unwrap()],
            td.path(),
        );
        g(&["remote", "add", "origin", "https://a.example"], &mirror);
        g(
            &[
                "config",
                "http.curloptResolve",
                "a.example:443:93.184.216.34",
            ],
            &mirror,
        );

        fetch_repo(&mirror, &net, MirrorMode::Plain).await.unwrap();

        let full = format!("b.example:443:{PUBLIC_V4},[{PUBLIC_V6}]");
        let single = format!("b.example:443:{PUBLIC_V4}");
        let output = Command::new("git")
            .current_dir(&mirror)
            .args(["config", "--local", "--get-all", "http.curloptResolve"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let config = String::from_utf8(output.stdout).unwrap();
        assert_eq!(config.lines().collect::<Vec<_>>(), [&full, &single, &full]);
    }

    #[tokio::test]
    async fn git_receives_the_canonical_remote_not_the_stored_string() {
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "git version 2.43.0");
        let (resolver, _) = answering(&[PUBLIC_V4]);
        let stored = "http://A.Example:80";

        let net = NetworkGit::prepare(stored, "owner/repo", &resolver, &bin)
            .await
            .unwrap();
        clone_through(&net).await;

        let rec = read_record(&record);
        let raw = format!("{stored}/owner/repo");
        assert!(
            rec.args
                .contains(&"http://a.example/owner/repo".to_string()),
            "git must receive the canonical remote: {:?}",
            rec.args
        );
        assert!(
            !rec.args.contains(&raw),
            "the raw string must not reach git"
        );
    }

    #[tokio::test]
    async fn git_runs_an_ip_literal_origin_hardened_and_unpinned() {
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "git version 2.43.0");
        let (resolver, calls) = answering(&[PUBLIC_V4]);

        let net = NetworkGit::prepare(
            &format!("http://[{PUBLIC_V6}]:8080"),
            "owner/repo",
            &resolver,
            &bin,
        )
        .await
        .expect("an IP literal needs no lookup");
        clone_through(&net).await;

        assert_eq!(calls.load(Ordering::SeqCst), 0, "no lookup for a literal");
        let rec = read_record(&record);
        assert_eq!(rec.invocations, 1);
        assert!(rec
            .args
            .contains(&format!("http://[{PUBLIC_V6}]:8080/owner/repo")));
        let config = recorded_config(&rec);
        assert!(config.contains(&("http.proxy".to_string(), String::new())));
        assert!(
            config
                .iter()
                .all(|(k, v)| !(k.ends_with("curloptResolve") && !v.is_empty())),
            "a literal gets no pin: {config:?}"
        );
    }

    #[tokio::test]
    async fn git_refuses_a_non_public_literal_origin() {
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "git version 2.43.0");
        let (resolver, calls) = answering(&[]);

        for origin in [
            "http://127.0.0.1:8080",
            "http://169.254.169.254",
            "http://10.0.0.1",
            "http://198.18.0.1:8080",
            "http://[::1]",
            "http://[fd00::1]",
        ] {
            let res = NetworkGit::prepare(origin, "owner/repo", &resolver, &bin).await;
            assert!(res.is_err(), "{origin} must be refused");
        }
        assert_eq!(read_record(&record).invocations, 0);
        assert_eq!(calls.load(Ordering::SeqCst), 0, "a literal never resolves");
    }

    #[tokio::test]
    async fn git_refuses_a_repo_path_the_url_parser_rewrites() {
        let td = TempDir::new().unwrap();
        let (bin, _record) = fake_git(td.path(), "git version 2.43.0");
        let (resolver, _) = answering(&[PUBLIC_V4]);

        for repo in ["a/%2e%2e/b", "a/%2E%2E/b", "a/%2e/b"] {
            let res = NetworkGit::prepare("http://a.example", repo, &resolver, &bin).await;
            assert!(res.is_err(), "{repo} must be refused");
        }
    }

    #[test]
    fn command_removes_the_ambient_git_environment() {
        let net = NetworkGit {
            git_bin: "git".to_string(),
            remote: "http://a.example/owner/repo".to_string(),
            config: Vec::new(),
        };
        let envs: Vec<(std::ffi::OsString, Option<std::ffi::OsString>)> = net
            .command()
            .as_std()
            .get_envs()
            .map(|(k, v)| (k.to_os_string(), v.map(|v| v.to_os_string())))
            .collect();
        for var in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_CONFIG",
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_SYSTEM",
            "GIT_EXEC_PATH",
            "GIT_SSH",
            "GIT_SSH_COMMAND",
            "GIT_ASKPASS",
            "SSH_ASKPASS",
            "GIT_SSL_NO_VERIFY",
        ] {
            assert!(
                envs.iter().any(|(k, v)| k == var && v.is_none()),
                "{var} must be env_removed from the spawned git"
            );
        }
    }

    #[tokio::test]
    async fn fetch_through_net_carries_the_pin_and_persists_the_hardening() {
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "git version 2.43.0");
        let (resolver, _) = answering(&[PUBLIC_V4]);
        let net = NetworkGit::prepare("http://a.example", "owner/repo", &resolver, &bin)
            .await
            .unwrap();
        let repo = td.path().join("m.git");
        let status = std::process::Command::new("git")
            .args(["init", "--bare"])
            .arg(&repo)
            .status()
            .unwrap();
        assert!(status.success());
        let status = std::process::Command::new("git")
            .args(["-C"])
            .arg(&repo)
            .args(["remote", "add", "origin", "http://placeholder.invalid"])
            .status()
            .unwrap();
        assert!(status.success());

        fetch_repo(&repo, &net, MirrorMode::Plain).await.unwrap();

        let rec = read_record(&record);
        assert!(
            rec.args.contains(&"--no-auto-maintenance".to_string()),
            "fetch must carry the maintenance guard: {:?}",
            rec.args
        );
        let config = recorded_config(&rec);
        let pin = format!("a.example:80:{PUBLIC_V4}");
        assert!(config.contains(&("http.curloptResolve".to_string(), pin)));

        // The mirror's own config now carries the pin and the hardening, so a
        // later lazy fetch inherits the same checked address.
        let local = repo.to_str().unwrap();
        assert_eq!(
            git_config_get(local, "http.curloptResolve")
                .await
                .as_deref(),
            Some(format!("a.example:80:{PUBLIC_V4}").as_str())
        );
        assert_eq!(
            git_config_get(local, "http.followRedirects")
                .await
                .as_deref(),
            Some("false")
        );
        assert_eq!(
            git_config_get(local, "protocol.http.allow")
                .await
                .as_deref(),
            Some("always")
        );
        assert_eq!(
            git_config_get(local, "remote.origin.url").await.as_deref(),
            Some("http://a.example/owner/repo")
        );
    }

    /// Every key the hardening has to carry, checked as one table so deleting
    /// any single entry turns this red.
    #[tokio::test]
    async fn git_config_carries_every_hardening_key() {
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "git version 2.43.0");
        let (resolver, _) = answering(&[]);
        let url = "http://93.184.216.34:8080/owner/repo";

        let net = NetworkGit::prepare("http://93.184.216.34:8080", "owner/repo", &resolver, &bin)
            .await
            .unwrap();
        clone_through(&net).await;

        let rec = read_record(&record);
        let mut got = recorded_config(&rec);
        let http = |name: &str| format!("http.{url}.{name}");
        let mut want: Vec<(String, String)> = vec![
            ("http.proxy".into(), "".into()),
            ("remote.origin.proxy".into(), "".into()),
            ("http.followRedirects".into(), "false".into()),
            ("http.curloptResolve".into(), "".into()),
            ("http.extraHeader".into(), "".into()),
            ("http.cookieFile".into(), "".into()),
            ("http.saveCookies".into(), "false".into()),
            ("http.sslVerify".into(), "true".into()),
            (http("proxy"), "".into()),
            (http("followRedirects"), "false".into()),
            (http("curloptResolve"), "".into()),
            (http("extraHeader"), "".into()),
            (http("cookieFile"), "".into()),
            (http("saveCookies"), "false".into()),
            (http("sslVerify"), "true".into()),
            ("credential.helper".into(), "".into()),
            (format!("credential.{url}.helper"), "".into()),
            ("credential.interactive".into(), "false".into()),
            ("core.askPass".into(), "false".into()),
            ("fetch.recurseSubmodules".into(), "false".into()),
            ("fetch.uriprotocols".into(), "".into()),
            ("fetch.bundleURI".into(), "".into()),
            ("protocol.allow".into(), "never".into()),
            ("protocol.http.allow".into(), "always".into()),
            ("protocol.https.allow".into(), "always".into()),
        ];
        got.sort();
        want.sort();
        assert_eq!(got, want);
        assert_eq!(rec.env["GIT_CONFIG_GLOBAL"], "/dev/null");
        assert_eq!(rec.env["GIT_CONFIG_NOSYSTEM"], "1");
    }

    #[tokio::test]
    async fn git_config_blanks_the_proxy_under_an_inherited_proxy_variable() {
        use super::super::isolated_child::{in_child, run_isolated};
        if !in_child() {
            run_isolated(
                "sync::tests::git_config_blanks_the_proxy_under_an_inherited_proxy_variable",
                &[("HTTP_PROXY", "http://127.0.0.1:9")],
            );
            return;
        }
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "git version 2.43.0");
        let (resolver, _) = answering(&[PUBLIC_V4]);

        let net = NetworkGit::prepare("http://a.example", "owner/repo", &resolver, &bin)
            .await
            .unwrap();
        clone_through(&net).await;

        let rec = read_record(&record);
        assert_eq!(
            rec.env.get("HTTP_PROXY").map(String::as_str),
            Some("http://127.0.0.1:9"),
            "the child must really have inherited the proxy variable"
        );
        let config = recorded_config(&rec);
        assert!(config.contains(&("http.proxy".to_string(), String::new())));
        assert!(config.contains(&(
            "http.http://a.example/owner/repo.proxy".to_string(),
            String::new()
        )));
    }

    #[tokio::test]
    async fn git_below_2_31_refuses_every_origin() {
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "git version 2.30.2");
        let (resolver, _) = answering(&[PUBLIC_V4]);

        for origin in ["http://a.example", "http://93.184.216.34:8080"] {
            let res = NetworkGit::prepare(origin, "owner/repo", &resolver, &bin).await;
            assert!(res.is_err(), "{origin} must be refused on git 2.30");
        }
        assert_eq!(read_record(&record).invocations, 0);
    }

    #[tokio::test]
    async fn git_2_36_refuses_a_hostname_and_runs_an_ip_literal() {
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "git version 2.36.1");
        let (resolver, calls) = answering(&[PUBLIC_V4, PUBLIC_V6]);

        let res = NetworkGit::prepare("http://a.example", "owner/repo", &resolver, &bin).await;
        assert!(res.is_err(), "no pin support, so no hostname origin");
        assert!(res.err().unwrap().to_string().contains("Git 2.37+"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(read_record(&record).invocations, 0);

        let net = NetworkGit::prepare("http://93.184.216.34:8080", "owner/repo", &resolver, &bin)
            .await
            .expect("a literal needs no pin");
        clone_through(&net).await;
        assert_eq!(read_record(&record).invocations, 1);
    }

    #[tokio::test]
    async fn git_with_a_vendor_suffix_pins_a_hostname() {
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "git version 2.39.5 (Apple Git-154)");
        let (resolver, _) = answering(&[PUBLIC_V4]);

        let net = NetworkGit::prepare("http://a.example", "owner/repo", &resolver, &bin)
            .await
            .expect("Apple git 2.39 supports the hostname pin");
        clone_through(&net).await;
        assert_eq!(read_record(&record).invocations, 1);
    }

    #[tokio::test]
    async fn git_with_an_unreadable_version_refuses_a_hostname() {
        let td = TempDir::new().unwrap();
        let (bin, record) = fake_git(td.path(), "no version here");
        let (resolver, _) = answering(&[PUBLIC_V4]);

        let res = NetworkGit::prepare("http://a.example", "owner/repo", &resolver, &bin).await;
        assert!(res.is_err(), "an unreadable version fails closed");
        assert_eq!(read_record(&record).invocations, 0);

        let missing = td.path().join("no-such-git");
        let res = NetworkGit::prepare(
            "http://a.example",
            "owner/repo",
            &resolver,
            missing.to_str().unwrap(),
        )
        .await;
        assert!(res.is_err(), "a binary that cannot run fails closed");
    }

    /// Real git against a loopback listener that answers 302 to a second
    /// loopback listener. The second one must never see a connection.
    #[tokio::test]
    async fn git_does_not_follow_a_redirect() {
        let (second_port, second) = counting_listener().await;
        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_port = first.local_addr().unwrap().port();
        let first_hits = Arc::new(AtomicUsize::new(0));
        let hits = first_hits.clone();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut sock, _)) = first.accept().await {
                hits.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let reply = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{second_port}/x\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            }
        });
        // Prepare refuses a private literal now, and this test needs a
        // loopback dial: build the hardened handle directly, the same shape
        // `prepare` returns for a public origin.
        let remote = format!("http://127.0.0.1:{first_port}/owner/repo");
        let net = NetworkGit {
            git_bin: "git".to_string(),
            remote: remote.clone(),
            config: peer_git_config(&remote, &[]),
        };
        let td = TempDir::new().unwrap();

        let res = clone_repo(&net, &td.path().join("m.git"), MirrorMode::Plain).await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert!(res.is_err(), "the redirected clone cannot succeed");
        assert!(
            first_hits.load(Ordering::SeqCst) >= 1,
            "git must have reached the first listener"
        );
        assert_eq!(
            second.load(Ordering::SeqCst),
            0,
            "the redirect was followed"
        );
    }

    #[sqlx::test]
    async fn process_batch_refuses_a_peer_that_resolves_to_loopback_before_git(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let git_dir = TempDir::new().unwrap();
        let (bin, record) = fake_git(git_dir.path(), "git version 2.43.0");
        let (resolver, calls) = loopback_resolver();
        let (port, accepted) = counting_listener().await;
        let did = "did:key:z6MkRebind";
        seed_local_peer(&pool, did, &format!("http://rebind.invalid:{port}")).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        let source = GitSource::Hardened {
            resolver: resolver.clone(),
            git_bin: bin,
        };
        run_batch_with(
            &state,
            &repos_dir,
            &build_sync_http_client_with(resolver),
            &source,
        )
        .await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "failed");
        assert!(calls.load(Ordering::SeqCst) >= 1);
        assert_eq!(read_record(&record).invocations, 0);
        assert_eq!(accepted.load(Ordering::SeqCst), 0);
        assert!(!repos_dir.join("z6Mkfoo").join("hello.git").exists());
    }

    /// Every variable `scrub_ambient_git_env` removes, for the env checks below.
    const SCRUBBED: [&str; 15] = [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_SYSTEM",
        "GIT_EXEC_PATH",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_SSL_NO_VERIFY",
    ];

    #[test]
    fn local_git_removes_the_ambient_git_environment() {
        let cmd = local_git();
        let envs: Vec<(std::ffi::OsString, Option<std::ffi::OsString>)> = cmd
            .as_std()
            .get_envs()
            .map(|(k, v)| (k.to_os_string(), v.map(|v| v.to_os_string())))
            .collect();
        for var in SCRUBBED {
            assert!(
                envs.iter().any(|(k, v)| k == var && v.is_none()),
                "{var} must be env_removed from local git"
            );
        }
    }

    /// `NetworkGit::command` scrubs `GIT_CONFIG_COUNT` and then sets its own.
    #[test]
    fn command_sets_its_own_config_count_after_the_scrub() {
        let remote = "http://a.example/owner/repo";
        let net = NetworkGit {
            git_bin: "git".to_string(),
            remote: remote.to_string(),
            config: peer_git_config(remote, &[]),
        };
        let cmd = net.command();
        let count = cmd
            .as_std()
            .get_envs()
            .find(|(k, _)| *k == "GIT_CONFIG_COUNT")
            .and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()));
        assert_eq!(count, Some(net.config.len().to_string()));
    }

    /// Every default-binary git spawn in the production part of this file goes
    /// through `local_git`, so the only `Command::new("git")` is inside it.
    #[test]
    fn production_git_spawns_go_through_local_git() {
        let src = include_str!("sync.rs");
        let (production, _) = src
            .split_once("#[cfg(test)]\nmod tests")
            .expect("test module marker");
        assert_eq!(
            production.matches("Command::new(\"git\")").count(),
            1,
            "a production git spawn bypasses local_git"
        );
    }

    /// An inherited `GIT_DIR` must not retarget the promisor probe at a decoy
    /// repo. The parent builds both repos; the child runs with `GIT_DIR` set.
    #[tokio::test]
    async fn promisor_probe_ignores_an_inherited_git_dir() {
        use crate::isolated_child::{in_child, run_isolated};
        if !in_child() {
            let td = TempDir::new().unwrap();
            let decoy = td.path().join("decoy.git");
            let mirror = td.path().join("mirror.git");
            for repo in [&decoy, &mirror] {
                g(&["init", "-q", "--bare", repo.to_str().unwrap()], td.path());
            }
            g(&["config", "remote.origin.promisor", "true"], &mirror);
            run_isolated(
                "sync::tests::promisor_probe_ignores_an_inherited_git_dir",
                &[
                    ("GIT_DIR", decoy.to_str().unwrap()),
                    ("SYNC_TEST_MIRROR", mirror.to_str().unwrap()),
                ],
            );
            return;
        }
        let mirror = std::env::var("SYNC_TEST_MIRROR").unwrap();
        assert_eq!(
            existing_promisor_state(&mirror).await,
            PromisorProbe::Promisor
        );
    }

    /// A fake git that runs the real git, then plants `config.lock` in the
    /// mirror (the `-C` directory, else the last argument), so the next
    /// config write fails.
    fn locking_git(dir: &Path) -> String {
        let bin = dir.join("locking-git");
        write_fake_git(
            &bin,
            "#!/bin/sh\n\
             git \"$@\" || exit $?\n\
             dir=\n\
             prev=\n\
             for a; do if [ \"$prev\" = \"-C\" ]; then dir=$a; fi; prev=$a; done\n\
             [ -n \"$dir\" ] || dir=$prev\n\
             touch \"$dir/config.lock\"\n",
        );
        bin.to_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn a_config_write_failure_after_a_clone_or_fetch_defers() {
        let (_remote_td, remote) = bare_remote(&[("a.txt", b"hi\n")]);
        let td = TempDir::new().unwrap();
        let net = NetworkGit {
            git_bin: locking_git(td.path()),
            remote: remote.clone(),
            config: vec![("http.proxy".to_string(), String::new())],
        };

        let mirror = td.path().join("m.git");
        let err = clone_repo(&net, &mirror, MirrorMode::Plain)
            .await
            .expect_err("the config write after the clone must fail");
        assert!(mirror.join("HEAD").exists(), "the clone itself completed");
        assert!(
            err.downcast_ref::<SyncDeferred>().is_some(),
            "clone-side config write failure must defer: {err:#}"
        );

        // Same for a fetch: clear the lock so the pre-fetch writes succeed and
        // the git wrapper plants it again after the fetch.
        std::fs::remove_file(mirror.join("config.lock")).unwrap();
        let err = fetch_repo(&mirror, &net, MirrorMode::Plain)
            .await
            .expect_err("the config write after the fetch must fail");
        assert!(
            err.downcast_ref::<SyncDeferred>().is_some(),
            "fetch-side config write failure must defer: {err:#}"
        );
    }

    /// Every config write before the fetch is a local, retryable failure. With
    /// no config entries to persist, the first one is the origin URL.
    #[tokio::test]
    async fn a_locked_config_before_the_fetch_defers() {
        let (_remote_td, remote) = bare_remote(&[("a.txt", b"hi\n")]);
        let td = TempDir::new().unwrap();
        let net = NetworkGit {
            git_bin: "git".to_string(),
            remote,
            config: Vec::new(),
        };
        let mirror = td.path().join("m.git");
        clone_repo(&net, &mirror, MirrorMode::Plain).await.unwrap();
        std::fs::write(mirror.join("config.lock"), b"").unwrap();
        for mode in [MirrorMode::Plain, MirrorMode::Promisor] {
            let err = fetch_repo(&mirror, &net, mode)
                .await
                .expect_err("a locked config must fail the fetch");
            assert!(
                err.downcast_ref::<SyncDeferred>().is_some(),
                "a locked config must defer: {err:#}"
            );
        }
    }

    /// The promisor settings follow the URL write, so lock the config only
    /// once that write is done.
    #[tokio::test]
    async fn a_failed_promisor_setting_before_the_fetch_defers() {
        for key in ["promisor", "partialclonefilter"] {
            let (_remote_td, remote) = bare_remote(&[("a.txt", b"hi\n")]);
            let td = TempDir::new().unwrap();
            let net = NetworkGit {
                git_bin: "git".to_string(),
                remote,
                config: Vec::new(),
            };
            let mirror = td.path().join("m.git");
            clone_repo(&net, &mirror, MirrorMode::Plain).await.unwrap();
            // Two values for the key make git refuse the plain `config` write.
            for value in ["one", "two"] {
                git_run(&[
                    "-C",
                    mirror.to_str().unwrap(),
                    "config",
                    "--add",
                    &format!("remote.origin.{key}"),
                    value,
                ])
                .await
                .unwrap();
            }
            let err = fetch_repo(&mirror, &net, MirrorMode::Promisor)
                .await
                .expect_err("the setting cannot be written");
            assert!(
                err.downcast_ref::<SyncDeferred>().is_some(),
                "{key}: a failed config write must defer: {err:#}"
            );
        }
    }

    #[sqlx::test]
    async fn sync_deferred_leaves_the_row_pending(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        sqlx::query(
            "INSERT INTO sync_queue (id, repo, node_did, ref_name, new_sha, cid, status, enqueued_at)
             VALUES ($1, $2, $3, $4, $5, NULL, 'pending', $6)",
        )
        .bind("sync-deferred")
        .bind("z6Mkfoo/hello")
        .bind("did:key:z6MkOrigin")
        .bind("refs/heads/main")
        .bind("0".repeat(40))
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(&pool)
        .await
        .unwrap();
        let batch = state.db.dequeue_pending_sync_targets(10).await.unwrap();
        let group = CoalescedSyncGroup {
            canonical_repo_slug: "z6Mkfoo/hello".to_string(),
            owner_short: "z6Mkfoo".to_string(),
            repo_name: "hello".to_string(),
            node_did: "did:key:z6MkOrigin".to_string(),
            origin_url: "http://origin.example".to_string(),
            raw_repos: vec!["z6Mkfoo/hello".to_string()],
            row_count: 1,
        };
        handle_sync_target_error(
            &state.db,
            &group,
            &["z6Mkfoo/hello"],
            &batch.attempt_ts,
            defer_config_write(anyhow::anyhow!("could not lock config file")),
        )
        .await;
        let row: (String,) = sqlx::query_as("SELECT status FROM sync_queue WHERE id = $1")
            .bind("sync-deferred")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(row.0, "pending");
    }

    /// A git binary that cannot be run is a transient condition: the row stays
    /// pending, and no peer HTTP request is made.
    #[sqlx::test]
    async fn process_batch_defers_when_the_git_version_cannot_be_read(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let (resolver, _) = loopback_resolver();
        let (port, accepted) = counting_listener().await;
        let did = "did:key:z6MkNoGit";
        seed_local_peer(&pool, did, &format!("http://a.example:{port}")).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        let source = GitSource::Hardened {
            resolver: resolver.clone(),
            git_bin: home
                .path()
                .join("no-such-git")
                .to_str()
                .unwrap()
                .to_string(),
        };
        run_batch_with(
            &state,
            &repos_dir,
            &build_sync_http_client_with(resolver),
            &source,
        )
        .await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "pending");
        assert_eq!(accepted.load(Ordering::SeqCst), 0);
    }

    async fn process_resolver_failure(
        pool: PgPool,
        resolver: crate::resolver_policy::ResolverPolicy,
        expected_status: &str,
    ) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let repo = "z6Mkfoo/hello";
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, "http://origin.example").await;
        enqueue(&state.db, repo, did).await;

        let (fixture, _) = bare_remote(&[("hello.txt", b"hello\n")]);
        let bin = home.path().join("git-under-test");
        let clone_attempted = home.path().join("clone-attempted");
        write_fake_git(
            &bin,
            &format!(
                r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "git version 2.40.0"; exit 0; fi
if [ "$1" = "clone" ]; then
    touch '{}'
    for last; do :; done
    exec git -c protocol.file.allow=always clone --mirror -- '{}' "$last"
fi
exec git "$@"
"#,
                clone_attempted.display(),
                fixture.path().join("bare.git").display(),
            ),
        );
        let git_bin = bin.to_str().unwrap().to_string();
        let (http_resolver, http_lookups) = loopback_resolver();
        let client = build_sync_http_client_with(http_resolver);
        run_batch_with(
            &state,
            &repos_dir,
            &client,
            &GitSource::Hardened {
                resolver,
                git_bin: git_bin.clone(),
            },
        )
        .await;
        assert_eq!(http_lookups.load(Ordering::SeqCst), 0);
        assert!(!clone_attempted.exists());
        assert_eq!(sync_status(&pool, repo).await, expected_status);

        let (resolver, recovery_lookups) = answering(&["93.184.216.34"]);
        run_batch_with(
            &state,
            &repos_dir,
            &client,
            &GitSource::Hardened { resolver, git_bin },
        )
        .await;
        if expected_status == "pending" {
            assert_eq!(recovery_lookups.load(Ordering::SeqCst), 1);
            assert!(clone_attempted.exists());
            assert_eq!(sync_status(&pool, repo).await, "done");
        } else {
            assert_eq!(recovery_lookups.load(Ordering::SeqCst), 0);
            assert!(!clone_attempted.exists());
            assert_eq!(sync_status(&pool, repo).await, "failed");
        }
    }

    #[sqlx::test]
    async fn process_batch_resolver_deadline_retries(pool: PgPool) {
        let resolver = crate::resolver_policy::ResolverPolicy::new(
            |_| Box::pin(std::future::pending()),
            Duration::from_millis(1),
            32,
        );
        process_resolver_failure(pool, resolver, "pending").await;
    }

    #[sqlx::test]
    async fn process_batch_resolver_lookup_error_retries(pool: PgPool) {
        let resolver = crate::resolver_policy::ResolverPolicy::new(
            |_| Box::pin(async { Err(Denial::LookupError) }),
            Duration::from_secs(5),
            32,
        );
        process_resolver_failure(pool, resolver, "pending").await;
    }

    #[sqlx::test]
    async fn process_batch_resolver_busy_retries(pool: PgPool) {
        let resolver = crate::resolver_policy::ResolverPolicy::new(
            |_| Box::pin(async { Err(Denial::Busy) }),
            Duration::from_secs(5),
            32,
        );
        process_resolver_failure(pool, resolver, "pending").await;
    }

    #[sqlx::test]
    async fn process_batch_resolver_non_public_is_terminal(pool: PgPool) {
        let (resolver, lookups) = loopback_resolver();
        process_resolver_failure(pool, resolver, "failed").await;
        assert_eq!(lookups.load(Ordering::SeqCst), 1);
    }

    /// The HTTP client dials an IP literal without the resolver policy, so a
    /// literal the git policy refuses must be refused before any peer request.
    #[sqlx::test]
    async fn process_batch_refuses_a_literal_peer_before_any_http(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let (resolver, _) = loopback_resolver();
        let (port, accepted) = counting_listener().await;
        let did = "did:key:z6MkLiteral";
        seed_local_peer(&pool, did, &format!("http://127.0.0.1:{port}")).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        run_batch_with(
            &state,
            &repos_dir,
            &build_sync_http_client_with(resolver),
            &GitSource::production(),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "failed");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "a peer request was sent"
        );
    }

    /// A mirror's own `remote.origin.proxy` must not route a peer fetch.
    #[tokio::test]
    async fn fetch_ignores_a_mirror_remote_proxy() {
        use crate::isolated_child::{in_child, run_isolated};
        if !in_child() {
            run_isolated("sync::tests::fetch_ignores_a_mirror_remote_proxy", &[]);
            return;
        }
        let (proxy_port, proxy_hits) = counting_listener().await;
        let (peer_port, _) = counting_listener().await;
        let td = TempDir::new().unwrap();
        let mirror = td.path().join("m.git");
        g(
            &["init", "-q", "--bare", mirror.to_str().unwrap()],
            td.path(),
        );
        let remote = format!("http://127.0.0.1:{peer_port}/x");
        g(&["remote", "add", "origin", &remote], &mirror);
        g(
            &[
                "config",
                "remote.origin.proxy",
                &format!("http://127.0.0.1:{proxy_port}"),
            ],
            &mirror,
        );
        let net = NetworkGit {
            git_bin: "git".to_string(),
            remote: remote.clone(),
            config: peer_git_config(&remote, &[]),
        };

        let _ = fetch_repo(&mirror, &net, MirrorMode::Plain).await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "the fetch went through the mirror's remote proxy"
        );
    }

    async fn ls_remote_hits(pins: &[String], port: u16) {
        let remote = format!("http://pinned.invalid:{port}/x");
        let net = NetworkGit {
            git_bin: "git".to_string(),
            remote: remote.clone(),
            config: peer_git_config(&remote, pins),
        };
        let _ = tokio::time::timeout(
            Duration::from_secs(20),
            net.command().args(["ls-remote", "--", &remote]).output(),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    /// Real git and libcurl honor the pin format `prepare` builds.
    #[tokio::test]
    async fn git_dials_the_pinned_address() {
        let (port, accepted) = counting_listener().await;
        let pins = resolve_pins("pinned.invalid", port, vec!["127.0.0.1".parse().unwrap()]);
        ls_remote_hits(&pins, port).await;
        assert!(
            accepted.load(Ordering::SeqCst) >= 1,
            "the pins {pins:?} were not honored"
        );

        let (port, accepted) = counting_listener().await;
        ls_remote_hits(&[], port).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 0, "no pin, no dial");
    }

    /// The new pin is in the mirror config before the new origin URL, so a
    /// failed fetch never leaves the new URL without its pin.
    #[tokio::test]
    async fn fetch_publishes_the_new_pin_with_the_new_origin() {
        let td = TempDir::new().unwrap();
        let mirror = td.path().join("m.git");
        g(
            &["init", "-q", "--bare", mirror.to_str().unwrap()],
            td.path(),
        );
        g(
            &["remote", "add", "origin", "http://a.invalid:1/x"],
            &mirror,
        );
        g(
            &["config", "http.curloptResolve", "a.invalid:1:127.0.0.1"],
            &mirror,
        );
        let remote = "http://b.invalid:1/x";
        let pin = "b.invalid:1:127.0.0.1";
        let full = "b.invalid:1:127.0.0.1,127.0.0.2";
        let net = NetworkGit {
            git_bin: "git".to_string(),
            remote: remote.to_string(),
            config: peer_git_config(remote, &[full.into(), pin.into(), full.into()]),
        };

        let res = fetch_repo(&mirror, &net, MirrorMode::Plain).await;
        assert!(res.is_err(), "port 1 refuses, so the fetch fails");

        assert_eq!(git_config(&mirror, "remote.origin.url"), remote);
        let out = Command::new("git")
            .arg("-C")
            .arg(&mirror)
            .args(["config", "--get-all", "http.curloptResolve"])
            .output()
            .unwrap();
        let pins = String::from_utf8_lossy(&out.stdout);
        assert!(
            pins.lines().any(|l| l == pin),
            "the new origin has no pin in the mirror config: {pins:?}"
        );
        assert_eq!(
            pins.lines().collect::<Vec<_>>(),
            ["a.invalid:1:127.0.0.1", full, pin, full]
        );
    }

    #[tokio::test]
    async fn failed_fetch_replaces_superseded_pins_for_the_same_host_and_port() {
        let td = TempDir::new().unwrap();
        let bin = td.path().join("fake-git");
        write_fake_git(
            &bin,
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo 'git version 2.37.0'; exit 0; fi\n\
             echo 'test fetch failure' >&2\n\
             exit 1\n",
        );
        let (resolver, _) = answering(&[PUBLIC_V4, PUBLIC_V6]);
        let net = NetworkGit::prepare(
            "https://peer.example:8443",
            "owner/repo",
            &resolver,
            bin.to_str().unwrap(),
        )
        .await
        .unwrap();
        let mirror = td.path().join("m.git");
        g(
            &["init", "-q", "--bare", mirror.to_str().unwrap()],
            td.path(),
        );
        g(&["remote", "add", "origin", net.remote()], &mirror);

        let full = format!("peer.example:8443:{PUBLIC_V4},[{PUBLIC_V6}]");
        let single = format!("peer.example:8443:{PUBLIC_V4}");
        let old_full = "peer.example:8443:8.8.4.4,8.8.8.8";
        let other_host = "peerXexample:8443:8.8.4.4";
        let other_port = "peer.example:8444:8.8.8.8";
        for pin in [
            other_host,
            old_full,
            "peer.example:8443:8.8.4.4",
            old_full,
            "+peer.example:8443:8.8.8.8",
            "-peer.example:8443",
            other_port,
        ] {
            g(&["config", "--add", "http.curloptResolve", pin], &mirror);
        }

        let err = fetch_repo(&mirror, &net, MirrorMode::Plain)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("test fetch failure"), "{err}");
        let out = Command::new("git")
            .current_dir(&mirror)
            .args(["config", "--local", "--get-all", "http.curloptResolve"])
            .output()
            .unwrap();
        assert!(out.status.success());
        let pins = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            pins.lines().collect::<Vec<_>>(),
            [other_host, other_port, &full, &single, &full]
        );
    }

    /// Issue #96: a multi-ref push (more than the 10-target batch limit) plus
    /// duplicate notifies for one repo must coalesce into a single git transfer
    /// per `(repo, node_did)` per batch and must not starve another repo queued
    /// behind it.
    #[sqlx::test]
    async fn process_batch_coalesces_multi_ref_push_and_does_not_starve_other_repos(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let (remote, peer_url) = rooted_remote(&["z6Mkfoo/hello", "z6Mkfoo/other"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;

        // First sync `hello` so the multi-ref burst exercises `fetch_repo`.
        enqueue(&state.db, "z6Mkfoo/hello", did).await;
        run_batch(&state, &repos_dir).await;
        let hello_mirror = repos_dir.join("z6Mkfoo").join("hello.git");
        assert!(hello_mirror.is_dir(), "initial clone of hello failed");

        // Push 11 distinct branches to `hello` on the origin.
        let origin = remote.path().join("origin");
        let bare = remote
            .path()
            .join("r1")
            .join("r2")
            .join("root")
            .join("z6Mkfoo")
            .join("hello");
        let mut expected_tips = Vec::new();
        for i in 0..11 {
            let branch = format!("branch-{i}");
            g(&["checkout", "-qb", &branch], &origin);
            std::fs::write(origin.join(format!("f{i}.txt")), format!("v{i}\n")).unwrap();
            g(&["add", "."], &origin);
            g(&["commit", "-qm", &format!("commit {i}")], &origin);
            let sha = rev_parse(&origin, "HEAD");
            let ref_name = format!("refs/heads/{branch}");
            g(
                &[
                    "push",
                    "-q",
                    bare.to_str().unwrap(),
                    &format!("HEAD:{ref_name}"),
                ],
                &origin,
            );
            expected_tips.push((ref_name, sha));
        }

        // Enqueue all 11 refs plus 1 exact duplicate notify for `hello` (12 rows > 10),
        // then enqueue 3 rows for the brand-new repo `other` behind them.
        for (i, (ref_name, sha)) in expected_tips.iter().enumerate() {
            state
                .db
                .enqueue_sync(
                    "z6Mkfoo/hello",
                    did,
                    ref_name,
                    sha,
                    None,
                    Some("2026-07-29T00:00:00Z"),
                )
                .await
                .unwrap();
            if i == 0 {
                // Exact duplicate notify for branch-0.
                state
                    .db
                    .enqueue_sync(
                        "z6Mkfoo/hello",
                        did,
                        ref_name,
                        sha,
                        None,
                        Some("2026-07-29T00:00:00Z"),
                    )
                    .await
                    .unwrap();
            }
        }
        // Make `other` strictly newer than the burst so an uncoalesced 10-row
        // dequeue would starve it onto a later tick.
        for j in 0..3 {
            state
                .db
                .enqueue_sync(
                    "z6Mkfoo/other",
                    did,
                    &format!("refs/heads/init-{j}"),
                    &"a".repeat(40),
                    None,
                    None,
                )
                .await
                .unwrap();
        }
        sqlx::query("UPDATE sync_queue SET enqueued_at = '2026-07-29T00:00:00Z' WHERE repo = 'z6Mkfoo/hello' AND status = 'pending'")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE sync_queue SET enqueued_at = '2026-07-29T00:01:00Z' WHERE repo = 'z6Mkfoo/other' AND status = 'pending'")
            .execute(&pool)
            .await
            .unwrap();

        let git_dir = TempDir::new().unwrap();
        let bin = git_dir.path().join("counting-git");
        let record = git_dir.path().join("record");
        write_fake_git(
            &bin,
            &format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\nexec git \"$@\"\n",
                record.display()
            ),
        );

        run_batch_with(
            &state,
            &repos_dir,
            &reqwest::Client::new(),
            &GitSource::UnhardenedWithGit(bin.to_str().unwrap().to_string()),
        )
        .await;

        let log = std::fs::read_to_string(&record).unwrap_or_default();
        let fetch_count = log.lines().filter(|l| l.contains(" fetch ")).count();
        let clone_count = log.lines().filter(|l| l.starts_with("clone ")).count();
        assert_eq!(
            fetch_count, 1,
            "12 pending rows for hello must coalesce into 1 git fetch, got {fetch_count}:\n{log}"
        );
        assert_eq!(
            clone_count, 1,
            "3 pending rows for other must coalesce into 1 git clone in the same batch, got {clone_count}:\n{log}"
        );

        // Every pending row for both repos must be settled in that single batch.
        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sync_queue WHERE status = 'pending'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            remaining, 0,
            "all coalesced rows must be settled in one batch"
        );
        let failed: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sync_queue WHERE status = 'failed'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(failed, 0);

        // All 11 pushed refs must be present in hello's mirror, and `other` must exist.
        for (ref_name, sha) in &expected_tips {
            assert_eq!(rev_parse(&hello_mirror, ref_name), *sha);
        }
        assert!(repos_dir.join("z6Mkfoo").join("other.git").is_dir());
    }

    /// Coalescing must key on `(canonical_repo_slug, node_did)`, never on repo
    /// alone: an unauthorized origin queued in the same batch as the pinned
    /// origin must still be rejected with zero peer contact.
    #[sqlx::test]
    async fn process_batch_does_not_coalesce_different_origins_for_same_repo(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let (victim_remote, victim_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let (_attacker_remote, attacker_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let victim_did = "did:key:z6MkVictimOrigin";
        let attacker_did = "did:key:z6MkAttackerOrigin";
        seed_local_peer(&pool, victim_did, &victim_url).await;
        seed_local_peer(&pool, attacker_did, &attacker_url).await;

        enqueue(&state.db, "z6Mkfoo/hello", victim_did).await;
        run_batch(&state, &repos_dir).await;
        let mirror = repos_dir.join("z6Mkfoo").join("hello.git");
        assert!(mirror.is_dir());

        // Advance victim origin so we verify the legitimate fetch lands.
        let origin = victim_remote.path().join("origin");
        let bare = victim_remote
            .path()
            .join("r1")
            .join("r2")
            .join("root")
            .join("z6Mkfoo")
            .join("hello");
        std::fs::write(origin.join("v.txt"), b"victim\n").unwrap();
        g(&["add", "."], &origin);
        g(&["commit", "-qm", "victim update"], &origin);
        let new_tip = rev_parse(&origin, "HEAD");
        g(&["push", "-q", bare.to_str().unwrap(), "HEAD"], &origin);

        for branch in ["refs/heads/main", "refs/heads/extra"] {
            state
                .db
                .enqueue_sync("z6Mkfoo/hello", victim_did, branch, &new_tip, None, None)
                .await
                .unwrap();
            state
                .db
                .enqueue_sync("z6Mkfoo/hello", attacker_did, branch, &new_tip, None, None)
                .await
                .unwrap();
        }

        let git_dir = TempDir::new().unwrap();
        let bin = git_dir.path().join("counting-git");
        let record = git_dir.path().join("record");
        write_fake_git(
            &bin,
            &format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\nexec git \"$@\"\n",
                record.display()
            ),
        );

        run_batch_with(
            &state,
            &repos_dir,
            &reqwest::Client::new(),
            &GitSource::UnhardenedWithGit(bin.to_str().unwrap().to_string()),
        )
        .await;

        let log = std::fs::read_to_string(&record).unwrap_or_default();
        let fetch_count = log.lines().filter(|l| l.contains(" fetch ")).count();
        assert_eq!(
            fetch_count, 1,
            "only the pinned origin may fetch, once for its two rows:\n{log}"
        );
        assert!(
            !log.contains(&attacker_url),
            "attacker origin must never be passed to git:\n{log}"
        );

        let victim_done: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sync_queue WHERE repo = 'z6Mkfoo/hello' AND node_did = $1 AND status = 'done'",
        )
        .bind(victim_did)
        .fetch_one(&pool)
        .await
        .unwrap();
        let attacker_failed: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sync_queue WHERE repo = 'z6Mkfoo/hello' AND node_did = $1 AND status = 'failed'",
        )
        .bind(attacker_did)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(victim_done, 3); // 1 initial + 2 coalesced
        assert_eq!(attacker_failed, 2);
        assert_eq!(rev_parse(&mirror, "HEAD"), new_tip);
    }

    /// When a coalesced group fails terminally, every row in the group must be
    /// marked `failed` after a single git attempt; when a coalesced group defers,
    /// every row in the group must stay `pending` (with `attempted_at` stamped)
    /// while a healthy repo behind it still settles in the same batch.
    #[sqlx::test]
    async fn process_batch_coalesced_failure_and_deferral_apply_to_all_group_rows(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let did = "did:key:z6MkBrokenOrigin";
        seed_local_peer(&pool, did, "file:///nonexistent-sync-origin-96").await;
        for i in 0..3 {
            state
                .db
                .enqueue_sync(
                    "z6Mkfoo/broken",
                    did,
                    &format!("refs/heads/b{i}"),
                    &"1".repeat(40),
                    None,
                    None,
                )
                .await
                .unwrap();
        }

        let git_dir = TempDir::new().unwrap();
        let bin = git_dir.path().join("counting-git");
        let record = git_dir.path().join("record");
        write_fake_git(
            &bin,
            &format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\nexit 128\n",
                record.display()
            ),
        );

        run_batch_with(
            &state,
            &repos_dir,
            &reqwest::Client::new(),
            &GitSource::UnhardenedWithGit(bin.to_str().unwrap().to_string()),
        )
        .await;

        let log = std::fs::read_to_string(&record).unwrap_or_default();
        assert_eq!(
            log.lines().count(),
            1,
            "coalesced failing group must invoke git once, not once per row:\n{log}"
        );
        let failed: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sync_queue WHERE repo = 'z6Mkfoo/broken' AND status = 'failed'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            failed, 3,
            "every row in the failing group must settle as failed"
        );

        // Deferral path: 3 rows for a stuck owner defer together and do not
        // starve a healthy repo behind them.
        #[cfg(unix)]
        {
            let stuck = make_stuck_owner(&repos_dir, "z6Mkstuck");
            let (_remote, healthy_url) = rooted_remote(&["z6Mkfoo/healthy"]);
            let healthy_did = "did:key:z6MkHealthyOrigin";
            seed_local_peer(&pool, healthy_did, &healthy_url).await;
            for i in 0..3 {
                state
                    .db
                    .enqueue_sync(
                        "z6Mkstuck/deferred",
                        healthy_did,
                        &format!("refs/heads/d{i}"),
                        &"2".repeat(40),
                        None,
                        None,
                    )
                    .await
                    .unwrap();
            }
            enqueue(&state.db, "z6Mkfoo/healthy", healthy_did).await;

            run_batch(&state, &repos_dir).await;

            let deferred_pending_stamped: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sync_queue WHERE repo = 'z6Mkstuck/deferred' AND status = 'pending' AND attempted_at IS NOT NULL",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                deferred_pending_stamped, 3,
                "all rows in a deferred group must stay pending with attempted_at stamped"
            );
            assert_eq!(sync_status(&pool, "z6Mkfoo/healthy").await, "done");

            unstick(&stuck);
        }
    }

    /// `observe_sync_lag_for_target` streams distinct `(ref_name, new_sha)`
    /// candidates for the stamped `attempt_ts` only, skips superseded tips,
    /// ignores untimestamped/stale/future/malformed rows without letting them
    /// mask valid duplicates, deduplicates identical rows, and honors `withheld`.
    #[sqlx::test]
    async fn observe_sync_lag_for_target_pages_distinct_visible_refs_and_dedupes_duplicates(
        pool: PgPool,
    ) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let td = TempDir::new().unwrap();
        let repo = td.path().join("mirror.git");
        let work = td.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        g(&["init", "-q", "-b", "main"], &work);
        g(&["config", "user.email", "t@t"], &work);
        g(&["config", "user.name", "t"], &work);
        std::fs::write(work.join("a"), b"1\n").unwrap();
        g(&["add", "."], &work);
        g(&["commit", "-qm", "c1"], &work);
        let old_main = rev_parse(&work, "HEAD");
        std::fs::write(work.join("a"), b"2\n").unwrap();
        g(&["add", "."], &work);
        g(&["commit", "-qm", "c2"], &work);
        let new_main = rev_parse(&work, "HEAD");
        g(&["checkout", "-qb", "feat"], &work);
        std::fs::write(work.join("b"), b"3\n").unwrap();
        g(&["add", "."], &work);
        g(&["commit", "-qm", "c3"], &work);
        let feat_sha = rev_parse(&work, "HEAD");
        g(&["checkout", "-qb", "release"], &work);
        std::fs::write(work.join("c"), b"4\n").unwrap();
        g(&["add", "."], &work);
        g(&["commit", "-qm", "c4"], &work);
        let release_sha = rev_parse(&work, "HEAD");
        g(
            &[
                "clone",
                "-q",
                "--mirror",
                work.to_str().unwrap(),
                repo.to_str().unwrap(),
            ],
            td.path(),
        );

        let did = "did:key:z6MkOrigin";
        let ts = (chrono::Utc::now() - chrono::Duration::seconds(5)).to_rfc3339();
        let stale_ts = (chrono::Utc::now() - chrono::Duration::days(2)).to_rfc3339();
        let future_ts = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
        let rows: Vec<(&str, &str, Option<&str>)> = vec![
            // Superseded main commit -> must not be observed.
            ("refs/heads/main", &old_main, Some(ts.as_str())),
            // Stale (>24h), future, and untimestamped duplicates of current main
            // must be filtered out before collapsing so the fresh sample survives.
            ("refs/heads/main", &new_main, Some(stale_ts.as_str())),
            ("refs/heads/main", &new_main, Some(future_ts.as_str())),
            ("refs/heads/main", &new_main, None),
            // Visible current main (enqueued twice) -> observed once.
            ("refs/heads/main", &new_main, Some(ts.as_str())),
            ("refs/heads/main", &new_main, Some(ts.as_str())),
            // Distinct visible refs.
            ("refs/heads/feat", &feat_sha, Some(ts.as_str())),
            ("refs/heads/release", &release_sha, Some(ts.as_str())),
        ];
        for (ref_name, sha, origin_ts) in rows {
            state
                .db
                .enqueue_sync("z6Mkfoo/hello", did, ref_name, sha, None, origin_ts)
                .await
                .unwrap();
        }
        // Seed legacy malformed / non-RFC-3339 PostgreSQL timestamp rows directly
        // in SQL (bypassing `enqueue_sync` validation) to prove the RFC 3339 +
        // CASE-guarded cast rejects keywords like `today`/`yesterday`/`now`,
        // infinity, and garbage without failing the query or skewing `MIN(...)`.
        let malformed_legacy_rows: Vec<(&str, &str, &str)> = vec![
            ("refs/heads/main", &new_main, "not-a-timestamp"),
            ("refs/heads/main", &new_main, ""),
            ("refs/heads/main", &new_main, "infinity"),
            ("refs/heads/main", &new_main, "-infinity"),
            ("refs/heads/main", &new_main, "today"),
            ("refs/heads/main", &new_main, "yesterday"),
            ("refs/heads/main", &new_main, "now"),
            ("refs/heads/feat", &feat_sha, "corrupt-legacy-ts"),
            ("refs/heads/malformed-only", &release_sha, "not-rfc3339"),
        ];
        let enqueued_at = chrono::Utc::now().to_rfc3339();
        for (ref_name, sha, origin_ts) in malformed_legacy_rows {
            sqlx::query(
                "INSERT INTO sync_queue (id, repo, node_did, ref_name, new_sha, cid, origin_timestamp, status, enqueued_at)
                 VALUES ($1, $2, $3, $4, $5, NULL, $6, 'pending', $7)",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind("z6Mkfoo/hello")
            .bind(did)
            .bind(ref_name)
            .bind(sha)
            .bind(origin_ts)
            .bind(&enqueued_at)
            .execute(&pool)
            .await
            .unwrap();
        }
        let batch = state.db.dequeue_pending_sync_targets(10).await.unwrap();
        assert_eq!(batch.targets.len(), 1);

        // Regression for `AND attempted_at <= $3` in `stream_sync_lag_candidates`:
        // rows for the same `(repo, node_did)` that are unstamped (enqueued
        // concurrently after dequeue) or stamped by a later attempt must NOT
        // leak into this batch's lag observation.
        g(
            &["update-ref", "refs/heads/concurrent-visible", &release_sha],
            &repo,
        );
        g(
            &[
                "update-ref",
                "refs/heads/other-attempt-visible",
                &release_sha,
            ],
            &repo,
        );
        state
            .db
            .enqueue_sync(
                "z6Mkfoo/hello",
                did,
                "refs/heads/concurrent-visible",
                &release_sha,
                None,
                Some(&ts),
            )
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO sync_queue (id, repo, node_did, ref_name, new_sha, cid, origin_timestamp, status, enqueued_at, attempted_at)
             VALUES ($1, $2, $3, $4, $5, NULL, $6, 'pending', $7, $8)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind("z6Mkfoo/hello")
        .bind(did)
        .bind("refs/heads/other-attempt-visible")
        .bind(&release_sha)
        .bind(&ts)
        .bind(&enqueued_at)
        .bind((chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339())
        .execute(&pool)
        .await
        .unwrap();

        let mut observed = Vec::new();
        observe_sync_lag_for_target(
            &state.db,
            &repo,
            &["z6Mkfoo/hello"],
            did,
            &batch.attempt_ts,
            false,
            |d| observed.push(d),
        )
        .await;
        assert_eq!(
            observed.len(),
            3,
            "expected one lag sample per distinct visible (ref, sha) even with stale/future/null/malformed/non-rfc3339 duplicates, got {observed:?}"
        );
        for sample in &observed {
            assert!(
                *sample < Duration::from_secs(60),
                "non-RFC-3339 legacy keywords like 'today' must not skew MIN() lag sample: {sample:?}"
            );
        }

        // Plant an unrelated loose ref pointing to a missing object
        // alphabetically before healthy refs: metadata-only `for-each-ref` must
        // keep enumerating healthy refs instead of aborting like `show-ref`.
        let broken_ref = repo.join("refs/heads/000-broken-missing-obj");
        std::fs::create_dir_all(broken_ref.parent().unwrap()).unwrap();
        std::fs::write(&broken_ref, format!("{}\n", "deadbeef".repeat(5))).unwrap();
        let mut observed_with_broken = Vec::new();
        observe_sync_lag_for_target(
            &state.db,
            &repo,
            &["z6Mkfoo/hello"],
            did,
            &batch.attempt_ts,
            false,
            |d| observed_with_broken.push(d),
        )
        .await;
        assert_eq!(
            observed_with_broken.len(),
            3,
            "an unrelated ref pointing to a missing object must not hide healthy lag samples"
        );
        std::fs::remove_file(&broken_ref).unwrap();

        let mut withheld_observed = Vec::new();
        observe_sync_lag_for_target(
            &state.db,
            &repo,
            &["z6Mkfoo/hello"],
            did,
            &batch.attempt_ts,
            true,
            |d| withheld_observed.push(d),
        )
        .await;
        assert!(withheld_observed.is_empty());

        // >64 distinct visible refs (80 total, including mixed-case/punctuation
        // refs that differ between locale and C-byte collation) plus deleted
        // refs before and after the mirror's ref range must ALL be observed in
        // a single streaming `git for-each-ref` pass with no 64-ref truncation.
        let mut extra_refs: Vec<String> = vec![
            "refs/heads/A".to_string(),
            "refs/heads/Z".to_string(),
            "refs/heads/a-1".to_string(),
            "refs/heads/a_1".to_string(),
            "refs/heads/a.1".to_string(),
        ];
        for i in 0..75 {
            extra_refs.push(format!("refs/heads/b{i:03}"));
        }
        for ref_name in &extra_refs {
            g(&["update-ref", ref_name, &release_sha], &repo);
            state
                .db
                .enqueue_sync("z6Mkfoo/many", did, ref_name, &release_sha, None, Some(&ts))
                .await
                .unwrap();
        }
        let zero_sha = "0".repeat(40);
        // Deleted refs both before (`refs/heads/0-deleted`) and after
        // (`refs/heads/zzz-deleted`) the mirror's refs must be proved Absent.
        for deleted in ["refs/heads/0-deleted", "refs/heads/zzz-deleted"] {
            state
                .db
                .enqueue_sync("z6Mkfoo/many", did, deleted, &zero_sha, None, Some(&ts))
                .await
                .unwrap();
        }
        // A non-delete row for an absent ref must NOT be observed.
        state
            .db
            .enqueue_sync(
                "z6Mkfoo/many",
                did,
                "refs/heads/never-present",
                &release_sha,
                None,
                Some(&ts),
            )
            .await
            .unwrap();
        let many_batch = state.db.dequeue_pending_sync_targets(10).await.unwrap();
        let mut many_observed = Vec::new();
        MIRROR_REF_CURSOR_SPAWNS.with(|c| c.set(0));
        observe_sync_lag_for_target(
            &state.db,
            &repo,
            &["z6Mkfoo/many"],
            did,
            &many_batch.attempt_ts,
            false,
            |d| many_observed.push(d),
        )
        .await;
        assert_eq!(
            many_observed.len(),
            extra_refs.len() + 2,
            "all 80 distinct visible refs + 2 deleted refs must be observed without truncation"
        );
        assert_eq!(
            MIRROR_REF_CURSOR_SPAWNS.with(|c| c.get()),
            1,
            "83 candidates must be resolved by one `for-each-ref` subprocess"
        );

        // Empty valid bare repo: `git for-each-ref` exits 0 with no lines ->
        // delete rows ARE observed.
        let empty_repo = td.path().join("empty.git");
        std::fs::create_dir_all(&empty_repo).unwrap();
        g(&["init", "-q", "--bare"], &empty_repo);
        let mut empty_observed = Vec::new();
        observe_sync_lag_for_target(
            &state.db,
            &empty_repo,
            &["z6Mkfoo/many"],
            did,
            &many_batch.attempt_ts,
            false,
            |d| empty_observed.push(d),
        )
        .await;
        assert_eq!(
            empty_observed.len(),
            2,
            "valid empty bare repo must prove both delete rows Absent"
        );

        // Non-repo directory: `git for-each-ref` exits 128 -> Unknown (fail
        // closed, even for delete rows).
        let not_a_repo = td.path().join("not-a-repo");
        std::fs::create_dir_all(&not_a_repo).unwrap();
        let mut non_repo_observed = Vec::new();
        observe_sync_lag_for_target(
            &state.db,
            &not_a_repo,
            &["z6Mkfoo/many"],
            did,
            &many_batch.attempt_ts,
            false,
            |d| non_repo_observed.push(d),
        )
        .await;
        assert!(
            non_repo_observed.is_empty(),
            "non-repo directory must fail closed (Unknown) and observe nothing, got {non_repo_observed:?}"
        );
    }

    /// A write+execute-only (`0300`) owner directory does not allow `read_dir`
    /// listing, but still permits removing the known deterministic staging path
    /// and installing the mirror clone.
    #[cfg(unix)]
    #[sqlx::test]
    async fn process_batch_installs_first_sync_in_non_listable_owner_dir(pool: PgPool) {
        use std::os::unix::fs::PermissionsExt;
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        let owner_dir = repos_dir.join("z6Mkfoo");
        std::fs::create_dir_all(&owner_dir).unwrap();

        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        let stale = sync_staging_path(&owner_dir, "hello", did);
        std::fs::create_dir_all(&stale).unwrap();
        std::fs::write(stale.join("partial"), b"stale\n").unwrap();

        // Make owner_dir write+execute only (non-listable).
        std::fs::set_permissions(&owner_dir, std::fs::Permissions::from_mode(0o300)).unwrap();
        assert!(
            std::fs::read_dir(&owner_dir).is_err(),
            "owner_dir must be non-listable for this test to prove the 0300 path"
        );

        run_batch(&state, &repos_dir).await;

        std::fs::set_permissions(&owner_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");
        assert!(owner_dir.join("hello.git").is_dir());
        assert!(!stale.exists());
    }

    /// A legacy staging entry that cannot be removed must not block a first
    /// sync once the deterministic staging path is clear: the clone never
    /// writes there, so the legacy sweep is best-effort.
    #[cfg(unix)]
    #[sqlx::test]
    async fn process_batch_installs_first_sync_past_an_unremovable_legacy_staging_entry(
        pool: PgPool,
    ) {
        use std::os::unix::fs::PermissionsExt;
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        let owner_dir = repos_dir.join("z6Mkfoo");
        std::fs::create_dir_all(&owner_dir).unwrap();

        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        enqueue(&state.db, "z6Mkfoo/hello", did).await;

        // `remove_dir_all` fails on the file inside a read+execute-only child.
        let legacy = owner_dir.join(".hello.sync-legacy.git");
        let locked = legacy.join("objects");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(locked.join("pack"), b"stale\n").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::create_dir(locked.join("probe")).is_ok() {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            panic!("this test needs a user the mode bits actually restrict; run it unprivileged");
        }

        run_batch(&state, &repos_dir).await;

        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(sync_status(&pool, "z6Mkfoo/hello").await, "done");
        assert!(owner_dir.join("hello.git").is_dir());
        assert!(!sync_staging_path(&owner_dir, "hello", did).exists());
        assert!(
            legacy.exists(),
            "the unremovable legacy entry is left in place"
        );
    }

    /// Crash-stale staging directories for any row in a multi-row first-sync
    /// group — including non-lead row UUIDs and previous target-hashed staging
    /// directories — must be cleaned on retry while leaving sibling repos'
    /// staging directories untouched.
    #[sqlx::test]
    async fn process_batch_cleans_all_crash_stale_staging_for_coalesced_first_sync(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();
        let (_remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;

        // Enqueue multiple rows for the same first-sync target.
        for i in 0..3 {
            state
                .db
                .enqueue_sync(
                    "z6Mkfoo/hello",
                    did,
                    &format!("refs/heads/b{i}"),
                    &"1".repeat(40),
                    None,
                    None,
                )
                .await
                .unwrap();
        }
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT id FROM sync_queue WHERE repo = 'z6Mkfoo/hello'")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(ids.len(), 3);

        let owner_dir = repos_dir.join("z6Mkfoo");
        std::fs::create_dir_all(&owner_dir).unwrap();
        // Plant stale staging dirs for every row ID AND the target-derived path.
        let mut stale_paths: Vec<PathBuf> = ids
            .iter()
            .map(|id| owner_dir.join(format!(".hello.sync-{id}.git")))
            .collect();
        stale_paths.push(sync_staging_path(&owner_dir, "hello", did));
        for stale in &stale_paths {
            std::fs::create_dir_all(stale).unwrap();
            std::fs::write(stale.join("partial"), b"stale\n").unwrap();
        }
        // Sibling repo staging dir (and a repo whose name begins with `hello.sync-`)
        // must survive untouched.
        let sibling_stale = owner_dir.join(".other.sync-keep.git");
        let dotted_sibling_stale = owner_dir.join(".hello.sync-sub.sync-keep.git");
        for keep in [&sibling_stale, &dotted_sibling_stale] {
            std::fs::create_dir_all(keep).unwrap();
            std::fs::write(keep.join("keep"), b"ok\n").unwrap();
        }

        run_batch(&state, &repos_dir).await;

        let done: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sync_queue WHERE repo = 'z6Mkfoo/hello' AND status = 'done'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(done, 3);
        assert!(owner_dir.join("hello.git").is_dir());
        for stale in &stale_paths {
            assert!(
                !stale.exists(),
                "stale staging path {} must be removed on retry",
                stale.display()
            );
        }
        assert!(sibling_stale.is_dir(), "sibling staging dir must remain");
        assert!(
            dotted_sibling_stale.is_dir(),
            "staging dir for sibling repo containing `.sync-` must remain"
        );
    }

    /// A transient `list_peers()` database error must defer all dequeued rows
    /// (leaving them `pending` with `attempted_at` stamped) rather than
    /// permanently failing up to 10 repositories' backlogs.
    #[sqlx::test]
    async fn process_batch_defers_rows_when_list_peers_fails(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let did = "did:key:z6MkOrigin";
        for i in 0..3 {
            state
                .db
                .enqueue_sync(
                    "z6Mkfoo/hello",
                    did,
                    &format!("refs/heads/b{i}"),
                    &"1".repeat(40),
                    None,
                    None,
                )
                .await
                .unwrap();
        }

        // Simulate a transient DB failure on `list_peers()`.
        sqlx::query("ALTER TABLE peers RENAME TO peers_stashed")
            .execute(&pool)
            .await
            .unwrap();
        run_batch(&state, &repos_dir).await;
        sqlx::query("ALTER TABLE peers_stashed RENAME TO peers")
            .execute(&pool)
            .await
            .unwrap();

        let pending_stamped: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sync_queue WHERE repo = 'z6Mkfoo/hello' AND status = 'pending' AND attempted_at IS NOT NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            pending_stamped, 3,
            "list_peers failure must defer stamped rows rather than failing them permanently"
        );
    }

    /// Mixed legacy (`did:key:<id>/<repo>`) and bare (`<id>/<repo>`) owner
    /// spellings for the same canonical repository and origin in one batch
    /// must merge into a single `CoalescedSyncGroup`, run one Git transfer,
    /// and settle both spellings' rows together.
    #[sqlx::test]
    async fn process_batch_coalesces_mixed_owner_spellings_into_one_group(pool: PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let home = TempDir::new().unwrap();
        let repos_dir = home.path().join("repos");
        std::fs::create_dir_all(&repos_dir).unwrap();

        let (remote, peer_url) = rooted_remote(&["z6Mkfoo/hello"]);
        let origin = remote.path().join("origin");
        let bare = remote
            .path()
            .join("r1")
            .join("r2")
            .join("root")
            .join("z6Mkfoo")
            .join("hello");
        let main_ref = head_symbolic_ref(&bare);
        let main_tip = rev_parse(&bare, "HEAD");
        g(&["checkout", "-qb", "mixed"], &origin);
        std::fs::write(origin.join("mixed.txt"), b"mixed\n").unwrap();
        g(&["add", "."], &origin);
        g(&["commit", "-qm", "mixed branch"], &origin);
        let mixed_tip = rev_parse(&origin, "HEAD");
        g(
            &["push", "-q", bare.to_str().unwrap(), "refs/heads/mixed"],
            &origin,
        );

        let did = "did:key:z6MkOrigin";
        seed_local_peer(&pool, did, &peer_url).await;
        // Seed a legacy unnormalized `did:key:<id>/<repo>` row directly in SQL
        // (bypassing `enqueue_sync`'s write-time normalization) alongside a
        // canonical `<id>/<repo>` row so `dequeue_pending_sync_targets` hands
        // `process_batch` two distinct `PendingSyncTarget` spellings for one
        // canonical repository.
        sqlx::query(
            "INSERT INTO sync_queue (id, repo, node_did, ref_name, new_sha, cid, status, enqueued_at)
             VALUES ($1, 'did:key:z6Mkfoo/hello', $2, $3, $4, NULL, 'pending', $5)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(did)
        .bind(&main_ref)
        .bind(&main_tip)
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(&pool)
        .await
        .unwrap();
        state
            .db
            .enqueue_sync(
                "z6Mkfoo/hello",
                did,
                "refs/heads/mixed",
                &mixed_tip,
                None,
                None,
            )
            .await
            .unwrap();
        let distinct_spellings: i64 = sqlx::query_scalar(
            "SELECT COUNT(DISTINCT repo) FROM sync_queue WHERE status = 'pending'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            distinct_spellings, 2,
            "precondition: sync_queue must contain both legacy and canonical repo spellings"
        );

        let git_dir = TempDir::new().unwrap();
        let bin = git_dir.path().join("counting-git");
        let record = git_dir.path().join("record");
        write_fake_git(
            &bin,
            &format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\nexec git \"$@\"\n",
                record.display()
            ),
        );

        run_batch_with(
            &state,
            &repos_dir,
            &reqwest::Client::new(),
            &GitSource::UnhardenedWithGit(bin.to_str().unwrap().to_string()),
        )
        .await;

        let log = std::fs::read_to_string(&record).unwrap_or_default();
        let transfer_count = log
            .lines()
            .filter(|l| {
                l.split_whitespace()
                    .any(|tok| tok == "clone" || tok == "fetch")
            })
            .count();
        assert_eq!(
            transfer_count, 1,
            "mixed owner spellings for the same canonical repo must coalesce to one git transfer:\n{log}"
        );
        let done: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sync_queue WHERE repo IN ('did:key:z6Mkfoo/hello', 'z6Mkfoo/hello') AND status = 'done'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(done, 2, "both owner-spelling rows must settle as done");
        let mirror = repos_dir.join("z6Mkfoo").join("hello.git");
        assert_eq!(rev_parse(&mirror, &main_ref), main_tip);
        assert_eq!(rev_parse(&mirror, "refs/heads/mixed"), mixed_tip);
    }
}
