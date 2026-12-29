//! Peer discovery API.
//!
//! Nodes announce themselves to each other and maintain a local peer list.
//! This is the bootstrap layer before full Kademlia DHT in v0.3.
//!
//! Routes:
//!   GET  /api/v1/peers                 — list known peers
//!   POST /api/v1/peers/announce        — announce yourself (signed)
//!   GET  /api/v1/peers/{did}/ping      — check if a peer is reachable
//!   POST /api/v1/sync/notify           — receive push notification from a peer node
//!   POST /api/v1/sync/trigger          — queue syncs of the repos reachable peers list

use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::Json;
use futures::stream::{self, StreamExt};
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use twigpine_core::did::Did;

use crate::api::repos::{
    fetch_peer_repo_page, PeerPageError, MAX_FEDERATED_PEERS, MAX_FEDERATED_PEER_REPOS,
};
use crate::auth::AuthenticatedDid;
use crate::db::{PeerRecord, PeerWriteAuthority, PeerWriteDenied};
use crate::error::{AppError, Result};
use crate::state::AppState;

/// Map an `upsert_peer` failure onto its response class.
///
/// The boundary's denials arrive inside an anyhow chain, so they are downcast
/// back out the way `From<anyhow::Error> for AppError` already recovers sqlx
/// errors. Without this a refusal renders as a 500, which is the mis-rendered
/// denial this gate exists to avoid. An authority refusal is 403; naming a DID
/// method that can never authenticate, or a DID whose verifying key cannot be
/// resolved, is a fact about the input's form, so both are the 400 validation
/// class, and the unresolvable one carries its own code so it reads the same to
/// a client as the auth middleware's answer for an unresolvable keyid. The match
/// stays exhaustive with no wildcard: the compile error a new denial causes here
/// is what finds every mapping site.
fn peer_write_error(err: anyhow::Error) -> AppError {
    match err.downcast::<PeerWriteDenied>() {
        Ok(denied) => match &denied {
            PeerWriteDenied::UnsupportedDidMethod { .. } => {
                AppError::BadRequest(denied.to_string())
            }
            PeerWriteDenied::UnresolvableDid { .. } => {
                AppError::UnresolvableDid(denied.to_string())
            }
            PeerWriteDenied::UnprovenRepoint { .. } | PeerWriteDenied::ProofDidMismatch { .. } => {
                AppError::Forbidden(denied.to_string())
            }
        },
        Err(other) => AppError::from(other),
    }
}

#[derive(Debug, Deserialize)]
pub struct AnnounceRequest {
    /// The DID of the announcing node
    pub did: String,
    /// The HTTP URL where this node is reachable
    pub http_url: String,
    /// Optional: repos this node is hosting (DID list for federation hints)
    #[serde(default)]
    #[allow(dead_code)]
    pub repo_count: u32,
}

#[derive(Debug, Serialize)]
pub struct PeerResponse {
    pub did: String,
    pub http_url: String,
    pub last_seen: Option<String>,
    pub reachable: bool,
}

pub(crate) const PUBLIC_HTTP_URL_REQUIREMENT: &str = "must be a public http(s) URL (no loopback, private, multicast, reserved, or IANA special-purpose IP literals, and no localhost, .localhost, .internal, or .local hosts)";

/// Extract an IPv4 address embedded in an IPv6 literal across the transition
/// formats that carry one: IPv4-mapped (`::ffff:a.b.c.d`), IPv4-compatible
/// (`::a.b.c.d`), 6to4 (`2002:WWXX:YYZZ::/16`), and the NAT64 well-known prefix
/// (`64:ff9b::/96`). Returns `None` for native IPv6. Callers fold the result
/// back through the v4 range checks so loopback/private addresses smuggled in
/// via any of these encodings are rejected, not just the mapped/compatible pair.
///
/// INCOMPLETE-NAT64 CONTRACT: non-well-known NAT64 prefixes (e.g. the RFC 8215
/// local-use `64:ff9b:1::/48`) are deliberately **not** decoded here — their v4
/// sits at a prefix-length-dependent offset (RFC 6052 §2.2) — so they return
/// `None`. Any caller that needs them blocked must reject the wider
/// `64:ff9b::/32` itself; `is_public_http_url` does this in its native-v6 arm.
pub(crate) fn embedded_ipv4(v6: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
        return Some(v4);
    }
    let s = v6.segments();
    // 6to4 (2002::/16) embeds W.X.Y.Z in the next two segments.
    if s[0] == 0x2002 {
        let [a, b] = s[1].to_be_bytes();
        let [c, d] = s[2].to_be_bytes();
        return Some(std::net::Ipv4Addr::new(a, b, c, d));
    }
    // NAT64 well-known prefix (64:ff9b::/96) embeds the IPv4 in the low 32 bits.
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        let [a, b] = s[6].to_be_bytes();
        let [c, d] = s[7].to_be_bytes();
        return Some(std::net::Ipv4Addr::new(a, b, c, d));
    }
    None
}

/// Whether an IP literal is outside the local/private ranges that an
/// attacker-controlled outbound URL must never reach. Kept separate from URL
/// parsing so callers that resolve a DNS name themselves can apply the same
/// classification to every answer and then pin the approved addresses.
pub(crate) fn is_public_ip(ip: std::net::IpAddr) -> bool {
    // Reject loopback/unspecified on the literal as given — catches `::1` and
    // `::` before the IPv4-folding below (`::1`.to_ipv4() would otherwise map
    // to a non-loopback `0.0.0.1`).
    if ip.is_loopback() || ip.is_unspecified() {
        return false;
    }
    // Fold any IPv6 literal that embeds an IPv4 address (mapped, compatible,
    // 6to4, NAT64) down to that IPv4 so the v4 range checks catch
    // loopback/private addresses smuggled in via an IPv6 encoding, then
    // re-check loopback/unspecified.
    let ip = match ip {
        std::net::IpAddr::V6(v6) => embedded_ipv4(v6).map(std::net::IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    if ip.is_loopback() || ip.is_unspecified() {
        return false;
    }
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            // RFC1918 private, link-local, CGNAT (100.64.0.0/10), or the
            // RFC1122 "this host" block 0.0.0.0/8 (never a valid destination;
            // 0.0.0.0 itself is already caught by the is_unspecified check).
            if v4.is_private()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || o[0] == 0
            {
                return false;
            }
        }
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            // fc00::/7 (unique-local), fe80::/10 (link-local), or fec0::/10
            // (site-local, deprecated by RFC 3879; the link-local mask does
            // not cover it).
            if (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xffc0) == 0xfec0 {
                return false;
            }
            // Any NAT64 address (64:ff9b::/32) that is not the cleanly
            // decodable well-known /96 — e.g. the RFC 8215 local-use
            // 64:ff9b:1::/48 — carries a translated target whose embedded v4
            // sits at a prefix-length-dependent offset (RFC 6052 §2.2).
            // Rather than risk a wrong decode across every prefix length we
            // reject the whole NAT64 space here. The well-known /96 was already
            // folded to its v4 above and never reaches this arm.
            if s[0] == 0x0064 && s[1] == 0xff9b {
                return false;
            }
        }
    }
    true
}

/// Mirror-upstream variant of [`is_public_ip`]: in addition to the shared
/// peer classification, rejects IANA special-purpose ranges that are
/// non-global, locally meaningful, or unsafe as owner-controlled outbound
/// fetch endpoints. For IP-literal upstreams, configure-time URL validation
/// and the fetch-time egress policy share this classifier, so a stored
/// literal can never fail the worker it is scheduled for. Hostname upstreams
/// are only shape-checked at configure time: each fetch resolves DNS and
/// applies this classifier to the answers, so a hostname whose answers turn
/// non-public still fails at fetch time.
pub(crate) fn mirror_upstream_ip_permitted(ip: std::net::IpAddr) -> bool {
    if !is_public_ip(ip) {
        return false;
    }
    let classified = match ip {
        std::net::IpAddr::V6(v6) => embedded_ipv4(v6).map(std::net::IpAddr::V4).unwrap_or(ip),
        _ => ip,
    };
    match classified {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            // IANA special-purpose ranges that are not globally reachable but
            // may be routed inside labs, clouds, or operator networks. They are
            // unsuitable for an owner-controlled outbound fetch even though
            // `Ipv4Addr::is_private` does not classify them as RFC1918.
            !(a >= 224
                || (a == 192 && b == 0 && c == 0)
                || (a == 192 && b == 0 && c == 2)
                || (a == 192 && b == 88 && c == 99)
                || (a == 198 && matches!(b, 18 | 19))
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113))
        }
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            // IANA special-purpose ranges that are non-global, locally
            // meaningful, or unsafe to treat as ordinary forge endpoints.
            // Reject the complete IETF protocol-assignment /23 rather than
            // trying to maintain its narrow globally reachable exceptions;
            // a public forge has no reason to depend on those anycast ranges.
            !(v6.is_multicast()
                || (s[0] & 0xffc0) == 0xfec0
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 1)
                || (s[0] == 0x2001 && (s[1] & 0xfe00) == 0)
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x3fff && (s[1] & 0xf000) == 0)
                || s[0] == 0x5f00)
        }
    }
}

/// Whether a peer `http_url` is a public http(s) endpoint safe to register.
/// Rejects non-http(s) schemes, loopback/unspecified/private/link-local IPs,
/// multicast, reserved and IANA special-purpose IP literals (the same set the
/// outbound DNS policy refuses),
/// and `localhost` / `.localhost` / `.local` / `.internal` hostnames. Used at
/// announce time and by the boot-time prune of already-poisoned rows.
pub fn is_public_http_url(raw: &str) -> bool {
    let url = match reqwest::Url::parse(raw) {
        Ok(u) => u,
        Err(_) => return false,
    };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    let mut host = match url.host_str() {
        Some(h) => h.to_ascii_lowercase(),
        None => return false,
    };
    // Drop trailing dots (FQDN root): `localhost.` resolves the same as
    // `localhost`, so normalize before the suffix/equality checks below.
    // Strip to fixation rather than once, or `localhost..` reduces to
    // `localhost.` and matches neither the equality nor the suffix check.
    host.truncate(host.trim_end_matches('.').len());
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return false;
    }
    // host_str() keeps brackets on IPv6 literals (e.g. "[::1]"); strip them
    // before parsing as an IP.
    let ip_candidate = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = ip_candidate.parse::<std::net::IpAddr>() {
        // IP literals share the classifier the outbound DNS policy applies to
        // every resolved answer, so a literal accepted here is never one the
        // node's own egress policy would refuse; hostname-only rules stay
        // local to this function.
        return mirror_upstream_ip_permitted(ip);
    } else if !host.contains('.') {
        // A name with no dot at all. The `.local` / `.internal` rules above are
        // suffix checks, so a single label slips both, and the resolver decides
        // what it means by appending a search domain we cannot see from here.
        // Only reachable when the host did not parse as an IP literal, which is
        // what keeps bracketed IPv6 (also dotless) on the accepting path.
        return false;
    }
    true
}

/// GET /api/v1/peers
pub async fn list_peers(State(state): State<AppState>) -> Result<Json<serde_json::Value>> {
    let peers = state.db.list_peers().await?;
    let resp: Vec<PeerResponse> = peers
        .into_iter()
        .map(|p| PeerResponse {
            did: p.did,
            http_url: p.http_url,
            last_seen: p.last_seen,
            reachable: p.last_ping_ok,
        })
        .collect();
    Ok(Json(
        serde_json::json!({ "peers": resp, "count": resp.len() }),
    ))
}

/// POST /api/v1/peers/announce (auth required)
///
/// A peer announces itself so this node can add it to its peer list.
/// The Authorization header's DID must match the `did` in the body.
pub async fn announce(
    State(state): State<AppState>,
    auth: Option<Extension<AuthenticatedDid>>,
    Json(req): Json<AnnounceRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>)> {
    let announced_did: Did = req
        .did
        .parse()
        .map_err(|e: twigpine_core::Error| AppError::BadRequest(e.to_string()))?;
    // The extension's DID is cryptographically derived, never body-supplied:
    // auth/mod.rs resolves the verifying key FROM the keyid DID itself, so what
    // is carried through to the upsert boundary below is a proof, not a claim.
    let proven_did: Option<String> = if let Some(Extension(auth)) = auth {
        // 403, not 400: this caller proved control of some DID and spent that
        // proof on a different DID's row, which is a refusal of authority over
        // the targeted row: the same denial as an unsigned repoint, and two
        // callers denied for the same reason must not get different response
        // classes. The 400 class stays for input-form failures: a malformed
        // DID, a non-public URL, a self-announce, and a DID method that can
        // never authenticate.
        if auth.0 != announced_did.to_string() {
            return Err(AppError::Forbidden(
                "Signature keyid must match announced DID".into(),
            ));
        }
        Some(auth.0)
    } else {
        tracing::warn!(
            did = %announced_did,
            "accepted unsigned peer announce; set TWIGPINE_REQUIRE_SIGNED_PEER_WRITES=true after all peers upgrade"
        );
        None
    };

    // Validate the URL is a public http(s) endpoint. The announce route is
    // reachable unauthenticated (until all peers sign), so without this an
    // attacker can register loopback/private "peers" (localhost:5432, etc.)
    // and turn our outbound sync-notify fan-out into an SSRF probe — and bury
    // the real peers under junk so node-origin repos stop replicating.
    if !is_public_http_url(&req.http_url) {
        return Err(AppError::BadRequest(format!(
            "http_url {PUBLIC_HTTP_URL_REQUIREMENT}"
        )));
    }

    // Reject self-announcements: a peer row whose http_url is our own public
    // URL makes the HTTP-notify path fan out to ourselves. Seen in prod when
    // misconfigured dev nodes announce with their upstream's URL.
    // prune_self_peers clears stale rows at boot; this stops new ones.
    if let Some(self_url) = state.config.public_url.as_deref() {
        if req.http_url.trim_end_matches('/') == self_url.trim_end_matches('/') {
            return Err(AppError::BadRequest(
                "http_url is this node's own public URL; refusing to register self as peer".into(),
            ));
        }
    }
    if announced_did.to_string() == state.node_did.to_string() {
        return Err(AppError::BadRequest(
            "did is this node's own DID; refusing to register self as peer".into(),
        ));
    }

    // The authority declaration, not a re-statement of the check above: the
    // boundary carries the proven DID and re-checks it against the row itself,
    // so the keyid comparison above is an early rejection rather than the only
    // gate. The other writer (the bootstrap announce-back in main.rs) never
    // reaches this handler at all.
    let authority = match proven_did.as_deref() {
        Some(did) => PeerWriteAuthority::Proven(did),
        None => PeerWriteAuthority::Unproven,
    };
    state
        .db
        .upsert_peer(&req.did, &req.http_url, authority)
        .await
        .map_err(peer_write_error)?;

    tracing::info!(did = %req.did, url = %req.http_url, "peer announced");

    // Return our own info so the peer can add us back
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "accepted",
            "node_did": state.node_did.to_string(),
            "node_url": state.config.public_url.as_deref().unwrap_or(""),
            "peer_count": state.db.list_peers().await.map(|p| p.len()).unwrap_or(0),
            "message": "added to peer list",
        })),
    ))
}

const SYNC_TRIGGER_PEER_CONCURRENCY: usize = 8;
const SYNC_TRIGGER_PAGE_TIMEOUT: Duration = Duration::from_secs(5);
const SYNC_TRIGGER_PEER_TIMEOUT: Duration = Duration::from_secs(12);
/// Under the CLI's 30s request timeout, so the caller still gets the counts.
const SYNC_TRIGGER_DEADLINE: Duration = Duration::from_secs(25);
const SYNC_TRIGGER_MAX_PAGES: usize =
    crate::db::MAX_TRIGGER_PENDING_PER_PEER as usize / MAX_FEDERATED_PEER_REPOS;
/// Pages plus the re-reads `queue_peer_repos` makes around oversized rows.
/// Isolating one such row takes at most 16.
const SYNC_TRIGGER_MAX_REQUESTS: usize = SYNC_TRIGGER_MAX_PAGES + 16;

/// Counters shared by the concurrent per-peer pulls. They live outside the pulls
/// so work finished before a timeout is still reported.
#[derive(Default)]
struct SyncTriggerTally {
    peers_reached: AtomicU64,
    /// Rows this call queued. A lower bound when a deadline drops a page whose
    /// COMMIT already reached the server: the rows are durable, but the count
    /// is lost with the cancelled future.
    enqueued: AtomicU64,
    truncated: AtomicBool,
}

/// POST /api/v1/sync/trigger
///
/// Queue a sync of the repos listed by each reachable peer. This is the HTTP
/// fallback when Gossipsub p2p is not yet connected.
///
/// The peers choose what they return and identities are free to create, so every
/// dimension is bounded: peers contacted, requests, bytes and time per peer,
/// total time, and the pending backlog (`Db::enqueue_trigger_syncs`).
/// `truncated` in the response means something was left out. Which peers and
/// pages fall inside the bounds is chosen at random on each call, so repeating
/// the call reaches the rest as the worker drains the queue. A repo whose own
/// row is over the byte bound is never reached.
pub async fn trigger_sync(State(state): State<AppState>) -> Result<Json<serde_json::Value>> {
    Ok(Json(
        trigger_sync_within(&state, SYNC_TRIGGER_DEADLINE).await?,
    ))
}

/// `trigger_sync`'s body with the total budget as a parameter, so a test can
/// hold the preparation past a short deadline.
async fn trigger_sync_within(state: &AppState, budget: Duration) -> Result<serde_json::Value> {
    let deadline = tokio::time::Instant::now() + budget;
    let tally = SyncTriggerTally::default();
    // Preparation shares the response deadline. Retiring stale rows is an
    // UPDATE that can wait on another transaction's row lock, and it must not
    // spend the caller's whole timeout before a single peer is contacted.
    let prepare = async {
        let retired = state.db.retire_stale_trigger_syncs().await?;
        if retired > 0 {
            tracing::info!(retired, "trigger_sync: gave up on stale sync items");
        }
        peers_to_contact(state, &tally).await
    };
    let peers = match tokio::time::timeout_at(deadline, prepare).await {
        Ok(peers) => peers?,
        Err(_) => {
            tracing::warn!("trigger_sync: queue preparation timed out");
            tally.truncated.store(true, Ordering::Relaxed);
            Vec::new()
        }
    };
    pull_from_peers(
        state,
        &peers,
        &tally,
        deadline.saturating_duration_since(tokio::time::Instant::now()),
    )
    .await;

    Ok(serde_json::json!({
        "status": "ok",
        "peers_reached": tally.peers_reached.load(Ordering::Relaxed),
        "repos_enqueued": tally.enqueued.load(Ordering::Relaxed),
        "truncated": tally.truncated.load(Ordering::Relaxed),
        "message": "sync items enqueued — worker will process within 30s"
    }))
}

async fn peers_to_contact(state: &AppState, tally: &SyncTriggerTally) -> Result<Vec<PeerRecord>> {
    let mut peers = state
        .db
        .sample_reachable_peers(MAX_FEDERATED_PEERS as i64 + 1)
        .await?;
    if peers.len() > MAX_FEDERATED_PEERS {
        peers.truncate(MAX_FEDERATED_PEERS);
        tally.truncated.store(true, Ordering::Relaxed);
    }
    Ok(peers)
}

async fn pull_from_peers(
    state: &AppState,
    peers: &[PeerRecord],
    tally: &SyncTriggerTally,
    deadline: Duration,
) {
    let pulls =
        stream::iter(peers).for_each_concurrent(SYNC_TRIGGER_PEER_CONCURRENCY, |peer| async move {
            let pull = queue_peer_repos(state, peer, tally);
            if tokio::time::timeout(SYNC_TRIGGER_PEER_TIMEOUT, pull)
                .await
                .is_err()
            {
                tracing::warn!(peer = %peer.did, "trigger_sync: peer timed out");
                tally.truncated.store(true, Ordering::Relaxed);
            }
        });
    if tokio::time::timeout(deadline, pulls).await.is_err() {
        tracing::warn!("trigger_sync: deadline exceeded");
        tally.truncated.store(true, Ordering::Relaxed);
    }
}

/// Queue the pages after the first one, at random when the peer lists more than
/// the request budget allows. `from` is the first offset the caller has not
/// queued yet and `already` counts the page ranges queued so far. Returns true
/// when pages were left out.
fn schedule_remaining_pages(
    ranges: &mut VecDeque<(usize, usize)>,
    total: u64,
    from: usize,
    already: usize,
) -> bool {
    // The claim is the peer's own, so clamp it before building a list.
    let claimed = total.min(1_000_000) as usize;
    let mut rest: Vec<usize> = (from..claimed).step_by(MAX_FEDERATED_PEER_REPOS).collect();
    let mut truncated = false;
    let budget = SYNC_TRIGGER_MAX_PAGES.saturating_sub(already);
    if !rest.is_empty() && already + rest.len() > SYNC_TRIGGER_MAX_PAGES {
        rest.shuffle(&mut rand::thread_rng());
        rest.truncate(budget);
        truncated = true;
    }
    ranges.extend(rest.into_iter().map(|o| (o, MAX_FEDERATED_PEER_REPOS)));
    truncated
}

/// Read one peer's repo list, queueing each page as it arrives.
///
/// The first page says how many repos there are. If they need more pages than
/// `SYNC_TRIGGER_MAX_PAGES`, the rest are picked at random. A peer that sends a
/// full page without a total is walked to the next offset, so a repeat call does
/// not replay the same first page.
async fn queue_peer_repos(state: &AppState, peer: &PeerRecord, tally: &SyncTriggerTally) {
    let base = peer.http_url.trim_end_matches('/');
    let truncate = || tally.truncated.store(true, Ordering::Relaxed);
    let mut ranges = VecDeque::from([(0, MAX_FEDERATED_PEER_REPOS)]);
    let mut total = None;
    let mut rest_scheduled = false;
    // The end of the contiguous offsets queued so far, and the number of page
    // ranges (not split halves) queued. Together they bound the walk a peer
    // without a total gets.
    let mut next_offset = MAX_FEDERATED_PEER_REPOS;
    let mut pages = 1usize;
    let mut reached = false;
    for _ in 0..SYNC_TRIGGER_MAX_REQUESTS {
        let Some((offset, limit)) = ranges.pop_front() else {
            return;
        };
        let url = format!("{base}/api/v1/repos?limit={limit}&offset={offset}");
        let fetch = fetch_peer_repo_page(&state.http_client, &url);
        let page = match tokio::time::timeout(SYNC_TRIGGER_PAGE_TIMEOUT, fetch).await {
            Ok(Ok(page)) => page,
            // One repo with a huge description can push a page over the byte cap.
            // Halve the range until only that repo is left out. The halves go to
            // the back, so they never use up the requests of the other pages.
            Ok(Err(PeerPageError::TooLarge { total: seen })) => {
                if total.is_none() {
                    total = seen;
                }
                // The page was unreadable, but its header still said how long
                // the list is. Schedule the rest now, or a first stretch of
                // oversized repos eats every request and later pages are never
                // asked for, on this call or any repeat of it.
                if !rest_scheduled {
                    if let Some(total) = total {
                        rest_scheduled = true;
                        let queued = ranges.len();
                        if schedule_remaining_pages(&mut ranges, total, next_offset, pages) {
                            truncate();
                        }
                        pages += ranges.len() - queued;
                    }
                }
                if limit == 1 {
                    tracing::warn!(peer = %peer.did, offset, "trigger_sync: skipped oversized repo");
                    truncate();
                } else {
                    let half = limit / 2;
                    ranges.push_back((offset, half));
                    ranges.push_back((offset + half, limit - half));
                }
                continue;
            }
            Ok(Err(PeerPageError::Failed)) | Err(_) => {
                tracing::warn!(peer = %peer.did, offset, "trigger_sync: peer fetch failed");
                truncate();
                return;
            }
        };
        if !reached {
            reached = true;
            tally.peers_reached.fetch_add(1, Ordering::Relaxed);
        }
        if total.is_none() {
            total = page.total;
        }
        if !rest_scheduled {
            if let Some(total) = total {
                rest_scheduled = true;
                let queued = ranges.len();
                if schedule_remaining_pages(&mut ranges, total, next_offset, pages) {
                    truncate();
                }
                pages += ranges.len() - queued;
            }
        }
        if page.row_overflow {
            // The peer sent more rows than the reader keeps, so something was
            // left out even when the total says the page is complete.
            truncate();
        }
        // No total to plan from, but a full page says there may be more. Walk
        // on to the next offset within the page budget instead of letting
        // every repeat call replay the first page.
        let mut walked = false;
        if total.is_none()
            && (page.repos.len() == limit || page.row_overflow)
            && pages < SYNC_TRIGGER_MAX_PAGES
        {
            ranges.push_back((next_offset, limit));
            next_offset += limit;
            pages += 1;
            walked = true;
        }
        // A page shorter than the total implies, or a full one with no total to
        // compare against, means there are repos this call will not see.
        let complete = match total {
            Some(total) => {
                let expected = total.saturating_sub(offset as u64).min(limit as u64);
                page.repos.len() as u64 >= expected
            }
            None => page.repos.len() < limit,
        };
        if !complete && !walked {
            truncate();
        }

        let slugs: Vec<String> = page
            .repos
            .iter()
            .filter_map(|repo| {
                let owner = repo.get("owner_did")?.as_str()?;
                let name = repo.get("name")?.as_str()?;
                Some(format!("{}/{name}", crate::db::normalize_owner_key(owner)))
            })
            .collect();
        match state.db.enqueue_trigger_syncs(&peer.did, &slugs).await {
            Ok(outcome) => {
                tally
                    .enqueued
                    .fetch_add(outcome.enqueued, Ordering::Relaxed);
                if outcome.omitted > 0 {
                    tracing::warn!(peer = %peer.did, "trigger_sync: sync backlog is full");
                    truncate();
                    return;
                }
            }
            Err(err) => {
                tracing::warn!(peer = %peer.did, %err, "trigger_sync: enqueue failed");
                truncate();
                return;
            }
        }
    }
    if !ranges.is_empty() {
        tracing::warn!(peer = %peer.did, "trigger_sync: request limit reached");
        truncate();
    }
}

/// POST /api/v1/sync/notify
///
/// Receive a targeted push notification from a peer node. The peer calls this
/// after a successful push so we can immediately enqueue just that repo for sync
/// rather than waiting for the 30s polling cycle or a manual trigger. Only a
/// request signed by `node_did` queues anything; an unsigned one is ignored.
#[derive(Debug, Deserialize)]
pub struct NotifyRequest {
    pub repo: String,
    pub ref_name: String,
    pub new_sha: String,
    pub node_did: String,
    // Optional fields — older senders only included the four above. New
    // senders include these so received_ref_updates has full provenance
    // even when the libp2p mesh isn't delivering and the HTTP fallback
    // is the only path that fired.
    #[serde(default)]
    pub pusher_did: Option<String>,
    #[serde(default)]
    pub old_sha: Option<String>,
    #[serde(default)]
    pub timestamp: Option<String>,
    /// The instant the origin push landed, for sync-lag measurement only —
    /// mirrors RefUpdateEvent::lag_origin on the gossip transport. `timestamp`
    /// stays publish semantics to match what gossip ingest stores on the feed
    /// row; when an older sender omits this field the enqueue falls back to
    /// `timestamp`, which was the pre-split approximation of land time.
    #[serde(default)]
    pub lag_origin: Option<String>,
    #[serde(default)]
    pub cert_id: Option<String>,
    /// Full owner DID — added in #144 for DID-aware feed gating.
    /// Optional for backward compat with older senders.
    #[serde(default)]
    pub owner_did: Option<String>,
}

pub async fn notify_sync(
    State(state): State<AppState>,
    auth: Option<Extension<AuthenticatedDid>>,
    Json(req): Json<NotifyRequest>,
) -> Result<Json<serde_json::Value>> {
    let unsigned = auth.is_none();
    if let Some(Extension(auth)) = auth {
        if auth.0 != req.node_did {
            return Err(AppError::BadRequest(
                "Signature keyid must match notification node_did".into(),
            ));
        }
    }

    // Validate every peer-supplied stored field, including the repo slug whose
    // traversal shape is the #272 guard, before the peer lookup and
    // before either write. The effective row values are what get validated:
    // omitted legacy provenance stays empty, while an omitted timestamp is the
    // server-stamped fallback the row will actually carry. An explicitly empty
    // optional string is malformed input, not legacy omission.
    for (field, value) in [
        ("pusher_did", req.pusher_did.as_deref()),
        ("old_sha", req.old_sha.as_deref()),
    ] {
        if matches!(value, Some("")) {
            return Err(AppError::BadRequest(format!(
                "{field} must not be empty when present"
            )));
        }
    }
    let now = chrono::Utc::now().to_rfc3339();
    let effective_timestamp = req.timestamp.as_deref().unwrap_or(now.as_str());
    let wire = crate::db::RefUpdateTransportFields {
        repo: &req.repo,
        node_did: &req.node_did,
        pusher_did: req.pusher_did.as_deref().unwrap_or(""),
        owner_did: req.owner_did.as_deref(),
        ref_name: &req.ref_name,
        old_sha: req.old_sha.as_deref().unwrap_or(""),
        new_sha: &req.new_sha,
        timestamp: effective_timestamp,
        cert_id: req.cert_id.as_deref(),
        lag_origin: req.lag_origin.as_deref(),
        cid: None,
    };
    if let Err(e) = crate::db::validate_ref_update_transport_fields(&wire) {
        return Err(AppError::BadRequest(e));
    }

    // Only accept notifications from known peers
    let peers = state.db.list_peers().await?;
    let known = peers.iter().any(|p| p.did == req.node_did);
    if !known {
        return Err(AppError::BadRequest(format!(
            "unknown peer DID: {}",
            req.node_did
        )));
    }

    // An unsigned notify does not prove `node_did` sent it, so it may not make
    // this node fetch from that peer or add to its push history. Still 200: a
    // sender too old to sign treats anything else as a failed delivery.
    if unsigned {
        tracing::warn!(
            did = %req.node_did,
            "ignored unsigned sync notify; the sender must upgrade to a build that signs it"
        );
        return Ok(Json(serde_json::json!({
            "status": "ok",
            "queued": false,
            "repo": req.repo,
        })));
    }

    state
        .db
        .enqueue_sync(
            &req.repo,
            &req.node_did,
            &req.ref_name,
            &req.new_sha,
            None,
            req.lag_origin.as_deref().or(req.timestamp.as_deref()),
        )
        .await?;

    // Mirror the gossipsub-receive handler: store the same record we'd get from
    // the libp2p path, so /api/v1/events/ref-updates reflects pushes that
    // arrive over either transport. An unsigned notify returned above, so only a
    // signed one reaches this write.
    // Use the same row id as gossip so repeated delivery of one event
    // stores a single row. The HTTP sender signs the request itself, not
    // a gossip event, so reconstruct the current gossip event form.
    let event = crate::ref_update_event::RefUpdateEvent {
        v: crate::ref_update_event::CURRENT_REF_UPDATE_VERSION,
        node_did: req.node_did.clone(),
        pusher_did: req.pusher_did.clone().unwrap_or_default(),
        repo: req.repo.clone(),
        owner_did: req.owner_did.clone(),
        ref_name: req.ref_name.clone(),
        old_sha: req.old_sha.clone().unwrap_or_default(),
        new_sha: req.new_sha.clone(),
        timestamp: effective_timestamp.to_string(),
        lag_origin: req.lag_origin.clone(),
        cert_id: req.cert_id.clone(),
        cid: None,
        sig: None,
    };
    let key = crate::ref_update_event::replay_key(&event).map_err(|e| {
        AppError::Internal(anyhow::anyhow!(
            "cannot derive replay key for ref-update event: {e}"
        ))
    })?;
    let update = crate::db::ReceivedRefUpdate {
        id: crate::ref_update_event::ref_update_id(&key),
        node_did: req.node_did.clone(),
        pusher_did: req.pusher_did.clone().unwrap_or_default(),
        repo: req.repo.clone(),
        owner_did: req.owner_did.clone(),
        ref_name: req.ref_name.clone(),
        old_sha: req.old_sha.clone().unwrap_or_default(),
        new_sha: req.new_sha.clone(),
        timestamp: effective_timestamp.to_string(),
        cert_id: req.cert_id.clone(),
        received_at: now,
        from_peer: format!("http:{}", req.node_did),
    };
    if let Err(e) = state.db.insert_ref_update(&update).await {
        tracing::warn!(err = %e, repo = %req.repo, "failed to insert ref-update from sync notify");
    }

    tracing::info!(
        repo = %req.repo,
        peer = %req.node_did,
        ref_name = %req.ref_name,
        "enqueued sync from peer notify"
    );

    Ok(Json(serde_json::json!({
        "status": "ok",
        "queued": true,
        "repo": req.repo,
    })))
}

/// GET /api/v1/peers/{did}/ping
///
/// Report the readiness the gossip loop last recorded for the peer. The route
/// sends no request to the peer and writes nothing.
pub async fn ping_peer(
    State(state): State<AppState>,
    Path(did): Path<String>,
) -> Result<Json<serde_json::Value>> {
    let peers = state.db.list_peers().await?;
    let peer = peers
        .into_iter()
        .find(|p| p.did == did)
        .ok_or_else(|| AppError::RepoNotFound(format!("peer {did} not found")))?;

    Ok(Json(serde_json::json!({
        "did": did,
        "http_url": peer.http_url,
        "reachable": peer.last_ping_ok,
    })))
}

/// The `x-twigpine-error` code a peer put on a rejection, if it sent one.
///
/// Kept verbatim: it is what separates a ledger rejection from a replay
/// rejection on the same-ish status, and it is what an operator greps for. A
/// peer behind a proxy that strips unknown `X-` headers returns `None`, which
/// is why every caller logs the status too rather than relying on this alone.
///
/// A peer that predates the rename sends the code under the header's old name
/// only, so that is read too. Missing it would turn that peer's "try again"
/// answers into permanent failures.
pub(crate) fn peer_error_code(headers: &reqwest::header::HeaderMap) -> Option<&str> {
    twigpine_core::legacy_headers::ERROR_READ_ORDER
        .iter()
        .find_map(|name| headers.get(*name))?
        .to_str()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::is_public_http_url;
    use super::peer_error_code;

    #[test]
    fn peer_error_code_reads_the_header_when_present() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-twigpine-error", "signature_ledger_full".parse().unwrap());
        assert_eq!(peer_error_code(&headers), Some("signature_ledger_full"));
    }

    #[test]
    fn peer_error_code_reads_the_old_header_name_from_an_older_peer() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-gitlawb-error", "signature_ledger_full".parse().unwrap());
        assert_eq!(peer_error_code(&headers), Some("signature_ledger_full"));

        // A peer that sends both: the current name is the one read.
        headers.insert("x-twigpine-error", "rate_limited".parse().unwrap());
        assert_eq!(peer_error_code(&headers), Some("rate_limited"));
    }

    #[test]
    fn peer_error_code_is_none_without_the_header() {
        assert_eq!(peer_error_code(&reqwest::header::HeaderMap::new()), None);
    }

    #[test]
    fn accepts_public_https_and_http() {
        assert!(is_public_http_url("https://node.twigpine.com"));
        assert!(is_public_http_url("https://manila.gitlawb.com/"));
        assert!(is_public_http_url("http://8.8.8.8:7545"));
    }

    #[test]
    fn rejects_loopback_private_and_internal() {
        for bad in [
            "http://localhost:7545",
            "http://node.localhost:7545",
            "http://127.0.0.1:5432/",
            "http://localhost:22/",
            "http://0.0.0.0:7545",
            // RFC1122 "this host" block 0.0.0.0/8 beyond 0.0.0.0 itself,
            // including the upper boundary (1.0.0.0 is public, tested below).
            "http://0.0.0.1:7545",
            "http://0.1.2.3/",
            "http://0.255.255.255/",
            "http://10.0.0.5:7545",
            "http://192.168.1.10/",
            "http://172.16.0.1:7545",
            "http://169.254.1.1/",
            "http://[::1]:7545",
            "http://twigpine-node.internal:7545",
            "http://my-node.local/",
            "ftp://node.twigpine.com",
            "not-a-url",
            "",
            // Trailing-dot FQDN of an internal host.
            "http://localhost./",
            // CGNAT (100.64.0.0/10).
            "http://100.64.0.1:7545",
            "http://100.127.255.255/",
            // IPv4-mapped / IPv4-compatible IPv6 smuggling private/loopback v4.
            "http://[::ffff:127.0.0.1]:7545",
            "http://[::ffff:10.0.0.1]/",
            "http://[::ffff:192.168.1.1]:7545",
            "http://[::127.0.0.1]/",
            // 6to4 (2002::/16) embedding loopback/private v4.
            "http://[2002:7f00:1::]:7545",
            "http://[2002:a00:1::]/",
            "http://[2002:c0a8:101::]/",
            // NAT64 well-known prefix (64:ff9b::/96) embedding loopback/private v4.
            "http://[64:ff9b::7f00:1]/",
            "http://[64:ff9b::a00:1]:7545",
            // NAT64 local-use prefix (64:ff9b:1::/48, RFC 8215) — rejected
            // outright rather than decoded, so the whole NAT64 space is closed.
            "http://[64:ff9b:1::7f00:1]/",
            "http://[64:ff9b:1::a00:1]:7545",
            "http://[64:ff9b:1:a00::]/",
            // Local-use NAT64 wrapping a *public* v4 (203.0.113.10) is still
            // rejected: the block is prefix-based, not payload-based.
            "http://[64:ff9b:1::cb00:710a]/",
        ] {
            assert!(!is_public_http_url(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn rejects_special_purpose_ipv4_and_v6_literals() {
        // Ranges the outbound DNS policy (`mirror_upstream_ip_permitted`)
        // refuses: a literal peer URL in one must be refused at announce time
        // too, or the node requests it directly with no resolver in the way.
        for bad in [
            "http://224.0.0.1/",
            "http://239.255.255.255:7545",
            "http://240.0.0.1/",
            "http://255.255.255.255/",
            "http://192.0.0.8/",
            "http://192.0.2.1/",
            "http://192.88.99.1/",
            "http://198.18.0.1/",
            "http://198.19.255.255/",
            "http://198.51.100.7/",
            "http://203.0.113.10:7545",
            "http://[ff02::1]/",
            "http://[2001:db8::1]/",
            "http://[2002:e000:1::]/",
            "http://[::ffff:224.0.0.1]/",
        ] {
            assert!(!is_public_http_url(bad), "{bad:?} must be rejected");
        }
        // Neighbours just outside each refused range stay accepted.
        for good in [
            "http://223.255.255.255/",
            "http://198.17.255.255/",
            "http://198.20.0.1/",
            "http://203.0.112.255/",
            "http://203.0.114.1/",
            "http://8.8.8.8/",
            "http://[2606:4700::1111]/",
        ] {
            assert!(is_public_http_url(good), "{good:?} must be accepted");
        }
    }

    #[test]
    fn rejects_dotless_single_label_hosts() {
        // `.local` and `.internal` are suffix checks, so a name with no dot at
        // all never matches one. A single-label name is completed by whatever
        // search domain the resolver is configured with, which is not a
        // destination we can reason about from the URL.
        for bad in [
            "http://local/",
            "http://internal/",
            "http://intranet/",
            "http://wpad/",
            "http://metadata/",
            "http://local./",
            "http://internal.:7545",
        ] {
            assert!(!is_public_http_url(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn rejects_deprecated_site_local_v6() {
        // fec0::/10, deprecated by RFC 3879. The link-local mask (0xffc0 ==
        // 0xfe80) does not cover it: 0xfec0 & 0xffc0 is 0xfec0.
        assert!(!super::is_public_ip("fec0::1".parse().unwrap()));
        assert!(!super::is_public_ip("feff:ffff::1".parse().unwrap()));
        for bad in ["http://[fec0::1]/", "http://[feff:ffff::1]:7545"] {
            assert!(!is_public_http_url(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn rejects_repeated_trailing_root_dots() {
        // Stripping a single root dot leaves `localhost.`, which matches
        // neither the equality nor the suffix check. The subdomain form now
        // exercises the `.localhost` suffix rejection together with the extra
        // trailing dot.
        for bad in [
            "http://localhost../",
            "http://localhost...:7545",
            "http://node.localhost../",
        ] {
            assert!(!is_public_http_url(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn accepts_6to4_and_nat64_wrapping_public_v4() {
        // Fold-and-recheck stays consistent with the mapped/compatible handling:
        // a transition address that wraps a public v4 is allowed, only the
        // private/loopback-wrapping forms above are rejected. 8.8.8.8.
        assert!(is_public_http_url("http://[2002:808:808::]/"));
        assert!(is_public_http_url("http://[64:ff9b::808:808]/"));
    }

    #[test]
    fn accepts_public_outside_cgnat_range() {
        // 100.0.0.0/10 boundary: .63 and .128 are public, only 100.64-127 is CGNAT.
        assert!(is_public_http_url("http://100.63.255.255:7545"));
        assert!(is_public_http_url("http://100.128.0.1/"));
    }

    #[test]
    fn accepts_first_address_above_this_host_block() {
        // 1.0.0.0 is the first address above the rejected 0.0.0.0/8 block;
        // pins the `o[0] == 0` check against an off-by-one into 1.x.
        assert!(is_public_http_url("http://1.0.0.0/"));
    }

    // ── #82: /sync/trigger signature gate + per-IP brake on the peer-sync routes ──
    //
    // These drive the FULL production router (crate::server::build_router) so the
    // route wiring, layer order, and config-mode branching are all under test.
    // The positive-path and DID-agnostic cases mount the handler directly because
    // signed_request_as injects only an AuthenticatedDid extension (not a real
    // RFC-9421 signature), which require_signature rejects on the full router.
    use crate::rate_limit::{IpRateLimiter, RateLimiter, TrustedProxy};
    use crate::state::AppState;
    use crate::test_support::{signed_request_as, test_state};
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{header, Method, Request, StatusCode};
    use axum::routing::{get, post};
    use axum::{middleware, Extension, Router};
    use sqlx::PgPool;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;
    use tower::ServiceExt;
    use twigpine_core::http_sig::sign_request;
    use twigpine_core::identity::Keypair;

    fn unsigned_post(uri: &str, body: &str, peer: &str) -> Request<Body> {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
        req
    }

    /// A POST carrying a REAL RFC 9421 signature by `kp`.
    fn real_signed_post(kp: &Keypair, path: &str, body: &str, peer: &str) -> Request<Body> {
        let s = sign_request(kp, "POST", path, body.as_bytes());
        let mut req = unsigned_post(path, body, peer);
        for (name, value) in [
            ("content-digest", s.content_digest),
            ("signature-input", s.signature_input),
            ("signature", s.signature),
        ] {
            req.headers_mut().insert(name, value.parse().unwrap());
        }
        req
    }

    fn require_signed_peer_writes(state: &mut AppState) {
        let mut cfg = (*state.config).clone();
        cfg.require_signed_peer_writes = true;
        state.config = Arc::new(cfg);
    }

    // The slug must be a well-formed owner/name (#272); these brake tests are about
    // the rate limiter, so the body carries a valid slug and reaches the brake.
    const NOTIFY_BODY: &str = r#"{"repo":"z6Mkfoo/hello","ref_name":"refs/heads/main","new_sha":"0000000000000000000000000000000000000000","node_did":"PEER_DID"}"#;

    // ── trigger: mandatory signature ──────────────────────────────────────────

    #[sqlx::test]
    async fn sync_trigger_rejects_unsigned_in_default_mode(pool: PgPool) {
        // The hole: with require_signed_peer_writes=false (default), an anonymous
        // caller reaches the fan-out. Must be 401 regardless of the flag.
        let state = test_state(pool).await;
        let router = crate::server::build_router(state);
        let resp = router
            .oneshot(unsigned_post(
                "/api/v1/sync/trigger",
                "{}",
                "203.0.113.1:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test]
    async fn sync_trigger_rejects_unsigned_in_signed_writes_mode(pool: PgPool) {
        // The signature requirement must not depend on the flag.
        let mut state = test_state(pool).await;
        require_signed_peer_writes(&mut state);
        let router = crate::server::build_router(state);
        let resp = router
            .oneshot(unsigned_post(
                "/api/v1/sync/trigger",
                "{}",
                "203.0.113.2:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test]
    async fn sync_trigger_admits_signed_caller(pool: PgPool) {
        // must-not-over-throttle: a signed caller reaches the handler and (with no
        // peers seeded) gets 200, not 429. Direct-mount because a real signature
        // cannot be forged through the full router in tests.
        let state = test_state(pool).await;
        let did = Keypair::generate().did().to_string();
        let app = Router::new()
            .route("/api/v1/sync/trigger", post(super::trigger_sync))
            .layer(middleware::from_fn(crate::rate_limit::rate_limit_by_ip))
            .layer(Extension(IpRateLimiter {
                limiter: RateLimiter::new(60, Duration::from_secs(3600)),
                trust: TrustedProxy::None,
                trusted_peers: crate::rate_limit::TrustedProxyPeers::default(),
            }))
            .with_state(state);
        let mut req =
            signed_request_as(&did, Method::POST, "/api/v1/sync/trigger", Body::from("{}"));
        req.extensions_mut().insert(ConnectInfo(
            "203.0.113.3:5000".parse::<SocketAddr>().unwrap(),
        ));
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // ── trigger: IP brake ─────────────────────────────────────────────────────

    #[sqlx::test]
    async fn sync_trigger_ip_flood_is_throttled(pool: PgPool) {
        // The brake is outermost, so an over-limit request 429s before it ever
        // reaches require_signature — an unsigned request suffices to prove it.
        let mut state = test_state(pool).await;
        state.sync_trigger_rate_limiter = RateLimiter::new(1, Duration::from_secs(3600));
        state.push_limiter_trust = TrustedProxy::None;
        let peer = "203.0.113.4:5000";
        // Exhaust the single-request budget up front.
        assert!(
            state
                .sync_trigger_rate_limiter
                .check(&peer.parse::<SocketAddr>().unwrap().ip().to_string())
                .await
        );
        let router = crate::server::build_router(state);
        let resp = router
            .oneshot(unsigned_post("/api/v1/sync/trigger", "{}", peer))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[sqlx::test]
    async fn sync_trigger_brake_is_did_agnostic(pool: PgPool) {
        // Why per-IP, not per-DID: a DID farm (fresh did:key per request) does not
        // bypass an IP-keyed brake. Two DISTINCT DIDs from one IP, brake limit 1 →
        // the second is 429. A per-DID limiter would give each DID its own bucket.
        let state = test_state(pool).await;
        let app = Router::new()
            .route("/api/v1/sync/trigger", post(super::trigger_sync))
            .layer(middleware::from_fn(crate::rate_limit::rate_limit_by_ip))
            .layer(Extension(IpRateLimiter {
                limiter: RateLimiter::new(1, Duration::from_secs(3600)),
                trust: TrustedProxy::None,
                trusted_peers: crate::rate_limit::TrustedProxyPeers::default(),
            }))
            .with_state(state);
        let peer = "203.0.113.5:5000".parse::<SocketAddr>().unwrap();
        let mk = |did: &str| {
            let mut r =
                signed_request_as(did, Method::POST, "/api/v1/sync/trigger", Body::from("{}"));
            r.extensions_mut().insert(ConnectInfo(peer));
            r
        };
        let first = app
            .clone()
            .oneshot(mk(&Keypair::generate().did().to_string()))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let second = app
            .oneshot(mk(&Keypair::generate().did().to_string()))
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[sqlx::test]
    async fn sync_trigger_forged_forwarded_header_cannot_bypass(pool: PgPool) {
        // TrustedProxy::None keys on the socket peer, so rotating X-Forwarded-For
        // from one socket peer does not refill the bucket. limit 1: first request
        // consumes it (then 401 unsigned), second from the same socket → 429
        // regardless of a different XFF value.
        let mut state = test_state(pool).await;
        state.sync_trigger_rate_limiter = RateLimiter::new(1, Duration::from_secs(3600));
        state.push_limiter_trust = TrustedProxy::None;
        let router = crate::server::build_router(state);
        let mut a = unsigned_post("/api/v1/sync/trigger", "{}", "203.0.113.6:5000");
        a.headers_mut()
            .insert("x-forwarded-for", "1.1.1.1".parse().unwrap());
        assert_eq!(
            router.clone().oneshot(a).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        let mut b = unsigned_post("/api/v1/sync/trigger", "{}", "203.0.113.6:5000");
        b.headers_mut()
            .insert("x-forwarded-for", "2.2.2.2".parse().unwrap());
        assert_eq!(
            router.oneshot(b).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[sqlx::test]
    async fn sync_trigger_rate_limit_zero_disables_but_signature_holds(pool: PgPool) {
        // 0 disables the brake (RateLimiter::check early-returns), proving the two
        // halves are independent: no 429 even under a flood, but the signature gate
        // still 401s every unsigned request.
        let mut state = test_state(pool).await;
        state.sync_trigger_rate_limiter = RateLimiter::new(0, Duration::from_secs(3600));
        state.push_limiter_trust = TrustedProxy::None;
        let router = crate::server::build_router(state);
        for _ in 0..3 {
            let resp = router
                .clone()
                .oneshot(unsigned_post(
                    "/api/v1/sync/trigger",
                    "{}",
                    "203.0.113.7:5000",
                ))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
    }

    // ── trigger: bounded peer reads and a bounded backlog (#880) ──────────────

    /// Call the handler the route mounts and return its JSON body.
    async fn trigger(state: &AppState) -> serde_json::Value {
        super::trigger_sync(axum::extract::State(state.clone()))
            .await
            .expect("trigger must not fail on peer behavior")
            .0
    }

    async fn pending_rows(pool: &PgPool) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM sync_queue WHERE status = 'pending'")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    fn repo_rows(range: std::ops::Range<usize>) -> String {
        let rows: Vec<_> = range
            .map(|n| serde_json::json!({"owner_did": "did:key:z6Mkfoo", "name": format!("r{n}")}))
            .collect();
        serde_json::to_string(&rows).unwrap()
    }

    /// A repo-list stub holding `total` repos that honors `limit` and `offset`
    /// the way `list_repos` does. Without `limit` it returns every row.
    async fn paged_peer(total: usize) -> (mockito::ServerGuard, mockito::Mock) {
        paged_peer_with(total, |_| ()).await
    }

    /// `paged_peer`, calling `on_page` with each requested row range first.
    async fn paged_peer_with(
        total: usize,
        on_page: impl Fn(std::ops::Range<usize>) + Send + Sync + 'static,
    ) -> (mockito::ServerGuard, mockito::Mock) {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/api/v1/repos")
            .match_query(mockito::Matcher::Any)
            .with_header("x-total-count", &total.to_string())
            .with_body_from_request(move |req| {
                let url = url::Url::parse(&format!("http://p{}", req.path_and_query())).unwrap();
                let arg = |key: &str| {
                    url.query_pairs()
                        .find(|(k, _)| k == key)
                        .map(|(_, v)| v.parse::<usize>().unwrap())
                };
                let start = arg("offset").unwrap_or(0).min(total);
                let end = arg("limit").map_or(total, |l| (start + l).min(total));
                on_page(start..end);
                repo_rows(start..end).into_bytes()
            })
            .expect_at_least(0)
            .create_async()
            .await;
        (server, mock)
    }

    /// `paged_peer`, but the peer never sends `X-Total-Count`.
    async fn peer_without_a_total(total: usize) -> (mockito::ServerGuard, mockito::Mock) {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/api/v1/repos")
            .match_query(mockito::Matcher::Any)
            .with_body_from_request(move |req| {
                let url = url::Url::parse(&format!("http://p{}", req.path_and_query())).unwrap();
                let arg = |key: &str| {
                    url.query_pairs()
                        .find(|(k, _)| k == key)
                        .map(|(_, v)| v.parse::<usize>().unwrap())
                };
                let start = arg("offset").unwrap_or(0).min(total);
                let end = arg("limit").map_or(total, |l| (start + l).min(total));
                repo_rows(start..end).into_bytes()
            })
            .expect_at_least(0)
            .create_async()
            .await;
        (server, mock)
    }

    #[sqlx::test]
    async fn sync_trigger_refuses_an_oversized_peer_body(pool: PgPool) {
        let mut server = mockito::Server::new_async().await;
        let body = serde_json::json!([{
            "owner_did": "did:key:z6Mkfoo",
            "name": "big",
            "description": "x".repeat(512 * 1024),
        }]);
        let _mock = server
            .mock("GET", "/api/v1/repos")
            .match_query(mockito::Matcher::Any)
            .with_body(body.to_string())
            .create_async()
            .await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkBig", &server.url(), true).await;

        let body = trigger(&state).await;
        assert_eq!(pending_rows(&pool).await, 0, "oversized body was consumed");
        assert_eq!(body["peers_reached"], 0);
    }

    #[sqlx::test]
    async fn sync_trigger_refuses_an_oversized_chunked_body(pool: PgPool) {
        // No content-length, so only the running total can refuse it.
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/api/v1/repos")
            .match_query(mockito::Matcher::Any)
            .with_chunked_body(|w| {
                w.write_all(br#"[{"owner_did":"did:key:z6Mkfoo","name":"big","description":""#)?;
                for _ in 0..600 {
                    w.write_all(&[b'x'; 1024])?;
                }
                w.write_all(br#""}]"#)
            })
            .expect_at_least(2)
            .create_async()
            .await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkChunk", &server.url(), true).await;

        trigger(&state).await;
        assert_eq!(pending_rows(&pool).await, 0, "oversized body was consumed");
        mock.assert_async().await;
    }

    #[sqlx::test]
    async fn sync_trigger_repeat_does_not_grow_the_backlog(pool: PgPool) {
        let (server, _mock) = paged_peer(3).await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkRepeat", &server.url(), true).await;

        assert_eq!(trigger(&state).await["repos_enqueued"], 3);
        let second = trigger(&state).await;
        assert_eq!(
            pending_rows(&pool).await,
            3,
            "repeat trigger grew the queue"
        );
        assert_eq!(second["repos_enqueued"], 0);
    }

    #[sqlx::test]
    async fn sync_trigger_bounds_the_pages_read_from_one_peer(pool: PgPool) {
        let (server, mock) = paged_peer(10_000).await;
        let mock = mock.expect(25);
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkFlood", &server.url(), true).await;

        let body = trigger(&state).await;
        assert_eq!(pending_rows(&pool).await, 5_000);
        assert_eq!(body["truncated"], true);
        mock.assert_async().await;
    }

    #[sqlx::test]
    async fn sync_trigger_repeats_reach_repos_past_the_page_limit(pool: PgPool) {
        let (server, _mock) = paged_peer(10_000).await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkLong", &server.url(), true).await;

        trigger(&state).await;
        sqlx::query("UPDATE sync_queue SET status = 'done'")
            .execute(&pool)
            .await
            .unwrap();
        trigger(&state).await;
        let seen: i64 = sqlx::query_scalar("SELECT COUNT(DISTINCT repo) FROM sync_queue")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(seen > 5_000, "both calls read the same {seen} repos");
    }

    #[sqlx::test]
    async fn sync_trigger_walks_past_a_full_page_without_a_total(pool: PgPool) {
        // 450 repos and no X-Total-Count: the first two pages are full, so the
        // trigger must advance the offset instead of replaying offset 0.
        let (server, _mock) = peer_without_a_total(450).await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkNoTotal", &server.url(), true).await;

        let body = trigger(&state).await;
        assert_eq!(
            pending_rows(&pool).await,
            450,
            "a full page without a total must advance the offset"
        );
        assert_eq!(body["truncated"], false);
    }

    #[sqlx::test]
    async fn sync_trigger_caps_the_walk_when_no_total_is_ever_sent(pool: PgPool) {
        // Every page is full and the peer never says how long the list is, so
        // the page budget is the only bound.
        let (server, _mock) = peer_without_a_total(10_000).await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkEndless", &server.url(), true).await;

        let body = trigger(&state).await;
        assert_eq!(pending_rows(&pool).await, 5_000);
        assert_eq!(body["truncated"], true);
    }

    #[sqlx::test]
    async fn sync_trigger_schedules_later_pages_before_the_first_page_fits(pool: PgPool) {
        // The first 200 repos are each large enough that ranges over them are
        // over the page cap. Without scheduling the rest from the total, the
        // request budget is spent splitting that stretch and offsets 200 and
        // 400 are never asked for, on this call or any repeat of it.
        let mut server = mockito::Server::new_async().await;
        let requested = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = requested.clone();
        let _mock = server
            .mock("GET", "/api/v1/repos")
            .match_query(mockito::Matcher::Any)
            .with_header("x-total-count", "450")
            .with_body_from_request(move |req| {
                let url = url::Url::parse(&format!("http://p{}", req.path_and_query())).unwrap();
                let arg = |key: &str| {
                    url.query_pairs()
                        .find(|(k, _)| k == key)
                        .map(|(_, v)| v.parse::<usize>().unwrap())
                };
                let offset = arg("offset").unwrap_or(0);
                let limit = arg("limit").unwrap_or(450);
                seen.lock().unwrap().push(offset);
                let rows: Vec<_> = (offset..(offset + limit).min(450))
                    .map(|n| {
                        let mut row = serde_json::json!({
                            "owner_did": "did:key:z6Mkfoo",
                            "name": format!("r{n}"),
                        });
                        if n < 200 && limit > 1 {
                            row["description"] = serde_json::Value::String("x".repeat(64 * 1024));
                        }
                        row
                    })
                    .collect();
                serde_json::to_vec(&rows).unwrap()
            })
            .create_async()
            .await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkSplit", &server.url(), true).await;

        trigger(&state).await;
        let seen = requested.lock().unwrap().clone();
        assert!(
            seen.contains(&200),
            "offset 200 was never requested: {seen:?}"
        );
        assert!(
            seen.contains(&400),
            "offset 400 was never requested: {seen:?}"
        );
    }

    #[sqlx::test]
    async fn sync_trigger_bounds_the_time_spent_on_one_peer(pool: PgPool) {
        // Each page beats the page timeout, so only the per-peer limit can end
        // this before the 25s deadline does.
        let (server, _mock) = paged_peer_with(5_000, |_| {
            std::thread::sleep(Duration::from_secs(4));
        })
        .await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkSlow", &server.url(), true).await;

        let started = std::time::Instant::now();
        let body = trigger(&state).await;
        assert!(
            started.elapsed() < Duration::from_secs(18),
            "one slow peer held the call for {:?}",
            started.elapsed()
        );
        assert_eq!(body["truncated"], true);
        assert!(pending_rows(&pool).await >= 200, "finished pages are kept");
    }

    /// Mock one 200-row page of a peer's repo list.
    async fn mock_page(
        server: &mut mockito::ServerGuard,
        offset: usize,
        status: usize,
        body: String,
    ) -> mockito::Mock {
        server
            .mock("GET", "/api/v1/repos")
            .match_query(mockito::Matcher::Exact(format!(
                "limit=200&offset={offset}"
            )))
            .with_status(status)
            .with_body(body)
            .create_async()
            .await
    }

    /// Fill the queue with `n` distinct pending targets for `node_did`.
    async fn seed_pending(pool: &PgPool, node_did: &str, n: i64) {
        sqlx::query(
            "INSERT INTO sync_queue (id, repo, node_did, ref_name, new_sha, status, enqueued_at)
             SELECT 'trigger-' || $1 || n, 'z6Mkseed/s' || n, $1, 'refs/heads/main', repeat('0', 40),
                    'pending', '2026-01-01T00:00:00Z'
             FROM generate_series(1, $2) n",
        )
        .bind(node_did)
        .bind(n)
        .execute(pool)
        .await
        .unwrap();
    }

    #[sqlx::test]
    async fn sync_trigger_reads_past_the_first_page(pool: PgPool) {
        let (server, _mock) = paged_peer(450).await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkPaged", &server.url(), true).await;

        let body = trigger(&state).await;
        assert_eq!(pending_rows(&pool).await, 450);
        assert_eq!(body["repos_enqueued"], 450);
        assert_eq!(body["peers_reached"], 1);
        assert_eq!(body["truncated"], false, "nothing was left out: {body}");
    }

    #[sqlx::test]
    async fn sync_trigger_oversized_repo_costs_only_itself(pool: PgPool) {
        // One user's repo with a huge description must not hide the repos that
        // share its page.
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/api/v1/repos")
            .match_query(mockito::Matcher::Any)
            .with_header("x-total-count", "450")
            .with_body_from_request(|req| {
                let url = url::Url::parse(&format!("http://p{}", req.path_and_query())).unwrap();
                let args: std::collections::HashMap<_, _> = url.query_pairs().collect();
                let start: usize = args["offset"].parse().unwrap();
                let end = (start + args["limit"].parse::<usize>().unwrap()).min(450);
                if (start..end).contains(&250) {
                    return vec![b'x'; 512 * 1024 + 1];
                }
                repo_rows(start..end).into_bytes()
            })
            .create_async()
            .await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkPoison", &server.url(), true).await;

        let body = trigger(&state).await;
        assert_eq!(pending_rows(&pool).await, 449);
        assert_eq!(body["truncated"], true, "the lost repo must be reported");
    }

    #[sqlx::test]
    async fn sync_trigger_bounds_requests_to_a_peer_that_is_always_oversized(pool: PgPool) {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/api/v1/repos")
            .match_query(mockito::Matcher::Any)
            .with_body("x".repeat(512 * 1024 + 1))
            .expect(41)
            .create_async()
            .await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkHuge", &server.url(), true).await;

        let body = trigger(&state).await;
        assert_eq!(body["peers_reached"], 0);
        assert_eq!(body["truncated"], true);
        mock.assert_async().await;
    }

    #[sqlx::test]
    async fn sync_trigger_reports_a_page_shorter_than_the_peer_claims(pool: PgPool) {
        let mut server = mockito::Server::new_async().await;
        let _short = server
            .mock("GET", "/api/v1/repos")
            .match_query(mockito::Matcher::Any)
            .with_header("x-total-count", "150")
            .with_body(repo_rows(0..100))
            .create_async()
            .await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkShort", &server.url(), true).await;
        assert_eq!(trigger(&state).await["truncated"], true);
    }

    #[sqlx::test]
    async fn sync_trigger_reports_rows_the_reader_had_to_drop(pool: PgPool) {
        // A peer that sends 201 rows but claims 200: the reader keeps 200, so
        // the total alone says the page is complete and the dropped row would
        // go unreported without the overflow signal.
        let mut server = mockito::Server::new_async().await;
        let _overflow = server
            .mock("GET", "/api/v1/repos")
            .match_query(mockito::Matcher::Any)
            .with_header("x-total-count", "200")
            .with_body(repo_rows(0..201))
            .create_async()
            .await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkOverflow", &server.url(), true).await;
        assert_eq!(
            trigger(&state).await["truncated"],
            true,
            "a row the reader dropped is a truncation even when the total agrees"
        );
    }

    #[sqlx::test]
    async fn sync_trigger_failed_page_ends_that_peer_and_keeps_earlier_pages(pool: PgPool) {
        let mut server = mockito::Server::new_async().await;
        let _first = server
            .mock("GET", "/api/v1/repos")
            .match_query(mockito::Matcher::Exact("limit=200&offset=0".into()))
            .with_header("x-total-count", "600")
            .with_body(repo_rows(0..200))
            .create_async()
            .await;
        let failing = server
            .mock("GET", "/api/v1/repos")
            .match_query(mockito::Matcher::Regex("offset=[24]00$".into()))
            .with_status(500)
            .expect(1)
            .create_async()
            .await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkFails", &server.url(), true).await;

        let body = trigger(&state).await;
        assert_eq!(pending_rows(&pool).await, 200);
        assert_eq!(body["peers_reached"], 1);
        assert_eq!(body["truncated"], true);
        failing.assert_async().await;
    }

    #[sqlx::test]
    async fn sync_trigger_reports_a_failing_peer_as_not_reached(pool: PgPool) {
        let mut server = mockito::Server::new_async().await;
        let _down = mock_page(&mut server, 0, 503, repo_rows(0..3)).await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkDown", &server.url(), true).await;

        let body = trigger(&state).await;
        assert_eq!(body["peers_reached"], 0);
        assert_eq!(body["repos_enqueued"], 0);
        assert_eq!(body["truncated"], true);
    }

    #[sqlx::test]
    async fn sync_trigger_skips_unreachable_peers(pool: PgPool) {
        let (server, _mock) = paged_peer(3).await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkGone", &server.url(), false).await;

        trigger(&state).await;
        assert_eq!(pending_rows(&pool).await, 0);
    }

    #[sqlx::test]
    async fn sync_trigger_bounds_the_peers_it_contacts(pool: PgPool) {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/api/v1/repos")
            .match_query(mockito::Matcher::Any)
            .with_body("[]")
            .expect(200)
            .create_async()
            .await;
        let state = test_state(pool.clone()).await;
        for n in 0..202 {
            seed_ping_peer_row(&pool, &format!("did:key:z6Mk{n}"), &server.url(), true).await;
        }

        let body = trigger(&state).await;
        assert_eq!(body["peers_reached"], 200);
        assert_eq!(body["truncated"], true);
        mock.assert_async().await;
    }

    #[sqlx::test]
    async fn sync_trigger_peer_choice_does_not_follow_last_seen(pool: PgPool) {
        // A cut by `last_seen` would let enough fresh identities keep an honest
        // peer out of every call.
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkGone", "http://p", false).await;
        for n in 0..50 {
            seed_ping_peer_row(&pool, &format!("did:key:z6Mk{n}"), "http://p", true).await;
        }
        let mut chosen = std::collections::HashSet::new();
        for _ in 0..40 {
            let peers = state.db.sample_reachable_peers(5).await.unwrap();
            assert_eq!(peers.len(), 5);
            chosen.extend(peers.into_iter().map(|p| p.did));
        }
        assert!(chosen.len() > 5, "the same peers were chosen every time");
        assert!(!chosen.contains("did:key:z6MkGone"));
    }

    #[sqlx::test]
    async fn sync_trigger_retires_rows_the_worker_cannot_finish(pool: PgPool) {
        // The worker keeps retrying a peer that is down, so without an expiry
        // those rows would hold the overall bound for good.
        let (server, _mock) = paged_peer(3).await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkFine", &server.url(), true).await;
        seed_pending(&pool, "did:key:z6MkDead", 20_000).await;
        let hours_ago = |h: i64| (chrono::Utc::now() - chrono::Duration::hours(h)).to_rfc3339();
        sqlx::query("UPDATE sync_queue SET enqueued_at = $1, attempted_at = $2")
            .bind(hours_ago(25))
            .bind(hours_ago(1))
            .execute(&pool)
            .await
            .unwrap();
        // Kept: tried but recent, old but never tried, and a real ref update.
        for (repo, change) in [
            ("s1", format!("enqueued_at = '{}'", hours_ago(23))),
            ("s2", "attempted_at = NULL".to_string()),
            ("s3", "id = 'ref-update'".to_string()),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE sync_queue SET {change} WHERE repo = 'z6Mkseed/{repo}'"
            )))
            .execute(&pool)
            .await
            .unwrap();
        }

        assert_eq!(trigger(&state).await["repos_enqueued"], 3);
        let mut kept: Vec<String> = sqlx::query_scalar(
            "SELECT repo FROM sync_queue WHERE status = 'pending' AND node_did = 'did:key:z6MkDead'",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        kept.sort();
        assert_eq!(kept, ["z6Mkseed/s1", "z6Mkseed/s2", "z6Mkseed/s3"]);
    }

    #[sqlx::test]
    async fn sync_trigger_preparation_shares_the_response_deadline(pool: PgPool) {
        // Retirement is an UPDATE that can wait on another transaction's row
        // lock. It must run under the same deadline as the peer pulls so a
        // stuck preparation cannot spend the caller's whole request timeout
        // before a single peer is contacted.
        let (server, _mock) = paged_peer(3).await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkBlocked", &server.url(), true).await;
        seed_pending(&pool, "did:key:z6MkStale", 1).await;
        let hours_ago = |h: i64| (chrono::Utc::now() - chrono::Duration::hours(h)).to_rfc3339();
        sqlx::query(
            "UPDATE sync_queue SET enqueued_at = $1, attempted_at = $2 WHERE repo = 'z6Mkseed/s1'",
        )
        .bind(hours_ago(25))
        .bind(hours_ago(1))
        .execute(&pool)
        .await
        .unwrap();

        let mut holder = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM sync_queue WHERE repo = 'z6Mkseed/s1' FOR UPDATE")
            .fetch_one(&mut *holder)
            .await
            .unwrap();

        let started = std::time::Instant::now();
        let body = super::trigger_sync_within(&state, Duration::from_millis(300))
            .await
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "preparation outlived the response deadline: {:?}",
            started.elapsed()
        );
        assert_eq!(body["truncated"], true);
        assert_eq!(
            body["peers_reached"], 0,
            "a blocked preparation must not wait before contacting peers"
        );
        holder.rollback().await.unwrap();
    }

    #[sqlx::test]
    async fn sync_trigger_bounds_ignore_ref_update_rows(pool: PgPool) {
        // `/sync/notify` queues a row per ref update, and those rows must not
        // use up the trigger's room for the same peer.
        let (server, _mock) = paged_peer(3).await;
        let state = test_state(pool.clone()).await;
        let did = "did:key:z6MkNamed";
        seed_ping_peer_row(&pool, did, &server.url(), true).await;
        seed_pending(&pool, did, 20_000).await;
        // Same ref and zero sha as a trigger row: a notify may claim both.
        sqlx::query("UPDATE sync_queue SET id = 'notify-' || id")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(trigger(&state).await["repos_enqueued"], 3);
    }

    #[sqlx::test]
    async fn sync_trigger_drops_malformed_rows(pool: PgPool) {
        let mut server = mockito::Server::new_async().await;
        let rows = serde_json::json!([
            {"owner_did": "did:key:z6Mkfoo", "name": "ok"},
            {"owner_did": "did:key:z6Mkfoo", "name": "../../etc"},
            {"owner_did": "did:key:z6Mkfoo", "name": "x".repeat(4096)},
            {"owner_did": "", "name": "noowner"},
            {"owner_did": "did:key:z6Mkfoo"},
            {"owner_did": 7, "name": "typed"},
            {"owner_did": "did:key:z6Mkfoo", "name": "ok"},
        ]);
        let _page = mock_page(&mut server, 0, 200, rows.to_string()).await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkOdd", &server.url(), true).await;

        let body = trigger(&state).await;
        let queued: Vec<String> = sqlx::query_scalar("SELECT repo FROM sync_queue")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(queued, ["z6Mkfoo/ok"]);
        assert_eq!(body["repos_enqueued"], 1, "only stored rows are counted");
    }

    #[sqlx::test]
    async fn sync_trigger_stops_at_the_overall_backlog_bound(pool: PgPool) {
        let (server, _mock) = paged_peer(3).await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkLate", &server.url(), true).await;
        seed_pending(&pool, "did:key:z6MkOther", 19_998).await;

        let body = trigger(&state).await;
        assert_eq!(pending_rows(&pool).await, 20_000);
        assert_eq!(body["repos_enqueued"], 2);
        assert_eq!(body["truncated"], true);
    }

    /// A peer that accepts connections and never answers.
    async fn hanging_peer() -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let held = tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                open.push(socket);
            }
        });
        (url, held)
    }

    #[sqlx::test]
    async fn sync_trigger_hanging_peers_do_not_block_a_healthy_one(pool: PgPool) {
        let (server, _mock) = paged_peer(3).await;
        let (hung, _held) = hanging_peer().await;
        let state = test_state(pool.clone()).await;
        for n in 0..3 {
            seed_ping_peer_row(&pool, &format!("did:key:z6MkHung{n}"), &hung, true).await;
        }
        seed_ping_peer_row(&pool, "did:key:z6MkFine", &server.url(), true).await;

        let started = std::time::Instant::now();
        let body = trigger(&state).await;
        assert_eq!(pending_rows(&pool).await, 3);
        assert_eq!(body["peers_reached"], 1);
        assert_eq!(body["truncated"], true);
        assert!(
            started.elapsed() < Duration::from_secs(9),
            "three hanging peers must share one page timeout, took {:?}",
            started.elapsed()
        );
    }

    #[sqlx::test]
    async fn sync_trigger_overall_deadline_keeps_finished_work(pool: PgPool) {
        let (server, _mock) = paged_peer(3).await;
        let (hung, _held) = hanging_peer().await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkHung", &hung, true).await;
        seed_ping_peer_row(&pool, "did:key:z6MkFine", &server.url(), true).await;
        let peers = state.db.list_federation_peers(10).await.unwrap();

        let tally = super::SyncTriggerTally::default();
        let pulls = super::pull_from_peers(&state, &peers, &tally, Duration::from_secs(2));
        tokio::time::timeout(Duration::from_secs(4), pulls)
            .await
            .expect("the deadline must end the pull before the page timeout does");
        assert_eq!(pending_rows(&pool).await, 3);
        assert_eq!(tally.enqueued.into_inner(), 3);
        assert!(tally.truncated.into_inner());
    }

    #[sqlx::test]
    async fn concurrent_sync_triggers_respect_the_per_peer_bound(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let did = "did:key:z6MkRace";
        seed_pending(&pool, did, crate::db::MAX_TRIGGER_PENDING_PER_PEER - 1).await;
        // Hold each insert open before it commits, so that calls which do not wait
        // for each other are sure to count the same backlog.
        for sql in [
            "CREATE FUNCTION hold_insert() RETURNS trigger LANGUAGE plpgsql
             AS $$ BEGIN PERFORM pg_sleep(0.5); RETURN NULL; END $$",
            "CREATE TRIGGER hold_insert AFTER INSERT ON sync_queue
             FOR EACH STATEMENT EXECUTE FUNCTION hold_insert()",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let page =
            |tag: &str| -> Vec<String> { (0..200).map(|n| format!("z6Mkfoo/{tag}{n}")).collect() };
        let pages: Vec<_> = ["a", "b", "c", "d"].map(page).into();
        let results =
            futures::future::join_all(pages.iter().map(|p| state.db.enqueue_trigger_syncs(did, p)))
                .await;
        let enqueued: u64 = results.into_iter().map(|r| r.unwrap().enqueued).sum();
        assert_eq!(enqueued, 1);
        // A full peer does not use up another peer's room.
        let other = state
            .db
            .enqueue_trigger_syncs("did:key:z6MkRoomy", &pages[0])
            .await
            .unwrap();
        assert_eq!((other.enqueued, other.omitted), (200, 0));
    }

    #[sqlx::test]
    async fn sync_trigger_requeues_a_settled_repo(pool: PgPool) {
        // Only a pending row suppresses a new one, or the fallback would sync
        // each repo once and never again.
        let (server, _mock) = paged_peer(1).await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkAgain", &server.url(), true).await;
        trigger(&state).await;
        sqlx::query("UPDATE sync_queue SET status = 'done'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(trigger(&state).await["repos_enqueued"], 1);
    }

    #[sqlx::test]
    async fn sync_trigger_counts_a_legacy_spelled_pending_row(pool: PgPool) {
        // Rows written before the write-side choke point can store
        // `did:key:<id>/name`. The pending check must compare the canonical
        // form, or a second pending row for the same repo slips through and
        // spends the peer's backlog room twice.
        let (server, _mock) = paged_peer(1).await;
        let state = test_state(pool.clone()).await;
        seed_ping_peer_row(&pool, "did:key:z6MkLegacy", &server.url(), true).await;
        sqlx::query(
            "INSERT INTO sync_queue (id, repo, node_did, ref_name, new_sha, status, enqueued_at)
             VALUES ('legacy-1', 'did:key:z6Mkfoo/r0', 'did:key:z6MkLegacy',
                     'refs/heads/main', repeat('0', 40), 'pending', '2026-01-01T00:00:00Z')",
        )
        .execute(&pool)
        .await
        .unwrap();

        let body = trigger(&state).await;
        assert_eq!(
            body["repos_enqueued"], 0,
            "a legacy-spelled pending row must suppress the duplicate: {body}"
        );
        assert_eq!(pending_rows(&pool).await, 1);
    }

    #[sqlx::test]
    async fn trigger_enqueue_waits_for_the_repo_slug_lock(pool: PgPool) {
        // `delete_repo_by_id` holds this lock across its cascade.
        let state = test_state(pool.clone()).await;
        let mut purge = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('z6Mkfoo/r1', 0))")
            .execute(&mut *purge)
            .await
            .unwrap();
        let db = state.db.clone();
        let enqueue = tokio::spawn(async move {
            let slugs = ["z6Mkfoo/r0", "z6Mkfoo/r1"].map(String::from);
            db.enqueue_trigger_syncs("did:key:z6MkPurge", &slugs).await
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!enqueue.is_finished(), "enqueue ignored the slug lock");
        purge.commit().await.unwrap();
        assert_eq!(enqueue.await.unwrap().unwrap().enqueued, 2);
    }

    // ── notify: braked, but signature behavior unchanged ──────────────────────

    async fn seed_peer(state: &AppState) -> String {
        seed_signing_peer(state).await.did().to_string()
    }

    /// [`seed_peer`] for a test that has to sign as the peer.
    async fn seed_signing_peer(state: &AppState) -> Keypair {
        let keypair = Keypair::generate();
        state
            .db
            .upsert_peer(
                &keypair.did().to_string(),
                "https://peer.example.com",
                crate::db::PeerWriteAuthority::Unproven,
            )
            .await
            .unwrap();
        keypair
    }

    async fn seed_ping_peer_row(pool: &PgPool, did: &str, http_url: &str, last_ping_ok: bool) {
        let now = chrono::Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO peers (did, http_url, last_seen, last_ping_ok, announced_at)
             VALUES ($1, $2, $3, $4, $3)",
        )
        .bind(did)
        .bind(http_url)
        .bind(now)
        .bind(last_ping_ok)
        .execute(pool)
        .await
        .unwrap();
    }

    #[sqlx::test]
    async fn ping_peer_reports_stored_ready_without_probe_or_write(pool: PgPool) {
        let mut server = mockito::Server::new_async().await;
        let ready = server
            .mock("GET", "/ready")
            .with_status(503)
            .expect(0)
            .create_async()
            .await;
        let health = server
            .mock("GET", "/health")
            .with_status(200)
            .expect(0)
            .create_async()
            .await;

        let mut state = test_state(pool.clone()).await;
        state.http_client =
            Arc::new(crate::build_http_client().expect("production HTTP client should build"));
        let did = Keypair::generate().did().to_string();
        seed_ping_peer_row(&pool, &did, &server.url(), true).await;

        let response = Router::new()
            .route("/api/v1/peers/{did}/ping", get(super::ping_peer))
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/peers/{did}/ping"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["reachable"], true);
        let mut keys = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        keys.sort_unstable();
        assert_eq!(keys, vec!["did", "http_url", "reachable"]);
        ready.assert_async().await;
        health.assert_async().await;

        let peer = state
            .db
            .list_peers()
            .await
            .unwrap()
            .into_iter()
            .find(|peer| peer.did == did)
            .unwrap();
        assert!(
            peer.last_ping_ok,
            "the ping route must not rewrite the federation gate"
        );
    }

    #[sqlx::test]
    async fn ping_peer_makes_no_outbound_request(pool: PgPool) {
        let mut server = mockito::Server::new_async().await;
        let ready = server
            .mock("GET", "/ready")
            .with_status(200)
            .expect(0)
            .create_async()
            .await;
        let health = server
            .mock("GET", "/health")
            .with_status(200)
            .expect(0)
            .create_async()
            .await;

        let mut state = test_state(pool.clone()).await;
        state.http_client =
            Arc::new(crate::build_http_client().expect("production HTTP client should build"));
        let did = Keypair::generate().did().to_string();
        seed_ping_peer_row(&pool, &did, &server.url(), false).await;

        let response = Router::new()
            .route("/api/v1/peers/{did}/ping", get(super::ping_peer))
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/peers/{did}/ping"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["reachable"], false);
        ready.assert_async().await;
        health.assert_async().await;
    }

    #[sqlx::test]
    async fn ping_peer_private_url_makes_no_outbound_request(pool: PgPool) {
        let mut state = test_state(pool.clone()).await;
        state.http_client =
            Arc::new(crate::build_http_client().expect("production HTTP client should build"));
        let did = Keypair::generate().did().to_string();
        seed_ping_peer_row(&pool, &did, "http://10.0.0.1:9", true).await;

        let router = Router::new()
            .route("/api/v1/peers/{did}/ping", get(super::ping_peer))
            .with_state(state);
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            router.oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/peers/{did}/ping"))
                    .body(Body::empty())
                    .unwrap(),
            ),
        )
        .await
        .expect("the ping route must not wait on the peer URL")
        .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["reachable"], true);
    }

    #[sqlx::test]
    async fn ping_peer_unknown_did_is_not_found_without_probe(pool: PgPool) {
        let state = test_state(pool).await;
        let did = Keypair::generate().did().to_string();

        let response = Router::new()
            .route("/api/v1/peers/{did}/ping", get(super::ping_peer))
            .with_state(state)
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/peers/{did}/ping"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["message"],
            format!("repository 'peer {did} not found' not found")
        );
    }

    #[sqlx::test]
    async fn sync_notify_unsigned_flood_is_throttled(pool: PgPool) {
        // notify still accepts an unsigned known-peer notification (rolling-upgrade
        // compat), but a flood from one IP is now braked. brake limit 1: first
        // is accepted (200), second from the same IP → 429.
        let mut state = test_state(pool).await;
        state.peer_write_rate_limiter = RateLimiter::new(1, Duration::from_secs(3600));
        state.push_limiter_trust = TrustedProxy::None;
        let peer_did = seed_peer(&state).await;
        let body = NOTIFY_BODY.replace("PEER_DID", &peer_did);
        let router = crate::server::build_router(state);
        let first = router
            .clone()
            .oneshot(unsigned_post(
                "/api/v1/sync/notify",
                &body,
                "203.0.113.8:5000",
            ))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let second = router
            .oneshot(unsigned_post(
                "/api/v1/sync/notify",
                &body,
                "203.0.113.8:5000",
            ))
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[sqlx::test]
    async fn sync_notify_distinct_ips_are_not_collaterally_throttled(pool: PgPool) {
        // must-not-over-throttle: per-IP keying means one peer's volume does not
        // throttle another. brake limit 1, two DIFFERENT source IPs → both 200.
        let mut state = test_state(pool).await;
        state.peer_write_rate_limiter = RateLimiter::new(1, Duration::from_secs(3600));
        state.push_limiter_trust = TrustedProxy::None;
        let peer_did = seed_peer(&state).await;
        let body = NOTIFY_BODY.replace("PEER_DID", &peer_did);
        let router = crate::server::build_router(state);
        for ip in ["203.0.113.20:5000", "203.0.113.21:5000"] {
            let resp = router
                .clone()
                .oneshot(unsigned_post("/api/v1/sync/notify", &body, ip))
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "distinct IP {ip} must not be throttled"
            );
        }
    }

    #[sqlx::test]
    async fn notify_flood_does_not_exhaust_trigger_bucket(pool: PgPool) {
        // Separate buckets: draining peer_write via an unsigned notify flood must
        // NOT throttle the signed trigger caller from the same IP. After the notify
        // bucket is spent, an unsigned trigger from that IP hits its own (unspent)
        // bucket and is rejected by the SIGNATURE gate (401), not the brake (429).
        let mut state = test_state(pool).await;
        state.peer_write_rate_limiter = RateLimiter::new(1, Duration::from_secs(3600));
        state.sync_trigger_rate_limiter = RateLimiter::new(60, Duration::from_secs(3600));
        state.push_limiter_trust = TrustedProxy::None;
        let peer_did = seed_peer(&state).await;
        let body = NOTIFY_BODY.replace("PEER_DID", &peer_did);
        let router = crate::server::build_router(state);
        let ip = "203.0.113.9:5000";
        assert_eq!(
            router
                .clone()
                .oneshot(unsigned_post("/api/v1/sync/notify", &body, ip))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            router
                .clone()
                .oneshot(unsigned_post("/api/v1/sync/notify", &body, ip))
                .await
                .unwrap()
                .status(),
            StatusCode::TOO_MANY_REQUESTS,
            "peer_write bucket should now be exhausted for this IP"
        );
        let trigger = router
            .oneshot(unsigned_post("/api/v1/sync/trigger", "{}", ip))
            .await
            .unwrap();
        assert_eq!(
            trigger.status(),
            StatusCode::UNAUTHORIZED,
            "trigger must hit its own bucket (401 from the sig gate), not the drained peer_write bucket (429)"
        );
    }

    // ── notify: repo slug validation (#272) ───────────────────────────────────
    //
    // An unsigned caller who has announced their own DID is a "known peer", so
    // the slug they send reaches the sync worker's path join. `a//tmp/probe`
    // resolved to /tmp/probe.git, outside repos_dir entirely. notify must reject
    // anything that is not a well-formed owner/name slug before it is queued.

    /// Every slug shape the boundary must refuse. `a//tmp/gitlawb-probe` is the
    /// verified escape; the rest are the traversal and empty-half neighbours.
    const MALFORMED_SLUGS: [&str; 9] = [
        "a//tmp/gitlawb-probe",
        "../hello",
        "./hello",
        "../../etc/evil",
        "a/../../x",
        "..",
        "demo",
        "/hello",
        "z6Mkfoo/",
    ];

    fn notify_body(repo: &str, peer_did: &str) -> String {
        serde_json::json!({
            "repo": repo,
            "ref_name": "refs/heads/main",
            "new_sha": "0000000000000000000000000000000000000000",
            "node_did": peer_did,
        })
        .to_string()
    }

    #[sqlx::test]
    async fn sync_notify_rejects_malformed_repo_slugs(pool: PgPool) {
        let state = test_state(pool).await;
        let db = state.db.clone();
        let peer = seed_signing_peer(&state).await;
        let peer_did = peer.did().to_string();
        let router = crate::server::build_router(state);
        for (i, slug) in MALFORMED_SLUGS.iter().enumerate() {
            // Distinct source IPs so the per-IP brake never masks the 400.
            let ip = format!("198.51.100.{}:5000", i + 1);
            let resp = router
                .clone()
                .oneshot(real_signed_post(
                    &peer,
                    "/api/v1/sync/notify",
                    &notify_body(slug, &peer_did),
                    &ip,
                ))
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "slug {slug:?} must be rejected"
            );
        }
        let queued = db.dequeue_pending_syncs(100).await.unwrap();
        assert!(
            queued.is_empty(),
            "no malformed slug may be queued, got {:?}",
            queued.iter().map(|q| &q.repo).collect::<Vec<_>>()
        );
    }

    #[sqlx::test]
    async fn sync_notify_rejection_body_names_field_not_path(pool: PgPool) {
        // R3: the client learns which field was bad, never where repos live on
        // disk. A message carrying the resolved path would hand an unsigned
        // caller the server's layout.
        let state = test_state(pool).await;
        let repos_dir = state.config.repos_dir.display().to_string();
        let peer_did = seed_peer(&state).await;
        let router = crate::server::build_router(state);
        let resp = router
            .oneshot(unsigned_post(
                "/api/v1/sync/notify",
                &notify_body("a//tmp/gitlawb-probe", &peer_did),
                "198.51.100.20:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(body.contains("repo"), "body must name the field: {body}");
        assert!(
            !body.contains(&repos_dir),
            "body must not leak repos_dir ({repos_dir}): {body}"
        );
        for trimmed in repos_dir.trim_start_matches("./").split('/') {
            assert!(
                trimmed.is_empty() || !body.contains(trimmed),
                "body must not leak a repos_dir segment ({trimmed}): {body}"
            );
        }
        // A rooted path is a leading '/' with something after it. A bare quoted
        // '/' is the separator the message is allowed to talk about.
        assert!(
            !body
                .split(|c: char| c.is_whitespace() || c == '"' || c == '\'')
                .any(|tok| tok.starts_with('/') && tok.len() > 1),
            "body must not contain a rooted filesystem path: {body}"
        );
    }

    #[sqlx::test]
    async fn sync_notify_rejection_writes_no_ref_update(pool: PgPool) {
        // The second half of R1: the ref-update feed row sits after enqueue_sync,
        // so the early return must skip it too. Asserted, not argued.
        let state = test_state(pool.clone()).await;
        // Signed, because an unsigned notify never writes a feed row.
        let peer = seed_signing_peer(&state).await;
        let peer_did = peer.did().to_string();
        let router = crate::server::build_router(state);
        let resp = router
            .oneshot(real_signed_post(
                &peer,
                "/api/v1/sync/notify",
                &notify_body("a//tmp/gitlawb-probe", &peer_did),
                "198.51.100.21:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM received_ref_updates")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            count, 0,
            "a rejected notify must not seed the ref-update feed"
        );
    }

    #[sqlx::test]
    async fn sync_notify_accepts_valid_slug_and_records_ref_update(pool: PgPool) {
        // must-not-break, and the control that keeps the two negative assertions
        // above from being vacuous: a well-formed slug still queues and still
        // writes its ref-update row.
        let state = test_state(pool.clone()).await;
        let db = state.db.clone();
        let peer = seed_signing_peer(&state).await;
        let peer_did = peer.did().to_string();
        let router = crate::server::build_router(state);
        let resp = router
            .oneshot(real_signed_post(
                &peer,
                "/api/v1/sync/notify",
                &notify_body("z6Mkfoo/hello", &peer_did),
                "198.51.100.22:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"status":"ok","queued":true,"repo":"z6Mkfoo/hello"})
        );
        let queued = db.dequeue_pending_syncs(100).await.unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].repo, "z6Mkfoo/hello");
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM received_ref_updates WHERE repo = $1")
                .bind("z6Mkfoo/hello")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            count, 1,
            "the valid path must still write the ref-update row"
        );
    }

    /// The gossip twins of this are
    /// `an_unsigned_event_naming_a_known_peer_never_reaches_the_public_feeds` and
    /// `an_unsigned_event_never_queues_a_sync_from_the_peer_it_names`.
    #[sqlx::test]
    async fn sync_notify_unsigned_queues_nothing_and_writes_no_ref_update(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let db = state.db.clone();
        let victim = seed_signing_peer(&state).await;
        let body = notify_body("z6Mkfoo/hello", &victim.did().to_string());
        let router = crate::server::build_router(state);

        let resp = router
            .clone()
            .oneshot(unsigned_post(
                "/api/v1/sync/notify",
                &body,
                "198.51.100.26:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            db.dequeue_pending_syncs(100).await.unwrap().is_empty(),
            "an unsigned notify must not queue a sync from the peer it names"
        );
        let answer = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&answer).unwrap(),
            serde_json::json!({"status":"ok","queued":false,"repo":"z6Mkfoo/hello"})
        );
        let feed: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM received_ref_updates")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            feed, 0,
            "an unsigned notify must not become push history in the named peer's name"
        );

        // Someone else's valid signature does not prove the named peer either.
        let resp = router
            .oneshot(real_signed_post(
                &Keypair::generate(),
                "/api/v1/sync/notify",
                &body,
                "198.51.100.27:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let feed: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM received_ref_updates")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(feed, 0, "a mismatched signer must write no feed row");
        assert!(db.dequeue_pending_syncs(100).await.unwrap().is_empty());
    }

    #[sqlx::test]
    async fn sync_notify_queues_a_wrong_origin_for_the_workers_decision(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let peer = seed_signing_peer(&state).await;
        let attacker_did = peer.did().to_string();
        let origin_did = "did:key:z6MkRecordedOrigin";
        state
            .db
            .upsert_mirror_repo_with_origin(
                "z6Mkfoo",
                "hello",
                "/mirror/hello.git",
                None,
                false,
                Some(origin_did),
            )
            .await
            .unwrap();
        let router = crate::server::build_router(state);
        let resp = router
            .oneshot(real_signed_post(
                &peer,
                "/api/v1/sync/notify",
                &notify_body("z6Mkfoo/hello", &attacker_did),
                "198.51.100.23:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let queued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sync_queue")
            .fetch_one(&pool)
            .await
            .unwrap();
        let feed: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM received_ref_updates")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(queued, 1, "notify acceptance must not reveal mirror state");
        assert_eq!(feed, 1, "notify acceptance must not reveal mirror state");
    }

    #[sqlx::test]
    async fn sync_notify_accepts_the_recorded_origin(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let peer = seed_signing_peer(&state).await;
        let origin_did = peer.did().to_string();
        state
            .db
            .upsert_mirror_repo_with_origin(
                "z6Mkfoo",
                "hello",
                "/mirror/hello.git",
                None,
                false,
                Some(&origin_did),
            )
            .await
            .unwrap();
        let router = crate::server::build_router(state);
        let resp = router
            .oneshot(real_signed_post(
                &peer,
                "/api/v1/sync/notify",
                &notify_body("z6Mkfoo/hello", &origin_did),
                "198.51.100.24:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let queued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sync_queue")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(queued, 1, "the recorded origin must still enqueue");
    }

    #[sqlx::test]
    async fn sync_notify_queues_canonical_collision_for_the_workers_decision(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let peer = seed_signing_peer(&state).await;
        let peer_did = peer.did().to_string();
        let now = chrono::Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO repos (id, name, owner_did, description, is_public, default_branch,
                                created_at, updated_at, disk_path)
             VALUES ($1, $2, $3, $4, TRUE, 'main', $5, $5, $6)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind("hello")
        .bind("did:key:z6Mkfoo")
        .bind("canonical")
        .bind(&now)
        .bind("/canonical/hello.git")
        .execute(&pool)
        .await
        .unwrap();
        let router = crate::server::build_router(state);
        let resp = router
            .oneshot(real_signed_post(
                &peer,
                "/api/v1/sync/notify",
                &notify_body("z6Mkfoo/hello", &peer_did),
                "198.51.100.25:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let queued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sync_queue")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            queued, 1,
            "notify acceptance must not reveal canonical state"
        );
    }

    #[sqlx::test]
    async fn sync_notify_response_does_not_distinguish_mirror_state(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let peer = seed_signing_peer(&state).await;
        let peer_did = peer.did().to_string();
        let router = crate::server::build_router(state.clone());
        let mut responses = Vec::new();
        for (i, ip) in [
            "198.51.100.30:5000",
            "198.51.100.31:5000",
            "198.51.100.32:5000",
        ]
        .into_iter()
        .enumerate()
        {
            if i == 1 {
                state
                    .db
                    .upsert_mirror_repo_with_origin(
                        "z6Mkfoo",
                        "states",
                        "/mirror/states.git",
                        None,
                        true,
                        Some("did:key:z6MkOtherOrigin"),
                    )
                    .await
                    .unwrap();
            } else if i == 2 {
                sqlx::query("DELETE FROM repos WHERE id = 'z6Mkfoo/states'")
                    .execute(&pool)
                    .await
                    .unwrap();
                let now = chrono::Utc::now().to_rfc3339();
                sqlx::query(
                    "INSERT INTO repos (id, name, owner_did, description, is_public, default_branch,
                                        created_at, updated_at, disk_path)
                     VALUES ($1, 'states', 'did:key:z6Mkfoo', 'canonical', FALSE, 'main', $2, $2, '/canonical/states.git')",
                )
                .bind(uuid::Uuid::new_v4().to_string())
                .bind(&now)
                .execute(&pool)
                .await
                .unwrap();
            }
            let resp = router
                .clone()
                .oneshot(real_signed_post(
                    &peer,
                    "/api/v1/sync/notify",
                    &notify_body("z6Mkfoo/states", &peer_did),
                    ip,
                ))
                .await
                .unwrap();
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            responses.push((status, body));
        }
        assert_eq!(responses[0].0, StatusCode::OK);
        assert_eq!(responses[0], responses[1]);
        assert_eq!(responses[0], responses[2]);
    }

    #[sqlx::test]
    async fn sync_notify_canonicalizes_a_full_did_queue_spelling(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let db = state.db.clone();
        let peer = seed_signing_peer(&state).await;
        let peer_did = peer.did().to_string();
        let router = crate::server::build_router(state);
        let resp = router
            .oneshot(real_signed_post(
                &peer,
                "/api/v1/sync/notify",
                &notify_body("did:key:z6Mkfoo/hello", &peer_did),
                "198.51.100.33:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let queued = db.dequeue_pending_syncs(100).await.unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].repo, "z6Mkfoo/hello");
        let feed: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM received_ref_updates WHERE repo = $1")
                .bind("did:key:z6Mkfoo/hello")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            feed, 1,
            "the feed must keep the wire spelling exactly as gossip ingest does"
        );
    }

    #[sqlx::test]
    async fn sync_notify_preserves_origin_timestamp_for_sync_lag(pool: PgPool) {
        let state = test_state(pool).await;
        let db = state.db.clone();
        let peer = seed_signing_peer(&state).await;
        let peer_did = peer.did().to_string();
        // Distinct publish and land instants: the feed row must carry publish
        // semantics while only the queue row sees lag_origin.
        let timestamp = "2026-08-16T00:00:00Z";
        let lag_origin = "2026-08-15T23:59:00Z";
        let body = serde_json::json!({
            "repo": "z6Mkfoo/timestamped",
            "ref_name": "refs/heads/main",
            "new_sha": "0000000000000000000000000000000000000000",
            "node_did": peer_did,
            "timestamp": timestamp,
            "lag_origin": lag_origin,
        })
        .to_string();
        let router = crate::server::build_router(state);

        let resp = router
            .oneshot(real_signed_post(
                &peer,
                "/api/v1/sync/notify",
                &body,
                "198.51.100.23:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let queued = db.dequeue_pending_syncs(100).await.unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].origin_timestamp.as_deref(), Some(lag_origin));
        let feed = db
            .list_ref_updates_keyset(Some("z6Mkfoo/timestamped"), 10, None)
            .await
            .unwrap();
        assert_eq!(
            feed.iter()
                .find(|u| u.repo == "z6Mkfoo/timestamped")
                .map(|u| u.timestamp.as_str()),
            Some(timestamp),
            "the feed row must keep publish semantics, matching gossip ingest"
        );
    }

    #[sqlx::test]
    async fn sync_notify_field_validation_precedes_the_peer_lookup(pool: PgPool) {
        // Ordering: wire-field validation is deliberately cheaper than the peer
        // database lookup, so malformed input is refused before the known-peer
        // decision even when the DID is unknown. Both answers are the same 400
        // class; this test pins only which validation owns the reason.
        let state = test_state(pool).await;
        let stranger = Keypair::generate().did().to_string();
        let router = crate::server::build_router(state);
        let resp = router
            .oneshot(unsigned_post(
                "/api/v1/sync/notify",
                &notify_body("a//tmp/gitlawb-probe", &stranger),
                "198.51.100.23:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(
            body.contains("repo"),
            "structural validation must fire before the peer lookup: {body}"
        );
    }

    #[sqlx::test]
    async fn sync_notify_rejects_malformed_or_oversized_ref_update_fields(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        // Signed, because an unsigned notify never writes a feed row.
        let peer = seed_signing_peer(&state).await;
        let peer_did = peer.did().to_string();
        let router = crate::server::build_router(state);
        let oversized_ref = format!("refs/heads/{}", "x".repeat(2_000));
        let oversized_did = format!("did:key:{}", "z".repeat(300));
        let oversized_cert = "c".repeat(129);
        let cases: Vec<(&str, serde_json::Value)> = vec![
            (
                "oversized ref_name",
                serde_json::json!({ "ref_name": oversized_ref }),
            ),
            (
                "malformed ref_name",
                serde_json::json!({ "ref_name": "refs/heads/a..b" }),
            ),
            (
                "malformed new_sha",
                serde_json::json!({ "new_sha": "not-a-sha" }),
            ),
            ("malformed old_sha", serde_json::json!({ "old_sha": "0" })),
            ("empty old_sha", serde_json::json!({ "old_sha": "" })),
            ("empty pusher_did", serde_json::json!({ "pusher_did": "" })),
            (
                "oversized pusher_did",
                serde_json::json!({ "pusher_did": oversized_did }),
            ),
            (
                "unsupported owner_did",
                serde_json::json!({ "owner_did": "did:unsupported:x" }),
            ),
            (
                "malformed timestamp",
                serde_json::json!({ "timestamp": "not-a-time" }),
            ),
            (
                "malformed lag_origin",
                serde_json::json!({ "lag_origin": "not-a-time" }),
            ),
            (
                "oversized cert_id",
                serde_json::json!({ "cert_id": oversized_cert }),
            ),
        ];

        for (i, (label, patch)) in cases.iter().enumerate() {
            let mut body = serde_json::json!({
                "repo": "z6Mkfoo/hello",
                "ref_name": "refs/heads/main",
                "new_sha": "0000000000000000000000000000000000000000",
                "node_did": peer_did,
            });
            let object = body.as_object_mut().expect("notify body object");
            for (key, value) in patch.as_object().expect("patch object") {
                object.insert(key.clone(), value.clone());
            }
            let ip = format!("198.51.100.{}:5000", 60 + i);
            let resp = router
                .clone()
                .oneshot(real_signed_post(
                    &peer,
                    "/api/v1/sync/notify",
                    &body.to_string(),
                    &ip,
                ))
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "{label} must reject before either write"
            );
        }

        let queued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sync_queue")
            .fetch_one(&pool)
            .await
            .unwrap();
        let feed: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM received_ref_updates")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(queued, 0, "malformed input must not enqueue sync work");
        assert_eq!(feed, 0, "malformed input must not seed the ref-update feed");
    }

    #[sqlx::test]
    async fn sync_notify_rejects_a_padded_body_before_json_parse(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let peer_did = seed_peer(&state).await;
        let body = serde_json::json!({
            "repo": "z6Mkfoo/hello",
            "ref_name": "refs/heads/main",
            "new_sha": "0000000000000000000000000000000000000000",
            "node_did": peer_did,
            "padding": "x".repeat(crate::db::MAX_REF_UPDATE_WIRE_BYTES),
        })
        .to_string();
        assert!(body.len() > crate::db::MAX_REF_UPDATE_WIRE_BYTES);
        let router = crate::server::build_router(state);

        let resp = router
            .oneshot(unsigned_post(
                "/api/v1/sync/notify",
                &body,
                "198.51.100.81:5000",
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "padded body must be refused before JSON parsing"
        );
        let queued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sync_queue")
            .fetch_one(&pool)
            .await
            .unwrap();
        let feed: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM received_ref_updates")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(queued, 0, "a padded frame must not enqueue sync work");
        assert_eq!(feed, 0, "a padded frame must not seed the ref-update feed");
    }

    #[sqlx::test]
    async fn sync_notify_accepts_sha256_object_ids_and_omitted_legacy_fields(pool: PgPool) {
        let state = test_state(pool).await;
        let db = state.db.clone();
        let peer = seed_signing_peer(&state).await;
        let peer_did = peer.did().to_string();
        let body = serde_json::json!({
            "repo": "z6Mkfoo/sha256repo",
            "ref_name": "refs/heads/main",
            "new_sha": "a".repeat(64),
            "node_did": peer_did,
        })
        .to_string();
        let router = crate::server::build_router(state);
        let resp = router
            .oneshot(real_signed_post(
                &peer,
                "/api/v1/sync/notify",
                &body,
                "198.51.100.80:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let queued = db.dequeue_pending_syncs(10).await.unwrap();
        assert_eq!(queued.len(), 1, "the sha256 object id must queue");
        let feed = db
            .list_ref_updates_keyset(Some("z6Mkfoo/sha256repo"), 10, None)
            .await
            .unwrap();
        assert_eq!(feed.len(), 1);
        assert_eq!(feed[0].new_sha.len(), 64);
        assert_eq!(feed[0].old_sha, "", "omitted legacy old_sha stays empty");
        assert_eq!(
            feed[0].pusher_did, "",
            "omitted legacy pusher_did stays empty"
        );
    }

    #[sqlx::test]
    async fn unsigned_announce_then_notify_cannot_queue_a_repos_dir_escape(pool: PgPool) {
        // The reachability case for #272, committed in its attack form. Two
        // unsigned requests through the shipped router, no signature and no
        // config change: announce the attacker's own DID (which is what makes
        // them a "known peer"), then notify with `a/<abs>/gitlawb-probe`. That
        // slug used to reach PathBuf::join in the sync worker, where the
        // absolute second component discarded repos_dir and planted a mirror at
        // /<abs>/gitlawb-probe.git. The notify must now be refused outright.
        //
        // This has to run over crate::server::build_router rather than a
        // directly mounted handler: the point of the test is that the default
        // layer stack (optional_signature, not require_signature) leaves the
        // route open, so mounting the handler alone would assert nothing about
        // reachability.
        let state = test_state(pool).await;
        let db = state.db.clone();
        let attacker = Keypair::generate().did().to_string();
        let router = crate::server::build_router(state);

        let announce =
            format!(r#"{{"did":"{attacker}","http_url":"https://attacker.example.com"}}"#);
        let resp = router
            .clone()
            .oneshot(unsigned_post(
                "/api/v1/peers/announce",
                &announce,
                "198.51.100.40:5000",
            ))
            .await
            .unwrap();
        // Asserted, not assumed: this plan does not change announce, and the
        // whole attack rests on an unsigned announce still succeeding.
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "unsigned announce still admits an attacker-generated DID"
        );

        let outside = tempfile::TempDir::new().unwrap();
        let escape_dir = outside.path().join("gitlawb-probe");
        let slug = format!("a/{}", escape_dir.display());
        let resp = router
            .oneshot(unsigned_post(
                "/api/v1/sync/notify",
                &notify_body(&slug, &attacker),
                "198.51.100.41:5000",
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "notify must refuse the escaping slug {slug:?}"
        );

        let queued = db.dequeue_pending_syncs(100).await.unwrap();
        assert!(
            queued.is_empty(),
            "sync_queue must stay empty, got {:?}",
            queued.iter().map(|q| &q.repo).collect::<Vec<_>>()
        );
        assert!(
            !escape_dir.with_extension("git").exists(),
            "nothing may be written at the escape target"
        );
    }

    #[sqlx::test]
    async fn announce_still_accepts_unsigned_in_default_mode(pool: PgPool) {
        // must-not-over-reach: adding the brake must not tighten announce's
        // rolling-upgrade behavior — an unsigned announce with a public URL still
        // succeeds (it only gains the brake, which a single request is under).
        let state = test_state(pool).await;
        let did = Keypair::generate().did().to_string();
        let body = format!(r#"{{"did":"{did}","http_url":"https://peer.example.com"}}"#);
        let router = crate::server::build_router(state);
        let resp = router
            .oneshot(unsigned_post(
                "/api/v1/peers/announce",
                &body,
                "203.0.113.10:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// U1 (#273). An unsigned announce must not repoint an existing peer's row.
    ///
    /// Kills the unconditional `ON CONFLICT(did) DO UPDATE SET http_url = $2` in
    /// `Db::upsert_peer`. The failure message carries BOTH observed values,
    /// because the gate is the observed rewrite (2xx AND the attacker URL
    /// stored), not merely a failing assertion: a 429 from the peer-write brake,
    /// a fixture URL `is_public_http_url` rejects, or a DB error would all read
    /// as "assertion failed" while proving nothing about this defect.
    #[sqlx::test]
    async fn unsigned_announce_cannot_repoint_an_existing_peer(pool: PgPool) {
        const HONEST: &str = "https://honest-peer.example.com";
        const ATTACKER: &str = "https://attacker.example.com";

        let state = test_state(pool).await;
        let did = Keypair::generate().did().to_string();
        state
            .db
            .upsert_peer(&did, HONEST, crate::db::PeerWriteAuthority::Unproven)
            .await
            .unwrap();

        let stored_url = |peers: Vec<crate::db::PeerRecord>| {
            peers.into_iter().find(|p| p.did == did).map(|p| p.http_url)
        };
        assert_eq!(
            stored_url(state.db.list_peers().await.unwrap()).as_deref(),
            Some(HONEST),
            "seed did not take; the case below would pass vacuously"
        );

        // Clone before build_router consumes state, so the row can be read back.
        let db = state.db.clone();
        let body = format!(r#"{{"did":"{did}","http_url":"{ATTACKER}"}}"#);
        let resp = crate::server::build_router(state)
            .oneshot(unsigned_post(
                "/api/v1/peers/announce",
                &body,
                "203.0.113.77:5000",
            ))
            .await
            .unwrap();
        let status = resp.status();
        let stored = stored_url(db.list_peers().await.unwrap())
            .expect("peer row vanished; neither the allowed nor the denied outcome");

        assert_eq!(
            stored, HONEST,
            "unsigned announce repointed an existing peer (observed status {status}, stored http_url {stored})"
        );
    }

    // Build a request carrying a REAL RFC 9421 signature (not just an injected
    // extension), so it passes require_signature on the full production router.
    fn real_signed_trigger(peer: &str) -> Request<Body> {
        let kp = Keypair::generate();
        let body = b"{}";
        let s = sign_request(&kp, "POST", "/api/v1/sync/trigger", body);
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/sync/trigger")
            .header(header::CONTENT_TYPE, "application/json")
            .header("content-digest", s.content_digest)
            .header("signature-input", s.signature_input)
            .header("signature", s.signature)
            .body(Body::from(body.to_vec()))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
        req
    }

    #[sqlx::test]
    async fn sync_trigger_admits_real_signature_through_full_router(pool: PgPool) {
        // The positive path through the REAL gate: a validly-signed trigger passes
        // require_signature on the full router and reaches the handler (no peers
        // seeded → 200), in BOTH config modes.
        let state = test_state(pool.clone()).await;
        let resp = crate::server::build_router(state)
            .oneshot(real_signed_trigger("203.0.113.30:5000"))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a real signature must reach the handler (default mode)"
        );

        let mut state = test_state(pool).await;
        require_signed_peer_writes(&mut state);
        let resp = crate::server::build_router(state)
            .oneshot(real_signed_trigger("203.0.113.30:5001"))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a real signature must reach the handler (signed-writes mode)"
        );
    }

    #[sqlx::test]
    async fn announce_flood_is_throttled(pool: PgPool) {
        // The peer_write brake covers /peers/announce too (co-benefit): limit 1,
        // first unsigned announce from an IP is 200, the second from that IP 429.
        let mut state = test_state(pool).await;
        state.peer_write_rate_limiter = RateLimiter::new(1, Duration::from_secs(3600));
        state.push_limiter_trust = TrustedProxy::None;
        let did = Keypair::generate().did().to_string();
        let body = format!(r#"{{"did":"{did}","http_url":"https://peer.example.com"}}"#);
        let router = crate::server::build_router(state);
        let ip = "203.0.113.31:5000";
        assert_eq!(
            router
                .clone()
                .oneshot(unsigned_post("/api/v1/peers/announce", &body, ip))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            router
                .oneshot(unsigned_post("/api/v1/peers/announce", &body, ip))
                .await
                .unwrap()
                .status(),
            StatusCode::TOO_MANY_REQUESTS,
            "announce must be braked by the peer_write limiter"
        );
    }

    #[sqlx::test]
    async fn sync_trigger_429_body_is_generic_not_push(pool: PgPool) {
        // The shared 429 middleware now serves the sync routes, so its body must
        // not claim "push" (RED before the message was genericized).
        let mut state = test_state(pool).await;
        state.sync_trigger_rate_limiter = RateLimiter::new(1, Duration::from_secs(3600));
        state.push_limiter_trust = TrustedProxy::None;
        let peer = "203.0.113.32:5000";
        assert!(
            state
                .sync_trigger_rate_limiter
                .check(&peer.parse::<SocketAddr>().unwrap().ip().to_string())
                .await
        );
        let router = crate::server::build_router(state);
        let resp = router
            .oneshot(unsigned_post("/api/v1/sync/trigger", "{}", peer))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        // The brake shares 429 with the ledger's `signature_ledger_full` on
        // this route group, so the code is what tells a client which one it
        // hit. Asserted end-to-end here, through the real router.
        assert_eq!(
            resp.headers()
                .get("x-twigpine-error")
                .and_then(|v| v.to_str().ok()),
            Some("rate_limited"),
        );
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.contains("rate limit exceeded"), "429 body: {s:?}");
        assert!(
            !s.contains("push"),
            "a 429 on a sync route must not say 'push': {s:?}"
        );
    }

    // ── #273: the announce authority contract ─────────────────────────────────
    //
    // U4 drives the handler mounted alone, because signed_request_as injects an
    // AuthenticatedDid extension without a real signature and require_signature
    // would reject that on the full router. U5 then proves the same properties
    // through build_router with REAL RFC 9421 signatures, where a signature can
    // be pointed at a row it does not own.

    const OWNER_URL: &str = "https://owner-peer.example.com";
    const MOVED_URL: &str = "https://moved-peer.example.com";
    const HIJACK_URL: &str = "https://hijacker.example.com";
    const WEB_DID: &str = "did:web:squatter.example.com";
    const KEYID_MISMATCH: &str = "Signature keyid must match announced DID";

    /// Every column a consumer sees, so a case that claims "unchanged" compares
    /// the whole row rather than the one field it happened to think of.
    type PeerSnapshot = (String, String, Option<String>, bool, String);

    async fn snapshot(db: &crate::db::Db, did: &str) -> Option<PeerSnapshot> {
        db.list_peers()
            .await
            .unwrap()
            .into_iter()
            .find(|p| p.did == did)
            .map(|p| {
                (
                    p.did,
                    p.http_url,
                    p.last_seen,
                    p.last_ping_ok,
                    p.announced_at,
                )
            })
    }

    /// Seed a peer row that has EARNED reachability, asserting the seed took,
    /// so no case below can pass vacuously against a row that was never written
    /// or against a flag that was already false. Without the granted ping a
    /// "must be unreachable after this" assertion compares false to false and
    /// stays green with the production code that clears the flag removed.
    async fn seed_peer_row(state: &AppState, did: &str, url: &str) -> PeerSnapshot {
        state
            .db
            .upsert_peer(did, url, crate::db::PeerWriteAuthority::Unproven)
            .await
            .expect("seed");
        state.db.mark_peer_ping(did, true).await.expect("seed ping");
        let seeded = snapshot(&state.db, did).await.expect("seed did not take");
        assert_eq!(seeded.1, url, "seed did not take");
        assert!(
            seeded.3,
            "the seeded row must start reachable, or a later unreachable assertion is vacuous"
        );
        seeded
    }

    /// Status, error code, and message together, so a denial is asserted by its
    /// exact class and stated reason rather than by "not 2xx".
    async fn status_and_error(resp: axum::response::Response) -> (StatusCode, String, String) {
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
            panic!(
                "error body must be JSON: {}",
                String::from_utf8_lossy(&bytes)
            )
        });
        let field = |k: &str| v[k].as_str().unwrap_or_default().to_string();
        (status, field("error"), field("message"))
    }

    fn announce_body(did: &str, url: &str) -> String {
        format!(r#"{{"did":"{did}","http_url":"{url}"}}"#)
    }

    fn announce_only(state: AppState) -> Router {
        Router::new()
            .route("/api/v1/peers/announce", post(super::announce))
            .with_state(state)
    }

    fn announce_as(did: &str, body: &str) -> Request<Body> {
        signed_request_as(
            did,
            Method::POST,
            "/api/v1/peers/announce",
            Body::from(body.to_string()),
        )
    }

    #[sqlx::test]
    async fn announce_rejects_localhost_subdomains_with_an_accurate_error(pool: PgPool) {
        let state = test_state(pool).await;
        let did = Keypair::generate().did().to_string();
        let resp = announce_only(state.clone())
            .oneshot(announce_as(
                &did,
                &announce_body(&did, "https://node.localhost:7545"),
            ))
            .await
            .unwrap();

        let (status, error, message) = status_and_error(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error, "bad_request");
        assert_eq!(
            message,
            format!(
                "http_url {}",
                crate::api::peers::PUBLIC_HTTP_URL_REQUIREMENT
            )
        );
        assert!(
            snapshot(&state.db, &did).await.is_none(),
            "a rejected .localhost announce must leave no row behind"
        );
    }

    /// U4 scenario 1, and the first test the keyid branch has ever had: a caller
    /// who proved control of one DID must not announce another's. Kills
    /// neutralizing the handler's keyid comparison, and kills demoting this
    /// denial back to the 400 validation class where the unsigned repoint below
    /// is a 403 for the same reason.
    #[sqlx::test]
    async fn announce_keyid_mismatch_is_a_403_denial(pool: PgPool) {
        let state = test_state(pool).await;
        let victim = Keypair::generate().did().to_string();
        let hijacker = Keypair::generate().did().to_string();
        let before = seed_peer_row(&state, &victim, OWNER_URL).await;

        let resp = announce_only(state.clone())
            .oneshot(announce_as(&hijacker, &announce_body(&victim, HIJACK_URL)))
            .await
            .unwrap();

        let (status, code, message) = status_and_error(resp).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "a proof spent on another DID's row is an authority refusal: {message}"
        );
        assert_eq!(code, "forbidden", "denial body must name the 403 class");
        assert!(
            message.contains(KEYID_MISMATCH),
            "the denial must name the keyid mismatch, got {message:?}"
        );
        assert_eq!(
            snapshot(&state.db, &victim).await.expect("row vanished"),
            before,
            "the stored row must be byte-identical after a refused announce"
        );
    }

    /// U4 scenario 2: the allowed signed case. A caller whose keyid IS the row
    /// repoints it. Kills a gate that refuses proven writes too.
    #[sqlx::test]
    async fn announce_with_matching_keyid_repoints_its_own_row(pool: PgPool) {
        let state = test_state(pool).await;
        let owner = Keypair::generate().did().to_string();
        seed_peer_row(&state, &owner, OWNER_URL).await;

        let resp = announce_only(state.clone())
            .oneshot(announce_as(&owner, &announce_body(&owner, MOVED_URL)))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let after = snapshot(&state.db, &owner).await.expect("row vanished");
        assert_eq!(after.1, MOVED_URL, "a proven repoint must land");
    }

    /// U4 scenario 3: an unsigned caller cannot move an existing row, and the
    /// refusal renders as a 403 with its reason, never as a 500 or as success.
    #[sqlx::test]
    async fn announce_unsigned_repoint_is_a_403_denial(pool: PgPool) {
        let state = test_state(pool).await;
        let victim = Keypair::generate().did().to_string();
        let before = seed_peer_row(&state, &victim, OWNER_URL).await;

        let resp = announce_only(state.clone())
            .oneshot(unsigned_post(
                "/api/v1/peers/announce",
                &announce_body(&victim, HIJACK_URL),
                "203.0.113.90:5000",
            ))
            .await
            .unwrap();

        let (status, code, message) = status_and_error(resp).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "an unproven repoint is an authority refusal: {message}"
        );
        assert_eq!(code, "forbidden", "denial body must name the 403 class");
        assert!(
            message.contains("unproven announce cannot change an existing peer"),
            "the denial must name the repoint refusal, got {message:?}"
        );
        assert_eq!(
            snapshot(&state.db, &victim).await.expect("row vanished"),
            before,
            "the stored row must be byte-identical after a refused repoint"
        );
    }

    /// U4 scenarios 4 and 5, the allowed unsigned class: discovery of an unseen
    /// did:key still inserts, and an honest peer re-announcing the IDENTICAL URL
    /// still refreshes liveness. The URL is reused byte for byte because the
    /// comparison is exact, so a trailing slash would make this pass as a
    /// repoint rejection instead. Kills a gate widened until it breaks
    /// discovery or honest re-announces.
    #[sqlx::test]
    async fn announce_unsigned_insert_and_identical_url_reannounce_are_accepted(pool: PgPool) {
        let state = test_state(pool).await;
        let did = Keypair::generate().did().to_string();
        let body = announce_body(&did, OWNER_URL);

        let resp = announce_only(state.clone())
            .oneshot(unsigned_post(
                "/api/v1/peers/announce",
                &body,
                "203.0.113.91:5000",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "discovery must stay open");
        let before = snapshot(&state.db, &did).await.expect("row not inserted");
        assert_eq!(before.1, OWNER_URL);
        assert!(!before.3, "a never-probed peer inserts unreachable");

        let resp = announce_only(state.clone())
            .oneshot(unsigned_post(
                "/api/v1/peers/announce",
                &body,
                "203.0.113.92:5000",
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "an identical-URL re-announce is a liveness signal, not a repoint"
        );
        let after = snapshot(&state.db, &did).await.expect("row vanished");
        assert_eq!(after.1, OWNER_URL, "URL untouched");
        assert_eq!(after.3, before.3, "reachability untouched");
        assert_eq!(after.4, before.4, "announced_at untouched");
        let parse = |s: &Option<String>| {
            chrono::DateTime::parse_from_rfc3339(s.as_deref().expect("last_seen is set")).unwrap()
        };
        assert!(
            parse(&after.2) > parse(&before.2),
            "a same-URL re-announce must advance last_seen"
        );
    }

    /// U4 scenario 6 (R8): a DID method that can never authenticate is refused
    /// in the 400 validation class, with nothing written. This one IS about the
    /// input's form, not the caller's authority, which is why it is not a 403.
    #[sqlx::test]
    async fn announce_of_a_did_web_is_a_400_validation_failure(pool: PgPool) {
        let state = test_state(pool).await;

        let resp = announce_only(state.clone())
            .oneshot(unsigned_post(
                "/api/v1/peers/announce",
                &announce_body(WEB_DID, OWNER_URL),
                "203.0.113.93:5000",
            ))
            .await
            .unwrap();

        let (status, code, message) = status_and_error(resp).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "an unsupported DID method is a validation failure: {message}"
        );
        assert_eq!(code, "bad_request");
        assert!(
            message.contains("methodNotSupported"),
            "the rejection must carry the methodNotSupported shape, got {message:?}"
        );
        assert!(
            snapshot(&state.db, WEB_DID).await.is_none(),
            "a rejected announce must leave no row behind"
        );
    }

    /// The sibling of the case above, and the one it must not swallow: the
    /// method IS did:key, so methodNotSupported would be a false statement
    /// about the input. The value is the W3C secp256k1 did:key test vector,
    /// which decodes cleanly and is simply not an ed25519 key. Still the 400
    /// validation class, still nothing written.
    #[sqlx::test]
    async fn announce_of_an_unresolvable_did_key_is_a_400_with_the_cause(pool: PgPool) {
        let state = test_state(pool).await;
        let did = "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme";

        let resp = announce_only(state.clone())
            .oneshot(unsigned_post(
                "/api/v1/peers/announce",
                &announce_body(did, OWNER_URL),
                "203.0.113.99:5000",
            ))
            .await
            .unwrap();

        let (status, code, message) = status_and_error(resp).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "an unresolvable did:key is a validation failure: {message}"
        );
        assert_eq!(
            code, "unresolvable_did",
            "the code must name the cause, the same way the signed path does for a keyid it \
             cannot resolve; a client distinguishing this from the other 400s on this route \
             must not have to substring-match the message: {message:?}"
        );
        assert!(
            message.contains("cannot resolve DID"),
            "the rejection must report resolution, not method support, got {message:?}"
        );
        assert!(
            snapshot(&state.db, did).await.is_none(),
            "a rejected announce must leave no row behind"
        );
    }

    // ── U5: the same matrix through the production router, real signatures ────

    /// An announce carrying a REAL RFC 9421 signature, signed AS `kp` while the
    /// body names whatever DID the caller chooses. That split is the point: it
    /// is what lets a valid signature be pointed at a row it does not own,
    /// which is the RUSTSEC-2022-0009 shape.
    fn real_signed_announce(kp: &Keypair, body: &str, peer: &str) -> Request<Body> {
        real_signed_post(kp, "/api/v1/peers/announce", body, peer)
    }

    /// U5 scenario 1: the lowest-privilege caller there is, fully
    /// unauthenticated, still seeds an unseen did:key row through the whole
    /// production stack.
    #[sqlx::test]
    async fn router_unsigned_announce_inserts_an_unseen_did(pool: PgPool) {
        let state = test_state(pool).await;
        let did = Keypair::generate().did().to_string();
        let db = state.db.clone();

        let resp = crate::server::build_router(state)
            .oneshot(unsigned_post(
                "/api/v1/peers/announce",
                &announce_body(&did, OWNER_URL),
                "203.0.113.94:5000",
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let row = snapshot(&db, &did).await.expect("row not inserted");
        assert_eq!(row.1, OWNER_URL);
    }

    /// U5 scenario 2: the defect this change closes, driven end to end. An
    /// unsigned repoint is refused with its reason and the row does not move.
    /// Kills reverting the unproven arm to an unconditional DO UPDATE.
    #[sqlx::test]
    async fn router_unsigned_announce_cannot_repoint_an_existing_row(pool: PgPool) {
        let state = test_state(pool).await;
        let victim = Keypair::generate().did().to_string();
        let before = seed_peer_row(&state, &victim, OWNER_URL).await;
        let db = state.db.clone();

        let resp = crate::server::build_router(state)
            .oneshot(unsigned_post(
                "/api/v1/peers/announce",
                &announce_body(&victim, HIJACK_URL),
                "203.0.113.95:5000",
            ))
            .await
            .unwrap();

        // The row assertion leads: the property is that the row does not move.
        // A response-class regression is a second, separate failure below.
        let (status, code, message) = status_and_error(resp).await;
        assert_eq!(
            snapshot(&db, &victim).await.expect("row vanished"),
            before,
            "the stored row must be byte-identical after a refused unsigned repoint \
             (observed status {status})"
        );
        assert_eq!(status, StatusCode::FORBIDDEN, "observed body: {message}");
        assert_eq!(code, "forbidden");
    }

    /// U5 scenario 3: the allowed signed case through the real verification
    /// middleware. The row was seeded under this keypair's own did:key, so the
    /// signature names the row it moves.
    #[sqlx::test]
    async fn router_signature_from_the_rows_own_did_repoints_it(pool: PgPool) {
        let state = test_state(pool).await;
        let owner = Keypair::generate();
        let owner_did = owner.did().to_string();
        seed_peer_row(&state, &owner_did, OWNER_URL).await;
        let db = state.db.clone();

        let resp = crate::server::build_router(state)
            .oneshot(real_signed_announce(
                &owner,
                &announce_body(&owner_did, MOVED_URL),
                "203.0.113.96:5000",
            ))
            .await
            .unwrap();

        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a real signature from the row's own DID must be admitted"
        );
        let row = snapshot(&db, &owner_did).await.expect("row vanished");
        assert_eq!(row.1, MOVED_URL, "a proven repoint must land");
        assert!(
            !row.3,
            "a repointed peer must re-earn reachability even when the repoint is signed"
        );
    }

    /// U5 scenario 4, the RUSTSEC-2022-0009 shape: a signature that verifies
    /// perfectly, spent on a row it does not own. The key must be bound to the
    /// ROW, not to anything the request carries. The assertion names the keyid
    /// denial specifically, because the boundary's own DID comparison would
    /// also refuse this write, so a status-only assertion would stay green with
    /// the handler branch neutralized.
    #[sqlx::test]
    async fn router_signature_from_another_did_cannot_repoint_this_row(pool: PgPool) {
        let state = test_state(pool).await;
        let victim = Keypair::generate().did().to_string();
        let hijacker = Keypair::generate();
        let before = seed_peer_row(&state, &victim, OWNER_URL).await;
        let db = state.db.clone();

        let resp = crate::server::build_router(state)
            .oneshot(real_signed_announce(
                &hijacker,
                &announce_body(&victim, HIJACK_URL),
                "203.0.113.97:5000",
            ))
            .await
            .unwrap();

        let (status, code, message) = status_and_error(resp).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "a valid signature over another DID's row must be refused: {message}"
        );
        assert_eq!(code, "forbidden");
        assert!(
            message.contains(KEYID_MISMATCH),
            "the denial must name the keyid mismatch, got {message:?}"
        );
        assert_eq!(
            snapshot(&db, &victim).await.expect("row vanished"),
            before,
            "the stored row must be byte-identical after a mismatched signature"
        );
    }

    /// U5 scenario 5: an honest unsigned peer re-announcing the identical URL
    /// through the full stack refreshes last_seen and moves nothing else. The
    /// seeded string is reused byte for byte, since the comparison is exact.
    #[sqlx::test]
    async fn router_unsigned_identical_url_reannounce_refreshes_last_seen(pool: PgPool) {
        let state = test_state(pool).await;
        let did = Keypair::generate().did().to_string();
        let before = seed_peer_row(&state, &did, OWNER_URL).await;
        let db = state.db.clone();

        let resp = crate::server::build_router(state)
            .oneshot(unsigned_post(
                "/api/v1/peers/announce",
                &announce_body(&did, OWNER_URL),
                "203.0.113.98:5000",
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let after = snapshot(&db, &did).await.expect("row vanished");
        assert_eq!(after.1, OWNER_URL, "URL untouched");
        assert_eq!(after.3, before.3, "reachability untouched");
        assert_eq!(after.4, before.4, "announced_at untouched");
        let parse = |s: &Option<String>| {
            chrono::DateTime::parse_from_rfc3339(s.as_deref().expect("last_seen is set")).unwrap()
        };
        assert!(
            parse(&after.2) > parse(&before.2),
            "a same-URL re-announce must advance last_seen"
        );
    }

    /// U5 scenario 6 (R8) through the full stack: a did:web announce is refused
    /// in the validation class and writes nothing. Such a row could never be
    /// corrected by anyone, since only a did:key can ever satisfy the proven
    /// path. Kills neutralizing the method gate on the unproven arm.
    #[sqlx::test]
    async fn router_unsigned_announce_of_a_did_web_is_refused(pool: PgPool) {
        let state = test_state(pool).await;
        let db = state.db.clone();

        let resp = crate::server::build_router(state)
            .oneshot(unsigned_post(
                "/api/v1/peers/announce",
                &announce_body(WEB_DID, OWNER_URL),
                "203.0.113.99:5000",
            ))
            .await
            .unwrap();

        let (status, code, message) = status_and_error(resp).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "an unsupported DID method must be refused: {message}"
        );
        assert_eq!(code, "bad_request");
        assert!(
            message.contains("methodNotSupported"),
            "the rejection must carry the methodNotSupported shape, got {message:?}"
        );
        assert!(
            snapshot(&db, WEB_DID).await.is_none(),
            "a rejected announce must leave no row behind"
        );
    }

    /// U5, flag-on mode: with require_signed_peer_writes the write group moves
    /// under add_auth_layers, so the unsigned caller dies at the auth layer with
    /// a 401 instead of reaching the handler's 403. The authority rules
    /// themselves do not change: a signature over another DID's row is still
    /// refused, and the row's own key still moves it. The flag is applied BEFORE
    /// build_router, which reads it at build time.
    #[sqlx::test]
    async fn announce_authority_matrix_in_signed_writes_mode(pool: PgPool) {
        let mut state = test_state(pool).await;
        require_signed_peer_writes(&mut state);
        let owner = Keypair::generate();
        let owner_did = owner.did().to_string();
        let hijacker = Keypair::generate();
        let before = seed_peer_row(&state, &owner_did, OWNER_URL).await;
        let db = state.db.clone();
        let router = crate::server::build_router(state);

        let resp = router
            .clone()
            .oneshot(unsigned_post(
                "/api/v1/peers/announce",
                &announce_body(&owner_did, HIJACK_URL),
                "203.0.113.100:5000",
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "with the flag on, an unsigned announce dies at the auth layer"
        );
        assert_eq!(
            snapshot(&db, &owner_did).await.expect("row vanished"),
            before,
            "the row must be byte-identical after the 401"
        );

        let resp = router
            .clone()
            .oneshot(real_signed_announce(
                &hijacker,
                &announce_body(&owner_did, HIJACK_URL),
                "203.0.113.101:5000",
            ))
            .await
            .unwrap();
        let (status, _, message) = status_and_error(resp).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "a signature over another DID's row is still refused: {message}"
        );
        assert!(message.contains(KEYID_MISMATCH), "got {message:?}");
        assert_eq!(
            snapshot(&db, &owner_did).await.expect("row vanished"),
            before,
            "the row must be byte-identical after the mismatched signature"
        );

        let resp = router
            .oneshot(real_signed_announce(
                &owner,
                &announce_body(&owner_did, MOVED_URL),
                "203.0.113.102:5000",
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "the row's own key still moves it with the flag on"
        );
        assert_eq!(
            snapshot(&db, &owner_did).await.expect("row vanished").1,
            MOVED_URL
        );
    }

    #[sqlx::test]
    async fn sync_notify_stores_repeated_ref_update_once(pool: PgPool) {
        let state = test_state(pool).await;
        let peer_kp = Keypair::generate();
        let peer_did = peer_kp.did().to_string();
        let owner_did = Keypair::generate().did().to_string();
        let owner_short = owner_did.split(':').next_back().unwrap().to_string();
        let repo = format!("{owner_short}/dup-repo");

        state
            .db
            .upsert_peer(
                &peer_did,
                "https://peer.example",
                crate::db::PeerWriteAuthority::Proven(&peer_did),
            )
            .await
            .expect("register peer");

        let ts = chrono::Utc::now().to_rfc3339();
        let make_req = || super::NotifyRequest {
            repo: repo.clone(),
            node_did: peer_did.clone(),
            ref_name: "refs/heads/main".to_string(),
            new_sha: "1111111111111111111111111111111111111111".to_string(),
            pusher_did: Some(owner_did.clone()),
            owner_did: Some(owner_did.clone()),
            old_sha: Some("0000000000000000000000000000000000000000".to_string()),
            timestamp: Some(ts.clone()),
            cert_id: None,
            lag_origin: None,
        };

        // Call notify_sync twice with the exact same signed ref-update payload.
        for _ in 0..2 {
            let res = super::notify_sync(
                axum::extract::State(state.clone()),
                Some(Extension(crate::auth::AuthenticatedDid(peer_did.clone()))),
                axum::Json(make_req()),
            )
            .await;
            let body = res.expect("notify_sync should accept the notification").0;
            assert_eq!(
                body,
                serde_json::json!({"status":"ok","queued":true,"repo":repo})
            );
        }

        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM received_ref_updates WHERE node_did = $1 AND repo = $2 AND ref_name = $3 AND new_sha = $4",
        )
        .bind(&peer_did)
        .bind(&repo)
        .bind("refs/heads/main")
        .bind("1111111111111111111111111111111111111111")
        .fetch_one(state.db.pool())
        .await
        .unwrap();
        assert_eq!(
            count, 1,
            "expected one row for a repeated sync notification"
        );
    }
    #[cfg(feature = "p2p")]
    #[sqlx::test]
    async fn sync_notify_and_gossip_store_the_same_ref_update_once(pool: PgPool) {
        for gossip_first in [true, false] {
            let state = test_state(pool.clone()).await;
            let peer_kp = Keypair::generate();
            let peer_did = peer_kp.did().to_string();
            let owner_did = Keypair::generate().did().to_string();
            let owner_short = owner_did.split(':').next_back().unwrap().to_string();
            let repo = format!("{owner_short}/dup-repo");
            state
                .db
                .upsert_peer(
                    &peer_did,
                    "https://peer.example",
                    crate::db::PeerWriteAuthority::Proven(&peer_did),
                )
                .await
                .expect("register peer");

            let ts = chrono::Utc::now().to_rfc3339();
            let mut event = crate::p2p::RefUpdateEvent {
                v: crate::p2p::CURRENT_REF_UPDATE_VERSION,
                node_did: peer_did.clone(),
                pusher_did: owner_did.clone(),
                repo: repo.clone(),
                owner_did: Some(owner_did.clone()),
                ref_name: "refs/heads/main".into(),
                old_sha: "0".repeat(40),
                new_sha: "1".repeat(40),
                timestamp: ts.clone(),
                lag_origin: Some(ts.clone()),
                cert_id: None,
                cid: None,
                sig: None,
            };
            event.sig =
                Some(peer_kp.sign_b64(&crate::ref_update_event::signing_bytes(&event).unwrap()));
            let bytes = serde_json::to_vec(&event).unwrap();
            let guard = crate::p2p::ReplayGuard::new();
            let limiters = crate::p2p::IngestLimiters::new();
            let source = libp2p_core::PeerId::random();

            let http = |timestamp: String| {
                let req = super::NotifyRequest {
                    repo: repo.clone(),
                    ref_name: "refs/heads/main".into(),
                    new_sha: "1".repeat(40),
                    node_did: peer_did.clone(),
                    pusher_did: Some(owner_did.clone()),
                    old_sha: Some("0".repeat(40)),
                    timestamp: Some(timestamp),
                    lag_origin: Some(ts.clone()),
                    cert_id: None,
                    owner_did: Some(owner_did.clone()),
                };
                super::notify_sync(
                    axum::extract::State(state.clone()),
                    Some(Extension(crate::auth::AuthenticatedDid(peer_did.clone()))),
                    axum::Json(req),
                )
            };
            let count = || async {
                sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM received_ref_updates WHERE node_did = $1",
                )
                .bind(&peer_did)
                .fetch_one(state.db.pool())
                .await
                .unwrap()
            };

            if !gossip_first {
                let _ = http(ts.clone()).await.expect("HTTP notification");
                assert_eq!(count().await, 1);
            }
            let outcome = crate::p2p::ingest_ref_update(
                &state.db, &limiters, &guard, true, false, &bytes, &source,
            )
            .await;
            assert!(
                matches!(outcome, crate::p2p::IngestOutcome::Accepted),
                "{outcome:?}"
            );
            assert_eq!(count().await, 1);
            let _ = http(ts.clone()).await.expect("duplicate HTTP notification");
            assert_eq!(count().await, 1, "gossip_first={gossip_first}");

            // A later publication of the same SHA is a distinct event.
            let later = (chrono::Utc::now() + chrono::Duration::seconds(1)).to_rfc3339();
            let _ = http(later).await.expect("distinct HTTP notification");
            assert_eq!(count().await, 2);
        }
    }
}
