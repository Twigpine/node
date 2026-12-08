//! Signed manifest discovery and encrypted-blob recovery through public gateways.

use anyhow::{Context, Result};
use sha2::Digest as _;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;

use twigpine_core::encrypt::{open_blob, MAX_ENCRYPTED_ENVELOPE_BYTES};
use twigpine_core::encrypted_manifest::{
    canonical_repo_slug, repo_digest, verify_signed_manifest, VerifiedManifest,
    VERIFIER_MANIFEST_CAP_BYTES,
};

use super::{emit_warning, install_blob, read_protocol_body};

/// Byte ceiling for one Arweave GraphQL page response (KTD6).
const GRAPHQL_PAGE_CAP_BYTES: usize = 256 * 1024;

/// Hard discovery ceilings and the wall-clock metadata budget (KTD10). The
/// budget covers discovery plus manifest fetch/verification only; envelope
/// recovery sits outside it because legitimate large repositories may need
/// long downloads and fabricated entries are filtered before it.
const ARWEAVE_MAX_PAGES: usize = 8;
const ARWEAVE_MAX_TX_IDS: usize = 512;
const ARWEAVE_METADATA_BUDGET: std::time::Duration = std::time::Duration::from_secs(120);

/// Detailed B3 warning lines are capped at this count; anything beyond it is
/// folded into one aggregate line so a spamming gateway cannot flood the
/// terminal (KTD10).
const MAX_DETAILED_WARNINGS: usize = 20;

/// POST one GraphQL query through the same timeout, byte cap, and JSON parse
/// rules. `None` covers every request or JSON decoding failure.
async fn post_graphql_json(
    client: &reqwest::Client,
    url: String,
    body: &serde_json::Value,
    timeout: std::time::Duration,
) -> Option<serde_json::Value> {
    let resp = client
        .post(url)
        .timeout(timeout.min(std::time::Duration::from_secs(30)))
        .json(body)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = read_protocol_body(resp, GRAPHQL_PAGE_CAP_BYTES)
        .await
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Arweave transaction ids are exactly 43 base64url characters. Anything else
/// is gateway spam and must never reach a request URL (KTD4).
fn is_valid_txid(id: &str) -> bool {
    id.len() == 43
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Volume cap for detailed B3 warnings. Up to [`MAX_DETAILED_WARNINGS`] lines
/// are emitted verbatim (each already sanitized by [`emit_warning`]); further
/// problems are counted and reported as one aggregate line when `flush` runs,
/// so one spamming gateway or manifest publisher cannot produce unbounded
/// terminal output.
struct WarningCap {
    detailed: usize,
    suppressed: usize,
}

impl WarningCap {
    fn new() -> Self {
        WarningCap {
            detailed: 0,
            suppressed: 0,
        }
    }

    fn warn(&mut self, line: &str) {
        if self.detailed < MAX_DETAILED_WARNINGS {
            emit_warning(line);
            self.detailed += 1;
        } else {
            self.suppressed += 1;
        }
    }

    fn warn_skip(&mut self, oid: &str, why: &str) {
        self.warn(&format!(
            "warning: could not fetch encrypted blob {oid}: {why}; skipping"
        ));
    }

    fn warn_skip_manifest(&mut self, id: &str, why: &str) {
        self.warn(&format!(
            "warning: could not fetch blob manifest {id}: {why}; skipping"
        ));
    }

    fn flush(self) {
        if self.suppressed > 0 {
            emit_warning(&format!(
                "warning: {} further arweave recovery warning(s) suppressed",
                self.suppressed
            ));
        }
    }
}

/// One discovered manifest transaction: its Arweave id and block height. The
/// height is `None` only when the anchor is not yet mined (no `block`), in which
/// case it is the most recent and sorts as newest in the merge tie-break. A mined
/// anchor is always `Some(_)` (0 if the gateway reported an unreadable height) so
/// a malformed height can never masquerade as pending/newest.
pub(crate) struct TxRef {
    pub(crate) id: String,
    pub(crate) height: Option<u64>,
}

/// Edges requested per Arweave GraphQL page (`first:` in the discovery query) and
/// the per-page bound enforced when parsing a response. The `first:N` literal in
/// `ARWEAVE_DISCOVERY_QUERY` MUST equal this constant; `query_first_matches_page_size`
/// pins that invariant at test time (the query keeps a literal because `format!`-ing
/// the brace-heavy GraphQL body would be error-prone).
pub(crate) const ARWEAVE_PAGE_SIZE: usize = 100;

/// Paginated v2 discovery query: signed manifests tagged for this repo by the
/// fixed-length `Repo-Digest` (base64url SHA-256 of the exact canonical slug,
/// so long slugs do not depend on legacy 128-character tag truncation), newest
/// first by explicit `sort:HEIGHT_DESC`, with `pageInfo` for cursor pagination
/// and `block{height}` for the recency ordering. Tags are discovery hints only;
/// the signed payload is the authority. The human-readable `Repo` tag is
/// diagnostic and is never a v2 discovery key.
const ARWEAVE_DISCOVERY_QUERY: &str = r#"query($digest:String!,$cursor:String){transactions(tags:[{name:"App-Name",values:["twigpine","gitlawb"]},{name:"Schema",values:["gitlawb/encrypted-manifest/v2"]},{name:"Repo-Digest",values:[$digest]}],sort:HEIGHT_DESC,first:100,after:$cursor){pageInfo{hasNextPage}edges{cursor node{id block{height}}}}}"#;

/// One-page legacy probe: unsigned v1 manifests used the old truncated `Repo`
/// tag rule because v1 writers had no digest. This query exists only to tell
/// "unsigned legacy anchors exist but are not trusted" apart from silent
/// absence; v1 bodies are never fetched or interpreted as recovery authority.
const ARWEAVE_LEGACY_PROBE_QUERY: &str = r#"query($repo:String!){transactions(tags:[{name:"App-Name",values:["twigpine","gitlawb"]},{name:"Schema",values:["gitlawb/encrypted-manifest/v1"]},{name:"Repo",values:[$repo]}],first:1){edges{node{id}}}}"#;

/// The legacy v1 writer's tag rule, reproduced for the presence probe only:
/// strip characters outside the Irys tag charset and truncate to 128.
fn legacy_repo_tag(slug: &str) -> String {
    twigpine_core::encrypted_manifest::sanitize_tag_value(slug)
}

/// A parsed page of an Arweave GraphQL `transactions` response: the edge refs
/// plus pagination state. `has_next` is `None` when the response omitted
/// `pageInfo` entirely (an older or partial gateway), which the discovery loop
/// treats as terminal but flags when the page was full (possible truncation).
pub(crate) struct TxPage {
    pub(crate) refs: Vec<TxRef>,
    pub(crate) has_next: Option<bool>,
    pub(crate) end_cursor: Option<String>,
}

/// Parse one Arweave GraphQL `transactions` page: each edge's tx id and block
/// height, plus `pageInfo` for cursor pagination. Hand-walks the `Value` (the
/// envelope nests `data.transactions.{edges,pageInfo}`) rather than deriving a
/// wrapper struct, matching the surrounding style.
///
/// At most `ARWEAVE_PAGE_SIZE` edges are taken from a single page: the query asks
/// for `first:100`, so a response with more edges is a misbehaving (or hostile)
/// gateway. Bounding here caps the per-page `TxRef` vec and the downstream per-id
/// fetch loop so the `MAX_TX_IDS` budget can't be defeated by one oversized page.
/// (The response body itself is bounded before this runs: B3 reads GraphQL pages
/// through the strict `GRAPHQL_PAGE_CAP_BYTES` protocol-body idiom.)
pub(crate) fn parse_tx_page(v: &serde_json::Value) -> TxPage {
    let txns = v.get("data").and_then(|d| d.get("transactions"));
    let refs: Vec<TxRef> = txns
        .and_then(|t| t.get("edges"))
        .and_then(|e| e.as_array())
        .map(|edges| {
            edges
                .iter()
                .take(ARWEAVE_PAGE_SIZE)
                .filter_map(|edge| {
                    let node = edge.get("node")?;
                    let id = node.get("id").and_then(|i| i.as_str())?.to_string();
                    // Distinguish "not yet mined" from "mined but height unreadable".
                    // Only a genuinely absent/null `block` is pending (`None`,
                    // ranked newest). A present `block` means the anchor IS mined, so
                    // it must not be promoted to newest: parse the height permissively
                    // (number or numeric string, guarding a gateway that stringifies
                    // large ints), and an unreadable height ranks lowest (0) rather
                    // than collapsing to `None`/newest.
                    let height = match node.get("block") {
                        None | Some(serde_json::Value::Null) => None,
                        Some(b) => Some(
                            b.get("height")
                                .and_then(|h| {
                                    h.as_u64()
                                        .or_else(|| h.as_str().and_then(|s| s.parse::<u64>().ok()))
                                })
                                .unwrap_or(0),
                        ),
                    };
                    Some(TxRef { id, height })
                })
                .collect()
        })
        .unwrap_or_default();
    let end_cursor = txns
        .and_then(|t| t.get("edges"))
        .and_then(|e| e.as_array())
        .and_then(|edges| {
            edges
                .iter()
                .take(ARWEAVE_PAGE_SIZE)
                .filter_map(|edge| edge.get("cursor").and_then(|c| c.as_str()))
                .next_back()
                .map(String::from)
        });
    let page_info = txns.and_then(|t| t.get("pageInfo"));
    let has_next = page_info
        .and_then(|p| p.get("hasNextPage"))
        .and_then(|h| h.as_bool());
    TxPage {
        refs,
        has_next,
        end_cursor,
    }
}

/// Order a block height so that a not-yet-mined anchor (`None`) sorts above any
/// mined one, and mined anchors order by ascending height. Higher rank == newer.
pub(crate) fn height_rank(h: Option<u64>) -> (u8, u64) {
    match h {
        None => (1, 0),    // pending anchor: newest
        Some(v) => (0, v), // mined: by block height
    }
}

/// Incremental merge retention for verified per-push manifests. Verified
/// entries are filtered and ranked as each manifest verifies, rather than
/// retaining every signed body and parsed entry until a final merge pass.
/// Entries for oids absent from the cloned tree are discarded on insertion:
/// a fabricated oid can never become a valid recovered path, so it must not
/// enter merge retention, trigger a `git cat-file`, or trigger an IPFS fetch.
// oid -> (cid, height_rank, timestamp instant)
type BestEntry = (String, (u8, u64), chrono::DateTime<chrono::FixedOffset>);

struct ManifestMerge<'a> {
    tree_oids: &'a std::collections::HashMap<String, String>,
    best: std::collections::HashMap<String, BestEntry>,
}

impl<'a> ManifestMerge<'a> {
    fn new(tree_oids: &'a std::collections::HashMap<String, String>) -> Self {
        Self {
            tree_oids,
            best: std::collections::HashMap::new(),
        }
    }

    /// Merge one verified manifest, ranked by the composite key `(timestamp
    /// instant, block height rank, cid)`. The signed timestamp is primary
    /// because inclusion height is replayable: anyone can copy exact old
    /// public bytes into a new Arweave transaction. Timestamp strings compare
    /// as parsed RFC3339 instants rather than text. Height breaks equal-
    /// timestamp ties (pending newest, then larger height) without entering
    /// the authenticity decision, and the lexicographically larger CID is the
    /// final deterministic tie-break.
    fn push(&mut self, m: VerifiedManifest, height: Option<u64>) {
        let cand_rank = height_rank(height);
        let cand_ts = chrono::DateTime::parse_from_rfc3339(&m.timestamp).unwrap_or_else(|_| {
            chrono::DateTime::parse_from_rfc3339("1970-01-01T00:00:00Z").unwrap()
        });
        for b in m.blobs {
            if !self.tree_oids.contains_key(&b.oid) {
                continue;
            }
            let keep_incumbent = match self.best.get(&b.oid) {
                // Incumbent wins iff its composite key is >= the candidate's. The
                // `>=` (not `>`) keeps the incumbent only on a full tie, where the
                // entries are identical anyway. A strictly-greater candidate key
                // (later signed timestamp instant, or equal timestamp + higher
                // block rank, or equal both + larger cid) replaces it.
                Some((cur_cid, cur_rank, cur_ts)) => {
                    (*cur_ts, *cur_rank, cur_cid.as_str()) >= (cand_ts, cand_rank, b.cid.as_str())
                }
                None => false,
            };
            if !keep_incumbent {
                self.best.insert(b.oid, (b.cid, cand_rank, cand_ts));
            }
        }
    }

    fn finish(self) -> std::collections::HashMap<String, String> {
        self.best
            .into_iter()
            .map(|(oid, (cid, _, _))| (oid, cid))
            .collect()
    }
}

/// Test-facing batch form of [`ManifestMerge`]. The production recovery path
/// streams manifests into the merge as each one verifies.
#[cfg(test)]
fn merge_authenticated(
    manifests: Vec<(VerifiedManifest, Option<u64>)>,
    tree_oids: &std::collections::HashMap<String, String>,
) -> std::collections::HashMap<String, String> {
    let mut merge = ManifestMerge::new(tree_oids);
    for (m, height) in manifests {
        merge.push(m, height);
    }
    merge.finish()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiscoveryStop {
    Complete,
    TimeBudget,
    PageCap,
    GatewayError,
    TransactionCap,
    NonAdvancingCursor,
    MissingPagination,
}

impl DiscoveryStop {
    fn warn(self, limits: &DiscoveryLimits) {
        match self {
            Self::Complete => {}
            Self::TimeBudget => emit_warning(
                "warning: arweave manifest discovery exceeded its time budget; recovery is incomplete and some authorized files may not be recovered",
            ),
            Self::PageCap => emit_warning(&format!(
                "warning: Arweave manifest discovery hit the {}-page cap; some authorized files may not be recovered",
                limits.max_pages
            )),
            Self::GatewayError => emit_warning(
                "warning: Arweave manifest discovery was interrupted by a gateway error; some authorized files may not be recovered",
            ),
            Self::TransactionCap => emit_warning(&format!(
                "warning: Arweave manifest discovery hit the {}-transaction cap; some authorized files may not be recovered",
                limits.max_tx_ids
            )),
            Self::NonAdvancingCursor => emit_warning(
                "warning: Arweave gateway promised another page but did not advance the cursor; discovery may be incomplete and some authorized files may not be recovered",
            ),
            Self::MissingPagination => emit_warning(
                "warning: Arweave gateway returned a full page without pagination metadata; discovery may be incomplete and some authorized files may not be recovered",
            ),
        }
    }
}

/// Discover v2 manifest transactions, retaining usable refs even when pagination
/// stops early. Discovery and verification share the same metadata budget.
async fn discover_tx_refs(
    client: &reqwest::Client,
    ag: &str,
    slug: &str,
    started: std::time::Instant,
    limits: &DiscoveryLimits,
) -> (Vec<TxRef>, DiscoveryStop) {
    let digest = repo_digest(slug);
    let query = ARWEAVE_DISCOVERY_QUERY;
    let mut after: Option<String> = None;
    let mut seen: HashSet<String> = HashSet::new();
    let mut refs: Vec<TxRef> = Vec::new();
    let mut page_num = 0usize;
    let stop = loop {
        if started.elapsed() >= limits.metadata_budget {
            break DiscoveryStop::TimeBudget;
        }
        if page_num >= limits.max_pages {
            break DiscoveryStop::PageCap;
        }
        page_num += 1;
        let gql_body = serde_json::json!({ "query": query, "variables": { "digest": digest, "cursor": after } });
        let remaining = limits.metadata_budget.saturating_sub(started.elapsed());
        let response =
            post_graphql_json(client, format!("{ag}/graphql"), &gql_body, remaining).await;
        let Some(value) = response.filter(|v| {
            v.get("data")
                .and_then(|d| d.get("transactions"))
                .and_then(|t| t.get("edges"))
                .is_some_and(serde_json::Value::is_array)
        }) else {
            break DiscoveryStop::GatewayError;
        };
        let page = parse_tx_page(&value);
        let full = page.refs.len() >= ARWEAVE_PAGE_SIZE;
        let mut cap_hit = false;
        for r in page.refs {
            // A malformed tx id is gateway spam and never reaches a request URL.
            if !is_valid_txid(&r.id) || seen.contains(&r.id) {
                continue;
            }
            if refs.len() >= limits.max_tx_ids {
                cap_hit = true;
                break;
            }
            seen.insert(r.id.clone());
            refs.push(r);
        }
        // The transaction ceiling is exact: never carry a partial overflow page
        // into the fetch stage. Reaching the ceiling exactly is complete when
        // the gateway says no page follows; an additional unique candidate or a
        // promised next page means recovery is knowingly incomplete.
        if cap_hit || (refs.len() >= limits.max_tx_ids && page.has_next == Some(true)) {
            break DiscoveryStop::TransactionCap;
        }
        match page.has_next {
            Some(true) => match page.end_cursor {
                // Advance only on a fresh cursor; a missing or repeating cursor is
                // a degenerate gateway response and must not loop forever.
                Some(c) if Some(&c) != after.as_ref() => {
                    after = Some(c);
                }
                _ => break DiscoveryStop::NonAdvancingCursor,
            },
            Some(false) => break DiscoveryStop::Complete,
            // No pageInfo: terminal. A *full* page without it may be a silently
            // truncated gateway, so flag that; a short page is genuinely the end.
            None if full => break DiscoveryStop::MissingPagination,
            None => break DiscoveryStop::Complete,
        }
    };
    (refs, stop)
}

/// Option B3 fallback recovery, with no dependency on a Twigpine node API.
///
/// Discovery infrastructure (Arweave, gateways, indexers, tags, transaction
/// ids) is untrusted: it can only *find* candidates. Authority is the exact
/// signed v2 payload verified against `expected_node_did`, which the caller
/// anchored outside the artifact (`--expect-node`, or the effective clone
/// node's self-reported DID). Each candidate body is byte-capped, verified,
/// and only then merged; entries naming oids absent from the cloned tree are
/// discarded before they can cost a local object check or a gateway fetch.
/// For each surviving blob still missing locally that the caller can decrypt,
/// pull the envelope from a public IPFS gateway, decrypt, and install it as a
/// loose object. Returns the repo-relative paths recovered, warning if
/// discovery fails and retaining any usable candidates found before the failure.
pub(super) async fn recover_from_arweave(
    arweave_gateway: &str,
    ipfs_gateway: &str,
    owner: &str,
    name: &str,
    dest: &Path,
    keypair: &twigpine_core::identity::Keypair,
    expected_node_did: &str,
) -> Result<Vec<String>> {
    recover_from_arweave_inner(
        arweave_gateway,
        ipfs_gateway,
        &canonical_repo_slug(owner, name),
        dest,
        keypair,
        expected_node_did,
        &DiscoveryLimits::production(),
    )
    .await
}

/// Discovery, pagination, and budget ceilings for B3 metadata work. A struct
/// (rather than bare constants) so tests can drive the boundary behavior with
/// small values instead of hundreds of mocked pages or a two-minute wait; the
/// production values are the KTD10 ceilings.
struct DiscoveryLimits {
    max_pages: usize,
    max_tx_ids: usize,
    metadata_budget: std::time::Duration,
}

impl DiscoveryLimits {
    fn production() -> Self {
        DiscoveryLimits {
            max_pages: ARWEAVE_MAX_PAGES,
            max_tx_ids: ARWEAVE_MAX_TX_IDS,
            metadata_budget: ARWEAVE_METADATA_BUDGET,
        }
    }
}

async fn recover_from_arweave_inner(
    arweave_gateway: &str,
    ipfs_gateway: &str,
    slug: &str,
    dest: &Path,
    keypair: &twigpine_core::identity::Keypair,
    expected_node_did: &str,
    limits: &DiscoveryLimits,
) -> Result<Vec<String>> {
    if arweave_gateway.trim().is_empty() {
        return Ok(Vec::new());
    }

    let dest_str = dest.to_str().context("dest path not utf-8")?;
    let ag = arweave_gateway.trim_end_matches('/');
    let ig = ipfs_gateway.trim_end_matches('/');
    // Bound every gateway request: this runs on every clone, so a slow or hung
    // public gateway must not stall it. Best-effort recovery, so a timeout just
    // skips the affected blob. Redirects follow the shared same-origin policy:
    // a gateway may not bounce recovery traffic onto another origin, which is
    // also why the default IPFS gateway is the path-style `https://ipfs.io`
    // (subdomain-only gateways such as `dweb.link` redirect path requests
    // cross-origin and cannot work under this policy).
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::custom(
            crate::http::same_origin_redirect,
        ))
        .build()
        .expect("failed to build HTTP client");

    let started = std::time::Instant::now();
    let (refs, discovery_stop) = discover_tx_refs(&client, ag, slug, started, limits).await;
    discovery_stop.warn(limits);
    let mut warnings = WarningCap::new();

    // Map oid -> repo-relative path from the cloned tree BEFORE manifest
    //    verification. The tree oid set is the prefilter that keeps fabricated
    //    entries out of merge retention, `git cat-file`, and gateway fetches
    //    entirely, and building it here lets verified entries stream into that
    //    bounded retention instead of accumulating in an intermediate vector.
    let ls = Command::new("git")
        .args(["-C", dest_str, "ls-tree", "-r", "HEAD"])
        .output()?;
    let mut oid_to_path: HashMap<String, String> = HashMap::new();
    for line in String::from_utf8_lossy(&ls.stdout).lines() {
        if let Some((meta, path)) = line.split_once('\t') {
            if let Some(oid) = meta.split_whitespace().nth(2) {
                oid_to_path.insert(oid.to_string(), path.to_string());
            }
        }
    }

    // Fetch each manifest body through `/raw/<txid>` (the exact bytes, not
    //    the manifest-resolving endpoint), byte-capped, and verify it against
    //    the externally anchored node DID BEFORE it merges. A rejection is
    //    cheap and bounded; it never fetches or interprets a v1 body. Exact
    //    replay copies carry identical signed bytes, so dedupe them before
    //    verification; a re-anchored copy cannot multiply merge retention or
    //    repeated signature-verification work.
    let mut verified_payloads: std::collections::HashMap<[u8; 32], Option<VerifiedManifest>> =
        std::collections::HashMap::new();
    let mut merge = ManifestMerge::new(&oid_to_path);
    let mut verified_any = false;
    for r in refs {
        if started.elapsed() >= limits.metadata_budget {
            if discovery_stop != DiscoveryStop::TimeBudget {
                emit_warning(
                    "warning: arweave manifest verification exceeded its time budget; recovery is incomplete and some authorized files may not be recovered",
                );
            }
            break;
        }
        let remaining = limits.metadata_budget.saturating_sub(started.elapsed());
        let resp = match client
            .get(format!("{ag}/raw/{}", r.id))
            .timeout(remaining.min(std::time::Duration::from_secs(30)))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => resp,
            Ok(resp) => {
                warnings.warn_skip_manifest(&r.id, &format!("gateway returned {}", resp.status()));
                continue;
            }
            Err(e) => {
                warnings.warn_skip_manifest(&r.id, &format!("gateway request failed: {e}"));
                continue;
            }
        };
        let bytes = match read_protocol_body(resp, VERIFIER_MANIFEST_CAP_BYTES).await {
            Ok(b) => b,
            Err(e) => {
                warnings.warn_skip_manifest(&r.id, &e.to_string());
                continue;
            }
        };
        let payload_hash: [u8; 32] = sha2::Sha256::digest(&bytes).into();
        if let Some(cached) = verified_payloads.get(&payload_hash) {
            if let Some(verified) = cached {
                merge.push(verified.clone(), r.height);
            }
            continue;
        }
        match verify_signed_manifest(&bytes, expected_node_did, slug) {
            Ok(mut verified) => {
                verified.blobs.retain(|b| oid_to_path.contains_key(&b.oid));
                // A manifest with nothing in HEAD explains no missing file.
                verified_any |= !verified.blobs.is_empty();
                verified_payloads.insert(payload_hash, Some(verified.clone()));
                merge.push(verified, r.height);
            }
            Err(e) => {
                verified_payloads.insert(payload_hash, None);
                warnings.warn_skip_manifest(&r.id, &format!("not a trusted signed manifest: {e}"));
            }
        }
    }

    // When no signed v2 manifest applied to HEAD, run one cheap
    //    metadata-only legacy probe so "unsigned legacy anchors exist but are
    //    not trusted" is said out loud instead of looking like silent absence.
    //    The probe reads one GraphQL page of v1 tags; v1 bodies are never
    //    fetched or used as recovery authority.
    if !verified_any && started.elapsed() < limits.metadata_budget {
        let probe_body = serde_json::json!({
            "query": ARWEAVE_LEGACY_PROBE_QUERY,
            "variables": { "repo": legacy_repo_tag(slug) },
        });
        let remaining = limits.metadata_budget.saturating_sub(started.elapsed());
        let legacy_found =
            post_graphql_json(&client, format!("{ag}/graphql"), &probe_body, remaining)
                .await
                .and_then(|v| {
                    v.get("data")?
                        .get("transactions")?
                        .get("edges")?
                        .as_array()
                        .map(|edges| !edges.is_empty())
                })
                .unwrap_or(false);
        if legacy_found {
            emit_warning(
                "warning: unsigned legacy encrypted-blob manifests exist for this repo but are ignored as unauthenticated; some authorized files may not be recovered",
            );
        }
    }

    // Recover each missing blob the caller can decrypt.
    let oid_cid = merge.finish();
    let mut recovered = Vec::new();
    for (oid, cid) in oid_cid {
        // Local presence check. GIT_NO_LAZY_FETCH stops git from making a wasted
        // promisor fetch attempt (we are recovering precisely because the promisor
        // cannot supply the blob), and `.output()` captures git's "missing object"
        // stderr so that expected case does not leak a confusing error to the user.
        let present = Command::new("git")
            .args(["-C", dest_str, "cat-file", "-e", &oid])
            .env("GIT_NO_LAZY_FETCH", "1")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if present {
            continue;
        }
        let env_resp = match client.get(format!("{ig}/ipfs/{cid}")).send().await {
            Ok(r) if r.status().is_success() => r,
            // Every other outcome used to leave through a bare `continue`, so a
            // gateway that answered 503, 404, or nothing at all was reported to the
            // caller as "blob not recoverable" with no reason attached. This is the
            // second in-repo client of GET /ipfs/{cid} and it has no resume ladder,
            // so saying what happened is all the recourse there is. It still skips to
            // the next candidate either way: one unreachable blob must not end the
            // recovery of the rest.
            Ok(r) => {
                warnings.warn_skip(&oid, &format!("gateway returned {}", r.status()));
                continue;
            }
            Err(e) => {
                warnings.warn_skip(&oid, &format!("gateway request failed: {e}"));
                continue;
            }
        };
        // The public gateway is untrusted infrastructure, so the envelope read
        // is bounded by the shared serving ceiling (32 MiB object bytes plus
        // the 64 KiB envelope allowance). An over-cap or mid-body-failed read
        // skips this one blob; the rest of the recovery continues.
        let envelope = match read_protocol_body(env_resp, MAX_ENCRYPTED_ENVELOPE_BYTES).await {
            Ok(b) => b,
            Err(e) => {
                warnings.warn_skip(&oid, &format!("reading the envelope failed: {e}"));
                continue;
            }
        };
        // open_blob succeeds only if this caller is a recipient: this is the
        // authorization gate (no node, no DID check needed).
        let plaintext = match open_blob(&envelope, keypair) {
            Ok(p) => p,
            Err(_) => continue,
        };
        if install_blob(dest_str, &oid, &plaintext, |line| warnings.warn(line))? {
            if let Some(p) = oid_to_path.get(&oid) {
                recovered.push(p.clone());
            }
        }
    }
    warnings.flush();
    Ok(recovered)
}

#[cfg(test)]
mod tests;
