//! `twigpine clone`: clean partial clone of a Twigpine repo with private subtrees.
//!
//! A repo may withhold blob content under some path globs from the caller
//! (Phase 3). The resulting pack is not closed under reachability, so a stock
//! `git clone` is refused at fetch. This command clones as a promisor
//! (`--filter=blob:none`) and sparse-excludes the caller's withheld globs,
//! producing a clean checkout: public files present, private paths absent.

use anyhow::{bail, Context, Result};
use clap::Args;
use serde::Deserialize;
use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

use crate::http::{decode_success_json, read_body_capped_bytes, sanitize_node_msg, NodeClient};
use crate::identity::load_keypair_from_dir;
use twigpine_core::encrypted_manifest::{
    canonical_repo_slug, repo_digest, validate_did_key_anchor, verify_signed_manifest,
    VerifiedManifest, VERIFIER_MANIFEST_CAP_BYTES,
};

const WITHHELD_PATHS_JSON_CAP: usize = 1024 * 1024;
// The inventory is unpaginated and includes every encrypted blob in the repo.
const ENCRYPTED_BLOBS_JSON_CAP: usize = 16 * 1024 * 1024;

/// Report why one candidate blob could not be recovered, in the register of the
/// recovery loop's other warnings.
///
/// Both halves are gateway-supplied text on their way to a terminal: the oid comes
/// out of a manifest fetched from a caller-chosen Arweave gateway, and a transport
/// error carries the URL the same manifest chose. So the whole line is defanged and
/// length-capped, like every other node/gateway string this crate prints.
///
/// Under `cfg(test)` the line is also mirrored into a per-thread buffer, so a test
/// can assert the loop actually says what it skipped rather than only that it
/// returned nothing.
fn warn_skip(oid: &str, why: &str) {
    emit_warning(&format!(
        "warning: could not fetch encrypted blob {oid}: {why}; skipping"
    ));
}

/// Sanitize a warning and write it, once.
///
/// The write goes to [`warn_sink`], which is stderr in a normal build and the tests'
/// per-thread mirror under `cfg(test)`. That indirection is the point: the mirror
/// used to sit BESIDE an `eprintln!`, so deleting the user-visible write left every
/// assertion on the mirror green and the shipped behaviour could be removed with the
/// tests unchanged. There is one write now, and the tests observe it.
fn emit_warning(line: &str) {
    use std::io::Write;
    let line = sanitize_node_msg(line);
    let _ = writeln!(warn_sink(), "{line}");
}

/// Warn-and-degrade for the recovery arms in `run`: a failed recovery source
/// is reported and yields no paths, never silently empty (#400).
fn warn_recovery_failed(what: &str, e: &anyhow::Error) -> Vec<String> {
    emit_warning(&format!("warning: {what} failed: {e}"));
    Vec::new()
}

#[cfg(not(test))]
fn warn_sink() -> impl std::io::Write {
    std::io::stderr()
}

#[cfg(test)]
fn warn_sink() -> impl std::io::Write {
    tests::WarnMirror
}

#[derive(Args)]
pub struct CloneArgs {
    /// Repo to clone: gitlawb://<owner_did>/<name> or <owner>/<name>.
    pub repo: String,

    /// Destination directory (default: the repo name).
    pub dir: Option<String>,

    /// Branch to check out (default: the remote's default branch).
    #[arg(long)]
    pub branch: Option<String>,

    #[arg(
        long,
        default_value = "https://node.twigpine.com",
        env = "TWIGPINE_NODE"
    )]
    pub node: String,

    /// Arweave gateway for B3 manifest discovery/fetch when a node cannot supply
    /// the encrypted-blob mapping. An empty value disables gateway recovery.
    #[arg(
        long,
        default_value = "https://arweave.net",
        env = "TWIGPINE_ARWEAVE_GATEWAY"
    )]
    pub arweave_gateway: String,

    /// Public IPFS gateway for fetching encrypted envelopes during B3 recovery.
    /// Must be a path-style gateway: the same-origin redirect policy refuses the
    /// subdomain redirect that subdomain-only gateways such as `dweb.link` answer
    /// path requests with.
    #[arg(long, default_value = "https://ipfs.io", env = "TWIGPINE_IPFS_GATEWAY")]
    pub ipfs_gateway: String,

    /// Pin the node DID trusted to sign B3 encrypted-blob recovery manifests.
    /// Without it, the effective clone node's self-reported DID is the implicit
    /// anchor; a caller cloning through a replica who needs the origin node's
    /// anchors pins that DID here. Must be a canonical Ed25519 did:key.
    #[arg(long)]
    pub expect_node: Option<String>,
}

/// Apply the effective clone node to a git subprocess environment. Any git
/// operation that can reach the remote helper (`clone`, a lazy-fetching
/// `checkout` or `cat-file`) must use the same node the clone's API and
/// recovery traffic used: the helper resolves `TWIGPINE_NODE` independently
/// and would otherwise default to localhost or inherit a conflicting value
/// while recovery talked to `--node`. Both variable names are set so current
/// and pre-rename remote helpers agree, and `.env` overrides any inherited
/// conflicting value rather than losing to it.
fn apply_node_env(cmd: &mut Command, node: Option<&str>) {
    if let Some(node) = node {
        cmd.env("TWIGPINE_NODE", node);
        cmd.env("GITLAWB_NODE", node);
    }
}

/// Run a git command inside `dir`, erroring with stderr on failure.
/// `node` is the effective clone node for the subprocess environment; `None`
/// leaves the environment untouched (direct local git operations in tests).
fn git(dir: &Path, args: &[&str], node: Option<&str>) -> Result<()> {
    let mut cmd = Command::new("git");
    cmd.args(args).current_dir(dir);
    apply_node_env(&mut cmd, node);
    let out = cmd
        .output()
        .with_context(|| format!("running git {args:?}"))?;
    if !out.status.success() {
        bail!(
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

/// Run a git command not tied to a working tree (e.g. `clone`).
fn git_global(args: &[&str], node: Option<&str>) -> Result<()> {
    let mut cmd = Command::new("git");
    cmd.args(args);
    apply_node_env(&mut cmd, node);
    let out = cmd
        .output()
        .with_context(|| format!("running git {args:?}"))?;
    if !out.status.success() {
        bail!(
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

/// Sparse-checkout pattern(s) for a visibility glob. A subtree glob
/// (`/secret/**`) maps to the directory `/secret/`. A wildcard-free glob
/// (`/docs/private`) matches both the exact path and a subtree at that path
/// (mirroring the node's `glob_matches`), so it maps to both `/docs/private`
/// and `/docs/private/`. Callers prefix these with `!` to exclude.
fn sparse_patterns(glob: &str) -> Vec<String> {
    match glob.strip_suffix("/**") {
        Some(base) => vec![format!("{base}/")],
        None => vec![glob.to_string(), format!("{glob}/")],
    }
}

/// Clone `remote_url` into `dest`, excluding `withheld_globs` from checkout.
/// `dest` must not already exist. With nothing withheld this is a plain full
/// clone. With globs withheld it clones as a promisor (`--filter=blob:none`,
/// marking the repo a promisor so the node's non-closed pack is accepted)
/// without checkout, sparse-excludes each glob, then checks out so the absent
/// blobs are never materialized. `--no-cone` is required for negated excludes.
pub fn setup_partial_clone(
    dest: &Path,
    remote_url: &str,
    withheld_globs: &[String],
    reinclude_globs: &[String],
    branch: Option<&str>,
) -> Result<()> {
    setup_partial_clone_node(
        dest,
        remote_url,
        withheld_globs,
        reinclude_globs,
        branch,
        None,
    )
}

/// [`setup_partial_clone`] with the effective clone node threaded into every
/// git subprocess environment. `run` passes `Some(node)` so a remote-helper
/// invocation during clone or checkout uses the node that served the clone;
/// direct local test setups pass `None` and leave the environment untouched.
fn setup_partial_clone_node(
    dest: &Path,
    remote_url: &str,
    withheld_globs: &[String],
    reinclude_globs: &[String],
    branch: Option<&str>,
    node: Option<&str>,
) -> Result<()> {
    let dest_str = dest
        .to_str()
        .context("destination path is not valid UTF-8")?;

    if withheld_globs.is_empty() {
        match branch {
            Some(b) => git_global(
                &["clone", "-q", "--branch", b, "--", remote_url, dest_str],
                node,
            )?,
            None => git_global(&["clone", "-q", "--", remote_url, dest_str], node)?,
        }
        return Ok(());
    }

    git_global(
        &[
            "clone",
            "-q",
            "--filter=blob:none",
            "--no-checkout",
            "--",
            remote_url,
            dest_str,
        ],
        node,
    )?;
    git(dest, &["sparse-checkout", "init", "--no-cone"], node)?;
    // Non-cone sparse-checkout, gitignore-style: include everything, exclude the
    // withheld globs, then re-include any allowed globs nested under an excluded
    // one. Emitting all excludes before the re-includes is safe even for deeper
    // re-denials (deny /secret, allow /secret/public, deny /secret/public/admin):
    // git does not re-traverse an explicitly excluded directory, so a broader
    // parent re-include never resurrects a more specific excluded subtree.
    let mut spec = String::from("/*\n");
    for g in withheld_globs {
        for pat in sparse_patterns(g) {
            spec.push('!');
            spec.push_str(&pat);
            spec.push('\n');
        }
    }
    for g in reinclude_globs {
        for pat in sparse_patterns(g) {
            spec.push_str(&pat);
            spec.push('\n');
        }
    }
    std::fs::write(dest.join(".git/info/sparse-checkout"), spec)
        .context("writing sparse-checkout spec")?;

    match branch {
        Some(b) => git(dest, &["checkout", "-q", b], node)?,
        None => {
            // Read the default branch from the local `origin/HEAD` symref that
            // clone just set, instead of parsing `git remote show origin`, whose
            // "HEAD branch:" line is localized and needs a network round-trip.
            let mut symref_cmd = Command::new("git");
            symref_cmd
                .args(["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
                .current_dir(dest);
            apply_node_env(&mut symref_cmd, node);
            let out = symref_cmd.output()?;
            if !out.status.success() {
                bail!(
                    "could not determine default branch: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            let symref = String::from_utf8_lossy(&out.stdout);
            let head = symref
                .trim()
                .strip_prefix("origin/")
                .context("unexpected origin/HEAD format")?;
            git(dest, &["checkout", "-q", head], node)?;
        }
    }
    Ok(())
}

/// Parse `repo` into (gitlawb_url, owner, name). Accepts a full
/// `twigpine://<owner>/<name>` URL (or the `gitlawb://` spelling) or a bare
/// `<owner>/<name>`. The owner DID may
/// itself contain colons but no slash, so split on the first slash.
fn parse_repo(repo: &str) -> Result<(String, String, String)> {
    let stripped = twigpine_core::url_scheme::strip_scheme(repo).unwrap_or(repo);
    let (owner, name) = stripped
        .trim_end_matches('/')
        .split_once('/')
        .context("repo must be <owner>/<name> or twigpine://<owner>/<name>")?;
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        bail!("repo must be <owner>/<name> or twigpine://<owner>/<name>");
    }
    Ok((
        format!("gitlawb://{owner}/{name}"),
        owner.to_string(),
        name.to_string(),
    ))
}

/// Ask the node which globs are withheld for this caller and which allowed globs
/// nested under them must be re-included. Returns `(withheld, reinclude)`. A
/// node that does not implement the endpoint (404/501) yields empties so public
/// repos on older nodes still clone normally. Other failures (network, auth,
/// 5xx, malformed JSON) are propagated: failing open here would silently fall
/// back to a stock clone, which the node refuses once blobs are withheld, hiding
/// the real cause behind a confusing fetch error.
async fn fetch_withheld(node: &str, owner: &str, name: &str) -> Result<(Vec<String>, Vec<String>)> {
    let kp = load_keypair_from_dir(None).ok();
    let signed = kp.is_some();
    let client = NodeClient::new(node, kp);
    let path = format!("/api/v1/repos/{owner}/{name}/withheld-paths");
    let resp = if signed {
        client.get_signed(&path).await
    } else {
        client.get(&path).await
    };
    let resp = match resp {
        Ok(r) if r.status().is_success() => r,
        Ok(r) if matches!(r.status().as_u16(), 404 | 501) => {
            // Two 404s share this status and must be told apart before the
            // legacy empty-glob fallback is taken: a route miss on a node that
            // predates withheld-paths has an empty body, while a current node
            // returns the JSON AppError body for absent/denied/quarantined
            // repos. The JSON body proves the route exists, so the repo is
            // unavailable to this caller and cloning cannot proceed.
            if r.status().as_u16() == 404 {
                let status = r.status();
                let body = crate::http::read_body_capped(r, 4096).await;
                if body.read_failed {
                    // The read died part-way: we cannot classify the denial,
                    // and a failed read must not collapse into the legacy
                    // route-miss arm and start a clone.
                    bail!("withheld-paths 404 body from this node could not be read");
                }
                if !body.text.trim().is_empty() {
                    bail!(
                        "repository {owner}/{name} is not available on this node ({status}): {}",
                        sanitize_node_msg(&body.text)
                    );
                }
            }
            return Ok((Vec::new(), Vec::new()));
        }
        Ok(r) => bail!("withheld-paths lookup failed: {}", r.status()),
        Err(err) => return Err(err).context("fetching withheld paths"),
    };
    let body: WithheldPathsResponse =
        decode_success_json(resp, "withheld-paths", WITHHELD_PATHS_JSON_CAP).await?;
    Ok((body.withheld, body.reinclude))
}

/// The node's `/withheld-paths` 200 body. Both fields are always emitted as JSON
/// arrays; deserializing into this struct (rather than poking at a `Value`) makes
/// a missing or mistyped field a hard error instead of silently becoming `[]`,
/// which would mask a server regression behind a confusing later clone failure.
#[derive(Deserialize)]
struct WithheldPathsResponse {
    withheld: Vec<String>,
    reinclude: Vec<String>,
}

/// The node's `/encrypted-blobs` 200 body. Same rationale as `WithheldPathsResponse`:
/// deserializing into a typed struct makes a missing or mistyped `blobs` field (or a
/// blob entry missing its `oid`) a hard error instead of silently becoming "nothing
/// to recover", which would mask a server schema regression behind a clone that
/// quietly omits authorized files. Unknown server fields (e.g. `size`) are ignored
/// by serde, so the response may carry extra keys without breaking.
#[derive(Deserialize)]
struct EncryptedBlobsResponse {
    blobs: Vec<EncryptedBlobEntry>,
}

#[derive(Deserialize)]
struct EncryptedBlobEntry {
    oid: String,
}

/// How many times one envelope fetch is retried after the node sheds it with a
/// 503 or 429, so a blob gets at most this many attempts plus the first.
const ENVELOPE_SHED_RETRIES: u32 = 3;

/// The longest a single `Retry-After` on a 503 shed is honored, so a node cannot
/// stall a clone for as long as it likes on one blob.
const ENVELOPE_RETRY_AFTER_CAP_SECS: u64 = 10;

/// The longest a 429 from the per-IP brake is honored. The brake counts over a
/// one-minute window and its `Retry-After` is the time until that window frees,
/// so a shorter cap would retry inside the same window and skip the blob.
const ENVELOPE_BRAKE_RETRY_AFTER_CAP_SECS: u64 = 60;

/// The wait used when a shed response has no `Retry-After`, or one that is not
/// an integer number of seconds.
const ENVELOPE_RETRY_AFTER_DEFAULT_SECS: u64 = 2;

/// Fetch one encrypted-blob envelope, retrying while the node sheds load.
///
/// The node answers 503 (concurrency cap) or 429 (per-client rate brake) on this
/// route when it is busy, both with `Retry-After` in seconds. That is transient,
/// so skipping the blob on the first one would drop a withheld file from a clone
/// that otherwise succeeds.
async fn fetch_envelope(client: &NodeClient, path: &str) -> Result<reqwest::Response> {
    let mut retries_left = ENVELOPE_SHED_RETRIES;
    loop {
        let resp = client.get_signed(path).await?;
        let shed = matches!(
            resp.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE | reqwest::StatusCode::TOO_MANY_REQUESTS
        );
        if !shed || retries_left == 0 {
            return Ok(resp);
        }
        retries_left -= 1;
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok());
        let wait = shed_retry_wait_secs(resp.status(), retry_after);
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
    }
}

/// How long to wait before retrying a shed envelope fetch.
fn shed_retry_wait_secs(status: reqwest::StatusCode, retry_after: Option<&str>) -> u64 {
    let cap = if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        ENVELOPE_BRAKE_RETRY_AFTER_CAP_SECS
    } else {
        ENVELOPE_RETRY_AFTER_CAP_SECS
    };
    retry_after
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(ENVELOPE_RETRY_AFTER_DEFAULT_SECS)
        .min(cap)
}

/// After the base clone, recover encrypted blobs the caller is authorized for
/// that are missing locally: fetch the envelope, decrypt with the caller's key,
/// install as a loose object. Returns the repo-relative paths recovered.
/// Best-effort; logs and continues on any per-blob failure.
async fn recover_encrypted_blobs(
    node: &str,
    owner: &str,
    name: &str,
    dest: &Path,
    keypair: &twigpine_core::identity::Keypair,
) -> Result<Vec<String>> {
    use std::collections::HashMap;
    use std::io::Write;
    use twigpine_core::encrypt::{open_blob, MAX_ENCRYPTED_ENVELOPE_BYTES};

    let dest_str = dest.to_str().context("dest path not utf-8")?;
    let client = NodeClient::new(node, Some(keypair.clone()));
    let node_env = Some(node);

    let resp = match client
        .get_signed(&format!("/api/v1/repos/{owner}/{name}/encrypted-blobs"))
        .await
    {
        Ok(r) if r.status().is_success() => r,
        // Discovery failure is not an empty inventory: a denied, quarantined,
        // erroring, or unreachable node must surface so the caller can warn
        // and still run the Arweave fallback rather than report a clean clone
        // with authorized blobs silently missing.
        Ok(r) => bail!("encrypted-blobs inventory unavailable: {}", r.status()),
        Err(err) => return Err(err).context("fetching encrypted-blobs inventory"),
    };
    let body: EncryptedBlobsResponse =
        decode_success_json(resp, "encrypted-blobs", ENCRYPTED_BLOBS_JSON_CAP).await?;
    if body.blobs.is_empty() {
        return Ok(vec![]);
    }

    // Map oid -> repo-relative path from the cloned tree.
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

    let mut recovered = Vec::new();
    for entry in body.blobs {
        let oid = entry.oid.as_str();
        // Skip if already present locally. GIT_NO_LAZY_FETCH keeps the probe from
        // asking the promisor for the blob we are about to recover.
        let mut catfile = Command::new("git");
        catfile.args(["-C", dest_str, "cat-file", "-e", oid]);
        catfile.env("GIT_NO_LAZY_FETCH", "1");
        apply_node_env(&mut catfile, node_env);
        let present = catfile.status().map(|s| s.success()).unwrap_or(false);
        if present {
            continue;
        }
        let env_resp = match fetch_envelope(
            &client,
            &format!("/api/v1/repos/{owner}/{name}/encrypted-blob/{oid}"),
        )
        .await
        {
            Ok(r) if r.status().is_success() => r,
            // The node path has the same silent exit the gateway path had: a 403, a
            // 404, or a dead connection all reached the caller as "blob not
            // recoverable" with no reason attached. One unreachable blob still must
            // not end the recovery of the rest, so it warns and moves on.
            Ok(r) => {
                warn_skip(oid, &format!("node returned {}", r.status()));
                continue;
            }
            Err(e) => {
                warn_skip(oid, &format!("node request failed: {e}"));
                continue;
            }
        };
        let envelope = match read_protocol_body(env_resp, MAX_ENCRYPTED_ENVELOPE_BYTES).await {
            Ok(b) => b,
            Err(e) => {
                warn_skip(oid, &format!("reading the envelope failed: {e}"));
                continue;
            }
        };
        let plaintext = match open_blob(&envelope, keypair) {
            Ok(p) => p,
            Err(e) => {
                emit_warning(&format!("warning: could not decrypt {oid}: {e}"));
                continue;
            }
        };
        // Install as a loose object; verify the OID matches.
        let mut child = Command::new("git")
            .args(["-C", dest_str, "hash-object", "-w", "-t", "blob", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()?;
        child.stdin.take().unwrap().write_all(&plaintext)?;
        let out = child.wait_with_output()?;
        let written = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if written == oid {
            if let Some(p) = oid_to_path.get(oid) {
                recovered.push(p.clone());
            }
        } else {
            emit_warning(&format!(
                "warning: recovered blob {oid} hashed to {written}; discarding"
            ));
        }
    }
    Ok(recovered)
}

/// Byte ceiling for the node-info root body read when deriving the implicit
/// trust anchor (KTD6).
const NODE_INFO_CAP_BYTES: usize = 64 * 1024;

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

/// The strict protocol-body read idiom (KTD7): read at most `cap + 1` bytes so
/// a body of exactly `cap` bytes is accepted, while anything larger (or a body
/// that died mid-read) is rejected before it is parsed or allocated further.
async fn read_protocol_body(resp: reqwest::Response, cap: usize) -> Result<Vec<u8>> {
    if resp.content_length().is_some_and(|len| len > cap as u64) {
        bail!("response body exceeds the {cap}-byte protocol cap");
    }
    let raw = read_body_capped_bytes(resp, cap + 1).await;
    if raw.read_failed {
        bail!("response body could not be read completely");
    }
    if raw.truncated || raw.bytes.len() > cap {
        bail!("response body exceeds the {cap}-byte protocol cap");
    }
    Ok(raw.bytes)
}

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
async fn recover_from_arweave(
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
    use sha2::Digest as _;
    use std::collections::HashMap;
    use std::io::Write;
    use twigpine_core::encrypt::{open_blob, MAX_ENCRYPTED_ENVELOPE_BYTES};

    if arweave_gateway.trim().is_empty() {
        return Ok(Vec::new());
    }

    let dest_str = dest.to_str().context("dest path not utf-8")?;
    let digest = repo_digest(slug);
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
    let mut budget_warned = false;
    let mut warnings = WarningCap::new();

    // 1. Discover v2 manifest transactions via paginated Arweave GraphQL.
    //    Collect (tx id, block height) refs across every page, deduping by id
    //    and bounding the loop so a hostile or buggy gateway cannot grow the
    //    set, the page count, or the downstream per-id fetch loop without
    //    limit.
    let query = ARWEAVE_DISCOVERY_QUERY;
    let mut after: Option<String> = None;
    let mut seen: HashSet<String> = HashSet::new();
    let mut refs: Vec<TxRef> = Vec::new();
    let mut page_num = 0usize;
    loop {
        if started.elapsed() >= limits.metadata_budget {
            budget_warned = true;
            emit_warning(
                "warning: arweave manifest discovery exceeded its time budget; recovery is incomplete and some authorized files may not be recovered",
            );
            break;
        }
        if page_num >= limits.max_pages {
            emit_warning(&format!(
                "warning: Arweave manifest discovery hit the {}-page cap; some authorized files may not be recovered",
                limits.max_pages
            ));
            break;
        }
        page_num += 1;
        let gql_body = serde_json::json!({ "query": query, "variables": { "digest": digest, "cursor": after } });
        let remaining = limits.metadata_budget.saturating_sub(started.elapsed());
        let response =
            post_graphql_json(&client, format!("{ag}/graphql"), &gql_body, remaining).await;
        let Some(value) = response.filter(|v| {
            v.get("data")
                .and_then(|d| d.get("transactions"))
                .and_then(|t| t.get("edges"))
                .is_some_and(serde_json::Value::is_array)
        }) else {
            emit_warning(
                "warning: Arweave manifest discovery was interrupted by a gateway error; some authorized files may not be recovered",
            );
            break;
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
            emit_warning(&format!(
                "warning: Arweave manifest discovery hit the {}-transaction cap; some authorized files may not be recovered",
                limits.max_tx_ids
            ));
            break;
        }
        match page.has_next {
            Some(true) => match page.end_cursor {
                // Advance only on a fresh cursor; a missing or repeating cursor is
                // a degenerate gateway response and must not loop forever.
                Some(c) if Some(&c) != after.as_ref() => {
                    after = Some(c);
                }
                _ => {
                    emit_warning(
                        "warning: Arweave gateway promised another page but did not advance the cursor; discovery may be incomplete and some authorized files may not be recovered",
                    );
                    break;
                }
            },
            Some(false) => break,
            // No pageInfo: terminal. A *full* page without it may be a silently
            // truncated gateway, so flag that; a short page is genuinely the end.
            None => {
                if full {
                    emit_warning(
                        "warning: Arweave gateway returned a full page without pagination metadata; discovery may be incomplete and some authorized files may not be recovered",
                    );
                }
                break;
            }
        }
    }

    // 2. Map oid -> repo-relative path from the cloned tree BEFORE manifest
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

    // 3. Fetch each manifest body through `/raw/<txid>` (the exact bytes, not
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
            if !budget_warned {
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

    // 4. When no signed v2 manifest applied to HEAD, run one cheap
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

    // 5. Recover each missing blob the caller can decrypt.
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
        let mut child = Command::new("git")
            .args(["-C", dest_str, "hash-object", "-w", "-t", "blob", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()?;
        child.stdin.take().unwrap().write_all(&plaintext)?;
        let out = child.wait_with_output()?;
        let written = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if written == oid {
            if let Some(p) = oid_to_path.get(&oid) {
                recovered.push(p.clone());
            }
        } else {
            warnings.warn(&format!(
                "warning: recovered blob {oid} hashed to {written}; discarding"
            ));
        }
    }
    warnings.flush();
    Ok(recovered)
}

/// Validate an explicit `--expect-node` pin: it must be a canonical Ed25519
/// `did:key` that recovers a verifying key and re-derives to the same string.
/// This runs before cloning creates the destination, so a malformed pin fails
/// the invocation rather than half-completing a clone.
fn validate_expect_node_pin(did: &str) -> Result<()> {
    validate_did_key_anchor(did)
        .map_err(|e| anyhow::anyhow!("--expect-node must be a canonical Ed25519 did:key: {e}"))?;
    Ok(())
}

/// Derive the implicit trust anchor: the effective clone node's self-reported
/// root `did`, read once through the strict 64 KiB bounded protocol-body idiom
/// and validated exactly like an explicit pin. The implicit anchor is a
/// deliberate clone trust model, not independent verification: the selected
/// node already serves the base clone and primary recovery. A caller who needs
/// issuer independence after node loss pins `--expect-node` instead.
async fn resolve_implicit_node_did(node: &str) -> Result<String> {
    let client = NodeClient::new(node, None);
    let resp = client
        .get("/")
        .await
        .context("reading the clone node's root metadata")?;
    if !resp.status().is_success() {
        bail!("node root metadata returned {}", resp.status());
    }
    let bytes = read_protocol_body(resp, NODE_INFO_CAP_BYTES).await?;
    let info: serde_json::Value =
        serde_json::from_slice(&bytes).context("parsing the clone node's root metadata")?;
    let did = info
        .get("did")
        .and_then(|d| d.as_str())
        .context("node root metadata carries no did")?;
    validate_did_key_anchor(did).context("node-reported did is not a canonical Ed25519 did:key")?;
    Ok(did.to_string())
}

pub async fn run(args: CloneArgs) -> Result<()> {
    // A malformed explicit pin fails before the destination is created or any
    // network recovery runs: the pin is the caller's trust anchor, and a clone
    // that proceeded under a mistyped one would silently verify against nothing.
    if let Some(pin) = args.expect_node.as_deref() {
        validate_expect_node_pin(pin)?;
    }

    let (url, owner, name) = parse_repo(&args.repo)?;
    let dest_name = args.dir.unwrap_or_else(|| name.clone());
    let dest = std::path::PathBuf::from(&dest_name);
    if dest.exists() {
        bail!("destination '{dest_name}' already exists");
    }

    let (withheld, reinclude) = fetch_withheld(&args.node, &owner, &name).await?;
    if withheld.is_empty() {
        println!("Cloning {url} into {dest_name}");
    } else {
        println!(
            "Cloning {url} into {dest_name} ({} private path(s) excluded)",
            withheld.len()
        );
    }

    // The effective node is threaded into every git subprocess that can invoke
    // the remote helper, so transport and recovery cannot silently use
    // different nodes (the helper would otherwise resolve TWIGPINE_NODE
    // independently or inherit a conflicting GITLAWB_NODE).
    setup_partial_clone_node(
        &dest,
        &url,
        &withheld,
        &reinclude,
        args.branch.as_deref(),
        Some(&args.node),
    )?;

    if let Ok(keypair) = load_keypair_from_dir(None) {
        // Node-based recovery first (B1/B2), then the B3 Arweave/IPFS gateway
        // fallback for any authorized blobs the node could not supply.
        let mut paths = recover_encrypted_blobs(&args.node, &owner, &name, &dest, &keypair)
            .await
            .unwrap_or_else(|e| {
                // A node-recovery error must not abort the clone (the Arweave
                // fallback still runs), but the strict /encrypted-blobs parse now
                // fails closed on schema drift, so surface it rather than letting
                // `.unwrap_or_default()` silently swallow it into "no paths".
                warn_recovery_failed("encrypted-blobs recovery", &e)
            });

        // The B3 trust anchor: the explicit pin when supplied (a caller can pin
        // an origin node while cloning through a replica), otherwise the
        // effective clone node's self-reported DID. A failed or invalid implicit
        // lookup disables only Arweave recovery, never the rest of the clone.
        let expected_did = match args.expect_node.as_deref() {
            _ if args.arweave_gateway.trim().is_empty() => None,
            Some(pin) => Some(pin.to_string()),
            None => match resolve_implicit_node_did(&args.node).await {
                Ok(did) => Some(did),
                Err(e) => {
                    emit_warning(&format!(
                        "warning: skipping Arweave encrypted-blob recovery: \
                         could not derive the clone node's signing identity: {e}"
                    ));
                    None
                }
            },
        };
        if let Some(expected_did) = expected_did {
            let from_arweave = recover_from_arweave(
                &args.arweave_gateway,
                &args.ipfs_gateway,
                &owner,
                &name,
                &dest,
                &keypair,
                &expected_did,
            )
            .await
            .unwrap_or_else(|e| {
                // Same rule as the node-recovery arm above: warn, never abort.
                warn_recovery_failed("arweave/ipfs gateway recovery", &e)
            });
            paths.extend(from_arweave);
        }

        if !paths.is_empty() {
            // Re-include recovered paths if this was a sparse clone, then
            // materialize them in the working tree.
            let spec = dest.join(".git/info/sparse-checkout");
            if spec.exists() {
                match std::fs::read_to_string(&spec) {
                    Ok(mut s) => {
                        for p in &paths {
                            s.push_str(&format!("/{p}\n"));
                        }
                        if let Err(e) = std::fs::write(&spec, &s) {
                            eprintln!(
                                "warning: failed to update sparse-checkout, recovered files may not appear: {e}"
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "warning: failed to read sparse-checkout, recovered files may not appear: {e}"
                        );
                    }
                }
            }
            // A checkout can lazy-fetch through the remote helper, so it runs
            // under the same effective-node environment as the clone itself.
            if let Err(e) = git(&dest, &["checkout", "--", "."], Some(&args.node)) {
                eprintln!(
                    "warning: checkout after recovery failed, recovered files may not appear: {e}"
                );
            }
            println!(
                "Recovered {} private file(s) you are authorized to read",
                paths.len()
            );
        }
    }

    println!("Done. Cloned into {dest_name}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::process::Command;
    use tempfile::TempDir;

    thread_local! {
        /// Test-visible copy of the stderr warnings `warn_skip` emits.
        /// `#[tokio::test]` runs the future on the test's own thread, so a
        /// thread-local is enough.
        static WARNINGS: RefCell<String> = const { RefCell::new(String::new()) };
    }

    /// The `cfg(test)` warning sink. `emit_warning` writes here instead of to
    /// stderr, so the assertions below observe the shipped write rather than a copy
    /// made beside it: delete that write and they go red.
    pub(super) struct WarnMirror;

    impl std::io::Write for WarnMirror {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let text = String::from_utf8_lossy(buf).into_owned();
            WARNINGS.with(|w| w.borrow_mut().push_str(&text));
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn reset_warnings() {
        WARNINGS.with(|w| w.borrow_mut().clear());
    }

    fn warnings() -> String {
        WARNINGS.with(|w| w.borrow().clone())
    }

    // #400: the recovery-arm degrade must warn, not silently become "no
    // paths". `warn_recovery_failed` is the write both arms go through.
    #[test]
    fn warn_recovery_failed_warns_and_returns_empty() {
        reset_warnings();
        let out =
            super::warn_recovery_failed("arweave/ipfs gateway recovery", &anyhow::anyhow!("boom"));
        assert!(out.is_empty());
        assert!(
            warnings().contains("arweave/ipfs gateway recovery failed: boom"),
            "a recovery failure must warn, got: {:?}",
            warnings()
        );
    }

    fn g(args: &[&str], dir: &Path) {
        assert!(Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .unwrap()
            .success());
    }

    #[test]
    fn setup_partial_clone_excludes_withheld_path() {
        let td = TempDir::new().unwrap();
        let origin = td.path().join("origin");
        let bare = td.path().join("bare.git");
        std::fs::create_dir_all(origin.join("secret")).unwrap();
        std::fs::create_dir_all(origin.join("public")).unwrap();
        std::fs::write(origin.join("public/a.txt"), b"pub\n").unwrap();
        std::fs::write(origin.join("secret/b.txt"), b"SECRET\n").unwrap();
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

        // file:// so --filter is honored (local-path clones ignore it).
        let dest = td.path().join("dest");
        let url = format!("file://{}", bare.display());
        setup_partial_clone(&dest, &url, &["/secret/**".to_string()], &[], None).unwrap();

        assert!(dest.join("public/a.txt").exists(), "public file present");
        assert!(
            !dest.join("secret/b.txt").exists(),
            "withheld path must be excluded from checkout"
        );
    }

    /// Build a bare remote with the given files (relative path -> contents),
    /// committed on one branch. Returns (tempdir, file:// url).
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

    #[test]
    fn reinclude_restores_allowed_nested_path() {
        let (td, url) = bare_remote(&[
            ("public/a.txt", b"pub\n"),
            ("secret/private/p.txt", b"PRIV\n"),
            ("secret/public/s.txt", b"SHARED\n"),
        ]);
        let dest = td.path().join("dest");
        setup_partial_clone(
            &dest,
            &url,
            &["/secret/**".to_string()],
            &["/secret/public/**".to_string()],
            None,
        )
        .unwrap();

        assert!(dest.join("public/a.txt").exists(), "public present");
        assert!(
            dest.join("secret/public/s.txt").exists(),
            "allowed nested path must be re-included"
        );
        assert!(
            !dest.join("secret/private/p.txt").exists(),
            "denied nested path must stay excluded"
        );
    }

    #[test]
    fn three_level_alternating_nesting_respects_specificity() {
        // deny /secret, allow /secret/public, deny /secret/public/admin.
        // The deepest deny must win even though a shallower allow re-includes
        // its parent: order patterns by depth, not all-excludes-then-includes.
        let (td, url) = bare_remote(&[
            ("public/a.txt", b"pub\n"),
            ("secret/private/p.txt", b"PRIV\n"),
            ("secret/public/s.txt", b"SHARED\n"),
            ("secret/public/admin/k.txt", b"ADMIN\n"),
        ]);
        let dest = td.path().join("dest");
        setup_partial_clone(
            &dest,
            &url,
            &[
                "/secret/**".to_string(),
                "/secret/public/admin/**".to_string(),
            ],
            &["/secret/public/**".to_string()],
            None,
        )
        .unwrap();

        assert!(dest.join("public/a.txt").exists(), "public present");
        assert!(
            dest.join("secret/public/s.txt").exists(),
            "allowed middle path must be re-included"
        );
        assert!(
            !dest.join("secret/private/p.txt").exists(),
            "denied sibling must stay excluded"
        );
        assert!(
            !dest.join("secret/public/admin/k.txt").exists(),
            "deepest denied path must stay excluded despite the shallower re-include"
        );
    }

    #[test]
    fn exact_path_glob_is_excluded() {
        // A wildcard-free glob must exclude the exact file, not just a subtree.
        let (td, url) = bare_remote(&[("public/a.txt", b"pub\n"), ("docs/private", b"SECRET\n")]);
        let dest = td.path().join("dest");
        setup_partial_clone(&dest, &url, &["/docs/private".to_string()], &[], None).unwrap();

        assert!(dest.join("public/a.txt").exists(), "public present");
        assert!(
            !dest.join("docs/private").exists(),
            "exact-path withheld file must be excluded"
        );
    }

    #[test]
    fn setup_partial_clone_plain_without_withheld_paths() {
        let (td, url) = bare_remote(&[("file.txt", b"hello\n")]);
        let dest = td.path().join("dest");
        setup_partial_clone(&dest, &url, &[], &[], None).unwrap();
        assert!(dest.join("file.txt").exists());
    }

    #[test]
    fn setup_partial_clone_with_branch_without_withheld_paths() {
        let (td, url) = bare_remote(&[("file.txt", b"hello\n")]);
        let branch_out = Command::new("git")
            .args([
                "-C",
                td.path().join("origin").to_str().unwrap(),
                "branch",
                "--show-current",
            ])
            .output()
            .unwrap();
        let branch = String::from_utf8(branch_out.stdout)
            .unwrap()
            .trim()
            .to_string();
        let dest = td.path().join("dest");
        setup_partial_clone(&dest, &url, &[], &[], Some(&branch)).unwrap();
        assert!(dest.join("file.txt").exists());
    }

    /// #374: every `setup_partial_clone` shape interpolates `remote_url` into a
    /// `git clone` argv. The `--` delimiter is what forces an option-shaped
    /// remote to be read as a repository rather than parsed as an option.
    ///
    /// The assertion is on git's own words — `repository '<value>'`, single-quoted
    /// — and not merely on the value appearing somewhere in the error. `git_global`
    /// formats its failure as `git {args:?} failed: {stderr}`, so the injected
    /// string is already present in the debug-printed argv whether or not the
    /// delimiter is there; asserting on containment alone would pass with `--`
    /// deleted. Undelimited, git consumes the value as an option, leaving the
    /// destination as the only positional, and names *that* instead
    /// (`repository '<dest>' does not exist`) — so this goes red without the fix.
    ///
    /// The payload carries no `:` or space: a colon would make git read the
    /// argument as an ssh-style `host:path` URL and report a hostname, which is a
    /// different parse.
    fn assert_option_shaped_remote_is_a_repository(withheld: &[String], branch: Option<&str>) {
        let td = TempDir::new().unwrap();
        let dest = td.path().join("dest");
        let injected = "--upload-pack=false";

        let err = setup_partial_clone(&dest, injected, withheld, &[], branch)
            .expect_err("an option-shaped remote is not a repository and must fail")
            .to_string();

        assert!(
            err.contains(&format!("repository '{injected}'")),
            "git must name the argument as the repository, not consume it as an option: {err}"
        );
    }

    #[test]
    fn plain_clone_never_parses_a_remote_as_a_git_option() {
        assert_option_shaped_remote_is_a_repository(&[], None);
    }

    #[test]
    fn branch_clone_never_parses_a_remote_as_a_git_option() {
        // Pins that `--branch <b>` stays ahead of the delimiter: if `--` were moved
        // before `--branch`, git would read the branch name as a positional instead.
        assert_option_shaped_remote_is_a_repository(&[], Some("main"));
    }

    #[test]
    fn sparse_clone_never_parses_a_remote_as_a_git_option() {
        // The withheld-globs arm is a separate argv construction
        // (`--filter=blob:none --no-checkout`) and needs its own proof.
        assert_option_shaped_remote_is_a_repository(&["/secret/**".to_string()], None);
    }

    #[test]
    fn sparse_patterns_subtree_and_exact() {
        assert_eq!(sparse_patterns("/secret/**"), vec!["/secret/".to_string()]);
        assert_eq!(
            sparse_patterns("/docs/private"),
            vec!["/docs/private".to_string(), "/docs/private/".to_string()]
        );
    }

    #[test]
    fn withheld_response_requires_both_fields() {
        let ok: WithheldPathsResponse =
            serde_json::from_str(r#"{"withheld":["/secret/**"],"reinclude":[]}"#).unwrap();
        assert_eq!(ok.withheld, vec!["/secret/**".to_string()]);
        assert!(ok.reinclude.is_empty());

        // A missing field is a schema mismatch: it must error, not default to [].
        assert!(serde_json::from_str::<WithheldPathsResponse>(r#"{"withheld":[]}"#).is_err());
        // A wrong-typed field must error too.
        assert!(serde_json::from_str::<WithheldPathsResponse>(
            r#"{"withheld":"nope","reinclude":[]}"#
        )
        .is_err());
    }

    #[tokio::test]
    async fn success_json_rejects_oversized_withheld_paths() {
        let mut server = mockito::Server::new_async().await;
        let mut body = String::from(r#"{"withheld":[],"reinclude":[]}"#);
        body.push_str(&" ".repeat(1024 * 1024 + 1 - body.len()));
        let _m = server
            .mock("GET", "/api/v1/repos/alice/repo/withheld-paths")
            .with_status(200)
            .with_body(body)
            .create_async()
            .await;

        let err = fetch_withheld(&server.url(), "alice", "repo")
            .await
            .expect_err("oversized JSON must not be accepted");
        assert_eq!(
            err.to_string(),
            "withheld-paths response exceeds 1048576 bytes"
        );
    }

    #[test]
    fn encrypted_blobs_response_is_schema_strict() {
        // Happy path: a well-formed body parses and exposes the oids.
        let ok: EncryptedBlobsResponse =
            serde_json::from_str(r#"{"blobs":[{"oid":"abc"}]}"#).unwrap();
        assert_eq!(ok.blobs.len(), 1);
        assert_eq!(ok.blobs[0].oid, "abc");

        // Unknown server fields on an entry are tolerated (no deny_unknown_fields).
        let extra: EncryptedBlobsResponse =
            serde_json::from_str(r#"{"blobs":[{"oid":"abc","size":42}]}"#).unwrap();
        assert_eq!(extra.blobs[0].oid, "abc");

        // Empty list is valid and distinct from a missing field.
        let empty: EncryptedBlobsResponse = serde_json::from_str(r#"{"blobs":[]}"#).unwrap();
        assert!(empty.blobs.is_empty());

        // Schema drift is a hard error, not a silent "nothing to recover":
        // missing `blobs`, wrong-typed `blobs`, and an entry missing `oid`.
        assert!(serde_json::from_str::<EncryptedBlobsResponse>(r#"{"items":[]}"#).is_err());
        assert!(serde_json::from_str::<EncryptedBlobsResponse>(r#"{"blobs":"nope"}"#).is_err());
        assert!(
            serde_json::from_str::<EncryptedBlobsResponse>(r#"{"blobs":[{"size":1}]}"#).is_err()
        );
    }

    #[test]
    fn discovery_query_uses_edge_cursor_not_pageinfo_endcursor() {
        assert!(!ARWEAVE_DISCOVERY_QUERY.contains("endCursor"));
        assert!(ARWEAVE_DISCOVERY_QUERY.contains("edges{cursor"));
    }

    #[test]
    fn parse_tx_page_extracts_node_ids_and_heights() {
        let v: serde_json::Value = serde_json::from_str(
            r#"{"data":{"transactions":{"pageInfo":{"hasNextPage":true},"edges":[{"cursor":"C0","node":{"id":"TX1","block":{"height":100}}},{"cursor":"C1","node":{"id":"TX2","block":null}}]}}}"#,
        )
        .unwrap();
        let page = parse_tx_page(&v);
        let ids: Vec<&str> = page.refs.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["TX1", "TX2"]);
        assert_eq!(page.refs[0].height, Some(100));
        assert_eq!(page.refs[1].height, None); // null block -> pending -> None
        assert_eq!(page.has_next, Some(true));
        assert_eq!(page.end_cursor.as_deref(), Some("C1"));
    }

    #[test]
    fn parse_tx_page_empty_on_no_edges() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"data":{"transactions":{"edges":[]}}}"#).unwrap();
        let page = parse_tx_page(&v);
        assert!(page.refs.is_empty());
        // No pageInfo present -> has_next None (the loop treats it as terminal).
        assert_eq!(page.has_next, None);
        assert_eq!(page.end_cursor, None);
    }

    #[test]
    fn parse_tx_page_missing_block_is_none() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"data":{"transactions":{"edges":[{"node":{"id":"TX1"}}]}}}"#)
                .unwrap();
        let page = parse_tx_page(&v);
        assert_eq!(page.refs[0].height, None);
    }

    #[test]
    fn parse_tx_page_height_parsing_is_robust() {
        // A gateway that serializes height as a JSON string (a habit to dodge
        // 53-bit float precision) must still parse to the real height, not
        // collapse to None and masquerade as a pending/newest anchor.
        let v: serde_json::Value = serde_json::from_str(
            r#"{"data":{"transactions":{"edges":[
                {"node":{"id":"TXSTR","block":{"height":"12345"}}},
                {"node":{"id":"TXBAD","block":{"height":"not-a-number"}}},
                {"node":{"id":"TXNOH","block":{}}}
            ]}}}"#,
        )
        .unwrap();
        let page = parse_tx_page(&v);
        // Numeric string parses to the real height.
        assert_eq!(page.refs[0].height, Some(12345));
        // A present block with an unreadable/absent height is mined-but-unknown:
        // it ranks lowest (Some(0)), NOT None/newest, so it can't steal a tie.
        assert_eq!(page.refs[1].height, Some(0));
        assert_eq!(page.refs[2].height, Some(0));
    }

    #[test]
    fn parse_tx_page_bounds_edges_per_page() {
        // A hostile gateway returning more than ARWEAVE_PAGE_SIZE edges on one
        // page must not defeat the MAX_TX_IDS budget: parse caps per-page refs so
        // the downstream fetch loop stays bounded.
        let edges: String = (0..ARWEAVE_PAGE_SIZE + 50)
            .map(|i| format!(r#"{{"node":{{"id":"TX{i}"}}}}"#))
            .collect::<Vec<_>>()
            .join(",");
        let v: serde_json::Value = serde_json::from_str(&format!(
            r#"{{"data":{{"transactions":{{"edges":[{edges}]}}}}}}"#
        ))
        .unwrap();
        let page = parse_tx_page(&v);
        assert_eq!(page.refs.len(), ARWEAVE_PAGE_SIZE);
    }

    #[test]
    fn query_first_matches_page_size() {
        // The `first:N` the discovery query requests must equal the per-page bound
        // enforced in parse_tx_page, or full-page detection and the cap drift.
        assert!(
            ARWEAVE_DISCOVERY_QUERY.contains(&format!("first:{ARWEAVE_PAGE_SIZE}")),
            "discovery query `first:` must equal ARWEAVE_PAGE_SIZE ({ARWEAVE_PAGE_SIZE})"
        );
    }

    // ── signed v2 fixture helpers ────────────────────────────────────────

    /// A CIDv1 raw cid for fixture use. Manifest verification requires CIDv1
    /// shape, so tests cannot use the old bare strings like "cid123".
    fn test_cid(byte: u8) -> String {
        twigpine_core::cid::Cid::from_git_object_bytes(&[byte])
            .as_str()
            .to_string()
    }

    /// A syntactically valid Arweave transaction id: exactly 43 base64url
    /// characters, so discovery accepts it and it can appear in `/raw/` URLs.
    fn valid_txid(seed: &str) -> String {
        let mut s = seed.to_string();
        while s.len() < 43 {
            s.push('x');
        }
        s.truncate(43);
        s
    }

    /// Build a signed v2 manifest body exactly as the node writer would:
    /// canonical repo slug derived from owner DID and repo name, signed by
    /// `signer` (whose DID becomes the signed `node_did`).
    fn signed_manifest_json(
        signer: &twigpine_core::identity::Keypair,
        owner: &str,
        name: &str,
        timestamp: &str,
        blobs: &[(&str, &str)],
    ) -> String {
        let repo = canonical_repo_slug(owner, name);
        let entries: Vec<twigpine_core::encrypted_manifest::EncryptedBlobRef> = blobs
            .iter()
            .map(
                |(oid, cid)| twigpine_core::encrypted_manifest::EncryptedBlobRef {
                    oid: oid.to_string(),
                    cid: cid.to_string(),
                },
            )
            .collect();
        String::from_utf8(
            twigpine_core::encrypted_manifest::build_signed_manifest(
                &repo, owner, timestamp, &entries, signer,
            )
            .unwrap(),
        )
        .unwrap()
    }

    /// Clone a repo whose `/secret/**` is withheld and then delete the promisor
    /// remote, so the withheld blobs are genuinely absent locally and only
    /// gateway recovery can restore them (the B3 premise).
    fn clone_with_missing_secrets(files: &[(&str, &[u8])]) -> (TempDir, std::path::PathBuf) {
        let (td, url) = bare_remote(files);
        let dest = td.path().join("dest");
        let bare = url.strip_prefix("file://").unwrap().to_string();
        assert!(Command::new("git")
            .args(["-C", &bare, "config", "uploadpack.allowFilter", "true"])
            .status()
            .unwrap()
            .success());
        setup_partial_clone(&dest, &url, &["/secret/**".to_string()], &[], None).unwrap();
        std::fs::remove_dir_all(&bare).unwrap();
        (td, dest)
    }

    fn oid_of(dest: &Path, path: &str) -> String {
        let out = Command::new("git")
            .args([
                "-C",
                dest.to_str().unwrap(),
                "rev-parse",
                &format!("HEAD:{path}"),
            ])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// The B3 actor triple fixture tests need: the signing node keypair (the
    /// trust anchor), the repo owner's DID (valid DID shape, because the v2
    /// payload validates it), and the reader the envelopes are sealed to.
    struct B3Actors {
        signer: twigpine_core::identity::Keypair,
        owner: String,
        reader: twigpine_core::identity::Keypair,
    }

    fn b3_actors() -> B3Actors {
        let signer = twigpine_core::identity::Keypair::from_seed(&[11; 32]).unwrap();
        let owner_kp = twigpine_core::identity::Keypair::from_seed(&[12; 32]).unwrap();
        B3Actors {
            owner: owner_kp.did().to_string(),
            signer,
            reader: twigpine_core::identity::Keypair::from_seed(&[13; 32]).unwrap(),
        }
    }

    /// A one-page GraphQL discovery response listing the given tx ids with no
    /// block (pending) or at the given heights.
    fn gql_page(ids_and_heights: &[(&str, Option<u64>)]) -> String {
        let edges: Vec<String> = ids_and_heights
            .iter()
            .map(|(id, h)| match h {
                Some(h) => format!(r#"{{"node":{{"id":"{id}","block":{{"height":{h}}}}}}}"#),
                None => format!(r#"{{"node":{{"id":"{id}"}}}}"#),
            })
            .collect();
        format!(
            r#"{{"data":{{"transactions":{{"edges":[{}]}}}}}}"#,
            edges.join(",")
        )
    }

    // ── merge ordering over authenticated v2 manifests ───────────────────

    /// A verified-manifest-shaped merge input. Merge tests construct these
    /// directly because the signature verification itself is pinned in
    /// `twigpine-core` and in the through-the-real-path tests below; what is
    /// under test here is ordering and filtering AFTER authentication.
    fn vmanifest(timestamp: &str, oid: &str, cid: &str) -> VerifiedManifest {
        VerifiedManifest {
            repo: "owner/repo".to_string(),
            owner_did: "did:key:zOwner".to_string(),
            node_did: "did:key:zNode".to_string(),
            timestamp: timestamp.to_string(),
            blobs: vec![twigpine_core::encrypted_manifest::EncryptedBlobRef {
                oid: oid.to_string(),
                cid: cid.to_string(),
            }],
        }
    }

    fn tree(oids: &[&str]) -> std::collections::HashMap<String, String> {
        oids.iter()
            .map(|s| (s.to_string(), s.to_string()))
            .collect()
    }

    #[test]
    fn merge_signed_timestamp_beats_replayed_height() {
        // A public signed manifest can be copied byte for byte into a new
        // Arweave transaction. That replay must not displace a newer signed
        // payload merely because the copy has a greater inclusion height.
        let newer_ts_lo_block = vmanifest("2026-06-11T00:00:00Z", "o1", "cidNEWERTS");
        let mut older_ts_hi_block = vmanifest("2026-06-10T00:00:00Z", "o1", "cidHIBLOCK");
        older_ts_hi_block
            .blobs
            .push(twigpine_core::encrypted_manifest::EncryptedBlobRef {
                oid: "o2".to_string(),
                cid: "cid2".to_string(),
            });
        let merged = merge_authenticated(
            vec![
                (newer_ts_lo_block.clone(), Some(1)),
                (older_ts_hi_block.clone(), Some(9999)),
            ],
            &tree(&["o1", "o2"]),
        );
        assert_eq!(merged.get("o1").map(String::as_str), Some("cidNEWERTS"));
        assert_eq!(merged.get("o2").map(String::as_str), Some("cid2"));
        let reverse = merge_authenticated(
            vec![
                (older_ts_hi_block.clone(), Some(9999)),
                (newer_ts_lo_block.clone(), Some(1)),
            ],
            &tree(&["o1", "o2"]),
        );
        assert_eq!(reverse.get("o1").map(String::as_str), Some("cidNEWERTS"));
    }

    #[test]
    fn merge_pending_anchor_beats_any_mined_anchor() {
        // At the same signed timestamp, a pending (not yet mined) anchor ranks
        // newest, order-independently, even against a far higher mined block.
        let mined = vmanifest("2026-06-11T00:00:00Z", "o1", "cidMINED");
        let pending = vmanifest("2026-06-11T00:00:00Z", "o1", "cidPENDING");
        let a = merge_authenticated(vec![(mined, Some(99)), (pending, None)], &tree(&["o1"]));
        assert_eq!(a.get("o1").map(String::as_str), Some("cidPENDING"));
        let mined2 = vmanifest("2026-06-11T00:00:00Z", "o1", "cidMINED");
        let pending2 = vmanifest("2026-06-11T00:00:00Z", "o1", "cidPENDING");
        let b = merge_authenticated(vec![(pending2, None), (mined2, Some(99))], &tree(&["o1"]));
        assert_eq!(b.get("o1").map(String::as_str), Some("cidPENDING"));
    }

    #[test]
    fn merge_equal_height_breaks_by_timestamp_instant() {
        let earlier = vmanifest("2026-06-10T00:00:00Z", "o1", "cidZZZ");
        let later = vmanifest("2026-06-11T00:00:00Z", "o1", "cidAAA");
        let a = merge_authenticated(vec![(earlier, Some(5)), (later, Some(5))], &tree(&["o1"]));
        assert_eq!(a.get("o1").map(String::as_str), Some("cidAAA"));
    }

    #[test]
    fn merge_timestamp_comparison_uses_instants_not_strings() {
        // "2026-06-11T00:30:00+01:00" is string-wise LARGER than
        // "2026-06-11T00:00:00Z" but its instant is 2026-06-10T23:30:00Z, which
        // is earlier. Instant comparison must pick the Zulu one.
        let offset = vmanifest("2026-06-11T00:30:00+01:00", "o1", "cidOFFSET");
        let zulu = vmanifest("2026-06-11T00:00:00Z", "o1", "cidZULU");
        let merged = merge_authenticated(vec![(offset, Some(5)), (zulu, Some(5))], &tree(&["o1"]));
        assert_eq!(merged.get("o1").map(String::as_str), Some("cidZULU"));
        // Fractional seconds: .500 is the later instant at equal height.
        let plain = vmanifest("2026-06-11T00:00:00Z", "o1", "cidPLAIN");
        let frac = vmanifest("2026-06-11T00:00:00.500Z", "o1", "cidFRAC");
        let merged2 = merge_authenticated(vec![(plain, Some(5)), (frac, Some(5))], &tree(&["o1"]));
        assert_eq!(merged2.get("o1").map(String::as_str), Some("cidFRAC"));
    }

    #[test]
    fn merge_equal_height_and_instant_breaks_by_larger_cid() {
        // Two spellings of the same instant compare equal as instants, so the
        // lexicographically larger cid wins deterministically in both orders.
        let a = merge_authenticated(
            vec![
                (
                    vmanifest("2026-06-11T01:00:00+01:00", "o1", "cidAAA"),
                    Some(5),
                ),
                (vmanifest("2026-06-11T00:00:00Z", "o1", "cidBBB"), Some(5)),
            ],
            &tree(&["o1"]),
        );
        let b = merge_authenticated(
            vec![
                (vmanifest("2026-06-11T00:00:00Z", "o1", "cidBBB"), Some(5)),
                (
                    vmanifest("2026-06-11T01:00:00+01:00", "o1", "cidAAA"),
                    Some(5),
                ),
            ],
            &tree(&["o1"]),
        );
        assert_eq!(a.get("o1"), b.get("o1"));
        assert_eq!(a.get("o1").map(String::as_str), Some("cidBBB"));
    }

    #[test]
    fn merge_drops_entries_absent_from_the_tree() {
        // Fabricated oids can never become valid recovered paths, so they are
        // discarded on insertion: with none of the entries in the tree, the
        // merge is empty even across many manifests, and with an empty merge
        // no `git cat-file` or IPFS fetch can be triggered downstream.
        let m1 = vmanifest("2026-06-11T00:00:00Z", "fabricated1", "cidA");
        let mut m2 = vmanifest("2026-06-11T00:00:00Z", "fabricated2", "cidB");
        m2.blobs
            .push(twigpine_core::encrypted_manifest::EncryptedBlobRef {
                oid: "real".to_string(),
                cid: "cidREAL".to_string(),
            });
        let merged = merge_authenticated(vec![(m1, Some(1)), (m2, Some(2))], &tree(&["real"]));
        assert_eq!(merged.len(), 1);
        assert_eq!(merged.get("real").map(String::as_str), Some("cidREAL"));
        let all_fake = merge_authenticated(
            vec![(
                vmanifest("2026-06-11T00:00:00Z", "fabricated", "cidA"),
                Some(1),
            )],
            &tree(&[]),
        );
        assert!(all_fake.is_empty());
    }

    // ── through-the-real-path recovery tests (signed v2 fixtures) ────────

    /// A gateway that refuses one blob must SAY so, and must not take the rest of the
    /// recovery down with it.
    ///
    /// The IPFS fetch used to leave through a bare `_ => continue` on every
    /// non-success, so a 503 (the truncation status a tuned node makes more likely),
    /// a 404, and a dead connection all reached the caller as the same silent "blob
    /// not recoverable". Three withheld blobs here: the gateway answers 503 for two
    /// and serves one. Candidates are visited in no fixed order, so with two refusals a
    /// loop that stops at the first one always misses a request. The warning proves each
    /// skip was reported and names both the object and the status.
    #[tokio::test]
    async fn recover_from_arweave_reports_a_refusing_gateway_and_continues() {
        use twigpine_core::encrypt::seal_blob;

        reset_warnings();
        let (_td, dest) = clone_with_missing_secrets(&[
            ("public/a.txt", b"pub\n"),
            ("secret/b.txt", b"SECRET B\n"),
            ("secret/c.txt", b"SECRET C\n"),
            ("secret/d.txt", b"SECRET D\n"),
        ]);
        let refused_oid = oid_of(&dest, "secret/b.txt");
        let served_oid = oid_of(&dest, "secret/c.txt");
        let also_refused_oid = oid_of(&dest, "secret/d.txt");

        let actors = b3_actors();
        let envelope = seal_blob(b"SECRET C\n", &[actors.reader.verifying_key()]).unwrap();

        let refused_cid = test_cid(1);
        let served_cid = test_cid(2);
        let also_refused_cid = test_cid(4);
        let txid = valid_txid("txmain");
        let mut server = mockito::Server::new_async().await;
        let _gql = server
            .mock("POST", "/graphql")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(gql_page(&[(txid.as_str(), None)]))
            .create_async()
            .await;
        let manifest_body = signed_manifest_json(
            &actors.signer,
            &actors.owner,
            "myrepo",
            "2026-06-11T00:00:00Z",
            &[
                (refused_oid.as_str(), refused_cid.as_str()),
                (served_oid.as_str(), served_cid.as_str()),
                (also_refused_oid.as_str(), also_refused_cid.as_str()),
            ],
        );
        let _tx = server
            .mock("GET", format!("/raw/{txid}").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(manifest_body)
            .create_async()
            .await;
        let refusal = server
            .mock("GET", format!("/ipfs/{refused_cid}").as_str())
            .with_status(503)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error":"search_incomplete","message":"scan truncated"}"#)
            .expect(1)
            .create_async()
            .await;
        let also_refusal = server
            .mock("GET", format!("/ipfs/{also_refused_cid}").as_str())
            .with_status(503)
            .expect(1)
            .create_async()
            .await;
        let ok = server
            .mock("GET", format!("/ipfs/{served_cid}").as_str())
            .with_status(200)
            .with_body(envelope)
            .expect(1)
            .create_async()
            .await;

        let paths = recover_from_arweave(
            &server.url(),
            &server.url(),
            &actors.owner,
            "myrepo",
            &dest,
            &actors.reader,
            &actors.signer.did().to_string(),
        )
        .await
        .unwrap();

        refusal.assert_async().await;
        also_refusal.assert_async().await;
        ok.assert_async().await;
        assert_eq!(
            paths,
            vec!["secret/c.txt".to_string()],
            "a refused candidate must not stop the loop reaching the next one"
        );

        let warnings = warnings();
        assert!(
            warnings.contains(&refused_oid) && warnings.contains(&also_refused_oid),
            "the skip must name the object it could not fetch, got: {warnings}"
        );
        assert!(
            warnings.contains("503"),
            "the skip must name the gateway's status rather than failing silently, \
             got: {warnings}"
        );
        assert!(
            !warnings.contains(&served_oid),
            "the blob that was served must not be reported as skipped, got: {warnings}"
        );
    }

    /// Read-path end-to-end over a mocked Arweave + IPFS gateway: discover the
    /// manifest via GraphQL, fetch it, fetch the envelope, decrypt with the
    /// caller's key, and install the previously-withheld blob.
    #[tokio::test]
    async fn recover_from_arweave_installs_authorized_blob() {
        use twigpine_core::encrypt::seal_blob;

        let (_td, dest) = clone_with_missing_secrets(&[
            ("public/a.txt", b"pub\n"),
            ("secret/b.txt", b"SECRET\n"),
        ]);
        assert!(
            !dest.join("secret/b.txt").exists(),
            "secret starts withheld"
        );
        let oid = oid_of(&dest, "secret/b.txt");

        let actors = b3_actors();
        let envelope = seal_blob(b"SECRET\n", &[actors.reader.verifying_key()]).unwrap();
        let cid = test_cid(3);
        let txid = valid_txid("txinstall");

        let mut server = mockito::Server::new_async().await;
        let digest = repo_digest(&canonical_repo_slug(&actors.owner, "myrepo"));
        let _gql = server
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJsonString(format!(
                r#"{{"variables":{{"digest":"{digest}"}}}}"#
            )))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(gql_page(&[(txid.as_str(), None)]))
            .create_async()
            .await;
        let manifest_body = signed_manifest_json(
            &actors.signer,
            &actors.owner,
            "myrepo",
            "2026-06-11T00:00:00Z",
            &[(oid.as_str(), cid.as_str())],
        );
        let _tx = server
            .mock("GET", format!("/raw/{txid}").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(manifest_body)
            .create_async()
            .await;
        let _blob = server
            .mock("GET", format!("/ipfs/{cid}").as_str())
            .with_status(200)
            .with_body(envelope)
            .create_async()
            .await;

        let paths = recover_from_arweave(
            &server.url(),
            &server.url(),
            &actors.owner,
            "myrepo",
            &dest,
            &actors.reader,
            &actors.signer.did().to_string(),
        )
        .await
        .unwrap();
        assert_eq!(paths, vec!["secret/b.txt".to_string()]);

        let present = Command::new("git")
            .args(["-C", dest.to_str().unwrap(), "cat-file", "-e", &oid])
            .env("GIT_NO_LAZY_FETCH", "1")
            .output()
            .unwrap()
            .status
            .success();
        assert!(
            present,
            "authorized reader's blob must be installed locally"
        );
    }

    /// The reproduction carried forward from `65d55405`, updated for the signed
    /// wire: a forged manifest (cryptographically valid but self-signed by an
    /// attacker, carrying a far-future timestamp and a bogus cid for the real
    /// oid) enters discovery alongside the honest signed manifest. Under the
    /// unsigned wire the forged future anchor displaced the honest mapping and
    /// recovery returned no paths. Now the forgery is rejected before merge,
    /// so only the honest mapping survives and the withheld file is recovered.
    #[tokio::test]
    async fn forged_future_manifest_cannot_displace_honest_anchor() {
        use twigpine_core::encrypt::seal_blob;

        reset_warnings();
        let (_td, dest) = clone_with_missing_secrets(&[
            ("public/a.txt", b"pub\n"),
            ("secret/b.txt", b"SECRET\n"),
        ]);
        let oid = oid_of(&dest, "secret/b.txt");

        let actors = b3_actors();
        let attacker = twigpine_core::identity::Keypair::generate();
        let envelope = seal_blob(b"SECRET\n", &[actors.reader.verifying_key()]).unwrap();
        let honest_cid = test_cid(4);
        let bogus_cid = test_cid(5);
        let tx_honest = valid_txid("txhonest");
        let tx_forged = valid_txid("txforged");

        let mut server = mockito::Server::new_async().await;
        let _gql = server
            .mock("POST", "/graphql")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(gql_page(&[
                (tx_forged.as_str(), Some(9999)),
                (tx_honest.as_str(), Some(10)),
            ]))
            .create_async()
            .await;
        // The forgery is well-formed and cryptographically valid, but signed
        // by the attacker's key rather than the expected node, and carries a
        // far-future timestamp that would have won the old timestamp-first
        // merge. It must be rejected before merge.
        let forged_body = signed_manifest_json(
            &attacker,
            &actors.owner,
            "myrepo",
            "2999-01-01T00:00:00Z",
            &[(oid.as_str(), bogus_cid.as_str())],
        );
        let _tx_forged = server
            .mock("GET", format!("/raw/{tx_forged}").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(forged_body)
            .create_async()
            .await;
        let honest_body = signed_manifest_json(
            &actors.signer,
            &actors.owner,
            "myrepo",
            "2026-06-11T00:00:00Z",
            &[(oid.as_str(), honest_cid.as_str())],
        );
        let _tx_honest = server
            .mock("GET", format!("/raw/{tx_honest}").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(honest_body)
            .create_async()
            .await;
        let bogus_fetch = server
            .mock("GET", format!("/ipfs/{bogus_cid}").as_str())
            .with_status(200)
            .with_body(b"bogus")
            .expect(0)
            .create_async()
            .await;
        let _blob = server
            .mock("GET", format!("/ipfs/{honest_cid}").as_str())
            .with_status(200)
            .with_body(envelope)
            .create_async()
            .await;

        let paths = recover_from_arweave(
            &server.url(),
            &server.url(),
            &actors.owner,
            "myrepo",
            &dest,
            &actors.reader,
            &actors.signer.did().to_string(),
        )
        .await
        .unwrap();
        assert_eq!(
            paths,
            vec!["secret/b.txt".to_string()],
            "only the honest signed mapping may survive; the forgery is rejected before merge"
        );
        bogus_fetch.assert_async().await;
        assert!(
            warnings().contains("not a trusted signed manifest"),
            "the rejection must be reported, got: {:?}",
            warnings()
        );
    }

    /// A replayed stale manifest is still correctly signed, so signature
    /// verification alone cannot order it away. Its older signed timestamp must
    /// lose to the newer payload even when the replay carries a far greater
    /// inclusion height.
    #[tokio::test]
    async fn replayed_stale_signed_manifest_cannot_displace_newer_payload() {
        use twigpine_core::encrypt::seal_blob;

        let (_td, dest) = clone_with_missing_secrets(&[
            (
                "public/a.txt",
                b"pub
",
            ),
            (
                "secret/b.txt",
                b"SECRET
",
            ),
        ]);
        let oid = oid_of(&dest, "secret/b.txt");

        let actors = b3_actors();
        let envelope = seal_blob(
            b"SECRET
",
            &[actors.reader.verifying_key()],
        )
        .unwrap();
        let new_cid = test_cid(14);
        let stale_cid = test_cid(15);
        let tx_new = valid_txid("txnewsign");
        let tx_stale = valid_txid("txstaletx");

        let mut server = mockito::Server::new_async().await;
        let _gql = server
            .mock("POST", "/graphql")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(gql_page(&[
                (tx_stale.as_str(), Some(9999)),
                (tx_new.as_str(), Some(10)),
            ]))
            .create_async()
            .await;
        let stale_body = signed_manifest_json(
            &actors.signer,
            &actors.owner,
            "myrepo",
            "2026-06-10T00:00:00Z",
            &[(oid.as_str(), stale_cid.as_str())],
        );
        let _tx_stale = server
            .mock("GET", format!("/raw/{tx_stale}").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(stale_body)
            .create_async()
            .await;
        let new_body = signed_manifest_json(
            &actors.signer,
            &actors.owner,
            "myrepo",
            "2026-06-11T00:00:00Z",
            &[(oid.as_str(), new_cid.as_str())],
        );
        let _tx_new = server
            .mock("GET", format!("/raw/{tx_new}").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(new_body)
            .create_async()
            .await;
        let stale_fetch = server
            .mock("GET", format!("/ipfs/{stale_cid}").as_str())
            .expect(0)
            .create_async()
            .await;
        let _blob = server
            .mock("GET", format!("/ipfs/{new_cid}").as_str())
            .with_status(200)
            .with_body(envelope)
            .create_async()
            .await;

        let paths = recover_from_arweave(
            &server.url(),
            &server.url(),
            &actors.owner,
            "myrepo",
            &dest,
            &actors.reader,
            &actors.signer.did().to_string(),
        )
        .await
        .unwrap();
        assert_eq!(paths, vec!["secret/b.txt".to_string()]);
        stale_fetch.assert_async().await;
    }

    /// A correctly signed manifest for a DIFFERENT repo must be rejected before
    /// merge even when the gateway's tags were right: tags are hints, the
    /// signed payload is the authority.
    #[tokio::test]
    async fn recover_from_arweave_rejects_correct_signer_wrong_repo() {
        use twigpine_core::encrypt::seal_blob;

        reset_warnings();
        let (_td, dest) = clone_with_missing_secrets(&[
            ("public/a.txt", b"pub\n"),
            ("secret/b.txt", b"SECRET\n"),
        ]);
        let oid = oid_of(&dest, "secret/b.txt");

        let actors = b3_actors();
        let envelope = seal_blob(b"SECRET\n", &[actors.reader.verifying_key()]).unwrap();
        let cid = test_cid(6);
        let txid = valid_txid("txwrongrepo");

        let mut server = mockito::Server::new_async().await;
        let _gql = server
            .mock("POST", "/graphql")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(gql_page(&[(txid.as_str(), None)]))
            .create_async()
            .await;
        let wrong_repo_body = signed_manifest_json(
            &actors.signer,
            &actors.owner,
            "otherrepo",
            "2026-06-11T00:00:00Z",
            &[(oid.as_str(), cid.as_str())],
        );
        let _tx = server
            .mock("GET", format!("/raw/{txid}").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(wrong_repo_body)
            .create_async()
            .await;
        let ipfs = server
            .mock("GET", format!("/ipfs/{cid}").as_str())
            .with_status(200)
            .with_body(envelope)
            .expect(0)
            .create_async()
            .await;

        let paths = recover_from_arweave(
            &server.url(),
            &server.url(),
            &actors.owner,
            "myrepo",
            &dest,
            &actors.reader,
            &actors.signer.did().to_string(),
        )
        .await
        .unwrap();
        assert!(paths.is_empty(), "a wrong-repo manifest must be rejected");
        ipfs.assert_async().await;
    }

    /// Unsigned legacy v1 data is never recovery authority: when the v2
    /// discovery finds nothing but the cheap metadata-only probe finds v1
    /// candidates, the caller is told legacy anchors are ignored rather than
    /// left with silent absence. No v1 body is ever fetched.
    #[tokio::test]
    async fn recover_from_arweave_warns_when_only_unsigned_legacy_exists() {
        use twigpine_core::identity::Keypair;

        reset_warnings();
        let (_td, dest) = clone_with_missing_secrets(&[
            ("public/a.txt", b"pub\n"),
            ("secret/b.txt", b"SECRET\n"),
        ]);

        let actors = b3_actors();
        let reader = Keypair::generate();
        let slug = canonical_repo_slug(&actors.owner, "myrepo");
        let legacy_tag = legacy_repo_tag(&slug);
        assert_eq!(
            legacy_tag,
            "z6MkfDSNRs2i9S6LZ5vd4RbpZ6754H7R3btDqRTeHhamqvuJ/myrepo"
        );

        let mut server = mockito::Server::new_async().await;
        // v2 discovery (carries the digest variable): no candidates.
        let _gql_v2 = server
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJsonString(
                r#"{"variables":{"cursor":null}}"#.into(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"data":{"transactions":{"edges":[]}}}"#)
            .create_async()
            .await;
        // The legacy probe (carries the repo variable, no cursor): one v1 hit.
        let probe = server
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJsonString(format!(
                r#"{{"variables":{{"repo":"{legacy_tag}"}}}}"#
            )))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"data":{"transactions":{"edges":[{"node":{"id":"legacytx"}}]}}}"#)
            .expect(1)
            .create_async()
            .await;
        let no_raw_fetch = server
            .mock("GET", mockito::Matcher::Regex(r"^/raw/.*".into()))
            .expect(0)
            .create_async()
            .await;

        let paths = recover_from_arweave(
            &server.url(),
            &server.url(),
            &actors.owner,
            "myrepo",
            &dest,
            &reader,
            &actors.signer.did().to_string(),
        )
        .await
        .unwrap();
        assert!(paths.is_empty());
        probe.assert_async().await;
        no_raw_fetch.assert_async().await;
        assert!(
            warnings().contains("unsigned legacy"),
            "the legacy-presence warning must fire, got: {:?}",
            warnings()
        );
    }

    /// Runs recovery against one signed v2 manifest naming `secret/b.txt` or an
    /// oid absent from HEAD, with a legacy anchor also present.
    async fn legacy_probe_with_signed_manifest(applies_to_head: bool, probes: usize) {
        use twigpine_core::identity::Keypair;

        reset_warnings();
        let (_td, dest) = clone_with_missing_secrets(&[
            ("public/a.txt", b"pub\n"),
            ("secret/b.txt", b"SECRET\n"),
        ]);
        let oid = if applies_to_head {
            oid_of(&dest, "secret/b.txt")
        } else {
            "0123456789abcdef0123456789abcdef01234567".to_string()
        };
        let actors = b3_actors();
        let reader = Keypair::generate();
        let legacy_tag = legacy_repo_tag(&canonical_repo_slug(&actors.owner, "myrepo"));
        let cid = test_cid(3);
        let txid = valid_txid("txsigned");

        let mut server = mockito::Server::new_async().await;
        let _gql_v2 = server
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJsonString(
                r#"{"variables":{"cursor":null}}"#.into(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(gql_page(&[(txid.as_str(), None)]))
            .create_async()
            .await;
        let probe = server
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJsonString(format!(
                r#"{{"variables":{{"repo":"{legacy_tag}"}}}}"#
            )))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"data":{"transactions":{"edges":[{"node":{"id":"legacytx"}}]}}}"#)
            .expect(probes)
            .create_async()
            .await;
        let _tx = server
            .mock("GET", format!("/raw/{txid}").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(signed_manifest_json(
                &actors.signer,
                &actors.owner,
                "myrepo",
                "2026-06-11T00:00:00Z",
                &[(oid.as_str(), cid.as_str())],
            ))
            .create_async()
            .await;

        recover_from_arweave(
            &server.url(),
            &server.url(),
            &actors.owner,
            "myrepo",
            &dest,
            &reader,
            &actors.signer.did().to_string(),
        )
        .await
        .unwrap();
        probe.assert_async().await;
        assert_eq!(
            warnings().contains("unsigned legacy"),
            probes > 0,
            "got: {:?}",
            warnings()
        );
    }

    #[tokio::test]
    async fn recover_from_arweave_probes_legacy_when_no_signed_entry_is_in_head() {
        legacy_probe_with_signed_manifest(false, 1).await;
    }

    #[tokio::test]
    async fn recover_from_arweave_skips_legacy_probe_when_a_signed_entry_is_in_head() {
        legacy_probe_with_signed_manifest(true, 0).await;
    }

    /// A gateway-invented malformed transaction id must never appear in a
    /// request URL: exactly-43-base64url validation drops it before the fetch.
    #[tokio::test]
    async fn recover_from_arweave_never_fetches_a_malformed_txid() {
        use twigpine_core::identity::Keypair;

        reset_warnings();
        let (_td, dest) = clone_with_missing_secrets(&[
            ("public/a.txt", b"pub\n"),
            ("secret/b.txt", b"SECRET\n"),
        ]);
        let reader = Keypair::generate();
        let actors = b3_actors();

        let mut server = mockito::Server::new_async().await;
        let _gql = server
            .mock("POST", "/graphql")
            .with_status(200)
            .with_header("content-type", "application/json")
            // "TX1" is 3 chars, "lorem" is 5: both invalid.
            .with_body(
                r#"{"data":{"transactions":{"edges":[{"node":{"id":"TX1"}},{"node":{"id":"lorem"}},{"node":{"id":"../..//../..//../..//../..//../..//../"} }]}}}"#,
            )
            .create_async()
            .await;
        let any_raw = server
            .mock("GET", mockito::Matcher::Regex(r"^/raw/.*".into()))
            .with_status(200)
            .expect(0)
            .create_async()
            .await;

        let paths = recover_from_arweave(
            &server.url(),
            &server.url(),
            &actors.owner,
            "myrepo",
            &dest,
            &reader,
            &actors.signer.did().to_string(),
        )
        .await
        .unwrap();
        assert!(paths.is_empty());
        any_raw.assert_async().await;
    }

    /// Discovery must follow cursor pagination: a blob whose manifest is anchored
    /// only on the SECOND page is still recovered. If the loop stopped at page 1
    /// (the old `first:100` behavior), this blob would be lost.
    #[tokio::test]
    async fn recover_from_arweave_paginates_to_later_page() {
        use twigpine_core::encrypt::seal_blob;

        let (_td, dest) = clone_with_missing_secrets(&[
            ("public/a.txt", b"pub\n"),
            ("secret/b.txt", b"SECRET\n"),
        ]);
        let oid = oid_of(&dest, "secret/b.txt");

        let actors = b3_actors();
        let envelope = seal_blob(b"SECRET\n", &[actors.reader.verifying_key()]).unwrap();
        let cid = test_cid(7);
        let tx_p1 = valid_txid("txpageone");
        let tx_p2 = valid_txid("txpagetwo");

        let mut server = mockito::Server::new_async().await;
        // Page 1 (cursor null): hasNextPage=true, edge cursor C1, an empty-manifest
        // anchor that does NOT carry the withheld blob.
        let _gql_p1 = server
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJsonString(
                r#"{"variables":{"cursor":null}}"#.into(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"data":{{"transactions":{{"pageInfo":{{"hasNextPage":true}},"edges":[{{"cursor":"C1","node":{{"id":"{tx_p1}","block":{{"height":10}}}}}}]}}}}}}"#
            ))
            .create_async()
            .await;
        // Page 2 (cursor "C1"): hasNextPage=false, the anchor with the blob.
        let _gql_p2 = server
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJsonString(
                r#"{"variables":{"cursor":"C1"}}"#.into(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"data":{{"transactions":{{"pageInfo":{{"hasNextPage":false}},"edges":[{{"cursor":"C2","node":{{"id":"{tx_p2}","block":{{"height":20}}}}}}]}}}}}}"#
            ))
            .create_async()
            .await;
        let empty_body = signed_manifest_json(
            &actors.signer,
            &actors.owner,
            "myrepo",
            "2026-06-10T00:00:00Z",
            &[],
        );
        let _tx_p1 = server
            .mock("GET", format!("/raw/{tx_p1}").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(empty_body)
            .create_async()
            .await;
        let manifest_body = signed_manifest_json(
            &actors.signer,
            &actors.owner,
            "myrepo",
            "2026-06-11T00:00:00Z",
            &[(oid.as_str(), cid.as_str())],
        );
        let _tx_p2 = server
            .mock("GET", format!("/raw/{tx_p2}").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(manifest_body)
            .create_async()
            .await;
        let _blob = server
            .mock("GET", format!("/ipfs/{cid}").as_str())
            .with_status(200)
            .with_body(envelope)
            .create_async()
            .await;

        let paths = recover_from_arweave(
            &server.url(),
            &server.url(),
            &actors.owner,
            "myrepo",
            &dest,
            &actors.reader,
            &actors.signer.did().to_string(),
        )
        .await
        .unwrap();
        assert_eq!(
            paths,
            vec!["secret/b.txt".to_string()],
            "blob anchored only on page 2 must be recovered via pagination"
        );
    }

    async fn first_page_response(status: usize, body: &str) -> String {
        reset_warnings();
        let (_td, dest) = clone_with_missing_secrets(&[
            ("public/a.txt", b"pub\n"),
            ("secret/b.txt", b"SECRET\n"),
        ]);
        let actors = b3_actors();
        let mut server = mockito::Server::new_async().await;
        let discovery = server
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJsonString(
                r#"{"variables":{"cursor":null}}"#.into(),
            ))
            .with_status(status)
            .with_body(body)
            .create_async()
            .await;
        let _legacy = server
            .mock("POST", "/graphql")
            .with_status(200)
            .with_body(r#"{"data":{"transactions":{"edges":[]}}}"#)
            .create_async()
            .await;

        let paths = recover_from_arweave(
            &server.url(),
            &server.url(),
            &actors.owner,
            "myrepo",
            &dest,
            &actors.reader,
            &actors.signer.did().to_string(),
        )
        .await
        .expect("discovery failure must not abort recovery");
        assert!(paths.is_empty());
        discovery.assert_async().await;
        warnings()
    }

    #[tokio::test]
    async fn recover_from_arweave_warns_on_invalid_first_page() {
        for body in ["not JSON", r#"{"data":{"transactions":{"edges":null}}}"#] {
            let warnings = first_page_response(200, body).await;
            assert!(
                warnings.contains("Arweave manifest discovery was interrupted"),
                "invalid discovery page {body:?} must warn, got: {warnings:?}"
            );
            assert_eq!(warnings.lines().count(), 1);
        }
    }

    #[tokio::test]
    async fn recover_from_arweave_stays_silent_on_empty_first_page() {
        let warnings = first_page_response(200, r#"{"data":{"transactions":{"edges":[]}}}"#).await;
        assert!(warnings.is_empty(), "got unexpected warnings: {warnings:?}");
    }

    #[tokio::test]
    async fn recover_from_arweave_stays_silent_without_a_gateway() {
        reset_warnings();
        let dest = TempDir::new().unwrap();
        let actors = b3_actors();
        let paths = recover_from_arweave(
            "",
            "",
            &actors.owner,
            "myrepo",
            dest.path(),
            &actors.reader,
            &actors.signer.did().to_string(),
        )
        .await
        .unwrap();
        assert!(paths.is_empty());
        assert!(warnings().is_empty());
    }

    /// Best-effort on mid-pagination failure: page 1 already yielded a usable
    /// anchor; page 2 fails. Recovery still installs page 1's blob (partial Ok),
    /// never aborts the clone.
    async fn second_page_response_keeps_page_one(status: usize, page2: &str) -> String {
        use twigpine_core::encrypt::seal_blob;

        let (_td, dest) = clone_with_missing_secrets(&[
            ("public/a.txt", b"pub\n"),
            ("secret/b.txt", b"SECRET\n"),
        ]);
        let oid = oid_of(&dest, "secret/b.txt");

        let actors = b3_actors();
        let envelope = seal_blob(b"SECRET\n", &[actors.reader.verifying_key()]).unwrap();
        let cid = test_cid(8);
        let txid = valid_txid("txpartial");

        reset_warnings();
        let mut server = mockito::Server::new_async().await;
        // Page 1 (cursor null): the blob anchor, hasNextPage=true.
        let manifest_body = signed_manifest_json(
            &actors.signer,
            &actors.owner,
            "myrepo",
            "2026-06-11T00:00:00Z",
            &[(oid.as_str(), cid.as_str())],
        );
        let _gql_p1 = server
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJsonString(
                r#"{"variables":{"cursor":null}}"#.into(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"data":{{"transactions":{{"pageInfo":{{"hasNextPage":true}},"edges":[{{"cursor":"C1","node":{{"id":"{txid}","block":{{"height":20}}}}}}]}}}}}}"#
            ))
            .create_async()
            .await;
        // Page 2 (cursor "C1"): the response under test.
        let _gql_p2 = server
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJsonString(
                r#"{"variables":{"cursor":"C1"}}"#.into(),
            ))
            .with_status(status)
            .with_header("content-type", "application/json")
            .with_body(page2)
            .create_async()
            .await;
        let _tx1 = server
            .mock("GET", format!("/raw/{txid}").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(manifest_body)
            .create_async()
            .await;
        let _blob = server
            .mock("GET", format!("/ipfs/{cid}").as_str())
            .with_status(200)
            .with_body(envelope)
            .create_async()
            .await;

        let paths = recover_from_arweave(
            &server.url(),
            &server.url(),
            &actors.owner,
            "myrepo",
            &dest,
            &actors.reader,
            &actors.signer.did().to_string(),
        )
        .await
        .expect("mid-pagination failure must not abort recovery");
        assert_eq!(
            paths,
            vec!["secret/b.txt".to_string()],
            "page-1 blob must still be recovered when page 2 fails"
        );
        warnings()
    }

    #[tokio::test]
    async fn recover_from_arweave_partial_on_midpagination_failure() {
        let warnings = second_page_response_keeps_page_one(500, "").await;
        assert!(
            warnings.contains("interrupted"),
            "mid-pagination failure must surface as partial discovery, got: {warnings:?}"
        );
    }

    /// A 200 whose `transactions` carries no `edges` array is a failed page, not
    /// an empty last one.
    #[tokio::test]
    async fn recover_from_arweave_partial_on_page_without_edges_array() {
        for page2 in [
            r#"{"data":{"transactions":{"edges":null}},"errors":[{"message":"x"}]}"#,
            r#"{"data":{"transactions":{}}}"#,
            r#"{"data":{"transactions":null}}"#,
        ] {
            let warnings = second_page_response_keeps_page_one(200, page2).await;
            assert!(
                warnings.contains("interrupted"),
                "{page2} must surface as partial discovery, got: {warnings:?}"
            );
        }
    }

    #[tokio::test]
    async fn recover_from_arweave_accepts_an_empty_last_page() {
        let warnings =
            second_page_response_keeps_page_one(200, r#"{"data":{"transactions":{"edges":[]}}}"#)
                .await;
        assert!(
            !warnings.contains("interrupted"),
            "an empty edges array is a complete last page, got: {warnings:?}"
        );
    }

    /// A gateway that reports `hasNextPage=true` but never advances the cursor
    /// (returns the same edge cursor every page) must not loop forever: the
    /// degenerate-cursor guard terminates the loop and recovery returns based on
    /// what was seen. The test completing at all proves no hang.
    #[tokio::test]
    async fn recover_from_arweave_terminates_on_nonadvancing_cursor() {
        use twigpine_core::encrypt::seal_blob;

        let (_td, dest) = clone_with_missing_secrets(&[
            ("public/a.txt", b"pub\n"),
            ("secret/b.txt", b"SECRET\n"),
        ]);
        let oid = oid_of(&dest, "secret/b.txt");

        let actors = b3_actors();
        let envelope = seal_blob(b"SECRET\n", &[actors.reader.verifying_key()]).unwrap();
        let cid = test_cid(9);
        let txid = valid_txid("txstuck");

        // Every GraphQL POST returns hasNextPage=true with the SAME edge cursor.
        // The guard fires on the second page (cursor repeats prev_cursor) and
        // breaks, so discovery makes exactly two POSTs: page 1 (cursor null) records
        // STUCK, page 2 (cursor STUCK) sees the repeat and stops. We assert that
        // exact count below — a regression in the advance logic that loops extra
        // times in the happy path fails the expect(2). (MAX_PAGES is the hard
        // infinite-loop backstop independent of this guard.)
        let mut server = mockito::Server::new_async().await;
        let manifest_body = signed_manifest_json(
            &actors.signer,
            &actors.owner,
            "myrepo",
            "2026-06-11T00:00:00Z",
            &[(oid.as_str(), cid.as_str())],
        );
        let gql = server
            .mock("POST", "/graphql")
            .expect(2)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"data":{{"transactions":{{"pageInfo":{{"hasNextPage":true}},"edges":[{{"cursor":"STUCK","node":{{"id":"{txid}","block":{{"height":20}}}}}}]}}}}}}"#
            ))
            .create_async()
            .await;
        let _tx1 = server
            .mock("GET", format!("/raw/{txid}").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(manifest_body)
            .create_async()
            .await;
        let _blob = server
            .mock("GET", format!("/ipfs/{cid}").as_str())
            .with_status(200)
            .with_body(envelope)
            .create_async()
            .await;

        let paths = recover_from_arweave(
            &server.url(),
            &server.url(),
            &actors.owner,
            "myrepo",
            &dest,
            &actors.reader,
            &actors.signer.did().to_string(),
        )
        .await
        .expect("non-advancing cursor must terminate, not hang or error");
        assert_eq!(paths, vec!["secret/b.txt".to_string()]);
        gql.assert_async().await; // exactly two discovery POSTs, then the guard breaks
    }

    /// A tx id repeated across pages must be fetched only once: the cross-page
    /// dedup bounds the downstream per-id manifest fetch loop.
    #[tokio::test]
    async fn recover_from_arweave_dedups_tx_ids_across_pages() {
        use twigpine_core::encrypt::seal_blob;

        let (_td, dest) = clone_with_missing_secrets(&[
            ("public/a.txt", b"pub\n"),
            ("secret/b.txt", b"SECRET\n"),
        ]);
        let oid = oid_of(&dest, "secret/b.txt");

        let actors = b3_actors();
        let envelope = seal_blob(b"SECRET\n", &[actors.reader.verifying_key()]).unwrap();
        let cid = test_cid(10);
        let txid = valid_txid("txdup");

        let mut server = mockito::Server::new_async().await;
        // Page 1 and page 2 both list the same tx (cursor advances); the dedup
        // must fetch the manifest exactly once.
        let _gql_p1 = server
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJsonString(
                r#"{"variables":{"cursor":null}}"#.into(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"data":{{"transactions":{{"pageInfo":{{"hasNextPage":true}},"edges":[{{"cursor":"C1","node":{{"id":"{txid}","block":{{"height":20}}}}}}]}}}}}}"#
            ))
            .create_async()
            .await;
        let _gql_p2 = server
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJsonString(
                r#"{"variables":{"cursor":"C1"}}"#.into(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"data":{{"transactions":{{"pageInfo":{{"hasNextPage":false}},"edges":[{{"cursor":"C2","node":{{"id":"{txid}","block":{{"height":20}}}}}}]}}}}}}"#
            ))
            .create_async()
            .await;
        let manifest_body = signed_manifest_json(
            &actors.signer,
            &actors.owner,
            "myrepo",
            "2026-06-11T00:00:00Z",
            &[(oid.as_str(), cid.as_str())],
        );
        let tx1 = server
            .mock("GET", format!("/raw/{txid}").as_str())
            .expect(1) // dedup: fetched once despite appearing on both pages
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(manifest_body)
            .create_async()
            .await;
        let _blob = server
            .mock("GET", format!("/ipfs/{cid}").as_str())
            .with_status(200)
            .with_body(envelope)
            .create_async()
            .await;

        let paths = recover_from_arweave(
            &server.url(),
            &server.url(),
            &actors.owner,
            "myrepo",
            &dest,
            &actors.reader,
            &actors.signer.did().to_string(),
        )
        .await
        .unwrap();
        assert_eq!(paths, vec!["secret/b.txt".to_string()]);
        tx1.assert_async().await; // exactly one manifest fetch
    }

    /// A caller who is not a recipient cannot decrypt the envelope, so nothing is
    /// recovered even though the manifest and envelope are reachable.
    #[tokio::test]
    async fn recover_from_arweave_skips_unauthorized() {
        use twigpine_core::encrypt::seal_blob;
        use twigpine_core::identity::Keypair;

        let (_td, dest) = clone_with_missing_secrets(&[
            ("public/a.txt", b"pub\n"),
            ("secret/b.txt", b"SECRET\n"),
        ]);
        let oid = oid_of(&dest, "secret/b.txt");

        let actors = b3_actors();
        // Sealed to a different reader; the caller below is not a recipient.
        let authorized = Keypair::generate();
        let envelope = seal_blob(b"SECRET\n", &[authorized.verifying_key()]).unwrap();
        let intruder = Keypair::generate();

        let cid = test_cid(11);
        let txid = valid_txid("txunauth");
        let mut server = mockito::Server::new_async().await;
        let _gql = server
            .mock("POST", "/graphql")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(gql_page(&[(txid.as_str(), None)]))
            .create_async()
            .await;
        let manifest_body = signed_manifest_json(
            &actors.signer,
            &actors.owner,
            "myrepo",
            "2026-06-11T00:00:00Z",
            &[(oid.as_str(), cid.as_str())],
        );
        let _tx = server
            .mock("GET", format!("/raw/{txid}").as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(manifest_body)
            .create_async()
            .await;
        let _blob = server
            .mock("GET", format!("/ipfs/{cid}").as_str())
            .with_status(200)
            .with_body(envelope)
            .create_async()
            .await;

        let paths = recover_from_arweave(
            &server.url(),
            &server.url(),
            &actors.owner,
            "myrepo",
            &dest,
            &intruder,
            &actors.signer.did().to_string(),
        )
        .await
        .unwrap();
        assert!(paths.is_empty(), "non-recipient must recover nothing");

        let present = Command::new("git")
            .args(["-C", dest.to_str().unwrap(), "cat-file", "-e", &oid])
            .env("GIT_NO_LAZY_FETCH", "1")
            .output()
            .unwrap()
            .status
            .success();
        assert!(!present, "non-recipient must not install the blob");
    }

    // ── trust anchor, protocol caps, budgets, and warnings ───────────────

    #[test]
    fn expect_node_pin_validation() {
        use twigpine_core::identity::Keypair;
        let kp = Keypair::generate();
        assert!(validate_expect_node_pin(&kp.did().to_string()).is_ok());
        // Malformed entirely.
        assert!(validate_expect_node_pin("not-a-did").is_err());
        // A syntactically valid non-did:key method.
        assert!(validate_expect_node_pin("did:web:example.com").is_err());
        // did:gitlawb is not a did:key either.
        assert!(validate_expect_node_pin("did:gitlawb:z6Mkabc").is_err());
    }

    #[test]
    fn txid_validation_requires_exactly_43_base64url() {
        assert!(is_valid_txid(&valid_txid("anything")));
        assert!(is_valid_txid(&"a".repeat(43)));
        assert!(is_valid_txid(&format!("{}-_", "a".repeat(41))));
        for bad in [
            "",
            "TX1",
            &"a".repeat(42),
            &"a".repeat(44),
            &format!("{}!", "a".repeat(42)),
            &format!("{}/", "a".repeat(42)),
        ] {
            assert!(!is_valid_txid(bad), "{bad:?}");
        }
    }

    /// The strict cap+1 protocol-body idiom: exactly-at-cap is accepted,
    /// cap+1 is rejected before parse.
    #[tokio::test]
    async fn read_protocol_body_accepts_exact_cap_and_rejects_cap_plus_one() {
        let mut server = mockito::Server::new_async().await;
        let exact = server
            .mock("GET", "/exact")
            .with_status(200)
            .with_body("x".repeat(64))
            .create_async()
            .await;
        let over = server
            .mock("GET", "/over")
            .with_status(200)
            .with_body("x".repeat(65))
            .create_async()
            .await;
        let client = reqwest::Client::new();
        let resp = client
            .get(format!("{}/exact", server.url()))
            .send()
            .await
            .unwrap();
        let body = read_protocol_body(resp, 64).await.unwrap();
        assert_eq!(body.len(), 64);
        let resp = client
            .get(format!("{}/over", server.url()))
            .send()
            .await
            .unwrap();
        assert!(
            read_protocol_body(resp, 64).await.is_err(),
            "cap+1 bytes must be rejected"
        );
        exact.assert_async().await;
        over.assert_async().await;
    }

    #[tokio::test]
    async fn resolve_implicit_node_did_reads_the_root_did() {
        use twigpine_core::identity::Keypair;
        let kp = Keypair::generate();
        let mut server = mockito::Server::new_async().await;
        let _root = server
            .mock("GET", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(serde_json::json!({ "did": kp.did().to_string() }).to_string())
            .create_async()
            .await;
        let did = resolve_implicit_node_did(&server.url()).await.unwrap();
        assert_eq!(did, kp.did().to_string());
    }

    #[tokio::test]
    async fn resolve_implicit_node_did_rejects_missing_or_non_key_dids() {
        for body in [
            serde_json::json!({}).to_string(),
            serde_json::json!({ "did": "did:web:example.com" }).to_string(),
            serde_json::json!({ "did": "not-a-did" }).to_string(),
        ] {
            let mut server = mockito::Server::new_async().await;
            let _root = server
                .mock("GET", "/")
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(body)
                .create_async()
                .await;
            assert!(
                resolve_implicit_node_did(&server.url()).await.is_err(),
                "invalid or missing implicit anchor must error (B3 then skips with a warning)"
            );
        }
    }

    /// The git subprocess environment carries the effective node as both
    /// TWIGPINE_NODE and GITLAWB_NODE, overriding an inherited conflicting
    /// value. `env` prints exactly what the child sees, so this observes the
    /// real subprocess environment rather than a proxy.
    #[test]
    fn node_env_is_threaded_and_overrides_inherited_values() {
        let node = "https://node.example.test";
        // A conflicting child value must lose to the effective node.
        let mut cmd = Command::new("env");
        cmd.env("GITLAWB_NODE", "http://conflicting-legacy");
        apply_node_env(&mut cmd, Some(node));
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(&format!("TWIGPINE_NODE={node}")),
            "subprocess must see TWIGPINE_NODE, got: {stdout}"
        );
        assert!(
            stdout.contains(&format!("GITLAWB_NODE={node}")),
            "the effective node must override the inherited conflicting GITLAWB_NODE, got: {stdout}"
        );
        assert!(!stdout.contains("conflicting-legacy"));

        // None leaves the environment untouched for direct local git operations.
        let mut bare = Command::new("env");
        bare.env("TWIGPINE_NODE", "http://caller-selected");
        apply_node_env(&mut bare, None);
        let out = bare.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("TWIGPINE_NODE=http://caller-selected"));
    }

    /// Detailed B3 warnings are capped: at most 20 detail lines reach the
    /// terminal, then one aggregate line reports the suppressed remainder.
    #[test]
    fn warning_cap_limits_detail_lines_and_aggregates() {
        reset_warnings();
        let mut cap = WarningCap::new();
        for i in 0..25 {
            cap.warn(&format!("warning: detail line {i}"));
        }
        cap.flush();
        let w = warnings();
        assert!(w.contains("detail line 0"));
        assert!(w.contains("detail line 19"));
        assert!(
            !w.contains("detail line 20"),
            "line 21 onward must be suppressed, got: {w}"
        );
        assert!(
            w.contains("5 further arweave recovery warning(s) suppressed"),
            "the aggregate must report the suppressed count, got: {w}"
        );
    }

    /// An exhausted metadata budget stops discovery before the first page and
    /// warns that recovery is incomplete; no transaction is ever fetched.
    #[tokio::test]
    async fn metadata_budget_expiry_stops_discovery_with_a_warning() {
        use twigpine_core::identity::Keypair;

        reset_warnings();
        let (_td, dest) = clone_with_missing_secrets(&[
            ("public/a.txt", b"pub\n"),
            ("secret/b.txt", b"SECRET\n"),
        ]);
        let reader = Keypair::generate();
        let actors = b3_actors();

        let mut server = mockito::Server::new_async().await;
        let gql = server
            .mock("POST", "/graphql")
            .expect(0)
            .create_async()
            .await;

        let limits = DiscoveryLimits {
            max_pages: 8,
            max_tx_ids: 512,
            metadata_budget: std::time::Duration::ZERO,
        };
        let paths = recover_from_arweave_inner(
            &server.url(),
            &server.url(),
            &canonical_repo_slug(&actors.owner, "myrepo"),
            &dest,
            &reader,
            &actors.signer.did().to_string(),
            &limits,
        )
        .await
        .unwrap();
        assert!(paths.is_empty());
        gql.assert_async().await;
        assert!(
            warnings().contains("time budget"),
            "the incomplete recovery must be warned, got: {:?}",
            warnings()
        );
    }

    /// The transaction ceiling is exact even when one page would overflow it:
    /// only the first `max_tx_ids` unique valid ids may enter the fetch stage.
    #[tokio::test]
    async fn discovery_transaction_cap_is_exact_across_a_page_boundary() {
        use twigpine_core::identity::Keypair;

        reset_warnings();
        let (_td, dest) = clone_with_missing_secrets(&[
            (
                "public/a.txt",
                b"pub
",
            ),
            (
                "secret/b.txt",
                b"SECRET
",
            ),
        ]);
        let reader = Keypair::generate();
        let actors = b3_actors();
        let tx1 = valid_txid("txcapone");
        let tx2 = valid_txid("txcaptwo");
        let tx3 = valid_txid("txcapthree");

        let mut server = mockito::Server::new_async().await;
        let _gql = server
            .mock("POST", "/graphql")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(gql_page(&[
                (tx1.as_str(), Some(1)),
                (tx2.as_str(), Some(2)),
                (tx3.as_str(), Some(3)),
            ]))
            .create_async()
            .await;
        let first = server
            .mock("GET", format!("/raw/{tx1}").as_str())
            .with_status(200)
            .with_body("not a manifest")
            .expect(1)
            .create_async()
            .await;
        let second = server
            .mock("GET", format!("/raw/{tx2}").as_str())
            .with_status(200)
            .with_body("not a manifest")
            .expect(1)
            .create_async()
            .await;
        let third = server
            .mock("GET", format!("/raw/{tx3}").as_str())
            .expect(0)
            .create_async()
            .await;

        let limits = DiscoveryLimits {
            max_pages: 8,
            max_tx_ids: 2,
            metadata_budget: std::time::Duration::from_secs(60),
        };
        let paths = recover_from_arweave_inner(
            &server.url(),
            &server.url(),
            &canonical_repo_slug(&actors.owner, "myrepo"),
            &dest,
            &reader,
            &actors.signer.did().to_string(),
            &limits,
        )
        .await
        .unwrap();
        assert!(paths.is_empty());
        first.assert_async().await;
        second.assert_async().await;
        third.assert_async().await;
        assert!(
            warnings().contains("2-transaction cap"),
            "the exact transaction cap must warn, got: {:?}",
            warnings()
        );
    }

    /// Discovery stops at the page cap and warns, even when the gateway keeps
    /// offering a fresh cursor.
    #[tokio::test]
    async fn discovery_page_cap_is_enforced_with_a_warning() {
        use twigpine_core::identity::Keypair;

        reset_warnings();
        let (_td, dest) = clone_with_missing_secrets(&[
            ("public/a.txt", b"pub\n"),
            ("secret/b.txt", b"SECRET\n"),
        ]);
        let reader = Keypair::generate();
        let actors = b3_actors();
        let txid = valid_txid("txpagecap");

        let mut server = mockito::Server::new_async().await;
        // The page claims hasNextPage, so an uncapped loop would continue; the
        // page cap of 1 must end discovery after this first page either way.
        let _gql = server
            .mock("POST", "/graphql")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"data":{{"transactions":{{"pageInfo":{{"hasNextPage":true}},"edges":[{{"cursor":"C1","node":{{"id":"{txid}","block":{{"height":1}}}}}}]}}}}}}"#
            ))
            .create_async()
            .await;

        let limits = DiscoveryLimits {
            max_pages: 1,
            max_tx_ids: 512,
            metadata_budget: std::time::Duration::from_secs(60),
        };
        let paths = recover_from_arweave_inner(
            &server.url(),
            &server.url(),
            &canonical_repo_slug(&actors.owner, "myrepo"),
            &dest,
            &reader,
            &actors.signer.did().to_string(),
            &limits,
        )
        .await
        .unwrap();
        assert!(paths.is_empty());
        assert!(
            warnings().contains("1-page cap"),
            "the page cap must warn, got: {:?}",
            warnings()
        );
    }

    #[test]
    fn parse_repo_accepts_url_and_bare() {
        let (url, o, n) = parse_repo("gitlawb://did:key:zAbc/myrepo").unwrap();
        assert_eq!(url, "gitlawb://did:key:zAbc/myrepo");
        assert_eq!((o.as_str(), n.as_str()), ("did:key:zAbc", "myrepo"));

        let (url2, o2, n2) = parse_repo("did:key:zAbc/myrepo").unwrap();
        assert_eq!(url2, "gitlawb://did:key:zAbc/myrepo");
        assert_eq!((o2.as_str(), n2.as_str()), ("did:key:zAbc", "myrepo"));

        // The new scheme is read; the remote is still written under the old
        // one until writers switch (docs/LEGACY-NAMES.md).
        let (url3, o3, n3) = parse_repo("twigpine://did:key:zAbc/myrepo").unwrap();
        assert_eq!(url3, "gitlawb://did:key:zAbc/myrepo");
        assert_eq!((o3.as_str(), n3.as_str()), ("did:key:zAbc", "myrepo"));
    }

    #[test]
    fn parse_repo_rejects_malformed() {
        assert!(parse_repo("noslash").is_err());
        assert!(parse_repo("gitlawb://owner/").is_err());
        assert!(parse_repo("/name").is_err());
        // An extra slash would otherwise smuggle a path segment into the name.
        assert!(parse_repo("owner/name/extra").is_err());
    }

    #[test]
    fn recovered_blob_installs_with_matching_oid() {
        use twigpine_core::encrypt::{open_blob, seal_blob};
        use twigpine_core::identity::Keypair;
        let (td, url) = bare_remote(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
        let dest = td.path().join("dest");
        setup_partial_clone(&dest, &url, &["/secret/**".to_string()], &[], None).unwrap();
        let oid = {
            let out = std::process::Command::new("git")
                .args([
                    "-C",
                    dest.to_str().unwrap(),
                    "rev-parse",
                    "HEAD:secret/b.txt",
                ])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let reader = Keypair::generate();
        let env = seal_blob(b"SECRET\n", &[reader.verifying_key()]).unwrap();
        let plaintext = open_blob(&env, &reader).unwrap();
        let mut child = std::process::Command::new("git")
            .args([
                "-C",
                dest.to_str().unwrap(),
                "hash-object",
                "-w",
                "-t",
                "blob",
                "--stdin",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child.stdin.take().unwrap().write_all(&plaintext).unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), oid);
    }

    /// A partial clone whose `secret/b.txt` blob is absent locally and cannot be
    /// lazily fetched (the promisor remote is deleted), so only the node's
    /// encrypted-blob route can restore it. Returns the tempdir, the clone, and
    /// the withheld blob's oid.
    fn clone_missing_secret_blob() -> (TempDir, std::path::PathBuf, String) {
        let (td, dest, oid, bare) = clone_with_withheld_secret_blob();
        std::fs::remove_dir_all(&bare).unwrap();
        (td, dest, oid)
    }

    /// The same partial clone with the promisor remote left in place, so a lazy
    /// fetch of the withheld blob would succeed. Also returns the remote's path.
    fn clone_with_withheld_secret_blob() -> (TempDir, std::path::PathBuf, String, String) {
        let (td, url) = bare_remote(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
        let dest = td.path().join("dest");
        let bare = url.strip_prefix("file://").unwrap().to_string();
        assert!(Command::new("git")
            .args(["-C", &bare, "config", "uploadpack.allowFilter", "true"])
            .status()
            .unwrap()
            .success());
        setup_partial_clone(&dest, &url, &["/secret/**".to_string()], &[], None).unwrap();
        let out = Command::new("git")
            .args([
                "-C",
                dest.to_str().unwrap(),
                "rev-parse",
                "HEAD:secret/b.txt",
            ])
            .output()
            .unwrap();
        let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (td, dest, oid, bare)
    }

    /// Mock the node's inventory listing the one withheld blob. The envelope
    /// route is mocked by each test.
    async fn mock_inventory(server: &mut mockito::ServerGuard, oid: &str) -> mockito::Mock {
        server
            .mock("GET", "/api/v1/repos/alice/myrepo/encrypted-blobs")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(serde_json::json!({ "blobs": [{ "oid": oid }] }).to_string())
            .create_async()
            .await
    }

    #[tokio::test]
    async fn bounded_success_body_skips_oversized_node_envelope_before_decryption() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use twigpine_core::encrypt::MAX_ENCRYPTED_ENVELOPE_BYTES;

        reset_warnings();
        let (_td, dest, oid) = clone_missing_secret_blob();
        let reader = twigpine_core::identity::Keypair::generate();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let inventory = serde_json::json!({ "blobs": [{ "oid": oid }] }).to_string();
        let server = tokio::spawn(async move {
            for (path, size, body) in [
                ("encrypted-blobs", inventory.len(), inventory.as_str()),
                ("encrypted-blob/", MAX_ENCRYPTED_ENVELOPE_BYTES + 1, ""),
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(stream.read_u8().await.unwrap());
                }
                assert!(request
                    .starts_with(format!("GET /api/v1/repos/alice/myrepo/{path}").as_bytes()));
                stream
                    .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n{body}").as_bytes())
                    .await
                    .unwrap();
            }
        });

        let recovered = recover_encrypted_blobs(&url, "alice", "myrepo", &dest, &reader)
            .await
            .unwrap();
        server.await.unwrap();
        assert!(recovered.is_empty());
        assert!(
            warnings().contains(&format!(
                "response body exceeds the {MAX_ENCRYPTED_ENVELOPE_BYTES}-byte protocol cap"
            )),
            "{}",
            warnings()
        );
    }

    /// A shed (503 or 429 with `Retry-After`) on the envelope fetch is retried, and
    /// the next 200 recovers the blob instead of the clone silently dropping it.
    async fn envelope_shed_once_then_ok_recovers(shed_status: usize) {
        use twigpine_core::encrypt::seal_blob;
        use twigpine_core::identity::Keypair;

        let (_td, dest, oid) = clone_missing_secret_blob();
        let reader = Keypair::generate();
        let envelope = seal_blob(b"SECRET\n", &[reader.verifying_key()]).unwrap();

        let mut server = mockito::Server::new_async().await;
        let _inv = mock_inventory(&mut server, &oid).await;
        let path = format!("/api/v1/repos/alice/myrepo/encrypted-blob/{oid}");
        let shed = server
            .mock("GET", path.as_str())
            .with_status(shed_status)
            .with_header("retry-after", "0")
            .expect(1)
            .create_async()
            .await;
        let ok = server
            .mock("GET", path.as_str())
            .with_status(200)
            .with_body(envelope)
            .expect(1)
            .create_async()
            .await;

        let paths = recover_encrypted_blobs(&server.url(), "alice", "myrepo", &dest, &reader)
            .await
            .unwrap();
        assert_eq!(
            paths,
            vec!["secret/b.txt".to_string()],
            "a {shed_status} shed followed by a 200 must still recover the blob"
        );
        shed.assert_async().await;
        ok.assert_async().await;
    }

    #[tokio::test]
    async fn recover_encrypted_blobs_retries_a_503_shed() {
        envelope_shed_once_then_ok_recovers(503).await;
    }

    #[tokio::test]
    async fn recover_encrypted_blobs_retries_a_429_brake() {
        envelope_shed_once_then_ok_recovers(429).await;
    }

    /// The retry is bounded: a node that keeps shedding gets four attempts in
    /// total, then the blob is skipped with the last status, as before.
    #[tokio::test]
    async fn recover_encrypted_blobs_gives_up_after_bounded_retries() {
        use twigpine_core::identity::Keypair;

        let (_td, dest, oid) = clone_missing_secret_blob();
        let reader = Keypair::generate();
        let mut server = mockito::Server::new_async().await;
        let _inv = mock_inventory(&mut server, &oid).await;
        let shed = server
            .mock(
                "GET",
                format!("/api/v1/repos/alice/myrepo/encrypted-blob/{oid}").as_str(),
            )
            .with_status(503)
            .with_header("retry-after", "0")
            .expect(4)
            .create_async()
            .await;

        reset_warnings();
        let paths = recover_encrypted_blobs(&server.url(), "alice", "myrepo", &dest, &reader)
            .await
            .unwrap();
        assert!(
            paths.is_empty(),
            "a node that never stops shedding recovers nothing"
        );
        shed.assert_async().await;
        assert!(
            warnings().contains("503"),
            "the skip must report the last status, got: {:?}",
            warnings()
        );
    }

    /// Only a shed is retried: a 404 is final and is requested exactly once.
    /// The per-IP brake's 429 asks for up to its whole window, so the client must
    /// be able to wait that long once, or every retry lands inside the same
    /// window and the blob is skipped. A 503 shed stays on the short cap.
    #[test]
    fn shed_retry_wait_honors_a_brake_window_but_caps_a_shed() {
        use reqwest::StatusCode;
        assert_eq!(
            shed_retry_wait_secs(StatusCode::TOO_MANY_REQUESTS, Some("59")),
            59
        );
        assert_eq!(
            shed_retry_wait_secs(StatusCode::TOO_MANY_REQUESTS, Some("600")),
            60
        );
        assert_eq!(
            shed_retry_wait_secs(StatusCode::SERVICE_UNAVAILABLE, Some("59")),
            10
        );
        assert_eq!(
            shed_retry_wait_secs(StatusCode::SERVICE_UNAVAILABLE, None),
            2
        );
        assert_eq!(
            shed_retry_wait_secs(StatusCode::TOO_MANY_REQUESTS, Some("soon")),
            2
        );
    }

    #[tokio::test]
    async fn recover_encrypted_blobs_does_not_retry_a_404() {
        use twigpine_core::identity::Keypair;

        let (_td, dest, oid) = clone_missing_secret_blob();
        let reader = Keypair::generate();
        let mut server = mockito::Server::new_async().await;
        let _inv = mock_inventory(&mut server, &oid).await;
        let missing = server
            .mock(
                "GET",
                format!("/api/v1/repos/alice/myrepo/encrypted-blob/{oid}").as_str(),
            )
            .with_status(404)
            .expect(1)
            .create_async()
            .await;

        let paths = recover_encrypted_blobs(&server.url(), "alice", "myrepo", &dest, &reader)
            .await
            .unwrap();
        assert!(paths.is_empty(), "a 404 envelope is not recoverable");
        missing.assert_async().await;
    }

    /// The presence probe must not lazy-fetch from the promisor: a probe that
    /// does would report the withheld blob present and skip the envelope route.
    #[tokio::test]
    async fn recover_encrypted_blobs_presence_probe_does_not_lazy_fetch() {
        use twigpine_core::encrypt::seal_blob;
        use twigpine_core::identity::Keypair;

        let (_td, dest, oid, _bare) = clone_with_withheld_secret_blob();
        let reader = Keypair::generate();
        let envelope = seal_blob(b"SECRET\n", &[reader.verifying_key()]).unwrap();
        let mut server = mockito::Server::new_async().await;
        let _inv = mock_inventory(&mut server, &oid).await;
        let served = server
            .mock(
                "GET",
                format!("/api/v1/repos/alice/myrepo/encrypted-blob/{oid}").as_str(),
            )
            .with_status(200)
            .with_body(envelope)
            .expect(1)
            .create_async()
            .await;

        let paths = recover_encrypted_blobs(&server.url(), "alice", "myrepo", &dest, &reader)
            .await
            .unwrap();
        served.assert_async().await;
        assert_eq!(paths, vec!["secret/b.txt".to_string()]);
    }
}
