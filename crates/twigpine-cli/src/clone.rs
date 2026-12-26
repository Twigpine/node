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
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::process::Command;

use crate::http::{
    decode_success_json, path_segment, read_body_capped_bytes, repo_api_path, sanitize_node_msg,
    NodeClient,
};
use crate::identity::load_keypair_from_dir;
use twigpine_core::encrypted_manifest::validate_did_key_anchor;

pub(crate) mod arweave;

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

/// The sparse-checkout line that includes exactly `path`. Glob characters are
/// escaped so they match themselves, as is a space, which git trims at the end
/// of a line.
///
/// `None` for a path holding a control character: a sparse line ends at the
/// newline, and standing in for it with a wildcard (`?`) would also match a
/// different withheld file, which `reapply` would then materialize. Such a path
/// is written to the working tree literally instead; see
/// [`write_recovered_literally`].
fn sparse_line_for_path(path: &str) -> Option<String> {
    let mut line = String::from("/");
    for c in path.chars() {
        match c {
            '\\' | '*' | '?' | '[' | ' ' => line.extend(['\\', c]),
            c if c.is_ascii_control() => return None,
            c => line.push(c),
        }
    }
    line.push('\n');
    Some(line)
}

/// Check one recovered file out of the index, for a name no sparse-checkout
/// line can name exactly. Going through git rather than writing the blob
/// ourselves keeps the indexed file type and mode (a symlink stays a symlink,
/// an executable stays executable).
///
/// `checkout-index` clears skip-worktree, so a later `sparse-checkout
/// reapply` would delete the file as soon as the index stat cache is refreshed.
/// Marking the path assume-unchanged makes git leave it in place across
/// reapplies (it warns that the path is not up to date with the sparse
/// patterns). The cost is that `git status` does not show later edits to this
/// recovered file; that is the only exact way to keep an unrepresentable path
/// in the working tree, since a character-class sparse rule would also match a
/// withheld sibling.
fn write_recovered_literally(dest: &Path, path: &str, node: &str) -> Result<()> {
    git(
        dest,
        &[
            "checkout-index",
            "--force",
            "--ignore-skip-worktree-bits",
            "--",
            path,
        ],
        Some(node),
    )
    .with_context(|| format!("checking out recovered file {path:?}"))?;
    git(
        dest,
        &["update-index", "--assume-unchanged", "--", path],
        Some(node),
    )
    .with_context(|| format!("protecting recovered file {path:?} from sparse-checkout reapply"))?;
    eprintln!(
        "warning: {path:?} is marked assume-unchanged so `git sparse-checkout reapply` keeps it, \
         which means `git status` will not show later edits to it.\n  \
         To report edits to it again, run: git update-index --no-assume-unchanged -- <path>\n  \
         After that, a later `git sparse-checkout reapply` may delete the file, because the \
         sparse specification cannot name this path."
    );
    Ok(())
}

/// Blob oid to repo-relative path for the cloned HEAD. `-z` because git
/// otherwise quotes and escapes any name that is not plain ASCII.
fn tree_paths(dest_str: &str) -> Result<HashMap<String, String>> {
    let ls = Command::new("git")
        .args(["-C", dest_str, "ls-tree", "-r", "-z", "HEAD"])
        .output()?;
    // A failed `ls-tree` leaves stdout empty, which would read as "no paths":
    // the caller would then report no recovered file for blobs it installed.
    anyhow::ensure!(
        ls.status.success(),
        "git ls-tree failed: {}",
        String::from_utf8_lossy(&ls.stderr).trim()
    );
    let mut paths = HashMap::new();
    for entry in String::from_utf8_lossy(&ls.stdout).split('\0') {
        if let Some((meta, path)) = entry.split_once('\t') {
            if let Some(oid) = meta.split_whitespace().nth(2) {
                paths.insert(oid.to_string(), path.to_string());
            }
        }
    }
    Ok(paths)
}

/// Re-include recovered `paths` if this was a sparse clone, then write them to
/// the working tree. Returns the paths that are present in the working tree
/// afterwards, so the caller never reports a file as recovered when the
/// checkout failed. Failures warn: the clone itself has already succeeded.
fn materialize_recovered(dest: &Path, paths: &[String], node: &str) -> Vec<String> {
    let spec = dest.join(".git/info/sparse-checkout");
    let mut literal: Vec<&String> = Vec::new();
    if spec.exists() {
        match std::fs::read_to_string(&spec) {
            Ok(mut s) => {
                for p in paths {
                    match sparse_line_for_path(p) {
                        Some(line) => s.push_str(&line),
                        None => literal.push(p),
                    }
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
    // Only `reapply` acts on new sparse rules: a plain checkout leaves files the
    // old rules skipped out of the working tree. Either can lazy-fetch through
    // the remote helper, so both run under the clone's effective node.
    let update: &[&str] = if spec.exists() {
        &["sparse-checkout", "reapply"]
    } else {
        &["checkout", "--", "."]
    };
    if let Err(e) = git(dest, update, Some(node)) {
        eprintln!("warning: checkout after recovery failed, recovered files may not appear: {e}");
    }
    let mut written: Vec<String> = paths
        .iter()
        .filter(|p| dest.join(p.as_str()).symlink_metadata().is_ok())
        .cloned()
        .collect();
    for path in literal {
        match write_recovered_literally(dest, path, node) {
            Ok(()) if dest.join(path.as_str()).symlink_metadata().is_ok() => {
                written.push(path.clone());
            }
            Ok(()) => eprintln!("warning: recovered file {path:?} is still missing after checkout"),
            Err(e) => eprintln!("warning: failed to write recovered file {path:?}: {e}"),
        }
    }
    written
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
        Some(b) => {
            reject_option_shaped_branch(b)?;
            git(dest, &["checkout", "-q", b], node)?
        }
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
            reject_option_shaped_branch(head)?;
            git(dest, &["checkout", "-q", head], node)?;
        }
    }
    Ok(())
}

/// Refuse a branch name git would parse as a `checkout` option (#851). `--`
/// cannot guard this call: after `checkout` it makes the name a pathspec. Git
/// never creates a branch whose name starts with `-`, so refusing one costs
/// no valid input.
fn reject_option_shaped_branch(branch: &str) -> Result<()> {
    if branch.starts_with('-') {
        bail!(
            "refusing branch name {branch:?}: it begins with '-' and would be read as a git option"
        );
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
    let path = format!("{}/withheld-paths", repo_api_path(owner, name)?);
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
    use twigpine_core::encrypt::{open_blob, MAX_ENCRYPTED_ENVELOPE_BYTES};

    let dest_str = dest.to_str().context("dest path not utf-8")?;
    let client = NodeClient::new(node, Some(keypair.clone()));
    let node_env = Some(node);

    let resp = match client
        .get_signed(&format!("{}/encrypted-blobs", repo_api_path(owner, name)?))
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
    let oid_to_path = tree_paths(dest_str)?;

    let mut recovered = Vec::new();
    for entry in body.blobs {
        let oid = entry.oid.as_str();
        // The node chooses these strings, and an option-shaped one would reach
        // git's argv. Only an object id may go further; anything else is skipped
        // like any other unrecoverable blob.
        if !twigpine_core::cid::is_hex_oid(oid) {
            warn_skip(oid, "not a valid object id");
            continue;
        }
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
        // A dot segment cannot occur in a hex OID, but the URL builder stays fallible.
        let segment = match path_segment(oid) {
            Ok(s) => s,
            Err(e) => {
                warn_skip(oid, &e.to_string());
                continue;
            }
        };
        let env_resp = match fetch_envelope(
            &client,
            &format!("{}/encrypted-blob/{segment}", repo_api_path(owner, name)?),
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
        if install_blob(dest_str, oid, &plaintext, emit_warning)? {
            if let Some(p) = oid_to_path.get(oid) {
                recovered.push(p.clone());
            }
        }
    }
    Ok(recovered)
}

fn install_blob(
    dest_str: &str,
    oid: &str,
    plaintext: &[u8],
    warn: impl FnOnce(&str),
) -> Result<bool> {
    let mut child = Command::new("git")
        .args(["-C", dest_str, "hash-object", "-w", "-t", "blob", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(plaintext)?;
    let out = child.wait_with_output()?;
    let written = String::from_utf8_lossy(&out.stdout);
    let written = written.trim();
    if written == oid {
        return Ok(true);
    }
    warn(&format!(
        "warning: recovered blob {oid} hashed to {written}; discarding"
    ));
    Ok(false)
}

/// Byte ceiling for the node-info root body read when deriving the implicit
/// trust anchor (KTD6).
const NODE_INFO_CAP_BYTES: usize = 64 * 1024;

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
            let from_arweave = arweave::recover_from_arweave(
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
            let recovered = materialize_recovered(&dest, &paths, &args.node);
            if !recovered.is_empty() {
                println!(
                    "Recovered {} private file(s) you are authorized to read",
                    recovered.len()
                );
            }
        }
    }

    println!("Done. Cloned into {dest_name}");
    Ok(())
}

#[cfg(test)]
mod tests;
