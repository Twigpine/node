use anyhow::{Context, Result};
use clap::Subcommand;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use twigpine_core::did::DidDocument;
use twigpine_core::identity::Keypair;

use crate::keygraft_store::{self, CurrentKeygraft, NextKeygraft, PendingRotation};

#[derive(Subcommand)]
pub enum IdentityCmd {
    /// Generate a new Ed25519 keypair and DID
    New {
        /// Output directory for key files
        /// (default: the parent of $TWIGPINE_KEY, else ~/.twigpine)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Overwrite existing keys if present
        #[arg(long)]
        force: bool,
    },
    /// Print your current DID
    Show {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Export your DID document as JSON
    Export {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Sign a message with your private key and print base64url signature
    Sign {
        message: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Back up your identity key (and any keygraft state) to a secure location
    Backup {
        /// Destination path for the backup file (default: ./identity.pem.bak)
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Restore your identity key from a backup file
    Restore {
        /// Path to the backup file (identity bundle or legacy PEM)
        src: PathBuf,
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Overwrite existing identity without prompting
        #[arg(long)]
        force: bool,
    },
    /// Bind this DID to a post-quantum keygraft identity log
    Bind {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        /// Offline recovery key file for this identity
        #[arg(long, value_name = "PATH")]
        recovery_keys: Option<PathBuf>,
    },
    /// Rotate the post-quantum keygraft key set
    Rotate {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        /// Offline recovery key file for this identity
        #[arg(long, value_name = "PATH")]
        recovery_keys: Option<PathBuf>,
        /// Discard a pending rotation if the selected node still serves its base
        #[arg(long)]
        abandon: bool,
    },
    /// Recover a post-quantum keygraft identity with its offline recovery keys
    Recover {
        /// Offline recovery key file created by bind or rotate
        #[arg(long, value_name = "PATH")]
        recovery_keys: PathBuf,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
    },
    /// Revoke the post-quantum keygraft identity log
    Revoke {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
    },
    /// Print the witness public key a node advertises (verify out-of-band before pinning)
    WitnessKey {
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
    },
    /// Verify a DID's published keygraft log and optional witness receipts
    ///
    /// Anchored means pinned witnesses signed the binding and the last record
    /// the node served. It does not prove the log is the latest: a node can
    /// withhold newer records, including a revocation. Compare the record
    /// count and receipt times against another node when that matters.
    Verify {
        /// Root DID to verify (did:key:...)
        did: String,
        #[arg(
            long,
            default_value = "https://node.twigpine.com",
            env = "TWIGPINE_NODE"
        )]
        node: String,
        /// Pinned witness multibase public key (repeatable, or comma-separated via env)
        #[arg(
            long = "trusted-witness",
            env = "TWIGPINE_TRUSTED_WITNESSES",
            value_delimiter = ','
        )]
        trusted_witnesses: Vec<String>,
        /// Minimum distinct trusted witnesses required for both binding and latest
        /// records (defaults to 1 when --trusted-witness is given, else 0)
        ///
        /// An explicit 0 skips the receipt check even when --trusted-witness is given.
        #[arg(long)]
        anchor_threshold: Option<usize>,
        /// Print machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

pub async fn run(cmd: IdentityCmd) -> Result<()> {
    match cmd {
        IdentityCmd::New { dir, force } => cmd_new(dir, force).await,
        IdentityCmd::Show { dir } => cmd_show(dir).await,
        IdentityCmd::Export { dir } => cmd_export(dir).await,
        IdentityCmd::Sign { message, dir } => cmd_sign(message, dir).await,
        IdentityCmd::Backup { out, dir } => cmd_backup(out, dir).await,
        IdentityCmd::Restore { src, dir, force } => cmd_restore(src, dir, force).await,
        IdentityCmd::Bind {
            dir,
            node,
            recovery_keys,
        } => cmd_bind(dir, node, recovery_keys).await,
        IdentityCmd::Rotate {
            dir,
            node,
            recovery_keys,
            abandon,
        } => cmd_rotate(dir, node, recovery_keys, abandon).await,
        IdentityCmd::Recover {
            recovery_keys,
            dir,
            node,
        } => cmd_recover(recovery_keys, dir, node).await,
        IdentityCmd::Revoke { dir, node } => cmd_revoke(dir, node).await,
        IdentityCmd::WitnessKey { node } => cmd_witness_key(node).await,
        IdentityCmd::Verify {
            did,
            node,
            trusted_witnesses,
            anchor_threshold,
            json,
        } => cmd_verify(did, node, trusted_witnesses, anchor_threshold, json).await,
    }
}

/// Resolve the identity directory, honouring an explicit override.
/// Public so sibling commands (`twigpine ucan import`, `twigpine doctor`) look in the same
/// place the identity itself lives.
///
/// Without an override this is [`twigpine_core::identity_path::identity_dir`] — the
/// parent of `TWIGPINE_KEY`, else `~/.twigpine`. The rules live in `twigpine-core`
/// because `git-remote-twigpine` needs the identical answer: an operator who moved
/// their key (`TWIGPINE_KEY=/data/keys/identity.pem`, the shape `.env.example`
/// documents) would otherwise have `twigpine ucan import` write the delegation to
/// `~/.twigpine/delegations` while the helper reads `/data/keys/delegations` and
/// finds it empty. The push then goes out with no `X-Ucan` and the delegate is
/// refused, with nothing on either side to indicate why.
pub fn identity_dir(override_dir: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(d) = override_dir {
        return Ok(d);
    }
    // `home_dir()` is passed as an Option rather than demanded here: an absolute
    // TWIGPINE_KEY resolves without a home directory, and a host that has none is a
    // normal container shape, not a reason to refuse a correctly-configured key.
    let home = dirs::home_dir();
    twigpine_core::identity_path::identity_dir(home.as_deref()).map_err(|e| anyhow::anyhow!("{e}"))
}

/// The identity PEM to read or write.
///
/// With an explicit `--dir` this is `<dir>/identity.pem`, the conventional layout.
/// Without one it is [`twigpine_core::identity_path::identity_key_path`] — the whole
/// of `TWIGPINE_KEY`, basename included.
///
/// Taking only the parent and re-appending `identity.pem` was a real divergence,
/// not a tidy-up: `TWIGPINE_KEY` is documented as a path to a PEM, and
/// `git-remote-twigpine` opens exactly that path. With
/// `TWIGPINE_KEY=/data/keys/ci-agent.pem`, `twigpine identity new` wrote
/// `/data/keys/identity.pem` while every push loaded `/data/keys/ci-agent.pem`, so
/// the two either disagreed on identity or the helper found no key at all — and
/// owner enforcement and the delegation proof both key off that identity.
pub(crate) fn key_path_for(dir: Option<&Path>) -> Result<PathBuf> {
    match dir {
        Some(d) => Ok(d.join(twigpine_core::identity_path::KEY_FILE_NAME)),
        None => {
            let home = dirs::home_dir();
            twigpine_core::identity_path::identity_key_path(home.as_deref())
                .map_err(|e| anyhow::anyhow!("{e}"))
        }
    }
}

/// Refuse to create a key at `path` when it is the key file in `~/.twigpine`
/// and the identity is still in `~/.gitlawb` from before the rename.
///
/// Every command that can generate a key calls this first. Generating there
/// would give the user a second DID beside the one their repositories and
/// delegations belong to, which is the outcome the folder rule must never
/// produce.
pub(crate) fn refuse_if_stranded(path: &Path) -> Result<()> {
    let home = dirs::home_dir();
    match twigpine_core::identity_path::stranded_legacy_key(path, home.as_deref()) {
        Some(legacy) => anyhow::bail!(
            "not creating a new identity: {}",
            twigpine_core::identity_path::stranded_legacy_key_message(path, &legacy)
        ),
        None => Ok(()),
    }
}

fn identity_dir_cache() -> &'static Mutex<HashMap<String, PathBuf>> {
    static CACHE: OnceLock<Mutex<HashMap<String, PathBuf>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn remember_identity_dir(did: &str, dir: &Path) {
    if let Ok(mut cache) = identity_dir_cache().lock() {
        cache.insert(did.to_owned(), dir.to_path_buf());
    }
}

pub(crate) fn remembered_identity_dir(did: &str) -> Option<PathBuf> {
    identity_dir_cache()
        .lock()
        .ok()
        .and_then(|cache| cache.get(did).cloned())
}

fn load_keypair(dir: Option<PathBuf>) -> Result<Keypair> {
    load_keypair_from_dir(dir.as_deref())
}

/// Load keypair from an optional directory override.
/// Used by other modules (register, repo, mcp).
///
/// Routed through [`identity_dir`] rather than reaching for `~/.twigpine` directly:
/// `twigpine identity new` writes the key wherever `TWIGPINE_KEY` points, so a second
/// resolver here would have every other command read a different file than the one
/// just created — `twigpine ucan delegate` would either fail to find an identity or sign
/// with a stale DID that is not the repo owner.
pub fn load_keypair_from_dir(dir: Option<&std::path::Path>) -> Result<Keypair> {
    let path = key_path_for(dir)?;
    let pem = fs::read_to_string(&path).with_context(|| {
        // The key may be sitting in the folder from before the rename. Saying
        // "create one" there would walk the user into a second identity.
        let home = dirs::home_dir();
        match twigpine_core::identity_path::stranded_legacy_key(&path, home.as_deref()) {
            Some(legacy) => format!(
                "no identity found at {}\n{}",
                path.display(),
                twigpine_core::identity_path::stranded_legacy_key_message(&path, &legacy)
            ),
            None => format!(
                "no identity found at {}\nRun `twigpine identity new` to create one",
                path.display()
            ),
        }
    })?;
    let keypair = Keypair::from_pem(&pem).context("failed to load keypair from PEM")?;
    remember_identity_dir(
        &keypair.did().to_string(),
        path.parent().unwrap_or_else(|| Path::new(".")),
    );
    Ok(keypair)
}

/// Load keypair from an optional directory override, distinguishing missing default
/// identity (clean anonymous) from an explicit directory error or corrupt PEM.
pub fn load_optional_keypair(dir: Option<&std::path::Path>) -> Result<Option<Keypair>> {
    if let Some(d) = dir {
        return load_keypair_from_dir(Some(d)).map(Some);
    }
    // Route the default lookup through key_path_for(None), not a hand-built
    // ~/.twigpine/identity.pem: that path pinned the conventional basename and
    // ignored TWIGPINE_KEY, so callers on this helper (task list/view, the MCP
    // identity fallback) signed as a stale DID or went anonymous while every
    // sibling command read the configured key. A host with no home and no
    // TWIGPINE_KEY still resolves to anonymous rather than refusing.
    // An empty TWIGPINE_KEY counts as unconfigured, matching identity_key_path:
    // set-but-empty should not force an anonymous resolution through a path
    // that cannot resolve.
    let key_configured = std::env::var_os("TWIGPINE_KEY").is_some_and(|v| !v.is_empty());
    if !key_configured && dirs::home_dir().is_none() {
        return Ok(None);
    }
    let path = key_path_for(None)?;
    match fs::read_to_string(&path) {
        Ok(pem) => Keypair::from_pem(&pem)
            .context("failed to load keypair from PEM")
            .map(Some),
        // Missing means anonymous, unless the key is sitting in the folder from
        // before the rename: then going anonymous would hide a real identity.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            refuse_if_stranded(&path).map_err(|_| {
                let home = dirs::home_dir();
                let legacy =
                    twigpine_core::identity_path::stranded_legacy_key(&path, home.as_deref())
                        .unwrap_or_default();
                anyhow::anyhow!(
                    "no identity found at {}\n{}",
                    path.display(),
                    twigpine_core::identity_path::stranded_legacy_key_message(&path, &legacy)
                )
            })?;
            Ok(None)
        }
        Err(e) => Err(anyhow::Error::from(e)
            .context(format!("failed to read identity from {}", path.display()))),
    }
}

async fn cmd_new(dir: Option<PathBuf>, force: bool) -> Result<()> {
    cmd_new_with_reader(dir, force, &mut std::io::stdin().lock()).await
}

async fn cmd_new_with_reader(
    dir: Option<PathBuf>,
    force: bool,
    reader: &mut impl std::io::BufRead,
) -> Result<()> {
    let path = key_path_for(dir.as_deref())?;
    let dir = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    let replacing = path.exists();
    if path.exists() {
        if force {
            eprint!(
                "warning: --force specified. Overwriting existing identity at {}.\nThis will permanently destroy your current DID. Continue? [y/N] ",
                path.display()
            );
        } else {
            eprint!(
                "identity already exists at {}.\nThis will permanently replace your current DID. Continue? [y/N] ",
                path.display()
            );
        }
        let mut input = String::new();
        reader.read_line(&mut input)?;
        if !matches!(input.trim().to_lowercase().as_str(), "y" | "yes") {
            println!("Aborted.");
            return Ok(());
        }
    } else if !force {
        // `--force` is the deliberate way to start over; without it, a key left
        // in the folder from before the rename stops a second identity.
        refuse_if_stranded(&path)?;
    }

    crate::secret_file::create_dir(&dir)
        .with_context(|| format!("failed to create directory {}", dir.display()))?;

    let keypair = Keypair::generate();
    let pem = keypair.to_pem()?;

    crate::secret_file::write(&path, pem.as_bytes())?;

    if replacing {
        // The keygraft sidecars belong to the DID this PEM just replaced. Left
        // in place they make the next `bind` fail its DID check (and a pending
        // rotation would point at the old identity's keys).
        for sidecar in [
            keygraft_store::current_path(&dir),
            keygraft_store::next_path(&dir),
            keygraft_store::pending_path(&dir),
        ] {
            match std::fs::remove_file(&sidecar) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("failed to remove {}", sidecar.display()))
                }
            }
        }
    }

    let did = keypair.did();
    println!("✓ Generated new identity");
    println!("  DID:  {did}");
    println!("  Key:  {}", path.display());
    println!();
    println!("  Your DID is your identity on the Twigpine network.");
    println!("  Keep your key file safe — it cannot be recovered if lost.");

    Ok(())
}

fn keygraft_identity_dir(dir: Option<PathBuf>) -> Result<PathBuf> {
    identity_dir(dir)
}

/// Cross-process exclusion for keygraft state updates in one identity
/// directory. Two `rotate` (or first-time `bind`) processes that both read the
/// same state would each sign a competing record; the node accepts one and
/// records the other as a fork, after which it rejects the DID for both PQ and
/// Ed25519 authentication. Held from the first state read through publication
/// and local finalization.
///
/// `std::fs::File::lock` is an exclusive advisory lock on every platform
/// (flock on Unix, `LockFileEx` on Windows), so the guarantee does not depend
/// on the host OS.
struct KeygraftLock {
    file: std::fs::File,
}

const KEYGRAFT_LOCK_FILE: &str = "keygraft.lock";

impl KeygraftLock {
    fn acquire(dir: &Path) -> Result<Self> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(dir.join(KEYGRAFT_LOCK_FILE))
            .with_context(|| format!("failed to open keygraft lock in {}", dir.display()))?;
        // Blocking: the command has nothing else to do while another process
        // finishes its update, and the critical section is short.
        file.lock().context("failed to lock keygraft state")?;
        Ok(Self { file })
    }
}

impl Drop for KeygraftLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// A witnessing node's publish acknowledgment carries ML-DSA-65 receipts
/// (about 17 KiB after a rotation); the cap leaves headroom for larger future
/// key and receipt sizes without letting a hostile node stream an unbounded
/// body.
const MAX_PUBLISH_ACK_BYTES: usize = 64 * 1024;

async fn publish_keygraft_log(node: &str, did: &str, envelopes: &[String]) -> Result<()> {
    let client = crate::http::NodeClient::new(crate::http::keygraft_publish_base(node)?, None);
    let body = serde_json::to_vec(envelopes)?;
    anyhow::ensure!(
        body.len() <= keygraft_store::MAX_PUBLISH_BYTES,
        "keygraft identity log is {} bytes, over the node's 10 MiB publish limit; \
         rotate or compact the log before publishing",
        body.len()
    );
    let resp = client
        .post("/api/v1/identity/keygraft", &body)
        .await
        .context("failed to publish keygraft identity log")?;
    let status = resp.status();
    // Bound the body before buffering it: a configured (or hostile) node can
    // answer with far more than the short acknowledgment or error we need. A
    // witnessing node includes ML-DSA-65 receipts in the acknowledgment, which
    // lands around 17 KiB after a rotation, so the cap leaves headroom past
    // that rather than sitting just above it.
    let body = crate::http::read_body_capped_bytes(resp, MAX_PUBLISH_ACK_BYTES + 1).await;
    if !status.is_success() {
        let text = String::from_utf8_lossy(&body.bytes);
        let message = node_denial_message(&text);
        anyhow::bail!(
            "node rejected keygraft identity log ({status}): {}",
            crate::http::sanitize_node_msg(&message)
        );
    }
    anyhow::ensure!(
        !body.truncated,
        "node keygraft publish acknowledgment exceeds {MAX_PUBLISH_ACK_BYTES} bytes"
    );
    anyhow::ensure!(
        !body.read_failed,
        "could not read complete keygraft publish acknowledgment"
    );
    let text = String::from_utf8(body.bytes)
        .context("node keygraft publish acknowledgment is not valid UTF-8")?;
    // A 200 from a reverse proxy's default page is not publication. The node
    // acknowledges with the DID it committed the log for; require it before the
    // caller records the log as published and skips the POST next time.
    let ack: serde_json::Value = serde_json::from_str(&text)
        .context("node did not acknowledge the keygraft publish with JSON")?;
    let acked = ack["did"].as_str().ok_or_else(|| {
        anyhow::anyhow!("node acknowledgment for the keygraft publish has no DID")
    })?;
    anyhow::ensure!(
        acked == did,
        "node acknowledged the keygraft publish for {}, expected {did}",
        crate::http::sanitize_node_msg(acked)
    );
    Ok(())
}

async fn publish_current_with_node(
    dir: &Path,
    node: &str,
    current: &mut CurrentKeygraft,
    force: bool,
) -> Result<()> {
    if !force && current.published_records == current.envelopes.len() {
        return Ok(());
    }
    publish_keygraft_log(node, &current.did, &current.envelopes).await?;
    current.published_records = current.envelopes.len();
    keygraft_store::store_current(dir, current)?;
    Ok(())
}

fn load_bound_state(dir: &Path, expected_did: &str) -> Result<(CurrentKeygraft, NextKeygraft)> {
    let current = keygraft_store::load_current(dir)?.ok_or_else(|| {
        anyhow::anyhow!("no keygraft binding exists; run `twigpine identity bind`")
    })?;
    let next = keygraft_store::load_next(dir)?.ok_or_else(|| {
        anyhow::anyhow!("keygraft pre-rotation key file is missing; restore keygraft-next.json")
    })?;
    keygraft_store::validate_current(&current)?;
    keygraft_store::validate_next(&next)?;
    anyhow::ensure!(
        current.did == expected_did && next.did == expected_did,
        "keygraft identity files belong to a different DID"
    );
    Ok((current, next))
}

async fn finalize_pending_rotation(
    dir: &Path,
    node: &str,
    pending: &PendingRotation,
) -> Result<()> {
    publish_keygraft_log(node, &pending.did, &pending.current.envelopes).await?;
    keygraft_store::store_next(dir, &pending.next)?;
    let mut current = pending.current.clone();
    current.published_records = current.envelopes.len();
    keygraft_store::store_current(dir, &current)?;
    keygraft_store::remove_pending(dir)?;
    Ok(())
}

fn load_recovery_for_did(path: &Path, did: &str) -> Result<keygraft_store::RecoveryKeygraft> {
    let recovery = keygraft_store::load_recovery_file(path)?;
    keygraft_store::validate_recovery(&recovery)?;
    anyhow::ensure!(
        recovery.did == did,
        "keygraft recovery key file belongs to a different DID"
    );
    Ok(recovery)
}

fn resolve_path_for_comparison(path: &Path) -> std::io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut missing = Vec::new();
    for ancestor in absolute.ancestors() {
        match ancestor.canonicalize() {
            Ok(mut resolved) => {
                for component in missing.into_iter().rev() {
                    match component {
                        std::path::Component::ParentDir => {
                            resolved.pop();
                        }
                        std::path::Component::Normal(name) => resolved.push(name),
                        _ => {}
                    }
                }
                return Ok(resolved);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Some(component) = ancestor.components().next_back() {
                    missing.push(component);
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(absolute)
}

fn reject_recovery_state_alias(path: &Path, dir: &Path, key_path: &Path) -> Result<()> {
    let resolved = resolve_path_for_comparison(path)?;
    for state_path in [
        keygraft_store::current_path(dir),
        keygraft_store::next_path(dir),
        keygraft_store::pending_path(dir),
        dir.join(KEYGRAFT_LOCK_FILE),
        dir.join(twigpine_core::identity_path::KEY_FILE_NAME),
        key_path.to_path_buf(),
    ] {
        let state = resolve_path_for_comparison(&state_path)?;
        let same_path = resolved == state
            || (cfg!(any(windows, target_os = "macos"))
                && resolved.parent() == state.parent()
                && resolved
                    .file_name()
                    .zip(state.file_name())
                    .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b)));
        #[cfg(unix)]
        let same_path = same_path || {
            use std::os::unix::fs::MetadataExt;
            match (fs::metadata(path), fs::metadata(&state_path)) {
                (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
                _ => false,
            }
        };
        anyhow::ensure!(
            !same_path,
            "--recovery-keys path must not alias the identity state file {}",
            state_path.display()
        );
    }
    Ok(())
}

fn load_or_create_recovery_keys(
    path: &Path,
    did: &str,
) -> Result<keygraft_store::RecoveryKeygraft> {
    if path.try_exists()? {
        let recovery = load_recovery_for_did(path, did)?;
        crate::secret_file::sync_existing(path)
            .with_context(|| format!("failed to sync {}", path.display()))?;
        return Ok(recovery);
    }
    let recovery = keygraft_store::RecoveryKeygraft::new(
        did.to_owned(),
        keygraft_store::KeyMaterial::generate()?,
    );
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        crate::secret_file::create_durable_dir(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    keygraft_store::store_new_recovery_file(path, &recovery)?;
    crate::secret_file::sync_parent_chain(path)
        .with_context(|| format!("failed to sync directories for {}", path.display()))?;
    Ok(recovery)
}

fn recovery_keys_were_published(
    current: &CurrentKeygraft,
    recovery: &keygraft_store::RecoveryKeygraft,
    commitment: &str,
) -> Result<bool> {
    let recovery_keys = recovery.keys.public_key_strings()?;
    for envelope in &current.envelopes {
        let envelope = keygraft::record::Envelope::parse(envelope.as_bytes())?;
        if envelope.body.keys == recovery_keys
            || envelope.body.recovery.as_deref() == Some(commitment)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn cmd_bind(
    dir: Option<PathBuf>,
    node: String,
    recovery_keys: Option<PathBuf>,
) -> Result<()> {
    let key_path = key_path_for(dir.as_deref())?;
    let keypair = load_keypair(dir.clone())?;
    let dir = keygraft_identity_dir(dir)?;
    if let Some(path) = recovery_keys.as_deref() {
        reject_recovery_state_alias(path, &dir, &key_path)?;
    }
    crate::secret_file::create_dir(&dir)?;
    let _lock = KeygraftLock::acquire(&dir)?;
    let did = keypair.did().to_string();

    if keygraft_store::load_pending(&dir)?.is_some() {
        anyhow::bail!(
            "a keygraft rotation is pending; run `twigpine identity rotate` to finish it"
        );
    }
    if let Some(mut current) = keygraft_store::load_current(&dir)? {
        keygraft_store::validate_current(&current)?;
        anyhow::ensure!(
            current.did == did,
            "keygraft binding belongs to a different DID"
        );
        if let Some(path) = recovery_keys.as_deref() {
            let recovery = load_recovery_for_did(path, &did)?;
            let commitment = keygraft_store::recovery_commitment(&recovery)?;
            let latest = keygraft_store::last_envelope(&current.envelopes)?;
            anyhow::ensure!(
                latest.body.recovery.as_deref() == Some(commitment.as_str()),
                "latest keygraft record does not use this recovery key file"
            );
        }
        publish_current_with_node(&dir, &node, &mut current, true).await?;
        println!("keygraft identity already bound: {did}");
        return Ok(());
    }

    if keygraft_store::load_next(&dir)?.is_some() {
        std::fs::remove_file(keygraft_store::next_path(&dir))
            .context("failed to replace unpublished keygraft pre-rotation key file")?;
    }

    let root_seed = keypair.to_seed();
    let current_keys = keygraft_store::KeyMaterial::for_root_ed25519(&root_seed[..])?;
    let next = NextKeygraft::new(did.clone(), keygraft_store::KeyMaterial::generate()?);
    let next_commitment = keygraft_store::next_commitment(&next)?;
    let recovery = recovery_keys
        .as_deref()
        .map(|path| load_or_create_recovery_keys(path, &did))
        .transpose()?;
    let recovery_commitment = recovery
        .as_ref()
        .map(keygraft_store::recovery_commitment)
        .transpose()?;
    let binding = keygraft_store::sign_record_with_version(
        keygraft::crypto::SignatureType::Binding,
        &did,
        0,
        None,
        &current_keys,
        Some(&next_commitment),
        recovery_commitment.as_deref(),
        u64::from(recovery_commitment.is_some()),
    )?;
    let mut current = CurrentKeygraft::new(did.clone(), current_keys, vec![binding]);

    keygraft_store::store_next(&dir, &next)?;
    keygraft_store::store_current(&dir, &current)?;
    publish_current_with_node(&dir, &node, &mut current, false).await?;
    println!("✓ keygraft identity bound");
    println!("  DID:  {did}");
    println!("  Log:  {}", keygraft_store::current_path(&dir).display());
    if let Some(path) = recovery_keys.as_deref() {
        println!("  Recovery key: {}", path.display());
        println!("  Store the recovery key offline and back it up separately");
    }
    Ok(())
}

/// Check that the selected node still serves the pending rotation's exact base.
///
/// Abandoning a rotation the network accepted would strand local state behind
/// the node's tip, and the next rotation would sign a competing record at the
/// same sequence number, forking the identity. So the node's published chain
/// must match the pending rotation's base exactly: anything longer means the
/// record (or a competitor) was committed and the only safe way forward is to
/// finish or investigate, never to discard.
async fn abandon_pending_rotation(node: &str, pending: &PendingRotation) -> Result<()> {
    keygraft_store::validate_pending(pending).context("invalid keygraft pending journal")?;
    let envelopes = fetch_keygraft_log(node, &pending.did).await?;
    verify_chain(&envelopes).context("node keygraft log failed local verification")?;
    let base_len = pending.current.envelopes.len() - 1;
    if envelopes.len() > base_len {
        anyhow::bail!(
            "the node carries records beyond the pending rotation's base; the rotation may \
             be committed, so it cannot be abandoned. Run `twigpine identity rotate` to \
             finish it"
        );
    }
    anyhow::ensure!(
        same_record_ids(&envelopes, &pending.current.envelopes[..base_len]),
        "the node's published log does not match the pending rotation's base; refusing to \
         abandon because the chain histories diverge"
    );
    Ok(())
}

async fn cmd_rotate(
    dir: Option<PathBuf>,
    node: String,
    recovery_keys: Option<PathBuf>,
    abandon: bool,
) -> Result<()> {
    // Rotation is signed by the committed keygraft keys, not by identity.pem,
    // so the operational identity is only a cross-check when present. The
    // finalize step of a recovery that started on a fresh machine must not
    // deadlock on the file that machine never had.
    let key_path = key_path_for(dir.as_deref())?;
    let present_did = if key_path.exists() {
        Some(load_keypair_from_dir(dir.as_deref())?.did().to_string())
    } else {
        None
    };
    let dir = keygraft_identity_dir(dir)?;
    if let Some(path) = recovery_keys.as_deref() {
        reject_recovery_state_alias(path, &dir, &key_path)?;
    }
    if !dir.try_exists()? {
        crate::secret_file::create_dir(&dir)?;
    }
    let _lock = KeygraftLock::acquire(&dir)?;

    if let Some(pending) = keygraft_store::load_pending(&dir)? {
        if let Some(present_did) = present_did {
            anyhow::ensure!(
                pending.did == present_did,
                "keygraft pending rotation belongs to a different DID"
            );
        }
        anyhow::ensure!(
            recovery_keys.is_none(),
            "a keygraft rotation is already pending; finish it before changing recovery keys"
        );
        if abandon {
            abandon_pending_rotation(&node, &pending).await?;
            eprintln!(
                "warning: only the selected node was checked; another node may have committed the rotation"
            );
            keygraft_store::remove_pending(&dir)?;
            println!("✓ keygraft pending rotation abandoned");
            println!("  DID:  {}", pending.did);
            return Ok(());
        }
        finalize_pending_rotation(&dir, &node, &pending).await?;
        println!("✓ keygraft rotation completed");
        return Ok(());
    }
    anyhow::ensure!(
        !abandon,
        "no keygraft rotation is pending; nothing to abandon"
    );

    // Without identity.pem the DID comes from the keygraft state itself; every
    // state file is still checked against it below.
    let did = match present_did {
        Some(did) => did,
        None => keygraft_store::load_current(&dir)?
            .map(|current| current.did)
            .ok_or_else(|| {
                anyhow::anyhow!("no identity found and no keygraft binding exists; run `twigpine identity new` and `twigpine identity bind`")
            })?,
    };

    let (mut current, next) = load_bound_state(&dir, &did)?;
    // `published_records` is a local watermark, not proof this node has the
    // log: a restored backup can claim a fully published prefix that the node
    // has since extended. Republish the prefix before signing another record;
    // the node rejects it as shorter than its stored log instead of recording
    // a competing record at the same sequence number.
    publish_current_with_node(&dir, &node, &mut current, true).await?;
    let last = keygraft_store::last_envelope(&current.envelopes)?;
    if last.body.record_type == keygraft::crypto::SignatureType::Revocation {
        anyhow::bail!("keygraft identity is revoked and cannot rotate");
    }
    let expected_next = last
        .body
        .next
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("latest keygraft record has no next commitment"))?;
    anyhow::ensure!(
        keygraft_store::next_commitment(&next)? == expected_next,
        "keygraft-next.json does not match the published next commitment"
    );

    let replacement = NextKeygraft::new(did.clone(), keygraft_store::KeyMaterial::generate()?);
    let replacement_commitment = keygraft_store::next_commitment(&replacement)?;
    let recovery_commitment = if let Some(path) = recovery_keys.as_deref() {
        let recovery = load_or_create_recovery_keys(path, &did)?;
        let commitment = keygraft_store::recovery_commitment(&recovery)?;
        anyhow::ensure!(
            !recovery_keys_were_published(&current, &recovery, &commitment)?,
            "recovery keys have already been published; use a fresh recovery key file"
        );
        Some(commitment)
    } else {
        last.body.recovery.clone()
    };
    let version = if last.body.version != 0 || recovery_commitment.is_some() {
        1
    } else {
        0
    };
    let rotation = keygraft_store::sign_record_with_version(
        keygraft::crypto::SignatureType::Rotation,
        &did,
        last.body.seq + 1,
        Some(last.record_id().as_str()),
        &next.keys,
        Some(&replacement_commitment),
        recovery_commitment.as_deref(),
        version,
    )?;

    let mut rotated = current.clone();
    rotated.keys = next.keys.clone();
    rotated.envelopes.push(rotation);
    rotated.published_records = current.envelopes.len();
    stage_new_record(&dir, &node, rotated, replacement).await?;
    println!("✓ keygraft identity rotated");
    println!("  DID:  {did}");
    Ok(())
}

/// Stage a newly signed record as a pending rotation and finalize it against
/// the node. Shared by rotate and recover: both extend the chain by one
/// record, and both must keep one slot free or the identity becomes impossible
/// to revoke.
async fn stage_new_record(
    dir: &Path,
    node: &str,
    updated: CurrentKeygraft,
    replacement: NextKeygraft,
) -> Result<()> {
    // The node accepts at most MAX_RECORDS. Keep one slot free for the
    // revocation record: a rotation that fills the log would make the identity
    // impossible to revoke.
    anyhow::ensure!(
        updated.envelopes.len() < keygraft_store::MAX_RECORDS,
        "keygraft log would reach {} records; the node accepts at most {} and one \
         record must stay free for revocation",
        updated.envelopes.len(),
        keygraft_store::MAX_RECORDS
    );
    let pending = PendingRotation::new(updated.did.clone(), updated, replacement);
    keygraft_store::store_pending(dir, &pending)?;
    finalize_pending_rotation(dir, node, &pending).await
}

/// Build the error for a non-success keygraft fetch response: read what
/// little of the body is worth reading, extract the node's message, and
/// sanitize it for the terminal.
async fn keygraft_fetch_denial(resp: reqwest::Response, what: &str) -> anyhow::Error {
    let status = resp.status();
    let text = crate::http::read_body_capped(resp, 8 * 1024).await.text;
    let message = node_denial_message(&text);
    anyhow::anyhow!(
        "node refused the {what} ({status}): {}",
        crate::http::sanitize_node_msg(&message)
    )
}

/// Extract a human-speakable message from a node's error body: the JSON
/// `message` field when present, else a capped prefix of the raw text.
fn node_denial_message(text: &str) -> String {
    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|body| body["message"].as_str().map(str::to_owned))
        .unwrap_or_else(|| text.chars().take(200).collect())
}

/// Fetch the node's published keygraft log for `did`. The log is
/// self-certifying, so a hostile or stale node cannot invent a valid one; the
/// caller verifies the chain before building on it.
async fn fetch_keygraft_log(node: &str, did: &str) -> Result<Vec<String>> {
    let client = crate::http::NodeClient::new(crate::http::keygraft_chain_fetch_base(node)?, None);
    let segment = crate::http::path_segment(did)?;
    let resp = client
        .get(&format!("/api/v1/identity/{segment}/keygraft"))
        .await
        .context("failed to fetch the published keygraft identity log")?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        anyhow::bail!("the node has no published keygraft log for {did}");
    }
    if !status.is_success() {
        return Err(keygraft_fetch_denial(resp, "keygraft log fetch").await);
    }
    let envelopes: Vec<String> =
        crate::http::decode_success_json(resp, "keygraft log", keygraft_store::MAX_PUBLISH_BYTES)
            .await?;
    anyhow::ensure!(!envelopes.is_empty(), "node returned an empty keygraft log");
    Ok(envelopes)
}

/// The witness key endpoint's answer is small: one multibase public key plus
/// punctuation. Anything larger is a proxy error page, not a key.
const MAX_WITNESS_KEY_RESPONSE_BYTES: usize = 8 * 1024;
/// Receipts are ~7.3 KiB each in ML-DSA-65; the cap holds hundreds of them
/// (rotations, witness re-keying) without letting a hostile node stream an
/// unbounded body.
const MAX_RECEIPTS_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Fetch the witness public key a node advertises. This is discovery only:
/// the key proves nothing until the operator pins it out-of-band in
/// `trusted_witnesses`, since a key served by the same host as the receipts
/// anchors nothing independently.
async fn fetch_keygraft_witness_key(node: &str) -> Result<String> {
    let client = crate::http::NodeClient::new(crate::http::keygraft_chain_fetch_base(node)?, None);
    let resp = client
        .get("/api/v1/identity/keygraft/witness")
        .await
        .context("failed to fetch the node's keygraft witness key")?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        anyhow::bail!("this node does not have a keygraft witness key configured");
    }
    if !status.is_success() {
        return Err(keygraft_fetch_denial(resp, "witness key fetch").await);
    }
    #[derive(serde::Deserialize)]
    struct WitnessKeyBody {
        witness: String,
    }
    let body: WitnessKeyBody = crate::http::decode_success_json(
        resp,
        "keygraft witness key",
        MAX_WITNESS_KEY_RESPONSE_BYTES,
    )
    .await?;
    // Validate before returning: a misconfigured proxy answering with garbage
    // must fail here, not surface later as a confusing verifier error.
    keygraft::keys::PublicKey::parse(&body.witness)
        .context("node advertised a witness key that does not parse")?;
    Ok(body.witness)
}

/// Fetch witness receipts for `did`, narrowed to `seqs` when non-empty: the
/// verifier only checks the binding and latest records, so asking for just
/// those keeps the response small on a long-lived identity instead of letting
/// an unbounded stored list trip the size cap. An empty `seqs` fetches every
/// receipt the node holds.
async fn fetch_keygraft_receipts(node: &str, did: &str, seqs: &[u64]) -> Result<Vec<String>> {
    let client = crate::http::NodeClient::new(crate::http::keygraft_chain_fetch_base(node)?, None);
    let segment = crate::http::path_segment(did)?;
    let filter = if seqs.is_empty() {
        String::new()
    } else {
        let list = seqs
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        format!("?seq={list}")
    };
    let resp = client
        .get(&format!(
            "/api/v1/identity/{segment}/keygraft/receipts{filter}"
        ))
        .await
        .context("failed to fetch the keygraft witness receipts")?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(Vec::new());
    }
    if !status.is_success() {
        return Err(keygraft_fetch_denial(resp, "keygraft receipts fetch").await);
    }
    crate::http::decode_success_json(
        resp,
        "keygraft witness receipts",
        MAX_RECEIPTS_RESPONSE_BYTES,
    )
    .await
}

/// Render a keygraft error for the terminal. Its Display carries the stable
/// error code (KG_FORK, KG_NOT_ANCHORED, ...) but can also quote field names from
/// the node's JSON, so it is untrusted text.
fn keygraft_error(err: keygraft::error::Error) -> anyhow::Error {
    anyhow::anyhow!(crate::http::sanitize_node_msg(&err.to_string()))
}

fn verify_chain_with_receipts(
    envelopes: &[String],
    receipts: &[String],
    config: &keygraft::verify::VerifierConfig,
) -> Result<keygraft::verify::VerifyOutput> {
    use keygraft::crypto::aws_lc::AwsLcBackend;
    use keygraft::verify::verify_log;
    let env_refs: Vec<&[u8]> = envelopes
        .iter()
        .map(|envelope| envelope.as_bytes())
        .collect();
    let receipt_refs: Vec<&[u8]> = receipts.iter().map(|receipt| receipt.as_bytes()).collect();
    let output = verify_log(
        &env_refs,
        &receipt_refs,
        None,
        keygraft_store::now_unix()?,
        config,
        &AwsLcBackend,
    )
    .map_err(|err| {
        let not_anchored = err.code() == keygraft::error::ErrorCode::NotAnchored;
        let error = keygraft_error(err);
        if not_anchored {
            error.context(format!(
                "both the binding (seq 0) and latest records need {} valid receipt(s) \
                 from distinct trusted witnesses",
                config.anchor_threshold
            ))
        } else {
            error
        }
    })?;
    Ok(output)
}

fn verify_chain(envelopes: &[String]) -> Result<()> {
    let output =
        verify_chain_with_receipts(envelopes, &[], &keygraft::verify::VerifierConfig::default())?;
    anyhow::ensure!(!output.revoked(), "keygraft identity is revoked");
    Ok(())
}

fn same_record_ids(a: &[String], b: &[String]) -> bool {
    use keygraft::record::Envelope;

    a.len() == b.len()
        && a.iter().zip(b).all(|(a, b)| {
            match (Envelope::parse(a.as_bytes()), Envelope::parse(b.as_bytes())) {
                (Ok(a), Ok(b)) => a.record_id() == b.record_id(),
                _ => false,
            }
        })
}

async fn cmd_recover(recovery_keys: PathBuf, dir: Option<PathBuf>, node: String) -> Result<()> {
    let key_path = key_path_for(dir.as_deref())?;
    let identity_dir = keygraft_identity_dir(dir.clone())?;
    reject_recovery_state_alias(&recovery_keys, &identity_dir, &key_path)?;

    // The recovery key file is the one input recovery cannot work without, and
    // it carries the DID. Neither identity.pem nor the local keygraft store is
    // required: both are exactly what recovery exists to replace.
    let recovery = keygraft_store::load_recovery_file(&recovery_keys)?;
    keygraft_store::validate_recovery(&recovery)?;
    let did = recovery.did.clone();

    // Cross-check the operational identity when one is present. A present
    // identity.pem naming another DID means the wrong recovery file was pointed
    // at this machine; an absent one is the disaster case.
    if key_path.exists() {
        let keypair = load_keypair_from_dir(dir.as_deref())?;
        anyhow::ensure!(
            keypair.did().to_string() == did,
            "keygraft recovery key file belongs to a different DID"
        );
    }

    let dir = identity_dir;
    // The recovered state has to land somewhere. On a fresh machine there is
    // no identity directory yet, so create it rather than requiring one.
    crate::secret_file::create_dir(&dir)?;
    let _lock = KeygraftLock::acquire(&dir)?;

    if keygraft_store::load_pending(&dir)?.is_some() {
        anyhow::bail!(
            "a keygraft rotation is pending; run `twigpine identity rotate` to finish it"
        );
    }

    // The node's published log is the chain base. Local state is only a cache
    // of it, so recovery does not depend on any file that may have been lost.
    let node_envelopes = fetch_keygraft_log(&node, &did).await?;
    verify_chain(&node_envelopes).context("node keygraft log failed local verification")?;
    // verify_log anchors on the chain's own root DID, so a valid chain for a
    // different identity passes it. Recovery must only extend the chain of the
    // DID the recovery file names: anything else is a hostile or misconfigured
    // node, not a log to build on.
    let chain_did = keygraft::record::Envelope::parse(node_envelopes[0].as_bytes())?
        .body
        .did;
    anyhow::ensure!(
        chain_did == did,
        "node served a valid keygraft log for a different DID"
    );

    // A valid local chain longer than the node's was published elsewhere or
    // the node is behind; extend the longer chain so those records are not
    // silently dropped. Anything else local is a cache the node chain
    // supersedes, except a binding for another DID, which must never be
    // overwritten.
    let mut envelopes = node_envelopes;
    if let Some(current) = keygraft_store::load_cached_log(&dir)? {
        anyhow::ensure!(
            current.did == did,
            "keygraft binding in {} belongs to a different DID; refusing to overwrite it",
            dir.display()
        );
        if current.envelopes.len() > envelopes.len()
            && same_record_ids(&envelopes, &current.envelopes[..envelopes.len()])
        {
            verify_chain(&current.envelopes).context(
                "refusing to recover: the longer local keygraft log failed verification",
            )?;
            envelopes = current.envelopes;
        }
    }

    let last = keygraft_store::last_envelope(&envelopes)?;
    let commitment = keygraft_store::recovery_commitment(&recovery)?;
    anyhow::ensure!(
        last.body.recovery.as_deref() == Some(commitment.as_str()),
        "recovery key file does not match the latest recovery commitment"
    );

    let replacement = NextKeygraft::new(did.clone(), keygraft_store::KeyMaterial::generate()?);
    let replacement_commitment = keygraft_store::next_commitment(&replacement)?;
    let recovery_record = keygraft_store::sign_record_with_version(
        keygraft::crypto::SignatureType::Recovery,
        &did,
        last.body.seq + 1,
        Some(last.record_id().as_str()),
        &recovery.keys,
        Some(&replacement_commitment),
        None,
        1,
    )?;

    let watermark = envelopes.len();
    let mut recovered = CurrentKeygraft::new(did.clone(), recovery.keys.clone(), envelopes);
    recovered.envelopes.push(recovery_record);
    recovered.published_records = watermark;
    stage_new_record(&dir, &node, recovered, replacement).await?;
    println!("✓ keygraft identity recovered");
    println!("  DID:  {did}");
    println!("  Rotate with --recovery-keys to install a new offline recovery key");
    Ok(())
}

async fn cmd_revoke(dir: Option<PathBuf>, node: String) -> Result<()> {
    let key_path = key_path_for(dir.as_deref())?;
    let present_did = if key_path.try_exists()? {
        Some(load_keypair_from_dir(dir.as_deref())?.did().to_string())
    } else {
        None
    };
    let dir = keygraft_identity_dir(dir)?;
    let _lock = if dir.exists() {
        Some(KeygraftLock::acquire(&dir)?)
    } else {
        None
    };
    if keygraft_store::load_pending(&dir)?.is_some() {
        anyhow::bail!(
            "a keygraft rotation is pending; run `twigpine identity rotate` before revoking"
        );
    }
    let mut current = keygraft_store::load_current(&dir)?.ok_or_else(|| {
        anyhow::anyhow!("no keygraft binding exists; run `twigpine identity bind`")
    })?;
    // Revocation is signed with the current keys only. Requiring the
    // pre-rotation key would block an operator from revoking an identity they
    // can still authenticate (for example after losing keygraft-next.json).
    keygraft_store::validate_current(&current)?;
    anyhow::ensure!(
        present_did.as_ref().is_none_or(|did| *did == current.did),
        "keygraft binding belongs to a different DID"
    );
    let did = current.did.clone();
    publish_current_with_node(&dir, &node, &mut current, false).await?;
    let last = keygraft_store::last_envelope(&current.envelopes)?;
    if last.body.record_type == keygraft::crypto::SignatureType::Revocation {
        println!("keygraft identity already revoked: {did}");
        return Ok(());
    }
    anyhow::ensure!(
        current.envelopes.len() < keygraft_store::MAX_RECORDS,
        "keygraft log already has {} records; the node accepts at most {} and \
         cannot store a revocation",
        current.envelopes.len(),
        keygraft_store::MAX_RECORDS
    );
    let revocation = keygraft_store::sign_record(
        keygraft::crypto::SignatureType::Revocation,
        &did,
        last.body.seq + 1,
        Some(last.record_id().as_str()),
        &current.keys,
        None,
    )?;
    current.envelopes.push(revocation);
    current.published_records = current.envelopes.len() - 1;
    keygraft_store::store_current(&dir, &current)?;
    publish_current_with_node(&dir, &node, &mut current, false).await?;
    println!("✓ keygraft identity revoked");
    println!("  DID:  {did}");
    Ok(())
}

async fn cmd_witness_key(node: String) -> Result<()> {
    let key = fetch_keygraft_witness_key(&node).await?;
    println!("{key}");
    eprintln!(
        "note: verify this witness key out-of-band before pinning it in TWIGPINE_TRUSTED_WITNESSES"
    );
    Ok(())
}

/// Parse, canonicalize, and deduplicate the pinned witness keys before any
/// network I/O: a repeated flag or a comma-split env entry naming the same key
/// twice is one witness, not two, and counting it twice would let a threshold
/// pass on a single signature.
fn canonicalize_trusted_witnesses(entries: &[String]) -> Result<Vec<String>> {
    let mut witnesses = Vec::new();
    for entry in entries {
        let trimmed = entry.trim();
        anyhow::ensure!(
            !trimmed.is_empty(),
            "a blank trusted witness entry names no witness key; remove the empty \
             --trusted-witness or the extra comma in TWIGPINE_TRUSTED_WITNESSES"
        );
        let key = keygraft::keys::PublicKey::parse(trimmed)
            .with_context(|| format!("trusted witness key does not parse: {trimmed}"))?;
        let canonical = key.multibase().to_owned();
        if !witnesses.contains(&canonical) {
            witnesses.push(canonical);
        }
    }
    Ok(witnesses)
}

/// Receipts the verifier itself could count, for display only. keygraft's
/// evaluator skips a receipt whose did is not the log's root or whose sig key
/// does not match the claimed witness, and reaching this point means every
/// receipt passing those gates carried a valid signature (an invalid one
/// hard-fails verification). Without the same gates here a hostile node could
/// print endorsement lines naming pinned witnesses that never signed anything.
fn counted_receipts(
    receipts: &[String],
    did: &str,
    witnesses: &[String],
    binding_id: &str,
    latest_id: &str,
) -> Vec<(u64, String, String, u64)> {
    let mut matched = Vec::new();
    for receipt in receipts {
        let Ok(parsed) = keygraft::record::WitnessReceipt::parse(receipt.as_bytes()) else {
            continue;
        };
        if parsed.did == did
            && parsed.sig.key == parsed.witness
            && witnesses.contains(&parsed.witness)
            && (parsed.id == binding_id || parsed.id == latest_id)
        {
            let entry = (parsed.seq, parsed.id, parsed.witness, parsed.time);
            // The node controls the list and can repeat a receipt.
            if !matched.contains(&entry) {
                matched.push(entry);
            }
        }
    }
    matched
}

/// Everything the machine-readable verify report carries. Grouped so the
/// report builder stays a pure, testable function of one input.
struct VerifyReport<'a> {
    did: &'a str,
    records: usize,
    latest_seq: u64,
    current_keys: &'a [String],
    revoked: bool,
    anchored: bool,
    anchor_threshold: usize,
    matched_receipts: &'a [(u64, String, String, u64)],
}

/// Build the machine-readable verify report. Kept pure so tests can pin the
/// exact output shape without capturing stdout.
fn verify_report_json(report: &VerifyReport<'_>) -> serde_json::Value {
    let matched: Vec<serde_json::Value> = report
        .matched_receipts
        .iter()
        .map(|(seq, id, witness, time)| {
            serde_json::json!({
                "seq": seq,
                "id": id,
                "witness": witness,
                "time": time,
            })
        })
        .collect();
    serde_json::json!({
        "did": report.did,
        "records": report.records,
        "latest_seq": report.latest_seq,
        "current_keys": report.current_keys,
        "revoked": report.revoked,
        "anchored": report.anchored,
        "anchor_threshold": report.anchor_threshold,
        "matched_receipts": matched,
    })
}

async fn cmd_verify(
    did: String,
    node: String,
    trusted_witnesses: Vec<String>,
    anchor_threshold: Option<usize>,
    json: bool,
) -> Result<()> {
    keygraft::keys::RootDid::parse(&did).context("the DID to verify does not parse")?;
    let witnesses = canonicalize_trusted_witnesses(&trusted_witnesses)?;
    // Blank input is an unset variable or a failed command substitution, not a
    // request to skip anchoring, which is what a zero threshold would do.
    anyhow::ensure!(
        trusted_witnesses.is_empty() || !witnesses.is_empty(),
        "--trusted-witness or TWIGPINE_TRUSTED_WITNESSES was given but contains no witness key"
    );
    let threshold = match anchor_threshold {
        Some(n) => n,
        None if !witnesses.is_empty() => 1,
        None => 0,
    };
    anyhow::ensure!(
        threshold <= witnesses.len(),
        "anchor threshold {threshold} exceeds the {} distinct trusted witness key(s) given",
        witnesses.len()
    );

    let envelopes = fetch_keygraft_log(&node, &did).await?;
    // `verify_log` proves the log is internally consistent but says nothing
    // about which identity it belongs to: a well-formed log for a different
    // DID would pass. The requested DID is the outside-the-artifact anchor,
    // so the binding record must name it exactly.
    let first = keygraft::record::Envelope::parse(
        envelopes
            .first()
            .ok_or_else(|| anyhow::anyhow!("node returned an empty keygraft log"))?
            .as_bytes(),
    )
    .map_err(keygraft_error)?;
    anyhow::ensure!(
        first.body.did == did,
        "the node served a keygraft log for {}, not the requested {did}",
        // The served DID is attacker-controlled text until verification
        // passes; never echo it to the terminal raw.
        crate::http::sanitize_node_msg(&first.body.did)
    );
    // The last record is the other one the verifier anchors, so its sequence
    // is known before receipts are fetched and the request can be narrowed to
    // exactly the two records that can be checked.
    let last = keygraft::record::Envelope::parse(
        envelopes
            .last()
            .ok_or_else(|| anyhow::anyhow!("node returned an empty keygraft log"))?
            .as_bytes(),
    )
    .map_err(keygraft_error)?;
    let mut receipt_seqs = vec![first.body.seq, last.body.seq];
    receipt_seqs.sort_unstable();
    receipt_seqs.dedup();
    // Receipts are fetched only when they can be checked: with no threshold
    // the verifier ignores them, and the witness discovery endpoint is never
    // contacted, because trusting a key served by the receipt host itself
    // would anchor nothing independently.
    let receipts = if threshold > 0 {
        fetch_keygraft_receipts(&node, &did, &receipt_seqs).await?
    } else {
        Vec::new()
    };
    let config = keygraft::verify::VerifierConfig {
        classical_cutoff: None,
        trusted_witnesses: witnesses.clone(),
        anchor_threshold: threshold,
        max_record_version: 1,
    };
    let output = verify_chain_with_receipts(&envelopes, &receipts, &config)
        .context("keygraft log failed verification")?;

    let binding_id = first.record_id().as_str().to_owned();
    let latest_id = last.record_id().as_str().to_owned();
    let matched_receipts = if threshold > 0 {
        counted_receipts(&receipts, &did, &witnesses, &binding_id, &latest_id)
    } else {
        Vec::new()
    };

    let current_keys: Vec<String> = output
        .current_keys()
        .iter()
        .map(|key| key.multibase().to_owned())
        .collect();
    if json {
        let report = verify_report_json(&VerifyReport {
            did: &did,
            records: envelopes.len(),
            latest_seq: last.body.seq,
            current_keys: &current_keys,
            revoked: output.revoked(),
            anchored: output.anchored(),
            anchor_threshold: threshold,
            matched_receipts: &matched_receipts,
        });
        println!("{}", crate::http::terminal_json(&report)?);
    } else {
        println!("✓ keygraft log verified");
        println!("  DID:          {did}");
        println!("  Records:      {}", envelopes.len());
        println!("  Latest seq:   {}", last.body.seq);
        println!("  Current keys: {}", current_keys.join(", "));
        println!("  Revoked:      {}", output.revoked());
        if output.anchored() {
            println!("  Anchored:     yes (threshold {threshold})");
        } else if witnesses.is_empty() {
            println!("  Anchored:     no (no trusted witnesses configured)");
        } else {
            println!("  Anchored:     no");
        }
        for (seq, id, witness, time) in &matched_receipts {
            println!("  Receipt:      seq {seq} id {id} witness {witness} time {time}");
        }
    }
    Ok(())
}

async fn cmd_show(dir: Option<PathBuf>) -> Result<()> {
    let keypair = load_keypair(dir)?;
    println!("{}", keypair.did());
    Ok(())
}

async fn cmd_export(dir: Option<PathBuf>) -> Result<()> {
    let keypair = load_keypair(dir)?;
    let did = keypair.did();
    let vk = keypair.verifying_key();
    let doc = DidDocument::new(did, &vk);
    println!("{}", serde_json::to_string_pretty(&doc)?);
    Ok(())
}

async fn cmd_sign(message: String, dir: Option<PathBuf>) -> Result<()> {
    let keypair = load_keypair(dir)?;
    let sig = keypair.sign_b64(message.as_bytes());
    println!("{sig}");
    Ok(())
}

/// A backup bundle: the identity PEM plus any keygraft state stored beside it.
/// Restoring only the PEM would leave a PQ-bound identity silently signing
/// Ed25519 (or rejected by a `--require-pq-auth` node) while the operator
/// believes it is still bound.
#[derive(serde::Serialize, serde::Deserialize)]
struct IdentityBackup {
    schema: String,
    identity_pem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keygraft_current: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keygraft_next: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keygraft_pending: Option<String>,
}

const BACKUP_SCHEMA: &str = "twigpine-identity-backup-v1";

impl IdentityBackup {
    fn has_keygraft_state(&self) -> bool {
        self.keygraft_current.is_some()
            || self.keygraft_next.is_some()
            || self.keygraft_pending.is_some()
    }
}

/// Parse a backup file: the current JSON bundle, or a bare PEM written by an
/// older release. Old backups keep restoring.
fn parse_backup(text: &str) -> Result<IdentityBackup> {
    if text.trim_start().starts_with('{') {
        let bundle: IdentityBackup =
            serde_json::from_str(text).context("backup file is not a valid identity backup")?;
        anyhow::ensure!(
            bundle.schema == BACKUP_SCHEMA,
            "backup file has an unsupported schema '{}'",
            bundle.schema
        );
        Ok(bundle)
    } else {
        Ok(IdentityBackup {
            schema: BACKUP_SCHEMA.to_owned(),
            identity_pem: text.to_owned(),
            keygraft_current: None,
            keygraft_next: None,
            keygraft_pending: None,
        })
    }
}

/// Read a keygraft sidecar if it exists, with the same size bound as the store.
fn read_backup_component(path: &Path) -> Result<Option<String>> {
    match crate::secret_file::read(path, keygraft_store::MAX_PUBLISH_BYTES as u64) {
        Ok(text) => Ok(Some(text)),
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(err) => Err(err).with_context(|| format!("failed to read {}", path.display())),
    }
}

async fn cmd_backup(out: Option<PathBuf>, dir: Option<PathBuf>) -> Result<()> {
    let src = key_path_for(dir.as_deref())?;

    let pem = fs::read_to_string(&src).with_context(|| {
        format!(
            "no identity found at {} — run `twigpine identity new` first",
            src.display()
        )
    })?;

    // Verify it loads before copying
    let keypair = Keypair::from_pem(&pem).context("identity.pem is corrupted")?;

    let dest = out.unwrap_or_else(|| {
        std::env::current_dir()
            .unwrap_or_default()
            .join("identity.pem.bak")
    });

    let base = src
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    // A rotation replaces current, next and pending in sequence. Hold the same
    // lock the lifecycle commands take so the three reads capture one state
    // rather than a mix that restore would accept but the next rotate rejects.
    let _lock = KeygraftLock::acquire(&base)?;
    let bundle = IdentityBackup {
        schema: BACKUP_SCHEMA.to_owned(),
        identity_pem: pem,
        keygraft_current: read_backup_component(&keygraft_store::current_path(&base))?,
        keygraft_next: read_backup_component(&keygraft_store::next_path(&base))?,
        keygraft_pending: read_backup_component(&keygraft_store::pending_path(&base))?,
    };
    let has_keygraft = bundle.has_keygraft_state();
    crate::secret_file::write(&dest, &serde_json::to_vec_pretty(&bundle)?)?;

    println!("✓ Identity backed up");
    println!("  DID:  {}", keypair.did());
    println!("  From: {}", src.display());
    println!("  To:   {}", dest.display());
    if has_keygraft {
        println!("  Keygraft: post-quantum identity state included");
    } else {
        println!("  Keygraft: none to include (identity is Ed25519-only)");
    }
    println!();
    println!("  Store this file somewhere safe — a password manager, encrypted drive,");
    println!("  or offline backup. Anyone with this file controls your DID.");
    Ok(())
}

async fn cmd_restore(src: PathBuf, dir: Option<PathBuf>, force: bool) -> Result<()> {
    cmd_restore_with_reader(src, dir, force, &mut std::io::stdin().lock()).await
}

async fn cmd_restore_with_reader(
    src: PathBuf,
    dir: Option<PathBuf>,
    force: bool,
    reader: &mut impl std::io::BufRead,
) -> Result<()> {
    let text = fs::read_to_string(&src)
        .with_context(|| format!("could not read backup file {}", src.display()))?;
    // A JSON bundle is authoritative: it was written by `identity backup`, so
    // an omitted component means the identity had none. A bare PEM is a legacy
    // backup that cannot describe keygraft state at all.
    let versioned = text.trim_start().starts_with('{');
    let bundle = parse_backup(&text)?;
    let pem = bundle.identity_pem;

    // Verify it's a valid keypair before writing anything
    let keypair = Keypair::from_pem(&pem).context("backup file is not a valid identity PEM")?;

    let dest = key_path_for(dir.as_deref())?;
    let base = dest
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    if dest.exists() {
        if force {
            eprint!(
                "warning: --force specified. Overwriting existing identity at {}.\nThis will permanently destroy your current DID. Continue? [y/N] ",
                dest.display()
            );
        } else {
            eprint!(
                "identity already exists at {}.\nRestoring will permanently replace your current DID. Continue? [y/N] ",
                dest.display()
            );
        }
        let mut input = String::new();
        reader.read_line(&mut input)?;
        if !matches!(input.trim().to_lowercase().as_str(), "y" | "yes") {
            println!("Aborted.");
            return Ok(());
        }
    }

    crate::secret_file::create_dir(&base)
        .with_context(|| format!("failed to create directory {}", base.display()))?;

    // Validate every bundled component with the store's own checks before
    // touching the destination: a malformed sidecar must not be written and
    // then reported as restored. The store's size bound applies first: a
    // component over it parses but the next lifecycle read rejects it.
    for (name, component) in [
        ("current", bundle.keygraft_current.as_deref()),
        ("next", bundle.keygraft_next.as_deref()),
        ("pending", bundle.keygraft_pending.as_deref()),
    ] {
        if let Some(text) = component {
            anyhow::ensure!(
                text.len() <= keygraft_store::MAX_PUBLISH_BYTES,
                "backup keygraft {name} state is {} bytes, over the node's 10 MiB publish limit",
                text.len()
            );
        }
    }
    let restored_did = keypair.did().to_string();
    let parsed_current = bundle
        .keygraft_current
        .as_deref()
        .map(keygraft_store::parse_current)
        .transpose()?;
    let parsed_next = bundle
        .keygraft_next
        .as_deref()
        .map(keygraft_store::parse_next)
        .transpose()?;
    let parsed_pending = bundle
        .keygraft_pending
        .as_deref()
        .map(keygraft_store::parse_pending)
        .transpose()?;
    for did in [
        parsed_current.as_ref().map(|c| c.did.as_str()),
        parsed_next.as_ref().map(|n| n.did.as_str()),
        parsed_pending.as_ref().map(|p| p.did.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        anyhow::ensure!(
            did == restored_did,
            "backup keygraft state belongs to {did}, but the backup PEM is {restored_did}"
        );
    }

    let components = [
        (keygraft_store::current_path(&base), bundle.keygraft_current),
        (keygraft_store::next_path(&base), bundle.keygraft_next),
        (keygraft_store::pending_path(&base), bundle.keygraft_pending),
    ];
    // Preflight: a destination that exists but is not a regular file (say a
    // directory where keygraft-pq.json should be) would fail after the PEM was
    // already replaced, leaving a new active DID while the command reports
    // failure.
    for (path, _) in &components {
        if path.exists() && !path.is_file() {
            anyhow::bail!(
                "cannot restore keygraft state: {} exists and is not a regular file",
                path.display()
            );
        }
    }

    crate::secret_file::write(&dest, pem.as_bytes())?;

    // Sidecars already on disk that belong to the restored DID are kept when
    // a legacy PEM-only backup has no copy: the PEM cannot reconstruct them,
    // and deleting them would force a re-bind that forks the node's log. A
    // versioned bundle is authoritative, so an omitted sidecar is removed even
    // when its DID matches: keeping an obsolete pending journal would publish a
    // shorter log on the next rotate and block bind and revoke as well.
    let existing_dids = [
        keygraft_store::load_current(&base)
            .ok()
            .flatten()
            .map(|c| c.did),
        keygraft_store::load_next(&base)
            .ok()
            .flatten()
            .map(|n| n.did),
        keygraft_store::load_pending(&base)
            .ok()
            .flatten()
            .map(|p| p.did),
    ];
    let mut restored_keygraft = false;
    for (index, (path, contents)) in components.into_iter().enumerate() {
        match contents {
            Some(contents) => {
                crate::secret_file::write_atomic(&path, contents.as_bytes())
                    .with_context(|| format!("failed to restore {}", path.display()))?;
                restored_keygraft = true;
            }
            None if !versioned
                && existing_dids[index].as_deref() == Some(restored_did.as_str()) => {}
            None => match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err).with_context(|| format!("failed to remove {}", path.display()))
                }
            },
        }
    }

    println!("✓ Identity restored");
    println!("  DID:  {}", keypair.did());
    println!("  From: {}", src.display());
    println!("  To:   {}", dest.display());
    if restored_keygraft {
        println!("  Keygraft: post-quantum identity state restored");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn load_optional_keypair_honors_gitlawb_key_basename() {
        let dir = TempDir::new().unwrap();
        let kp = Keypair::generate();
        let custom = dir.path().join("ci-agent.pem");
        std::fs::write(&custom, kp.to_pem().unwrap()).unwrap();
        crate::identity::test_env::with_key(Some(custom.as_os_str()), || {
            let loaded = load_optional_keypair(None).unwrap();
            assert_eq!(
                loaded.map(|k| k.did().to_string()),
                Some(kp.did().to_string()),
                "the configured basename must be read, not ~/.twigpine/identity.pem"
            );
        });
    }

    #[test]
    fn load_optional_keypair_none_when_unset_and_missing() {
        let dir = TempDir::new().unwrap();
        crate::identity::test_env::with_key(
            Some(dir.path().join("absent.pem").as_os_str()),
            || {
                assert!(
                    load_optional_keypair(None).unwrap().is_none(),
                    "a configured-but-absent key resolves anonymous, not an error"
                );
            },
        );
    }

    #[tokio::test]
    async fn test_cmd_new_creates_pem() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        assert!(dir.path().join("identity.pem").exists());
    }

    #[tokio::test]
    async fn test_cmd_new_force_overwrites_on_confirm() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let pem1 = std::fs::read_to_string(dir.path().join("identity.pem")).unwrap();
        // Simulate user typing "y" at the --force prompt
        let mut reader = std::io::Cursor::new(b"y\n");
        cmd_new_with_reader(Some(dir.path().to_path_buf()), true, &mut reader)
            .await
            .unwrap();
        let pem2 = std::fs::read_to_string(dir.path().join("identity.pem")).unwrap();
        assert_ne!(pem1, pem2);
    }

    #[tokio::test]
    async fn test_cmd_new_force_aborts_on_n() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let pem1 = std::fs::read_to_string(dir.path().join("identity.pem")).unwrap();
        // Simulate user typing "n" — should abort even with --force
        let mut reader = std::io::Cursor::new(b"n\n");
        cmd_new_with_reader(Some(dir.path().to_path_buf()), true, &mut reader)
            .await
            .unwrap();
        let pem2 = std::fs::read_to_string(dir.path().join("identity.pem")).unwrap();
        assert_eq!(pem1, pem2);
    }

    #[tokio::test]
    async fn test_cmd_new_no_force_aborts_on_n() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let pem1 = std::fs::read_to_string(dir.path().join("identity.pem")).unwrap();
        let mut reader = std::io::Cursor::new(b"n\n");
        cmd_new_with_reader(Some(dir.path().to_path_buf()), false, &mut reader)
            .await
            .unwrap();
        let pem2 = std::fs::read_to_string(dir.path().join("identity.pem")).unwrap();
        assert_eq!(pem1, pem2);
    }

    #[tokio::test]
    async fn test_cmd_show_succeeds() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        cmd_show(Some(dir.path().to_path_buf())).await.unwrap();
    }

    #[tokio::test]
    async fn test_cmd_export_produces_did_document() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        cmd_export(Some(dir.path().to_path_buf())).await.unwrap();
    }

    #[tokio::test]
    async fn test_cmd_sign_succeeds() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        cmd_sign("hello gitlawb".to_string(), Some(dir.path().to_path_buf()))
            .await
            .unwrap();
    }

    #[test]
    fn test_load_keypair_missing_returns_error() {
        let dir = TempDir::new().unwrap();
        let result = load_keypair_from_dir(Some(dir.path()));
        assert!(result.is_err());
        let msg = result.err().unwrap().to_string();
        assert!(msg.contains("no identity found") || msg.contains("identity.pem"));
    }

    #[tokio::test]
    async fn test_pem_roundtrip() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        // Loading the keypair back should succeed and produce a valid DID
        let kp = load_keypair_from_dir(Some(dir.path())).unwrap();
        let did = kp.did().to_string();
        assert!(did.starts_with("did:key:"));
    }

    #[tokio::test]
    async fn test_cmd_restore_success() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();

        // Create an identity and back it up
        cmd_new(Some(src_dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let backup_path = src_dir.path().join("identity.pem.bak");
        cmd_backup(
            Some(backup_path.clone()),
            Some(src_dir.path().to_path_buf()),
        )
        .await
        .unwrap();

        // Restore to a fresh directory
        cmd_restore(backup_path, Some(dst_dir.path().to_path_buf()), false)
            .await
            .unwrap();

        // The restored DID should match the original
        let orig = load_keypair_from_dir(Some(src_dir.path())).unwrap();
        let restored = load_keypair_from_dir(Some(dst_dir.path())).unwrap();
        assert_eq!(orig.did(), restored.did());
    }

    /// Mock the node's log fetch for `did`, serving `envelopes` as the
    /// published chain. The wire path percent-encodes the DID's colons, so the
    /// mock path must be built through the same encoder as the client.
    async fn mock_keygraft_fetch(
        server: &mut mockito::ServerGuard,
        did: &str,
        envelopes: &[String],
    ) -> mockito::Mock {
        server
            .mock(
                "GET",
                format!(
                    "/api/v1/identity/{}/keygraft",
                    crate::http::path_segment(did).unwrap()
                )
                .as_str(),
            )
            .with_status(200)
            .with_body(serde_json::to_string(envelopes).unwrap())
            .create_async()
            .await
    }

    fn bind_keygraft_fixture(dir: &Path, published: bool) -> Keypair {
        let kp = load_keypair_from_dir(Some(dir)).unwrap();
        let keys = crate::keygraft_store::KeyMaterial::for_root_ed25519(&kp.to_seed()[..]).unwrap();
        let next = crate::keygraft_store::NextKeygraft::new(
            kp.did().to_string(),
            crate::keygraft_store::KeyMaterial::generate().unwrap(),
        );
        let commitment = crate::keygraft_store::next_commitment(&next).unwrap();
        let binding = crate::keygraft_store::sign_record(
            keygraft::crypto::SignatureType::Binding,
            &kp.did().to_string(),
            0,
            None,
            &keys,
            Some(&commitment),
        )
        .unwrap();
        let mut current =
            crate::keygraft_store::CurrentKeygraft::new(kp.did().to_string(), keys, vec![binding]);
        current.published_records = usize::from(published);
        crate::keygraft_store::store_next(dir, &next).unwrap();
        crate::keygraft_store::store_current(dir, &current).unwrap();
        kp
    }

    #[tokio::test]
    async fn test_backup_restore_round_trips_keygraft_state() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        cmd_new(Some(src_dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let kp = bind_keygraft_fixture(src_dir.path(), true);

        let backup_path = src_dir.path().join("identity.backup.json");
        cmd_backup(
            Some(backup_path.clone()),
            Some(src_dir.path().to_path_buf()),
        )
        .await
        .unwrap();

        // Restore on a host that never had the keygraft sidecars.
        cmd_restore(backup_path, Some(dst_dir.path().to_path_buf()), false)
            .await
            .unwrap();

        let restored = load_keypair_from_dir(Some(dst_dir.path())).unwrap();
        assert_eq!(kp.did(), restored.did());
        let current = crate::keygraft_store::load_current(dst_dir.path())
            .unwrap()
            .expect("keygraft current state restored");
        let next = crate::keygraft_store::load_next(dst_dir.path())
            .unwrap()
            .expect("keygraft next state restored");
        crate::keygraft_store::validate_current(&current).unwrap();
        crate::keygraft_store::validate_next(&next).unwrap();
        assert_eq!(current.did, kp.did().to_string());
        assert_eq!(next.did, kp.did().to_string());
        // The PQ signing path requires a fully published binding for this DID.
        assert_eq!(current.published_records, current.envelopes.len());
    }

    #[tokio::test]
    async fn test_restore_legacy_pem_backup_removes_stale_keygraft_state() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        cmd_new(Some(src_dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let pem = std::fs::read_to_string(src_dir.path().join("identity.pem")).unwrap();
        let legacy = src_dir.path().join("legacy.pem.bak");
        std::fs::write(&legacy, pem).unwrap();

        // Stale keygraft state from a different identity sits at the target.
        cmd_new(Some(dst_dir.path().to_path_buf()), false)
            .await
            .unwrap();
        bind_keygraft_fixture(dst_dir.path(), true);

        let mut input = std::io::Cursor::new(b"y\n");
        cmd_restore_with_reader(
            legacy,
            Some(dst_dir.path().to_path_buf()),
            false,
            &mut input,
        )
        .await
        .unwrap();

        assert!(crate::keygraft_store::load_current(dst_dir.path())
            .unwrap()
            .is_none());
        assert!(crate::keygraft_store::load_next(dst_dir.path())
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn test_restore_legacy_pem_preserves_matching_keygraft_state() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let kp = bind_keygraft_fixture(dir.path(), true);
        let pem = std::fs::read_to_string(dir.path().join("identity.pem")).unwrap();
        let legacy = dir.path().join("legacy.pem.bak");
        std::fs::write(&legacy, pem).unwrap();

        let mut input = std::io::Cursor::new(b"y\n");
        cmd_restore_with_reader(legacy, Some(dir.path().to_path_buf()), false, &mut input)
            .await
            .unwrap();

        let current = crate::keygraft_store::load_current(dir.path())
            .unwrap()
            .expect("matching keygraft state kept");
        assert_eq!(current.did, kp.did().to_string());
        assert!(crate::keygraft_store::load_next(dir.path())
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn test_restore_versioned_bundle_drops_an_omitted_pending_journal() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        cmd_new(Some(src_dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let kp = bind_keygraft_fixture(src_dir.path(), true);
        let backup_path = src_dir.path().join("identity.backup.json");
        cmd_backup(
            Some(backup_path.clone()),
            Some(src_dir.path().to_path_buf()),
        )
        .await
        .unwrap();

        cmd_restore(
            backup_path.clone(),
            Some(dst_dir.path().to_path_buf()),
            false,
        )
        .await
        .unwrap();

        // The destination holds an in-flight rotation the bundle does not.
        let current = crate::keygraft_store::load_current(dst_dir.path())
            .unwrap()
            .unwrap();
        let next = crate::keygraft_store::load_next(dst_dir.path())
            .unwrap()
            .unwrap();
        let pending =
            crate::keygraft_store::PendingRotation::new(kp.did().to_string(), current, next);
        crate::keygraft_store::store_pending(dst_dir.path(), &pending).unwrap();

        let mut input = std::io::Cursor::new(b"y\n");
        cmd_restore_with_reader(
            backup_path,
            Some(dst_dir.path().to_path_buf()),
            false,
            &mut input,
        )
        .await
        .unwrap();

        // A versioned bundle is authoritative: keeping the obsolete journal
        // would publish a shorter log on the next rotate.
        assert!(!crate::keygraft_store::pending_path(dst_dir.path()).exists());
        assert!(crate::keygraft_store::load_current(dst_dir.path())
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn test_restore_rejects_a_malformed_keygraft_component_before_writing() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        cmd_new(Some(src_dir.path().to_path_buf()), false)
            .await
            .unwrap();
        cmd_new(Some(dst_dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let original_did = load_keypair_from_dir(Some(dst_dir.path())).unwrap().did();
        let pem = std::fs::read_to_string(src_dir.path().join("identity.pem")).unwrap();
        let bundle = IdentityBackup {
            schema: BACKUP_SCHEMA.to_owned(),
            identity_pem: pem,
            keygraft_current: Some("{}".to_owned()),
            keygraft_next: None,
            keygraft_pending: None,
        };
        let backup = src_dir.path().join("bad.backup.json");
        std::fs::write(&backup, serde_json::to_vec(&bundle).unwrap()).unwrap();

        let mut input = std::io::Cursor::new(b"y\n");
        let err = cmd_restore_with_reader(
            backup,
            Some(dst_dir.path().to_path_buf()),
            false,
            &mut input,
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("keygraft current state"));
        // The destination PEM is untouched.
        assert_eq!(
            load_keypair_from_dir(Some(dst_dir.path())).unwrap().did(),
            original_did
        );
    }

    #[tokio::test]
    async fn test_restore_preflights_non_file_destinations() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        cmd_new(Some(src_dir.path().to_path_buf()), false)
            .await
            .unwrap();
        cmd_new(Some(dst_dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let original_did = load_keypair_from_dir(Some(dst_dir.path())).unwrap().did();
        // A directory where keygraft-pq.json should be: removal would fail
        // after the PEM had already been replaced.
        std::fs::create_dir(dst_dir.path().join("keygraft-pq.json")).unwrap();
        let pem = std::fs::read_to_string(src_dir.path().join("identity.pem")).unwrap();
        let legacy = src_dir.path().join("legacy.pem.bak");
        std::fs::write(&legacy, pem).unwrap();

        let mut input = std::io::Cursor::new(b"y\n");
        let err = cmd_restore_with_reader(
            legacy,
            Some(dst_dir.path().to_path_buf()),
            false,
            &mut input,
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("not a regular file"));
        assert_eq!(
            load_keypair_from_dir(Some(dst_dir.path())).unwrap().did(),
            original_did
        );
    }

    #[tokio::test]
    async fn test_restore_rejects_an_oversized_keygraft_component_before_writing() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        cmd_new(Some(src_dir.path().to_path_buf()), false)
            .await
            .unwrap();
        cmd_new(Some(dst_dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let original_did = load_keypair_from_dir(Some(dst_dir.path())).unwrap().did();
        let pem = std::fs::read_to_string(src_dir.path().join("identity.pem")).unwrap();
        bind_keygraft_fixture(src_dir.path(), true);
        let mut current =
            std::fs::read_to_string(crate::keygraft_store::current_path(src_dir.path())).unwrap();
        // Whitespace padding still parses, but the component is over the
        // store's bound and the next lifecycle read would reject it.
        current.push_str(&" ".repeat(crate::keygraft_store::MAX_PUBLISH_BYTES + 1 - current.len()));
        let bundle = IdentityBackup {
            schema: BACKUP_SCHEMA.to_owned(),
            identity_pem: pem,
            keygraft_current: Some(current),
            keygraft_next: None,
            keygraft_pending: None,
        };
        let backup = src_dir.path().join("oversized.backup.json");
        std::fs::write(&backup, serde_json::to_vec(&bundle).unwrap()).unwrap();

        let mut input = std::io::Cursor::new(b"y\n");
        let err = cmd_restore_with_reader(
            backup,
            Some(dst_dir.path().to_path_buf()),
            false,
            &mut input,
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("10 MiB"), "{err:#}");
        // The destination PEM is untouched.
        assert_eq!(
            load_keypair_from_dir(Some(dst_dir.path())).unwrap().did(),
            original_did
        );
    }

    #[tokio::test]
    async fn keygraft_requests_reject_invalid_bases_before_sending() {
        for base in ["http://", "file:///tmp", "https://localhost/#fragment"] {
            let err = publish_keygraft_log(base, "did:key:zTest", &["{}".to_owned()])
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("invalid keygraft node base URL"),
                "{err:#}"
            );
            let err = fetch_keygraft_log(base, "did:key:zTest").await.unwrap_err();
            assert!(
                err.to_string().contains("invalid keygraft node base URL"),
                "{err:#}"
            );
        }
    }

    #[tokio::test]
    async fn keygraft_fetch_rejects_a_complete_json_prefix_of_a_short_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let response = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            assert!(socket.read(&mut request).await.unwrap() > 0);
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n[\"{}\"]")
                .await
                .unwrap();
            socket.shutdown().await.unwrap();
        });
        let err = fetch_keygraft_log(&format!("http://{addr}"), "did:key:zTest")
            .await
            .unwrap_err();
        response.await.unwrap();
        assert!(
            err.to_string()
                .contains("could not read complete keygraft log"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn keygraft_publish_accepts_a_large_witnessing_node_ack() {
        // A witnessing node answers with two ML-DSA-65 receipt envelopes in
        // the acknowledgment: the body is ~17 KiB, far over the old 8 KiB cap.
        let mut server = mockito::Server::new_async().await;
        let did = "did:key:zTestWitness";
        let large_receipt = format!(r#"{{"body":"{}"}}"#, "r".repeat(8 * 1024));
        let ack = format!(
            r#"{{"did":"{did}","receipts":[{},{}],"current_keys":["z{}"]}}"#,
            large_receipt,
            large_receipt,
            "k".repeat(2600)
        );
        assert!(
            ack.len() > 16 * 1024,
            "fixture must exercise the witnessing-node size class"
        );
        let post = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(ack)
            .expect(1)
            .create_async()
            .await;
        publish_keygraft_log(&server.url(), did, &["{}".to_owned()])
            .await
            .expect("a large witnessing-node acknowledgment still parses");
        post.assert_async().await;
    }

    #[tokio::test]
    async fn keygraft_publish_rejects_an_oversized_ack_explicitly() {
        let mut server = mockito::Server::new_async().await;
        let did = "did:key:zTestWitness";
        let ack = format!(r#"{{"did":"{did}","pad":"{}"}}"#, "p".repeat(80 * 1024));
        let post = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(ack)
            .expect(1)
            .create_async()
            .await;
        let err = publish_keygraft_log(&server.url(), did, &["{}".to_owned()])
            .await
            .expect_err("an acknowledgment past the 64 KiB cap is refused");
        assert!(
            format!("{err:#}").contains("exceeds"),
            "the failure names the size bound, not a JSON parse error: {err:#}"
        );
        post.assert_async().await;
    }

    #[tokio::test]
    async fn keygraft_publish_refuses_plaintext_remote_before_sending() {
        let _env = crate::identity::test_env::set_insecure_http(None);
        let err = publish_keygraft_log(
            "http://keygraft-publish.invalid",
            "did:key:zTest",
            &["{}".to_owned()],
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("plaintext http"),
            "expected the transport refusal, got: {err:#}"
        );
    }

    #[tokio::test]
    async fn keygraft_publish_attempts_plaintext_remote_only_with_opt_in() {
        let _env = crate::identity::test_env::set_insecure_http(Some("1"));
        // `.invalid` resolution fails quickly. Under a proxy the hop can fail
        // differently; either error proves the guard let the request leave.
        if let Err(err) = publish_keygraft_log(
            "http://keygraft-publish.invalid",
            "did:key:zTest",
            &["{}".to_owned()],
        )
        .await
        {
            assert!(
                !format!("{err:#}").contains("plaintext http"),
                "the opt-in should let the request attempt the hop, got: {err:#}"
            );
        }
    }

    #[tokio::test]
    async fn keygraft_revoke_does_not_require_the_next_key() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        let post = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(1)
            .create_async()
            .await;
        bind_keygraft_fixture(dir.path(), true);
        std::fs::remove_file(keygraft_store::next_path(dir.path())).unwrap();

        cmd_revoke(Some(dir.path().to_path_buf()), server.url())
            .await
            .unwrap();
        post.assert_async().await;
        let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        assert_eq!(current.envelopes.len(), 2);
        assert_eq!(current.published_records, 2);
    }

    #[tokio::test]
    async fn keygraft_bind_republishes_a_published_log_to_another_node() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        let post = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(1)
            .create_async()
            .await;
        bind_keygraft_fixture(dir.path(), true);

        cmd_bind(Some(dir.path().to_path_buf()), server.url(), None)
            .await
            .unwrap();
        post.assert_async().await;
    }

    #[tokio::test]
    async fn test_cmd_restore_invalid_pem_fails() {
        let dir = TempDir::new().unwrap();
        let bad_pem = dir.path().join("bad.pem");
        std::fs::write(&bad_pem, b"this is not a valid PEM file").unwrap();

        let err = cmd_restore(bad_pem, Some(dir.path().to_path_buf()), false).await;
        assert!(err.is_err());
        assert!(err.unwrap_err().to_string().contains("valid identity PEM"));
    }

    #[tokio::test]
    async fn test_cmd_restore_missing_file_fails() {
        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("does_not_exist.pem");

        let err = cmd_restore(missing, Some(dir.path().to_path_buf()), false).await;
        assert!(err.is_err());
        assert!(err.unwrap_err().to_string().contains("backup file"));
    }

    #[tokio::test]
    async fn test_cmd_restore_force_overwrites_on_confirm() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();

        cmd_new(Some(src_dir.path().to_path_buf()), false)
            .await
            .unwrap();
        cmd_new(Some(dst_dir.path().to_path_buf()), false)
            .await
            .unwrap();

        let backup = src_dir.path().join("identity.pem.bak");
        cmd_backup(Some(backup.clone()), Some(src_dir.path().to_path_buf()))
            .await
            .unwrap();

        // Simulate user typing "y" at the --force prompt
        let mut reader = std::io::Cursor::new(b"y\n");
        cmd_restore_with_reader(
            backup,
            Some(dst_dir.path().to_path_buf()),
            true,
            &mut reader,
        )
        .await
        .unwrap();

        let src_kp = load_keypair_from_dir(Some(src_dir.path())).unwrap();
        let dst_kp = load_keypair_from_dir(Some(dst_dir.path())).unwrap();
        assert_eq!(src_kp.did(), dst_kp.did());
    }

    #[tokio::test]
    async fn test_cmd_restore_force_aborts_on_n() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();

        cmd_new(Some(src_dir.path().to_path_buf()), false)
            .await
            .unwrap();
        cmd_new(Some(dst_dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let original_did = load_keypair_from_dir(Some(dst_dir.path())).unwrap().did();

        let backup = src_dir.path().join("identity.pem.bak");
        cmd_backup(Some(backup.clone()), Some(src_dir.path().to_path_buf()))
            .await
            .unwrap();

        // Simulate user typing "n" — should abort
        let mut reader = std::io::Cursor::new(b"n\n");
        cmd_restore_with_reader(
            backup,
            Some(dst_dir.path().to_path_buf()),
            true,
            &mut reader,
        )
        .await
        .unwrap();

        let dst_kp = load_keypair_from_dir(Some(dst_dir.path())).unwrap();
        assert_eq!(original_did, dst_kp.did());
    }

    #[tokio::test]
    async fn keygraft_bind_rotate_revoke_lifecycle_verifies() {
        use keygraft::crypto::aws_lc::AwsLcBackend;
        use keygraft::verify::{verify_log, VerifierConfig};

        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        let post = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(4)
            .create_async()
            .await;

        cmd_bind(Some(dir.path().to_path_buf()), server.url(), None)
            .await
            .unwrap();
        cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, false)
            .await
            .unwrap();
        cmd_revoke(Some(dir.path().to_path_buf()), server.url())
            .await
            .unwrap();
        post.assert_async().await;

        let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        assert_eq!(current.envelopes.len(), 3);
        assert_eq!(current.published_records, 3);
        assert!(!keygraft_store::pending_path(dir.path()).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [
                keygraft_store::current_path(dir.path()),
                keygraft_store::next_path(dir.path()),
            ] {
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }

        let bytes: Vec<Vec<u8>> = current
            .envelopes
            .iter()
            .map(|envelope| envelope.as_bytes().to_vec())
            .collect();
        let refs: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
        let output = verify_log(
            &refs,
            &[],
            None,
            1_800_000_000,
            &VerifierConfig::default(),
            &AwsLcBackend,
        )
        .unwrap();
        assert!(output.revoked());
        assert_eq!(output.current_keys().len(), 2);
    }

    #[test]
    fn recovery_key_creation_accepts_a_bare_relative_path() {
        let path = PathBuf::from(format!(
            "keygraft-recovery-test-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let did = Keypair::generate().did().to_string();
        let result = load_or_create_recovery_keys(&path, &did);
        let cleanup = std::fs::remove_file(&path);
        let recovery = result.unwrap();
        cleanup.unwrap();
        assert_eq!(recovery.did, did);
    }

    #[test]
    fn recovery_key_creation_reuses_the_existing_file_in_nested_directories() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("safe/offline/recovery.json");
        let did = Keypair::generate().did().to_string();
        let original = load_or_create_recovery_keys(&path, &did).unwrap();
        let contents = std::fs::read(&path).unwrap();

        let reused = load_or_create_recovery_keys(&path, &did).unwrap();
        assert_eq!(
            keygraft_store::recovery_commitment(&original).unwrap(),
            keygraft_store::recovery_commitment(&reused).unwrap()
        );
        assert!(std::fs::read(&path).unwrap() == contents);
    }

    #[tokio::test]
    async fn keygraft_bind_and_rotate_reject_recovery_paths_that_alias_state() {
        let dir = TempDir::new().unwrap();
        let identity_dir = Some(dir.path().to_path_buf());
        cmd_new(identity_dir.clone(), false).await.unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        let publish = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .create_async()
            .await;
        let next_path = dir.path().join("offline/../keygraft-next.json");
        let err = cmd_bind(identity_dir.clone(), server.url(), Some(next_path))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("must not alias"));
        assert!(!keygraft_store::next_path(dir.path()).exists());
        cmd_bind(identity_dir.clone(), server.url(), None)
            .await
            .unwrap();

        #[cfg(unix)]
        let pending_alias = {
            let alias = dir.path().join("alias");
            std::os::unix::fs::symlink(dir.path(), &alias).unwrap();
            keygraft_store::pending_path(&alias)
        };
        #[cfg(not(unix))]
        let pending_alias = keygraft_store::pending_path(dir.path());
        let err = cmd_rotate(identity_dir, server.url(), Some(pending_alias), false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("must not alias"));
        assert!(!keygraft_store::pending_path(dir.path()).exists());
        publish.assert_async().await;
    }

    #[tokio::test]
    async fn keygraft_rotate_with_recovery_keys_replaces_the_commitment() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        let publish = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(4)
            .create_async()
            .await;
        let recovery_path = dir.path().join("offline").join("recovery.json");

        cmd_bind(Some(dir.path().to_path_buf()), server.url(), None)
            .await
            .unwrap();
        cmd_rotate(
            Some(dir.path().to_path_buf()),
            server.url(),
            Some(recovery_path.clone()),
            false,
        )
        .await
        .unwrap();
        cmd_bind(
            Some(dir.path().to_path_buf()),
            server.url(),
            Some(recovery_path.clone()),
        )
        .await
        .unwrap();
        publish.assert_async().await;

        assert!(recovery_path.exists());
        let recovery = keygraft_store::load_recovery_file(&recovery_path).unwrap();
        let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        let binding = keygraft::record::Envelope::parse(current.envelopes[0].as_bytes()).unwrap();
        let rotation = keygraft::record::Envelope::parse(current.envelopes[1].as_bytes()).unwrap();
        assert_eq!(binding.body.version, 0);
        assert_eq!(binding.body.recovery, None);
        assert_eq!(rotation.body.version, 1);
        assert_eq!(
            rotation.body.recovery.as_deref(),
            Some(
                keygraft_store::recovery_commitment(&recovery)
                    .unwrap()
                    .as_str()
            )
        );
    }

    #[tokio::test]
    async fn keygraft_recovery_lifecycle_rotates_to_recovery_keys_and_signs_write() {
        use keygraft::crypto::aws_lc::AwsLcBackend;
        use keygraft::verify::{verify_log, VerifierConfig};

        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let mut server = mockito::Server::new_async().await;
        let kp = load_keypair_from_dir(Some(dir.path())).unwrap();
        let did = kp.did().to_string();
        let publish = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(2)
            .create_async()
            .await;
        let write = server
            .mock("POST", "/write")
            .match_header(
                "signature-input",
                mockito::Matcher::Regex(r#"alg="ml-dsa-65""#.to_string()),
            )
            .with_status(200)
            .expect(1)
            .create_async()
            .await;
        let recovery_dir = dir.path().join("offline");
        std::fs::create_dir(&recovery_dir).unwrap();
        let recovery_path = recovery_dir.join("keygraft-recovery.json");

        cmd_bind(
            Some(dir.path().to_path_buf()),
            server.url(),
            Some(recovery_path.clone()),
        )
        .await
        .unwrap();
        assert!(recovery_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&recovery_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }

        let recovery = keygraft_store::load_recovery_file(&recovery_path).unwrap();
        let recovery_keys = recovery.keys.public_key_strings().unwrap();
        let bound = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        let original_keys = bound.keys.public_key_strings().unwrap();
        assert_ne!(original_keys, recovery_keys);
        let binding = keygraft::record::Envelope::parse(bound.envelopes[0].as_bytes()).unwrap();
        assert_eq!(binding.body.version, 1);
        assert_eq!(
            binding.body.recovery.as_deref(),
            Some(
                keygraft_store::recovery_commitment(&recovery)
                    .unwrap()
                    .as_str()
            )
        );

        let published = keygraft_store::load_current(dir.path())
            .unwrap()
            .unwrap()
            .envelopes;
        let fetch = mock_keygraft_fetch(&mut server, &did, &published).await;
        cmd_recover(
            recovery_path.clone(),
            Some(dir.path().to_path_buf()),
            server.url(),
        )
        .await
        .unwrap();
        publish.assert_async().await;
        fetch.assert_async().await;

        let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        assert_eq!(current.envelopes.len(), 2);
        assert_eq!(current.published_records, 2);
        assert!(!keygraft_store::pending_path(dir.path()).exists());
        assert_eq!(current.keys.public_key_strings().unwrap(), recovery_keys);
        let recovery_record =
            keygraft::record::Envelope::parse(current.envelopes[1].as_bytes()).unwrap();
        assert_eq!(
            recovery_record.body.record_type,
            keygraft::crypto::SignatureType::Recovery
        );
        assert_eq!(recovery_record.body.version, 1);
        assert_eq!(recovery_record.body.keys, recovery_keys);
        let next = keygraft_store::load_next(dir.path()).unwrap().unwrap();
        assert_eq!(
            recovery_record.body.next.as_deref(),
            Some(keygraft_store::next_commitment(&next).unwrap().as_str())
        );

        let bytes: Vec<Vec<u8>> = current
            .envelopes
            .iter()
            .map(|envelope| envelope.as_bytes().to_vec())
            .collect();
        let refs: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
        let output = verify_log(
            &refs,
            &[],
            None,
            1_800_000_000,
            &VerifierConfig::default(),
            &AwsLcBackend,
        )
        .unwrap();
        assert_eq!(
            output
                .current_keys()
                .iter()
                .map(|key| key.multibase().to_owned())
                .collect::<Vec<_>>(),
            recovery_keys
        );

        let client = crate::http::NodeClient::new(server.url(), Some(kp));
        let response = client.post("/write", b"{}").await.unwrap();
        assert_eq!(response.status(), 200);
        write.assert_async().await;
    }

    #[tokio::test]
    async fn keygraft_rotate_rejects_reusing_the_binding_recovery_commitment() {
        let dir = TempDir::new().unwrap();
        let identity_dir = Some(dir.path().to_path_buf());
        cmd_new(identity_dir.clone(), false).await.unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        let publish = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(2)
            .create_async()
            .await;
        let recovery_path = dir.path().join("keygraft-recovery.json");
        cmd_bind(
            identity_dir.clone(),
            server.url(),
            Some(recovery_path.clone()),
        )
        .await
        .unwrap();
        let binding = keygraft_store::load_current(dir.path()).unwrap().unwrap();

        let err = cmd_rotate(identity_dir, server.url(), Some(recovery_path), false)
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "recovery keys have already been published; use a fresh recovery key file"
        );
        let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        assert_eq!(current.envelopes, binding.envelopes);
        assert!(!keygraft_store::pending_path(dir.path()).exists());
        publish.assert_async().await;
    }

    #[tokio::test]
    async fn keygraft_rotate_rejects_recovery_keys_that_were_already_published() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        let publish = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(2)
            .create_async()
            .await;
        let recovery_path = dir.path().join("keygraft-recovery.json");
        cmd_bind(
            Some(dir.path().to_path_buf()),
            server.url(),
            Some(recovery_path.clone()),
        )
        .await
        .unwrap();
        let published = keygraft_store::load_current(dir.path())
            .unwrap()
            .unwrap()
            .envelopes;
        mock_keygraft_fetch(&mut server, &did, &published).await;
        cmd_recover(
            recovery_path.clone(),
            Some(dir.path().to_path_buf()),
            server.url(),
        )
        .await
        .unwrap();
        publish.assert_async().await;

        let err = cmd_rotate(
            Some(dir.path().to_path_buf()),
            server.url(),
            Some(recovery_path),
            false,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("recovery keys have already been published"),
            "{err:#}"
        );
        let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        assert_eq!(current.envelopes.len(), 2);
        assert!(!keygraft_store::pending_path(dir.path()).exists());
    }

    #[tokio::test]
    async fn keygraft_rotate_preserves_the_recovery_commitment() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        let publish = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(3)
            .create_async()
            .await;
        let recovery_path = dir.path().join("keygraft-recovery.json");

        cmd_bind(
            Some(dir.path().to_path_buf()),
            server.url(),
            Some(recovery_path),
        )
        .await
        .unwrap();
        cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, false)
            .await
            .unwrap();
        publish.assert_async().await;

        let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        let binding = keygraft::record::Envelope::parse(current.envelopes[0].as_bytes()).unwrap();
        let rotation = keygraft::record::Envelope::parse(current.envelopes[1].as_bytes()).unwrap();
        assert_eq!(rotation.body.version, 1);
        assert_eq!(rotation.body.recovery, binding.body.recovery);
    }

    #[tokio::test]
    async fn keygraft_recover_rejects_keys_that_do_not_match_the_commitment() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        let publish = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(1)
            .create_async()
            .await;
        let recovery_path = dir.path().join("keygraft-recovery.json");
        cmd_bind(
            Some(dir.path().to_path_buf()),
            server.url(),
            Some(recovery_path),
        )
        .await
        .unwrap();
        publish.assert_async().await;

        let published = keygraft_store::load_current(dir.path())
            .unwrap()
            .unwrap()
            .envelopes;
        mock_keygraft_fetch(&mut server, &did, &published).await;
        let wrong_path = dir.path().join("wrong-recovery.json");
        let wrong = keygraft_store::RecoveryKeygraft::new(
            did,
            keygraft_store::KeyMaterial::generate().unwrap(),
        );
        keygraft_store::store_new_recovery_file(&wrong_path, &wrong).unwrap();
        let err = cmd_recover(wrong_path, Some(dir.path().to_path_buf()), server.url())
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("does not match the latest recovery commitment"),
            "{err:#}"
        );

        let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        assert_eq!(current.envelopes.len(), 1);
        assert!(!keygraft_store::pending_path(dir.path()).exists());
    }

    #[tokio::test]
    async fn keygraft_recover_works_without_local_identity_or_state() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        let publish = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(3)
            .create_async()
            .await;
        let offline = TempDir::new().unwrap();
        let recovery_path = offline.path().join("keygraft-recovery.json");
        cmd_bind(
            Some(dir.path().to_path_buf()),
            server.url(),
            Some(recovery_path.clone()),
        )
        .await
        .unwrap();

        let envelopes = keygraft_store::load_current(dir.path())
            .unwrap()
            .unwrap()
            .envelopes;
        let fetch = mock_keygraft_fetch(&mut server, &did, &envelopes).await;

        // The disaster case recovery exists for: a fresh directory holding
        // neither identity.pem nor the keygraft store.
        let fresh = TempDir::new().unwrap();
        cmd_recover(
            recovery_path.clone(),
            Some(fresh.path().to_path_buf()),
            server.url(),
        )
        .await
        .unwrap();
        fetch.assert_async().await;

        let recovery = keygraft_store::load_recovery_file(&recovery_path).unwrap();
        let current = keygraft_store::load_current(fresh.path()).unwrap().unwrap();
        assert_eq!(current.envelopes.len(), 2);
        assert_eq!(current.published_records, 2);
        assert_eq!(current.did, did);
        assert_eq!(
            current.keys.public_key_strings().unwrap(),
            recovery.keys.public_key_strings().unwrap()
        );
        let record = keygraft::record::Envelope::parse(current.envelopes[1].as_bytes()).unwrap();
        assert_eq!(
            record.body.record_type,
            keygraft::crypto::SignatureType::Recovery
        );
        assert!(keygraft_store::load_next(fresh.path()).unwrap().is_some());
        assert!(!keygraft_store::pending_path(fresh.path()).exists());
        assert!(!fresh.path().join("identity.pem").exists());
        cmd_revoke(Some(fresh.path().to_path_buf()), server.url())
            .await
            .unwrap();
        publish.assert_async().await;
        let revoked = keygraft_store::load_current(fresh.path()).unwrap().unwrap();
        assert_eq!(revoked.envelopes.len(), 3);
        assert_eq!(revoked.published_records, 3);
        assert_eq!(
            keygraft_store::last_envelope(&revoked.envelopes)
                .unwrap()
                .body
                .record_type,
            keygraft::crypto::SignatureType::Revocation
        );
    }

    #[tokio::test]
    async fn keygraft_recover_rejects_a_recovery_file_for_the_wrong_identity() {
        // identity.pem is present and names a different DID than the recovery
        // file: the file is not this identity's, and the mismatch must stop
        // the recovery rather than silently adopting the recovery file's DID.
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let server = mockito::Server::new_async().await;
        let other = Keypair::generate().did().to_string();
        let offline = TempDir::new().unwrap();
        let recovery_path = offline.path().join("keygraft-recovery.json");
        let recovery = keygraft_store::RecoveryKeygraft::new(
            other,
            keygraft_store::KeyMaterial::generate().unwrap(),
        );
        keygraft_store::store_new_recovery_file(&recovery_path, &recovery).unwrap();

        let err = cmd_recover(recovery_path, Some(dir.path().to_path_buf()), server.url())
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("belongs to a different DID"),
            "{err:#}"
        );
        assert!(!keygraft_store::pending_path(dir.path()).exists());
    }

    #[tokio::test]
    async fn keygraft_recover_bails_on_a_revoked_identity() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(2)
            .create_async()
            .await;
        let offline = TempDir::new().unwrap();
        let recovery_path = offline.path().join("keygraft-recovery.json");
        cmd_bind(
            Some(dir.path().to_path_buf()),
            server.url(),
            Some(recovery_path.clone()),
        )
        .await
        .unwrap();
        cmd_revoke(Some(dir.path().to_path_buf()), server.url())
            .await
            .unwrap();

        let envelopes = keygraft_store::load_current(dir.path())
            .unwrap()
            .unwrap()
            .envelopes;
        mock_keygraft_fetch(&mut server, &did, &envelopes).await;
        let err = cmd_recover(recovery_path, Some(dir.path().to_path_buf()), server.url())
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("revoked"), "{err:#}");
        assert!(!keygraft_store::pending_path(dir.path()).exists());
    }

    #[tokio::test]
    async fn keygraft_recover_keeps_a_verified_local_extension_without_operational_keys() {
        let dir = TempDir::new().unwrap();
        let identity_dir = Some(dir.path().to_path_buf());
        cmd_new(identity_dir.clone(), false).await.unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        let publish = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(4)
            .create_async()
            .await;
        let recovery_path = dir.path().join("recovery.json");
        cmd_bind(
            identity_dir.clone(),
            server.url(),
            Some(recovery_path.clone()),
        )
        .await
        .unwrap();
        cmd_rotate(identity_dir.clone(), server.url(), None, false)
            .await
            .unwrap();
        let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        let path = keygraft_store::current_path(dir.path());
        let mut cached: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        cached.as_object_mut().unwrap().remove("keys");
        fs::write(path, cached.to_string()).unwrap();
        let respelled_binding = format!(" {}\n", current.envelopes[0]);
        let fetch = mock_keygraft_fetch(&mut server, &did, &[respelled_binding]).await;

        cmd_recover(recovery_path, identity_dir, server.url())
            .await
            .unwrap();
        publish.assert_async().await;
        fetch.assert_async().await;
        let recovered = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        assert_eq!(recovered.envelopes.len(), 3);
        assert!(recovered.envelopes.starts_with(&current.envelopes));
        verify_chain(&recovered.envelopes).unwrap();
    }

    #[tokio::test]
    async fn keygraft_recover_refuses_an_invalid_longer_local_chain() {
        let dir = TempDir::new().unwrap();
        let identity_dir = Some(dir.path().to_path_buf());
        cmd_new(identity_dir.clone(), false).await.unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        let publish = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(3)
            .create_async()
            .await;
        let recovery_path = dir.path().join("keygraft-recovery.json");
        cmd_bind(
            identity_dir.clone(),
            server.url(),
            Some(recovery_path.clone()),
        )
        .await
        .unwrap();
        cmd_rotate(identity_dir.clone(), server.url(), None, false)
            .await
            .unwrap();

        let mut current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        verify_chain(&current.envelopes).unwrap();
        let mut rotation: serde_json::Value = serde_json::from_str(&current.envelopes[1]).unwrap();
        let mut sig = rotation["sigs"][0]["sig"].as_str().unwrap().to_owned();
        sig.replace_range(..1, if sig.starts_with('A') { "B" } else { "A" });
        rotation["sigs"][0]["sig"] = sig.into();
        current.envelopes[1] = rotation.to_string();
        keygraft_store::store_current(dir.path(), &current).unwrap();
        assert!(verify_chain(&current.envelopes).is_err());
        let fetch = mock_keygraft_fetch(&mut server, &did, &current.envelopes[..1]).await;

        let err = cmd_recover(recovery_path, identity_dir, server.url())
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("longer local keygraft log failed verification"),
            "{err:#}"
        );
        publish.assert_async().await;
        fetch.assert_async().await;
        assert!(!keygraft_store::pending_path(dir.path()).exists());
    }

    #[tokio::test]
    async fn keygraft_recover_and_abandon_refuse_plaintext_remote_log_fetches() {
        let dir = TempDir::new().unwrap();
        let (_server, did, _base) = deadlocked_rotation_fixture(dir.path()).await;
        let pending = keygraft_store::load_pending(dir.path()).unwrap().unwrap();
        let offline = TempDir::new().unwrap();
        let recovery_path = offline.path().join("keygraft-recovery.json");
        load_or_create_recovery_keys(&recovery_path, &did).unwrap();

        let _env = test_env::set_insecure_http(None);
        let remote = "http://keygraft-fetch.invalid";
        let err = abandon_pending_rotation(remote, &pending)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("plaintext http"), "{err:#}");
        let err = cmd_recover(
            recovery_path,
            Some(offline.path().to_path_buf()),
            remote.to_owned(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("plaintext http"), "{err:#}");
    }

    #[tokio::test]
    async fn keygraft_rotate_without_recovery_keys_stays_version_zero() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(3)
            .create_async()
            .await;

        cmd_bind(Some(dir.path().to_path_buf()), server.url(), None)
            .await
            .unwrap();
        cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, false)
            .await
            .unwrap();

        let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        assert_eq!(current.envelopes.len(), 2);
        let binding = keygraft::record::Envelope::parse(current.envelopes[0].as_bytes()).unwrap();
        let rotation = keygraft::record::Envelope::parse(current.envelopes[1].as_bytes()).unwrap();
        assert_eq!(binding.body.version, 0);
        // A chain that never committed recovery keys must stay on version 0:
        // writing version 1 records into it would break keygraft 0.1 verifiers
        // for no gain.
        assert_eq!(rotation.body.version, 0);
        assert!(rotation.body.recovery.is_none());
    }

    #[tokio::test]
    async fn keygraft_recover_keeps_pending_state_when_publish_fails() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(1)
            .create_async()
            .await;
        let offline = TempDir::new().unwrap();
        let recovery_path = offline.path().join("keygraft-recovery.json");
        cmd_bind(
            Some(dir.path().to_path_buf()),
            server.url(),
            Some(recovery_path.clone()),
        )
        .await
        .unwrap();

        let envelopes = keygraft_store::load_current(dir.path())
            .unwrap()
            .unwrap()
            .envelopes;
        mock_keygraft_fetch(&mut server, &did, &envelopes).await;
        // The satisfied 200 mock above has no missing hits, so mockito prefers
        // this unmet one for the recovery's publish.
        server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(500)
            .with_body(r#"{"message":"database unavailable"}"#)
            .expect(1)
            .create_async()
            .await;

        let fresh = TempDir::new().unwrap();
        let err = cmd_recover(
            recovery_path.clone(),
            Some(fresh.path().to_path_buf()),
            server.url(),
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("node rejected keygraft identity log"),
            "{err:#}"
        );
        // The signed recovery record survives locally as a pending rotation,
        // and no half-written current file was left behind.
        assert!(keygraft_store::pending_path(fresh.path()).exists());
        assert!(keygraft_store::load_current(fresh.path())
            .unwrap()
            .is_none());

        // `rotate` finishes the pending recovery once the node is healthy.
        server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(1)
            .create_async()
            .await;
        cmd_rotate(Some(fresh.path().to_path_buf()), server.url(), None, false)
            .await
            .unwrap();
        let current = keygraft_store::load_current(fresh.path()).unwrap().unwrap();
        assert_eq!(current.envelopes.len(), 2);
        assert_eq!(current.published_records, 2);
        assert!(!keygraft_store::pending_path(fresh.path()).exists());
    }

    /// Bind, then rotate against a node that durably rejects the rotation's
    /// publish, leaving a pending rotation behind. Returns the server, the
    /// base chain as the node committed it, and the recovery-less fixture dir.
    async fn deadlocked_rotation_fixture(
        dir: &Path,
    ) -> (mockito::ServerGuard, String, Vec<String>) {
        cmd_new(Some(dir.to_path_buf()), false).await.unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir)).unwrap().did().to_string();
        server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(2)
            .create_async()
            .await;
        cmd_bind(Some(dir.to_path_buf()), server.url(), None)
            .await
            .unwrap();
        let base = keygraft_store::load_current(dir)
            .unwrap()
            .unwrap()
            .envelopes;

        // The satisfied 200 mock has no missing hits, so mockito prefers this
        // unmet rejection for the rotation's finalize publish.
        server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(400)
            .with_body(r#"{"error_code":"KG_FORK","message":"conflicting record"}"#)
            .expect(1)
            .create_async()
            .await;
        let err = cmd_rotate(Some(dir.to_path_buf()), server.url(), None, false)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("node rejected keygraft identity log"),
            "{err:#}"
        );
        assert!(keygraft_store::pending_path(dir).exists());
        (server, did, base)
    }

    #[tokio::test]
    async fn keygraft_rotate_creates_and_locks_a_missing_identity_directory() {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("identity");

        let err = cmd_rotate(Some(dir.clone()), "http://127.0.0.1".into(), None, false)
            .await
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("no identity found and no keygraft binding exists"));
        assert!(dir.join(KEYGRAFT_LOCK_FILE).is_file());
    }

    #[tokio::test]
    async fn keygraft_rotate_abandon_discards_an_uncommitted_pending_rotation() {
        let dir = TempDir::new().unwrap();
        let (mut server, did, base) = deadlocked_rotation_fixture(dir.path()).await;
        let respelled_base: Vec<_> = base
            .iter()
            .map(|envelope| format!(" {envelope}\n"))
            .collect();
        mock_keygraft_fetch(&mut server, &did, &respelled_base).await;

        cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, true)
            .await
            .unwrap();
        assert!(!keygraft_store::pending_path(dir.path()).exists());
        // The pre-rotation state is untouched, so a fresh rotation can be
        // signed from it.
        let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        assert_eq!(current.envelopes.len(), 1);
    }

    #[tokio::test]
    async fn keygraft_rotate_abandon_refuses_an_empty_pending_journal() {
        let dir = TempDir::new().unwrap();
        let (mut server, did, base) = deadlocked_rotation_fixture(dir.path()).await;
        let path = keygraft_store::pending_path(dir.path());
        let mut pending: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        pending["current"]["envelopes"] = serde_json::json!([]);
        fs::write(&path, pending.to_string()).unwrap();
        let fetch = server
            .mock(
                "GET",
                format!(
                    "/api/v1/identity/{}/keygraft",
                    crate::http::path_segment(&did).unwrap()
                )
                .as_str(),
            )
            .with_status(200)
            .with_body(serde_json::to_string(&base).unwrap())
            .expect(0)
            .create_async()
            .await;
        let err = cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, true)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("invalid keygraft pending journal"));
        fetch.assert_async().await;
        assert!(path.exists());
    }

    #[tokio::test]
    async fn keygraft_rotate_abandon_reports_a_missing_published_log() {
        let dir = TempDir::new().unwrap();
        let (mut server, did, _base) = deadlocked_rotation_fixture(dir.path()).await;
        let segment = crate::http::path_segment(&did).unwrap();
        let missing = server
            .mock(
                "GET",
                format!("/api/v1/identity/{segment}/keygraft").as_str(),
            )
            .with_status(404)
            .create_async()
            .await;
        let err = cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, true)
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("the node has no published keygraft log for {did}")
        );
        missing.assert_async().await;
        assert!(keygraft_store::pending_path(dir.path()).exists());
    }

    #[tokio::test]
    async fn keygraft_rotate_abandon_refuses_when_the_rotation_is_committed() {
        let dir = TempDir::new().unwrap();
        let (mut server, did, _base) = deadlocked_rotation_fixture(dir.path()).await;
        // The node's chain already carries the pending record: abandoning
        // would strand local state behind it and fork the identity on the next
        // rotation.
        let committed = keygraft_store::load_pending(dir.path())
            .unwrap()
            .unwrap()
            .current
            .envelopes;
        mock_keygraft_fetch(&mut server, &did, &committed).await;

        let err = cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, true)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("cannot be abandoned"),
            "{err:#}"
        );
        assert!(keygraft_store::pending_path(dir.path()).exists());
    }

    #[tokio::test]
    async fn keygraft_rotate_abandon_refuses_a_diverged_node_chain() {
        let dir = TempDir::new().unwrap();
        let (mut server, did, _base) = deadlocked_rotation_fixture(dir.path()).await;
        // A valid chain of the same length but different content: a rival
        // binding signed by the same root keys with a different next
        // commitment. Neither finish nor discard is safe against a forked
        // base, so the command must refuse rather than pick a side.
        let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        let rival_next = keygraft_store::NextKeygraft::new(
            did.clone(),
            keygraft_store::KeyMaterial::generate().unwrap(),
        );
        let rival = keygraft_store::sign_record_with_version(
            keygraft::crypto::SignatureType::Binding,
            &did,
            0,
            None,
            &current.keys,
            Some(&keygraft_store::next_commitment(&rival_next).unwrap()),
            None,
            0,
        )
        .unwrap();
        assert_ne!(rival, current.envelopes[0]);
        mock_keygraft_fetch(&mut server, &did, &[rival]).await;

        let err = cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, true)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("histories diverge"), "{err:#}");
        assert!(keygraft_store::pending_path(dir.path()).exists());
    }

    #[tokio::test]
    async fn keygraft_rotate_abandon_without_a_pending_rotation_is_an_error() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let server = mockito::Server::new_async().await;
        let err = cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, true)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("nothing to abandon"), "{err:#}");
    }

    #[tokio::test]
    async fn keygraft_recover_rejects_a_valid_chain_for_the_wrong_did() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(1)
            .create_async()
            .await;
        let offline = TempDir::new().unwrap();
        let recovery_path = offline.path().join("keygraft-recovery.json");
        cmd_bind(
            Some(dir.path().to_path_buf()),
            server.url(),
            Some(recovery_path.clone()),
        )
        .await
        .unwrap();

        // A hostile or misconfigured node serves a valid chain for a different
        // identity, with the victim's recovery commitment copied in so the
        // commitment check alone would pass. The DID check is what stops the
        // recovery record from being signed over the foreign chain.
        let recovery = keygraft_store::load_recovery_file(&recovery_path).unwrap();
        let foreign = Keypair::generate();
        let foreign_keys =
            keygraft_store::KeyMaterial::for_root_ed25519(&foreign.to_seed()[..]).unwrap();
        let foreign_next = keygraft_store::NextKeygraft::new(
            foreign.did().to_string(),
            keygraft_store::KeyMaterial::generate().unwrap(),
        );
        let foreign_binding = keygraft_store::sign_record_with_version(
            keygraft::crypto::SignatureType::Binding,
            &foreign.did().to_string(),
            0,
            None,
            &foreign_keys,
            Some(&keygraft_store::next_commitment(&foreign_next).unwrap()),
            Some(&keygraft_store::recovery_commitment(&recovery).unwrap()),
            1,
        )
        .unwrap();
        mock_keygraft_fetch(&mut server, &did, &[foreign_binding]).await;

        let fresh = TempDir::new().unwrap();
        let err = cmd_recover(
            recovery_path,
            Some(fresh.path().to_path_buf()),
            server.url(),
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("different DID"), "{err:#}");
        assert!(!keygraft_store::pending_path(fresh.path()).exists());
    }

    #[tokio::test]
    async fn keygraft_bind_reposts_an_unpublished_existing_binding() {
        let dir = TempDir::new().unwrap();
        cmd_new(Some(dir.path().to_path_buf()), false)
            .await
            .unwrap();
        let mut server = mockito::Server::new_async().await;
        let did = load_keypair_from_dir(Some(dir.path()))
            .unwrap()
            .did()
            .to_string();
        let post = server
            .mock("POST", "/api/v1/identity/keygraft")
            .with_status(200)
            .with_body(format!(r#"{{"did":"{did}"}}"#))
            .expect(2)
            .create_async()
            .await;

        cmd_bind(Some(dir.path().to_path_buf()), server.url(), None)
            .await
            .unwrap();
        let mut current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        current.published_records = 0;
        keygraft_store::store_current(dir.path(), &current).unwrap();
        cmd_bind(Some(dir.path().to_path_buf()), server.url(), None)
            .await
            .unwrap();
        post.assert_async().await;

        let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
        assert_eq!(current.envelopes.len(), 1);
        assert_eq!(current.published_records, 1);
    }

    /// anyhow's Display shows only the outermost context; the KG_* code and
    /// the anchoring explanation live down the chain.
    fn chain_text(err: &anyhow::Error) -> String {
        format!("{err:#}")
    }

    struct WitnessFixture {
        public: String,
        secret: Vec<u8>,
    }

    fn witness_fixture() -> WitnessFixture {
        use keygraft::crypto::CryptoBackend;
        let generated = keygraft::crypto::aws_lc::AwsLcBackend
            .generate_keypair(keygraft::registry::Algorithm::MlDsa65)
            .unwrap();
        let public = keygraft::keys::PublicKey::from_bytes(
            keygraft::registry::Algorithm::MlDsa65,
            generated.public_key,
        )
        .unwrap();
        WitnessFixture {
            public: public.multibase().to_owned(),
            secret: generated.secret_key,
        }
    }

    /// Sign a receipt exactly as the node's witness does, so the test wire
    /// format cannot drift from what a real node emits.
    fn sign_test_receipt(
        witness: &WitnessFixture,
        did: &str,
        seq: u64,
        id: &str,
        time: u64,
    ) -> String {
        use base64::Engine;
        use keygraft::crypto::CryptoBackend;
        let body = keygraft::record::build_receipt_body(did, seq, id, &witness.public, time);
        let msg = keygraft::crypto::signing_bytes(keygraft::crypto::SignatureType::Receipt, &body);
        let sig = keygraft::crypto::aws_lc::AwsLcBackend
            .sign(
                keygraft::registry::Algorithm::MlDsa65,
                &witness.secret,
                &msg,
            )
            .unwrap();
        let envelope = keygraft::record::build_envelope(
            &body,
            &[keygraft::record::SigEntry {
                key: witness.public.clone(),
                sig: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig),
            }],
        )
        .unwrap();
        String::from_utf8(envelope).unwrap()
    }

    struct LogFixture {
        did: String,
        envelopes: Vec<String>,
        /// The key set the latest record was signed with: after a rotation this
        /// is the current operational key set, which also signs revocations.
        current_keys: keygraft_store::KeyMaterial,
    }

    fn binding_log_fixture() -> LogFixture {
        let kp = Keypair::generate();
        let did = kp.did().to_string();
        let keys = keygraft_store::KeyMaterial::for_root_ed25519(&kp.to_seed()[..]).unwrap();
        let next = keygraft_store::NextKeygraft::new(
            did.clone(),
            keygraft_store::KeyMaterial::generate().unwrap(),
        );
        let commitment = keygraft_store::next_commitment(&next).unwrap();
        let binding = keygraft_store::sign_record(
            keygraft::crypto::SignatureType::Binding,
            &did,
            0,
            None,
            &keys,
            Some(&commitment),
        )
        .unwrap();
        LogFixture {
            did,
            envelopes: vec![binding],
            current_keys: next.keys,
        }
    }

    /// Extend the fixture by one rotation, mirroring cmd_rotate: the record is
    /// signed by the pre-committed next key set and commits to a replacement.
    fn rotate_log_fixture(fixture: &mut LogFixture) {
        let last = keygraft::record::Envelope::parse(fixture.envelopes.last().unwrap().as_bytes())
            .unwrap();
        let replacement = keygraft_store::NextKeygraft::new(
            fixture.did.clone(),
            keygraft_store::KeyMaterial::generate().unwrap(),
        );
        let replacement_commitment = keygraft_store::next_commitment(&replacement).unwrap();
        let rotation = keygraft_store::sign_record(
            keygraft::crypto::SignatureType::Rotation,
            &fixture.did,
            last.body.seq + 1,
            Some(last.record_id().as_str()),
            &fixture.current_keys,
            Some(&replacement_commitment),
        )
        .unwrap();
        fixture.envelopes.push(rotation);
        fixture.current_keys = replacement.keys;
    }

    fn revoke_log_fixture(fixture: &mut LogFixture) {
        let last = keygraft::record::Envelope::parse(fixture.envelopes.last().unwrap().as_bytes())
            .unwrap();
        let revocation = keygraft_store::sign_record(
            keygraft::crypto::SignatureType::Revocation,
            &fixture.did,
            last.body.seq + 1,
            Some(last.record_id().as_str()),
            &fixture.current_keys,
            None,
        )
        .unwrap();
        fixture.envelopes.push(revocation);
    }

    fn record_ids(fixture: &LogFixture) -> Vec<String> {
        fixture
            .envelopes
            .iter()
            .map(|envelope| {
                keygraft::record::Envelope::parse(envelope.as_bytes())
                    .unwrap()
                    .record_id()
                    .as_str()
                    .to_owned()
            })
            .collect()
    }

    fn witness_config(
        witnesses: Vec<String>,
        anchor_threshold: usize,
    ) -> keygraft::verify::VerifierConfig {
        keygraft::verify::VerifierConfig {
            classical_cutoff: None,
            trusted_witnesses: witnesses,
            anchor_threshold,
            max_record_version: 1,
        }
    }

    async fn mock_receipts_fetch(
        server: &mut mockito::ServerGuard,
        did: &str,
        receipts: &[String],
    ) -> mockito::Mock {
        server
            .mock(
                "GET",
                format!(
                    "/api/v1/identity/{}/keygraft/receipts",
                    crate::http::path_segment(did).unwrap()
                )
                .as_str(),
            )
            .with_status(200)
            .with_body(serde_json::to_string(receipts).unwrap())
            .match_query(mockito::Matcher::Any)
            .create_async()
            .await
    }

    #[test]
    fn witness_key_canonicalization_dedupes_and_rejects_garbage() {
        let one = witness_fixture();
        let two = witness_fixture();
        let entries = vec![
            one.public.clone(),
            one.public.clone(),
            format!("  {}  ", two.public),
        ];
        let witnesses = canonicalize_trusted_witnesses(&entries).unwrap();
        assert_eq!(witnesses, vec![one.public.clone(), two.public.clone()]);

        for blank in [String::new(), "   ".to_owned()] {
            let err = canonicalize_trusted_witnesses(&[one.public.clone(), blank]).unwrap_err();
            assert!(
                chain_text(&err).contains("blank trusted witness"),
                "unexpected error: {err}"
            );
        }

        let err = canonicalize_trusted_witnesses(&["not-a-key".to_owned()]).unwrap_err();
        assert!(
            chain_text(&err).contains("does not parse"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn verify_with_receipts_anchors_a_bound_log() {
        let fixture = binding_log_fixture();
        let witness = witness_fixture();
        let ids = record_ids(&fixture);
        let receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
        let config = witness_config(vec![witness.public.clone()], 1);
        let output = verify_chain_with_receipts(&fixture.envelopes, &[receipt], &config).unwrap();
        assert!(output.anchored());
        assert!(!output.revoked());
    }

    #[test]
    fn verify_with_receipts_requires_both_binding_and_latest_on_rotated_logs() {
        let mut fixture = binding_log_fixture();
        rotate_log_fixture(&mut fixture);
        let witness = witness_fixture();
        let ids = record_ids(&fixture);
        let config = witness_config(vec![witness.public.clone()], 1);

        for (covered, missing_seq) in [(&ids[0], 1u64), (&ids[1], 0u64)] {
            let receipt = sign_test_receipt(
                &witness,
                &fixture.did,
                missing_seq ^ 1,
                covered,
                1_700_000_000,
            );
            let err =
                verify_chain_with_receipts(&fixture.envelopes, &[receipt], &config).unwrap_err();
            assert!(
                chain_text(&err).contains("KG_NOT_ANCHORED"),
                "receipt only on one record must not anchor: {err}"
            );
        }

        let binding_receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
        let latest_receipt = sign_test_receipt(&witness, &fixture.did, 1, &ids[1], 1_700_000_000);
        let output = verify_chain_with_receipts(
            &fixture.envelopes,
            &[binding_receipt, latest_receipt],
            &config,
        )
        .unwrap();
        assert!(output.anchored());
    }

    #[test]
    fn verify_with_receipts_rejects_missing_or_untrusted_receipts() {
        let fixture = binding_log_fixture();
        let witness = witness_fixture();
        let untrusted = witness_fixture();
        let ids = record_ids(&fixture);
        let config = witness_config(vec![witness.public.clone()], 1);

        let err = verify_chain_with_receipts(&fixture.envelopes, &[], &config).unwrap_err();
        assert!(
            chain_text(&err).contains("KG_NOT_ANCHORED"),
            "no receipts must not anchor: {err}"
        );
        assert!(
            chain_text(&err).contains("distinct trusted witnesses"),
            "the anchoring explanation must survive: {err}"
        );

        let forgery = sign_test_receipt(&untrusted, &fixture.did, 0, &ids[0], 1_700_000_000);
        let err = verify_chain_with_receipts(&fixture.envelopes, &[forgery], &config).unwrap_err();
        assert!(
            chain_text(&err).contains("KG_NOT_ANCHORED"),
            "a receipt from an untrusted witness must not anchor: {err}"
        );
    }

    #[test]
    fn verify_with_receipts_counts_distinct_witnesses_for_higher_thresholds() {
        let fixture = binding_log_fixture();
        let one = witness_fixture();
        let two = witness_fixture();
        let ids = record_ids(&fixture);
        let config = witness_config(vec![one.public.clone(), two.public.clone()], 2);

        // Both receipts from the same witness can never meet a threshold of 2.
        let first = sign_test_receipt(&one, &fixture.did, 0, &ids[0], 1_700_000_000);
        let second = sign_test_receipt(&one, &fixture.did, 0, &ids[0], 1_700_000_001);
        let err =
            verify_chain_with_receipts(&fixture.envelopes, &[first, second], &config).unwrap_err();
        assert!(
            chain_text(&err).contains("KG_NOT_ANCHORED"),
            "one witness twice must not satisfy threshold 2: {err}"
        );

        let first = sign_test_receipt(&one, &fixture.did, 0, &ids[0], 1_700_000_000);
        let second = sign_test_receipt(&two, &fixture.did, 0, &ids[0], 1_700_000_001);
        let output =
            verify_chain_with_receipts(&fixture.envelopes, &[first, second], &config).unwrap();
        assert!(output.anchored());
    }

    #[test]
    fn verify_with_receipts_accepts_a_revoked_log_as_revoked() {
        let mut fixture = binding_log_fixture();
        revoke_log_fixture(&mut fixture);
        let witness = witness_fixture();
        let ids = record_ids(&fixture);
        let config = witness_config(vec![witness.public.clone()], 1);
        let binding_receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
        let latest_seq = fixture.envelopes.len() as u64 - 1;
        let latest_receipt = sign_test_receipt(
            &witness,
            &fixture.did,
            latest_seq,
            ids.last().unwrap(),
            1_700_000_001,
        );
        let output = verify_chain_with_receipts(
            &fixture.envelopes,
            &[binding_receipt, latest_receipt],
            &config,
        )
        .unwrap();
        assert!(output.revoked());
        assert!(output.anchored());
    }

    #[tokio::test]
    async fn witness_key_command_fetches_and_validates_the_node_key() {
        let witness = witness_fixture();
        let mut server = mockito::Server::new_async().await;
        let discovery = server
            .mock("GET", "/api/v1/identity/keygraft/witness")
            .with_status(200)
            .with_body(format!(r#"{{"witness":"{}"}}"#, witness.public))
            .create_async()
            .await;
        cmd_witness_key(server.url()).await.unwrap();
        discovery.assert_async().await;

        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", "/api/v1/identity/keygraft/witness")
            .with_status(404)
            .with_body(r#"{"error":"witness_disabled"}"#)
            .create_async()
            .await;
        let err = cmd_witness_key(server.url()).await.unwrap_err();
        assert!(
            chain_text(&err).contains("does not have a keygraft witness key"),
            "unexpected error: {err}"
        );

        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", "/api/v1/identity/keygraft/witness")
            .with_status(200)
            .with_body(r#"{"witness":"garbage"}"#)
            .create_async()
            .await;
        let err = cmd_witness_key(server.url()).await.unwrap_err();
        assert!(
            chain_text(&err).contains("does not parse"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn witness_key_fetch_rejects_an_oversized_response() {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", "/api/v1/identity/keygraft/witness")
            .with_status(200)
            .with_body(format!(
                r#"{{"witness":"{}"}}"#,
                "z".repeat(MAX_WITNESS_KEY_RESPONSE_BYTES + 1)
            ))
            .create_async()
            .await;
        let err = fetch_keygraft_witness_key(&server.url()).await.unwrap_err();
        assert!(
            chain_text(&err).contains("exceeds") || chain_text(&err).contains("larger"),
            "oversized witness key responses must fail explicitly: {err}"
        );
    }

    #[tokio::test]
    async fn receipts_fetch_treats_not_found_as_empty_and_caps_the_response() {
        let fixture = binding_log_fixture();
        let witness = witness_fixture();
        let ids = record_ids(&fixture);
        let receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);

        let mut server = mockito::Server::new_async().await;
        let mock =
            mock_receipts_fetch(&mut server, &fixture.did, std::slice::from_ref(&receipt)).await;
        let receipts = fetch_keygraft_receipts(&server.url(), &fixture.did, &[0])
            .await
            .unwrap();
        assert_eq!(receipts, vec![receipt]);
        mock.assert_async().await;

        let mut server = mockito::Server::new_async().await;
        server
            .mock(
                "GET",
                format!(
                    "/api/v1/identity/{}/keygraft/receipts",
                    crate::http::path_segment(&fixture.did).unwrap()
                )
                .as_str(),
            )
            .with_status(404)
            .match_query(mockito::Matcher::Any)
            .create_async()
            .await;
        let receipts = fetch_keygraft_receipts(&server.url(), &fixture.did, &[0])
            .await
            .unwrap();
        assert!(receipts.is_empty(), "404 means no receipts, not an error");

        let mut server = mockito::Server::new_async().await;
        server
            .mock(
                "GET",
                format!(
                    "/api/v1/identity/{}/keygraft/receipts",
                    crate::http::path_segment(&fixture.did).unwrap()
                )
                .as_str(),
            )
            .with_status(200)
            .with_body(format!(
                r#"["{}"]"#,
                "z".repeat(MAX_RECEIPTS_RESPONSE_BYTES + 1)
            ))
            .match_query(mockito::Matcher::Any)
            .create_async()
            .await;
        let err = fetch_keygraft_receipts(&server.url(), &fixture.did, &[0])
            .await
            .unwrap_err();
        assert!(
            chain_text(&err).contains("exceeds") || chain_text(&err).contains("larger"),
            "an oversized receipts response must fail explicitly: {err}"
        );
    }

    #[tokio::test]
    async fn receipts_fetch_narrows_the_request_to_the_requested_seqs() {
        let fixture = binding_log_fixture();
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock(
                "GET",
                format!(
                    "/api/v1/identity/{}/keygraft/receipts",
                    crate::http::path_segment(&fixture.did).unwrap()
                )
                .as_str(),
            )
            .match_query(mockito::Matcher::UrlEncoded(
                "seq".to_owned(),
                "0,7".to_owned(),
            ))
            .with_status(200)
            .with_body("[]")
            .create_async()
            .await;
        let receipts = fetch_keygraft_receipts(&server.url(), &fixture.did, &[0, 7])
            .await
            .unwrap();
        assert!(receipts.is_empty());
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn cmd_verify_anchors_a_bound_log_end_to_end() {
        let fixture = binding_log_fixture();
        let witness = witness_fixture();
        let ids = record_ids(&fixture);
        let receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
        let mut server = mockito::Server::new_async().await;
        let log = mock_keygraft_fetch(&mut server, &fixture.did, &fixture.envelopes).await;
        let receipts =
            mock_receipts_fetch(&mut server, &fixture.did, std::slice::from_ref(&receipt)).await;
        cmd_verify(
            fixture.did.clone(),
            server.url(),
            vec![witness.public.clone()],
            None,
            false,
        )
        .await
        .unwrap();
        log.assert_async().await;
        receipts.assert_async().await;
    }

    #[tokio::test]
    async fn cmd_verify_json_output_reports_anchor_metadata() {
        let fixture = binding_log_fixture();
        let witness = witness_fixture();
        let ids = record_ids(&fixture);
        let receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
        let mut server = mockito::Server::new_async().await;
        mock_keygraft_fetch(&mut server, &fixture.did, &fixture.envelopes).await;
        mock_receipts_fetch(&mut server, &fixture.did, std::slice::from_ref(&receipt)).await;
        cmd_verify(
            fixture.did.clone(),
            server.url(),
            vec![witness.public.clone()],
            Some(1),
            true,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cmd_verify_sanitizes_hostile_log_fields_in_errors() {
        let fixture = binding_log_fixture();
        let mut server = mockito::Server::new_async().await;
        // A hostile node serves a log whose did carries a JSON-escaped
        // terminal control character. The mismatch error must never echo it
        // raw: sanitize_node_msg strips control characters before rendering.
        let hostile = fixture.envelopes[0].replace(
            &format!("\"did\":\"{}\"", fixture.did),
            "\"did\":\"did:key:z\\u001bEVIL\"",
        );
        assert_ne!(
            hostile, fixture.envelopes[0],
            "the did substitution must apply"
        );
        mock_keygraft_fetch(&mut server, &fixture.did, &[hostile]).await;
        let err = cmd_verify(fixture.did.clone(), server.url(), Vec::new(), None, false)
            .await
            .unwrap_err();
        let rendered = chain_text(&err);
        // The mismatch error path itself must be what fired: a parse failure
        // elsewhere would satisfy the escape assertion vacuously.
        assert!(
            rendered.contains("not the requested"),
            "expected the did-mismatch error path: {rendered}"
        );
        assert!(
            !rendered.contains('\u{1b}'),
            "no raw escape may reach the terminal: {rendered:?}"
        );
    }

    #[test]
    fn counted_receipts_excludes_receipts_the_verifier_would_skip() {
        let fixture = binding_log_fixture();
        let pinned = witness_fixture();
        let other = witness_fixture();
        let ids = record_ids(&fixture);
        let witnesses = vec![pinned.public.clone()];

        // Control: a genuine receipt from the pinned witness is listed.
        let valid = sign_test_receipt(&pinned, &fixture.did, 0, &ids[0], 1_700_000_000);
        // Attack: the body names the pinned witness, but the signature entry
        // is a different key, so the verifier skips it without counting it.
        use base64::Engine;
        use keygraft::crypto::CryptoBackend;
        let body = keygraft::record::build_receipt_body(
            &fixture.did,
            0,
            &ids[0],
            &pinned.public,
            1_700_000_000,
        );
        let msg = keygraft::crypto::signing_bytes(keygraft::crypto::SignatureType::Receipt, &body);
        let sig = keygraft::crypto::aws_lc::AwsLcBackend
            .sign(keygraft::registry::Algorithm::MlDsa65, &other.secret, &msg)
            .unwrap();
        let mismatched = String::from_utf8(
            keygraft::record::build_envelope(
                &body,
                &[keygraft::record::SigEntry {
                    key: other.public.clone(),
                    sig: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig),
                }],
            )
            .unwrap(),
        )
        .unwrap();
        // Attack: a correctly signed receipt for a different DID.
        let wrong_did =
            sign_test_receipt(&pinned, "did:key:zSomebodyElse", 0, &ids[0], 1_700_000_000);

        let matched = counted_receipts(
            &[valid, mismatched, wrong_did],
            &fixture.did,
            &witnesses,
            &ids[0],
            &ids[0],
        );
        assert_eq!(matched.len(), 1, "only the genuine receipt may be listed");
        assert_eq!(matched[0].2, pinned.public);
    }

    #[test]
    fn verify_report_json_pins_the_output_shape() {
        let matched = vec![(
            0u64,
            "uEiRecordId".to_owned(),
            "zWitnessKey".to_owned(),
            1_700_000_000u64,
        )];
        let keys = vec!["zKeyA".to_owned(), "zKeyB".to_owned()];
        let report = verify_report_json(&VerifyReport {
            did: "did:key:zTest",
            records: 2,
            latest_seq: 1,
            current_keys: &keys,
            revoked: false,
            anchored: true,
            anchor_threshold: 1,
            matched_receipts: &matched,
        });
        assert_eq!(report["did"], "did:key:zTest");
        assert_eq!(report["records"], 2);
        assert_eq!(report["latest_seq"], 1);
        assert_eq!(
            report["current_keys"],
            serde_json::json!(["zKeyA", "zKeyB"])
        );
        assert_eq!(report["revoked"], false);
        assert_eq!(report["anchored"], true);
        assert_eq!(report["anchor_threshold"], 1);
        assert_eq!(
            report["matched_receipts"],
            serde_json::json!([{
                "seq": 0,
                "id": "uEiRecordId",
                "witness": "zWitnessKey",
                "time": 1_700_000_000u64,
            }])
        );
        let empty = verify_report_json(&VerifyReport {
            did: "did:key:zTest",
            records: 1,
            latest_seq: 0,
            current_keys: &[],
            revoked: true,
            anchored: false,
            anchor_threshold: 0,
            matched_receipts: &[],
        });
        assert_eq!(empty["matched_receipts"], serde_json::json!([]));
        assert_eq!(empty["revoked"], true);
        assert_eq!(empty["anchored"], false);
    }

    #[tokio::test]
    async fn cmd_verify_never_contacts_the_nodes_witness_discovery_endpoint() {
        let fixture = binding_log_fixture();
        let witness = witness_fixture();
        let ids = record_ids(&fixture);
        let receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
        let mut server = mockito::Server::new_async().await;
        mock_keygraft_fetch(&mut server, &fixture.did, &fixture.envelopes).await;
        mock_receipts_fetch(&mut server, &fixture.did, std::slice::from_ref(&receipt)).await;
        // The whole point of pinning: trusting a key the receipt host serves
        // would anchor nothing, so verification must never even look. A single
        // hit fails this test.
        let discovery = server
            .mock("GET", "/api/v1/identity/keygraft/witness")
            .expect(0)
            .create_async()
            .await;
        cmd_verify(
            fixture.did.clone(),
            server.url(),
            vec![witness.public.clone()],
            None,
            false,
        )
        .await
        .unwrap();
        discovery.assert_async().await;
    }

    #[tokio::test]
    async fn cmd_verify_without_witnesses_never_fetches_receipts() {
        let fixture = binding_log_fixture();
        let mut server = mockito::Server::new_async().await;
        mock_keygraft_fetch(&mut server, &fixture.did, &fixture.envelopes).await;
        let receipts = server
            .mock(
                "GET",
                format!(
                    "/api/v1/identity/{}/keygraft/receipts",
                    crate::http::path_segment(&fixture.did).unwrap()
                )
                .as_str(),
            )
            .expect(0)
            .create_async()
            .await;
        cmd_verify(fixture.did.clone(), server.url(), Vec::new(), None, false)
            .await
            .unwrap();
        receipts.assert_async().await;
    }

    #[tokio::test]
    async fn cmd_verify_rejects_a_threshold_above_the_distinct_witness_count() {
        let fixture = binding_log_fixture();
        let witness = witness_fixture();
        let mut server = mockito::Server::new_async().await;
        let log = server
            .mock(
                "GET",
                format!(
                    "/api/v1/identity/{}/keygraft",
                    crate::http::path_segment(&fixture.did).unwrap()
                )
                .as_str(),
            )
            .expect(0)
            .create_async()
            .await;
        // The same key pinned twice is one witness; threshold 2 must fail
        // before any network traffic, or a single signer could pass as two.
        let err = cmd_verify(
            fixture.did.clone(),
            server.url(),
            vec![witness.public.clone(), witness.public.clone()],
            Some(2),
            false,
        )
        .await
        .unwrap_err();
        assert!(
            chain_text(&err).contains("exceeds"),
            "unexpected error: {err}"
        );
        log.assert_async().await;
    }

    #[tokio::test]
    async fn cmd_verify_fails_when_receipts_do_not_anchor() {
        let fixture = binding_log_fixture();
        let witness = witness_fixture();
        let mut server = mockito::Server::new_async().await;
        mock_keygraft_fetch(&mut server, &fixture.did, &fixture.envelopes).await;
        mock_receipts_fetch(&mut server, &fixture.did, &[]).await;
        let err = cmd_verify(
            fixture.did.clone(),
            server.url(),
            vec![witness.public.clone()],
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            chain_text(&err).contains("KG_NOT_ANCHORED"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn cmd_verify_rejects_a_substituted_log_for_a_different_did() {
        let fixture = binding_log_fixture();
        let mut server = mockito::Server::new_async().await;
        // A log for a different DID is well-formed and verifies internally,
        // but it is not this identity's: the requested DID is the anchor.
        let other = binding_log_fixture();
        mock_keygraft_fetch(&mut server, &fixture.did, &other.envelopes).await;
        let err = cmd_verify(fixture.did.clone(), server.url(), Vec::new(), None, false)
            .await
            .unwrap_err();
        assert!(
            chain_text(&err).contains("not the requested"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn cmd_verify_rejects_a_tampered_record_signature() {
        let fixture = binding_log_fixture();
        let mut server = mockito::Server::new_async().await;
        // Corrupt one character inside the binding envelope's signature
        // section without touching the body's DID, so the log itself must
        // fail verification. A controlled swap keeps the character inside the
        // base64url alphabet, isolating the corruption to the signature.
        let mut tampered = fixture.envelopes[0].clone().into_bytes();
        let n = tampered.len();
        tampered[n - 20] = if tampered[n - 20] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        mock_keygraft_fetch(&mut server, &fixture.did, &[tampered]).await;
        let err = cmd_verify(fixture.did.clone(), server.url(), Vec::new(), None, false)
            .await
            .unwrap_err();
        assert!(
            chain_text(&err).contains("failed verification"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn cmd_verify_revoked_log_exits_zero_and_reports_revocation() {
        let mut fixture = binding_log_fixture();
        revoke_log_fixture(&mut fixture);
        let witness = witness_fixture();
        let ids = record_ids(&fixture);
        let latest_seq = fixture.envelopes.len() as u64 - 1;
        let receipts = vec![
            sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000),
            sign_test_receipt(
                &witness,
                &fixture.did,
                latest_seq,
                ids.last().unwrap(),
                1_700_000_001,
            ),
        ];
        let mut server = mockito::Server::new_async().await;
        mock_keygraft_fetch(&mut server, &fixture.did, &fixture.envelopes).await;
        mock_receipts_fetch(&mut server, &fixture.did, &receipts).await;
        // Revocation is a terminal valid state, not a verification failure:
        // the command reports revoked:true and exits zero.
        cmd_verify(
            fixture.did.clone(),
            server.url(),
            vec![witness.public.clone()],
            None,
            false,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn receipts_fetch_surfaces_a_fork_denial() {
        let fixture = binding_log_fixture();
        let mut server = mockito::Server::new_async().await;
        server
            .mock(
                "GET",
                format!(
                    "/api/v1/identity/{}/keygraft/receipts",
                    crate::http::path_segment(&fixture.did).unwrap()
                )
                .as_str(),
            )
            .with_status(409)
            .with_body(r#"{"error":"conflict","message":"KG_FORK: keygraft log is forked"}"#)
            .match_query(mockito::Matcher::Any)
            .create_async()
            .await;
        let err = fetch_keygraft_receipts(&server.url(), &fixture.did, &[0])
            .await
            .unwrap_err();
        assert!(
            chain_text(&err).contains("409") && chain_text(&err).contains("KG_FORK"),
            "a fork denial must surface to the user, not vanish: {err}"
        );
    }

    #[test]
    fn verify_with_receipts_rejects_a_tampered_receipt_signature() {
        let fixture = binding_log_fixture();
        let witness = witness_fixture();
        let ids = record_ids(&fixture);
        let config = witness_config(vec![witness.public.clone()], 1);
        // A receipt naming the pinned witness whose signature bytes are
        // corrupted is a well-formed forgery, not merely a missing anchor.
        let mut forged =
            sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000).into_bytes();
        // A controlled swap keeps the character inside the base64url alphabet,
        // so the envelope still parses and only the signature is wrong.
        let n = forged.len();
        forged[n - 20] = if forged[n - 20] == b'A' { b'B' } else { b'A' };
        let forged = String::from_utf8(forged).unwrap();
        // Positive control in the same test: the untampered receipt verifies,
        // so the failure below is the corruption, not a broken fixture.
        let valid = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
        verify_chain_with_receipts(&fixture.envelopes, &[valid], &config).unwrap();
        let err = verify_chain_with_receipts(&fixture.envelopes, &[forged], &config).unwrap_err();
        assert!(
            chain_text(&err).contains("KG_BAD_SIG"),
            "a forged receipt must fail as a bad signature: {err}"
        );
    }

    #[test]
    fn verify_with_receipts_rejects_a_malformed_receipt_cleanly() {
        let fixture = binding_log_fixture();
        let witness = witness_fixture();
        let config = witness_config(vec![witness.public.clone()], 1);
        let err = verify_chain_with_receipts(
            &fixture.envelopes,
            &["not a receipt envelope".to_owned()],
            &config,
        )
        .unwrap_err();
        assert!(
            chain_text(&err).contains("KG_"),
            "a malformed receipt must fail cleanly with a keygraft error: {err}"
        );
    }

    #[tokio::test]
    async fn cmd_verify_rejects_a_threshold_with_no_witnesses_before_network_io() {
        let fixture = binding_log_fixture();
        let mut server = mockito::Server::new_async().await;
        let log = server
            .mock(
                "GET",
                format!(
                    "/api/v1/identity/{}/keygraft",
                    crate::http::path_segment(&fixture.did).unwrap()
                )
                .as_str(),
            )
            .expect(0)
            .create_async()
            .await;
        let err = cmd_verify(
            fixture.did.clone(),
            server.url(),
            Vec::new(),
            Some(1),
            false,
        )
        .await
        .unwrap_err();
        assert!(
            chain_text(&err).contains("exceeds"),
            "unexpected error: {err}"
        );
        log.assert_async().await;
    }

    #[tokio::test]
    async fn witness_key_fetch_rejects_plaintext_remote_before_requesting() {
        let _env = crate::identity::test_env::set_insecure_http(None);
        let err = fetch_keygraft_witness_key("http://example.com")
            .await
            .unwrap_err();
        assert!(
            chain_text(&err).contains("plaintext") || chain_text(&err).contains("http"),
            "plaintext remote transport must be refused: {err}"
        );
    }

    #[test]
    fn verify_cli_parses_repeated_witness_flags() {
        #[derive(clap::Parser)]
        struct TestCli {
            #[command(subcommand)]
            cmd: IdentityCmd,
        }
        use clap::Parser;
        let one = witness_fixture();
        let two = witness_fixture();
        let cli = TestCli::try_parse_from([
            "test",
            "verify",
            "did:key:zTest",
            "--trusted-witness",
            &one.public,
            "--trusted-witness",
            &two.public,
            "--anchor-threshold",
            "2",
            "--json",
        ])
        .unwrap();
        let IdentityCmd::Verify {
            trusted_witnesses,
            anchor_threshold,
            json,
            ..
        } = cli.cmd
        else {
            panic!("expected the verify subcommand");
        };
        assert_eq!(trusted_witnesses, vec![one.public, two.public]);
        assert_eq!(anchor_threshold, Some(2));
        assert!(json);
    }

    #[test]
    fn verify_cli_splits_the_trusted_witnesses_env_var_on_commas() {
        #[derive(clap::Parser)]
        struct TestCli {
            #[command(subcommand)]
            cmd: IdentityCmd,
        }
        use clap::Parser;
        let one = witness_fixture();
        let two = witness_fixture();
        let _guard = crate::identity::test_env::set_trusted_witnesses(Some(&format!(
            "{},{}",
            one.public, two.public
        )));
        let cli = TestCli::try_parse_from(["test", "verify", "did:key:zTest"]).unwrap();
        let IdentityCmd::Verify {
            trusted_witnesses, ..
        } = cli.cmd
        else {
            panic!("expected the verify subcommand");
        };
        assert_eq!(trusted_witnesses, vec![one.public, two.public]);
    }

    #[tokio::test]
    async fn cmd_verify_refuses_witness_input_that_names_no_key() {
        let fixture = binding_log_fixture();
        for blank in [vec![String::new()], vec![" ".to_owned(), String::new()]] {
            for threshold in [None, Some(0)] {
                let mut server = mockito::Server::new_async().await;
                let log = server
                    .mock("GET", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                // An unset shell variable must not turn a pinned check into an
                // unanchored success.
                let err = cmd_verify(
                    fixture.did.clone(),
                    server.url(),
                    blank.clone(),
                    threshold,
                    false,
                )
                .await
                .expect_err("blank witness input must not verify unanchored");
                assert!(
                    chain_text(&err).contains("no witness key"),
                    "unexpected error: {err:#}"
                );
                log.assert_async().await;
            }
        }
    }

    /// Rename one body field to a terminal escape, keeping the field count and
    /// canonical key order so the parser reaches its unknown-field error.
    fn rename_body_field_to_escape(envelope: &str, field: &str) -> String {
        let mut value: serde_json::Value = serde_json::from_str(envelope).unwrap();
        let body = value["body"].as_object_mut().unwrap();
        let old = body.remove(field).expect("the fixture carries the field");
        body.insert("\u{1b}[2JEVIL".to_owned(), old);
        serde_json::to_string(&value).unwrap()
    }

    #[tokio::test]
    async fn cmd_verify_sanitizes_keygraft_parse_errors() {
        let mut fixture = binding_log_fixture();
        rotate_log_fixture(&mut fixture);
        let witness = witness_fixture();
        let ids = record_ids(&fixture);
        let receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
        let hostile_first = rename_body_field_to_escape(&fixture.envelopes[0], "created");
        let hostile_later = rename_body_field_to_escape(&fixture.envelopes[1], "created");
        let hostile_receipt = rename_body_field_to_escape(&receipt, "time");
        let good = &fixture.envelopes;

        // The binding is parsed before verification; later records and
        // receipts are parsed inside it.
        for (log, receipts) in [
            (vec![hostile_first], vec![receipt.clone()]),
            (vec![good[0].clone(), hostile_later], vec![receipt.clone()]),
            (good.clone(), vec![hostile_receipt]),
        ] {
            let mut server = mockito::Server::new_async().await;
            mock_keygraft_fetch(&mut server, &fixture.did, &log).await;
            mock_receipts_fetch(&mut server, &fixture.did, &receipts).await;
            let err = cmd_verify(
                fixture.did.clone(),
                server.url(),
                vec![witness.public.clone()],
                None,
                false,
            )
            .await
            .unwrap_err();
            let rendered = chain_text(&err);
            assert!(
                rendered.contains("KG_BAD_ENCODING") && rendered.contains("EVIL"),
                "expected the unknown-field error path: {rendered:?}"
            );
            assert!(
                !rendered.contains('\u{1b}') && !format!("{err:?}").contains('\u{1b}'),
                "no raw escape may reach the terminal: {rendered:?}"
            );
        }
    }

    #[test]
    fn counted_receipts_lists_a_repeated_receipt_once() {
        let fixture = binding_log_fixture();
        let one = witness_fixture();
        let two = witness_fixture();
        let ids = record_ids(&fixture);
        let first = sign_test_receipt(&one, &fixture.did, 0, &ids[0], 1_700_000_000);
        let second = sign_test_receipt(&two, &fixture.did, 0, &ids[0], 1_700_000_000);
        let matched = counted_receipts(
            &[first.clone(), second, first],
            &fixture.did,
            &[one.public.clone(), two.public.clone()],
            &ids[0],
            &ids[0],
        );
        let listed: Vec<&str> = matched.iter().map(|entry| entry.2.as_str()).collect();
        assert_eq!(listed, vec![one.public.as_str(), two.public.as_str()]);
    }

    #[test]
    fn verify_help_says_anchored_is_not_latest() {
        #[derive(clap::Parser)]
        struct TestCli {
            #[command(subcommand)]
            _cmd: IdentityCmd,
        }
        use clap::CommandFactory;
        let mut cli = TestCli::command();
        let help = cli
            .find_subcommand_mut("verify")
            .unwrap()
            .render_long_help()
            .to_string();
        assert!(
            help.contains("does not prove the log is the latest"),
            "{help}"
        );
    }
}

/// Scoped `TWIGPINE_KEY` for tests, shared crate-wide.
///
/// The process environment is global and more than one suite in this crate
/// depends on it — the resolver's own cases here, and `twigpine register`'s check that
/// the bootstrap token lands beside the key. They take one lock rather than each
/// declaring its own, which would not serialise them against each other.
#[cfg(test)]
pub(crate) mod test_env {
    use std::ffi::{OsStr, OsString};
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());
    static INSECURE_HTTP_ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Restores the previous value and releases the lock on drop.
    pub(crate) struct KeyEnv {
        _guard: MutexGuard<'static, ()>,
        restore: Option<OsString>,
    }

    /// Restores `TWIGPINE_ALLOW_INSECURE_HTTP` and releases its lock on drop.
    pub(crate) struct InsecureHttpEnv {
        _guard: MutexGuard<'static, ()>,
        restore: Option<OsString>,
    }

    impl Drop for InsecureHttpEnv {
        fn drop(&mut self) {
            match self.restore.take() {
                Some(v) => std::env::set_var("TWIGPINE_ALLOW_INSECURE_HTTP", v),
                None => std::env::remove_var("TWIGPINE_ALLOW_INSECURE_HTTP"),
            }
        }
    }

    /// Set `TWIGPINE_ALLOW_INSECURE_HTTP` (or remove it, for `None`) until the guard drops.
    pub(crate) fn set_insecure_http(value: Option<&str>) -> InsecureHttpEnv {
        let guard = INSECURE_HTTP_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let restore = std::env::var_os("TWIGPINE_ALLOW_INSECURE_HTTP");
        match value {
            Some(v) => std::env::set_var("TWIGPINE_ALLOW_INSECURE_HTTP", v),
            None => std::env::remove_var("TWIGPINE_ALLOW_INSECURE_HTTP"),
        }
        InsecureHttpEnv {
            _guard: guard,
            restore,
        }
    }

    impl Drop for KeyEnv {
        fn drop(&mut self) {
            match self.restore.take() {
                Some(v) => std::env::set_var("TWIGPINE_KEY", v),
                None => std::env::remove_var("TWIGPINE_KEY"),
            }
        }
    }

    /// Run `f` with `TWIGPINE_KEY` set, restoring it afterwards.
    pub(crate) fn with_key<T, V: AsRef<OsStr>>(value: Option<V>, f: impl FnOnce() -> T) -> T {
        let _guard = set_key(value);
        f()
    }

    /// Set `TWIGPINE_KEY` (or remove it, for `None`) until the guard drops.
    pub(crate) fn set_key<V: AsRef<OsStr>>(value: Option<V>) -> KeyEnv {
        let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let restore = std::env::var_os("TWIGPINE_KEY");
        match value {
            Some(v) => std::env::set_var("TWIGPINE_KEY", v),
            None => std::env::remove_var("TWIGPINE_KEY"),
        }
        KeyEnv {
            _guard: guard,
            restore,
        }
    }

    /// Restores `TWIGPINE_TRUSTED_WITNESSES` and releases its lock on drop.
    pub(crate) struct TrustedWitnessesEnv {
        _guard: MutexGuard<'static, ()>,
        restore: Option<OsString>,
    }

    impl Drop for TrustedWitnessesEnv {
        fn drop(&mut self) {
            match self.restore.take() {
                Some(v) => std::env::set_var("TWIGPINE_TRUSTED_WITNESSES", v),
                None => std::env::remove_var("TWIGPINE_TRUSTED_WITNESSES"),
            }
        }
    }

    /// Set `TWIGPINE_TRUSTED_WITNESSES` (or remove it, for `None`) until the guard drops.
    pub(crate) fn set_trusted_witnesses<V: AsRef<OsStr>>(value: Option<V>) -> TrustedWitnessesEnv {
        let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let restore = std::env::var_os("TWIGPINE_TRUSTED_WITNESSES");
        match value {
            Some(v) => std::env::set_var("TWIGPINE_TRUSTED_WITNESSES", v),
            None => std::env::remove_var("TWIGPINE_TRUSTED_WITNESSES"),
        }
        TrustedWitnessesEnv {
            _guard: guard,
            restore,
        }
    }
}

#[cfg(test)]
mod identity_dir_tests {
    use super::{identity_dir, load_keypair_from_dir};
    use std::ffi::OsString;
    use std::path::PathBuf;

    /// Run `f` with `TWIGPINE_KEY` set to `value` (or removed for `None`), restoring
    /// whatever was there before.
    fn with_key_env<T>(value: Option<OsString>, f: impl FnOnce() -> T) -> T {
        let _env = crate::identity::test_env::set_key(value);
        f()
    }

    /// An explicit --dir always wins and is never validated against TWIGPINE_KEY.
    #[test]
    fn explicit_override_wins() {
        let d = PathBuf::from("/tmp/explicit");
        assert_eq!(identity_dir(Some(d.clone())).unwrap(), d);
    }

    /// A relative TWIGPINE_KEY must fail loudly. `twigpine` and `git-remote-twigpine` run
    /// from different working directories, so resolving one relatively sends the
    /// import and the lookup to different stores; a one-component value yields an
    /// empty parent and puts the store in `./delegations`.
    #[test]
    fn relative_key_paths_are_refused() {
        for raw in ["identity.pem", "keys/identity.pem"] {
            let result = with_key_env(Some(OsString::from(raw)), || identity_dir(None));
            assert!(result.is_err(), "{raw} is relative and must be refused");
        }
    }

    /// An empty value is what a shell leaves behind for `FOO=` and for an unset
    /// variable expanded into a wrapper script. Treated as unset, not as an error.
    #[test]
    fn an_empty_key_path_is_treated_as_unset() {
        // A host without a home dir is a legitimate CI shape; the empty-is-unset
        // rule resolves to anonymous there, so this assertion has nothing to
        // compare against and is a pass, not a panic.
        let Some(home) = dirs::home_dir() else { return };
        let result = with_key_env(Some(OsString::new()), || identity_dir(None));
        assert_eq!(
            result.unwrap(),
            // `~/.twigpine`, or an existing `~/.gitlawb` from before the rename.
            twigpine_core::identity_path::default_dir(&home),
            "an empty value selects the default directory"
        );
    }

    /// The reason `identity_dir` reads through `var_os`: `env::var` folds a non-UTF-8
    /// value into the same `Err` as unset, so a bad path would silently resolve to
    /// `~/.twigpine` instead of being reported. Byte 0xFF is not valid UTF-8 in any
    /// position, so this value is unreachable through `env::var`.
    #[cfg(unix)]
    #[test]
    fn a_non_utf8_key_path_is_not_mistaken_for_unset() {
        use std::os::unix::ffi::OsStringExt;

        let raw = OsString::from_vec(b"keys/\xFF/identity.pem".to_vec());
        let result = with_key_env(Some(raw), || identity_dir(None));

        let err = result.expect_err("a non-UTF-8 relative path must be refused");
        assert!(
            err.to_string().contains("absolute"),
            "the error must name the real problem, not fall back to the default: {err}"
        );

        let mut absolute = OsString::from("/data/");
        absolute.push(OsString::from_vec(vec![0xFF]));
        absolute.push("/identity.pem");
        let resolved = with_key_env(Some(absolute.clone()), || identity_dir(None)).unwrap();
        assert_eq!(
            resolved,
            PathBuf::from(&absolute).parent().unwrap(),
            "an absolute non-UTF-8 path resolves to its own parent, not to ~/.twigpine"
        );
    }

    /// `twigpine identity new` writes the key wherever `TWIGPINE_KEY` points, so every
    /// other command has to read it back from there. `load_keypair_from_dir(None)`
    /// used to hardcode `~/.twigpine`, which made `twigpine ucan delegate` sign with a
    /// stale DID — or fail outright — for exactly the operators who moved the key.
    #[test]
    fn load_keypair_from_dir_honours_the_key_env() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("identity.pem");
        let expected = twigpine_core::identity::Keypair::generate();
        std::fs::write(&key, expected.to_pem().unwrap()).unwrap();

        let loaded = with_key_env(Some(key.into_os_string()), || load_keypair_from_dir(None))
            .expect("the identity beside TWIGPINE_KEY must be found");

        assert_eq!(loaded.did(), expected.did());
    }
}

#[cfg(test)]
mod key_basename_tests {
    use super::*;

    /// `TWIGPINE_KEY` names a FILE. `twigpine` used to keep only its parent and re-append
    /// `identity.pem`, while `git-remote-twigpine` opened the configured path — so
    /// with `TWIGPINE_KEY=/data/keys/ci-agent.pem` the CLI and the push path loaded
    /// different files, and owner enforcement and the delegation proof both key off
    /// whichever identity that was.
    #[test]
    fn a_non_default_key_basename_is_honoured() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("ci-agent.pem");
        let expected = twigpine_core::identity::Keypair::generate();
        std::fs::write(&key, expected.to_pem().unwrap()).unwrap();

        let (resolved, loaded) = crate::identity::test_env::with_key(Some(key.clone()), || {
            (key_path_for(None).unwrap(), load_keypair_from_dir(None))
        });

        assert_eq!(resolved, key, "the configured basename must survive");
        assert_eq!(
            loaded.expect("the key at TWIGPINE_KEY must load").did(),
            expected.did(),
            "twigpine must load the same file the helper opens"
        );
    }

    /// An explicit --dir keeps the conventional layout.
    #[test]
    fn an_explicit_dir_still_uses_identity_pem() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            key_path_for(Some(dir.path())).unwrap(),
            dir.path().join("identity.pem")
        );
    }
}
