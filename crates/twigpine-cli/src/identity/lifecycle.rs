//! Commands that write the keygraft log: `twigpine identity bind`, `rotate`,
//! `recover` and `revoke`.

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use super::node_api::{fetch_keygraft_log, publish_keygraft_log};
use super::verify::verify_chain;
use super::{identity_dir, key_path_for, load_keypair, load_keypair_from_dir};
use crate::keygraft_store::{self, CurrentKeygraft, NextKeygraft, PendingRotation};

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
pub(super) struct KeygraftLock {
    file: std::fs::File,
}

const KEYGRAFT_LOCK_FILE: &str = "keygraft.lock";

impl KeygraftLock {
    pub(super) fn acquire(dir: &Path) -> Result<Self> {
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

pub(super) async fn cmd_bind(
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

pub(super) async fn cmd_rotate(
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

pub(super) async fn cmd_recover(
    recovery_keys: PathBuf,
    dir: Option<PathBuf>,
    node: String,
) -> Result<()> {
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

pub(super) async fn cmd_revoke(dir: Option<PathBuf>, node: String) -> Result<()> {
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

#[cfg(test)]
mod tests;
