//! `twigpine identity backup` and `restore`.

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use twigpine_core::identity::Keypair;

use super::key_path_for;
use super::lifecycle::KeygraftLock;
use crate::keygraft_store;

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

pub(super) async fn cmd_backup(out: Option<PathBuf>, dir: Option<PathBuf>) -> Result<()> {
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

pub(super) async fn cmd_restore(src: PathBuf, dir: Option<PathBuf>, force: bool) -> Result<()> {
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
    // The same lock every keygraft command holds. A rotate waiting on the node
    // would otherwise finish by writing the old identity's keys over these.
    let _lock = KeygraftLock::acquire(&base)?;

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
mod tests;
