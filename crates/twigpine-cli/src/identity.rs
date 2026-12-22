use anyhow::{Context, Result};
use clap::Subcommand;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use twigpine_core::did::DidDocument;
use twigpine_core::identity::Keypair;

use crate::keygraft_store;

mod backup;
mod lifecycle;
mod node_api;
mod verify;

use backup::{cmd_backup, cmd_restore};
use lifecycle::{cmd_bind, cmd_recover, cmd_revoke, cmd_rotate};
use verify::{cmd_verify, cmd_witness_key};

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

#[cfg(test)]
mod tests;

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
