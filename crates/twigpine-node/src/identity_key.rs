#[cfg(not(unix))]
use anyhow::Context;
use anyhow::Result;
use tracing::info;
use twigpine_core::identity::Keypair;

use crate::{config::Config, key_files};

pub(crate) fn load_or_create_keypair(config: &Config) -> Result<Keypair> {
    load_or_create_keypair_at(&config.resolved_key_path())
}

/// The node identity key's load-or-create, taken by path so the storage
/// contract can be tested without building a whole `Config`.
fn load_or_create_keypair_at(key_path: &std::path::Path) -> Result<Keypair> {
    if key_files::path_denotes_a_directory(key_path, None)
        || key_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        anyhow::bail!(
            "TWIGPINE_KEY ({}) must name a key file, not a directory; a trailing separator, \
             a final `.` or `..` component, and `..` traversal are refused so the path \
             cannot retarget a parent",
            key_path.display()
        );
    }

    #[cfg(unix)]
    if let Some(pem) = key_files::load_identity_pem_if_present(key_path)? {
        let kp = Keypair::from_pem(&pem).map_err(|e| anyhow::anyhow!("invalid PEM key: {e}"))?;
        info!(target: "twigpine_node", path = %key_path.display(), "loaded existing identity");
        return Ok(kp);
    }

    #[cfg(not(unix))]
    if key_path.exists() {
        let pem = std::fs::read_to_string(key_path)
            .with_context(|| format!("failed to read key from {}", key_path.display()))?;
        let kp = Keypair::from_pem(&pem).map_err(|e| anyhow::anyhow!("invalid PEM key: {e}"))?;
        info!(target: "twigpine_node", path = %key_path.display(), "loaded existing identity");
        return Ok(kp);
    }

    let kp = Keypair::generate();
    let pem = kp
        .to_pem()
        .map_err(|e| anyhow::anyhow!("failed to serialize key: {e}"))?;

    // The directory is created pinned to 0700 and the PEM is published
    // through the same scratch-then-link path the p2p key uses, at a
    // verified 0600. The previous flow (create_dir_all with no mode, then
    // write, then set_permissions) is the sequence INV-23 prohibits: it
    // left the directory world-writable under a permissive umask, and
    // under a restrictive one it could not be opened at all, which failed
    // the whole node here, before the listener binds.
    #[cfg(unix)]
    key_files::create_pinned_dir_and_publish(key_path, pem.as_bytes())?;

    #[cfg(not(unix))]
    {
        if let Some(parent) = key_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(key_path, pem.as_bytes())?;
    }

    info!(target: "twigpine_node", path = %key_path.display(), did = %kp.did(), "generated new node identity");
    Ok(kp)
}

#[cfg(test)]
mod identity_key_storage_tests {
    use super::*;

    /// Requested modes for the objects this invocation creates. Named once so
    /// a failure prints achieved against requested rather than a bare boolean.
    #[cfg(unix)]
    const IDENTITY_WANT_DIR_MODE: u32 = 0o700;
    #[cfg(unix)]
    const IDENTITY_WANT_KEY_MODE: u32 = 0o600;
    /// Mode a PRE-EXISTING ancestor is built at. Not group-writable, so the
    /// write-authority check accepts it, and nothing this process does may
    /// change it: only directories this invocation creates are its business.
    #[cfg(unix)]
    const IDENTITY_PREEXISTING_MODE: u32 = 0o755;
    /// Mode the group-writable rows build. A parent carrying it must be
    /// refused before anything is created inside it.
    #[cfg(unix)]
    const IDENTITY_LOOSE_MODE: u32 = 0o775;

    #[cfg(unix)]
    fn identity_mode_of(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path)
            .unwrap_or_else(|e| panic!("stat {}: {e}", path.display()))
            .permissions()
            .mode()
            & 0o7777
    }

    /// Every directory on the key path with its achieved mode against what the
    /// contract requested, so a RED is attributable to the mode rather than to
    /// "something failed".
    #[cfg(unix)]
    fn identity_key_tree(base: &std::path::Path, key: &std::path::Path) -> String {
        let mut dirs = Vec::new();
        let mut cur = key.parent();
        while let Some(d) = cur {
            dirs.push(d.to_path_buf());
            if d == base {
                break;
            }
            cur = d.parent();
        }
        dirs.reverse();
        let mut out = String::new();
        for d in dirs {
            match std::fs::symlink_metadata(&d) {
                Ok(_) => out.push_str(&format!(
                    "  dir  {} achieved mode {:04o}, requested {:04o}\n",
                    d.display(),
                    identity_mode_of(&d),
                    IDENTITY_WANT_DIR_MODE
                )),
                Err(e) => out.push_str(&format!("  dir  {} absent ({e})\n", d.display())),
            }
        }
        match std::fs::symlink_metadata(key) {
            Ok(_) => out.push_str(&format!(
                "  key  {} achieved mode {:04o}, requested {:04o}\n",
                key.display(),
                identity_mode_of(key),
                IDENTITY_WANT_KEY_MODE
            )),
            Err(e) => out.push_str(&format!("  key  {} absent ({e})\n", key.display())),
        }
        out
    }

    /// An object a refused boot must not have left behind. The message is the
    /// fixture's own: the anyhow text never carries the phrase, so a `contains`
    /// on the error would be a check that can never pass.
    #[cfg(unix)]
    fn assert_identity_absent(path: &std::path::Path) {
        assert!(
            std::fs::symlink_metadata(path).is_err(),
            "{} left behind by a refused boot",
            path.display()
        );
    }

    /// A symlink refusal must name the symlink. An unrelated EACCES, ENOENT,
    /// or write-authority failure satisfies "an error happened" while proving
    /// nothing about whether the interior component was followed, so every
    /// symlink row asserts the reason rather than the bare failure.
    #[cfg(unix)]
    fn assert_names_symlink_refusal(text: &str, what: &str) {
        let lower = text.to_lowercase();
        assert!(
            lower.contains("symlink") || lower.contains("symbolic link"),
            "{what} must be refused for the symlink on the path, and the refusal must say so, \
             got: {text}"
        );
    }

    /// Every regular file under `root`, following no symlink out of it. Used
    /// to prove a refused boot published nothing where a followed interior
    /// link would have put it, including a target outside the base.
    #[cfg(unix)]
    fn identity_collect_files(root: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(root) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(md) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if md.is_dir() {
                identity_collect_files(&path, found);
            } else if md.is_file() {
                found.push(path);
            }
        }
    }

    /// No key anywhere beneath `root`. Stronger than naming one expected path,
    /// because a followed link can land the key at a name the test did not
    /// predict.
    #[cfg(unix)]
    fn assert_no_identity_key_under(root: &std::path::Path, what: &str) {
        let mut found = Vec::new();
        identity_collect_files(root, &mut found);
        let keys: Vec<String> = found
            .iter()
            .filter(|p| p.file_name().is_some_and(|n| n == "identity.pem"))
            .map(|p| p.display().to_string())
            .collect();
        assert!(
            keys.is_empty(),
            "{what}: a refused boot published an identity under {}: {keys:?}",
            root.display()
        );
    }

    /// The assertions every success row shares: exact 0700 on each directory
    /// this invocation created, 0600 on the key, no scratch residue beside it,
    /// and a base this process never touched.
    #[cfg(unix)]
    fn assert_identity_success(
        base: &std::path::Path,
        key: &std::path::Path,
        created: &[std::path::PathBuf],
    ) {
        for d in created {
            let mode = identity_mode_of(d);
            assert_eq!(
                mode,
                IDENTITY_WANT_DIR_MODE,
                "created directory {} achieved mode {:04o}, requested {:04o}\n{}",
                d.display(),
                mode,
                IDENTITY_WANT_DIR_MODE,
                identity_key_tree(base, key)
            );
        }
        let key_mode = identity_mode_of(key);
        assert_eq!(
            key_mode,
            IDENTITY_WANT_KEY_MODE,
            "identity key achieved mode {key_mode:04o}, requested 0600\n{}",
            identity_key_tree(base, key)
        );
        let leaf = key.parent().expect("the key names a parent");
        let entries: Vec<String> = std::fs::read_dir(leaf)
            .expect("read the key directory")
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            entries,
            vec![key.file_name().unwrap().to_string_lossy().into_owned()],
            "the key directory must hold only the published key, no scratch residue: {entries:?}"
        );
        let base_mode = identity_mode_of(base);
        assert_eq!(
            base_mode, 0o700,
            "the base directory must be left at 0700, achieved {base_mode:04o}"
        );
    }

    /// Boot a success row and check its contract. `call_path` is what the code
    /// is handed (relative for the relative row); `key` is the same key under
    /// `base`, so the mode checks never depend on the child's cwd.
    #[cfg(unix)]
    fn run_identity_success_row(
        base: &std::path::Path,
        call_path: &std::path::Path,
        key: &std::path::Path,
        created: &[std::path::PathBuf],
        phase: &str,
    ) -> String {
        if phase == "reload" {
            assert!(
                key.exists(),
                "the reload phase requires the create phase to have published a key at {}",
                key.display()
            );
        }
        let kp = load_or_create_keypair_at(call_path).unwrap_or_else(|e| {
            panic!(
                "{} the node identity, got: {e:#}\nkey storage at failure:\n{}",
                if phase == "reload" {
                    "reload in a fresh process must load"
                } else {
                    "first boot must create"
                },
                identity_key_tree(base, key)
            )
        });
        assert_identity_success(base, key, created);
        kp.did().to_string()
    }

    /// Fixture: one (layout, umask, phase) row of the identity lifecycle
    /// matrix.
    ///
    /// `~/.twigpine` holds BOTH keys, and `load_or_create_keypair` runs before
    /// the listener binds, so a mask that strips owner bits here takes the
    /// whole node down before any p2p code is reached. `umask` is
    /// process-global, so every row is a child. Double-gated like the p2p
    /// fixtures: `#[ignore]` keeps it out of a normal run and the env check
    /// keeps it inert under a bare `--ignored` sweep, which would otherwise set
    /// a process-global umask inside the shared test process.
    #[cfg(unix)]
    #[test]
    #[ignore = "self-exec fixture: only runs under TWIGPINE_TEST_FIXTURE=identity-key-umask"]
    fn fixture_identity_key_under_hostile_umask() {
        use std::os::unix::fs::PermissionsExt;

        if std::env::var("TWIGPINE_TEST_FIXTURE").ok().as_deref() != Some("identity-key-umask") {
            return;
        }
        let base = std::path::PathBuf::from(
            std::env::var("TWIGPINE_TEST_BASE").expect("TWIGPINE_TEST_BASE"),
        );
        let umask_val =
            u32::from_str_radix(&std::env::var("TWIGPINE_TEST_UMASK").unwrap(), 8).unwrap();
        let layout = std::env::var("TWIGPINE_TEST_LAYOUT").expect("TWIGPINE_TEST_LAYOUT");
        let phase = std::env::var("TWIGPINE_TEST_PHASE").expect("TWIGPINE_TEST_PHASE");

        // SAFETY: `umask` only reads and replaces the process-wide value, and
        // this process exists solely for this probe. No restore: the value dies
        // with the child. Set FIRST, before any layout is built, so the
        // explicit chmods below are what give a pre-existing directory its
        // mode regardless of the mask.
        unsafe { libc::umask(umask_val as libc::mode_t) };

        match layout.as_str() {
            "one-missing" => {
                let dir = base.join(".twigpine");
                let key = dir.join("identity.pem");
                let did = run_identity_success_row(&base, &key, &key, &[dir], &phase);
                println!("identity-key-umask: asserted did={did}");
            }
            "multi-missing" => {
                let one = base.join("one");
                let two = one.join("two");
                let key = two.join("identity.pem");
                let did = run_identity_success_row(&base, &key, &key, &[one, two], &phase);
                println!("identity-key-umask: asserted did={did}");
            }
            "three-missing" => {
                let one = base.join("one");
                let two = one.join("two");
                let three = two.join("three");
                let key = three.join("identity.pem");
                let did = run_identity_success_row(&base, &key, &key, &[one, two, three], &phase);
                println!("identity-key-umask: asserted did={did}");
            }
            "under-preexisting" => {
                let pre = base.join("pre");
                if phase == "create" {
                    std::fs::create_dir(&pre).expect("create the pre-existing ancestor");
                    std::fs::set_permissions(
                        &pre,
                        std::fs::Permissions::from_mode(IDENTITY_PREEXISTING_MODE),
                    )
                    .expect("chmod the pre-existing ancestor");
                }
                let one = pre.join("one");
                let two = one.join("two");
                let key = two.join("identity.pem");
                let did = run_identity_success_row(&base, &key, &key, &[one, two], &phase);
                let pre_mode = identity_mode_of(&pre);
                assert_eq!(
                    pre_mode,
                    IDENTITY_PREEXISTING_MODE,
                    "a pre-existing ancestor is neither chmodded nor judged: {} achieved \
                     {pre_mode:04o}, expected {:04o}",
                    pre.display(),
                    IDENTITY_PREEXISTING_MODE
                );
                println!("identity-key-umask: asserted did={did}");
            }
            "relative-multi-missing" => {
                std::env::set_current_dir(&base).expect("chdir into the row's base");
                let one = base.join("one");
                let two = one.join("two");
                let key = two.join("identity.pem");
                let call_path = std::path::PathBuf::from("one/two/identity.pem");
                let did = run_identity_success_row(&base, &call_path, &key, &[one, two], &phase);
                println!("identity-key-umask: asserted did={did}");
            }
            "loose-ancestor" => {
                let loose = base.join("loose");
                std::fs::create_dir(&loose).expect("create the group-writable ancestor");
                std::fs::set_permissions(
                    &loose,
                    std::fs::Permissions::from_mode(IDENTITY_LOOSE_MODE),
                )
                .expect("chmod the group-writable ancestor");
                let one = loose.join("one");
                let two = one.join("two");
                let key = two.join("identity.pem");
                let Err(err) = load_or_create_keypair_at(&key) else {
                    panic!(
                        "a group-writable deepest ancestor must be refused\nkey storage:\n{}",
                        identity_key_tree(&base, &key)
                    )
                };
                let text = format!("{err:#}");
                // The reason is checked before the leftovers so a refusal for
                // the wrong reason is reported as that, not as a stray file.
                assert!(
                    text.contains("writable beyond its owner"),
                    "a group-writable deepest ancestor must be refused for the write-authority \
                     reason, got: {text}"
                );
                assert_identity_absent(&one);
                assert_identity_absent(&two);
                assert_identity_absent(&key);
                let loose_mode = identity_mode_of(&loose);
                assert_eq!(
                    loose_mode,
                    IDENTITY_LOOSE_MODE,
                    "a refusal must not chmod {}: achieved {loose_mode:04o}",
                    loose.display()
                );
                println!("identity-key-umask: refused");
            }
            "write-failure" => {
                let one = base.join("one");
                let two = one.join("two");
                let three = two.join("three");
                let key = three.join("identity.pem");
                // Armed on this thread only, and disarmed before the
                // assertions so a later boot in this process is unaffected.
                key_files::FAIL_KEY_WRITE.with(|f| f.set(true));
                let result = load_or_create_keypair_at(&key);
                key_files::FAIL_KEY_WRITE.with(|f| f.set(false));
                let Err(err) = result else {
                    panic!("an injected key-write failure must not report a created identity")
                };
                let text = format!("{err:#}");
                assert!(
                    text.contains("injected key-write failure"),
                    "the failure must name the injected key write, got: {text}"
                );
                assert_identity_absent(&one);
                assert_identity_absent(&two);
                assert_identity_absent(&three);
                assert_identity_absent(&key);
                let residue: Vec<String> = std::fs::read_dir(&base)
                    .expect("read the base directory")
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect();
                assert!(
                    residue.is_empty(),
                    "a failed first boot must leave nothing under the base: {residue:?}"
                );
                println!("identity-key-umask: refused");
            }
            "race-loose-intermediate" => {
                let one = base.join("one");
                let two = one.join("two");
                let key = two.join("identity.pem");
                // A concurrent process wins the mkdir with a group-writable
                // mode. The loser adopts nothing it did not create, so its
                // rollback must leave the winner's directory alone.
                key_files::pin::RACE_CREATE_MODE.with(|c| c.set(Some(IDENTITY_LOOSE_MODE)));
                let result = load_or_create_keypair_at(&key);
                let Err(err) = result else {
                    panic!("a race-won group-writable intermediate must be refused")
                };
                let text = format!("{err:#}");
                assert!(
                    text.contains("writable beyond its owner"),
                    "the refusal must name the write-authority problem, got: {text}"
                );
                assert!(
                    one.exists(),
                    "a directory this invocation did not create must not be removed: {} is gone",
                    one.display()
                );
                let one_mode = identity_mode_of(&one);
                assert_eq!(
                    one_mode,
                    IDENTITY_LOOSE_MODE,
                    "a directory this invocation did not create must not be removed or chmodded: \
                     {} achieved {one_mode:04o}",
                    one.display()
                );
                assert_identity_absent(&two);
                assert_identity_absent(&key);
                println!("identity-key-umask: refused");
            }
            "symlinked-deepest-ancestor" => {
                let real = base.join("real");
                std::fs::create_dir(&real).expect("create the real ancestor");
                std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod the real ancestor");
                let link = base.join("link");
                std::os::unix::fs::symlink("real", &link).expect("plant the symlinked ancestor");
                let key = link.join("one").join("two").join("identity.pem");
                let Err(err) = load_or_create_keypair_at(&key) else {
                    panic!("a symlinked deepest existing ancestor must be refused, not followed")
                };
                let text = format!("{err:#}");
                assert!(
                    text.contains("a symlink here is refused rather than followed"),
                    "a symlinked deepest existing ancestor must be refused, not followed, and the \
                     refusal must say so, got: {text}"
                );
                for p in [
                    link.join("one"),
                    link.join("one").join("two"),
                    key.clone(),
                    real.join("one"),
                    real.join("one").join("two"),
                    real.join("one").join("two").join("identity.pem"),
                ] {
                    assert_identity_absent(&p);
                }
                println!("identity-key-umask: refused");
            }
            "populated-leaf-refuses-rollback" => {
                let one = base.join("one");
                let two = one.join("two");
                let key = two.join("identity.pem");
                // The key is published and only the scratch removal fails, so
                // the leaf this invocation created is no longer empty when the
                // rollback reaches it. `AT_REMOVEDIR` must refuse it.
                key_files::FAIL_SCRATCH_UNLINK.with(|f| f.set(true));
                let result = load_or_create_keypair_at(&key);
                key_files::FAIL_SCRATCH_UNLINK.with(|f| f.set(false));
                let Err(err) = result else {
                    panic!("an injected scratch-unlink failure must not report success")
                };
                let text = format!("{err:#}");
                assert!(
                    text.contains("failed to remove the scratch name"),
                    "the failure must name the scratch it could not remove, got: {text}"
                );
                assert!(
                    text.contains("also failed to remove")
                        && text.contains("which this process created"),
                    "the rollback must report the populated leaf it was refused, got: {text}"
                );
                let key_mode = identity_mode_of(&key);
                assert_eq!(
                    key_mode, IDENTITY_WANT_KEY_MODE,
                    "a published key must survive its own boot's rollback: achieved \
                     {key_mode:04o}, requested 0600"
                );
                for d in [&one, &two] {
                    let mode = identity_mode_of(d);
                    assert_eq!(
                        mode,
                        IDENTITY_WANT_DIR_MODE,
                        "created directory {} achieved mode {mode:04o}, requested {:04o}",
                        d.display(),
                        IDENTITY_WANT_DIR_MODE
                    );
                }
                let scratch: Vec<String> = std::fs::read_dir(&two)
                    .expect("read the key directory")
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .filter(|n| n.starts_with(".p2p.key.") && n.ends_with(".tmp"))
                    .collect();
                assert_eq!(
                    scratch.len(),
                    1,
                    "the refused unlink must leave exactly one scratch beside the key: {scratch:?}"
                );
                let kp = load_or_create_keypair_at(&key)
                    .expect("a boot after the injected failure must load the published key");
                println!("identity-key-umask: refused did={}", kp.did());
            }
            // One process of a real concurrent first boot. Every child of a
            // race runs this arm; the driver owns the tree assertions, because
            // only it knows the race has finished.
            "concurrent-first-boot" => {
                let barrier = std::path::PathBuf::from(
                    std::env::var("TWIGPINE_TEST_BARRIER").expect("TWIGPINE_TEST_BARRIER"),
                );
                let id = std::env::var("TWIGPINE_TEST_RACE_ID").expect("TWIGPINE_TEST_RACE_ID");
                let role =
                    std::env::var("TWIGPINE_TEST_RACE_ROLE").expect("TWIGPINE_TEST_RACE_ROLE");
                let key = base.join("one").join("two").join("identity.pem");

                // Two-phase rendezvous: each child announces itself with
                // `ready.<id>` and then spins on `go`, which the driver creates
                // only once every ready file is present. Chosen over a shared
                // wake-up timestamp because a deadline bounds only the skew it
                // cannot observe: a child that is slow to exec still arrives
                // late and the race never overlaps. Here every child is already
                // inside the spin loop before `go` can appear, so the spread
                // across the racing call is one loop iteration rather than the
                // tens of milliseconds a process takes to start. The deadline
                // exists so a child whose sibling died never hangs the suite.
                std::fs::write(barrier.join(format!("ready.{id}")), b"")
                    .expect("announce readiness at the starting barrier");
                let go = barrier.join("go");
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
                while !go.exists() {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "the starting barrier never opened"
                    );
                    std::hint::spin_loop();
                }

                // The `fail-write` role is the only injected part of the race,
                // and it is what puts a REAL second process into the window
                // section 7 of the plan describes: this child creates a
                // component, the other adopts it, this one fails before either
                // has written, and its rollback reaches the still-empty
                // directory the other is holding open.
                if role == "fail-write" {
                    key_files::FAIL_KEY_WRITE.with(|f| f.set(true));
                }
                let result = load_or_create_keypair_at(&key);
                key_files::FAIL_KEY_WRITE.with(|f| f.set(false));

                match result {
                    Ok(kp) => {
                        // A boot that reports success must have the identity it
                        // returned on disk, at 0600, and readable as a keypair.
                        // Checked here rather than in the driver so a success
                        // that raced with a rollback is attributed to the
                        // process that claimed it.
                        let mode = identity_mode_of(&key);
                        assert_eq!(
                            mode,
                            IDENTITY_WANT_KEY_MODE,
                            "a successful concurrent boot published {} at {mode:04o}, requested \
                             0600",
                            key.display()
                        );
                        let pem = std::fs::read_to_string(&key)
                            .unwrap_or_else(|e| panic!("read {}: {e}", key.display()));
                        let on_disk = Keypair::from_pem(&pem)
                            .expect("a successful concurrent boot must leave a loadable keypair");
                        assert_eq!(
                            on_disk.did().to_string(),
                            kp.did().to_string(),
                            "a successful boot must return the identity that is on disk"
                        );
                        println!("identity-key-race: ok did={}", kp.did());
                    }
                    Err(err) => {
                        // One line so the driver can classify it; the anyhow
                        // chain is multi-line under `{:#}` only when a context
                        // carries a newline, but flattening is free insurance.
                        let text = format!("{err:#}").replace('\n', " ");
                        println!("identity-key-race: err {text}");
                    }
                }
            }
            other => panic!("unknown layout {other}"),
        }
    }

    /// TWIGPINE_KEY names a PEM file, not a dedicated key directory. An existing
    /// 0755 parent is usable (no group/world write) and must not be chmodded.
    #[cfg(unix)]
    #[test]
    fn existing_identity_parent_is_not_chmodded() {
        use std::os::unix::fs::PermissionsExt;

        for parent_name in [".twigpine", "shared"] {
            let base = tempfile::tempdir().unwrap();
            std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let dir = base.path().join(parent_name);
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

            let key = dir.join("identity.pem");
            load_or_create_keypair_at(&key).expect("first boot into an existing 0755 parent");

            let mode = std::fs::symlink_metadata(&dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(
                mode, 0o755,
                "{parent_name}: an existing 0755 identity parent must stay 0755, found {mode:04o}"
            );
            assert_eq!(
                std::fs::symlink_metadata(&key)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o600,
                "the identity key must be owner-only"
            );
        }
    }

    /// A parent this process creates is still pinned to 0700. That is the
    /// missing-directory path, not an adopt of an operator-owned tree.
    #[cfg(unix)]
    #[test]
    fn missing_identity_parent_is_created_0700() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = base.path().join(".twigpine");
        let key = dir.join("identity.pem");
        load_or_create_keypair_at(&key).expect("first boot creates the identity parent");
        let mode = std::fs::symlink_metadata(&dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o700, "a parent this process created must be 0700");
    }

    /// Group/world write on the parent is replacement authority over a 0600
    /// key. Refuse, and leave the directory untouched.
    #[cfg(unix)]
    #[test]
    fn writable_identity_parent_is_refused_unchanged() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = base.path().join("tmp");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let key = dir.join("identity.pem");
        let Err(err) = load_or_create_keypair_at(&key) else {
            panic!("a world-writable identity parent must be refused");
        };
        let text = format!("{err:#}");
        assert!(
            text.contains("writable") || text.contains("replace"),
            "the refusal must name the write-authority problem, got: {text}"
        );
        let mode = std::fs::symlink_metadata(&dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o777, "a refusal must not chmod the parent");
        assert!(!key.exists(), "a refusal must not publish the identity key");
    }

    /// An existing key is loaded, never rewritten and never chmodded: the
    /// creation path is the only thing this change touches.
    #[cfg(unix)]
    #[test]
    fn existing_identity_key_is_loaded_unchanged() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let key = base.path().join(".twigpine").join("identity.pem");

        let created = load_or_create_keypair_at(&key).expect("first boot");
        let before = std::fs::read(&key).unwrap();

        // A deliberately odd but readable mode must survive: an existing key is
        // the operator's, and this path does not repair it.
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o400)).unwrap();
        let reloaded = load_or_create_keypair_at(&key).expect("reload");

        assert_eq!(created.did(), reloaded.did(), "the identity must be stable");
        assert_eq!(
            std::fs::read(&key).unwrap(),
            before,
            "the key must not be rewritten"
        );
        assert_eq!(
            std::fs::symlink_metadata(&key)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o400,
            "an existing key's mode must not be changed"
        );
    }

    /// Parent for the identity lifecycle matrix: drives every row as a child
    /// process and requires create and reload to agree on the DID.
    #[cfg(unix)]
    #[test]
    fn identity_key_storage_is_umask_independent() {
        use std::os::unix::fs::PermissionsExt;

        const SUCCESS_SENTINEL: &str = "identity-key-umask: asserted did=";
        const REFUSED_SENTINEL: &str = "identity-key-umask: refused";
        // Fixed order, and part of the contract: 0000 and 0002 are the masks
        // that leave a group/world-writable ancestor behind, 0022 is the one
        // that boots with the wrong mode, and 0777 strips owner bits. Rows
        // abort at the first failing mask, so several load-bearing proofs are
        // pinned to which mask that is.
        const ALL_UMASKS: &[&str] = &["0000", "0002", "0022", "0777"];

        // (layout, umasks, succeeds). A success row runs create then reload
        // against one base and must return the same DID; a reject row runs
        // create alone and must print the refusal sentinel.
        let rows: &[(&str, &[&str], bool)] = &[
            ("one-missing", ALL_UMASKS, true),
            ("multi-missing", ALL_UMASKS, true),
            ("three-missing", ALL_UMASKS, true),
            ("under-preexisting", ALL_UMASKS, true),
            ("relative-multi-missing", ALL_UMASKS, true),
            ("loose-ancestor", ALL_UMASKS, false),
            ("write-failure", ALL_UMASKS, false),
            ("race-loose-intermediate", &["0002"], false),
            ("symlinked-deepest-ancestor", &["0022"], false),
            ("populated-leaf-refuses-rollback", &["0022"], false),
        ];

        // Both filters are optional and both panic on a value that names
        // nothing: a typo that quietly ran no child would be an empty green,
        // which is the failure this matrix exists to rule out.
        let layout_only = std::env::var("TWIGPINE_TEST_LAYOUT_ONLY").ok();
        let umask_only = std::env::var("TWIGPINE_TEST_UMASK_ONLY").ok();
        if let Some(l) = layout_only.as_deref() {
            assert!(
                rows.iter().any(|r| r.0 == l),
                "TWIGPINE_TEST_LAYOUT_ONLY={l} names no row in the matrix"
            );
        }
        if let Some(u) = umask_only.as_deref() {
            assert!(
                ALL_UMASKS.contains(&u),
                "TWIGPINE_TEST_UMASK_ONLY={u} names no umask in the matrix"
            );
        }

        // Run one row in a child and return whatever follows its sentinel.
        fn run_row(
            base: &std::path::Path,
            umask: &str,
            layout: &str,
            phase: &str,
            sentinel: &str,
        ) -> String {
            let mut cmd = std::process::Command::new(std::env::current_exe().expect("current_exe"));
            cmd.args([
                "identity_key::identity_key_storage_tests::fixture_identity_key_under_hostile_umask",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env("TWIGPINE_TEST_FIXTURE", "identity-key-umask")
            .env("TWIGPINE_TEST_BASE", base)
            .env("TWIGPINE_TEST_UMASK", umask)
            .env("TWIGPINE_TEST_LAYOUT", layout)
            .env("TWIGPINE_TEST_PHASE", phase);
            let output = cmd.output().expect("spawn the identity-key fixture");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let row = format!("layout={layout} umask={umask} phase={phase}");

            assert!(
                output.status.success(),
                "row {row}: the identity-key fixture must pass\n\
                 --- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
            );
            // A filter matching nothing exits 0, and the fixture's env gate
            // returns early as a passing test, so neither alone is proof.
            assert!(
                stdout.contains("1 passed"),
                "row {row}: filter must select one passing test\n{stdout}"
            );
            let line = stdout
                .lines()
                .find(|l| l.starts_with(sentinel))
                .unwrap_or_else(|| {
                    panic!("row {row}: fixture must print its sentinel\n--- stdout ---\n{stdout}")
                });
            line[sentinel.len()..].trim().to_string()
        }

        let mut ran = 0usize;
        for (layout, umasks, succeeds) in rows {
            if layout_only.as_deref().is_some_and(|l| l != *layout) {
                continue;
            }
            for umask in *umasks {
                if umask_only.as_deref().is_some_and(|u| u != *umask) {
                    continue;
                }
                let base = tempfile::tempdir().unwrap();
                std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                if *succeeds {
                    let created = run_row(base.path(), umask, layout, "create", SUCCESS_SENTINEL);
                    let reloaded = run_row(base.path(), umask, layout, "reload", SUCCESS_SENTINEL);
                    assert_eq!(
                        created, reloaded,
                        "layout={layout} umask={umask}: a fresh process must reload the same DID"
                    );
                } else {
                    run_row(base.path(), umask, layout, "create", REFUSED_SENTINEL);
                }
                ran += 1;
            }
        }
        assert!(
            ran > 0,
            "the row and umask filters selected no child; a matrix that runs nothing is not a \
             passing matrix"
        );
    }

    /// Two or more real first boots racing the same multi-level missing key
    /// path.
    ///
    /// The rollback added by this round can remove an intermediate a concurrent
    /// boot has already adopted, so the plan's section 7 claims both processes
    /// still fail closed. That claim was reasoned, not executed. This drives it
    /// with real processes: `umask` and the injection hooks are process-global,
    /// so threads inside one process would not be the production path.
    ///
    /// The race is nondeterministic and the assertions are not. Nothing here
    /// asserts a particular interleaving; every check is a property that must
    /// hold for all of them, so the test is deterministic in PASS/FAIL:
    ///
    /// * a boot that reports success has its own identity on disk at 0600 and
    ///   parseable (asserted in the child, which is the process that claimed
    ///   it);
    /// * every surviving directory this run created is exactly 0700, never
    ///   group or world writable;
    /// * every successful boot agrees on the DID;
    /// * if no boot succeeded, nothing partial is left (no key, no scratch) and
    ///   a retry in this process then succeeds, which is the explicit form of
    ///   "fail closed and recover on the next boot".
    #[cfg(unix)]
    #[test]
    fn identity_concurrent_first_boots_fail_closed() {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;

        const OK_SENTINEL: &str = "identity-key-race: ok did=";
        const ERR_SENTINEL: &str = "identity-key-race: err ";
        // 0002 is the mask that produced finding 1, so a directory this run
        // creates without pinning it lands 0775 and the exact-mode assertions
        // below catch it.
        const RACE_UMASK: &str = "0002";

        // (arm, one role per child). The pure arm is three unaided first boots.
        // The other two add losers that fail after the walk and before any key
        // is written, so their rollback reaches a directory a sibling may
        // already hold open: that is the window the plan describes and the only
        // injected part of the race. Two children hit it rarely, because the
        // winner reaches its scratch file before a single loser reaches its
        // rmdir; four losers against one unaided boot hit it often, so the
        // pressure arm is what actually executes the interleaving. The
        // assertions do not depend on which arm hits it.
        let arms: &[(&str, &[&str])] = &[
            ("pure", &["pure", "pure", "pure"][..]),
            ("loser-fails", &["fail-write", "pure"][..]),
            (
                "rollback-pressure",
                &[
                    "fail-write",
                    "fail-write",
                    "fail-write",
                    "fail-write",
                    "pure",
                ][..],
            ),
        ];

        // A single run of a nondeterministic test proves very little, so the
        // default loops the whole race; raise it through the env for a longer
        // shake without editing the test.
        let iterations: usize = std::env::var("TWIGPINE_TEST_RACE_ITERATIONS")
            .ok()
            .map(|v| {
                v.parse()
                    .expect("TWIGPINE_TEST_RACE_ITERATIONS must be a count")
            })
            .unwrap_or(50);
        assert!(iterations > 0, "a race run zero times proves nothing");

        #[derive(Default)]
        struct Tally {
            all_ok: usize,
            some_ok: usize,
            none_ok: usize,
            /// A boot refused because the directory it was holding had been
            /// removed under it: the interleaving section 7 describes.
            adopted_dir_unlinked: usize,
        }
        let mut tallies: Vec<(&str, Tally)> = arms
            .iter()
            .map(|(name, _)| (*name, Tally::default()))
            .collect();

        for iteration in 0..iterations {
            for (arm_idx, (arm, roles)) in arms.iter().enumerate() {
                let base = tempfile::tempdir().unwrap();
                std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                let barrier = tempfile::tempdir().unwrap();
                let one = base.path().join("one");
                let two = one.join("two");
                let key = two.join("identity.pem");
                let label = format!("arm={arm} iteration={iteration}");

                let mut children = Vec::new();
                for (id, role) in roles.iter().enumerate() {
                    let mut cmd =
                        std::process::Command::new(std::env::current_exe().expect("current_exe"));
                    cmd.args([
                        "identity_key::identity_key_storage_tests::fixture_identity_key_under_hostile_umask",
                        "--exact",
                        "--ignored",
                        "--nocapture",
                    ])
                    .env("TWIGPINE_TEST_FIXTURE", "identity-key-umask")
                    .env("TWIGPINE_TEST_BASE", base.path())
                    .env("TWIGPINE_TEST_UMASK", RACE_UMASK)
                    .env("TWIGPINE_TEST_LAYOUT", "concurrent-first-boot")
                    .env("TWIGPINE_TEST_PHASE", "create")
                    .env("TWIGPINE_TEST_BARRIER", barrier.path())
                    .env("TWIGPINE_TEST_RACE_ID", id.to_string())
                    .env("TWIGPINE_TEST_RACE_ROLE", *role)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                    children.push(cmd.spawn().expect("spawn a racing identity boot"));
                }

                // Open the barrier only once every child has announced itself.
                // If one died before announcing, the deadline lets the run
                // proceed to the exit-status assertion below rather than hang.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
                loop {
                    let ready = (0..roles.len())
                        .filter(|id| barrier.path().join(format!("ready.{id}")).exists())
                        .count();
                    if ready == roles.len() || std::time::Instant::now() >= deadline {
                        break;
                    }
                    std::thread::yield_now();
                }
                std::fs::write(barrier.path().join("go"), b"").expect("open the starting barrier");

                let mut oks = Vec::new();
                let mut errs = Vec::new();
                for (id, child) in children.into_iter().enumerate() {
                    let output = child.wait_with_output().expect("await a racing boot");
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    let who = format!("{label} child={id} role={}", roles[id]);
                    assert!(
                        output.status.success(),
                        "{who}: the racing fixture must pass whichever way the race went\n\
                         --- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
                    );
                    assert!(
                        stdout.contains("1 passed"),
                        "{who}: filter must select one passing test\n{stdout}"
                    );
                    let line = stdout
                        .lines()
                        .find(|l| l.starts_with("identity-key-race: "))
                        .unwrap_or_else(|| {
                            panic!("{who}: the child must report its outcome\n{stdout}")
                        });
                    if let Some(did) = line.strip_prefix(OK_SENTINEL) {
                        oks.push(did.trim().to_string());
                    } else if let Some(text) = line.strip_prefix(ERR_SENTINEL) {
                        errs.push((roles[id], text.to_string()));
                    } else {
                        panic!("{who}: unrecognized outcome line {line:?}");
                    }
                }

                // Invariant: every surviving directory this run created is
                // exactly 0700. A missing one is legal (a loser rolled it
                // back); a group or world writable one never is.
                for d in [&one, &two] {
                    if d.exists() {
                        let mode = identity_mode_of(d);
                        assert_eq!(
                            mode,
                            IDENTITY_WANT_DIR_MODE,
                            "{label}: surviving directory {} achieved mode {mode:04o}, requested \
                             {:04o}",
                            d.display(),
                            IDENTITY_WANT_DIR_MODE
                        );
                        let residue: Vec<String> = std::fs::read_dir(d)
                            .expect("read a surviving directory")
                            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                            .filter(|n| n.starts_with(".p2p.key.") && n.ends_with(".tmp"))
                            .collect();
                        assert!(
                            residue.is_empty(),
                            "{label}: a finished race must leave no scratch behind in {}: \
                             {residue:?}",
                            d.display()
                        );
                    }
                }

                if key.exists() {
                    // Invariant: the published key is 0600 and loadable, and
                    // every boot that reported success agrees on it.
                    let mode = identity_mode_of(&key);
                    assert_eq!(
                        mode, IDENTITY_WANT_KEY_MODE,
                        "{label}: the surviving key achieved mode {mode:04o}, requested 0600"
                    );
                    let mut pem = String::new();
                    std::fs::File::open(&key)
                        .expect("open the surviving key")
                        .read_to_string(&mut pem)
                        .expect("read the surviving key");
                    let on_disk = Keypair::from_pem(&pem)
                        .expect("the surviving key must parse as a keypair")
                        .did()
                        .to_string();
                    for did in &oks {
                        assert_eq!(
                            *did, on_disk,
                            "{label}: a successful boot reported an identity the disk does not \
                             hold"
                        );
                    }
                } else {
                    // Invariant: no key means no boot may claim success, and
                    // the tree must be clean enough that the next boot works.
                    assert!(
                        oks.is_empty(),
                        "{label}: a boot reported success with no key on disk: {oks:?}"
                    );
                    let kp = load_or_create_keypair_at(&key).unwrap_or_else(|e| {
                        panic!(
                            "{label}: every boot failed, so a retry must succeed, got: {e:#}\n\
                             errors: {errs:?}\nkey storage:\n{}",
                            identity_key_tree(base.path(), &key)
                        )
                    });
                    assert_identity_success(base.path(), &key, &[one.clone(), two.clone()]);
                    assert!(
                        !kp.did().to_string().is_empty(),
                        "{label}: the recovering boot must produce an identity"
                    );
                }

                let tally = &mut tallies[arm_idx].1;
                if oks.len() == roles.len() {
                    tally.all_ok += 1;
                } else if oks.is_empty() {
                    tally.none_ok += 1;
                } else {
                    tally.some_ok += 1;
                }
                // The rollback-under-an-adopted-directory window: a boot that
                // was refused because the directory it held was unlinked.
                if errs.iter().any(|(_, t)| {
                    t.contains("No such file or directory") || t.contains("(os error 2)")
                }) {
                    tally.adopted_dir_unlinked += 1;
                }
            }
        }

        for (arm, tally) in &tallies {
            println!(
                "identity-race-summary: arm={arm} iterations={iterations} all_ok={} some_ok={} \
                 none_ok={} adopted_dir_unlinked={}",
                tally.all_ok, tally.some_ok, tally.none_ok, tally.adopted_dir_unlinked
            );
        }
    }

    /// Bare `TWIGPINE_KEY=identity.pem` (and `./identity.pem`) must still create
    /// the identity in the working directory. The p2p key refuses that form on
    /// purpose; the node identity has always allowed it.
    #[cfg(unix)]
    #[test]
    #[ignore = "self-exec fixture: only runs under TWIGPINE_TEST_FIXTURE=identity-key-bare"]
    fn fixture_bare_identity_key_in_cwd() {
        use std::os::unix::fs::PermissionsExt;

        if std::env::var("TWIGPINE_TEST_FIXTURE").ok().as_deref() != Some("identity-key-bare") {
            return;
        }
        let cwd = std::path::PathBuf::from(
            std::env::var("TWIGPINE_TEST_BASE").expect("TWIGPINE_TEST_BASE"),
        );
        std::env::set_current_dir(&cwd).expect("chdir into isolated tempdir");
        let cwd_mode_before = std::fs::symlink_metadata(".").unwrap().permissions().mode() & 0o7777;

        let name = std::env::var("TWIGPINE_TEST_KEY_NAME").expect("TWIGPINE_TEST_KEY_NAME");
        let kp = load_or_create_keypair_at(std::path::Path::new(&name))
            .unwrap_or_else(|e| panic!("bare identity path {name:?} must create, got: {e:#}"));
        assert!(
            std::path::Path::new(&name).exists() || std::path::Path::new("identity.pem").exists(),
            "the key must land in the working directory"
        );
        let key = if std::path::Path::new(&name).exists() {
            std::path::PathBuf::from(&name)
        } else {
            std::path::PathBuf::from("identity.pem")
        };
        assert_eq!(
            std::fs::symlink_metadata(&key)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600,
            "the identity key must be owner-only"
        );
        let cwd_mode_after = std::fs::symlink_metadata(".").unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            cwd_mode_before, cwd_mode_after,
            "creating a bare identity key must not chmod the working directory"
        );
        let reloaded = load_or_create_keypair_at(std::path::Path::new(&name)).expect("reload");
        assert_eq!(kp.did(), reloaded.did(), "the identity must be stable");
        println!("identity-key-bare: asserted did={}", kp.did());
    }

    #[cfg(unix)]
    #[test]
    fn bare_identity_key_path_creates_in_cwd_without_chmodding_cwd() {
        use std::os::unix::fs::PermissionsExt;

        for name in ["identity.pem", "./identity.pem"] {
            let base = tempfile::tempdir().unwrap();
            std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut cmd = std::process::Command::new(std::env::current_exe().expect("current_exe"));
            cmd.args([
                "identity_key::identity_key_storage_tests::fixture_bare_identity_key_in_cwd",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env("TWIGPINE_TEST_FIXTURE", "identity-key-bare")
            .env("TWIGPINE_TEST_BASE", base.path())
            .env("TWIGPINE_TEST_KEY_NAME", name);
            let output = cmd.output().expect("spawn the bare-identity fixture");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "name={name}: bare identity path must create\n\
                 --- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
            );
            assert!(
                stdout.contains("1 passed"),
                "name={name}: filter must select one passing test\n{stdout}"
            );
            assert!(
                stdout.contains("identity-key-bare: asserted did="),
                "name={name}: fixture must print its sentinel\n{stdout}"
            );
            let cwd_mode = std::fs::symlink_metadata(base.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(
                cwd_mode, 0o755,
                "name={name}: the parent test must also see cwd left at 0755"
            );
        }
    }

    /// A 0600 identity file is not protected if cwd is group/world-writable:
    /// another local user can unlink or replace the entry. Creating into that
    /// cwd must fail, and must not leave a key behind. Do not chmod cwd.
    #[cfg(unix)]
    #[test]
    #[ignore = "self-exec fixture: only runs under TWIGPINE_TEST_FIXTURE=identity-key-bare-writable"]
    fn fixture_bare_identity_key_in_writable_cwd_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        if std::env::var("TWIGPINE_TEST_FIXTURE").ok().as_deref()
            != Some("identity-key-bare-writable")
        {
            return;
        }
        let cwd = std::path::PathBuf::from(
            std::env::var("TWIGPINE_TEST_BASE").expect("TWIGPINE_TEST_BASE"),
        );
        std::env::set_current_dir(&cwd).expect("chdir into isolated tempdir");
        std::fs::set_permissions(&cwd, std::fs::Permissions::from_mode(0o777)).unwrap();
        let cwd_mode_before = std::fs::symlink_metadata(".").unwrap().permissions().mode() & 0o7777;

        let Err(err) = load_or_create_keypair_at(std::path::Path::new("identity.pem")) else {
            panic!("a bare identity path under a writable cwd must be refused");
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains("writable beyond its owner") || msg.contains("0777"),
            "the refusal must name the writable-parent reason, got: {msg}"
        );
        assert!(
            !std::path::Path::new("identity.pem").exists(),
            "a refused cwd must not have identity.pem created"
        );
        let cwd_mode_after = std::fs::symlink_metadata(".").unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            cwd_mode_before, cwd_mode_after,
            "refusing a writable cwd must not chmod it"
        );
        println!("identity-key-bare-writable: asserted");
    }

    #[cfg(unix)]
    #[test]
    fn bare_identity_key_path_refuses_a_writable_cwd() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let mut cmd = std::process::Command::new(std::env::current_exe().expect("current_exe"));
        cmd.args([
            "identity_key::identity_key_storage_tests::fixture_bare_identity_key_in_writable_cwd_is_refused",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("TWIGPINE_TEST_FIXTURE", "identity-key-bare-writable")
        .env("TWIGPINE_TEST_BASE", base.path());
        let output = cmd
            .output()
            .expect("spawn the writable-cwd identity fixture");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "writable cwd must refuse the bare identity path\n\
             --- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
        );
        assert!(
            stdout.contains("1 passed"),
            "filter must select one passing test\n{stdout}"
        );
        assert!(
            stdout.contains("identity-key-bare-writable: asserted"),
            "fixture must print its sentinel\n{stdout}"
        );
        let leftovers: Vec<_> = std::fs::read_dir(base.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .collect();
        assert!(
            leftovers.is_empty(),
            "parent must also see no identity.pem, found: {leftovers:?}"
        );
        let cwd_mode = std::fs::symlink_metadata(base.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(cwd_mode, 0o777, "cwd must stay 0777");
    }

    /// An existing key in a writable directory still loads. Create is refused
    /// there; turning that into a boot failure on upgrade would strand nodes
    /// that already have a key.
    #[cfg(unix)]
    #[test]
    fn existing_identity_in_a_writable_dir_still_loads() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let key = base.path().join("identity.pem");
        let created = load_or_create_keypair_at(&key).expect("create under 0755");
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let reloaded = load_or_create_keypair_at(&key)
            .expect("an existing identity in a writable directory must still load");
        assert_eq!(created.did(), reloaded.did());
        assert_eq!(
            std::fs::symlink_metadata(base.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o777,
            "load must not chmod the writable directory"
        );
    }

    #[cfg(unix)]
    #[test]
    fn identity_symlink_key_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let real = base.path().join("real.pem");
        let created = load_or_create_keypair_at(&real).expect("create the symlink target");
        std::os::unix::fs::symlink(&real, base.path().join("identity.pem")).unwrap();
        let err = match load_or_create_keypair_at(&base.path().join("identity.pem")) {
            Ok(kp) => panic!(
                "a symlink at the identity path must be refused, not followed; loaded did={}",
                kp.did()
            ),
            Err(e) => format!("{e:#}"),
        };
        assert!(
            err.contains("symlink") || err.to_lowercase().contains("too many levels"),
            "symlink refusal must name the link, got: {err}"
        );
        let reread = load_or_create_keypair_at(&real).expect("target still loads by its real path");
        assert_eq!(
            created.did(),
            reread.did(),
            "the symlink target must be unchanged"
        );
    }

    #[cfg(unix)]
    #[test]
    fn identity_symlinked_grandparent_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        let real = base.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let key = link.join("keys").join("identity.pem");
        let err = match load_or_create_keypair_at(&key) {
            Ok(_) => panic!("a symlinked grandparent must be refused, not followed"),
            Err(e) => format!("{e:#}"),
        };
        assert!(
            err.contains("symlink")
                || err.to_lowercase().contains("too many levels")
                || err.contains("loop"),
            "symlinked grandparent refusal must name the link, got: {err}"
        );
        assert!(
            !real.join("keys").exists(),
            "symlink target must be untouched"
        );
    }

    /// Build `base/evil/one` plus `base/link -> evil`, the layout every
    /// interior-symlink row shares. `link` is relative so the layout is
    /// self-contained; the absolute row builds its own.
    #[cfg(unix)]
    fn plant_interior_symlink_layout(base: &std::path::Path) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let evil = base.join("evil");
        std::fs::create_dir(&evil).expect("create the symlink target directory");
        std::fs::set_permissions(&evil, std::fs::Permissions::from_mode(0o700))
            .expect("chmod the symlink target directory");
        let one = evil.join("one");
        std::fs::create_dir(&one).expect("create the already-existing next level");
        std::fs::set_permissions(&one, std::fs::Permissions::from_mode(0o700))
            .expect("chmod the already-existing next level");
        std::os::unix::fs::symlink("evil", base.join("link")).expect("plant the interior symlink");
        evil
    }

    /// `O_NOFOLLOW` binds the FINAL component only, so an interior symlink
    /// whose next level already exists is resolved in one open and followed.
    /// With `link -> evil` and `evil/one` present, the walk-up opens
    /// `link/one` by pathname, anchors on `evil/one`, and creates the node
    /// identity inside the attacker's tree.
    #[cfg(unix)]
    #[test]
    fn identity_interior_symlink_with_existing_next_level_is_refused_not_followed() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let evil = plant_interior_symlink_layout(base.path());

        let key = base
            .path()
            .join("link")
            .join("one")
            .join("two")
            .join("identity.pem");
        match load_or_create_keypair_at(&key) {
            Ok(kp) => panic!(
                "an interior symlink on the key path was followed, not refused: the identity \
                 {} was created through {} into the symlink's target\nkey storage:\n{}",
                kp.did(),
                key.display(),
                identity_key_tree(base.path(), &key)
            ),
            Err(e) => assert_names_symlink_refusal(
                &format!("{e:#}"),
                "an interior symlink whose next level already exists",
            ),
        }
        assert_identity_absent(&evil.join("one").join("two"));
        assert_no_identity_key_under(
            base.path(),
            "an interior symlink with an existing next level",
        );
    }

    /// The same interior symlink pointed by absolute path at a directory
    /// outside the base. Following it publishes the node's identity somewhere
    /// the configured path does not name at all, so the assertion is that no
    /// key appears outside the base.
    #[cfg(unix)]
    #[test]
    fn identity_interior_symlink_escaping_the_base_must_not_publish_the_key_outside_it() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::set_permissions(outside.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let outside_one = outside.path().join("one");
        std::fs::create_dir(&outside_one).expect("create the escaped next level");
        std::fs::set_permissions(&outside_one, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(outside.path(), base.path().join("link"))
            .expect("plant the absolute escaping symlink");

        let key = base
            .path()
            .join("link")
            .join("one")
            .join("two")
            .join("identity.pem");
        match load_or_create_keypair_at(&key) {
            Ok(kp) => panic!(
                "an absolute interior symlink was followed out of the base: the identity {} \
                 was created outside {} through {}",
                kp.did(),
                base.path().display(),
                key.display()
            ),
            Err(e) => assert_names_symlink_refusal(
                &format!("{e:#}"),
                "an interior symlink whose target is outside the base",
            ),
        }
        assert_no_identity_key_under(outside.path(), "an escaping interior symlink");
        assert_identity_absent(&outside_one.join("two"));
    }

    /// A chain, because refusing one link is not the same property as
    /// refusing the path. `l1 -> l2 -> evil`, so the resolution that must be
    /// refused takes two hops before it reaches the existing next level.
    #[cfg(unix)]
    #[test]
    fn identity_chained_interior_symlinks_are_refused_not_followed() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let evil = base.path().join("evil");
        std::fs::create_dir(&evil).unwrap();
        std::fs::set_permissions(&evil, std::fs::Permissions::from_mode(0o700)).unwrap();
        let one = evil.join("one");
        std::fs::create_dir(&one).unwrap();
        std::fs::set_permissions(&one, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink("evil", base.path().join("l2")).expect("plant the second hop");
        std::os::unix::fs::symlink("l2", base.path().join("l1")).expect("plant the first hop");

        let key = base
            .path()
            .join("l1")
            .join("one")
            .join("two")
            .join("identity.pem");
        match load_or_create_keypair_at(&key) {
            Ok(kp) => panic!(
                "a two-link chain on the key path was followed, not refused: the identity {} \
                 was created through {}",
                kp.did(),
                key.display()
            ),
            Err(e) => {
                assert_names_symlink_refusal(&format!("{e:#}"), "a chain of two interior symlinks")
            }
        }
        assert_identity_absent(&one.join("two"));
        assert_no_identity_key_under(base.path(), "a chain of two interior symlinks");
    }

    /// The existing-named-parent fast path never enters the walk: it opens the
    /// whole configured parent pathname in one call and publishes into
    /// whatever that resolves to. `link/one` exists through the symlink, so
    /// this row reaches the fast path and not the walk-up.
    #[cfg(unix)]
    #[test]
    fn identity_existing_named_parent_reached_through_a_symlink_is_refused_not_followed() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let evil = plant_interior_symlink_layout(base.path());

        let key = base.path().join("link").join("one").join("identity.pem");
        match load_or_create_keypair_at(&key) {
            Ok(kp) => panic!(
                "the existing-named-parent fast path followed an interior symlink: the identity \
                 {} was published into {} through {}",
                kp.did(),
                evil.join("one").display(),
                key.display()
            ),
            Err(e) => assert_names_symlink_refusal(
                &format!("{e:#}"),
                "an interior symlink on the existing-named-parent fast path",
            ),
        }
        assert_identity_absent(&evil.join("one").join("identity.pem"));
        assert_no_identity_key_under(base.path(), "the existing-named-parent fast path");
    }

    /// Fixture: the relative-path row. `cwd` is process-global, so the row
    /// that proves a relative configured path is judged the same way runs in
    /// its own process. Double-gated like the other fixtures here: `#[ignore]`
    /// keeps it out of a normal run and the env check keeps it inert under a
    /// bare `--ignored` sweep, which would otherwise chdir the shared test
    /// process.
    #[cfg(unix)]
    #[test]
    #[ignore = "self-exec fixture: only runs under TWIGPINE_TEST_FIXTURE=identity-symlink-relative"]
    fn fixture_identity_relative_path_with_interior_symlink() {
        if std::env::var("TWIGPINE_TEST_FIXTURE").ok().as_deref()
            != Some("identity-symlink-relative")
        {
            return;
        }
        let base = std::path::PathBuf::from(
            std::env::var("TWIGPINE_TEST_BASE").expect("TWIGPINE_TEST_BASE"),
        );
        let evil = plant_interior_symlink_layout(&base);
        std::env::set_current_dir(&base).expect("chdir into the row's base");

        let call_path = std::path::Path::new("link/one/two/identity.pem");
        match load_or_create_keypair_at(call_path) {
            Ok(kp) => panic!(
                "an interior symlink on a RELATIVE key path was followed, not refused: the \
                 identity {} was created through {}",
                kp.did(),
                call_path.display()
            ),
            Err(e) => assert_names_symlink_refusal(
                &format!("{e:#}"),
                "an interior symlink on a relative configured path",
            ),
        }
        assert_identity_absent(&evil.join("one").join("two"));
        assert_no_identity_key_under(&base, "a relative path with an interior symlink");
        println!("identity-symlink-relative: refused");
    }

    /// Driver for the relative row. An absolute path is not the only shape an
    /// operator configures, and the walk resolves a relative pathname against
    /// the process cwd, so the same interior-symlink refusal has to hold there.
    #[cfg(unix)]
    #[test]
    fn identity_relative_key_path_with_interior_symlink_is_refused_not_followed() {
        use std::os::unix::fs::PermissionsExt;

        const REFUSED_SENTINEL: &str = "identity-symlink-relative: refused";

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        let mut cmd = std::process::Command::new(std::env::current_exe().expect("current_exe"));
        cmd.args([
            "identity_key::identity_key_storage_tests::fixture_identity_relative_path_with_interior_symlink",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("TWIGPINE_TEST_FIXTURE", "identity-symlink-relative")
        .env("TWIGPINE_TEST_BASE", base.path());
        let output = cmd
            .output()
            .expect("spawn the relative-path symlink fixture");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(
            output.status.success(),
            "a relative key path with an interior symlink must be refused, not followed\n\
             --- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
        );
        // A filter matching nothing exits 0, and the fixture's env gate returns
        // early as a passing test, so neither alone is proof the row ran.
        assert!(
            stdout.contains("1 passed"),
            "the filter must select one passing test\n{stdout}"
        );
        assert!(
            stdout.contains(REFUSED_SENTINEL),
            "the fixture must print its refusal sentinel\n--- stdout ---\n{stdout}"
        );
    }

    /// THE LOAD PATH, which is the identity-substitution primitive rather than
    /// a permissions bug. The node's real key sits at `a/keys/identity.pem`
    /// and the configured path is `link/keys/identity.pem`. An attacker who
    /// can only repoint `link` from `a` to `b` makes the load resolve to a PEM
    /// they supplied, and the node boots as THEIR DID while the real key is
    /// still on disk, untouched, with nothing logged as wrong.
    ///
    /// The assertion is on the DID, not on a mode or an error string: a mode
    /// assertion cannot see a substitution, because the substituted key is
    /// a perfectly well-formed 0600 PEM.
    #[cfg(unix)]
    #[test]
    fn identity_load_through_repointed_interior_symlink_must_not_adopt_the_substituted_key() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        let real_key = base.path().join("a").join("keys").join("identity.pem");
        let real_did = load_or_create_keypair_at(&real_key)
            .expect("plant the node's real identity")
            .did()
            .to_string();
        let attacker_key = base.path().join("b").join("keys").join("identity.pem");
        let attacker_did = load_or_create_keypair_at(&attacker_key)
            .expect("plant the attacker's identity")
            .did()
            .to_string();
        assert_ne!(
            real_did, attacker_did,
            "the row needs two distinct identities to tell substitution from a load"
        );
        let real_bytes = std::fs::read(&real_key).expect("read the real key");

        // The configured path never changes. Only the interior component does,
        // which is exactly the authority an attacker with write access to one
        // directory has.
        let link = base.path().join("link");
        std::os::unix::fs::symlink("a", &link).expect("point the configured path at the real key");
        std::fs::remove_file(&link).expect("the attacker repoints the interior component");
        std::os::unix::fs::symlink("b", &link).expect("repoint the interior component");

        let configured = link.join("keys").join("identity.pem");
        match load_or_create_keypair_at(&configured) {
            Ok(kp) => {
                let booted = kp.did().to_string();
                if booted == attacker_did {
                    panic!(
                        "identity substitution: repointing the interior symlink {} made the node \
                         boot as the attacker's identity {attacker_did} (planted at {}) instead \
                         of its own {real_did} at {}",
                        link.display(),
                        attacker_key.display(),
                        real_key.display()
                    );
                }
                panic!(
                    "the load followed the interior symlink at {} and returned {booted} rather \
                     than refusing the path",
                    link.display()
                );
            }
            Err(e) => assert_names_symlink_refusal(
                &format!("{e:#}"),
                "a repointed interior symlink on the load path",
            ),
        }

        assert_eq!(
            std::fs::read(&real_key).expect("read the real key"),
            real_bytes,
            "the real key must be untouched by the refused boot"
        );
        assert_eq!(
            load_or_create_keypair_at(&real_key)
                .expect("the real key must still load by its real path")
                .did()
                .to_string(),
            real_did,
            "the node's own identity must be unchanged"
        );
    }

    /// The weaker variant of the same primitive. The attacker repoints the
    /// interior component at an EMPTY directory, the load finds no key, and
    /// the create path mints a fresh identity and logs it as a first boot. The
    /// node comes up with a DID nobody knows and its real key is orphaned in
    /// place with nothing reported.
    #[cfg(unix)]
    #[test]
    fn identity_load_through_symlink_to_an_empty_directory_must_not_silently_mint_a_new_identity() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        let real_key = base.path().join("a").join("keys").join("identity.pem");
        let real_did = load_or_create_keypair_at(&real_key)
            .expect("plant the node's real identity")
            .did()
            .to_string();
        let real_bytes = std::fs::read(&real_key).expect("read the real key");

        let empty_keys = base.path().join("empty").join("keys");
        std::fs::create_dir_all(&empty_keys).expect("create the empty target tree");
        std::fs::set_permissions(&empty_keys, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(
            base.path().join("empty"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let link = base.path().join("link");
        std::os::unix::fs::symlink("a", &link).expect("point the configured path at the real key");
        std::fs::remove_file(&link).expect("the attacker repoints the interior component");
        std::os::unix::fs::symlink("empty", &link).expect("repoint at an empty directory");

        let configured = link.join("keys").join("identity.pem");
        match load_or_create_keypair_at(&configured) {
            Ok(kp) => {
                let booted = kp.did().to_string();
                panic!(
                    "silent identity loss: repointing the interior symlink {} at an empty \
                     directory made the node mint a fresh identity {booted} as if this were a \
                     first boot, orphaning its real identity {real_did} at {}",
                    link.display(),
                    real_key.display()
                );
            }
            Err(e) => assert_names_symlink_refusal(
                &format!("{e:#}"),
                "an interior symlink repointed at an empty directory",
            ),
        }

        assert_identity_absent(&empty_keys.join("identity.pem"));
        assert_eq!(
            std::fs::read(&real_key).expect("read the real key"),
            real_bytes,
            "the real key must be untouched by the refused boot"
        );
        assert_eq!(
            load_or_create_keypair_at(&real_key)
                .expect("the real key must still load by its real path")
                .did()
                .to_string(),
            real_did,
            "the node's own identity must be unchanged"
        );
    }

    /// Already correct, and here so it stays that way: a symlink at the key's
    /// IMMEDIATE parent is the final component of the load's directory open,
    /// which is the one position `O_NOFOLLOW` does bind.
    #[cfg(unix)]
    #[test]
    fn identity_symlinked_immediate_parent_is_refused_at_load() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let real = base.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        let planted_did = load_or_create_keypair_at(&real.join("identity.pem"))
            .expect("plant a key behind the symlink")
            .did()
            .to_string();
        std::os::unix::fs::symlink("real", base.path().join("link")).unwrap();

        let configured = base.path().join("link").join("identity.pem");
        match load_or_create_keypair_at(&configured) {
            Ok(kp) => panic!(
                "a symlink at the key's immediate parent was followed: loaded {} (planted \
                 {planted_did}) through {}",
                kp.did(),
                configured.display()
            ),
            Err(e) => assert_names_symlink_refusal(
                &format!("{e:#}"),
                "a symlink at the key's immediate parent",
            ),
        }
    }

    /// Already correct, and here so it stays that way: a dangling symlink is
    /// refused rather than replaced by a real directory of the same name,
    /// both when it is the top component of the missing suffix and when it
    /// sits under a real directory.
    #[cfg(unix)]
    #[test]
    fn identity_dangling_symlink_on_the_key_path_is_refused_never_replaced() {
        use std::os::unix::fs::PermissionsExt;

        for under_real_dir in [false, true] {
            let base = tempfile::tempdir().unwrap();
            std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let holder = if under_real_dir {
                let real = base.path().join("real");
                std::fs::create_dir(&real).unwrap();
                std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
                real
            } else {
                base.path().to_path_buf()
            };
            let link = holder.join("link");
            std::os::unix::fs::symlink("nowhere", &link).expect("plant the dangling symlink");

            let key = link.join("one").join("identity.pem");
            let where_ = if under_real_dir {
                "a dangling symlink under a real directory"
            } else {
                "a dangling symlink at the top of the path"
            };
            match load_or_create_keypair_at(&key) {
                Ok(kp) => panic!(
                    "{where_} was not refused: the identity {} was created through {}",
                    kp.did(),
                    key.display()
                ),
                Err(e) => assert_names_symlink_refusal(&format!("{e:#}"), where_),
            }
            assert!(
                std::fs::symlink_metadata(&link)
                    .expect("the dangling symlink must still be there")
                    .file_type()
                    .is_symlink(),
                "{where_}: the refused boot replaced {} with something else",
                link.display()
            );
            assert_no_identity_key_under(base.path(), where_);
        }
    }

    /// 0111 grandparent cannot mkdir, so the key directory must already exist.
    /// Opening that grandparent must not require directory-list permission.
    #[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
    #[test]
    fn identity_search_only_grandparent_publishes_into_existing_key_dir() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let gp = base.path().join("searchonly");
        let keys = gp.join("keys");
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&gp, std::fs::Permissions::from_mode(0o111)).unwrap();
        let key = keys.join("identity.pem");
        let created = match load_or_create_keypair_at(&key) {
            Ok(kp) => kp,
            Err(e) => {
                let _ = std::fs::set_permissions(&gp, std::fs::Permissions::from_mode(0o700));
                panic!("search-only grandparent must be enough to publish into an existing 0700 key dir: {e:#}");
            }
        };
        let reloaded = load_or_create_keypair_at(&key);
        std::fs::set_permissions(&gp, std::fs::Permissions::from_mode(0o700)).unwrap();
        let reloaded = reloaded.expect("reload");
        assert_eq!(created.did(), reloaded.did());
    }

    /// `/identity.pem` is a pathname contract, not a filesystem probe: its
    /// parent is the root, which the operator has already nominated, so
    /// `create_pinned_dir_and_publish` must take the already-nominated branch.
    /// Asserted lexically because a probe against the real `/` cannot be
    /// isolated and, run as root, leaves a real key at `/identity.pem`.
    #[cfg(unix)]
    #[test]
    fn identity_root_adjacent_path_is_an_already_nominated_parent() {
        use std::path::{Component, Path};

        let root_adjacent = Path::new("/identity.pem");

        assert!(
            !key_files::path_denotes_a_directory(root_adjacent, None),
            "the lexical gate in load_or_create_keypair_at must admit /identity.pem"
        );
        assert!(
            !root_adjacent
                .components()
                .any(|c| c == Component::ParentDir),
            "/identity.pem walks back out through no `..`"
        );
        assert_eq!(
            key_files::key_parent(root_adjacent),
            Path::new("/"),
            "the lexical parent of /identity.pem is the filesystem root"
        );
        assert!(
            key_files::identity_parent_is_already_nominated(root_adjacent),
            "root-adjacent identity path must take the already-nominated branch, not the named-parent branch that fails with 'names no final directory component'"
        );

        for nominated in ["identity.pem", "./identity.pem"] {
            assert!(
                key_files::identity_parent_is_already_nominated(Path::new(nominated)),
                "{nominated} publishes into the working directory, which is already nominated"
            );
        }

        for named in [
            "/data/identity.pem",
            "keys/identity.pem",
            "/identity/identity.pem",
        ] {
            assert!(
                !key_files::identity_parent_is_already_nominated(Path::new(named)),
                "{named} names a parent component this process may create"
            );
        }
    }

    /// A terminal `.` is a directory spelling. Path drops it, so this would
    /// otherwise publish a 0600 file named `keys` under `data`.
    #[cfg(unix)]
    #[test]
    fn identity_terminal_dot_path_is_refused_without_retargeting() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let data = base.path().join("data");
        std::fs::create_dir(&data).unwrap();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
        let spelling = format!("{}/keys/.", data.display());
        let key = std::path::Path::new(&spelling);
        let Err(err) = load_or_create_keypair_at(key) else {
            panic!("a terminal `.` identity path must be refused");
        };
        let text = format!("{err:#}");
        assert!(
            text.contains("must name a key file") || text.contains("directory"),
            "the refusal must name the directory spelling, got: {text}"
        );
        let mode = std::fs::symlink_metadata(&data)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o755, "rejection must not chmod the parent");
        assert!(
            !data.join("keys").exists(),
            "rejection must not create a file named keys"
        );
    }
}
