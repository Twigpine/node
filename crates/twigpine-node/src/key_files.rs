#[cfg(any(unix, feature = "p2p"))]
use std::path::PathBuf;
use std::path::{Component, Path};

#[cfg(any(unix, feature = "p2p"))]
use anyhow::{Context, Result};
#[cfg(feature = "p2p")]
use libp2p_identity as identity;
#[cfg(feature = "p2p")]
use tracing::info;
#[cfg(all(unix, feature = "p2p"))]
use tracing::warn;
#[cfg(feature = "p2p")]
use zeroize::Zeroizing;

/// The directory holding `key_path`, and the single answer to that question for
/// every site in this module plus `Config::validate`.
///
/// `Path::parent` is not enough on its own. A bare filename yields `Some("")`
/// and `./p2p.key` yields `Some(".")`, both naming the process working
/// directory while looking different; an empty path yields `None`. Collapsing
/// all of those to `.` keeps the callers from each inventing their own answer,
/// which is what they used to do: one filtered the empty case out and skipped
/// the directory guard entirely, one already normalized correctly, and one
/// opened `""` and silently did nothing.
///
/// The `.` return is the "names no directory" signal, not a usable directory.
/// `Config::validate` rejects a p2p key path that lands here, so a validated
/// config never reaches it; `load_or_create_p2p_keypair` refuses it as well, as
/// a backstop rather than the gate.
pub(crate) fn key_parent(key_path: &Path) -> &Path {
    match key_path.parent() {
        Some(parent) if parent.components().any(|c| c != Component::CurDir) => parent,
        _ => Path::new("."),
    }
}

/// Whether the identity key's lexical parent is a directory the operator has
/// already nominated by shape alone: the working directory (`identity.pem`,
/// `./identity.pem`) or the filesystem root (`/identity.pem`). Those are
/// published into as-is and never created, pinned, or chmodded; any other
/// parent is a named component this process may create.
///
/// Lexical on purpose so the contract is testable without touching the
/// filesystem: a probe against `/` cannot be isolated and, run as root, leaves
/// a real key at `/identity.pem`.
pub(crate) fn identity_parent_is_already_nominated(key_path: &Path) -> bool {
    key_parent(key_path).file_name().is_none()
}

/// Whether `key_path` fails to name a directory the node is willing to manage.
///
/// This is the gate `Config::validate` applies, kept next to `key_parent`
/// because the two answer the same question and drifting apart is how the
/// original defect happened.
///
/// An absolute path always names its directory unambiguously, so it passes.
/// A relative path is judged lexically against two ways of failing to name one:
///
///   * no directory at all, so the parent is empty or nothing but `.`
///     (`p2p.key`, `./p2p.key`, `p2p.key/`, `""`), and
///   * a parent that walks back out through `..` (`a/../p2p.key`,
///     `./keys/../p2p.key`, `../p2p.key`).
///
/// The second case is the one that is easy to miss and was missed once: those
/// paths look like they name a directory, and they do not. `a/..` and
/// `./keys/..` resolve to the working directory itself, and `..` resolves above
/// it, so accepting them would put the key exactly where this check exists to
/// keep it out of, and would have the node chmod that directory to 0700 on the
/// way. Any `..` in a relative parent makes the target depend on where the
/// process was started, which is the property being refused, so the whole class
/// is rejected rather than resolved.
///
/// Lexical on purpose: no `canonicalize` (the parent legitimately does not exist
/// yet on a first start) and no `current_dir` comparison (it would reject
/// `/data/p2p.key` under a `/data` WORKDIR, an absolute directory the operator
/// named).
#[cfg(feature = "p2p")]
pub(crate) fn names_no_usable_directory(key_path: &Path) -> bool {
    let Some(parent) = key_path.parent() else {
        return true;
    };

    let mut named_a_directory = false;
    for component in parent.components() {
        match component {
            // Rejected wherever it appears, absolute paths included. An earlier
            // version exempted absolute paths on the reasoning that they cannot
            // depend on the working directory, which is true and beside the
            // point: `key_parent` hands `ensure_key_dir` the LEXICAL parent, so
            // `/data/keys/../p2p.key` chmods `/data` rather than the `keys`
            // directory the path appears to name, and `/data/../p2p.key` run as
            // root would try to tighten `/` to 0700. The hazard is chmodding a
            // resolved ancestor nobody nominated, and that does not care whether
            // the path was absolute.
            Component::ParentDir => return true,
            // `/` is a directory the operator named, so an absolute path's root
            // counts the same way a normal component does.
            Component::Normal(_) | Component::RootDir | Component::Prefix(_) => {
                named_a_directory = true
            }
            Component::CurDir => {}
        }
    }
    !named_a_directory
}

/// Whether the key file's parent directory is the filesystem root.
///
/// A key at `/p2p.key` would have `ensure_key_dir` tighten `/` to `0700` on a
/// root-run node, which breaks every other service on the host.
#[cfg(unix)]
#[cfg(feature = "p2p")]
pub(super) fn key_parent_is_filesystem_root(key_path: &Path) -> bool {
    key_parent(key_path) == Path::new("/")
}

#[cfg(not(unix))]
#[cfg(feature = "p2p")]
pub(super) fn key_parent_is_filesystem_root(_key_path: &Path) -> bool {
    false
}

/// Maximum protobuf-encoded libp2p key size accepted on read.
#[cfg(feature = "p2p")]
pub(super) const MAX_P2P_KEY_BYTES: usize = 4096;

/// Whether the remainder of a `~/...` value would escape home when joined.
///
/// This is rule 2 of the key-storage contract (see
/// [`load_or_create_p2p_keypair`]): a `~/`-prefixed path must stay beneath the
/// resolved home directory. `PathBuf::join` does not guarantee that on its
/// own — an absolute right-hand operand *replaces* the left-hand side, so
/// `home.join("/etc/p2p.key")` (from `TWIGPINE_P2P_KEY=~//etc/p2p.key`, whose
/// doubled separator leaves a rooted suffix after the `~/` is stripped) is
/// `/etc/p2p.key`. On Windows a drive or UNC prefix replaces the base the same
/// way even without a root, and `..` walks back out of home lexically. So the
/// suffix is accepted only when every component is an ordinary name (or a
/// no-op `.`), which is exactly the class of suffixes for which
/// `home.join(suffix)` provably keeps `home` as a prefix. Everything else is
/// rejected before the join, instead of joined and repaired after.
pub(crate) fn tilde_suffix_escapes_home(suffix: &str) -> bool {
    Path::new(suffix).components().any(|c| {
        matches!(
            c,
            Component::RootDir | Component::Prefix(_) | Component::ParentDir
        )
    })
}

/// Mode bits alone do not make something node-owned. A `0700` directory or a
/// `0600` file belonging to a different user passes every permission check here
/// while that user keeps the ability to replace what is inside it, which means
/// they choose the node's libp2p identity. That is the capability the persisted
/// key exists to take away, so it is refused rather than warned about.
#[cfg(unix)]
#[cfg(feature = "p2p")]
pub(super) fn foreign_ownership_error(
    what: &str,
    path: &Path,
    owner_uid: u32,
    euid: u32,
) -> Option<String> {
    if owner_uid == euid {
        return None;
    }
    Some(format!(
        "p2p {what} {} is owned by uid {} but this node runs as uid {}; that user can \
         replace it and so decides the node's libp2p identity, which is what the persisted \
         key exists to prevent. Point {} at a location this user owns, or have the owner \
         hand it over; the node will not adopt it.",
        path.display(),
        owner_uid,
        euid,
        if what == "key directory" {
            "TWIGPINE_P2P_KEY's directory"
        } else {
            "TWIGPINE_P2P_KEY"
        }
    ))
}

/// Pinned-creation primitives: the only way to obtain a `Pinned<T>`.
///
/// POSIX applies the process umask to every requested creation mode, so the
/// mode argument to `mkdirat`, `openat(O_CREAT)`, `mkdir` or `create_dir_all`
/// is a REQUEST and not a result. Under a mask that removes owner bits a
/// requested 0700 directory lands 0000 and cannot be reopened at all, and a
/// requested 0600 key is published unreadable, so the boot that created it
/// succeeds on its already-open descriptor and the next boot loses p2p.
///
/// Every object this process creates therefore goes through one rule: create,
/// pin the mode on the object we just made, reopen or keep the descriptor, and
/// verify the ACHIEVED mode by `fstat` before anything relies on it. A race
/// winner is never pinned; it is verified as-is, which is the rule the ancestor
/// walk already applied and this module preserves.
///
/// `Pinned<T>`'s field is private to this module and no constructor is
/// exported, so a descriptor that did not go through one of these helpers
/// cannot be handed to key-directory construction or to publication. That is
/// what makes the rule compile-enforced rather than reviewed.
#[cfg(unix)]
pub(crate) mod pin {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;

    /// A file or directory whose achieved mode has been verified on this
    /// descriptor. Constructible only by the helpers below.
    #[derive(Debug)]
    pub(crate) struct Pinned<T>(T);

    impl<T> Pinned<T> {
        #[cfg(feature = "p2p")]
        pub(crate) fn get(&self) -> &T {
            &self.0
        }
        pub(crate) fn get_mut(&mut self) -> &mut T {
            &mut self.0
        }
        pub(crate) fn into_inner(self) -> T {
            self.0
        }
    }

    // Test-only injection points, thread-local so an armed test cannot
    // disturb the ones running beside it.
    //   SKIP_MODE_PIN     makes the pin a no-op, so the exact-mode verification
    //                     is observed refusing rather than silently masked by a
    //                     pin that was doing the work (INV-21(i)).
    //   RACE_CREATE_MODE  creates the component by path between the ENOENT and
    //                     the mkdirat, so the race-lost arm is deterministic.
    #[cfg(test)]
    thread_local! {
        pub(crate) static SKIP_MODE_PIN: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        pub(crate) static RACE_CREATE_MODE: std::cell::Cell<Option<u32>> =
            const { std::cell::Cell::new(None) };
    }

    fn io_err(kind: std::io::ErrorKind, msg: String) -> std::io::Error {
        std::io::Error::new(kind, msg)
    }

    /// `fstat` the descriptor and require the exact mode, the expected object
    /// type, and ownership by this uid. The error names the ACHIEVED mode
    /// against the REQUESTED one, which is what lets a failure be attributed to
    /// the mode rather than read as a generic open failure.
    pub(crate) fn verify_exact_mode(
        fd: std::os::fd::RawFd,
        want: libc::mode_t,
        want_dir: bool,
        display: &Path,
        euid: u32,
    ) -> std::io::Result<()> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat writes the struct on success; the return value is
        // checked before the struct is read.
        if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fstat returned 0, so the struct is initialised.
        let st = unsafe { st.assume_init() };

        let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        if is_dir != want_dir {
            return Err(io_err(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "{} is not {}",
                    display.display(),
                    if want_dir {
                        "a directory"
                    } else {
                        "a regular file"
                    }
                ),
            ));
        }
        if st.st_uid != euid {
            return Err(io_err(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{} is owned by uid {} rather than this node (uid {})",
                    display.display(),
                    st.st_uid,
                    euid
                ),
            ));
        }
        let achieved = st.st_mode & 0o7777;
        if achieved != want {
            return Err(io_err(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "{} achieved mode {:04o}, requested {:04o}; the process umask masks every \
                     requested creation mode, so the mode must be pinned on the descriptor and \
                     verified rather than assumed",
                    display.display(),
                    achieved,
                    want
                ),
            ));
        }
        Ok(())
    }

    /// Create `name` below `parent_fd` at exactly 0700, or adopt the winner of
    /// a creation race.
    ///
    /// Returns the descriptor and whether this process created it. The pin is
    /// issued BEFORE the reopen, by name off the verified parent, because a
    /// directory that landed 0000 cannot be opened for reading at all, so a pin
    /// that waits for the reopen is unreachable in exactly the case it exists
    /// for. That by-name step is safe because `parent_fd` is verified here
    /// against the same predicate the ancestor walk applies (real directory,
    /// owned by this uid or root, no write beyond the owner unless sticky), and
    /// sticky forbids a non-owner from renaming our entry. The verdict is still
    /// the `fstat` on the reopened descriptor, not the chmod.
    pub(crate) fn create_dir_pinned_at(
        parent_fd: std::os::fd::RawFd,
        name: &std::ffi::OsStr,
        display: &Path,
        euid: u32,
        open_flags: libc::c_int,
    ) -> std::io::Result<(Pinned<OwnedFd>, bool)> {
        use std::os::unix::ffi::OsStrExt;

        // The helper carries its own precondition rather than inheriting it
        // from one call site: the by-name chmod below is only safe over a
        // parent that cannot be repointed by another user.
        verify_trusted_parent(parent_fd, display, euid)?;

        let cname = std::ffi::CString::new(name.as_bytes()).map_err(|_| {
            io_err(
                std::io::ErrorKind::InvalidInput,
                "path component contains an interior NUL byte".to_string(),
            )
        })?;

        // Fast path: it already exists. Adopt and verify as-is (never pin).
        // SAFETY: openat resolves `name` relative to the verified parent.
        let existing = unsafe { libc::openat(parent_fd, cname.as_ptr(), open_flags) };
        if existing >= 0 {
            // SAFETY: a descriptor we just received and own exactly once.
            return Ok((Pinned(unsafe { OwnedFd::from_raw_fd(existing) }), false));
        }
        let open_err = std::io::Error::last_os_error();
        if open_err.raw_os_error() != Some(libc::ENOENT) {
            return Err(open_err);
        }

        #[cfg(test)]
        if let Some(mode) = RACE_CREATE_MODE.with(|c| c.take()) {
            // SAFETY: mkdirat creates `name` relative to the verified parent.
            unsafe { libc::mkdirat(parent_fd, cname.as_ptr(), mode as libc::mode_t) };
        }

        let mut created = true;
        // SAFETY: mkdirat creates `name` relative to the verified parent
        // descriptor. 0700 is the requested mode; the umask masks it, which the
        // pin below repairs.
        if unsafe { libc::mkdirat(parent_fd, cname.as_ptr(), 0o700) } != 0 {
            let mk_err = std::io::Error::last_os_error();
            if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(mk_err);
            }
            // Lost the race. The winner is verified, never pinned.
            created = false;
        }

        if created {
            let skip = {
                #[cfg(test)]
                {
                    SKIP_MODE_PIN.with(|c| c.get())
                }
                #[cfg(not(test))]
                {
                    false
                }
            };
            if !skip {
                // SAFETY: fchmodat with flags 0 on a name below the verified
                // parent; the object was created by this process a moment ago
                // and the parent cannot be repointed by another user.
                if unsafe { libc::fchmodat(parent_fd, cname.as_ptr(), 0o700, 0) } != 0 {
                    return Err(rollback_created_dir(
                        parent_fd,
                        &cname,
                        std::io::Error::last_os_error(),
                    ));
                }
            }
        }

        // SAFETY: openat as above, re-resolving the object that actually landed.
        let fd = unsafe { libc::openat(parent_fd, cname.as_ptr(), open_flags) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(if created {
                rollback_created_dir(parent_fd, &cname, err)
            } else {
                err
            });
        }
        // SAFETY: a descriptor we just received and own exactly once.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        if created {
            if let Err(err) = verify_exact_mode(owned.as_raw_fd(), 0o700, true, display, euid) {
                drop(owned);
                return Err(rollback_created_dir(parent_fd, &cname, err));
            }
        }
        Ok((Pinned(owned), created))
    }

    /// Remove a directory `mkdirat` created in this invocation. Never called
    /// for an `AlreadyExists` race winner.
    fn rollback_created_dir(
        parent_fd: std::os::fd::RawFd,
        cname: &std::ffi::CString,
        primary: std::io::Error,
    ) -> std::io::Error {
        // SAFETY: `name` was created by this invocation under `parent_fd`.
        let rc = unsafe { libc::unlinkat(parent_fd, cname.as_ptr(), libc::AT_REMOVEDIR) };
        if rc == 0 {
            return primary;
        }
        let clean = std::io::Error::last_os_error();
        std::io::Error::new(
            primary.kind(),
            format!("{primary}; also failed to remove the directory this process created: {clean}"),
        )
    }

    /// Pin a file this process just created to `want` on its held descriptor
    /// and verify the achieved mode.
    pub(crate) fn pin_created_file(
        file: std::fs::File,
        want: libc::mode_t,
        display: &Path,
        euid: u32,
    ) -> std::io::Result<Pinned<std::fs::File>> {
        let skip = {
            #[cfg(test)]
            {
                SKIP_MODE_PIN.with(|c| c.get())
            }
            #[cfg(not(test))]
            {
                false
            }
        };
        if !skip {
            // SAFETY: fchmod on a descriptor this process owns.
            if unsafe { libc::fchmod(file.as_raw_fd(), want) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        verify_exact_mode(file.as_raw_fd(), want, false, display, euid)?;
        Ok(Pinned(file))
    }

    /// The ancestor predicate, applied to the parent this helper is about to
    /// chmod a child of.
    pub(crate) fn verify_trusted_parent(
        fd: std::os::fd::RawFd,
        display: &Path,
        euid: u32,
    ) -> std::io::Result<()> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat writes the struct on success; checked before read.
        if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fstat returned 0.
        let st = unsafe { st.assume_init() };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(io_err(
                std::io::ErrorKind::InvalidInput,
                format!("{}'s parent is not a directory", display.display()),
            ));
        }
        if st.st_uid != euid && st.st_uid != 0 {
            return Err(io_err(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{}'s parent is owned by uid {} rather than this node (uid {}) or root",
                    display.display(),
                    st.st_uid,
                    euid
                ),
            ));
        }
        let perms = st.st_mode & 0o777;
        let sticky = st.st_mode & 0o1000 != 0;
        if perms & 0o022 != 0 && !sticky {
            return Err(io_err(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{}'s parent has mode {:04o} and is writable beyond its owner",
                    display.display(),
                    perms
                ),
            ));
        }
        Ok(())
    }
}

/// Non-unix publication has no mode pin, so `Pinned` is only a wrapper that
/// lets the shared scratch-then-link writer type-check. The unix module above
/// stays helper-only: this constructor is not compiled there.
#[cfg(not(unix))]
#[cfg(feature = "p2p")]
pub(crate) mod pin {
    #[derive(Debug)]
    pub(crate) struct Pinned<T>(T);

    impl<T> Pinned<T> {
        pub(crate) fn wrap(inner: T) -> Self {
            Self(inner)
        }

        pub(crate) fn get_mut(&mut self) -> &mut T {
            &mut self.0
        }
    }
}

/// Descriptor-anchored ancestor walk from a trusted anchor to the key
/// directory's parent.
///
/// This replaces the old `foreign_ancestor_error` walk (path-following
/// `metadata`, missing components skipped, group-write never checked, and the
/// separately-created `create_dir_all` output never re-verified) with one walk
/// that verifies and creates the chain together:
///
///   1. Resolve the trusted anchor: the filesystem root for an absolute path,
///      or the process cwd (opened as `.`, no-follow) for a relative one. The
///      cwd's own ancestors are out of scope: the process cwd is an inode that
///      external users cannot repoint, which is what makes a relative anchor
///      safe.
///   2. Walk every component strictly above the key directory, opening each one
///      relative to the previously verified descriptor without following
///      symlinks, and judge it by fstat on the opened descriptor: real
///      directory, owner is the effective uid or root, no write bits beyond the
///      owner unless sticky (the 1777 `/tmp` shape is accepted; 0770/0775 and
///      non-sticky 0777 are refused).
///   3. Create a missing component at 0700 relative to the verified parent,
///      then reopen it no-follow and verify the object that actually landed.
///      `AlreadyExists` on create is a race: the winner gets the same full
///      verification, never automatic acceptance or refusal.
///
/// The key directory itself (the leaf) is deliberately not part of this walk:
/// `ensure_key_dir` opens it no-follow, checks its ownership, and tightens it
/// to 0700 afterwards.
#[cfg(unix)]
fn walk_dir_open_flags() -> libc::c_int {
    // Traversal needs search/execute, not directory-list. `O_RDONLY` on a
    // directory additionally requires read permission, so a safe 0111 ancestor
    // would fail before the ownership/write-authority predicate ran.
    let common = libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        libc::O_PATH | common
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
    ))]
    {
        libc::O_SEARCH | common
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
    )))]
    {
        libc::O_RDONLY | common
    }
}

#[cfg(unix)]
fn leaf_dir_open_flags() -> libc::c_int {
    // The key directory handle must support fsync and fchmod. Those fail on
    // an `O_PATH` descriptor, and a 0700 leaf is owner-readable.
    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC
}

/// Open `path` as a directory without following a symlink in the final
/// position. `flags` is either the walk set (`O_PATH` on Linux) or the leaf
/// set (`O_RDONLY`).
#[cfg(unix)]
fn open_dir_with_flags(path: &Path, flags: libc::c_int) -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} contains an interior NUL byte", path.display()),
        )
    })?;
    // SAFETY: `open` returns a new descriptor we own on success.
    let fd = unsafe { libc::open(cpath.as_ptr(), flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Map a failed no-follow component open onto the refusal vocabulary the key
/// storage tests assert on. `ENOTDIR` is what `O_NOFOLLOW | O_DIRECTORY`
/// returns for a symlink in that position, dangling or not; `ELOOP` is the
/// same refusal from a flag set without `O_DIRECTORY`. Anything else, notably
/// `ENOENT`, is passed through unchanged so callers keep their missing-component
/// handling.
#[cfg(unix)]
fn nofollow_component_error(e: std::io::Error, component: &Path) -> std::io::Error {
    match e.raw_os_error() {
        Some(code) if code == libc::ELOOP || code == libc::ENOTDIR => std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{} is a symlink or another object type rather than a real directory",
                component.display()
            ),
        ),
        _ => e,
    }
}

/// Resolve `path` to a directory descriptor one component at a time, opening
/// each component relative to the previously opened one so `O_NOFOLLOW` binds
/// at EVERY position rather than only the last.
///
/// A path-based `open(2)` applies `O_NOFOLLOW` to the final component alone,
/// which is all the kernel offers for a multi-component pathname, so every
/// interior symlink is followed during resolution. That is enough to substitute
/// the whole identity rather than merely misplace it: the load and the create
/// path resolve the configured pathname identically, so repointing one interior
/// link redirects both and the node boots as whichever key sits behind the new
/// target while its own key stays untouched on disk.
///
/// Resolution only. No component is created here, and an existing one is
/// adopted with NO ownership or mode judgment: `TWIGPINE_KEY` is a file path
/// rather than a dedicated-directory setting, so its ancestors are allowed to
/// be a shared volume or owned by another uid, and the p2p `verify_component`
/// predicate deliberately does not apply. The single refusal this adds is a
/// symlink on the key path.
///
/// The anchor is the filesystem root for an absolute path and the process cwd
/// (opened as `.`) for a relative one. A symlinked cwd is not a hole: `chdir`
/// resolves to an inode, so `open(".")` is the real directory and its ancestors
/// are out of reach of anyone who can repoint a name.
///
/// `leaf_flags` applies to the final component, which is the one the caller
/// actually uses (`leaf_dir_open_flags` when it will fsync or fchmod through
/// the handle, the walk set otherwise). Interior components are opened with the
/// walk set, which needs search rather than directory-list permission.
#[cfg(unix)]
fn resolve_dir_nofollow(path: &Path, leaf_flags: libc::c_int) -> std::io::Result<std::fs::File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    let mut names: Vec<std::ffi::OsString> = Vec::new();
    for component in path.components() {
        match component {
            // The anchor covers both, and a `.` inside the path is a no-op.
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(n) => names.push(n.to_os_string()),
            // `..` is not a symlink, so stepping through it relative to the
            // descriptor we hold is the same object the kernel would reach.
            std::path::Component::ParentDir => names.push(std::ffi::OsString::from("..")),
            std::path::Component::Prefix(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{} carries an unsupported path prefix", path.display()),
                ));
            }
        }
    }

    let absolute = path.is_absolute();
    let (anchor, mut acc) = if absolute {
        (Path::new("/"), PathBuf::from("/"))
    } else {
        (Path::new("."), PathBuf::from("."))
    };
    // With no components of its own the anchor IS the requested directory, so
    // it takes the caller's flags.
    let anchor_flags = if names.is_empty() {
        leaf_flags
    } else {
        walk_dir_open_flags()
    };
    let mut cur =
        open_dir_with_flags(anchor, anchor_flags).map_err(|e| nofollow_component_error(e, &acc))?;

    let last = names.len().saturating_sub(1);
    for (idx, name) in names.iter().enumerate() {
        acc.push(name);
        let flags = if idx == last {
            leaf_flags
        } else {
            walk_dir_open_flags()
        };
        let cname = std::ffi::CString::new(name.as_bytes()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} contains an interior NUL byte", path.display()),
            )
        })?;
        // SAFETY: openat relative to a directory descriptor this process owns;
        // O_NOFOLLOW refuses a symlink in this position instead of resolving
        // through it, and the returned descriptor is owned exactly once.
        let fd = unsafe { libc::openat(cur.as_raw_fd(), cname.as_ptr(), flags) };
        if fd < 0 {
            return Err(nofollow_component_error(
                std::io::Error::last_os_error(),
                &acc,
            ));
        }
        // SAFETY: a descriptor we just received from openat and own exactly once.
        cur = unsafe { std::fs::File::from_raw_fd(fd) };
    }
    Ok(cur)
}

#[cfg(unix)]
#[cfg(feature = "p2p")]
fn verify_and_create_ancestor_chain(dir: &Path, euid: u32) -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd};

    /// Refuse an opened component unless it is a real directory owned by
    /// `euid` or root with no write bits beyond the owner unless sticky.
    fn verify_component(fd: i32, key_dir: &Path, component: &Path, euid: u32) -> Result<()> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat writes the stat struct on success; the return value is
        // checked before the struct is read.
        if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to stat {}", component.display()));
        }
        let st = unsafe { st.assume_init() };

        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            anyhow::bail!(
                "p2p key directory {} sits under {}, which is not a real directory; the node \
                 refuses symlinks and other object types on the key storage path",
                key_dir.display(),
                component.display()
            );
        }

        let owner = st.st_uid;
        if owner != euid && owner != 0 {
            anyhow::bail!(
                "p2p key directory {} sits under {}, which is owned by uid {} rather than this \
                 node (uid {}) or root; that user can rename or replace the directory holding \
                 the key and so control which identity the node presents. Put the key somewhere \
                 this user or root owns the whole path.",
                key_dir.display(),
                component.display(),
                owner,
                euid
            );
        }

        let write_bits = st.st_mode & 0o777;
        let sticky = st.st_mode & 0o1000 != 0;
        if write_bits & 0o022 != 0 && !sticky {
            anyhow::bail!(
                "p2p key directory {} sits under {}, which has mode {:04o} and is writable \
                 beyond its owner; anyone with that write access can rename or replace the \
                 directory holding the key and so control which identity the node presents.",
                key_dir.display(),
                component.display(),
                write_bits
            );
        }
        Ok(())
    }

    // The components strictly above the key directory, below the anchor.
    let Some(parent) = dir.parent() else {
        // `dir` is the filesystem root, so there is no parent descriptor to
        // hand back. `key_parent_is_filesystem_root` already refuses this
        // configuration lexically; this arm is the backstop and bails rather
        // than opening `/` for a path the validator rejects.
        anyhow::bail!(
            "p2p key directory {} is the filesystem root; the key needs a dedicated directory",
            dir.display()
        );
    };
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let absolute = parent.is_absolute();
    let components: Vec<std::ffi::OsString> = parent
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(n) => Some(n.to_os_string()),
            _ => None,
        })
        .collect();

    // Open and verify the anchor. The descriptor stays owned for the whole walk
    // and is closed on every exit path.
    let (anchor, anchor_display) = if absolute {
        // SAFETY: open(2) on "/" returns a new descriptor we own on success;
        // the root is not a symlink, so O_NOFOLLOW is moot there.
        let root = std::ffi::CString::new("/").unwrap();
        let fd = unsafe { libc::open(root.as_ptr(), walk_dir_open_flags()) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("failed to open the filesystem root for {}", dir.display())
            });
        }
        // SAFETY: a descriptor we just received and own exactly once.
        (
            unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
            PathBuf::from("/"),
        )
    } else {
        // SAFETY: open(2) on "." returns a descriptor for the process cwd
        // itself; O_NOFOLLOW and O_DIRECTORY pin the object type. The display
        // path is only for error messages (no pathname is re-resolved for IO).
        let dot = std::ffi::CString::new(".").unwrap();
        let fd = unsafe { libc::open(dot.as_ptr(), walk_dir_open_flags()) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("failed to open the working directory for {}", dir.display())
            });
        }
        let display = std::env::current_dir()
            .map(|d| {
                if d.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    d
                }
            })
            .unwrap_or_else(|_| PathBuf::from("."));
        // SAFETY: a descriptor we just received and own exactly once.
        (unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }, display)
    };

    verify_component(anchor.as_raw_fd(), dir, &anchor_display, euid)?;

    let mut acc = anchor_display;
    let mut cur = anchor;
    for name in &components {
        acc.push(name);

        // One call covers both cases: an existing component is opened
        // no-follow and adopted as-is, a missing one is created at 0700, pinned
        // on the object this process just made, reopened, and verified at its
        // ACHIEVED mode. Before this, the create arm pinned only AFTER the
        // reopen, so under a mask that strips owner bits the reopen failed
        // EACCES and the pin was unreachable in exactly the case it existed
        // for.
        let (next, _created) =
            pin::create_dir_pinned_at(cur.as_raw_fd(), name, &acc, euid, walk_dir_open_flags())
                .map_err(|e| walk_component_error(e, dir, &acc))?;

        // The R3 predicate still judges every component, created or adopted.
        verify_component(next.get().as_raw_fd(), dir, &acc, euid)?;
        cur = next.into_inner();
    }
    Ok(cur)
}

/// Map an io error from the pinned-creation helper onto the walk's own
/// vocabulary, preserving the symlink and wrong-object-type messages the
/// storage-contract tests assert on.
#[cfg(unix)]
#[cfg(feature = "p2p")]
fn walk_component_error(e: std::io::Error, key_dir: &Path, component: &Path) -> anyhow::Error {
    match e.raw_os_error() {
        Some(code) if code == libc::ELOOP || code == libc::ENOTDIR => anyhow::anyhow!(
            "p2p key directory {} sits under {}, which is a symlink or another object type; \
             the node refuses anything but a real directory on the key storage path",
            key_dir.display(),
            component.display()
        ),
        _ => anyhow::Error::new(e).context(format!(
            "failed to open or create key directory component {}",
            component.display()
        )),
    }
}

/// Whether a configured spelling names a directory rather than a key file.
///
/// Inspects the stored string, not `Path::file_name`. Rust's `Path` drops a
/// final `.` component, so `/data/keys/.` would otherwise be stored as the
/// file `keys` under `/data`.
fn spelling_denotes_a_directory(spelling: &str) -> bool {
    if spelling == "~/" || spelling.ends_with('/') || spelling.ends_with('\\') {
        return true;
    }
    let last = spelling.rsplit(['/', '\\']).next().unwrap_or(spelling);
    last == "." || last == ".."
}

/// Whether the configured path names a directory rather than a key file.
///
/// Checked lexically (`~/`, a trailing `/`, a final `.` or `..` component)
/// before any directory is created or chmodded. The Path is consulted only
/// as a backstop for callers that pass no raw spelling: the OsStr still
/// carries the operator's `.` even after `components()` has dropped it.
pub(crate) fn path_denotes_a_directory(key_path: &Path, configured_raw: Option<&str>) -> bool {
    if let Some(raw) = configured_raw {
        if spelling_denotes_a_directory(raw) {
            return true;
        }
    }
    if let Some(stored) = key_path.to_str() {
        if spelling_denotes_a_directory(stored) {
            return true;
        }
    }

    match key_path.file_name() {
        None => return true,
        Some(name) if name.is_empty() => return true,
        _ => {}
    }

    // Deliberately lexical only. Asking the filesystem whether the path is
    // currently a directory turns a configuration question into a live storage
    // observation, and the load path already refuses a directory at the key
    // position by fstat on the descriptor it opened.
    false
}

/// Validate the resolved key path before creating or chmodding anything.
///
/// `configured_raw` is the operator's `TWIGPINE_P2P_KEY` string when available.
/// A key path that cannot name a securable key file, whatever is on disk.
///
/// A distinct type rather than a `String` so the two failure domains cannot be
/// confused at a call site: this one is boot-fatal, and everything the load
/// path discovers about live filesystem objects is not.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
#[cfg(feature = "p2p")]
pub(crate) struct P2pKeyConfigError(String);

/// Directory plus leaf name of a validated p2p key path. Later storage must
/// consume this pair rather than asking `Path` again, because `Path` drops a
/// final `.` and would retarget `/data/keys/.` as the file `keys` under `/data`.
#[derive(Debug, Clone)]
#[cfg(feature = "p2p")]
pub(crate) struct P2pKeyTarget {
    pub dir: PathBuf,
    pub leaf: std::ffi::OsString,
}

#[cfg(feature = "p2p")]
pub(crate) fn validate_p2p_key_config(
    key_path: &Path,
    configured_raw: Option<&str>,
) -> Result<P2pKeyTarget, P2pKeyConfigError> {
    let display = configured_raw.unwrap_or_else(|| key_path.to_str().unwrap_or("<invalid utf-8>"));

    if names_no_usable_directory(key_path) {
        return Err(P2pKeyConfigError(format!(
            "TWIGPINE_P2P_KEY ({display}) must include a directory that does not walk back through \
             `..`, such as ./keys/p2p.key or /data/keys/p2p.key: the node will not store its p2p \
             identity key in the working directory, where the directory holding it cannot be secured."
        )));
    }

    if key_parent_is_filesystem_root(key_path) {
        return Err(P2pKeyConfigError(format!(
            "TWIGPINE_P2P_KEY ({display}) must not place the key in the filesystem root; use a \
             dedicated directory such as /data/keys/p2p.key"
        )));
    }

    if path_denotes_a_directory(key_path, configured_raw) {
        return Err(P2pKeyConfigError(format!(
            "TWIGPINE_P2P_KEY ({display}) must name a key file, not a directory"
        )));
    }

    // Nothing below this point may look at the filesystem. A symlink at the key
    // path, a directory in its place, a symlinked or non-directory parent, and
    // an unreadable parent are all live storage facts, and the load path
    // re-establishes every one of them on a descriptor it actually opens:
    // `open_key_for_read` adds O_NOFOLLOW, `read_p2p_keypair_from` refuses a
    // non-regular file, and the leaf openat gives ELOOP or ENOTDIR through
    // `describe_unusable_key_dir`. Deciding them here made the same fault
    // fatal or degradable depending only on which layer noticed it first.
    let leaf = key_path
        .file_name()
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            P2pKeyConfigError(format!(
                "TWIGPINE_P2P_KEY ({display}) must name a key file, not a directory"
            ))
        })?;
    Ok(P2pKeyTarget {
        dir: key_parent(key_path).to_path_buf(),
        leaf: leaf.to_os_string(),
    })
}

/// Load the node's persistent libp2p identity from `key_path`, generating and
/// storing a fresh Ed25519 keypair the first time.
///
/// This is the enforcement point for the key-storage contract. Rules 1 and 2
/// live in configuration, rules 3–5 here:
///
///   1. Disabled p2p (`TWIGPINE_P2P_PORT=0`) never resolves, inspects, or
///      mutates key storage at all (`Config::validate` gates on the port).
///   2. A `~/`-relative path is parsed exactly once, and the suffix is proven
///      relative before it is joined, so expansion cannot land outside home
///      ([`tilde_suffix_escapes_home`]).
///   3. Every mutation of the key directory goes through a [`KeyDirHandle`]:
///      a descriptor opened without following symlinks and `fstat`-verified to
///      be a real directory this uid owns. chmod, scratch creation,
///      publication, cleanup, and the durability sync all address that
///      descriptor, so replacing the pathname after validation redirects
///      nothing. Paths that cannot reach that state are rejected before any
///      chmod or key IO.
///   4. An existing key is opened through the same handle without following
///      symlinks and without blocking, and the *opened* object must be a
///      regular file within [`MAX_P2P_KEY_BYTES`] before any byte of it is
///      trusted ([`read_p2p_keypair_from`]).
///   5. Losing a creation race — at the key directory or at the key file — is
///      a normal concurrent-first-start outcome: the loser verifies what the
///      winner made and adopts it, so simultaneous boots converge on one
///      PeerId.
#[cfg(feature = "p2p")]
pub fn load_or_create_p2p_keypair(key_path: &Path) -> Result<identity::Keypair> {
    // Rule 3's rejection half: refuse paths that cannot name a securable key
    // file before anything on disk is created, opened, or chmodded. Purely
    // inspective — the checks below re-establish everything it observed on the
    // actual opened objects, so this exists for early, precise errors rather
    // than for safety.
    let target = validate_p2p_key_config(key_path, None).map_err(|e| anyhow::anyhow!(e))?;

    let dir = ensure_key_dir(&target.dir)?;

    if let Some(file) = open_existing_key(&dir, &target.leaf, key_path)? {
        return read_p2p_keypair_from(file, key_path);
    }

    let kp = identity::Keypair::generate_ed25519();
    // The serialized form carries the private key, so scrub it on drop rather
    // than leaving it in a heap buffer for the rest of the process. Same
    // convention `twigpine-core` applies to its own key material.
    let bytes = Zeroizing::new(
        kp.to_protobuf_encoding()
            .map_err(|e| anyhow::anyhow!("failed to serialize p2p key: {e}"))?,
    );

    match write_key_atomically(&dir, &target.leaf, &bytes) {
        Ok(()) => {
            info!(
                path = %key_path.display(),
                peer_id = %identity::PeerId::from(kp.public()),
                "generated new p2p identity"
            );
            Ok(kp)
        }
        // Rule 5 at the key-file layer: another node process won the race
        // between the open above and the atomic publish. Adopt its key,
        // through the same handle, so both processes converge on one PeerId.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let file = open_existing_key(&dir, &target.leaf, key_path)?.ok_or_else(|| {
                anyhow::anyhow!(
                    "p2p key at {} vanished after another process published it; \
                     refusing to guess which identity this node should have",
                    key_path.display()
                )
            })?;
            read_p2p_keypair_from(file, key_path)
        }
        Err(e) => Err(anyhow::Error::new(e)
            .context(format!("failed to write p2p key to {}", key_path.display()))),
    }
}

/// An open, verified handle on the key directory: the anchor that closes the
/// gap between checking the directory and mutating it.
///
/// A `symlink_metadata` check followed by path-addressed chmod/open/link calls
/// is a check-then-use sequence: whatever the check proved about the pathname
/// can be invalidated by renaming a symlink or another object into place
/// before the next call resolves the same path again. This handle is the fix.
/// On unix it is opened with `O_NOFOLLOW` (a symlink in the final position
/// fails instead of being followed) and `O_DIRECTORY` (any other object type
/// fails), and every judgment after that — owner, mode, the chmod itself —
/// comes from `fstat`/`fchmod` on the descriptor, while scratch creation
/// (`openat`), publication (`linkat`), cleanup (`unlinkat`), and the
/// durability sync (`fsync`) address children *relative to* the descriptor.
/// After the open there is no second pathname resolution left to redirect.
///
/// Child names are single components this module generates itself (the key's
/// `file_name` and the scratch names), never operator input containing
/// separators.
///
/// On non-unix targets the same sequence falls back to path-addressed calls
/// with a no-follow pre-check; the pre-flight validation still runs, and unix
/// is where the node deploys.
#[derive(Debug)]
#[cfg(any(unix, feature = "p2p"))]
pub(super) struct KeyDirHandle {
    #[cfg(unix)]
    dir: std::fs::File,
    /// On unix: for error messages only, never resolved again for IO.
    path: std::path::PathBuf,
}

#[cfg(unix)]
impl KeyDirHandle {
    /// Build a handle from a descriptor that has already been pinned and
    /// verified by [`pin::create_dir_pinned_at`].
    ///
    /// Taking a `Pinned` rather than a bare descriptor is what makes the mode
    /// rule compile-enforced for nominated key directories: a directory that
    /// never went through the pin helper cannot reach that constructor.
    fn from_pinned_fd(pinned: pin::Pinned<std::os::fd::OwnedFd>, dir_path: &Path) -> KeyDirHandle {
        KeyDirHandle {
            dir: std::fs::File::from(pinned.into_inner()),
            path: dir_path.to_path_buf(),
        }
    }

    /// Publish into an already-existing directory without creating or chmodding
    /// it. Identity-key paths use this for cwd, `/`, and any nominated parent
    /// that already exists, so the p2p key's dedicated-directory contract (pin
    /// to 0700) is not imported onto `TWIGPINE_KEY`. Write-authority is still
    /// checked: a 0600 key is unprotected if this directory is group/world
    /// writable, so [`pin::verify_trusted_parent`] runs on the held descriptor
    /// before the handle is returned.
    fn from_existing_dir(
        dir: std::fs::File,
        dir_path: &Path,
        held_for: &Path,
    ) -> std::io::Result<KeyDirHandle> {
        use std::os::fd::AsRawFd;

        let md = dir.metadata()?;
        if !md.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} is not a directory", dir_path.display()),
            ));
        }
        pin::verify_trusted_parent(dir.as_raw_fd(), held_for, effective_uid())?;
        Ok(KeyDirHandle {
            dir,
            path: dir_path.to_path_buf(),
        })
    }

    /// Open `dir_path` refusing symlinks and non-directories at the open
    /// itself, so rejection happens before any chmod or key IO rather than
    /// after a separate stat that something else could invalidate.
    ///
    /// Test-only on unix: the production path builds its handle from the
    /// pinned descriptor the walk hands back, never by re-resolving a pathname.
    #[cfg(test)]
    #[cfg(feature = "p2p")]
    pub(super) fn open(dir_path: &Path) -> std::io::Result<KeyDirHandle> {
        use std::os::unix::fs::OpenOptionsExt;

        let dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(dir_path)?;
        Ok(KeyDirHandle {
            dir,
            path: dir_path.to_path_buf(),
        })
    }

    /// `fstat` on the held descriptor: the object this metadata describes is
    /// the object every other method mutates, with no path in between.
    #[cfg(feature = "p2p")]
    fn metadata(&self) -> std::io::Result<std::fs::Metadata> {
        self.dir.metadata()
    }

    /// `fchmod` on the held descriptor, for the same reason.
    #[cfg(feature = "p2p")]
    fn tighten_to_0700(&self) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        self.dir
            .set_permissions(std::fs::Permissions::from_mode(0o700))
    }

    /// `openat` relative to the held descriptor. `O_NOFOLLOW` and `O_CLOEXEC`
    /// are always added: no child of the key directory is ever a symlink this
    /// module is willing to follow.
    fn open_child(
        &self,
        name: &std::ffi::OsStr,
        flags: libc::c_int,
        mode: libc::mode_t,
    ) -> std::io::Result<std::fs::File> {
        use std::os::fd::{AsRawFd, FromRawFd};

        let name = Self::child_name(name)?;
        // SAFETY: `openat` resolves `name` relative to our owned, verified
        // directory descriptor and returns a new descriptor on success;
        // `from_raw_fd` assumes ownership of it exactly once.
        let fd = unsafe {
            libc::openat(
                self.dir.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                libc::c_uint::from(mode),
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a valid descriptor we just received and own.
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    }

    /// Open an existing key for reading. `O_NONBLOCK` so that a FIFO left at
    /// the key path cannot park startup in `open(2)` waiting for a writer;
    /// whether the opened object is actually a regular file is judged by
    /// `fstat` on the result, in [`read_p2p_keypair_from`].
    #[cfg(feature = "p2p")]
    fn open_key_for_read(&self, name: &std::ffi::OsStr) -> std::io::Result<std::fs::File> {
        self.open_child(name, libc::O_RDONLY | libc::O_NONBLOCK, 0)
    }

    /// Create a scratch file with 0600 applied at creation. `O_EXCL` keeps a
    /// collision an error rather than an adoption.
    fn create_scratch(
        &self,
        name: &std::ffi::OsStr,
    ) -> std::io::Result<pin::Pinned<std::fs::File>> {
        let file = self.open_child(
            name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600 as libc::mode_t,
        )?;
        // 0600 was the REQUESTED mode and the umask has already edited it, so
        // pin it on the descriptor we hold and verify what actually landed.
        // Without this the key is published at whatever the mask allowed, the
        // creating boot still succeeds on this open descriptor, and the NEXT
        // boot cannot read its own key. `O_EXCL` guarantees this process
        // created the inode, so there is no race winner to leave alone.
        pin::pin_created_file(file, 0o600, &self.path.join(name), effective_uid()).map_err(|e| {
            match self.remove_child(name) {
                Ok(()) => e,
                Err(clean) => std::io::Error::new(
                    e.kind(),
                    format!("{e}; also failed to remove the scratch this process created: {clean}"),
                ),
            }
        })
    }

    /// Atomically publish `from` at `to` via `linkat` on the held descriptor.
    /// Fails with `AlreadyExists` if anything already occupies `to`, which is
    /// the signal the concurrency protocol in the caller relies on.
    fn publish(&self, from: &std::ffi::OsStr, to: &std::ffi::OsStr) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;

        let from = Self::child_name(from)?;
        let to = Self::child_name(to)?;
        // SAFETY: both names resolve relative to our owned directory
        // descriptor; `linkat` with no flags follows no symlinks.
        let rc = unsafe {
            libc::linkat(
                self.dir.as_raw_fd(),
                from.as_ptr(),
                self.dir.as_raw_fd(),
                to.as_ptr(),
                0,
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// `unlinkat` relative to the held descriptor.
    fn remove_child(&self, name: &std::ffi::OsStr) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;

        #[cfg(test)]
        if FAIL_SCRATCH_UNLINK.with(|f| f.get()) {
            return Err(std::io::Error::other("injected scratch unlink failure"));
        }

        let name = Self::child_name(name)?;
        // SAFETY: resolves relative to our owned directory descriptor;
        // `unlinkat` without AT_REMOVEDIR removes only non-directories.
        let rc = unsafe { libc::unlinkat(self.dir.as_raw_fd(), name.as_ptr(), 0) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// `fsync` the directory itself so a just-published entry survives a crash.
    fn sync(&self) -> std::io::Result<()> {
        #[cfg(test)]
        SYNC_COUNT.with(|c| c.set(c.get() + 1));
        self.dir.sync_all()
    }

    fn child_name(name: &std::ffi::OsStr) -> std::io::Result<std::ffi::CString> {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::CString::new(name.as_bytes()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "key file name contains an interior NUL byte",
            )
        })
    }
}

#[cfg(all(not(unix), feature = "p2p"))]
impl KeyDirHandle {
    #[cfg(feature = "p2p")]
    pub(super) fn open(dir_path: &Path) -> std::io::Result<KeyDirHandle> {
        let md = std::fs::symlink_metadata(dir_path)?;
        if md.is_symlink() || !md.is_dir() {
            // The closest std kind to ELOOP/ENOTDIR that maps onto the same
            // caller-side diagnosis as the unix open flags.
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a real directory",
            ));
        }
        Ok(KeyDirHandle {
            path: dir_path.to_path_buf(),
        })
    }

    fn open_key_for_read(&self, name: &std::ffi::OsStr) -> std::io::Result<std::fs::File> {
        let path = self.path.join(name);
        if std::fs::symlink_metadata(&path)?.is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "p2p key is a symlink",
            ));
        }
        std::fs::OpenOptions::new().read(true).open(path)
    }

    fn create_scratch(
        &self,
        name: &std::ffi::OsStr,
    ) -> std::io::Result<pin::Pinned<std::fs::File>> {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.path.join(name))?;
        Ok(pin::Pinned::wrap(file))
    }

    fn publish(&self, from: &std::ffi::OsStr, to: &std::ffi::OsStr) -> std::io::Result<()> {
        std::fs::hard_link(self.path.join(from), self.path.join(to))
    }

    fn remove_child(&self, name: &std::ffi::OsStr) -> std::io::Result<()> {
        std::fs::remove_file(self.path.join(name))
    }

    fn sync(&self) -> std::io::Result<()> {
        // Directory fsync is not expressible through std here; publication
        // durability degrades to best-effort on non-unix targets.
        Ok(())
    }
}

/// Map a failed [`KeyDirHandle::open`] to the operator-facing explanation.
///
/// `ELOOP` is the flag-refused symlink and `ENOTDIR` the wrong object type;
/// both messages match the ones `parent_directory_is_safe_to_mutate` produces
/// at validation time, because they are the same finding made at the moment
/// that actually matters — the open that everything after is anchored to.
#[cfg(feature = "p2p")]
fn describe_unusable_key_dir(dir: &Path, e: std::io::Error) -> anyhow::Error {
    #[cfg(unix)]
    {
        match e.raw_os_error() {
            Some(code) if code == libc::ELOOP => {
                return anyhow::anyhow!(
                    "TWIGPINE_P2P_KEY's directory {} must be a real directory, not a symlink",
                    dir.display()
                );
            }
            Some(code) if code == libc::ENOTDIR => {
                // Linux returns ENOTDIR, not ELOOP, when O_NOFOLLOW is
                // combined with O_DIRECTORY on a symlink, so the errno alone
                // cannot separate a symlink from a regular file. The refusal
                // already happened; this lstat only picks the wording, and
                // naming the symlink is what tells an operator what to look
                // for.
                if std::fs::symlink_metadata(dir).is_ok_and(|md| md.is_symlink()) {
                    return anyhow::anyhow!(
                        "TWIGPINE_P2P_KEY's directory {} must be a real directory, not a symlink",
                        dir.display()
                    );
                }
                return anyhow::anyhow!(
                    "TWIGPINE_P2P_KEY's directory {} must be a directory, not another file type",
                    dir.display()
                );
            }
            Some(code) if code == libc::EACCES => {
                return anyhow::anyhow!(
                    "TWIGPINE_P2P_KEY's directory {} cannot be opened by this node; run \
                     `chmod 700 {}` if it should own it. Check the directory's current mode \
                     first: two node processes starting at once can produce this transiently, \
                     in which case the directory is already 0700 and the next start succeeds.",
                    dir.display(),
                    dir.display()
                );
            }
            _ => {}
        }
    }
    #[cfg(not(unix))]
    if e.kind() == std::io::ErrorKind::InvalidInput {
        return anyhow::anyhow!(
            "TWIGPINE_P2P_KEY's directory {} must be a real directory, not a symlink \
             or another file type",
            dir.display()
        );
    }
    anyhow::Error::new(e).context(format!("failed to open key directory {}", dir.display()))
}

/// Group or world write on a directory is replacement authority over the next
/// entry. Execute or list without write is not.
#[cfg(all(unix, feature = "p2p"))]
pub(super) fn dir_mode_allows_untrusted_replace(mode: u32) -> bool {
    mode & 0o022 != 0
}

/// Create the directory holding the key with owner-only permissions, tighten
/// it if it already exists with a looser mode, and hand back the verified
/// handle every subsequent operation is anchored to. Write permission on this
/// directory is enough to unlink or replace the 0600 key inside it, so the
/// directory guards the key as much as the key's own mode does.
///
/// `create_dir_all` takes 0777 masked by the umask, which lands 0755 under a
/// normal umask and 0777 under a permissive one. `DirBuilder`'s mode fixes that
/// for directories it creates, but an existing directory keeps whatever mode it
/// was made with, so the load path has to check too.
///
/// A loose existing directory is repaired rather than rejected. Rejecting it
/// would refuse to boot on every node whose directory already landed 0755,
/// which is the common case, and through `main.rs`'s non-fatal handling that
/// would read as a silent p2p outage rather than a clear failure. Tightening
/// applies exactly the remedy the alternative would have asked the operator to
/// run by hand. Failure to tighten is fatal, since at that point the key cannot
/// be protected.
///
/// `~/.twigpine/identity.pem` lives in this directory too, so this covers both
/// keys. Issue #231 owns the sibling gap in `main.rs`'s own creation path for
/// that file; nothing here touches it.
#[cfg(unix)]
#[cfg(feature = "p2p")]
pub(super) fn ensure_key_dir(dir: &Path) -> Result<KeyDirHandle> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let euid = effective_uid();

    // The walk hands back the key directory's PARENT descriptor, so the leaf is
    // created and judged relative to a verified parent rather than by resolving
    // its pathname a second time.
    let parent_fd = verify_and_create_ancestor_chain(dir, euid)?;
    let leaf_name = dir.file_name().ok_or_else(|| {
        anyhow::anyhow!(
            "p2p key directory {} names no final component",
            dir.display()
        )
    })?;

    let (pinned, created) = pin::create_dir_pinned_at(
        parent_fd.as_raw_fd(),
        leaf_name,
        dir,
        euid,
        leaf_dir_open_flags(),
    )
    .map_err(|e| describe_unusable_key_dir(dir, e))?;
    let handle = KeyDirHandle::from_pinned_fd(pinned, dir);

    // A directory this process just created is already verified at exactly 0700
    // by the helper. Only an adopted one (pre-existing, or the winner of a
    // creation race) is judged here, and it is never widened beyond 0700.
    if !created {
        let md = handle
            .metadata()
            .with_context(|| format!("failed to stat key directory {}", dir.display()))?;

        if let Some(err) = foreign_ownership_error("key directory", dir, md.uid(), euid) {
            anyhow::bail!(err);
        }

        // Owner rwx is required to use the directory. Group/world bits and
        // special bits (setgid 2700, sticky 1700) are repairable and are
        // normalized to 0700. Missing owner bits are over-closed: refuse,
        // do not widen.
        let mode = md.permissions().mode() & 0o7777;
        if mode & 0o700 != 0o700 {
            anyhow::bail!(
                "p2p key directory {} has mode {:04o}, which this node cannot use; it is not \
                 widened automatically because a directory closed on purpose is an operator \
                 decision. Run `chmod 700 {}` if the node should own it.",
                dir.display(),
                mode,
                dir.display()
            );
        }
        if mode != 0o700 {
            let writable = dir_mode_allows_untrusted_replace(mode);
            let extra_access = mode & 0o077 != 0;
            warn!(
                dir = %dir.display(),
                mode = format!("{mode:04o}"),
                writable,
                "{}",
                if writable {
                    "key directory is writable beyond its owner; tightening it to 0700. Treat a key that was sitting there as possibly exposed"
                } else if extra_access {
                    "key directory grants access beyond its owner; tightening it to 0700"
                } else {
                    "key directory carries special mode bits; normalizing it to 0700"
                }
            );
            // `fchmod` through the handle: the directory whose mode changes is
            // the object that was just verified, not whatever the pathname
            // resolves to by now.
            handle.tighten_to_0700().with_context(|| {
                if writable {
                    format!(
                        "key directory {} has mode {:04o}, which lets other users replace \
                         the keys it holds, and it could not be tightened; run `chmod 700 {}`",
                        dir.display(),
                        mode,
                        dir.display()
                    )
                } else {
                    format!(
                        "key directory {} has mode {:04o} and could not be tightened; run `chmod 700 {}`",
                        dir.display(),
                        mode,
                        dir.display()
                    )
                }
            })?;
            let after = handle
                .metadata()
                .with_context(|| format!("failed to re-stat key directory {}", dir.display()))?
                .permissions()
                .mode()
                & 0o7777;
            if after != 0o700 {
                anyhow::bail!(
                    "key directory {} achieved mode {:04o}, requested 0700, after tightening",
                    dir.display(),
                    after
                );
            }
        }
    }

    Ok(handle)
}

/// Non-unix builds have no descriptor-anchored walk and no mode enforcement,
/// so they keep the platform-neutral create-then-open flow unchanged.
#[cfg(not(unix))]
#[cfg(feature = "p2p")]
pub(super) fn ensure_key_dir(dir: &Path) -> Result<KeyDirHandle> {
    if let Some(parent) = dir.parent() {
        if !parent.as_os_str().is_empty() && parent != dir {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create parent directories for key directory {}",
                    dir.display()
                )
            })?;
        }
    }

    let handle = match KeyDirHandle::open(dir) {
        Ok(handle) => handle,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::DirBuilder::new().create(dir) {
                Ok(()) => {}
                // Losing a creation race is a successful outcome of the same
                // state transition; the re-open below judges whatever occupies
                // the path now.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("failed to create key directory {}", dir.display())
                    });
                }
            }
            KeyDirHandle::open(dir).map_err(|e| describe_unusable_key_dir(dir, e))?
        }
        Err(e) => return Err(describe_unusable_key_dir(dir, e)),
    };

    Ok(handle)
}

/// Load an existing identity PEM without following a symlink at the key path
/// or anywhere above it: the parent is resolved component by component by
/// [`resolve_dir_nofollow`], and the key itself is opened `openat` no-follow
/// against that descriptor. Missing parent or missing file is `Ok(None)`
/// so the caller can create. A symlink, or any other non-regular object, is
/// an error. Write-authority on the parent is not judged here: an existing
/// key must still load after upgrade even if its directory is one we would
/// refuse to create into.
#[cfg(unix)]
pub(crate) fn load_identity_pem_if_present(key_path: &Path) -> Result<Option<String>> {
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    let file_name = key_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} names no key file", key_path.display()))?;
    let parent = key_parent(key_path);
    let dir = match resolve_dir_nofollow(parent, leaf_dir_open_flags()) {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "failed to open {} to read the identity key (a symlink here is refused rather than followed)",
                    parent.display()
                )
            });
        }
    };
    let cname = std::ffi::CString::new(file_name.as_bytes())
        .map_err(|_| anyhow::anyhow!("{} contains an interior NUL byte", key_path.display()))?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    // SAFETY: openat relative to the directory descriptor we hold; O_NOFOLLOW
    // refuses a symlink in the final position instead of reading through it.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), cname.as_ptr(), flags) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err).with_context(|| {
            format!(
                "failed to open identity key at {} (a symlink here is refused rather than followed)",
                key_path.display()
            )
        });
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let md = file
        .metadata()
        .with_context(|| format!("failed to stat identity key at {}", key_path.display()))?;
    if !md.is_file() {
        anyhow::bail!(
            "identity key at {} must be a regular file; directories, FIFOs, and special files are refused",
            key_path.display()
        );
    }
    let mut pem = String::new();
    file.read_to_string(&mut pem)
        .with_context(|| format!("failed to read key from {}", key_path.display()))?;
    Ok(Some(pem))
}

/// The directories one identity boot created, held open so a failed boot can
/// remove exactly them and nothing else.
#[cfg(unix)]
#[derive(Default)]
struct CreatedDirs {
    /// Every directory opened on the walk, anchor first, then each created or
    /// adopted intermediate, held so each removal is addressed relative to the
    /// descriptor it was created in. The leaf is not here; its descriptor goes
    /// to the caller.
    chain: Vec<std::os::fd::OwnedFd>,
    /// (index into `chain` of the parent, entry name, display path), in
    /// creation order. Only entries `create_dir_pinned_at` reported `created`.
    created: Vec<(usize, std::ffi::CString, PathBuf)>,
}

#[cfg(unix)]
impl CreatedDirs {
    /// Remove, deepest first, only what this invocation created, and fold a
    /// removal failure into the primary error.
    ///
    /// A race winner is never in `created`, so an adopted directory is never
    /// removed. `AT_REMOVEDIR` refuses a non-empty directory, so a leaf another
    /// boot has published into survives this loser's rollback. The first
    /// failure stops the walk: a directory that cannot be removed keeps every
    /// ancestor above it non-empty, so continuing would only report the same
    /// leftover again, and what is left behind is 0700 owner-only.
    fn roll_back(self, primary: anyhow::Error) -> anyhow::Error {
        use std::os::fd::AsRawFd;

        for (parent_idx, name, display) in self.created.iter().rev() {
            let parent_fd = self.chain[*parent_idx].as_raw_fd();
            // SAFETY: `name` was created by this invocation under a descriptor
            // this struct still owns, so no pathname is re-resolved and no
            // other user can repoint it; `AT_REMOVEDIR` removes only an empty
            // directory, never a file and never a populated one.
            let rc = unsafe { libc::unlinkat(parent_fd, name.as_ptr(), libc::AT_REMOVEDIR) };
            if rc != 0 {
                let clean = std::io::Error::last_os_error();
                return anyhow::anyhow!(
                    "{primary:#}; also failed to remove {} which this process created: {clean}",
                    display.display()
                );
            }
        }
        primary
    }
}

/// The lexical parent of `p` for the walk up, with the two spellings of "the
/// working directory" collapsed onto `.` the way [`key_parent`] collapses them.
///
/// Applied on EVERY step, not only the first: `Path::new("one").parent()` is
/// `Some("")`, `open("")` is `NotFound`, and `Path::new("").parent()` is
/// `None`, so an unnormalized loop would read the empty parent as one more
/// missing component and walk off the top of a relative key path.
#[cfg(unix)]
fn identity_parent_step(p: &Path) -> &Path {
    match p.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Create every missing component from the deepest existing ancestor down to
/// `dir`, and hand back the leaf's descriptor.
///
/// Pass 1 walks up by name from `dir`'s parent, opening each candidate until
/// one opens; that descriptor is the anchor and the discovery open IS the use,
/// so the anchor pathname is not resolved a second time. Termination is by
/// shape: a candidate with no file name (`""`, `.`, `/`, `..`) is never stepped
/// past, so the helper carries its own precondition rather than inheriting the
/// `..` refusal from `load_or_create_keypair_at` in another file.
///
/// Each candidate is resolved by [`resolve_dir_nofollow`], one component at a
/// time from the filesystem root or the cwd, so `O_NOFOLLOW` binds at every
/// position rather than only the last one a path-based open would cover. A
/// symlink anywhere on the key path is refused instead of followed, which is
/// what stops an attacker who can repoint a single interior component from
/// redirecting the walk into a tree of their choosing. Ancestors above the
/// anchor are still neither judged nor mutated: the resolver applies no
/// ownership or mode predicate, because `TWIGPINE_KEY` names a file rather than
/// a dedicated directory and its ancestors are allowed to be a shared volume or
/// owned by another uid. That is the difference from
/// [`verify_and_create_ancestor_chain`], which walks the same way but applies
/// the full `TWIGPINE_P2P_KEY` ancestor policy and creates what is missing.
///
/// Pass 2 walks back down calling [`pin::create_dir_pinned_at`] per component
/// against the descriptor of the one before it, so from the anchor down no
/// pathname is resolved again. The only judgment an existing directory
/// receives is `verify_trusted_parent` on the descriptor a child is actually
/// created in.
///
/// `created_dirs` is an out-parameter so a failure on any component leaves the
/// caller holding exactly what was made so far.
#[cfg(unix)]
fn create_missing_identity_parents(
    dir: &Path,
    dir_name: &std::ffi::OsStr,
    euid: u32,
    created_dirs: &mut CreatedDirs,
) -> Result<(pin::Pinned<std::os::fd::OwnedFd>, bool)> {
    use std::os::fd::AsRawFd;

    // The caller has already observed `dir` as NotFound, so it is the first
    // missing component. Deepest first; pass 2 iterates in reverse.
    let mut missing: Vec<(std::ffi::OsString, PathBuf)> =
        vec![(dir_name.to_os_string(), dir.to_path_buf())];
    let mut cur = identity_parent_step(dir);
    let anchor = loop {
        match resolve_dir_nofollow(cur, walk_dir_open_flags()) {
            Ok(fd) => break fd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && cur.file_name().is_some() => {
                let name = cur
                    .file_name()
                    .expect("the arm guard just observed a file name")
                    .to_os_string();
                missing.push((name, cur.to_path_buf()));
                cur = identity_parent_step(cur);
            }
            Err(e) => {
                return Err(anyhow::Error::new(e).context(format!(
                    "failed to open {} (a symlink here is refused rather than followed)",
                    cur.display()
                )));
            }
        }
    };
    created_dirs.chain.push(std::os::fd::OwnedFd::from(anchor));

    let mut leaf = None;
    for (idx, (name, display)) in missing.iter().enumerate().rev() {
        let is_leaf = idx == 0;
        let flags = if is_leaf {
            leaf_dir_open_flags()
        } else {
            walk_dir_open_flags()
        };
        let cname = KeyDirHandle::child_name(name).map_err(|e| {
            anyhow::Error::new(e).context(format!("failed to name {}", display.display()))
        })?;
        let parent_idx = created_dirs.chain.len() - 1;
        let parent_fd = created_dirs.chain[parent_idx].as_raw_fd();
        let (pinned, created) = pin::create_dir_pinned_at(parent_fd, name, display, euid, flags)
            .map_err(|e| {
                anyhow::Error::new(e).context(format!(
                    "failed to create key directory {}",
                    display.display()
                ))
            })?;
        if created {
            created_dirs
                .created
                .push((parent_idx, cname, display.clone()));
        }
        if is_leaf {
            leaf = Some((pinned, created));
        } else {
            created_dirs.chain.push(pinned.into_inner());
        }
    }
    Ok(leaf.expect("the leaf is the first entry of a list that always holds it"))
}

/// Publish `bytes` as a 0600 key at `key_path` through the same scratch-then-link
/// path the p2p key uses.
///
/// Every component below the deepest existing ancestor is created pinned to
/// 0700 on one descriptor chain, so a two-deep missing prefix lands at the
/// mode this process chose rather than at the ambient umask. A pre-existing
/// ancestor is adopted as-is and never chmodded: `TWIGPINE_KEY` is a file path,
/// not a dedicated-directory setting. Write-authority is still required on the
/// directory each component is created in. Anything this invocation created is
/// removed again if the boot fails past it, except a directory that has since
/// been published into, which `AT_REMOVEDIR` refuses. Deliberately NOT the full
/// `ensure_key_dir` ancestor walk: components above the deepest existing
/// ancestor are neither judged nor mutated, only resolved without following a
/// symlink at any position.
#[cfg(unix)]
pub(crate) fn create_pinned_dir_and_publish(key_path: &Path, bytes: &[u8]) -> Result<()> {
    let file_name = key_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} names no key file", key_path.display()))?;

    // A bare filename (`identity.pem` / `./identity.pem`) or a root-adjacent
    // path (`/identity.pem`) publishes into an already-nominated directory.
    // That form is legal for TWIGPINE_KEY and illegal for TWIGPINE_P2P_KEY; this
    // helper must not chmod cwd or `/` as if they were a nominated key
    // directory.
    let parent = key_parent(key_path);
    if identity_parent_is_already_nominated(key_path) {
        let cwd = open_dir_with_flags(parent, leaf_dir_open_flags())
            .with_context(|| format!("failed to open {} for the identity key", parent.display()))?;
        let handle = KeyDirHandle::from_existing_dir(cwd, parent, key_path)?;
        write_key_atomically(&handle, file_name, bytes)
            .with_context(|| format!("failed to write identity key to {}", key_path.display()))?;
        return Ok(());
    }

    let dir = parent;
    let dir_name = dir
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} names no final directory component", dir.display()))?;

    // An existing nominated parent is used as-is. TWIGPINE_KEY is a file path,
    // not a dedicated-directory setting, so this must not chmod `/etc` or a
    // shared 0755 volume. Write-authority still refuses a group/world-writable
    // parent. A missing parent is created at 0700 below.
    match resolve_dir_nofollow(dir, leaf_dir_open_flags()) {
        Ok(existing) => {
            let handle = KeyDirHandle::from_existing_dir(existing, dir, key_path)?;
            write_key_atomically(&handle, file_name, bytes).with_context(|| {
                format!("failed to write identity key to {}", key_path.display())
            })?;
            return Ok(());
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!(
                "failed to open {} for the identity key (a symlink here is refused rather than followed)",
                dir.display()
            )));
        }
    }

    // Every missing component below the deepest existing ancestor is created on
    // one descriptor chain. The accumulator is an out-parameter so a failure
    // mid-walk and a failure after it reach the same rollback arm.
    let euid = effective_uid();
    let mut created_dirs = CreatedDirs::default();
    let result = create_missing_identity_parents(dir, dir_name, euid, &mut created_dirs).and_then(
        |(pinned, created)| publish_into_leaf(pinned, created, dir, key_path, file_name, bytes),
    );
    match result {
        Ok(()) => Ok(()),
        Err(e) => Err(created_dirs.roll_back(e)),
    }
}

/// Publish the key into the leaf the walk handed back.
///
/// `created` is the walk's verdict on the leaf: a directory this invocation
/// made arrives pinned and verified, and a race winner is adopted without
/// chmod, exactly as the single-level path did before the walk existed.
#[cfg(unix)]
fn publish_into_leaf(
    pinned: pin::Pinned<std::os::fd::OwnedFd>,
    created: bool,
    dir: &Path,
    key_path: &Path,
    file_name: &std::ffi::OsStr,
    bytes: &[u8],
) -> Result<()> {
    let handle = if created {
        KeyDirHandle::from_pinned_fd(pinned, dir)
    } else {
        // Lost the mkdir race: use the winner without chmodding it.
        KeyDirHandle::from_existing_dir(std::fs::File::from(pinned.into_inner()), dir, key_path)?
    };

    write_key_atomically(&handle, file_name, bytes)
        .with_context(|| format!("failed to write identity key to {}", key_path.display()))?;
    Ok(())
}

/// Write the key to a scratch file in the same directory, then publish it to
/// `key_path` in one atomic step, so no reader ever sees a partial key and a
/// crash mid-write cannot leave a truncated file at the final path.
///
/// The publish is `link(2)`, not `rename(2)`. Rename would replace an existing
/// key silently, throwing away the `O_EXCL` protection the previous code got
/// from `create_new`; guarding it with an existence check first only narrows
/// the window rather than closing it, since a concurrent start can land its own
/// key between the check and the rename. `hard_link` is atomic and fails with
/// `AlreadyExists` if anything already occupies the path (a real file, or a
/// symlink, which it does not follow), so the two properties hold together
/// without a check-then-act gap. On success the scratch name is unlinked and
/// the directory is fsynced again so the leftover name is not the durable
/// state. On failure the scratch is removed too, and a cleanup error is
/// reported alongside the write error.
#[cfg(any(unix, feature = "p2p"))]
fn write_key_atomically(
    dir: &KeyDirHandle,
    key_name: &std::ffi::OsStr,
    bytes: &[u8],
) -> std::io::Result<()> {
    let (scratch_name, mut file) = create_scratch_key_file(dir)?;
    let result = fill_and_publish(&mut file, bytes, dir, &scratch_name, key_name);
    drop(file);
    match result {
        Ok(()) => {
            dir.remove_child(&scratch_name).map_err(|e| {
                std::io::Error::new(
                    e.kind(),
                    format!(
                        "published the key but failed to remove the scratch name {}: {e}",
                        Path::new(&scratch_name).display()
                    ),
                )
            })?;
            dir.sync().map_err(|e| {
                std::io::Error::new(
                    e.kind(),
                    format!(
                        "failed to sync key directory {} after removing the scratch name; the \
                         identity may not survive a crash until the next successful start: {e}",
                        dir.path.display()
                    ),
                )
            })?;
            Ok(())
        }
        Err(e) => {
            if let Err(clean) = dir.remove_child(&scratch_name) {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("{e}; also failed to remove the scratch this process created: {clean}"),
                ));
            }
            Err(e)
        }
    }
}

/// Open a uniquely named scratch file in `dir` with owner-only permissions
/// applied at creation time. The name carries the pid so concurrent node starts
/// do not pick the same one, and `O_EXCL` plus the retry makes a collision
/// with a leftover or a sibling thread impossible rather than merely unlikely.
#[cfg(any(unix, feature = "p2p"))]
fn create_scratch_key_file(
    dir: &KeyDirHandle,
) -> std::io::Result<(std::ffi::OsString, pin::Pinned<std::fs::File>)> {
    let pid = std::process::id();
    probe_key_name(
        |attempt| format!(".p2p.key.{pid}.{attempt}.tmp").into(),
        |name| dir.create_scratch(name),
    )?
    .ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("no free scratch key file name in {}", dir.path.display()),
        )
    })
}

#[cfg(any(unix, feature = "p2p"))]
pub(super) fn probe_key_name<T>(
    mut name_for_attempt: impl FnMut(u32) -> std::ffi::OsString,
    mut try_name: impl FnMut(&std::ffi::OsStr) -> std::io::Result<T>,
) -> std::io::Result<Option<(std::ffi::OsString, T)>> {
    for attempt in 0..64u32 {
        let name = name_for_attempt(attempt);
        match try_name(&name) {
            Ok(value) => return Ok(Some((name, value))),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

#[cfg(any(unix, feature = "p2p"))]
fn fill_and_publish(
    file: &mut pin::Pinned<std::fs::File>,
    bytes: &[u8],
    dir: &KeyDirHandle,
    scratch_name: &std::ffi::OsStr,
    key_name: &std::ffi::OsStr,
) -> std::io::Result<()> {
    use std::io::Write;

    #[cfg(test)]
    if FAIL_KEY_WRITE.with(|f| f.get()) {
        file.get_mut().write_all(&bytes[..bytes.len() / 2])?;
        return Err(std::io::Error::other("injected key-write failure"));
    }

    file.get_mut().write_all(bytes)?;
    // The bytes must be durable before the name that points at them appears,
    // otherwise a crash can leave the entry pointing at an empty file.
    file.get_mut().sync_all()?;
    dir.publish(scratch_name, key_name)?;

    // The new directory entry must reach disk too, and the sync goes to the
    // same descriptor the entry was created through — not to a fresh
    // path-resolved open of the directory, which could by now be something
    // else entirely.
    dir.sync().map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!(
                "failed to sync key directory {} after publishing the key; the identity may not \
                 survive a crash until the next successful start: {e}",
                dir.path.display()
            ),
        )
    })?;
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Test-only fault injection for the key write. Thread-local so an armed
    /// test cannot disturb the others running beside it.
    pub(crate) static FAIL_KEY_WRITE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };

    /// Test-only fault injection for scratch unlink after publish.
    pub(crate) static FAIL_SCRATCH_UNLINK: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };

    /// How many times this test thread fsync'd a key directory.
    pub(super) static SYNC_COUNT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };

    /// Test-only override for the process effective uid.
    pub(super) static EUID_OVERRIDE: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// The effective uid the ownership checks compare against.
#[cfg(unix)]
fn effective_uid() -> u32 {
    #[cfg(test)]
    if let Some(uid) = EUID_OVERRIDE.with(|c| c.get()) {
        return uid;
    }
    // SAFETY: `geteuid` only reads the calling process's effective uid.
    unsafe { libc::geteuid() }
}

#[cfg(feature = "p2p")]
fn read_bounded_key_bytes<R: std::io::Read>(
    reader: &mut R,
    key_path: &Path,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::new());
    let mut chunk = [0u8; 256];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > MAX_P2P_KEY_BYTES {
                    anyhow::bail!(
                        "p2p key at {} exceeds the maximum accepted size of {} bytes",
                        key_path.display(),
                        MAX_P2P_KEY_BYTES
                    );
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                anyhow::bail!(
                    "p2p key at {} is not a readable regular file (open would block)",
                    key_path.display()
                );
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed to read p2p key from {}", key_path.display())
                });
            }
        }
    }
    Ok(buf)
}

/// Open the key through the verified directory handle, mapping "no key yet"
/// to `None` and everything else to an error the operator can act on.
///
/// The open itself refuses symlinks (`O_NOFOLLOW`) and cannot block on a FIFO
/// (`O_NONBLOCK`); what kind of object was actually opened is judged by
/// [`read_p2p_keypair_from`] on the descriptor it returns.
#[cfg(feature = "p2p")]
fn open_existing_key(
    dir: &KeyDirHandle,
    key_name: &std::ffi::OsStr,
    key_path: &Path,
) -> Result<Option<std::fs::File>> {
    match dir.open_key_for_read(key_name) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        // An unreadable key is its own diagnosis and must not be reported as a
        // refused symlink: a key published under a mask that stripped the owner
        // bits lands here, and naming the wrong cause sends the operator after
        // a link that does not exist. The key is NOT chmodded back; a key file
        // closed on purpose is an operator decision.
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
            Err(anyhow::Error::new(e).context(format!(
                "failed to open p2p key at {}: this node cannot read it. Run `chmod 600 {}` if \
                 the key should be readable, or delete it to generate a fresh identity.",
                key_path.display(),
                key_path.display()
            )))
        }
        Err(e) => Err(anyhow::Error::new(e).context(format!(
            "failed to open p2p key at {} (a symlink here is refused rather than followed)",
            key_path.display()
        ))),
    }
}

/// Read an existing, already-opened key file, refusing one whose type,
/// permissions, size, or contents make it untrustworthy. Never regenerates: a
/// node that silently replaces an unreadable key file would change its PeerId
/// without the operator knowing.
///
/// Every judgment is made by `fstat` on `file` itself — the object that will
/// be read — not on the pathname it was opened by. Regular-file status is an
/// explicit invariant, not an inference from "not a directory, not a symlink":
/// a FIFO or device node that survived the open (thanks to `O_NONBLOCK`) is
/// refused here before a byte of it is consumed, and the read that follows is
/// capped at [`MAX_P2P_KEY_BYTES`] so nothing that lies about being finite can
/// feed the process an unbounded stream.
#[cfg(feature = "p2p")]
fn read_p2p_keypair_from(mut file: std::fs::File, key_path: &Path) -> Result<identity::Keypair> {
    let md = file
        .metadata()
        .with_context(|| format!("failed to stat p2p key at {}", key_path.display()))?;

    if !md.is_file() {
        anyhow::bail!(
            "p2p key at {} must be a regular file; directories, FIFOs, and special files are refused",
            key_path.display()
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::PermissionsExt;

        let euid = effective_uid();
        if let Some(err) = foreign_ownership_error("key", key_path, md.uid(), euid) {
            anyhow::bail!(err);
        }

        let mode = md.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "p2p key at {} has mode {:04o}, which grants access beyond its owner; \
                 run `chmod 600 {}` or delete the file to regenerate the identity",
                key_path.display(),
                mode,
                key_path.display()
            );
        }
    }

    let bytes = read_bounded_key_bytes(&mut file, key_path)?;

    // An empty file decodes as a valid protobuf with a key type of RSA, so
    // without this the operator gets a misleading complaint about a missing
    // `rsa` cargo feature instead of being told the file is empty.
    if bytes.is_empty() {
        anyhow::bail!(
            "p2p key file {} is empty; restore it from backup, \
             or delete it to regenerate the identity",
            key_path.display()
        );
    }

    let kp = identity::Keypair::from_protobuf_encoding(&bytes)
        .with_context(|| format!("invalid p2p key in {}", key_path.display()))?;
    info!(path = %key_path.display(), "loaded existing p2p identity");
    Ok(kp)
}

/// Test-only convenience over the anchored read path: production callers hold
/// the [`KeyDirHandle`] from [`ensure_key_dir`] and go through
/// [`open_existing_key`] directly, so nothing outside the tests re-resolves
/// the pathname here.
#[cfg(test)]
#[cfg(feature = "p2p")]
pub(super) fn read_p2p_keypair(key_path: &Path) -> Result<identity::Keypair> {
    let dir = KeyDirHandle::open(key_parent(key_path))
        .map_err(|e| describe_unusable_key_dir(key_parent(key_path), e))?;
    let key_name = key_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("p2p key path {} names no file", key_path.display()))?;
    let file = open_existing_key(&dir, key_name, key_path)?
        .ok_or_else(|| anyhow::anyhow!("p2p key at {} does not exist", key_path.display()))?;
    read_p2p_keypair_from(file, key_path)
}
