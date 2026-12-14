//! Files and directories that hold key material or bearer tokens.

use anyhow::{bail, Context, Result};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[derive(clap::Args)]
pub struct SigningKeyArgs {
    /// Read the 0x-prefixed Ethereum private key from a private file
    #[arg(long, value_name = "PATH")]
    private_key_file: Option<PathBuf>,
}

impl SigningKeyArgs {
    pub(crate) fn load(self, env: &str) -> Result<String> {
        if let Some(path) = self.private_key_file {
            return read(&path, 1024).context("cannot read --private-key-file");
        }
        std::env::var(env).with_context(|| format!("set {env} or pass --private-key-file <PATH>"))
    }
}

pub(crate) fn read(path: &Path, max_bytes: u64) -> Result<String> {
    if !std::fs::metadata(path)?.is_file() {
        bail!("expected a regular file");
    }
    let mut contents = String::new();
    std::fs::File::open(path)?
        .take(max_bytes + 1)
        .read_to_string(&mut contents)?;
    if contents.len() as u64 > max_bytes {
        bail!("file exceeds {max_bytes} bytes");
    }
    Ok(contents)
}

/// Write `contents` to `path` with owner-only permissions.
///
/// On unix the mode is pinned at creation, so the file never exists with a
/// permissive mode between open and chmod. `O_NOFOLLOW` refuses to write
/// through a pre-planted symlink. `mode()` applies only when the file is
/// created, so the mode is pinned on the descriptor before the file is
/// truncated: a pre-existing loose file is tightened before, not after, the
/// new contents land in it.
pub(crate) fn write(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.set_len(0)?;
        f.write_all(contents)?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, contents)?;
    Ok(())
}

/// Write `contents` to `path` atomically with owner-only permissions.
///
/// The temporary file is created in the same directory with `create_new` and
/// `O_NOFOLLOW`, then renamed over `path`. A crash can leave the temporary
/// file behind, but cannot leave a truncated `path`.
pub(crate) fn write_atomic(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid path"))?;
        let mut attempt = 0u32;
        loop {
            let tmp = parent.join(format!(
                ".{file_name}.tmp.{}.{}",
                std::process::id(),
                attempt
            ));
            let opened = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp);
            let mut file = match opened {
                Ok(file) => file,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && attempt < 128 => {
                    attempt += 1;
                    continue;
                }
                Err(err) => return Err(err),
            };
            let result = file
                .write_all(contents)
                .and_then(|()| file.sync_all())
                .and_then(|()| std::fs::rename(&tmp, path))
                // The file's data is durable after sync_all, but its directory
                // entry is not: sync the parent so a crash cannot lose the
                // renamed journal that records an accepted rotation.
                .and_then(|()| std::fs::File::open(parent)?.sync_all());
            drop(file);
            if result.is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
            return result;
        }
    }
    #[cfg(not(unix))]
    write(path, contents)
}

/// Write `contents` to a `path` that must not already exist.
///
/// `create_new` makes the existence check and the create one atomic open, so
/// there is no check-then-write window where an attacker or a second `twigpine init`
/// could slip a file in between. Same owner-only mode and `O_NOFOLLOW` as
/// [`write`]. `AlreadyExists` means the key was present, never that it was
/// touched.
pub(crate) fn write_new(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    write_new_with(path, |file| file.write_all(contents))
}

fn write_new_with(
    path: &Path,
    write_contents: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    if let Err(err) = write_contents(&mut file) {
        drop(file);
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(cleanup) if cleanup.kind() == std::io::ErrorKind::NotFound => {}
            Err(cleanup) => {
                return Err(std::io::Error::new(
                    err.kind(),
                    format!("{err}; failed to remove the incomplete file: {cleanup}"),
                ));
            }
        }
        return Err(err);
    }
    #[cfg(unix)]
    {
        // Durability matters more here than in an ordinary create: these are
        // the only copies of identity and recovery keys, and a crash after the
        // command reports success must not lose them. Sync the file data, then
        // the parent directory so the new directory entry survives too.
        file.sync_all()?;
        sync_parent(path)?;
    }
    Ok(())
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::File::open(parent)?.sync_all()
}

pub(crate) fn sync_file_and_parent(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(path)?.sync_all()?;
        sync_parent(path)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub(crate) fn sync_existing(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(path)?.sync_all()?;
    sync_parent_chain(path)
}

/// Sync directory entries from the file's parent up. On retry there is no
/// way to tell which ancestors were created by an interrupted first attempt.
pub(crate) fn sync_parent_chain(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let path = std::path::absolute(path)?;
        for (depth, dir) in path.ancestors().skip(1).enumerate() {
            match std::fs::File::open(dir) {
                Ok(opened) => opened.sync_all()?,
                Err(err) if depth > 0 && err.kind() == std::io::ErrorKind::PermissionDenied => {}
                Err(err) => return Err(err),
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub(crate) fn create_durable_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let absolute = std::path::absolute(path)?;
        for ancestor in absolute.ancestors() {
            if ancestor.try_exists()? {
                // A missing child's entry cannot be made durable unless its
                // containing directory can be opened for sync.
                if ancestor != absolute {
                    std::fs::File::open(ancestor)?;
                }
                break;
            }
        }
    }
    create_dir(path)
}

/// Create `path` (and missing parents) as an owner-only directory.
///
/// An existing directory is also re-pinned: a `~/.twigpine` created before
/// this helper stays group- and world-listable otherwise. A symlinked
/// `path` is left alone rather than chmodded through, which would strip
/// group and world access from whatever the link points at.
pub(crate) fn create_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        // Re-pin through the opened directory, not the path: O_NOFOLLOW
        // refuses a swapped-in symlink and fchmod acts on the checked inode,
        // so a final-component swap between check and chmod cannot retarget
        // the mode change at whatever the link points at.
        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(dir) => {
                use std::os::unix::io::AsRawFd;
                let fd = dir.as_raw_fd();
                // Re-pin only a leaf this process owns. A --dir the caller
                // can write but cannot chmod (foreign-owned 0775 leaf, ACL
                // grant) is adopted unchanged: create_dir_all allowed the
                // write before, and aborting turns a usable directory into
                // a command failure. An owned directory that still refuses
                // chmod (EPERM) is adopted the same way.
                let owned = unsafe {
                    let mut st: libc::stat = std::mem::zeroed();
                    libc::fstat(fd, &mut st) == 0 && st.st_uid == libc::geteuid()
                };
                if owned && unsafe { libc::fchmod(fd, 0o700) } != 0 {
                    let e = std::io::Error::last_os_error();
                    if e.raw_os_error() != Some(libc::EPERM) {
                        return Err(e);
                    }
                }
            }
            // ELOOP: the path is a symlink and is left alone per contract.
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {}
            Err(e) => return Err(e),
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    #[test]
    fn incomplete_new_write_is_removed_and_can_be_retried() {
        use std::io::{Error, Write};

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("recovery.json");
        let err = super::write_new_with(&path, |file| {
            file.write_all(b"{")?;
            Err(Error::other("injected write failure"))
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "injected write failure");
        assert!(!path.exists());
        super::write_new(&path, b"{}").unwrap();
        assert!(super::write_new(&path, b"replacement").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
    }

    #[cfg(unix)]
    #[test]
    fn durable_creation_and_retry_allow_search_only_outer_directory() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let outer = dir.path().join("outer");
        let inner = outer.join("inner");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::set_permissions(&outer, std::fs::Permissions::from_mode(0o111)).unwrap();
        let parent = inner.join("offline/nested");
        let path = parent.join("recovery.json");

        let result = (|| {
            super::create_durable_dir(&parent)?;
            super::write_new(&path, b"{}")?;
            super::sync_parent_chain(&path)?;
            super::sync_existing(&path)
        })();
        std::fs::set_permissions(&outer, std::fs::Permissions::from_mode(0o700)).unwrap();
        result.unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn create_dir_adopts_writable_leaf_it_cannot_chmod() {
        use std::os::unix::fs::PermissionsExt;
        // /tmp is root-owned 1777: writable by this euid, not chmod-able.
        // The pre-helper create_dir_all allowed the write; the re-pin must
        // adopt the leaf unchanged rather than abort on EPERM.
        let before = std::fs::metadata("/tmp").unwrap().permissions().mode();
        super::create_dir(std::path::Path::new("/tmp")).unwrap();
        let after = std::fs::metadata("/tmp").unwrap().permissions().mode();
        assert_eq!(before, after);
    }

    #[test]
    #[cfg(unix)]
    fn write_creates_file_with_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("key.pem");
        super::write(&path, b"secret").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"secret");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    #[cfg(unix)]
    fn write_tightens_preexisting_loose_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("key.pem");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        super::write(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    #[cfg(unix)]
    fn write_refuses_symlink() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target.pem");
        std::fs::write(&target, b"planted").unwrap();
        let link = dir.path().join("link.pem");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(super::write(&link, b"secret").is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"planted");
    }

    #[test]
    #[cfg(unix)]
    fn create_dir_modes_0700_and_tightens_existing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("a").join("b");
        super::create_dir(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        super::create_dir(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    #[cfg(unix)]
    fn create_dir_does_not_chmod_through_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("shared");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        super::create_dir(&link).unwrap();
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
}
