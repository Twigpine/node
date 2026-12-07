//! Native Git fixtures shared by timing tests on Unix and Windows.

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The fixture delays or hangs in its own process, so the production watchdog
/// can terminate it without depending on a shell or descendant process support.
#[allow(dead_code)]
pub(crate) enum Behavior<'a> {
    Delay(u64),
    Hang,
    HangOid(&'a str),
    HangRepo(&'a str),
    HangSubcommand(&'a str),
    CommitThenHang(&'a str),
    CommitThenHangThenStall(&'a str, &'a str),
    LogTypes(&'a Path),
    LogSubcommands(&'a Path),
    FailAfterUpdateRef,
    /// Like `FailAfterUpdateRef`, and a ref delete never returns.
    StallRefDelete,
}

#[allow(dead_code)]
pub(crate) struct GitShim {
    _directory: tempfile::TempDir,
    executable: PathBuf,
}

impl Deref for GitShim {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.executable
    }
}

/// Return once the copied executable can spawn. A concurrent test thread can
/// fork while the copy's write descriptor is open and transiently fail the
/// first exec with ETXTBSY.
#[cfg(unix)]
fn settle_executable(executable: &Path) {
    const ETXTBSY: i32 = 26;
    const EAGAIN: i32 = 11;
    for _ in 0..100 {
        match std::process::Command::new(executable)
            .env("GIT_SHIM_SETTLE", "1")
            .output()
        {
            Ok(_) => return,
            Err(e) if matches!(e.raw_os_error(), Some(ETXTBSY | EAGAIN)) => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => panic!(
                "settle exec of git shim failed: {}: {e}",
                executable.display()
            ),
        }
    }
    panic!(
        "git shim still cannot exec after 100 attempts: {}",
        executable.display()
    );
}

#[cfg(not(unix))]
fn settle_executable(_executable: &Path) {}

#[allow(dead_code)]
pub(crate) fn create(name: &str, behavior: Behavior<'_>) -> GitShim {
    static COMPILED: OnceLock<tempfile::TempDir> = OnceLock::new();
    let compiled = COMPILED.get_or_init(|| {
        let directory = tempfile::tempdir().expect("native Git fixture directory");
        let source = directory.path().join("git_shim.rs");
        std::fs::write(&source, include_str!("../tests/fixtures/git_shim.rs"))
            .expect("write native Git fixture source");
        let executable = directory
            .path()
            .join(format!("git-shim{}", std::env::consts::EXE_SUFFIX));
        let output =
            std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
                .arg("--edition=2021")
                .arg("-Dwarnings")
                .arg(&source)
                .arg("-o")
                .arg(executable)
                .output()
                .expect("compile native Git fixture with the installed Rust toolchain");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        directory
    });
    let directory = tempfile::Builder::new()
        .prefix(name)
        .tempdir()
        .expect("Git fixture instance");
    let file_name = format!("git-shim{}", std::env::consts::EXE_SUFFIX);
    let executable = directory.path().join(&file_name);
    std::fs::copy(compiled.path().join(file_name), &executable).expect("copy native Git fixture");
    let config = match behavior {
        Behavior::Delay(milliseconds) => format!("delay\n{milliseconds}"),
        Behavior::Hang => "hang\n".to_owned(),
        Behavior::HangOid(oid) => format!("hang-oid\n{oid}"),
        Behavior::HangRepo(repo) => format!("hang-repo\n{repo}"),
        Behavior::HangSubcommand(subcommand) => format!("hang-subcommand\n{subcommand}"),
        Behavior::CommitThenHang(subcommand) => format!("commit-then-hang\n{subcommand}"),
        Behavior::CommitThenHangThenStall(commit, stall) => {
            format!("commit-then-hang-then-stall\n{commit}\n{stall}")
        }
        Behavior::LogTypes(path) => format!("log-types\n{}", path.display()),
        Behavior::LogSubcommands(path) => format!("log-subcommands\n{}", path.display()),
        Behavior::FailAfterUpdateRef => "fail-after-update-ref\n".to_owned(),
        Behavior::StallRefDelete => "stall-ref-delete\n".to_owned(),
    };
    std::fs::write(directory.path().join("config"), config).expect("configure native Git fixture");
    settle_executable(&executable);
    GitShim {
        _directory: directory,
        executable,
    }
}
