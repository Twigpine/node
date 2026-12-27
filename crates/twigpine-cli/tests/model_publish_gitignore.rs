//! `model publish` rewrites `.gitignore` to list the weights it uploaded. When it
//! cannot tell the user's rules from its own block it must stop before the upload:
//! a lost rule can put a private file into the next, permanent release.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const REMOTE: &str = "twigpine://did:key:z6MkrXD8DGkXkMFiBEFhCbc5MTva86zLsFQ3sjxpaoPFvYb8/m";
const BEGIN: &str = "# >>> twigpine-model-publish >>>";
const END: &str = "# <<< twigpine-model-publish <<<";

struct Sandbox {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    identity: PathBuf,
    repo: PathBuf,
}

fn run(program: &str, home: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(program)
        .args(args)
        .current_dir(cwd)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .expect("run command")
}

/// A repo with the given `.gitignore` bytes and one weight file big enough to be
/// uploaded, which is what makes publish rewrite `.gitignore`.
fn sandbox(gitignore: Option<&[u8]>) -> Sandbox {
    let tmp = tempfile::TempDir::new().unwrap();
    let sb = Sandbox {
        home: tmp.path().join("home"),
        identity: tmp.path().join("id"),
        repo: tmp.path().join("repo"),
        _tmp: tmp,
    };
    for dir in [&sb.home, &sb.repo] {
        std::fs::create_dir(dir).unwrap();
    }
    let ok = |program: &str, args: &[&str]| {
        let out = run(program, &sb.home, &sb.repo, args);
        assert!(
            out.status.success(),
            "{program} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    ok(
        env!("CARGO_BIN_EXE_twigpine"),
        &["identity", "new", "--dir", sb.identity.to_str().unwrap()],
    );
    ok("git", &["init", "-q", "-b", "main"]);
    ok("git", &["config", "user.email", "test@example.invalid"]);
    ok("git", &["config", "user.name", "test"]);
    ok("git", &["remote", "add", "origin", REMOTE]);
    std::fs::write(sb.repo.join("README.md"), "hi").unwrap();
    ok("git", &["add", "-A"]);
    ok("git", &["commit", "-qm", "init"]);
    if let Some(bytes) = gitignore {
        std::fs::write(sb.repo.join(".gitignore"), bytes).unwrap();
    }
    std::fs::write(sb.repo.join("weights.bin"), vec![7u8; 4096]).unwrap();
    sb
}

/// Publish against a node that accepts every upload. Returns stderr and whether an
/// upload session was opened. The push has no remote helper here, so even a good
/// run fails after the commit.
fn publish(sb: &Sandbox) -> (String, bool) {
    let mut server = mockito::Server::new();
    let session = server
        .mock("POST", mockito::Matcher::Regex("/models/sessions$".into()))
        .with_body(r#"{"session_id":"s1"}"#)
        .create();
    let _blocks = server
        .mock("PUT", mockito::Matcher::Any)
        .with_body("{}")
        .create();
    let _priors = server
        .mock("GET", mockito::Matcher::Any)
        .with_status(404)
        .create();
    let out = run(
        env!("CARGO_BIN_EXE_twigpine"),
        &sb.home,
        &sb.repo,
        &[
            "model",
            "publish",
            "--yes",
            "--chunk-threshold-bytes",
            "1024",
            "--node",
            &server.url(),
            "--dir",
            sb.identity.to_str().unwrap(),
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (stderr, session.matched())
}

fn gitignore(sb: &Sandbox) -> Vec<u8> {
    std::fs::read(sb.repo.join(".gitignore")).unwrap()
}

fn assert_refused_unchanged(before: &[u8], message: &str) {
    let sb = sandbox(Some(before));
    let (stderr, uploaded) = publish(&sb);
    // Compare the raw bytes: `from_utf8_lossy` maps every invalid sequence to
    // the same replacement character, so it would accept a corrupted file.
    assert_eq!(gitignore(&sb).as_slice(), before);
    assert!(!uploaded, "publish must stop before the upload");
    assert!(stderr.contains(message), "{stderr}");
}

#[test]
fn a_gitignore_that_is_not_utf8_is_left_alone() {
    assert_refused_unchanged(b"# caf\xe9\nsecrets.env\n", "failed to read");
}

#[test]
fn a_gitignore_whose_block_has_no_end_is_left_alone() {
    let text = format!("*.tmp\n{BEGIN}\n/old.bin\nsecrets.env\n");
    assert_refused_unchanged(text.as_bytes(), "has no end line");
}

/// An end line above the block does not close it.
#[test]
fn a_gitignore_whose_end_precedes_its_block_is_left_alone() {
    let text = format!("{END}\n{BEGIN}\n/old.bin\nsecrets.env\n");
    assert_refused_unchanged(text.as_bytes(), "has no end line");
}

/// The refusals above must not be a refusal of publishing itself.
#[test]
fn a_readable_gitignore_keeps_its_rules_and_gains_the_block() {
    let block = format!("{BEGIN}\n/weights.bin\n{END}\n");
    let old_block = format!("{BEGIN}\n/old.bin\n{END}\n");
    for (before, after) in [
        (None, block.clone()),
        (
            Some("secrets.env\n".to_string()),
            format!("secrets.env\n\n{block}"),
        ),
        (
            Some(format!("caf\u{e9}\n\n{old_block}")),
            format!("caf\u{e9}\n\n{block}"),
        ),
    ] {
        let sb = sandbox(before.as_deref().map(str::as_bytes));
        let (stderr, uploaded) = publish(&sb);
        assert!(uploaded, "{stderr}");
        assert_eq!(String::from_utf8(gitignore(&sb)).unwrap(), after);
    }
}
