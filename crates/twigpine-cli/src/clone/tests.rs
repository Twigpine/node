use super::*;
use std::cell::RefCell;
use std::process::Command;
use tempfile::TempDir;

thread_local! {
    /// Test-visible copy of the stderr warnings `warn_skip` emits.
    /// `#[tokio::test]` runs the future on the test's own thread, so a
    /// thread-local is enough.
    static WARNINGS: RefCell<String> = const { RefCell::new(String::new()) };
}

/// The `cfg(test)` warning sink. `emit_warning` writes here instead of to
/// stderr, so the assertions below observe the shipped write rather than a copy
/// made beside it: delete that write and they go red.
pub(super) struct WarnMirror;

impl std::io::Write for WarnMirror {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let text = String::from_utf8_lossy(buf).into_owned();
        WARNINGS.with(|w| w.borrow_mut().push_str(&text));
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) fn reset_warnings() {
    WARNINGS.with(|w| w.borrow_mut().clear());
}

pub(super) fn warnings() -> String {
    WARNINGS.with(|w| w.borrow().clone())
}

// #400: the recovery-arm degrade must warn, not silently become "no
// paths". `warn_recovery_failed` is the write both arms go through.
#[test]
fn warn_recovery_failed_warns_and_returns_empty() {
    reset_warnings();
    let out =
        super::warn_recovery_failed("arweave/ipfs gateway recovery", &anyhow::anyhow!("boom"));
    assert!(out.is_empty());
    assert!(
        warnings().contains("arweave/ipfs gateway recovery failed: boom"),
        "a recovery failure must warn, got: {:?}",
        warnings()
    );
}

fn g(args: &[&str], dir: &Path) {
    assert!(Command::new("git")
        .args(args)
        .current_dir(dir)
        .status()
        .unwrap()
        .success());
}

// A failed `git ls-tree` must not read as "the tree has no paths": the
// recovery arms would then stay silent about blobs they installed. An empty
// repository has an unborn HEAD, so `ls-tree HEAD` fails there.
#[test]
fn tree_paths_reports_a_failed_ls_tree() {
    let td = TempDir::new().unwrap();
    g(&["init", "-q"], td.path());
    let err = super::tree_paths(td.path().to_str().unwrap())
        .expect_err("ls-tree on an unborn HEAD must fail the lookup");
    assert!(
        err.to_string().contains("git ls-tree failed"),
        "the git error must be surfaced, got: {err}"
    );
}

#[test]
fn setup_partial_clone_excludes_withheld_path() {
    let td = TempDir::new().unwrap();
    let origin = td.path().join("origin");
    let bare = td.path().join("bare.git");
    std::fs::create_dir_all(origin.join("secret")).unwrap();
    std::fs::create_dir_all(origin.join("public")).unwrap();
    std::fs::write(origin.join("public/a.txt"), b"pub\n").unwrap();
    std::fs::write(origin.join("secret/b.txt"), b"SECRET\n").unwrap();
    g(&["init", "-q"], &origin);
    g(&["config", "user.email", "t@t"], &origin);
    g(&["config", "user.name", "t"], &origin);
    g(&["add", "."], &origin);
    g(&["commit", "-qm", "init"], &origin);
    g(
        &[
            "clone",
            "-q",
            "--bare",
            origin.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
        td.path(),
    );

    // file:// so --filter is honored (local-path clones ignore it).
    let dest = td.path().join("dest");
    let url = format!("file://{}", bare.display());
    setup_partial_clone(&dest, &url, &["/secret/**".to_string()], &[], None).unwrap();

    assert!(dest.join("public/a.txt").exists(), "public file present");
    assert!(
        !dest.join("secret/b.txt").exists(),
        "withheld path must be excluded from checkout"
    );
}

/// Build a bare remote with the given files (relative path -> contents),
/// committed on one branch. Returns (tempdir, file:// url).
pub(super) fn bare_remote(files: &[(&str, &[u8])]) -> (TempDir, String) {
    let td = TempDir::new().unwrap();
    let origin = td.path().join("origin");
    let bare = td.path().join("bare.git");
    for (path, contents) in files {
        let full = origin.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, contents).unwrap();
    }
    g(&["init", "-q"], &origin);
    g(&["config", "user.email", "t@t"], &origin);
    g(&["config", "user.name", "t"], &origin);
    g(&["add", "."], &origin);
    g(&["commit", "-qm", "init"], &origin);
    g(
        &[
            "clone",
            "-q",
            "--bare",
            origin.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
        td.path(),
    );
    let url = format!("file://{}", bare.display());
    (td, url)
}

#[test]
fn reinclude_restores_allowed_nested_path() {
    let (td, url) = bare_remote(&[
        ("public/a.txt", b"pub\n"),
        ("secret/private/p.txt", b"PRIV\n"),
        ("secret/public/s.txt", b"SHARED\n"),
    ]);
    let dest = td.path().join("dest");
    setup_partial_clone(
        &dest,
        &url,
        &["/secret/**".to_string()],
        &["/secret/public/**".to_string()],
        None,
    )
    .unwrap();

    assert!(dest.join("public/a.txt").exists(), "public present");
    assert!(
        dest.join("secret/public/s.txt").exists(),
        "allowed nested path must be re-included"
    );
    assert!(
        !dest.join("secret/private/p.txt").exists(),
        "denied nested path must stay excluded"
    );
}

#[test]
fn three_level_alternating_nesting_respects_specificity() {
    // deny /secret, allow /secret/public, deny /secret/public/admin.
    // The deepest deny must win even though a shallower allow re-includes
    // its parent: order patterns by depth, not all-excludes-then-includes.
    let (td, url) = bare_remote(&[
        ("public/a.txt", b"pub\n"),
        ("secret/private/p.txt", b"PRIV\n"),
        ("secret/public/s.txt", b"SHARED\n"),
        ("secret/public/admin/k.txt", b"ADMIN\n"),
    ]);
    let dest = td.path().join("dest");
    setup_partial_clone(
        &dest,
        &url,
        &[
            "/secret/**".to_string(),
            "/secret/public/admin/**".to_string(),
        ],
        &["/secret/public/**".to_string()],
        None,
    )
    .unwrap();

    assert!(dest.join("public/a.txt").exists(), "public present");
    assert!(
        dest.join("secret/public/s.txt").exists(),
        "allowed middle path must be re-included"
    );
    assert!(
        !dest.join("secret/private/p.txt").exists(),
        "denied sibling must stay excluded"
    );
    assert!(
        !dest.join("secret/public/admin/k.txt").exists(),
        "deepest denied path must stay excluded despite the shallower re-include"
    );
}

#[test]
fn exact_path_glob_is_excluded() {
    // A wildcard-free glob must exclude the exact file, not just a subtree.
    let (td, url) = bare_remote(&[("public/a.txt", b"pub\n"), ("docs/private", b"SECRET\n")]);
    let dest = td.path().join("dest");
    setup_partial_clone(&dest, &url, &["/docs/private".to_string()], &[], None).unwrap();

    assert!(dest.join("public/a.txt").exists(), "public present");
    assert!(
        !dest.join("docs/private").exists(),
        "exact-path withheld file must be excluded"
    );
}

#[test]
fn setup_partial_clone_plain_without_withheld_paths() {
    let (td, url) = bare_remote(&[("file.txt", b"hello\n")]);
    let dest = td.path().join("dest");
    setup_partial_clone(&dest, &url, &[], &[], None).unwrap();
    assert!(dest.join("file.txt").exists());
}

#[test]
fn setup_partial_clone_with_branch_without_withheld_paths() {
    let (td, url) = bare_remote(&[("file.txt", b"hello\n")]);
    let branch_out = Command::new("git")
        .args([
            "-C",
            td.path().join("origin").to_str().unwrap(),
            "branch",
            "--show-current",
        ])
        .output()
        .unwrap();
    let branch = String::from_utf8(branch_out.stdout)
        .unwrap()
        .trim()
        .to_string();
    let dest = td.path().join("dest");
    setup_partial_clone(&dest, &url, &[], &[], Some(&branch)).unwrap();
    assert!(dest.join("file.txt").exists());
}

/// #374: every `setup_partial_clone` shape interpolates `remote_url` into a
/// `git clone` argv. The `--` delimiter is what forces an option-shaped
/// remote to be read as a repository rather than parsed as an option.
///
/// The assertion is on git's own words — `repository '<value>'`, single-quoted
/// — and not merely on the value appearing somewhere in the error. `git_global`
/// formats its failure as `git {args:?} failed: {stderr}`, so the injected
/// string is already present in the debug-printed argv whether or not the
/// delimiter is there; asserting on containment alone would pass with `--`
/// deleted. Undelimited, git consumes the value as an option, leaving the
/// destination as the only positional, and names *that* instead
/// (`repository '<dest>' does not exist`) — so this goes red without the fix.
///
/// The payload carries no `:` or space: a colon would make git read the
/// argument as an ssh-style `host:path` URL and report a hostname, which is a
/// different parse.
fn assert_option_shaped_remote_is_a_repository(withheld: &[String], branch: Option<&str>) {
    let td = TempDir::new().unwrap();
    let dest = td.path().join("dest");
    let injected = "--upload-pack=false";

    let err = setup_partial_clone(&dest, injected, withheld, &[], branch)
        .expect_err("an option-shaped remote is not a repository and must fail")
        .to_string();

    assert!(
        err.contains(&format!("repository '{injected}'")),
        "git must name the argument as the repository, not consume it as an option: {err}"
    );
}

#[test]
fn plain_clone_never_parses_a_remote_as_a_git_option() {
    assert_option_shaped_remote_is_a_repository(&[], None);
}

#[test]
fn branch_clone_never_parses_a_remote_as_a_git_option() {
    // Pins that `--branch <b>` stays ahead of the delimiter: if `--` were moved
    // before `--branch`, git would read the branch name as a positional instead.
    assert_option_shaped_remote_is_a_repository(&[], Some("main"));
}

#[test]
fn sparse_clone_never_parses_a_remote_as_a_git_option() {
    // The withheld-globs arm is a separate argv construction
    // (`--filter=blob:none --no-checkout`) and needs its own proof.
    assert_option_shaped_remote_is_a_repository(&["/secret/**".to_string()], None);
}

/// #851: the sparse arm runs `git checkout -q <branch>`. A name that begins
/// with `-` is parsed as a checkout option, and `--orphan=<name>` exits 0 after
/// silently putting the clone on an unborn branch. `--` cannot be the fix
/// (after `checkout` it turns the name into a pathspec), so the name is refused.
fn head_of(dest: &Path) -> String {
    // allow-unbounded-git: test helper reading a local tempdir repo, no request or permit involved
    let out = Command::new("git")
        .args(["symbolic-ref", "HEAD"])
        .current_dir(dest)
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn sparse_clone_refuses_an_option_shaped_caller_branch() {
    let (td, url) = bare_remote(&[("secret/b.txt", b"s\n"), ("a.txt", b"a\n")]);
    let dest = td.path().join("dest");
    let err = setup_partial_clone(
        &dest,
        &url,
        &["/secret/**".to_string()],
        &[],
        Some("--orphan=pwn"),
    )
    .expect_err("an option-shaped branch must be refused, not run as a checkout option")
    .to_string();
    assert!(
        err.contains("--orphan=pwn"),
        "error names the branch: {err}"
    );
    assert_ne!(
        head_of(&dest),
        "refs/heads/pwn",
        "the branch name was parsed as `git checkout --orphan`"
    );
}

#[test]
fn sparse_clone_refuses_an_option_shaped_remote_head() {
    let (td, url) = bare_remote(&[("secret/b.txt", b"s\n"), ("a.txt", b"a\n")]);
    let bare = td.path().join("bare.git");
    g(&["update-ref", "refs/heads/--orphan=pwn", "HEAD"], &bare);
    g(&["symbolic-ref", "HEAD", "refs/heads/--orphan=pwn"], &bare);
    let dest = td.path().join("dest");
    let err = setup_partial_clone(&dest, &url, &["/secret/**".to_string()], &[], None)
        .expect_err("an option-shaped origin/HEAD must be refused")
        .to_string();
    assert!(
        err.contains("--orphan=pwn"),
        "error names the branch: {err}"
    );
    assert_ne!(
        head_of(&dest),
        "refs/heads/pwn",
        "origin/HEAD was parsed as `git checkout --orphan`"
    );
}

#[test]
fn sparse_clone_still_checks_out_a_named_branch() {
    let (td, url) = bare_remote(&[("secret/b.txt", b"s\n"), ("a.txt", b"a\n")]);
    let bare = td.path().join("bare.git");
    g(&["update-ref", "refs/heads/feature-x", "HEAD"], &bare);
    let dest = td.path().join("dest");
    setup_partial_clone(
        &dest,
        &url,
        &["/secret/**".to_string()],
        &[],
        Some("feature-x"),
    )
    .unwrap();
    assert_eq!(head_of(&dest), "refs/heads/feature-x");
    assert!(dest.join("a.txt").exists());
    assert!(!dest.join("secret/b.txt").exists());
}

#[test]
fn sparse_patterns_subtree_and_exact() {
    assert_eq!(sparse_patterns("/secret/**"), vec!["/secret/".to_string()]);
    assert_eq!(
        sparse_patterns("/docs/private"),
        vec!["/docs/private".to_string(), "/docs/private/".to_string()]
    );
}

#[test]
fn withheld_response_requires_both_fields() {
    let ok: WithheldPathsResponse =
        serde_json::from_str(r#"{"withheld":["/secret/**"],"reinclude":[]}"#).unwrap();
    assert_eq!(ok.withheld, vec!["/secret/**".to_string()]);
    assert!(ok.reinclude.is_empty());

    // A missing field is a schema mismatch: it must error, not default to [].
    assert!(serde_json::from_str::<WithheldPathsResponse>(r#"{"withheld":[]}"#).is_err());
    // A wrong-typed field must error too.
    assert!(
        serde_json::from_str::<WithheldPathsResponse>(r#"{"withheld":"nope","reinclude":[]}"#)
            .is_err()
    );
}

#[tokio::test]
async fn success_json_rejects_oversized_withheld_paths() {
    let mut server = mockito::Server::new_async().await;
    let mut body = String::from(r#"{"withheld":[],"reinclude":[]}"#);
    body.push_str(&" ".repeat(1024 * 1024 + 1 - body.len()));
    let _m = server
        .mock("GET", "/api/v1/repos/alice/repo/withheld-paths")
        .with_status(200)
        .with_body(body)
        .create_async()
        .await;

    let err = fetch_withheld(&server.url(), "alice", "repo")
        .await
        .expect_err("oversized JSON must not be accepted");
    assert_eq!(
        err.to_string(),
        "withheld-paths response exceeds 1048576 bytes"
    );
}

#[test]
fn encrypted_blobs_response_is_schema_strict() {
    // Happy path: a well-formed body parses and exposes the oids.
    let ok: EncryptedBlobsResponse = serde_json::from_str(r#"{"blobs":[{"oid":"abc"}]}"#).unwrap();
    assert_eq!(ok.blobs.len(), 1);
    assert_eq!(ok.blobs[0].oid, "abc");

    // Unknown server fields on an entry are tolerated (no deny_unknown_fields).
    let extra: EncryptedBlobsResponse =
        serde_json::from_str(r#"{"blobs":[{"oid":"abc","size":42}]}"#).unwrap();
    assert_eq!(extra.blobs[0].oid, "abc");

    // Empty list is valid and distinct from a missing field.
    let empty: EncryptedBlobsResponse = serde_json::from_str(r#"{"blobs":[]}"#).unwrap();
    assert!(empty.blobs.is_empty());

    // Schema drift is a hard error, not a silent "nothing to recover":
    // missing `blobs`, wrong-typed `blobs`, and an entry missing `oid`.
    assert!(serde_json::from_str::<EncryptedBlobsResponse>(r#"{"items":[]}"#).is_err());
    assert!(serde_json::from_str::<EncryptedBlobsResponse>(r#"{"blobs":"nope"}"#).is_err());
    assert!(serde_json::from_str::<EncryptedBlobsResponse>(r#"{"blobs":[{"size":1}]}"#).is_err());
}

// ── trust anchor, protocol caps, budgets, and warnings ───────────────

#[test]
fn expect_node_pin_validation() {
    use twigpine_core::identity::Keypair;
    let kp = Keypair::generate();
    assert!(validate_expect_node_pin(&kp.did().to_string()).is_ok());
    // Malformed entirely.
    assert!(validate_expect_node_pin("not-a-did").is_err());
    // A syntactically valid non-did:key method.
    assert!(validate_expect_node_pin("did:web:example.com").is_err());
    // did:gitlawb is not a did:key either.
    assert!(validate_expect_node_pin("did:gitlawb:z6Mkabc").is_err());
}

/// The strict cap+1 protocol-body idiom: exactly-at-cap is accepted,
/// cap+1 is rejected before parse.
#[tokio::test]
async fn read_protocol_body_accepts_exact_cap_and_rejects_cap_plus_one() {
    let mut server = mockito::Server::new_async().await;
    let exact = server
        .mock("GET", "/exact")
        .with_status(200)
        .with_body("x".repeat(64))
        .create_async()
        .await;
    let over = server
        .mock("GET", "/over")
        .with_status(200)
        .with_body("x".repeat(65))
        .create_async()
        .await;
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{}/exact", server.url()))
        .send()
        .await
        .unwrap();
    let body = read_protocol_body(resp, 64).await.unwrap();
    assert_eq!(body.len(), 64);
    let resp = client
        .get(format!("{}/over", server.url()))
        .send()
        .await
        .unwrap();
    assert!(
        read_protocol_body(resp, 64).await.is_err(),
        "cap+1 bytes must be rejected"
    );
    exact.assert_async().await;
    over.assert_async().await;
}

#[tokio::test]
async fn resolve_implicit_node_did_reads_the_root_did() {
    use twigpine_core::identity::Keypair;
    let kp = Keypair::generate();
    let mut server = mockito::Server::new_async().await;
    let _root = server
        .mock("GET", "/")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(serde_json::json!({ "did": kp.did().to_string() }).to_string())
        .create_async()
        .await;
    let did = resolve_implicit_node_did(&server.url()).await.unwrap();
    assert_eq!(did, kp.did().to_string());
}

#[tokio::test]
async fn resolve_implicit_node_did_rejects_missing_or_non_key_dids() {
    for body in [
        serde_json::json!({}).to_string(),
        serde_json::json!({ "did": "did:web:example.com" }).to_string(),
        serde_json::json!({ "did": "not-a-did" }).to_string(),
    ] {
        let mut server = mockito::Server::new_async().await;
        let _root = server
            .mock("GET", "/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .create_async()
            .await;
        assert!(
            resolve_implicit_node_did(&server.url()).await.is_err(),
            "invalid or missing implicit anchor must error (B3 then skips with a warning)"
        );
    }
}

/// The git subprocess environment carries the effective node as both
/// TWIGPINE_NODE and GITLAWB_NODE, overriding an inherited conflicting
/// value. `env` prints exactly what the child sees, so this observes the
/// real subprocess environment rather than a proxy.
#[test]
fn node_env_is_threaded_and_overrides_inherited_values() {
    let node = "https://node.example.test";
    // A conflicting child value must lose to the effective node.
    let mut cmd = Command::new("env");
    cmd.env("GITLAWB_NODE", "http://conflicting-legacy");
    apply_node_env(&mut cmd, Some(node));
    let out = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("TWIGPINE_NODE={node}")),
        "subprocess must see TWIGPINE_NODE, got: {stdout}"
    );
    assert!(
        stdout.contains(&format!("GITLAWB_NODE={node}")),
        "the effective node must override the inherited conflicting GITLAWB_NODE, got: {stdout}"
    );
    assert!(!stdout.contains("conflicting-legacy"));

    // None leaves the environment untouched for direct local git operations.
    let mut bare = Command::new("env");
    bare.env("TWIGPINE_NODE", "http://caller-selected");
    apply_node_env(&mut bare, None);
    let out = bare.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("TWIGPINE_NODE=http://caller-selected"));
}

#[test]
fn parse_repo_accepts_url_and_bare() {
    let (url, o, n) = parse_repo("gitlawb://did:key:zAbc/myrepo").unwrap();
    assert_eq!(url, "gitlawb://did:key:zAbc/myrepo");
    assert_eq!((o.as_str(), n.as_str()), ("did:key:zAbc", "myrepo"));

    let (url2, o2, n2) = parse_repo("did:key:zAbc/myrepo").unwrap();
    assert_eq!(url2, "gitlawb://did:key:zAbc/myrepo");
    assert_eq!((o2.as_str(), n2.as_str()), ("did:key:zAbc", "myrepo"));

    // The new scheme is read; the remote is still written under the old
    // one until writers switch (docs/LEGACY-NAMES.md).
    let (url3, o3, n3) = parse_repo("twigpine://did:key:zAbc/myrepo").unwrap();
    assert_eq!(url3, "gitlawb://did:key:zAbc/myrepo");
    assert_eq!((o3.as_str(), n3.as_str()), ("did:key:zAbc", "myrepo"));
}

#[test]
fn parse_repo_rejects_malformed() {
    assert!(parse_repo("noslash").is_err());
    assert!(parse_repo("gitlawb://owner/").is_err());
    assert!(parse_repo("/name").is_err());
    // An extra slash would otherwise smuggle a path segment into the name.
    assert!(parse_repo("owner/name/extra").is_err());
}

#[test]
fn recovered_blob_installs_with_matching_oid() {
    use twigpine_core::encrypt::{open_blob, seal_blob};
    use twigpine_core::identity::Keypair;
    let (td, url) = bare_remote(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
    let dest = td.path().join("dest");
    setup_partial_clone(&dest, &url, &["/secret/**".to_string()], &[], None).unwrap();
    let oid = {
        let out = std::process::Command::new("git")
            .args([
                "-C",
                dest.to_str().unwrap(),
                "rev-parse",
                "HEAD:secret/b.txt",
            ])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let reader = Keypair::generate();
    let env = seal_blob(b"SECRET\n", &[reader.verifying_key()]).unwrap();
    let plaintext = open_blob(&env, &reader).unwrap();
    let mut child = std::process::Command::new("git")
        .args([
            "-C",
            dest.to_str().unwrap(),
            "hash-object",
            "-w",
            "-t",
            "blob",
            "--stdin",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(&plaintext).unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), oid);
}

/// A partial clone whose `secret/b.txt` blob is absent locally and cannot be
/// lazily fetched (the promisor remote is deleted), so only the node's
/// encrypted-blob route can restore it. Returns the tempdir, the clone, and
/// the withheld blob's oid.
fn clone_missing_secret_blob() -> (TempDir, std::path::PathBuf, String) {
    let (td, dest, oid, bare) = clone_with_withheld_secret_blob();
    std::fs::remove_dir_all(&bare).unwrap();
    (td, dest, oid)
}

/// The same partial clone with the promisor remote left in place, so a lazy
/// fetch of the withheld blob would succeed. Also returns the remote's path.
fn clone_with_withheld_secret_blob() -> (TempDir, std::path::PathBuf, String, String) {
    let (td, url) = bare_remote(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
    let dest = td.path().join("dest");
    let bare = url.strip_prefix("file://").unwrap().to_string();
    assert!(Command::new("git")
        .args(["-C", &bare, "config", "uploadpack.allowFilter", "true"])
        .status()
        .unwrap()
        .success());
    setup_partial_clone(&dest, &url, &["/secret/**".to_string()], &[], None).unwrap();
    let out = Command::new("git")
        .args([
            "-C",
            dest.to_str().unwrap(),
            "rev-parse",
            "HEAD:secret/b.txt",
        ])
        .output()
        .unwrap();
    let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (td, dest, oid, bare)
}

/// Mock the node's inventory listing the one withheld blob. The envelope
/// route is mocked by each test.
async fn mock_inventory(server: &mut mockito::ServerGuard, oid: &str) -> mockito::Mock {
    server
        .mock("GET", "/api/v1/repos/alice/myrepo/encrypted-blobs")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(serde_json::json!({ "blobs": [{ "oid": oid }] }).to_string())
        .create_async()
        .await
}

#[tokio::test]
async fn bounded_success_body_skips_oversized_node_envelope_before_decryption() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use twigpine_core::encrypt::MAX_ENCRYPTED_ENVELOPE_BYTES;

    reset_warnings();
    let (_td, dest, oid) = clone_missing_secret_blob();
    let reader = twigpine_core::identity::Keypair::generate();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let inventory = serde_json::json!({ "blobs": [{ "oid": oid }] }).to_string();
    let server = tokio::spawn(async move {
        for (path, size, body) in [
            ("encrypted-blobs", inventory.len(), inventory.as_str()),
            ("encrypted-blob/", MAX_ENCRYPTED_ENVELOPE_BYTES + 1, ""),
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            assert!(
                request.starts_with(format!("GET /api/v1/repos/alice/myrepo/{path}").as_bytes())
            );
            stream
                .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n{body}").as_bytes())
                .await
                .unwrap();
        }
    });

    let recovered = recover_encrypted_blobs(&url, "alice", "myrepo", &dest, &reader)
        .await
        .unwrap();
    server.await.unwrap();
    assert!(recovered.is_empty());
    assert!(
        warnings().contains(&format!(
            "response body exceeds the {MAX_ENCRYPTED_ENVELOPE_BYTES}-byte protocol cap"
        )),
        "{}",
        warnings()
    );
}

/// A shed (503 or 429 with `Retry-After`) on the envelope fetch is retried, and
/// the next 200 recovers the blob instead of the clone silently dropping it.
async fn envelope_shed_once_then_ok_recovers(shed_status: usize) {
    use twigpine_core::encrypt::seal_blob;
    use twigpine_core::identity::Keypair;

    let (_td, dest, oid) = clone_missing_secret_blob();
    let reader = Keypair::generate();
    let envelope = seal_blob(b"SECRET\n", &[reader.verifying_key()]).unwrap();

    let mut server = mockito::Server::new_async().await;
    let _inv = mock_inventory(&mut server, &oid).await;
    let path = format!("/api/v1/repos/alice/myrepo/encrypted-blob/{oid}");
    let shed = server
        .mock("GET", path.as_str())
        .with_status(shed_status)
        .with_header("retry-after", "0")
        .expect(1)
        .create_async()
        .await;
    let ok = server
        .mock("GET", path.as_str())
        .with_status(200)
        .with_body(envelope)
        .expect(1)
        .create_async()
        .await;

    let paths = recover_encrypted_blobs(&server.url(), "alice", "myrepo", &dest, &reader)
        .await
        .unwrap();
    assert_eq!(
        paths,
        vec!["secret/b.txt".to_string()],
        "a {shed_status} shed followed by a 200 must still recover the blob"
    );
    shed.assert_async().await;
    ok.assert_async().await;
}

#[tokio::test]
async fn recover_encrypted_blobs_retries_a_503_shed() {
    envelope_shed_once_then_ok_recovers(503).await;
}

#[tokio::test]
async fn recover_encrypted_blobs_retries_a_429_brake() {
    envelope_shed_once_then_ok_recovers(429).await;
}

/// The retry is bounded: a node that keeps shedding gets four attempts in
/// total, then the blob is skipped with the last status, as before.
#[tokio::test]
async fn recover_encrypted_blobs_gives_up_after_bounded_retries() {
    use twigpine_core::identity::Keypair;

    let (_td, dest, oid) = clone_missing_secret_blob();
    let reader = Keypair::generate();
    let mut server = mockito::Server::new_async().await;
    let _inv = mock_inventory(&mut server, &oid).await;
    let shed = server
        .mock(
            "GET",
            format!("/api/v1/repos/alice/myrepo/encrypted-blob/{oid}").as_str(),
        )
        .with_status(503)
        .with_header("retry-after", "0")
        .expect(4)
        .create_async()
        .await;

    reset_warnings();
    let paths = recover_encrypted_blobs(&server.url(), "alice", "myrepo", &dest, &reader)
        .await
        .unwrap();
    assert!(
        paths.is_empty(),
        "a node that never stops shedding recovers nothing"
    );
    shed.assert_async().await;
    assert!(
        warnings().contains("503"),
        "the skip must report the last status, got: {:?}",
        warnings()
    );
}

/// Only a shed is retried: a 404 is final and is requested exactly once.
/// The per-IP brake's 429 asks for up to its whole window, so the client must
/// be able to wait that long once, or every retry lands inside the same
/// window and the blob is skipped. A 503 shed stays on the short cap.
#[test]
fn shed_retry_wait_honors_a_brake_window_but_caps_a_shed() {
    use reqwest::StatusCode;
    assert_eq!(
        shed_retry_wait_secs(StatusCode::TOO_MANY_REQUESTS, Some("59")),
        59
    );
    assert_eq!(
        shed_retry_wait_secs(StatusCode::TOO_MANY_REQUESTS, Some("600")),
        60
    );
    assert_eq!(
        shed_retry_wait_secs(StatusCode::SERVICE_UNAVAILABLE, Some("59")),
        10
    );
    assert_eq!(
        shed_retry_wait_secs(StatusCode::SERVICE_UNAVAILABLE, None),
        2
    );
    assert_eq!(
        shed_retry_wait_secs(StatusCode::TOO_MANY_REQUESTS, Some("soon")),
        2
    );
}

#[tokio::test]
async fn recover_encrypted_blobs_does_not_retry_a_404() {
    use twigpine_core::identity::Keypair;

    let (_td, dest, oid) = clone_missing_secret_blob();
    let reader = Keypair::generate();
    let mut server = mockito::Server::new_async().await;
    let _inv = mock_inventory(&mut server, &oid).await;
    let missing = server
        .mock(
            "GET",
            format!("/api/v1/repos/alice/myrepo/encrypted-blob/{oid}").as_str(),
        )
        .with_status(404)
        .expect(1)
        .create_async()
        .await;

    let paths = recover_encrypted_blobs(&server.url(), "alice", "myrepo", &dest, &reader)
        .await
        .unwrap();
    assert!(paths.is_empty(), "a 404 envelope is not recoverable");
    missing.assert_async().await;
}

/// An inventory entry that is a dot segment is skipped with a warning and never
/// sent, and the valid blob after it is still recovered.
#[tokio::test]
async fn recover_encrypted_blobs_skips_a_dot_segment_oid_and_keeps_going() {
    use twigpine_core::encrypt::seal_blob;
    use twigpine_core::identity::Keypair;

    let (_td, dest, oid) = clone_missing_secret_blob();
    let reader = Keypair::generate();
    let envelope = seal_blob(b"SECRET\n", &[reader.verifying_key()]).unwrap();
    let mut server = mockito::Server::new_async().await;
    let _inv = server
        .mock("GET", "/api/v1/repos/alice/myrepo/encrypted-blobs")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(serde_json::json!({ "blobs": [{ "oid": "." }, { "oid": oid }] }).to_string())
        .create_async()
        .await;
    let served = server
        .mock(
            "GET",
            format!("/api/v1/repos/alice/myrepo/encrypted-blob/{oid}").as_str(),
        )
        .with_status(200)
        .with_body(envelope)
        .expect(1)
        .create_async()
        .await;

    reset_warnings();
    let paths = recover_encrypted_blobs(&server.url(), "alice", "myrepo", &dest, &reader)
        .await
        .unwrap();
    served.assert_async().await;
    assert_eq!(paths, vec!["secret/b.txt".to_string()]);
    assert!(
        warnings().contains("could not fetch encrypted blob .: not a valid object id"),
        "{}",
        warnings()
    );
}

/// The presence probe must not lazy-fetch from the promisor: a probe that
/// does would report the withheld blob present and skip the envelope route.
#[tokio::test]
async fn recover_encrypted_blobs_presence_probe_does_not_lazy_fetch() {
    use twigpine_core::encrypt::seal_blob;
    use twigpine_core::identity::Keypair;

    let (_td, dest, oid, _bare) = clone_with_withheld_secret_blob();
    let reader = Keypair::generate();
    let envelope = seal_blob(b"SECRET\n", &[reader.verifying_key()]).unwrap();
    let mut server = mockito::Server::new_async().await;
    let _inv = mock_inventory(&mut server, &oid).await;
    let served = server
        .mock(
            "GET",
            format!("/api/v1/repos/alice/myrepo/encrypted-blob/{oid}").as_str(),
        )
        .with_status(200)
        .with_body(envelope)
        .expect(1)
        .create_async()
        .await;

    let paths = recover_encrypted_blobs(&server.url(), "alice", "myrepo", &dest, &reader)
        .await
        .unwrap();
    served.assert_async().await;
    assert_eq!(paths, vec!["secret/b.txt".to_string()]);
}

/// A node chooses every inventory OID. One that is not an object id, in
/// particular an option-shaped one, must never reach `git cat-file` or the
/// envelope route: it is skipped with a warning and the valid entry after it is
/// still recovered.
#[tokio::test]
async fn recover_encrypted_blobs_skips_malformed_oids_before_git_and_fetch() {
    use twigpine_core::encrypt::seal_blob;
    use twigpine_core::identity::Keypair;

    reset_warnings();
    let (_td, dest, oid) = clone_missing_secret_blob();
    let reader = Keypair::generate();
    let envelope = seal_blob(b"SECRET\n", &[reader.verifying_key()]).unwrap();
    let bad = [
        "--batch",
        "-h",
        "",
        "abc123",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
    ];
    let mut blobs: Vec<_> = bad
        .iter()
        .map(|o| serde_json::json!({ "oid": o }))
        .collect();
    blobs.push(serde_json::json!({ "oid": oid }));

    let mut server = mockito::Server::new_async().await;
    let _inv = server
        .mock("GET", "/api/v1/repos/alice/myrepo/encrypted-blobs")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(serde_json::json!({ "blobs": blobs }).to_string())
        .create_async()
        .await;
    let valid_path = format!("/api/v1/repos/alice/myrepo/encrypted-blob/{oid}");
    let ok = server
        .mock("GET", valid_path.as_str())
        .with_status(200)
        .with_body(envelope)
        .expect(1)
        .create_async()
        .await;
    let stray = server
        .mock(
            "GET",
            mockito::Matcher::Regex("^/api/v1/repos/alice/myrepo/encrypted-blob/".into()),
        )
        .with_status(404)
        .expect(0)
        .create_async()
        .await;

    let paths = recover_encrypted_blobs(&server.url(), "alice", "myrepo", &dest, &reader)
        .await
        .unwrap();
    assert_eq!(paths, vec!["secret/b.txt".to_string()]);
    ok.assert_async().await;
    stray.assert_async().await;
    for o in bad.iter().filter(|o| !o.is_empty()) {
        assert!(
            warnings().contains(&format!("could not fetch encrypted blob {o}:")),
            "{o:?} must be skipped with a warning: {}",
            warnings()
        );
    }
}

/// A recovered file must appear in the working tree whatever its name. Git
/// quotes non-ASCII names in its default output, and glob characters mean
/// something else in a sparse-checkout file, so either one used to leave the
/// file missing after the CLI had reported it recovered.
#[tokio::test]
async fn recovered_files_appear_whatever_their_names() {
    use twigpine_core::encrypt::seal_blob;

    let mut names = vec![
        "secret/b.txt",
        "secret/caf\u{e9}.txt",
        "secret/a[1].txt",
        "secret/a b.txt",
    ];
    // Windows refuses these names outright.
    if cfg!(unix) {
        names.extend([
            "secret/s*r?.txt",
            "secret/back\\slash",
            "secret/end ",
            "secret/two\nlines",
        ]);
    }
    for name in names {
        let (td, url) = bare_remote(&[
            ("public/a.txt", b"pub\n"),
            (name, b"SECRET\n"),
            ("secret/other.txt", b"OTHER\n"),
        ]);
        let bare = url.strip_prefix("file://").unwrap();
        g(
            &["config", "uploadpack.allowFilter", "true"],
            Path::new(bare),
        );
        let dest = td.path().join("dest");
        setup_partial_clone(&dest, &url, &["/secret/**".to_string()], &[], None).unwrap();
        // Windows' default core.autocrlf rewrites checked-out files to CRLF;
        // pin it off so the bytes we read back are the blob's.
        g(&["config", "core.autocrlf", "false"], &dest);
        std::fs::remove_dir_all(bare).unwrap();
        let out = Command::new("git")
            .args(["-C", dest.to_str().unwrap(), "rev-parse"])
            .arg(format!("HEAD:{name}"))
            .output()
            .unwrap();
        let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();

        let reader = twigpine_core::identity::Keypair::generate();
        let mut server = mockito::Server::new_async().await;
        let _inventory = mock_inventory(&mut server, &oid).await;
        let _envelope = server
            .mock(
                "GET",
                format!("/api/v1/repos/alice/myrepo/encrypted-blob/{oid}").as_str(),
            )
            .with_body(seal_blob(b"SECRET\n", &[reader.verifying_key()]).unwrap())
            .create_async()
            .await;
        let paths = recover_encrypted_blobs(&server.url(), "alice", "myrepo", &dest, &reader)
            .await
            .unwrap();
        assert_eq!(paths, [name]);

        materialize_recovered(&dest, &paths, &server.url());
        assert_eq!(
            std::fs::read(dest.join(name)).ok().as_deref(),
            Some(b"SECRET\n".as_slice()),
            "{name:?} was reported recovered but is not in the working tree"
        );
        assert!(
            !dest.join("secret/other.txt").exists(),
            "recovering {name:?} must not include a file that was not recovered"
        );
    }
}

/// A recovered name a sparse line cannot spell exactly (it holds a control
/// character) is checked out from the index by its exact path: it keeps its
/// indexed mode and type, a `reapply` leaves it alone, and no *other* withheld
/// file is materialized in its place.
#[cfg(unix)]
#[tokio::test]
async fn a_control_character_name_keeps_its_mode_and_stays_without_its_sibling() {
    use twigpine_core::encrypt::seal_blob;

    if !cfg!(unix) {
        return;
    }
    let name = "secret/two\nlines";
    let link = "secret/link\nfile";
    let sibling = "secret/two_lines";
    // A sibling whose name differs only by *another* control character: a
    // character-class sparse rule would match it too.
    let tab_sibling = "secret/two\tlines";
    let td = TempDir::new().unwrap();
    let origin = td.path().join("origin");
    let bare = td.path().join("bare.git");
    std::fs::create_dir_all(origin.join("public")).unwrap();
    std::fs::create_dir_all(origin.join("secret")).unwrap();
    std::fs::write(origin.join("public/a.txt"), b"pub\n").unwrap();
    std::fs::write(origin.join("public/two_lines"), b"SIBLING\n").unwrap();
    // The siblings' content is also public: their blobs are local even though
    // their checkout was withheld, so an over-broad rule would show them.
    std::fs::write(origin.join(sibling), b"SIBLING\n").unwrap();
    std::fs::write(origin.join(tab_sibling), b"SIBLING\n").unwrap();
    let exec = origin.join(name);
    std::fs::write(&exec, b"SECRET\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perm = std::fs::metadata(&exec).unwrap().permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&exec, perm).unwrap();
    }
    std::os::unix::fs::symlink("../public/a.txt", origin.join(link)).unwrap();
    g(&["init", "-q"], &origin);
    g(&["config", "user.email", "t@t"], &origin);
    g(&["config", "user.name", "t"], &origin);
    g(&["add", "."], &origin);
    g(&["commit", "-qm", "init"], &origin);
    g(
        &[
            "clone",
            "-q",
            "--bare",
            origin.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
        td.path(),
    );
    let url = format!("file://{}", bare.display());
    g(&["config", "uploadpack.allowFilter", "true"], &bare);
    let dest = td.path().join("dest");
    setup_partial_clone(&dest, &url, &["/secret/**".to_string()], &[], None).unwrap();
    g(&["config", "core.autocrlf", "false"], &dest);
    std::fs::remove_dir_all(&bare).unwrap();
    let oid_of = |path: &str| {
        let out = Command::new("git")
            .args(["-C", dest.to_str().unwrap(), "rev-parse"])
            .arg(format!("HEAD:{path}"))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let oid = oid_of(name);
    let link_oid = oid_of(link);

    let reader = twigpine_core::identity::Keypair::generate();
    let mut server = mockito::Server::new_async().await;
    let _inventory = server
        .mock("GET", "/api/v1/repos/alice/myrepo/encrypted-blobs")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            serde_json::json!({ "blobs": [{ "oid": oid }, { "oid": link_oid }] }).to_string(),
        )
        .create_async()
        .await;
    let _envelope = server
        .mock(
            "GET",
            format!("/api/v1/repos/alice/myrepo/encrypted-blob/{oid}").as_str(),
        )
        .with_body(seal_blob(b"SECRET\n", &[reader.verifying_key()]).unwrap())
        .create_async()
        .await;
    let _link_envelope = server
        .mock(
            "GET",
            format!("/api/v1/repos/alice/myrepo/encrypted-blob/{link_oid}").as_str(),
        )
        .with_body(seal_blob(b"../public/a.txt", &[reader.verifying_key()]).unwrap())
        .create_async()
        .await;
    let paths = recover_encrypted_blobs(&server.url(), "alice", "myrepo", &dest, &reader)
        .await
        .unwrap();
    assert_eq!(paths.len(), 2, "{paths:?}");

    let written = materialize_recovered(&dest, &paths, &server.url());
    assert_eq!(written.len(), 2, "{written:?}");

    for round in 0..3 {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(dest.join(name)).unwrap();
        assert!(meta.file_type().is_file(), "round {round}");
        assert_ne!(
            meta.permissions().mode() & 0o111,
            0,
            "round {round}: lost the executable bit"
        );
        assert_eq!(std::fs::read(dest.join(name)).unwrap(), b"SECRET\n");
        let link_meta = std::fs::symlink_metadata(dest.join(link)).unwrap();
        assert!(link_meta.file_type().is_symlink(), "round {round}");
        assert_eq!(
            std::fs::read_link(dest.join(link)).unwrap(),
            Path::new("../public/a.txt")
        );
        for withheld in [sibling, tab_sibling] {
            assert!(
                !dest.join(withheld).exists(),
                "round {round}: recovering {name:?} must not materialize {withheld:?}"
            );
        }
        if round < 2 {
            // A normal git command refreshes the index stat cache; the file
            // must survive `reapply` after that, not only while the index
            // still calls it out of date.
            g(&["status", "--porcelain"], &dest);
            g(&["update-index", "--refresh"], &dest);
            g(&["sparse-checkout", "reapply"], &dest);
        }
    }
}

/// The recovery summary counts only files that actually reached the working
/// tree: a path that cannot be materialized is not reported as recovered.
#[tokio::test]
async fn materialize_recovered_counts_only_files_it_wrote() {
    if !cfg!(unix) {
        return;
    }
    let (td, url) = bare_remote(&[("public/a.txt", b"pub\n"), ("secret/real", b"SECRET\n")]);
    let dest = td.path().join("dest");
    setup_partial_clone(&dest, &url, &["/secret/**".to_string()], &[], None).unwrap();
    let missing = "secret/absent\nfile".to_string();
    let written = materialize_recovered(&dest, &[missing], "unused");
    assert!(
        written.is_empty(),
        "a file that is not in the working tree must not be counted: {written:?}"
    );
}
