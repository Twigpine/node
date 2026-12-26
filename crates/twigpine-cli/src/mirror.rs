//! `twigpine mirror` — clone a public GitHub/GitLab/any-git repo and push it to gitlawb.
//!
//! Flow:
//!   1. Parse source URL → derive repo name (or use --repo override)
//!   2. `git clone --mirror <source>` into a temp dir
//!   3. Create the repo on the Twigpine node (authenticated)
//!   4. `git push --mirror gitlawb://<did>/<name>`
//!   5. Clean up temp dir

use anyhow::{bail, Context, Result};
use clap::Args;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;

use crate::http::{read_body_capped, sanitize_node_msg, NodeClient, DENIAL_BODY_CAP};
use crate::identity::load_keypair_from_dir;

#[derive(Args)]
pub struct MirrorArgs {
    /// Source repository URL (https://github.com/owner/repo, GitLab, or any public git URL)
    pub source: String,

    /// Name to use on Twigpine (default: last path segment of source URL, .git suffix stripped)
    #[arg(long)]
    pub repo: Option<String>,

    /// Optional description for the Twigpine repo
    #[arg(long, short)]
    pub description: Option<String>,

    #[arg(
        long,
        default_value = "https://node.twigpine.com",
        env = "TWIGPINE_NODE"
    )]
    pub node: String,

    #[arg(long)]
    pub dir: Option<PathBuf>,
}

/// Argv for the mirror clone, with `--` immediately before the first positional
/// so an option-shaped `source` cannot be parsed as a git option (#374).
///
/// This is a separate function purely so the delimiter's placement can be driven
/// through real git by a test. The production call keeps `.status()` rather than
/// `.output()`: a mirror clone of a large repo streams git's progress to the
/// user's terminal, and capturing it to assert on stderr here would swallow that.
fn mirror_clone_args(source: &str) -> [&str; 6] {
    // `--origin origin` pins the remote name: a user's
    // `clone.defaultRemoteName` would otherwise name it something else, and the
    // scrub below removes `remote.origin` from a failed clone.
    ["clone", "--mirror", "--origin", "origin", "--", source]
}

pub async fn run(args: MirrorArgs) -> Result<()> {
    let source = args.source.trim_end_matches('/').to_string();

    // ── 1. Derive repo name ───────────────────────────────────────────────
    let name = match args.repo {
        Some(n) => n,
        None => extract_repo_name(&source).with_context(|| {
            format!("could not derive repo name from '{source}' — use --repo <name>")
        })?,
    };

    // Validate: same rules as `twigpine repo create`
    if !name
        .chars()
        .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
    {
        bail!("repo name '{name}' must contain only alphanumeric characters, hyphens, and underscores\nUse --repo to provide a valid name");
    }

    // ── 2. Load identity ──────────────────────────────────────────────────
    let kp = load_keypair_from_dir(args.dir.as_deref())
        .context("identity not found — run `twigpine identity new` first")?;
    let owner_did = kp.did().to_string();

    println!("Mirroring {source}");
    println!("  → Twigpine repo: {name}");
    println!();

    // ── 3. git clone --mirror into a temp dir ─────────────────────────────
    // UUID-named subdir in the system temp dir — cleaned up via Drop.
    let tmp_root = std::env::temp_dir().join(format!("gl-mirror-{}", Uuid::new_v4()));
    // Owner-only: the source may be private, and a failed push leaves it here.
    crate::secret_file::create_dir(&tmp_root).context("failed to create temp dir")?;
    let mirror_path = tmp_root.join(&name);
    // RAII guard: removes the temp dir when this binding is dropped.
    struct TmpGuard(PathBuf);
    impl Drop for TmpGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let guard = TmpGuard(tmp_root);

    println!("Cloning source (this may take a while for large repos)...");
    clone_mirror(&source, &mirror_path)?;

    // ── 4. Create the repo on Twigpine ─────────────────────────────────────
    println!("Creating repo on Twigpine node...");
    let client = NodeClient::new(&args.node, Some(kp));

    let body = serde_json::to_vec(&json!({
        "name": name,
        "description": args.description.as_deref().unwrap_or(&format!("Mirrored from {source}")),
        "is_public": true,
        "default_branch": "main",
    }))?;

    let resp = client
        .post("/api/v1/repos", &body)
        .await
        .context("failed to connect to node")?;

    let status = resp.status();
    if !status.is_success() {
        let raw = read_body_capped(resp, DENIAL_BODY_CAP).await;
        let payload: Value = serde_json::from_str(&raw.text).unwrap_or_default();
        let msg = sanitize_node_msg(payload["message"].as_str().unwrap_or("unknown error"));
        bail!("failed to create repo ({status}): {msg}");
    }

    // ── 5. git push --mirror to Twigpine ───────────────────────────────────
    let gitlawb_url = format!("gitlawb://{owner_did}/{name}");
    println!("Pushing to {gitlawb_url}...");

    let push_status = Command::new("git")
        .args(["push", "--mirror", &gitlawb_url])
        .current_dir(&mirror_path)
        .env("TWIGPINE_NODE", &args.node)
        // The helper on PATH may be a build from before the rename.
        .env("GITLAWB_NODE", &args.node)
        .status()
        .context("failed to run git push")?;

    if !push_status.success() {
        // The retry pushes from this clone, so leave it behind, but without the
        // source URL, which may hold a token. If that fails, the clone goes too.
        // Not `git remote remove`, which can delete a mirror's refs.
        let scrubbed = scrub_source_remote(&mirror_path);
        if !scrubbed {
            bail!("git push --mirror failed\nThe repo was created on Twigpine but the push did not complete.");
        }
        std::mem::forget(guard);
        bail!(
            "{}",
            push_failed_message(&mirror_path, &args.node, &gitlawb_url)
        );
    }

    // ── 6. Done ───────────────────────────────────────────────────────────
    let owner_short = owner_did.split(':').next_back().unwrap_or(&owner_did);
    println!();
    println!("✓ Mirror complete: {name}");
    println!("  Clone:  git clone {gitlawb_url}");
    // Only print View: when the node advertises a web_url — self-hosted nodes
    // without a web front-end would otherwise produce a 404 link (#370).
    if let Some(web_url) = crate::repo::fetch_node_web_url(&args.node).await {
        println!("  View:   {web_url}/{owner_short}/{name}");
    }

    Ok(())
}

/// `git clone --mirror <source> <dest>`. The destination is passed as an
/// OS-native path so a non-UTF-8 temp dir (e.g. a TMPDIR with non-UTF-8 bytes)
/// does not panic on a `to_str()` conversion.
fn clone_mirror(source: &str, dest: &std::path::Path) -> Result<()> {
    // allow-unbounded-git: twigpine is the client CLI; this clone runs in the user's
    // terminal with no server-side permit or disconnect to survive. The
    // bounded-runner rule governs node request handlers. Same spawn as before,
    // only relocated into this helper.
    let status = Command::new("git")
        .args(mirror_clone_args(source))
        .arg(dest)
        .status()
        .context("failed to run git clone — is git installed?")?;
    if !status.success() {
        bail!("git clone --mirror failed\nCheck that the source URL is accessible: {source}");
    }
    Ok(())
}

/// The message shown when the mirror push fails, naming commands that work in
/// a POSIX shell and in Windows cmd.exe (the clone path may contain spaces).
fn push_failed_message(mirror_path: &Path, node: &str, gitlawb_url: &str) -> String {
    let node_posix = posix_single_quote(node);
    format!(
        "git push --mirror failed\n\
         The repo was created on Twigpine but the push did not complete.\n\
         You can retry from a POSIX shell with:\n  \
         cd {} && TWIGPINE_NODE={node_posix} GITLAWB_NODE={node_posix} git push --mirror {gitlawb_url}\n\
         On Windows cmd.exe:\n  \
         cd /d \"{}\" && set \"TWIGPINE_NODE={node}\" && set \"GITLAWB_NODE={node}\" && git push --mirror {gitlawb_url}\n\
         The clone is kept for that; delete it when you are done.",
        posix_quote_path(mirror_path),
        mirror_path.display(),
    )
}

/// Single-quote one shell word for POSIX (an embedded `'` becomes `'\''`).
fn posix_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Quote a path for a POSIX shell command. A UTF-8 path is wrapped in single
/// quotes (with `'` written as `'\''`), so spaces, `$`, `&&` and the like stay
/// literal. A non-UTF-8 path cannot be put into a Rust `String` verbatim, so
/// it is rebuilt with `printf` octal escapes, which preserves every byte.
fn posix_quote_path(path: &Path) -> String {
    match path.to_str() {
        Some(s) => posix_single_quote(s),
        None => {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                let mut fmt = String::new();
                for &b in path.as_os_str().as_bytes() {
                    if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-') {
                        fmt.push(b as char);
                    } else {
                        fmt.push_str(&format!("\\{:03o}", b));
                    }
                }
                format!("\"$(printf '{}')\"", fmt)
            }
            #[cfg(not(unix))]
            {
                format!("\"{}\"", path.display())
            }
        }
    }
}

/// The `git config` command that scrubs a leftover mirror clone.
fn scrub_source_remote_cmd(mirror_path: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("config")
        .arg("--file")
        .arg(mirror_path.join("config"))
        .args(["--remove-section", "remote.origin"]);
    cmd
}

/// Take the source URL out of a leftover mirror clone's own config.
///
/// `--file` pins the edit to this clone: an inherited `GIT_CONFIG` would
/// otherwise make `git config` change another file and leave the URL (which may
/// hold a token) in place. Returns whether the section was removed.
fn scrub_source_remote(mirror_path: &Path) -> bool {
    scrub_source_remote_cmd(mirror_path)
        .status()
        .is_ok_and(|s| s.success())
}

/// Extract the repo name from a git URL or a local path.
/// - `https://github.com/owner/repo`     → `"repo"`
/// - `https://github.com/owner/repo.git` → `"repo"`
/// - `https://gitlab.com/group/sub/repo` → `"repo"`
/// - `C:\src\owner\repo`                 → `"repo"`
pub fn extract_repo_name(url: &str) -> Option<String> {
    // Strip scheme (https://, git://, ssh://, etc.) so we can tell whether
    // there is a real path beyond just the hostname.
    let after_scheme = if let Some(pos) = url.find("://") {
        &url[pos + 3..]
    } else {
        url
    };
    // Backslashes separate only on Windows paths: a drive letter or UNC
    // prefix on any host, or any input when this is Windows. On POSIX a
    // backslash is an ordinary character in a filename.
    let bytes = url.as_bytes();
    let windows_path = url.starts_with("\\\\")
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/'))
        || cfg!(windows);
    let separators: &[char] = if windows_path { &['/', '\\'] } else { &['/'] };
    // Must have at least one separator after the host (i.e. a real path
    // component).
    if !after_scheme.contains(separators) {
        return None;
    }
    let last = url
        .trim_end_matches(separators)
        .split(separators)
        .next_back()?;
    if last.is_empty() {
        return None;
    }
    let name = last.trim_end_matches(".git");
    if name.is_empty() {
        return None;
    }
    Some(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #374: `twigpine mirror` interpolates the user-supplied source into a
    /// `git clone --mirror` argv. `--` must sit immediately before the first
    /// positional so an option-shaped source is read as a repository.
    ///
    /// This drives the production argv through real git rather than asserting on
    /// the array's contents, so it fails on a delimiter that is missing *or*
    /// misplaced. It cannot go through `run()`: that loads an identity keypair and
    /// contacts a node before reaching the clone, and its bail message interpolates
    /// `{source}` unconditionally, so an assertion there would pass with `--` gone.
    ///
    /// Asserting on git's single-quoted `repository '<value>'` is what makes this
    /// red without the delimiter — undelimited, git consumes the value as an option
    /// and names the destination as the repository instead.
    #[test]
    fn mirror_clone_never_parses_the_source_as_a_git_option() {
        let td = tempfile::TempDir::new().unwrap();
        let dest = td.path().join("mirror.git");
        let injected = "--upload-pack=false";

        let out = Command::new("git")
            .env("LC_ALL", "C")
            .args(mirror_clone_args(injected))
            .arg(&dest)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);

        assert!(
            !out.status.success(),
            "an option-shaped source is not a repository and must fail the clone"
        );
        assert!(
            stderr.contains(&format!("repository '{injected}'")),
            "git must name the source as the repository, not consume it as an option: {stderr}"
        );
    }

    #[test]
    fn test_extract_github_url() {
        assert_eq!(
            extract_repo_name("https://github.com/torvalds/linux"),
            Some("linux".into())
        );
    }

    /// The scrub removes `remote.origin` from a failed clone, so the clone must
    /// name its remote `origin` even when the user's git config says otherwise.
    #[test]
    fn mirror_clone_names_the_remote_origin_despite_clone_default_remote_name() {
        let td = tempfile::TempDir::new().unwrap();
        let src = td.path().join("src");
        assert!(Command::new("git")
            .args(["init", "-q"])
            .arg(&src)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .arg("-C")
            .arg(&src)
            .args([
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "one",
            ])
            .status()
            .unwrap()
            .success());

        let cfg = td.path().join("gitconfig");
        std::fs::write(&cfg, "[clone]\n\tdefaultRemoteName = upstream\n").unwrap();
        let dest = td.path().join("mirror.git");
        let out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", &cfg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(mirror_clone_args(src.to_str().unwrap()))
            .arg(&dest)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git clone failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let remotes = Command::new("git")
            .arg("-C")
            .arg(&dest)
            .args(["remote"])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&remotes.stdout).trim(), "origin");
    }

    #[test]
    fn test_extract_github_url_git_suffix() {
        assert_eq!(
            extract_repo_name("https://github.com/torvalds/linux.git"),
            Some("linux".into())
        );
    }

    /// A local source is a native path, so on Windows it is all backslashes and
    /// a drive prefix; it still names the repo.
    #[test]
    fn test_extract_windows_path() {
        assert_eq!(
            extract_repo_name(r"C:\Users\runner\AppData\Local\Temp\source"),
            Some("source".into())
        );
        assert_eq!(
            extract_repo_name(r"C:\Users\runner\source\"),
            Some("source".into())
        );
        assert_eq!(
            extract_repo_name(r"\\server\share\source.git"),
            Some("source".into())
        );
    }

    /// On POSIX a backslash is an ordinary filename character: `/srv/team\repo`
    /// names a repo literally called `team\repo`, and `team\repo` has no path
    /// separator at all.
    #[cfg(unix)]
    #[test]
    fn test_extract_posix_path_keeps_backslash() {
        assert_eq!(
            extract_repo_name(r"/srv/team\repo.git"),
            Some(r"team\repo".into())
        );
        assert_eq!(extract_repo_name(r"team\repo.git"), None);
    }

    #[test]
    fn test_extract_gitlab_url() {
        assert_eq!(
            extract_repo_name("https://gitlab.com/inkscape/inkscape"),
            Some("inkscape".into())
        );
    }

    #[test]
    fn test_extract_nested_gitlab_url() {
        assert_eq!(
            extract_repo_name("https://gitlab.com/group/subgroup/repo"),
            Some("repo".into())
        );
    }

    #[test]
    fn test_extract_trailing_slash() {
        assert_eq!(
            extract_repo_name("https://github.com/owner/myrepo/"),
            Some("myrepo".into())
        );
    }

    #[test]
    fn test_extract_no_path_returns_none() {
        assert_eq!(extract_repo_name("https://github.com"), None);
    }

    #[test]
    fn test_extract_dot_git_only_returns_none() {
        // edge case: URL ending in just ".git" with no name
        assert_eq!(extract_repo_name("https://example.com/.git"), None);
    }

    // #417: a non-UTF-8 destination path must reach git as an OS-native arg, not
    // panic on a `to_str()` conversion.
    #[cfg(unix)]
    #[test]
    fn test_clone_mirror_non_utf8_dest() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let src = tmp.path().join("src.git");
        let st = Command::new("git")
            .args(["init", "--bare"])
            .arg(&src)
            .status()
            .unwrap();
        assert!(st.success());

        let dest = tmp.path().join(OsStr::from_bytes(b"mirror-\xffdest"));
        clone_mirror(src.to_str().unwrap(), &dest).unwrap();
        assert!(dest.join("HEAD").exists());
    }

    // #417 end-to-end: the real trigger is `std::env::temp_dir()` itself
    // returning a non-UTF-8 path (a TMPDIR with non-UTF-8 bytes), because the
    // mirror dest is built from it. Env is process-global, so this test
    // re-execs the test binary in a child with a non-UTF-8 TMPDIR rather than
    // mutating this process's env.
    #[cfg(unix)]
    #[test]
    fn test_clone_mirror_under_non_utf8_tmpdir() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        if std::env::var_os("GL_MIRROR_NONUTF8_TMPDIR").is_none() {
            // Parent: a source repo under a normal path, a TMPDIR whose name
            // is not UTF-8, and a child run of this same test under that env.
            let parent = tempfile::TempDir::new().unwrap();
            let src = parent.path().join("src.git");
            let st = Command::new("git")
                .args(["init", "--bare"])
                .arg(&src)
                .status()
                .unwrap();
            assert!(st.success());
            let bad_tmp = parent.path().join(OsStr::from_bytes(b"tmp-\xff"));
            std::fs::create_dir_all(&bad_tmp).unwrap();

            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "mirror::tests::test_clone_mirror_under_non_utf8_tmpdir",
                    "--exact",
                ])
                .env("GL_MIRROR_NONUTF8_TMPDIR", "1")
                .env("GL_MIRROR_SRC", &src)
                .env("TMPDIR", &bad_tmp)
                .status()
                .unwrap();
            assert!(status.success(), "child failed under non-UTF-8 TMPDIR");
            return;
        }

        // Child: the same path shape run() computes — temp_dir() joined with
        // the mirror dest. It must be non-UTF-8 or the test proves nothing.
        let src = std::env::var("GL_MIRROR_SRC").unwrap();
        let tmp_root = std::env::temp_dir().join("gl-mirror-child");
        let dest = tmp_root.join("repo");
        assert!(
            dest.to_str().is_none(),
            "fixture broken: dest under a non-UTF-8 TMPDIR must be non-UTF-8"
        );
        clone_mirror(&src, &dest).unwrap();
        assert!(dest.join("HEAD").exists());
    }

    #[tokio::test]
    async fn test_create_repo_conflict_error() {
        let mut server = mockito::Server::new_async().await;
        let dir = tempfile::TempDir::new().unwrap();
        let kp = twigpine_core::identity::Keypair::generate();
        std::fs::write(
            dir.path().join("identity.pem"),
            kp.to_pem().unwrap().as_bytes(),
        )
        .unwrap();

        let _m = server
            .mock("POST", "/api/v1/repos")
            .with_status(409)
            .with_header("content-type", "application/json")
            .with_body(r#"{"message":"repo already exists"}"#)
            .create_async()
            .await;

        // The git subprocess argv is pinned separately by
        // `mirror_clone_never_parses_the_source_as_a_git_option`; this covers the
        // API error path by calling the create step directly via NodeClient.
        let kp2 = twigpine_core::identity::Keypair::generate();
        let client = NodeClient::new(server.url(), Some(kp2));
        let body =
            serde_json::to_vec(&json!({"name":"myrepo","is_public":true,"default_branch":"main"}))
                .unwrap();
        let resp = client.post("/api/v1/repos", &body).await.unwrap();
        assert_eq!(resp.status(), 409);
        let payload: Value = resp.json().await.unwrap();
        assert_eq!(payload["message"].as_str(), Some("repo already exists"));
    }

    #[tokio::test]
    async fn test_create_repo_success_response() {
        let mut server = mockito::Server::new_async().await;

        let _m = server
            .mock("POST", "/api/v1/repos")
            .with_status(201)
            .with_header("content-type", "application/json")
            .with_body(r#"{"id":"abc","name":"myrepo","clone_url":"http://node/z/myrepo.git","star_count":0}"#)
            .create_async()
            .await;

        let kp = twigpine_core::identity::Keypair::generate();
        let client = NodeClient::new(server.url(), Some(kp));
        let body =
            serde_json::to_vec(&json!({"name":"myrepo","is_public":true,"default_branch":"main"}))
                .unwrap();
        let resp = client.post("/api/v1/repos", &body).await.unwrap();
        assert!(resp.status().is_success());
        let payload: Value = resp.json().await.unwrap();
        assert_eq!(payload["name"].as_str(), Some("myrepo"));
    }

    #[test]
    fn test_scrub_source_remote_ignores_inherited_git_config() {
        let td = tempfile::TempDir::new().unwrap();
        let clone = td.path().join("mirror.git");
        assert!(Command::new("git")
            .args(["init", "-q", "--bare"])
            .arg(&clone)
            .status()
            .unwrap()
            .success());
        let source = "https://user:secret@example.com/owner/repo.git";
        assert!(Command::new("git")
            .arg("-C")
            .arg(&clone)
            .args(["remote", "add", "origin", source])
            .status()
            .unwrap()
            .success());

        let inherited = td.path().join("inherited.cfg");
        std::fs::write(&inherited, "[remote \"origin\"]\n\turl = keep-me\n").unwrap();
        let status = scrub_source_remote_cmd(&clone)
            .env("GIT_CONFIG", &inherited)
            .status()
            .unwrap();
        assert!(status.success());

        let clone_cfg = std::fs::read_to_string(clone.join("config")).unwrap();
        assert!(
            !clone_cfg.contains("secret"),
            "source URL left in {clone_cfg}"
        );
        assert!(
            std::fs::read_to_string(&inherited)
                .unwrap()
                .contains("keep-me"),
            "an inherited GIT_CONFIG must not be edited"
        );
    }

    #[test]
    fn test_push_failed_message_names_both_shells() {
        let msg = push_failed_message(
            Path::new(r"C:\Users\John Doe\mirror"),
            "https://node.example",
            "gitlawb://did:key:z/owner/repo",
        );
        assert!(msg.contains(
            r#"cd 'C:\Users\John Doe\mirror' && TWIGPINE_NODE='https://node.example' GITLAWB_NODE='https://node.example' git push --mirror gitlawb://did:key:z/owner/repo"#
        ));
        assert!(msg.contains(
            r#"cd /d "C:\Users\John Doe\mirror" && set "TWIGPINE_NODE=https://node.example" && set "GITLAWB_NODE=https://node.example" && git push --mirror gitlawb://did:key:z/owner/repo"#
        ));
    }

    /// A POSIX path with a quote and a `&&` stays one shell word, and a
    /// non-UTF-8 path is printed byte-for-byte rather than lossily.
    #[cfg(unix)]
    #[test]
    fn test_push_failed_message_quotes_paths_for_posix() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let weird = Path::new("/tmp/it's && here/mirror");
        let msg = push_failed_message(
            weird,
            "https://node.example/$tenant's",
            "gitlawb://did:key:z/owner/repo",
        );
        assert!(
            msg.contains(r#"cd '/tmp/it'\''s && here/mirror' && TWIGPINE_NODE="#),
            "{msg}"
        );
        assert!(
            msg.contains(
                r#"TWIGPINE_NODE='https://node.example/$tenant'\''s' GITLAWB_NODE='https://node.example/$tenant'\''s'"#
            ),
            "{msg}"
        );

        let td = tempfile::TempDir::new().unwrap();
        let dest = td
            .path()
            .join(OsStr::from_bytes(b"tmp-\xff"))
            .join("source");
        std::fs::create_dir_all(&dest).unwrap();
        let msg = push_failed_message(
            &dest,
            "https://node.example",
            "gitlawb://did:key:z/owner/repo",
        );
        let posix_line = msg
            .lines()
            .find(|l| l.trim().starts_with("cd ") && l.contains("TWIGPINE_NODE="))
            .unwrap_or_else(|| panic!("no POSIX retry command in:\n{msg}"));
        assert!(
            !posix_line.contains('\u{fffd}'),
            "POSIX path was lossily converted:\n{msg}"
        );
        let cd = posix_line
            .trim()
            .strip_prefix("cd ")
            .and_then(|rest| {
                rest.strip_suffix(
                    " && TWIGPINE_NODE='https://node.example' GITLAWB_NODE='https://node.example' \
                     git push --mirror gitlawb://did:key:z/owner/repo",
                )
            })
            .unwrap_or_else(|| panic!("no POSIX retry command in:\n{msg}"));
        let out = Command::new("sh")
            .arg("-c")
            .arg(format!("cd {cd} && printf %s \"$PWD\""))
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}\n{cd}");
        assert_eq!(out.stdout, dest.as_os_str().as_bytes());
    }
}
