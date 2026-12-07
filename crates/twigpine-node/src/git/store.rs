use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::Command;
/// Ref namespaces clients must never see: `refs/gitlawb/requests/*` is
/// internal bookkeeping, and `refs/gitlawb/releases/*` pins published model
/// releases so gc never prunes them. One shared list keeps the
/// repo-config writers in lockstep.
pub(crate) const HIDDEN_REFS: &[(&str, &str)] = &[
    ("uploadpack.hideRefs", "refs/gitlawb/requests/"),
    ("transfer.hideRefs", "refs/gitlawb/requests/"),
    ("uploadpack.hideRefs", "refs/gitlawb/releases/"),
    ("transfer.hideRefs", "refs/gitlawb/releases/"),
];

/// Initialize a new bare git repository with SHA-1 object format (default).
///
/// SHA-1 is used for maximum compatibility with standard git clients.
///
/// P1 (reviewer-2 round 4): `git config core.logAllRefUpdates true`
/// logs only `refs/heads/` and `refs/remotes/` — tag pushes
/// (`refs/tags/v1`) produce no reflog, and the reconcile gate at
/// `durable_outbox::reconcile_prepared_from_disk` requires a
/// reflog-entry proof to promote a row. Setting it to `always`
/// makes git log every ref update regardless of namespace, which is
/// what the recovery gate assumes.
pub fn init_bare(path: &Path) -> Result<()> {
    if path.exists() {
        bail!("repository already exists at {}", path.display());
    }
    std::fs::create_dir_all(path)?;

    let output = Command::new("git")
        .args(["init", "--bare", "--object-format=sha1"])
        .arg(path)
        .output()
        .context("failed to run git init")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("git init failed: {stderr}");
    }

    // Write a default HEAD pointing to main
    std::fs::write(path.join("HEAD"), "ref: refs/heads/main\n")?;

    // #26 Split PR 1: turn reflogs ON for this bare repo. `core.logAllRefUpdates`
    // defaults to FALSE for bare repositories, so without this a bare repo keeps no
    // record of what a ref did — only what it currently points at.
    //
    // The durable post-receive outbox's startup reconcile needs exactly that record.
    // Its job is to decide whether a `prepared` transition (old -> new) actually
    // LANDED after a crash, and the current SHA alone cannot answer that: a row
    // claiming B -> A also "matches" a ref that was already sitting at A for some
    // unrelated reason, and promoting it would write a push event, a certificate,
    // and an anchor for a transition that never happened. The reflog is git's own
    // per-ref landing record — one line per update carrying `<old> <new>` plus the
    // time it happened — so [`ref_reflog_entries`] can prove the ref moved the way
    // the row claims, and prove it moved AFTER the row was written.
    //
    // P1 (reviewer-2 round 4): the value MUST be `always`, not `true`.
    // Under `true`, git logs only `refs/heads/` and `refs/remotes/` —
    // tag pushes (`refs/tags/v1`) produce no reflog, and the
    // reconcile gate can never promote a `refs/tags/*` row. The
    // value `always` makes git log every ref update regardless of
    // namespace, which is what the recovery gate assumes. I
    // confirmed by execution in a bare repo: with `true`, an
    // `update-ref refs/tags/v1 <sha>` produced no `logs/refs/tags/`
    // entry; with `always` it did.
    //
    // Failure is non-fatal on purpose: a repo without reflogs still serves every
    // git operation, it only loses AUTOMATIC crash recovery for its outbox rows
    // (the reconcile leaves those rows `prepared` for human-attended recovery
    // rather than promoting something it cannot prove).
    // allow-unbounded-git: repo-creation-time local `git config`; the repo does
    // not serve pushes yet, so no admission permit or lease is held.
    let config = Command::new("git")
        .args(["config", "core.logAllRefUpdates", "always"])
        .current_dir(path)
        .output();
    match config {
        Ok(out) if !out.status.success() => {
            tracing::warn!(
                path = %path.display(),
                stderr = %String::from_utf8_lossy(&out.stderr),
                "failed to enable core.logAllRefUpdates=always; durable-outbox reconcile \
                 will not be able to prove ref landings for this repo (tag pushes will \
                 never auto-recover)"
            );
        }
        Err(e) => {
            tracing::warn!(
                path = %path.display(),
                err = %e,
                "failed to run git config core.logAllRefUpdates=always; durable-outbox \
                 reconcile will not be able to prove ref landings for this repo"
            );
        }
        Ok(_) => {}
    }

    // Hide the internal marker namespaces from clone/fetch
    // advertisement: `refs/gitlawb/requests/*` would leak per-push
    // metadata to every client and grow advertisement cost with push
    // count.
    for &(key, value) in HIDDEN_REFS {
        // allow-unbounded-git: same init-time local `git config` as above.
        let out = Command::new("git")
            .args(["config", "--add", key, value])
            .current_dir(path)
            .output();
        if let Ok(o) = out {
            if !o.status.success() {
                tracing::warn!(
                    path = %path.display(),
                    key = %key,
                    stderr = %String::from_utf8_lossy(&o.stderr),
                    "failed to hide internal marker namespace"
                );
            }
        }
    }

    tracing::info!("initialized bare repo at {}", path.display());
    Ok(())
}

/// Ensure an existing repo hides the internal marker namespace.
/// Idempotent; used at push time for repos predating the `init_bare`
/// hideRefs config so advertisement cannot diverge by repo age.
#[allow(dead_code)]
pub fn ensure_marker_hidden(repo_path: &Path) {
    let _ = ensure_marker_hidden_checked(repo_path);
}

pub fn ensure_marker_hidden_checked(repo_path: &Path) -> Result<()> {
    for &(key, value) in HIDDEN_REFS {
        // allow-unbounded-git: reached only through the #[allow(dead_code)]
        // ensure_marker_hidden wrapper; the push path runs this config through
        // verify_recovery_prereqs_bounded's timeout runner.
        let current = Command::new("git")
            .args(["config", "--get-all", key])
            .current_dir(repo_path)
            .output()
            .context("git config --get-all hideRefs failed")?;
        let already = String::from_utf8_lossy(&current.stdout)
            .lines()
            .any(|l| l.trim() == value);
        if !already {
            // allow-unbounded-git: same dead-code-only sync form as above.
            let out = Command::new("git")
                .args(["config", "--add", key, value])
                .current_dir(repo_path)
                .output()
                .context("git config --add hideRefs failed")?;
            if !out.status.success() {
                anyhow::bail!(
                    "git config --add {key} failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }
    Ok(())
}

/// Bounded variant of [`verify_recovery_prereqs`] for the push path: the
/// same `core.logAllRefUpdates=always` plus hideRefs enablement, but
/// through the configured git binary with a timeout so a hung config
/// call cannot pin admission permits, the lease, and the repo write
/// lock. Failures are surfaced; the caller treats them as
/// warn-and-proceed (reconcile quarantines on a missing marker).
pub async fn verify_recovery_prereqs_bounded(
    git_bin: &str,
    repo_path: &Path,
    deadline: std::time::Instant,
) -> Result<()> {
    use tokio::process::Command as AsyncCommand;
    async fn run_git(
        git_bin: &str,
        repo_path: &Path,
        args: &[&str],
        deadline: std::time::Instant,
    ) -> Result<std::process::Output> {
        // Recompute per child: several `git config` calls run in sequence
        // and one shared deadline must cover them all, not the same
        // duration spent once per child. `hold_bounded` returns None on an
        // expired deadline so the child is never spawned.
        let Some(bound) = super::repo_store::hold_bounded(deadline, std::time::Duration::MAX)
        else {
            anyhow::bail!("git {} timed out", args.join(" "));
        };
        let fut = async {
            // allow-unbounded-git: bounded by the tokio::time::timeout wrapping
            // this future in verify_recovery_prereqs_bounded, plus kill_on_drop.
            let mut cmd = AsyncCommand::new(git_bin);
            cmd.kill_on_drop(true);
            cmd.args(args).current_dir(repo_path).output().await
        };
        tokio::time::timeout(bound, fut)
            .await
            .map_err(|_| anyhow::anyhow!("git {} timed out", args.join(" ")))?
            .map_err(|e| anyhow::anyhow!("git {} spawn failed: {e:#}", args.join(" ")))
    }
    let get = run_git(
        git_bin,
        repo_path,
        &["config", "--get", "core.logAllRefUpdates"],
        deadline,
    )
    .await?;
    let cur = String::from_utf8_lossy(&get.stdout).trim().to_string();
    if cur != "always" {
        let out = run_git(
            git_bin,
            repo_path,
            &["config", "core.logAllRefUpdates", "always"],
            deadline,
        )
        .await?;
        if !out.status.success() {
            anyhow::bail!(
                "enabling core.logAllRefUpdates=always failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    for &(key, value) in HIDDEN_REFS {
        let current = run_git(git_bin, repo_path, &["config", "--get-all", key], deadline).await?;
        let already = String::from_utf8_lossy(&current.stdout)
            .lines()
            .any(|l| l.trim() == value);
        if !already {
            let out = run_git(
                git_bin,
                repo_path,
                &["config", "--add", key, value],
                deadline,
            )
            .await?;
            if !out.status.success() {
                anyhow::bail!(
                    "git config --add {key} failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }
    Ok(())
}

/// Verify recovery prerequisites before the first durable intent or
/// marker relies on them: `core.logAllRefUpdates=always` plus both
/// hideRefs. Idempotently enables missing config; failures are
/// surfaced so the handler refuses the push rather than discovering
/// the gap only after an interrupted push.
///
/// Kept for tests/harnesses; the push path uses
/// [`verify_recovery_prereqs_bounded`] so a hung config call cannot pin
/// admission permits, the lease, and the write lock.
#[allow(dead_code)]
pub fn verify_recovery_prereqs(repo_path: &Path) -> Result<()> {
    // allow-unbounded-git: #[allow(dead_code)] harness form; production
    // callers use verify_recovery_prereqs_bounded's timeout runner.
    let get = Command::new("git")
        .args(["config", "--get", "core.logAllRefUpdates"])
        .current_dir(repo_path)
        .output()
        .context("git config --get logAllRefUpdates failed")?;
    let cur = String::from_utf8_lossy(&get.stdout).trim().to_string();
    if cur != "always" {
        // allow-unbounded-git: same dead-code harness form as above.
        let out = Command::new("git")
            .args(["config", "core.logAllRefUpdates", "always"])
            .current_dir(repo_path)
            .output()
            .context("git config logAllRefUpdates failed")?;
        if !out.status.success() {
            anyhow::bail!(
                "enabling core.logAllRefUpdates=always failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    ensure_marker_hidden_checked(repo_path)
}

/// Bounded marker write through the configured git binary with timeout.
/// Used on the live path (which holds the write lease); failures are
/// returned so the handler can refuse rather than create unprotected
/// metadata.
pub async fn write_marker_bounded(
    git_bin: &str,
    repo_path: &Path,
    request_id: &str,
    marker_value: &str,
    timeout: std::time::Duration,
) -> Result<()> {
    use tokio::process::Command as AsyncCommand;
    let ref_name = format!("refs/gitlawb/requests/{request_id}");
    // `kill_on_drop(true)` makes the timeout real: dropping the output
    // future kills the child instead of leaving it hung to later mutate
    // the marker. `update-ref` forks no helpers (unlike receive-pack's
    // pack-objects tree), so child kill suffices without process-group
    // plumbing.
    let fut = async {
        // allow-unbounded-git: bounded by write_marker_bounded's
        // tokio::time::timeout around this future, plus kill_on_drop.
        let mut cmd = AsyncCommand::new(git_bin);
        cmd.kill_on_drop(true);
        cmd.args(["update-ref", &ref_name, marker_value, "--no-deref"])
            .current_dir(repo_path)
            .output()
            .await
            .context("marker update-ref spawn failed")
    };
    let out = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow::anyhow!("marker update-ref timed out"))??;
    if !out.status.success() {
        anyhow::bail!(
            "marker update-ref failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

/// Bounded idempotent marker deletion; returns Ok(true) when the ref is
/// gone, Ok(false) on failure (caller retains tombstone and retries).
pub async fn delete_marker_bounded(
    git_bin: &str,
    repo_path: &Path,
    request_id: &str,
    timeout: std::time::Duration,
) -> Result<bool> {
    use tokio::process::Command as AsyncCommand;
    let ref_name = format!("refs/gitlawb/requests/{request_id}");
    // allow-unbounded-git: bounded by delete_marker_bounded's
    // tokio::time::timeout around the future below, plus kill_on_drop.
    let mut cmd = AsyncCommand::new(git_bin);
    cmd.kill_on_drop(true);
    let fut = cmd
        .args(["update-ref", "-d", &ref_name, "--no-deref"])
        .current_dir(repo_path)
        .output();
    let out = match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(e).context("marker delete spawn failed"),
        Err(_) => return Ok(false),
    };
    Ok(out.status.success())
}

/// Run one git child through the configured binary with a timeout, killing
/// it on expiry. Shared by the bounded reconcile/marker readers below so a
/// hung git child cannot pin startup (which awaits reconcile before
/// serving) or a live push's admission permits, lease, and write lock.
/// `kill_on_drop(true)` makes the timeout real for these plumbing commands
/// (no helper processes to reparent, unlike receive-pack's pack-objects).
pub(crate) async fn run_git_bounded(
    git_bin: &str,
    repo_path: &Path,
    args: &[&str],
    stdin_bytes: &[u8],
    timeout: std::time::Duration,
    label: &str,
) -> Result<std::process::Output> {
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command as AsyncCommand;
    let fut = async {
        // allow-unbounded-git: bounded by run_git_bounded's
        // tokio::time::timeout around this future, plus kill_on_drop.
        let mut cmd = AsyncCommand::new(git_bin);
        cmd.kill_on_drop(true);
        cmd.args(args).current_dir(repo_path);
        // `wait_with_output` below does NOT capture stdio by itself (unlike
        // `output()`, which pipes everything): without explicit pipes the
        // child inherits our streams and the returned stdout/stderr are
        // always empty even on success — a silent empty-reading bug.
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());
        if !stdin_bytes.is_empty() {
            cmd.stdin(std::process::Stdio::piped());
        } else {
            cmd.stdin(std::process::Stdio::null());
        }
        let mut child = cmd.spawn().context(format!("{label} spawn failed"))?;
        if !stdin_bytes.is_empty() {
            child
                .stdin
                .as_mut()
                .context(format!("{label} stdin pipe"))?
                .write_all(stdin_bytes)
                .await
                .context(format!("{label} stdin write"))?;
        }
        child
            .wait_with_output()
            .await
            .context(format!("{label} wait"))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow::anyhow!("{label} timed out"))?
}

#[derive(Debug)]
pub(crate) struct OutputTooLarge {
    pub limit: usize,
}

impl std::fmt::Display for OutputTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "git output exceeded {} bytes", self.limit)
    }
}

impl std::error::Error for OutputTooLarge {}

#[derive(Debug)]
pub(crate) struct DiffNameFieldTooLarge {
    pub limit: usize,
}

impl std::fmt::Display for DiffNameFieldTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "git diff name field exceeded {} bytes", self.limit)
    }
}

impl std::error::Error for DiffNameFieldTooLarge {}

#[derive(Debug)]
pub(crate) struct DiffNameScanMalformed(pub &'static str);

impl std::fmt::Display for DiffNameScanMalformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "malformed git diff name output: {}", self.0)
    }
}

impl std::error::Error for DiffNameScanMalformed {}

/// [`run_git_bounded`] plus a hard cap on captured stdout: reads the pipe
/// incrementally and kills the child the moment output exceeds
/// `max_stdout`, so a huge blob never lands fully in memory. Other callers
/// keep the uncapped helper above.
pub(crate) async fn run_git_bounded_capped(
    git_bin: &str,
    repo_path: &Path,
    args: &[&str],
    stdin_bytes: &[u8],
    timeout: std::time::Duration,
    label: &str,
    max_stdout: usize,
) -> Result<std::process::Output> {
    use tokio::io::AsyncReadExt;
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command as AsyncCommand;
    let fut = async {
        // allow-unbounded-git: bounded by the tokio::time::timeout wrapping
        // this future, plus kill_on_drop.
        let mut cmd = AsyncCommand::new(git_bin);
        cmd.kill_on_drop(true);
        cmd.args(args).current_dir(repo_path);
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());
        if !stdin_bytes.is_empty() {
            cmd.stdin(std::process::Stdio::piped());
        } else {
            cmd.stdin(std::process::Stdio::null());
        }
        let mut child = cmd.spawn().context(format!("{label} spawn failed"))?;
        if !stdin_bytes.is_empty() {
            child
                .stdin
                .as_mut()
                .context(format!("{label} stdin pipe"))?
                .write_all(stdin_bytes)
                .await
                .context(format!("{label} stdin write"))?;
        }
        let mut stderr = child.stderr.take();
        let err_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(mut e) = stderr.take() {
                let _ = e.read_to_end(&mut buf).await;
            }
            buf
        });
        let mut stdout = Vec::new();
        let mut oversized = false;
        if let Some(mut pipe) = child.stdout.take() {
            let mut chunk = [0u8; 16 * 1024];
            loop {
                match pipe.read(&mut chunk).await {
                    Ok(0) => break,
                    Err(e) => {
                        return Err(anyhow::Error::new(e).context(format!("{label} stdout read")));
                    }
                    Ok(n) => {
                        if stdout.len() + n > max_stdout {
                            oversized = true;
                            break;
                        }
                        stdout.extend_from_slice(&chunk[..n]);
                    }
                }
            }
        }
        if oversized {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = err_task.await;
            return Err(anyhow::Error::new(OutputTooLarge { limit: max_stdout }));
        }
        let stderr = err_task.await.unwrap_or_default();
        let status = child.wait().await.context(format!("{label} wait"))?;
        Ok(std::process::Output {
            status,
            stdout,
            stderr,
        })
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow::anyhow!("{label} timed out"))?
}

/// Digest of a blob streamed out of `git cat-file blob`.
pub(crate) struct BlobDigest {
    pub sha256_hex: String,
    pub size: u64,
    pub head: Vec<u8>,
}

/// Streams a git blob through SHA-256, keeping only the first `head_len`
/// bytes, so a blob of any size is verified without being held whole.
/// `None` only when `ls-tree` proves the path absent from a valid commit;
/// every other failure (including a cat-file exit 128) is an `Err`.
pub(crate) async fn run_git_blob_digest(
    git_bin: &str,
    repo_path: &Path,
    spec: &str,
    timeout: std::time::Duration,
    head_len: usize,
) -> Result<Option<BlobDigest>> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncReadExt;
    use tokio::process::Command as AsyncCommand;
    let fut = async {
        // Membership probe first: exit 128 from cat-file also covers
        // invalid git config and other failures, so absence must be proven
        // by an empty ls-tree, not inferred from the cat-file exit code.
        // A failed probe is an Err so the verifier's retry applies.
        let (rev, path) = spec
            .split_once(':')
            .context("blob spec must be <rev>:<path>")?;
        let tree = run_git_bounded(
            git_bin,
            repo_path,
            &["ls-tree", "-z", rev, "--", path],
            b"",
            timeout,
            "git ls-tree",
        )
        .await?;
        if !tree.status.success() {
            bail!(
                "git ls-tree {rev} -- {path} failed: {}",
                String::from_utf8_lossy(&tree.stderr)
                    .chars()
                    .take(256)
                    .collect::<String>()
            );
        }
        if tree.stdout.is_empty() {
            return Ok(None);
        }
        // allow-unbounded-git: bounded by the tokio::time::timeout wrapping
        // this future, plus kill_on_drop.
        let mut cmd = AsyncCommand::new(git_bin);
        cmd.kill_on_drop(true);
        cmd.args(["cat-file", "blob", spec]).current_dir(repo_path);
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());
        cmd.stdin(std::process::Stdio::null());
        let mut child = cmd.spawn().context("git cat-file spawn failed")?;
        let mut stderr = child.stderr.take();
        let err_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(mut e) = stderr.take() {
                let _ = e.read_to_end(&mut buf).await;
            }
            buf
        });
        let mut hasher = Sha256::new();
        let mut size = 0u64;
        let mut head = Vec::new();
        if let Some(mut pipe) = child.stdout.take() {
            let mut chunk = [0u8; 64 * 1024];
            loop {
                match pipe.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        hasher.update(&chunk[..n]);
                        size += n as u64;
                        if head.len() < head_len {
                            let take = (head_len - head.len()).min(n);
                            head.extend_from_slice(&chunk[..take]);
                        }
                    }
                    Err(e) => return Err(anyhow::Error::new(e).context("git cat-file read")),
                }
            }
        }
        let stderr = err_task.await.unwrap_or_default();
        let status = child.wait().await.context("git cat-file wait")?;
        if status.success() {
            return Ok(Some(BlobDigest {
                sha256_hex: hex::encode(hasher.finalize()),
                size,
                head,
            }));
        }
        // ls-tree already confirmed the blob exists in the commit, so any
        // cat-file failure (including 128) is an error, not absence.
        bail!(
            "git cat-file blob {spec} failed: {}",
            String::from_utf8_lossy(&stderr)
                .chars()
                .take(256)
                .collect::<String>()
        )
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow::anyhow!("git cat-file timed out"))?
}

/// Bounded [`list_refs`]: same listing through the configured git binary
/// with a timeout. Used by startup reconcile, which awaits recovery before
/// serving — an unbounded `for-each-ref` would hold startup forever past
/// the logged nonfatal error arm.
pub async fn list_refs_bounded(
    git_bin: &str,
    repo_path: &Path,
    timeout: std::time::Duration,
) -> Result<Vec<(String, String)>> {
    let output = run_git_bounded(
        git_bin,
        repo_path,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
        b"",
        timeout,
        "git for-each-ref",
    )
    .await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("git for-each-ref failed: {stderr}");
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(stdout
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(2, ' ');
            let refname = parts.next()?.to_string();
            let hash = parts.next()?.to_string();
            Some((refname, hash))
        })
        .collect())
}

/// Bounded [`read_ref`]: `rev-parse --verify --quiet` splits the three
/// outcomes the reconcile gate needs — exit 0 plus the OID on stdout for a
/// present ref, exit 1 for a proven-absent ref, and every other failure
/// (128 on fatal errors, signal, I/O, timeout) as `Err` so an infra fault
/// can never impersonate "the ref does not exist". `--quiet` suppresses
/// only the missing-ref error message; the OID still prints on success.
pub async fn read_ref_bounded(
    git_bin: &str,
    repo_path: &Path,
    ref_name: &str,
    timeout: std::time::Duration,
) -> Result<Option<String>> {
    let output = run_git_bounded(
        git_bin,
        repo_path,
        &["rev-parse", "--verify", "--quiet", ref_name],
        b"",
        timeout,
        "git rev-parse",
    )
    .await?;
    if !output.status.success() {
        // Exit 1 is a proven-absent ref; every other failure is UNPROVEN —
        // surfacing it as Err is what keeps an infra fault from
        // impersonating "the ref does not exist" to the caller.
        return match output.status.code() {
            Some(1) => Ok(None),
            _ => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                anyhow::bail!(
                    "git rev-parse --verify {ref_name} failed: {}",
                    stderr.chars().take(256).collect::<String>()
                )
            }
        };
    }
    let sha = String::from_utf8(output.stdout)
        .context("git rev-parse output is not utf-8")?
        .trim()
        .to_string();
    if sha.is_empty() {
        return Ok(None);
    }
    Ok(Some(sha))
}

/// Bounded [`marker_value_for`]: same blob-minting computation through the
/// configured binary with a timeout. Used on the live path (bounded like
/// the adjacent prereq check and marker write) and by startup reconcile.
pub async fn marker_value_for_bounded(
    git_bin: &str,
    repo_path: &Path,
    request_bytes_hash: &[u8],
    timeout: std::time::Duration,
) -> Result<String> {
    let mut content = Vec::with_capacity(20);
    let n = 20.min(request_bytes_hash.len());
    content.extend_from_slice(&request_bytes_hash[..n]);
    let output = run_git_bounded(
        git_bin,
        repo_path,
        &["hash-object", "-w", "--stdin"],
        &content,
        timeout,
        "git hash-object",
    )
    .await?;
    if !output.status.success() {
        anyhow::bail!(
            "git hash-object failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8(output.stdout)
        .context("git hash-object output not utf-8")?
        .trim()
        .to_string())
}

/// One parsed reflog entry: the `<old> <new>` pair a single ref update recorded,
/// plus the unix timestamp git stamped it with.
///
/// This is the unit of PER-REF LANDING PROOF the durable-outbox reconcile runs on.
/// A row that claims `old -> new` is only promoted when the ref's reflog carries an
/// entry with the same pair, stamped at or after the row was written; see
/// [`crate::durable_outbox::reconcile_prepared_from_disk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReflogEntry {
    pub old_sha: String,
    pub new_sha: String,
    /// Seconds since the unix epoch, as git wrote them.
    pub at: i64,
    /// Reflog message (after the TAB). The live handler sets
    /// `GIT_REFLOG_ACTION=gitlawb-request:<request_id>` so recovery
    /// can bind a landing to the exact request that caused it.
    pub message: String,
}

/// How many bytes of the END of a reflog file are read. A reflog line is roughly
/// 150 bytes, so this window holds on the order of two thousand of the most recent
/// updates to a single ref.
///
/// The bound costs nothing in proving power, because of what the caller asks. The
/// gate only ever accepts an entry stamped at or after
/// `created_at - REFLOG_CLOCK_SKEW`, i.e. within about a minute of a row that is
/// itself inside `MAX_RECONCILE_AGE`; reflogs are append-ordered oldest-first, so
/// every entry that could possibly qualify is at the tail. What the window buys is
/// a ceiling: a reflog grows one line per ref update and how often a ref is updated
/// is PUSHER-controlled, so an unbounded read is an attacker-sized allocation taken
/// once per stranded row, at startup, which is the moment the node can least absorb
/// it.
const REFLOG_TAIL_BYTES: u64 = 256 * 1024;

/// Read the tail of one ref's reflog in a bare repository, newest entry LAST.
///
/// Reads `logs/<ref_name>` directly rather than shelling out to `git reflog`: the
/// file format is stable and documented, the reconcile may call this once per
/// stranded row at startup, and a plain file read cannot be defeated by the ref's
/// reflog having been expired out of the `git reflog show` default window.
///
/// Only the last [`REFLOG_TAIL_BYTES`] are read, and only whole lines within that
/// window: when the file is longer, the bytes before the first newline inside the
/// window are a PARTIAL record and are discarded, so a record sliced mid-SHA can
/// never be tokenized into a bogus `old -> new` pair. An entry older than the
/// window reads as absent, which is the safe direction — the caller treats
/// "no matching entry" as unproven and leaves the row where it is, rather than
/// promoting it.
///
/// Returns `Ok(None)` when the repo keeps no reflog for that ref — either because
/// `core.logAllRefUpdates` was off when the ref moved (repos created before
/// [`init_bare`] started enabling it) or because the ref was deleted (git removes a
/// deleted ref's reflog with it). `None` is NOT evidence that nothing landed; it is
/// the absence of evidence, and callers must treat it as "unproven", never as
/// "proven false".
///
/// Line format (`git-check-ref-format`/`refs` docs):
/// `<old-sha> <new-sha> <committer name> <email> <unix-ts> <tz>\t<message>`
pub fn ref_reflog_entries(repo_path: &Path, ref_name: &str) -> Result<Option<Vec<ReflogEntry>>> {
    // Refuse anything that could climb out of `logs/`. Ref names are validated at
    // the push edge, but this function takes a name off a DB row, so it re-checks
    // rather than trusting the row.
    if ref_name.is_empty()
        || ref_name.contains("..")
        || ref_name.starts_with('/')
        || !ref_name.starts_with("refs/")
    {
        bail!("refusing to read a reflog for a non-refs/ ref name: {ref_name}");
    }
    let path = repo_path.join("logs").join(ref_name);
    let mut file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("failed to open reflog"),
    };
    let len = file.metadata().context("failed to stat reflog")?.len();
    let truncated = len > REFLOG_TAIL_BYTES;
    if truncated {
        use std::io::Seek;
        file.seek(std::io::SeekFrom::Start(len - REFLOG_TAIL_BYTES))
            .context("failed to seek to the reflog tail")?;
    }
    let mut buf = Vec::with_capacity(REFLOG_TAIL_BYTES.min(len) as usize);
    {
        use std::io::Read;
        // Cap the read itself, not just the seek: the file can grow between the
        // stat and the read, and the allocation must stay bounded either way.
        file.take(REFLOG_TAIL_BYTES)
            .read_to_end(&mut buf)
            .context("failed to read reflog")?;
    }
    // A window into the middle of the file almost certainly starts mid-record.
    // Drop everything before the first newline so only whole lines are parsed;
    // a reflog is one record per line, so the first full record starts there.
    let window: &[u8] = if truncated {
        match buf.iter().position(|b| *b == b'\n') {
            Some(i) => &buf[i + 1..],
            // No newline in the whole window: every byte is part of one partial
            // record, so there is nothing whole to parse.
            None => &[],
        }
    } else {
        &buf
    };
    let raw = String::from_utf8_lossy(window);
    let mut out = Vec::new();
    for line in raw.lines() {
        // The message after the TAB can contain anything, including spaces and
        // (in a `git commit -m` subject) tabs of its own, so split the header off
        // at the FIRST tab and tokenize only that. The message itself is
        // retained for request-identity binding (`GIT_REFLOG_ACTION`).
        let mut split = line.splitn(2, '\t');
        let header = split.next().unwrap_or(line);
        let message = split.next().unwrap_or("").to_string();
        let tokens: Vec<&str> = header.split_whitespace().collect();
        // `<old> <new> <ident...> <ts> <tz>`: at minimum old, new, ts, tz.
        if tokens.len() < 4 {
            continue;
        }
        let at = match tokens[tokens.len() - 2].parse::<i64>() {
            Ok(v) => v,
            Err(_) => continue,
        };
        out.push(ReflogEntry {
            old_sha: tokens[0].to_string(),
            new_sha: tokens[1].to_string(),
            at,
            message,
        });
    }
    Ok(Some(out))
}

/// Check if a path contains a valid bare git repository.
#[allow(dead_code)]
pub fn is_valid_bare(path: &Path) -> bool {
    path.join("HEAD").exists() && path.join("objects").exists()
}

/// List all refs in a bare repository.
/// Returns (ref_name, commit_hash) pairs.
pub fn list_refs(repo_path: &Path) -> Result<Vec<(String, String)>> {
    let output = Command::new("git")
        .args(["for-each-ref", "--format=%(refname) %(objectname)"])
        .current_dir(repo_path)
        .output()
        .context("failed to run git for-each-ref")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("git for-each-ref failed: {stderr}");
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let refs = stdout
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(2, ' ');
            let refname = parts.next()?.to_string();
            let hash = parts.next()?.to_string();
            Some((refname, hash))
        })
        .collect();

    Ok(refs)
}

/// #26 Split PR 1 step 5 — read a single ref's value. Returns
/// `Ok(None)` for absent refs (git's exit code is 1; we treat that
/// as "not present" rather than a hard error). The value is the
/// full hex SHA — for a marker ref, that hex is the marker value
/// the live handler (or a test) wrote via `update-ref`, which is
/// a 40-char SHA-1 hex string. The reconcile compares two hex
/// strings.
///
/// `show-ref --verify` matches the exact ref name — unlike `rev-parse`,
/// which peels expressions, so it is the right primitive when the name is
/// caller-adjacent. Most production callers use [`read_ref_bounded`]; this
/// unbounded form also serves test harnesses that stage markers without a
/// timeout budget.
pub fn read_ref(repo_path: &Path, ref_name: &str) -> Result<Option<String>> {
    // allow-unbounded-git: exact-name resolution; callers that need a timeout
    // budget use read_ref_bounded.
    let output = Command::new("git")
        .args(["show-ref", "--verify", "--hash", ref_name])
        .current_dir(repo_path)
        .output()
        .context("failed to run git show-ref")?;
    if !output.status.success() {
        // `git show-ref --verify` returns 1 when the ref is absent
        // and non-zero (often 128) on other errors. We can't
        // distinguish without inspecting stderr; the safe choice
        // is to treat any non-zero as "absent" and let the caller
        // (the reconcile gate) treat that as a quarantine signal.
        return Ok(None);
    }
    let sha = String::from_utf8(output.stdout)
        .context("git show-ref output is not utf-8")?
        .trim()
        .to_string();
    if sha.is_empty() {
        return Ok(None);
    }
    Ok(Some(sha))
}

/// #26 Split PR 1 step 5 — compute the marker ref value for a
/// `request_bytes_hash`. Git's `update-ref` rejects arbitrary
/// 64-char hex; it only accepts 40-char SHA-1 hex that resolves
/// to an existing object. We sidestep both halves by feeding the
/// first 20 bytes of the 32-byte SHA-256 through `git
/// hash-object -w` (a blob object is content-addressed, so the
/// resulting 40-char SHA-1 is the marker value). The live
/// handler writes this; the reconcile's `read_ref` reads it
/// back; the gate compares hex strings.
///
/// `repo_path` is the bare repo the marker ref lives in. The
/// blob is stored in the repo's object database so a later
/// `git show-ref --verify --hash` resolves cleanly.
///
/// Production callers use [`marker_value_for_bounded`]; this unbounded
/// form is kept for test harnesses that stage markers without a timeout
/// budget.
#[allow(dead_code)]
pub fn marker_value_for(repo_path: &Path, request_bytes_hash: &[u8]) -> Result<String> {
    let mut content = Vec::with_capacity(20);
    let n = 20.min(request_bytes_hash.len());
    content.extend_from_slice(&request_bytes_hash[..n]);
    // allow-unbounded-git: #[allow(dead_code)] harness form; production
    // callers use marker_value_for_bounded.
    let mut child = Command::new("git")
        .args(["hash-object", "-w", "--stdin"])
        .current_dir(repo_path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("failed to spawn git hash-object")?;
    use std::io::Write;
    child
        .stdin
        .as_mut()
        .context("stdin pipe")?
        .write_all(&content)
        .context("write to git hash-object stdin")?;
    let out = child.wait_with_output().context("git hash-object wait")?;
    if !out.status.success() {
        anyhow::bail!(
            "git hash-object failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(String::from_utf8(out.stdout)
        .context("git hash-object output not utf-8")?
        .trim()
        .to_string())
}

/// Read the current HEAD commit hash of a repository.
/// Returns None if the repo is empty (no commits yet).
pub fn head_commit(repo_path: &Path) -> Result<Option<String>> {
    let output = Command::new("git")
        .args(["rev-parse", "--verify", "HEAD"])
        .current_dir(repo_path)
        .output()
        .context("failed to run git rev-parse")?;

    if !output.status.success() {
        // Empty repo — HEAD doesn't resolve
        return Ok(None);
    }

    let hash = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok(Some(hash))
}

/// Resolve the best available ref to use for tree/log operations.
///
/// Priority:
///   1. HEAD (if it resolves to a commit)
///   2. `preferred_branch` (e.g. the DB default_branch)
///   3. Any branch ref returned by `list_refs` (first alphabetically — main/master preferred)
///
/// Returns the refname string to pass to `log` / `ls_tree`.
pub fn resolve_head(repo_path: &Path, preferred_branch: &str) -> String {
    // 1. Try HEAD
    if head_commit(repo_path).ok().flatten().is_some() {
        return "HEAD".to_string();
    }

    // 2. Try preferred branch
    let preferred = format!("refs/heads/{preferred_branch}");
    let output = Command::new("git")
        .args(["rev-parse", "--verify", &preferred])
        .current_dir(repo_path)
        .output();
    if matches!(output, Ok(ref o) if o.status.success()) {
        return preferred;
    }

    // 3. Walk all refs — prefer main/master, then take the first one
    if let Ok(refs) = list_refs(repo_path) {
        let branches: Vec<_> = refs
            .iter()
            .filter(|(r, _)| r.starts_with("refs/heads/"))
            .collect();
        // Preferred names in order
        for name in &["refs/heads/main", "refs/heads/master", "refs/heads/develop"] {
            if branches.iter().any(|(r, _)| r == name) {
                return name.to_string();
            }
        }
        if let Some((r, _)) = branches.first() {
            return r.clone();
        }
    }

    // Fallback: return HEAD even if it doesn't resolve
    "HEAD".to_string()
}

/// True only when `refname` names a ref that does not exist (an unborn or
/// never-created branch). `rev-parse --verify --quiet` cannot tell that apart
/// from a ref file holding garbage (both exit 1), so ask `for-each-ref`, which
/// is silent for an absent ref and warns on stderr for a broken one. A HEAD
/// that is not a symbolic ref (detached or malformed) is never "absent".
fn ref_is_genuinely_absent(repo_path: &Path, refname: &str) -> Result<bool> {
    let target = if refname == "HEAD" {
        // allow-unbounded-git: failure-path classification probe; module
        // convention, bounded by the one failed log that reached it.
        let sym = Command::new("git")
            .args(["symbolic-ref", "-q", "HEAD"])
            .current_dir(repo_path)
            .output()
            .context("failed to run git symbolic-ref")?;
        if !sym.status.success() {
            return Ok(false);
        }
        String::from_utf8_lossy(&sym.stdout).trim().to_string()
    } else {
        refname.to_string()
    };
    if !target.starts_with("refs/") {
        // Not a ref name (an oid or revision expression that failed to
        // resolve): the pre-existing "nothing there" reading stands.
        return Ok(true);
    }
    // allow-unbounded-git: failure-path classification probe, same bound.
    let listed = Command::new("git")
        .args(["for-each-ref", "--format=%(refname)", &target])
        .current_dir(repo_path)
        .output()
        .context("failed to run git for-each-ref")?;
    if !listed.status.success() {
        anyhow::bail!(
            "git for-each-ref failed for {target}: {}",
            String::from_utf8_lossy(&listed.stderr).trim()
        );
    }
    // for-each-ref matches `target` as a pattern, so it also lists refs below
    // `target/`. Only a line equal to `target` proves the ref itself exists.
    let exact = String::from_utf8_lossy(&listed.stdout)
        .lines()
        .any(|l| l.trim() == target);
    Ok(!exact && listed.stderr.iter().all(u8::is_ascii_whitespace))
}

/// Get commit log for a ref (up to `limit` entries).
pub fn log(repo_path: &Path, refname: &str, limit: usize) -> Result<Vec<CommitInfo>> {
    let output = Command::new("git")
        .args(["log", LOG_FORMAT, "-n", &limit.to_string(), refname])
        .current_dir(repo_path)
        .output()
        .context("failed to run git log")?;

    if !output.status.success() {
        // An unresolvable ref means a genuinely empty repo. A ref that
        // resolves but fails to log is a read failure (corrupt object store, a
        // gc mid-read): report it rather than passing an empty log off as no
        // history (#400). rev-parse resolves the name without reading objects.
        // allow-unbounded-git: failure-path existence recheck; module
        // convention, at most one extra spawn per failed log.
        let resolved = Command::new("git")
            .args(["rev-parse", "--verify", "--quiet", refname])
            .current_dir(repo_path)
            .output()
            .context("failed to run git rev-parse")?;
        // --quiet exits 1 only for "ref does not resolve"; other failures
        // (not a repo, broken config) are real errors, not an empty history.
        match resolved.status.code() {
            // Exit 1 is shared by an absent ref and a ref file holding
            // garbage, so it only proves emptiness once the ref is shown to
            // be genuinely absent.
            Some(1) => {
                if ref_is_genuinely_absent(repo_path, refname)? {
                    return Ok(vec![]);
                }
                anyhow::bail!("git log failed for {refname}: ref is present but unreadable");
            }
            Some(0) => {}
            _ => {
                let stderr = String::from_utf8_lossy(&resolved.stderr);
                anyhow::bail!("git rev-parse failed for {refname}: {}", stderr.trim());
            }
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("git log failed for {refname}: {}", stderr.trim());
    }

    Ok(parse_log_output(&output.stdout))
}

const LOG_FORMAT: &str = "--format=%H%n%an%n%ae%n%at%n%s";

fn parse_log_output(stdout: &[u8]) -> Vec<CommitInfo> {
    let stdout = String::from_utf8_lossy(stdout);
    let mut commits = Vec::new();
    let mut lines = stdout.lines();

    loop {
        let hash = match lines.next() {
            Some(h) if !h.is_empty() => h.to_string(),
            _ => break,
        };
        let author_name = lines.next().unwrap_or("").to_string();
        let author_email = lines.next().unwrap_or("").to_string();
        let timestamp: i64 = lines.next().unwrap_or("0").parse().unwrap_or(0);
        let subject = lines.next().unwrap_or("").to_string();

        commits.push(CommitInfo {
            hash,
            author_name,
            author_email,
            timestamp,
            subject,
        });
    }

    commits
}

/// Resolve `name` to the id of the commit it names. `None` is rev-parse's exit 1,
/// which an absent ref and a ref file holding garbage share; any other failure is
/// an error.
fn rev_parse_commit_bounded(
    git_bin: &str,
    repo_path: &Path,
    name: &str,
    deadline: std::time::Instant,
) -> Result<Option<String>> {
    let spec = format!("{name}^{{commit}}");
    let (status, out, err) = crate::git::visibility_pack::run_bounded_git_raw(
        git_bin,
        &["rev-parse", "--verify", "--quiet", &spec],
        repo_path,
        b"",
        deadline,
    )?;
    match status.code() {
        Some(0) => {
            let id = String::from_utf8_lossy(&out).trim().to_string();
            if id.len() != 40 && id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("git rev-parse printed an unexpected object id for {name}");
            }
            Ok(Some(id))
        }
        Some(1) => Ok(None),
        _ => bail!(
            "git rev-parse failed for {name}: {}",
            String::from_utf8_lossy(&err).trim()
        ),
    }
}

/// Bounded form of [`ref_is_genuinely_absent`], for the head ref only.
fn head_is_genuinely_absent_bounded(
    git_bin: &str,
    repo_path: &Path,
    deadline: std::time::Instant,
) -> Result<bool> {
    use crate::git::visibility_pack::run_bounded_git_raw;
    let (status, out, _) = run_bounded_git_raw(
        git_bin,
        &["symbolic-ref", "-q", "HEAD"],
        repo_path,
        b"",
        deadline,
    )?;
    if !status.success() {
        return Ok(false);
    }
    let target = String::from_utf8_lossy(&out).trim().to_string();
    if !target.starts_with("refs/") {
        return Ok(true);
    }
    let (status, out, err) = run_bounded_git_raw(
        git_bin,
        &["for-each-ref", "--format=%(refname)", &target],
        repo_path,
        b"",
        deadline,
    )?;
    if !status.success() {
        bail!(
            "git for-each-ref failed for {target}: {}",
            String::from_utf8_lossy(&err).trim()
        );
    }
    // for-each-ref matches `target` as a pattern, so it also lists refs below
    // `target/`. Only a line equal to `target` proves the ref itself exists.
    let exact = String::from_utf8_lossy(&out)
        .lines()
        .any(|l| l.trim() == target);
    Ok(!exact && err.iter().all(u8::is_ascii_whitespace))
}

/// Resolve the served head to one commit id, every git child bounded by `deadline`.
///
/// Decision order is [`resolve_head`]'s: HEAD, then `refs/heads/<preferred_branch>`,
/// then the branch scan (main, master, develop, else the first branch). `None`
/// means the head ref is genuinely absent (an unborn branch); a head that is
/// present but unreadable is an error, as in [`log`] (#400). Both later steps of a
/// paged read use the returned id, so a push between them cannot shift the page.
pub fn resolve_head_id_bounded(
    git_bin: &str,
    repo_path: &Path,
    preferred_branch: &str,
    deadline: std::time::Instant,
) -> Result<Option<String>> {
    if let Some(id) = rev_parse_commit_bounded(git_bin, repo_path, "HEAD", deadline)? {
        return Ok(Some(id));
    }
    if !head_is_genuinely_absent_bounded(git_bin, repo_path, deadline)? {
        bail!("git log failed for HEAD: ref is present but unreadable");
    }
    let preferred = format!("refs/heads/{preferred_branch}");
    if let Some(id) = rev_parse_commit_bounded(git_bin, repo_path, &preferred, deadline)? {
        return Ok(Some(id));
    }
    let (status, listed, scan_err) = crate::git::visibility_pack::run_bounded_git_raw(
        git_bin,
        &[
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            "refs/heads/",
        ],
        repo_path,
        b"",
        deadline,
    )?;
    if !status.success() {
        bail!(
            "git for-each-ref failed: {}",
            String::from_utf8_lossy(&scan_err).trim()
        );
    }
    if scan_err.iter().any(|b| !b.is_ascii_whitespace()) {
        bail!(
            "git for-each-ref reported an incomplete branch scan: {}",
            String::from_utf8_lossy(&scan_err).trim()
        );
    }
    let mut branches: Vec<(&[u8], &[u8])> = Vec::new();
    for line in listed.split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let Some(space) = line.iter().position(|b| *b == b' ') else {
            bail!("git for-each-ref printed a malformed branch row");
        };
        let (name, object) = line.split_at(space);
        let object = &object[1..];
        if object.len() != 40 && object.len() != 64 || !object.iter().all(|b| b.is_ascii_hexdigit())
        {
            bail!(
                "git for-each-ref printed an unexpected object id for {}",
                String::from_utf8_lossy(name)
            );
        }
        branches.push((name, object));
    }
    let preferred_names: [&[u8]; 3] = [
        b"refs/heads/main",
        b"refs/heads/master",
        b"refs/heads/develop",
    ];
    let chosen = preferred_names
        .iter()
        .find_map(|wanted| branches.iter().find(|branch| branch.0 == *wanted))
        .or_else(|| branches.first());
    if let Some(&(name, object)) = chosen {
        let object = std::str::from_utf8(object).expect("a validated object id is ASCII hex");
        return match rev_parse_commit_bounded(git_bin, repo_path, object, deadline)? {
            Some(id) => Ok(Some(id)),
            None => bail!(
                "{} is present but does not resolve to a commit",
                String::from_utf8_lossy(name)
            ),
        };
    }
    if head_is_genuinely_absent_bounded(git_bin, repo_path, deadline)? {
        return Ok(None);
    }
    bail!("git log failed for HEAD: ref is present but unreadable")
}

/// Longest line a `rev-list` of object ids can have (a SHA-256 id is 64 hex
/// digits). Anything longer without a line break is not rev-list output.
const MAX_REV_LIST_LINE: usize = 128;

/// Collect the first page of object IDs after the cursor, retaining no prefix.
struct CommitPageScan<'a> {
    target: &'a [u8],
    remaining: usize,
    partial: Vec<u8>,
    page: Option<Vec<u8>>,
}

impl<'a> CommitPageScan<'a> {
    fn new(target: &'a [u8], limit: usize) -> Self {
        Self {
            target,
            remaining: limit,
            partial: Vec::new(),
            page: None,
        }
    }

    fn line(&mut self, id: &[u8]) -> Result<bool> {
        if let Some(page) = &mut self.page {
            if !matches!(id.len(), 40 | 64) || !id.iter().all(u8::is_ascii_hexdigit) {
                bail!("git rev-list printed an invalid object id");
            }
            page.extend_from_slice(id);
            page.push(b'\n');
            self.remaining -= 1;
        } else if id == self.target {
            self.page = Some(Vec::new());
        }
        Ok(self.remaining != 0 || self.page.is_none())
    }

    /// Feed the next chunk. `Ok(false)` means the page is full and the caller
    /// can stop reading.
    fn feed(&mut self, chunk: &[u8]) -> Result<bool> {
        let mut rest = chunk;
        while let Some(nl) = rest.iter().position(|b| *b == b'\n') {
            let (head, tail) = rest.split_at(nl);
            rest = &tail[1..];
            if self.partial.len() + head.len() > MAX_REV_LIST_LINE {
                bail!("git rev-list printed a line longer than an object id");
            }
            let keep_reading = if self.partial.is_empty() {
                self.line(head)?
            } else {
                let mut partial = std::mem::take(&mut self.partial);
                partial.extend_from_slice(head);
                let keep_reading = self.line(&partial)?;
                partial.clear();
                self.partial = partial;
                keep_reading
            };
            if !keep_reading {
                return Ok(false);
            }
        }
        if self.partial.len() + rest.len() > MAX_REV_LIST_LINE {
            bail!("git rev-list printed a line longer than an object id");
        }
        self.partial.extend_from_slice(rest);
        Ok(true)
    }

    /// Account for a final line with no trailing line break.
    fn finish(mut self) -> Result<Option<Vec<u8>>> {
        if !self.partial.is_empty() {
            let partial = std::mem::take(&mut self.partial);
            self.line(&partial)?;
        }
        Ok(self.page)
    }
}

/// Read a page after `commit_id` in the order of `git rev-list <head_id>`.
/// Compare the cursor only against stdout, then format the selected ids without
/// walking the history again. `None` means the cursor is not in that history.
pub fn log_after_bounded(
    git_bin: &str,
    repo_path: &Path,
    head_id: &str,
    commit_id: &str,
    limit: usize,
    deadline: std::time::Instant,
) -> Result<Option<Vec<CommitInfo>>> {
    let mut scan = CommitPageScan::new(commit_id.as_bytes(), limit);
    let mut scan_error = None;
    let (status, err, stopped) = crate::git::visibility_pack::run_bounded_git_streaming(
        git_bin,
        &["rev-list", head_id],
        repo_path,
        b"",
        deadline,
        &mut |chunk| match scan.feed(chunk) {
            Ok(keep_reading) => keep_reading,
            Err(e) => {
                scan_error = Some(e);
                false
            }
        },
    )?;
    if let Some(e) = scan_error {
        return Err(e);
    }
    if !stopped && !status.success() {
        bail!(
            "git rev-list failed: {}",
            String::from_utf8_lossy(&err).trim()
        );
    }
    let Some(ids) = scan.finish()? else {
        return Ok(None);
    };
    if ids.is_empty() {
        return read_log_bounded(
            git_bin,
            repo_path,
            head_id,
            &["--no-walk=unsorted", "-n", "0", head_id],
            b"",
            deadline,
        )
        .map(Some);
    }
    read_log_bounded(
        git_bin,
        repo_path,
        head_id,
        &["--no-walk=unsorted", "--stdin"],
        &ids,
        deadline,
    )
    .map(Some)
}

/// First page of up to `limit` commits reachable from `head_id`.
/// `head_id` is an id from [`resolve_head_id_bounded`], so a failing `git log` is a
/// read failure and never an empty page; the absent-ref case was settled there.
pub fn log_bounded(
    git_bin: &str,
    repo_path: &Path,
    head_id: &str,
    limit: usize,
    deadline: std::time::Instant,
) -> Result<Vec<CommitInfo>> {
    read_log_bounded(
        git_bin,
        repo_path,
        head_id,
        &["--skip=0", "-n", &limit.to_string(), head_id],
        b"",
        deadline,
    )
}

fn read_log_bounded(
    git_bin: &str,
    repo_path: &Path,
    head_id: &str,
    options: &[&str],
    input: &[u8],
    deadline: std::time::Instant,
) -> Result<Vec<CommitInfo>> {
    let mut args = vec!["log", "--no-show-signature", LOG_FORMAT];
    args.extend_from_slice(options);
    let (status, out, err) = crate::git::visibility_pack::run_bounded_git_raw(
        git_bin, &args, repo_path, input, deadline,
    )?;
    if !status.success() {
        bail!(
            "git log failed for {head_id}: {}",
            String::from_utf8_lossy(&err).trim()
        );
    }
    Ok(parse_log_output(&out))
}

/// One row of a tag listing. `target` and `target_type` are what the tag points
/// at: for an annotated tag, the object the tag object names (one level, read
/// from the tag object's own header, so a tag of a tag reports the inner tag
/// object with type `tag`), not the tag object itself.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TagInfo {
    pub name: String,
    pub target: String,
    pub target_type: String,
    pub annotated: bool,
}

/// Streaming parser for `cat-file --batch` output over tag objects. Each record
/// is `"<oid> <type> <size>\n"` followed by `size` content bytes and a newline.
/// Only the leading content bytes are kept (enough for the tag's `object` and
/// `type` header lines), so an oversized tag message crosses the pipe without
/// being retained.
struct TagTargetsScan {
    line: Vec<u8>,
    content_left: usize,
    capture: Vec<u8>,
    after_content: bool,
    targets: Vec<(String, String)>,
}

/// Bytes of an object's content the scan retains. A valid tag object's `object`
/// and `type` lines sit in its first two lines, far under this.
const TAG_HEADER_CAPTURE: usize = 512;

impl TagTargetsScan {
    fn new() -> Self {
        Self {
            line: Vec::new(),
            content_left: 0,
            capture: Vec::new(),
            after_content: false,
            targets: Vec::new(),
        }
    }

    fn feed(&mut self, chunk: &[u8]) -> Result<bool> {
        let mut i = 0;
        while i < chunk.len() {
            if self.after_content {
                if chunk[i] != b'\n' {
                    bail!("cat-file --batch record missing its trailing newline");
                }
                self.after_content = false;
                i += 1;
                continue;
            }
            if self.content_left > 0 {
                let take = self.content_left.min(chunk.len() - i);
                let room = TAG_HEADER_CAPTURE.saturating_sub(self.capture.len());
                self.capture
                    .extend_from_slice(&chunk[i..i + take.min(room)]);
                self.content_left -= take;
                i += take;
                if self.content_left == 0 {
                    self.after_content = true;
                    self.targets.push(parse_tag_header(&self.capture)?);
                }
                continue;
            }
            match chunk[i..].iter().position(|b| *b == b'\n') {
                Some(j) => {
                    self.line.extend_from_slice(&chunk[i..i + j]);
                    i += j + 1;
                    let line = std::mem::take(&mut self.line);
                    self.content_left = parse_batch_header(&line)?;
                    self.capture.clear();
                }
                None => {
                    self.line.extend_from_slice(&chunk[i..]);
                    i = chunk.len();
                    if self.line.len() > 256 {
                        bail!("cat-file --batch printed an oversized record header");
                    }
                }
            }
        }
        Ok(true)
    }

    /// The stream must end at a record boundary: mid-line or mid-content is a
    /// truncated answer, not a partial listing.
    fn finish(self) -> Result<Vec<(String, String)>> {
        if self.after_content || self.content_left > 0 || !self.line.is_empty() {
            bail!("cat-file --batch output ended mid-record");
        }
        Ok(self.targets)
    }
}

/// The `"<oid> <type> <size>"` line opening a `cat-file --batch` record; the
/// `"<oid> missing"` form is an error, matching the missing-object rule.
fn parse_batch_header(line: &[u8]) -> Result<usize> {
    if line.ends_with(b" missing") {
        bail!(
            "cat-file --batch reported a missing object: {}",
            String::from_utf8_lossy(line)
        );
    }
    let size = line
        .rsplit(|b| *b == b' ')
        .next()
        .and_then(|s| std::str::from_utf8(s).ok())
        .and_then(|s| s.parse::<usize>().ok())
        .context("cat-file --batch printed a malformed record header")?;
    Ok(size)
}

/// The first two lines of a tag object are always `object <oid>` and `type
/// <kind>`; that pair is the one-level target.
fn parse_tag_header(bytes: &[u8]) -> Result<(String, String)> {
    let mut lines = bytes.split(|b| *b == b'\n');
    let object = lines
        .next()
        .filter(|l| l.starts_with(b"object "))
        .map(|l| &l[b"object ".len()..]);
    let kind = lines
        .next()
        .filter(|l| l.starts_with(b"type "))
        .map(|l| &l[b"type ".len()..]);
    let (Some(object), Some(kind)) = (object, kind) else {
        bail!("cat-file --batch printed a malformed tag object");
    };
    let object = std::str::from_utf8(object).context("tag header object is not utf-8")?;
    let kind = std::str::from_utf8(kind).context("tag header type is not utf-8")?;
    if !matches!(object.len(), 40 | 64) || !object.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("tag header object is not an object id");
    }
    if kind.is_empty() || !kind.bytes().all(|b| b.is_ascii_alphanumeric()) {
        bail!("tag header type is malformed");
    }
    Ok((object.to_string(), kind.to_string()))
}

/// List up to `max` tags, newest version first by tag name, and whether more
/// exist. The bounded `for-each-ref` child is asked for `max + 1` rows so the
/// extra one only sets the flag. `version:refname` sorts on names alone, so the
/// cost does not grow with tag-object reads. Tags on trees and blobs are listed
/// with their type and never dereferenced. A name that is not UTF-8 cannot be
/// carried in JSON and is left out. A ref whose object is missing makes git
/// fail, which is an error here rather than a listing without that tag.
///
/// `%(*objectname)`/`%(*objecttype)` are not used: their peel depth changed
/// with the git version (2.43 stops one level, 2.56 peels to the first non-tag),
/// while the contract is exactly one level. Instead a row whose object type is
/// `tag` is resolved by one `cat-file --batch` child (all such oids fed on its
/// stdin) and the tag object's own `object`/`type` header lines are the target.
pub fn list_tags_bounded(
    git_bin: &str,
    repo_path: &Path,
    max: usize,
    deadline: std::time::Instant,
) -> Result<(Vec<TagInfo>, bool)> {
    let (status, out, scan_err) = crate::git::visibility_pack::run_bounded_git_raw(
        git_bin,
        &[
            "for-each-ref",
            "--sort=-version:refname",
            &format!("--count={}", max + 1),
            "--format=%(refname:strip=2)%00%(objectname)%00%(objecttype)",
            "refs/tags",
        ],
        repo_path,
        b"",
        deadline,
    )?;
    if !status.success() {
        bail!(
            "git for-each-ref failed: {}",
            String::from_utf8_lossy(&scan_err).trim()
        );
    }
    // git skips a broken tag ref with only a warning and still exits 0.
    if scan_err.iter().any(|b| !b.is_ascii_whitespace()) {
        bail!(
            "git for-each-ref reported an incomplete tag scan: {}",
            String::from_utf8_lossy(&scan_err).trim()
        );
    }
    let mut records: Vec<&[u8]> = out
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .collect();
    let truncated = records.len() > max;
    records.truncate(max);
    let mut rows = Vec::with_capacity(records.len());
    for record in records {
        let fields: Vec<&[u8]> = record.split(|b| *b == 0).collect();
        let [name, object, object_type] = fields[..] else {
            bail!("git for-each-ref printed an unexpected tag record");
        };
        rows.push((name, object, object_type));
    }

    // One-level targets for the annotated rows, filled by the batch child below.
    let mut targets: Vec<Option<(String, String)>> = Vec::with_capacity(rows.len());
    let mut tag_oids: Vec<String> = Vec::new();
    for (_, object, object_type) in &rows {
        if *object_type == b"tag" {
            let oid = std::str::from_utf8(object)
                .context("git for-each-ref printed a non-utf-8 object id")?;
            tag_oids.push(oid.to_string());
            targets.push(None);
        } else {
            targets.push(Some((
                String::from_utf8_lossy(object).into_owned(),
                String::from_utf8_lossy(object_type).into_owned(),
            )));
        }
    }

    if !tag_oids.is_empty() {
        let mut scan = TagTargetsScan::new();
        let mut scan_error = None;
        let mut stdin = tag_oids.join("\n");
        stdin.push('\n');
        let (status, err, _stopped) = crate::git::visibility_pack::run_bounded_git_streaming(
            git_bin,
            &["cat-file", "--batch"],
            repo_path,
            stdin.as_bytes(),
            deadline,
            &mut |chunk| match scan.feed(chunk) {
                Ok(keep_reading) => keep_reading,
                Err(e) => {
                    scan_error = Some(e);
                    false
                }
            },
        )?;
        if let Some(e) = scan_error {
            return Err(e);
        }
        if !status.success() {
            bail!(
                "git cat-file failed: {}",
                String::from_utf8_lossy(&err).trim()
            );
        }
        let resolved = scan.finish()?;
        if resolved.len() != tag_oids.len() {
            bail!(
                "git cat-file answered {} of {} tag objects",
                resolved.len(),
                tag_oids.len()
            );
        }
        let mut resolved = resolved.into_iter();
        for slot in &mut targets {
            if slot.is_none() {
                *slot = Some(resolved.next().expect("counted above"));
            }
        }
    }

    let mut tags = Vec::with_capacity(rows.len());
    for ((name, _, object_type), target) in rows.into_iter().zip(targets) {
        let Ok(name) = std::str::from_utf8(name) else {
            continue;
        };
        let (target, target_type) = target.expect("every row has a target");
        tags.push(TagInfo {
            name: name.to_string(),
            target,
            target_type,
            annotated: object_type == b"tag",
        });
    }
    Ok((tags, truncated))
}

/// List the tree at `commit_id:tree_path` (the root when `tree_path` is empty),
/// the git child bounded by `deadline`. A path git cannot list (absent, or not a
/// tree) is an empty listing; a deadline or spawn failure is an error.
pub fn ls_tree_bounded(
    git_bin: &str,
    repo_path: &Path,
    commit_id: &str,
    tree_path: &str,
    deadline: std::time::Instant,
) -> Result<Vec<TreeEntry>> {
    let tree_spec = if tree_path.is_empty() {
        commit_id.to_string()
    } else {
        format!("{commit_id}:{tree_path}")
    };

    // Use -l to include blob sizes; standard output: "<mode> <type> <hash> <size>\t<name>"
    let (status, out, _) = crate::git::visibility_pack::run_bounded_git_raw(
        git_bin,
        &["ls-tree", "-l", &tree_spec],
        repo_path,
        b"",
        deadline,
    )?;

    if !status.success() {
        return Ok(vec![]);
    }

    let stdout = String::from_utf8_lossy(&out);
    let entries = stdout
        .lines()
        .filter_map(|line| {
            // format: "100644 blob <hash>      <size>\t<name>"
            let (meta, name) = line.split_once('\t')?;
            let mut parts = meta.split_whitespace();
            let mode = parts.next()?.to_string();
            let kind = parts.next()?.to_string();
            let hash = parts.next()?.to_string();
            let size: Option<u64> = parts.next().and_then(|s| s.parse().ok());
            Some(TreeEntry {
                mode,
                kind,
                hash,
                path: name.to_string(),
                size,
            })
        })
        .collect();

    Ok(entries)
}

/// Read `commit_id:file_path` with `git show`, the git child bounded by
/// `deadline`. `None` means the path is not in that commit's tree; any other
/// git failure is an error.
pub fn read_file_bounded(
    git_bin: &str,
    repo_path: &Path,
    commit_id: &str,
    file_path: &str,
    deadline: std::time::Instant,
) -> Result<Option<Vec<u8>>> {
    let spec = format!("{commit_id}:{file_path}");
    let (status, out, err) = crate::git::visibility_pack::run_bounded_git_raw(
        git_bin,
        &["show", &spec],
        repo_path,
        b"",
        deadline,
    )?;

    if !status.success() {
        let stderr = String::from_utf8_lossy(&err);
        if stderr.contains("does not exist in")
            || stderr.contains("invalid object name")
            || stderr.contains("exists on disk, but not in")
        {
            return Ok(None);
        }
        bail!("git show failed: {}", stderr.trim());
    }

    Ok(Some(out))
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CommitInfo {
    pub hash: String,
    #[serde(rename = "author")]
    pub author_name: String,
    #[serde(skip)]
    #[allow(dead_code)]
    pub author_email: String,
    #[serde(rename = "date", serialize_with = "serialize_timestamp")]
    pub timestamp: i64,
    #[serde(rename = "message")]
    pub subject: String,
}

fn serialize_timestamp<S: serde::Serializer>(ts: &i64, s: S) -> Result<S::Ok, S::Error> {
    use chrono::TimeZone;
    let dt = chrono::Utc
        .timestamp_opt(*ts, 0)
        .single()
        .unwrap_or_else(chrono::Utc::now);
    s.serialize_str(&dt.to_rfc3339())
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TreeEntry {
    pub mode: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub hash: String,
    #[serde(rename = "name")]
    pub path: String,
    pub size: Option<u64>,
}

/// Read a git object by its SHA-256 hex object ID.
///
/// Returns `(object_type, content_bytes)` where `content_bytes` is the raw
/// object content (without the git framing header). The CID served over
/// `/ipfs/<cid>` is computed from these same content bytes via
/// `twigpine_core::cid::Cid::from_git_object_bytes`.
///
/// Get just the object type. Returns `None` if the object doesn't exist; a
/// probe that could not examine the object store is `Err`, never `None`.
// Kept for tests and the bounded variants' docs; the async serve/seal paths use
// the `_bounded` forms.
#[allow(dead_code)]
pub fn object_type(repo_path: &Path, sha256_hex: &str) -> Result<Option<String>> {
    let type_output = Command::new("git")
        .args(["cat-file", "-t", sha256_hex])
        .current_dir(repo_path)
        .output()
        .context("failed to run git cat-file -t")?;

    if !type_output.status.success() {
        // A nonzero exit is an ABSENCE verdict only when git could examine the
        // object store: missing-object and invalid-oid probes die with a single
        // clean `fatal:` line. A broken repo dir (`fatal: not a git repository`)
        // or a corrupt object (`error: inflate` / `error: unable to unpack`
        // lines before the fatal) proves nothing about absence, so it must
        // surface as Err — the /ipfs scan taints on Err rather than treating
        // the repo as probed-clean.
        let stderr = String::from_utf8_lossy(&type_output.stderr);
        if stderr.contains("not a git repository")
            || stderr.lines().any(|l| l.starts_with("error:"))
        {
            bail!("git cat-file -t failed: {}", stderr.trim());
        }
        return Ok(None);
    }

    Ok(Some(
        String::from_utf8_lossy(&type_output.stdout)
            .trim()
            .to_string(),
    ))
}

/// Read an object's content if its type is already known.
#[allow(dead_code)]
pub fn read_object_content(repo_path: &Path, sha256_hex: &str, obj_type: &str) -> Result<Vec<u8>> {
    let content_output = Command::new("git")
        .args(["cat-file", obj_type, sha256_hex])
        .current_dir(repo_path)
        .output()
        .context("failed to run git cat-file <type>")?;

    if !content_output.status.success() {
        let stderr = String::from_utf8_lossy(&content_output.stderr);
        bail!("git cat-file failed: {stderr}");
    }

    Ok(content_output.stdout)
}

/// Why an `/ipfs` existence probe could not return an absence verdict (#174 F5/U4).
/// The caller (`api::ipfs`) maps the variant to an HTTP status, and the split exists
/// only for that mapping: a `Transient` fault is retryable (503), a `Deterministic`
/// fault is terminal (500).
///
/// The discriminator is object-store readability, NOT any English `git` wording, so a
/// future `git` message change cannot silently reclassify a fault (KTD-4): if the
/// store cannot be read (an unreadable or mid-repack pack, a removed `objects/` dir,
/// a permissions fault) the fault may clear on its own -> `Transient`; if the store IS
/// readable yet `git` still fails (a corrupt repo, a bad `.git/config`) a retry cannot
/// fix it -> `Deterministic`, so a conformant client is told not to retry-storm a
/// fresh `git cat-file` per attempt against a persistently broken repo.
#[derive(Debug)]
pub enum ProbeError {
    /// Retryable (-> 503): the object store could not be read right now.
    Transient(anyhow::Error),
    /// Terminal (-> 500): a persistent, deterministic fault a retry cannot fix.
    Deterministic(anyhow::Error),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::Transient(e) => write!(f, "transient probe fault: {e}"),
            ProbeError::Deterministic(e) => write!(f, "deterministic probe fault: {e}"),
        }
    }
}

impl std::error::Error for ProbeError {}

/// Structured outcome of one `git cat-file --batch-check` existence probe.
enum BatchProbe {
    /// Present: git printed `<oid> <type> <size>` on exit 0.
    Present(String),
    /// A structured, CLEAN absence: git printed `<oid> missing` on exit 0 with no
    /// `error:` diagnostics on stderr. This is the ONLY signal that can become an
    /// `Ok(None)` (404) absence verdict — and even then only after the store-readable
    /// disambiguation below, since an unreadable pack ALSO prints a clean `missing`.
    Missing,
    /// git could not honestly examine the object store: a hard exit (bad config, not a
    /// git repo) OR an exit-0 `missing` accompanied by `error:` diagnostics (a corrupt
    /// loose object still prints `missing` on stdout but complains on stderr). Never an
    /// absence verdict. Carries the raw git detail for the server log only.
    Fault(anyhow::Error),
}

/// One bounded, reaped `git cat-file --batch-check` probe (the oid is fed on stdin, so
/// no prose is matched to decide presence — the `missing` token and the exit code are
/// the structured signal). See [`object_type_bounded`] for the surrounding teardown
/// guarantees.
fn batch_check_probe(
    git_bin: &str,
    repo_path: &Path,
    sha256_hex: &str,
    deadline: std::time::Instant,
) -> std::result::Result<BatchProbe, ProbeError> {
    let stdin = format!("{sha256_hex}\n");
    let (status, stdout, stderr) = crate::git::visibility_pack::run_bounded_git_raw(
        git_bin,
        &["cat-file", "--batch-check"],
        repo_path,
        stdin.as_bytes(),
        deadline,
    )
    // A spawn/timeout failure of the reaped child is not deterministic — retry it.
    .map_err(ProbeError::Transient)?;

    let stderr = String::from_utf8_lossy(&stderr);
    // A corrupt object makes `--batch-check` print `missing` on stdout (exit 0) yet
    // emit `error:` lines on stderr; those diagnostics disqualify a clean-absence read
    // regardless of the exit code, so they are checked before anything else.
    let has_error_diag = stderr.lines().any(|l| l.starts_with("error:"));

    if status.success() && !has_error_diag {
        let line = String::from_utf8_lossy(&stdout);
        let line = line.trim();
        // `<oid> missing` is the structured absence token; `<oid> <type> <size>` is a
        // hit. Anything else on a "success" exit is unexpected and not an absence.
        if line
            .rsplit(' ')
            .next()
            .is_some_and(|last| last == "missing")
        {
            return Ok(BatchProbe::Missing);
        }
        let mut parts = line.split_whitespace();
        if let (Some(_oid), Some(ty), Some(_size)) = (parts.next(), parts.next(), parts.next()) {
            return Ok(BatchProbe::Present(ty.to_string()));
        }
        return Ok(BatchProbe::Fault(anyhow::anyhow!(
            "unexpected git cat-file --batch-check output: {line:?}"
        )));
    }

    Ok(BatchProbe::Fault(anyhow::anyhow!(
        "git cat-file --batch-check failed (exit {:?}): {}",
        status.code(),
        stderr.trim()
    )))
}

/// Bounded, reaped variant of [`object_type`] for the async `/ipfs` serve path
/// (#174 F3/F5): runs `git cat-file --batch-check` off the caller's runtime through the
/// process-group + watchdog reaper, so a hung or corrupt object store cannot pin a
/// runtime worker or an IPFS admission permit past `deadline`.
///
/// Absence is keyed on `--batch-check`'s STRUCTURED `<oid> missing` token on exit 0,
/// never on any English `fatal:` wording (KTD-4): a genuinely-absent object is the only
/// `Ok(None)` (404) path. A probe that could not honestly examine the store is a
/// [`ProbeError`], split by object-store readability into `Transient` (retryable 503)
/// and `Deterministic` (terminal 500) so the serve path can shed the right status. The
/// deadline itself arrives as a `Transient` fault, so the handler marks the search
/// truncated rather than reporting a false not-found (#173 round-10 R1/KTD2).
pub fn object_type_bounded(
    git_bin: &str,
    repo_path: &Path,
    sha256_hex: &str,
    deadline: std::time::Instant,
) -> std::result::Result<Option<String>, ProbeError> {
    let probe_started = std::time::Instant::now();
    match batch_check_probe(git_bin, repo_path, sha256_hex, deadline)? {
        BatchProbe::Present(ty) => Ok(Some(ty)),
        BatchProbe::Fault(detail) => Err(classify_store_fault(repo_path, sha256_hex, detail)),
        BatchProbe::Missing => {
            // A clean `missing` is the absence-vs-unreadable-pack COLLISION (#174 F5):
            // a genuinely missing object AND a packed object whose pack/idx is
            // unreadable (permissions, or a mid-repack race) both print an identical
            // clean `missing`. Disambiguate OUT OF BAND on store readability — an
            // unreadable store is not an absence verdict (taint -> retryable 503).
            if !object_store_readable(repo_path, sha256_hex) {
                return Err(ProbeError::Transient(anyhow::anyhow!(
                    "git cat-file inconclusive: object store not readable at {} (not an absence verdict)",
                    repo_path.display()
                )));
            }
            // Only re-probe if the budget can actually pay for it. The re-probe runs the
            // SAME command, so it needs roughly what the first probe took; with less than
            // that left, the child is spawned only to be reaped, and the watchdog's
            // SIGTERM grace plus SIGKILL settle carries this call well past `deadline`
            // (measured ~2x a 1s budget before this check existed). `/ipfs/{cid}` is
            // anon-reachable and an absent CID drives this branch once per repo, so an
            // unaffordable re-probe is pure overshoot on a permissionless path. An
            // inconclusive disambiguation is NOT an absence verdict, so taint to a
            // retryable Transient rather than spawn or return a false Ok(None).
            let first_probe_took = probe_started.elapsed();
            if deadline.saturating_duration_since(std::time::Instant::now()) < first_probe_took {
                return Err(ProbeError::Transient(anyhow::anyhow!(
                    "git cat-file inconclusive: no budget left for the confirming re-probe at {} (not an absence verdict)",
                    repo_path.display()
                )));
            }
            // Store readable and budget available: re-probe once. Still `missing` on a
            // confirmed-readable store is very likely truly absent (Ok(None)); a
            // mid-repack race that resolved returns the type. This narrows, but cannot
            // fully close, the concurrent-repack window (the readability check samples a
            // different instant than the failing probe).
            match batch_check_probe(git_bin, repo_path, sha256_hex, deadline)? {
                BatchProbe::Present(ty) => Ok(Some(ty)),
                BatchProbe::Fault(detail) => {
                    Err(classify_store_fault(repo_path, sha256_hex, detail))
                }
                BatchProbe::Missing => Ok(None),
            }
        }
    }
}

/// Classify a probe fault by object-store readability (#174 F5/U4). An unreadable store
/// may be a transient permissions/mid-repack condition (retryable 503); a readable
/// store on which git still fails is a persistent, deterministic fault — a corrupt repo
/// or a bad `.git/config` — that a retry cannot fix (terminal 500). The `detail` is
/// carried for the server log; the client-facing body is opaque (set by the caller).
///
/// Readability is judged FOR `sha256_hex`: the probe checks the oid's own loose fan-out
/// directory rather than all 256, so the verdict is scoped to the location git would
/// actually need for THIS object and one unrelated broken directory cannot veto every
/// probe on the repo.
fn classify_store_fault(repo_path: &Path, sha256_hex: &str, detail: anyhow::Error) -> ProbeError {
    if object_store_readable(repo_path, sha256_hex) {
        ProbeError::Deterministic(detail)
    } else {
        ProbeError::Transient(detail)
    }
}

/// Best-effort check that a repo's object store is readable FOR `sha256_hex`, used to
/// disambiguate a genuine missing-object `git cat-file` verdict from an unreadable or
/// racing store (both emit an identical clean `missing`). Returns false on an unreadable
/// `objects/` dir, an unreadable `objects/pack` dir, any pack/idx that cannot be opened,
/// or an unreadable loose fan-out directory for this oid (EACCES / EIO), so the caller
/// surfaces an error rather than a false absence.
///
/// Only `NotFound` is benign, on both the pack and the loose leg: a loose-only store has
/// no `objects/pack`, and a packed or genuinely-absent object has no loose file. Any
/// OTHER error is a store the process cannot read, and absence cannot be certified
/// through it. Treating EACCES like NotFound is exactly the #174 F2 swallow this replaces.
///
/// The loose leg is a single `File::open` of THIS oid's `objects/<xx>/<rest>`, not a
/// drain of the fan-out directory. The caller supplies the CID, the CID fixes the sha,
/// and the sha selects which of the 256 directories would be drained, so a drain would
/// let an anonymous `/ipfs/{cid}` caller choose how much dirent work the probe does. The
/// open detects the same fault: path resolution through an unreadable directory fails
/// with EACCES even when the file inside does not exist.
///
/// Accepted direction: an unreadable fan-out dir makes this false for EVERY oid in that
/// fan-out, including one that is packed or genuinely absent, so such a CID sheds a
/// retryable 503 instead of a 404. That is the fail-closed answer (absence cannot be
/// certified through a directory we cannot read), and a conservative shed, not a leak.
///
/// Cheap: two readdirs plus a couple of opens. It narrows, but does not close, the
/// concurrent-repack TOCTOU: it samples a different instant than the failing cat-file.
fn object_store_readable(repo_path: &Path, sha256_hex: &str) -> bool {
    let objects = repo_path.join("objects");
    // The objects dir itself must be listable; drain the iterator so a mid-listing
    // EACCES/EIO surfaces, not just the initial open.
    let Ok(entries) = std::fs::read_dir(&objects) else {
        return false;
    };
    for entry in entries {
        if entry.is_err() {
            return false;
        }
    }
    // Every pack file and its index must be openable for read. A loose-only store
    // (no pack dir) is fine, since the objects readdir above already proved reachability,
    // but only that NotFound is fine; an unreadable pack dir is not.
    match std::fs::read_dir(objects.join("pack")) {
        Ok(pack_entries) => {
            for entry in pack_entries {
                let Ok(entry) = entry else {
                    return false;
                };
                let path = entry.path();
                if matches!(
                    path.extension().and_then(|s| s.to_str()),
                    Some("pack") | Some("idx")
                ) && std::fs::File::open(&path).is_err()
                {
                    return false;
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return false,
    }
    // Validate the oid BEFORE deriving any path component from it: `get(..2)` alone
    // bounds the length but would admit `..` and other non-hex pairs into a path built
    // from a caller-supplied string. Both of git's object-id widths are accepted:
    // `init_bare` runs `git init --bare --object-format=sha1`, so production oids are 40
    // hex and a 64-only guard would make this whole leg dead code there. A non-oid skips
    // the loose leg and lets the objects/ and pack checks carry the verdict.
    let is_hex_oid =
        matches!(sha256_hex.len(), 40 | 64) && sha256_hex.bytes().all(|b| b.is_ascii_hexdigit());
    if is_hex_oid {
        match std::fs::File::open(objects.join(&sha256_hex[0..2]).join(&sha256_hex[2..])) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
    }
    true
}

/// Is the object store readable AT ALL, independent of any single object?
///
/// [`object_store_readable`] judges readability FOR one oid: when the string is a real
/// 40/64-hex object id it also probes that oid's own loose fan-out directory, so one
/// unreadable `objects/<xx>` (1/256 of the store) makes the verdict false for the oids that
/// live there and true for everything else. Passing the EMPTY STRING deliberately fails
/// that hex-oid guard, which skips the per-oid leg entirely and leaves the `objects/` and
/// `objects/pack` checks to carry the verdict. The skip is not incidental: it is pinned by
/// `object_store_readable_rejects_a_non_hex_sha_without_building_a_path`.
///
/// Callers use this to tell a store-wide fault, where every remaining object fails
/// identically and stopping is the right answer, from an object-scoped one, where stopping
/// forfeits healthy objects. Cheap: two readdirs and a couple of opens, no child spawn.
pub(crate) fn object_store_readable_store_wide(repo_path: &Path) -> bool {
    object_store_readable(repo_path, "")
}

/// Bounded `git cat-file -s` size read for the `GET /ipfs/{cid}` serve path (#173
/// round-10, R1/KTD2): reads the object size WITHOUT its content (so an oversized object
/// is rejected before it is buffered, #173 F6), under
/// [`run_bounded_git`](crate::git::visibility_pack::run_bounded_git) so a wedged size
/// read is reaped at `deadline` instead of pinning the held /ipfs walk admission.
/// `Ok(n)` on success, and otherwise a [`ProbeError`] in the same vocabulary the type and
/// content stages use: a reaped child is `Transient` (retryable), and every other failure
/// goes through [`classify_store_fault`], so it is `Transient` when the object store is
/// not readable and `Deterministic` when it is.
///
/// There is deliberately NO absence value (#173 round 12). This returned
/// `Ok(None)` for every non-timeout failure, which `gate_and_serve` reads as a verified
/// absence and does not taint the search for, so a corrupt object, an unreadable pack, or
/// a failed spawn handed an authorized caller a definitive 404 instead of the retryable
/// 503 tail. Absence is also not this stage's question: the caller has already had a
/// `Present` verdict from [`object_type_bounded`], so an object that cannot be sized here
/// is a fault, not a not-found, and the one honest exception (a concurrent gc between the
/// two stages) is classified by store readability like any other. Making the absence
/// unrepresentable is what keeps the next caller from reintroducing the swallow.
///
/// Takes the shared `deadline` rather than its own timeout so a caller that pairs this
/// size check with a later read spends ONE budget across the pair, not one per stage.
pub fn object_size_bounded(
    git_bin: &str,
    repo_path: &Path,
    sha256_hex: &str,
    deadline: std::time::Instant,
) -> std::result::Result<u64, ProbeError> {
    match crate::git::visibility_pack::run_bounded_git(
        git_bin,
        &["cat-file", "-s", sha256_hex],
        repo_path,
        b"",
        deadline,
    ) {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out);
            text.trim().parse::<u64>().map_err(|e| {
                // git exited 0 but did not print a size: the store answered something
                // this code cannot read, which is a fault and never an absence.
                classify_store_fault(
                    repo_path,
                    sha256_hex,
                    anyhow::anyhow!("unparseable `cat-file -s` output {:?}: {e}", text.trim()),
                )
            })
        }
        // The watchdog reaped the child at `deadline`; retryable whatever the store looks
        // like, so it is routed before readability gets a say (same rule as the content
        // stage in `read_object_bounded`).
        Err(e) if e.is::<crate::git::smart_http::GitServiceTimeout>() => {
            Err(ProbeError::Transient(e))
        }
        Err(e) => Err(classify_store_fault(repo_path, sha256_hex, e)),
    }
}

/// Bounded, reaped variant of [`read_object_content`] for the async `/ipfs` serve
/// path (#174 F3). Same teardown guarantees as [`object_type_bounded`].
pub fn read_object_content_bounded(
    git_bin: &str,
    repo_path: &Path,
    sha256_hex: &str,
    obj_type: &str,
    deadline: std::time::Instant,
) -> Result<Vec<u8>> {
    let (status, stdout, stderr) = crate::git::visibility_pack::run_bounded_git_raw(
        git_bin,
        &["cat-file", obj_type, sha256_hex],
        repo_path,
        &[],
        deadline,
    )?;
    if !status.success() {
        bail!("git cat-file failed: {}", String::from_utf8_lossy(&stderr));
    }
    Ok(stdout)
}

/// Bounded, reaped variant of [`read_object`] (#174 F3): composes [`object_type_bounded`]
/// with [`read_object_content_bounded`] against a single `deadline`, so a caller that
/// needs type+bytes gets one bounded call instead of two unbounded ones.
///
/// Contract:
/// - `Ok(None)` means a VERIFIED absence, never "we could not tell". Every probe or read
///   the store could not honestly serve is a [`ProbeError`], so a caller can distinguish
///   an absent object from an unreadable one.
/// - A content-stage failure lands in the same [`ProbeError`] vocabulary the type stage
///   uses, and by the same rules: a watchdog timeout of the reaped child is `Transient`
///   (retryable), exactly as the type stage classifies that identical failure, and every
///   other content failure goes through [`classify_store_fault`], so it is `Transient` when
///   the object store is not readable and `Deterministic` (terminal) when it is. The timeout
///   is split out first because readability says nothing about a child that was reaped: the
///   store is readable in the common case, which would make one fault retryable at the type
///   stage and terminal at the content stage.
/// - Same process-group teardown guarantees as its two constituents: SIGTERM grace then
///   an unconditional group SIGKILL at `deadline`, with the leader reaped.
///
/// This is SYNCHRONOUS blocking work (child spawn, pipe drain, watchdog join). Async
/// callers must run it under `tokio::task::spawn_blocking`, as `api/ipfs` already does
/// for the two constituents; calling it directly from a runtime task blocks a worker.
pub fn read_object_bounded(
    git_bin: &str,
    repo_path: &Path,
    sha256_hex: &str,
    deadline: std::time::Instant,
) -> std::result::Result<Option<(String, Vec<u8>)>, ProbeError> {
    match object_type_bounded(git_bin, repo_path, sha256_hex, deadline)? {
        None => Ok(None),
        Some(obj_type) => {
            match read_object_content_bounded(git_bin, repo_path, sha256_hex, &obj_type, deadline) {
                Ok(bytes) => Ok(Some((obj_type, bytes))),
                // The watchdog reaped the child at `deadline`. That is the same failure
                // `batch_check_probe` maps to `Transient` at the type stage, and it is
                // retryable regardless of how readable the store is, so it is routed
                // before readability gets a say.
                Err(e)
                    if e.downcast_ref::<crate::git::smart_http::GitServiceTimeout>()
                        .is_some() =>
                {
                    Err(ProbeError::Transient(e))
                }
                Err(e) => Err(classify_store_fault(repo_path, sha256_hex, e)),
            }
        }
    }
}

/// Read a git object by its SHA-256 hex object ID.
///
/// Returns `(object_type, content_bytes)` where `content_bytes` is the raw
/// object content (without the git framing header). The CID served over
/// `/ipfs/<cid>` is computed from these same content bytes via
/// `twigpine_core::cid::Cid::from_git_object_bytes`.
///
/// Returns `None` if the object does not exist in this repo.
#[allow(dead_code)]
pub fn read_object(repo_path: &Path, sha256_hex: &str) -> Result<Option<(String, Vec<u8>)>> {
    let obj_type = match object_type(repo_path, sha256_hex)? {
        Some(t) => t,
        None => return Ok(None),
    };
    let content = read_object_content(repo_path, sha256_hex, &obj_type)?;
    Ok(Some((obj_type, content)))
}

/// Outcome of validating a stored branch-field value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitRefValidationError {
    /// Caller supplied a name that is not a valid local branch name.
    Invalid(String),
    /// Git could not be executed to validate the name.
    GitUnavailable(String),
}

impl std::fmt::Display for GitRefValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(msg) | Self::GitUnavailable(msg) => f.write_str(msg),
        }
    }
}

/// Reject revision shorthands and pseudoref names that are reserved as short names.
fn reject_revision_shorthand(name: &str) -> Option<&'static str> {
    if name == "@" {
        return Some("branch ref must not be a revision shorthand");
    }
    if name.starts_with("@{") {
        return Some("branch ref must not be a reflog revision expression");
    }
    const PSEUDOREFS: &[&str] = &[
        "FETCH_HEAD",
        "ORIG_HEAD",
        "MERGE_HEAD",
        "CHERRY_PICK_HEAD",
        "RERERE_MERGE_HEAD",
        "REBASE_HEAD",
        "REVERT_HEAD",
        "BISECT_HEAD",
        "AUTO_MERGE",
    ];
    if PSEUDOREFS.contains(&name) {
        return Some("branch ref must not be a git pseudoref name");
    }
    None
}

/// Validate a git *branch name* before it is stored or passed to git subprocesses.
/// Enforce the short-name rules, then use `git check-ref-format` on the literal
/// `refs/heads/` name. The fixed prefix makes the argument positional, and full
/// ref mode validates the name independently of the working repository.
///
/// At diff/merge sinks, validated short names are passed as `refs/heads/{name}` so
/// grammar-valid revision shorthands cannot retarget another ref namespace. The
/// merge worktree checks out the local branch name instead, so merge commits
/// advance refs/heads/{target}.
///
/// Storage boundaries call this via [`validate_git_ref_with_git`] with the configured
/// git binary. Sink functions validate the local shape, then run the full git check
/// through the same bounded child budget as the sink, so the property holds for
/// every caller and every row, including legacy rows and any writer that skipped
/// the boundary check.
pub fn validate_git_ref(name: &str) -> std::result::Result<(), GitRefValidationError> {
    validate_git_ref_with_git("git", name)
}

fn validate_git_ref_shape(name: &str) -> std::result::Result<(), GitRefValidationError> {
    if name.is_empty() {
        return Err(GitRefValidationError::Invalid(
            "branch ref must not be empty".into(),
        ));
    }
    if name == "HEAD" || name.starts_with('-') {
        return Err(GitRefValidationError::Invalid(
            "branch ref must not be HEAD or start with '-'".into(),
        ));
    }
    if name.starts_with("refs/") {
        return Err(GitRefValidationError::Invalid(
            "branch ref must be a local branch name, not a fully qualified ref".into(),
        ));
    }
    if name.starts_with("heads/") || name.starts_with("tags/") || name.starts_with("remotes/") {
        return Err(GitRefValidationError::Invalid(
            "branch ref must be a local branch name, not a revision shorthand".into(),
        ));
    }
    if let Some(reason) = reject_revision_shorthand(name) {
        return Err(GitRefValidationError::Invalid(reason.into()));
    }
    Ok(())
}

pub(crate) fn validate_git_ref_with_git(
    git_bin: &str,
    name: &str,
) -> std::result::Result<(), GitRefValidationError> {
    validate_git_ref_shape(name)?;
    let full_ref = local_branch_ref(name);
    // allow-unbounded-git: stateless check-ref-format on a fully qualified ref; no repo acquire or concurrency permit
    let output = Command::new(git_bin)
        .args(["check-ref-format", &full_ref])
        .output()
        .map_err(|e| {
            // allow-unbounded-git: stateless check-ref-format on a fully qualified ref; no repo acquire
            GitRefValidationError::GitUnavailable(format!(
                "failed to run git check-ref-format: {e}"
            ))
        })?;

    if output.status.success() {
        Ok(())
    } else {
        Err(GitRefValidationError::Invalid(
            "branch ref is not a valid Git branch name".into(),
        ))
    }
}

fn map_ref_validation_to_anyhow(which: &str, err: GitRefValidationError) -> anyhow::Error {
    match err {
        GitRefValidationError::Invalid(msg) => {
            anyhow::anyhow!("invalid {which} branch ref: {msg}")
        }
        GitRefValidationError::GitUnavailable(msg) => anyhow::anyhow!("{msg}"),
    }
}

fn guard_refs(
    git_bin: &str,
    repo_path: &Path,
    target_branch: &str,
    source_branch: &str,
    deadline: std::time::Instant,
) -> Result<()> {
    for (which, name) in [("target", target_branch), ("source", source_branch)] {
        validate_git_ref_shape(name).map_err(|e| map_ref_validation_to_anyhow(which, e))?;
        let full_ref = local_branch_ref(name);
        let (status, _, _) = run_merge_child(
            git_bin,
            &["check-ref-format", &full_ref],
            repo_path,
            deadline,
            &[],
        )?;
        if !status.success() {
            return Err(map_ref_validation_to_anyhow(
                which,
                GitRefValidationError::Invalid("branch ref is not a valid Git branch name".into()),
            ));
        }
    }
    Ok(())
}

/// Stored short branch names are passed to git as explicit local-branch refs so a
/// syntax-valid name cannot be reinterpreted as a revision shorthand at the sink.
pub(crate) fn local_branch_ref(short_name: &str) -> String {
    format!("refs/heads/{short_name}")
}

fn append_capped(bytes: &mut Vec<u8>, max_bytes: usize, chunk: &[u8]) -> bool {
    if chunk.len() > max_bytes.saturating_sub(bytes.len()) {
        return false;
    }
    let needed = bytes.len() + chunk.len();
    if needed > bytes.capacity() {
        let doubled = bytes.capacity().saturating_mul(2);
        let target = needed.max(doubled).min(max_bytes);
        bytes.reserve_exact(target.saturating_sub(bytes.len()));
    }
    bytes.extend_from_slice(chunk);
    debug_assert!(bytes.capacity() <= max_bytes);
    true
}

struct CappedPatchOutput {
    bytes: Vec<u8>,
    max_bytes: usize,
    exceeded: bool,
}

impl CappedPatchOutput {
    fn new(max_bytes: usize) -> Self {
        Self {
            bytes: Vec::new(),
            max_bytes,
            exceeded: false,
        }
    }

    fn push_chunk(&mut self, chunk: &[u8]) -> bool {
        if self.exceeded {
            return false;
        }
        if !append_capped(&mut self.bytes, self.max_bytes, chunk) {
            self.exceeded = true;
            return false;
        }
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.bytes.len()
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

fn valid_commit_id(oid: &str) -> bool {
    matches!(oid.len(), 40 | 64) && oid.bytes().all(|b| b.is_ascii_hexdigit())
}

fn guard_commit_ids(target: &str, source: &str) -> Result<()> {
    if !valid_commit_id(target) || !valid_commit_id(source) || target.len() != source.len() {
        bail!("resolved branch tips are not commit object IDs");
    }
    Ok(())
}

pub(crate) fn resolve_branch_tips(
    git_bin: &str,
    repo_path: &Path,
    target_branch: &str,
    source_branch: &str,
    deadline: std::time::Instant,
) -> Result<(String, String)> {
    guard_refs(git_bin, repo_path, target_branch, source_branch, deadline)?;
    let target = format!("{}^{{commit}}", local_branch_ref(target_branch));
    let source = format!("{}^{{commit}}", local_branch_ref(source_branch));
    let (status, stdout, stderr) = crate::git::visibility_pack::run_bounded_git_raw(
        git_bin,
        &["rev-parse", &target, &source],
        repo_path,
        b"",
        deadline,
    )
    .context("failed to resolve branch tips")?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr);
        bail!("git rev-parse failed: {stderr}");
    }
    let lines: Vec<&str> = stdout
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(std::str::from_utf8)
        .collect::<std::result::Result<_, _>>()
        .context("git rev-parse returned non-UTF-8 object IDs")?;
    if lines.len() != 2 {
        bail!("git rev-parse did not return exactly two branch tips");
    }
    let target = lines[0].trim().to_string();
    let source = lines[1].trim().to_string();
    guard_commit_ids(&target, &source)?;
    Ok((target, source))
}

pub(crate) fn branch_diff_commits(
    git_bin: &str,
    repo_path: &Path,
    target_commit: &str,
    source_commit: &str,
    deadline: std::time::Instant,
    max_bytes: usize,
) -> Result<String> {
    guard_commit_ids(target_commit, source_commit)?;
    let range = format!("{target_commit}...{source_commit}");
    let mut output = CappedPatchOutput::new(max_bytes);
    let (status, stderr, _stopped) = crate::git::visibility_pack::run_bounded_git_streaming(
        git_bin,
        &["diff", &range],
        repo_path,
        b"",
        deadline,
        &mut |chunk| output.push_chunk(chunk),
    )
    .context("failed to run git diff")?;
    if output.exceeded {
        return Err(OutputTooLarge { limit: max_bytes }.into());
    }
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr);
        bail!("git diff failed: {stderr}");
    }

    let patch = String::from_utf8_lossy(&output.into_bytes()).into_owned();
    if patch.len() > max_bytes {
        return Err(OutputTooLarge { limit: max_bytes }.into());
    }
    Ok(patch)
}

const DIFF_NAME_FIELD_MAX_BYTES: usize = 64 * 1024;

#[derive(Debug)]
enum DiffNameScanFailure {
    FieldTooLarge,
    Malformed(&'static str),
}

impl DiffNameScanFailure {
    fn into_error(self) -> anyhow::Error {
        match self {
            Self::FieldTooLarge => DiffNameFieldTooLarge {
                limit: DIFF_NAME_FIELD_MAX_BYTES,
            }
            .into(),
            Self::Malformed(reason) => DiffNameScanMalformed(reason).into(),
        }
    }
}

#[derive(Debug)]
enum DiffNameScanState {
    Status,
    SinglePath,
    RenameOld,
    RenameNew { old: Vec<u8> },
}

struct DiffNameScanParser {
    partial: Vec<u8>,
    state: DiffNameScanState,
    failure: Option<DiffNameScanFailure>,
}

impl DiffNameScanParser {
    fn new() -> Self {
        Self {
            partial: Vec::new(),
            state: DiffNameScanState::Status,
            failure: None,
        }
    }

    fn fail(&mut self, failure: DiffNameScanFailure) -> bool {
        self.failure = Some(failure);
        false
    }

    fn push(&mut self, chunk: &[u8], emit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        if self.failure.is_some() {
            return false;
        }
        let mut start = 0;
        for (index, byte) in chunk.iter().enumerate() {
            if *byte != b'\0' {
                continue;
            }
            if !append_capped(
                &mut self.partial,
                DIFF_NAME_FIELD_MAX_BYTES,
                &chunk[start..index],
            ) {
                return self.fail(DiffNameScanFailure::FieldTooLarge);
            }
            start = index + 1;
            let field = std::mem::take(&mut self.partial);
            if !self.complete_field(field, emit) {
                return false;
            }
        }
        if start < chunk.len()
            && !append_capped(
                &mut self.partial,
                DIFF_NAME_FIELD_MAX_BYTES,
                &chunk[start..],
            )
        {
            return self.fail(DiffNameScanFailure::FieldTooLarge);
        }
        true
    }

    fn complete_field(&mut self, field: Vec<u8>, emit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        match std::mem::replace(&mut self.state, DiffNameScanState::Status) {
            DiffNameScanState::Status => {
                if field.is_empty() {
                    return self.fail(DiffNameScanFailure::Malformed("empty status field"));
                }
                self.state = if matches!(field[0], b'R' | b'C') {
                    DiffNameScanState::RenameOld
                } else {
                    DiffNameScanState::SinglePath
                };
                true
            }
            DiffNameScanState::SinglePath => {
                if field.is_empty() {
                    return self.fail(DiffNameScanFailure::Malformed("empty path field"));
                }
                emit(&field)
            }
            DiffNameScanState::RenameOld => {
                if field.is_empty() {
                    return self.fail(DiffNameScanFailure::Malformed("empty rename source"));
                }
                self.state = DiffNameScanState::RenameNew { old: field };
                true
            }
            DiffNameScanState::RenameNew { old } => {
                if field.is_empty() {
                    return self.fail(DiffNameScanFailure::Malformed("empty rename destination"));
                }
                if !emit(&old) {
                    return false;
                }
                emit(&field)
            }
        }
    }

    fn finish(self) -> Result<()> {
        if let Some(failure) = self.failure {
            return Err(failure.into_error());
        }
        if !self.partial.is_empty() {
            return Err(DiffNameScanMalformed("trailing unterminated field").into());
        }
        match self.state {
            DiffNameScanState::Status => Ok(()),
            DiffNameScanState::SinglePath => {
                Err(DiffNameScanMalformed("status without a path").into())
            }
            DiffNameScanState::RenameOld => {
                Err(DiffNameScanMalformed("rename without a source path").into())
            }
            DiffNameScanState::RenameNew { .. } => {
                Err(DiffNameScanMalformed("rename without a destination path").into())
            }
        }
    }
}

/// Stream the repo-relative paths changed by `git diff target...source` and
/// invoke `on_path` for each complete path. Returning false stops the scan.
pub(crate) fn scan_branch_diff_names(
    git_bin: &str,
    repo_path: &Path,
    target_commit: &str,
    source_commit: &str,
    deadline: std::time::Instant,
    on_path: &mut dyn FnMut(&[u8]) -> bool,
) -> Result<()> {
    guard_commit_ids(target_commit, source_commit)?;
    let range = format!("{target_commit}...{source_commit}");
    let mut parser = DiffNameScanParser::new();
    let (status, stderr, stopped) = crate::git::visibility_pack::run_bounded_git_streaming(
        git_bin,
        &["diff", "--name-status", "-z", &range],
        repo_path,
        b"",
        deadline,
        &mut |chunk| parser.push(chunk, on_path),
    )
    .context("failed to run git diff --name-status")?;
    parser.finish()?;
    if !status.success() && !stopped {
        let stderr = String::from_utf8_lossy(&stderr);
        bail!("git diff --name-status failed: {stderr}");
    }
    Ok(())
}

/// How far merge_branch got before failing. The handler reconciles only the
/// phases in which the target ref may have moved.
#[derive(Debug)]
pub enum MergeError {
    BeforeMerge(anyhow::Error),
    Merge(anyhow::Error),
    AfterMerge(anyhow::Error),
}

impl MergeError {
    pub(crate) fn inner(&self) -> &anyhow::Error {
        match self {
            Self::BeforeMerge(e) | Self::Merge(e) | Self::AfterMerge(e) => e,
        }
    }
}

impl std::fmt::Display for MergeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner().fmt(f)
    }
}

impl std::error::Error for MergeError {}

fn run_merge_child(
    git_bin: &str,
    args: &[&str],
    repo_path: &Path,
    deadline: std::time::Instant,
    env: &[(&str, &str)],
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
    if deadline
        .saturating_duration_since(std::time::Instant::now())
        .is_zero()
    {
        return Err(crate::git::smart_http::GitServiceTimeout.into());
    }
    crate::git::visibility_pack::run_bounded_git_raw_with_env(
        git_bin, args, repo_path, b"", deadline, env,
    )
}

/// Deadline-bounded single-ref read using rev-parse's present/absent split.
pub fn read_ref_at_deadline(
    git_bin: &str,
    repo_path: &Path,
    ref_name: &str,
    deadline: std::time::Instant,
) -> Result<Option<String>> {
    let (status, stdout, stderr) = run_merge_child(
        git_bin,
        &["rev-parse", "--verify", "--quiet", ref_name],
        repo_path,
        deadline,
        &[],
    )?;
    match status.code() {
        Some(0) => {
            let sha = String::from_utf8(stdout)
                .context("git rev-parse output is not utf-8")?
                .trim()
                .to_string();
            Ok((!sha.is_empty()).then_some(sha))
        }
        Some(1) if stderr.is_empty() => Ok(None),
        Some(1) => bail!(
            "git rev-parse --verify {ref_name} could not read the ref: {}",
            String::from_utf8_lossy(&stderr).trim()
        ),
        _ => bail!(
            "git rev-parse --verify {ref_name} failed: {}",
            String::from_utf8_lossy(&stderr).trim()
        ),
    }
}

/// Deadline-bounded compare-and-swap ref write. A nonzero exit is an error:
/// after a merge failure the caller must know whether the rewind landed.
pub fn update_ref_at_deadline(
    git_bin: &str,
    repo_path: &Path,
    ref_name: &str,
    new_value: &str,
    old_value: &str,
    deadline: std::time::Instant,
) -> Result<()> {
    let (status, _, stderr) = run_merge_child(
        git_bin,
        &["update-ref", ref_name, new_value, old_value],
        repo_path,
        deadline,
        &[],
    )?;
    if !status.success() {
        bail!(
            "git update-ref {ref_name} failed: {}",
            String::from_utf8_lossy(&stderr).trim()
        );
    }
    Ok(())
}

/// Merge source_branch into target_branch in a bare repo using a temporary worktree,
/// with every child on the supplied deadline. Returns the new merge commit hash.
pub fn merge_branch(
    git_bin: &str,
    repo_path: &Path,
    target_branch: &str,
    source_branch: &str,
    author_did: &str,
    pr_title: &str,
    deadline: std::time::Instant,
) -> std::result::Result<String, MergeError> {
    guard_refs(git_bin, repo_path, target_branch, source_branch, deadline)
        .map_err(MergeError::BeforeMerge)?;
    let source_ref = local_branch_ref(source_branch);
    let target_ref = local_branch_ref(target_branch);
    let worktree_path = repo_path.join("_merge_worktree");

    let remove_worktree = || {
        // Two --force flags, not one. A single --force refuses a LOCKED worktree
        // ("cannot remove a locked working tree") and `git worktree prune` skips
        // locked registrations too, so with one flag a locked leftover survives
        // the whole cleanup and wedges this endpoint for good. With both flags a
        // separate prune adds nothing: over every leftover state that can reach
        // here (registered/unregistered x directory present/gone/locked/corrupt)
        // `remove -f -f` plus the removal below already clears the registration.
        match run_merge_child(
            git_bin,
            &[
                "worktree",
                "remove",
                "--force",
                "--force",
                "_merge_worktree",
            ],
            repo_path,
            deadline,
            &[],
        ) {
            Ok((status, _, stderr)) if !status.success() => {
                tracing::warn!(
                    stderr = %String::from_utf8_lossy(&stderr),
                    "merge worktree cleanup failed"
                );
            }
            Err(e) => {
                tracing::warn!(err = %e, "merge worktree cleanup failed");
            }
            _ => {}
        }
        let _ = std::fs::remove_dir_all(&worktree_path);
    };

    // Clean up any leftover worktree. This cannot be gated on the directory
    // existing: a registration whose directory is gone is the one state
    // `worktree add` refuses outright ("missing but already registered"), and
    // it is reachable from the cleanup above, so gating on .exists() would let
    // one failed removal wedge every later merge on this repo.
    remove_worktree();

    // The merge must land on the LOCAL target branch, so the worktree has to end
    // up attached to exactly refs/heads/{target}. validate_git_ref proves
    // branch-name grammar only: it does not prove refs/heads/{target} exists,
    // and it cannot stop git's revision DWIM rules from resolving the same
    // short name in another namespace (refs/tags/{name}, refs/remotes/...). If
    // DWIM won, `worktree add` would check out a detached HEAD at the foreign
    // ref, the merge would succeed on that disposable HEAD, and cleanup would
    // discard the commit without ever advancing refs/heads/{target}.
    //
    // (1) Require the exact local ref before creating the worktree. show-ref
    // --verify matches the full refname literally — no DWIM, no abbreviation —
    // so a same-named tag with no local branch fails here instead of being
    // silently resolved.
    let target_exists = run_merge_child(
        git_bin,
        &["show-ref", "--verify", "--quiet", &target_ref],
        repo_path,
        deadline,
        &[],
    )
    .map_err(MergeError::BeforeMerge)?;
    if !target_exists.0.success() {
        return Err(MergeError::BeforeMerge(anyhow::anyhow!(
            "target branch {target_ref} does not exist as a local branch"
        )));
    }

    // (2) Check out the local target branch in the worktree. The bare short
    // name is what makes git attach HEAD to the branch (passing
    // refs/heads/{name} would detach, so a successful merge would not advance
    // refs/heads/{target}); step (1) guarantees the branch exists, so an
    // attached checkout is the only acceptable outcome — verified right below.
    let wt = run_merge_child(
        git_bin,
        &["worktree", "add", "_merge_worktree", target_branch],
        repo_path,
        deadline,
        &[],
    )
    .map_err(MergeError::BeforeMerge)?;
    if !wt.0.success() {
        return Err(MergeError::BeforeMerge(anyhow::anyhow!(
            "git worktree add failed: {}",
            String::from_utf8_lossy(&wt.2)
        )));
    }

    // The worktree's HEAD must be a symbolic ref to exactly refs/heads/{target}.
    // A detached or differently-attached HEAD means git resolved the name as
    // something other than the local target branch; a merge committed on it
    // would be thrown away by cleanup, so refuse before merging rather than
    // relying on any denylist of symbolic shapes.
    let head_ref = run_merge_child(
        git_bin,
        &["symbolic-ref", "--quiet", "HEAD"],
        &worktree_path,
        deadline,
        &[],
    )
    .map_err(MergeError::BeforeMerge)?;
    let head_ref_name = String::from_utf8_lossy(&head_ref.1).trim().to_string();
    if !head_ref.0.success() || head_ref_name != target_ref {
        remove_worktree();
        return Err(MergeError::BeforeMerge(anyhow::anyhow!(
            "merge worktree is not attached to {target_ref} (HEAD is {head_ref_name:?})"
        )));
    }

    let author_email = format!("{}@gitlawb", author_did);
    let merge_message = format!(
        "Merge branch '{}' into {} ({})",
        source_branch, target_branch, pr_title
    );
    let merge = run_merge_child(
        git_bin,
        &["merge", "--no-ff", &source_ref, "-m", &merge_message],
        &worktree_path,
        deadline,
        &[
            ("GIT_AUTHOR_NAME", author_did),
            ("GIT_AUTHOR_EMAIL", &author_email),
            ("GIT_COMMITTER_NAME", author_did),
            ("GIT_COMMITTER_EMAIL", &author_email),
        ],
    );

    // Always remove worktree while deadline budget remains, including when the
    // merge child itself was killed or never spawned. A skipped or failed
    // cleanup is healed by the leading cleanup on the next merge.
    remove_worktree();
    let merge = merge.map_err(MergeError::Merge)?;

    let success = merge.0.success();
    let merge_stderr = String::from_utf8_lossy(&merge.2).into_owned();

    if !success {
        return Err(MergeError::Merge(anyhow::anyhow!(
            "git merge failed: {merge_stderr}"
        )));
    }

    // (3) The merge only counts if the exact target ref now points at a commit.
    // Plain `rev-parse` echoes an unresolvable token back on stdout with a
    // nonzero exit status, so an unchecked call here would hand the literal
    // string "refs/heads/{target}" upward as an apparently valid merge SHA and
    // the caller would mark the PR merged and fire the webhook. --verify plus
    // ^{commit} plus an explicit status check turn "target ref missing or not a
    // commit" into a hard failure before any of that happens.
    let verify_spec = format!("{target_ref}^{{commit}}");
    let head = run_merge_child(
        git_bin,
        &["rev-parse", "--verify", &verify_spec],
        repo_path,
        deadline,
        &[],
    )
    .map_err(MergeError::AfterMerge)?;
    if !head.0.success() {
        return Err(MergeError::AfterMerge(anyhow::anyhow!(
            "merge completed but {target_ref} does not resolve to a commit: {}",
            String::from_utf8_lossy(&head.2)
        )));
    }

    Ok(String::from_utf8_lossy(&head.1).trim().to_string())
}

/// Resolve a repo disk path: {repos_dir}/{owner_slug}/{repo_name}.git
///
/// UNVALIDATED, and test-only for that reason. It performs the bare join with no
/// allowlist, no containment check and no component walk, so it accepts an empty
/// or traversal-bearing name. Production code must use
/// `git::repo_store::validated_repo_disk_path`; the last production caller was
/// `fork_repo`, which used this and turned a `{"name":""}` request into a repo
/// row at `<repos_dir>/<owner_slug>/.git`. The `cfg(test)` is the guard: a new
/// production caller fails to compile rather than silently skipping the barrier.
///
/// Tests keep it because a fixture that must escape `repos_dir` cannot be built
/// with the validated form.
#[cfg(test)]
pub fn repo_disk_path(repos_dir: &Path, owner_did: &str, repo_name: &str) -> std::path::PathBuf {
    // Sanitize the DID for use as a directory name
    let owner_slug = owner_did.replace([':', '/'], "_");
    repos_dir.join(owner_slug).join(format!("{repo_name}.git"))
}

#[cfg(test)]
mod tests {
    use super::merge_branch;
    use std::path::Path;
    use std::process::Command;

    use super::{validate_git_ref, validate_git_ref_with_git, GitRefValidationError};

    #[cfg(unix)]
    fn write_fake_git(path: &Path, body: &str) {
        crate::test_support::write_fake_git(path, body);
    }

    #[cfg(unix)]
    fn bare_merge_fixture(conflict: bool) -> (tempfile::TempDir, std::path::PathBuf, String) {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        let g = |args: &[&str], dir: &Path| {
            let out = Command::new("git")
                .args(args)
                .current_dir(dir)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        g(&["init", "-q"], &work);
        g(&["config", "user.email", "t@t"], &work);
        g(&["config", "user.name", "t"], &work);
        std::fs::write(work.join("base.txt"), b"base\n").unwrap();
        g(&["add", "."], &work);
        g(&["commit", "-qm", "base"], &work);
        let main = {
            let out = Command::new("git")
                .args(["symbolic-ref", "--short", "HEAD"])
                .current_dir(&work)
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        g(&["checkout", "-q", "-b", "feature"], &work);
        if conflict {
            std::fs::write(work.join("base.txt"), b"feature\n").unwrap();
        } else {
            std::fs::write(work.join("feat.txt"), b"feat\n").unwrap();
        }
        g(&["add", "."], &work);
        g(&["commit", "-qm", "feat"], &work);
        g(&["checkout", "-q", &main], &work);
        if conflict {
            std::fs::write(work.join("base.txt"), b"main\n").unwrap();
            g(&["add", "."], &work);
            g(&["commit", "-qm", "main"], &work);
        }

        let bare = td.path().join("bare.git");
        g(
            &[
                "clone",
                "--bare",
                "-q",
                work.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
            td.path(),
        );
        (td, bare, main)
    }

    #[cfg(unix)]
    fn rev_parse(repo_path: &Path, spec: &str) -> String {
        let out = Command::new("git")
            .args(["rev-parse", spec])
            .current_dir(repo_path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git rev-parse {spec}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[cfg(unix)]
    fn merge_call_deadline(secs: u64) -> std::time::Instant {
        std::time::Instant::now() + std::time::Duration::from_secs(secs)
    }

    #[cfg(unix)]
    #[test]
    fn merge_branch_hung_merge_times_out_without_moving_the_target() {
        use crate::test_support::git_shim;

        let (_td, bare, main) = bare_merge_fixture(false);
        let before = rev_parse(&bare, &format!("refs/heads/{main}"));
        let shim = git_shim::create(
            "gl-merge-hang-git",
            git_shim::Behavior::HangSubcommand("merge"),
        );
        let started = std::time::Instant::now();
        let result = merge_branch(
            shim.to_str().unwrap(),
            &bare,
            &main,
            "feature",
            "did:key:zMergeTest",
            "t",
            merge_call_deadline(1),
        );
        let elapsed = started.elapsed();

        assert!(
            matches!(&result, Err(super::MergeError::Merge(e)) if e.downcast_ref::<crate::git::smart_http::GitServiceTimeout>().is_some()),
            "a hung merge child must be a merge-phase timeout, got {result:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(6),
            "the bounded child must stop long before the shim's 30s hang: {elapsed:?}"
        );
        assert_eq!(
            rev_parse(&bare, &format!("refs/heads/{main}")),
            before,
            "a merge killed before it committed must leave the target unmoved"
        );
    }

    #[cfg(unix)]
    #[test]
    fn merge_branch_commit_then_hang_reports_that_the_merge_may_have_moved() {
        use crate::test_support::git_shim;

        let (_td, bare, main) = bare_merge_fixture(false);
        let before = rev_parse(&bare, &format!("refs/heads/{main}"));
        let shim = git_shim::create(
            "gl-merge-commit-hang-git",
            git_shim::Behavior::CommitThenHang("merge"),
        );
        let result = merge_branch(
            shim.to_str().unwrap(),
            &bare,
            &main,
            "feature",
            "did:key:zMergeTest",
            "t",
            merge_call_deadline(1),
        );

        assert!(
            matches!(&result, Err(super::MergeError::Merge(e)) if e.downcast_ref::<crate::git::smart_http::GitServiceTimeout>().is_some()),
            "a merge killed after committing must be a merge-phase timeout, got {result:?}"
        );
        assert!(
            shim.parent().unwrap().join("committed").exists(),
            "the shim must prove the merge committed before it hung"
        );
        assert_ne!(
            rev_parse(&bare, &format!("refs/heads/{main}")),
            before,
            "the target must have moved, or the reconcile case this feeds would be vacuous"
        );
    }

    #[cfg(unix)]
    #[test]
    fn merge_branch_hung_premerge_child_is_before_merge_and_never_merges() {
        use crate::test_support::git_shim;

        let (_td, bare, main) = bare_merge_fixture(false);
        let before = rev_parse(&bare, &format!("refs/heads/{main}"));
        let shim = git_shim::create(
            "gl-merge-worktree-hang-git",
            git_shim::Behavior::HangSubcommand("worktree"),
        );
        let started = std::time::Instant::now();
        let result = merge_branch(
            shim.to_str().unwrap(),
            &bare,
            &main,
            "feature",
            "did:key:zMergeTest",
            "t",
            merge_call_deadline(1),
        );
        let elapsed = started.elapsed();

        assert!(
            matches!(&result, Err(super::MergeError::BeforeMerge(e)) if e.downcast_ref::<crate::git::smart_http::GitServiceTimeout>().is_some()),
            "a hung pre-merge child must be a before-merge timeout, got {result:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(9),
            "the pre-merge children must be bounded, got {elapsed:?}"
        );
        assert_eq!(
            rev_parse(&bare, &format!("refs/heads/{main}")),
            before,
            "the merge must not run after a pre-merge timeout"
        );
    }

    #[cfg(unix)]
    #[test]
    fn merge_branch_expired_deadline_spawns_no_git_child() {
        use crate::test_support::git_shim;

        let (_td, bare, main) = bare_merge_fixture(false);
        let log = _td.path().join("subcommands.log");
        let shim = git_shim::create(
            "gl-merge-expired-git",
            git_shim::Behavior::LogSubcommands(&log),
        );
        let result = merge_branch(
            shim.to_str().unwrap(),
            &bare,
            &main,
            "feature",
            "did:key:zMergeTest",
            "t",
            std::time::Instant::now(),
        );

        assert!(
            matches!(&result, Err(super::MergeError::BeforeMerge(e)) if e.downcast_ref::<crate::git::smart_http::GitServiceTimeout>().is_some()),
            "an expired deadline must refuse before the first spawn, got {result:?}"
        );
        let spawned = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(
            spawned.is_empty(),
            "an expired deadline must spawn no child, spawned: {spawned:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn merge_branch_slow_but_completing_merge_keeps_identity_and_parents() {
        use crate::test_support::git_shim;

        let (_td, bare, main) = bare_merge_fixture(false);
        let shim = git_shim::create("gl-merge-delay-git", git_shim::Behavior::Delay(1500));
        let author = "did:key:zMergeIdentity";
        let merged = merge_branch(
            shim.to_str().unwrap(),
            &bare,
            &main,
            "feature",
            author,
            "identity title",
            merge_call_deadline(15),
        )
        .expect("a merge whose children complete inside the deadline must succeed");

        let parents = Command::new("git")
            .args([
                "rev-list",
                "--parents",
                "-n",
                "1",
                &format!("refs/heads/{main}"),
            ])
            .current_dir(&bare)
            .output()
            .unwrap();
        assert!(parents.status.success());
        assert_eq!(
            String::from_utf8_lossy(&parents.stdout)
                .split_whitespace()
                .count(),
            3,
            "the new tip must be a merge commit with two parents"
        );
        assert_eq!(rev_parse(&bare, &format!("refs/heads/{main}")), merged);
        let identity = Command::new("git")
            .args(["log", "-1", "--format=%an%n%ae%n%cn%n%ce", &merged])
            .current_dir(&bare)
            .output()
            .unwrap();
        assert!(identity.status.success());
        let identity_text = String::from_utf8_lossy(&identity.stdout);
        let lines: Vec<_> = identity_text.lines().collect();
        assert_eq!(
            lines,
            vec![
                author,
                &format!("{author}@gitlawb"),
                author,
                &format!("{author}@gitlawb")
            ],
            "the merge commit must use the requested author and committer identity"
        );
    }

    #[cfg(unix)]
    #[test]
    fn merge_branch_conflict_stays_a_plain_merge_failure_and_does_not_move_target() {
        let (_td, bare, main) = bare_merge_fixture(true);
        let before = rev_parse(&bare, &format!("refs/heads/{main}"));
        let result = merge_branch(
            "git",
            &bare,
            &main,
            "feature",
            "did:key:zMergeTest",
            "t",
            merge_call_deadline(10),
        );

        assert!(
            matches!(&result, Err(super::MergeError::Merge(e)) if e.downcast_ref::<crate::git::smart_http::GitServiceTimeout>().is_none()),
            "a conflict must stay a non-timeout merge failure, got {result:?}"
        );
        assert_eq!(
            rev_parse(&bare, &format!("refs/heads/{main}")),
            before,
            "a conflicting merge must leave the target unmoved"
        );
        assert!(
            !bare.join("_merge_worktree").exists(),
            "the worktree must be removed after a merge conflict"
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_ref_at_deadline_distinguishes_missing_from_unreadable() {
        let (_td, bare, main) = bare_merge_fixture(false);
        let target = format!("refs/heads/{main}");
        let deadline = merge_call_deadline(5);
        assert_eq!(
            super::read_ref_at_deadline("git", &bare, "refs/heads/absent", deadline)
                .expect("a missing ref is a verified absence"),
            None
        );

        std::fs::write(bare.join(&target), "corrupt\n").unwrap();
        assert!(
            super::read_ref_at_deadline("git", &bare, &target, deadline).is_err(),
            "an unreadable ref must be an error, never the same None as a missing ref"
        );
    }

    #[cfg(unix)]
    #[test]
    fn update_ref_at_deadline_passes_the_old_value_as_a_cas_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("args.log");
        let script = tmp.path().join("git");
        write_fake_git(
            &script,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}'\nexit 0\n",
                log.display()
            ),
        );

        super::update_ref_at_deadline(
            script.to_str().unwrap(),
            tmp.path(),
            "refs/heads/main",
            "newtip",
            "oldtip",
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .expect("the fake update-ref succeeds");
        assert_eq!(
            std::fs::read_to_string(&log).unwrap().trim(),
            "update-ref refs/heads/main newtip oldtip",
            "the rewind must compare the observed tip before replacing it"
        );
    }

    #[cfg(unix)]
    #[test]
    fn merge_branch_uses_the_configured_git_binary_for_every_child() {
        use crate::test_support::git_shim;

        let (_td, bare, main) = bare_merge_fixture(false);
        let log = _td.path().join("subcommands.log");
        let shim = git_shim::create("gl-merge-log-git", git_shim::Behavior::LogSubcommands(&log));
        merge_branch(
            shim.to_str().unwrap(),
            &bare,
            &main,
            "feature",
            "did:key:zMergeTest",
            "t",
            merge_call_deadline(15),
        )
        .expect("the forwarding shim must complete the merge");

        let logged_text = std::fs::read_to_string(&log).expect("the shim must log every child");
        let logged: Vec<_> = logged_text.lines().collect();
        assert_eq!(
            logged,
            vec![
                "check-ref-format",
                "check-ref-format",
                "worktree",
                "show-ref",
                "worktree",
                "symbolic-ref",
                "merge",
                "worktree",
                "rev-parse"
            ],
            "every merge child, including validation and both cleanups, must use the configured git binary"
        );
    }

    #[cfg(unix)]
    #[test]
    fn merge_branch_after_a_killed_merge_heals_the_worktree_on_the_next_call() {
        use crate::test_support::git_shim;

        let (_td, bare, main) = bare_merge_fixture(false);
        let shim = git_shim::create(
            "gl-merge-heal-hang-git",
            git_shim::Behavior::HangSubcommand("merge"),
        );
        let first = merge_branch(
            shim.to_str().unwrap(),
            &bare,
            &main,
            "feature",
            "did:key:zMergeTest",
            "t",
            merge_call_deadline(1),
        );
        match first {
            Err(super::MergeError::Merge(err)) => assert!(
                err.downcast_ref::<crate::git::smart_http::GitServiceTimeout>()
                    .is_some(),
                "the first failure must be the merge-phase deadline, got: {err:#}"
            ),
            other => panic!("the first merge must fail in the merge phase, got: {other:?}"),
        }
        assert!(
            shim.parent().unwrap().join("hung").exists(),
            "the shim must have reached the hung merge, or the retry proves nothing"
        );
        let worktrees = Command::new("git")
            .args(["worktree", "list", "--porcelain"])
            .current_dir(&bare)
            .output()
            .expect("list worktrees before retry");
        assert!(
            String::from_utf8_lossy(&worktrees.stdout).contains("_merge_worktree"),
            "the timed-out merge must leave its worktree registered for the retry to heal: {}",
            String::from_utf8_lossy(&worktrees.stdout)
        );
        drop(shim);

        merge_branch(
            "git",
            &bare,
            &main,
            "feature",
            "did:key:zMergeTest",
            "t",
            merge_call_deadline(10),
        )
        .expect("the next merge must heal a leftover worktree registration");
    }

    #[test]
    fn validate_git_ref_accepts_normal_branch_names() {
        for good in [
            "main",
            "feature/foo",
            "release-1.2",
            "v1.0.0",
            "user/fix-bug",
            "feature@",
            "user@host",
        ] {
            assert!(
                validate_git_ref(good).is_ok(),
                "{good:?} should be accepted"
            );
        }
    }

    #[test]
    fn validate_git_ref_rejects_option_injection_and_malformed_refs() {
        for bad in [
            "",
            "HEAD",
            "@",
            "@{-1}",
            "FETCH_HEAD",
            "MERGE_HEAD",
            "feature.",
            "feature/x.",
            "refs/heads/main",
            "refs/tags/v1",
            "refs/heads/--output=/tmp/x",
            "heads/main",
            "tags/v1",
            "remotes/origin/main",
            "--output=/tmp/x",
            "-rf",
            "a b",
            "a..b",
            "a~b",
            "refs/heads/@{x}",
            "foo.lock",
            "/leading",
            "trailing/",
            "a//b",
        ] {
            let err = validate_git_ref(bad).expect_err("{bad:?} should be rejected");
            assert!(
                matches!(err, GitRefValidationError::Invalid(_)),
                "{bad:?} should be an invalid-name rejection, got {err:?}"
            );
        }
    }

    #[test]
    fn validate_git_ref_spawn_failure_is_git_unavailable_not_invalid() {
        let err = validate_git_ref_with_git("/nonexistent/gitlawb-git", "main")
            .expect_err("missing git binary should fail");
        assert!(
            matches!(err, GitRefValidationError::GitUnavailable(_)),
            "spawn failure must not be classified as invalid input, got {err:?}"
        );
    }

    /// #26 split 1/4: a bare repo this node creates must KEEP REFLOGS, because
    /// the durable-outbox reconcile has no other way to prove that a stranded
    /// transition actually landed. `core.logAllRefUpdates` defaults to false for
    /// bare repos, so without the explicit config a crashed push is unrecoverable
    /// — the reconcile can see where a ref points, never how it got there.
    ///
    /// MUTATION (RED): drop the `git config core.logAllRefUpdates` call in
    /// `init_bare` and no `logs/refs/heads/main` file appears.
    #[test]
    fn init_bare_keeps_reflogs_so_a_landing_can_be_proven() {
        let td = tempfile::TempDir::new().unwrap();
        let bare = td.path().join("repo.git");
        super::init_bare(&bare).unwrap();

        // Build a commit and move a ref onto it, the way receive-pack would.
        let run = |args: &[&str]| -> String {
            let out = Command::new("git")
                .args(args)
                .current_dir(&bare)
                .stdin(std::process::Stdio::null())
                .env("GIT_AUTHOR_NAME", "test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        let tree = run(&["mktree"]);
        let commit = run(&["commit-tree", &tree, "-m", "root"]);
        run(&["update-ref", "refs/heads/main", &commit]);

        let entries = super::ref_reflog_entries(&bare, "refs/heads/main")
            .unwrap()
            .expect("a repo created by init_bare keeps a reflog for its refs");
        assert_eq!(entries.len(), 1, "one update, one entry");
        assert_eq!(
            entries[0].old_sha, "0000000000000000000000000000000000000000",
            "the entry records where the ref came FROM — the half a current-SHA \
             check can never recover"
        );
        assert_eq!(entries[0].new_sha, commit);
        assert!(
            entries[0].at > 0,
            "the entry is timestamped, so proof can be required to postdate the intent"
        );
    }

    /// One reflog record. Fixed-width `i` and timestamp keep every filler line the
    /// same length, so the test below can place the window boundary on an exact
    /// byte.
    fn reflog_line(old: &str, new: &str, at: i64, msg: &str) -> String {
        format!("{old} {new} tester <tester@example.com> {at} +0000\tpush: {msg}\n")
    }

    fn filler_line(i: usize, pad: usize) -> String {
        reflog_line(
            &format!("{:040x}", i),
            &format!("{:040x}", i + 1),
            1_600_000_000,
            &format!("filler {i:06}{}", "x".repeat(pad)),
        )
    }

    /// The bound is a ceiling on the READ, not on the proof: a ref hammered with
    /// far more updates than the tail window can hold still yields its recent
    /// entries, which is the only region the landing gate ever accepts from. And
    /// the record the window CUTS THROUGH must be discarded whole, never
    /// half-parsed.
    ///
    /// The file is laid out so the window boundary lands 20 bytes into a record's
    /// old SHA — the hazardous alignment, where the surviving suffix still has
    /// enough fields to tokenize and would yield a 20-character "old SHA" as a
    /// bogus `old -> new` pair. Landing proof is an exact pair match, so a bogus
    /// pair is a fabricated proof.
    ///
    /// MUTATION (RED): read the first `REFLOG_TAIL_BYTES` instead of the last and
    /// the recent entry disappears; keep the leading partial line instead of
    /// discarding it and the 20-character SHA appears.
    #[test]
    fn ref_reflog_entries_reads_whole_records_from_the_recent_tail() {
        let td = tempfile::TempDir::new().unwrap();
        let bare = td.path().join("repo.git");
        super::init_bare(&bare).unwrap();

        let window = super::REFLOG_TAIL_BYTES as usize;
        // The record the boundary will slice, and the recent one a reconcile
        // would actually be looking for.
        let hazard = reflog_line(&"a".repeat(40), &"b".repeat(40), 1_700_000_000, "hazard");
        let recent = reflog_line(&"c".repeat(40), &"d".repeat(40), 1_700_009_999, "recent");

        // Everything from the hazard record to EOF must measure exactly
        // `window + 20`, so the read starts 20 bytes into the hazard's old SHA.
        let tail_target = window + 20;
        let needed = tail_target - hazard.len() - recent.len();
        let base = filler_line(0, 0).len();
        assert!(needed > 2 * base, "layout math needs room for filler");
        let full = needed / base - 1;
        let pad = needed - (full + 1) * base;
        let mut tail = hazard.clone();
        for i in 0..full {
            tail.push_str(&filler_line(i, 0));
        }
        tail.push_str(&filler_line(full, pad));
        tail.push_str(&recent);
        assert_eq!(
            tail.len(),
            tail_target,
            "the tail must measure exactly window + 20 for the boundary to land \
             inside the hazard record's old SHA"
        );

        // Anything before the hazard record is outside the window entirely.
        let mut body = String::new();
        for i in 0..8 {
            body.push_str(&filler_line(1_000 + i, 0));
        }
        let lead = body.len();
        body.push_str(&tail);

        let log_path = bare.join("logs/refs/heads/busy");
        std::fs::create_dir_all(log_path.parent().unwrap()).unwrap();
        std::fs::write(&log_path, &body).unwrap();
        assert_eq!(
            body.len() - window,
            lead + 20,
            "the read must begin 20 bytes into the hazard record"
        );

        let entries = super::ref_reflog_entries(&bare, "refs/heads/busy")
            .unwrap()
            .expect("the reflog exists");

        // The tail is what got read.
        let last = entries.last().expect("the window holds whole records");
        assert_eq!(
            (last.old_sha.as_str(), last.new_sha.as_str(), last.at),
            (
                "c".repeat(40).as_str(),
                "d".repeat(40).as_str(),
                1_700_009_999
            ),
            "the newest entry — the only region the landing gate accepts — survives \
             the bound intact"
        );
        assert!(
            entries.len() < body.lines().count(),
            "the read is bounded: not every record in the file is parsed"
        );

        // And the sliced record was dropped rather than half-parsed. Both halves
        // matter: no truncated SHA may appear, and the hazard's pair must not be
        // reconstructed from a partial line either.
        for e in &entries {
            assert_eq!(
                e.old_sha.len(),
                40,
                "a partial record was parsed into a bogus old SHA: {e:?}"
            );
            assert_eq!(e.new_sha.len(), 40, "a partial record was parsed: {e:?}");
        }
        assert!(
            !entries.iter().any(|e| e.new_sha == "b".repeat(40)),
            "the record the window cut through must not contribute a pair at all"
        );
    }

    /// The safe direction of the same bound. An entry that sits only in the
    /// discarded older region reads as absent, and absent means UNPROVEN — the
    /// reconcile leaves such a row where it is instead of promoting it, which is
    /// the failure mode a bounded read is allowed to have.
    #[test]
    fn an_entry_older_than_the_reflog_tail_reads_as_unproven() {
        let td = tempfile::TempDir::new().unwrap();
        let bare = td.path().join("repo.git");
        super::init_bare(&bare).unwrap();

        // The sought pair is written FIRST, then buried under enough later
        // updates to push it clear out of the window.
        let buried = ("c".repeat(40), "d".repeat(40), 1_650_000_000i64);
        let log_path = bare.join("logs/refs/heads/buried");
        std::fs::create_dir_all(log_path.parent().unwrap()).unwrap();
        let mut body = reflog_line(&buried.0, &buried.1, buried.2, "the buried landing");
        let mut i = 0;
        while body.len() <= super::REFLOG_TAIL_BYTES as usize * 2 {
            body.push_str(&filler_line(i, 0));
            i += 1;
        }
        std::fs::write(&log_path, &body).unwrap();

        let entries = super::ref_reflog_entries(&bare, "refs/heads/buried")
            .unwrap()
            .expect("the reflog exists");
        assert!(
            !entries
                .iter()
                .any(|e| e.old_sha == buried.0 && e.new_sha == buried.1),
            "an entry outside the tail window is simply not seen — the caller then \
             treats the landing as unproven and leaves the row alone, never the \
             other way round"
        );
    }

    /// A ref with no reflog reads as `None` — "no evidence", which callers must
    /// treat as unproven rather than as proof of nothing having happened.
    #[test]
    fn ref_reflog_entries_is_none_when_the_repo_kept_no_log() {
        let td = tempfile::TempDir::new().unwrap();
        let bare = td.path().join("repo.git");
        super::init_bare(&bare).unwrap();
        assert!(
            super::ref_reflog_entries(&bare, "refs/heads/never-existed")
                .unwrap()
                .is_none(),
            "a missing reflog is None, not an empty proof set"
        );
        // A name that could climb out of `logs/` is refused outright.
        assert!(
            super::ref_reflog_entries(&bare, "../../etc/passwd").is_err(),
            "reflog lookups take a ref name off a DB row, so the path is re-checked"
        );
    }

    fn run_git_ok(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn write_and_commit(dir: &Path, rel: &str, bytes: &[u8], message: &str) {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, bytes).unwrap();
        run_git_ok(dir, &["add", rel]);
        run_git_ok(dir, &["commit", "-qm", message]);
    }

    fn seeded_diff_repo() -> (tempfile::TempDir, String) {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path();
        run_git_ok(work, &["init", "-q"]);
        run_git_ok(work, &["config", "user.email", "t@t"]);
        run_git_ok(work, &["config", "user.name", "t"]);
        write_and_commit(work, "base.txt", b"base\n", "base");
        let main = {
            let o = Command::new("git")
                .args(["symbolic-ref", "--short", "HEAD"])
                .current_dir(work)
                .output()
                .unwrap();
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        run_git_ok(work, &["checkout", "-q", "-b", "feature"]);
        write_and_commit(work, "secret/x.txt", b"secret\n", "feat");
        (td, main)
    }

    fn diff_deadline() -> std::time::Instant {
        std::time::Instant::now() + std::time::Duration::from_secs(5)
    }

    fn test_oid(byte: char) -> String {
        byte.to_string().repeat(40)
    }

    fn scan_names(repo: &Path, target: &str, source: &str) -> Vec<String> {
        let mut names = Vec::new();
        super::scan_branch_diff_names("git", repo, target, source, diff_deadline(), &mut |path| {
            names.push(String::from_utf8_lossy(path).into_owned());
            true
        })
        .unwrap();
        names
    }

    #[test]
    fn branch_diff_scan_lists_changed_paths_and_small_patch() {
        let (td, main) = seeded_diff_repo();
        let work = td.path();
        let (target, source) =
            super::resolve_branch_tips("git", work, &main, "feature", diff_deadline()).unwrap();

        let names = scan_names(work, &target, &source);
        assert!(
            names.iter().any(|p| p == "secret/x.txt"),
            "expected secret/x.txt in changed paths, got {names:?}"
        );
        assert!(
            !names.iter().any(|p| p == "base.txt"),
            "unchanged file must not appear: {names:?}"
        );
        let patch =
            super::branch_diff_commits("git", work, &target, &source, diff_deadline(), 1024 * 1024)
                .unwrap();
        assert!(patch.contains("\n+secret\n"));
    }

    #[test]
    fn diff_name_parser_accepts_fields_split_at_every_boundary() {
        let record = b"M\0alpha\0R100\0old\0new\0C100\0copy-old\0copy-new\0";
        let expected = ["alpha", "old", "new", "copy-old", "copy-new"];
        for split in 0..=record.len() {
            let mut parser = super::DiffNameScanParser::new();
            let mut seen = Vec::new();
            assert!(parser.push(&record[..split], &mut |path| {
                seen.push(String::from_utf8_lossy(path).into_owned());
                true
            }));
            assert!(parser.push(&record[split..], &mut |path| {
                seen.push(String::from_utf8_lossy(path).into_owned());
                true
            }));
            parser.finish().unwrap();
            assert_eq!(seen, expected, "split at byte {split}");
        }
    }

    #[test]
    fn scan_empty_diff_invokes_no_callback() {
        let (td, main) = seeded_diff_repo();
        let work = td.path();
        let (target, _source) =
            super::resolve_branch_tips("git", work, &main, "feature", diff_deadline()).unwrap();
        let mut calls = 0;
        super::scan_branch_diff_names("git", work, &target, &target, diff_deadline(), &mut |_| {
            calls += 1;
            true
        })
        .unwrap();
        assert_eq!(calls, 0);
    }

    #[test]
    fn scan_real_rename_delivers_old_and_new_paths() {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path();
        run_git_ok(work, &["init", "-q"]);
        run_git_ok(work, &["config", "user.email", "t@t"]);
        run_git_ok(work, &["config", "user.name", "t"]);
        write_and_commit(work, "old.txt", b"rename\n", "base");
        let main = {
            let o = Command::new("git")
                .args(["symbolic-ref", "--short", "HEAD"])
                .current_dir(work)
                .output()
                .unwrap();
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        run_git_ok(work, &["checkout", "-q", "-b", "feature"]);
        run_git_ok(work, &["mv", "old.txt", "new.txt"]);
        run_git_ok(work, &["commit", "-qm", "rename"]);
        let (target, source) =
            super::resolve_branch_tips("git", work, &main, "feature", diff_deadline()).unwrap();
        let names = scan_names(work, &target, &source);
        assert!(
            names.iter().any(|p| p == "old.txt"),
            "rename source must be checked: {names:?}"
        );
        assert!(
            names.iter().any(|p| p == "new.txt"),
            "rename destination must be checked: {names:?}"
        );
    }

    #[cfg(unix)]
    fn fake_git_script(dir: &Path, body: &str) -> String {
        let path = dir.join("fakegit");
        write_fake_git(&path, body);
        path.to_str().unwrap().to_string()
    }

    #[cfg(unix)]
    #[test]
    fn branch_diff_exact_cap_succeeds() {
        let td = tempfile::TempDir::new().unwrap();
        let payload = "x".repeat(16);
        let git = fake_git_script(td.path(), &format!("#!/bin/sh\nprintf '%s' '{payload}'\n"));
        let patch = super::branch_diff_commits(
            &git,
            td.path(),
            &test_oid('a'),
            &test_oid('b'),
            diff_deadline(),
            16,
        )
        .unwrap();
        assert_eq!(patch, payload);
    }

    #[cfg(unix)]
    #[test]
    fn branch_diff_one_byte_over_cap_is_typed_error() {
        let td = tempfile::TempDir::new().unwrap();
        let payload = "x".repeat(17);
        let git = fake_git_script(td.path(), &format!("#!/bin/sh\nprintf '%s' '{payload}'\n"));
        let err = super::branch_diff_commits(
            &git,
            td.path(),
            &test_oid('a'),
            &test_oid('b'),
            diff_deadline(),
            16,
        )
        .expect_err("over-cap diff must fail with OutputTooLarge");
        assert!(err.is::<super::OutputTooLarge>());
    }

    #[test]
    fn capped_patch_output_growth_with_spare_capacity_stays_within_cap() {
        let mut bytes = Vec::with_capacity(10);
        bytes.extend_from_slice(b"123456");
        assert_eq!(bytes.capacity(), 10);

        assert!(super::append_capped(&mut bytes, 14, b"12345678"));
        assert_eq!(bytes.len(), 14);
        assert!(
            bytes.capacity() <= 14,
            "capacity {} must remain capped",
            bytes.capacity()
        );
    }

    #[test]
    fn capped_patch_output_failed_append_leaves_len_and_capacity_unchanged() {
        let mut out = super::CappedPatchOutput::new(16);
        assert!(out.push_chunk(b"12345"));
        let len = out.len();
        let capacity = out.capacity();

        assert!(!out.push_chunk(&[b'x'; 17]));
        assert_eq!(out.len(), len);
        assert_eq!(out.capacity(), capacity);
    }

    #[test]
    fn capped_patch_output_capacity_never_exceeds_cap() {
        let mut out = super::CappedPatchOutput::new(16);
        for chunk in [
            b"12345".as_slice(),
            b"67890".as_slice(),
            b"abcde".as_slice(),
            b"f".as_slice(),
        ] {
            assert!(out.push_chunk(chunk));
            assert!(out.len() <= 16);
            assert!(out.capacity() <= 16, "capacity {}", out.capacity());
        }
        assert_eq!(out.len(), 16);
    }

    #[cfg(unix)]
    #[test]
    fn branch_diff_lossy_expansion_over_cap_is_typed_error() {
        let td = tempfile::TempDir::new().unwrap();
        let git = fake_git_script(td.path(), "#!/bin/sh\nprintf '\\377\\377'\n");
        let err = super::branch_diff_commits(
            &git,
            td.path(),
            &test_oid('a'),
            &test_oid('b'),
            diff_deadline(),
            4,
        )
        .expect_err("lossy expansion over the cap must fail with OutputTooLarge");
        assert!(err.is::<super::OutputTooLarge>());
    }

    #[cfg(unix)]
    #[test]
    fn branch_diff_invalid_utf8_below_cap_stays_lossy() {
        let td = tempfile::TempDir::new().unwrap();
        let git = fake_git_script(td.path(), "#!/bin/sh\nprintf '\\377x'\n");
        let patch = super::branch_diff_commits(
            &git,
            td.path(),
            &test_oid('a'),
            &test_oid('b'),
            diff_deadline(),
            16,
        )
        .unwrap();
        assert_eq!(patch, "\u{fffd}x");
    }

    #[test]
    fn branch_diff_binary_output_below_cap_keeps_git_format() {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path();
        run_git_ok(work, &["init", "-q"]);
        run_git_ok(work, &["config", "user.email", "t@t"]);
        run_git_ok(work, &["config", "user.name", "t"]);
        write_and_commit(work, "bin", b"a\0b", "base");
        let main = {
            let o = Command::new("git")
                .args(["symbolic-ref", "--short", "HEAD"])
                .current_dir(work)
                .output()
                .unwrap();
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        run_git_ok(work, &["checkout", "-q", "-b", "feature"]);
        write_and_commit(work, "bin", b"c\0d", "binary");
        let (target, source) =
            super::resolve_branch_tips("git", work, &main, "feature", diff_deadline()).unwrap();
        let patch =
            super::branch_diff_commits("git", work, &target, &source, diff_deadline(), 1024)
                .unwrap();
        assert!(patch.contains("Binary files a/bin and b/bin differ"));
    }

    #[cfg(unix)]
    #[test]
    fn branch_diff_stops_child_process_group_when_cap_trips() {
        use std::time::Duration;
        let td = tempfile::TempDir::new().unwrap();
        let shell_pid = td.path().join("shell.pid");
        let child_pid = td.path().join("child.pid");
        let body = format!(
            "#!/bin/sh\necho $$ > \"{}\"\nsh -c 'echo $$ > \"$1\"; exec yes x' _ \"{}\" &\nwait\n",
            shell_pid.display(),
            child_pid.display()
        );
        let git = fake_git_script(td.path(), &body);
        let err = super::branch_diff_commits(
            &git,
            td.path(),
            &test_oid('a'),
            &test_oid('b'),
            diff_deadline(),
            16,
        )
        .unwrap_err();
        assert!(err.is::<super::OutputTooLarge>());
        let pid: i32 = std::fs::read_to_string(&child_pid)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let mut gone = false;
        for _ in 0..100 {
            if unsafe { libc::kill(pid, 0) } != 0 {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        assert!(gone, "the output producer survived the cap trip");
    }

    #[cfg(unix)]
    #[test]
    fn branch_diff_nonzero_status_below_cap_is_git_error() {
        let td = tempfile::TempDir::new().unwrap();
        let git = fake_git_script(
            td.path(),
            "#!/bin/sh\nprintf small\necho bad >&2\nexit 128\n",
        );
        let err = super::branch_diff_commits(
            &git,
            td.path(),
            &test_oid('a'),
            &test_oid('b'),
            diff_deadline(),
            1024,
        )
        .unwrap_err();
        assert!(!err.is::<super::OutputTooLarge>());
        assert!(err.to_string().contains("git diff failed"));
    }

    #[cfg(unix)]
    #[test]
    fn scan_callback_false_stops_child_process_group() {
        use std::time::Duration;
        let td = tempfile::TempDir::new().unwrap();
        let child_pid = td.path().join("scan-child.pid");
        let body = format!(
            "#!/bin/sh\nsh -c 'echo $$ > \"$1\"; while :; do printf \"M\\0path\\0\"; done' _ \"{}\" &\nwait\n",
            child_pid.display()
        );
        let git = fake_git_script(td.path(), &body);
        let mut calls = 0;
        super::scan_branch_diff_names(
            &git,
            td.path(),
            &test_oid('a'),
            &test_oid('b'),
            diff_deadline(),
            &mut |_| {
                calls += 1;
                false
            },
        )
        .unwrap();
        assert_eq!(calls, 1);
        let pid: i32 = std::fs::read_to_string(&child_pid)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let mut gone = false;
        for _ in 0..100 {
            if unsafe { libc::kill(pid, 0) } != 0 {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        assert!(gone, "the scan producer survived early denial");
    }

    #[cfg(unix)]
    #[test]
    fn scan_overlong_partial_field_is_typed_error() {
        let td = tempfile::TempDir::new().unwrap();
        let git = fake_git_script(
            td.path(),
            "#!/bin/sh\nyes x | tr -d '\\n' | head -c 65537\n",
        );
        let err = super::scan_branch_diff_names(
            &git,
            td.path(),
            &test_oid('a'),
            &test_oid('b'),
            diff_deadline(),
            &mut |_| true,
        )
        .unwrap_err();
        assert!(err.is::<super::DiffNameFieldTooLarge>());
    }

    #[cfg(unix)]
    #[test]
    fn scan_trailing_partial_field_is_malformed() {
        let td = tempfile::TempDir::new().unwrap();
        let git = fake_git_script(td.path(), "#!/bin/sh\nprintf 'M\\0abc'\n");
        let mut emitted = 0;
        let err = super::scan_branch_diff_names(
            &git,
            td.path(),
            &test_oid('a'),
            &test_oid('b'),
            diff_deadline(),
            &mut |_| {
                emitted += 1;
                true
            },
        )
        .unwrap_err();
        assert!(err.is::<super::DiffNameScanMalformed>());
        assert_eq!(emitted, 0);
    }

    #[cfg(unix)]
    #[test]
    fn scan_incomplete_rename_pair_is_malformed() {
        let td = tempfile::TempDir::new().unwrap();
        let git = fake_git_script(td.path(), "#!/bin/sh\nprintf 'R100\\0old\\0'\n");
        let mut emitted = 0;
        let err = super::scan_branch_diff_names(
            &git,
            td.path(),
            &test_oid('a'),
            &test_oid('b'),
            diff_deadline(),
            &mut |_| {
                emitted += 1;
                true
            },
        )
        .unwrap_err();
        assert!(err.is::<super::DiffNameScanMalformed>());
        assert_eq!(emitted, 0);
    }

    /// #173 round-10 (KTD2): `object_type_bounded` reaps a wedged `cat-file` child at its
    /// deadline instead of blocking on it to natural exit, so a hung probe cannot pin the
    /// /ipfs walk admission the owning task holds. A fake `git` records its pid and sleeps
    /// far past the 1s deadline; the `run_bounded_git` watchdog (SIGTERM -> grace ->
    /// SIGKILL of the process group) must kill it well before that natural exit, and the
    /// call must surface `GitServiceTimeout`. REVERT PROOF (RED): swap the twin's
    /// `run_bounded_git` for the bare `Command::output()` and the wedged child stays alive
    /// past the deadline — the mid-flight liveness poll below reads it still running.
    #[cfg(unix)]
    #[test]
    fn object_type_bounded_reaps_wedged_child_at_deadline() {
        use std::time::Duration;
        let tmp = tempfile::TempDir::new().unwrap();
        let pidfile = tmp.path().join("catfile.pid");
        // `cat-file` records its own pid then sleeps 8s (>> the 1s deadline) so the probe
        // is genuinely wedged; the watchdog is what must end it.
        let body = format!(
            "#!/bin/sh\n\
             case \"$1\" in\n\
               cat-file) echo $$ > \"{}\"; sleep 8 ;;\n\
               *) : ;;\n\
             esac\n\
             exit 0\n",
            pidfile.display()
        );
        let git_path = tmp.path().join("fakegit");
        write_fake_git(&git_path, &body);
        let repo = tmp.path().to_path_buf();
        let git = git_path.to_str().unwrap().to_string();

        let alive = |pid: i32| unsafe { libc::kill(pid, 0) == 0 };

        // The bounded probe blocks until the watchdog tears the child down, so run it on
        // a worker thread and poll for the reap from here.
        let handle = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            super::object_type_bounded(&git, &repo, "deadbeef", deadline)
        });

        let mut pid = None;
        for _ in 0..500 {
            if let Some(p) = std::fs::read_to_string(&pidfile)
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok())
            {
                pid = Some(p);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let pid = pid.expect("the fake cat-file must have spawned and recorded its pid");

        // Past the 1s deadline + SIGTERM grace but well before the 8s natural exit: the
        // watchdog must already have reaped the wedged group. A bare, unbounded read would
        // leave it running here — the load-bearing RED.
        std::thread::sleep(Duration::from_secs(3));
        let reaped = !alive(pid);
        // Defensive reap so a RED run leaks no orphan.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        assert!(
            reaped,
            "object_type_bounded must reap the wedged cat-file child at the deadline, \
             not leave it running to its natural exit"
        );

        let res = handle.join().expect("probe thread joins");
        let err = res.expect_err("a deadline overrun must be an error, not a value");
        // A reaped deadline is a retryable fault, not a verdict about the object, so it
        // must arrive as Transient (-> 503) carrying GitServiceTimeout.
        let super::ProbeError::Transient(inner) = &err else {
            panic!("a deadline overrun must be a Transient probe fault, got: {err:?}");
        };
        assert!(
            inner.is::<crate::git::smart_http::GitServiceTimeout>(),
            "a deadline overrun must surface GitServiceTimeout, got: {inner:?}"
        );
    }

    /// #174 F5 (RED-before/GREEN-after): a packed object whose pack/idx is unreadable
    /// makes `git cat-file -t` emit "could not get object info" — byte-identical to a
    /// genuine miss. `object_type_bounded` must report absence ONLY when the object
    /// store is confirmed readable; an unreadable store is Err (-> retryable 503),
    /// never Ok(None) (-> a wrong 404 for a present object).
    #[cfg(unix)]
    #[test]
    fn object_type_bounded_unreadable_pack_is_error_not_absence() {
        use std::os::unix::fs::PermissionsExt;
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().join("work");
        let bare = td.path().join("bare.git");
        std::fs::create_dir_all(&work).unwrap();
        let g = |args: &[&str], dir: &Path| {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(dir)
                    .status()
                    .unwrap()
                    .success(),
                "git {args:?}"
            );
        };
        g(&["init", "-q", "--object-format=sha256", "."], &work);
        g(&["config", "user.email", "t@t"], &work);
        g(&["config", "user.name", "t"], &work);
        std::fs::write(work.join("file.txt"), b"packed f5 content\n").unwrap();
        g(&["add", "file.txt"], &work);
        g(&["commit", "-qm", "c1"], &work);
        let blob = String::from_utf8(
            Command::new("git")
                .args(["rev-parse", "HEAD:file.txt"])
                .current_dir(&work)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        g(
            &[
                "clone",
                "-q",
                "--bare",
                work.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
            td.path(),
        );
        g(&["gc", "-q"], &bare);

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);

        // Readable store: the packed blob probes present; a genuine miss is Ok(None).
        assert_eq!(
            super::object_type_bounded("git", &bare, &blob, deadline)
                .unwrap()
                .as_deref(),
            Some("blob"),
            "a packed blob on a readable store must probe present"
        );
        assert!(
            super::object_type_bounded("git", &bare, &"0".repeat(64), deadline)
                .unwrap()
                .is_none(),
            "a genuinely-absent object on a readable store must be Ok(None)"
        );

        // Make the pack unreadable: cat-file -t now emits the collided fatal for the
        // PRESENT blob. It must surface as Err, not a false Ok(None).
        let pack_dir = bare.join("objects").join("pack");
        let set_pack_mode = |mode: u32| {
            for e in std::fs::read_dir(&pack_dir).unwrap() {
                let p = e.unwrap().path();
                if matches!(
                    p.extension().and_then(|s| s.to_str()),
                    Some("pack") | Some("idx")
                ) {
                    let mut perms = std::fs::metadata(&p).unwrap().permissions();
                    perms.set_mode(mode);
                    std::fs::set_permissions(&p, perms).unwrap();
                }
            }
        };
        set_pack_mode(0o000);
        // Root bypasses file permissions, so the chmod won't block reads there; only
        // assert the error path when the pack is genuinely unreadable to this process.
        let a_pack = std::fs::read_dir(&pack_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some("pack"));
        let genuinely_unreadable = a_pack
            .as_ref()
            .map(|p| std::fs::File::open(p).is_err())
            .unwrap_or(false);
        let res = super::object_type_bounded("git", &bare, &blob, deadline);
        set_pack_mode(0o644); // restore so TempDir cleanup succeeds

        if genuinely_unreadable {
            assert!(
                res.is_err(),
                "an unreadable pack must surface as Err (-> retryable 503), not Ok(None) \
                 (-> a wrong 404 for a present object); got {res:?}"
            );
        }
    }

    /// Shared setup: a bare sha256 repo carrying one committed blob. Returns the repo
    /// path and the blob's oid.
    #[cfg(unix)]
    fn bare_repo_with_blob(td: &std::path::Path) -> (std::path::PathBuf, String) {
        let work = td.join("work");
        let bare = td.join("bare.git");
        std::fs::create_dir_all(&work).unwrap();
        let g = |args: &[&str], dir: &Path| {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(dir)
                    .status()
                    .unwrap()
                    .success(),
                "git {args:?}"
            );
        };
        g(&["init", "-q", "--object-format=sha256", "."], &work);
        g(&["config", "user.email", "t@t"], &work);
        g(&["config", "user.name", "t"], &work);
        std::fs::write(work.join("file.txt"), b"f5 u4 content\n").unwrap();
        g(&["add", "file.txt"], &work);
        g(&["commit", "-qm", "c1"], &work);
        let blob = String::from_utf8(
            Command::new("git")
                .args(["rev-parse", "HEAD:file.txt"])
                .current_dir(&work)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        g(
            &[
                "clone",
                "-q",
                "--bare",
                work.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
            td,
        );
        (bare, blob)
    }

    /// #174 F2 (RED-before/GREEN-after): an unreadable pack DIRECTORY (distinct from the
    /// unreadable pack FILE case above) was swallowed by `if let Ok(..) = read_dir(pack)`,
    /// which treats EACCES exactly like the benign NotFound of a loose-only store. The
    /// store then read as readable and the fault classified DETERMINISTIC (terminal 500)
    /// for a condition a chmod can clear.
    ///
    /// Observed here, not assumed (the fixture looks like it should behave otherwise):
    /// with the blob PACKED and `objects/pack` at mode 000, `cat-file --batch-check`
    /// exits 0 printing `<oid> missing` on stdout AND `error: unable to open object pack
    /// directory` on stderr. `has_error_diag` runs before the present/missing parse, so
    /// this reaches `BatchProbe::Fault` and therefore `classify_store_fault`, not the
    /// clean-`missing` branch. The assertion must therefore match the VARIANT: `is_err()`
    /// is already satisfied at head and would be vacuous.
    #[cfg(unix)]
    #[test]
    fn object_type_bounded_unreadable_pack_dir_is_transient_not_deterministic() {
        use std::os::unix::fs::PermissionsExt;
        let td = tempfile::TempDir::new().unwrap();
        let (bare, blob) = bare_repo_with_blob(td.path());
        assert!(Command::new("git")
            .args(["gc", "-q"])
            .current_dir(&bare)
            .status()
            .unwrap()
            .success());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);

        let pack_dir = bare.join("objects").join("pack");
        let chmod = |mode: u32| {
            let mut perms = std::fs::metadata(&pack_dir).unwrap().permissions();
            perms.set_mode(mode);
            std::fs::set_permissions(&pack_dir, perms).unwrap();
        };
        chmod(0o000);
        // Root bypasses permission bits, so witness the exact operation the probe
        // performs (`read_dir` of the pack dir) and skip rather than falsely fail.
        let genuinely_unreadable = std::fs::read_dir(&pack_dir).is_err();
        let res = super::object_type_bounded("git", &bare, &blob, deadline);
        chmod(0o755); // restore BEFORE any assertion that can panic, so TempDir cleans up

        if genuinely_unreadable {
            assert!(
                matches!(res, Err(super::ProbeError::Transient(_))),
                "an unreadable pack DIRECTORY is a store-readability fault: it must be a \
                 retryable Transient (-> 503), not a terminal Deterministic (-> 500); got {res:?}"
            );
        }

        // Must-not direction: with permissions restored the same store is healthy again,
        // so the fix cannot have hard-wired the repo into permanently-broken.
        assert_eq!(
            super::object_type_bounded("git", &bare, &blob, deadline)
                .unwrap()
                .as_deref(),
            Some("blob"),
            "a packed blob on a restored store must probe present again"
        );
        assert!(
            super::object_type_bounded("git", &bare, &"0".repeat(64), deadline)
                .unwrap()
                .is_none(),
            "a genuinely-absent oid on a restored store must still be Ok(None)"
        );
    }

    /// #174 F2 (RED-before/GREEN-after): no LOOSE fan-out directory was probed at all.
    /// Draining `read_dir(objects)` enumerates the fan-out dir NAMES but proves none of
    /// them listable, so an unreadable `objects/<xx>` read as a healthy store and the
    /// fault classified Deterministic.
    ///
    /// Observed here, not assumed: with the blob LOOSE and `objects/<xx>` at mode 000,
    /// `cat-file --batch-check` exits 0 printing `<oid> missing` on stdout AND `error:
    /// unable to open loose object <oid>: Permission denied` on stderr, so it reaches
    /// `BatchProbe::Fault` rather than the clean-`missing` branch. Match the VARIANT:
    /// `is_err()` holds at head and would make this vacuous.
    #[cfg(unix)]
    #[test]
    fn object_type_bounded_unreadable_fanout_is_transient_not_deterministic() {
        use std::os::unix::fs::PermissionsExt;
        let td = tempfile::TempDir::new().unwrap();
        // No `gc`: the blob stays loose, which is what puts it behind a fan-out dir.
        let (bare, blob) = bare_repo_with_blob(td.path());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);

        let fanout = bare.join("objects").join(&blob[0..2]);
        let loose = fanout.join(&blob[2..]);
        assert!(
            loose.is_file(),
            "fixture must leave the blob loose at {loose:?}"
        );
        let chmod = |mode: u32| {
            let mut perms = std::fs::metadata(&fanout).unwrap().permissions();
            perms.set_mode(mode);
            std::fs::set_permissions(&fanout, perms).unwrap();
        };
        chmod(0o000);
        // Witness with `File::open` of the exact loose path, the operation the probe
        // itself makes; a `read_dir` witness would be a proxy that can drift from the code.
        let genuinely_unreadable = std::fs::File::open(&loose).is_err();
        let res = super::object_type_bounded("git", &bare, &blob, deadline);
        chmod(0o755); // restore BEFORE any assertion that can panic

        if genuinely_unreadable {
            assert!(
                matches!(res, Err(super::ProbeError::Transient(_))),
                "an unreadable loose fan-out directory is a store-readability fault: it \
                 must be a retryable Transient (-> 503), not Deterministic (-> 500); got {res:?}"
            );
        }

        // Must-not direction: restored store probes present, and an absent oid (whose
        // fan-out dir does not exist at all) must stay benign NotFound -> Ok(None).
        assert_eq!(
            super::object_type_bounded("git", &bare, &blob, deadline)
                .unwrap()
                .as_deref(),
            Some("blob"),
            "the loose blob must probe present again once the fan-out dir is readable"
        );
        assert!(
            super::object_type_bounded("git", &bare, &"0".repeat(64), deadline)
                .unwrap()
                .is_none(),
            "an absent oid whose fan-out dir does not exist must remain Ok(None), or the \
             fan-out probe has over-tightened into 'every healthy store is broken'"
        );
    }

    /// #174 F2 must-not direction: the fan-out and pack-dir tightening must not turn a
    /// HEALTHY loose-only store into "not readable". A loose-only store has no
    /// `objects/pack` at all, and a genuinely-absent oid has no loose file, so NotFound
    /// has to stay benign on both legs. Get this wrong and every packed object's probe
    /// (which has no loose file either) sheds a 503 for a perfectly healthy repo.
    #[cfg(unix)]
    #[test]
    fn object_store_readable_loose_only_store_is_readable() {
        let td = tempfile::TempDir::new().unwrap();
        let (bare, blob) = bare_repo_with_blob(td.path());
        // `git clone --bare` creates an empty objects/pack; a true loose-only store has
        // none, which is the state that must not be mistaken for an unreadable one.
        let _ = std::fs::remove_dir_all(bare.join("objects").join("pack"));

        assert!(
            super::object_store_readable(&bare, &blob),
            "a loose-only store with no objects/pack must read as readable"
        );
        assert!(
            super::object_store_readable(&bare, &"0".repeat(64)),
            "an absent oid (no loose file, no fan-out dir) must stay benign NotFound"
        );
    }

    /// #174 F2, pinning the accepted direction from the plan rather than leaving it to be
    /// discovered in production: on a PACKED store, a leftover but unreadable fan-out
    /// directory makes the probe false for every oid in that fan-out, including one whose
    /// object is packed or genuinely absent. That is deliberate fail-closed behavior (we
    /// cannot certify absence through a directory we cannot read), and it sheds a
    /// retryable 503 rather than asserting a false 404.
    ///
    /// The recreate step is required, not optional: `git gc` REMOVES the emptied fan-out
    /// directory (afterwards `objects/` holds only `info` and `pack`), so a test that
    /// assumed a leftover directory could not construct its state at all.
    #[cfg(unix)]
    #[test]
    fn object_store_readable_packed_store_with_leftover_unreadable_fanout_is_not_readable() {
        use std::os::unix::fs::PermissionsExt;
        let td = tempfile::TempDir::new().unwrap();
        let (bare, blob) = bare_repo_with_blob(td.path());
        assert!(Command::new("git")
            .args(["gc", "-q"])
            .current_dir(&bare)
            .status()
            .unwrap()
            .success());
        let fanout = bare.join("objects").join(&blob[0..2]);
        assert!(
            !fanout.exists(),
            "gc is expected to remove the emptied fan-out dir; recreate it deliberately"
        );
        std::fs::create_dir_all(&fanout).unwrap();
        let chmod = |mode: u32| {
            let mut perms = std::fs::metadata(&fanout).unwrap().permissions();
            perms.set_mode(mode);
            std::fs::set_permissions(&fanout, perms).unwrap();
        };
        chmod(0o000);
        // Same euid==0 witness discipline: root ignores the bits, so probe the exact
        // operation the code performs before asserting on its outcome.
        let genuinely_unreadable = std::fs::File::open(fanout.join(&blob[2..])).is_err();
        let packed = super::object_store_readable(&bare, &blob);
        // An oid that shares the broken fan-out but is genuinely absent: same verdict.
        let absent_in_broken_fanout = format!("{}{}", &blob[0..2], "0".repeat(blob.len() - 2));
        let absent = super::object_store_readable(&bare, &absent_in_broken_fanout);
        chmod(0o755); // restore BEFORE any assertion that can panic

        if genuinely_unreadable {
            assert!(
                !packed,
                "a packed object behind an unreadable fan-out dir must read as not-readable"
            );
            assert!(
                !absent,
                "an absent oid in the same unreadable fan-out must ALSO read as \
                 not-readable (fail closed: absence cannot be certified through it)"
            );
        }
        assert!(
            super::object_store_readable(&bare, &blob),
            "restoring the fan-out dir must restore the readable verdict"
        );
    }

    /// #174 F2: the oid is validated as ASCII hex of one of git's two widths BEFORE any
    /// path component is derived from it. `get(..2)` alone bounds the length but admits
    /// `..` and other non-hex pairs into a path built from a caller-supplied string.
    /// A non-oid skips the loose leg entirely and lets the objects/ and pack checks carry
    /// the verdict, so the answer on a healthy repo is `true`, with no path touched
    /// outside `objects/`.
    ///
    /// Must-not direction on the same fixture: a real 40-hex oid is NOT skipped. Width 40
    /// matters because `init_bare` runs `git init --bare --object-format=sha1`, so every
    /// production oid is 40 hex; a 64-only guard would silently make the fan-out probe
    /// dead code on exactly the repos the node creates.
    #[cfg(unix)]
    #[test]
    fn object_store_readable_rejects_a_non_hex_sha_without_building_a_path() {
        use std::os::unix::fs::PermissionsExt;
        let td = tempfile::TempDir::new().unwrap();
        let (bare, blob) = bare_repo_with_blob(td.path());

        // A healthy repo answers `true` for every malformed oid, because the loose leg is
        // skipped rather than being handed `../../etc` to join.
        for bad in [
            "../../etc",
            &"a".repeat(41),
            &format!("{}z", "a".repeat(39)),
        ] {
            assert!(
                super::object_store_readable(&bare, bad),
                "a malformed oid must skip the fan-out leg, not veto a healthy store: {bad:?}"
            );
        }

        // Now break one fan-out dir and probe it two ways: a 40-hex oid living in it must
        // be checked (-> false), while a 41-character string with the same prefix must
        // still be skipped (-> true). Same broken directory, so the only difference is
        // whether the guard admitted the oid.
        let broken = bare.join("objects").join("aa");
        std::fs::create_dir_all(&broken).unwrap();
        let chmod = |mode: u32| {
            let mut perms = std::fs::metadata(&broken).unwrap().permissions();
            perms.set_mode(mode);
            std::fs::set_permissions(&broken, perms).unwrap();
        };
        chmod(0o000);
        let oid40 = format!("aa{}", "b".repeat(38));
        let genuinely_unreadable = std::fs::File::open(broken.join(&oid40[2..])).is_err();
        let checked = super::object_store_readable(&bare, &oid40);
        let skipped = super::object_store_readable(&bare, &format!("aa{}", "b".repeat(39)));
        chmod(0o755); // restore BEFORE any assertion that can panic

        if genuinely_unreadable {
            assert!(
                !checked,
                "a 40-hex oid must reach the fan-out probe, or the guard has disabled the \
                 whole check on the sha1 repos init_bare creates"
            );
            assert!(
                skipped,
                "a 41-character string must be rejected before any path is built from it"
            );
        }
        // Sanity: the healthy sha256 oid is unaffected by the unrelated broken directory.
        assert!(
            super::object_store_readable(&bare, &blob),
            "an unrelated broken fan-out dir must not veto a probe scoped to another oid"
        );
    }

    /// #174 F5/U4 (RED-before/GREEN-after, the CORE regression guard): a repo with a
    /// corrupt `.git/config` makes `git cat-file` die with `fatal: bad config line N`
    /// (exit 128, NO `error:` line) while `objects/` stays fully readable. The old
    /// `-t` path let that fall through to `Ok(None)` — a false 404 for content that
    /// may well exist. `object_type_bounded` must instead classify it as a
    /// DETERMINISTIC fault (a retry cannot fix it) so the serve path renders a
    /// terminal 500, never a 404 and never a retryable 503.
    ///
    /// LOAD-BEARING: revert the classification (route `BatchProbe::Fault` on a readable
    /// store back to `Ok(None)`, or drop the `has_error_diag`/exit checks so a hard
    /// `fatal:` is read as `missing`) and this goes RED — the probe reports the corrupt
    /// repo as an absent object.
    #[cfg(unix)]
    #[test]
    fn object_type_bounded_bad_config_is_deterministic_not_absence() {
        let td = tempfile::TempDir::new().unwrap();
        let (bare, blob) = bare_repo_with_blob(td.path());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);

        // Baseline on the healthy repo: present blob probes present, genuine miss is
        // the clean Ok(None) absence verdict.
        assert_eq!(
            super::object_type_bounded("git", &bare, &blob, deadline)
                .unwrap()
                .as_deref(),
            Some("blob"),
            "a present blob on a healthy readable store must probe present"
        );
        assert!(
            super::object_type_bounded("git", &bare, &"0".repeat(64), deadline)
                .unwrap()
                .is_none(),
            "a genuinely-absent object on a healthy readable store must be Ok(None) (404)"
        );

        // Corrupt the config; objects/ is untouched (and stays readable).
        {
            use std::io::Write;
            let mut cfg = std::fs::OpenOptions::new()
                .append(true)
                .open(bare.join("config"))
                .unwrap();
            cfg.write_all(b"\n[broken section\nnot a valid = = = line\n")
                .unwrap();
        }
        assert!(
            super::object_store_readable(&bare, &blob),
            "config corruption must leave objects/ readable (that is the whole point: \
             a readable store + a git failure == deterministic, not transient)"
        );

        // Probing the PRESENT blob under the bad config must be a DETERMINISTIC fault,
        // never Ok(None) (the old false 404) and never a Transient (retryable 503).
        let res = super::object_type_bounded("git", &bare, &blob, deadline);
        assert!(
            matches!(res, Err(super::ProbeError::Deterministic(_))),
            "a bad-config fatal on a readable store must be a terminal Deterministic \
             fault (-> 500), never Ok(None) (-> false 404) or Transient (-> 503); got {res:?}"
        );
        // And a genuinely-absent oid under the bad config is ALSO not an absence verdict.
        let res_absent = super::object_type_bounded("git", &bare, &"0".repeat(64), deadline);
        assert!(
            matches!(res_absent, Err(super::ProbeError::Deterministic(_))),
            "even a would-be-absent oid must not read as Ok(None) once the config is \
             corrupt; got {res_absent:?}"
        );
    }

    /// #173 round 12 (jatmn): the SIZE probe must use the same absence-versus-fault
    /// vocabulary the type probe does. It mapped every non-timeout failure to `Ok(None)`,
    /// which `gate_and_serve` reads as a verified absence and does not taint, so a
    /// corrupt object, an unreadable pack, or a failed spawn ended the search cleanly and
    /// handed an authorized caller a definitive 404 instead of the retryable 503 tail.
    ///
    /// A corrupt loose object is the same fixture the type stage uses for this, and it is
    /// the honest case: the object EXISTS, the type probe says so, and only the size read
    /// fails. RED before the change (`Ok(None)`).
    #[cfg(unix)]
    #[test]
    fn object_size_bounded_corrupt_loose_object_is_fault_not_absence() {
        use std::os::unix::fs::PermissionsExt;
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().join("sizecorrupt");
        std::fs::create_dir_all(&work).unwrap();
        let g = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(&work)
                    .status()
                    .unwrap()
                    .success(),
                "git {args:?}"
            );
        };
        g(&["init", "-q", "--object-format=sha256", "."]);
        g(&["config", "user.email", "t@t"]);
        g(&["config", "user.name", "t"]);
        std::fs::write(work.join("f.txt"), b"loose object content\n").unwrap();
        g(&["add", "f.txt"]);
        g(&["commit", "-qm", "c1"]);
        let blob = String::from_utf8(
            Command::new("git")
                .args(["rev-parse", "HEAD:f.txt"])
                .current_dir(&work)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        // Healthy first: the probe reads the real size, so the fault case below is not
        // passing for the trivial reason that this fixture never worked.
        let healthy = super::object_size_bounded("git", &work, &blob, deadline);
        assert!(
            matches!(healthy, Ok(n) if n > 0),
            "a readable object reports its size; got {healthy:?}"
        );

        let obj = work.join(".git/objects").join(&blob[0..2]).join(&blob[2..]);
        let mut perms = std::fs::metadata(&obj).unwrap().permissions();
        perms.set_mode(0o644);
        std::fs::set_permissions(&obj, perms).unwrap();
        std::fs::write(&obj, b"garbage not a zlib stream").unwrap();

        let res = super::object_size_bounded("git", &work, &blob, deadline);
        assert!(
            res.is_err(),
            "a corrupt object must surface as a probe fault, never as an absence the \
             resolver renders as a clean 404; got {res:?}"
        );
    }

    /// #173 round 12 (jatmn), the transient arm: a store this process cannot read is the
    /// retryable case, so the size probe classifies it `Transient` exactly as the type
    /// probe does. Distinguishing the two arms is the whole point of routing through
    /// `classify_store_fault` rather than returning one undifferentiated error.
    #[cfg(unix)]
    #[test]
    fn object_size_bounded_unreadable_store_is_transient() {
        use std::os::unix::fs::PermissionsExt;
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().join("sizeunreadable");
        std::fs::create_dir_all(&work).unwrap();
        let g = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(&work)
                    .status()
                    .unwrap()
                    .success(),
                "git {args:?}"
            );
        };
        g(&["init", "-q", "--object-format=sha256", "."]);
        g(&["config", "user.email", "t@t"]);
        g(&["config", "user.name", "t"]);
        std::fs::write(work.join("f.txt"), b"loose object content\n").unwrap();
        g(&["add", "f.txt"]);
        g(&["commit", "-qm", "c1"]);
        let blob = String::from_utf8(
            Command::new("git")
                .args(["rev-parse", "HEAD:f.txt"])
                .current_dir(&work)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();

        // Make this oid's loose fan-out unreadable: git fails, and the store cannot
        // certify absence, so the fault is retryable rather than terminal.
        let fanout = work.join(".git/objects").join(&blob[0..2]);
        let mut perms = std::fs::metadata(&fanout).unwrap().permissions();
        perms.set_mode(0o000);
        std::fs::set_permissions(&fanout, perms).unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let res = super::object_size_bounded("git", &work, &blob, deadline);

        let mut restore = std::fs::metadata(&fanout).unwrap().permissions();
        restore.set_mode(0o755);
        std::fs::set_permissions(&fanout, restore).unwrap();

        assert!(
            matches!(res, Err(super::ProbeError::Transient(_))),
            "an unreadable object store is the retryable arm; got {res:?}"
        );
    }

    /// #174 F5/U4: a corrupt LOOSE object makes `git cat-file --batch-check` print
    /// `<oid> missing` on stdout (exit 0) yet emit `error:` diagnostics on stderr. The
    /// clean-`missing` absence path must NOT fire here — the `error:` line disqualifies
    /// a clean-absence read — so the probe surfaces a fault, not a false Ok(None) 404.
    /// The object store is readable (a corrupt object file still opens), so this is a
    /// Deterministic fault. LOAD-BEARING: drop the `has_error_diag` guard and a corrupt
    /// object reads as `missing` -> Ok(None) -> false 404 (RED).
    #[cfg(unix)]
    #[test]
    fn object_type_bounded_corrupt_loose_object_is_fault_not_absence() {
        use std::os::unix::fs::PermissionsExt;
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().join("loose");
        std::fs::create_dir_all(&work).unwrap();
        let g = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(&work)
                    .status()
                    .unwrap()
                    .success(),
                "git {args:?}"
            );
        };
        g(&["init", "-q", "--object-format=sha256", "."]);
        g(&["config", "user.email", "t@t"]);
        g(&["config", "user.name", "t"]);
        std::fs::write(work.join("f.txt"), b"loose object content\n").unwrap();
        g(&["add", "f.txt"]);
        g(&["commit", "-qm", "c1"]);
        let blob = String::from_utf8(
            Command::new("git")
                .args(["rev-parse", "HEAD:f.txt"])
                .current_dir(&work)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();

        // Overwrite the loose object file with non-zlib garbage (it is 0o444 by default).
        let obj = work.join(".git/objects").join(&blob[0..2]).join(&blob[2..]);
        let mut perms = std::fs::metadata(&obj).unwrap().permissions();
        perms.set_mode(0o644);
        std::fs::set_permissions(&obj, perms).unwrap();
        std::fs::write(&obj, b"garbage not a zlib stream").unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let res = super::object_type_bounded("git", &work, &blob, deadline);
        assert!(
            res.is_err(),
            "a corrupt loose object (error: on stderr, `missing` on stdout) must be Err, \
             never a false Ok(None) 404; got {res:?}"
        );
    }

    /// #174 U1 follow-up (RED-before/GREEN-after): the absent-CID path must not spawn a
    /// confirming re-probe it cannot afford. `object_type_bounded` disambiguates a clean
    /// `missing` by re-running the probe, but the re-probe took the SAME deadline with no
    /// check that any budget was left, so a first probe that nearly exhausted the budget
    /// still spawned a second child that could only be reaped. The watchdog's SIGTERM
    /// grace plus SIGKILL settle then carried the whole call to ~2x the budget, on a
    /// route an unauthenticated caller drives for every repo by spraying absent CIDs.
    ///
    /// Load-bearing: remove the affordability check and this goes RED on both assertions
    /// (a second spawn appears, and elapsed crosses 2x the budget). Measured before the
    /// fix: spawns=2, elapsed 2021ms against a 1000ms budget.
    #[cfg(unix)]
    #[test]
    fn absent_probe_skips_a_reprobe_it_cannot_afford() {
        use std::os::unix::fs::PermissionsExt;
        let td = tempfile::TempDir::new().unwrap();
        let bare = td.path().join("bare.git");
        std::fs::create_dir_all(bare.join("objects/pack")).unwrap();
        let log = td.path().join("spawns.log");
        let fake = td.path().join("fakegit");
        // Burns 1.2s of a 2s budget, then reports the structured absence token cleanly.
        // Past half the budget makes the re-probe unaffordable, and the remaining 0.8s
        // is slack for exec and scheduling latency before the first probe itself times
        // out (a 0.9s sleep in a 1s budget left 0.1s and flaked under load).
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\necho call >> {}\nsleep 1.2\necho 'deadbeef missing'\nexit 0\n",
                log.display()
            ),
        )
        .unwrap();
        let mut perm = std::fs::metadata(&fake).unwrap().permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&fake, perm).unwrap();

        let budget = std::time::Duration::from_millis(2000);
        let deadline = std::time::Instant::now() + budget;
        let started = std::time::Instant::now();
        let res = super::object_type_bounded(fake.to_str().unwrap(), &bare, "deadbeef", deadline);
        let elapsed = started.elapsed();
        let spawns = std::fs::read_to_string(&log)
            .map(|s| s.lines().count())
            .unwrap_or(0);

        assert_eq!(
            spawns, 1,
            "a re-probe with no remaining budget must not be spawned at all; a second \
             spawn here is a child created only to be reaped, and its teardown grace is \
             what pushes this call past the deadline"
        );
        assert!(
            elapsed < budget + std::time::Duration::from_millis(400),
            "the call must not overshoot its deadline by the reap grace; got {elapsed:?} \
             against a {budget:?} budget (pre-fix this was ~2x the budget)"
        );
        assert!(
            matches!(res, Err(super::ProbeError::Transient(_))),
            "an unaffordable disambiguation is NOT an absence verdict: it must taint to \
             a retryable Transient, never a false Ok(None) 404; got {res:?}"
        );
    }

    /// #174 F3: the composed bounded read must round-trip a present object exactly as
    /// the unbounded `read_object` does: same `(type, bytes)` shape, bytes without the
    /// git framing header.
    #[cfg(unix)]
    #[test]
    fn read_object_bounded_roundtrips_a_present_blob() {
        let td = tempfile::TempDir::new().unwrap();
        let (bare, blob) = bare_repo_with_blob(td.path());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);

        let got = super::read_object_bounded("git", &bare, &blob, deadline)
            .expect("a healthy store must not fault")
            .expect("a present blob must not read as absent");
        assert_eq!(got.0, "blob");
        assert_eq!(
            got.1, b"f5 u4 content\n",
            "the content bytes must be the raw object content the CID is computed from"
        );
    }

    /// #174 F3: `Ok(None)` is reserved for a VERIFIED absence, and a healthy store must
    /// still produce it, so the composed helper must not fault-taint every miss.
    #[cfg(unix)]
    #[test]
    fn read_object_bounded_absent_is_none() {
        let td = tempfile::TempDir::new().unwrap();
        let (bare, _blob) = bare_repo_with_blob(td.path());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);

        let res = super::read_object_bounded("git", &bare, &"0".repeat(64), deadline);
        assert!(
            matches!(res, Ok(None)),
            "a genuinely-absent oid on a healthy store must be Ok(None); got {res:?}"
        );
    }

    /// #174 F3, the whole point of the helper: a wedged git cannot hold the caller past
    /// the deadline. The fake traps SIGTERM and sleeps a BOUNDED 30s, so a regression
    /// reports rather than wedges the suite, and the watchdog must escalate to SIGKILL to
    /// reap it. The failure is a spawn/timeout of the reaped child, which is retryable, so
    /// the variant is Transient.
    ///
    /// Ignored on CI: pre-existing race unrelated to #218 (this file is
    /// untouched by that work) — the test reads the fake's pid file with
    /// no readiness handshake, so a slow scheduler yields "No such file
    /// or directory" (stable-only red while the identical beta run
    /// passes). Re-enable with a readiness signal from the fake instead
    /// of the pid-file poll.
    #[cfg(unix)]
    #[test]
    #[ignore]
    fn read_object_bounded_returns_by_deadline_with_a_hung_git() {
        use std::time::{Duration, Instant};
        let td = tempfile::TempDir::new().unwrap();
        let bare = td.path().join("bare.git");
        std::fs::create_dir_all(bare.join("objects/pack")).unwrap();
        let fake = td.path().join("fakegit");
        write_fake_git(&fake, "#!/bin/sh\ntrap '' TERM\necho $$ > pid\nsleep 30\n");
        let git_bin = fake.to_str().unwrap().to_string();

        let (tx, rx) = std::sync::mpsc::channel();
        let path = bare.clone();
        let oid = "0".repeat(64);
        std::thread::spawn(move || {
            let started = Instant::now();
            let res = super::read_object_bounded(
                &git_bin,
                &path,
                &oid,
                Instant::now() + Duration::from_secs(1),
            );
            let _ = tx.send((res, started.elapsed()));
        });
        // Generous ceiling, following the visibility_pack reap tests: this asserts only
        // "returned within the ceiling", never tight timing.
        let (res, elapsed) = rx
            .recv_timeout(Duration::from_secs(15))
            .expect("read_object_bounded must return by its deadline, not on the child's lifetime");
        assert!(
            matches!(res, Err(super::ProbeError::Transient(_))),
            "a reaped hung child is a retryable fault, never an absence verdict; got {res:?}"
        );
        assert!(
            elapsed < Duration::from_secs(15),
            "elapsed {elapsed:?} must stay inside the watchdog budget"
        );

        // The child's process group must be gone when the call returns.
        let pid: i32 = std::fs::read_to_string(bare.join("pid"))
            .expect("the fake git must have recorded its pid")
            .trim()
            .parse()
            .unwrap();
        let mut gone = false;
        for _ in 0..200 {
            // SAFETY: kill(2) with signal 0 only probes existence; ESRCH means gone.
            if unsafe { libc::kill(pid, 0) } != 0 {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            gone,
            "the hung git child (pid {pid}) must be reaped, not orphaned"
        );
    }

    /// #174 F3: a fault raised by the CONTENT stage must be classified through the same
    /// `classify_store_fault` vocabulary as the type stage, not leak out as a bare error
    /// and not decay into a false absence. The fixture is a fake git that answers
    /// `cat-file --batch-check` cleanly (so the type stage succeeds and the content stage
    /// is genuinely reached) and then fails the content read; the store itself is
    /// readable, so the classification is Deterministic.
    #[cfg(unix)]
    #[test]
    fn read_object_bounded_content_read_fault_is_classified() {
        let td = tempfile::TempDir::new().unwrap();
        let bare = td.path().join("bare.git");
        std::fs::create_dir_all(bare.join("objects/pack")).unwrap();
        let fake = td.path().join("fakegit");
        write_fake_git(
            &fake,
            "#!/bin/sh\nif [ \"$2\" = \"--batch-check\" ]; then read oid; echo \"$oid blob 6\"; exit 0; fi\n\
             echo 'error: unable to read object' >&2\nexit 128\n",
        );

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let res =
            super::read_object_bounded(fake.to_str().unwrap(), &bare, &"a".repeat(64), deadline);
        assert!(
            matches!(res, Err(super::ProbeError::Deterministic(_))),
            "a content-read failure on a READABLE store is a terminal Deterministic fault \
             (-> 500), never Ok(None) (-> a false 404) and never Transient; got {res:?}"
        );
    }

    /// #174 F3: the two stages must agree about ONE fault. A watchdog timeout of the
    /// reaped child is `Transient` when the TYPE stage raises it (a spawn or timeout
    /// failure is retryable), so the CONTENT stage must not route the identical failure
    /// through `classify_store_fault` and call it `Deterministic` just because the store
    /// happens to be readable. The fixture answers `--batch-check` cleanly, so the content
    /// stage is genuinely reached, and then hangs past the deadline with SIGTERM trapped so
    /// the watchdog has to escalate; the store itself is readable, which is exactly the
    /// condition that used to flip the verdict to terminal.
    ///
    /// The sleep is a BOUNDED 30s and the call runs on its own thread, following the
    /// sibling reap tests: a regression reports rather than wedging the suite.
    #[cfg(unix)]
    #[test]
    fn read_object_bounded_content_stage_timeout_is_transient_not_deterministic() {
        use std::time::{Duration, Instant};
        let td = tempfile::TempDir::new().unwrap();
        let bare = td.path().join("bare.git");
        std::fs::create_dir_all(bare.join("objects/pack")).unwrap();
        let fake = td.path().join("fakegit");
        write_fake_git(
            &fake,
            "#!/bin/sh\nif [ \"$2\" = \"--batch-check\" ]; then read oid; echo \"$oid blob 6\"; exit 0; fi\n\
             trap '' TERM\necho $$ > pid\nsleep 30\n",
        );
        let git_bin = fake.to_str().unwrap().to_string();

        let (tx, rx) = std::sync::mpsc::channel();
        let path = bare.clone();
        std::thread::spawn(move || {
            let res = super::read_object_bounded(
                &git_bin,
                &path,
                &"a".repeat(64),
                Instant::now() + Duration::from_secs(1),
            );
            let _ = tx.send(res);
        });
        let res = rx
            .recv_timeout(Duration::from_secs(15))
            .expect("the content stage must return by its deadline, not on the child's lifetime");

        // Prove the content stage was actually reached, or the assertion below would be
        // about the type stage's own timeout arm and prove nothing new.
        assert!(
            bare.join("pid").exists(),
            "the fixture must have reached the content read, or this test pins the wrong stage"
        );
        assert!(
            matches!(res, Err(super::ProbeError::Transient(_))),
            "a reaped content-stage child is the same retryable failure the type stage calls \
             Transient; classifying it by store readability makes one fault terminal at one \
             stage and retryable at the other; got {res:?}"
        );
    }

    /// #174 F3 companion: a fault raised by the TYPE stage propagates through the
    /// composed helper with its classification intact (a corrupt `.git/config` on a
    /// readable objects/ dir is Deterministic).
    #[cfg(unix)]
    #[test]
    fn read_object_bounded_type_stage_fault_keeps_its_classification() {
        use std::io::Write;
        let td = tempfile::TempDir::new().unwrap();
        let (bare, blob) = bare_repo_with_blob(td.path());
        let mut cfg = std::fs::OpenOptions::new()
            .append(true)
            .open(bare.join("config"))
            .unwrap();
        cfg.write_all(b"\n[broken section\nnot a valid = = = line\n")
            .unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let res = super::read_object_bounded("git", &bare, &blob, deadline);
        assert!(
            matches!(res, Err(super::ProbeError::Deterministic(_))),
            "a bad-config fatal on a readable store must stay Deterministic through the \
             composed helper; got {res:?}"
        );
    }

    /// Companion must-not-regress case for the affordability check above: with an ample
    /// budget the confirming re-probe MUST still run, so the #174 F5 disambiguation is
    /// intact and the check did not simply disable it. Two spawns, and a clean absence.
    #[cfg(unix)]
    #[test]
    fn absent_probe_still_reprobes_when_the_budget_allows() {
        let td = tempfile::TempDir::new().unwrap();
        let bare = td.path().join("bare.git");
        std::fs::create_dir_all(bare.join("objects/pack")).unwrap();
        let log = td.path().join("spawns.log");
        let fake = td.path().join("fakegit");
        write_fake_git(
            &fake,
            &format!(
                "#!/bin/sh\necho call >> {}\necho 'deadbeef missing'\nexit 0\n",
                log.display()
            ),
        );

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let res = super::object_type_bounded(fake.to_str().unwrap(), &bare, "deadbeef", deadline);
        let spawns = std::fs::read_to_string(&log)
            .map(|s| s.lines().count())
            .unwrap_or(0);
        assert_eq!(
            spawns, 2,
            "with budget to spare the confirming re-probe must still run, or the \
             absence-vs-unreadable-pack disambiguation is gone"
        );
        assert!(
            matches!(res, Ok(None)),
            "a clean `missing` twice on a readable store is a genuine absence; got {res:?}"
        );
    }

    /// Hung-child teardown for the bounded reconcile/marker readers: a fake
    /// git that sleeps past the timeout must make each call return a timeout
    /// error promptly (not hang for the child's lifetime), so neither
    /// pre-serve startup (which awaits reconcile) nor a live push holding
    /// admission permits, lease, and write lock can be pinned. Removing the
    /// timeout (or `kill_on_drop`) hangs each assertion past its ceiling.
    #[cfg(unix)]
    fn write_hanging_fake_git(dir: &std::path::Path) -> String {
        let p = dir.join("hanggit");
        // `sleep 30` bounds the worst case if the teardown ever breaks, so a
        // regression cannot wedge the suite.
        write_fake_git(&p, "#!/bin/sh\nsleep 30\n");
        p.to_str().unwrap().to_string()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bounded_reconcile_readers_time_out_on_hung_git() {
        let td = tempfile::TempDir::new().unwrap();
        let bare = td.path().join("bare.git");
        std::fs::create_dir_all(&bare).unwrap();
        let fake = write_hanging_fake_git(td.path());
        let budget = std::time::Duration::from_millis(500);
        let ceiling = std::time::Duration::from_secs(10);

        let started = std::time::Instant::now();
        let err = super::list_refs_bounded(&fake, &bare, budget)
            .await
            .expect_err("hung for-each-ref must time out");
        assert!(
            err.to_string().contains("timed out"),
            "list_refs_bounded must report a timeout, got: {err:#}"
        );

        let err = super::read_ref_bounded(&fake, &bare, "refs/heads/main", budget)
            .await
            .expect_err("hung show-ref must time out");
        assert!(
            err.to_string().contains("timed out"),
            "read_ref_bounded must report a timeout, got: {err:#}"
        );

        let err = super::marker_value_for_bounded(&fake, &bare, &[7u8; 32], budget)
            .await
            .expect_err("hung hash-object must time out");
        assert!(
            err.to_string().contains("timed out"),
            "marker_value_for_bounded must report a timeout, got: {err:#}"
        );
        assert!(
            started.elapsed() < ceiling,
            "three bounded reads must fail fast, not hang on stuck children"
        );
    }
    /// CodeRabbit #379: `merge_branch`'s leftover-worktree cleanup ran only when the
    /// `_merge_worktree` DIRECTORY still existed. A directory that is gone while
    /// `$GIT_DIR/worktrees/_merge_worktree` still holds its registration is precisely
    /// the state `git worktree add` refuses ("is a missing but already registered
    /// worktree", exit 128), and it is self-inflicted: `remove_worktree` deletes the
    /// directory even when the `git worktree remove` before it failed. Once a repo is
    /// in that state every later merge on it fails permanently. REVERT PROOF (RED):
    /// put the cleanup call back behind `if worktree_path.exists()` and this test
    /// fails at the merge below with "missing but already registered".
    #[test]
    fn merge_branch_recovers_from_a_stale_worktree_registration() {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        let g = |args: &[&str], dir: &Path| {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(dir)
                    .status()
                    .unwrap()
                    .success(),
                "git {args:?} failed"
            );
        };
        g(&["init", "-q"], &work);
        g(&["config", "user.email", "t@t"], &work);
        g(&["config", "user.name", "t"], &work);
        std::fs::write(work.join("base.txt"), b"base\n").unwrap();
        g(&["add", "."], &work);
        g(&["commit", "-qm", "base"], &work);
        let main = {
            let o = Command::new("git")
                .args(["symbolic-ref", "--short", "HEAD"])
                .current_dir(&work)
                .output()
                .unwrap();
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        g(&["checkout", "-q", "-b", "feature"], &work);
        std::fs::write(work.join("feat.txt"), b"feat\n").unwrap();
        g(&["add", "."], &work);
        g(&["commit", "-qm", "feat"], &work);
        g(&["checkout", "-q", &main], &work);

        let bare = td.path().join("bare.git");
        g(
            &[
                "clone",
                "--bare",
                "-q",
                work.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
            td.path(),
        );

        // Reproduce the stuck state exactly: register the worktree, then delete its
        // directory without unregistering it. This is what a failed `worktree remove`
        // followed by the unconditional `remove_dir_all` leaves behind.
        //
        // `gc.worktreePruneExpire=never` is set on purpose. Recovery must not depend on
        // git's prune expiry policy: a registration this fresh would sit inside any
        // sane expiry window, so a cleanup that only pruned on expiry would leave the
        // repo wedged. Both `worktree remove --force` and `worktree prune` unregister a
        // worktree whose gitdir target is gone regardless of this setting, and pinning
        // it here keeps that true if either call is ever changed.
        g(&["config", "gc.worktreePruneExpire", "never"], &bare);
        g(&["worktree", "add", "_merge_worktree", &main], &bare);
        std::fs::remove_dir_all(bare.join("_merge_worktree")).unwrap();
        assert!(
            bare.join("worktrees/_merge_worktree").exists(),
            "fixture must leave the registration behind"
        );

        let before = Command::new("git")
            .args(["rev-parse", &format!("refs/heads/{main}")])
            .current_dir(&bare)
            .output()
            .unwrap();
        let before = String::from_utf8_lossy(&before.stdout).trim().to_string();

        let merged = merge_branch(
            "git",
            &bare,
            &main,
            "feature",
            "did:key:zTest",
            "t",
            std::time::Instant::now() + std::time::Duration::from_secs(10),
        )
        .expect("a stale worktree registration must not wedge the merge endpoint");

        let after = Command::new("git")
            .args(["rev-parse", &format!("refs/heads/{main}")])
            .current_dir(&bare)
            .output()
            .unwrap();
        let after = String::from_utf8_lossy(&after.stdout).trim().to_string();
        assert_ne!(before, after, "the merge must advance refs/heads/{main}");
        assert_eq!(after, merged, "the returned sha must be the new branch tip");
    }

    /// Companion to the stale-registration case: the leftover worktree is also LOCKED.
    /// `git worktree remove --force` (ONE flag) refuses a locked worktree outright, and
    /// `git worktree prune` skips locked registrations too, so with a single --force the
    /// cleanup makes no progress and `worktree add` keeps failing. REVERT PROOF (RED):
    /// drop either --force from remove_worktree and this test fails.
    #[test]
    fn merge_branch_recovers_from_a_locked_stale_worktree() {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        let g = |args: &[&str], dir: &Path| {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(dir)
                    .status()
                    .unwrap()
                    .success(),
                "git {args:?} failed"
            );
        };
        g(&["init", "-q"], &work);
        g(&["config", "user.email", "t@t"], &work);
        g(&["config", "user.name", "t"], &work);
        std::fs::write(work.join("base.txt"), b"base\n").unwrap();
        g(&["add", "."], &work);
        g(&["commit", "-qm", "base"], &work);
        let main = {
            let o = Command::new("git")
                .args(["symbolic-ref", "--short", "HEAD"])
                .current_dir(&work)
                .output()
                .unwrap();
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        g(&["checkout", "-q", "-b", "feature"], &work);
        std::fs::write(work.join("feat.txt"), b"feat\n").unwrap();
        g(&["add", "."], &work);
        g(&["commit", "-qm", "feat"], &work);
        g(&["checkout", "-q", &main], &work);

        let bare = td.path().join("bare.git");
        g(
            &[
                "clone",
                "--bare",
                "-q",
                work.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
            td.path(),
        );

        g(&["worktree", "add", "_merge_worktree", &main], &bare);
        g(&["worktree", "lock", "_merge_worktree"], &bare);
        std::fs::remove_dir_all(bare.join("_merge_worktree")).unwrap();

        let before = Command::new("git")
            .args(["rev-parse", &format!("refs/heads/{main}")])
            .current_dir(&bare)
            .output()
            .unwrap();
        let before = String::from_utf8_lossy(&before.stdout).trim().to_string();

        let merged = merge_branch(
            "git",
            &bare,
            &main,
            "feature",
            "did:key:zTest",
            "t",
            std::time::Instant::now() + std::time::Duration::from_secs(10),
        )
        .expect("a locked leftover worktree must not wedge the merge endpoint");

        let after = Command::new("git")
            .args(["rev-parse", &format!("refs/heads/{main}")])
            .current_dir(&bare)
            .output()
            .unwrap();
        let after = String::from_utf8_lossy(&after.stdout).trim().to_string();
        assert_ne!(before, after, "the merge must advance refs/heads/{main}");
        assert_eq!(after, merged, "the returned sha must be the new branch tip");
    }

    /// The third leftover shape: a `_merge_worktree` DIRECTORY with no registration
    /// behind it, which is what a crash between `worktree add` creating the directory
    /// and git recording it leaves. `git worktree remove` refuses this one outright
    /// ("is not a working tree"), so the `remove_dir_all` in remove_worktree is the
    /// only thing that clears it and `worktree add` otherwise fails on the existing
    /// path. REVERT PROOF (RED): drop the remove_dir_all from remove_worktree and this
    /// test fails.
    #[test]
    fn merge_branch_recovers_from_an_unregistered_leftover_directory() {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        let g = |args: &[&str], dir: &Path| {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(dir)
                    .status()
                    .unwrap()
                    .success(),
                "git {args:?} failed"
            );
        };
        g(&["init", "-q"], &work);
        g(&["config", "user.email", "t@t"], &work);
        g(&["config", "user.name", "t"], &work);
        std::fs::write(work.join("base.txt"), b"base\n").unwrap();
        g(&["add", "."], &work);
        g(&["commit", "-qm", "base"], &work);
        let main = {
            let o = Command::new("git")
                .args(["symbolic-ref", "--short", "HEAD"])
                .current_dir(&work)
                .output()
                .unwrap();
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        g(&["checkout", "-q", "-b", "feature"], &work);
        std::fs::write(work.join("feat.txt"), b"feat\n").unwrap();
        g(&["add", "."], &work);
        g(&["commit", "-qm", "feat"], &work);
        g(&["checkout", "-q", &main], &work);

        let bare = td.path().join("bare.git");
        g(
            &[
                "clone",
                "--bare",
                "-q",
                work.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
            td.path(),
        );

        // A directory in the way, with nothing registered behind it.
        std::fs::create_dir_all(bare.join("_merge_worktree")).unwrap();
        std::fs::write(bare.join("_merge_worktree/leftover.txt"), b"junk\n").unwrap();
        assert!(
            !bare.join("worktrees/_merge_worktree").exists(),
            "fixture must leave no registration, only the directory"
        );

        let before = Command::new("git")
            .args(["rev-parse", &format!("refs/heads/{main}")])
            .current_dir(&bare)
            .output()
            .unwrap();
        let before = String::from_utf8_lossy(&before.stdout).trim().to_string();

        let merged = merge_branch(
            "git",
            &bare,
            &main,
            "feature",
            "did:key:zTest",
            "t",
            std::time::Instant::now() + std::time::Duration::from_secs(10),
        )
        .expect("an unregistered leftover directory must not wedge the merge endpoint");

        let after = Command::new("git")
            .args(["rev-parse", &format!("refs/heads/{main}")])
            .current_dir(&bare)
            .output()
            .unwrap();
        let after = String::from_utf8_lossy(&after.stdout).trim().to_string();
        assert_ne!(before, after, "the merge must advance refs/heads/{main}");
        assert_eq!(after, merged, "the returned sha must be the new branch tip");
    }

    // #400: `log` may fold a failed `git log` into Ok(vec![]) only when the ref
    // genuinely does not resolve (an empty repo). A ref that resolves but
    // fails to read is an error, not an empty history.
    #[test]
    fn log_empty_is_empty_and_resolved_ref_read_failure_errors() {
        let td = tempfile::TempDir::new().unwrap();
        let work: &Path = td.path();
        let g = |args: &[&str]| {
            assert!(Command::new("git")
                .args(args)
                .current_dir(work)
                .status()
                .unwrap()
                .success());
        };
        g(&["init", "-q"]);
        g(&["config", "user.email", "t@t"]);
        g(&["config", "user.name", "t"]);

        // No commits: nothing resolves, so a failed log is a real empty repo.
        assert!(super::log(work, "HEAD", 10).unwrap().is_empty());

        std::fs::write(work.join("f.txt"), b"x\n").unwrap();
        g(&["add", "."]);
        g(&["commit", "-qm", "c1"]);
        assert_eq!(super::log(work, "HEAD", 10).unwrap().len(), 1);

        // Corrupt the object the branch resolves to: `git log` fails but
        // `rev-parse --verify` still resolves the name, so the failure must
        // surface as an error rather than an empty history.
        let oid = {
            let o = Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(work)
                .output()
                .unwrap();
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        let obj = work.join(".git/objects").join(&oid[..2]).join(&oid[2..]);
        std::fs::remove_file(&obj).unwrap();
        std::fs::write(&obj, b"garbage").unwrap();

        assert!(super::log(work, "HEAD", 10).is_err());
    }

    // #400 (review round 2): `rev-parse --verify --quiet` exits 1 both for an
    // absent ref and for a ref file holding garbage, so exit 1 alone cannot
    // prove an empty history. A populated repo whose branch ref is damaged
    // (objects intact) must error; an unborn branch must stay empty.
    #[test]
    fn log_damaged_branch_ref_errors_but_unborn_branch_stays_empty() {
        let td = tempfile::TempDir::new().unwrap();
        let work: &Path = td.path();
        let g = |args: &[&str]| {
            assert!(Command::new("git")
                .args(args)
                .current_dir(work)
                .status()
                .unwrap()
                .success());
        };
        g(&["init", "-q", "-b", "main"]);
        g(&["config", "user.email", "t@t"]);
        g(&["config", "user.name", "t"]);

        // Unborn: HEAD names refs/heads/main, which does not exist yet.
        assert!(super::log(work, "HEAD", 10).unwrap().is_empty());
        assert!(super::log(work, "refs/heads/main", 10).unwrap().is_empty());

        std::fs::write(work.join("f.txt"), b"x\n").unwrap();
        g(&["add", "."]);
        g(&["commit", "-qm", "c1"]);
        assert_eq!(super::log(work, "HEAD", 10).unwrap().len(), 1);

        // Damage only the ref; every object stays readable.
        std::fs::write(work.join(".git/refs/heads/main"), b"garbage\n").unwrap();
        assert!(
            super::log(work, "HEAD", 10).is_err(),
            "a malformed branch ref behind HEAD is a read failure, not an empty history"
        );
        assert!(
            super::log(work, "refs/heads/main", 10).is_err(),
            "the same ref named directly must also error"
        );

        // A name that simply is not there is still an empty history.
        assert!(super::log(work, "refs/heads/nope", 10).unwrap().is_empty());
    }

    /// `for-each-ref <name>` also lists refs below `<name>/`, so a ref that
    /// is absent while a descendant exists must still read as absent: an
    /// empty history, not a "present but unreadable" error.
    #[test]
    fn log_absent_ref_with_only_a_descendant_ref_is_empty() {
        let td = tempfile::TempDir::new().unwrap();
        let work: &Path = td.path();
        let g = |args: &[&str]| {
            assert!(Command::new("git")
                .args(args)
                .current_dir(work)
                .status()
                .unwrap()
                .success());
        };
        g(&["init", "-q", "-b", "main"]);
        g(&["config", "user.email", "t@t"]);
        g(&["config", "user.name", "t"]);
        std::fs::write(work.join("f.txt"), b"x\n").unwrap();
        g(&["add", "."]);
        g(&["commit", "-qm", "c1"]);
        g(&["update-ref", "refs/heads/topic/one", "HEAD"]);

        assert!(
            super::log(work, "refs/heads/topic", 10).unwrap().is_empty(),
            "refs/heads/topic does not exist; only refs/heads/topic/one does"
        );
        // The descendant itself still resolves and logs normally.
        assert_eq!(
            super::log(work, "refs/heads/topic/one", 10).unwrap().len(),
            1
        );
    }

    /// The rev-parse recheck inside `log` must distinguish "ref missing"
    /// (exit 1 -> empty history) from a real probe failure (exit 128 on a
    /// non-repo -> error), not fold both into `Ok(vec![])`.
    #[test]
    fn log_probe_failure_on_a_non_repo_errors_instead_of_empty() {
        let td = tempfile::TempDir::new().unwrap();
        // A directory that is not a git repo at all: `git log` fails and the
        // `rev-parse` recheck fails with 128, which is not "missing ref".
        let not_a_repo = td.path().join("not-a-repo");
        std::fs::create_dir_all(&not_a_repo).unwrap();
        assert!(
            super::log(&not_a_repo, "HEAD", 10).is_err(),
            "a rev-parse probe failure must not read as an empty repo"
        );
    }

    // ---- bounded head resolution, position lookup, and paged log ----

    fn far_deadline() -> std::time::Instant {
        std::time::Instant::now() + std::time::Duration::from_secs(60)
    }

    /// Run real git in `dir` with fixed identity and a fixed commit date, and
    /// return trimmed stdout. The developer's git config and default hash are
    /// shut out so a global setting (commit signing, sha256) cannot change the
    /// fixture.
    fn git_at(dir: &Path, args: &[&str], date: i64) -> String {
        let when = format!("{date} +0000");
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_DEFAULT_HASH")
            .env("GIT_AUTHOR_NAME", "Test Author")
            .env("GIT_AUTHOR_EMAIL", "author@example.com")
            .env("GIT_COMMITTER_NAME", "Test Committer")
            .env("GIT_COMMITTER_EMAIL", "committer@example.com")
            .env("GIT_AUTHOR_DATE", &when)
            .env("GIT_COMMITTER_DATE", &when)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// Empty commit with `subject` at time `t`; returns its id.
    fn commit_at(dir: &Path, subject: &str, t: i64) -> String {
        git_at(dir, &["commit", "--allow-empty", "-q", "-m", subject], t);
        git_at(dir, &["rev-parse", "HEAD"], t)
    }

    const T0: i64 = 1_700_000_000;

    /// A working repo with `main` holding c1..c5 (c5 newest). Returns the
    /// tempdir, the repo's git dir (laid out like a bare repo for the
    /// functions under test), and the ids c1..c5 in that order.
    fn linear_repo() -> (tempfile::TempDir, std::path::PathBuf, Vec<String>) {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().to_path_buf();
        git_at(&work, &["init", "-q", "-b", "main"], T0);
        let ids = (1..=5)
            .map(|i| commit_at(&work, &format!("c{i}"), T0 + i * 100))
            .collect();
        let git_dir = work.join(".git");
        (td, git_dir, ids)
    }

    fn hashes(commits: Vec<super::CommitInfo>) -> Vec<String> {
        commits.into_iter().map(|c| c.hash).collect()
    }

    #[test]
    fn bounded_log_pages_a_linear_history_by_cursor() {
        let (_td, git_dir, ids) = linear_repo();
        let head = super::resolve_head_id_bounded("git", &git_dir, "main", far_deadline())
            .unwrap()
            .expect("a populated repo has a head");
        assert_eq!(head, ids[4], "head is the newest commit");

        let after = |id: &str| {
            hashes(
                super::log_after_bounded("git", &git_dir, &head, id, 2, far_deadline())
                    .unwrap()
                    .unwrap(),
            )
        };

        let first = super::log_bounded("git", &git_dir, &head, 2, far_deadline()).unwrap();
        assert_eq!(hashes(first), vec![ids[4].clone(), ids[3].clone()]);
        assert_eq!(after(&ids[3]), vec![ids[2].clone(), ids[1].clone()]);
        assert_eq!(after(&ids[1]), vec![ids[0].clone()]);
        assert_eq!(after(&ids[0]), Vec::<String>::new());
        assert_eq!(after(&ids[4]), vec![ids[3].clone(), ids[2].clone()]);

        // The row format is the one `log` serves.
        let first = super::log_bounded("git", &git_dir, &head, 1, far_deadline()).unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].subject, "c5");
        assert_eq!(first[0].author_name, "Test Author");
        assert_eq!(first[0].author_email, "author@example.com");
        assert_eq!(first[0].timestamp, T0 + 500);
    }

    #[test]
    fn bounded_log_matches_the_unbounded_log_rows() {
        let (_td, git_dir, ids) = linear_repo();
        let head = super::resolve_head_id_bounded("git", &git_dir, "main", far_deadline())
            .unwrap()
            .unwrap();
        let bounded = super::log_bounded("git", &git_dir, &head, 3, far_deadline()).unwrap();
        let unbounded = super::log(&git_dir, "HEAD", 3).unwrap();
        assert_eq!(hashes(bounded.clone()), hashes(unbounded.clone()));
        assert_eq!(
            hashes(bounded),
            vec![ids[4].clone(), ids[3].clone(), ids[2].clone()]
        );
        for (b, u) in super::log_bounded("git", &git_dir, &head, 3, far_deadline())
            .unwrap()
            .iter()
            .zip(unbounded.iter())
        {
            assert_eq!(
                (&b.author_name, &b.author_email, b.timestamp, &b.subject),
                (&u.author_name, &u.author_email, u.timestamp, &u.subject)
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn bounded_log_passes_no_show_signature() {
        let td = tempfile::TempDir::new().unwrap();
        let fake = td.path().join("loggit");
        write_fake_git(
            &fake,
            "#!/bin/sh\n\
             found=0\n\
             for arg in \"$@\"; do\n\
             \x20 if [ \"$arg\" = \"--no-show-signature\" ]; then found=1; fi\n\
             done\n\
             if [ \"$found\" != 1 ]; then echo missing-no-show-signature >&2; exit 1; fi\n\
             printf '%s\\n' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'Test Author' 'author@example.com' '1700000100' 'signed row'\n",
        );

        let rows = super::log_bounded(fake.to_str().unwrap(), td.path(), "head", 1, far_deadline())
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].hash, "a".repeat(40));
        assert_eq!(rows[0].subject, "signed row");
        assert_eq!(rows[0].timestamp, T0 + 100);
    }

    /// base, then A1/A2 on branch `a` and B1/B2 on `main`, then merge M of `a`
    /// into `main`. Committer dates make the history order exactly
    /// M, B2, A2, B1, A1, base. Returns [M, B2, A2, B1, A1, base] ids.
    fn merge_repo() -> (tempfile::TempDir, std::path::PathBuf, Vec<String>) {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().to_path_buf();
        git_at(&work, &["init", "-q", "-b", "main"], T0);
        let base = commit_at(&work, "base", T0 + 100);
        git_at(&work, &["checkout", "-q", "-b", "a"], T0 + 110);
        let a1 = commit_at(&work, "A1", T0 + 200);
        git_at(&work, &["checkout", "-q", "main"], T0 + 210);
        let b1 = commit_at(&work, "B1", T0 + 300);
        git_at(&work, &["checkout", "-q", "a"], T0 + 310);
        let a2 = commit_at(&work, "A2", T0 + 400);
        git_at(&work, &["checkout", "-q", "main"], T0 + 410);
        let b2 = commit_at(&work, "B2", T0 + 500);
        git_at(&work, &["merge", "--no-ff", "-q", "-m", "M", "a"], T0 + 600);
        let m = git_at(&work, &["rev-parse", "HEAD"], T0 + 600);
        let git_dir = work.join(".git");
        (td, git_dir, vec![m, b2, a2, b1, a1, base])
    }

    #[test]
    fn bounded_log_pages_a_merge_history_exactly_once_each() {
        let (_td, git_dir, order) = merge_repo();
        let head = super::resolve_head_id_bounded("git", &git_dir, "main", far_deadline())
            .unwrap()
            .unwrap();
        assert_eq!(head, order[0]);

        // The expected skips are the documented order, not derived from the code.
        for (i, id) in order.iter().enumerate() {
            let skip = format!("--skip={}", i + 1);
            let (status, old, _) = crate::git::visibility_pack::run_bounded_git_raw(
                "git",
                &[
                    "log",
                    "--no-show-signature",
                    super::LOG_FORMAT,
                    &skip,
                    "-n",
                    "2",
                    &head,
                ],
                &git_dir,
                b"",
                far_deadline(),
            )
            .unwrap();
            assert!(status.success());
            let new = super::log_after_bounded("git", &git_dir, &head, id, 2, far_deadline())
                .unwrap()
                .unwrap();
            assert_eq!(
                serde_json::to_vec(&new).unwrap(),
                serde_json::to_vec(&super::parse_log_output(&old)).unwrap(),
                "page after {id}"
            );
        }

        // Page by the last row's id, as a client would.
        let mut seen: Vec<Vec<String>> = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let rows = match &after {
                Some(id) => super::log_after_bounded("git", &git_dir, &head, id, 2, far_deadline())
                    .unwrap()
                    .unwrap(),
                None => super::log_bounded("git", &git_dir, &head, 2, far_deadline()).unwrap(),
            };
            let page = hashes(rows);
            if page.is_empty() {
                seen.push(page);
                break;
            }
            after = page.last().cloned();
            seen.push(page);
        }
        assert_eq!(
            seen,
            vec![
                vec![order[0].clone(), order[1].clone()],
                vec![order[2].clone(), order[3].clone()],
                vec![order[4].clone(), order[5].clone()],
                vec![],
            ]
        );
    }

    #[test]
    fn commit_page_is_not_found_for_commits_outside_the_head_history() {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().to_path_buf();
        git_at(&work, &["init", "-q", "-b", "main"], T0);
        commit_at(&work, "m1", T0 + 100);
        // A commit only on a branch that is then deleted: it stays in the object store.
        git_at(&work, &["checkout", "-q", "-b", "gone"], T0 + 150);
        let deleted = commit_at(&work, "gone1", T0 + 200);
        // A commit on another live branch that main does not contain.
        git_at(&work, &["checkout", "-q", "main"], T0 + 250);
        git_at(&work, &["checkout", "-q", "-b", "other"], T0 + 260);
        let other = commit_at(&work, "other1", T0 + 300);
        git_at(&work, &["checkout", "-q", "main"], T0 + 350);
        let m2 = commit_at(&work, "m2", T0 + 400);
        git_at(&work, &["branch", "-D", "gone"], T0 + 450);
        let tree = git_at(&work, &["rev-parse", "HEAD^{tree}"], T0);
        let git_dir = work.join(".git");

        // The ids really are in the store, so "not found" is about history, not absence.
        assert_eq!(git_at(&work, &["cat-file", "-t", &deleted], T0), "commit");
        assert_eq!(git_at(&work, &["cat-file", "-t", &other], T0), "commit");
        assert_eq!(git_at(&work, &["cat-file", "-t", &tree], T0), "tree");

        let head = super::resolve_head_id_bounded("git", &git_dir, "main", far_deadline())
            .unwrap()
            .unwrap();
        assert_eq!(head, m2);
        for (label, id) in [
            ("deleted branch", deleted.as_str()),
            ("other live branch", other.as_str()),
            ("tree id", tree.as_str()),
            ("well-formed id naming nothing", &"a".repeat(40)),
        ] {
            assert!(
                super::log_after_bounded("git", &git_dir, &head, id, 2, far_deadline())
                    .unwrap()
                    .is_none(),
                "{label} must read as not found"
            );
        }
        // Control: a commit in the history is found.
        assert!(
            super::log_after_bounded("git", &git_dir, &head, &m2, 2, far_deadline())
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn resolve_head_id_follows_head_then_preferred_then_the_branch_scan() {
        // HEAD resolves: it wins over the preferred branch.
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().to_path_buf();
        git_at(&work, &["init", "-q", "-b", "main"], T0);
        let main_id = commit_at(&work, "m", T0 + 100);
        git_at(&work, &["checkout", "-q", "-b", "side"], T0 + 150);
        let side_id = commit_at(&work, "s", T0 + 200);
        git_at(&work, &["checkout", "-q", "main"], T0 + 250);
        let git_dir = work.join(".git");
        let resolve = |preferred: &str| {
            super::resolve_head_id_bounded("git", &git_dir, preferred, far_deadline()).unwrap()
        };
        assert_eq!(resolve("side"), Some(main_id.clone()));

        // HEAD unborn: the preferred branch is used when it exists.
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/unborn\n").unwrap();
        assert_eq!(resolve("side"), Some(side_id.clone()));
        // Preferred missing: the scan prefers main over other names.
        assert_eq!(resolve("nope"), Some(main_id.clone()));
        // No main/master/develop: the first branch alphabetically.
        git_at(&work, &["branch", "-m", "main", "zeta"], T0 + 300);
        git_at(&work, &["branch", "-m", "side", "alpha"], T0 + 310);
        assert_eq!(resolve("nope"), Some(side_id));
        let _ = main_id;
    }

    #[test]
    fn resolve_head_id_head_ref_present_but_commit_missing_is_an_error() {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().to_path_buf();
        git_at(&work, &["init", "-q", "-b", "main"], T0);
        let main_id = commit_at(&work, "m", T0 + 100);
        git_at(&work, &["checkout", "-q", "-b", "side"], T0 + 150);
        let side_id = commit_at(&work, "s", T0 + 200);
        git_at(&work, &["checkout", "-q", "main"], T0 + 250);
        let git_dir = work.join(".git");

        // main's ref still names the commit, but the object is gone: HEAD is
        // present yet unreadable, which is an error (#400), not a fallback to
        // the preferred branch's history.
        let (dir, file) = main_id.split_at(2);
        std::fs::remove_file(git_dir.join("objects").join(dir).join(file)).unwrap();

        let out = super::resolve_head_id_bounded("git", &git_dir, "side", far_deadline());
        assert!(
            out.is_err(),
            "a present-but-unreadable HEAD must not serve another branch: {out:?}"
        );
        let _ = side_id;
    }

    #[test]
    fn resolve_head_id_unborn_head_with_an_absent_ref_is_none() {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().to_path_buf();
        git_at(&work, &["init", "-q", "-b", "main"], T0);
        let git_dir = work.join(".git");
        assert_eq!(
            super::resolve_head_id_bounded("git", &git_dir, "main", far_deadline()).unwrap(),
            None,
            "an unborn HEAD is an empty history, not an error"
        );
    }

    #[test]
    fn resolve_head_id_ref_file_holding_garbage_is_an_error_not_empty() {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().to_path_buf();
        git_at(&work, &["init", "-q", "-b", "main"], T0);
        commit_at(&work, "c1", T0 + 100);
        let git_dir = work.join(".git");
        std::fs::write(git_dir.join("refs/heads/main"), b"garbage\n").unwrap();
        let out = super::resolve_head_id_bounded("git", &git_dir, "main", far_deadline());
        assert!(
            out.is_err(),
            "a damaged branch ref must not read as an empty history: {out:?}"
        );
    }

    #[test]
    fn resolve_head_id_branch_scan_with_a_broken_ref_errors_not_empty() {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().to_path_buf();
        git_at(&work, &["init", "-q", "-b", "main"], T0);
        commit_at(&work, "c1", T0 + 100);
        let git_dir = work.join(".git");

        // HEAD is unborn, so resolution reaches the refs/heads scan. The scan
        // omits the broken main ref and reports it only on stderr.
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/unborn\n").unwrap();
        std::fs::write(git_dir.join("refs/heads/main"), b"garbage\n").unwrap();

        let err = super::resolve_head_id_bounded("git", &git_dir, "missing", far_deadline())
            .expect_err("a scan diagnostic must not read as an empty repository");
        assert!(
            format!("{err:#}").contains("incomplete branch scan"),
            "got: {err:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_head_id_branch_scan_preserves_a_non_utf8_branch_name() {
        use std::os::unix::ffi::OsStrExt;

        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().to_path_buf();
        git_at(&work, &["init", "-q", "-b", "main"], T0);
        let commit = commit_at(&work, "c1", T0 + 100);
        let git_dir = work.join(".git");

        // Keep the only branch under a non-UTF-8 file name and make HEAD
        // unborn, forcing the branch scan to select it by its raw bytes.
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/unborn\n").unwrap();
        let raw_ref = git_dir
            .join("refs/heads")
            .join(std::ffi::OsStr::from_bytes(b"raw-\xff"));
        std::fs::write(&raw_ref, format!("{commit}\n")).unwrap();
        git_at(&work, &["update-ref", "-d", "refs/heads/main"], T0 + 110);

        assert_eq!(
            super::resolve_head_id_bounded("git", &git_dir, "missing", far_deadline()).unwrap(),
            Some(commit),
            "the scan must resolve the object id from the raw listing row"
        );
    }

    #[test]
    fn resolve_head_id_on_a_non_repo_is_an_error_not_empty() {
        let td = tempfile::TempDir::new().unwrap();
        let not_a_repo = td.path().join("not-a-repo");
        std::fs::create_dir_all(&not_a_repo).unwrap();
        let out = super::resolve_head_id_bounded("git", &not_a_repo, "main", far_deadline());
        assert!(
            out.is_err(),
            "a failed probe must not read as empty: {out:?}"
        );
    }

    #[test]
    fn log_bounded_failure_is_an_error_not_an_empty_page() {
        let (_td, git_dir, _ids) = linear_repo();
        let missing = "b".repeat(40);
        let out = super::log_bounded("git", &git_dir, &missing, 5, far_deadline());
        assert!(out.is_err(), "an unreadable head is an error: {out:?}");
        let out = super::log_after_bounded("git", &git_dir, &missing, &missing, 5, far_deadline());
        assert!(out.is_err(), "a failed rev-list is an error: {out:?}");
    }

    /// Fake git that sleeps on `slow` and hands every other subcommand to real git.
    #[cfg(unix)]
    fn slow_on(dir: &Path, slow: &str) -> String {
        let p = dir.join("slowgit");
        write_fake_git(
            &p,
            &format!(
                "#!/bin/sh\ncase \"$1\" in\n  {slow}) sleep 30 ;;\n  *) exec git \"$@\" ;;\nesac\n"
            ),
        );
        p.to_str().unwrap().to_string()
    }

    #[cfg(unix)]
    fn is_service_timeout(err: &anyhow::Error) -> bool {
        err.downcast_ref::<crate::git::smart_http::GitServiceTimeout>()
            .is_some()
    }

    #[cfg(unix)]
    #[test]
    fn head_resolution_times_out_when_rev_parse_hangs() {
        let (td, git_dir, _ids) = linear_repo();
        let fake = slow_on(td.path(), "rev-parse");
        let started = std::time::Instant::now();
        let err = super::resolve_head_id_bounded(
            &fake,
            &git_dir,
            "main",
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        )
        .expect_err("a hung rev-parse must time out");
        assert!(is_service_timeout(&err), "got: {err:#}");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[cfg(unix)]
    #[test]
    fn commit_page_scan_times_out_when_rev_list_hangs() {
        let (td, git_dir, ids) = linear_repo();
        let fake = slow_on(td.path(), "rev-list");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let head = super::resolve_head_id_bounded(&fake, &git_dir, "main", deadline)
            .unwrap()
            .unwrap();
        let started = std::time::Instant::now();
        let err = super::log_after_bounded(&fake, &git_dir, &head, &ids[0], 5, deadline)
            .expect_err("a hung rev-list must time out");
        assert!(is_service_timeout(&err), "got: {err:#}");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[cfg(unix)]
    #[test]
    fn log_page_times_out_when_log_hangs() {
        let (td, git_dir, _ids) = linear_repo();
        let fake = slow_on(td.path(), "log");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let head = super::resolve_head_id_bounded(&fake, &git_dir, "main", deadline)
            .unwrap()
            .unwrap();
        let started = std::time::Instant::now();
        let err = super::log_bounded(&fake, &git_dir, &head, 5, deadline)
            .expect_err("a hung log must time out");
        assert!(is_service_timeout(&err), "got: {err:#}");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    /// A rev-list that prints the cursor and a page, then never stops:
    /// the scan must return the page instead of reading to the deadline.
    #[cfg(unix)]
    #[test]
    fn commit_page_scan_stops_reading_once_the_page_is_full() {
        let (_repo, git_dir, ids) = linear_repo();
        let td = tempfile::TempDir::new().unwrap();
        let fake = td.path().join("endless");
        write_fake_git(
            &fake,
            &format!(
                "#!/bin/sh\ncase \"$1\" in\n  rev-list) echo {}; echo {}; echo {}; exec yes cccc ;;\n  log) case \"$*\" in *' --no-walk=unsorted --stdin') exec git \"$@\" ;; *) exit 1 ;; esac ;;\nesac\n",
                ids[4], ids[3], ids[2]
            ),
        );
        let started = std::time::Instant::now();
        let found = super::log_after_bounded(
            fake.to_str().unwrap(),
            &git_dir,
            &ids[4],
            &ids[3],
            1,
            std::time::Instant::now() + std::time::Duration::from_secs(20),
        )
        .unwrap()
        .unwrap();
        assert_eq!(hashes(found), vec![ids[2].clone()]);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "the scan kept reading after it found a page"
        );
    }

    /// Output with no line break cannot be a rev-list: the scan must fail rather
    /// than buffer it without bound.
    #[cfg(unix)]
    #[test]
    fn commit_page_scan_rejects_an_unbounded_line_instead_of_buffering_it() {
        let td = tempfile::TempDir::new().unwrap();
        let fake = td.path().join("noline");
        write_fake_git(
            &fake,
            "#!/bin/sh\ncase \"$1\" in\n  rev-list) yes x | tr -d '\\n' ;;\nesac\n",
        );
        let started = std::time::Instant::now();
        let err = super::log_after_bounded(
            fake.to_str().unwrap(),
            td.path(),
            "head",
            "bbbb",
            1,
            std::time::Instant::now() + std::time::Duration::from_secs(20),
        )
        .expect_err("a line with no end must be refused");
        assert!(!is_service_timeout(&err), "got: {err:#}");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn commit_page_scan_matches_a_line_split_across_chunks() {
        let mut scan = super::CommitPageScan::new(b"bbb", 1);
        let id = "a".repeat(40);
        for byte in b"aa\nbb" {
            assert!(scan.feed(&[*byte]).unwrap());
        }
        assert!(scan.feed(b"b").unwrap());
        // The id is complete but its line has not ended: not yet a match.
        assert_eq!(scan.page, None);
        assert!(scan.feed(b"\n").unwrap());
        assert!(scan.feed(&id.as_bytes()[..39]).unwrap());
        assert!(!scan.feed(b"a\n").unwrap());
        assert_eq!(scan.finish().unwrap(), Some(format!("{id}\n").into_bytes()));

        // A longer line that merely starts with the target is not a match.
        let mut scan = super::CommitPageScan::new(b"bbb", 1);
        assert!(scan.feed(b"bbbb\n").unwrap());
        assert_eq!(scan.page, None);
        assert!(scan.feed(b"bbb\n").unwrap());
        assert_eq!(scan.finish().unwrap(), Some(vec![]));
    }

    /// `run_git_blob_digest` answers `None` only for a proven-absent path:
    /// a missing name inside a valid commit. A real blob with git broken
    /// underneath it is an `Err`, so the verifier's retry sees a failure,
    /// not a false absence.
    #[tokio::test]
    async fn blob_digest_none_only_for_confirmed_absence() {
        let td = tempfile::TempDir::new().unwrap();
        let work: &Path = td.path();
        let g = |args: &[&str]| {
            assert!(Command::new("git")
                .args(args)
                .current_dir(work)
                .status()
                .unwrap()
                .success());
        };
        g(&["init", "-q", "-b", "main"]);
        g(&["config", "user.email", "t@t"]);
        g(&["config", "user.name", "t"]);
        std::fs::write(work.join("f.txt"), b"blob-bytes\n").unwrap();
        g(&["add", "."]);
        g(&["commit", "-qm", "c1"]);

        let timeout = std::time::Duration::from_secs(30);
        let digest = super::run_git_blob_digest("git", work, "HEAD:f.txt", timeout, 8)
            .await
            .expect("digest runs")
            .expect("present blob digests");
        assert_eq!(
            digest.sha256_hex,
            twigpine_core::cid::sha256_hex(b"blob-bytes\n")
        );

        // A path absent from the commit is a confirmed None.
        assert!(
            super::run_git_blob_digest("git", work, "HEAD:nope.txt", timeout, 8)
                .await
                .expect("absent probe runs")
                .is_none()
        );

        // A malformed .git/config breaks git itself: the present blob must
        // be an Err, not a false None. The same failure on the absent path
        // is an Err too.
        std::fs::write(work.join(".git/config"), b"not [valid").unwrap();
        assert!(
            super::run_git_blob_digest("git", work, "HEAD:f.txt", timeout, 8)
                .await
                .is_err()
        );
        assert!(
            super::run_git_blob_digest("git", work, "HEAD:nope.txt", timeout, 8)
                .await
                .is_err()
        );
    }

    /// Fake git that delegates to real git but reports `%(*objectname)` /
    /// `%(*objecttype)` the way git 2.56 does (peeled to the first non-tag)
    /// where the installed git peels only one level. The listing must report a
    /// tag of a tag at one level under either report.
    #[cfg(unix)]
    fn fully_peeling_git(dir: &Path) -> String {
        let p = dir.join("peelgit");
        write_fake_git(
            &p,
            "#!/usr/bin/env bash\n\
             set -euo pipefail\n\
             if [ \"$1\" != \"for-each-ref\" ]; then exec git \"$@\"; fi\n\
             git \"$@\" | tr '\\0' '\\t' | while IFS= read -r line; do\n\
             \x20 peeled=$(cut -f4 <<< \"$line\")\n\
             \x20 if [ -n \"$peeled\" ]; then\n\
             \x20   peeled=$(git rev-parse \"$peeled^{}\")\n\
             \x20   line=$(cut -f1-3 <<< \"$line\")$'\\t'\"$peeled\"$'\\t'\"$(git cat-file -t \"$peeled\")\"\n\
             \x20 fi\n\
             \x20 echo \"$line\"\n\
             done | tr '\\t' '\\0'\n",
        );
        p.to_str().unwrap().to_string()
    }

    #[cfg(unix)]
    #[test]
    fn tag_of_a_tag_reports_one_level_deep_whatever_git_peels() {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().to_path_buf();
        git_at(&work, &["init", "-q", "-b", "main"], T0);
        let c = commit_at(&work, "c1", T0 + 100);
        git_at(&work, &["tag", "-a", "-m", "inner", "inner", &c], T0 + 110);
        let inner = git_at(&work, &["rev-parse", "refs/tags/inner"], T0);
        git_at(
            &work,
            &["tag", "-a", "-m", "outer", "outer", &inner],
            T0 + 120,
        );
        git_at(&work, &["tag", "light", &c], T0);
        let git_dir = work.join(".git");

        let fake = fully_peeling_git(td.path());
        let (tags, truncated) =
            super::list_tags_bounded(&fake, &git_dir, 100, far_deadline()).unwrap();
        assert!(!truncated);
        let row = |name: &str| tags.iter().find(|t| t.name == name).unwrap();

        // The contract is one level: `outer` reports the inner tag object with
        // type `tag`, never the commit a full peel would reach.
        let outer = row("outer");
        assert_eq!(outer.target, inner, "outer must name the inner tag object");
        assert_eq!(outer.target_type, "tag");
        assert!(outer.annotated);
        assert_eq!(row("inner").target, c);
        assert_eq!(row("inner").target_type, "commit");
        assert_eq!(row("light").target, c);
        assert!(!row("light").annotated);
    }

    /// A complete line longer than an object id is refused the same way whether
    /// its bytes arrive in one chunk or split across several.
    #[test]
    fn commit_page_scan_rejects_an_overlong_complete_line_in_one_chunk() {
        let mut scan = super::CommitPageScan::new(b"bbb", 1);
        let mut chunk = vec![b'x'; super::MAX_REV_LIST_LINE + 1];
        chunk.extend_from_slice(b"\nbbb\n");
        assert!(
            scan.feed(&chunk).is_err(),
            "an overlong line must be refused before the target is compared"
        );
    }

    /// git skips a broken tag ref with only a warning on stderr and exits 0;
    /// the listing must fail rather than return the tags without it. A repo
    /// with no tags at all is still an empty listing.
    #[test]
    fn tag_listing_fails_on_a_broken_tag_ref_instead_of_skipping_it() {
        let td = tempfile::TempDir::new().unwrap();
        let work = td.path().to_path_buf();
        git_at(&work, &["init", "-q", "-b", "main"], T0);
        commit_at(&work, "c1", T0 + 100);
        let git_dir = work.join(".git");

        let (tags, truncated) =
            super::list_tags_bounded("git", &git_dir, 100, far_deadline()).unwrap();
        assert!(tags.is_empty() && !truncated, "no tags is an empty listing");

        git_at(&work, &["tag", "good"], T0);
        std::fs::write(git_dir.join("refs/tags/broken"), b"not-an-oid\n").unwrap();
        let err = super::list_tags_bounded("git", &git_dir, 100, far_deadline())
            .expect_err("a broken tag ref must not be silently skipped");
        assert!(
            format!("{err:#}").contains("incomplete tag scan"),
            "got: {err:#}"
        );
    }
}
