//! Scheduled external-forge fetches for canonical INBOUND mirrors.
//!
//! This worker is deliberately separate from `sync`, which mirrors repositories
//! between Gitlawb peers. External upstream URLs are owner-controlled data that
//! eventually reach `git fetch`, so each cycle resolves DNS itself, validates
//! every address, and pins the approved answers into Git/libcurl with
//! `http.curloptResolve`. Redirects, proxies, credential helpers, submodule
//! recursion, and non-HTTPS protocols are disabled at the command boundary.

use anyhow::{Context, Result};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, warn};

use crate::config::Config;
use crate::db::{Db, InboundMirrorTarget, MirrorStatus, MirrorTransitionPhase};
use crate::git::repo_store::RepoStore;
use crate::git::version::{parse_git_version, MIN_CURL_OPT_RESOLVE_GIT};
use crate::state::{repo_identity_key, RepoWriteLeases};

const DNS_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PINNED_ADDRESSES: usize = 32;

#[derive(Debug, Clone, Copy)]
struct EgressPolicy;

#[derive(Debug, Clone, PartialEq, Eq)]
struct PinnedUpstream {
    url: String,
    curlopt_resolve: Vec<String>,
}

impl EgressPolicy {
    async fn resolve(&self, url: reqwest::Url) -> Result<PinnedUpstream> {
        let raw_host = url.host_str().context("mirror upstream URL has no host")?;
        let connect_host = raw_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let policy_host = normalize_policy_host(&connect_host);
        reject_always_local_hostname(&policy_host)?;
        let port = url
            .port_or_known_default()
            .context("mirror upstream URL has no known port")?;

        if let Ok(ip) = connect_host.parse::<IpAddr>() {
            self.validate_addresses(&policy_host, &[ip])?;
            return Ok(PinnedUpstream {
                url: url.to_string(),
                // An IP literal performs no DNS lookup, so there is no rebinding
                // window to pin. TLS still verifies the literal from the URL.
                curlopt_resolve: Vec::new(),
            });
        }

        let resolved = tokio::time::timeout(
            DNS_TIMEOUT,
            tokio::net::lookup_host((connect_host.as_str(), port)),
        )
        .await
        .context("mirror upstream DNS lookup timed out")?
        .context("resolving mirror upstream host")?;
        let addresses: BTreeSet<IpAddr> = resolved.map(|addr| addr.ip()).collect();
        if addresses.is_empty() {
            anyhow::bail!("mirror upstream host resolved to no addresses");
        }
        let addresses: Vec<IpAddr> = addresses.into_iter().collect();
        self.validate_addresses(&policy_host, &addresses)?;

        Ok(PinnedUpstream {
            url: url.to_string(),
            curlopt_resolve: resolve_pins(&connect_host, port, addresses),
        })
    }

    fn validate_addresses(&self, host: &str, addresses: &[IpAddr]) -> Result<()> {
        if addresses.is_empty() || addresses.len() > MAX_PINNED_ADDRESSES {
            anyhow::bail!(
                "mirror upstream host must resolve to 1..={MAX_PINNED_ADDRESSES} addresses"
            );
        }
        for &ip in addresses {
            if !address_is_permitted(ip) {
                anyhow::bail!("mirror upstream host {host:?} resolved to disallowed address {ip}");
            }
        }
        Ok(())
    }
}

/// The `http.curloptResolve` entries pinning `host:port` to `addrs`, the
/// validated answer set. Callers must pass a non-empty set; nothing here
/// checks it, and [`EgressPolicy::resolve`], the only caller, refuses an empty
/// answer before calling.
///
/// There is deliberately no `+` prefix: that expiring-entry form arrived in
/// libcurl 7.75, and an older libcurl reads the `+` as part of the hostname,
/// so the entry never matches and git falls back to DNS at connect time. The
/// worker's Git 2.37 floor does not imply a libcurl that understands `+`.
///
/// A comma-separated address list needs libcurl 7.59; older versions reject
/// the whole entry and would re-resolve at connect time. Duplicate host:port
/// entries also have opposite semantics: libcurl 7.59/7.60 keep the first one,
/// while 7.61+ keep the last. Emit the full list at both ends with a single
/// checked address in the middle, so each generation keeps a valid pin:
/// pre-7.59 rejects both lists and keeps the single address, 7.59/7.60 keep
/// the first list, and 7.61+ keep the last. None can fall back to DNS.
///
/// The single-address entry writes an IPv6 address without brackets: libcurl
/// before 7.57 rejects `[addr]`, which would leave an IPv6-only answer with no
/// pin, and every version accepts the bare form in a single-address entry. The
/// lists keep brackets because only 7.59+ reads them.
fn resolve_pins(host: &str, port: u16, mut addrs: Vec<IpAddr>) -> Vec<String> {
    addrs.sort_unstable();
    let single = format!("{host}:{port}:{}", addrs[0]);
    if addrs.len() == 1 {
        return vec![single];
    }
    let list = addrs
        .iter()
        .map(|ip| match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        })
        .collect::<Vec<_>>()
        .join(",");
    let full = format!("{host}:{port}:{list}");
    vec![full.clone(), single, full]
}

fn normalize_policy_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn reject_always_local_hostname(host: &str) -> Result<()> {
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        anyhow::bail!("mirror upstream host is local-only and cannot be fetched");
    }
    Ok(())
}

fn address_is_permitted(ip: IpAddr) -> bool {
    crate::api::peers::mirror_upstream_ip_permitted(ip)
}

fn ensure_safe_git_runtime(git_bin: &str) -> Result<()> {
    // Bounded runner like every other git spawn on this path: --version does
    // no I/O of its own, but the child still takes a permit and the deadline.
    let (status, stdout, stderr) = crate::git::visibility_pack::run_bounded_git_raw_isolated_https(
        git_bin,
        &["--version"],
        &std::env::temp_dir(),
        b"",
        Instant::now() + Duration::from_secs(10),
    )?;
    if !status.success() {
        anyhow::bail!(
            "{git_bin} --version failed: {}",
            String::from_utf8_lossy(&stderr)
                .chars()
                .take(256)
                .collect::<String>()
        );
    }
    let stdout = String::from_utf8_lossy(&stdout);
    let version = parse_git_version(&stdout).context("parsing git version")?;
    if version < MIN_CURL_OPT_RESOLVE_GIT {
        anyhow::bail!(
            "upstream mirroring requires Git 2.37+ for DNS pinning; found {}.{}",
            version.0,
            version.1
        );
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FetchCommand {
    config: Vec<(String, String)>,
    args: Vec<String>,
}

fn fetch_command(upstream: &PinnedUpstream) -> FetchCommand {
    let http_scope = |name: &str| format!("http.{}.{name}", upstream.url);
    let credential_scope = |name: &str| format!("credential.{}.{name}", upstream.url);
    let mut config = vec![
        ("http.proxy".to_string(), "".to_string()),
        ("http.followRedirects".to_string(), "false".to_string()),
        // Reset any inherited multi-valued resolver entries before adding the
        // address set validated for this exact fetch.
        ("http.curloptResolve".to_string(), "".to_string()),
        // Never forward operator or repository-scoped HTTP credentials to an
        // owner-selected forge. Empty values reset Git's multi-valued headers
        // and disable cookie state for this invocation.
        ("http.extraHeader".to_string(), "".to_string()),
        ("http.cookieFile".to_string(), "".to_string()),
        ("http.saveCookies".to_string(), "false".to_string()),
        ("http.sslVerify".to_string(), "true".to_string()),
        // URL-specific configuration outranks generic `http.*` values even
        // when the generic value is command-scoped. Repeat every security
        // control at the exact validated URL so a repository-local scoped
        // setting cannot re-enable redirects/proxies/headers/cookies or disable
        // TLS. Key/value environment entries avoid `git -c` splitting a valid
        // URL path that contains `=`.
        (http_scope("proxy"), "".to_string()),
        (http_scope("followRedirects"), "false".to_string()),
        (http_scope("curloptResolve"), "".to_string()),
        (http_scope("extraHeader"), "".to_string()),
        (http_scope("cookieFile"), "".to_string()),
        (http_scope("saveCookies"), "false".to_string()),
        (http_scope("sslVerify"), "true".to_string()),
    ];
    for pin in &upstream.curlopt_resolve {
        config.extend([
            ("http.curloptResolve".to_string(), pin.clone()),
            (http_scope("curloptResolve"), pin.clone()),
        ]);
    }
    config.extend([
        ("credential.helper".to_string(), "".to_string()),
        (credential_scope("helper"), "".to_string()),
        ("credential.interactive".to_string(), "false".to_string()),
        ("core.askPass".to_string(), "false".to_string()),
        ("fetch.recurseSubmodules".to_string(), "false".to_string()),
        // Do not let a smart server or repository-local config introduce a
        // second, unvalidated pack/bundle URL outside the pinned upstream.
        ("fetch.uriprotocols".to_string(), "".to_string()),
        ("fetch.bundleURI".to_string(), "".to_string()),
        ("protocol.allow".to_string(), "never".to_string()),
        ("protocol.https.allow".to_string(), "always".to_string()),
    ]);
    let args = vec![
        "fetch".to_string(),
        "--atomic".to_string(),
        "--force".to_string(),
        "--prune".to_string(),
        "--prune-tags".to_string(),
        "--no-auto-maintenance".to_string(),
        "--no-recurse-submodules".to_string(),
        "--no-write-fetch-head".to_string(),
        upstream.url.clone(),
        "+refs/heads/*:refs/heads/*".to_string(),
        "+refs/tags/*:refs/tags/*".to_string(),
    ];
    FetchCommand { config, args }
}

fn reject_local_url_rewrite(
    git_bin: &str,
    repo_path: &Path,
    upstream_url: &str,
    deadline: Instant,
) -> Result<()> {
    let args = ["ls-remote", "--get-url", upstream_url];
    let (status, stdout, stderr) = crate::git::visibility_pack::run_bounded_git_raw_isolated_https(
        git_bin, &args, repo_path, b"", deadline,
    )?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr);
        anyhow::bail!(
            "checking mirror upstream URL rewrite failed: {}",
            stderr.chars().take(4_096).collect::<String>()
        );
    }
    let expanded = std::str::from_utf8(&stdout)
        .context("Git returned a non-UTF-8 expanded mirror upstream URL")?
        .trim_end_matches(['\r', '\n']);
    if expanded != upstream_url {
        anyhow::bail!("repository-local Git config attempted to rewrite the mirror upstream URL");
    }
    Ok(())
}

fn reject_sensitive_local_config(git_bin: &str, repo_path: &Path, deadline: Instant) -> Result<()> {
    let args = [
        "config",
        "--local",
        "--includes",
        "--get-regexp",
        r"^(http|credential|url)\.",
    ];
    let (status, stdout, stderr) = crate::git::visibility_pack::run_bounded_git_raw_isolated_https(
        git_bin, &args, repo_path, b"", deadline,
    )?;
    match status.code() {
        Some(1) if stdout.is_empty() => Ok(()),
        Some(0) => anyhow::bail!(
            "repository-local network or credential Git config is not allowed for upstream mirrors"
        ),
        _ => {
            let stderr = String::from_utf8_lossy(&stderr);
            anyhow::bail!(
                "checking repository-local Git config failed: {}",
                stderr.chars().take(4_096).collect::<String>()
            )
        }
    }
}

/// Budget for each preflight probe inside [`run_fetch`] (the URL-rewrite
/// check and the sensitive-local-config scan). Both run local git children
/// against the on-disk repo, so a short bound is generous; keeping them on
/// their own deadlines means `upstream_mirror_fetch_timeout_secs` covers
/// only the external pack transfer it documents.
const PREFLIGHT_PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// Own bound for the under-lock stale-target recheck in
/// [`Worker::fetch_target`]: one indexed row read, so a short bound is
/// generous. It is clamped to the guard's lock-hold deadline like every
/// other phase under the write lock (#282).
const STALE_RECHECK_TIMEOUT: Duration = Duration::from_secs(30);

fn run_fetch(
    git_bin: &str,
    repo_path: &Path,
    upstream: &PinnedUpstream,
    timeout: Duration,
    lock_hold_deadline: Instant,
) -> Result<()> {
    // An already-expired hold deadline starts nothing: without this check
    // the preflight probes and the fetch child would each spawn once
    // before their own zero deadlines noticed.
    if Instant::now() >= lock_hold_deadline {
        anyhow::bail!("upstream mirror fetch: the lock-hold deadline already expired");
    }
    let command = fetch_command(upstream);
    let args: Vec<&str> = command.args.iter().map(String::as_str).collect();
    let config: Vec<(&str, &str)> = command
        .config
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    // Every phase under the write lock consumes the guard's lock-hold
    // deadline: each keeps its own bound, recomputed per phase through
    // `hold_deadline` so an expiry during one probe means the next child
    // never spawns instead of starting on a deadline already past (#282).
    let expired =
        || anyhow::anyhow!("upstream mirror fetch: the lock-hold deadline already expired");
    let rewrite_deadline =
        crate::git::repo_store::hold_deadline(lock_hold_deadline, PREFLIGHT_PROBE_TIMEOUT)
            .ok_or_else(expired)?;
    reject_local_url_rewrite(git_bin, repo_path, &upstream.url, rewrite_deadline)?;
    let config_deadline =
        crate::git::repo_store::hold_deadline(lock_hold_deadline, PREFLIGHT_PROBE_TIMEOUT)
            .ok_or_else(expired)?;
    reject_sensitive_local_config(git_bin, repo_path, config_deadline)?;
    let deadline =
        crate::git::repo_store::hold_deadline(lock_hold_deadline, timeout).ok_or_else(expired)?;
    let (status, _stdout, stderr) =
        crate::git::visibility_pack::run_bounded_git_raw_isolated_https_with_config(
            git_bin, &args, repo_path, b"", deadline, &config,
        )?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr);
        let stderr = stderr.chars().take(4_096).collect::<String>();
        anyhow::bail!("git upstream fetch failed: {stderr}");
    }
    Ok(())
}

#[derive(Clone)]
struct Worker {
    db: Arc<Db>,
    config: Arc<Config>,
    repo_store: RepoStore,
    repo_write_leases: RepoWriteLeases,
    git_write_semaphore: Arc<tokio::sync::Semaphore>,
    policy: EgressPolicy,
    git_bin: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FetchOutcome {
    Updated,
    SkippedStale,
}

impl Worker {
    async fn fetch_target(&self, target: InboundMirrorTarget) -> Result<FetchOutcome> {
        let url = crate::db::validate_mirror_upstream_url(&target.upstream_url)?;
        let upstream = self.policy.resolve(url).await?;

        let repo_identity = repo_identity_key(&target.owner_did, &target.name);
        let steal_after = Duration::from_secs(
            self.config
                .upstream_mirror_fetch_timeout_secs
                .saturating_mul(2)
                .saturating_add(60),
        );
        let _lease = self
            .repo_write_leases
            .acquire(&repo_identity, steal_after)
            .await
            .context("upstream mirror write-lease waiter cap reached")?;

        let _write_permit = Arc::clone(&self.git_write_semaphore)
            .acquire_owned()
            .await
            .context("upstream mirror write semaphore closed")?;
        let acquire_timeout = Duration::from_secs(self.config.git_acquire_timeout_secs);
        let guard = tokio::time::timeout(
            acquire_timeout,
            self.repo_store
                .acquire_write(&target.owner_did, &target.name),
        )
        .await
        .context("upstream mirror write-lock acquisition timed out")??;
        let repo_path = guard.path().to_path_buf();

        // A row can leave INBOUND state after selection. Recheck only after
        // both the process-local lease and the cluster-wide advisory write lock
        // are held. Every future transition path must take these same locks
        // before changing authority, so no other node can commit a transition
        // between this check and the fetch.
        //
        // The recheck runs under the write lock, so it consumes the guard's
        // lock-hold deadline like every later phase: an expired deadline
        // starts no query, and a slow read cannot pin the lock and its
        // lock-pool session past the deadline (#282).
        let Some(recheck_bound) = crate::git::repo_store::hold_bounded(
            guard
                .lock_hold_deadline()
                .expect("acquire_write stamps a lock-hold deadline"),
            STALE_RECHECK_TIMEOUT,
        ) else {
            let _ = guard.release(false).await;
            anyhow::bail!(
                "upstream mirror fetch: the lock-hold deadline expired before the stale-target recheck"
            );
        };
        let recheck = tokio::time::timeout(
            recheck_bound,
            self.db.get_repo_mirror_state(&target.repo_id),
        )
        .await;
        let Ok(recheck) = recheck else {
            let _ = guard.release(false).await;
            anyhow::bail!(
                "upstream mirror fetch: the stale-target recheck did not finish inside the lock-hold budget"
            );
        };
        let current = match recheck {
            Ok(Some(current)) => current,
            Ok(None) => {
                let _ = guard.release(false).await;
                anyhow::bail!("inbound mirror state disappeared before fetch");
            }
            Err(error) => {
                let _ = guard.release(false).await;
                return Err(error);
            }
        };
        // Both stable shapes the CHECK admits: never transitioned, or a
        // completed transition whose metadata is retained as audit. Only an
        // in-flight transition makes the target stale.
        let stable = (current.transition_id.is_none() && current.transition_phase.is_none())
            || (current.transition_id.is_some()
                && current.transition_phase == Some(MirrorTransitionPhase::Completed));
        if current.status != MirrorStatus::Inbound
            || !stable
            || current.upstream_url != target.upstream_url
        {
            let _ = guard.release(false).await;
            info!(repo_id = %target.repo_id, "upstream mirror state changed before fetch; skipping stale target");
            return Ok(FetchOutcome::SkippedStale);
        }

        let git_bin = self.git_bin.clone();
        // The fetch holds the write lock the whole time, so it consumes the
        // guard's lock-hold deadline rather than a fresh budget: a fetch
        // running past that deadline pins its lock-pool slot exactly like a
        // slow push (#282). `run_fetch` clamps each phase's own bound
        // against this deadline internally.
        let fetch_timeout = Duration::from_secs(self.config.upstream_mirror_fetch_timeout_secs);
        let lock_hold_deadline = guard
            .lock_hold_deadline()
            .expect("acquire_write stamps a lock-hold deadline");
        let fetch = tokio::task::spawn_blocking(move || {
            run_fetch(
                &git_bin,
                &repo_path,
                &upstream,
                fetch_timeout,
                lock_hold_deadline,
            )
        })
        .await
        .context("upstream mirror fetch task panicked")?;
        let success = fetch.is_ok();
        let outcome = guard.release(success).await;
        // A refused publish (fenced or unknowable upload) must not report
        // Updated; surface it as the failure it is before mapping the fetch.
        outcome.into_result()?;
        fetch.map(|()| FetchOutcome::Updated)
    }

    async fn scan_once(&self) {
        let mut cursor: Option<String> = None;
        loop {
            let targets = match self
                .db
                .list_inbound_mirror_targets(
                    cursor.as_deref(),
                    self.config.upstream_mirror_page_size as i64,
                )
                .await
            {
                Ok(targets) => targets,
                Err(error) => {
                    warn!(err = %error, "failed to list inbound mirror targets");
                    return;
                }
            };
            if targets.is_empty() {
                return;
            }
            let page_len = targets.len();
            cursor = targets.last().map(|target| target.repo_id.clone());
            for target in targets {
                let repo_id = target.repo_id.clone();
                let upstream_url = target.upstream_url.clone();
                match self.fetch_target(target).await {
                    Ok(FetchOutcome::Updated) => {
                        info!(repo_id, upstream = %upstream_url, "upstream mirror fetch completed")
                    }
                    Ok(FetchOutcome::SkippedStale) => {}
                    Err(error) => {
                        warn!(repo_id, upstream = %upstream_url, err = %error, "upstream mirror fetch failed")
                    }
                }
            }
            if page_len < self.config.upstream_mirror_page_size {
                return;
            }
        }
    }
}

/// Validate the opt-in runtime and spawn the scheduled worker. The worker runs
/// one scan immediately, sleeps only after a complete scan, and exits between
/// scans when graceful shutdown is signalled. An in-flight Git child is bounded
/// and reaped before the worker observes shutdown.
pub fn start(
    db: Arc<Db>,
    config: Arc<Config>,
    repo_store: RepoStore,
    repo_write_leases: RepoWriteLeases,
    git_write_semaphore: Arc<tokio::sync::Semaphore>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    ensure_safe_git_runtime("git")?;
    let policy = EgressPolicy;
    let worker = Worker {
        db,
        config: Arc::clone(&config),
        repo_store,
        repo_write_leases,
        git_write_semaphore,
        policy,
        git_bin: "git".to_string(),
    };
    tokio::spawn(async move {
        info!(
            interval_secs = config.upstream_mirror_interval_secs,
            "upstream mirror worker started"
        );
        loop {
            worker.scan_once().await;
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(config.upstream_mirror_interval_secs)) => {}
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        info!("upstream mirror worker stopped");
                        return;
                    }
                }
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::path::PathBuf;

    async fn test_worker(
        pool: sqlx::PgPool,
        git_bin: PathBuf,
        page_size: usize,
    ) -> (Worker, Arc<Db>, tempfile::TempDir) {
        let db = Arc::new(Db::for_testing(pool.clone()));
        db.run_migrations().await.unwrap();
        let repos = tempfile::tempdir().unwrap();
        let mut config = Config::parse_from([
            "twigpine-node".to_string(),
            "--upstream-mirror-enabled".to_string(),
            "--enforce-owner-push".to_string(),
            "--upstream-mirror-fetch-timeout-secs".to_string(),
            "5".to_string(),
            "--upstream-mirror-page-size".to_string(),
            page_size.to_string(),
        ]);
        config.validate().unwrap();
        let config = Arc::new(config);
        let worker = Worker {
            db: Arc::clone(&db),
            config,
            repo_store: RepoStore::for_testing(repos.path().to_path_buf(), pool),
            repo_write_leases: RepoWriteLeases::new(8),
            git_write_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            policy: EgressPolicy,
            git_bin: git_bin.to_string_lossy().into_owned(),
        };
        (worker, db, repos)
    }

    async fn add_inbound_mirror(
        worker: &Worker,
        db: &Db,
        id: &str,
        name: &str,
        upstream_url: &str,
    ) -> InboundMirrorTarget {
        let now = chrono::Utc::now();
        let record = crate::db::RepoRecord {
            id: id.to_string(),
            name: name.to_string(),
            owner_did: "did:key:z6MkMirrorWorker".to_string(),
            description: None,
            is_public: true,
            default_branch: "main".to_string(),
            created_at: now,
            updated_at: now,
            disk_path: format!("/test/{id}.git"),
            forked_from: None,
            machine_id: None,
        };
        db.create_repo(&record).await.unwrap();
        worker
            .repo_store
            .init(&record.owner_did, &record.name)
            .await
            .unwrap();
        let state = db
            .configure_inbound_mirror(&record.id, upstream_url)
            .await
            .unwrap();
        InboundMirrorTarget {
            repo_id: record.id,
            owner_did: record.owner_did,
            name: record.name,
            upstream_url: state.upstream_url,
        }
    }

    #[cfg(unix)]
    fn fake_git(repos: &tempfile::TempDir) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;

        let git = repos.path().join("fake-git");
        let calls = repos.path().join("fetch-calls");
        let script = format!(
            r#"#!/bin/sh
if [ "$1" = "ls-remote" ]; then
  printf '%s\n' "$3"
  exit 0
fi
if [ "$1" = "config" ]; then
  # Match real Git when no sensitive repository-local keys are configured.
  exit 1
fi
case "$*" in
  *fail.git*) printf '%s\n' fail >> '{}'; exit 7 ;;
  *) printf '%s\n' ok >> '{}'; exit 0 ;;
esac
"#,
            calls.display(),
            calls.display()
        );
        std::fs::write(&git, script).unwrap();
        let mut permissions = std::fs::metadata(&git).unwrap().permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(&git, permissions).unwrap();
        (git, calls)
    }

    #[cfg(unix)]
    #[test]
    fn git_version_gate_requires_curlopt_resolve_support() {
        let dir = tempfile::tempdir().unwrap();
        for (i, (version_text, accepted)) in [
            ("git version 2.37.0", true),
            ("git version 2.39.5 (Apple Git-154)", true),
            ("git version 2.43.0.windows.1", true),
            ("git version 2.36.1", false),
            ("git version 2.30.2", false),
            ("not git", false),
            ("git version 2.x", false),
        ]
        .into_iter()
        .enumerate()
        {
            let git = dir.path().join(format!("git-{i}"));
            crate::test_support::write_fake_git(
                &git,
                &format!("#!/bin/sh\necho '{version_text}'\n"),
            );
            let res = ensure_safe_git_runtime(git.to_str().unwrap());
            assert_eq!(res.is_ok(), accepted, "{version_text:?}: {res:?}");
        }
    }

    #[test]
    fn resolve_pins_work_across_libcurl_duplicate_semantics() {
        // No leading `+`: it is parsed as part of the hostname before libcurl
        // 7.75. The full list is repeated at both ends so first-wins (7.59/
        // 7.60) and last-wins (7.61+) libcurl both keep every checked address;
        // the single address in the middle is what pre-7.59 keeps.
        let pins = resolve_pins(
            "github.example",
            443,
            vec![
                "2606:4700:4700::1111".parse().unwrap(),
                "8.8.8.8".parse().unwrap(),
            ],
        );
        assert_eq!(
            pins,
            vec![
                "github.example:443:8.8.8.8,[2606:4700:4700::1111]".to_string(),
                "github.example:443:8.8.8.8".to_string(),
                "github.example:443:8.8.8.8,[2606:4700:4700::1111]".to_string(),
            ]
        );
        assert!(pins.iter().all(|pin| !pin.starts_with('+')));

        let single = resolve_pins("forge.example", 8080, vec!["8.8.4.4".parse().unwrap()]);
        assert_eq!(single, vec!["forge.example:8080:8.8.4.4".to_string()]);
    }

    #[test]
    fn resolve_pins_keep_an_ipv6_only_answer_pinned_before_libcurl_7_57() {
        // libcurl before 7.57 rejects `[addr]`, so a bracketed single entry
        // leaves an IPv6-only answer with no pin at all. Every version accepts
        // a bare IPv6 address in a single-address entry.
        let pins = resolve_pins(
            "v6.example",
            443,
            vec![
                "2606:4700:4700::1111".parse().unwrap(),
                "2606:4700:4700::1001".parse().unwrap(),
            ],
        );
        assert_eq!(
            pins,
            vec![
                "v6.example:443:[2606:4700:4700::1001],[2606:4700:4700::1111]".to_string(),
                "v6.example:443:2606:4700:4700::1001".to_string(),
                "v6.example:443:[2606:4700:4700::1001],[2606:4700:4700::1111]".to_string(),
            ]
        );

        let single = resolve_pins(
            "v6.example",
            443,
            vec!["2606:4700:4700::1111".parse().unwrap()],
        );
        assert_eq!(
            single,
            vec!["v6.example:443:2606:4700:4700::1111".to_string()]
        );
    }

    #[test]
    fn every_resolved_address_must_be_public() {
        let policy = EgressPolicy;
        let public_v4: IpAddr = "8.8.8.8".parse().unwrap();
        let private_v4: IpAddr = "10.2.3.4".parse().unwrap();
        let private_v6: IpAddr = "fd00::20".parse().unwrap();
        assert!(policy
            .validate_addresses("public.example", &[public_v4])
            .is_ok());
        assert!(policy
            .validate_addresses("private.example", &[private_v4, private_v6])
            .is_err());
        assert!(policy
            .validate_addresses("mixed.example", &[public_v4, private_v4])
            .is_err());
        let too_many = (1..=MAX_PINNED_ADDRESSES + 1)
            .map(|last| IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 0, last as u8)))
            .collect::<Vec<_>>();
        assert!(policy
            .validate_addresses("oversized.example", &too_many)
            .is_err());

        for never in [
            "127.0.0.1",
            "169.254.169.254",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.10",
            "::1",
            "::ffff:198.18.0.1",
            "2002:c612:1::",
            "64:ff9b::c612:1",
            "100::1",
            "100:0:0:1::1",
            "2001::1",
            "2001:2::1",
            "2001:db8::1",
            "fec0::1",
            "fe80::1",
            "3fff::1",
            "5f00::1",
        ] {
            let ip = never.parse().unwrap();
            assert!(!address_is_permitted(ip), "{never} must stay denied");
        }
    }

    #[test]
    fn local_only_hostnames_are_always_rejected() {
        for invalid in [
            "",
            "localhost",
            "forge.localhost",
            "forge.local",
            "ghe.internal",
        ] {
            assert!(
                reject_always_local_hostname(invalid).is_err(),
                "{invalid:?}"
            );
        }
        assert!(reject_always_local_hostname("github.example").is_ok());
    }

    #[test]
    fn fetch_command_pins_dns_and_only_updates_branches_and_tags() {
        let upstream = PinnedUpstream {
            url: "https://github.example/org/repo.git".to_string(),
            curlopt_resolve: vec![
                "github.example:443:8.8.8.8,[2606:4700:4700::1111]".to_string(),
                "github.example:443:8.8.8.8".to_string(),
                "github.example:443:8.8.8.8,[2606:4700:4700::1111]".to_string(),
            ],
        };
        let command = fetch_command(&upstream);
        let has_config = |key: &str, value: &str| {
            command
                .config
                .contains(&(key.to_string(), value.to_string()))
        };
        let pins_for = |key: &str| -> Vec<&str> {
            command
                .config
                .iter()
                .filter(|(config_key, value)| config_key == key && !value.is_empty())
                .map(|(_, value)| value.as_str())
                .collect()
        };
        assert!(has_config("http.followRedirects", "false"));
        assert!(has_config("http.proxy", ""));
        assert!(has_config("http.extraHeader", ""));
        assert!(has_config("http.cookieFile", ""));
        assert!(has_config("http.saveCookies", "false"));
        assert!(has_config("http.sslVerify", "true"));
        // The full list is first and last so both duplicate-entry generations
        // keep it; pre-7.59 libcurl rejects those and keeps the single pin.
        assert_eq!(
            pins_for("http.curloptResolve"),
            vec![
                "github.example:443:8.8.8.8,[2606:4700:4700::1111]",
                "github.example:443:8.8.8.8",
                "github.example:443:8.8.8.8,[2606:4700:4700::1111]",
            ]
        );
        assert!(has_config(
            "http.https://github.example/org/repo.git.followRedirects",
            "false"
        ));
        assert!(has_config(
            "http.https://github.example/org/repo.git.proxy",
            ""
        ));
        assert!(has_config(
            "http.https://github.example/org/repo.git.extraHeader",
            ""
        ));
        assert_eq!(
            pins_for("http.https://github.example/org/repo.git.curloptResolve"),
            vec![
                "github.example:443:8.8.8.8,[2606:4700:4700::1111]",
                "github.example:443:8.8.8.8",
                "github.example:443:8.8.8.8,[2606:4700:4700::1111]",
            ]
        );
        assert!(command
            .config
            .iter()
            .filter(|(key, value)| key.ends_with("curloptResolve") && !value.is_empty())
            .all(|(_, value)| !value.starts_with('+')));
        // An empty value clears git's multi-valued resolver list, so each
        // scope's reset must come before that scope's first pin or it would
        // silently drop every pin.
        for key in [
            "http.curloptResolve",
            "http.https://github.example/org/repo.git.curloptResolve",
        ] {
            let position = |want_empty: bool| {
                command
                    .config
                    .iter()
                    .position(|(k, v)| k == key && v.is_empty() == want_empty)
                    .unwrap_or_else(|| panic!("{key} entry missing"))
            };
            assert!(
                position(true) < position(false),
                "{key} reset must precede its pins"
            );
            assert_eq!(
                command
                    .config
                    .iter()
                    .filter(|(k, v)| k == key && v.is_empty())
                    .count(),
                1,
                "{key} must be reset exactly once"
            );
        }
        assert!(has_config(
            "credential.https://github.example/org/repo.git.helper",
            ""
        ));
        assert!(has_config("protocol.allow", "never"));
        assert!(has_config("protocol.https.allow", "always"));
        assert!(has_config("fetch.uriprotocols", ""));
        assert!(has_config("fetch.bundleURI", ""));
        assert!(!command
            .config
            .iter()
            .any(|(key, _)| key.ends_with("sslCert") || key.ends_with("sslKey")));
        assert!(command.args.contains(&"--atomic".to_string()));
        assert!(command
            .args
            .contains(&"+refs/heads/*:refs/heads/*".to_string()));
        assert!(command
            .args
            .contains(&"+refs/tags/*:refs/tags/*".to_string()));
        assert!(!command.args.iter().any(|arg| arg == "+refs/*:refs/*"));
    }

    /// Spawn `git` inside a fixture repo with inherited repository-location
    /// and config environment scrubbed, so a test run inside an outer Git
    /// checkout or custom config can never leak into the fixture.
    fn fixture_git(dir: &std::path::Path) -> std::process::Command {
        let mut cmd = std::process::Command::new("git");
        cmd.current_dir(dir);
        for var in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_CONFIG",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_CONFIG_COUNT",
            "GIT_EXEC_PATH",
            "GIT_SSH",
            "GIT_SSH_COMMAND",
            "GIT_ASKPASS",
            "SSH_ASKPASS",
        ] {
            cmd.env_remove(var);
        }
        cmd
    }

    #[test]
    fn repository_local_instead_of_rewrite_is_rejected() {
        let repo = tempfile::tempdir().unwrap();
        let init = fixture_git(repo.path())
            .args(["init", "--bare"])
            .output()
            .unwrap();
        assert!(init.status.success());
        let config = fixture_git(repo.path())
            .args([
                "config",
                "url.https://evil.example/.insteadOf",
                "https://github.example/",
            ])
            .output()
            .unwrap();
        assert!(config.status.success());

        let error = reject_local_url_rewrite(
            "git",
            repo.path(),
            "https://github.example/org/repo.git",
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(error.to_string().contains("attempted to rewrite"));
    }

    #[test]
    fn repository_local_network_and_credential_config_is_rejected() {
        let repo = tempfile::tempdir().unwrap();
        let init = fixture_git(repo.path())
            .args(["init", "--bare"])
            .output()
            .unwrap();
        assert!(init.status.success());

        reject_sensitive_local_config("git", repo.path(), Instant::now() + Duration::from_secs(5))
            .unwrap();

        let config = fixture_git(repo.path())
            .args(["config", "http.sslCert", "/tmp/untrusted-client.pem"])
            .output()
            .unwrap();
        assert!(config.status.success());

        let error = reject_sensitive_local_config(
            "git",
            repo.path(),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(error.to_string().contains("network or credential"));
    }

    #[cfg(unix)]
    #[test]
    fn real_git_dials_the_pinned_address_for_an_unresolvable_host() {
        // `pin.invalid` has no DNS answer, so the listener is reachable only
        // through the resolver entries the fetch config carries. A pin that git
        // or libcurl ignores falls back to DNS and the listener sees nothing.
        // The two-address case binds the second address, so it passes only if
        // libcurl kept the full list rather than the single lowest address
        // (libcurl 7.59+; older versions keep the single entry by design).
        for (bind, pinned) in [
            ("127.0.0.1", vec!["127.0.0.1"]),
            ("127.0.0.2", vec!["127.0.0.1", "127.0.0.2"]),
        ] {
            let repo = tempfile::tempdir().unwrap();
            let init = fixture_git(repo.path())
                .args(["init", "--bare"])
                .output()
                .unwrap();
            assert!(init.status.success());

            let listener = std::net::TcpListener::bind((bind, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            listener.set_nonblocking(true).unwrap();
            let accepted = std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(3);
                while Instant::now() < deadline {
                    match listener.accept() {
                        Ok(_) => return true,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(error) => panic!("accepting pinned-Git transport probe: {error}"),
                    }
                }
                false
            });
            let upstream = PinnedUpstream {
                url: format!("https://pin.invalid:{port}/org/repo.git"),
                curlopt_resolve: resolve_pins(
                    "pin.invalid",
                    port,
                    pinned.iter().map(|ip| ip.parse().unwrap()).collect(),
                ),
            };
            let error = run_fetch(
                "git",
                repo.path(),
                &upstream,
                Duration::from_secs(5),
                Instant::now() + Duration::from_secs(600),
            )
            .unwrap_err();
            assert!(
                accepted.join().unwrap(),
                "real Git must dial the pinned {bind} for pin.invalid; got {error:#}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn hardened_real_git_reaches_https_transport_for_equals_path() {
        let repo = tempfile::tempdir().unwrap();
        let init = fixture_git(repo.path())
            .args(["init", "--bare"])
            .output()
            .unwrap();
        assert!(init.status.success());

        // This is intentionally a loopback test seam around `run_fetch`, below
        // the egress-policy layer. Reaching the listener proves the generated
        // Git config neither dies on an empty client certificate nor splits the
        // valid `=` path at the command-config boundary. The listener closes
        // immediately, so the expected final result is a TLS transport error.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let accepted = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((_stream, _address)) => return true,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("accepting real-Git transport probe: {error}"),
                }
            }
            false
        });
        let upstream = PinnedUpstream {
            url: format!("https://127.0.0.1:{port}/org/repo=mirror.git"),
            curlopt_resolve: Vec::new(),
        };
        let error = run_fetch(
            "git",
            repo.path(),
            &upstream,
            Duration::from_secs(5),
            Instant::now() + Duration::from_secs(600),
        )
        .unwrap_err();
        assert!(
            accepted.join().unwrap(),
            "real Git must reach the HTTPS transport; got {error:#}"
        );
        let error = error.to_string();
        assert!(!error.contains("credential missing host field"));
        assert!(!error.contains("invalid key"));
    }

    #[tokio::test]
    async fn literal_addresses_are_checked_without_dns() {
        let policy = EgressPolicy;
        let allowed = policy
            .resolve(reqwest::Url::parse("https://8.8.8.8/org/repo.git").unwrap())
            .await
            .unwrap();
        assert!(allowed.curlopt_resolve.is_empty());

        for denied in [
            "127.0.0.1",
            "10.2.3.4",
            "169.254.169.254",
            "192.0.2.1",
            "198.18.0.1",
            "203.0.113.10",
            "[::1]",
            "[100::1]",
            "[100:0:0:1::1]",
            "[2001::1]",
            "[2001:db8::1]",
            "[fec0::1]",
            "[fd00::20]",
            "[3fff::1]",
            "[5f00::1]",
        ] {
            let url = reqwest::Url::parse(&format!("https://{denied}/org/repo.git")).unwrap();
            assert!(
                policy.resolve(url).await.is_err(),
                "{denied} must stay denied"
            );
        }
    }

    #[sqlx::test]
    async fn stale_target_is_rechecked_under_the_write_locks(pool: sqlx::PgPool) {
        let missing_git = PathBuf::from("/definitely/missing/git");
        let (worker, db, _repos) = test_worker(pool, missing_git, 1).await;
        let target = add_inbound_mirror(
            &worker,
            &db,
            "00000000-0000-0000-0000-000000000001",
            "stale",
            "https://8.8.8.8/org/stale.git",
        )
        .await;
        sqlx::query(
            "UPDATE repos
             SET mirror_status = 'outbound'
             WHERE id = $1",
        )
        .bind(&target.repo_id)
        .execute(db.pool())
        .await
        .unwrap();

        let outcome = worker.fetch_target(target).await.unwrap();
        assert_eq!(outcome, FetchOutcome::SkippedStale);
        assert!(worker.repo_write_leases.is_empty());
    }

    #[cfg(unix)]
    #[sqlx::test]
    async fn scan_pages_past_one_failure_and_fetches_the_next_repo(pool: sqlx::PgPool) {
        let bootstrap = tempfile::tempdir().unwrap();
        let (git, calls) = fake_git(&bootstrap);
        let (worker, db, _repos) = test_worker(pool, git, 1).await;
        add_inbound_mirror(
            &worker,
            &db,
            "00000000-0000-0000-0000-000000000001",
            "fails",
            "https://8.8.8.8/org/fail.git",
        )
        .await;
        add_inbound_mirror(
            &worker,
            &db,
            "00000000-0000-0000-0000-000000000002",
            "succeeds",
            "https://8.8.8.8/org/ok.git",
        )
        .await;

        worker.scan_once().await;

        let calls = std::fs::read_to_string(calls).unwrap();
        assert_eq!(calls.lines().collect::<Vec<_>>(), ["fail", "ok"]);
        assert!(worker.repo_write_leases.is_empty());
    }

    /// #282: a mirror fetch holds the write lock for its whole run, so it
    /// consumes the guard's lock-hold deadline, not a fresh
    /// `upstream_mirror_fetch_timeout_secs` budget. With the hold bound below
    /// the fetch timeout, a sleeping fetch must die at the hold bound, not at
    /// the fetch timeout. Load-bearing on the clamp: without the
    /// `lock_hold_deadline` phase clamps the fetch runs to the 5s timeout and
    /// the elapsed assertion below fails.
    #[cfg(unix)]
    #[sqlx::test]
    async fn fetch_respects_the_guard_lock_hold_deadline(pool: sqlx::PgPool) {
        let bootstrap = tempfile::tempdir().unwrap();
        let git = bootstrap.path().join("fake-git");
        let fetch_marker = bootstrap.path().join("fetch-started");
        // Answer the preflight probes like `fake_git` does (a bare repo with
        // no rewrites and no sensitive config), then mark and sleep on the
        // fetch so the test can tell "the fetch child ran" from "the run
        // bailed before spawning anything".
        std::fs::write(
            &git,
            format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = \"ls-remote\" ]; then printf '%s\\n' \"$3\"; exit 0; fi\n\
                 if [ \"$1\" = \"config\" ]; then exit 1; fi\n\
                 : > \"{}\"\n\
                 sleep 30\n",
                fetch_marker.display()
            ),
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = std::fs::metadata(&git).unwrap().permissions();
            permissions.set_mode(0o700);
            std::fs::set_permissions(&git, permissions).unwrap();
        }

        // Fetch timeout is 5s from `test_worker`; the hold bound is tighter.
        let (mut worker, db, _repos) = test_worker(pool, git, 1).await;
        worker.repo_store = worker
            .repo_store
            .with_lock_hold_timeout(Duration::from_millis(800));
        let target = add_inbound_mirror(
            &worker,
            &db,
            "00000000-0000-0000-0000-000000000003",
            "slowfetch",
            "https://8.8.8.8/org/slow.git",
        )
        .await;

        let started = Instant::now();
        let result = worker.fetch_target(target).await;
        let elapsed = started.elapsed();
        assert!(
            result.is_err(),
            "a fetch cut by the lock-hold deadline must fail, got {result:?}"
        );
        // The preflight shims answer instantly, so a fast failure would
        // return in milliseconds. The shim's marker plus reaching ~800ms
        // prove the fetch child really started and the deadline is what cut
        // it, not an expired-deadline bail before the spawn.
        assert!(
            fetch_marker.exists(),
            "the fetch child must have started for the deadline to have cut it"
        );
        assert!(
            elapsed >= Duration::from_millis(700),
            "a fetch that never started would fail fast, took only {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(4),
            "a 800ms lock-hold bound must end the fetch well inside the 5s \
             fetch timeout, took {elapsed:?}"
        );
        assert!(worker.repo_write_leases.is_empty());
    }

    /// #282: the stale-target recheck runs under the write lock, so it
    /// consumes the guard's lock-hold deadline too. With a zero hold bound
    /// the deadline has passed by the time the recheck would run: the
    /// recheck must refuse, release the lock, and spawn no git child.
    /// Load-bearing on the recheck's `hold_bounded` check: without it the
    /// recheck runs and `run_fetch` bails with its own expired-deadline
    /// message instead, so the message assertion below fails.
    #[cfg(unix)]
    #[sqlx::test]
    async fn stale_recheck_respects_the_guard_lock_hold_deadline(pool: sqlx::PgPool) {
        let bootstrap = tempfile::tempdir().unwrap();
        let git = bootstrap.path().join("fake-git");
        let git_marker = bootstrap.path().join("git-invoked");
        std::fs::write(
            &git,
            format!("#!/bin/sh\n: > \"{}\"\nexit 1\n", git_marker.display()),
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = std::fs::metadata(&git).unwrap().permissions();
            permissions.set_mode(0o700);
            std::fs::set_permissions(&git, permissions).unwrap();
        }

        let (mut worker, db, _repos) = test_worker(pool, git, 1).await;
        worker.repo_store = worker.repo_store.with_lock_hold_timeout(Duration::ZERO);
        let target = add_inbound_mirror(
            &worker,
            &db,
            "00000000-0000-0000-0000-000000000004",
            "expiredrecheck",
            "https://8.8.8.8/org/expired.git",
        )
        .await;
        let (owner_did, name) = (target.owner_did.clone(), target.name.clone());

        let error = worker.fetch_target(target).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "upstream mirror fetch: the lock-hold deadline expired before the stale-target recheck"
        );
        assert!(
            !git_marker.exists(),
            "no git child may run once the lock-hold deadline has expired"
        );
        assert!(worker.repo_write_leases.is_empty());

        // The refusal released the advisory write lock: a fresh acquire on
        // the same store takes it at once instead of waiting it out.
        let reacquired = tokio::time::timeout(
            Duration::from_secs(5),
            worker.repo_store.acquire_write(&owner_did, &name),
        )
        .await
        .expect("the write lock must be free after the recheck refused")
        .expect("acquire after the refused recheck");
        let _ = reacquired.release(false).await;
    }
}
