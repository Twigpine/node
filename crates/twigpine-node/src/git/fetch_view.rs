//! What a fetch from a path-ruled repo may see, fixed to one reading of the refs.
//!
//! Hiding a file takes two git reads: which blobs sit at a hidden path, and which
//! objects to send. If each read resolved the refs for itself, a push landing
//! between them would put its new hidden files in the second and not the first.
//! [`RefSnapshot`] is read once, and both reads start from it.

use super::smart_http::pkt_line_payloads;
use super::visibility_pack::{
    blob_paths_at, run_bounded_git_raw_with_env, run_bounded_git_streaming_with_env,
    withheld_from_pairs, ObjectPath, NO_REPLACE,
};
use crate::db::VisibilityRule;
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Every ref target and HEAD at one moment. Objects never change, so equal
/// snapshots of a repo reach the same files.
#[derive(Clone, PartialEq, Eq)]
pub struct RefSnapshot {
    /// Ref targets in the format `visibility_pack` classifies. Issue records are
    /// left out: whoever may read the repo may read its issues, so no path rule
    /// applies to them. A record that is also a file or another ref's target is
    /// still classified there.
    pub(super) refs: String,
    /// Sorted, unique object ids of every ref target and HEAD.
    tips: Vec<String>,
}

impl RefSnapshot {
    pub fn read(repo_path: &Path, git_bin: &str, deadline: Instant) -> Result<Self> {
        let named = super::visibility_pack::list_named_ref_targets(repo_path, git_bin, deadline)?;
        let mut refs = String::new();
        let mut tips: Vec<String> = Vec::new();
        for line in named.lines() {
            // A line without a name goes to the classifier whole, which refuses
            // anything it cannot read.
            let (target, name) = match line.rsplit_once(' ') {
                Some((target, name)) if name.starts_with("refs/") => (target, name),
                _ => (line, ""),
            };
            let mut fields = target.split_whitespace();
            tips.extend(fields.next().map(str::to_string));
            if name.starts_with("refs/gitlawb/issues/") && fields.next() == Some("blob") {
                continue;
            }
            refs.push_str(target);
            refs.push('\n');
        }
        // A detached HEAD can reach commits that no ref does. Exit 1 is an unborn
        // HEAD; anything else means HEAD could not be read.
        let (status, out, err) = run_bounded_git_raw_with_env(
            git_bin,
            &["rev-parse", "--verify", "--quiet", "HEAD"],
            repo_path,
            b"",
            deadline,
            &[],
        )?;
        if status.success() {
            tips.push(String::from_utf8_lossy(&out).trim().to_string());
        } else if status.code() != Some(1) {
            anyhow::bail!(
                "git rev-parse HEAD failed: {}",
                String::from_utf8_lossy(&err)
            );
        }
        tips.sort_unstable();
        tips.dedup();
        for tip in &tips {
            anyhow::ensure!(is_object_id(tip), "ref target is not an object id: {tip:?}");
        }
        Ok(Self { refs, tips })
    }

    pub fn tips(&self) -> &[String] {
        &self.tips
    }

    /// Whether everything `wants` can reach is also reachable from this snapshot,
    /// and so was classified by the walk that started from it.
    fn covers(
        &self,
        wants: &[String],
        repo_path: &Path,
        git_bin: &str,
        deadline: Instant,
    ) -> Result<bool> {
        let mut input = String::new();
        let mut pending = Vec::new();
        for want in wants {
            if self.tips.binary_search(want).is_ok() {
                continue;
            }
            if !is_object_id(want) {
                return Ok(false);
            }
            pending.push(want.as_str());
            input.push_str(want);
            input.push('\n');
        }
        if input.is_empty() {
            return Ok(true);
        }
        // Not a tip any more: the refs moved after they were advertised. Git still
        // serves such a want while a ref reaches it.
        for tip in &self.tips {
            input.push('^');
            input.push_str(tip);
            input.push('\n');
        }
        let (status, out, _) = run_bounded_git_raw_with_env(
            git_bin,
            &["rev-list", "--objects", "--max-count=1", "--stdin"],
            repo_path,
            input.as_bytes(),
            deadline,
            NO_REPLACE,
        )?;
        if !status.success() {
            return Ok(false);
        }
        if out.is_empty() {
            return Ok(true);
        }
        // `rev-list --objects` lists a wanted blob or tree even when `^tip`
        // excludes it, so a non-empty output only proves an uncovered commit or
        // a non-commit want. Ask each kind its own question: commits must be
        // reachable from the tips, blobs and trees must be among the objects the
        // tips reach. A tag no ref names cannot be reached from a commit.
        let mut unique: Vec<&str> = Vec::new();
        let mut seen = HashSet::new();
        for want in pending {
            if seen.insert(want) {
                unique.push(want);
            }
        }
        let mut kinds_input = String::new();
        for want in &unique {
            kinds_input.push_str(want);
            kinds_input.push('\n');
        }
        let (status, kinds_out, _) = run_bounded_git_raw_with_env(
            git_bin,
            &["cat-file", "--batch-check"],
            repo_path,
            kinds_input.as_bytes(),
            deadline,
            NO_REPLACE,
        )?;
        if !status.success() {
            return Ok(false);
        }
        let kinds_text = String::from_utf8_lossy(&kinds_out);
        let mut kinds_lines = kinds_text.lines();
        let mut commits = Vec::new();
        let mut objects = Vec::new();
        for want in unique {
            let Some(line) = kinds_lines.next() else {
                return Ok(false);
            };
            let mut fields = line.split_whitespace();
            let oid = fields.next().unwrap_or_default();
            let kind = fields.next().unwrap_or_default();
            if !oid.eq_ignore_ascii_case(want) {
                return Ok(false);
            }
            match kind {
                "commit" => commits.push(want),
                "blob" | "tree" => objects.push(want),
                _ => return Ok(false),
            }
        }
        if kinds_lines.next().is_some() {
            return Ok(false);
        }
        if !commits.is_empty() && !self.commits_covered(&commits, repo_path, git_bin, deadline)? {
            return Ok(false);
        }
        self.objects_covered(&objects, repo_path, git_bin, deadline)
    }

    /// Whether every commit in `wants` is an ancestor of one of the tips.
    fn commits_covered(
        &self,
        wants: &[&str],
        repo_path: &Path,
        git_bin: &str,
        deadline: Instant,
    ) -> Result<bool> {
        let mut input = String::new();
        for want in wants {
            input.push_str(want);
            input.push('\n');
        }
        for tip in &self.tips {
            input.push('^');
            input.push_str(tip);
            input.push('\n');
        }
        let (status, out, _) = run_bounded_git_raw_with_env(
            git_bin,
            &["rev-list", "--objects", "--max-count=1", "--stdin"],
            repo_path,
            input.as_bytes(),
            deadline,
            NO_REPLACE,
        )?;
        Ok(status.success() && out.is_empty())
    }

    /// Whether every blob or tree oid in `wants` appears among the objects the
    /// tips reach. Streams the listing and stops as soon as all wants are found.
    fn objects_covered(
        &self,
        wants: &[&str],
        repo_path: &Path,
        git_bin: &str,
        deadline: Instant,
    ) -> Result<bool> {
        if wants.is_empty() {
            return Ok(true);
        }
        if self.tips.is_empty() {
            return Ok(false);
        }
        let mut pending: HashSet<String> = wants.iter().map(|want| want.to_string()).collect();
        let mut input = String::new();
        for tip in &self.tips {
            input.push_str(tip);
            input.push('\n');
        }
        let mut line = Vec::new();
        let (status, _err, stopped) = run_bounded_git_streaming_with_env(
            git_bin,
            &["rev-list", "--objects", "--no-object-names", "--stdin"],
            repo_path,
            input.as_bytes(),
            deadline,
            NO_REPLACE,
            &mut |chunk| {
                line.extend_from_slice(chunk);
                while let Some(end) = line.iter().position(|byte| *byte == b'\n') {
                    let oid = String::from_utf8_lossy(&line[..end]);
                    pending.remove(oid.trim());
                    line.drain(..=end);
                }
                // Object ids are bounded in length, so a line that keeps growing
                // is not one; stop reading rather than buffer without limit.
                line.len() <= 128 && !pending.is_empty()
            },
        )?;
        if stopped {
            Ok(pending.is_empty())
        } else {
            Ok(status.success() && pending.is_empty())
        }
    }
}

fn is_object_id(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The object ids a fetch request asks for, lowercased as git reads them.
fn requested(body: &[u8]) -> Vec<String> {
    pkt_line_payloads(body)
        .filter_map(|line| line.strip_prefix(b"want "))
        .map(|rest| {
            let end = rest
                .iter()
                .position(u8::is_ascii_whitespace)
                .unwrap_or(rest.len());
            String::from_utf8_lossy(&rest[..end]).to_ascii_lowercase()
        })
        .collect()
}

/// How to answer one fetch.
pub enum FetchPlan {
    /// Nothing the request can reach is hidden from the caller.
    Plain,
    /// Send what `tips` reach, without `withheld`.
    Filtered {
        withheld: HashSet<String>,
        tips: Vec<String>,
    },
    /// The request names an object the current refs do not reach, so its files
    /// were never checked against the rules.
    UnknownWant,
}

/// Decide what `caller` may be sent. The whole-repo "/" gate must already have
/// passed. Blocking.
#[allow(clippy::too_many_arguments)]
pub fn plan_fetch(
    cache: &BlobPathCache,
    repo_id: &str,
    repo_path: &Path,
    git_bin: &str,
    deadline: Instant,
    rules: &[VisibilityRule],
    is_public: bool,
    owner_did: &str,
    caller: Option<&str>,
    request: &[u8],
) -> Result<FetchPlan> {
    let snapshot = RefSnapshot::read(repo_path, git_bin, deadline)?;
    let pairs = match cache.get(repo_id, &snapshot) {
        Some(pairs) => pairs,
        None => {
            let pairs = Arc::new(blob_paths_at(repo_path, git_bin, deadline, &snapshot)?);
            cache.put(repo_id, &snapshot, pairs.clone());
            pairs
        }
    };
    let withheld = withheld_from_pairs(&pairs, rules, is_public, owner_did, caller, Some(deadline))
        .context("classifying hidden files")?;
    if !withheld.is_empty() {
        return Ok(FetchPlan::Filtered {
            withheld,
            tips: snapshot.tips,
        });
    }
    // Git resolves the refs again when it serves this, so hold the request to
    // what was just classified.
    if snapshot.covers(&requested(request), repo_path, git_bin, deadline)? {
        Ok(FetchPlan::Plain)
    } else {
        Ok(FetchPlan::UnknownWant)
    }
}

/// Memory the cache may hold across all repos.
const MAX_CACHE_BYTES: usize = 32 * 1024 * 1024;

/// The (blob, path) pairs of recently fetched repos, one ref state per repo.
///
/// It holds what the history contains, never who may read it: rules are applied
/// to the pairs on every request. A changed ref misses, because the whole
/// snapshot is compared.
pub struct BlobPathCache {
    max_bytes: usize,
    inner: Mutex<CacheInner>,
}

#[derive(Default)]
struct CacheInner {
    entries: HashMap<String, CacheEntry>,
    bytes: usize,
    clock: u64,
}

struct CacheEntry {
    snapshot: RefSnapshot,
    pairs: Arc<Vec<ObjectPath>>,
    bytes: usize,
    last_used: u64,
}

impl Default for BlobPathCache {
    fn default() -> Self {
        Self::with_max_bytes(MAX_CACHE_BYTES)
    }
}

impl BlobPathCache {
    fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            inner: Mutex::default(),
        }
    }

    fn get(&self, repo_id: &str, snapshot: &RefSnapshot) -> Option<Arc<Vec<ObjectPath>>> {
        let mut inner = self.inner.lock().expect("blob path cache poisoned");
        inner.clock += 1;
        let now = inner.clock;
        let entry = inner.entries.get_mut(repo_id)?;
        if entry.snapshot != *snapshot {
            return None;
        }
        entry.last_used = now;
        Some(entry.pairs.clone())
    }

    fn put(&self, repo_id: &str, snapshot: &RefSnapshot, pairs: Arc<Vec<ObjectPath>>) {
        let bytes = entry_bytes(repo_id, snapshot, &pairs);
        let mut inner = self.inner.lock().expect("blob path cache poisoned");
        if let Some(old) = inner.entries.remove(repo_id) {
            inner.bytes -= old.bytes;
        }
        if bytes > self.max_bytes {
            return;
        }
        while inner.bytes + bytes > self.max_bytes {
            let Some(oldest) = inner
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(id, _)| id.clone())
            else {
                break;
            };
            if let Some(old) = inner.entries.remove(&oldest) {
                inner.bytes -= old.bytes;
            }
        }
        inner.clock += 1;
        let last_used = inner.clock;
        inner.bytes += bytes;
        inner.entries.insert(
            repo_id.to_string(),
            CacheEntry {
                snapshot: snapshot.clone(),
                pairs,
                bytes,
                last_used,
            },
        );
    }
}

/// Approximate heap use, with 16 bytes per allocation for the allocator.
fn entry_bytes(repo_id: &str, snapshot: &RefSnapshot, pairs: &[ObjectPath]) -> usize {
    const ALLOC: usize = 16;
    const STRING: usize = std::mem::size_of::<String>() + ALLOC;
    std::mem::size_of::<CacheEntry>()
        + STRING
        + repo_id.len()
        + snapshot.refs.len()
        + snapshot
            .tips
            .iter()
            .map(|tip| STRING + tip.len())
            .sum::<usize>()
        + pairs
            .iter()
            .map(|(oid, path)| 2 * STRING + oid.len() + path.len())
            .sum::<usize>()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn commit(dir: &Path, path: &str, body: &str) -> String {
        let file = dir.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, body).unwrap();
        git(dir, &["add", path]);
        git(dir, &["commit", "-qm", path]);
        git(dir, &["rev-parse", "HEAD"])
    }

    fn deadline() -> Instant {
        Instant::now() + std::time::Duration::from_secs(60)
    }

    fn snapshot(dir: &Path) -> RefSnapshot {
        RefSnapshot::read(dir, "git", deadline()).unwrap()
    }

    #[test]
    fn a_snapshot_holds_every_ref_target_and_a_detached_head() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path();
        git(dir, &["init", "-q", "-b", "main"]);
        assert!(snapshot(dir).tips().is_empty(), "an empty repo has no tips");
        let first = commit(dir, "a", "a");
        let blob = git(dir, &["rev-parse", "HEAD:a"]);
        git(dir, &["update-ref", "refs/x/blob", &blob]);
        git(dir, &["tag", "-am", "t", "v1"]);
        let tag = git(dir, &["rev-parse", "v1"]);
        git(dir, &["checkout", "-q", "--detach"]);
        let detached = commit(dir, "b", "b");

        let mut expected = vec![first, blob, tag, detached];
        expected.sort();
        assert_eq!(snapshot(dir).tips(), expected);
    }

    #[test]
    fn a_snapshot_covers_only_what_its_refs_reach() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path();
        git(dir, &["init", "-q", "-b", "main"]);
        let first = commit(dir, "a", "a");
        let second = commit(dir, "b", "b");
        let snap = snapshot(dir);
        // Everything below lands after the snapshot.
        let later = commit(dir, "c", "c");
        let blob = git(dir, &["rev-parse", "HEAD:c"]);
        git(dir, &["tag", "-am", "t", "blobtag", &blob]);
        let blob_tag = git(dir, &["rev-parse", "blobtag"]);

        let covers = |wants: &[&str]| {
            let wants: Vec<String> = wants.iter().map(|w| w.to_string()).collect();
            snap.covers(&wants, dir, "git", deadline()).unwrap()
        };
        assert!(covers(&[]));
        assert!(covers(&[&second]));
        assert!(covers(&[&first]), "an ancestor of a tip is covered");
        for uncovered in [
            later.as_str(),
            blob.as_str(),
            blob_tag.as_str(),
            &"1".repeat(40),
            "--all",
            "",
        ] {
            assert!(!covers(&[uncovered]), "{uncovered:?}");
            assert!(!covers(&[&second, uncovered]), "tip and {uncovered:?}");
        }
    }

    /// An issue record is readable by anyone who may read the repo. Its ref must
    /// not release anything else: not a hidden file it happens to name, and not a
    /// blob that some other ref names too.
    #[test]
    fn an_issue_ref_releases_only_its_own_record() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path();
        git(dir, &["init", "-q", "-b", "main"]);
        commit(dir, "secret/a", "SECRET");
        let secret = git(dir, &["rev-parse", "HEAD:secret/a"]);
        let blob = |text: &str| {
            std::fs::write(dir.join("scratch"), text).unwrap();
            git(dir, &["hash-object", "-w", "scratch"])
        };
        let (issue, shared, marker, lookalike, tagged) = (
            blob("issue"),
            blob("shared"),
            blob("marker"),
            blob("lookalike"),
            blob("tagged"),
        );
        git(dir, &["tag", "-am", "t", "blobtag", &tagged]);
        let tag = git(dir, &["rev-parse", "blobtag"]);
        git(dir, &["tag", "-d", "blobtag"]);
        for (name, oid) in [
            ("refs/gitlawb/issues/i1", &issue),
            ("refs/gitlawb/issues/i2", &secret),
            ("refs/gitlawb/issues/i3", &shared),
            ("refs/gitlawb/issues/i4", &tag),
            ("refs/x/shared", &shared),
            ("refs/gitlawb/requests/r1", &marker),
            ("refs/gitlawb/issuesx/i5", &lookalike),
        ] {
            git(dir, &["update-ref", name, oid]);
        }

        let rule = VisibilityRule {
            id: "r".into(),
            repo_id: "repo".into(),
            path_glob: "/secret/**".into(),
            mode: crate::db::VisibilityMode::B,
            reader_dids: vec![],
            created_by: "did:key:zOwner".into(),
            created_at: chrono::Utc::now(),
        };
        let plan = plan_fetch(
            &BlobPathCache::default(),
            "repo",
            dir,
            "git",
            deadline(),
            &[rule],
            true,
            "did:key:zOwner",
            None,
            b"",
        )
        .unwrap();
        let FetchPlan::Filtered { withheld, tips } = plan else {
            panic!("a repo with hidden files needs a filtered fetch");
        };
        assert_eq!(
            withheld,
            HashSet::from([secret, shared, marker, lookalike, tagged])
        );
        assert!(tips.contains(&issue), "the issue is still offered");
    }

    /// `rev-list --objects` prints a wanted blob or tree even when `^tip`
    /// excludes it, so a snapshot must check non-commit wants against the
    /// objects its tips reach. A reachable blob or tree was classified by the
    /// walk; one that only exists outside the tips was not.
    #[test]
    fn a_snapshot_covers_reachable_blobs_and_trees() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path();
        git(dir, &["init", "-q", "-b", "main"]);
        commit(dir, "a", "a");
        let snap = snapshot(dir);
        let blob = git(dir, &["rev-parse", "HEAD:a"]);
        let tree = git(dir, &["rev-parse", "HEAD^{tree}"]);
        // An object the snapshot's tips cannot reach: only a later commit names it.
        let later = commit(dir, "b", "b");
        let later_blob = git(dir, &["rev-parse", "HEAD:b"]);
        let later_tree = git(dir, &["rev-parse", "HEAD^{tree}"]);

        for covered in [&blob, &tree] {
            let wants = vec![covered.clone()];
            assert!(
                snap.covers(&wants, dir, "git", deadline()).unwrap(),
                "reachable {covered} must be covered"
            );
        }
        for uncovered in [&later, &later_blob, &later_tree] {
            let wants = vec![uncovered.clone()];
            assert!(
                !snap.covers(&wants, dir, "git", deadline()).unwrap(),
                "unreachable {uncovered} must not be covered"
            );
            let wants = vec![blob.clone(), uncovered.clone()];
            assert!(
                !snap.covers(&wants, dir, "git", deadline()).unwrap(),
                "a reachable blob must not make {uncovered} covered"
            );
        }
    }

    #[test]
    fn requested_reads_every_want_as_git_does() {
        let a = "A".repeat(40);
        let b = "b".repeat(40);
        let line = |s: &str| format!("{:04x}{s}", s.len() + 4);
        let body = [
            line(&format!("want {a} side-band-64k\n")),
            line(&format!("want {b}")),
            "0000".into(),
            line(&format!("have {b}\n")),
            line("done\n"),
        ]
        .concat();
        assert_eq!(requested(body.as_bytes()), [a.to_lowercase(), b]);
        assert_eq!(requested(&line("want \n").into_bytes()), [""]);
        assert!(requested(b"0000").is_empty());
    }

    #[test]
    fn the_cache_misses_on_any_other_ref_state_and_stays_in_budget() {
        let snap = |tip: char| RefSnapshot {
            refs: format!("{tip}"),
            tips: vec![tip.to_string().repeat(40)],
        };
        let pairs = Arc::new(vec![("o".repeat(40), "/p".to_string())]);
        let one = entry_bytes("r1", &snap('a'), &pairs);
        let cache = BlobPathCache::with_max_bytes(2 * one);

        cache.put("r1", &snap('a'), pairs.clone());
        assert!(cache.get("r1", &snap('a')).is_some());
        assert!(cache.get("r1", &snap('b')).is_none());
        assert!(cache.get("r2", &snap('a')).is_none());

        cache.put("r2", &snap('a'), pairs.clone());
        assert!(cache.get("r1", &snap('a')).is_some(), "r1 is now the newer");
        cache.put("r3", &snap('a'), pairs.clone());
        assert!(cache.get("r2", &snap('a')).is_none(), "least recent goes");
        assert!(cache.get("r1", &snap('a')).is_some());

        // A replaced entry gives its bytes back.
        for _ in 0..5 {
            cache.put("r1", &snap('b'), pairs.clone());
        }
        assert!(cache.get("r3", &snap('a')).is_some());

        let big = Arc::new(vec![("o".repeat(40), "/p".repeat(4 * one))]);
        cache.put("r1", &snap('c'), big);
        assert!(cache.get("r1", &snap('c')).is_none(), "too big to keep");
        assert!(cache.get("r3", &snap('a')).is_some(), "and evicts nothing");
    }
}
