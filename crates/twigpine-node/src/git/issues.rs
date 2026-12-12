//! Issue storage as git refs.
//!
//! Issues are stored as signed JSON blobs in git refs:
//!   refs/gitlawb/issues/<uuid>
//!
//! This makes them content-addressed and travel with the repo.

use anyhow::{Context, Result};
use std::io::Write;
use std::path::Path;
use std::process::Command;

/// Write a JSON blob for an issue and set the ref.
pub fn create_issue(repo_path: &Path, issue_id: &str, json: &str) -> Result<()> {
    // Write the JSON blob as a git object
    let hash_output = Command::new("git")
        .args(["hash-object", "--stdin", "-w"])
        .current_dir(repo_path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("failed to spawn git hash-object")?;

    let mut child = hash_output;
    // Write the blob to stdin, but always reap the child afterward even if the
    // write fails, so a stdin-write error can't drop the Child unwaited and leak
    // a zombie (#53).
    let write_result = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(json.as_bytes()),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "git hash-object stdin unavailable",
        )),
    };
    let output = child.wait_with_output().context("git hash-object failed")?;
    write_result.context("failed to write to git hash-object stdin")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("git hash-object failed: {stderr}");
    }

    let hash =
        String::from_utf8(output.stdout).context("git hash-object output is not valid UTF-8")?;
    let hash = hash.trim();

    // Update the ref
    let ref_name = format!("refs/gitlawb/issues/{issue_id}");
    let update_output = Command::new("git")
        .args(["update-ref", &ref_name, hash])
        .current_dir(repo_path)
        .output()
        .context("failed to run git update-ref")?;

    if !update_output.status.success() {
        let stderr = String::from_utf8_lossy(&update_output.stderr);
        anyhow::bail!("git update-ref failed: {stderr}");
    }

    Ok(())
}

/// Issue ids are UUIDs; refs under `refs/gitlawb/issues/` only ever carry
/// `[0-9a-zA-Z_-]` names. Anything else is not a value we pass to git.
fn issue_ref_name_is_safe(ref_name: &str) -> bool {
    ref_name
        .strip_prefix("refs/gitlawb/issues/")
        .is_some_and(is_valid_issue_id)
}

/// True iff `ref_name` appears verbatim in a `for-each-ref` listing.
fn ref_listed(for_each_ref_stdout: &[u8], ref_name: &str) -> bool {
    String::from_utf8_lossy(for_each_ref_stdout)
        .lines()
        .any(|line| line.trim() == ref_name)
}

/// Resolve a ref name without putting it on a command line: enumerate refs
/// (constant argv) and match in memory. A nonzero exit propagates, so "cannot
/// determine" is an error rather than a quiet `false`.
fn ref_name_resolves(repo_path: &Path, ref_name: &str) -> Result<bool> {
    // allow-unbounded-git: failure-path existence recheck, module convention.
    let out = Command::new("git")
        .args(["for-each-ref", "--format=%(refname)"])
        .current_dir(repo_path)
        .output()
        .context("failed to run git for-each-ref")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("git for-each-ref failed: {}", stderr.trim());
    }
    Ok(ref_listed(&out.stdout, ref_name))
}

/// Deadline-bounded variant of [`ref_name_resolves`], same semantics on the
/// shared runner: a nonzero enumeration is an error, never a quiet `false`.
fn ref_name_resolves_bounded(
    git_bin: &str,
    repo_path: &Path,
    ref_name: &str,
    deadline: std::time::Instant,
) -> Result<bool> {
    let out = crate::git::visibility_pack::run_bounded_git(
        git_bin,
        &["for-each-ref", "--format=%(refname)"],
        repo_path,
        b"",
        deadline,
    )?;
    Ok(ref_listed(&out, ref_name))
}

/// Consume one `cat-file --batch` record, leaving the next record in `stdout`.
fn read_batch_record(ref_name: &str, stdout: &mut &[u8]) -> Result<Option<String>> {
    let header_end = stdout
        .iter()
        .position(|&b| b == b'\n')
        .context("unexpected git cat-file --batch output")?;
    let header = &stdout[..header_end];
    let rest = &stdout[header_end + 1..];
    if header.strip_suffix(b" missing") == Some(ref_name.as_bytes()) {
        *stdout = rest;
        return Ok(None);
    }

    // Header: "<oid> <type> <size>\n" then exactly <size> bytes plus a newline.
    let header = String::from_utf8_lossy(header);
    let mut parts = header.split(' ');
    parts.next();
    let obj_type = parts.next().unwrap_or("");
    if obj_type != "blob" {
        anyhow::bail!("issue ref {ref_name} resolves to a non-blob object");
    }
    let size: usize = parts
        .next()
        .and_then(|s| s.parse().ok())
        .context("unexpected git cat-file --batch header")?;
    let (body, rest) = rest
        .split_at_checked(size)
        .with_context(|| format!("truncated git cat-file --batch body for {ref_name}"))?;
    *stdout = rest
        .strip_prefix(b"\n")
        .with_context(|| format!("missing git cat-file --batch separator for {ref_name}"))?;
    Ok(Some(String::from_utf8_lossy(body).into_owned()))
}

/// Read the blob behind an issue ref.
///
/// `Ok(None)` means the ref itself is absent. A ref that resolves but whose
/// object cannot be read (corrupt object, unreadable store, a mid-read gc) is
/// an error, not an absence (#426).
///
/// The ref name reaches git on stdin, never argv: `cat-file --batch` answers
/// `<oid> <type> <size>\n<body>\n` for a readable object and
/// `<spec> missing\n` for an absent ref or an unreadable object alike, so the
/// `missing` case is re-resolved by name enumeration to tell them apart.
fn read_issue_blob(repo_path: &Path, ref_name: &str) -> Result<Option<String>> {
    if !issue_ref_name_is_safe(ref_name) {
        anyhow::bail!("refusing issue ref outside the issues namespace: {ref_name}");
    }

    // allow-unbounded-git: this module's spawns predate the bounded runner and
    // its callers run inside issue handlers that already hold the repo guard.
    let mut child = Command::new("git")
        .args(["cat-file", "--batch"])
        .current_dir(repo_path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("failed to spawn git cat-file --batch")?;

    // Reap the child even when the write fails so a stdin error cannot drop an
    // unwaited Child and leak a zombie (#53).
    let write_result = match child.stdin.take() {
        Some(mut stdin) => stdin
            .write_all(ref_name.as_bytes())
            .and_then(|()| stdin.write_all(b"\n")),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "git cat-file --batch stdin unavailable",
        )),
    };
    let output = child
        .wait_with_output()
        .context("git cat-file --batch failed")?;
    write_result.context("failed to write ref name to git cat-file stdin")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("git cat-file --batch failed: {}", stderr.trim());
    }

    // "<spec> missing\n" covers an absent ref and an unreadable object; only a
    // ref that still resolves is the error case.
    let content = read_batch_record(ref_name, &mut output.stdout.as_slice())?;
    if content.is_none() && ref_name_resolves(repo_path, ref_name)? {
        anyhow::bail!("issue ref resolves but its object is unreadable: {ref_name}");
    }
    Ok(content)
}

/// Deadline-bounded variant of [`read_issue_blob`]: the same missing-vs-error
/// split and the same body parse, with the `cat-file` child and the
/// failure-path recheck on the shared bounded runner.
fn read_issue_blob_bounded(
    git_bin: &str,
    repo_path: &Path,
    ref_name: &str,
    deadline: std::time::Instant,
) -> Result<Option<String>> {
    if !issue_ref_name_is_safe(ref_name) {
        anyhow::bail!("refusing issue ref outside the issues namespace: {ref_name}");
    }

    let mut spec = ref_name.as_bytes().to_vec();
    spec.push(b'\n');
    let stdout = crate::git::visibility_pack::run_bounded_git(
        git_bin,
        &["cat-file", "--batch"],
        repo_path,
        &spec,
        deadline,
    )?;

    // Same disambiguation as the unbounded reader: "missing" covers an absent
    // ref and an unreadable object; only a ref that still resolves is an error.
    let content = read_batch_record(ref_name, &mut stdout.as_slice())?;
    if content.is_none() && ref_name_resolves_bounded(git_bin, repo_path, ref_name, deadline)? {
        anyhow::bail!("issue ref resolves but its object is unreadable: {ref_name}");
    }
    Ok(content)
}

/// Deadline-bounded variant of [`create_issue`] for compensation paths: the
/// same hash-object + update-ref write, but every git child runs through the
/// shared bounded runner so a hung git cannot stall the write guard past
/// `git_service_timeout`.
pub fn create_issue_bounded(
    git_bin: &str,
    repo_path: &Path,
    issue_id: &str,
    json: &str,
    deadline: std::time::Instant,
) -> Result<()> {
    let out = crate::git::visibility_pack::run_bounded_git(
        git_bin,
        &["hash-object", "--stdin", "-w"],
        repo_path,
        json.as_bytes(),
        deadline,
    )?;
    let hash = String::from_utf8(out).context("git hash-object output is not valid UTF-8")?;
    let hash = hash.trim();
    let ref_name = format!("refs/gitlawb/issues/{issue_id}");
    crate::git::visibility_pack::run_bounded_git(
        git_bin,
        &["update-ref", &ref_name, hash],
        repo_path,
        b"",
        deadline,
    )?;
    Ok(())
}

/// Remove a single issue ref while the write guard still holds the advisory lock,
/// after a definite publish refusal. Best-effort: a failed delete leaves a
/// local-only orphan, which is still better than telling the client to retry into a
/// duplicate id. Not used on `UploadUnknowable`, where the PUT may still land.
pub fn delete_issue_ref(
    git_bin: &str,
    repo_path: &Path,
    issue_id: &str,
    deadline: std::time::Instant,
) -> Result<()> {
    let ref_name = format!("refs/gitlawb/issues/{issue_id}");
    crate::git::visibility_pack::run_bounded_git(
        git_bin,
        &["update-ref", "-d", &ref_name],
        repo_path,
        b"",
        deadline,
    )?;
    Ok(())
}

/// List all issue refs and return their JSON content under one deadline.
pub fn list_issues(
    git_bin: &str,
    repo_path: &Path,
    deadline: std::time::Instant,
) -> Result<Vec<String>> {
    let check_deadline = || {
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            crate::git::smart_http::GitServiceTimeout
        );
        Ok(())
    };
    check_deadline()?;
    let list_output = crate::git::visibility_pack::run_bounded_git(
        git_bin,
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/gitlawb/issues/",
        ],
        repo_path,
        b"",
        deadline,
    )?;

    let refs_str = String::from_utf8_lossy(&list_output);
    let refs: Vec<_> = refs_str
        .lines()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    if refs.is_empty() {
        return Ok(Vec::new());
    }

    let mut input = Vec::with_capacity(list_output.len());
    for ref_name in &refs {
        if !issue_ref_name_is_safe(ref_name) {
            anyhow::bail!("refusing issue ref outside the issues namespace: {ref_name}");
        }
        input.extend_from_slice(ref_name.as_bytes());
        input.push(b'\n');
    }

    check_deadline()?;
    let output = crate::git::visibility_pack::run_bounded_git(
        git_bin,
        &["cat-file", "--batch"],
        repo_path,
        &input,
        deadline,
    )?;
    let mut stdout = output.as_slice();
    let mut issues = Vec::with_capacity(refs.len());
    for ref_name in refs {
        // Read the blob content. A ref that vanished between for-each-ref and
        // here is skipped; a ref that resolves but fails to read propagates so
        // a degraded object store errors the listing instead of under-reporting.
        match read_batch_record(ref_name, &mut stdout)? {
            Some(content) => issues.push(content),
            None => {
                check_deadline()?;
                if ref_name_resolves_bounded(git_bin, repo_path, ref_name, deadline)? {
                    anyhow::bail!("issue ref resolves but its object is unreadable: {ref_name}");
                }
            }
        }
    }
    anyhow::ensure!(
        stdout.is_empty(),
        "unexpected extra git cat-file --batch output"
    );

    Ok(issues)
}

/// List one page of issues under the supplied deadline.
///
/// Refs are ordered by Git's `for-each-ref` order. `after` is an exclusive
/// issue-id cursor. Only the selected page is passed to `cat-file --batch`.
///
/// Returns the issue JSON blobs, the next cursor, and the number of issues
/// skipped because they could not fit a page (they stay readable by id). The
/// cursor is `Some` only when another page exists.
pub fn list_issues_page(
    git_bin: &str,
    repo_path: &Path,
    deadline: std::time::Instant,
    limit: usize,
    after: Option<&str>,
) -> Result<(Vec<String>, Option<String>, usize)> {
    let check_deadline = || {
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            crate::git::smart_http::GitServiceTimeout
        );
        Ok(())
    };

    anyhow::ensure!(limit > 0, "issue page limit must be at least 1");
    anyhow::ensure!(after.is_none_or(is_valid_issue_id), "invalid issue cursor");

    check_deadline()?;

    let list_output = crate::git::visibility_pack::run_bounded_git(
        git_bin,
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/gitlawb/issues/",
        ],
        repo_path,
        b"",
        deadline,
    )?;

    let refs_str = String::from_utf8_lossy(&list_output);
    let mut eligible_refs = Vec::new();

    for ref_name in refs_str
        .lines()
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        if !issue_ref_name_is_safe(ref_name) {
            anyhow::bail!("refusing issue ref outside the issues namespace: {ref_name}");
        }

        let id = ref_name
            .strip_prefix("refs/gitlawb/issues/")
            .context("unexpected issue ref namespace")?;

        if after.is_none_or(|cursor| id > cursor) {
            eligible_refs.push(ref_name);
        }
    }

    // Inspect object sizes before reading blobs so the response stays below
    // the API's 8 MiB JSON body limit, including its JSON envelope.
    const PAGE_BYTE_BUDGET: usize = 7 * 1024 * 1024;

    let candidates: Vec<&str> = eligible_refs.iter().take(limit).copied().collect();
    if candidates.is_empty() {
        return Ok((Vec::new(), None, 0));
    }

    let mut check_input = Vec::new();
    for ref_name in &candidates {
        check_input.extend_from_slice(ref_name.as_bytes());
        check_input.push(b'\n');
    }

    check_deadline()?;
    let size_output = crate::git::visibility_pack::run_bounded_git(
        git_bin,
        &["cat-file", "--batch-check"],
        repo_path,
        &check_input,
        deadline,
    )?;

    let size_output = String::from_utf8_lossy(&size_output);
    let mut page_refs = Vec::with_capacity(candidates.len());
    let mut total_bytes = 0usize;
    let mut consumed_candidates = 0usize;
    let mut skipped = 0usize;

    for (ref_name, line) in candidates.iter().zip(size_output.lines()) {
        let mut parts = line.split_whitespace();
        let object = parts
            .next()
            .context("invalid cat-file --batch-check output")?;
        let object_type = parts
            .next()
            .context("invalid cat-file --batch-check output")?;

        let size = if object_type == "missing" {
            0
        } else {
            anyhow::ensure!(
                object_type == "blob",
                "issue ref {ref_name} resolves to a non-blob object"
            );
            parts
                .next()
                .and_then(|value| value.parse::<usize>().ok())
                .context("invalid cat-file --batch-check object size")?
        };

        anyhow::ensure!(
            parts.next().is_none(),
            "unexpected cat-file --batch-check output"
        );

        if size > PAGE_BYTE_BUDGET {
            tracing::warn!(
                ref_name = *ref_name,
                size,
                "skipping an issue larger than the page byte budget"
            );
            consumed_candidates += 1;
            skipped += 1;
            continue;
        }

        if total_bytes.saturating_add(size) > PAGE_BYTE_BUDGET {
            break;
        }

        total_bytes += size;
        consumed_candidates += 1;
        page_refs.push(((*ref_name).to_string(), object.to_string()));
    }

    anyhow::ensure!(
        size_output.lines().count() == candidates.len(),
        "unexpected number of cat-file --batch-check records"
    );

    let next_cursor = if eligible_refs.len() > consumed_candidates {
        candidates[..consumed_candidates]
            .last()
            .and_then(|ref_name| ref_name.strip_prefix("refs/gitlawb/issues/"))
            .map(str::to_owned)
    } else {
        None
    };

    let mut input = Vec::new();
    for (_, object) in &page_refs {
        input.extend_from_slice(object.as_bytes());
        input.push(b'\n');
    }

    check_deadline()?;

    let output = crate::git::visibility_pack::run_bounded_git(
        git_bin,
        &["cat-file", "--batch"],
        repo_path,
        &input,
        deadline,
    )?;

    let mut stdout = output.as_slice();
    let mut read_issues = Vec::with_capacity(page_refs.len());

    for (ref_name, object) in page_refs {
        match read_batch_record(&object, &mut stdout)? {
            Some(content) => {
                // The cursor is an issue id, not a ref name: `after` is
                // validated with `is_valid_issue_id` on the next request.
                let id = ref_name
                    .strip_prefix("refs/gitlawb/issues/")
                    .unwrap_or(&ref_name)
                    .to_string();
                read_issues.push((id, content));
            }
            None => {
                check_deadline()?;
                if ref_name_resolves_bounded(git_bin, repo_path, &ref_name, deadline)? {
                    anyhow::bail!("issue ref resolves but its object is unreadable: {ref_name}");
                }
            }
        }
    }

    anyhow::ensure!(
        stdout.is_empty(),
        "unexpected extra git cat-file --batch output"
    );

    let (kept, cursor, encoded_skipped) =
        cap_encoded_page(read_issues, next_cursor, PAGE_RESPONSE_BUDGET);

    Ok((kept, cursor, skipped + encoded_skipped))
}

/// Ceiling for the encoded issue page, below the API's 8 MiB JSON body limit.
const PAGE_RESPONSE_BUDGET: usize = 7 * 1024 * 1024;

/// Envelope of the response around its issue elements
/// (`{"issues":[...],"next_cursor":...}`), with slack for the cursor string.
const PAGE_RESPONSE_ENVELOPE: usize = 64;

/// Cap the page by the size it will have on the wire, not by its blob bytes.
///
/// The raw budget above counts blob bytes, but the response is the parsed and
/// re-serialized issues: lossy UTF-8 replacement turns one invalid byte into a
/// 3-byte U+FFFD and escape normalization can change the rest. A page that fits
/// the raw budget can therefore still exceed the client's 8 MiB body cap and
/// fail every request, leaving the cursor unreachable.
///
/// Keeps issues in order while the encoded total stays inside `budget`. An
/// issue that cannot fit on its own is skipped with a warning and the cursor
/// advances past it (the same policy as the raw oversize path); an issue that
/// no longer fits after earlier ones ends the page, with the cursor naming the
/// last included issue so nothing unread is skipped.
fn cap_encoded_page(
    entries: Vec<(String, String)>,
    next_cursor: Option<String>,
    budget: usize,
) -> (Vec<String>, Option<String>, usize) {
    let mut used = PAGE_RESPONSE_ENVELOPE + next_cursor.as_ref().map_or(0, String::len);
    let mut kept = Vec::with_capacity(entries.len());
    let mut cursor = next_cursor;
    let mut last_kept: Option<String> = None;
    let mut last_skipped: Option<String> = None;
    let mut skipped = 0usize;

    for (id, raw) in entries {
        // Measure exactly what the API will serialize: it parses each blob and
        // re-encodes the value, dropping unparseable blobs entirely.
        let encoded = serde_json::from_str::<serde_json::Value>(&raw)
            .ok()
            .and_then(|value| serde_json::to_string(&value).ok())
            .map_or(0, |json| json.len());

        if used.saturating_add(encoded).saturating_add(1) <= budget {
            used += encoded + 1;
            last_kept = Some(id);
            last_skipped = None;
            kept.push(raw);
        } else if PAGE_RESPONSE_ENVELOPE
            .saturating_add(encoded)
            .saturating_add(1)
            > budget
        {
            // Too large for a page of its own: skip it and move the cursor
            // past it, as the raw oversize path does, or it would wedge every
            // page it appears on.
            tracing::warn!(
                issue = %id,
                "skipping an issue whose encoded form exceeds the page response budget"
            );
            last_skipped = Some(id);
            skipped += 1;
        } else if kept.is_empty() {
            // It would fit on an empty page; only the cursor estimate tipped
            // it over. Include it rather than lose it: the envelope slack
            // covers the cursor.
            used = used.saturating_add(encoded).saturating_add(1);
            last_kept = Some(id);
            // This issue is included, so an earlier skip must not become the
            // cursor: that would replay this issue on the next page.
            last_skipped = None;
            kept.push(raw);
        } else {
            // Stop before this issue and point the cursor at the last one
            // actually included, so the next page starts exactly here.
            return (kept, last_kept, skipped);
        }
    }

    if last_skipped.is_some() {
        // The final issue was skipped: let the client move past it.
        cursor = last_skipped;
    }
    (kept, cursor, skipped)
}

pub(crate) fn is_valid_issue_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The (exact ref, enumeration glob) an issue id or prefix resolves through, or
/// `None` when the input is not a possible issue id at all. Shared by the
/// unbounded and bounded resolvers so both apply the same id validation.
fn issue_lookup_refs(id_or_prefix: &str) -> Option<(String, String)> {
    // The id comes from the request path and is spliced into a git revision and a
    // for-each-ref pattern, so `is_valid_issue_id` keeps anything that is revision
    // or glob syntax (`^{blob}`, `@{0}`, `*`, `/`, `..`) out: it is never an issue
    // id and is reported as not found.
    if !is_valid_issue_id(id_or_prefix) {
        return None;
    }

    // List all refs that start with the given string; the glob also matches the exact
    // ref. The id handed back is always git's own refname, never the request input.
    let exact_ref = format!("refs/gitlawb/issues/{id_or_prefix}");
    Some((exact_ref.clone(), format!("{exact_ref}*")))
}

/// Pick the winning ref out of a `for-each-ref` listing for `prefix_glob`.
/// `exact_object_exists` re-checks the exact ref's object through whichever
/// runner the caller uses. Shared by the unbounded and bounded resolvers.
fn resolve_issue_match(
    id_or_prefix: &str,
    exact_ref: &str,
    for_each_ref_stdout: &[u8],
    exact_object_exists: impl FnOnce(&str) -> Result<bool>,
) -> Result<Option<String>> {
    let output = String::from_utf8_lossy(for_each_ref_stdout);
    let matches: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    // An exact id wins over longer ids that share it as a prefix, but only if its
    // object exists: for-each-ref also lists a ref whose blob is missing, so a
    // dangling exact ref falls through to the prefix rules below.
    let exact = match matches.iter().find(|m| **m == exact_ref) {
        Some(m) => exact_object_exists(m)?.then_some(*m),
        None => None,
    };
    let found = match exact {
        Some(m) => m,
        None => match matches.as_slice() {
            [] => return Ok(None),
            [m] => *m,
            _ => anyhow::bail!(
                "ambiguous issue prefix '{}': matches {} issues",
                id_or_prefix,
                matches.len()
            ),
        },
    };
    // Strip the "refs/gitlawb/issues/" prefix to get the bare ID.
    let full_id = found
        .strip_prefix("refs/gitlawb/issues/")
        .unwrap_or(found)
        .to_string();
    Ok(Some(full_id))
}

/// Resolve an issue ID or 8-char prefix to the full UUID stored in git refs.
/// Returns Ok(Some(full_id)) on unique match, Ok(None) if not found,
/// Err if the prefix is ambiguous (matches more than one issue).
pub fn resolve_issue_id(repo_path: &Path, id_or_prefix: &str) -> Result<Option<String>> {
    let Some((exact_ref, prefix_glob)) = issue_lookup_refs(id_or_prefix) else {
        return Ok(None);
    };

    // allow-unbounded-git: this module's spawns predate the bounded runner;
    // under-lock callers use resolve_issue_id_bounded.
    let list = Command::new("git")
        .args(["for-each-ref", "--format=%(refname)", &prefix_glob])
        .current_dir(repo_path)
        .output()
        .context("failed to run git for-each-ref")?;

    // for-each-ref exits 0 with empty output when nothing matches, so a
    // nonzero exit is a real enumeration failure (e.g. not a repo), not
    // "issue not found".
    if !list.status.success() {
        let stderr = String::from_utf8_lossy(&list.stderr);
        anyhow::bail!("git for-each-ref failed: {}", stderr.trim());
    }

    resolve_issue_match(id_or_prefix, &exact_ref, &list.stdout, |m| {
        // allow-unbounded-git: same pre-lock path as above; under-lock callers
        // use resolve_issue_id_bounded.
        let check = Command::new("git")
            .args(["cat-file", "-e", m])
            .current_dir(repo_path)
            .output()
            .context("failed to run git cat-file -e")?;
        Ok(check.status.success())
    })
}

/// Deadline-bounded variant of [`resolve_issue_id`]: the same lookup and the
/// same exact-id-wins, dangling-exact-fallthrough and ambiguous-prefix rules,
/// but every git child runs through the shared bounded runner so a hung git
/// cannot outlive the lock-hold deadline it is called under.
pub fn resolve_issue_id_bounded(
    git_bin: &str,
    repo_path: &Path,
    id_or_prefix: &str,
    deadline: std::time::Instant,
) -> Result<Option<String>> {
    let Some((exact_ref, prefix_glob)) = issue_lookup_refs(id_or_prefix) else {
        return Ok(None);
    };

    let stdout = crate::git::visibility_pack::run_bounded_git(
        git_bin,
        &["for-each-ref", "--format=%(refname)", &prefix_glob],
        repo_path,
        b"",
        deadline,
    )?;

    resolve_issue_match(id_or_prefix, &exact_ref, &stdout, |m| {
        // The raw runner, not the bailing wrapper: the exact-existence check
        // classifies a nonzero exit as "dangling", not as a failure.
        let (status, _, _) = crate::git::visibility_pack::run_bounded_git_raw(
            git_bin,
            &["cat-file", "-e", m],
            repo_path,
            b"",
            deadline,
        )?;
        Ok(status.success())
    })
}

/// The status flip a close applies to an issue's stored JSON.
fn closed_issue_json(raw: &str) -> Result<String> {
    let mut issue: serde_json::Value =
        serde_json::from_str(raw).context("invalid issue JSON in git ref")?;
    issue["status"] = serde_json::Value::String("closed".to_string());
    serde_json::to_string(&issue).context("failed to serialize updated issue")
}

/// Close an issue by updating its status to "closed" in the git ref.
/// Returns the updated JSON, or None if the issue doesn't exist.
pub fn close_issue(repo_path: &Path, issue_id: &str) -> Result<Option<String>> {
    let full_id = match resolve_issue_id(repo_path, issue_id)? {
        Some(id) => id,
        None => return Ok(None),
    };

    // A ref that resolved and is now absent was deleted between the two calls;
    // any other read failure propagates as an error rather than panic (#426).
    let raw = match get_issue(repo_path, &full_id)? {
        Some(raw) => raw,
        None => return Ok(None),
    };

    let updated = closed_issue_json(&raw)?;
    create_issue(repo_path, &full_id, &updated)?;
    Ok(Some(updated))
}

/// Deadline-bounded close for the under-lock path: flips the status of an
/// issue the caller already read (see [`get_issue_with_id_bounded`]) and writes
/// it back to `full_id`. It resolves and reads nothing itself, so the ref it
/// mutates is the one the caller authorized and snapshotted, and every git
/// child runs on the bounded runner so a hung git cannot pin the lock-pool slot
/// past the hold deadline. Returns the updated JSON.
pub fn close_issue_bounded(
    git_bin: &str,
    repo_path: &Path,
    full_id: &str,
    raw: &str,
    deadline: std::time::Instant,
) -> Result<String> {
    let updated = closed_issue_json(raw)?;
    create_issue_bounded(git_bin, repo_path, full_id, &updated, deadline)?;
    Ok(updated)
}

/// Get a single issue by ID or 8-char prefix.
pub fn get_issue(repo_path: &Path, issue_id: &str) -> Result<Option<String>> {
    let full_id = match resolve_issue_id(repo_path, issue_id)? {
        Some(id) => id,
        None => return Ok(None),
    };

    let ref_name = format!("refs/gitlawb/issues/{full_id}");
    read_issue_blob(repo_path, &ref_name)
}

/// Deadline-bounded variant of [`get_issue`], for reads that run under the
/// write guard and must not outlive its lock-hold deadline. Returns the full
/// issue id (the one git's own ref name carries, so a prefix argument comes
/// back canonical) together with the raw JSON, so a caller can authorize,
/// snapshot and mutate the same ref from one read.
pub fn get_issue_with_id_bounded(
    git_bin: &str,
    repo_path: &Path,
    id_or_prefix: &str,
    deadline: std::time::Instant,
) -> Result<Option<(String, String)>> {
    let full_id = match resolve_issue_id_bounded(git_bin, repo_path, id_or_prefix, deadline)? {
        Some(id) => id,
        None => return Ok(None),
    };

    let ref_name = format!("refs/gitlawb/issues/{full_id}");
    Ok(read_issue_blob_bounded(git_bin, repo_path, &ref_name, deadline)?.map(|raw| (full_id, raw)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::TempDir;

    fn init_repo(dir: &TempDir) {
        Command::new("git")
            .args(["init"])
            .current_dir(dir.path())
            .output()
            .unwrap();
        Command::new("git")
            .args(["config", "user.email", "test@test.com"])
            .current_dir(dir.path())
            .output()
            .unwrap();
        Command::new("git")
            .args(["config", "user.name", "Test"])
            .current_dir(dir.path())
            .output()
            .unwrap();
    }

    #[test]
    fn test_resolve_exact_id_found() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        let full_id = "abc12345-0000-0000-0000-000000000000";
        create_issue(
            dir.path(),
            full_id,
            r#"{"id":"abc12345-0000-0000-0000-000000000000","status":"open"}"#,
        )
        .unwrap();
        let resolved = resolve_issue_id(dir.path(), full_id).unwrap();
        assert_eq!(resolved, Some(full_id.to_string()));
    }

    #[test]
    fn test_resolve_exact_id_wins_over_longer_id() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        create_issue(dir.path(), "abc12345", r#"{"status":"open"}"#).unwrap();
        create_issue(dir.path(), "abc12345-0000", r#"{"status":"open"}"#).unwrap();
        let resolved = resolve_issue_id(dir.path(), "abc12345").unwrap();
        assert_eq!(resolved, Some("abc12345".to_string()));
    }

    #[test]
    fn test_resolve_dangling_exact_id_does_not_win_over_longer_id() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        create_issue(dir.path(), "abc12345", r#"{"status":"open","n":1}"#).unwrap();
        create_issue(dir.path(), "abc12345-0000", r#"{"status":"open","n":2}"#).unwrap();
        // Dangle the exact ref: the ref stays listed by for-each-ref, but its blob is gone.
        let out = Command::new("git")
            .args(["rev-parse", "refs/gitlawb/issues/abc12345"])
            .current_dir(dir.path())
            .output()
            .unwrap();
        let hash = String::from_utf8(out.stdout).unwrap();
        let hash = hash.trim();
        std::fs::remove_file(
            dir.path()
                .join(".git/objects")
                .join(&hash[..2])
                .join(&hash[2..]),
        )
        .unwrap();

        let result = resolve_issue_id(dir.path(), "abc12345");
        assert!(result.unwrap_err().to_string().contains("ambiguous"));
        assert!(close_issue(dir.path(), "abc12345").is_err());
    }

    #[test]
    fn test_resolve_prefix_matches_unique() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        let full_id = "abc12345-0000-0000-0000-000000000000";
        create_issue(
            dir.path(),
            full_id,
            r#"{"id":"abc12345-0000-0000-0000-000000000000","status":"open"}"#,
        )
        .unwrap();
        let resolved = resolve_issue_id(dir.path(), "abc12345").unwrap();
        assert_eq!(resolved, Some(full_id.to_string()));
    }

    #[test]
    fn test_resolve_rejects_revision_syntax() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        let full_id = "abc12345-0000-0000-0000-000000000000";
        create_issue(
            dir.path(),
            full_id,
            r#"{"id":"abc12345-0000-0000-0000-000000000000","status":"open"}"#,
        )
        .unwrap();
        // Each of these resolves to (or globs over) the issue blob in git, but none
        // is an issue id, so the lookup must not accept it.
        for crafted in [
            "abc12345-0000-0000-0000-000000000000^{blob}",
            "abc12345-0000-0000-0000-000000000000^{}",
            "abc12345-0000-0000-0000-000000000000~0",
            "*",
            "",
        ] {
            assert_eq!(
                resolve_issue_id(dir.path(), crafted).unwrap(),
                None,
                "{crafted:?}"
            );
            assert_eq!(get_issue(dir.path(), crafted).unwrap(), None, "{crafted:?}");
        }
    }

    #[test]
    fn test_resolve_prefix_not_found() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        let resolved = resolve_issue_id(dir.path(), "deadbeef").unwrap();
        assert_eq!(resolved, None);
    }

    #[test]
    fn test_resolve_ambiguous_prefix_errors() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        create_issue(
            dir.path(),
            "abc12345-aaaa-0000-0000-000000000000",
            r#"{"status":"open"}"#,
        )
        .unwrap();
        create_issue(
            dir.path(),
            "abc12345-bbbb-0000-0000-000000000000",
            r#"{"status":"open"}"#,
        )
        .unwrap();
        let result = resolve_issue_id(dir.path(), "abc12345");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("ambiguous"));
    }

    #[test]
    fn delete_issue_ref_removes_a_created_ref() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        let full_id = "eee88888-0000-0000-0000-000000000000";
        create_issue(
            dir.path(),
            full_id,
            r#"{"id":"eee88888-0000-0000-0000-000000000000","status":"open"}"#,
        )
        .unwrap();
        delete_issue_ref(
            "git",
            dir.path(),
            full_id,
            std::time::Instant::now() + std::time::Duration::from_secs(30),
        )
        .unwrap();
        assert_eq!(resolve_issue_id(dir.path(), full_id).unwrap(), None);
    }

    #[test]
    fn test_close_issue_via_prefix() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        let full_id = "def99999-0000-0000-0000-000000000000";
        create_issue(
            dir.path(),
            full_id,
            r#"{"id":"def99999-0000-0000-0000-000000000000","status":"open"}"#,
        )
        .unwrap();

        let updated = close_issue(dir.path(), "def99999").unwrap().unwrap();
        let v: serde_json::Value = serde_json::from_str(&updated).unwrap();
        assert_eq!(v["status"], "closed");
    }

    /// Overwrite the loose object behind an issue ref with garbage, so
    /// `cat-file` fails while `rev-parse` still resolves the ref (#426).
    fn corrupt_issue_object(dir: &TempDir, full_id: &str) {
        let oid_out = Command::new("git")
            .args(["rev-parse", &format!("refs/gitlawb/issues/{full_id}")])
            .current_dir(dir.path())
            .output()
            .unwrap();
        let oid = String::from_utf8(oid_out.stdout)
            .unwrap()
            .trim()
            .to_string();
        let obj = dir
            .path()
            .join(".git/objects")
            .join(&oid[..2])
            .join(&oid[2..]);
        std::fs::remove_file(&obj).unwrap();
        std::fs::write(&obj, b"garbage").unwrap();
    }

    #[test]
    fn test_get_and_close_missing_issue_return_none() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        assert_eq!(get_issue(dir.path(), "nosuch00").unwrap(), None);
        assert_eq!(close_issue(dir.path(), "nosuch00").unwrap(), None);
    }

    // #426: a directory that is not a repo makes `cat-file --batch` exit
    // nonzero; that failure is an error, not a quiet None.
    #[test]
    fn test_issue_read_on_non_repo_errors_instead_of_none() {
        let dir = TempDir::new().unwrap();
        let not_a_repo = dir.path().join("not-a-repo");
        std::fs::create_dir_all(&not_a_repo).unwrap();
        assert!(read_issue_blob(&not_a_repo, "refs/gitlawb/issues/deadbeef").is_err());
    }

    // #426: the ref name is constrained to the issues namespace and a safe
    // charset before it is fed to git, even on stdin (a newline would smuggle
    // a second `--batch` spec).
    #[test]
    fn test_issue_read_rejects_ref_outside_issues_namespace() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        assert!(read_issue_blob(dir.path(), "refs/heads/main").is_err());
        assert!(read_issue_blob(dir.path(), "refs/gitlawb/issues/../x").is_err());
    }

    // #426: a failed for-each-ref enumeration is an error, not an empty list.
    #[test]
    fn test_list_issues_on_non_repo_errors_instead_of_empty() {
        let dir = TempDir::new().unwrap();
        let not_a_repo = dir.path().join("not-a-repo");
        std::fs::create_dir_all(&not_a_repo).unwrap();
        assert!(list_issues("git", &not_a_repo, bounded_deadline()).is_err());
    }

    // #426: the same enumeration failure inside resolve_issue_id must reach
    // get_issue/close_issue as an error, not a "not found" None.
    #[test]
    fn test_get_and_close_on_non_repo_error_instead_of_none() {
        let dir = TempDir::new().unwrap();
        let not_a_repo = dir.path().join("not-a-repo");
        std::fs::create_dir_all(&not_a_repo).unwrap();
        assert!(get_issue(&not_a_repo, "nosuch00").is_err());
        assert!(close_issue(&not_a_repo, "nosuch00").is_err());
    }

    // #426: a ref that resolves but whose object is corrupt is a read error,
    // not an absent issue. `close_issue` used to `expect()` on that None and
    // panic inside a request handler holding the write guard.
    #[test]
    fn test_corrupt_issue_object_errors_instead_of_panicking() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        let full_id = "bad00000-0000-0000-0000-000000000000";
        create_issue(dir.path(), full_id, r#"{"status":"open"}"#).unwrap();
        corrupt_issue_object(&dir, full_id);

        assert!(get_issue(dir.path(), full_id).is_err());
        assert!(close_issue(dir.path(), full_id).is_err());
        assert!(list_issues("git", dir.path(), bounded_deadline()).is_err());
    }

    fn bounded_deadline() -> std::time::Instant {
        std::time::Instant::now() + std::time::Duration::from_secs(30)
    }

    #[test]
    fn test_bounded_resolve_exact_id_wins_over_longer_id() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        create_issue(dir.path(), "abc12345", r#"{"status":"open"}"#).unwrap();
        create_issue(dir.path(), "abc12345-0000", r#"{"status":"open"}"#).unwrap();
        let resolved =
            resolve_issue_id_bounded("git", dir.path(), "abc12345", bounded_deadline()).unwrap();
        assert_eq!(resolved, Some("abc12345".to_string()));
    }

    #[test]
    fn test_bounded_resolve_prefix_matches_unique() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        let full_id = "abc12345-0000-0000-0000-000000000000";
        create_issue(dir.path(), full_id, r#"{"status":"open"}"#).unwrap();
        let resolved =
            resolve_issue_id_bounded("git", dir.path(), "abc12345", bounded_deadline()).unwrap();
        assert_eq!(resolved, Some(full_id.to_string()));
    }

    #[test]
    fn test_bounded_resolve_ambiguous_prefix_errors() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        create_issue(
            dir.path(),
            "abc12345-aaaa-0000-0000-000000000000",
            r#"{"status":"open"}"#,
        )
        .unwrap();
        create_issue(
            dir.path(),
            "abc12345-bbbb-0000-0000-000000000000",
            r#"{"status":"open"}"#,
        )
        .unwrap();
        let err = resolve_issue_id_bounded("git", dir.path(), "abc12345", bounded_deadline())
            .unwrap_err();
        assert!(err.to_string().contains("ambiguous"));
    }

    #[test]
    fn test_bounded_resolve_rejects_revision_syntax() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        let full_id = "abc12345-0000-0000-0000-000000000000";
        create_issue(dir.path(), full_id, r#"{"status":"open"}"#).unwrap();
        // The bounded lookup applies the same id validation: none of these may
        // reach git as a revision or a glob.
        for crafted in [
            "abc12345-0000-0000-0000-000000000000^{blob}",
            "abc12345-0000-0000-0000-000000000000~0",
            "*",
            "",
            "..",
        ] {
            assert_eq!(
                resolve_issue_id_bounded("git", dir.path(), crafted, bounded_deadline()).unwrap(),
                None,
                "{crafted:?}"
            );
            assert_eq!(
                get_issue_with_id_bounded("git", dir.path(), crafted, bounded_deadline()).unwrap(),
                None,
                "{crafted:?}"
            );
        }
    }

    #[test]
    fn test_bounded_get_missing_issue_returns_none() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        assert_eq!(
            get_issue_with_id_bounded("git", dir.path(), "nosuch00", bounded_deadline()).unwrap(),
            None
        );
    }

    #[test]
    fn test_bounded_close_issue_via_prefix() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        let full_id = "def99999-0000-0000-0000-000000000000";
        create_issue(
            dir.path(),
            full_id,
            r#"{"id":"def99999-0000-0000-0000-000000000000","status":"open"}"#,
        )
        .unwrap();

        let (resolved, raw) =
            get_issue_with_id_bounded("git", dir.path(), "def99999", bounded_deadline())
                .unwrap()
                .unwrap();
        assert_eq!(resolved, full_id, "a prefix must come back as the full id");

        let updated =
            close_issue_bounded("git", dir.path(), &resolved, &raw, bounded_deadline()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&updated).unwrap();
        assert_eq!(v["status"], "closed");

        let (_, persisted) =
            get_issue_with_id_bounded("git", dir.path(), full_id, bounded_deadline())
                .unwrap()
                .unwrap();
        let p: serde_json::Value = serde_json::from_str(&persisted).unwrap();
        assert_eq!(p["status"], "closed", "the closed status must be persisted");
    }

    // A deadline already spent must not let a git child run out its own clock:
    // the watchdog kills it immediately and the call surfaces GitServiceTimeout
    // rather than hanging for the shim's full sleep.
    #[test]
    fn test_bounded_calls_abort_an_expired_deadline() {
        use crate::test_support::git_shim;

        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        create_issue(dir.path(), "abc12345", r#"{"status":"open"}"#).unwrap();
        let shim = git_shim::create("gl-issues-expired-git", git_shim::Behavior::Hang);
        let spent = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .unwrap_or_else(std::time::Instant::now);
        let git_bin = shim.to_str().unwrap().to_string();

        let started = std::time::Instant::now();
        let err = resolve_issue_id_bounded(&git_bin, dir.path(), "abc12345", spent)
            .expect_err("a spent deadline must fail the lookup");
        assert!(
            err.downcast_ref::<crate::git::smart_http::GitServiceTimeout>()
                .is_some(),
            "the killed child must surface as GitServiceTimeout, got: {err:#}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(15),
            "an expired deadline must abort at once, not after the shim's 30s hang"
        );
    }

    #[test]
    fn test_list_issues_returns_all() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);
        let first = format!(
            "{{\n  \"status\": \"open\",\n  \"body\": \"{}\"\n}}\n",
            "x".repeat(128 * 1024)
        );
        let second = "not valid JSON\n";
        create_issue(dir.path(), "bbb00000-0000-0000-0000-000000000000", second).unwrap();
        create_issue(dir.path(), "aaa00000-0000-0000-0000-000000000000", &first).unwrap();
        assert_eq!(
            list_issues("git", dir.path(), bounded_deadline())
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            list_issues("git", dir.path(), bounded_deadline()).unwrap(),
            [first.as_str(), second]
        );
    }

    #[test]
    fn test_list_issues_page_empty_repository() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);

        let (issues, next_cursor, skipped) =
            list_issues_page("git", dir.path(), bounded_deadline(), 2, None).unwrap();

        assert!(issues.is_empty());
        assert_eq!(next_cursor, None);
        assert_eq!(skipped, 0);
    }

    #[test]
    fn test_list_issues_page_exact_limit_has_no_next_cursor() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);

        let first_id = "aaa00000-0000-0000-0000-000000000000";
        let second_id = "bbb00000-0000-0000-0000-000000000000";
        let first = r#"{"id":"aaa00000-0000-0000-0000-000000000000"}"#;
        let second = r#"{"id":"bbb00000-0000-0000-0000-000000000000"}"#;

        create_issue(dir.path(), second_id, second).unwrap();
        create_issue(dir.path(), first_id, first).unwrap();

        let (issues, next_cursor, skipped) =
            list_issues_page("git", dir.path(), bounded_deadline(), 2, None).unwrap();

        assert_eq!(issues, vec![first.to_string(), second.to_string()]);
        assert_eq!(next_cursor, None);
        assert_eq!(skipped, 0);
    }

    #[test]
    fn test_list_issues_page_limit_plus_one_returns_next_cursor() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);

        let first_id = "aaa00000-0000-0000-0000-000000000000";
        let second_id = "bbb00000-0000-0000-0000-000000000000";
        let third_id = "ccc00000-0000-0000-0000-000000000000";

        let first = r#"{"id":"aaa00000-0000-0000-0000-000000000000"}"#;
        let second = r#"{"id":"bbb00000-0000-0000-0000-000000000000"}"#;
        let third = r#"{"id":"ccc00000-0000-0000-0000-000000000000"}"#;

        create_issue(dir.path(), third_id, third).unwrap();
        create_issue(dir.path(), first_id, first).unwrap();
        create_issue(dir.path(), second_id, second).unwrap();

        let (first_page, next_cursor, skipped) =
            list_issues_page("git", dir.path(), bounded_deadline(), 2, None).unwrap();

        assert_eq!(first_page, vec![first.to_string(), second.to_string()]);
        assert_eq!(next_cursor.as_deref(), Some(second_id));
        assert_eq!(skipped, 0);

        let (second_page, final_cursor, skipped) = list_issues_page(
            "git",
            dir.path(),
            bounded_deadline(),
            2,
            next_cursor.as_deref(),
        )
        .unwrap();

        assert_eq!(second_page, vec![third.to_string()]);
        assert_eq!(final_cursor, None);
        assert_eq!(skipped, 0);
    }

    #[test]
    fn test_list_issues_page_accepts_underscore_cursor() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);

        create_issue(dir.path(), "a_b", r#"{"id":"a_b"}"#).unwrap();
        create_issue(dir.path(), "z", r#"{"id":"z"}"#).unwrap();

        let (first_page, next_cursor, _skipped) =
            list_issues_page("git", dir.path(), bounded_deadline(), 1, None).unwrap();

        assert_eq!(first_page, vec![r#"{"id":"a_b"}"#.to_string()]);
        assert_eq!(next_cursor.as_deref(), Some("a_b"));

        let (second_page, final_cursor, _skipped) = list_issues_page(
            "git",
            dir.path(),
            bounded_deadline(),
            1,
            next_cursor.as_deref(),
        )
        .unwrap();

        assert_eq!(second_page, vec![r#"{"id":"z"}"#.to_string()]);
        assert_eq!(final_cursor, None);
    }

    #[test]
    fn test_list_issues_page_rejects_malformed_cursor() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);

        let result = list_issues_page(
            "git",
            dir.path(),
            bounded_deadline(),
            2,
            Some("invalid/cursor"),
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_list_issues_page_after_last_issue_returns_empty_page() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);

        create_issue(
            dir.path(),
            "aaa00000-0000-0000-0000-000000000000",
            r#"{"id":"aaa00000-0000-0000-0000-000000000000"}"#,
        )
        .unwrap();

        let (issues, next_cursor, _skipped) = list_issues_page(
            "git",
            dir.path(),
            bounded_deadline(),
            2,
            Some("zzz00000-0000-0000-0000-000000000000"),
        )
        .unwrap();

        assert!(issues.is_empty());
        assert_eq!(next_cursor, None);
    }

    fn sized_issue(id: &str, body_bytes: usize) -> String {
        format!(r#"{{"id":"{id}","body":"{}"}}"#, "x".repeat(body_bytes))
    }

    #[test]
    fn test_list_issues_page_splits_pages_at_the_byte_budget() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);

        for id in ["aaa", "bbb", "ccc"] {
            create_issue(dir.path(), id, &sized_issue(id, 3 * 1024 * 1024)).unwrap();
        }

        let (first, cursor, _skipped) =
            list_issues_page("git", dir.path(), bounded_deadline(), 200, None).unwrap();
        assert_eq!(first.len(), 2);
        assert_eq!(cursor.as_deref(), Some("bbb"));

        let (second, cursor, _skipped) =
            list_issues_page("git", dir.path(), bounded_deadline(), 200, Some("bbb")).unwrap();
        assert_eq!(second.len(), 1);
        assert!(second[0].contains(r#""id":"ccc""#));
        assert_eq!(cursor, None);
    }

    #[test]
    fn test_list_issues_page_skips_an_issue_over_the_page_budget() {
        let dir = TempDir::new().unwrap();
        init_repo(&dir);

        create_issue(dir.path(), "aaa", &sized_issue("aaa", 10)).unwrap();
        create_issue(dir.path(), "bbb", &sized_issue("bbb", 8 * 1024 * 1024)).unwrap();
        create_issue(dir.path(), "ccc", &sized_issue("ccc", 10)).unwrap();

        let (all, cursor, skipped) =
            list_issues_page("git", dir.path(), bounded_deadline(), 200, None).unwrap();
        assert_eq!(all.len(), 2);
        assert!(all[0].contains(r#""id":"aaa""#));
        assert!(all[1].contains(r#""id":"ccc""#));
        assert_eq!(cursor, None);
        assert_eq!(skipped, 1);

        let (page, cursor, _skipped) =
            list_issues_page("git", dir.path(), bounded_deadline(), 1, None).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(cursor.as_deref(), Some("aaa"));

        let (page, cursor, _skipped) =
            list_issues_page("git", dir.path(), bounded_deadline(), 1, Some("aaa")).unwrap();
        assert!(page.is_empty());
        assert_eq!(cursor.as_deref(), Some("bbb"));

        let (page, cursor, _skipped) =
            list_issues_page("git", dir.path(), bounded_deadline(), 1, Some("bbb")).unwrap();
        assert_eq!(page.len(), 1);
        assert!(page[0].contains(r#""id":"ccc""#));
        assert_eq!(cursor, None);
    }

    #[test]
    fn test_read_batch_record_skips_missing_before_next_issue() {
        let mut stdout = &b"refs/gitlawb/issues/missing missing\n0000 blob 5\na\nb\xff\n\n"[..];
        assert_eq!(
            read_batch_record("refs/gitlawb/issues/missing", &mut stdout).unwrap(),
            None
        );
        assert_eq!(
            read_batch_record("refs/gitlawb/issues/present", &mut stdout).unwrap(),
            Some("a\nb\u{fffd}\n".to_owned())
        );
        assert!(stdout.is_empty());
    }

    fn encoded_len(raw: &str) -> usize {
        let value: serde_json::Value = serde_json::from_str(raw).unwrap();
        serde_json::to_string(&value).unwrap().len()
    }

    #[test]
    fn cap_encoded_page_keeps_issues_within_the_budget() {
        let entries = vec![
            ("a".to_string(), r#"{"id":"a"}"#.to_string()),
            ("b".to_string(), r#"{"id":"b"}"#.to_string()),
        ];

        let (kept, cursor, skipped) = cap_encoded_page(entries, None, 1024);

        assert_eq!(kept.len(), 2);
        assert_eq!(cursor, None);
        assert_eq!(skipped, 0);
    }

    #[test]
    fn cap_encoded_page_stops_before_an_issue_that_no_longer_fits() {
        let entries: Vec<(String, String)> = ["a", "b", "c"]
            .iter()
            .map(|id| (id.to_string(), format!(r#"{{"id":"{id}"}}"#)))
            .collect();
        let fits_two = PAGE_RESPONSE_ENVELOPE
            + 1 // the cursor string below
            + entries[..2].iter().map(|(_, raw)| encoded_len(raw) + 1).sum::<usize>();

        let (kept, cursor, skipped) = cap_encoded_page(entries, Some("z".to_string()), fits_two);

        assert_eq!(kept.len(), 2);
        assert_eq!(cursor.as_deref(), Some("b"));
        assert_eq!(skipped, 0);
    }

    #[test]
    fn cap_encoded_page_skips_a_solo_oversize_issue_and_cursors_past_it() {
        let small = r#"{"id":"a"}"#.to_string();
        let huge = format!(r#"{{"id":"b","body":"{}"}}"#, "x".repeat(4096));
        let budget = PAGE_RESPONSE_ENVELOPE + encoded_len(&small) + 1;

        let (kept, cursor, skipped) = cap_encoded_page(
            vec![("a".to_string(), small), ("b".to_string(), huge)],
            None,
            budget,
        );

        assert_eq!(kept.len(), 1);
        assert_eq!(cursor.as_deref(), Some("b"));
        assert_eq!(skipped, 1);
    }

    #[test]
    fn cap_encoded_page_does_not_cursor_to_a_skipped_issue_after_including_one() {
        let huge = format!(r#"{{"id":"h","body":"{}"}}"#, "x".repeat(4096));
        let medium = r#"{"id":"m"}"#.to_string();
        // Fits `medium` alone, but not with the cursor estimate already spent.
        let budget = PAGE_RESPONSE_ENVELOPE + encoded_len(&medium) + 1;

        let (kept, cursor, skipped) = cap_encoded_page(
            vec![("h".to_string(), huge), ("m".to_string(), medium)],
            Some("c0".to_string()),
            budget,
        );

        assert_eq!(kept.len(), 1);
        assert!(kept[0].contains(r#""id":"m""#));
        assert_eq!(
            cursor.as_deref(),
            Some("c0"),
            "cursor must not name the earlier skipped issue"
        );
        assert_eq!(skipped, 1);
    }

    #[test]
    fn cap_encoded_page_measures_the_reserialized_issue_not_the_blob() {
        // `1e9` is 3 bytes of blob but `1000000000.0` once parsed and encoded,
        // so a budget that fits the raw text must still reject the response form.
        let raw = r#"{"id":"a","n":1e9}"#.to_string();
        assert!(encoded_len(&raw) > raw.len());
        let budget = PAGE_RESPONSE_ENVELOPE + raw.len();

        let (kept, cursor, skipped) = cap_encoded_page(vec![("a".to_string(), raw)], None, budget);

        assert!(kept.is_empty());
        assert_eq!(cursor.as_deref(), Some("a"));
        assert_eq!(skipped, 1);
    }
}
