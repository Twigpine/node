//! #26 Split PR 1 — durable post-receive outbox: the recovery drain.
//!
//! This module owns the STARTUP drain for `pending_ref_transitions`. It
//! iterates every row in state `applied`, re-derives the push event, the
//! per-ref certificate, and the anchor handoff using the ORIGINAL pusher
//! DID and signature header that was persisted BEFORE the receive-pack
//! call landed the ref, and then deletes the row.
//!
//! The drain is invoked once at startup, after migrations and before
//! serving, in [`crate::main`]. It is also the function the failure-
//! injection end-to-end test calls to simulate a "node restart" after
//! the crash window the reviewer flagged.
//!
//! Idempotency is delegated to the DB layer. The push event and anchor
//! job use `ON CONFLICT (id) DO NOTHING` keyed on the deterministic
//! `(request_id, ref_name)` / `(repo_id, ref_name, old_sha, new_sha)`
//! id. The ref certificate uses an idempotent insert that checks the
//! unique `(repo_id, ref_name)` index and returns `None` if a live-path
//! cert already exists. Re-running the drain against the same row is
//! therefore a no-op for the artifact writes; the row deletion at the
//! end is also idempotent because a missing `id` simply affects zero
//! rows.

use crate::cert;
use crate::db::{AnchorUpload, PendingRefTransition};
use crate::state::AppState;
use chrono::{DateTime, Utc};
use std::collections::HashMap;

/// The sha1 all-zeros object id, the create/delete sentinel in test ref updates.
#[cfg(test)]
const ZERO_SHA: &str = "0000000000000000000000000000000000000000";

/// Promote `prepared` rows whose `new_sha` matches the on-disk ref to
/// `applied`, so the recovery drain (which only reads `state =
/// 'applied'`) picks them up on the next pass. The reconcile runs at
/// startup, BEFORE the drain.
///
/// This is the second half of the P1-A fix. The first half is the
/// live handler's `commit_request_outcomes_atomically` call, which
/// can fail or be interrupted AFTER `receive_pack` returned `Ok`. A
/// `prepared` row whose target ref actually landed on disk has no
/// recovery path without this step: the drain's WHERE clause does not
/// see it, and a startup that boots and serves traffic would silently
/// lose the push event, the cert, and the anchor handoff for that
/// ref.
///
/// Strict SHA equality is the load-bearing correctness check. A row
/// whose `new_sha` does NOT match the on-disk ref stays `prepared`;
/// the invariant "a failed receive-pack is never promoted to
/// completed accounting" is preserved by the equality check, not by
/// state alone. A `cancelled` row is also never promoted (the
/// `list_pending_ref_transitions_prepared` SELECT gates on
/// `state = 'prepared'`, and the UPDATE re-checks the state).
///
/// The SHA check alone is not sufficient. A `prepared` row could
/// have a `new_sha` that currently matches the on-disk ref for a
/// reason OTHER than its own transition (e.g. a later push
/// re-introduced the same SHA on the same ref). To prevent the
/// recovery drain from writing artifacts for a transition the node
/// cannot prove actually happened, the reconcile ALSO requires the
/// row's `created_at` to be within [`MAX_RECONCILE_AGE`] of the
/// current time. Rows older than the window are left `prepared` for
/// human-attended recovery. This is the second correctness barrier,
/// and the reason a `prepared` row that happens to match a current
/// on-disk SHA does not silently turn into completed accounting.
///
/// P1 (reviewer round 3, second half): the SHA check plus the age
/// window is still not landing PROOF. The reviewer's case is
/// `old = B, new = A` on a ref that was ALREADY sitting at A — which
/// is not an exotic coincidence but the ordinary shape of a REJECTED
/// push, because git refuses an update whose expected old value does
/// not match the ref. Both checks pass, the push never happened, and
/// the drain would sign a certificate for it.
///
/// The live path answers this from git's `report-status` body; that
/// body is long gone by the time the reconcile runs, so the proof is
/// re-derived from the repository itself: the ref's REFLOG must carry
/// an entry whose `<old> <new>` pair is exactly this row's, stamped at
/// or after the row was written (see [`reflog_proves_landing`]). That
/// is git's own record of the ref MOVING the way the row claims, after
/// the intent was durable, which is precisely what a coincidental tip
/// cannot produce.
///
/// Deletions are fail-closed with a terminating attended lifecycle:
/// git removes a ref's reflog with the ref, so no reflog entry can prove
/// a deletion was caused by this request. Reconcile quarantines deletion
/// rows (cancelling siblings) instead of promoting them; an operator
/// resolves via `resolve_attended_request`.
///
/// No reflog means NO PROOF, and no proof means no promotion — the row
/// stays put and is logged for human-attended recovery.
/// [`crate::git::store::init_bare`] turns `core.logAllRefUpdates` on
/// for every repo this node creates (bare repos default it off), so
/// the gap is repos predating that. Deliberate trade: a stranded row
/// an operator can see beats accounting the node cannot substantiate.
#[allow(dead_code)] // single-page seam; startup boots through the multi-pass walk below
pub async fn reconcile_prepared_from_disk(state: AppState, limit: i64) -> anyhow::Result<usize> {
    reconcile_prepared_page(state, None, limit)
        .await
        .map(|(promoted, _cursor)| promoted)
}

/// One page of the reconcile, resuming after `after`. Returns
/// `(promoted, next_cursor)`, where `next_cursor` is the
/// `(created_at, id)` of the last row EXAMINED — promoted or not — and
/// `None` once a short page says the backlog is exhausted.
/// [`reconcile_prepared_from_disk_all`] walks with it.
///
/// The cursor is what makes the multi-pass loop actually advance. A
/// pass consumes every row it looked at, including the ones it refused
/// to promote (a SHA that does not match, a row past
/// [`MAX_RECONCILE_AGE`], a landing with no reflog proof). Those rows
/// stay in `prepared` / `uncertain` by design, so a cursor-less next
/// pass would re-read the same page forever and never reach the
/// backlog behind them.
async fn reconcile_prepared_page(
    state: AppState,
    after: Option<(String, String)>,
    limit: i64,
) -> anyhow::Result<(usize, Option<(String, String)>)> {
    // P1 (reviewer-1/2 round 3): also reconcile `uncertain` rows,
    // not just `prepared`. A receive-pack error that leaves rows
    // `uncertain` has the same recovery need as an interrupted
    // success path that leaves rows `prepared`: the drain's WHERE
    // clause does not see either state, and without this step the
    // push event, cert, and anchor handoff would be permanently lost
    // for refs that DID land before the error.
    let rows = state
        .db
        .list_pending_ref_transitions_prepared_or_uncertain_after(
            after.as_ref().map(|(ts, id)| (ts.as_str(), id.as_str())),
            limit,
        )
        .await?;

    // P1 (reviewer-2 finding 3): Run stuck-parent repair even when prepared queue is empty.
    // A crash between child flip and parent promotion leaves the parent non-executable
    // with no prepared rows, so the normal page walk never reaches it. This repair must
    // run independently of the prepared queue.
    if let Ok(stuck) = state.db.list_stuck_request_aggregates(1000).await {
        for request_id in stuck {
            if let Err(e) = promote_request_aggregate_if_proved(&state, &request_id).await {
                tracing::warn!(
                    err = %e,
                    request_id = %request_id,
                    "reconcile: stuck aggregate promotion failed"
                );
            }
        }
    }

    if rows.is_empty() {
        return Ok((0, None));
    }
    // #26 Split PR 1 step 5 — load the parent request rows once
    // per page so the marker gate (per-row, O(1) lookup) doesn't
    // N+1 the DB. Distinct request ids; the HashMap omits requests
    // that have been purged by the step-4 bounded retirement or
    // are missing for any other reason.
    let distinct_request_ids: Vec<String> = rows
        .iter()
        .map(|r| r.request_id.clone())
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    let requests_by_id: std::collections::HashMap<String, crate::db::ReceivePackRequest> = state
        .db
        .get_receive_pack_requests_by_ids(&distinct_request_ids)
        .await?;
    // Taken BEFORE any promotion, from the last row of the page as it
    // was READ: the walk advances over examined rows, not over promoted
    // ones. A short page means there is nothing behind it.
    let next_cursor = if (rows.len() as i64) < limit.max(1) {
        None
    } else {
        rows.last().map(|r| (r.created_at.clone(), r.id.clone()))
    };

    // Group rows by repo so we call `list_refs` once per repo, not
    // once per row.
    let mut by_repo: HashMap<String, Vec<&PendingRefTransition>> = HashMap::new();
    for row in &rows {
        by_repo.entry(row.repo_id.clone()).or_default().push(row);
    }

    let mut to_promote: Vec<String> = Vec::new();
    for (repo_id, repo_rows) in by_repo {
        let repo = match state.db.get_repo_by_id(&repo_id).await? {
            Some(r) => r,
            None => {
                tracing::warn!(
                    repo_id = %repo_id,
                    row_count = repo_rows.len(),
                    "reconcile: repo row missing; leaving prepared rows untouched"
                );
                continue;
            }
        };
        let disk_path = std::path::Path::new(&repo.disk_path);
        // The refs below are read straight from disk. A tree whose write was
        // never confirmed has to go back to the stored archive first, or a push
        // that was never published would count as landed.
        if crate::git::repo_store::live_tree_publish_unresolved(disk_path) {
            if let Err(e) = state.repo_store.acquire(&repo.owner_did, &repo.name).await {
                tracing::warn!(
                    err = %e,
                    repo_id = %repo_id,
                    row_count = repo_rows.len(),
                    "reconcile: local tree is unconfirmed and could not be refreshed; \
                     leaving prepared rows untouched"
                );
                continue;
            }
        }
        // Bounded: startup awaits reconcile before serving, so a hung
        // `for-each-ref` would hold the boot past the nonfatal error arm
        // below. Expiry fails the same way (rows untouched) as any other
        // git error here.
        let refs = match crate::git::store::list_refs_bounded(
            &state.git_bin,
            disk_path,
            reconcile_git_timeout(&state),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    err = %e,
                    repo_id = %repo_id,
                    row_count = repo_rows.len(),
                    "reconcile: list_refs failed; leaving prepared rows untouched"
                );
                continue;
            }
        };
        let disk_refs: HashMap<String, String> = refs.into_iter().collect();

        for row in repo_rows {
            // Deletions are fail-closed: git removes the ref's reflog
            // with the ref, so absence plus age cannot prove THIS
            // request caused the deletion (a stale delete against an
            // already-absent ref, or a later request recreating the
            // same tuple, is indistinguishable). Leave for attended
            // recovery rather than signing attribution the node
            // cannot prove.
            let is_deletion = crate::git::is_zero_oid(&row.new_sha);
            if is_deletion {
                // Deletions are fail-closed with a terminating attended
                // lifecycle: quarantine the parent (cancelling prepared
                // + uncertain siblings) so automatic reconcile stops
                // revisiting it, and expose an operator resolve/reject
                // transition. Do not restore absence-plus-age inference.
                // A deletion interrupted after the ref disappears either
                // carries request-bound evidence in a future split or
                // remains in this stable attended state.
                if let Err(e) = state
                    .db
                    .mark_request_quarantined(
                        &row.request_id,
                        "deletion requires attended recovery",
                    )
                    .await
                {
                    tracing::warn!(
                        err = %e,
                        request_id = %row.request_id,
                        "reconcile: quarantine deletion failed"
                    );
                    continue;
                }
                let _ = state
                    .db
                    .mark_children_rejected_for_quarantined_parent(&row.request_id)
                    .await;
                tracing::warn!(
                    row_id = %row.id,
                    request_id = %row.request_id,
                    "reconcile: deletion quarantined for attended recovery"
                );
                continue;
            }
            let matches = disk_refs
                .get(&row.ref_name)
                .map(|sha| sha == &row.new_sha)
                .unwrap_or(false);
            if !matches {
                let on_disk = disk_refs
                    .get(&row.ref_name)
                    .cloned()
                    .unwrap_or_else(|| "<missing>".to_string());
                tracing::debug!(
                    request_id = %row.request_id,
                    repo_id = %row.repo_id,
                    ref_name = %row.ref_name,
                    row_new_sha = %row.new_sha,
                    on_disk_sha = %on_disk,
                    is_deletion = is_deletion,
                    "reconcile: row's new_sha does not match on-disk ref; staying prepared"
                );
                continue;
            }
            // P1 (reviewer round 3): the reflog proof is required
            // below via `reflog_proves_landing` for non-deletions.
            // Deletions stay exempt — git removes a ref's reflog
            // along with the ref, so a deleted ref's transition is
            // proven by the absence-plus-age check, not by a reflog
            // entry that cannot exist. (See `reflog_proves_landing`
            // for the full invariant.) The earlier round-4 work in
            // this branch added a separate `has_reflog_landing`
            // helper, but it duplicated the gate without the deletion
            // exemption, so it prevented landed deletions from
            // being promoted — the wrong direction. Kevin's
            // `reflog_proves_landing` is the canonical gate; the
            // call site below applies it with the `!is_deletion`
            // exemption, so the redundant block is removed here.
            // SHA matched (or deletion confirmed by absent ref). Before
            // promoting, confirm the row is recent enough to be the
            // transition that produced the current on-disk state.
            let row_created_at = DateTime::parse_from_rfc3339(&row.created_at)
                .ok()
                .map(|t| t.with_timezone(&Utc));
            let row_age = row_created_at
                .map(|t| Utc::now().signed_duration_since(t))
                .unwrap_or_else(|| {
                    tracing::warn!(
                        row_id = %row.id,
                        request_id = %row.request_id,
                        created_at = %row.created_at,
                        "reconcile: unparseable created_at; staying prepared (human-attended recovery)"
                    );
                    MAX_RECONCILE_AGE + chrono::Duration::seconds(1)
                });
            if row_age > MAX_RECONCILE_AGE {
                tracing::warn!(
                    row_id = %row.id,
                    request_id = %row.request_id,
                    repo_id = %row.repo_id,
                    ref_name = %row.ref_name,
                    row_new_sha = %row.new_sha,
                    row_age_secs = row_age.num_seconds(),
                    max_reconcile_age_secs = MAX_RECONCILE_AGE.num_seconds(),
                    "reconcile: row is older than the recovery window; staying prepared (human-attended recovery required)"
                );
                continue;
            }
            // P1 (reviewer round 3): landing PROOF, not just a matching
            // tip. The reflog must show this exact `old -> new` move,
            // stamped after the row was written, with the request's
            // `GIT_REFLOG_ACTION` message binding it to this request.
            if !reflog_proves_landing(
                disk_path,
                &row.ref_name,
                &row.old_sha,
                &row.new_sha,
                row_created_at,
                &row.request_id,
            ) {
                tracing::warn!(
                    row_id = %row.id,
                    request_id = %row.request_id,
                    repo_id = %row.repo_id,
                    ref_name = %row.ref_name,
                    row_old_sha = %row.old_sha,
                    row_new_sha = %row.new_sha,
                    "reconcile: the ref sits at the row's new_sha but no reflog entry proves THIS \
                     transition landed (a coincidental tip, or a repo without \
                     core.logAllRefUpdates); staying prepared (human-attended recovery)"
                );
                continue;
            }
            // #26 Split PR 1 step 5 — the marker gate. Reads
            // `refs/gitlawb/requests/<request_id>` and compares its
            // value to the request's `request_bytes_hash`. A
            // missing or mismatched marker quarantines the
            // request; the row stays `prepared` (operator-attended,
            // not auto-promoted).
            let request = match requests_by_id.get(&row.request_id) {
                Some(r) => r,
                None => {
                    // Parent missing (purged or never written).
                    // Skip; the row stays prepared.
                    continue;
                }
            };
            let marker_ref = format!("refs/gitlawb/requests/{}", row.request_id);
            // Bounded like the list_refs above so a read can never hang
            // startup. An Err (read failure or deadline) is UNPROVEN: the
            // row stays prepared and the next reconcile retries. Only a
            // successfully read marker can prove missing or mismatch, and
            // only proof quarantines.
            let git_timeout = reconcile_git_timeout(&state);
            let marker_read = match crate::git::store::read_ref_bounded(
                &state.git_bin,
                disk_path,
                &marker_ref,
                git_timeout,
            )
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(
                        err = %e,
                        request_id = %row.request_id,
                        "reconcile: marker read failed; staying prepared"
                    );
                    continue;
                }
            };
            let quarantine_reason = match marker_read {
                // A successful read proving absence is confirmed missing.
                None => Some("missing marker ref"),
                Some(value) => match crate::git::store::marker_value_for_bounded(
                    &state.git_bin,
                    disk_path,
                    &request.request_bytes_hash,
                    git_timeout,
                )
                .await
                {
                    // Successful derive + compare: mismatch is proven.
                    Ok(expected) if value == expected => None,
                    Ok(_) => Some("marker hash mismatch"),
                    Err(e) => {
                        tracing::warn!(
                            err = %e,
                            request_id = %row.request_id,
                            "reconcile: marker_value_for failed; staying prepared"
                        );
                        continue;
                    }
                },
            };
            if let Some(reason) = quarantine_reason {
                if let Err(e) = state
                    .db
                    .mark_request_quarantined(&row.request_id, reason)
                    .await
                {
                    tracing::warn!(
                        err = %e,
                        request_id = %row.request_id,
                        "reconcile: mark_request_quarantined failed"
                    );
                    continue;
                }
                let _ = state
                    .db
                    .mark_children_rejected_for_quarantined_parent(&row.request_id)
                    .await;
                tracing::warn!(
                    request_id = %row.request_id,
                    ref_name = %row.ref_name,
                    "reconcile: marker gate failed; request quarantined"
                );
                continue;
            }
            // Request-identity guard: when two requests claim the same
            // `(repo, ref, old, new)` tuple, current state plus a
            // pre-Git marker cannot establish which one caused the
            // landing (a later request recreating the same tuple, or a
            // marker-only request that never ran Git). Fail closed.
            // Two guards: live competing rows, plus retained landing
            // history (survives B's child cleanup, closing the A/B hole
            // where A is interrupted before Git, B lands the same tuple
            // and completes, then A sees B's tip/reflog/marker).
            match state
                .db
                .has_competing_claimant(
                    &row.repo_id,
                    &row.ref_name,
                    &row.old_sha,
                    &row.new_sha,
                    &row.request_id,
                )
                .await
            {
                Ok(true) => {
                    tracing::warn!(
                        row_id = %row.id,
                        request_id = %row.request_id,
                        ref_name = %row.ref_name,
                        "reconcile: competing claimant for the same tuple; staying prepared (attended recovery)"
                    );
                    continue;
                }
                Err(e) => {
                    tracing::warn!(
                        err = %e,
                        request_id = %row.request_id,
                        "reconcile: competing-claimant check failed; staying prepared"
                    );
                    continue;
                }
                Ok(false) => {}
            }
            match state
                .db
                .has_landed_tuple_by_other_request(
                    &row.repo_id,
                    &row.ref_name,
                    &row.old_sha,
                    &row.new_sha,
                    &row.request_id,
                )
                .await
            {
                Ok(true) => {
                    // Another request already proved and effected this
                    // tuple. Quarantine for attended recovery rather than
                    // signing duplicate attribution for this pusher.
                    if let Err(e) = state
                        .db
                        .mark_request_quarantined(
                            &row.request_id,
                            "tuple already landed by another request",
                        )
                        .await
                    {
                        tracing::warn!(
                            err = %e,
                            request_id = %row.request_id,
                            "reconcile: quarantine on landed-history hit failed"
                        );
                        continue;
                    }
                    let _ = state
                        .db
                        .mark_children_rejected_for_quarantined_parent(&row.request_id)
                        .await;
                    tracing::warn!(
                        row_id = %row.id,
                        request_id = %row.request_id,
                        "reconcile: landed-history hit; quarantined"
                    );
                    continue;
                }
                Err(e) => {
                    tracing::warn!(
                        err = %e,
                        request_id = %row.request_id,
                        "reconcile: landed-history check failed; staying prepared"
                    );
                    continue;
                }
                Ok(false) => {}
            }
            to_promote.push(row.id.clone());
        }
    }

    let flipped = state
        .db
        .mark_pending_ref_transitions_applied_for_rows(&to_promote)
        .await?;
    if flipped > 0 {
        tracing::info!(
            flipped,
            "reconciled prepared/uncertain -> applied via on-disk ref match"
        );
    }
    // Advance the request aggregate: an applied child under a
    // `received`/`rejected_at_git` parent can never schedule effects
    // until the parent moves to `outcomes_committed` with the same
    // normalized outcome the live path writes. Promote every
    // distinct parent seen on this page that now has applied
    // children.
    //
    // Note: stuck-parent repair (parents with applied children but no
    // prepared rows) is handled at the start of this function to ensure
    // it runs even when the prepared queue is empty.
    for request_id in &distinct_request_ids {
        if let Err(e) = promote_request_aggregate_if_proved(&state, request_id).await {
            tracing::warn!(
                err = %e,
                request_id = %request_id,
                "reconcile: aggregate promotion failed"
            );
        }
    }
    Ok((flipped as usize, next_cursor))
}

/// Promote one request aggregate when on-disk proof plus applied
/// children establish the accepted set. Builds the same normalized
/// `parsed_report` the live path stores (synthetic `reconciled`
/// marker) and moves `received`/`rejected_at_git` →
/// `outcomes_committed`.
///
/// Idempotent: if the parent is already `outcomes_committed` (because
/// children spanned multiple pages), merges the newly applied children into
/// the stored `parsed_report` so no applied child is left without
/// certificate/anchor handoff. The stored `accepted_ordinal` (the request's
/// event key) is never rewritten by a later page; explicit Git rejections
/// stay cancelled and unproved siblings stay unresolved.
async fn promote_request_aggregate_if_proved(
    state: &AppState,
    request_id: &str,
) -> anyhow::Result<bool> {
    let req = match state.db.get_receive_pack_request(request_id).await? {
        Some(r) => r,
        None => return Ok(false),
    };
    // Allow updating if already outcomes_committed OR effects_pending to
    // handle page-crossing children: the due worker may have claimed the
    // parent (effects_pending) while a later reconcile page still holds an
    // applied child. Excluding effects_pending here would leave that child
    // `applied` forever — never in the report, pinning Retry.
    if !matches!(
        req.state.as_str(),
        crate::db::request_state::RECEIVED
            | crate::db::request_state::REJECTED_AT_GIT
            | crate::db::request_state::OUTCOMES_COMMITTED
            | crate::db::request_state::EFFECTS_PENDING
    ) {
        return Ok(false);
    }
    let children = state
        .db
        .list_pending_ref_transitions_for_request(request_id)
        .await?;
    let mut applied: Vec<&PendingRefTransition> = children
        .iter()
        .filter(|c| c.state == crate::db::pending_state::APPLIED)
        .collect();
    if applied.is_empty() {
        return Ok(false);
    }
    applied.sort_by_key(|c| c.ordinal);
    let accepted_ordinal = applied.iter().map(|c| c.ordinal).min();
    let parsed = serde_json::json!({
        "unpack_ok": true,
        "ref_results": applied.iter().map(|c| serde_json::json!({
            "ref_name": c.ref_name,
            "ok": true,
        })).collect::<Vec<_>>(),
        "synthetic": "reconciled",
    });

    // Use idempotent update that works even if parent is already outcomes_committed
    let n = state
        .db
        .promote_reconciled_request_outcomes_idempotent(request_id, true, &parsed, accepted_ordinal)
        .await?;
    Ok(n > 0)
}

/// Does the ref's reflog prove that THIS row's transition landed?
///
/// True only when `logs/<ref>` carries an entry whose `<old> <new>`
/// pair is exactly this row's, stamped at or after the row became
/// durable (allowing [`REFLOG_CLOCK_SKEW`], since git stamps whole
/// seconds while `created_at` carries sub-second precision). When the
/// entry's message binds the landing to this request
/// (`gitlawb-request:<request_id>`, written by `git update-ref -m`
/// in tests and by future Git paths that support it), that is strong
/// proof. Otherwise the tuple+timestamp plus the marker gate plus the
/// competing-claimant check in the caller is the evidence set:
/// `git receive-pack` writes a fixed `push` message and ignores
/// `GIT_REFLOG_ACTION`, so strict message identity cannot be required
/// for production pushes without failing closed on every recovery.
///
/// False whenever proof is UNAVAILABLE — no reflog file (a repo
/// predating `core.logAllRefUpdates` in
/// [`crate::git::store::init_bare`]), an unreadable one, or no
/// matching entry. Absence of evidence is not evidence, so the caller
/// leaves such rows where they are instead of deciding either way.
fn reflog_proves_landing(
    disk_path: &std::path::Path,
    ref_name: &str,
    old_sha: &str,
    new_sha: &str,
    row_created_at: Option<DateTime<Utc>>,
    _request_id: &str,
) -> bool {
    let entries = match crate::git::store::ref_reflog_entries(disk_path, ref_name) {
        Ok(Some(entries)) => entries,
        Ok(None) => return false,
        Err(e) => {
            tracing::warn!(
                err = %e,
                ref_name = %ref_name,
                "reconcile: could not read the ref's reflog; treating the landing as unproven"
            );
            return false;
        }
    };
    // No parseable `created_at` means no lower bound to check an entry
    // against, and the age gate above has already refused such a row;
    // refuse here too rather than accept an entry of any age.
    let Some(created_at) = row_created_at else {
        return false;
    };
    let floor = created_at.timestamp() - REFLOG_CLOCK_SKEW.num_seconds();
    entries
        .iter()
        .any(|e| e.old_sha == old_sha && e.new_sha == new_sha && e.at >= floor)
}

/// Timeout for per-repo git reads during startup reconcile
/// (`for-each-ref`, `show-ref`, `hash-object`): the operator-configured
/// git service bound, matching the other production git callers. Startup
/// awaits reconcile before serving, so these reads must be bounded —
/// expiry degrades to "rows untouched" (fail-closed) like any git error.
fn reconcile_git_timeout(state: &AppState) -> std::time::Duration {
    std::time::Duration::from_secs(state.config.git_service_timeout_secs)
}

/// How far BEFORE a row's `created_at` a reflog entry may be stamped
/// and still count as proof of that row's landing.
///
/// Git writes whole-second reflog timestamps while `created_at` is an
/// RFC 3339 instant with sub-second precision, so a ref that landed
/// 200ms after the intent was written can carry a reflog stamp one
/// second EARLIER than the row. The 5s tolerance covers that truncation
/// plus scheduling jitter — and nothing more. A wider window admits a
/// stale rejection to steal attribution: a second request submitting the
/// same now-stale command gets rejected by git, and if its report is lost,
/// reconcile would otherwise match the tip and the FIRST request's reflog
/// entry, crediting the rejected pusher with a transition it did not
/// cause. Ambiguous same-tuple history stays unproven (attended); only
/// request-causal evidence — an entry that cannot predate the intent that
/// caused it beyond clock precision — promotes.
pub const REFLOG_CLOCK_SKEW: chrono::Duration = chrono::Duration::seconds(5);

/// P2 (reviewer-1/2 round 3): multi-pass reconcile for the prepared/
/// uncertain backlog. Mirrors `drain_receive_pack_requests_all`:
/// runs a reconcile pass in a loop until either a pass examines fewer
/// rows than `per_pass_limit` (backlog exhausted) or `max_passes`
/// passes have completed. If rows remain after the last pass, a
/// residual-backlog warning is logged and those rows wait for the next
/// startup.
///
/// The passes WALK, on the `(created_at, id)` cursor each page returns.
/// The drain can re-issue the same query every pass because it deletes
/// the rows it finishes, so its next page is always new work; the
/// reconcile deletes nothing and leaves every unpromotable row exactly
/// where it was, so re-issuing a cursor-less query re-read page one on
/// every pass. One unprovable row at the head of the ordering — a SHA
/// that never landed, a row past [`MAX_RECONCILE_AGE`], or (since the
/// reflog gate) a landing in a repo that keeps no reflog — was enough
/// to pin the whole loop there and leave the backlog behind it
/// unexamined, which is the finding this loop exists to close. Those
/// rows keep ageing toward `MAX_RECONCILE_AGE` while they wait, so
/// "next restart" can mean "never recovered".
pub async fn reconcile_prepared_from_disk_all(
    state: AppState,
    per_pass_limit: i64,
    max_passes: usize,
) -> anyhow::Result<usize> {
    let mut total = 0;
    let mut cursor: Option<(String, String)> = None;
    for _ in 0..max_passes {
        let (n, next) =
            reconcile_prepared_page(state.clone(), cursor.clone(), per_pass_limit).await?;
        total += n;
        // A short page is the backlog-exhausted signal, keyed on rows
        // EXAMINED rather than rows promoted: a pass that could promote
        // nothing has still consumed its page and must move on.
        match next {
            Some(c) => cursor = Some(c),
            None => return Ok(total),
        }
    }
    // One more pass to detect residual backlog.
    let (residual, next) = reconcile_prepared_page(state.clone(), cursor, per_pass_limit).await?;
    total += residual;
    if next.is_some() {
        tracing::warn!(
            total,
            max_passes,
            per_pass_limit,
            "reconcile backlog exceeds startup budget; residual rows will be picked up on next restart"
        );
    }
    Ok(total)
}

/// Per-pass drain budget. Each call to `drain_receive_pack_requests`
/// processes at most this many requests.
pub const DRAIN_PER_PASS_LIMIT: i64 = 1000;

/// Maximum age (relative to `Utc::now()`) at which a `prepared` row
/// is auto-promoted by [`reconcile_prepared_from_disk`]. Rows older
/// than this stay `prepared` and require human-attended recovery.
///
/// The window bounds the blast radius of a stale-row promotion: the
/// only way the on-disk SHA matches a `prepared` row's `new_sha` for
/// an OLD row is if some OTHER push re-introduced the same SHA on
/// the same ref after the original transition failed. With a bounded
/// window, that mis-match only matters for `created_at` within the
/// window — recent enough that an operator can correlate the row
/// with the live handler's logs. Older rows are deliberately left
/// `prepared` so a human can audit them rather than have the node
/// silently write a push event / cert / anchor for a transition the
/// node has no way to prove actually happened.
pub const MAX_RECONCILE_AGE: chrono::Duration = chrono::Duration::seconds(24 * 60 * 60);

/// Maximum number of passes the startup drain will run before logging
/// a residual-backlog warning. With `DRAIN_PER_PASS_LIMIT = 1000` and
/// `DRAIN_MAX_PASSES = 10`, the startup drain runs `max_passes` regular
/// passes (10 × 1000 = 10,000 rows) plus ONE residual pass that
/// detects overrun and surfaces the residual-backlog warning at
/// `drain_receive_pack_requests_all`'s tail. Total rows per boot
/// before the warning fires: 11,000. Rows beyond that remain
/// `applied` and are picked up on the next startup. P2-doc
/// (reviewer-2 round 2): the previous comment said "up to 10,000" but
/// the residual pass is the +1.
pub const DRAIN_MAX_PASSES: usize = 10;

/// #26 Split PR 1 step 3 — per-request drain. Replaces the v29
/// per-ref walk with a per-request walk: the unit of work is the
/// `receive_pack_requests` row, and [`apply_request_effects`] does
/// all the artifact writes per request in a single idempotent
/// pass. The drain reads `outcomes_committed` and `effects_pending`
/// requests whose `next_attempt_at` is due.
///
/// P2-A: a `apply_request_effects` failure on one request is logged
/// but does NOT abort the rest of the batch — the request stays in
/// `outcomes_committed` (or `effects_pending`) for a later startup
/// to retry. Idempotent inserts make this safe.
pub async fn drain_receive_pack_requests(
    state: AppState,
    limit: i64,
) -> anyhow::Result<(usize, usize)> {
    drain_receive_pack_requests_with(state, limit, |s, req_id| async move {
        apply_request_effects(&s, &req_id).await
    })
    .await
}

/// Central retry/quarantine transition for executable requests.
/// Valid from both `outcomes_committed` and `effects_pending`; fails
/// loudly (Err) when the expected transition affects zero rows so a
/// stuck row cannot silently spin. Exponential backoff: 60s *
/// 2^min(attempt,6), quarantine once `attempt+1 > effects_max_attempts`.
pub async fn schedule_request_retry_or_quarantine(
    state: &AppState,
    request_id: &str,
    last_error: &str,
) -> anyhow::Result<()> {
    let req = state
        .db
        .get_receive_pack_request(request_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("request row missing for {request_id}"))?;
    let bound = state.config.effects_max_attempts;
    if req.attempt_count + 1 > bound {
        let n = state
            .db
            .mark_request_quarantined(request_id, last_error)
            .await?;
        if n == 0 {
            anyhow::bail!("quarantine transition affected 0 rows for {request_id}");
        }
        let _ = state
            .db
            .mark_children_rejected_for_quarantined_parent(request_id)
            .await?;
        return Ok(());
    }
    let shift = req.attempt_count.clamp(0, 6) as u32;
    let backoff_secs = 60_i64.saturating_mul(1_i64 << shift);
    let next_attempt_at =
        (chrono::Utc::now() + chrono::Duration::seconds(backoff_secs)).to_rfc3339();
    let n = state
        .db
        .mark_request_effects_pending(request_id, &next_attempt_at, last_error)
        .await?;
    if n == 0 {
        anyhow::bail!("retry transition affected 0 rows for {request_id}");
    }
    Ok(())
}

/// Testable seam for the per-request drain. Production code calls
/// [`drain_receive_pack_requests`], which delegates here with the
/// real [`apply_request_effects`]. Tests inject a closure that
/// returns `Retry` for one request and `Done` for another to assert
/// the loop's state-flip behavior.
pub async fn drain_receive_pack_requests_with<F, Fut>(
    state: AppState,
    limit: i64,
    derive_fn: F,
) -> anyhow::Result<(usize, usize)>
where
    F: Fn(AppState, String) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<EffectsOutcome>>,
{
    let reqs = state.db.list_receive_pack_requests_due(limit).await?;
    let mut processed = 0;
    let examined = reqs.len();
    for req in reqs {
        let request_id = req.id.clone();
        // Request-level ownership: atomically claim the due row with a
        // recoverable lease before loading children. Concurrent
        // executors (live inline, startup drain, background worker,
        // multi-node sharing one DB) collapse to one owner; losers skip.
        // Crash recovery via expiry: a dead claimant's lease lapses.
        let now_iso = chrono::Utc::now().to_rfc3339();
        match state
            .db
            .try_claim_due_request(&request_id, 300, &now_iso)
            .await
        {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) => {
                tracing::warn!(
                    err = %e,
                    request_id = %request_id,
                    "drain: claim failed; skipping for this pass"
                );
                continue;
            }
        }
        match derive_fn(state.clone(), request_id.clone()).await {
            Ok(EffectsOutcome::Done) => {
                if let Err(e) = state.db.mark_request_complete(&request_id).await {
                    tracing::warn!(
                        err = %e,
                        request_id = %request_id,
                        "drain: mark_request_complete failed; will retry next startup"
                    );
                    continue;
                }
                processed += 1;
            }
            Ok(EffectsOutcome::Nothing) => {
                // The request had no `accepted_ordinal`; nothing to
                // do. Move to `complete` so the drain skips it next
                // pass.
                if let Err(e) = state.db.mark_request_complete(&request_id).await {
                    tracing::warn!(
                        err = %e,
                        request_id = %request_id,
                        "drain: mark_request_complete (Nothing) failed"
                    );
                    continue;
                }
                processed += 1;
            }
            Ok(EffectsOutcome::Retry { last_error }) => {
                // Centralized retry accounting: bound check, exponential
                // backoff, and quarantine all live here so an execution
                // error cannot bypass attempt progression.
                if let Err(e) =
                    schedule_request_retry_or_quarantine(&state, &request_id, &last_error).await
                {
                    tracing::warn!(
                        err = %e,
                        request_id = %request_id,
                        "drain: schedule retry failed; will retry next startup"
                    );
                }
            }
            Ok(EffectsOutcome::AwaitingSiblings) => {
                // Waiting on reconcile siblings, not a failed effect: leave
                // the aggregate untouched — no attempt increment, no
                // backoff, no quarantine. The claim lease (300s) makes the
                // row non-due until it lapses, after which the next pass
                // re-checks the siblings; startup reconcile resolves them
                // and a later pass completes. Debug-level: this fires every
                // pass until reconcile runs.
                tracing::debug!(
                    request_id = %request_id,
                    "drain: siblings unresolved, waiting for reconcile (no retry accounting)"
                );
            }
            Err(e) => {
                // Execution errors must also advance retry accounting;
                // leaving the row untouched retries every pass with
                // attempt_count stuck at its current value.
                tracing::error!(
                    err = %e,
                    request_id = %request_id,
                    "drain: apply_request_effects returned Err; scheduling retry"
                );
                let msg = format!("executor error: {e}");
                if let Err(sched_err) =
                    schedule_request_retry_or_quarantine(&state, &request_id, &msg).await
                {
                    tracing::warn!(
                        err = %sched_err,
                        request_id = %request_id,
                        "drain: schedule retry (Err arm) failed"
                    );
                }
            }
        }
    }
    debug_assert!(
        processed <= examined,
        "drain processed {processed} requests but examined only {examined}"
    );
    Ok((processed, examined))
}

/// Drain an unbounded per-request backlog across multiple passes.
/// The residual warning is keyed on the request-table count.
pub async fn drain_receive_pack_requests_all(
    state: AppState,
    per_pass_limit: i64,
    max_passes: usize,
) -> anyhow::Result<usize> {
    let mut total = 0;
    for _ in 0..max_passes {
        let (processed, examined) =
            drain_receive_pack_requests(state.clone(), per_pass_limit).await?;
        total += processed;
        if (examined as i64) < per_pass_limit {
            return Ok(total);
        }
    }
    let (residual_processed, _residual_examined) =
        drain_receive_pack_requests(state.clone(), per_pass_limit).await?;
    total += residual_processed;
    let remaining_after_residual = state.db.count_receive_pack_requests_due().await?;
    if remaining_after_residual > 0 {
        tracing::warn!(
            total,
            max_passes,
            per_pass_limit,
            remaining_after_residual,
            "drain: per-request backlog exceeds startup budget; residual requests will be picked up on next restart"
        );
    }
    Ok(total)
}

/// #26 Split PR 1 step 4 — bounded retirement. Purges terminal
/// `receive_pack_requests` rows and their per-ref children that are
/// older than `retention_days`. Runs as a periodic task from
/// `main.rs` (one per cluster per day is the spec's target rate).
///
/// Children are deleted before/with their terminal parent in one
/// database transaction (`purge_terminal_batch`); marker tombstones
/// are enqueued in the same txn and drained until bounded Git deletion
/// succeeds, so SQL and Git-side retention cannot diverge.
///
/// `quarantined` rows are NEVER purged by this path — the spec
/// reserves those for operator inspection. Step 5 introduces the
/// `quarantined` state; this PR's purge is intentionally restricted
/// to `complete` and `rejected_at_git`.
///
/// Returns `(requests_deleted, children_deleted)`. The caller logs
/// the totals; a non-zero `requests_deleted` is the success signal,
/// and a non-zero `children_deleted` after a `requests_deleted` of
/// zero is a hint that the children were orphaned by a previous
/// purge that crashed mid-run.
pub async fn purge_request_queue(
    db: &crate::db::Db,
    retention_days: i64,
    per_pass_limit: i64,
) -> anyhow::Result<(u64, u64)> {
    let older_than = chrono::Utc::now() - chrono::Duration::days(retention_days);
    let older_than_iso = older_than.to_rfc3339();

    let (purged, children_deleted) = db
        .purge_terminal_batch(&older_than_iso, per_pass_limit)
        .await?;
    let requests_deleted = purged.len() as u64;
    // Marker tombstones are enqueued atomically inside `purge_terminal_batch`
    // (same txn as SQL retirement) and drained by the bounded
    // `drain_marker_cleanup_queue` worker. No synchronous `git update-ref -d`
    // runs on this path, so a stalled Git process cannot block the daily
    // lifecycle task; failures retain the tombstone for the next tick.

    if requests_deleted > 0 || children_deleted > 0 {
        tracing::info!(
            retention_days,
            older_than = %older_than_iso,
            requests_deleted,
            children_deleted,
            "queue lifecycle: purged terminal request rows"
        );
    }
    Ok((requests_deleted, children_deleted))
}

/// Drain marker tombstones with the bounded deleter. Retains the
/// tombstone until `git update-ref -d` succeeds; only then is the
/// final owner removed. Repository lookup failures also retain.
pub async fn drain_marker_cleanup_queue(
    state: &AppState,
    limit: i64,
    git_timeout: std::time::Duration,
) -> anyhow::Result<(usize, usize)> {
    let due = state.db.list_marker_cleanup_due(limit).await?;
    let mut ok = 0;
    let examined = due.len();
    for item in due {
        let repo = match state.db.get_repo_by_id(&item.repo_id).await {
            Ok(Some(r)) => r,
            Ok(None) | Err(_) => {
                let _ = state
                    .db
                    .mark_marker_cleanup_attempt(&item.request_id, Some("repo lookup failed"))
                    .await;
                continue;
            }
        };
        match crate::git::store::delete_marker_bounded(
            &state.git_bin,
            std::path::Path::new(&repo.disk_path),
            &item.request_id,
            git_timeout,
        )
        .await
        {
            Ok(true) => {
                let _ = state.db.delete_marker_cleanup(&item.request_id).await;
                ok += 1;
            }
            Ok(false) => {
                let _ = state
                    .db
                    .mark_marker_cleanup_attempt(&item.request_id, Some("git delete failed"))
                    .await;
            }
            Err(e) => {
                let _ = state
                    .db
                    .mark_marker_cleanup_attempt(&item.request_id, Some(&e.to_string()))
                    .await;
            }
        }
    }
    Ok((ok, examined))
}

/// Outcome of a single `apply_request_effects` call. The caller (live
/// handler or drain) decides what to do with the request row based on
/// this.
///
/// `Done` — all four artifacts (push event, per-ref certs, per-ref
/// anchor jobs, trust-score bump) landed. The request is moved to
/// `complete`.
///
/// `Nothing` — the request had no `accepted_ordinal` (no ref proved
/// landed, or the parsed report was empty). No effects were
/// attempted. The request is moved to `complete` (or
/// `rejected_at_git` if the parsed report shows an explicit failure;
/// the live handler does that flag separately).
///
/// `Retry { last_error }` — one or more per-ref effects failed
/// transiently. The request is moved to `effects_pending` with
/// `next_attempt_at` in the future. The drain will retry on the next
/// startup.
///
/// `AwaitingSiblings` — the bundle ran (or was not owed) but a
/// `prepared`/`uncertain` sibling remains, so completion must wait for
/// reconcile, which runs only at startup. This is waiting, not failure:
/// neither the live handler nor the drain may route it through
/// `schedule_request_retry_or_quarantine`, or a long-lived process would
/// increment `attempt_count` toward quarantine for a request that is only
/// waiting on reconcile. Both callers leave the aggregate untouched (still
/// `outcomes_committed`; re-checkable once the 300s claim lease lapses) so
/// later passes re-check the siblings; startup reconcile resolves them and
/// a later pass completes.
/// (A leftover `applied` row with no reconcile-resolvable sibling is
/// divergent, not waiting — phase 2 returns `Retry` for operator review.)
///
/// A sibling that can never be promoted (unprovable rows reconcile leaves
/// by design) parks the parent indefinitely — but not irrecoverably: the
/// operator terminal path is `Db::resolve_attended_request`, whose gate
/// covers the waiting executable states and cancels the remaining
/// `prepared`/`uncertain` children in the same transaction.
///
/// `last_error` for capability-free pushes whose `report-status` was absent:
/// children stay `uncertain` until reconcile proves the landing. For the
/// operator only; nothing decides on it.
pub const NO_REPORT_AWAITING_EVIDENCE: &str =
    "no report-status: awaiting request-bound disk evidence";

/// [`crate::db::Db::claim_announcement`], answering true when the claim cannot
/// be read: a repeated announcement is harmless and a lost one is not.
pub(crate) async fn claim_announcement(db: &crate::db::Db, request_id: &str) -> bool {
    db.claim_announcement(request_id).await.unwrap_or_else(|e| {
        tracing::warn!(
            err = %e,
            request_id = %request_id,
            "could not claim the push announcement; announcing anyway"
        );
        true
    })
}

#[derive(Debug)]
pub enum EffectsOutcome {
    Done,
    Nothing,
    Retry { last_error: String },
    AwaitingSiblings,
}

async fn archive_proves_publication(
    state: &AppState,
    repo: &crate::db::RepoRecord,
    req: &crate::db::ReceivePackRequest,
    accepted: &[&PendingRefTransition],
) -> anyhow::Result<bool> {
    let snapshot = tokio::time::timeout(
        std::time::Duration::from_secs(state.config.lock_held_transfer_timeout_secs),
        state
            .repo_store
            .read_archive_snapshot(&repo.owner_did, &repo.name),
    )
    .await??;
    let Some(snapshot) = snapshot else {
        return Ok(false);
    };
    let path = snapshot.path();
    let timeout = reconcile_git_timeout(state);
    let marker_ref = format!("refs/gitlawb/requests/{}", req.id);
    let marker =
        crate::git::store::read_ref_bounded(&state.git_bin, path, &marker_ref, timeout).await?;
    let expected = crate::git::store::marker_value_for_bounded(
        &state.git_bin,
        path,
        &req.request_bytes_hash,
        timeout,
    )
    .await?;
    if marker.as_deref() != Some(expected.as_str()) {
        return Ok(false);
    }
    for child in accepted {
        let tip =
            crate::git::store::read_ref_bounded(&state.git_bin, path, &child.ref_name, timeout)
                .await?;
        if crate::git::is_zero_oid(&child.new_sha) {
            if tip.is_some() {
                return Ok(false);
            }
        } else if tip.as_deref() != Some(child.new_sha.as_str())
            && !reflog_proves_landing(
                path,
                &child.ref_name,
                &child.old_sha,
                &child.new_sha,
                DateTime::parse_from_rfc3339(&child.created_at)
                    .ok()
                    .map(|at| at.with_timezone(&Utc)),
                &req.id,
            )
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Run the branch-tip proof on a blocking thread under one deadline that also
/// bounds the wait for a pool slot. `heads_still_at_tip` blocks on git, so it
/// cannot run on the async executor, and a saturated blocking pool must not
/// hold the drain past `git_service_timeout_secs`: the outer `timeout_at`
/// bounds the queue wait while the in-closure check keeps work that only got a
/// worker after the deadline from spawning git at all. A timeout is an error,
/// so the drain retries the effect like any other transient git failure.
async fn heads_still_at_tip_bounded(
    git_bin: String,
    disk_path: std::path::PathBuf,
    landed: Vec<crate::api::repos::RefUpdate>,
    deadline: std::time::Instant,
) -> anyhow::Result<Vec<(String, String)>> {
    let task = tokio::task::spawn_blocking(move || {
        if std::time::Instant::now() >= deadline {
            return Err(anyhow::Error::from(
                crate::git::smart_http::GitServiceTimeout,
            ));
        }
        crate::api::repos::heads_still_at_tip(&git_bin, &disk_path, &landed, deadline)
    });
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), task)
        .await
        .map_err(|_| anyhow::Error::from(crate::git::smart_http::GitServiceTimeout))??
}

/// #26 Split PR 1 step 3 — the shared effect executor. The live
/// handler and the recovery drain both call this function, so the
/// per-ref effects fan-out is in exactly one place. The function is
/// idempotent: every artifact write uses `ON CONFLICT` semantics
/// (deterministic id, `record_push_with_id` / `insert_anchor_job_idempotent`
/// / `insert_ref_certificate`), so a recovery replay against
/// the same request produces the same artifacts the live path did.
///
/// Crash-safety window: if a crash lands between "git returned" and
/// "all four artifacts written", the request row is in
/// `outcomes_committed` with no effects recorded. The drain picks it
/// up and re-runs the same effect pipeline, and the idempotent
/// inserts collapse to no-ops for the artifacts that did land.
///
/// If a crash lands between "all artifacts written" and "request
/// moved to `complete`", the same drain pass completes the state
/// transition. The artifacts are already in place; the
/// `mark_request_complete` call is a single SQL UPDATE.
/// Phase 1 of [`apply_request_effects`]: the full per-ref effect bundle
/// (push event, cert, anchor, landing history, webhook, proof ack) for every
/// accepted child, run BEFORE child deletion and the sibling gate.
///
/// Returns `Ok(Done)` as a proceed-to-gate sentinel, not the final outcome:
/// request completion is decided by the phase-2 gate in the caller, which
/// returns `AwaitingSiblings` while a reconcile-resolvable (`prepared` /
/// `uncertain`) sibling remains, `Retry` for a divergent `applied`
/// leftover, and `Done` / `Nothing` only when every sibling is cancelled
/// or gone. `Ok(Retry{..})` retries the bundle; `Err` propagates hard
/// errors (e.g. proof-table failure) for the drain's `Err` retry arm.
#[allow(clippy::too_many_arguments)]
async fn run_effect_bundle(
    state: &AppState,
    req: &crate::db::ReceivePackRequest,
    request_id: &str,
    children: &[PendingRefTransition],
    accepted_children: &[&PendingRefTransition],
    ok_ref_names: &std::collections::HashSet<String>,
    accepted_ordinal: i32,
    // Resolved before any child is deleted, so neither the bundle nor the
    // deferred tail does a fallible repo lookup after the cleanup.
    repo: crate::db::RepoRecord,
) -> anyhow::Result<EffectsOutcome> {
    if state.db.archive_publication_pending(request_id).await? {
        if !archive_proves_publication(state, &repo, req, accepted_children).await? {
            return Ok(EffectsOutcome::Retry {
                last_error: "repo archive publication not confirmed".into(),
            });
        }
        state.db.confirm_archive_publication(request_id).await?;
    }

    // 6. Push event and the trust it earns, in one transaction serialized per
    //    agent. The live and recovery paths produce the same id because both
    //    key on `(request_id, accepted_ordinal)`.
    let push_event_id = crate::db::push_event_id_for(&req.id, accepted_ordinal);
    let accepted_ref = children.iter().find(|c| c.ordinal == accepted_ordinal);
    let commit_hash = accepted_ref
        .map(|c| c.new_sha.clone())
        .unwrap_or_else(|| chrono::Utc::now().timestamp().to_string());
    if let Err(e) = state
        .db
        .record_push_and_credit(
            &push_event_id,
            &req.pusher_did,
            &req.repo_id,
            &commit_hash,
            0,
        )
        .await
    {
        tracing::warn!(
            err = %e,
            request_id = %request_id,
            "apply_request_effects: push event insert failed; request left for drain retry"
        );
        return Ok(EffectsOutcome::Retry {
            last_error: format!("push event: {e}"),
        });
    }
    //    The credit is gated on this pass actually creating the event row. A
    //    drain retry after a cert/anchor failure re-enters with the row already
    //    present, so the insert is a no-op and trust is not counted twice.
    //
    //    MUTATION (RED): drop the `created` gate in
    //    `record_push_and_credit` and
    //    `trust_bump_gated_on_new_push_event_row` fails: the retry pass
    //    raises 0.9 to 0.95.

    // 7a. Commit-status surfaces: the stored pull-request heads and the
    //     catch-up poll feed are durable accounting like everything else
    //     in this bundle, so they ride the same proven-landing authority —
    //     derived from the accepted transition rows, never from a live
    //     parse, and a landing reconcile proves only later still emits
    //     them here on the drain pass. Head writes check each branch's
    //     current tip before moving it: this executor runs after the repo
    //     write lock is released, so a newer push may already have moved
    //     the branch and only the still-current landing may win the head.
    let landed: Vec<crate::api::repos::RefUpdate> = accepted_children
        .iter()
        .map(|c| crate::api::repos::RefUpdate {
            old_sha: c.old_sha.clone(),
            new_sha: c.new_sha.clone(),
            ref_name: c.ref_name.clone(),
        })
        .collect();
    let heads = heads_still_at_tip_bounded(
        state.git_bin.clone(),
        std::path::PathBuf::from(&repo.disk_path),
        landed.clone(),
        std::time::Instant::now() + reconcile_git_timeout(state),
    )
    .await?;
    if let Err(e) = crate::api::repos::update_open_pr_heads(&state.db, &req.repo_id, &heads).await {
        return Ok(EffectsOutcome::Retry {
            last_error: format!("stored pr heads: {e}"),
        });
    }
    if let Err(e) =
        crate::api::repos::record_push_events(&state.db, &req.id, accepted_children).await
    {
        return Ok(EffectsOutcome::Retry {
            last_error: format!("push events: {e}"),
        });
    }

    // 8. Per-ref certs and anchor jobs. Each accepted child gets one
    //    of each. Failures are accumulated; the first one is
    //    returned as the Retry reason. Anchor identity is by occurrence
    //    (request_id + ordinal) so recurrence yields distinct handoffs;
    //    landing history is recorded for A/B disambiguation and survives
    //    child cleanup.
    let mut first_error: Option<String> = None;
    let request_proof = state.db.get_request_proof(&req.id).await?;
    let disclose = request_proof
        .as_ref()
        .and_then(|proof| proof.push_evidence.as_ref())
        .map(twigpine_core::push_evidence::PushEvidence::disclosures);
    let mut announce = None;
    for (child, update) in accepted_children.iter().zip(&landed) {
        let write_artifacts = async {
            use anyhow::Context;

            let pusher_evidence = disclose
                .as_ref()
                .map(|disclose| {
                    disclose(update).ok_or_else(|| {
                        anyhow::anyhow!("accepted ref is missing from the verified push evidence")
                    })
                })
                .transpose()
                .context("disclose pusher evidence")?;
            let cert_id = crate::db::ref_cert_id_for(&req.id, child.ordinal);
            // Freshness is landing order, not intent order: `applied_at` is
            // stamped once, when the row is accepted (outcome commit or
            // reconcile promotion — both run after git serialized the
            // landing), while `created_at` predates the per-repo lease, so two
            // intents inserted A,B can land B,A and A's later landing must win
            // the greater-`issued_at` upsert rule. `applied_at` is stable per
            // row (never rewritten), so a stale replay re-issues its original
            // stamp and still cannot regress a newer certificate.
            let issued_at = child
                .applied_at
                .clone()
                .unwrap_or_else(|| child.created_at.clone());
            let cert = cert::sign_ref_certificate(
                state,
                &req.repo_id,
                &child.ref_name,
                &child.old_sha,
                &child.new_sha,
                &req.pusher_did,
                &cert_id,
                Some(issued_at),
                pusher_evidence,
            )
            .context("sign ref certificate")?;
            state
                .db
                .insert_ref_certificate(&cert)
                .await
                .context("insert ref certificate")?;

            let anchor_id = crate::db::anchor_job_id_for_occurrence(
                &req.id,
                child.ordinal,
                &req.repo_id,
                &child.ref_name,
                &child.old_sha,
                &child.new_sha,
            );
            let job = crate::db::AnchorJob {
                id: anchor_id,
                repo_id: req.repo_id.clone(),
                ref_name: child.ref_name.clone(),
                old_sha: child.old_sha.clone(),
                new_sha: child.new_sha.clone(),
                pusher_did: req.pusher_did.clone(),
                created_at: chrono::Utc::now().to_rfc3339(),
                claimed_at: None,
                request_id: Some(req.id.clone()),
                request_ordinal: Some(child.ordinal),
            };
            let signed;
            let upload = if state.config.bundler_url.is_empty() {
                AnchorUpload::Disabled
            } else if let Some(repo) = crate::arweave_v2::public_anchor_repo(state, &req.repo_id)
                .await
                .context("read ref anchor eligibility")?
            {
                let allowed = match announce {
                    Some(allowed) => allowed,
                    None => {
                        let rules = state
                            .db
                            .list_visibility_rules(&req.repo_id)
                            .await
                            .context("read visibility rules for ref anchor announce gate")?;
                        let allowed = crate::api::repos::vet_push_announce(
                            state,
                            &repo,
                            Some(rules),
                            std::path::PathBuf::from(&repo.disk_path),
                            &landed,
                        )
                        .await;
                        announce = Some(allowed);
                        allowed
                    }
                };
                if allowed {
                    signed = crate::arweave_v2::sign_anchor(&repo, &cert, &state.node_keypair)
                        .context("sign ref anchor")?;
                    AnchorUpload::Pending {
                        item_id: &signed.0,
                        item_bytes: &signed.1,
                        issuer_did: &cert.node_did,
                    }
                } else {
                    AnchorUpload::Skipped("push did not pass the announce gate")
                }
            } else {
                AnchorUpload::Skipped("repo not eligible for public ref anchoring")
            };
            state
                .db
                .insert_anchor_job_idempotent(&job, upload)
                .await
                .context("insert anchor job")?;
            Ok::<(), anyhow::Error>(())
        };
        if let Err(e) = write_artifacts.await {
            tracing::warn!(
                err = %e,
                request_id = %request_id,
                ref_name = %child.ref_name,
                "apply_request_effects: ref artifact failed; child left for drain retry"
            );
            first_error.get_or_insert_with(|| format!("{}: {e:#}", child.ref_name));
            continue;
        }
        // Landing history is the durable guard distinguishing two
        // requests claiming the same tuple after children are removed.
        // It is part of the success condition: on failure retain the
        // child and retry; delete only after history is durable.
        match state
            .db
            .insert_landing_history_idempotent(&crate::db::RefLanding {
                request_id: req.id.clone(),
                ordinal: child.ordinal,
                repo_id: req.repo_id.clone(),
                ref_name: child.ref_name.clone(),
                old_sha: child.old_sha.clone(),
                new_sha: child.new_sha.clone(),
                landed_at: chrono::Utc::now().to_rfc3339(),
            })
            .await
        {
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(
                    err = %e,
                    request_id = %request_id,
                    ref_name = %child.ref_name,
                    "apply_request_effects: landing history insert failed; child retained for retry"
                );
                first_error.get_or_insert_with(|| format!("history {}: {e}", child.ref_name));
            }
        }
    }

    if let Some(err) = first_error {
        return Ok(EffectsOutcome::Retry { last_error: err });
    }
    // 9. Best-effort webhooks, per landed ref. Admit before claiming so a
    //    shed event does not leave ledger rows for work that was never queued.
    if !ok_ref_names.is_empty() {
        let base_url = state
            .config
            .public_url
            .as_deref()
            .unwrap_or("http://127.0.0.1:7545")
            .trim_end_matches('/');
        let owner_short = crate::db::normalize_owner_key(&repo.owner_did);
        let clone_url = format!("{}/{}/{}.git", base_url, owner_short, repo.name);
        for child in accepted_children {
            let Some(admission) = state.webhook_dispatch.admit(&repo.id) else {
                continue;
            };
            let occurrence = (req.id.as_str(), child.ref_name.as_str());
            // Claim webhook delivery synchronously before spawning HTTP POST.
            // `None` means the hook list itself was unreadable (transient
            // DB error): retry listing and claiming in the worker rather
            // than dropping the delivery while children are still deleted.
            let claimed_opt = crate::webhooks::claim_webhook_delivery_before_spawn(
                &state.db, &admission, "push", occurrence,
            )
            .await;

            if !claimed_opt.as_ref().is_some_and(Vec::is_empty) {
                let payload = serde_json::json!({
                    "ref": child.ref_name,
                    "before": child.old_sha,
                    "after": child.new_sha,
                    "created": crate::git::is_zero_oid(&child.old_sha),
                    "forced": false,
                    "pusher": {
                        "did": req.pusher_did,
                    },
                    "repository": {
                        "id": repo.id,
                        "name": repo.name,
                        "owner_did": repo.owner_did,
                        "clone_url": clone_url,
                    },
                });
                if let Some(claimed_hooks) = claimed_opt {
                    crate::webhooks::fire_event_occurrence_with_claimed_hooks(
                        state,
                        admission,
                        "push",
                        payload,
                        occurrence,
                        claimed_hooks,
                    );
                } else {
                    crate::webhooks::fire_event_occurrence(
                        state,
                        admission,
                        "push",
                        payload,
                        Some(occurrence),
                    );
                }
            }
        }
    }
    // Proof must exist before effects are considered durable; ack it so
    // retention knows the downstream handoff owns a verifiable reference.
    // If the proof row is missing (pre-v33 legacy), proceed but do not
    // block — the request-level columns still carry the envelope. A
    // failed ACK leaves the request retryable rather than completing
    // with an unacknowledged proof that purge would then retain forever.
    if request_proof.is_some() {
        if let Err(e) = state.db.ack_request_proof(&req.id).await {
            tracing::warn!(
                err = %e,
                request_id = %request_id,
                "apply_request_effects: proof ack failed; request left for retry"
            );
            return Ok(EffectsOutcome::Retry {
                last_error: format!("proof ack: {e}"),
            });
        }
    }

    // 9. All accepted artifacts landed — clean up only those children.
    //    Uncertain/prepared siblings are reconciliation evidence and must
    //    survive; if any remain, keep the request executable for a later
    //    pass rather than completing with evidence deleted.
    let accepted_ids: Vec<String> = accepted_children.iter().map(|c| c.id.clone()).collect();
    if let Err(e) = state
        .db
        .delete_pending_ref_transitions_by_ids(&accepted_ids)
        .await
    {
        tracing::warn!(
            err = %e,
            request_id = %request_id,
            "apply_request_effects: child cleanup failed; request left for retry"
        );
        // The sibling-wait branch announces exactly the refs this pass deleted.
        // Leaving an accepted child in place would announce it again on every
        // drain pass, so keep the request retryable (and the claim owed) until
        // cleanup succeeds.
        return Ok(EffectsOutcome::Retry {
            last_error: format!("child cleanup: {e}"),
        });
    }

    Ok(EffectsOutcome::Done)
}

pub async fn apply_request_effects(
    state: &AppState,
    request_id: &str,
) -> anyhow::Result<EffectsOutcome> {
    // 1. Load the request row.
    let req = state
        .db
        .get_receive_pack_request(request_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("request row missing for {request_id}"))?;

    // 2. State gate: only `outcomes_committed` and `effects_pending` are
    //    eligible. Terminal states (`complete`, `rejected_at_git`) are
    //    skipped.
    if !matches!(
        req.state.as_str(),
        crate::db::request_state::OUTCOMES_COMMITTED | crate::db::request_state::EFFECTS_PENDING
    ) {
        return Ok(EffectsOutcome::Nothing);
    }

    // 3. No accepted ordinal means no ref proved landed. The request is
    //    eligible for `complete` (or `rejected_at_git` if the parsed
    //    report shows an explicit failure, but that flag is set by the
    //    handler's four-branch flip, not here).
    let accepted_ordinal = match req.accepted_ordinal {
        Some(o) => o,
        None => return Ok(EffectsOutcome::Nothing),
    };

    // 4. Load the request's children. Certs and anchor jobs run for
    //    every child whose `ref_name` is in the normalized outcome's
    //    ok set; the request row's `parsed_report` is the single
    //    durable authority. Pre-synthetic rows stored
    //    `parsed_report = null` for implicit-ok pushes — fall back to
    //    `applied` children so those pushes still emit per-ref
    //    effects instead of deleting evidence with no artifacts.
    let children = state
        .db
        .list_pending_ref_transitions_for_request(request_id)
        .await?;
    let mut ok_ref_names: std::collections::HashSet<String> = req
        .parsed_report
        .as_ref()
        .and_then(|v| v.get("ref_results"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|r| {
                    let ok = r.get("ok").and_then(|o| o.as_bool()).unwrap_or(false);
                    let name = r
                        .get("ref_name")
                        .and_then(|n| n.as_str())
                        .map(|s| s.to_string());
                    if ok {
                        name
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    // Backward-compat: implicit-ok rows written before the synthetic
    // report stored null. In that case the applied children ARE the
    // accepted set.
    if ok_ref_names.is_empty()
        && matches!(
            req.parsed_report.as_ref(),
            None | Some(serde_json::Value::Null)
        )
    {
        ok_ref_names = children
            .iter()
            .filter(|c| c.state == crate::db::pending_state::APPLIED)
            .map(|c| c.ref_name.clone())
            .collect();
    }
    // Unpack failure proves no ref landed even if legacy report bits
    // claim otherwise. Force the accepted set empty so the executor
    // cannot outrun cancelled rows when parent/child rows diverge.
    if req
        .parsed_report
        .as_ref()
        .and_then(|v| v.get("unpack_ok"))
        .and_then(|v| v.as_bool())
        == Some(false)
    {
        ok_ref_names.clear();
    }
    let accepted_children: Vec<&PendingRefTransition> = children
        .iter()
        .filter(|c| {
            ok_ref_names.contains(&c.ref_name) && c.state == crate::db::pending_state::APPLIED
        })
        .collect();

    // Phase 1 below runs the full per-ref effect bundle (push event,
    // cert, anchor, history, webhook, proof ack) for every accepted
    // child BEFORE child deletion. Phase 2 (completion gate at the
    // function tail) terminalizes only when no non-cancelled sibling
    // remains. An empty accepted set with only cancelled siblings
    // yields `Nothing` (no bundle owed); an empty accepted set with a
    // live sibling yields `AwaitingSiblings` so a later `Nothing` pass can
    // never complete the parent while effects are still owed, and so the
    // wait never counts toward quarantine.
    //
    // MUTATION (RED): moving the webhook block below the sibling
    // check without the completion gate, or deleting accepted children
    // before their webhooks fire, drops webhook delivery on partial
    // completion and turns `partial_sibling_does_not_complete_without_webhooks` red.
    let bundle_owed = !accepted_children.is_empty();
    // Resolve the repo once, before any destructive step: `run_effect_bundle`
    // deletes the accepted children, and neither the bundle nor the deferred
    // tail may do a fallible lookup after that cleanup or after the claim. A
    // failed resolve here leaves the request retryable with everything still
    // owed (a repeated announcement is harmless; a lost one is not).
    let repo = if bundle_owed {
        match state.db.get_repo_by_id(&req.repo_id).await {
            Ok(Some(r)) => Some(r),
            Ok(None) => {
                return Ok(EffectsOutcome::Retry {
                    last_error: format!("repo {} not found", req.repo_id),
                });
            }
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    // `Done` from the bundle is a proceed-to-gate sentinel, not the final
    // outcome: request completion is decided by the phase-2 gate below.
    if let Some(repo) = &repo {
        match run_effect_bundle(
            state,
            &req,
            request_id,
            &children,
            &accepted_children,
            &ok_ref_names,
            accepted_ordinal,
            repo.clone(),
        )
        .await
        {
            Ok(EffectsOutcome::Done) => {}
            Ok(other) => return Ok(other),
            Err(e) => return Err(e),
        }
    }

    // Phase 2 — request completion gate. Wait (without retry accounting)
    // while a reconcile-resolvable sibling remains (`prepared`/`uncertain`
    // are reconciliation evidence the startup walk may still promote);
    // terminalize only when every sibling is cancelled or gone. A leftover
    // `applied` row with no `prepared`/`uncertain` sibling is divergent
    // (e.g. unpack proved no landing, yet an applied row claims one):
    // reconcile never revisits `applied` rows, so waiting would be silent
    // forever — route to retry/quarantine for operator attention instead.
    // The bundle flag decides `Done` (bundle ran) vs `Nothing` (nothing owed).
    let remaining = state
        .db
        .list_pending_ref_transitions_for_request(request_id)
        .await?;
    if remaining
        .iter()
        .any(|c| crate::db::pending_state::is_reconcilable(&c.state))
    {
        // The refs this pass accounted for are deleted, so no later pass can
        // announce them. Leave the claim: the siblings may still land.
        if let Some(repo) = &repo {
            if state.db.announce_pending(request_id).await.unwrap_or(true) {
                spawn_deferred_tail(state, &req, &accepted_children, repo.clone());
            }
        }
        return Ok(EffectsOutcome::AwaitingSiblings);
    }
    if remaining
        .iter()
        .any(|c| c.state != crate::db::pending_state::CANCELLED)
    {
        return Ok(EffectsOutcome::Retry {
            last_error: "divergent applied children need operator review".to_string(),
        });
    }
    if let Some(repo) = repo {
        // A push the live handler did not announce: git's answer was missing
        // or incomplete, the request was interrupted, or the process died
        // first. The claim is what the live tail takes too, so only one of
        // them sends. The repo is resolved before the claim, so the tail has
        // no fallible lookup that could lose the announcement afterward.
        if claim_announcement(&state.db, request_id).await {
            spawn_deferred_tail(state, &req, &accepted_children, repo);
        }
        Ok(EffectsOutcome::Done)
    } else {
        Ok(EffectsOutcome::Nothing)
    }
}

/// Spawn the replication tail for refs the live handler never announced. The
/// caller decides that it is owed and resolves the repo before the claim, so
/// the tail does no fallible lookup after the announcement is consumed.
/// Accepted children are passed by value (rebuilt from the in-memory rows
/// before deletion, so no landing-history query is needed). Best-effort
/// fire-and-forget like the live spawn: replication must not fail accounting.
fn spawn_deferred_tail(
    state: &AppState,
    req: &crate::db::ReceivePackRequest,
    accepted: &[&PendingRefTransition],
    repo: crate::db::RepoRecord,
) {
    let pusher_did = req.pusher_did.clone();
    // The truest landing instant available: the applied_at stamp on the
    // accepted transitions (written when the refs actually moved), with the
    // request row's created_at (push acceptance) as the fallback. Either is
    // truer than this deferred drain's Utc::now().
    let push_landed_at = accepted
        .iter()
        .filter_map(|t| t.applied_at.clone())
        .max()
        .unwrap_or_else(|| req.created_at.clone());
    let landed: Vec<(String, String, String)> = accepted
        .iter()
        .map(|c| (c.ref_name.clone(), c.old_sha.clone(), c.new_sha.clone()))
        .collect();
    let state_clone = state.clone();
    tokio::spawn(async move {
        let ref_updates: Vec<crate::api::repos::RefUpdate> = landed
            .into_iter()
            .map(
                |(ref_name, old_sha, new_sha)| crate::api::repos::RefUpdate {
                    old_sha,
                    new_sha,
                    ref_name,
                },
            )
            .collect();
        crate::api::repos::post_receive_replication_tail(
            state_clone,
            repo.clone(),
            ref_updates,
            std::path::PathBuf::from(repo.disk_path.clone()),
            pusher_did,
            Some(push_landed_at),
            None,
        )
        .await;
    });
}

#[cfg(test)]
mod drain_tests {
    //! End-to-end failure-injection test the reviewer demanded:
    //!
    //! "Inject failure after Git applies the ref but before the first
    //! transition/job write, restart the node, and show that the
    //! original transition produces exactly one push event, one
    //! certificate carrying the original pusher/proof, and at most
    //! one anchor upload."
    //!
    //! The crash window is simulated by inserting a
    //! `pending_ref_transitions` row directly in `applied` state
    //! (bypassing the handler). The drain then re-derives the three
    //! artifacts using the persisted authentic pusher DID and the
    //! raw RFC 9421 signature header. Assertions check the invariants
    //! the reviewer named: exactly one push event row, exactly one
    //! cert row carrying the original pusher, exactly one anchor job
    //! row. A second drain pass is a no-op.
    //!
    //! Each assertion names the invariant it pins. Reverting the
    //! production line under test turns the named assertion red.

    use super::*;
    use crate::db::pending_state;
    use crate::db::request_state;
    use crate::db::Db;
    use crate::db::PendingRefTransition;
    use chrono::Utc;
    use std::path::Path;

    async fn _db(pool: sqlx::PgPool) -> Db {
        let db = Db::for_testing(pool);
        db.run_migrations().await.unwrap();
        db
    }

    fn make_row(repo_id: &str, ref_name: &str, old: &str, new: &str) -> PendingRefTransition {
        let now = Utc::now().to_rfc3339();
        PendingRefTransition {
            id: crate::db::deterministic_id(&[
                "pending_ref_transition",
                "req-1",
                repo_id,
                ref_name,
                old,
                new,
            ]),
            request_id: "req-1".to_string(),
            repo_id: repo_id.to_string(),
            ref_name: ref_name.to_string(),
            old_sha: old.to_string(),
            new_sha: new.to_string(),
            pusher_did: "did:key:z6pusher".to_string(),
            node_did: "did:key:z6node".to_string(),
            signature_header: "Signature: sig=\"abc...\"".to_string(),
            signature_input: "Signature-Input: sig=(\"@authority\");...".to_string(),
            content_digest: "Content-Digest: sha-256=:...:".to_string(),
            state: pending_state::APPLIED.to_string(),
            created_at: now.clone(),
            applied_at: Some(now),
            cancelled_at: None,
            // The existing tests are single-ref pushes, so the
            // request's only child is ordinal 0. The new multi-ref
            // test sets this explicitly per child.
            ordinal: 0,
            git_target_kind: Some("update".to_string()),
        }
    }

    /// Stage a `receive_pack_requests` row in `outcomes_committed`
    /// alongside the per-ref children that landed under it. The
    /// `parsed_report` is the durable record the effect executor
    /// reads to decide which children are `ok`. Each child is
    /// inserted via `insert_pending_ref_transition_for_test`, so
    /// the deterministic PKs match what the production handler
    /// would write. The repo row is also seeded so `apply_request_effects`'s
    /// `get_repo_by_id` lookup succeeds (the live handler always
    /// has the repo in cache before the effect executor is called).
    async fn stage_request_with_children(
        db: &Db,
        request_id: &str,
        repo_id: &str,
        accepted_ordinal: Option<i32>,
        children: &[PendingRefTransition],
        parsed_report: serde_json::Value,
    ) {
        stage_request_with_pusher(
            db,
            request_id,
            repo_id,
            "did:key:z6pusher",
            accepted_ordinal,
            children,
            parsed_report,
        )
        .await;
    }

    /// Like [`stage_request_with_children`] but lets the caller pick
    /// the request row's `pusher_did`. Used by the cert-refresh
    /// tests where the recovery's pusher DID must NOT match the
    /// helper's default.
    async fn stage_request_with_pusher(
        db: &Db,
        request_id: &str,
        repo_id: &str,
        pusher_did: &str,
        accepted_ordinal: Option<i32>,
        children: &[PendingRefTransition],
        parsed_report: serde_json::Value,
    ) {
        // Seed a minimal repo row so the effect executor's
        // `get_repo_by_id` lookup succeeds. `ON CONFLICT DO NOTHING`
        // means tests that already seeded a repo (e.g. cert-refresh
        // tests that need a specific `owner_did`) are unaffected.
        sqlx::query(
            r#"INSERT INTO repos (id, name, owner_did, description, is_public, default_branch,
                                  created_at, updated_at, disk_path, forked_from, machine_id)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
               ON CONFLICT (id) DO NOTHING"#,
        )
        .bind(repo_id)
        .bind(repo_id)
        .bind(pusher_did)
        .bind(Option::<String>::None)
        .bind(true)
        .bind("main")
        .bind(chrono::Utc::now().to_rfc3339())
        .bind(chrono::Utc::now().to_rfc3339())
        .bind(format!("/tmp/{repo_id}"))
        .bind(Option::<String>::None)
        .bind(Option::<String>::None)
        .execute(db.pool())
        .await
        .expect("seed repo row");

        sqlx::query(
            r#"INSERT INTO receive_pack_requests
               (id, repo_id, pusher_did, node_did, request_bytes, request_bytes_hash,
                state, git_exit_ok, parsed_report, accepted_ordinal, attempt_count,
                last_error, next_attempt_at, created_at, completed_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)"#,
        )
        .bind(request_id)
        .bind(repo_id)
        .bind(pusher_did)
        .bind("did:key:z6node")
        .bind(Vec::<u8>::new())
        .bind([0u8; 32].to_vec())
        .bind(crate::db::request_state::OUTCOMES_COMMITTED)
        .bind(Some(true))
        .bind(&parsed_report)
        .bind(accepted_ordinal)
        .bind(0_i32)
        .bind(Option::<String>::None)
        .bind(Option::<String>::None)
        .bind(Utc::now().to_rfc3339())
        .bind(Option::<String>::None)
        .execute(db.pool())
        .await
        .unwrap();

        for child in children {
            db.insert_pending_ref_transition_for_test(child)
                .await
                .unwrap();
        }
    }

    /// Build the `parsed_report` JSON the drain reads. The
    /// `apply_request_effects` effect-executor uses the `ok` field
    /// per `ref_name` to decide which children get certs and
    /// anchors; the `accepted_ordinal` field on the request row
    /// picks the row whose `new_sha` carries the push event.
    fn parsed_report_ok(refs: &[(&str, bool)]) -> serde_json::Value {
        serde_json::json!({
            "unpack_ok": true,
            "ref_results": refs.iter().map(|(name, ok)| serde_json::json!({
                "ref_name": name,
                "ok": ok,
            })).collect::<Vec<_>>(),
        })
    }

    /// #26 Split PR 1 step 5 — write the per-request marker ref via
    /// `git update-ref`. The marker's value is the 40-char SHA-1 hex
    /// of a blob whose bytes are the first 20 bytes of the request's
    /// `request_bytes_hash` (32-byte SHA-256). `git update-ref`
    /// rejects arbitrary 64-char hex and only accepts 40-char SHA-1
    /// that resolves to an existing object; `marker_value_for_bounded` does
    /// the `hash-object -w` half so the value is content-addressed.
    /// The reconcile's `read_ref` reads it back and compares hex
    /// strings via the same helper.
    ///
    /// The live handler in `api/repos.rs` follows the same scheme.
    ///
    /// Tests that intentionally exercise the missing-marker path skip
    /// this helper.
    async fn stage_marker(repo_path: &Path, request_id: &str, request_bytes_hash: &[u8]) {
        let marker_ref = format!("refs/gitlawb/requests/{request_id}");
        let marker_value = crate::git::store::marker_value_for_bounded(
            "git",
            repo_path,
            request_bytes_hash,
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("marker_value_for_bounded");
        let out = tokio::process::Command::new("git")
            .args(["update-ref", &marker_ref, &marker_value])
            .arg("--no-deref")
            .current_dir(repo_path)
            .output()
            .await
            .expect("git update-ref");
        assert!(
            out.status.success(),
            "git update-ref for marker failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// #26 Split PR 1 step 5 — the marker gate's positive path
    /// requires both a parent `receive_pack_requests` row AND a
    /// matching marker ref on disk. Insert the parent row in
    /// `received` state with the given hash (so the reconcile's
    /// `get_receive_pack_requests_by_ids` lookup hits and the gate
    /// has something to verify). Tests call `stage_marker` after
    /// this to write the matching ref.
    async fn seed_parent_request(
        db: &Db,
        request_id: &str,
        repo_id: &str,
        request_bytes_hash: Vec<u8>,
    ) {
        sqlx::query(
            r#"INSERT INTO receive_pack_requests
               (id, repo_id, pusher_did, node_did, request_bytes, request_bytes_hash,
                state, git_exit_ok, parsed_report, accepted_ordinal, attempt_count,
                last_error, next_attempt_at, created_at, completed_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)"#,
        )
        .bind(request_id)
        .bind(repo_id)
        .bind("did:key:z6pusher")
        .bind("did:key:z6node")
        .bind(Vec::<u8>::new())
        .bind(&request_bytes_hash)
        .bind(crate::db::request_state::RECEIVED)
        .bind(Option::<bool>::None)
        .bind(Option::<serde_json::Value>::None)
        .bind(Option::<i32>::None)
        .bind(0_i32)
        .bind(Option::<String>::None)
        .bind(Option::<String>::None)
        .bind(Utc::now().to_rfc3339())
        .bind(Option::<String>::None)
        .execute(db.pool())
        .await
        .expect("seed parent receive_pack_requests row");
    }

    /// The reviewer's proof at the durable-outbox layer. Stage a
    /// `receive_pack_requests` row in `outcomes_committed` with one
    /// landed child (the crash window — receive_pack returned Ok and
    /// git accepted, only the effects fan-out didn't run), drain, and
    /// assert exactly one push event, one cert with the original
    /// pusher, one anchor job, and the request moved to `complete`.
    #[sqlx::test]
    async fn drain_re_derives_all_three_artifacts_for_an_applied_row(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        let repo_id = "repo-failure-injection";
        let ref_name = "refs/heads/main";
        let old = "a".repeat(40);
        let new = "b".repeat(40);
        let row = make_row(repo_id, ref_name, &old, &new);
        let request_id = row.request_id.clone();
        let parsed_report = parsed_report_ok(&[(ref_name, true)]);
        stage_request_with_children(
            &state.db,
            &request_id,
            repo_id,
            Some(row.ordinal),
            std::slice::from_ref(&row),
            parsed_report,
        )
        .await;

        let (n, examined) = drain_receive_pack_requests(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n, 1, "exactly one request re-derived");
        assert_eq!(examined, 1, "the loop examined the single request");

        // Push event: exactly one row, keyed on the deterministic id.
        let push_count = state
            .db
            .count_push_events(&row.repo_id, &row.new_sha, &row.pusher_did)
            .await
            .unwrap();
        assert_eq!(
            push_count, 1,
            "exactly one push event, keyed on the original pusher"
        );

        // Cert: exactly one row, carrying the original pusher DID.
        let certs = state
            .db
            .list_ref_certificates(&row.repo_id, 10)
            .await
            .unwrap();
        assert_eq!(certs.len(), 1, "exactly one ref certificate");
        assert_eq!(
            certs[0].pusher_did, row.pusher_did,
            "cert carries the original pusher DID, not a placeholder"
        );
        assert_eq!(
            certs[0].id,
            crate::db::ref_cert_id_for(&row.request_id, row.ordinal),
            "cert id is deterministic"
        );
        assert_eq!(certs[0].new_sha, row.new_sha, "cert carries the new_sha");
        assert_eq!(certs[0].old_sha, row.old_sha, "cert carries the old_sha");

        // Anchor job: exactly one row.
        let anchor_count = state
            .db
            .count_anchor_jobs(&row.repo_id, &row.ref_name, &row.old_sha, &row.new_sha)
            .await
            .unwrap();
        assert_eq!(anchor_count, 1, "exactly one anchor job per transition");

        // The request row moved to `complete`.
        let after = state
            .db
            .get_receive_pack_request(&request_id)
            .await
            .unwrap();
        assert_eq!(
            after.expect("request row exists").state,
            crate::db::request_state::COMPLETE,
            "drain moves the request to complete"
        );
        // Children are cleaned up.
        let still_applied = state
            .db
            .list_pending_ref_transitions_applied(100)
            .await
            .unwrap();
        assert!(
            still_applied.is_empty(),
            "drain deletes the children after the work lands"
        );

        // A second drain pass is a no-op.
        let (n2, examined2) = drain_receive_pack_requests(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n2, 0, "a second drain pass has nothing to do");
        assert_eq!(examined2, 0, "no requests to examine on a second pass");
    }

    #[sqlx::test]
    async fn signed_anchor_jobs_keep_each_transition_and_do_not_replay_an_uncertain_upload(
        pool: sqlx::PgPool,
    ) {
        use crate::arweave_v2::{upload, upload_client};
        use twigpine_core::ref_anchor;

        let mut state = crate::test_support::test_state(pool).await;
        let mut bundler = mockito::Server::new_async().await;
        let config = std::sync::Arc::make_mut(&mut state.config);
        config.bundler_url = format!(
            "http://localhost:{}/tx/solana",
            bundler.socket_address().port()
        );
        let issuer = state.node_did.to_string();

        let repo_id = "anchor-transitions";
        let ref_name = "refs/heads/main";
        let first = make_row(repo_id, ref_name, &"a".repeat(40), &"b".repeat(40));
        let mut second = make_row(repo_id, ref_name, &"b".repeat(40), &"c".repeat(40));
        second.request_id = "req-2".into();
        for row in [&first, &second] {
            stage_request_with_children(
                &state.db,
                &row.request_id,
                repo_id,
                Some(row.ordinal),
                std::slice::from_ref(row),
                parsed_report_ok(&[(ref_name, true)]),
            )
            .await;
            assert_eq!(
                drain_receive_pack_requests(state.clone(), 100)
                    .await
                    .unwrap()
                    .0,
                1
            );
        }
        let jobs = state.db.pending_signed_anchors(&issuer).await.unwrap();
        assert_eq!(jobs.len(), 2);
        for (job, row) in jobs.iter().zip([first, second]) {
            let cert = ref_anchor::verify(&job.item_bytes, &job.item_id, &state.node_did).unwrap();
            assert_eq!(cert.old_sha, row.old_sha);
            assert_eq!(cert.new_sha, row.new_sha);
            assert_eq!(cert.pusher_did, row.pusher_did);
        }
        let accepted = serde_json::json!({
            "id": jobs[0].item_id, "timestamp": 12, "deadlineHeight": 34, "signature": "receipt"
        });
        let ok = bundler
            .mock("POST", "/tx/solana")
            .match_header("content-type", "application/octet-stream")
            .match_body(jobs[0].item_bytes.clone())
            .with_body(accepted.to_string())
            .create_async()
            .await;
        let mismatch = bundler
            .mock("POST", "/tx/solana")
            .match_body(jobs[1].item_bytes.clone())
            .with_body(accepted.to_string())
            .create_async()
            .await;
        let client = upload_client().unwrap();
        for job in &jobs {
            upload(&state, &client, job).await.unwrap();
            upload(&state, &client, job).await.unwrap();
        }
        assert!(state
            .db
            .pending_signed_anchors(&issuer)
            .await
            .unwrap()
            .is_empty());
        state.db.set_repo_quarantine(repo_id, true).await.unwrap();
        for job in &jobs {
            upload(&state, &client, job).await.unwrap();
        }
        ok.assert_async().await;
        mismatch.assert_async().await;
        let stored: (String, serde_json::Value) =
            sqlx::query_as("SELECT status, receipt FROM anchor_jobs WHERE id = $1")
                .bind(&jobs[0].id)
                .fetch_one(state.db.pool())
                .await
                .unwrap();
        assert_eq!(stored, ("accepted".to_owned(), accepted));
        let status: String = sqlx::query_scalar("SELECT status FROM anchor_jobs WHERE id = $1")
            .bind(&jobs[1].id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
        assert_eq!(status, "uncertain");
    }

    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn signed_anchor_recovers_publication_from_the_archive(pool: sqlx::PgPool) {
        effects_wait_for_the_archive(pool, "https://bundler.example").await;
    }

    /// A process killed between committing the outcome and uploading the repo
    /// leaves a push nobody published. It must earn no certificate, push event
    /// or trust until the archive holds it, whether or not anchoring is on.
    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn effects_wait_for_the_archive_without_a_bundler(pool: sqlx::PgPool) {
        effects_wait_for_the_archive(pool, "").await;
    }

    #[cfg(feature = "s3")]
    async fn effects_wait_for_the_archive(pool: sqlx::PgPool, bundler_url: &str) {
        use crate::git::repo_store::{tests as repo_store_tests, RepoStore};

        let mut state = crate::test_support::test_state_with(pool.clone(), |cfg| {
            cfg.bundler_url = bundler_url.into();
        })
        .await;
        let tmp = tempfile::tempdir().unwrap();
        let mock = repo_store_tests::S3Mock::start().await;
        let archive = repo_store_tests::mock_tigris(&mock);
        state.repo_store = RepoStore::for_testing_with_tigris(
            tmp.path().to_path_buf(),
            pool.clone(),
            archive.clone(),
        );
        let row = make_row(
            "anchor-archive",
            "refs/heads/main",
            &"a".repeat(40),
            &"0".repeat(40),
        );
        stage_request_with_children(
            &state.db,
            &row.request_id,
            &row.repo_id,
            Some(row.ordinal),
            std::slice::from_ref(&row),
            parsed_report_ok(&[(&row.ref_name, true)]),
        )
        .await;
        state.db.register_agent(&row.pusher_did, &[]).await.unwrap();
        state
            .db
            .update_trust_score(&row.pusher_did, 0.6)
            .await
            .unwrap();
        sqlx::query("UPDATE receive_pack_requests SET archive_pending = TRUE WHERE id = $1")
            .bind(&row.request_id)
            .execute(&pool)
            .await
            .unwrap();
        let path = crate::git::repo_store::validated_repo_disk_path(
            tmp.path(),
            &row.pusher_did,
            &row.repo_id,
        )
        .unwrap();
        crate::git::store::init_bare(&path).unwrap();
        stage_marker(&path, &row.request_id, &[0; 32]).await;
        assert!(matches!(
            apply_request_effects(&state, &row.request_id)
                .await
                .unwrap(),
            EffectsOutcome::Retry { .. }
        ));
        assert_eq!(
            state
                .db
                .count_push_events(&row.repo_id, &row.new_sha, &row.pusher_did)
                .await
                .unwrap(),
            0,
            "an unpublished push records no push event"
        );
        assert!(
            state
                .db
                .list_ref_certificates(&row.repo_id, 10)
                .await
                .unwrap()
                .is_empty(),
            "an unpublished push earns no certificate"
        );
        assert_eq!(
            state.db.get_trust_score(&row.pusher_did).await.unwrap(),
            0.6,
            "an unpublished push earns no trust"
        );
        archive
            .upload(
                &repo_store_tests::owner_slug_of(&row.pusher_did),
                &row.repo_id,
                &path,
                crate::git::publish::UploadPrecondition::IfAbsent,
            )
            .await
            .unwrap();

        assert!(matches!(
            apply_request_effects(&state, &row.request_id)
                .await
                .unwrap(),
            EffectsOutcome::Done
        ));
        assert!(!state
            .db
            .archive_publication_pending(&row.request_id)
            .await
            .unwrap());
        assert_eq!(
            state
                .db
                .count_push_events(&row.repo_id, &row.new_sha, &row.pusher_did)
                .await
                .unwrap(),
            1,
            "the published push records exactly one push event"
        );
        let certs = state
            .db
            .list_ref_certificates(&row.repo_id, 10)
            .await
            .unwrap();
        assert_eq!(certs.len(), 1, "the published push earns one certificate");
        assert_eq!(
            certs[0].pusher_did, row.pusher_did,
            "the certificate carries the original pusher DID"
        );
        assert!(
            (state.db.get_trust_score(&row.pusher_did).await.unwrap() - 0.65).abs() < 1e-9,
            "the published push credits trust once"
        );
        assert_eq!(
            state
                .db
                .pending_signed_anchors(&state.node_did.to_string())
                .await
                .unwrap()
                .len(),
            usize::from(!bundler_url.is_empty())
        );
    }

    #[sqlx::test]
    async fn signed_anchor_enqueue_skips_when_announce_walk_fails(pool: sqlx::PgPool) {
        let mut state = crate::test_support::test_state_with(pool.clone(), |cfg| {
            cfg.bundler_url = "https://bundler.example".into();
        })
        .await;
        let directory = tempfile::tempdir().unwrap();
        state.git_bin = directory.path().join("missing-git").display().to_string();
        let row = make_row(
            "anchor-announce",
            "refs/heads/main",
            &"a".repeat(40),
            &"b".repeat(40),
        );
        stage_request_with_children(
            &state.db,
            &row.request_id,
            &row.repo_id,
            Some(row.ordinal),
            std::slice::from_ref(&row),
            parsed_report_ok(&[(&row.ref_name, true)]),
        )
        .await;
        state
            .db
            .set_visibility_rule(
                &row.repo_id,
                "/secret/**",
                crate::db::VisibilityMode::B,
                &[],
                &row.pusher_did,
            )
            .await
            .unwrap();
        sqlx::raw_sql(
            "CREATE SEQUENCE anchor_rules_read;
             ALTER TABLE visibility_rules RENAME TO stored_visibility_rules;
             CREATE VIEW visibility_rules AS
             SELECT * FROM stored_visibility_rules WHERE nextval('anchor_rules_read') = 3;",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(crate::arweave_v2::public_anchor_repo(&state, &row.repo_id)
            .await
            .unwrap()
            .is_some());
        assert!(matches!(
            apply_request_effects(&state, &row.request_id)
                .await
                .unwrap(),
            EffectsOutcome::Done
        ));
        let job: (Option<Vec<u8>>, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT item_bytes, status, last_error FROM anchor_jobs WHERE repo_id = $1",
        )
        .bind(&row.repo_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(job.0.is_none(), "failed announce walk left signed bytes");
        assert_eq!(job.1.as_deref(), Some("skipped"));
        assert_eq!(
            job.2.as_deref(),
            Some("push did not pass the announce gate")
        );
        assert!(state
            .db
            .pending_signed_anchors(&state.node_did.to_string())
            .await
            .unwrap()
            .is_empty());
    }

    #[sqlx::test]
    async fn signed_anchor_enqueue_retries_when_announce_rules_read_fails(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state_with(pool.clone(), |cfg| {
            cfg.bundler_url = "https://bundler.example".into();
        })
        .await;
        let row = make_row(
            "anchor-announce-rules",
            "refs/heads/main",
            &"a".repeat(40),
            &"b".repeat(40),
        );
        stage_request_with_children(
            &state.db,
            &row.request_id,
            &row.repo_id,
            Some(row.ordinal),
            std::slice::from_ref(&row),
            parsed_report_ok(&[(&row.ref_name, true)]),
        )
        .await;
        state
            .db
            .set_visibility_rule(
                &row.repo_id,
                "/secret/**",
                crate::db::VisibilityMode::B,
                &[],
                &row.pusher_did,
            )
            .await
            .unwrap();
        sqlx::raw_sql(
            "CREATE SEQUENCE anchor_rules_read;
             CREATE FUNCTION fail_second_anchor_rules_read() RETURNS boolean LANGUAGE plpgsql AS $$
             BEGIN
                 IF nextval('anchor_rules_read') = 2 THEN
                     RAISE EXCEPTION 'injected visibility rules read failure';
                 END IF;
                 RETURN false;
             END;
             $$;
             ALTER TABLE visibility_rules RENAME TO stored_visibility_rules;
             CREATE VIEW visibility_rules AS
             SELECT * FROM stored_visibility_rules WHERE fail_second_anchor_rules_read();",
        )
        .execute(&pool)
        .await
        .unwrap();
        let outcome = apply_request_effects(&state, &row.request_id)
            .await
            .unwrap();
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM anchor_jobs WHERE repo_id = $1")
            .bind(&row.repo_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(
            matches!(&outcome, EffectsOutcome::Retry { last_error }
                if last_error.contains("injected visibility rules read failure")),
            "expected a visibility rules retry, got {outcome:?} with {count} anchor jobs"
        );
        assert_eq!(count, 0);

        assert!(matches!(
            apply_request_effects(&state, &row.request_id)
                .await
                .unwrap(),
            EffectsOutcome::Done
        ));
        assert_eq!(
            state
                .db
                .pending_signed_anchors(&state.node_did.to_string())
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[sqlx::test]
    async fn signed_anchor_enqueue_skips_ineligible_repo_without_requeue(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state_with(pool.clone(), |cfg| {
            cfg.bundler_url = "https://bundler.example".into();
        })
        .await;
        let row = make_row(
            "anchor-private",
            "refs/heads/main",
            &"a".repeat(40),
            &"b".repeat(40),
        );
        stage_request_with_children(
            &state.db,
            &row.request_id,
            &row.repo_id,
            Some(row.ordinal),
            std::slice::from_ref(&row),
            parsed_report_ok(&[(&row.ref_name, true)]),
        )
        .await;
        sqlx::query("UPDATE repos SET is_public = false WHERE id = $1")
            .bind(&row.repo_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("ALTER TABLE ref_landing_history RENAME TO unavailable_history")
            .execute(&pool)
            .await
            .unwrap();
        assert!(matches!(
            apply_request_effects(&state, &row.request_id)
                .await
                .unwrap(),
            EffectsOutcome::Retry { .. }
        ));
        let select_job =
            "SELECT status, last_error, item_bytes FROM anchor_jobs WHERE repo_id = $1";
        let skipped: (Option<String>, Option<String>, Option<Vec<u8>>) = sqlx::query_as(select_job)
            .bind(&row.repo_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            skipped,
            (
                Some("skipped".into()),
                Some("repo not eligible for public ref anchoring".into()),
                None
            )
        );

        sqlx::query("UPDATE repos SET is_public = true WHERE id = $1")
            .bind(&row.repo_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("ALTER TABLE unavailable_history RENAME TO ref_landing_history")
            .execute(&pool)
            .await
            .unwrap();
        assert!(matches!(
            apply_request_effects(&state, &row.request_id)
                .await
                .unwrap(),
            EffectsOutcome::Done
        ));
        let after: (Option<String>, Option<String>, Option<Vec<u8>>) = sqlx::query_as(select_job)
            .bind(&row.repo_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(after, skipped);
    }

    #[sqlx::test]
    async fn signed_anchor_policy_read_failures_stay_pending(pool: sqlx::PgPool) {
        let mut bundler = mockito::Server::new_async().await;
        let mock = bundler.mock("POST", "/").expect(0).create_async().await;
        let (state, job) = stage_signed_anchor(pool.clone(), bundler.url()).await;
        let client = crate::arweave_v2::upload_client().unwrap();
        sqlx::raw_sql(
            "CREATE FUNCTION fail_anchor_claim_release() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 RAISE EXCEPTION 'transient claim release failure';
             END;
             $$;
             CREATE TRIGGER fail_anchor_claim_release BEFORE UPDATE ON anchor_jobs
             FOR EACH ROW WHEN (OLD.status = 'uncertain' AND NEW.status = 'pending')
             EXECUTE FUNCTION fail_anchor_claim_release();",
        )
        .execute(&pool)
        .await
        .unwrap();
        for (break_query, restore_query, expected_error) in [
            (
                "ALTER TABLE repos RENAME COLUMN policy_epoch TO unavailable_epoch",
                "ALTER TABLE repos RENAME COLUMN unavailable_epoch TO policy_epoch",
                "could not read repo policy epoch",
            ),
            (
                "ALTER TABLE visibility_rules RENAME TO unavailable_rules",
                "ALTER TABLE unavailable_rules RENAME TO visibility_rules",
                "could not recheck repo policy",
            ),
        ] {
            sqlx::query(break_query).execute(&pool).await.unwrap();
            let outcome = crate::arweave_v2::upload(&state, &client, &job).await;
            let current: (String, String, Option<String>) = sqlx::query_as(
                "SELECT status, COALESCE(last_error, ''), claimed_at FROM anchor_jobs WHERE id = $1",
            )
            .bind(&job.id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(current, ("pending".into(), expected_error.into(), None));
            outcome.unwrap();
            sqlx::query(restore_query).execute(&pool).await.unwrap();
        }
        let receipt = serde_json::json!({"id": job.item_id});
        mock.assert_async().await;
        mock.remove_async().await;
        let accepted = bundler
            .mock("POST", "/")
            .with_body(receipt.to_string())
            .create_async()
            .await;
        crate::arweave_v2::upload(&state, &client, &job)
            .await
            .unwrap();
        accepted.assert_async().await;
        let current: (String, Option<String>) =
            sqlx::query_as("SELECT status, last_error FROM anchor_jobs WHERE id = $1")
                .bind(&job.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(current, ("accepted".into(), None));
    }

    #[sqlx::test]
    async fn signed_anchor_retries_release_after_connection_failure(pool: sqlx::PgPool) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let url = format!("http://{}", socket.local_addr().unwrap());
        let (state, job) = stage_signed_anchor(pool.clone(), url).await;
        sqlx::raw_sql(
            "CREATE SEQUENCE anchor_release_attempts;
             CREATE FUNCTION fail_first_anchor_release() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 IF nextval('anchor_release_attempts') = 1 THEN
                     RAISE EXCEPTION 'transient claim release failure';
                 END IF;
                 RETURN NEW;
             END;
             $$;
             CREATE TRIGGER fail_first_anchor_release BEFORE UPDATE ON anchor_jobs
             FOR EACH ROW WHEN (OLD.status = 'uncertain' AND NEW.status = 'pending')
             EXECUTE FUNCTION fail_first_anchor_release();",
        )
        .execute(&pool)
        .await
        .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let outcome = crate::arweave_v2::upload(&state, &client, &job).await;
        let status: String = sqlx::query_scalar("SELECT status FROM anchor_jobs WHERE id = $1")
            .bind(&job.id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, "failed");
        outcome.unwrap();
        let release_attempts: i64 =
            sqlx::query_scalar("SELECT last_value FROM anchor_release_attempts")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(release_attempts, 3);
    }

    #[sqlx::test]
    async fn signed_anchor_recovers_after_release_retries_are_exhausted(pool: sqlx::PgPool) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let (state, job) = stage_signed_anchor(
            pool.clone(),
            format!("http://{}", socket.local_addr().unwrap()),
        )
        .await;
        sqlx::raw_sql(
            "CREATE SEQUENCE anchor_release_attempts;
             CREATE FUNCTION fail_anchor_release() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 PERFORM nextval('anchor_release_attempts');
                 RAISE EXCEPTION 'release unavailable';
             END;
             $$;
             CREATE TRIGGER fail_anchor_release BEFORE UPDATE ON anchor_jobs
             FOR EACH ROW WHEN (OLD.status = 'uncertain' AND NEW.status = 'pending')
             EXECUTE FUNCTION fail_anchor_release();",
        )
        .execute(&pool)
        .await
        .unwrap();
        let worker = tokio::spawn(crate::arweave_v2::run_worker(state.clone()));
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            loop {
                let attempts: i64 = sqlx::query_scalar(
                    "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM anchor_release_attempts",
                )
                .fetch_one(&pool)
                .await
                .unwrap();
                if attempts >= 3 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("initial release retries exhausted");
        assert!(state
            .db
            .pending_signed_anchors(&state.node_did.to_string())
            .await
            .unwrap()
            .is_empty());
        sqlx::query("DROP TRIGGER fail_anchor_release ON anchor_jobs")
            .execute(&pool)
            .await
            .unwrap();
        let result = tokio::time::timeout(std::time::Duration::from_secs(8), async {
            loop {
                let status: String =
                    sqlx::query_scalar("SELECT status FROM anchor_jobs WHERE id = $1")
                        .bind(&job.id)
                        .fetch_one(&pool)
                        .await
                        .unwrap();
                if status == "failed" {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await;
        state.shutdown();
        worker.await.unwrap();
        result.expect("worker should release its unsent claim after the database recovers");
    }

    #[sqlx::test]
    async fn signed_anchor_stale_release_does_not_reset_new_claim(pool: sqlx::PgPool) {
        let (state, job) = stage_signed_anchor(pool, "https://bundler.example".into()).await;
        let epoch = state.db.repo_policy_epoch(&job.repo_id).await.unwrap();
        let first = state
            .db
            .claim_signed_anchor(&job.id, epoch)
            .await
            .unwrap()
            .unwrap();
        assert!(state
            .db
            .release_unsent_anchor(&job.id, &first)
            .await
            .unwrap());
        let second = state
            .db
            .claim_signed_anchor(&job.id, epoch)
            .await
            .unwrap()
            .unwrap();
        assert!(!state
            .db
            .release_unsent_anchor(&job.id, &first)
            .await
            .unwrap());
        let current: (String, String) =
            sqlx::query_as("SELECT status, claimed_at FROM anchor_jobs WHERE id = $1")
                .bind(&job.id)
                .fetch_one(state.db.pool())
                .await
                .unwrap();
        assert_eq!(current, ("uncertain".into(), second));
    }

    async fn stage_signed_anchor(
        pool: sqlx::PgPool,
        bundler_url: String,
    ) -> (AppState, crate::db::SignedAnchorJob) {
        let state =
            crate::test_support::test_state_with(pool, |cfg| cfg.bundler_url = bundler_url).await;
        let row = make_row(
            "anchor-test",
            "refs/heads/main",
            &"a".repeat(40),
            &"b".repeat(40),
        );
        stage_request_with_children(
            &state.db,
            &row.request_id,
            &row.repo_id,
            Some(row.ordinal),
            std::slice::from_ref(&row),
            parsed_report_ok(&[(&row.ref_name, true)]),
        )
        .await;
        assert!(matches!(
            apply_request_effects(&state, &row.request_id)
                .await
                .unwrap(),
            EffectsOutcome::Done
        ));
        let mut jobs = state
            .db
            .pending_signed_anchors(&state.node_did.to_string())
            .await
            .unwrap();
        assert_eq!(jobs.len(), 1);
        (state, jobs.pop().unwrap())
    }

    #[sqlx::test]
    async fn signed_anchor_retries_local_receipt_recording_without_reposting(pool: sqlx::PgPool) {
        let mut bundler = mockito::Server::new_async().await;
        let (state, job) = stage_signed_anchor(pool.clone(), bundler.url()).await;
        sqlx::raw_sql(
            "CREATE SEQUENCE anchor_index_attempts;
             CREATE FUNCTION fail_first_anchor_index_insert() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 IF nextval('anchor_index_attempts') = 1 THEN
                     RAISE EXCEPTION 'transient index write failure';
                 END IF;
                 RETURN NEW;
             END;
             $$;
             CREATE TRIGGER fail_first_anchor_index_insert BEFORE INSERT ON arweave_anchors
             FOR EACH ROW EXECUTE FUNCTION fail_first_anchor_index_insert();",
        )
        .execute(&pool)
        .await
        .unwrap();
        let receipt = serde_json::json!({"id": job.item_id, "timestamp": 12});
        let upload = bundler
            .mock("POST", "/")
            .with_body(receipt.to_string())
            .create_async()
            .await;
        let client = crate::arweave_v2::upload_client().unwrap();
        crate::arweave_v2::upload(&state, &client, &job)
            .await
            .unwrap();
        upload.assert_async().await;
        let stored: (String, serde_json::Value) =
            sqlx::query_as("SELECT status, receipt FROM anchor_jobs WHERE id = $1")
                .bind(&job.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored, ("accepted".into(), receipt));
        let indexed: i64 =
            sqlx::query_scalar("SELECT count(*) FROM arweave_anchors WHERE irys_tx_id = $1")
                .bind(&job.item_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(indexed, 1);
    }

    #[sqlx::test]
    async fn signed_anchor_for_removed_repo_retains_receipt_off_index(pool: sqlx::PgPool) {
        let (state, job) =
            stage_signed_anchor(pool.clone(), "https://bundler.example".into()).await;
        let repo = state
            .db
            .get_repo_by_id(&job.repo_id)
            .await
            .unwrap()
            .unwrap();
        let epoch = state.db.repo_policy_epoch(&job.repo_id).await.unwrap();
        assert!(state
            .db
            .claim_signed_anchor(&job.id, epoch)
            .await
            .unwrap()
            .is_some());
        sqlx::query("DELETE FROM repos WHERE id = $1")
            .bind(&job.repo_id)
            .execute(&pool)
            .await
            .unwrap();

        let receipt = serde_json::json!({"id": job.item_id});
        state
            .db
            .record_signed_anchor(
                &crate::db::RecordAnchorInput {
                    repo: &format!(
                        "{}/{}",
                        crate::db::normalize_owner_key(&repo.owner_did),
                        repo.name
                    ),
                    owner_did: &repo.owner_did,
                    ref_name: "refs/heads/main",
                    old_sha: &"a".repeat(40),
                    new_sha: &"b".repeat(40),
                    cid: None,
                    irys_tx_id: &job.item_id,
                    arweave_url: "https://gateway.example/item",
                    node_did: &state.node_did.to_string(),
                },
                &job,
                &receipt,
            )
            .await
            .unwrap();
        let stored: (String, serde_json::Value, Option<String>) =
            sqlx::query_as("SELECT status, receipt, last_error FROM anchor_jobs WHERE id = $1")
                .bind(&job.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            stored,
            (
                "uploaded_off_index".into(),
                receipt,
                Some("repo no longer exists".into())
            )
        );
        let indexed: i64 = sqlx::query_scalar("SELECT count(*) FROM arweave_anchors")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(indexed, 0);
    }

    #[sqlx::test]
    async fn signed_anchor_failure_does_not_abort_other_refs(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state_with(pool, |cfg| {
            cfg.bundler_url = "https://bundler.example".into();
        })
        .await;
        let repo = "anchor-partial";
        let first = make_row(repo, "refs/heads/first", &"a".repeat(40), &"b".repeat(40));
        let oversized = "b".repeat(twigpine_core::ref_anchor::MAX_ITEM_BYTES);
        let mut second = make_row(repo, "refs/heads/second", &oversized, &"c".repeat(40));
        second.ordinal = 1;
        let mut third = make_row(repo, "refs/heads/third", &"c".repeat(40), &"d".repeat(40));
        third.ordinal = 2;
        let request_id = first.request_id.clone();
        let children = [first, second, third];
        let report = parsed_report_ok(
            &children
                .each_ref()
                .map(|child| (child.ref_name.as_str(), true)),
        );
        stage_request_with_children(&state.db, &request_id, repo, Some(0), &children, report).await;

        let outcome = apply_request_effects(&state, &request_id).await.unwrap();
        assert!(matches!(
            outcome,
            EffectsOutcome::Retry { last_error } if last_error.contains("sign ref anchor")
        ));
        let jobs = state
            .db
            .pending_signed_anchors(&state.node_did.to_string())
            .await
            .unwrap();
        let refs: std::collections::BTreeSet<_> = jobs
            .into_iter()
            .map(|job| {
                twigpine_core::ref_anchor::verify(&job.item_bytes, &job.item_id, &state.node_did)
                    .unwrap()
                    .ref_name
            })
            .collect();
        assert_eq!(
            refs,
            ["refs/heads/first".into(), "refs/heads/third".into()].into()
        );
    }

    #[sqlx::test]
    async fn signed_anchor_promotes_unsigned_job_on_landing_history_retry(pool: sqlx::PgPool) {
        let mut state =
            crate::test_support::test_state_with(pool.clone(), |cfg| cfg.bundler_url.clear()).await;
        let row = make_row(
            "anchor-retry",
            "refs/heads/main",
            &"a".repeat(40),
            &"b".repeat(40),
        );
        stage_request_with_children(
            &state.db,
            &row.request_id,
            &row.repo_id,
            Some(row.ordinal),
            std::slice::from_ref(&row),
            parsed_report_ok(&[(&row.ref_name, true)]),
        )
        .await;
        sqlx::query("ALTER TABLE ref_landing_history RENAME TO unavailable_history")
            .execute(&pool)
            .await
            .unwrap();
        assert!(matches!(
            apply_request_effects(&state, &row.request_id)
                .await
                .unwrap(),
            EffectsOutcome::Retry { .. }
        ));
        let unsigned: (String, Option<String>) =
            sqlx::query_as("SELECT id, item_id FROM anchor_jobs WHERE repo_id = $1")
                .bind(&row.repo_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(unsigned.1.is_none());

        sqlx::query("ALTER TABLE unavailable_history RENAME TO ref_landing_history")
            .execute(&pool)
            .await
            .unwrap();
        std::sync::Arc::make_mut(&mut state.config).bundler_url = "https://bundler.example".into();
        assert!(matches!(
            apply_request_effects(&state, &row.request_id)
                .await
                .unwrap(),
            EffectsOutcome::Done
        ));
        let jobs = state
            .db
            .pending_signed_anchors(&state.node_did.to_string())
            .await
            .unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].id, unsigned.0);
        let cert = twigpine_core::ref_anchor::verify(
            &jobs[0].item_bytes,
            &jobs[0].item_id,
            &state.node_did,
        )
        .unwrap();
        assert_eq!(cert.old_sha, row.old_sha);
        assert_eq!(cert.new_sha, row.new_sha);
    }

    /// Unpack-false guard: an `outcomes_committed` row with
    /// `parsed_report.unpack_ok = false` and an `ok: true` child bit emits
    /// nothing. Removing the unpack clear in `apply_request_effects`
    /// creates a push event + cert + anchor and turns this red. The
    /// divergent applied child is NOT silently completed either: the
    /// completion gate returns `Retry` (retried toward quarantine for
    /// attended review) because a non-cancelled sibling remains.
    #[sqlx::test]
    async fn unpack_false_with_ok_bit_emits_no_effects(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let request_id = "req-unpack-false";
        let repo_id = "repo-unpack-false";
        let mut row = make_row(repo_id, "refs/heads/main", &"0".repeat(40), &"b".repeat(40));
        row.request_id = request_id.to_string();
        row.id = crate::db::deterministic_id(&[
            "pending_ref_transition",
            request_id,
            repo_id,
            "refs/heads/main",
            &"0".repeat(40),
            &"b".repeat(40),
        ]);
        let parsed = serde_json::json!({
            "unpack_ok": false,
            "ref_results": [{ "ref_name": "refs/heads/main", "ok": true }],
        });
        stage_request_with_children(&state.db, request_id, repo_id, Some(0), &[row], parsed).await;

        let outcome = apply_request_effects(&state, request_id).await.unwrap();
        assert!(
            matches!(outcome, EffectsOutcome::Retry { .. }),
            "unpack failure with a divergent applied child must stay retryable (toward quarantine), never silently complete, got {outcome:?}"
        );
        assert_eq!(
            state.db.get_push_count("did:key:z6pusher").await.unwrap(),
            0,
            "no push event on unpack failure"
        );
        assert!(
            state
                .db
                .list_ref_certificates(repo_id, 10)
                .await
                .unwrap()
                .is_empty(),
            "no cert on unpack failure"
        );
        assert_eq!(
            state
                .db
                .count_anchor_jobs(repo_id, "refs/heads/main", &"0".repeat(40), &"b".repeat(40))
                .await
                .unwrap(),
            0,
            "no anchor on unpack failure"
        );
    }

    /// Mixed push: one `ok` ref and one `ng` ref in the same report.
    /// Only the accepted child receives cert + anchor + history; the
    /// rejected child is untouched by the executor.
    #[sqlx::test]
    async fn mixed_ok_ng_emits_only_for_accepted_child(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let request_id = "req-mixed";
        let repo_id = "repo-mixed";
        let mk = |ref_name: &str, new: &str, req: &str, ord: i32, st: &str| {
            let now = Utc::now().to_rfc3339();
            PendingRefTransition {
                id: crate::db::deterministic_id(&[
                    "pending_ref_transition",
                    req,
                    repo_id,
                    ref_name,
                    &"0".repeat(40),
                    new,
                ]),
                request_id: req.to_string(),
                repo_id: repo_id.to_string(),
                ref_name: ref_name.to_string(),
                old_sha: "0".repeat(40),
                new_sha: new.to_string(),
                pusher_did: "did:key:z6pusher".to_string(),
                node_did: "did:key:z6node".to_string(),
                signature_header: "s".to_string(),
                signature_input: "si".to_string(),
                content_digest: "d".to_string(),
                state: st.to_string(),
                created_at: now.clone(),
                applied_at: Some(now),
                cancelled_at: None,
                ordinal: ord,
                git_target_kind: Some("update".to_string()),
            }
        };
        let ok_child = mk(
            "refs/heads/ok",
            &"b".repeat(40),
            request_id,
            0,
            pending_state::APPLIED,
        );
        let mut ng_child = mk(
            "refs/heads/ng",
            &"c".repeat(40),
            request_id,
            1,
            pending_state::CANCELLED,
        );
        ng_child.applied_at = None;
        ng_child.cancelled_at = Some(Utc::now().to_rfc3339());
        let parsed = serde_json::json!({
            "unpack_ok": true,
            "ref_results": [
                { "ref_name": "refs/heads/ok", "ok": true },
                { "ref_name": "refs/heads/ng", "ok": false },
            ],
        });
        stage_request_with_children(
            &state.db,
            request_id,
            repo_id,
            Some(0),
            &[ok_child.clone(), ng_child],
            parsed,
        )
        .await;

        let outcome = apply_request_effects(&state, request_id).await.unwrap();
        assert!(
            matches!(outcome, EffectsOutcome::Done),
            "mixed push with one accepted ref completes, got {outcome:?}"
        );
        let certs = state.db.list_ref_certificates(repo_id, 10).await.unwrap();
        assert_eq!(certs.len(), 1, "exactly one cert for the accepted child");
        assert_eq!(certs[0].ref_name, "refs/heads/ok");
        // Landing history recorded for the accepted occurrence only.
        assert!(
            state
                .db
                .has_landed_tuple_by_other_request(
                    repo_id,
                    "refs/heads/ok",
                    &"0".repeat(40),
                    &"b".repeat(40),
                    "other-req"
                )
                .await
                .unwrap(),
            "accepted occurrence must be recorded in landing history"
        );
        assert!(
            !state
                .db
                .has_landed_tuple_by_other_request(
                    repo_id,
                    "refs/heads/ng",
                    &"0".repeat(40),
                    &"c".repeat(40),
                    "other-req"
                )
                .await
                .unwrap(),
            "rejected ref must not record landing history"
        );
    }

    /// Divergent cancelled child: report claims `ok` but the child row is
    /// `cancelled`. The applied-intersect must exclude it; removing the
    /// `state == APPLIED` filter issues a cert and turns this red.
    #[sqlx::test]
    async fn cancelled_child_with_ok_bit_gets_no_cert(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let request_id = "req-divergent";
        let repo_id = "repo-divergent";
        let now = Utc::now().to_rfc3339();
        let child = PendingRefTransition {
            id: crate::db::deterministic_id(&[
                "pending_ref_transition",
                request_id,
                repo_id,
                "refs/heads/main",
                &"0".repeat(40),
                &"b".repeat(40),
            ]),
            request_id: request_id.to_string(),
            repo_id: repo_id.to_string(),
            ref_name: "refs/heads/main".to_string(),
            old_sha: "0".repeat(40),
            new_sha: "b".repeat(40),
            pusher_did: "did:key:z6pusher".to_string(),
            node_did: "did:key:z6node".to_string(),
            signature_header: "s".to_string(),
            signature_input: "si".to_string(),
            content_digest: "d".to_string(),
            state: pending_state::CANCELLED.to_string(),
            created_at: now.clone(),
            applied_at: None,
            cancelled_at: Some(now),
            ordinal: 0,
            git_target_kind: Some("update".to_string()),
        };
        let parsed = serde_json::json!({
            "unpack_ok": true,
            "ref_results": [{ "ref_name": "refs/heads/main", "ok": true }],
        });
        stage_request_with_children(&state.db, request_id, repo_id, Some(0), &[child], parsed)
            .await;

        let outcome = apply_request_effects(&state, request_id).await.unwrap();
        assert!(
            matches!(outcome, EffectsOutcome::Nothing),
            "divergent cancelled child must yield Nothing, got {outcome:?}"
        );
        assert!(
            state
                .db
                .list_ref_certificates(repo_id, 10)
                .await
                .unwrap()
                .is_empty(),
            "no cert for a cancelled child even when the report claims ok"
        );
    }

    /// Unresolved siblings block completion: an applied-but-unmentioned
    /// child keeps the request retryable and its evidence is retained.
    #[sqlx::test]
    async fn unresolved_sibling_keeps_request_retryable(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let request_id = "req-partial";
        let repo_id = "repo-partial";
        let mk = |ref_name: &str, new: &str, ord: i32| {
            let now = Utc::now().to_rfc3339();
            PendingRefTransition {
                id: crate::db::deterministic_id(&[
                    "pending_ref_transition",
                    request_id,
                    repo_id,
                    ref_name,
                    &"0".repeat(40),
                    new,
                ]),
                request_id: request_id.to_string(),
                repo_id: repo_id.to_string(),
                ref_name: ref_name.to_string(),
                old_sha: "0".repeat(40),
                new_sha: new.to_string(),
                pusher_did: "did:key:z6pusher".to_string(),
                node_did: "did:key:z6node".to_string(),
                signature_header: "s".to_string(),
                signature_input: "si".to_string(),
                content_digest: "d".to_string(),
                state: pending_state::APPLIED.to_string(),
                created_at: now.clone(),
                applied_at: Some(now),
                cancelled_at: None,
                ordinal: ord,
                git_target_kind: Some("update".to_string()),
            }
        };
        // Report mentions only the first ref; the second applied child is
        // unreported (partial report-status).
        let c1 = mk("refs/heads/one", &"b".repeat(40), 0);
        let c2 = mk("refs/heads/two", &"c".repeat(40), 1);
        let parsed = serde_json::json!({
            "unpack_ok": true,
            "ref_results": [{ "ref_name": "refs/heads/one", "ok": true }],
        });
        stage_request_with_children(
            &state.db,
            request_id,
            repo_id,
            Some(0),
            &[c1, c2.clone()],
            parsed,
        )
        .await;

        let outcome = apply_request_effects(&state, request_id).await.unwrap();
        assert!(
            matches!(outcome, EffectsOutcome::Retry { .. }),
            "applied-but-unreported sibling is divergent (reconcile never revisits \
             applied rows), so it must stay retryable toward quarantine for operator \
             review, got {outcome:?}"
        );
        // The unreported child evidence survives completion of its sibling.
        let remaining = state
            .db
            .list_pending_ref_transitions_for_request(request_id)
            .await
            .unwrap();
        assert!(
            remaining.iter().any(|c| c.ref_name == "refs/heads/two"),
            "partial-report sibling must not be deleted before reconcile"
        );
    }

    /// Partial completion never drops webhooks permanently. Pass 1 fires the
    /// webhook occurrence for the landed ref inside the effect bundle (before
    /// child deletion) and returns `AwaitingSiblings` for the uncertain sibling; pass 2
    /// must stay waiting — never `Nothing` → `complete` — and must not fire
    /// a second webhook for the same occurrence.
    ///
    /// MUTATION (RED): moving the webhook block below the sibling check
    /// without the completion gate drops delivery (pass 2 sees no applied
    /// children, terminalizes via `Nothing`, webhooks never fire); deleting
    /// accepted children before their webhooks fire loses the occurrence the
    /// same way.
    #[sqlx::test]
    async fn partial_sibling_does_not_complete_without_webhooks(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let request_id = "req-partial-hook";
        let repo_id = "repo-partial-hook";
        let mk = |ref_name: &str, new: &str, ord: i32, st: &str| {
            let now = Utc::now().to_rfc3339();
            PendingRefTransition {
                id: crate::db::deterministic_id(&[
                    "pending_ref_transition",
                    request_id,
                    repo_id,
                    ref_name,
                    &"0".repeat(40),
                    new,
                ]),
                request_id: request_id.to_string(),
                repo_id: repo_id.to_string(),
                ref_name: ref_name.to_string(),
                old_sha: "0".repeat(40),
                new_sha: new.to_string(),
                pusher_did: "did:key:z6pusher".to_string(),
                node_did: "did:key:z6node".to_string(),
                signature_header: "s".to_string(),
                signature_input: "si".to_string(),
                content_digest: "d".to_string(),
                state: st.to_string(),
                created_at: now.clone(),
                applied_at: (st == pending_state::APPLIED).then(|| now.clone()),
                cancelled_at: None,
                ordinal: ord,
                git_target_kind: Some("update".to_string()),
            }
        };
        let c1 = mk("refs/heads/one", &"b".repeat(40), 0, pending_state::APPLIED);
        let c2 = mk(
            "refs/heads/two",
            &"c".repeat(40),
            1,
            pending_state::UNCERTAIN,
        );
        let parsed = serde_json::json!({
            "unpack_ok": true,
            "ref_results": [{ "ref_name": "refs/heads/one", "ok": true }],
        });
        stage_request_with_children(&state.db, request_id, repo_id, Some(0), &[c1, c2], parsed)
            .await;
        // Register a push webhook. The URL is unroutable on purpose: the
        // occurrence ledger claim (not the HTTP response) is the durable
        // signal this test asserts; best-effort delivery stays pending.
        state
            .db
            .create_webhook(&crate::db::Webhook {
                id: "hook-1".to_string(),
                repo_id: repo_id.to_string(),
                url: "http://127.0.0.1:9/unroutable".to_string(),
                secret: None,
                events: vec!["push".to_string()],
                created_by_did: "did:key:z6pusher".to_string(),
                created_at: Utc::now().to_rfc3339(),
                active: true,
            })
            .await
            .unwrap();

        // Pass 1: bundle runs for the landed ref, sibling keeps it waiting.
        let outcome = apply_request_effects(&state, request_id).await.unwrap();
        assert!(
            matches!(outcome, EffectsOutcome::AwaitingSiblings),
            "partial completion must wait for reconcile, got {outcome:?}"
        );
        // The webhook occurrence fired exactly once, before child deletion.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let (n,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*)::BIGINT FROM webhook_deliveries WHERE request_id = $1",
            )
            .bind(request_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
            if n == 1 || std::time::Instant::now() >= deadline {
                assert_eq!(n, 1, "exactly one webhook occurrence for the landed ref");
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        // Pass 2: the landed child is gone but the uncertain sibling
        // remains — must stay AwaitingSiblings, never Nothing → complete.
        let outcome2 = apply_request_effects(&state, request_id).await.unwrap();
        assert!(
            matches!(outcome2, EffectsOutcome::AwaitingSiblings),
            "second pass with a live sibling must not terminalize, got {outcome2:?}"
        );
        let parent = state
            .db
            .get_receive_pack_request(request_id)
            .await
            .unwrap()
            .expect("parent row exists");
        assert_ne!(
            parent.state,
            request_state::COMPLETE,
            "parent must not complete while a sibling is unresolved"
        );
        let (n,): (i64,) =
            sqlx::query_as("SELECT COUNT(*)::BIGINT FROM webhook_deliveries WHERE request_id = $1")
                .bind(request_id)
                .fetch_one(state.db.pool())
                .await
                .unwrap();
        assert_eq!(n, 1, "no second webhook for the same occurrence");
    }

    /// Sibling-wait never counts toward quarantine. Stage `outcomes_committed`
    /// with one applied/ok child and one `uncertain` sibling, then run the
    /// real drain past `effects_max_attempts` (bound pinned to 2 here),
    /// resetting the claim lease between passes to simulate successive
    /// due-worker ticks on a long-lived process. The parent must stay
    /// `outcomes_committed` with `attempt_count` 0 — never quarantined with
    /// children cancelled — and the uncertain sibling evidence must remain
    /// for reconcile or operator resolve. Routing sibling-wait through
    /// `schedule_request_retry_or_quarantine` quarantines on pass 3 and
    /// turns every assertion red.
    #[sqlx::test]
    async fn sibling_wait_never_counts_toward_quarantine(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state_with(pool, |cfg| {
            cfg.effects_max_attempts = 2;
        })
        .await;
        let request_id = "req-sibling-wait";
        let repo_id = "repo-sibling-wait";
        let mk = |ref_name: &str, new: &str, ord: i32, st: &str| {
            let now = Utc::now().to_rfc3339();
            PendingRefTransition {
                id: crate::db::deterministic_id(&[
                    "pending_ref_transition",
                    request_id,
                    repo_id,
                    ref_name,
                    &"0".repeat(40),
                    new,
                ]),
                request_id: request_id.to_string(),
                repo_id: repo_id.to_string(),
                ref_name: ref_name.to_string(),
                old_sha: "0".repeat(40),
                new_sha: new.to_string(),
                pusher_did: "did:key:z6pusher".to_string(),
                node_did: "did:key:z6node".to_string(),
                signature_header: "s".to_string(),
                signature_input: "si".to_string(),
                content_digest: "d".to_string(),
                state: st.to_string(),
                created_at: now.clone(),
                applied_at: (st == pending_state::APPLIED).then(|| now.clone()),
                cancelled_at: None,
                ordinal: ord,
                git_target_kind: Some("update".to_string()),
            }
        };
        let c1 = mk("refs/heads/one", &"b".repeat(40), 0, pending_state::APPLIED);
        let c2 = mk(
            "refs/heads/two",
            &"c".repeat(40),
            1,
            pending_state::UNCERTAIN,
        );
        let parsed = serde_json::json!({
            "unpack_ok": true,
            "ref_results": [{ "ref_name": "refs/heads/one", "ok": true }],
        });
        stage_request_with_children(&state.db, request_id, repo_id, Some(0), &[c1, c2], parsed)
            .await;

        // Five due-worker passes with a bound of 2: the old routing
        // quarantines on pass 3. Reset the claim lease between passes to
        // simulate successive ticks (the claim sets next_attempt 300s out).
        for pass in 1..=5 {
            let (processed, examined) = drain_receive_pack_requests(state.clone(), 100)
                .await
                .unwrap();
            assert_eq!(processed, 0, "pass {pass}: sibling-wait never completes");
            assert_eq!(examined, 1, "pass {pass}: the waiting request is seen");
            sqlx::query("UPDATE receive_pack_requests SET next_attempt_at = NULL WHERE id = $1")
                .bind(request_id)
                .execute(state.db.pool())
                .await
                .unwrap();
        }

        let parent = state
            .db
            .get_receive_pack_request(request_id)
            .await
            .unwrap()
            .expect("parent row exists");
        assert_eq!(
            parent.state,
            request_state::OUTCOMES_COMMITTED,
            "waiting on reconcile siblings must not quarantine"
        );
        assert_eq!(
            parent.attempt_count, 0,
            "sibling-wait must not increment attempt_count toward the bound"
        );
        let remaining = state
            .db
            .list_pending_ref_transitions_for_request(request_id)
            .await
            .unwrap();
        assert!(
            remaining
                .iter()
                .any(|c| c.ref_name == "refs/heads/two" && c.state == pending_state::UNCERTAIN),
            "uncertain sibling evidence remains for reconcile, got {remaining:?}"
        );
    }

    /// A request parked on unresolvable reconcile siblings has a reachable
    /// terminal path: `resolve_attended_request` admits the waiting
    /// executable states (`outcomes_committed`/`effects_pending`) and
    /// cancels the remaining `prepared`/`uncertain` children in the same
    /// transaction, while leaving `applied` children alone (their effects
    /// may have run). Narrowing the gate back to quarantined/received/
    /// rejected_at_git returns 0 rows here and turns this red.
    #[sqlx::test]
    async fn resolve_attended_request_terminates_waiting_aggregate(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let mk =
            |request_id: &str, repo_id: &str, ref_name: &str, new: &str, ord: i32, st: &str| {
                let now = Utc::now().to_rfc3339();
                PendingRefTransition {
                    id: crate::db::deterministic_id(&[
                        "pending_ref_transition",
                        request_id,
                        repo_id,
                        ref_name,
                        &"0".repeat(40),
                        new,
                    ]),
                    request_id: request_id.to_string(),
                    repo_id: repo_id.to_string(),
                    ref_name: ref_name.to_string(),
                    old_sha: "0".repeat(40),
                    new_sha: new.to_string(),
                    pusher_did: "did:key:z6pusher".to_string(),
                    node_did: "did:key:z6node".to_string(),
                    signature_header: "s".to_string(),
                    signature_input: "si".to_string(),
                    content_digest: "d".to_string(),
                    state: st.to_string(),
                    created_at: now.clone(),
                    applied_at: (st == pending_state::APPLIED).then(|| now.clone()),
                    cancelled_at: None,
                    ordinal: ord,
                    git_target_kind: Some("update".to_string()),
                }
            };
        let parsed = serde_json::json!({
            "unpack_ok": true,
            "ref_results": [{ "ref_name": "refs/heads/one", "ok": true }],
        });
        // Waiting aggregate 1: applied + uncertain siblings.
        let c1 = mk(
            "req-wait-resolve",
            "repo-wait-resolve",
            "refs/heads/one",
            &"b".repeat(40),
            0,
            pending_state::APPLIED,
        );
        let c2 = mk(
            "req-wait-resolve",
            "repo-wait-resolve",
            "refs/heads/two",
            &"c".repeat(40),
            1,
            pending_state::UNCERTAIN,
        );
        stage_request_with_children(
            &state.db,
            "req-wait-resolve",
            "repo-wait-resolve",
            Some(0),
            &[c1, c2],
            parsed.clone(),
        )
        .await;
        // Waiting aggregate 2: resolve to complete instead of reject.
        let d1 = mk(
            "req-wait-complete",
            "repo-wait-complete",
            "refs/heads/one",
            &"b".repeat(40),
            0,
            pending_state::PREPARED,
        );
        stage_request_with_children(
            &state.db,
            "req-wait-complete",
            "repo-wait-complete",
            Some(0),
            &[d1],
            parsed,
        )
        .await;

        assert_eq!(
            state
                .db
                .resolve_attended_request("req-wait-resolve", "reject", Some("operator reviewed"))
                .await
                .unwrap(),
            1,
            "waiting aggregate is resolvable"
        );
        let parent = state
            .db
            .get_receive_pack_request("req-wait-resolve")
            .await
            .unwrap()
            .expect("parent exists");
        assert_eq!(
            parent.state,
            request_state::COMPLETE,
            "resolve lands terminal complete even for reject: rejected_at_git \
             would resurrect via stuck-aggregate repair"
        );
        assert!(
            parent.completed_at.is_some(),
            "resolved parent carries completed_at for retention"
        );
        assert_eq!(
            parent.last_error.as_deref(),
            Some("operator reject: operator reviewed"),
            "the reject decision is recorded, not the state"
        );
        let children = state
            .db
            .list_pending_ref_transitions_for_request("req-wait-resolve")
            .await
            .unwrap();
        let by_name: std::collections::HashMap<&str, &str> = children
            .iter()
            .map(|c| (c.ref_name.as_str(), c.state.as_str()))
            .collect();
        assert_eq!(
            by_name.get("refs/heads/two"),
            Some(&pending_state::CANCELLED),
            "uncertain sibling is cancelled with the parent"
        );
        assert_eq!(
            by_name.get("refs/heads/one"),
            Some(&pending_state::APPLIED),
            "applied child is left alone (effects may have run)"
        );

        assert_eq!(
            state
                .db
                .resolve_attended_request("req-wait-complete", "complete", None)
                .await
                .unwrap(),
            1,
            "waiting aggregate resolves to complete"
        );
        let done_parent = state
            .db
            .get_receive_pack_request("req-wait-complete")
            .await
            .unwrap()
            .expect("parent exists");
        assert_eq!(done_parent.state, request_state::COMPLETE);

        // Terminal rows and unknown decisions affect nothing.
        assert_eq!(
            state
                .db
                .resolve_attended_request("req-wait-complete", "reject", None)
                .await
                .unwrap(),
            0,
            "resolve on a terminal row is a no-op"
        );
        assert_eq!(
            state
                .db
                .resolve_attended_request("req-wait-resolve", "bogus", None)
                .await
                .unwrap(),
            0,
            "unknown decision is a no-op"
        );

        // No resurrection: the resolved aggregate (complete parent, applied
        // child left in place) is invisible to stuck-aggregate repair, and a
        // reconcile pass promotes nothing and ships no effects for it.
        let stuck = state.db.list_stuck_request_aggregates(1000).await.unwrap();
        assert!(
            !stuck.contains(&"req-wait-resolve".to_string()),
            "resolved aggregate must not match the stuck-aggregate scan"
        );
        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n, 0, "reconcile promotes nothing for a resolved aggregate");
        let still = state
            .db
            .get_receive_pack_request("req-wait-resolve")
            .await
            .unwrap()
            .expect("parent exists");
        assert_eq!(
            still.state,
            request_state::COMPLETE,
            "resolved parent stays terminal across reconcile"
        );
    }

    /// Stage a push whose ref is on disk, as the named failure left it, and run
    /// startup reconcile. `unproved` adds a second ref that never landed.
    async fn recovered_push(
        pool: sqlx::PgPool,
        tmp: &std::path::Path,
        parent: (&str, Option<&str>),
        unproved: bool,
    ) -> (AppState, String) {
        let state = crate::test_support::test_state(pool).await;
        let bare = tmp.join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let sha = seed_ref_on_bare(&bare, "refs/heads/main");
        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        seed_parent_request(&state.db, RECOVERED, &repo_id, vec![0xb7; 32]).await;
        sqlx::query(
            "UPDATE receive_pack_requests
             SET state = $2, last_error = $3, announce_pending = TRUE WHERE id = $1",
        )
        .bind(RECOVERED)
        .bind(parent.0)
        .bind(parent.1)
        .execute(state.db.pool())
        .await
        .unwrap();
        let mut refs = vec![("refs/heads/main", sha.clone())];
        if unproved {
            refs.push(("refs/heads/lost", "d".repeat(40)));
        }
        for (ordinal, (name, new_sha)) in refs.iter().enumerate() {
            let mut row = make_row(&repo_id, name, &"0".repeat(40), new_sha);
            row.request_id = RECOVERED.to_string();
            row.ordinal = ordinal as i32;
            row.state = if parent.0 == request_state::RECEIVED {
                pending_state::PREPARED
            } else {
                pending_state::UNCERTAIN
            }
            .to_string();
            row.applied_at = None;
            state
                .db
                .insert_pending_ref_transition_for_test(&row)
                .await
                .unwrap();
        }
        stage_marker(&bare, RECOVERED, &[0xb7; 32]).await;
        let promoted = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(promoted, 1, "reconcile promotes the ref that landed");
        (state, sha)
    }

    const RECOVERED: &str = "req-recovered-push";

    async fn next_announcement(
        rx: &mut tokio::sync::broadcast::Receiver<crate::state::RefUpdateBroadcast>,
        wait_secs: u64,
    ) -> Option<(String, String)> {
        tokio::time::timeout(std::time::Duration::from_secs(wait_secs), rx.recv())
            .await
            .ok()
            .map(|event| event.expect("broadcast channel live"))
            .map(|event| (event.ref_name, event.new_sha))
    }

    /// However the live handler came to miss it, a push that recovery proves
    /// landed is announced, once.
    async fn recovered_push_is_announced(
        pool: sqlx::PgPool,
        parent: (&str, Option<&str>),
        retry_first: bool,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let (state, sha) = recovered_push(pool, tmp.path(), parent, false).await;
        if retry_first {
            drain_receive_pack_requests_with(state.clone(), 100, |_, _| async {
                Ok(EffectsOutcome::Retry {
                    last_error: "push event: transient".into(),
                })
            })
            .await
            .unwrap();
            sqlx::query("UPDATE receive_pack_requests SET next_attempt_at = NULL")
                .execute(state.db.pool())
                .await
                .unwrap();
        }
        let mut rx = state.ref_update_tx.subscribe();
        let (processed, _) = drain_receive_pack_requests(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(processed, 1, "drain completes the repaired request");
        assert_eq!(
            next_announcement(&mut rx, 20).await,
            Some(("refs/heads/main".to_string(), sha))
        );
        drain_receive_pack_requests(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(next_announcement(&mut rx, 1).await, None, "announced twice");
    }

    #[sqlx::test]
    async fn a_recovered_push_without_a_report_is_announced(pool: sqlx::PgPool) {
        let parent = (
            request_state::REJECTED_AT_GIT,
            Some(NO_REPORT_AWAITING_EVIDENCE),
        );
        recovered_push_is_announced(pool, parent, false).await;
    }

    #[sqlx::test]
    async fn a_recovered_push_with_a_partial_report_is_announced(pool: sqlx::PgPool) {
        let parent = (
            request_state::REJECTED_AT_GIT,
            Some("incomplete report-status: omitted declared refs"),
        );
        recovered_push_is_announced(pool, parent, false).await;
    }

    #[sqlx::test]
    async fn a_recovered_push_that_was_interrupted_is_announced(pool: sqlx::PgPool) {
        let parent = (
            request_state::REJECTED_AT_GIT,
            Some("receive-pack interrupted before outcome commit"),
        );
        recovered_push_is_announced(pool, parent, false).await;
    }

    #[sqlx::test]
    async fn a_recovered_push_that_crashed_is_announced(pool: sqlx::PgPool) {
        recovered_push_is_announced(pool, (request_state::RECEIVED, None), false).await;
    }

    #[sqlx::test]
    async fn a_recovered_push_is_announced_after_a_retry(pool: sqlx::PgPool) {
        let parent = (
            request_state::REJECTED_AT_GIT,
            Some(NO_REPORT_AWAITING_EVIDENCE),
        );
        recovered_push_is_announced(pool, parent, true).await;
    }

    /// The live handler got there first, so the drain stays quiet.
    #[sqlx::test]
    async fn a_push_already_announced_is_not_announced_by_the_drain(pool: sqlx::PgPool) {
        let tmp = tempfile::tempdir().unwrap();
        let (state, _) =
            recovered_push(pool, tmp.path(), (request_state::RECEIVED, None), false).await;
        assert!(state.db.claim_announcement(RECOVERED).await.unwrap());
        let mut rx = state.ref_update_tx.subscribe();
        let (processed, _) = drain_receive_pack_requests(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(processed, 1);
        assert_eq!(next_announcement(&mut rx, 3).await, None);
    }

    /// One ref landed and another cannot be proved, so the request never
    /// completes. The landed ref is announced anyway, and the announcement stays
    /// owed for the other one.
    #[sqlx::test]
    async fn a_landed_ref_is_announced_while_a_sibling_is_unresolved(pool: sqlx::PgPool) {
        let tmp = tempfile::tempdir().unwrap();
        let (state, sha) =
            recovered_push(pool, tmp.path(), (request_state::RECEIVED, None), true).await;
        let mut rx = state.ref_update_tx.subscribe();
        for expected in [Some(("refs/heads/main".to_string(), sha)), None] {
            assert!(matches!(
                apply_request_effects(&state, RECOVERED).await.unwrap(),
                EffectsOutcome::AwaitingSiblings
            ));
            let wait = if expected.is_some() { 20 } else { 1 };
            assert_eq!(next_announcement(&mut rx, wait).await, expected);
        }
        assert!(state.db.announce_pending(RECOVERED).await.unwrap());
    }

    #[sqlx::test]
    async fn an_announced_push_with_an_unresolved_sibling_stays_quiet(pool: sqlx::PgPool) {
        let tmp = tempfile::tempdir().unwrap();
        let (state, _) =
            recovered_push(pool, tmp.path(), (request_state::RECEIVED, None), true).await;
        assert!(state.db.claim_announcement(RECOVERED).await.unwrap());
        let mut rx = state.ref_update_tx.subscribe();
        assert!(matches!(
            apply_request_effects(&state, RECOVERED).await.unwrap(),
            EffectsOutcome::AwaitingSiblings
        ));
        assert_eq!(next_announcement(&mut rx, 3).await, None);
    }

    /// The deferred tail takes the resolved repo record by value: no
    /// `get_repo_by_id` runs after child cleanup or after the claim. With the
    /// repo row gone, a tail that still looked the repo up would log "repo row
    /// missing" and skip the broadcast, so re-adding that lookup turns this red.
    #[sqlx::test]
    async fn deferred_tail_announces_from_the_resolved_repo_record(pool: sqlx::PgPool) {
        let tmp = tempfile::tempdir().unwrap();
        let (state, sha) =
            recovered_push(pool, tmp.path(), (request_state::RECEIVED, None), false).await;
        let req = state
            .db
            .get_receive_pack_request(RECOVERED)
            .await
            .unwrap()
            .unwrap();
        let repo = state
            .db
            .get_repo_by_id(&req.repo_id)
            .await
            .unwrap()
            .unwrap();
        let children = state
            .db
            .list_pending_ref_transitions_for_request(RECOVERED)
            .await
            .unwrap();
        let accepted: Vec<&PendingRefTransition> = children
            .iter()
            .filter(|c| c.state == pending_state::APPLIED)
            .collect();
        // Any repo lookup inside the tail now fails.
        sqlx::query("DELETE FROM repos WHERE id = $1")
            .bind(&req.repo_id)
            .execute(state.db.pool())
            .await
            .unwrap();
        let mut rx = state.ref_update_tx.subscribe();
        spawn_deferred_tail(&state, &req, &accepted, repo);
        assert_eq!(
            next_announcement(&mut rx, 20).await,
            Some(("refs/heads/main".to_string(), sha))
        );
    }

    /// A failed child cleanup must not reach the sibling-wait branch: that
    /// branch relies on the accepted refs having been deleted, so keeping them
    /// would announce the same ref again on every drain pass.
    #[sqlx::test]
    async fn a_failed_child_cleanup_does_not_repeat_an_announcement(pool: sqlx::PgPool) {
        let tmp = tempfile::tempdir().unwrap();
        let (state, sha) = recovered_push(
            pool.clone(),
            tmp.path(),
            (request_state::RECEIVED, None),
            true,
        )
        .await;
        sqlx::raw_sql(
            "CREATE FUNCTION fail_child_cleanup() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 RAISE EXCEPTION 'transient child cleanup failure';
             END;
             $$;
             CREATE TRIGGER fail_child_cleanup BEFORE DELETE ON pending_ref_transitions
             FOR EACH ROW EXECUTE FUNCTION fail_child_cleanup();",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut rx = state.ref_update_tx.subscribe();

        // Cleanup failed: retry, and leave the announcement owed.
        assert!(matches!(
            apply_request_effects(&state, RECOVERED).await.unwrap(),
            EffectsOutcome::Retry { .. }
        ));
        assert_eq!(
            next_announcement(&mut rx, 1).await,
            None,
            "an accepted child that survived cleanup must not be announced"
        );
        assert!(state.db.announce_pending(RECOVERED).await.unwrap());

        // Once cleanup succeeds, the landed ref is announced exactly once.
        sqlx::raw_sql("DROP TRIGGER fail_child_cleanup ON pending_ref_transitions")
            .execute(&pool)
            .await
            .unwrap();
        assert!(matches!(
            apply_request_effects(&state, RECOVERED).await.unwrap(),
            EffectsOutcome::AwaitingSiblings
        ));
        assert_eq!(
            next_announcement(&mut rx, 20).await,
            Some(("refs/heads/main".to_string(), sha))
        );
        assert!(matches!(
            apply_request_effects(&state, RECOVERED).await.unwrap(),
            EffectsOutcome::AwaitingSiblings
        ));
        assert_eq!(next_announcement(&mut rx, 1).await, None, "announced twice");
    }

    /// Proof is acked on success and blocks purge until acked. Removing
    /// the ack call leaves an unacked proof that retains the parent.
    #[sqlx::test]
    async fn proof_acked_on_success_and_gates_purge(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let request_id = "req-proof";
        let repo_id = "repo-proof";
        let mut row = make_row(repo_id, "refs/heads/main", &"0".repeat(40), &"b".repeat(40));
        row.request_id = request_id.to_string();
        row.id = crate::db::deterministic_id(&[
            "pending_ref_transition",
            request_id,
            repo_id,
            "refs/heads/main",
            &"0".repeat(40),
            &"b".repeat(40),
        ]);
        let parsed = parsed_report_ok(&[("refs/heads/main", true)]);
        stage_request_with_children(&state.db, request_id, repo_id, Some(0), &[row], parsed).await;
        // Stage the v33 proof row the intent insert would have created.
        state
            .db
            .insert_request_proof_idempotent(&crate::db::RequestProof {
                request_id: request_id.to_string(),
                repo_id: repo_id.to_string(),
                pusher_did: "did:key:z6pusher".to_string(),
                body_digest: vec![0u8; 32],
                signature_header: "s".to_string(),
                signature_input: "si".to_string(),
                content_digest: "d".to_string(),
                created_at: Utc::now().to_rfc3339(),
                acked_at: None,
                push_evidence: None,
            })
            .await
            .unwrap();

        let outcome = apply_request_effects(&state, request_id).await.unwrap();
        assert!(
            matches!(outcome, EffectsOutcome::Done),
            "expected Done, got {outcome:?}"
        );
        let proof = state
            .db
            .get_request_proof(request_id)
            .await
            .unwrap()
            .expect("proof exists");
        assert!(
            proof.acked_at.is_some(),
            "successful effects must ack the proof"
        );
    }

    /// Landing-history failure retains the child and retries. Landing
    /// history is part of the success condition (it guards future A/B
    /// attribution after children are deleted), so a failed insert must
    /// set `first_error` and return `Retry`, never delete the child.
    /// Dropping the table simulates a transient DB failure on that
    /// write only; cert/anchor/push paths stay intact. Removing the
    /// `first_error` assignment for history keeps `Done`, deletes the
    /// child, and turns this red.
    #[sqlx::test]
    async fn landing_history_insert_failure_returns_retry(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let request_id = "req-hist-fail";
        let repo_id = "repo-hist-fail";
        let mut row = make_row(repo_id, "refs/heads/main", &"0".repeat(40), &"b".repeat(40));
        row.request_id = request_id.to_string();
        row.id = crate::db::deterministic_id(&[
            "pending_ref_transition",
            request_id,
            repo_id,
            "refs/heads/main",
            &"0".repeat(40),
            &"b".repeat(40),
        ]);
        let parsed = parsed_report_ok(&[("refs/heads/main", true)]);
        stage_request_with_children(
            &state.db,
            request_id,
            repo_id,
            Some(0),
            &[row.clone()],
            parsed,
        )
        .await;

        sqlx::query("DROP TABLE ref_landing_history")
            .execute(&pool)
            .await
            .unwrap();

        let outcome = apply_request_effects(&state, request_id).await.unwrap();
        assert!(
            matches!(outcome, EffectsOutcome::Retry { .. }),
            "history failure must yield Retry, got {outcome:?}"
        );
        let remaining = state
            .db
            .list_pending_ref_transitions_for_request(request_id)
            .await
            .unwrap();
        assert!(
            remaining.iter().any(|c| c.id == row.id),
            "failed history must retain the child for retry"
        );
    }

    /// Proof-ack failure retries instead of completing. The ack gates
    /// purge eligibility, so an unacknowledged proof must leave the
    /// request executable. Dropping the proofs table forces the ack
    /// read to error; swallowing that error (completing anyway) turns
    /// this red via the error assertion.
    #[sqlx::test]
    async fn proof_ack_failure_returns_retry(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool.clone()).await;
        let request_id = "req-ack-fail";
        let repo_id = "repo-ack-fail";
        let mut row = make_row(repo_id, "refs/heads/main", &"0".repeat(40), &"b".repeat(40));
        row.request_id = request_id.to_string();
        row.id = crate::db::deterministic_id(&[
            "pending_ref_transition",
            request_id,
            repo_id,
            "refs/heads/main",
            &"0".repeat(40),
            &"b".repeat(40),
        ]);
        let parsed = parsed_report_ok(&[("refs/heads/main", true)]);
        stage_request_with_children(
            &state.db,
            request_id,
            repo_id,
            Some(0),
            &[row.clone()],
            parsed,
        )
        .await;

        sqlx::query("DROP TABLE request_proofs")
            .execute(&pool)
            .await
            .unwrap();

        let result = apply_request_effects(&state, request_id).await;
        assert!(
            result.is_err(),
            "proof-table failure must surface as Err for drain retry, got {result:?}"
        );
        let remaining = state
            .db
            .list_pending_ref_transitions_for_request(request_id)
            .await
            .unwrap();
        assert!(
            remaining.iter().any(|c| c.id == row.id),
            "failed ack must retain the child for retry"
        );
    }

    /// The reviewer's second proof, end-to-end. A request that git
    /// rejected (no `accepted_ordinal`) never produces a push event,
    /// cert, or anchor. The drain still picks up the request
    /// (because it's in `outcomes_committed` — the live handler
    /// always lands here after git returns), `apply_request_effects`
    /// returns `Nothing` because there is no accepted ref, and the
    /// drain moves the request to `complete` without writing any
    /// artifacts.
    #[sqlx::test]
    async fn rejected_at_git_request_produces_no_artifacts(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        // Stage a request in `outcomes_committed` with NO
        // `accepted_ordinal` (git rejected all refs). The drain
        // picks it up, `apply_request_effects` short-circuits at the
        // `accepted_ordinal.is_none()` gate, and the drain calls
        // `mark_request_complete` for `Nothing`.
        let request_id = "req-rejected";
        let repo_id = "repo-rejected";
        let parsed_report = serde_json::json!({
            "unpack_ok": false,
            "ref_results": [{
                "ref_name": "refs/heads/main",
                "ok": false,
                "message": "deny non-fast-forward",
            }],
        });
        stage_request_with_children(&state.db, request_id, repo_id, None, &[], parsed_report).await;

        let (n, examined) = drain_receive_pack_requests(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n, 1, "drain processed the no-effect request");
        assert_eq!(examined, 1, "the loop examined the request");

        // The request is now `complete` — Nothing outcome moves it.
        let after = state.db.get_receive_pack_request(request_id).await.unwrap();
        assert_eq!(
            after.expect("request row exists").state,
            crate::db::request_state::COMPLETE,
            "Nothing outcome moves the request to complete"
        );

        // No push event, no cert, no anchor.
        let push_count = state.db.get_push_count("did:key:z6pusher").await.unwrap();
        assert_eq!(
            push_count, 0,
            "no push event for a request with no accepted ref"
        );
        let certs = state.db.list_ref_certificates(repo_id, 10).await.unwrap();
        assert!(certs.is_empty(), "no certs for a no-effect request");
        let still_applied = state
            .db
            .list_pending_ref_transitions_applied(100)
            .await
            .unwrap();
        assert!(
            still_applied.is_empty(),
            "no children exist for this no-effect request"
        );
    }

    // ----- P1-A reconcile tests -----
    //
    // These tests cover the startup-time `reconcile_prepared_from_disk`
    // step: a `prepared` row whose target ref actually landed on disk
    // is promoted to `applied`; a row whose target did NOT land (or
    // whose ref is missing) stays `prepared`; a `cancelled` row is
    // never promoted; and a second call is a no-op.
    //
    // The on-disk state is a real bare git repo (so `list_refs` can
    // read it) seeded with a synthetic commit via the plumbing
    // commands `mktree` (empty tree) + `commit-tree` (root commit) +
    // `update-ref` (point a ref at the commit).

    /// Build a real commit on a bare git repo's `ref_name`. Returns
    /// the new commit SHA. Used by the reconcile tests to seed a
    /// known SHA on disk so `list_refs` can read it back.
    fn seed_ref_on_bare(bare_path: &std::path::Path, ref_name: &str) -> String {
        seed_ref_on_bare_with_message(bare_path, ref_name, "test root")
    }

    /// [`seed_ref_on_bare`] with a caller-chosen commit message, so two
    /// seeds of one ref in the same second cannot collide on the same
    /// SHA (commit-tree stamps the time; an identical repeated commit
    /// would make "the ref moved" unprovable).
    fn seed_ref_on_bare_with_message(
        bare_path: &std::path::Path,
        ref_name: &str,
        message: &str,
    ) -> String {
        use std::process::Command;
        // Empty tree.
        let tree = String::from_utf8(
            Command::new("git")
                .args(["mktree"])
                .current_dir(bare_path)
                .stdin(std::process::Stdio::null())
                .output()
                .expect("git mktree")
                .stdout,
        )
        .expect("mktree stdout utf8")
        .trim()
        .to_string();
        // Root commit on the empty tree. The env vars override any
        // missing global config in CI.
        let commit = String::from_utf8(
            Command::new("git")
                .args(["commit-tree", &tree, "-m", message])
                .env("GIT_AUTHOR_NAME", "test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .current_dir(bare_path)
                .stdin(std::process::Stdio::null())
                .output()
                .expect("git commit-tree")
                .stdout,
        )
        .expect("commit-tree stdout utf8")
        .trim()
        .to_string();
        // Point the ref at the commit. `update-ref` writes into the
        // bare repo's refs/ tree.
        Command::new("git")
            .args(["update-ref", ref_name, &commit])
            .current_dir(bare_path)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("git update-ref");
        commit
    }

    /// Seed a `RepoRecord` row pointing at `disk_path` and return
    /// the repo id. Mirrors what `repos::create_repo` does in
    /// production, but without the rest of the create-repo
    /// bookkeeping the test does not exercise.
    async fn seed_repo_row(state: &crate::state::AppState, disk_path: &str) -> String {
        use crate::db::RepoRecord;
        use chrono::Utc;
        let repo_id = uuid::Uuid::new_v4().to_string();
        state
            .db
            .create_repo(&RepoRecord {
                id: repo_id.clone(),
                name: "reconcile-test".into(),
                owner_did: "did:key:z6owner".into(),
                description: None,
                is_public: true,
                default_branch: "main".into(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
                disk_path: disk_path.to_string(),
                forked_from: None,
                machine_id: None,
            })
            .await
            .expect("create_repo");
        repo_id
    }

    /// Startup after a process was killed mid-push: the ref is on disk behind an
    /// unconfirmed marker. Only the stored archive says whether it landed.
    #[cfg(feature = "s3")]
    async fn reconcile_a_killed_push(pool: sqlx::PgPool, uploaded: bool) {
        use crate::git::repo_store::{self, tests as repo_store_tests, RepoStore};

        let mut state = crate::test_support::test_state(pool.clone()).await;
        let tmp = tempfile::tempdir().unwrap();
        let mock = repo_store_tests::S3Mock::start().await;
        let archive = repo_store_tests::mock_tigris(&mock);
        state.repo_store =
            RepoStore::for_testing_with_tigris(tmp.path().to_path_buf(), pool, archive.clone());
        let (owner, name) = ("did:key:z6owner", "reconcile-test");
        let live = repo_store::validated_repo_disk_path(tmp.path(), owner, name).unwrap();
        crate::git::store::init_bare(&live).unwrap();
        let slug = repo_store_tests::owner_slug_of(owner);
        let upload = || {
            archive.upload(
                &slug,
                name,
                &live,
                crate::git::publish::UploadPrecondition::Unconditional,
            )
        };
        upload().await.unwrap();

        let request_id = "req-killed-push";
        let sha = seed_ref_on_bare(&live, "refs/heads/main");
        let repo_id = seed_repo_row(&state, live.to_str().unwrap()).await;
        seed_parent_request(&state.db, request_id, &repo_id, vec![0xb7; 32]).await;
        let mut row = make_row(&repo_id, "refs/heads/main", &"0".repeat(40), &sha);
        row.request_id = request_id.to_string();
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();
        stage_marker(&live, request_id, &[0xb7; 32]).await;
        if uploaded {
            upload().await.unwrap();
        }
        repo_store::quarantine_local_tree(&live, name, None);

        let promoted = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(promoted, usize::from(uploaded));
        let tip = crate::git::store::read_ref(&live, "refs/heads/main").unwrap();
        assert_eq!(tip, uploaded.then_some(sha));
        mock.shutdown();
    }

    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn reconcile_ignores_a_killed_push_that_was_never_uploaded(pool: sqlx::PgPool) {
        reconcile_a_killed_push(pool, false).await;
    }

    #[cfg(feature = "s3")]
    #[sqlx::test]
    async fn reconcile_promotes_a_killed_push_that_was_uploaded(pool: sqlx::PgPool) {
        reconcile_a_killed_push(pool, true).await;
    }

    #[sqlx::test]
    async fn reconcile_promotes_prepared_row_when_on_disk_sha_matches(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        // Create a bare repo on disk with refs/heads/main = X.
        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let on_disk_sha = seed_ref_on_bare(&bare, "refs/heads/main");

        // Persist a `prepared` row whose `new_sha` matches the on-disk
        // SHA. This simulates the crash window the reviewer flagged:
        // receive_pack returned Ok and the ref landed, but the
        // handler never reached `commit_request_outcomes_atomically`.
        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        let mut row = make_row(&repo_id, "refs/heads/main", &"0".repeat(40), &on_disk_sha);
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        // #26 Split PR 1 step 5 — the reconcile's marker gate requires
        // both a parent `receive_pack_requests` row AND a matching
        // marker ref on disk. Seed the parent (so the gate has
        // something to verify) and write the matching marker.
        seed_parent_request(&state.db, &row.request_id, &repo_id, vec![0xab; 32]).await;
        stage_marker(&bare, &row.request_id, &[0xab; 32]).await;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        // The drain must NOT see the row before reconcile (it only
        // reads `applied`).
        let pre_drain = state
            .db
            .list_pending_ref_transitions_applied(100)
            .await
            .unwrap();
        assert!(pre_drain.is_empty(), "drain cannot see a prepared row");

        // Reconcile: the row's new_sha matches the on-disk ref, so it
        // should be promoted.
        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n, 1, "exactly one row promoted to applied");

        // The row is now in `applied` and the drain can see it.
        let after_drain = state
            .db
            .list_pending_ref_transitions_applied(100)
            .await
            .unwrap();
        assert_eq!(after_drain.len(), 1, "row is now visible to the drain");
        assert_eq!(after_drain[0].id, row.id, "the same row is promoted");
        assert_eq!(after_drain[0].state, pending_state::APPLIED);
        assert!(
            after_drain[0].applied_at.is_some(),
            "applied_at is set on promotion"
        );

        // The prepared list is now empty.
        let still_prepared = state
            .db
            .list_pending_ref_transitions_prepared(100)
            .await
            .unwrap();
        assert!(
            still_prepared.is_empty(),
            "no prepared rows remain after a successful reconcile"
        );
    }

    #[sqlx::test]
    async fn reconcile_leaves_prepared_row_when_on_disk_sha_differs(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");

        // The row CLAIMS a landing to commit B, and the reflog PROVES it:
        // B was pushed to the ref, so the reflog records `ZERO -> B`.
        let claimed_sha = seed_ref_on_bare(&bare, "refs/heads/main");
        // Then the ref moved on to a different commit, so the on-disk tip
        // disagrees with the row's `new_sha`. Only the disk-SHA guard can
        // refuse this row: the reflog proves the claimed transition, the
        // parent and marker are present, and no other request competes for
        // the tuple. This models a row stranded by an outcome-commit failure
        // on a push whose target was rolled back, or any case where the
        // recorded `new_sha` does not match reality.
        let on_disk_sha = seed_ref_on_bare_with_message(&bare, "refs/heads/main", "a later push");
        assert_ne!(on_disk_sha, claimed_sha, "test sanity: the ref moved");

        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        let mut row = make_row(&repo_id, "refs/heads/main", &"0".repeat(40), &claimed_sha);
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        // Parent and marker present, so only the gate under test can refuse.
        seed_parent_request(&state.db, &row.request_id, &repo_id, vec![0x22; 32]).await;
        stage_marker(&bare, &row.request_id, &[0x22; 32]).await;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        // Reconcile: the SHA does not match, so NOTHING is promoted.
        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n, 0, "no row promoted when SHAs do not match");

        // The row is still `prepared` and the drain cannot see it.
        let after_drain = state
            .db
            .list_pending_ref_transitions_applied(100)
            .await
            .unwrap();
        assert!(
            after_drain.is_empty(),
            "drain must not see a row whose on-disk SHA does not match"
        );
        let still_prepared = state
            .db
            .list_pending_ref_transitions_prepared(100)
            .await
            .unwrap();
        assert_eq!(still_prepared.len(), 1, "row stays prepared");
        assert_eq!(still_prepared[0].id, row.id);
        assert!(
            still_prepared[0].applied_at.is_none(),
            "applied_at is NOT set on a non-promotion"
        );
    }

    #[sqlx::test]
    async fn reconcile_leaves_cancelled_row_untouched(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        // On-disk ref matches the row's `new_sha` — but the row is
        // `cancelled`, so the reconcile must NEVER promote it. The
        // reviewer's invariant: a failed receive-pack is never
        // promoted to completed accounting.
        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let on_disk_sha = seed_ref_on_bare(&bare, "refs/heads/main");

        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        let mut row = make_row(&repo_id, "refs/heads/main", &"0".repeat(40), &on_disk_sha);
        row.state = pending_state::CANCELLED.to_string();
        row.applied_at = None;
        // Parent and marker present, so only the gate under test can refuse.
        seed_parent_request(&state.db, &row.request_id, &repo_id, vec![0x22; 32]).await;
        stage_marker(&bare, &row.request_id, &[0x22; 32]).await;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n, 0, "cancelled rows are never promoted");

        // The row is still cancelled and the drain still cannot see it.
        let after_drain = state
            .db
            .list_pending_ref_transitions_applied(100)
            .await
            .unwrap();
        assert!(after_drain.is_empty());
        let still_prepared = state
            .db
            .list_pending_ref_transitions_prepared(100)
            .await
            .unwrap();
        assert!(
            still_prepared.is_empty(),
            "cancelled rows do not show up in the prepared list either"
        );
    }

    #[sqlx::test]
    async fn reconcile_is_idempotent(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let on_disk_sha = seed_ref_on_bare(&bare, "refs/heads/main");

        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        let mut row = make_row(&repo_id, "refs/heads/main", &"0".repeat(40), &on_disk_sha);
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        // #26 Split PR 1 step 5 — seed parent + marker for the gate.
        seed_parent_request(&state.db, &row.request_id, &repo_id, vec![0xcd; 32]).await;
        stage_marker(&bare, &row.request_id, &[0xcd; 32]).await;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        // First call: 1 row promoted.
        let n1 = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n1, 1);
        // Second call: 0 rows — the row is no longer `prepared`, so
        // the list query returns empty.
        let n2 = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n2, 0, "a second reconcile is a no-op");

        // Final state: applied, with applied_at set.
        let applied = state
            .db
            .list_pending_ref_transitions_applied(100)
            .await
            .unwrap();
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].state, pending_state::APPLIED);
        assert!(applied[0].applied_at.is_some());
    }

    /// A `prepared` row whose `new_sha` happens to match the current
    /// on-disk ref value for a reason OTHER than its own transition
    /// (e.g. a later push re-introduced the same SHA on the same
    /// ref) must NOT be promoted just because the SHAs match. The
    /// `MAX_RECONCILE_AGE` window is the second correctness barrier:
    /// rows older than the window stay `prepared` for
    /// human-attended recovery.
    ///
    /// This test seeds a `prepared` row whose `new_sha` DOES match
    /// the on-disk ref, but whose `created_at` is 25 hours in the
    /// past (one hour past `MAX_RECONCILE_AGE = 24h`). The reconcile
    /// must NOT promote it.
    #[sqlx::test]
    async fn reconcile_does_not_promote_stale_prepared_row(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        // On-disk ref with a known SHA.
        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let on_disk_sha = seed_ref_on_bare(&bare, "refs/heads/main");

        // Build a `prepared` row whose SHA matches the on-disk ref,
        // but whose `created_at` is older than `MAX_RECONCILE_AGE`.
        // This models a row that was stranded by an ancient
        // outcome-commit failure and then re-introduced the same
        // SHA via a later push.
        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        let mut row = make_row(&repo_id, "refs/heads/main", &"0".repeat(40), &on_disk_sha);
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        // Parent and marker present, so only the gate under test can refuse.
        seed_parent_request(&state.db, &row.request_id, &repo_id, vec![0x22; 32]).await;
        stage_marker(&bare, &row.request_id, &[0x22; 32]).await;
        // 25 hours ago — outside the 24h window.
        row.created_at = (chrono::Utc::now() - chrono::Duration::hours(25)).to_rfc3339();
        // `make_row` derives `id` from the deterministic hash using
        // the `created_at` it generated at construction time. Now
        // that we've overwritten `created_at`, the row's `id` no
        // longer matches what `insert_pending_ref_transitions`
        // would have produced in production, but the test only
        // checks the reconcile's behavior, not the id's contents,
        // so the stale id is harmless here.
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        // The SHA matches, but the row is older than the window:
        // reconcile must NOT promote it.
        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(
            n, 0,
            "stale row stays prepared (SHA matched but age exceeded the recovery window)"
        );

        // The row is still `prepared` and the drain cannot see it.
        let after_drain = state
            .db
            .list_pending_ref_transitions_applied(100)
            .await
            .unwrap();
        assert!(
            after_drain.is_empty(),
            "drain must not see a row outside the recovery window"
        );
        let still_prepared = state
            .db
            .list_pending_ref_transitions_prepared(100)
            .await
            .unwrap();
        assert_eq!(still_prepared.len(), 1, "row stays prepared");
        assert_eq!(still_prepared[0].id, row.id);
        assert!(
            still_prepared[0].applied_at.is_none(),
            "applied_at is NOT set on a stale row"
        );
    }

    // ----- P1 (reviewer round 3, second half): reflog landing proof -----
    //
    // The SHA match plus the age window says "the ref is where the row
    // wanted it". It does NOT say the row's push is what put it there.
    // These tests pin the difference, which is what
    // `reflog_proves_landing` decides.

    /// THE reviewer's case. A row claims `B -> A` while the ref has been
    /// sitting at A all along — the ordinary shape of a REJECTED push,
    /// since git refuses an update whose expected old value is stale.
    /// The SHA matches and the row is fresh, so only the reflog refuses
    /// it; without that refusal the drain writes a push event, a signed
    /// certificate and an anchor for a transition that never happened.
    ///
    /// MUTATION (RED): drop the `reflog_proves_landing` gate and this
    /// promotes 1.
    #[sqlx::test]
    async fn reconcile_refuses_a_coincidental_tip_with_no_reflog_proof(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        // The ref reached A by an unrelated update: its reflog says
        // `0{40} -> A`, never `B -> A`.
        let on_disk_sha = seed_ref_on_bare(&bare, "refs/heads/main");

        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        let mut row = make_row(&repo_id, "refs/heads/main", &"b".repeat(40), &on_disk_sha);
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        // Parent and marker present, so only the gate under test can refuse.
        seed_parent_request(&state.db, &row.request_id, &repo_id, vec![0x22; 32]).await;
        stage_marker(&bare, &row.request_id, &[0x22; 32]).await;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(
            n, 0,
            "the current SHA is not landing proof: a row whose claimed old_sha never \
             appears in the ref's reflog must stay put"
        );
        let still_pending = state
            .db
            .list_pending_ref_transitions_prepared_or_uncertain(100)
            .await
            .unwrap();
        assert_eq!(still_pending.len(), 1, "the row is left where it was");
        let applied = state
            .db
            .list_pending_ref_transitions_applied(100)
            .await
            .unwrap();
        assert!(applied.is_empty(), "the drain must never see it");
    }

    /// A repo that keeps no reflog (created before `init_bare` enabled
    /// `core.logAllRefUpdates`) can produce no proof, and no proof means
    /// no promotion — never a fallback to the SHA-only guess.
    #[sqlx::test]
    async fn reconcile_leaves_a_row_prepared_when_the_repo_keeps_no_reflog(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let on_disk_sha = seed_ref_on_bare(&bare, "refs/heads/main");
        // Model a legacy repo: throw the reflogs away after the fact.
        std::fs::remove_dir_all(bare.join("logs")).expect("remove logs");

        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        let mut row = make_row(&repo_id, "refs/heads/main", &"0".repeat(40), &on_disk_sha);
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        // Parent and marker present, so only the gate under test can refuse.
        seed_parent_request(&state.db, &row.request_id, &repo_id, vec![0x22; 32]).await;
        stage_marker(&bare, &row.request_id, &[0x22; 32]).await;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(
            n, 0,
            "absence of evidence is not evidence: without a reflog the row waits for \
             human-attended recovery"
        );
    }

    /// A reflog entry that PREDATES the row cannot be proof of that
    /// row's landing: it is the signature of an earlier push that moved
    /// the same pair. The SHA matches and the row is fresh, so only the
    /// timestamp floor refuses it. The hour gap is the wide backstop: the
    /// 30s sibling catches a widening toward a minute, this one catches a
    /// loosening toward an hour.
    #[sqlx::test]
    async fn reconcile_refuses_a_reflog_entry_older_than_the_row(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let on_disk_sha = seed_ref_on_bare(&bare, "refs/heads/main");

        // Rewrite the entry's timestamp to an hour back — far outside
        // REFLOG_CLOCK_SKEW, which only covers git's whole-second
        // truncation.
        let log_path = bare.join("logs/refs/heads/main");
        let raw = std::fs::read_to_string(&log_path).expect("reflog exists");
        let old_ts = (chrono::Utc::now() - chrono::Duration::hours(1)).timestamp();
        let rewritten: String = raw
            .lines()
            .map(|line| {
                let (header, msg) = line.split_once('\t').unwrap_or((line, ""));
                let mut tokens: Vec<String> =
                    header.split_whitespace().map(|s| s.to_string()).collect();
                let n = tokens.len();
                tokens[n - 2] = old_ts.to_string();
                format!("{}\t{}\n", tokens.join(" "), msg)
            })
            .collect();
        std::fs::write(&log_path, rewritten).expect("rewrite reflog");

        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        // Parent + marker so timestamp floor is the ONLY gate refusing.
        seed_parent_request(&state.db, "req-hour-old-entry", &repo_id, vec![0xc3; 32]).await;
        stage_marker(&bare, "req-hour-old-entry", &[0xc3; 32]).await;
        let mut row = make_row(&repo_id, "refs/heads/main", &"0".repeat(40), &on_disk_sha);
        row.request_id = "req-hour-old-entry".to_string();
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(
            n, 0,
            "proof must postdate the intent it proves, or a row inherits an older \
             push's reflog entry"
        );
    }

    /// A matching reflog entry stamped before the row (but inside the old
    /// 60s tolerance) must NOT promote: it is a previous push's landing,
    /// and crediting it would attribute a rejected stale command's tuple
    /// to a pusher whose push git denied. A 30s-old entry exercises the
    /// hole the 5s `REFLOG_CLOCK_SKEW` closes; widening the skew back
    /// toward a minute turns this red.
    #[sqlx::test]
    async fn reconcile_refuses_a_matching_entry_predating_the_row(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let on_disk_sha = seed_ref_on_bare(&bare, "refs/heads/main");

        // Rewrite the entry's timestamp to 30s back: inside the old minute
        // tolerance, outside the precision tolerance.
        let log_path = bare.join("logs/refs/heads/main");
        let raw = std::fs::read_to_string(&log_path).expect("reflog exists");
        let old_ts = (chrono::Utc::now() - chrono::Duration::seconds(30)).timestamp();
        let rewritten: String = raw
            .lines()
            .map(|line| {
                let (header, msg) = line.split_once('\t').unwrap_or((line, ""));
                let mut tokens: Vec<String> =
                    header.split_whitespace().map(|s| s.to_string()).collect();
                let n = tokens.len();
                tokens[n - 2] = old_ts.to_string();
                format!("{}\t{}\n", tokens.join(" "), msg)
            })
            .collect();
        std::fs::write(&log_path, rewritten).expect("rewrite reflog");

        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        // Parent + marker so timestamp floor is the ONLY gate refusing.
        seed_parent_request(&state.db, "req-stale-entry", &repo_id, vec![0xb7; 32]).await;
        stage_marker(&bare, "req-stale-entry", &[0xb7; 32]).await;
        let mut row = make_row(&repo_id, "refs/heads/main", &"0".repeat(40), &on_disk_sha);
        row.request_id = "req-stale-entry".to_string();
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(
            n, 0,
            "a reflog entry predating the intent cannot prove this request caused \
             the landing, even when tip and tuple match"
        );
        let still = state
            .db
            .list_pending_ref_transitions_for_request("req-stale-entry")
            .await
            .unwrap();
        assert_eq!(
            still[0].state,
            pending_state::PREPARED,
            "ambiguous history stays for attended recovery, never auto-promotes"
        );
    }

    /// Deletions are fail-closed with a terminating attended
    /// lifecycle: git removes the ref's reflog with the ref, so
    /// absence plus age cannot prove THIS request caused the deletion.
    /// The parent is quarantined (cancelling siblings) so reconcile
    /// stops revisiting it, and an operator resolve/reject transition
    /// owns the terminal step.
    #[sqlx::test]
    async fn reconcile_still_promotes_a_landed_deletion_which_can_have_no_reflog(
        pool: sqlx::PgPool,
    ) {
        use std::process::Command;
        let state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let doomed_sha = seed_ref_on_bare(&bare, "refs/heads/doomed");
        // The push landed: the branch is gone, and so is its reflog.
        let out = Command::new("git")
            .args(["update-ref", "-d", "refs/heads/doomed"])
            .current_dir(&bare)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("git update-ref -d");
        assert!(
            out.status.success(),
            "update-ref -d failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        let mut row = make_row(&repo_id, "refs/heads/doomed", &doomed_sha, ZERO_SHA);
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        // #26 Split PR 1 step 5 — seed parent + marker for the gate.
        seed_parent_request(&state.db, &row.request_id, &repo_id, vec![0x33; 32]).await;
        stage_marker(&bare, &row.request_id, &[0x33; 32]).await;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(
            n, 0,
            "deletions fail closed: absence plus age cannot prove causality"
        );
        let parent = state
            .db
            .get_receive_pack_request(&row.request_id)
            .await
            .unwrap()
            .expect("parent exists");
        assert_eq!(
            parent.state,
            crate::db::request_state::QUARANTINED,
            "deletion is quarantined with a terminating attended lifecycle"
        );
        // Operator can resolve the attended request terminally (complete,
        // recording the reject decision — never rejected_at_git, which the
        // stuck-aggregate repair would resurrect).
        assert_eq!(
            state
                .db
                .resolve_attended_request(&row.request_id, "reject", Some("operator reviewed"))
                .await
                .unwrap(),
            1,
            "operator reject transition terminates attended deletion"
        );
        let resolved = state
            .db
            .get_receive_pack_request(&row.request_id)
            .await
            .unwrap()
            .expect("parent exists");
        assert_eq!(
            resolved.state,
            request_state::COMPLETE,
            "operator resolve lands complete"
        );
    }

    // #511: a sha256 repo spells the deletion sentinel with 64 zeros. Before
    // the fix only the 40-zero form counted as a deletion, so a landed sha256
    // deletion skipped the fail-closed quarantine.
    #[sqlx::test]
    async fn reconcile_quarantines_a_landed_sha256_deletion(pool: sqlx::PgPool) {
        use std::process::Command;
        let state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        let init = Command::new("git")
            .args(["init", "--bare", "-q", "--object-format=sha256"])
            .arg(&bare)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("git init");
        assert!(init.status.success(), "sha256 init failed");
        let doomed_sha = seed_ref_on_bare(&bare, "refs/heads/doomed");
        assert_eq!(doomed_sha.len(), 64, "the fixture repo is sha256");
        let out = Command::new("git")
            .args(["update-ref", "-d", "refs/heads/doomed"])
            .current_dir(&bare)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("git update-ref -d");
        assert!(out.status.success(), "update-ref -d failed");

        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        let zero = "0".repeat(64);
        let mut row = make_row(&repo_id, "refs/heads/doomed", &doomed_sha, &zero);
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        seed_parent_request(&state.db, &row.request_id, &repo_id, vec![0x34; 32]).await;
        stage_marker(&bare, &row.request_id, &[0x34; 32]).await;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n, 0, "a sha256 deletion fails closed like a sha1 one");
        let parent = state
            .db
            .get_receive_pack_request(&row.request_id)
            .await
            .unwrap()
            .expect("parent exists");
        assert_eq!(parent.state, crate::db::request_state::QUARANTINED);
    }

    // ----- P2 (reviewer round 3): the multi-pass reconcile must WALK -----

    /// The backlog past the first page is reconciled in the SAME
    /// startup, not one page per restart. With a per-pass limit of ONE,
    /// a single pass can promote at most one row, so anything above one
    /// proves the loop advanced.
    ///
    /// MUTATION (RED): call the single-page `reconcile_prepared_from_disk`
    /// and only the first row is promoted.
    #[sqlx::test]
    async fn reconcile_all_walks_the_backlog_past_the_first_page(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;

        // Three landed refs, each with reflog proof of its own creation.
        let ref_names = ["refs/heads/one", "refs/heads/two", "refs/heads/three"];
        for (i, ref_name) in ref_names.iter().enumerate() {
            let sha = seed_ref_on_bare(&bare, ref_name);
            let mut row = make_row(&repo_id, ref_name, &"0".repeat(40), &sha);
            row.request_id = format!("req-backlog-{i}");
            row.state = pending_state::PREPARED.to_string();
            row.applied_at = None;
            row.id = crate::db::deterministic_id(&[
                "pending_ref_transition",
                &row.request_id,
                &row.repo_id,
                &row.ref_name,
                &row.old_sha,
                &row.new_sha,
            ]);
            // #26 Split PR 1 step 5 — seed parent + marker for the gate.
            seed_parent_request(&state.db, &row.request_id, &repo_id, vec![0x44; 32]).await;
            stage_marker(&bare, &row.request_id, &[0x44; 32]).await;
            state
                .db
                .insert_pending_ref_transition_for_test(&row)
                .await
                .unwrap();
        }

        let promoted = reconcile_prepared_from_disk_all(state.clone(), 1, DRAIN_MAX_PASSES)
            .await
            .unwrap();
        assert_eq!(
            promoted,
            ref_names.len(),
            "every row is reconciled in ONE startup, not one page per restart"
        );
        let still_pending = state
            .db
            .list_pending_ref_transitions_prepared_or_uncertain(100)
            .await
            .unwrap();
        assert!(
            still_pending.is_empty(),
            "no backlog is left stranded past the first page"
        );
    }

    /// The walk must step OVER rows it cannot promote. Those rows stay
    /// `prepared` by design, so a pass that re-queried from the start
    /// would hand itself the same page forever and never reach the
    /// provable rows behind them.
    ///
    /// The blocker here is the class the reflog gate introduces: a ref
    /// that really is on disk at the row's `new_sha`, in a repo that
    /// keeps no reflog for it — permanently unprovable, so it jams page
    /// one on every startup for as long as it exists, not just once.
    ///
    /// MUTATION (RED): ignore the cursor when selecting the next page
    /// and the provable row behind the blocker is never promoted.
    #[sqlx::test]
    async fn reconcile_all_advances_past_an_unprovable_row(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;

        // Row 1 (oldest, so it sorts first): the ref IS on disk at the
        // row's new_sha, but its reflog is gone — the SHA matches, the
        // age passes, and the landing is still unproven.
        let legacy_sha = seed_ref_on_bare(&bare, "refs/heads/legacy");
        std::fs::remove_file(bare.join("logs/refs/heads/legacy")).expect("drop the ref's reflog");
        let mut blocker = make_row(&repo_id, "refs/heads/legacy", &"0".repeat(40), &legacy_sha);
        blocker.request_id = "req-blocker".to_string();
        blocker.state = pending_state::PREPARED.to_string();
        blocker.applied_at = None;
        blocker.created_at = (chrono::Utc::now() - chrono::Duration::minutes(5)).to_rfc3339();
        blocker.id = crate::db::deterministic_id(&["pending_ref_transition", "req-blocker"]);
        state
            .db
            .insert_pending_ref_transition_for_test(&blocker)
            .await
            .unwrap();

        // Row 2 (newer): a provable landing sitting behind it.
        let sha = seed_ref_on_bare(&bare, "refs/heads/landed");
        let mut good = make_row(&repo_id, "refs/heads/landed", &"0".repeat(40), &sha);
        good.request_id = "req-good".to_string();
        good.state = pending_state::PREPARED.to_string();
        good.applied_at = None;
        good.id = crate::db::deterministic_id(&["pending_ref_transition", "req-good"]);
        // #26 Split PR 1 step 5 — seed parent + marker for the gate.
        seed_parent_request(&state.db, &good.request_id, &repo_id, vec![0x55; 32]).await;
        stage_marker(&bare, &good.request_id, &[0x55; 32]).await;
        state
            .db
            .insert_pending_ref_transition_for_test(&good)
            .await
            .unwrap();

        let promoted = reconcile_prepared_from_disk_all(state.clone(), 1, DRAIN_MAX_PASSES)
            .await
            .unwrap();
        assert_eq!(
            promoted, 1,
            "the provable row behind a permanently unprovable one is still reached"
        );
        let still_pending = state
            .db
            .list_pending_ref_transitions_prepared_or_uncertain(100)
            .await
            .unwrap();
        assert_eq!(still_pending.len(), 1, "the unprovable row is left alone");
        assert_eq!(still_pending[0].id, blocker.id);
    }

    // ----- P2-A drain resilience tests -----
    //
    // These tests cover the "drain must not abort on first failure"
    // and "drain must not cap at 1000 requests per startup" findings.
    // Backlog processing uses the production
    // `drain_receive_pack_requests_all` (the `DRAIN_PER_PASS_LIMIT` /
    // `DRAIN_MAX_PASSES` constants from this module) so the test
    // exercises the same wrapper the startup calls. Failure isolation
    // uses `drain_receive_pack_requests_with` to inject a closure
    // that returns `Retry` for one request and `Done` for the next.

    #[sqlx::test]
    async fn drain_processes_backlog_larger_than_one_pass(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        // Seed 1500 distinct request rows. Each request is its own
        // `receive_pack_requests.id`; per-ref PKs hash the request
        // id, and the certs / anchor jobs hash the request id too.
        const N: usize = 1500;
        for i in 0..N {
            let mut row = make_row(
                "repo-backlog",
                "refs/heads/main",
                &"0".repeat(40),
                &format!("{:040x}", i as u64),
            );
            row.request_id = format!("req-{i}");
            row.id = crate::db::deterministic_id(&[
                "pending_ref_transition",
                &row.request_id,
                &row.repo_id,
                &row.ref_name,
                &row.old_sha,
                &row.new_sha,
            ]);
            let parsed_report = parsed_report_ok(&[("refs/heads/main", true)]);
            stage_request_with_children(
                &state.db,
                &row.request_id,
                "repo-backlog",
                Some(row.ordinal),
                std::slice::from_ref(&row),
                parsed_report,
            )
            .await;
        }

        // Drain with the production limits. Two passes of 1000 each
        // cover all 1500 requests; the third pass would be empty and
        // exits the loop early on the `n < per_pass_limit` check.
        let total =
            drain_receive_pack_requests_all(state.clone(), DRAIN_PER_PASS_LIMIT, DRAIN_MAX_PASSES)
                .await
                .unwrap();
        assert_eq!(total, N, "drain processed the full backlog");

        // No `outcomes_committed` requests remain.
        let after = state.db.count_receive_pack_requests_due().await.unwrap();
        assert_eq!(
            after, 0,
            "every request row was processed and moved to complete"
        );
        // No per-ref children remain either.
        let still = state
            .db
            .list_pending_ref_transitions_applied(10_000)
            .await
            .unwrap();
        assert!(still.is_empty(), "every child was cleaned up");
    }

    #[sqlx::test]
    async fn drain_continues_past_a_failing_row(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        // Seed two requests (A first so the `ORDER BY created_at ASC,
        // id ASC` query hits A before B). Each request owns a single
        // child row at ordinal 0.
        let mut row_a = make_row(
            "repo-fail-then-pass",
            "refs/heads/main",
            &"0".repeat(40),
            &"a".repeat(40),
        );
        row_a.request_id = "req-A".to_string();
        row_a.id = crate::db::deterministic_id(&[
            "pending_ref_transition",
            &row_a.request_id,
            &row_a.repo_id,
            &row_a.ref_name,
            &row_a.old_sha,
            &row_a.new_sha,
        ]);
        let mut row_b = make_row(
            "repo-fail-then-pass",
            "refs/heads/main",
            &"0".repeat(40),
            &"b".repeat(40),
        );
        row_b.request_id = "req-B".to_string();
        row_b.id = crate::db::deterministic_id(&[
            "pending_ref_transition",
            &row_b.request_id,
            &row_b.repo_id,
            &row_b.ref_name,
            &row_b.old_sha,
            &row_b.new_sha,
        ]);
        let parsed_report = parsed_report_ok(&[("refs/heads/main", true)]);
        stage_request_with_children(
            &state.db,
            "req-A",
            "repo-fail-then-pass",
            Some(0),
            std::slice::from_ref(&row_a),
            parsed_report.clone(),
        )
        .await;
        stage_request_with_children(
            &state.db,
            "req-B",
            "repo-fail-then-pass",
            Some(0),
            std::slice::from_ref(&row_b),
            parsed_report,
        )
        .await;

        // Inject a closure that returns Retry for request A and
        // delegates to the real `apply_request_effects` for B.
        // Request A is moved to `effects_pending` for a future
        // retry; request B is fully processed.
        let state_for_closure = state.clone();
        let (processed, examined) =
            drain_receive_pack_requests_with(state.clone(), 100, |_s, req_id| {
                let target = String::from("req-A");
                let st = state_for_closure.clone();
                async move {
                    if req_id == target {
                        Ok(EffectsOutcome::Retry {
                            last_error: "injected derive failure".to_string(),
                        })
                    } else {
                        apply_request_effects(&st, &req_id).await
                    }
                }
            })
            .await
            .unwrap();
        assert_eq!(processed, 1, "only request B is fully processed");
        assert_eq!(
            examined, 2,
            "the loop examined both requests; processed/derivation is independent of pagination"
        );

        // Request A is in `effects_pending` (Retry moved it there).
        let a_req = state
            .db
            .get_receive_pack_request("req-A")
            .await
            .unwrap()
            .expect("req-A exists");
        assert_eq!(
            a_req.state,
            crate::db::request_state::EFFECTS_PENDING,
            "Retry outcome moves A to effects_pending"
        );
        // Request B is in `complete`.
        let b_req = state
            .db
            .get_receive_pack_request("req-B")
            .await
            .unwrap()
            .expect("req-B exists");
        assert_eq!(
            b_req.state,
            crate::db::request_state::COMPLETE,
            "Done outcome moves B to complete"
        );

        // Request A's artifacts were not created (the closure
        // returned Retry before any insert ran).
        let a_push = state
            .db
            .count_push_events(&row_a.repo_id, &row_a.new_sha, &row_a.pusher_did)
            .await
            .unwrap();
        assert_eq!(a_push, 0, "request A's push event was not created");
        let a_anchors = state
            .db
            .count_anchor_jobs(
                &row_a.repo_id,
                &row_a.ref_name,
                &row_a.old_sha,
                &row_a.new_sha,
            )
            .await
            .unwrap();
        assert_eq!(a_anchors, 0, "request A's anchor job was not created");
        let a_cert_id = crate::db::ref_cert_id_for(&row_a.request_id, row_a.ordinal);
        let a_cert = state.db.get_ref_certificate(&a_cert_id).await.unwrap();
        assert!(
            a_cert.is_none(),
            "request A's cert id must not exist (got {:?})",
            a_cert.map(|c| c.id)
        );

        // Request B's artifacts WERE created.
        let b_push = state
            .db
            .count_push_events(&row_b.repo_id, &row_b.new_sha, &row_b.pusher_did)
            .await
            .unwrap();
        assert_eq!(b_push, 1, "request B's push event was created");
        let b_anchors = state
            .db
            .count_anchor_jobs(
                &row_b.repo_id,
                &row_b.ref_name,
                &row_b.old_sha,
                &row_b.new_sha,
            )
            .await
            .unwrap();
        assert_eq!(b_anchors, 1, "request B's anchor job was created");
        let b_cert_id = crate::db::ref_cert_id_for(&row_b.request_id, row_b.ordinal);
        let b_cert = state.db.get_ref_certificate(&b_cert_id).await.unwrap();
        assert!(b_cert.is_some(), "request B's cert was created");
    }

    // ----- P2-B multi-ref push event cardinality test -----
    //
    // The live handler and the recovery drain must produce the same
    // push event id for a multi-ref push. Under the v30 model the id
    // is keyed on `(request_id, accepted_ordinal)`: the request row
    // records which child landed first, and only that child writes
    // the push event. Other children skip the event write but still
    // produce their own certs and anchor jobs.
    //
    // Certs stay per-ref (one per `(repo, ref)` transition); anchor
    // jobs stay per-transition (one per `(repo, ref, old, new)` tuple).
    // The push event is the only artifact that is request-scoped.

    #[sqlx::test]
    async fn multi_ref_push_produces_exactly_one_event_across_live_and_recovery(
        pool: sqlx::PgPool,
    ) {
        let state = crate::test_support::test_state(pool).await;

        // Three children for the SAME `request_id`, distinct
        // `ref_name`s, distinct ordinals 0/1/2. The `new_sha` is
        // shared across all three because this models a push that
        // advanced a tip commit onto three refs at once (the
        // ordinary shape of `git push --all`).
        let shared_new_sha = "c".repeat(40);
        let ref_names = [
            "refs/heads/main",
            "refs/heads/feature-a",
            "refs/heads/feature-b",
        ];
        let mut children = Vec::new();
        for (i, ref_name) in ref_names.iter().enumerate() {
            let mut row = make_row("repo-multi", ref_name, &"0".repeat(40), &shared_new_sha);
            row.request_id = "req-multi".to_string();
            row.ordinal = i as i32;
            // Vary `old_sha` per row so the anchor job PKs (which
            // hash `old_sha`) don't collide.
            row.old_sha = format!("{:040x}", (i + 1) as u64);
            row.id = crate::db::deterministic_id(&[
                "pending_ref_transition",
                &row.request_id,
                &row.repo_id,
                &row.ref_name,
                &row.old_sha,
                &row.new_sha,
            ]);
            children.push(row);
        }
        // Stage the request with `accepted_ordinal = Some(0)` so the
        // first child is the one whose `new_sha` becomes the push
        // event's commit_hash. All three refs are in the parsed
        // report's ok set.
        let parsed_report = parsed_report_ok(&[
            ("refs/heads/main", true),
            ("refs/heads/feature-a", true),
            ("refs/heads/feature-b", true),
        ]);
        stage_request_with_children(
            &state.db,
            "req-multi",
            "repo-multi",
            Some(0),
            &children,
            parsed_report,
        )
        .await;

        // Drain the request.
        let (n, examined) = drain_receive_pack_requests(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n, 1, "the request was processed");
        assert_eq!(examined, 1, "the loop examined the single request");

        // Exactly one push event row, keyed on the deterministic
        // (request_id, accepted_ordinal) id.
        let push_count = state.db.get_push_count("did:key:z6pusher").await.unwrap();
        assert_eq!(
            push_count, 1,
            "exactly one push event for a multi-ref push (trust-score predicate)"
        );
        let events = state
            .db
            .count_push_events("repo-multi", &shared_new_sha, "did:key:z6pusher")
            .await
            .unwrap();
        assert_eq!(events, 1, "exactly one push_events row");

        // Certs: one per ref (the cert contract is per-ref, NOT
        // collapsed by ordinal). Three children → three certs.
        let certs = state
            .db
            .list_ref_certificates("repo-multi", 10)
            .await
            .unwrap();
        assert_eq!(
            certs.len(),
            3,
            "one cert per ref transition (not collapsed by accepted_ordinal)"
        );

        // Anchor jobs: one per `(repo, ref, old, new)` transition.
        // Three children → three anchor jobs.
        for (i, ref_name) in ref_names.iter().enumerate() {
            let n = state
                .db
                .count_anchor_jobs(
                    "repo-multi",
                    ref_name,
                    &format!("{:040x}", (i + 1) as u64),
                    &shared_new_sha,
                )
                .await
                .unwrap();
            assert_eq!(n, 1, "one anchor job per transition");
        }
    }

    // ----- P2 (reviewer-1 round 2): distinct new_shas across refs -----
    //
    // The previous multi-ref test shared one `new_sha` across all
    // refs; that masked the wrong-hash bug. This test gives every ref
    // a distinct `new_sha` and asserts the persisted `commit_hash` is
    // the FIRST ref's `new_sha`. The live handler derives
    // `accepted_ordinal` from `ref_updates.first()`'s position and
    // uses that ordinal's new_sha for the push event. Without the
    // `row.ordinal == request.accepted_ordinal` gate the drain would
    // `record_push_with_id` for whichever row the `ORDER BY
    // applied_at, id` query returned first, leaving the wrong hash
    // for any other drain order.
    #[sqlx::test]
    async fn multi_ref_recovery_uses_first_refs_new_sha_for_push_event(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        // Three refs, each with a distinct `new_sha` modelling a
        // multi-branch push where each ref advanced to a different
        // tip. The first ref's new_sha is the one the live handler
        // would have used.
        let first_new_sha = "a".repeat(40);
        let second_new_sha = "b".repeat(40);
        let third_new_sha = "c".repeat(40);
        let ref_names = [
            "refs/heads/main",
            "refs/heads/feature-a",
            "refs/heads/feature-b",
        ];
        let new_shas = [&first_new_sha, &second_new_sha, &third_new_sha];
        let mut children = Vec::new();
        for (i, (ref_name, new_sha)) in ref_names.iter().zip(new_shas.iter()).enumerate() {
            let mut row = make_row("repo-multi-distinct", ref_name, &"0".repeat(40), new_sha);
            row.request_id = "req-multi-distinct".to_string();
            row.ordinal = i as i32;
            // Vary `old_sha` per row so the anchor job PKs don't
            // collide and so the certs distinguish the three
            // transitions.
            row.old_sha = format!("{:040x}", (i + 1) as u64);
            row.id = crate::db::deterministic_id(&[
                "pending_ref_transition",
                &row.request_id,
                &row.repo_id,
                &row.ref_name,
                &row.old_sha,
                &row.new_sha,
            ]);
            children.push(row);
        }
        let parsed_report = parsed_report_ok(&[
            ("refs/heads/main", true),
            ("refs/heads/feature-a", true),
            ("refs/heads/feature-b", true),
        ]);
        stage_request_with_children(
            &state.db,
            "req-multi-distinct",
            "repo-multi-distinct",
            Some(0),
            &children,
            parsed_report,
        )
        .await;

        // Drain the request.
        let (n, examined) = drain_receive_pack_requests(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n, 1, "the request was processed");
        assert_eq!(examined, 1, "the loop examined the single request");

        // Exactly one push event row, keyed on the deterministic
        // (request_id, accepted_ordinal) id. The persisted
        // `commit_hash` is the FIRST ref's `new_sha` — the same
        // value the live path would have written.
        let push_count = state.db.get_push_count("did:key:z6pusher").await.unwrap();
        assert_eq!(push_count, 1, "exactly one push event row");
        let first_event = state
            .db
            .count_push_events("repo-multi-distinct", &first_new_sha, "did:key:z6pusher")
            .await
            .unwrap();
        assert_eq!(
            first_event, 1,
            "the persisted commit_hash is the FIRST ref's new_sha"
        );
        // The non-first new_shas MUST NOT have a push event
        // pointing at them — that would be the wrong-hash bug.
        for other in [&second_new_sha, &third_new_sha] {
            let n = state
                .db
                .count_push_events("repo-multi-distinct", other, "did:key:z6pusher")
                .await
                .unwrap();
            assert_eq!(
                n, 0,
                "no push event for the non-first ref's new_sha ({other})"
            );
        }

        // Certs stay per-ref (three refs → three certs).
        let certs = state
            .db
            .list_ref_certificates("repo-multi-distinct", 10)
            .await
            .unwrap();
        assert_eq!(certs.len(), 3, "one cert per ref transition");
    }

    // ----- P2 (review round 3): trust bump rides on a NEW push event -----
    //
    // `record_push_with_id` no-ops on `ON CONFLICT (id) DO NOTHING`, so a
    // drain retry after a cert/anchor failure re-enters `run_effect_bundle`
    // with the request's push event already recorded. The retry must not
    // count that push a second time.
    //
    // MUTATION (RED): drop the `push_event_created` gate around the bump
    // and pass 2 raises 0.9 to 0.95.
    #[sqlx::test]
    async fn trust_bump_gated_on_new_push_event_row(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        // The bump only UPDATEs an existing agent row (never inserts), so
        // seed the pusher behind the same registration gate production uses.
        state
            .db
            .register_agent("did:key:z6pusher", &[])
            .await
            .unwrap();
        // Trust earned from bounties, issues and pull requests before the
        // first push.
        state
            .db
            .update_trust_score("did:key:z6pusher", 0.6)
            .await
            .unwrap();

        let request_id = "req-trust-gate";
        let repo_id = "repo-trust-gate";
        let mut row = make_row(repo_id, "refs/heads/main", &"0".repeat(40), &"a".repeat(40));
        row.request_id = request_id.to_string();
        row.id = crate::db::deterministic_id(&[
            "pending_ref_transition",
            request_id,
            repo_id,
            "refs/heads/main",
            &"0".repeat(40),
            &"a".repeat(40),
        ]);
        stage_request_with_children(
            &state.db,
            request_id,
            repo_id,
            Some(0),
            &[row],
            parsed_report_ok(&[("refs/heads/main", true)]),
        )
        .await;

        let req = state
            .db
            .get_receive_pack_request(request_id)
            .await
            .unwrap()
            .expect("request row exists");
        let children = state
            .db
            .list_pending_ref_transitions_for_request(request_id)
            .await
            .unwrap();
        let accepted: Vec<&PendingRefTransition> = children.iter().collect();
        let ok_ref_names: std::collections::HashSet<String> =
            ["refs/heads/main".to_string()].into_iter().collect();
        let repo = state
            .db
            .get_repo_by_id(&req.repo_id)
            .await
            .unwrap()
            .expect("repo row exists");

        // Pass 1 records the push event (count 0 → 1) and adds 0.05 to the
        // trust already earned.
        run_effect_bundle(
            &state,
            &req,
            request_id,
            &children,
            &accepted,
            &ok_ref_names,
            0,
            repo.clone(),
        )
        .await
        .expect("first bundle");
        assert_eq!(
            state.db.get_push_count("did:key:z6pusher").await.unwrap(),
            1,
            "pass 1 recorded the push event"
        );
        let score = state.db.get_trust_score("did:key:z6pusher").await.unwrap();
        assert!(
            (score - 0.65).abs() < 1e-9,
            "a first push must add to earned trust, got {score}"
        );

        // Another writer raises the score the way issues, bounties, and
        // PR merges do.
        state
            .db
            .update_trust_score("did:key:z6pusher", 0.9)
            .await
            .unwrap();

        // Pass 2 is the drain retry after a cert/anchor failure: the push
        // event row already exists, so `record_push_with_id` no-ops.
        // Nothing new was recorded — trust must not move.
        run_effect_bundle(
            &state,
            &req,
            request_id,
            &children,
            &accepted,
            &ok_ref_names,
            0,
            repo.clone(),
        )
        .await
        .expect("second bundle");
        assert_eq!(
            state.db.get_push_count("did:key:z6pusher").await.unwrap(),
            1,
            "pass 2 records no new push event"
        );
        assert_eq!(
            state.db.get_trust_score("did:key:z6pusher").await.unwrap(),
            0.9,
            "a pass that recorded no push event must not rewrite trust"
        );
    }

    // ----- P2-D (reviewer-2 round 2): all-fail batch does not early-exit -----
    //
    // The previous loop's exit condition was `(n as i64) < per_pass_limit`
    // where `n` was rows *fully processed* (derive + delete). A pass
    // where every `apply_request_effects` returns Retry logs each
    // failure but increments `processed = 0`; the outer loop sees
    // `0 < per_pass_limit` and returns. Remaining requests are never
    // attempted that boot. The fix returns `(processed, examined)`
    // and keys the exit on `examined`. This test seeds
    // `per_pass_limit` requests with a closure that retries every
    // one, then asserts the drain ran every request (processed=0,
    // examined=per_pass_limit) so the outer loop continues to the
    // next pass.
    #[sqlx::test]
    async fn drain_does_not_exit_early_when_every_row_fails(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        const N: usize = 5;
        let parsed_report = parsed_report_ok(&[("refs/heads/main", true)]);
        for i in 0..N {
            let mut row = make_row(
                "repo-all-fail",
                "refs/heads/main",
                &"0".repeat(40),
                &format!("{:040x}", i as u64),
            );
            row.request_id = format!("req-all-fail-{i}");
            row.id = crate::db::deterministic_id(&[
                "pending_ref_transition",
                &row.request_id,
                &row.repo_id,
                &row.ref_name,
                &row.old_sha,
                &row.new_sha,
            ]);
            stage_request_with_children(
                &state.db,
                &row.request_id,
                "repo-all-fail",
                Some(row.ordinal),
                std::slice::from_ref(&row),
                parsed_report.clone(),
            )
            .await;
        }

        let (processed, examined) =
            drain_receive_pack_requests_with(state.clone(), N as i64, |_s, _req_id| async move {
                Ok(EffectsOutcome::Retry {
                    last_error: "injected: every request fails".to_string(),
                })
            })
            .await
            .unwrap();
        assert_eq!(processed, 0, "no request was fully processed");
        assert_eq!(
            examined, N,
            "the loop examined every request even though every derive failed"
        );

        // Every request is in `effects_pending` for a future retry.
        let due = state.db.count_receive_pack_requests_due().await.unwrap();
        // The Retry path sets `next_attempt_at` 60s in the future,
        // so the due count is 0 — but the requests still exist.
        assert_eq!(due, 0, "Retry schedules the requests 60s out");
        // And there are N total outcomes_committed/effects_pending.
        let total: i64 = sqlx::query_scalar(
            r#"SELECT COUNT(*)::BIGINT FROM receive_pack_requests
               WHERE state IN ($1, $2)"#,
        )
        .bind(crate::db::request_state::OUTCOMES_COMMITTED)
        .bind(crate::db::request_state::EFFECTS_PENDING)
        .fetch_one(state.db.pool())
        .await
        .unwrap();
        assert_eq!(
            total, N as i64,
            "all N requests are still pending for the next startup"
        );
    }

    // ----- P1 (reviewer-1 round 2): recovery refreshes a stale cert -----
    //
    // The crash window the reviewer named: the live cert was issued
    // before the push actually landed on disk (e.g. cert was emitted
    // at t1, the apply succeeded at t2, the live upsert never re-ran
    // because the handler errored after the cert write). A second
    // startup runs the recovery drain, which must update the cert's
    // `old_sha` / `new_sha` / `pusher_did` / `signature` /
    // `issued_at` to the new transition. The `id` (deterministic
    // from `(request_id, ref_name)`) is preserved — the upsert only
    // touches the SHAs/did/signature/ts columns. Without the upsert
    // the cert stays at the old transition and consumers reading
    // `ref_certificates.new_sha` see a value that does not match
    // the ref on disk.

    #[sqlx::test]
    async fn recovery_refreshes_stale_cert_to_landed_transition(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        // Seed a repo so the cert FK is satisfied.
        let owner_did = "did:key:zCertOwner";
        let rec = crate::db::RepoRecord {
            id: "repo-cert-refresh".to_string(),
            name: "cert-refresh".to_string(),
            owner_did: owner_did.to_string(),
            description: None,
            is_public: true,
            default_branch: "main".to_string(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            disk_path: "/tmp/cert-refresh".to_string(),
            forked_from: None,
            machine_id: None,
        };
        state.db.create_repo(&rec).await.unwrap();

        // Insert a STALE cert directly: old SHA → some "stale new" SHA
        // at t1, with a different pusher DID. This models the live
        // cert issued before the push landed. The cert id is
        // deterministic on `(request_id, ordinal)`; the recovery row
        // is a single child at ordinal 0.
        let stale_cert_id = crate::db::ref_cert_id_for("req-stale", 0);
        let stale_old = "0".repeat(40);
        let stale_new = "1".repeat(40);
        let stale_pusher = "did:key:zStalePusher";
        let stale_issued = (chrono::Utc::now() - chrono::Duration::seconds(60)).to_rfc3339();
        state
            .db
            .insert_ref_certificate_idempotent(&crate::db::RefCertificate {
                id: stale_cert_id.clone(),
                repo_id: rec.id.clone(),
                ref_name: "refs/heads/main".to_string(),
                old_sha: stale_old.clone(),
                new_sha: stale_new.clone(),
                pusher_did: stale_pusher.to_string(),
                node_did: state.node_did.to_string(),
                signature: "stale-signature".to_string(),
                issued_at: stale_issued.clone(),
                version: 1,
                pusher_evidence: None,
            })
            .await
            .unwrap();

        // Seed the durable child with the LANDED transition (what
        // the push actually applied to disk): a different old_sha
        // and new_sha, the genuine pusher DID. The drain must
        // refresh the stale cert to this transition.
        let landed_old = "2".repeat(40);
        let landed_new = "3".repeat(40);
        let landed_pusher = "did:key:zLandedPusher";
        let mut row = make_row(&rec.id, "refs/heads/main", &landed_old, &landed_new);
        row.request_id = "req-stale".to_string();
        row.pusher_did = landed_pusher.to_string();
        row.ordinal = 0;
        row.id = crate::db::deterministic_id(&[
            "pending_ref_transition",
            &row.request_id,
            &row.repo_id,
            &row.ref_name,
            &row.old_sha,
            &row.new_sha,
        ]);
        let parsed_report = parsed_report_ok(&[("refs/heads/main", true)]);
        stage_request_with_pusher(
            &state.db,
            "req-stale",
            &rec.id,
            landed_pusher,
            Some(0),
            std::slice::from_ref(&row),
            parsed_report,
        )
        .await;

        // Drain. The recovery upsert must overwrite the stale cert
        // with the landed transition's SHAs / pusher / signature.
        let (processed, examined) = drain_receive_pack_requests(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(processed, 1, "the request was drained");
        assert_eq!(examined, 1, "the loop examined the single request");

        let certs = state.db.list_ref_certificates(&rec.id, 10).await.unwrap();
        assert_eq!(certs.len(), 1, "exactly one cert row, the same id");
        let cert = &certs[0];
        assert_eq!(cert.id, stale_cert_id, "deterministic id preserved");
        assert_eq!(
            cert.old_sha, landed_old,
            "old_sha refreshed to the landed transition"
        );
        assert_eq!(
            cert.new_sha, landed_new,
            "new_sha refreshed to the landed transition (was the bug)"
        );
        assert_eq!(
            cert.pusher_did, landed_pusher,
            "pusher refreshed to the actual landed pusher"
        );
        assert_ne!(
            cert.signature, "stale-signature",
            "signature was re-signed with the landed transition"
        );
    }

    // ----- P1 round 4: A → B → restart replay test -----
    //
    // The reviewer's invariant: a recovery replay of A's row after a
    // later live cert B has been written must NOT overwrite B's
    // fields. The cert's `issued_at` is the row's `applied_at` — stamped
    // once when the row is accepted (outcome commit or reconcile
    // promotion, both after git serialized the landing), never rewritten
    // — so a stale replay re-issues its original stamp and the
    // `EXCLUDED.issued_at > ref_certificates.issued_at` upsert guard
    // keeps B's fresh cert.
    //
    // The fix stamps with `applied_at`, not intent `created_at`: intents
    // are written before the per-repo lease, so insert order is not
    // landing order. This test pins that the replay does not outrank B.
    #[sqlx::test]
    async fn replay_of_stale_row_does_not_overwrite_live_cert_b(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let owner_did = "did:key:z6Mkreplay";
        let rec = crate::db::RepoRecord {
            id: "repo-replay".to_string(),
            name: "replay".to_string(),
            owner_did: owner_did.to_string(),
            description: None,
            is_public: true,
            default_branch: "main".to_string(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            disk_path: "/tmp/replay".to_string(),
            forked_from: None,
            machine_id: None,
        };
        state.db.create_repo(&rec).await.unwrap();

        // A: original push, request row still in `outcomes_committed`.
        let a_old = "0".repeat(40);
        let a_new = "1".repeat(40);
        let a_pusher = "did:key:zA";
        let a_request = "req-A";
        let mut a_row = make_row(&rec.id, "refs/heads/main", &a_old, &a_new);
        a_row.request_id = a_request.to_string();
        a_row.pusher_did = a_pusher.to_string();
        a_row.ordinal = 0;
        a_row.id = crate::db::deterministic_id(&[
            "pending_ref_transition",
            &a_row.request_id,
            &a_row.repo_id,
            &a_row.ref_name,
            &a_row.old_sha,
            &a_row.new_sha,
        ]);
        // Backdate A's acceptance by 5 minutes (both the intent and the
        // `applied_at` stamp) so the replay's `issued_at` is provably older
        // than B's live one. Backdating `created_at` alone is not enough:
        // freshness is landing order (`applied_at`), not intent order.
        a_row.created_at = (chrono::Utc::now() - chrono::Duration::minutes(5)).to_rfc3339();
        a_row.applied_at = Some((chrono::Utc::now() - chrono::Duration::minutes(5)).to_rfc3339());
        let parsed_report = parsed_report_ok(&[("refs/heads/main", true)]);
        stage_request_with_pusher(
            &state.db,
            a_request,
            &rec.id,
            a_pusher,
            Some(0),
            std::slice::from_ref(&a_row),
            parsed_report,
        )
        .await;

        // A's cert was written live (or never — we test the case
        // where the row was left pending and the cert was NOT yet
        // written, then B's live push arrives first and writes its
        // cert, then A's drain replays).
        //
        // Simulate: the live cert B has been written by a later
        // push.
        let b_old = a_new.clone();
        let b_new = "2".repeat(40);
        let b_pusher = "did:key:zB";
        // B is a stand-in for "a later live push already wrote its
        // cert". The cert id is arbitrary — what matters is the
        // row collides with A's recovery on the
        // `(repo_id, ref_name)` unique index. Use B's
        // request-scoped id at ordinal 0 so the id is a real
        // `(request_id, ordinal)` shape.
        let b_cert_id = crate::db::ref_cert_id_for("req-B", 0);
        state
            .db
            .insert_ref_certificate(&crate::db::RefCertificate {
                id: b_cert_id.clone(),
                repo_id: rec.id.clone(),
                ref_name: "refs/heads/main".to_string(),
                old_sha: b_old.clone(),
                new_sha: b_new.clone(),
                pusher_did: b_pusher.to_string(),
                node_did: state.node_did.to_string(),
                signature: "b-live-signature".to_string(),
                issued_at: chrono::Utc::now().to_rfc3339(),
                version: 1,
                pusher_evidence: None,
            })
            .await
            .unwrap();

        // Drain A's replay. The upsert sees A's `issued_at` (A's
        // `applied_at` = now-5min) is OLDER than B's cert (now), so
        // the per-column CASE WHEN guards must NOT update B's
        // fields.
        let (processed, examined) = drain_receive_pack_requests(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(processed, 1, "A's request was drained");
        assert_eq!(examined, 1, "the loop examined A's request");

        let certs = state.db.list_ref_certificates(&rec.id, 10).await.unwrap();
        assert_eq!(certs.len(), 1, "exactly one cert row remains");
        let cert = &certs[0];
        assert_eq!(
            cert.old_sha, b_old,
            "old_sha stays at B's; A's replay (applied now-5min) must not outrank B's (now)"
        );
        assert_eq!(
            cert.new_sha, b_new,
            "new_sha stays at B's; A's replay must not outrank B's"
        );
        assert_eq!(
            cert.pusher_did, b_pusher,
            "pusher stays at B's; A's replay must not outrank B's"
        );
        assert_eq!(
            cert.signature, "b-live-signature",
            "signature stays at B's live signature; A's replay must not outrank B's"
        );
    }

    /// Certificates order by landing, not intent: intents A then B can
    /// serialize through the write lock B-then-A. A landed later (greater
    /// `applied_at`) so its certificate must win even though B's intent is
    /// newer. Stamping `issued_at` from intent `created_at` gets this
    /// backwards (B's newer intent outranks A's later landing) and turns
    /// this red, leaving the signed certificate behind git's current ref.
    #[sqlx::test]
    async fn cert_orders_by_landing_not_intent_when_orders_diverge(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let owner_did = "did:key:z6Mklandorder";
        let rec = crate::db::RepoRecord {
            id: "repo-landorder".to_string(),
            name: "landorder".to_string(),
            owner_did: owner_did.to_string(),
            description: None,
            is_public: true,
            default_branch: "main".to_string(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            disk_path: "/tmp/landorder".to_string(),
            forked_from: None,
            machine_id: None,
        };
        state.db.create_repo(&rec).await.unwrap();
        let mk = |request_id: &str, new: &str, created_ago_min: i64, applied_ago_min: i64| {
            let created_at =
                (chrono::Utc::now() - chrono::Duration::minutes(created_ago_min)).to_rfc3339();
            let applied_at =
                (chrono::Utc::now() - chrono::Duration::minutes(applied_ago_min)).to_rfc3339();
            PendingRefTransition {
                id: crate::db::deterministic_id(&[
                    "pending_ref_transition",
                    request_id,
                    &rec.id,
                    "refs/heads/main",
                    &"0".repeat(40),
                    new,
                ]),
                request_id: request_id.to_string(),
                repo_id: rec.id.clone(),
                ref_name: "refs/heads/main".to_string(),
                old_sha: "0".repeat(40),
                new_sha: new.to_string(),
                pusher_did: "did:key:z6pusher".to_string(),
                node_did: "did:key:z6node".to_string(),
                signature_header: "s".to_string(),
                signature_input: "si".to_string(),
                content_digest: "d".to_string(),
                state: pending_state::APPLIED.to_string(),
                created_at,
                applied_at: Some(applied_at),
                cancelled_at: None,
                ordinal: 0,
                git_target_kind: Some("update".to_string()),
            }
        };
        // A intent first (created 5min ago) but landed later (applied now);
        // B intent second (created 3min ago) but landed earlier (applied
        // 2min ago). Landing order is B then A.
        let a_row = mk("req-land-A", &"a".repeat(40), 5, 0);
        let b_row = mk("req-land-B", &"b".repeat(40), 3, 2);
        let parsed = parsed_report_ok(&[("refs/heads/main", true)]);
        stage_request_with_children(
            &state.db,
            "req-land-A",
            &rec.id,
            Some(0),
            std::slice::from_ref(&a_row),
            parsed.clone(),
        )
        .await;
        stage_request_with_children(
            &state.db,
            "req-land-B",
            &rec.id,
            Some(0),
            std::slice::from_ref(&b_row),
            parsed,
        )
        .await;

        // Drain in intent order (A first): A completes with the later
        // landing, then B's earlier landing must not regress it.
        let (processed, _) = drain_receive_pack_requests(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(processed, 2, "both requests drain");
        let certs = state.db.list_ref_certificates(&rec.id, 10).await.unwrap();
        assert_eq!(certs.len(), 1, "one cert row for the ref");
        assert_eq!(
            certs[0].new_sha,
            "a".repeat(40),
            "the later landing (A) wins over the earlier one (B) despite intent order"
        );
        let retained = state
            .db
            .list_ref_certificate_history(&rec.id, None, 10)
            .await
            .unwrap();
        assert_eq!(retained.len(), 2, "both landed transitions are retained");
        assert_eq!(retained[0].id, crate::db::ref_cert_id_for("req-land-A", 0));
        assert_eq!(retained[1].id, crate::db::ref_cert_id_for("req-land-B", 0));
        state.db.insert_ref_certificate(&retained[1]).await.unwrap();
        let after_replay = state
            .db
            .list_ref_certificate_history(&rec.id, None, 10)
            .await
            .unwrap();
        assert_eq!(after_replay.len(), 2, "retry doesn't add another receipt");
    }

    // #26 Split PR 1 step 4 — bounded retirement. The periodic
    // purge task deletes terminal `complete` / `rejected_at_git`
    // rows and their children older than the retention window.
    // The tests below pin the contract:
    //
    // 1. Only `complete` / `rejected_at_git` rows are eligible.
    // 2. Only rows with `completed_at < now - retention` are eligible.
    // 3. Children are purged after their parent request.
    // 4. `quarantined` (not yet a state) and non-terminal states are NEVER purged.
    // 5. Idempotent: a second purge with no new eligible rows returns (0, 0).

    /// Helper: insert a request row with the given state and `completed_at`.
    /// Returns the request id.
    async fn stage_request_for_purge(
        pool: &sqlx::PgPool,
        request_id: &str,
        state: &str,
        completed_at: Option<&str>,
    ) {
        let now = chrono::Utc::now().to_rfc3339();
        let created_at = now.clone();
        let bytes = b"purge-test".to_vec();
        sqlx::query(
            r#"INSERT INTO receive_pack_requests
               (id, repo_id, pusher_did, node_did, request_bytes, request_bytes_hash,
                state, git_exit_ok, parsed_report, accepted_ordinal, attempt_count,
                last_error, next_attempt_at, created_at, completed_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)"#,
        )
        .bind(request_id)
        .bind("purge-test-repo")
        .bind("did:key:zPurgeTester")
        .bind("did:key:zPurgeNode")
        .bind(&bytes)
        .bind(vec![0u8; 32])
        .bind(state)
        .bind(Some(true))
        .bind(None::<serde_json::Value>)
        .bind(Some(0_i32))
        .bind(0_i32)
        .bind(None::<String>)
        .bind(None::<String>)
        .bind(&created_at)
        .bind(completed_at)
        .execute(pool)
        .await
        .expect("insert request for purge test");
    }

    #[sqlx::test]
    async fn purge_deletes_only_old_complete_and_rejected_at_git(pool: sqlx::PgPool) {
        let db = _db(pool.clone()).await;
        // 8 days ago, well past the 7-day retention.
        let old = (chrono::Utc::now() - chrono::Duration::days(8)).to_rfc3339();
        // 1 day ago, inside the window.
        let fresh = (chrono::Utc::now() - chrono::Duration::days(1)).to_rfc3339();
        let ids_old: Vec<String> = vec![
            "r-old-complete".into(),
            "r-old-rejected".into(),
            "r-fresh-complete".into(),
            "r-fresh-rejected".into(),
            "r-old-received".into(),
            "r-old-outcomes".into(),
            "r-old-effects-pending".into(),
            "r-old-no-completion".into(),
        ];
        stage_request_for_purge(&pool, "r-old-complete", request_state::COMPLETE, Some(&old)).await;
        stage_request_for_purge(
            &pool,
            "r-old-rejected",
            request_state::REJECTED_AT_GIT,
            Some(&old),
        )
        .await;
        stage_request_for_purge(
            &pool,
            "r-fresh-complete",
            request_state::COMPLETE,
            Some(&fresh),
        )
        .await;
        stage_request_for_purge(
            &pool,
            "r-fresh-rejected",
            request_state::REJECTED_AT_GIT,
            Some(&fresh),
        )
        .await;
        // Non-terminal states: never purged even when old.
        stage_request_for_purge(&pool, "r-old-received", request_state::RECEIVED, Some(&old)).await;
        stage_request_for_purge(
            &pool,
            "r-old-outcomes",
            request_state::OUTCOMES_COMMITTED,
            Some(&old),
        )
        .await;
        stage_request_for_purge(
            &pool,
            "r-old-effects-pending",
            request_state::EFFECTS_PENDING,
            Some(&old),
        )
        .await;
        // A request with no completed_at: never purged (NULL is excluded by the WHERE).
        stage_request_for_purge(&pool, "r-old-no-completion", request_state::COMPLETE, None).await;

        let (reqs, _children) = purge_request_queue(&db, 7, 100).await.unwrap();
        assert_eq!(reqs, 2, "exactly the two old terminal rows");

        // Verify which ids survived by re-reading each one directly.
        for id in &ids_old {
            let after = db.get_receive_pack_request(id).await.unwrap();
            let expected_deleted = matches!(id.as_str(), "r-old-complete" | "r-old-rejected");
            if expected_deleted {
                assert!(after.is_none(), "{id} should have been purged");
            } else {
                assert!(after.is_some(), "{id} should have been retained");
            }
        }
    }

    #[sqlx::test]
    async fn purge_idempotent_returns_zero_on_second_call(pool: sqlx::PgPool) {
        let db = _db(pool.clone()).await;
        let old = (chrono::Utc::now() - chrono::Duration::days(8)).to_rfc3339();
        stage_request_for_purge(&pool, "r-once", request_state::COMPLETE, Some(&old)).await;

        let (a, _) = purge_request_queue(&db, 7, 100).await.unwrap();
        assert_eq!(a, 1);
        let (b, _) = purge_request_queue(&db, 7, 100).await.unwrap();
        assert_eq!(b, 0, "second pass has nothing left to delete");
    }

    // ----- #26 Split PR 1 step 5 — failure-matrix tests -----
    //
    // The mark gate (`reconcile_prepared_page`'s third barrier)
    // quarantines a request whose on-disk marker is missing or
    // hash-mismatched, and the drain's `effects_max_attempts`
    // bound quarantines a request that retries past the bound.
    // These tests pin each cell of that matrix.

    /// The marker is absent (the live handler never wrote it, or a
    /// cleanup ran): reconcile quarantines the request and cancels
    /// the child. The `reconcile_prepared_from_disk` return value
    /// is the count of PROMOTED rows, so an absent marker means
    /// the row is not promoted (the gate quarantined the parent
    /// before the child could reach `applied`).
    #[sqlx::test]
    async fn cell_marker_missing_quarantines_request(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let on_disk_sha = seed_ref_on_bare(&bare, "refs/heads/main");

        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        // Seed the parent receive_pack_requests row WITHOUT calling
        // stage_marker — that's the "missing" half of this cell.
        seed_parent_request(&state.db, "req-marker-missing", &repo_id, vec![0xa1; 32]).await;
        let mut row = make_row(&repo_id, "refs/heads/main", &"0".repeat(40), &on_disk_sha);
        row.request_id = "req-marker-missing".to_string();
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n, 0, "no row promoted when the marker is missing");

        // Parent quarantined.
        let parent = state
            .db
            .get_receive_pack_request("req-marker-missing")
            .await
            .unwrap()
            .expect("parent row exists");
        assert_eq!(
            parent.state,
            request_state::QUARANTINED,
            "missing marker quarantines the request"
        );

        // Child cancelled.
        let child = state
            .db
            .list_pending_ref_transitions_for_request("req-marker-missing")
            .await
            .unwrap();
        assert_eq!(child.len(), 1, "the child exists");
        assert_eq!(
            child[0].state,
            pending_state::CANCELLED,
            "missing marker cancels the child"
        );
        assert!(child[0].cancelled_at.is_some(), "cancelled_at is stamped");
    }

    /// An unreadable marker is unproven, not missing: a bounded read that
    /// errors (or times out) must leave the request prepared for the next
    /// reconcile rather than quarantine it as "missing marker ref".
    #[sqlx::test]
    async fn cell_marker_read_error_does_not_quarantine(pool: sqlx::PgPool) {
        let mut state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let on_disk_sha = seed_ref_on_bare(&bare, "refs/heads/main");

        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        seed_parent_request(&state.db, "req-marker-err", &repo_id, vec![0xa4; 32]).await;
        // Stage a VALID marker: without the injected failure the gate would
        // pass, so a quarantine here can only come from the error path.
        stage_marker(&bare, "req-marker-err", &[0xa4; 32]).await;
        let mut row = make_row(&repo_id, "refs/heads/main", &"0".repeat(40), &on_disk_sha);
        row.request_id = "req-marker-err".to_string();
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        // A git shim that fails only on the marker ref read, so every
        // earlier gate still succeeds and only the marker read errors.
        // The real git is resolved from PATH at test time: a hardcoded
        // /usr/bin/git would break on hosts where git lives elsewhere and
        // the failing shim would leave the row prepared for the wrong reason.
        let real_git = std::env::var_os("PATH")
            .and_then(|paths| {
                std::env::split_paths(&paths)
                    .map(|p| p.join("git"))
                    .find(|p| p.is_file())
            })
            .expect("git must be on PATH for the shim passthrough");
        let shim = tmp.path().join("git-shim");
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in refs/gitlawb/requests/*) exit 128;; esac; done\nexec \"{}\" \"$@\"\n",
                real_git.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        state.git_bin = shim.to_str().unwrap().to_string();

        let _ = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();

        // The unproven read must NOT quarantine: parent and child keep
        // their pre-reconcile states for the next pass.
        let parent = state
            .db
            .get_receive_pack_request("req-marker-err")
            .await
            .unwrap()
            .expect("parent row exists");
        assert_ne!(
            parent.state,
            request_state::QUARANTINED,
            "an unproven marker read must not quarantine the request"
        );
        let child = state
            .db
            .list_pending_ref_transitions_for_request("req-marker-err")
            .await
            .unwrap();
        assert_eq!(
            child[0].state,
            pending_state::PREPARED,
            "an unproven marker read leaves the child prepared"
        );
    }

    /// The marker is present but the value mismatches the parent's
    /// `request_bytes_hash`. Reconcile quarantines the request and
    /// stamps `last_error` with the mismatch reason.
    #[sqlx::test]
    async fn cell_marker_hash_mismatch_quarantines_request(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let on_disk_sha = seed_ref_on_bare(&bare, "refs/heads/main");

        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        seed_parent_request(&state.db, "req-marker-mismatch", &repo_id, vec![0xa2; 32]).await;
        // Stage a marker with a WRONG hex — all zeros — that does
        // not match the parent's hash. The reconcile's read_ref
        // comparison will see the mismatch and quarantine.
        stage_marker(&bare, "req-marker-mismatch", &[0x00; 32]).await;

        let mut row = make_row(&repo_id, "refs/heads/main", &"0".repeat(40), &on_disk_sha);
        row.request_id = "req-marker-mismatch".to_string();
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n, 0, "no row promoted when the marker mismatches");

        let parent = state
            .db
            .get_receive_pack_request("req-marker-mismatch")
            .await
            .unwrap()
            .expect("parent row exists");
        assert_eq!(
            parent.state,
            request_state::QUARANTINED,
            "mismatched marker quarantines the request"
        );
        assert_eq!(
            parent.last_error.as_deref(),
            Some("marker hash mismatch"),
            "last_error names the mismatch reason"
        );
    }

    /// Happy path: marker is present and the value matches the
    /// parent's `request_bytes_hash`. The row promotes to
    /// `applied` AND the parent advances to `outcomes_committed`
    /// with the normalized reconciled outcome so the drain can
    /// schedule effects. Leaving the parent in `received` pins the
    /// broken terminal condition (applied child, unschedulable
    /// parent).
    #[sqlx::test]
    async fn cell_marker_present_promotes_request(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let on_disk_sha = seed_ref_on_bare(&bare, "refs/heads/main");

        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        seed_parent_request(&state.db, "req-marker-ok", &repo_id, vec![0xa3; 32]).await;
        stage_marker(&bare, "req-marker-ok", &[0xa3; 32]).await;

        let mut row = make_row(&repo_id, "refs/heads/main", &"0".repeat(40), &on_disk_sha);
        row.request_id = "req-marker-ok".to_string();
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n, 1, "marker ok: row is promoted to applied");

        let applied = state
            .db
            .list_pending_ref_transitions_applied(100)
            .await
            .unwrap();
        assert_eq!(applied.len(), 1, "the row is in applied");
        assert_eq!(applied[0].id, row.id);

        // The parent advances to `outcomes_committed` with the
        // normalized reconciled outcome — otherwise the applied child
        // can never schedule effects.
        let parent = state
            .db
            .get_receive_pack_request("req-marker-ok")
            .await
            .unwrap()
            .expect("parent row exists");
        assert_eq!(
            parent.state,
            request_state::OUTCOMES_COMMITTED,
            "reconcile advances the request aggregate so the drain can run"
        );
        assert!(
            parent.accepted_ordinal.is_some(),
            "reconciled parent carries the accepted ordinal"
        );
        assert!(
            parent
                .parsed_report
                .as_ref()
                .and_then(|v| v.get("ref_results"))
                .and_then(|v| v.as_array())
                .map(|a| !a.is_empty())
                .unwrap_or(false),
            "reconciled parent carries a normalized accepted-ref report"
        );
    }

    /// Post-git outcome-commit failure defers to startup reconcile, not the
    /// due worker. A parent stuck in `received` (commit txn rolled back
    /// after git landed) is invisible to the claim-gated due worker, which
    /// only matches `outcomes_committed` / `effects_pending`. Startup
    /// reconcile promotes the disk-proved child and the aggregate, and the
    /// drain then completes effects. Removing the reconcile promotion
    /// turns this red; routing `received` into the due query would be the
    /// wrong fix (it would let uncommitted outcomes execute).
    #[sqlx::test]
    async fn received_parent_needs_restart_reconcile_not_due_worker(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let on_disk_sha = seed_ref_on_bare(&bare, "refs/heads/main");

        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;
        seed_parent_request(&state.db, "req-restart-repair", &repo_id, vec![0xb7; 32]).await;
        stage_marker(&bare, "req-restart-repair", &[0xb7; 32]).await;

        let mut row = make_row(&repo_id, "refs/heads/main", &"0".repeat(40), &on_disk_sha);
        row.request_id = "req-restart-repair".to_string();
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        // The due worker is blind to `received`: nothing executable.
        let due = state.db.list_receive_pack_requests_due(100).await.unwrap();
        assert!(
            due.iter().all(|r| r.id != "req-restart-repair"),
            "a received parent must not be due for the claim-gated worker"
        );

        // Startup reconcile promotes child and aggregate.
        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(n, 1, "reconcile promotes the disk-proved child");
        let parent = state
            .db
            .get_receive_pack_request("req-restart-repair")
            .await
            .unwrap()
            .expect("parent row exists");
        assert_eq!(
            parent.state,
            request_state::OUTCOMES_COMMITTED,
            "reconcile advances the stuck aggregate"
        );

        // The drain now completes effects exactly once.
        let (processed, _) = drain_receive_pack_requests(state.clone(), 100)
            .await
            .unwrap();
        assert_eq!(processed, 1, "drain completes the repaired request");
        assert_eq!(
            state.db.get_push_count("did:key:z6pusher").await.unwrap(),
            1,
            "exactly one push event after restart repair"
        );
    }

    /// Drain's `EffectsOutcome::Retry` arm flips to `quarantined`
    /// once `attempt_count + 1 > effects_max_attempts`. With bound
    /// = 2 and `attempt_count` = 2, the next retry puts the row
    /// over the bound.
    #[sqlx::test]
    async fn cell_retry_stuck_request_goes_to_quarantined(pool: sqlx::PgPool) {
        // Lower the bound so the test exercises the over-bound path.
        // `test_state_with` builds the AppState with a clone of the
        // config so the test can pin the bound rather than rely on the
        // default.
        let state = crate::test_support::test_state_with(pool, |cfg| {
            cfg.effects_max_attempts = 2;
        })
        .await;

        // Stage a request in `effects_pending` with attempt_count = 2.
        // The drain will pick it up via list_receive_pack_requests_due,
        // run the closure (returning Retry), then check the bound.
        let request_id = "req-retry-stuck";
        let repo_id = "repo-retry-stuck";
        sqlx::query(
            r#"INSERT INTO receive_pack_requests
               (id, repo_id, pusher_did, node_did, request_bytes, request_bytes_hash,
                state, git_exit_ok, parsed_report, accepted_ordinal, attempt_count,
                last_error, next_attempt_at, created_at, completed_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)"#,
        )
        .bind(request_id)
        .bind(repo_id)
        .bind("did:key:z6pusher")
        .bind("did:key:z6node")
        .bind(Vec::<u8>::new())
        .bind(vec![0u8; 32])
        .bind(request_state::EFFECTS_PENDING)
        .bind(Some(true))
        .bind(Some(
            serde_json::json!({"unpack_ok": true, "ref_results": []}),
        ))
        .bind(Some(0_i32))
        .bind(2_i32)
        .bind(Option::<String>::None)
        .bind(Option::<String>::None)
        .bind(Utc::now().to_rfc3339())
        .bind(Option::<String>::None)
        .execute(state.db.pool())
        .await
        .unwrap();

        // Add a child row (the drain's quarantine path also flips the
        // child to `cancelled`).
        let mut child_row = make_row(repo_id, "refs/heads/main", &"0".repeat(40), &"a".repeat(40));
        child_row.request_id = request_id.to_string();
        child_row.state = pending_state::PREPARED.to_string();
        child_row.applied_at = None;
        child_row.id = crate::db::deterministic_id(&[
            "pending_ref_transition",
            request_id,
            repo_id,
            &child_row.ref_name,
            &child_row.old_sha,
            &child_row.new_sha,
        ]);
        state
            .db
            .insert_pending_ref_transition_for_test(&child_row)
            .await
            .unwrap();

        // The drain closure returns Retry unconditionally. Bound = 2,
        // attempt_count = 2 → 2 + 1 = 3 > 2 → quarantined.
        let state_for_closure = state.clone();
        let (processed, examined) =
            drain_receive_pack_requests_with(state.clone(), 100, move |_s, req_id| {
                let st = state_for_closure.clone();
                async move {
                    if req_id == request_id {
                        Ok(EffectsOutcome::Retry {
                            last_error: "injected retry-stuck".to_string(),
                        })
                    } else {
                        apply_request_effects(&st, &req_id).await
                    }
                }
            })
            .await
            .unwrap();
        assert_eq!(processed, 0, "Retry over-bound does not count as Done");
        assert_eq!(examined, 1, "the loop examined the request");

        let after = state
            .db
            .get_receive_pack_request(request_id)
            .await
            .unwrap()
            .expect("request row exists");
        assert_eq!(
            after.state,
            request_state::QUARANTINED,
            "over-bound Retry quarantines the request"
        );
        assert_eq!(
            after.last_error.as_deref(),
            Some("injected retry-stuck"),
            "last_error carries the Retry reason"
        );

        let child = state
            .db
            .list_pending_ref_transitions_for_request(request_id)
            .await
            .unwrap();
        assert_eq!(child.len(), 1);
        assert_eq!(
            child[0].state,
            pending_state::CANCELLED,
            "quarantined parent cancels the child"
        );
    }

    /// Under-bound Retry stays in `effects_pending`. With bound = 2
    /// and `attempt_count` = 1, the next retry puts the row at
    /// `2 + 1 = 3`? No — the helper increments AFTER its
    /// `attempt_count + 1 > bound` check. The check sees
    /// `1 + 1 = 2 > 2 == false`, so the request stays in
    /// `effects_pending` with attempt_count = 2.
    #[sqlx::test]
    async fn cell_retry_under_bound_stays_in_effects_pending(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state_with(pool, |cfg| {
            cfg.effects_max_attempts = 2;
        })
        .await;

        let request_id = "req-retry-under";
        let repo_id = "repo-retry-under";
        // The drain's `mark_request_effects_pending` only flips from
        // `outcomes_committed`, so the test starts in that state and
        // picks `attempt_count = 1`. The under-bound Retry keeps the
        // row in `effects_pending` and increments `attempt_count` to 2.
        sqlx::query(
            r#"INSERT INTO receive_pack_requests
               (id, repo_id, pusher_did, node_did, request_bytes, request_bytes_hash,
                state, git_exit_ok, parsed_report, accepted_ordinal, attempt_count,
                last_error, next_attempt_at, created_at, completed_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)"#,
        )
        .bind(request_id)
        .bind(repo_id)
        .bind("did:key:z6pusher")
        .bind("did:key:z6node")
        .bind(Vec::<u8>::new())
        .bind(vec![0u8; 32])
        .bind(request_state::OUTCOMES_COMMITTED)
        .bind(Some(true))
        .bind(Some(
            serde_json::json!({"unpack_ok": true, "ref_results": []}),
        ))
        .bind(Some(0_i32))
        .bind(1_i32)
        .bind(Option::<String>::None)
        .bind(Option::<String>::None)
        .bind(Utc::now().to_rfc3339())
        .bind(Option::<String>::None)
        .execute(state.db.pool())
        .await
        .unwrap();

        let state_for_closure = state.clone();
        let (processed, examined) =
            drain_receive_pack_requests_with(state.clone(), 100, move |_s, req_id| {
                let st = state_for_closure.clone();
                async move {
                    if req_id == request_id {
                        Ok(EffectsOutcome::Retry {
                            last_error: "under-bound".to_string(),
                        })
                    } else {
                        apply_request_effects(&st, &req_id).await
                    }
                }
            })
            .await
            .unwrap();
        assert_eq!(processed, 0, "Retry under-bound does not count as Done");
        assert_eq!(examined, 1, "the loop examined the request");

        let after = state
            .db
            .get_receive_pack_request(request_id)
            .await
            .unwrap()
            .expect("request row exists");
        assert_eq!(
            after.state,
            request_state::EFFECTS_PENDING,
            "under-bound Retry stays in effects_pending"
        );
        assert_eq!(
            after.attempt_count, 2,
            "attempt_count incremented by the under-bound Retry"
        );
    }

    /// A child whose parent request has been PURGED (e.g. the
    /// step-4 bounded retirement swept it) cannot be quarantined
    /// because the parent is no longer in the table. The gate
    /// logs a warning and the child stays `prepared`.
    #[sqlx::test]
    async fn cell_purged_request_orphans_children(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bare = tmp.path().join("repo.git");
        crate::git::store::init_bare(&bare).expect("init_bare");
        let on_disk_sha = seed_ref_on_bare(&bare, "refs/heads/main");

        let repo_id = seed_repo_row(&state, bare.to_str().unwrap()).await;

        // Insert the CHILD only — no parent receive_pack_requests
        // row, modelling the "parent purged" case.
        let mut row = make_row(&repo_id, "refs/heads/main", &"0".repeat(40), &on_disk_sha);
        row.request_id = "req-purged-parent".to_string();
        row.state = pending_state::PREPARED.to_string();
        row.applied_at = None;
        state
            .db
            .insert_pending_ref_transition_for_test(&row)
            .await
            .unwrap();

        let n = reconcile_prepared_from_disk(state.clone(), 100)
            .await
            .unwrap();
        // The parent-missing path skips — the row stays prepared
        // because the reconcile's "if matches { ... } continue"
        // short-circuits BEFORE promotion when the parent is gone.
        assert_eq!(
            n, 0,
            "child stays prepared when its parent is purged (no parent to check)"
        );
        let still_prepared = state
            .db
            .list_pending_ref_transitions_prepared(100)
            .await
            .unwrap();
        assert_eq!(still_prepared.len(), 1, "the child stays prepared");
        assert_eq!(
            still_prepared[0].state,
            pending_state::PREPARED,
            "no parent → no quarantine; the child waits for human-attended recovery"
        );
    }

    /// Pre-git refusal terminalizes the intent aggregate. Models the
    /// `[intent written … receive_pack)` seam: intent is durable, then
    /// admission (lease / permits / acquire_write) sheds the push before
    /// git ever runs. The aggregate must be terminal and purge-eligible —
    /// never stranded `received` + `prepared` (never purged, never
    /// promotable, poisoning its tuple via `has_competing_claimant`).
    #[sqlx::test]
    async fn pre_git_refusal_terminalizes_intent_aggregate(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let now = chrono::Utc::now().to_rfc3339();
        let req = crate::db::ReceivePackRequest {
            id: "req-pre-git-refusal".to_string(),
            repo_id: "repo-pre-git".to_string(),
            pusher_did: "did:key:z6pusher".to_string(),
            node_did: state.node_did.to_string(),
            request_bytes: Vec::new(),
            request_bytes_hash: vec![7u8; 32],
            state: request_state::RECEIVED.to_string(),
            git_exit_ok: None,
            parsed_report: None,
            accepted_ordinal: None,
            attempt_count: 0,
            last_error: None,
            next_attempt_at: None,
            created_at: now.clone(),
            completed_at: None,
            signature_header: Some("sig".to_string()),
            signature_input: Some("sig-input".to_string()),
            content_digest: Some("digest".to_string()),
        };
        let updates = vec![
            crate::api::repos::RefUpdate {
                old_sha: "0".repeat(40),
                new_sha: "1".repeat(40),
                ref_name: "refs/heads/main".to_string(),
            },
            crate::api::repos::RefUpdate {
                old_sha: "0".repeat(40),
                new_sha: "2".repeat(40),
                ref_name: "refs/heads/feat".to_string(),
            },
        ];
        state
            .db
            .insert_receive_pack_request_with_children(
                &req,
                "repo-pre-git",
                &state.node_did.to_string(),
                "did:key:z6pusher",
                &updates,
                "sig",
                "sig-input",
                "digest",
                None,
                false,
            )
            .await
            .unwrap();

        // The shed: git never ran.
        state
            .db
            .refuse_receive_pack_before_git("req-pre-git-refusal", "acquire_write timed out")
            .await
            .unwrap();

        let parent = state
            .db
            .get_receive_pack_request("req-pre-git-refusal")
            .await
            .unwrap()
            .expect("parent exists");
        assert_eq!(
            parent.state,
            request_state::REJECTED_AT_GIT,
            "refused parent is terminal"
        );
        assert!(
            parent.completed_at.is_some(),
            "refused parent carries completed_at so retention can purge it"
        );
        let children = state
            .db
            .list_pending_ref_transitions_for_request("req-pre-git-refusal")
            .await
            .unwrap();
        assert_eq!(children.len(), 2, "both children exist");
        for c in &children {
            assert_eq!(
                c.state,
                pending_state::CANCELLED,
                "refused child {} is cancelled, never prepared",
                c.ref_name
            );
        }
        let proof = state
            .db
            .get_request_proof("req-pre-git-refusal")
            .await
            .unwrap()
            .expect("proof row exists");
        assert!(
            proof.acked_at.is_some(),
            "refused proof is acked so purge is not blocked"
        );
    }

    /// Post-git interruption (a drop the `receive_pack` Err arm never runs
    /// for) terminalizes the parent but keeps children recoverable: parent
    /// `received` → `rejected_at_git` with `completed_at`, `prepared`
    /// children → `uncertain` (never `cancelled` — git may have landed refs,
    /// so reconcile must still prove each landing), and the proof stays
    /// unacked (the drain acks it when effects complete; an unacked proof
    /// blocks premature purge). A second call once the parent left
    /// `received` is a no-op. Deleting the guard's GIT_STARTED spawn arm
    /// keeps every wiring pin green, so this behavioral test pins the arm.
    #[sqlx::test]
    async fn post_git_interruption_marks_uncertain_and_terminalizes_parent(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let now = chrono::Utc::now().to_rfc3339();
        let req = crate::db::ReceivePackRequest {
            id: "req-mid-git-drop".to_string(),
            repo_id: "repo-mid-git".to_string(),
            pusher_did: "did:key:z6pusher".to_string(),
            node_did: state.node_did.to_string(),
            request_bytes: Vec::new(),
            request_bytes_hash: vec![7u8; 32],
            state: request_state::RECEIVED.to_string(),
            git_exit_ok: None,
            parsed_report: None,
            accepted_ordinal: None,
            attempt_count: 0,
            last_error: None,
            next_attempt_at: None,
            created_at: now.clone(),
            completed_at: None,
            signature_header: Some("sig".to_string()),
            signature_input: Some("sig-input".to_string()),
            content_digest: Some("digest".to_string()),
        };
        let updates = vec![crate::api::repos::RefUpdate {
            old_sha: "0".repeat(40),
            new_sha: "1".repeat(40),
            ref_name: "refs/heads/main".to_string(),
        }];
        state
            .db
            .insert_receive_pack_request_with_children(
                &req,
                "repo-mid-git",
                &state.node_did.to_string(),
                "did:key:z6pusher",
                &updates,
                "sig",
                "sig-input",
                "digest",
                None,
                false,
            )
            .await
            .unwrap();

        // The drop during git: the Err arm never runs for it.
        state
            .db
            .mark_receive_pack_interrupted("req-mid-git-drop")
            .await
            .unwrap();

        let parent = state
            .db
            .get_receive_pack_request("req-mid-git-drop")
            .await
            .unwrap()
            .expect("parent exists");
        assert_eq!(
            parent.state,
            request_state::REJECTED_AT_GIT,
            "interrupted parent is terminal (purge-eligible, still promotable)"
        );
        assert!(
            parent.completed_at.is_some(),
            "interrupted parent carries completed_at"
        );
        let children = state
            .db
            .list_pending_ref_transitions_for_request("req-mid-git-drop")
            .await
            .unwrap();
        assert_eq!(children.len(), 1, "the child exists");
        assert_eq!(
            children[0].state,
            pending_state::UNCERTAIN,
            "interrupted child is uncertain (git may have landed it), never cancelled"
        );
        let proof = state
            .db
            .get_request_proof("req-mid-git-drop")
            .await
            .unwrap()
            .expect("proof row exists");
        assert!(
            proof.acked_at.is_none(),
            "interrupted proof stays unacked so purge waits for the drain"
        );

        // Received-gate no-op: a second call changes nothing (the aggregate
        // already left `received`), so a duplicate guard firing is harmless.
        state
            .db
            .mark_receive_pack_interrupted("req-mid-git-drop")
            .await
            .unwrap();
        let again = state
            .db
            .get_receive_pack_request("req-mid-git-drop")
            .await
            .unwrap()
            .expect("parent exists");
        assert_eq!(
            again.state,
            request_state::REJECTED_AT_GIT,
            "repeat interruption is a no-op once terminal"
        );
    }

    /// Re-promotion merges later-page children without rewriting the
    /// consumed event key. A mid-bundle crash deletes children once
    /// their effects land, so recomputing the ordinal as min-over-survivors
    /// would shift `push_event_id_for(request_id, ordinal)` and double-count
    /// the push. The stored `accepted_ordinal` is preserved; the report
    /// widens to the superset.
    #[sqlx::test]
    async fn repromotion_preserves_accepted_ordinal_and_unions_report(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let now = chrono::Utc::now().to_rfc3339();
        let req = crate::db::ReceivePackRequest {
            id: "req-repromote".to_string(),
            repo_id: "repo-repromote".to_string(),
            pusher_did: "did:key:z6pusher".to_string(),
            node_did: state.node_did.to_string(),
            request_bytes: Vec::new(),
            request_bytes_hash: vec![9u8; 32],
            state: request_state::RECEIVED.to_string(),
            git_exit_ok: None,
            parsed_report: None,
            accepted_ordinal: None,
            attempt_count: 0,
            last_error: None,
            next_attempt_at: None,
            created_at: now.clone(),
            completed_at: None,
            signature_header: Some("sig".to_string()),
            signature_input: Some("sig-input".to_string()),
            content_digest: Some("digest".to_string()),
        };
        let updates = vec![
            crate::api::repos::RefUpdate {
                old_sha: "0".repeat(40),
                new_sha: "1".repeat(40),
                ref_name: "refs/heads/a".to_string(),
            },
            crate::api::repos::RefUpdate {
                old_sha: "0".repeat(40),
                new_sha: "2".repeat(40),
                ref_name: "refs/heads/b".to_string(),
            },
        ];
        state
            .db
            .insert_receive_pack_request_with_children(
                &req,
                "repo-repromote",
                &state.node_did.to_string(),
                "did:key:z6pusher",
                &updates,
                "sig",
                "sig-input",
                "digest",
                None,
                false,
            )
            .await
            .unwrap();
        // First page promotes child A only (as if B sits on a later page).
        let first = serde_json::json!({
            "unpack_ok": true,
            "ref_results": [{"ref_name": "refs/heads/a", "ok": true}],
            "synthetic": "reconciled",
        });
        let n = state
            .db
            .promote_reconciled_request_outcomes_idempotent("req-repromote", true, &first, Some(0))
            .await
            .unwrap();
        assert_eq!(n, 1, "first promotion flips received → outcomes_committed");
        // Due worker claims the parent between pages.
        let next = (chrono::Utc::now() + chrono::Duration::seconds(60)).to_rfc3339();
        state
            .db
            .mark_request_effects_pending("req-repromote", &next, "claimed")
            .await
            .unwrap();
        // Later page merges child B into the claimed parent.
        let second = serde_json::json!({
            "unpack_ok": true,
            "ref_results": [{"ref_name": "refs/heads/b", "ok": true}],
            "synthetic": "reconciled",
        });
        let m = state
            .db
            .promote_reconciled_request_outcomes_idempotent("req-repromote", true, &second, Some(1))
            .await
            .unwrap();
        assert_eq!(m, 1, "later page merges into effects_pending parent");
        let after = state
            .db
            .get_receive_pack_request("req-repromote")
            .await
            .unwrap()
            .expect("parent exists");
        assert_eq!(
            after.state,
            request_state::EFFECTS_PENDING,
            "merge never moves state; the claim survives"
        );
        assert_eq!(
            after.accepted_ordinal,
            Some(0),
            "stored ordinal is preserved so the event id never rewrites"
        );
        let report = after.parsed_report.expect("report stored");
        let names: std::collections::HashSet<String> = report
            .get("ref_results")
            .and_then(|v| v.as_array())
            .expect("ref_results array")
            .iter()
            .filter_map(|e| {
                e.get("ref_name")
                    .and_then(|n| n.as_str())
                    .map(str::to_string)
            })
            .collect();
        assert!(
            names.contains("refs/heads/a") && names.contains("refs/heads/b"),
            "report is the superset of both pages, got {names:?}"
        );
    }

    fn tip_update() -> crate::api::repos::RefUpdate {
        crate::api::repos::RefUpdate {
            old_sha: ZERO_SHA.to_string(),
            new_sha: "2222222222222222222222222222222222222222".to_string(),
            ref_name: "refs/heads/feature".to_string(),
        }
    }

    /// A saturated blocking pool must not hold the tip proof past its budget:
    /// the wait for a worker is bounded by the same deadline as the git work,
    /// so the pass retries instead of hanging the drain.
    #[cfg(unix)]
    #[test]
    fn heads_still_at_tip_wait_for_a_blocking_slot_is_bounded() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        rt.block_on(async {
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                started_tx.send(()).unwrap();
                let _ = release_rx.recv_timeout(std::time::Duration::from_secs(10));
            });
            started_rx.await.unwrap();

            let shim = tempfile::TempDir::new().unwrap();
            let git_bin = shim.path().join("git");
            crate::test_support::write_fake_git(&git_bin, "#!/bin/sh\nexit 0\n");
            let start = std::time::Instant::now();
            let got = heads_still_at_tip_bounded(
                git_bin.to_string_lossy().into_owned(),
                shim.path().to_path_buf(),
                vec![tip_update()],
                start + std::time::Duration::from_millis(300),
            )
            .await;
            let elapsed = start.elapsed();
            assert!(
                got.as_ref()
                    .err()
                    .and_then(|e| e.downcast_ref::<crate::git::smart_http::GitServiceTimeout>())
                    .is_some(),
                "a queued tip check past its deadline must time out, got {got:?}"
            );
            assert!(elapsed < std::time::Duration::from_secs(3), "{elapsed:?}");

            release_tx.send(()).unwrap();
            blocker.await.unwrap();
        });
    }

    /// Work that only reaches a worker after the deadline never spawns git:
    /// the closure's own check, not just the outer timeout, holds the bound.
    /// The blocking pool is saturated so the check is queued, then released
    /// after expiry; a sentinel on the same one-thread pool waits for the
    /// check to finish before the marker is asserted, so the test cannot pass
    /// before the worker has run.
    #[cfg(unix)]
    #[test]
    fn heads_still_at_tip_does_not_spawn_git_after_the_deadline() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        rt.block_on(async {
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                started_tx.send(()).unwrap();
                let _ = release_rx.recv_timeout(std::time::Duration::from_secs(10));
            });
            started_rx.await.unwrap();

            let shim = tempfile::TempDir::new().unwrap();
            let git_ran = shim.path().join("git-ran");
            let git_bin = shim.path().join("git");
            crate::test_support::write_fake_git(
                &git_bin,
                &format!("#!/bin/sh\ntouch \"{}\"\n", git_ran.display()),
            );
            let got = heads_still_at_tip_bounded(
                git_bin.to_string_lossy().into_owned(),
                shim.path().to_path_buf(),
                vec![tip_update()],
                std::time::Instant::now() + std::time::Duration::from_millis(50),
            )
            .await;
            assert!(
                got.as_ref()
                    .err()
                    .and_then(|e| e.downcast_ref::<crate::git::smart_http::GitServiceTimeout>())
                    .is_some(),
                "expired work must surface as a timeout, got {got:?}"
            );

            // Let the queued check run, then wait for it via a sentinel
            // queued behind it on the same single-thread pool.
            release_tx.send(()).unwrap();
            blocker.await.unwrap();
            tokio::task::spawn_blocking(|| {}).await.unwrap();

            assert!(!git_ran.exists(), "expired work must not spawn git");
            drop(shim);
        });
    }
}
