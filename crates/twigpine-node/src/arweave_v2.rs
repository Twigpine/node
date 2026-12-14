//! Durable upload of signed ref anchors.

use std::future::Future;
use std::time::Duration;

use anyhow::{Context, Result};
use reqwest::{Client, StatusCode, Url};
use serde_json::Value;
use twigpine_core::identity::Keypair;
use twigpine_core::ref_anchor::{self, RefCertificate};

use crate::db::{normalize_owner_key, RecordAnchorInput, RepoRecord, SignedAnchorJob};
use crate::state::AppState;

const ATTEMPTS: u32 = 3;
const WORKER_INTERVAL: Duration = Duration::from_secs(2);
const MAX_RECEIPT_BYTES: usize = 16 * 1024;

pub(crate) async fn public_anchor_repo(state: &AppState, id: &str) -> Result<Option<RepoRecord>> {
    let Some(repo) = state.db.get_repo_by_id(id).await? else {
        return Ok(None);
    };
    if !repo.is_public
        || repo.is_mirror_row()
        || state.db.is_repo_quarantined(id).await?
        || !state.db.list_visibility_rules(id).await?.is_empty()
    {
        return Ok(None);
    }
    Ok(Some(repo))
}

fn slug(repo: &RepoRecord) -> String {
    format!("{}/{}", normalize_owner_key(&repo.owner_did), repo.name)
}

pub(crate) fn sign_anchor(
    repo: &RepoRecord,
    cert: &RefCertificate,
    keypair: &Keypair,
) -> Result<(String, Vec<u8>)> {
    ref_anchor::sign(cert, &slug(repo), &repo.owner_did, keypair)
}

fn http_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw)?;
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.query().is_none(),
        "expected an HTTP(S) URL without credentials, query or fragment"
    );
    Ok(url)
}

pub(crate) fn validate_config(bundler: &str, gateway: &str) -> Result<()> {
    if !bundler.is_empty() {
        http_url(bundler).context("invalid ref-anchor bundler URL")?;
        http_url(gateway).context("invalid Arweave gateway URL")?;
    }
    Ok(())
}

pub(crate) fn upload_client() -> reqwest::Result<Client> {
    Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
}

pub(crate) async fn run_worker(state: AppState) {
    let mut shutdown = state.subscribe_shutdown();
    let mut interval = tokio::time::interval(WORKER_INTERVAL);
    let client = upload_client().expect("build operator bundler HTTP client");
    let issuer = state.node_did.to_string();
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = interval.tick() => {}
        }
        match state.db.pending_signed_anchors(&issuer).await {
            Ok(jobs) => {
                for job in jobs {
                    tokio::select! {
                        _ = shutdown.changed() => return,
                        result = upload(&state, &client, &job) => {
                            if let Err(error) = result {
                                tracing::warn!(job = %job.id, item = %job.item_id, %error, "ref anchor upload failed");
                            }
                        }
                    }
                }
            }
            Err(error) => tracing::warn!(%error, "listing pending ref anchors failed"),
        }
    }
}

pub(crate) async fn upload(state: &AppState, client: &Client, job: &SignedAnchorJob) -> Result<()> {
    let url = http_url(&state.config.bundler_url)?;
    let epoch = match state.db.repo_policy_epoch(&job.repo_id).await {
        Ok(epoch) => epoch,
        Err(_) => {
            return state
                .db
                .set_signed_anchor_status(
                    &job.id,
                    "pending",
                    "pending",
                    "could not read repo policy epoch",
                )
                .await;
        }
    };
    let cert = match ref_anchor::verify(&job.item_bytes, &job.item_id, &state.node_did) {
        Ok(cert) if cert.repo_id == job.repo_id => cert,
        _ => {
            return state
                .db
                .set_signed_anchor_status(&job.id, "pending", "failed", "invalid signed ref anchor")
                .await
        }
    };

    for attempt in 0..ATTEMPTS {
        let repo = match upload_policy(state, &job.repo_id, epoch).await {
            Ok(Some(repo)) => repo,
            Ok(None) => {
                return state
                    .db
                    .set_signed_anchor_status(
                        &job.id,
                        "pending",
                        "skipped",
                        "repo policy changed or not fully public",
                    )
                    .await;
            }
            Err(_) => {
                return state
                    .db
                    .set_signed_anchor_status(
                        &job.id,
                        "pending",
                        "pending",
                        "could not recheck repo policy",
                    )
                    .await;
            }
        };
        // Check the epoch as part of the claim, then POST without another policy read.
        let Some(claimed_at) = state.db.claim_signed_anchor(&job.id, epoch).await? else {
            return Ok(());
        };
        let result = client
            .post(url.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(job.item_bytes.clone())
            .send()
            .await;
        let response = match result {
            // Connect errors occur before the HTTP request is dispatched. A
            // timeout or error receiving its response is not absence evidence.
            Err(error) if error.is_connect() && attempt + 1 < ATTEMPTS => {
                let released = release_unsent_with_recovery(state, &job.id, &claimed_at).await;
                if !released {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(250 << attempt)).await;
                continue;
            }
            Err(error) => {
                let (status, reason) = if error.is_connect() {
                    ("failed", "could not connect to bundler")
                } else {
                    ("uncertain", "bundler response not received")
                };
                return state
                    .db
                    .set_signed_anchor_status(&job.id, "uncertain", status, reason)
                    .await;
            }
            Ok(response) => response,
        };
        let receipt = match response.status() {
            StatusCode::OK => match read_receipt(response, &job.item_id).await {
                Ok(receipt) => receipt,
                Err(error) => {
                    return state
                        .db
                        .set_signed_anchor_status(
                            &job.id,
                            "uncertain",
                            "uncertain",
                            &error.to_string(),
                        )
                        .await;
                }
            },
            // Turbo documents 202 as already received, but it carries no
            // item ID or receipt. Leave it for independent verification.
            status => {
                let state_name = if matches!(
                    status,
                    StatusCode::BAD_REQUEST
                        | StatusCode::PAYMENT_REQUIRED
                        | StatusCode::UNAUTHORIZED
                        | StatusCode::FORBIDDEN
                        | StatusCode::PAYLOAD_TOO_LARGE
                        | StatusCode::UNSUPPORTED_MEDIA_TYPE
                ) {
                    "failed"
                } else {
                    "uncertain"
                };
                return state
                    .db
                    .set_signed_anchor_status(
                        &job.id,
                        "uncertain",
                        state_name,
                        &format!("bundler HTTP {status}"),
                    )
                    .await;
            }
        };
        let arweave_url = format!(
            "{}/{}",
            state.config.arweave_gateway.trim_end_matches('/'),
            job.item_id
        );
        let slug = slug(&repo);
        let input = RecordAnchorInput {
            repo: &slug,
            owner_did: &repo.owner_did,
            ref_name: &cert.ref_name,
            old_sha: &cert.old_sha,
            new_sha: &cert.new_sha,
            cid: None,
            irys_tx_id: &job.item_id,
            arweave_url: &arweave_url,
            node_did: &cert.node_did,
        };
        return record_receipt(state, &input, job, &receipt).await;
    }
    unreachable!("the final attempt always records an outcome")
}

async fn record_receipt(
    state: &AppState,
    input: &RecordAnchorInput<'_>,
    job: &SignedAnchorJob,
    receipt: &Value,
) -> Result<()> {
    if let Err(error) = retry_local(|| state.db.record_signed_anchor(input, job, receipt)).await {
        state
            .db
            .set_signed_anchor_status(
                &job.id,
                "uncertain",
                "uncertain",
                "could not record bundler receipt",
            )
            .await?;
        return Err(error.context("record bundler receipt without re-uploading"));
    }
    Ok(())
}

async fn release_unsent_with_recovery(state: &AppState, job_id: &str, claimed_at: &str) -> bool {
    let release = || state.db.release_unsent_anchor(job_id, claimed_at);
    let mut result = retry_local(release).await;
    loop {
        match result {
            Ok(released) => return released,
            Err(error) => {
                tracing::warn!(job = job_id, %error, "release of unsent ref anchor will retry");
                tokio::time::sleep(WORKER_INTERVAL).await;
                result = release().await;
            }
        }
    }
}

async fn retry_local<T, F>(mut operation: impl FnMut() -> F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    for attempt in 0..ATTEMPTS - 1 {
        if let Ok(value) = operation().await {
            return Ok(value);
        }
        tokio::time::sleep(Duration::from_millis(250 << attempt)).await;
    }
    operation().await
}

async fn upload_policy(state: &AppState, repo_id: &str, epoch: i64) -> Result<Option<RepoRecord>> {
    let Some(repo) = public_anchor_repo(state, repo_id).await? else {
        return Ok(None);
    };
    Ok((state.db.repo_policy_epoch(repo_id).await? == epoch).then_some(repo))
}

async fn read_receipt(mut response: reqwest::Response, item_id: &str) -> Result<Value> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("could not read bundler receipt")?
    {
        anyhow::ensure!(
            chunk.len() <= MAX_RECEIPT_BYTES - bytes.len(),
            "bundler receipt too large"
        );
        bytes.extend_from_slice(&chunk);
    }
    let receipt: Value = serde_json::from_slice(&bytes).context("invalid bundler receipt")?;
    anyhow::ensure!(
        receipt["id"].as_str() == Some(item_id),
        "bundler receipt item ID mismatch"
    );
    Ok(receipt)
}

/// Outcome of a gateway probe for a persisted `item_id`.
// Policy surface for the recovery slice: no construction on this
// head (the probe arrives with the provider contract); the unit
// test pins the rule meanwhile.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// The persisted item was served back with a verifiable envelope
    /// bound to the requested id. No re-upload allowed.
    Present,
    /// Trustworthy, protocol-defined proof the item was never
    /// accepted. Authorizes re-upload. The exact evidence that
    /// establishes this is defined by the provider contract in the
    /// vertical slice that introduces the probe — never by a
    /// mock-only body shape.
    DefinitivelyAbsent,
    /// Anything else: transport failure, oversized body, bad
    /// signature, id mismatch, ambiguous gateway response. The
    /// outbox stays non-terminal.
    Indeterminate,
}

impl ProbeOutcome {
    /// True iff the recovery code is allowed to spend another paid
    /// upload request. Only `DefinitivelyAbsent` qualifies.
    #[allow(dead_code)] // the recovery consumer lives in a later slice
    pub fn permits_reupload(self) -> bool {
        matches!(self, ProbeOutcome::DefinitivelyAbsent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only `DefinitivelyAbsent` authorizes a paid re-upload. This is
    /// the policy the reviewer named: collapsing any ambiguous outcome
    /// to absent spends a second immutable upload for the same
    /// transition.
    #[test]
    fn only_definitively_absent_authorizes_reupload() {
        assert!(!ProbeOutcome::Present.permits_reupload());
        assert!(ProbeOutcome::DefinitivelyAbsent.permits_reupload());
        assert!(!ProbeOutcome::Indeterminate.permits_reupload());
    }
}
