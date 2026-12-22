//! Requests to a node's keygraft endpoints. Everything a node answers here is
//! untrusted: bodies are size-capped and messages sanitized for the terminal.

use anyhow::{Context, Result};

use crate::keygraft_store;

/// A witnessing node's publish acknowledgment carries ML-DSA-65 receipts
/// (about 17 KiB after a rotation); the cap leaves headroom for larger future
/// key and receipt sizes without letting a hostile node stream an unbounded
/// body.
const MAX_PUBLISH_ACK_BYTES: usize = 64 * 1024;

pub(super) async fn publish_keygraft_log(
    node: &str,
    did: &str,
    envelopes: &[String],
) -> Result<()> {
    let client = crate::http::NodeClient::new(crate::http::keygraft_publish_base(node)?, None);
    let body = serde_json::to_vec(envelopes)?;
    anyhow::ensure!(
        body.len() <= keygraft_store::MAX_PUBLISH_BYTES,
        "keygraft identity log is {} bytes, over the node's 10 MiB publish limit; \
         rotate or compact the log before publishing",
        body.len()
    );
    let resp = client
        .post("/api/v1/identity/keygraft", &body)
        .await
        .context("failed to publish keygraft identity log")?;
    let status = resp.status();
    // Bound the body before buffering it: a configured (or hostile) node can
    // answer with far more than the short acknowledgment or error we need. A
    // witnessing node includes ML-DSA-65 receipts in the acknowledgment, which
    // lands around 17 KiB after a rotation, so the cap leaves headroom past
    // that rather than sitting just above it.
    let body = crate::http::read_body_capped_bytes(resp, MAX_PUBLISH_ACK_BYTES + 1).await;
    if !status.is_success() {
        let text = String::from_utf8_lossy(&body.bytes);
        let message = node_denial_message(&text);
        anyhow::bail!(
            "node rejected keygraft identity log ({status}): {}",
            crate::http::sanitize_node_msg(&message)
        );
    }
    anyhow::ensure!(
        !body.truncated,
        "node keygraft publish acknowledgment exceeds {MAX_PUBLISH_ACK_BYTES} bytes"
    );
    anyhow::ensure!(
        !body.read_failed,
        "could not read complete keygraft publish acknowledgment"
    );
    let text = String::from_utf8(body.bytes)
        .context("node keygraft publish acknowledgment is not valid UTF-8")?;
    // A 200 from a reverse proxy's default page is not publication. The node
    // acknowledges with the DID it committed the log for; require it before the
    // caller records the log as published and skips the POST next time.
    let ack: serde_json::Value = serde_json::from_str(&text)
        .context("node did not acknowledge the keygraft publish with JSON")?;
    let acked = ack["did"].as_str().ok_or_else(|| {
        anyhow::anyhow!("node acknowledgment for the keygraft publish has no DID")
    })?;
    anyhow::ensure!(
        acked == did,
        "node acknowledged the keygraft publish for {}, expected {did}",
        crate::http::sanitize_node_msg(acked)
    );
    Ok(())
}

/// Build the error for a non-success keygraft fetch response: read what
/// little of the body is worth reading, extract the node's message, and
/// sanitize it for the terminal.
async fn keygraft_fetch_denial(resp: reqwest::Response, what: &str) -> anyhow::Error {
    let status = resp.status();
    let text = crate::http::read_body_capped(resp, 8 * 1024).await.text;
    let message = node_denial_message(&text);
    anyhow::anyhow!(
        "node refused the {what} ({status}): {}",
        crate::http::sanitize_node_msg(&message)
    )
}

/// Extract a human-speakable message from a node's error body: the JSON
/// `message` field when present, else a capped prefix of the raw text.
fn node_denial_message(text: &str) -> String {
    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|body| body["message"].as_str().map(str::to_owned))
        .unwrap_or_else(|| text.chars().take(200).collect())
}

/// Fetch the node's published keygraft log for `did`. The log is
/// self-certifying, so a hostile or stale node cannot invent a valid one; the
/// caller verifies the chain before building on it.
pub(super) async fn fetch_keygraft_log(node: &str, did: &str) -> Result<Vec<String>> {
    let client = crate::http::NodeClient::new(crate::http::keygraft_chain_fetch_base(node)?, None);
    let segment = crate::http::path_segment(did)?;
    let resp = client
        .get(&format!("/api/v1/identity/{segment}/keygraft"))
        .await
        .context("failed to fetch the published keygraft identity log")?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        anyhow::bail!("the node has no published keygraft log for {did}");
    }
    if !status.is_success() {
        return Err(keygraft_fetch_denial(resp, "keygraft log fetch").await);
    }
    let envelopes: Vec<String> =
        crate::http::decode_success_json(resp, "keygraft log", keygraft_store::MAX_PUBLISH_BYTES)
            .await?;
    anyhow::ensure!(!envelopes.is_empty(), "node returned an empty keygraft log");
    Ok(envelopes)
}

/// The witness key endpoint's answer is small: one multibase public key plus
/// punctuation. Anything larger is a proxy error page, not a key.
const MAX_WITNESS_KEY_RESPONSE_BYTES: usize = 8 * 1024;
/// Receipts are ~7.3 KiB each in ML-DSA-65; the cap holds hundreds of them
/// (rotations, witness re-keying) without letting a hostile node stream an
/// unbounded body.
const MAX_RECEIPTS_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Fetch the witness public key a node advertises. This is discovery only:
/// the key proves nothing until the operator pins it out-of-band in
/// `trusted_witnesses`, since a key served by the same host as the receipts
/// anchors nothing independently.
pub(super) async fn fetch_keygraft_witness_key(node: &str) -> Result<String> {
    let client = crate::http::NodeClient::new(crate::http::keygraft_chain_fetch_base(node)?, None);
    let resp = client
        .get("/api/v1/identity/keygraft/witness")
        .await
        .context("failed to fetch the node's keygraft witness key")?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        anyhow::bail!("this node does not have a keygraft witness key configured");
    }
    if !status.is_success() {
        return Err(keygraft_fetch_denial(resp, "witness key fetch").await);
    }
    #[derive(serde::Deserialize)]
    struct WitnessKeyBody {
        witness: String,
    }
    let body: WitnessKeyBody = crate::http::decode_success_json(
        resp,
        "keygraft witness key",
        MAX_WITNESS_KEY_RESPONSE_BYTES,
    )
    .await?;
    // Validate before returning: a misconfigured proxy answering with garbage
    // must fail here, not surface later as a confusing verifier error.
    keygraft::keys::PublicKey::parse(&body.witness)
        .context("node advertised a witness key that does not parse")?;
    Ok(body.witness)
}

/// Fetch witness receipts for `did`, narrowed to `seqs` when non-empty: the
/// verifier only checks the binding and latest records, so asking for just
/// those keeps the response small on a long-lived identity instead of letting
/// an unbounded stored list trip the size cap. An empty `seqs` fetches every
/// receipt the node holds.
pub(super) async fn fetch_keygraft_receipts(
    node: &str,
    did: &str,
    seqs: &[u64],
) -> Result<Vec<String>> {
    let client = crate::http::NodeClient::new(crate::http::keygraft_chain_fetch_base(node)?, None);
    let segment = crate::http::path_segment(did)?;
    let filter = if seqs.is_empty() {
        String::new()
    } else {
        let list = seqs
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        format!("?seq={list}")
    };
    let resp = client
        .get(&format!(
            "/api/v1/identity/{segment}/keygraft/receipts{filter}"
        ))
        .await
        .context("failed to fetch the keygraft witness receipts")?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(Vec::new());
    }
    if !status.is_success() {
        return Err(keygraft_fetch_denial(resp, "keygraft receipts fetch").await);
    }
    crate::http::decode_success_json(
        resp,
        "keygraft witness receipts",
        MAX_RECEIPTS_RESPONSE_BYTES,
    )
    .await
}

#[cfg(test)]
mod tests;
