//! Verify an Arweave ref anchor without contacting its issuing node.

use std::time::Duration;

use anyhow::{ensure, Context, Result};
use clap::Args;
use reqwest::{header, Client, Response, StatusCode, Url};
use serde::Deserialize;
use twigpine_core::did::Did;
use twigpine_core::ref_anchor::{self, RefCertificate, DEFAULT_GATEWAY, MAX_ITEM_BYTES};

#[derive(Args)]
pub struct VerifyArgs {
    /// Known Arweave data item ID
    item_id: String,
    /// Independently trusted issuer did:key
    #[arg(long)]
    expect_node: String,
    /// AR.IO-compatible gateway with offsets and byte-range reads
    #[arg(long, env = "TWIGPINE_ARWEAVE_GATEWAY", default_value = DEFAULT_GATEWAY)]
    gateway: String,
}

pub async fn run(args: VerifyArgs) -> Result<()> {
    let issuer: Did = args
        .expect_node
        .parse()
        .context("invalid expected node DID")?;
    issuer
        .decode_did_key()
        .context("expected node must be an Ed25519 did:key")?;
    let cert = fetch(&args.gateway, &args.item_id, &issuer).await?;
    println!("Verified Arweave ref anchor {}", args.item_id);
    println!(
        "{} {}: {} -> {}",
        crate::http::sanitize_node_msg(&cert.repo_id),
        crate::http::sanitize_node_msg(&cert.ref_name),
        crate::http::sanitize_node_msg(&cert.old_sha),
        crate::http::sanitize_node_msg(&cert.new_sha)
    );
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ItemOffsets {
    root_tx_id: String,
    root_offset: u64,
    size: usize,
}

async fn fetch(gateway: &str, item_id: &str, issuer: &Did) -> Result<RefCertificate> {
    ref_anchor::validate_item_id(item_id)?;
    let gateway = gateway.trim_end_matches('/');
    let url = Url::parse(gateway).context("invalid Arweave gateway URL")?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "expected an HTTP(S) gateway URL without credentials, query or fragment"
    );
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let response = client
        .get(format!("{gateway}/ar-io/offsets/{item_id}"))
        .send()
        .await
        .context("read Arweave item offsets")?;
    ensure!(
        response.status() == StatusCode::OK,
        "gateway returned HTTP {} for item offsets; the item may not be indexed yet",
        response.status()
    );
    let offsets: ItemOffsets = serde_json::from_slice(&read_bounded(response, 4096).await?)
        .context("gateway did not return usable ANS-104 item offsets")?;
    ref_anchor::validate_item_id(&offsets.root_tx_id)?;
    ensure!(
        (1..=MAX_ITEM_BYTES).contains(&offsets.size),
        "invalid Arweave item size"
    );
    let start = offsets.root_offset;
    let end = start
        .checked_add(offsets.size as u64 - 1)
        .context("Arweave item range overflow")?;
    let response = client
        .get(format!("{gateway}/raw/{}", offsets.root_tx_id))
        .header(header::RANGE, format!("bytes={start}-{end}"))
        .header(header::ACCEPT_ENCODING, "identity")
        .send()
        .await
        .context("read signed Arweave item")?;
    ensure!(
        response.status() == StatusCode::PARTIAL_CONTENT,
        "gateway returned HTTP {} instead of a partial Arweave item",
        response.status()
    );
    let range = response
        .headers()
        .get(header::CONTENT_RANGE)
        .and_then(|header| header.to_str().ok())
        .and_then(|s| s.split_once('/'))
        .map(|(range, _)| range);
    ensure!(
        range == Some(format!("bytes {start}-{end}").as_str()),
        "gateway returned the wrong Arweave item range"
    );
    let bytes = read_bounded(response, offsets.size).await?;
    ensure!(
        bytes.len() == offsets.size,
        "gateway returned a truncated Arweave item"
    );
    ref_anchor::verify(&bytes, item_id, issuer)
}

async fn read_bounded(mut response: Response, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        response
            .content_length()
            .is_none_or(|len| len <= limit as u64),
        "gateway response exceeds size limit"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() <= limit - bytes.len(),
            "gateway response exceeds size limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use twigpine_core::identity::Keypair;

    fn item(key: &Keypair) -> (String, Vec<u8>) {
        let mut cert = RefCertificate {
            id: "cert".into(),
            repo_id: "repo".into(),
            ref_name: "refs/heads/main".into(),
            old_sha: "a".repeat(40),
            new_sha: "b".repeat(40),
            pusher_did: key.did().to_string(),
            node_did: key.did().to_string(),
            signature: String::new(),
            issued_at: "2026-07-22T00:00:00+00:00".into(),
            version: 1,
            pusher_evidence: None,
        };
        let payload = ref_anchor::v1_signing_payload(
            &cert.repo_id,
            &cert.ref_name,
            &cert.old_sha,
            &cert.new_sha,
            &cert.pusher_did,
            &cert.node_did,
            &cert.issued_at,
        );
        cert.signature = key.sign_b64(&serde_json::to_vec(&payload).unwrap());
        ref_anchor::sign(&cert, "owner/repo", &cert.pusher_did, key).unwrap()
    }

    #[tokio::test]
    async fn verifies_binary_item_by_id_and_pinned_issuer() {
        let key = Keypair::generate();
        let forger = Keypair::generate();
        let (id, bytes) = item(&key);
        let (forged_id, forged_bytes) = item(&forger);
        let root = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let mut gateway = mockito::Server::new_async().await;

        for (requested, served, expected_error) in [
            (&id, &bytes, None),
            (
                &forged_id,
                &forged_bytes,
                Some("owner does not match expected public key"),
            ),
            (&id, &forged_bytes, Some("Arweave item ID mismatch")),
        ] {
            let offsets = gateway
                .mock("GET", format!("/ar-io/offsets/{requested}").as_str())
                .with_body(
                    serde_json::json!({"rootTxId": root, "rootOffset": 17, "size": served.len()})
                        .to_string(),
                )
                .create_async()
                .await;
            let end = 16 + served.len();
            let raw = gateway
                .mock("GET", format!("/raw/{root}").as_str())
                .match_header("range", format!("bytes=17-{end}").as_str())
                .with_status(206)
                .with_header("content-range", &format!("bytes 17-{end}/4096"))
                .with_body(served)
                .create_async()
                .await;
            let result = fetch(&gateway.url(), requested, &key.did()).await;
            match expected_error {
                Some(error) => assert!(result.unwrap_err().to_string().contains(error)),
                None => assert_eq!(result.unwrap().new_sha, "b".repeat(40)),
            }
            offsets.assert_async().await;
            raw.assert_async().await;
            offsets.remove_async().await;
            raw.remove_async().await;
        }
    }
}
