//! Signed, independently verifiable ref anchor format.

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};

use crate::ans104::{sign_data_item, verify_data_item, DataItem};
use crate::did::Did;
use crate::identity::{self, Keypair};
use crate::push_evidence::TransitionEvidence;

pub const SCHEMA: &str = "gitlawb/ref-update/v2";
pub const MAX_ITEM_BYTES: usize = 100 * 1024;
pub const DEFAULT_GATEWAY: &str = "https://ardrive.net";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefCertificate {
    pub id: String,
    pub repo_id: String,
    pub ref_name: String,
    pub old_sha: String,
    pub new_sha: String,
    pub pusher_did: String,
    pub node_did: String,
    pub signature: String,
    pub issued_at: String,
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pusher_evidence: Option<TransitionEvidence>,
}

/// The legacy certificate's canonical JSON. Its version is not signed.
pub fn v1_signing_payload(
    repo_id: &str,
    ref_name: &str,
    old_sha: &str,
    new_sha: &str,
    pusher_did: &str,
    node_did: &str,
    issued_at: &str,
) -> serde_json::Value {
    serde_json::json!({
        "repo_id": repo_id,
        "ref":     ref_name,
        "old":     old_sha,
        "new":     new_sha,
        "pusher":  pusher_did,
        "node":    node_did,
        "ts":      issued_at,
    })
}

impl RefCertificate {
    fn verify(&self, issuer: &Did) -> Result<()> {
        ensure!(self.version == 1, "unsupported ref certificate version");
        ensure!(
            self.node_did == issuer.to_string(),
            "certificate issuer mismatch"
        );
        let payload = v1_signing_payload(
            &self.repo_id,
            &self.ref_name,
            &self.old_sha,
            &self.new_sha,
            &self.pusher_did,
            &self.node_did,
            &self.issued_at,
        );
        let sig: [u8; 64] = URL_SAFE_NO_PAD
            .decode(&self.signature)
            .context("invalid ref certificate signature encoding")?
            .try_into()
            .ok()
            .context("invalid ref certificate signature length")?;
        identity::verify(
            &issuer.decode_did_key()?,
            &serde_json::to_vec(&payload)?,
            &sig,
        )
        .context("invalid ref certificate signature")
    }
}

pub fn validate_item_id(id: &str) -> Result<()> {
    ensure!(
        id.len() == 43 && URL_SAFE_NO_PAD.decode(id).is_ok(),
        "invalid Arweave item ID"
    );
    Ok(())
}

pub fn sign(
    cert: &RefCertificate,
    repo: &str,
    owner: &str,
    keypair: &Keypair,
) -> Result<(String, Vec<u8>)> {
    cert.verify(&keypair.did())?;
    let mut item = DataItem::new_unsigned(
        keypair.verifying_key().as_bytes(),
        "",
        "",
        vec![
            (b"App-Name", b"gitlawb"),
            (b"Schema", SCHEMA.as_bytes()),
            (b"Content-Type", b"application/json"),
            (b"Repo", repo.as_bytes()),
            (b"Owner-DID", owner.as_bytes()),
            (b"Ref", cert.ref_name.as_bytes()),
        ],
        serde_json::to_vec(cert)?,
    );
    sign_data_item(&mut item, keypair)?;
    let bytes = item.to_binary()?;
    ensure!(
        bytes.len() <= MAX_ITEM_BYTES,
        "ref anchor exceeds the size limit"
    );
    Ok((item.id()?, bytes))
}

pub fn verify(bytes: &[u8], item_id: &str, issuer: &Did) -> Result<RefCertificate> {
    ensure!(
        bytes.len() <= MAX_ITEM_BYTES,
        "ref anchor exceeds the size limit"
    );
    let item = DataItem::from_binary(bytes)?;
    ensure!(item.id()? == item_id, "Arweave item ID mismatch");
    verify_data_item(&item, issuer.decode_did_key()?.as_bytes())?;
    let schema_name = URL_SAFE_NO_PAD.encode("Schema");
    let mut schemas = item.tags.iter().filter(|tag| tag.name == schema_name);
    ensure!(
        schemas
            .next()
            .is_some_and(|tag| tag.value == URL_SAFE_NO_PAD.encode(SCHEMA))
            && schemas.next().is_none(),
        "unsupported ref anchor schema"
    );
    let cert: RefCertificate =
        serde_json::from_slice(&item.data_bytes()?).context("invalid embedded ref certificate")?;
    cert.verify(issuer)?;
    Ok(cert)
}
