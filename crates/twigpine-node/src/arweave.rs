//! Legacy Irys anchoring for model releases and encrypted manifests.

use anyhow::Result;
use serde_json::json;

/// The compact release anchor (KTD10). One permanent record per published
/// model release: the pointers an independent consumer needs to rebuild the
/// release (manifest, reconstruction, and the sha256-to-provider-CID block
/// map, all pinned on IPFS) plus the publisher's claim signature.
///
/// Identity fields are RECORD-KEEPING ONLY. `owner_did` and `node_did`
/// inside this payload are attacker-controllable text: an independent
/// consumer binds manifest verification to a DID it already trusts
/// (fetched or pinned out of band), never to a DID read out of the anchor.
#[derive(Debug, Clone)]
pub struct ReleaseAnchor {
    /// `"owner/name"` on the node.
    pub repo: String,
    pub owner_did: String,
    /// The release commit the manifest and signature live in.
    pub release_commit: String,
    /// sha256 of the manifest bytes, the content key the manifest is
    /// resolved by (the CID beside it is provider metadata).
    pub manifest_sha256: String,
    /// Provider CID the manifest bytes were pinned under.
    pub manifest_cid: String,
    /// sha256 and provider CID of the reconstruction object, when the
    /// release has chunked files.
    pub reconstruction_sha256: Option<String>,
    pub reconstruction_cid: Option<String>,
    /// Provider CID of the block map object (sha256 -> provider CID for
    /// every content block the release references).
    pub block_map_cid: String,
    /// The publisher's detached manifest signature (base64), so the anchor
    /// alone reproves the release once the consumer has manifest bytes and
    /// an externally anchored owner DID.
    pub claim_signature: String,
    pub timestamp: String,
    pub node_did: String,
}

/// Anchor a model release root to Arweave via Irys.
///
/// The payload is a few hundred bytes: the file and block sets live behind
/// `block_map_cid` on IPFS rather than inline, so the anchor stays far
/// under the 100 KiB free-upload ceiling even for a 5,000-file,
/// 3,000-block release. Returns the Irys transaction ID, or `Ok("")` when
/// `irys_url` is empty (anchoring disabled).
pub async fn anchor_model_release(
    client: &reqwest::Client,
    irys_url: &str,
    anchor: &ReleaseAnchor,
) -> Result<String> {
    if irys_url.is_empty() {
        return Ok(String::new());
    }

    let body = serde_json::to_vec(&release_anchor_payload(anchor))?;
    let url = format!("{}/upload", irys_url.trim_end_matches('/'));

    let resp = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("x-irys-tags", build_release_tags_header(anchor))
        .body(body)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("Irys upload failed: {e}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(anyhow::anyhow!("Irys returned {status}: {body}"));
    }

    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| anyhow::anyhow!("failed to parse Irys response: {e}"))?;

    let tx_id = json["id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("no 'id' in Irys response: {json}"))?
        .to_string();

    tracing::info!(
        repo = %anchor.repo,
        commit = %anchor.release_commit,
        tx_id = %tx_id,
        "anchored model release to Arweave"
    );

    Ok(tx_id)
}

/// The anchored JSON. Kept as its own function so the size and parse-back
/// guarantees are unit-testable without an HTTP mock.
pub fn release_anchor_payload(anchor: &ReleaseAnchor) -> serde_json::Value {
    json!({
        "schema": "gitlawb/model-release-anchor/v1",
        "repo": anchor.repo,
        "owner_did": anchor.owner_did,
        "release_commit": anchor.release_commit,
        "manifest_sha256": anchor.manifest_sha256,
        "manifest_cid": anchor.manifest_cid,
        "reconstruction_sha256": anchor.reconstruction_sha256,
        "reconstruction_cid": anchor.reconstruction_cid,
        "block_map_cid": anchor.block_map_cid,
        "claim_signature": anchor.claim_signature,
        "timestamp": anchor.timestamp,
        "node_did": anchor.node_did,
    })
}

/// Irys tag header for a release anchor. The five tags a discovery query
/// needs; identity tags are indexable metadata, not authorization input.
fn build_release_tags_header(anchor: &ReleaseAnchor) -> String {
    [
        "App-Name:gitlawb".to_string(),
        "Schema:gitlawb/model-release-anchor/v1".to_string(),
        format!("Repo:{}", sanitize_tag(&anchor.repo)),
        format!("Owner-DID:{}", sanitize_tag(&anchor.owner_did)),
        format!("Release-Commit:{}", sanitize_tag(&anchor.release_commit)),
        format!("Node-DID:{}", sanitize_tag(&anchor.node_did)),
    ]
    .join(",")
}

/// A per-push manifest of the blobs encrypted this push (Option B3). The
/// `blobs` slice is `(oid, cid)` tuples. Anchored directly to Arweave as signed
/// JSON shards so the discovery index survives total node loss. Recipient
/// identities are never part of the manifest.
pub struct EncryptedManifest<'a> {
    pub repo: &'a str,
    pub owner_did: &'a str,
    pub timestamp: &'a str,
    pub blobs: &'a [(String, String)],
}

/// Upload one already-constructed manifest shard and return its transaction id.
async fn upload_manifest_shard(
    client: &reqwest::Client,
    irys_url: &str,
    tags: &str,
    body: Vec<u8>,
) -> Result<String> {
    let url = format!("{}/upload", irys_url.trim_end_matches('/'));
    let resp = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("x-irys-tags", tags)
        .body(body)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("Irys upload failed: {e}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(anyhow::anyhow!("Irys returned {status}: {body}"));
    }

    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| anyhow::anyhow!("failed to parse Irys response: {e}"))?;
    json["id"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("no 'id' in Irys response: {json}"))
}

/// Anchor a per-push encrypted-blob manifest to Arweave via Irys as one or
/// more signed v2 shards. Every shard is complete for a disjoint subset of the
/// delta. Uploads stay best-effort: a failed shard is logged and later shards
/// are still attempted. Returns the transaction ids for shards that uploaded;
/// an empty vector means anchoring was disabled or there was no delta.
pub async fn anchor_encrypted_manifest(
    client: &reqwest::Client,
    irys_url: &str,
    manifest: &EncryptedManifest<'_>,
    keypair: &twigpine_core::identity::Keypair,
) -> Result<Vec<String>> {
    if irys_url.is_empty() || manifest.blobs.is_empty() {
        return Ok(Vec::new());
    }

    let blobs: Vec<twigpine_core::encrypted_manifest::EncryptedBlobRef> = manifest
        .blobs
        .iter()
        .map(
            |(oid, cid)| twigpine_core::encrypted_manifest::EncryptedBlobRef {
                oid: oid.clone(),
                cid: cid.clone(),
            },
        )
        .collect();
    let shards = twigpine_core::encrypted_manifest::build_signed_manifest_shards(
        manifest.repo,
        manifest.owner_did,
        manifest.timestamp,
        &blobs,
        keypair,
    )?;

    let tags = build_manifest_tags_header(manifest, &keypair.did().to_string());
    let mut tx_ids = Vec::new();
    let mut failures = Vec::new();
    for body in shards {
        let bytes = body.len();
        match upload_manifest_shard(client, irys_url, &tags, body).await {
            Ok(tx_id) => {
                tracing::info!(
                    repo = %manifest.repo,
                    tx_id = %tx_id,
                    bytes,
                    "anchored encrypted manifest shard to Arweave"
                );
                tx_ids.push(tx_id);
            }
            Err(e) => {
                tracing::warn!(
                    repo = %manifest.repo,
                    err = %e,
                    "encrypted manifest shard upload failed"
                );
                failures.push(e.to_string());
            }
        }
    }

    if tx_ids.is_empty() && !failures.is_empty() {
        return Err(anyhow::anyhow!(
            "all encrypted manifest shard uploads failed: {}",
            failures.join("; ")
        ));
    }
    Ok(tx_ids)
}

/// Build the Irys tag header for encrypted-blob manifest shards. `Schema` and
/// `Repo-Digest` are the v2 discovery keys; the truncated human-readable `Repo`
/// tag remains diagnostic because legacy tag values cannot represent every
/// canonical long slug exactly.
fn build_manifest_tags_header(manifest: &EncryptedManifest<'_>, node_did: &str) -> String {
    [
        // Written under the old name until writers switch: see docs/LEGACY-NAMES.md.
        "App-Name:gitlawb".to_string(),
        format!("Schema:{}", twigpine_core::encrypted_manifest::SCHEMA_V2),
        format!(
            "{}:{}",
            twigpine_core::encrypted_manifest::REPO_DIGEST_TAG,
            twigpine_core::encrypted_manifest::repo_digest(manifest.repo)
        ),
        format!("Repo:{}", sanitize_tag(manifest.repo)),
        format!("Owner-DID:{}", sanitize_tag(manifest.owner_did)),
        format!("Node-DID:{}", sanitize_tag(node_did)),
    ]
    .join(",")
}

/// Strip characters that are invalid in Irys/Arweave tag values.
fn sanitize_tag(s: &str) -> String {
    twigpine_core::encrypted_manifest::sanitize_tag_value(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest_fixture(
        count: usize,
    ) -> (
        twigpine_core::identity::Keypair,
        String,
        String,
        Vec<(String, String)>,
    ) {
        let kp = twigpine_core::identity::Keypair::generate();
        let owner = twigpine_core::identity::Keypair::generate()
            .did()
            .to_string();
        let repo = twigpine_core::encrypted_manifest::canonical_repo_slug(&owner, "r");
        let blobs = (0..count)
            .map(|i| {
                (
                    format!("{i:040x}"),
                    twigpine_core::cid::Cid::from_git_object_bytes(&[i as u8]).to_string(),
                )
            })
            .collect();
        (kp, owner, repo, blobs)
    }

    #[tokio::test]
    async fn test_manifest_anchor_noop_when_url_empty() {
        let client = reqwest::Client::new();
        let (kp, owner, repo, blobs) = manifest_fixture(1);
        let m = EncryptedManifest {
            repo: &repo,
            owner_did: &owner,
            timestamp: "2026-06-11T00:00:00Z",
            blobs: &blobs,
        };
        assert!(anchor_encrypted_manifest(&client, "", &m, &kp)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn test_manifest_anchor_noop_when_no_blobs() {
        let client = reqwest::Client::new();
        let (kp, owner, repo, _blobs) = manifest_fixture(1);
        let blobs: Vec<(String, String)> = vec![];
        let m = EncryptedManifest {
            repo: &repo,
            owner_did: &owner,
            timestamp: "2026-06-11T00:00:00Z",
            blobs: &blobs,
        };
        assert!(
            anchor_encrypted_manifest(&client, "https://example.invalid", &m, &kp)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn test_manifest_anchor_success_posts_signed_v2_exact_bytes() {
        let (kp, owner, repo, blobs) = manifest_fixture(1);
        let expected_did = kp.did().to_string();
        let expected_repo = repo.clone();
        let expected_oid = blobs[0].0.clone();
        let expected_cid = blobs[0].1.clone();
        let expected_tags = format!(
            "App-Name:gitlawb,Schema:gitlawb/encrypted-manifest/v2,Repo-Digest:{},Repo:{},Owner-DID:{},Node-DID:{}",
            twigpine_core::encrypted_manifest::repo_digest(&repo),
            repo,
            owner,
            kp.did()
        );
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("POST", "/upload")
            .match_header("x-irys-tags", expected_tags.as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let body: &[u8] = req.body().map(|b| b.as_slice()).unwrap_or(&[]);
                let text = String::from_utf8_lossy(body);
                assert!(!text.contains("recipients"));
                let verified = twigpine_core::encrypted_manifest::verify_signed_manifest(
                    body,
                    &expected_did,
                    &expected_repo,
                )
                .expect("uploaded shard must verify against the node key");
                assert_eq!(verified.blobs.len(), 1);
                assert_eq!(verified.blobs[0].oid, expected_oid);
                assert_eq!(verified.blobs[0].cid, expected_cid);
                br#"{"id":"MANIFESTTX123","timestamp":1710000000000,"version":"1.0.0"}"#.to_vec()
            })
            .create_async()
            .await;

        let client = reqwest::Client::new();
        let m = EncryptedManifest {
            repo: &repo,
            owner_did: &owner,
            timestamp: "2026-06-11T00:00:00Z",
            blobs: &blobs,
        };
        let r = anchor_encrypted_manifest(&client, &server.url(), &m, &kp).await;
        assert_eq!(r.unwrap(), vec!["MANIFESTTX123".to_string()]);
        _mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_manifest_anchor_shards_257_entries_into_two_signed_uploads() {
        let (kp, owner, repo, blobs) = manifest_fixture(257);
        let expected_did = kp.did().to_string();
        let expected_repo = repo.clone();
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("POST", "/upload")
            .expect(2)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body_from_request(move |req| {
                let body: &[u8] = req.body().map(|b| b.as_slice()).unwrap_or(&[]);
                let verified = twigpine_core::encrypted_manifest::verify_signed_manifest(
                    body,
                    &expected_did,
                    &expected_repo,
                )
                .expect("every uploaded shard must verify");
                assert!(
                    verified.blobs.len()
                        <= twigpine_core::encrypted_manifest::WRITER_SHARD_MAX_ENTRIES
                );
                br#"{"id":"SHARDTX","timestamp":1710000000000,"version":"1.0.0"}"#.to_vec()
            })
            .create_async()
            .await;

        let client = reqwest::Client::new();
        let m = EncryptedManifest {
            repo: &repo,
            owner_did: &owner,
            timestamp: "2026-06-11T00:00:00Z",
            blobs: &blobs,
        };
        let ids = anchor_encrypted_manifest(&client, &server.url(), &m, &kp)
            .await
            .unwrap();
        assert_eq!(ids.len(), 2);
        _mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_one_shard_failure_does_not_prevent_other_shard_uploads() {
        let (kp, owner, repo, blobs) = manifest_fixture(257);
        let first_oid = blobs[0].0.clone();
        let mut server = mockito::Server::new_async().await;
        let failing = server
            .mock("POST", "/upload")
            .match_body(mockito::Matcher::Regex(first_oid))
            .expect(1)
            .with_status(500)
            .with_body("shard failure")
            .create_async()
            .await;
        let succeeding = server
            .mock("POST", "/upload")
            .expect(1)
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"id":"SURVIVINGSHARD","timestamp":1710000000000,"version":"1.0.0"}"#)
            .create_async()
            .await;

        let client = reqwest::Client::new();
        let m = EncryptedManifest {
            repo: &repo,
            owner_did: &owner,
            timestamp: "2026-06-11T00:00:00Z",
            blobs: &blobs,
        };
        let ids = anchor_encrypted_manifest(&client, &server.url(), &m, &kp)
            .await
            .unwrap();
        assert_eq!(ids, vec!["SURVIVINGSHARD".to_string()]);
        failing.assert_async().await;
        succeeding.assert_async().await;
    }

    #[test]
    fn test_sanitize_tag() {
        assert_eq!(sanitize_tag("alice/myrepo"), "alice/myrepo");
        assert_eq!(sanitize_tag("hello world!"), "helloworld");
    }

    fn release_anchor() -> ReleaseAnchor {
        ReleaseAnchor {
            repo: "did:key:z6Mkowner/m".into(),
            owner_did: "did:key:z6Mkowner".into(),
            release_commit: "a".repeat(40),
            manifest_sha256: "b".repeat(64),
            manifest_cid: "bafkreimanifestcid".into(),
            reconstruction_sha256: Some("c".repeat(64)),
            reconstruction_cid: Some("bafkreireccid".into()),
            block_map_cid: "bafkreimapcid".into(),
            claim_signature: "c2ln".into(),
            timestamp: "2026-03-14T00:00:00Z".into(),
            node_did: "did:key:z6Mknode".into(),
        }
    }

    #[tokio::test]
    async fn test_model_release_anchor_noop_when_url_empty() {
        let client = reqwest::Client::new();
        assert_eq!(
            anchor_model_release(&client, "", &release_anchor())
                .await
                .unwrap(),
            ""
        );
    }

    #[tokio::test]
    async fn test_model_release_anchor_posts_payload_and_tags() {
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("POST", "/upload")
            .match_header(
                "x-irys-tags",
                mockito::Matcher::AllOf(vec![
                    mockito::Matcher::Regex("App-Name:gitlawb".to_string()),
                    mockito::Matcher::Regex(
                        "Schema:gitlawb/model-release-anchor/v1".to_string(),
                    ),
                    mockito::Matcher::Regex(format!("Release-Commit:{}", "a".repeat(40))),
                ]),
            )
            .match_body(mockito::Matcher::AllOf(vec![
                mockito::Matcher::PartialJsonString(
                    r#"{"schema":"gitlawb/model-release-anchor/v1"}"#.to_string(),
                ),
                mockito::Matcher::PartialJsonString(
                    r#"{"block_map_cid":"bafkreimapcid"}"#.to_string(),
                ),
                mockito::Matcher::PartialJsonString(
                    r#"{"manifest_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#
                        .to_string(),
                ),
            ]))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"id":"RELTX1","timestamp":1710000000000}"#)
            .create_async()
            .await;

        let client = reqwest::Client::new();
        let tx = anchor_model_release(&client, &server.url(), &release_anchor())
            .await
            .expect("anchor posts");
        assert_eq!(tx, "RELTX1");
        _mock.assert_async().await;
    }

    #[test]
    fn release_anchor_payload_stays_compact_and_parseable() {
        let anchor = release_anchor();
        let v = release_anchor_payload(&anchor);
        let bytes = serde_json::to_vec(&v).unwrap();
        // The anchor must stay far under the Irys 100 KiB free-upload
        // ceiling: everything larger lives behind the block-map CID.
        assert!(
            bytes.len() < 4 * 1024,
            "anchor payload grew: {} bytes",
            bytes.len()
        );
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            parsed["schema"].as_str(),
            Some("gitlawb/model-release-anchor/v1")
        );
        assert_eq!(
            parsed["release_commit"].as_str(),
            Some("a".repeat(40).as_str())
        );
        assert_eq!(parsed["claim_signature"].as_str(), Some("c2ln"));
    }
}
