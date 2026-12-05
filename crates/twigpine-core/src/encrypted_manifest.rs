//! Signed encrypted-blob recovery manifests.
//!
//! The manifest is permanent public data, so the wire format signs exact bytes
//! instead of a canonicalization recipe. The outer JSON carries the signed
//! payload as a string; verification signs and verifies that string byte for
//! byte under a caller-supplied node DID.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::str::FromStr;

use crate::cid::is_hex_oid;
use crate::did::Did;
use crate::identity::{self, Keypair};
use crate::{Error, Result};

pub const SCHEMA_V1: &str = "gitlawb/encrypted-manifest/v1";
pub const SCHEMA_V2: &str = "gitlawb/encrypted-manifest/v2";
pub const REPO_DIGEST_TAG: &str = "Repo-Digest";
pub const SIGNING_DOMAIN: &[u8] = b"gitlawb-encrypted-manifest-sig/v2\n";

/// Largest outer manifest body a verifier accepts.
pub const VERIFIER_MANIFEST_CAP_BYTES: usize = 256 * 1024;
/// Largest outer manifest body the current writer intentionally produces.
pub const WRITER_MANIFEST_TARGET_BYTES: usize = 96 * 1024;
/// Largest blob count a verifier accepts in one manifest.
pub const VERIFIER_MANIFEST_MAX_ENTRIES: usize = 1024;
/// Largest blob count the writer places in one shard.
pub const WRITER_SHARD_MAX_ENTRIES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedBlobRef {
    pub oid: String,
    pub cid: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestPayload {
    schema: String,
    repo: String,
    owner_did: String,
    node_did: String,
    timestamp: String,
    blobs: Vec<EncryptedBlobRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestEnvelope {
    schema: String,
    payload: String,
    signature: String,
}

/// A verified signed manifest. Identity fields are exposed because callers may
/// need diagnostics, but they are never the source of the verification anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedManifest {
    pub repo: String,
    pub owner_did: String,
    pub node_did: String,
    pub timestamp: String,
    pub blobs: Vec<EncryptedBlobRef>,
}

fn invalid(reason: impl Into<String>) -> Error {
    Error::Encoding(format!("invalid encrypted manifest: {}", reason.into()))
}

/// The wire owner key. This is the shared owner-canonicalization contract:
/// strip `did:key:` only when doing so leaves a bare key with no further colon.
pub fn canonical_owner_key(did: &str) -> &str {
    match did.strip_prefix("did:key:") {
        Some(rest) if !rest.contains(':') => rest,
        _ => did,
    }
}

/// Canonical repository slug used by writers and verifiers.
pub fn canonical_repo_slug(owner_did: &str, repo_name: &str) -> String {
    format!("{}/{repo_name}", canonical_owner_key(owner_did))
}

/// Fixed-length discovery digest: base64url-unpadded SHA-256 of the exact
/// canonical repo slug bytes.
pub fn repo_digest(canonical_repo: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical_repo.as_bytes()))
}

/// Irys/Arweave tag-value sanitation used by writers and by legacy discovery
/// probes that must reproduce the writer's exact tag spelling.
pub fn sanitize_tag_value(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':'))
        .take(128)
        .collect()
}

/// Validate a did:key trust anchor strictly enough for signature verification:
/// it must resolve to a non-weak Ed25519 key and spell canonically.
pub fn validate_did_key_anchor(did: &str) -> Result<ed25519_dalek::VerifyingKey> {
    let parsed = Did::from_str(did)?;
    let key = parsed.to_verifying_key()?;
    let canonical = Did::from_verifying_key(&key);
    if canonical.as_str() != did {
        return Err(Error::InvalidDid(
            "non-canonical did:key spelling".to_string(),
        ));
    }
    Ok(key)
}

fn validate_common(
    repo: &str,
    owner_did: &str,
    node_did: &str,
    timestamp: &str,
    blobs: &[EncryptedBlobRef],
) -> Result<()> {
    if repo.trim().is_empty() || repo.split('/').any(str::is_empty) {
        return Err(invalid("repo slug is empty or malformed"));
    }
    if owner_did.trim().is_empty() {
        return Err(invalid("owner DID is empty"));
    }
    Did::from_str(owner_did).map_err(|e| invalid(e.to_string()))?;
    validate_did_key_anchor(node_did).map_err(|e| invalid(e.to_string()))?;
    DateTime::parse_from_rfc3339(timestamp).map_err(|_| invalid("timestamp is not RFC3339"))?;
    let owner_part = repo.split_once('/').map(|(owner, _)| owner).unwrap_or("");
    if canonical_owner_key(owner_did) != owner_part {
        return Err(invalid("owner DID does not canonicalize to repo owner"));
    }
    let mut seen = HashSet::with_capacity(blobs.len());
    for blob in blobs {
        if !is_hex_oid(&blob.oid) {
            return Err(invalid("blob oid is not a 40-or-64 hex object id"));
        }
        if !seen.insert(blob.oid.to_ascii_lowercase()) {
            return Err(invalid("duplicate blob oid"));
        }
        if blob.cid.len() > 256 {
            return Err(invalid("blob cid exceeds the 256-character bound"));
        }
        let parsed = blob
            .cid
            .parse::<cid::CidGeneric<64>>()
            .map_err(|_| invalid("blob cid is not a valid CID"))?;
        if parsed.version() != cid::Version::V1 {
            return Err(invalid("blob cid must be CIDv1"));
        }
    }
    Ok(())
}

fn serialize_payload(payload: &ManifestPayload) -> Result<String> {
    serde_json::to_string(payload).map_err(Error::Serde)
}

fn signing_input(payload_bytes: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(SIGNING_DOMAIN.len() + payload_bytes.len());
    input.extend_from_slice(SIGNING_DOMAIN);
    input.extend_from_slice(payload_bytes);
    input
}

fn validate_and_encode_envelope(payload: ManifestPayload, keypair: &Keypair) -> Result<Vec<u8>> {
    validate_common(
        &payload.repo,
        &payload.owner_did,
        &payload.node_did,
        &payload.timestamp,
        &payload.blobs,
    )?;
    let payload_bytes = serialize_payload(&payload)?;
    let input = signing_input(payload_bytes.as_bytes());
    let signature = keypair.sign_b64(&input);
    let envelope = ManifestEnvelope {
        schema: SCHEMA_V2.to_string(),
        payload: payload_bytes,
        signature,
    };
    serde_json::to_vec(&envelope).map_err(Error::Serde)
}

/// Construct one signed v2 manifest. `node_did` is derived from the signing
/// key, so the signed identity cannot disagree with the key that signed it.
pub fn build_signed_manifest(
    repo: &str,
    owner_did: &str,
    timestamp: &str,
    blobs: &[EncryptedBlobRef],
    keypair: &Keypair,
) -> Result<Vec<u8>> {
    if blobs.len() > VERIFIER_MANIFEST_MAX_ENTRIES {
        return Err(invalid("too many blob entries"));
    }
    let payload = ManifestPayload {
        schema: SCHEMA_V2.to_string(),
        repo: repo.to_string(),
        owner_did: owner_did.to_string(),
        node_did: keypair.did().to_string(),
        timestamp: timestamp.to_string(),
        blobs: blobs.to_vec(),
    };
    validate_and_encode_envelope(payload, keypair)
}

/// Construct complete disjoint signed shards at the writer's count and byte
/// targets. Empty input produces no shards. A single entry that cannot fit the
/// target is rejected rather than published malformed.
pub fn build_signed_manifest_shards(
    repo: &str,
    owner_did: &str,
    timestamp: &str,
    blobs: &[EncryptedBlobRef],
    keypair: &Keypair,
) -> Result<Vec<Vec<u8>>> {
    validate_common(
        repo,
        owner_did,
        &keypair.did().to_string(),
        timestamp,
        blobs,
    )?;
    let mut ordered = blobs.to_vec();
    ordered.sort_by(|a, b| a.oid.cmp(&b.oid).then_with(|| a.cid.cmp(&b.cid)));
    let blobs = ordered.as_slice();
    let mut shards = Vec::new();
    let mut start = 0usize;
    while start < blobs.len() {
        let max_end = blobs.len().min(start + WRITER_SHARD_MAX_ENTRIES);
        let first = build_signed_manifest(
            repo,
            owner_did,
            timestamp,
            &blobs[start..start + 1],
            keypair,
        )?;
        if first.len() > WRITER_MANIFEST_TARGET_BYTES {
            return Err(invalid(
                "one blob entry exceeds the writer shard byte target",
            ));
        }

        // Entry order is fixed and every entry adds positive length, so shard
        // size is monotonic in the entry count. Binary-search the largest
        // fitting prefix instead of re-signing every intermediate prefix.
        let mut low = start + 1;
        let mut high = max_end;
        let mut best_end = start + 1;
        let mut best_encoded = first;
        while low <= high {
            let mid = low + (high - low) / 2;
            let candidate =
                build_signed_manifest(repo, owner_did, timestamp, &blobs[start..mid], keypair)?;
            if candidate.len() <= WRITER_MANIFEST_TARGET_BYTES {
                best_end = mid;
                best_encoded = candidate;
                low = mid + 1;
            } else {
                if mid == start + 1 {
                    break;
                }
                high = mid - 1;
            }
        }
        shards.push(best_encoded);
        start = best_end;
    }
    Ok(shards)
}

/// Parse and verify a v2 manifest against caller-supplied trust. The expected
/// DID and repo come from outside the artifact; artifact identity fields are
/// equality inputs only.
pub fn verify_signed_manifest(
    bytes: &[u8],
    expected_node_did: &str,
    expected_repo: &str,
) -> Result<VerifiedManifest> {
    if bytes.len() > VERIFIER_MANIFEST_CAP_BYTES {
        return Err(invalid("outer body exceeds verifier cap"));
    }
    let expected_key =
        validate_did_key_anchor(expected_node_did).map_err(|e| invalid(e.to_string()))?;

    let envelope: ManifestEnvelope =
        serde_json::from_slice(bytes).map_err(|_| invalid("outer JSON shape"))?;
    if envelope.schema != SCHEMA_V2 {
        return Err(invalid("unsupported outer schema"));
    }
    let payload: ManifestPayload =
        serde_json::from_str(&envelope.payload).map_err(|_| invalid("inner payload JSON shape"))?;
    if payload.schema != SCHEMA_V2 {
        return Err(invalid("unsupported inner schema"));
    }
    if payload.blobs.len() > VERIFIER_MANIFEST_MAX_ENTRIES {
        return Err(invalid("too many blob entries"));
    }
    validate_common(
        &payload.repo,
        &payload.owner_did,
        &payload.node_did,
        &payload.timestamp,
        &payload.blobs,
    )?;
    if payload.repo != expected_repo {
        return Err(invalid("signed repo does not match cloned repository"));
    }
    if payload.node_did != expected_node_did {
        return Err(invalid("signer DID does not match expected node"));
    }
    let sig_bytes: [u8; 64] = URL_SAFE_NO_PAD
        .decode(envelope.signature.as_bytes())
        .map_err(|_| invalid("signature is not base64url"))?
        .try_into()
        .map_err(|_| invalid("signature must be 64 bytes"))?;
    identity::verify(
        &expected_key,
        &signing_input(envelope.payload.as_bytes()),
        &sig_bytes,
    )
    .map_err(|_| invalid("signature verification failed"))?;

    let blobs = payload
        .blobs
        .into_iter()
        .map(|mut blob| {
            // Git object ids are hexadecimal and case-insensitive. The wire
            // accepts either spelling, while recovery compares against git's
            // lowercase tree output.
            blob.oid = blob.oid.to_ascii_lowercase();
            blob
        })
        .collect();
    Ok(VerifiedManifest {
        repo: payload.repo,
        owner_did: payload.owner_did,
        node_did: payload.node_did,
        timestamp: payload.timestamp,
        blobs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair() -> Keypair {
        Keypair::generate()
    }

    fn oid(byte: u8) -> String {
        hex::encode([byte; 20])
    }

    fn cid_for(byte: u8) -> String {
        crate::cid::Cid::from_git_object_bytes(&[byte]).to_string()
    }

    fn entries(count: usize) -> Vec<EncryptedBlobRef> {
        (0..count)
            .map(|i| EncryptedBlobRef {
                oid: format!("{:040x}", i),
                cid: cid_for((i % 251) as u8),
            })
            .collect()
    }

    fn fixture(kp: &Keypair) -> (Vec<u8>, String, String) {
        let owner = kp.did().to_string();
        let repo = canonical_repo_slug(&owner, "repo");
        let body =
            build_signed_manifest(&repo, &owner, "2026-01-01T00:00:00Z", &entries(1), kp).unwrap();
        (body, repo, kp.did().to_string())
    }

    #[test]
    fn honest_manifest_verifies_and_returns_exact_entries() {
        let kp = keypair();
        let (body, repo, did) = fixture(&kp);
        let got = verify_signed_manifest(&body, &did, &repo).unwrap();
        assert_eq!(got.repo, repo);
        assert_eq!(got.blobs, entries(1));
    }

    #[test]
    fn signing_input_is_domain_plus_exact_payload_bytes() {
        let payload = br#"{"schema":"s","repo":"r","owner_did":"o","node_did":"n","timestamp":"t","blobs":[]}"#;
        let mut expected = SIGNING_DOMAIN.to_vec();
        expected.extend_from_slice(payload);
        assert_eq!(signing_input(payload), expected);
    }

    #[test]
    fn valid_attacker_signature_is_rejected_for_wrong_expected_node() {
        let attacker = keypair();
        let expected = keypair();
        let (body, repo, _) = fixture(&attacker);
        assert!(verify_signed_manifest(&body, &expected.did().to_string(), &repo).is_err());
    }

    #[test]
    fn correct_signer_for_another_repo_is_rejected() {
        let kp = keypair();
        let owner = kp.did().to_string();
        let other_repo = canonical_repo_slug(&owner, "other");
        let body = build_signed_manifest(
            &other_repo,
            &owner,
            "2026-01-01T00:00:00Z",
            &entries(1),
            &kp,
        )
        .unwrap();
        assert!(verify_signed_manifest(
            &body,
            &kp.did().to_string(),
            &canonical_repo_slug(&owner, "repo")
        )
        .is_err());
    }

    #[test]
    fn canonical_owner_and_repo_slug_matrix() {
        assert_eq!(canonical_owner_key("did:key:z6Mkabc"), "z6Mkabc");
        assert_eq!(canonical_owner_key("z6Mkabc"), "z6Mkabc");
        assert_eq!(
            canonical_owner_key("did:web:example.com:alice"),
            "did:web:example.com:alice"
        );
        assert_eq!(
            canonical_owner_key("did:gitlawb:z6Mkfoo"),
            "did:gitlawb:z6Mkfoo"
        );
        assert_eq!(
            canonical_owner_key("did:key:did:gitlawb:z6Mkfoo"),
            "did:key:did:gitlawb:z6Mkfoo"
        );
        assert_eq!(
            canonical_repo_slug("did:key:z6Mkabc", "repo"),
            "z6Mkabc/repo"
        );
        assert_eq!(
            canonical_repo_slug("did:web:example.com:alice", "repo"),
            "did:web:example.com:alice/repo"
        );
    }

    #[test]
    fn owner_must_canonicalize_to_repo_owner() {
        let kp = keypair();
        let owner = kp.did().to_string();
        let wrong_repo = "someone-else/repo".to_string();
        assert!(build_signed_manifest(
            &wrong_repo,
            &owner,
            "2026-01-01T00:00:00Z",
            &entries(1),
            &kp
        )
        .is_err());
    }

    #[test]
    fn malformed_shape_cases_are_rejected_before_verification() {
        let kp = keypair();
        let owner = kp.did().to_string();
        let repo = canonical_repo_slug(&owner, "repo");
        for (timestamp, blobs) in [
            ("not-a-time", entries(1)),
            (
                "2026-01-01T00:00:00Z",
                vec![EncryptedBlobRef {
                    oid: "abc".into(),
                    cid: cid_for(1),
                }],
            ),
            (
                "2026-01-01T00:00:00Z",
                vec![EncryptedBlobRef {
                    oid: oid(1),
                    cid: "not-a-cid".into(),
                }],
            ),
        ] {
            assert!(build_signed_manifest(&repo, &owner, timestamp, &blobs, &kp).is_err());
        }
        let duplicate = vec![
            EncryptedBlobRef {
                oid: oid(1),
                cid: cid_for(1),
            },
            EncryptedBlobRef {
                oid: oid(1),
                cid: cid_for(2),
            },
        ];
        assert!(
            build_signed_manifest(&repo, &owner, "2026-01-01T00:00:00Z", &duplicate, &kp).is_err()
        );
    }

    #[test]
    fn outer_and_inner_schema_unknown_fields_and_bad_signature_are_rejected() {
        let kp = keypair();
        let (body, repo, did) = fixture(&kp);
        for raw in [
            br#"{"schema":"gitlawb/encrypted-manifest/v1","payload":"{}","signature":"x"}"#.to_vec(),
            br#"{"schema":"gitlawb/encrypted-manifest/v2","payload":"{}","signature":"x","extra":1}"#.to_vec(),
            br#"{"schema":"gitlawb/encrypted-manifest/v2","payload":"{}"}"#.to_vec(),
        ] {
            assert!(verify_signed_manifest(&raw, &did, &repo).is_err());
        }
        let mut tampered = body.clone();
        let pos = tampered.len() - 3;
        tampered[pos] = if tampered[pos] == b'A' { b'B' } else { b'A' };
        assert!(verify_signed_manifest(&tampered, &did, &repo).is_err());
    }

    #[test]
    fn oid_shape_matrix() {
        assert!(is_hex_oid(&"a".repeat(40)));
        assert!(is_hex_oid(&"a".repeat(64)));
        for bad in [
            "",
            "abc",
            &"z".repeat(40),
            "../".repeat(14).trim_end_matches('/'),
        ] {
            assert!(!is_hex_oid(bad), "{bad:?}");
        }
    }

    #[test]
    fn longest_slugs_share_a_fixed_length_collision_resistant_digest() {
        let owner = "z6Mk".to_string() + &"a".repeat(44);
        let a = canonical_repo_slug(&owner, &format!("{}a", "r".repeat(79)));
        let b = canonical_repo_slug(&owner, &format!("{}b", "r".repeat(79)));
        assert!(a.len() > 128);
        assert_eq!(repo_digest(&a).len(), 43);
        assert_eq!(repo_digest(&b).len(), 43);
        assert_ne!(repo_digest(&a), repo_digest(&b));
    }

    #[test]
    fn cidv1_raw_and_dag_pb_pass_but_cidv0_and_paths_fail() {
        let kp = keypair();
        let owner = kp.did().to_string();
        let repo = canonical_repo_slug(&owner, "repo");
        assert!(build_signed_manifest(
            &repo,
            &owner,
            "2026-01-01T00:00:00Z",
            &[EncryptedBlobRef {
                oid: oid(1),
                cid: cid_for(1)
            }],
            &kp
        )
        .is_ok());
        for bad in [
            "",
            "../x",
            "QmYwAPJzv5CZsnAzt8auVZRn7YHf7zq8Sa3s7kk6N6E5B1",
            "not-a-cid",
        ] {
            assert!(
                build_signed_manifest(
                    &repo,
                    &owner,
                    "2026-01-01T00:00:00Z",
                    &[EncryptedBlobRef {
                        oid: oid(1),
                        cid: bad.into()
                    }],
                    &kp
                )
                .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn shard_boundaries_are_disjoint_and_within_targets() {
        let kp = keypair();
        let owner = kp.did().to_string();
        let repo = canonical_repo_slug(&owner, "repo");
        let one =
            build_signed_manifest_shards(&repo, &owner, "2026-01-01T00:00:00Z", &entries(256), &kp)
                .unwrap();
        assert_eq!(one.len(), 1);
        assert!(one[0].len() <= WRITER_MANIFEST_TARGET_BYTES);
        let two =
            build_signed_manifest_shards(&repo, &owner, "2026-01-01T00:00:00Z", &entries(257), &kp)
                .unwrap();
        assert_eq!(two.len(), 2);
        let mut seen = HashSet::new();
        for shard in two {
            assert!(shard.len() <= WRITER_MANIFEST_TARGET_BYTES);
            let verified = verify_signed_manifest(&shard, &kp.did().to_string(), &repo).unwrap();
            assert!(verified.blobs.len() <= WRITER_SHARD_MAX_ENTRIES);
            for blob in verified.blobs {
                assert!(seen.insert(blob.oid));
            }
        }
        assert_eq!(seen.len(), 257);
    }

    #[test]
    fn verifier_entry_count_boundary() {
        let kp = keypair();
        let owner = kp.did().to_string();
        let repo = canonical_repo_slug(&owner, "repo");
        let ok = build_signed_manifest(
            &repo,
            &owner,
            "2026-01-01T00:00:00Z",
            &entries(VERIFIER_MANIFEST_MAX_ENTRIES),
            &kp,
        )
        .unwrap();
        assert_eq!(
            verify_signed_manifest(&ok, &kp.did().to_string(), &repo)
                .unwrap()
                .blobs
                .len(),
            VERIFIER_MANIFEST_MAX_ENTRIES
        );
        assert!(build_signed_manifest(
            &repo,
            &owner,
            "2026-01-01T00:00:00Z",
            &entries(VERIFIER_MANIFEST_MAX_ENTRIES + 1),
            &kp
        )
        .is_err());
    }

    #[test]
    fn fixed_key_signs_and_verifies_fixed_payload_bytes() {
        let kp = Keypair::from_seed(&[7u8; 32]).unwrap();
        let owner = kp.did().to_string();
        let repo = canonical_repo_slug(&owner, "repo");
        let first =
            build_signed_manifest(&repo, &owner, "2026-01-01T00:00:00Z", &entries(1), &kp).unwrap();
        let second =
            build_signed_manifest(&repo, &owner, "2026-01-01T00:00:00Z", &entries(1), &kp).unwrap();
        assert_eq!(
            first, second,
            "Ed25519 signing and exact payload bytes must be deterministic"
        );
        verify_signed_manifest(&first, &kp.did().to_string(), &repo).unwrap();
    }

    #[test]
    fn unsigned_v1_shaped_bytes_are_rejected() {
        let kp = keypair();
        let owner = kp.did().to_string();
        let repo = canonical_repo_slug(&owner, "repo");
        let v1 = br#"{"schema":"gitlawb/encrypted-manifest/v1","repo":"x","owner_did":"x","node_did":"x","timestamp":"2026-01-01T00:00:00Z","blobs":[]}"#;
        assert!(verify_signed_manifest(v1, &kp.did().to_string(), &repo).is_err());
    }

    #[test]
    fn verifier_normalizes_uppercase_oids_and_duplicates_are_case_insensitive() {
        let kp = keypair();
        let owner = kp.did().to_string();
        let repo = canonical_repo_slug(&owner, "repo");
        let upper = vec![EncryptedBlobRef {
            oid: oid(0xab).to_ascii_uppercase(),
            cid: cid_for(1),
        }];
        let body =
            build_signed_manifest(&repo, &owner, "2026-01-01T00:00:00Z", &upper, &kp).unwrap();
        let verified = verify_signed_manifest(&body, &kp.did().to_string(), &repo).unwrap();
        assert_eq!(verified.blobs[0].oid, oid(0xab));

        let duplicate = vec![
            EncryptedBlobRef {
                oid: oid(0xab).to_ascii_uppercase(),
                cid: cid_for(1),
            },
            EncryptedBlobRef {
                oid: oid(0xab),
                cid: cid_for(2),
            },
        ];
        assert!(
            build_signed_manifest(&repo, &owner, "2026-01-01T00:00:00Z", &duplicate, &kp).is_err()
        );
    }

    #[test]
    fn sharding_is_not_capped_by_one_manifests_verifier_entry_limit() {
        let kp = keypair();
        let owner = kp.did().to_string();
        let repo = canonical_repo_slug(&owner, "repo");
        let total = VERIFIER_MANIFEST_MAX_ENTRIES + 1;
        let shards = build_signed_manifest_shards(
            &repo,
            &owner,
            "2026-01-01T00:00:00Z",
            &entries(total),
            &kp,
        )
        .unwrap();
        assert!(shards.len() >= 5);
        let mut count = 0usize;
        let mut seen = HashSet::new();
        for shard in shards {
            assert!(shard.len() <= WRITER_MANIFEST_TARGET_BYTES);
            let verified = verify_signed_manifest(&shard, &kp.did().to_string(), &repo).unwrap();
            assert!(verified.blobs.len() <= WRITER_SHARD_MAX_ENTRIES);
            count += verified.blobs.len();
            for blob in verified.blobs {
                assert!(seen.insert(blob.oid));
            }
        }
        assert_eq!(count, total);
        assert_eq!(seen.len(), total);
    }
}
