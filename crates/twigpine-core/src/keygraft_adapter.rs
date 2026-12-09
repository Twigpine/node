//! Local-branch `keygraft` identity-resolution adapter for Twigpine `Did`s.
//!
//! Resolves a `did:key` identity's current post-quantum key set via
//! `keygraft::adapter::resolve_identity`. Artifact signature formats
//! (e.g. Twigpine's HTTP signatures) remain separate protocol decisions.

use keygraft::adapter::{resolve_identity, AdapterError, IdentityLogStore};
use keygraft::crypto::CryptoBackend;
use keygraft::registry::Algorithm;
use keygraft::state::VerifierState;
use keygraft::verify::{VerifierConfig, VerifyOutput};
use keygraft::{Error, ErrorCode};

use crate::did::Did;

/// Resolve a Twigpine `Did` against a `keygraft` log store.
pub fn resolve_did(
    did: &Did,
    store: &mut dyn IdentityLogStore,
    receipt_bytes: &[&[u8]],
    state: Option<&mut dyn VerifierState>,
    now: u64,
    config: &VerifierConfig,
    backend: &dyn CryptoBackend,
) -> Result<VerifyOutput, AdapterError> {
    resolve_identity(
        did.as_str(),
        store,
        receipt_bytes,
        state,
        now,
        config,
        backend,
    )
}

/// Verify an algorithm-tagged artifact signature (e.g. RFC 9421 `alg="ml-dsa-65"`
/// HTTP signature base or ref-update certificate) against a `did:key`'s current
/// `keygraft`-resolved key set.
///
/// Fails closed if the identity is revoked, if `alg_tag` is unknown/unsupported,
/// if `require_qr` is true and the algorithm is classical, or if no key of that
/// algorithm in the current key set verifies `sig_bytes`.
///
/// `state` is fork memory for identity logs, not for artifacts. `keygraft`
/// records each `(did, seq)` it sees only after the whole log verifies and any
/// required anchor is present, so it advances on a valid log even when the
/// artifact signature then fails. Only the DID's own keys can produce a valid
/// log, so a bad artifact cannot write anything into `state`. The cheap
/// algorithm, policy and length checks run first and leave `state` untouched.
#[allow(clippy::too_many_arguments)]
pub fn verify_artifact_signature(
    did: &Did,
    store: &mut dyn IdentityLogStore,
    receipt_bytes: &[&[u8]],
    state: Option<&mut dyn VerifierState>,
    now: u64,
    config: &VerifierConfig,
    backend: &dyn CryptoBackend,
    alg_tag: &str,
    message: &[u8],
    sig_bytes: &[u8],
    require_qr: bool,
) -> Result<VerifyOutput, AdapterError> {
    let alg = Algorithm::from_tag(alg_tag).map_err(AdapterError::Verification)?;
    if require_qr && !alg.is_quantum_resistant() {
        return Err(AdapterError::Verification(Error::new(
            ErrorCode::PolicyUnmet,
            format!("artifact algorithm {alg_tag} is not quantum-resistant"),
        )));
    }
    if sig_bytes.len() != alg.signature_len() {
        return Err(AdapterError::Verification(Error::new(
            ErrorCode::BadLength,
            format!("wrong signature length for {alg_tag}"),
        )));
    }
    let output = resolve_did(did, store, receipt_bytes, state, now, config, backend)?;
    if output.revoked() {
        return Err(AdapterError::Verification(Error::new(
            ErrorCode::AfterRevocation,
            "identity has been revoked",
        )));
    }
    for key in output.current_keys() {
        // `verify` reports a mismatch as `Ok(false)`, not `Err`, so only an
        // explicit `Ok(true)` counts as a verifying key.
        if key.algorithm() == alg && matches!(backend.verify(key, message, sig_bytes), Ok(true)) {
            return Ok(output);
        }
    }
    Err(AdapterError::Verification(Error::new(
        ErrorCode::BadSignature,
        "artifact signature did not verify against any current key for this algorithm",
    )))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use keygraft::crypto::aws_lc::AwsLcBackend;
    use keygraft::crypto::{signing_bytes, CryptoBackend, SignatureType};
    use keygraft::keys::{Commitment, PublicKey, RootDid};
    use keygraft::registry::Algorithm;
    use keygraft::verify::VerifierConfig;

    use super::*;

    struct MemStore(HashMap<String, Vec<Vec<u8>>>);

    impl IdentityLogStore for MemStore {
        fn load_log(&mut self, did: &str) -> Result<Option<Vec<Vec<u8>>>, String> {
            Ok(self.0.get(did).cloned())
        }
    }

    /// A `did:key` whose binding log carries one Ed25519 and one ML-DSA-65
    /// key, with the secret halves returned for signing artifacts.
    struct Fixture {
        did: Did,
        store: MemStore,
        ed_secret: Vec<u8>,
        pq_secret: Vec<u8>,
    }

    fn fixture(backend: &AwsLcBackend) -> Fixture {
        let ed = backend.generate_keypair(Algorithm::Ed25519).unwrap();
        let pq = backend.generate_keypair(Algorithm::MlDsa65).unwrap();
        let next_ed = backend.generate_keypair(Algorithm::Ed25519).unwrap();
        let next_pq = backend.generate_keypair(Algorithm::MlDsa65).unwrap();

        let ed_pub = PublicKey::from_bytes(Algorithm::Ed25519, ed.public_key).unwrap();
        let pq_pub = PublicKey::from_bytes(Algorithm::MlDsa65, pq.public_key).unwrap();
        let next_ed_pub = PublicKey::from_bytes(Algorithm::Ed25519, next_ed.public_key).unwrap();
        let next_pq_pub = PublicKey::from_bytes(Algorithm::MlDsa65, next_pq.public_key).unwrap();

        let root = RootDid::from_key(&ed_pub).unwrap();
        let next_keys_json =
            serde_json::json!([next_ed_pub.multibase(), next_pq_pub.multibase()]).to_string();
        let next_commit = Commitment::from_data(next_keys_json.as_bytes());

        let body_str = serde_json::json!({
            "created": 1_700_000_000u64,
            "did": root.as_str(),
            "keys": [ed_pub.multibase(), pq_pub.multibase()],
            "next": format!("u{}", URL_SAFE_NO_PAD.encode(next_commit.multihash())),
            "prev": null,
            "seq": 0u64,
            "type": "binding",
            "v": 0u64,
        })
        .to_string();
        let msg = signing_bytes(SignatureType::Binding, body_str.as_bytes());
        let ed_sig = URL_SAFE_NO_PAD.encode(
            backend
                .sign(Algorithm::Ed25519, &ed.secret_key, &msg)
                .unwrap(),
        );
        let pq_sig = URL_SAFE_NO_PAD.encode(
            backend
                .sign(Algorithm::MlDsa65, &pq.secret_key, &msg)
                .unwrap(),
        );
        let envelope = format!(
            r#"{{"body":{body_str},"sigs":[{{"key":"{}","sig":"{ed_sig}"}},{{"key":"{}","sig":"{pq_sig}"}}]}}"#,
            ed_pub.multibase(),
            pq_pub.multibase()
        );

        let did: Did = root.as_str().parse().unwrap();
        assert!(did.is_did_key());

        let store = MemStore(HashMap::from([(
            did.as_str().to_owned(),
            vec![envelope.into_bytes()],
        )]));

        Fixture {
            did,
            store,
            ed_secret: ed.secret_key,
            pq_secret: pq.secret_key,
        }
    }

    const ARTIFACT: &[u8] = b"POST /v1/repo/push\ncontent-digest: sha-256=:abc:";

    fn verify_pq(
        fx: &mut Fixture,
        message: &[u8],
        sig: &[u8],
    ) -> Result<VerifyOutput, AdapterError> {
        verify_artifact_signature(
            &fx.did,
            &mut fx.store,
            &[],
            None,
            1_700_000_010,
            &VerifierConfig::default(),
            &AwsLcBackend,
            "ml-dsa-65",
            message,
            sig,
            true,
        )
    }

    fn assert_bad_signature(result: Result<VerifyOutput, AdapterError>) {
        match result {
            Err(AdapterError::Verification(e)) => assert_eq!(e.code(), ErrorCode::BadSignature),
            Err(other) => panic!("expected BadSignature, got {other:?}"),
            Ok(_) => panic!("expected BadSignature, signature was accepted"),
        }
    }

    #[test]
    fn resolves_did_and_verifies_pq_artifact_signature() {
        let backend = AwsLcBackend;
        let mut fx = fixture(&backend);

        let pq_artifact_sig = backend
            .sign(Algorithm::MlDsa65, &fx.pq_secret, ARTIFACT)
            .unwrap();
        let ed_artifact_sig = backend
            .sign(Algorithm::Ed25519, &fx.ed_secret, ARTIFACT)
            .unwrap();

        // ML-DSA-65 artifact signature passes with require_qr = true
        let out = verify_pq(&mut fx, ARTIFACT, &pq_artifact_sig).unwrap();
        assert_eq!(out.current_keys().len(), 2);
        assert!(!out.revoked());

        // Classical Ed25519 artifact signature is rejected when require_qr = true
        let err = verify_artifact_signature(
            &fx.did,
            &mut fx.store,
            &[],
            None,
            1_700_000_010,
            &VerifierConfig::default(),
            &backend,
            "ed25519",
            ARTIFACT,
            &ed_artifact_sig,
            true,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            AdapterError::Verification(e) if e.code() == ErrorCode::PolicyUnmet
        ));
    }

    // The backend reports a mismatch as Ok(false). Each case here has the
    // right algorithm and length, so it reaches the verify loop and must be
    // refused there rather than accepted because verify returned Ok.
    #[test]
    fn rejects_pq_artifact_signature_that_does_not_verify() {
        let backend = AwsLcBackend;
        let mut fx = fixture(&backend);
        let valid = backend
            .sign(Algorithm::MlDsa65, &fx.pq_secret, ARTIFACT)
            .unwrap();
        assert!(verify_pq(&mut fx, ARTIFACT, &valid).is_ok());

        let zeros = vec![0u8; Algorithm::MlDsa65.signature_len()];
        assert_bad_signature(verify_pq(&mut fx, ARTIFACT, &zeros));

        let mut corrupted = valid.clone();
        corrupted[0] ^= 0x01;
        assert_bad_signature(verify_pq(&mut fx, ARTIFACT, &corrupted));

        let changed = b"POST /v1/repo/push\ncontent-digest: sha-256=:abd:";
        assert_bad_signature(verify_pq(&mut fx, changed, &valid));
    }

    #[test]
    fn verifier_state_tracks_the_log_not_the_artifact() {
        let backend = AwsLcBackend;
        let mut fx = fixture(&backend);
        let check = |fx: &mut Fixture, state: &mut keygraft::state::InMemoryState, sig: &[u8]| {
            verify_artifact_signature(
                &fx.did,
                &mut fx.store,
                &[],
                Some(state),
                1_700_000_010,
                &VerifierConfig::default(),
                &AwsLcBackend,
                "ml-dsa-65",
                ARTIFACT,
                sig,
                true,
            )
        };

        // A valid log is remembered even though the artifact signature fails.
        let mut state = keygraft::state::InMemoryState::new();
        let zeros = vec![0u8; Algorithm::MlDsa65.signature_len()];
        assert_bad_signature(check(&mut fx, &mut state, &zeros));
        assert!(state.iter_first_seen().count() > 0);
        assert_eq!(state.forked_identities().count(), 0);

        // A malformed signature is refused before the log is read.
        let mut untouched = keygraft::state::InMemoryState::new();
        assert!(check(&mut fx, &mut untouched, &[0u8; 3]).is_err());
        assert_eq!(untouched.iter_first_seen().count(), 0);
    }
}
