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
        if key.algorithm() == alg && backend.verify(key, message, sig_bytes).is_ok() {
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
    use std::path::Path;

    use keygraft::crypto::aws_lc::AwsLcBackend;
    use keygraft::verify::VerifierConfig;

    use super::*;

    struct MemStore(HashMap<String, Vec<Vec<u8>>>);

    impl IdentityLogStore for MemStore {
        fn load_log(&mut self, did: &str) -> Result<Option<Vec<Vec<u8>>>, String> {
            Ok(self.0.get(did).cloned())
        }
    }

    #[test]
    fn resolves_twigpine_did_with_keygraft_binding() {
        let vector: serde_json::Value = serde_json::from_slice(
            &std::fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../../keybind/vectors/v0/positive/valid-binding.json"),
            )
            .unwrap(),
        )
        .unwrap();
        let log: Vec<Vec<u8>> = vector["log"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().as_bytes().to_vec())
            .collect();
        let envelope: serde_json::Value = serde_json::from_slice(&log[0]).unwrap();
        let did: Did = envelope["body"]["did"].as_str().unwrap().parse().unwrap();
        assert!(did.is_did_key());

        let mut store = MemStore(HashMap::from([(did.as_str().to_owned(), log)]));
        let out = resolve_did(
            &did,
            &mut store,
            &[],
            None,
            1_700_000_010,
            &VerifierConfig::default(),
            &AwsLcBackend,
        )
        .unwrap();

        assert_eq!(out.current_keys().len(), 2);
        assert!(!out.revoked());
        assert!(!out.forked());
    }
}
