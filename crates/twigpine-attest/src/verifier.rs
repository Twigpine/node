//! Verifier trait, registry, and policy.
//!
//! A [`Registry`] requires a trusted signer and maps a type discriminator to a
//! verifier. [`Policy`] controls how unregistered types and batch errors are
//! handled.
//!
//! Under [`Policy::RequireAll`] the registry never short-circuits on unknown
//! types or verification errors: any third party can attach an attestation.
//! Unknown types from trusted signers are reported as `fully_verified = false`.
//! Entries that fail verification are dropped, and only fully verified entries
//! can satisfy `required_types`.

use std::collections::{HashMap, HashSet};

use crate::attestation::{did_key_from_verifying_key, Attestation};
use crate::error::{Error, Result};

/// Verifier for one attestation type. Implementors declare the discriminator
/// they handle and validate the payload's shape. [`Registry::verify`] checks the
/// signature, cert-hash binding, and signer trust before `verify_payload` runs.
pub trait AttestationVerifier: Send + Sync {
    /// The discriminator this verifier handles. Must be a `'static` literal
    /// so the registry can key on it without copying.
    fn type_(&self) -> &'static str;

    /// Validate payload structure. Signature is already verified.
    fn verify_payload(&self, payload: &serde_json::Value) -> Result<()>;
}

/// What to do for attestation types with no registered verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Policy {
    /// Unknown types from trusted signers pass as `fully_verified = false`. Default.
    #[default]
    AcceptKnown,

    /// Every entry in `required_types` must be present and fully verified.
    /// Unknown types from trusted signers are accepted unverified, and entries
    /// that fail verification are dropped rather than aborting the batch.
    RequireAll,

    /// Reject every attestation whose type is not registered.
    RejectUnknown,
}

/// Result of verifying one attestation.
#[derive(Debug, Clone)]
pub struct VerifiedAttestation {
    /// Type discriminator.
    pub type_: String,
    /// Signer's `did:key`.
    pub signer: String,
    /// Lowercase SHA-256 hex of the cert body the attestation bound to.
    pub cert_hash: String,
    /// `true` when the signer is trusted and a registered verifier accepted the
    /// payload. `false` when the policy let an unknown type through.
    pub fully_verified: bool,
}

/// Verifiers keyed by type discriminator and configured with trusted signers.
pub struct Registry {
    by_type: HashMap<&'static str, Box<dyn AttestationVerifier>>,
    trusted_signers: HashSet<String>,
    policy: Policy,
    required_types: Vec<String>,
}

impl Registry {
    /// Registry with no type verifiers and the default policy. Supply canonical
    /// Ed25519 `did:key` strings from trusted configuration, not from the
    /// attestations being verified. An empty allowlist trusts no signer.
    pub fn new(trusted_signers: impl IntoIterator<Item = String>) -> Self {
        Self {
            by_type: HashMap::new(),
            trusted_signers: trusted_signers.into_iter().collect(),
            policy: Policy::default(),
            required_types: Vec::new(),
        }
    }

    /// Register a verifier by value. Returns the prior verifier for the same
    /// type, if any, so callers can detect double-registration.
    pub fn register<V: AttestationVerifier + 'static>(
        &mut self,
        verifier: V,
    ) -> Option<Box<dyn AttestationVerifier>> {
        self.register_boxed(Box::new(verifier))
    }

    /// Like [`Self::register`] but takes an already-boxed trait object — useful
    /// when verifiers are constructed dynamically.
    pub fn register_boxed(
        &mut self,
        verifier: Box<dyn AttestationVerifier>,
    ) -> Option<Box<dyn AttestationVerifier>> {
        let key = verifier.type_();
        self.by_type.insert(key, verifier)
    }

    /// Switch policy.
    pub fn with_policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }

    /// Type discriminators that must be present and verified under
    /// `Policy::RequireAll`. Ignored under other policies.
    pub fn require_types<I, S>(mut self, types: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.required_types = types.into_iter().map(Into::into).collect();
        self
    }

    /// Active policy.
    pub fn policy(&self) -> Policy {
        self.policy
    }

    /// Verify signature, cert-hash binding, signer trust, and (if a verifier
    /// is registered) payload structure.
    pub fn verify(
        &self,
        attestation: &Attestation,
        expected_cert_hash: [u8; 32],
    ) -> Result<VerifiedAttestation> {
        let verified_key = attestation.verify_signature(expected_cert_hash)?;
        let signer = did_key_from_verifying_key(&verified_key);
        if !self.trusted_signers.contains(&signer) {
            return Err(Error::UntrustedSigner(signer));
        }

        let fully = match self.by_type.get(attestation.type_.as_str()) {
            Some(v) => {
                v.verify_payload(&attestation.payload)?;
                true
            }
            None => match self.policy {
                Policy::AcceptKnown | Policy::RequireAll => false,
                Policy::RejectUnknown => {
                    return Err(Error::UnknownType(attestation.type_.clone()));
                }
            },
        };

        Ok(VerifiedAttestation {
            type_: attestation.type_.clone(),
            signer,
            cert_hash: attestation.cert_hash.clone(),
            fully_verified: fully,
        })
    }

    /// Verify a batch, then enforce `RequireAll`.
    ///
    /// Under [`Policy::RequireAll`], attestations that fail verification
    /// (including those from untrusted signers) are dropped rather than
    /// aborting the batch. A valid attestation of an unknown type from a
    /// trusted signer stays in the result with `fully_verified: false`.
    /// A required type without any fully verified entries fails with
    /// [`Error::RequiredMissing`].
    ///
    /// Under `AcceptKnown` and `RejectUnknown` the batch stays strict: the
    /// first verification error is surfaced to the caller.
    pub fn verify_all(
        &self,
        attestations: &[Attestation],
        expected_cert_hash: [u8; 32],
    ) -> Result<Vec<VerifiedAttestation>> {
        if self.policy != Policy::RequireAll {
            let mut verified = Vec::with_capacity(attestations.len());
            for a in attestations {
                verified.push(self.verify(a, expected_cert_hash)?);
            }
            return Ok(verified);
        }

        // RequireAll: drop entries that fail to verify instead of aborting.
        let verified: Vec<VerifiedAttestation> = attestations
            .iter()
            .filter_map(|a| self.verify(a, expected_cert_hash).ok())
            .collect();
        for required in &self.required_types {
            let present = verified
                .iter()
                .any(|v| &v.type_ == required && v.fully_verified);
            if !present {
                return Err(Error::RequiredMissing(required.clone()));
            }
        }
        Ok(verified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::AttestationPayload;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use serde::{Deserialize, Serialize};

    fn fresh() -> SigningKey {
        SigningKey::generate(&mut OsRng)
    }

    fn registry_for(signer: &SigningKey) -> Registry {
        Registry::new([did_key_from_verifying_key(&signer.verifying_key())])
    }

    #[derive(Serialize, Deserialize)]
    struct Demo {
        a: String,
    }
    impl AttestationPayload for Demo {
        fn payload_type() -> &'static str {
            "demo/v1"
        }
    }

    struct DemoVerifier;
    impl AttestationVerifier for DemoVerifier {
        fn type_(&self) -> &'static str {
            "demo/v1"
        }
        fn verify_payload(&self, payload: &serde_json::Value) -> Result<()> {
            payload
                .get("a")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|_| ())
                .ok_or_else(|| Error::Payload("missing or empty 'a'".to_string()))
        }
    }

    /// A second verifier that has the same discriminator as `DemoVerifier` —
    /// used to test last-wins on `register`.
    struct DemoVerifierAlt;
    impl AttestationVerifier for DemoVerifierAlt {
        fn type_(&self) -> &'static str {
            "demo/v1"
        }
        fn verify_payload(&self, _payload: &serde_json::Value) -> Result<()> {
            Err(Error::Payload("alt always rejects".to_string()))
        }
    }

    #[derive(Serialize, Deserialize)]
    struct Other {
        x: u32,
    }
    impl AttestationPayload for Other {
        fn payload_type() -> &'static str {
            "other/v1"
        }
    }

    fn sample_hash() -> [u8; 32] {
        let mut h = [0u8; 32];
        for (i, b) in h.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        h
    }

    fn signed_demo(sk: &SigningKey, cert_hash: [u8; 32], a: &str) -> Attestation {
        Attestation::sign(sk, Demo { a: a.to_string() }, cert_hash).unwrap()
    }

    fn signed_other(sk: &SigningKey, cert_hash: [u8; 32], x: u32) -> Attestation {
        Attestation::sign(sk, Other { x }, cert_hash).unwrap()
    }

    #[test]
    fn registry_accepts_registered_type() {
        let sk = fresh();
        let cert_hash = sample_hash();
        let mut reg = registry_for(&sk);
        reg.register(DemoVerifier);
        let att = signed_demo(&sk, cert_hash, "ok");
        let v = reg.verify(&att, cert_hash).unwrap();
        assert!(v.fully_verified);
        assert_eq!(v.type_, "demo/v1");
        assert_eq!(v.cert_hash, hex::encode(cert_hash));
        assert_eq!(v.signer, did_key_from_verifying_key(&sk.verifying_key()));
    }

    #[test]
    fn registry_rejects_registered_type_from_untrusted_signer() {
        let signer = fresh();
        let cert_hash = sample_hash();
        let att = signed_demo(&signer, cert_hash, "ok");
        att.verify_signature(cert_hash).unwrap();

        let mut reg = Registry::new([]);
        reg.register(DemoVerifier);

        let err = reg
            .verify(&att, cert_hash)
            .expect_err("a valid signature from an untrusted signer must be rejected");
        assert!(matches!(err, Error::UntrustedSigner(did) if did == att.signer));
    }

    #[test]
    fn require_all_needs_a_trusted_signer_for_the_required_type() {
        let trusted = fresh();
        let untrusted = fresh();
        let cert_hash = sample_hash();
        let real = signed_demo(&trusted, cert_hash, "ok");
        let forged = signed_demo(&untrusted, cert_hash, "ok");
        let mut reg = registry_for(&trusted)
            .with_policy(Policy::RequireAll)
            .require_types(["demo/v1"]);
        reg.register(DemoVerifier);

        let err = reg
            .verify_all(std::slice::from_ref(&forged), cert_hash)
            .expect_err("an untrusted signer cannot satisfy a required type");
        assert!(matches!(err, Error::RequiredMissing(t) if t == "demo/v1"));

        let verified = reg.verify_all(&[forged, real], cert_hash).unwrap();
        assert_eq!(verified.len(), 1);
        assert!(verified[0].fully_verified);
        assert_eq!(
            verified[0].signer,
            did_key_from_verifying_key(&trusted.verifying_key())
        );
    }

    #[test]
    fn accept_known_lets_unknown_pass_unverified() {
        let sk = fresh();
        let cert_hash = sample_hash();
        let reg = registry_for(&sk).with_policy(Policy::AcceptKnown);
        let att = signed_demo(&sk, cert_hash, "ok");
        let v = reg.verify(&att, cert_hash).unwrap();
        assert!(!v.fully_verified);
    }

    #[test]
    fn reject_unknown_blocks_unregistered_types() {
        let sk = fresh();
        let cert_hash = sample_hash();
        let reg = registry_for(&sk).with_policy(Policy::RejectUnknown);
        let att = signed_demo(&sk, cert_hash, "ok");
        let err = reg.verify(&att, cert_hash).unwrap_err();
        assert!(matches!(err, Error::UnknownType(_)));
    }

    #[test]
    fn require_all_enforces_presence() {
        let sk = fresh();
        let cert_hash = sample_hash();
        let mut reg = registry_for(&sk)
            .with_policy(Policy::RequireAll)
            .require_types(["demo/v1"]);
        reg.register(DemoVerifier);

        let err = reg.verify_all(&[], cert_hash).unwrap_err();
        assert!(matches!(err, Error::RequiredMissing(t) if t == "demo/v1"));

        let att = signed_demo(&sk, cert_hash, "ok");
        let v = reg.verify_all(&[att], cert_hash).unwrap();
        assert_eq!(v.len(), 1);
    }

    /// Even when a junk attestation of an unrelated type is attached first, a
    /// `RequireAll` registry must still accept the cert as long as the
    /// required type is present and fully verified — the attacker shouldn't
    /// be able to DoS the cert by attaching `attacker/spam/v1` before
    /// `covenant/exec/v1`.
    #[test]
    fn require_all_is_lenient_on_unknown_types_in_the_batch() {
        let sk = fresh();
        let cert_hash = sample_hash();
        let mut reg = registry_for(&sk)
            .with_policy(Policy::RequireAll)
            .require_types(["demo/v1"]);
        reg.register(DemoVerifier);

        let spam = signed_other(&sk, cert_hash, 7);
        let real = signed_demo(&sk, cert_hash, "ok");
        let verified = reg.verify_all(&[spam, real], cert_hash).unwrap();
        assert_eq!(verified.len(), 2);
        assert!(verified
            .iter()
            .any(|v| v.type_ == "demo/v1" && v.fully_verified));
        assert!(verified
            .iter()
            .any(|v| v.type_ == "other/v1" && !v.fully_verified));
    }

    /// The strict policies must surface a batch member's verification error
    /// through `verify_all`, not launder it into a partial result. This binds
    /// the POLICY BOUNDARY itself: only the `RequireAll` arm may drop failing
    /// entries, and an apparently harmless cleanup that applies its
    /// `filter_map(Result::ok)` shape to the strict arms would silently turn
    /// the fail-closed contracts into fail-open — with every per-attestation
    /// `verify` test still green, because none of them go through the batch
    /// path. The failing entry is a wrong-cert-hash attestation (signed over a
    /// different hash than the batch expects), a genuine `Err` under every
    /// policy.
    #[test]
    fn strict_policies_propagate_a_batch_members_error() {
        let sk = fresh();
        let cert_hash = sample_hash();
        let mut wrong_hash = sample_hash();
        wrong_hash[0] ^= 0xff;

        for policy in [Policy::AcceptKnown, Policy::RejectUnknown] {
            let mut reg = registry_for(&sk).with_policy(policy);
            reg.register(DemoVerifier);
            let good = signed_demo(&sk, cert_hash, "ok");
            let bad = signed_demo(&sk, wrong_hash, "ok");
            let err = reg
                .verify_all(&[good, bad], cert_hash)
                .expect_err("a strict policy must fail the whole batch");
            assert!(
                matches!(err, Error::Signature(_) | Error::CertHashMismatch),
                "expected the underlying verification error, got {err:?}"
            );
        }
    }

    /// A required type that is present but unverified (no verifier registered
    /// even though the type appears in `required_types`) must fail
    /// `verify_all` with `RequiredMissing`. Catches a misconfiguration where
    /// the operator listed a type but forgot to register a verifier.
    #[test]
    fn require_all_rejects_present_but_unverified_required_type() {
        let sk = fresh();
        let cert_hash = sample_hash();
        let reg = registry_for(&sk)
            .with_policy(Policy::RequireAll)
            .require_types(["demo/v1"]); // type listed, but no verifier registered.

        let att = signed_demo(&sk, cert_hash, "ok");
        let err = reg.verify_all(&[att], cert_hash).unwrap_err();
        assert!(matches!(err, Error::RequiredMissing(t) if t == "demo/v1"));
    }

    /// A cert-hash that does not match `sample_hash()`, so an attestation
    /// signed against it fails `verify_signature` when the batch is checked
    /// against `sample_hash()`.
    fn other_hash() -> [u8; 32] {
        let mut h = sample_hash();
        h[0] ^= 0xff;
        h
    }

    /// Under `RequireAll`, a malformed attestation (here: signed against the
    /// wrong cert hash, so it fails signature verification) attached alongside a
    /// valid required one must not abort the batch. The junk is dropped and the
    /// cert still verifies. Before the fix, `verify_all` propagated the error
    /// via `?` and the whole batch failed — the DoS vector the docstring warns
    /// about.
    #[test]
    fn require_all_drops_a_malformed_extra_and_still_accepts() {
        let sk = fresh();
        let cert_hash = sample_hash();
        let mut reg = registry_for(&sk)
            .with_policy(Policy::RequireAll)
            .require_types(["demo/v1"]);
        reg.register(DemoVerifier);

        // Signed against `other_hash()`, so it will not verify under `cert_hash`.
        let malformed = signed_demo(&sk, other_hash(), "boom");
        let real = signed_demo(&sk, cert_hash, "ok");

        let verified = reg
            .verify_all(&[malformed, real], cert_hash)
            .expect("a malformed extra must not abort the batch under RequireAll");
        assert_eq!(verified.len(), 1, "the malformed entry should be dropped");
        assert!(verified
            .iter()
            .any(|v| v.type_ == "demo/v1" && v.fully_verified));
    }

    /// Leniency must not open a hole: if the *only* attestation of a required
    /// type is malformed, dropping it leaves the required type absent and
    /// `verify_all` must still fail with `RequiredMissing`. Guards against a fix
    /// that skips errors so eagerly it lets an unverified required type pass.
    #[test]
    fn require_all_rejects_when_only_a_malformed_required_type_is_present() {
        let sk = fresh();
        let cert_hash = sample_hash();
        let mut reg = registry_for(&sk)
            .with_policy(Policy::RequireAll)
            .require_types(["demo/v1"]);
        reg.register(DemoVerifier);

        // The sole demo/v1 is bound to the wrong cert hash → fails verification.
        let malformed_required = signed_demo(&sk, other_hash(), "ok");

        let err = reg
            .verify_all(&[malformed_required], cert_hash)
            .unwrap_err();
        assert!(matches!(err, Error::RequiredMissing(t) if t == "demo/v1"));
    }

    #[test]
    fn payload_check_failure_rejects() {
        let sk = fresh();
        let cert_hash = sample_hash();
        let mut reg = registry_for(&sk);
        reg.register(DemoVerifier);
        // Sign an empty `a` so the signature verifies but the payload check fails.
        let att = Attestation::sign(&sk, Demo { a: String::new() }, cert_hash).unwrap();
        let err = reg.verify(&att, cert_hash).unwrap_err();
        assert!(matches!(err, Error::Payload(_)));
    }

    /// `RequireAll` with no required types degenerates to "no required types
    /// to check" — the loop over `required_types` is a no-op, so an empty
    /// batch verifies successfully. Pinned so operators relying on the empty
    /// required type list see consistent behavior.
    #[test]
    fn require_all_with_empty_allowlist_and_empty_batch_succeeds() {
        let reg = Registry::new([]).with_policy(Policy::RequireAll);
        let verified = reg.verify_all(&[], sample_hash()).unwrap();
        assert!(verified.is_empty());
    }

    #[test]
    fn register_returns_the_prior_verifier_on_double_register() {
        let sk = fresh();
        let mut reg = registry_for(&sk);
        assert!(reg.register(DemoVerifier).is_none());
        let prior = reg.register(DemoVerifierAlt);
        let prior = prior.expect("second register must return the previous verifier");
        assert_eq!(prior.type_(), "demo/v1");

        // Last-wins semantics confirmed by behavior.
        let cert_hash = sample_hash();
        let att = signed_demo(&sk, cert_hash, "ok");
        let err = reg.verify(&att, cert_hash).unwrap_err();
        assert!(matches!(err, Error::Payload(_)));
    }

    /// The signer a consumer sees must be the canonical DID of the key that
    /// actually verified, never a raw artifact string that could disagree.
    /// `verify_signature` derives the key from the artifact's `signer` field
    /// and the parser is canonical (base58btc, exact length, ed25519
    /// multicodec), so a forged field fails verification outright: the
    /// must-not here is that no `VerifiedAttestation` ever carries a signer
    /// that did not verify.
    #[test]
    fn verified_signer_is_anchored_to_the_key_that_verified() {
        let signer = fresh();
        let other = fresh();
        assert_ne!(
            signer.verifying_key().to_bytes(),
            other.verifying_key().to_bytes(),
            "fixture precondition: distinct signing keys"
        );

        let cert_hash = sample_hash();
        let reg = registry_for(&signer);

        // Control: an honest artifact reports the signer's canonical DID, and
        // it agrees with the artifact field.
        let att = signed_demo(&signer, cert_hash, "ok");
        let v = reg.verify(&att, cert_hash).unwrap();
        let expected = did_key_from_verifying_key(&signer.verifying_key());
        assert_eq!(v.signer, expected, "signer must be the verified key's DID");
        assert_eq!(v.signer, att.signer, "honest artifact: field and key agree");

        // Must-not, both directions: a signer field naming a DIFFERENT key
        // than the one that signed must fail verification, so the artifact
        // string can never redirect the reported signer.
        let mut forged = signed_demo(&signer, cert_hash, "ok");
        forged.signer = did_key_from_verifying_key(&other.verifying_key());
        let err = reg.verify(&forged, cert_hash).unwrap_err();
        assert!(
            matches!(err, Error::Signature(_)),
            "a signer field that does not match the signing key must fail, got {err:?}"
        );

        let mut forged_rev = signed_demo(&other, cert_hash, "ok");
        forged_rev.signer = did_key_from_verifying_key(&signer.verifying_key());
        let err_rev = reg.verify(&forged_rev, cert_hash).unwrap_err();
        assert!(
            matches!(err_rev, Error::Signature(_)),
            "mismatched signer field must fail verification, got {err_rev:?}"
        );
    }
}
