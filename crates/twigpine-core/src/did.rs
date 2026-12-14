//! Decentralized Identifier (DID) types for the Twigpine network.
//!
//! Supported methods:
//!   - `did:key`      — ephemeral, derived directly from the public key it carries:
//!     Ed25519 under the base58btc `z` spelling, or ML-DSA under the base64url
//!     `u` spelling (w3c-ccg/did-key-spec#78)
//!   - `did:web`      — anchored to a domain
//!   - `did:gitlawb`  — native, anchored to the libp2p DHT
//!
//! The canonical DID for a Twigpine actor is `did:key` during bootstrap
//! and migrates to `did:gitlawb` once DHT anchoring is live.

use ed25519_dalek::VerifyingKey;
use multibase::Base;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

use crate::{Error, Result};

/// Multicodec prefix for Ed25519 public keys.
/// Value: 0xed01 encoded as a varint.
const ED25519_MULTICODEC: &[u8] = &[0xed, 0x01];

/// The only multibase prefix a `did:key` method-specific id may carry.
///
/// The DID:key spec encodes Ed25519 keys as base58btc, which is multibase
/// `z`. `multibase::decode` happily accepts every other alphabet, and each
/// spelling of the same key bytes would produce a distinct DID string while
/// gates, allowlists, and database rows compare DIDs as strings — one
/// identity would read as several. Rejecting the alternatives here keeps the
/// mapping from `did:key` to key single-valued for every caller of
/// [`Did::decode_did_key`] (HTTP signatures, UCAN, ref certs, peer
/// announces). `twigpine-attest` enforces the same rule for attestation
/// signers.
const DID_KEY_MULTIBASE_PREFIX: char = 'z';

/// A Decentralized Identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Did(String);

impl Did {
    /// Construct a `did:key` from an Ed25519 verifying key.
    ///
    /// Encoding: multibase(base58btc, multicodec(ed25519-pub) || pubkey_bytes)
    pub fn from_verifying_key(key: &VerifyingKey) -> Self {
        let key_bytes = key.to_bytes();
        let mut prefixed = Vec::with_capacity(ED25519_MULTICODEC.len() + key_bytes.len());
        prefixed.extend_from_slice(ED25519_MULTICODEC);
        prefixed.extend_from_slice(&key_bytes);

        let encoded = multibase::encode(Base::Base58Btc, &prefixed);
        Self(format!("did:key:{encoded}"))
    }

    /// Construct a native post-quantum `did:key` from an ML-DSA public key.
    ///
    /// Encoding: multibase(base64url `u`, multicodec(ml-dsa-*) || pubkey_bytes),
    /// the spelling `w3c-ccg/did-key-spec` #78 assigns to ML-DSA. Classical
    /// keys are refused: they have exactly one spelling each, and for Ed25519
    /// that spelling is [`Self::from_verifying_key`].
    #[cfg(any(feature = "keygraft", test))]
    pub fn from_ml_dsa_public_key(key: &keygraft::keys::PublicKey) -> Result<Self> {
        if !is_ml_dsa(key.algorithm()) {
            return Err(Error::InvalidDid(
                "only ML-DSA keys use the u multibase spelling".to_string(),
            ));
        }
        Ok(Self(format!("did:key:{}", key.multibase())))
    }

    /// Construct a `did:web` DID from a domain.
    pub fn web(domain: &str) -> Self {
        Self(format!("did:web:{domain}"))
    }

    /// Construct a `did:gitlawb` DID from a DHT key (base58btc-encoded).
    // Kept from before the rename on purpose: see docs/LEGACY-NAMES.md.
    pub fn gitlawb(key: &str) -> Self {
        Self(format!("did:gitlawb:{key}"))
    }

    /// Return the DID method (`key`, `web`, `gitlawb`).
    pub fn method(&self) -> &str {
        self.0.split(':').nth(1).unwrap_or("")
    }

    /// Return the method-specific identifier portion.
    pub fn method_id(&self) -> &str {
        self.0.splitn(3, ':').nth(2).unwrap_or("")
    }

    /// Return true if this is a `did:key`.
    pub fn is_did_key(&self) -> bool {
        self.method() == "key"
    }

    /// Return true if this is a `did:gitlawb`.
    pub fn is_did_gitlawb(&self) -> bool {
        self.method() == "gitlawb"
    }

    /// Decode the Ed25519 verifying key from a `did:key`, without resolution.
    ///
    /// The key comes only from the DID string. Keep this path permanently
    /// offline: callers rely on that binding for signatures and encryption.
    /// Other methods must use a separate resolver with an explicit trust
    /// anchor chosen by the caller.
    ///
    /// Only the canonical base58btc (`z`) spelling is accepted. Other
    /// multibase encodings decode to the same key but spell a different DID
    /// string, so accepting them would let one identity appear under several
    /// identifiers to string-comparing gates and allowlists.
    ///
    /// Returns `Err` if the DID is not a `did:key`, uses a non-canonical
    /// multibase prefix, the key bytes are invalid, or the key is a
    /// small-order (weak) point.
    pub fn decode_did_key(&self) -> Result<VerifyingKey> {
        let Some(method_id) = self.0.strip_prefix("did:key:") else {
            return Err(Error::InvalidDid(format!(
                "expected did:key, got did:{}",
                self.method()
            )));
        };

        // Refuse an oversized id before decoding. base58 decoding is quadratic
        // in its input, and callers take the string from untrusted requests,
        // including peer announces and HTTP-signature keyids. An Ed25519
        // did:key method-id is a fixed 48
        // characters, so this bound is slack rather than a behavior change, and
        // it has to sit ahead of the decode to be worth anything.
        const MAX_METHOD_ID_LEN: usize = 64;
        if method_id.len() > MAX_METHOD_ID_LEN {
            return Err(Error::InvalidDid(
                "did:key method-specific id too long".to_string(),
            ));
        }

        // Cheap prefix gate before the decode, then the base check on what
        // multibase actually parsed. The first keeps a clearly non-canonical id
        // off the decoder. The second is belt-and-braces — multibase maps a
        // leading `z` only to `Base58Btc` — but it states the requirement
        // directly instead of relying on that mapping, and `twigpine-attest`
        // makes the same pair of checks.
        if !method_id.starts_with(DID_KEY_MULTIBASE_PREFIX) {
            return Err(Error::InvalidDid(
                "did:key must use base58btc (z-prefix)".to_string(),
            ));
        }

        let (base, bytes) =
            multibase::decode(method_id).map_err(|e| Error::InvalidDid(e.to_string()))?;

        if base != Base::Base58Btc {
            return Err(Error::InvalidDid(
                "did:key must use base58btc (z-prefix)".to_string(),
            ));
        }

        if !bytes.starts_with(ED25519_MULTICODEC) {
            return Err(Error::InvalidDid(
                "not an ed25519 multicodec key".to_string(),
            ));
        }

        let key_bytes: [u8; 32] = bytes[ED25519_MULTICODEC.len()..]
            .try_into()
            .map_err(|_| Error::InvalidDid("ed25519 key must be 32 bytes".to_string()))?;

        let key =
            VerifyingKey::from_bytes(&key_bytes).map_err(|e| Error::InvalidDid(e.to_string()))?;

        // `from_bytes` only decompresses, so it accepts a small-order point.
        // Such a key satisfies the verification equation for any message, and
        // every X25519 shared secret derived from it is the all-zero key: the
        // order-1 and order-2 points convert to the all-zero Montgomery u
        // directly, and the order-4 and order-8 points are annihilated by the
        // scalar clamping instead. `is_weak` covers the whole torsion set.
        // Mixed-order points are correctly NOT rejected, since clamping clears
        // the cofactor component. Rejecting
        // at resolution is what makes this the choke point: every consumer that
        // resolves a DID through here inherits the rejection, and a recipient
        // that cannot resolve already fails closed downstream.
        if key.is_weak() {
            return Err(Error::InvalidDid("small-order ed25519 key".to_string()));
        }

        Ok(key)
    }

    /// Alias for [`Self::decode_did_key`]. This never performs DID resolution.
    pub fn to_verifying_key(&self) -> Result<VerifyingKey> {
        self.decode_did_key()
    }

    /// Return the full DID string as a `&str`.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Validate that this DID is well-formed.
    pub fn validate(&self) -> Result<()> {
        match self.method() {
            "key" | "web" | "gitlawb" => Ok(()),
            other => Err(Error::InvalidDid(format!(
                "unsupported DID method: {other}"
            ))),
        }
    }
}

/// The public key material a bare `did:key` carries, typed by algorithm
/// family.
///
/// `did-key-spec` (w3c-ccg/did-key-spec#78) gives each key type exactly one
/// multibase spelling: Ed25519 is always base58btc `z`, ML-DSA is always
/// unpadded base64url `u`. Holding that line is what keeps the mapping from
/// DID string to key single-valued, so no keypair can present two spellings
/// to string-comparing gates, allowlists, or replay ledgers.
#[cfg(any(feature = "keygraft", test))]
#[derive(Debug)]
pub enum ResolvedDidKey {
    /// A classical `did:key:z6Mk...` Ed25519 key. Identity may still be
    /// upgraded through a keygraft log; this is only the root key.
    Ed25519(ed25519_dalek::VerifyingKey),
    /// A native post-quantum `did:key:u...` ML-DSA key. The key is the
    /// identity: no keygraft log is involved or needed, and [KG-1] forbids
    /// one anyway.
    MlDsa(keygraft::keys::PublicKey),
}

/// Decode the key material of a bare `did:key` of either spelling, offline.
///
/// Unlike [`Did::decode_did_key`], which stays Ed25519-only for its existing
/// callers, this resolver accepts the native ML-DSA spelling as well:
///
/// - `did:key:z...` delegates to [`Did::decode_did_key`] unchanged, so every
///   rejection that path already makes (non-canonical base, wrong multicodec,
///   small-order point, oversize id) applies here too.
/// - `did:key:u...` parses through `keygraft::keys::PublicKey::parse`, which
///   enforces the canonical unpadded base64url form, minimal varints, and the
///   exact FIPS 204 key lengths, and is accepted only for ML-DSA-44/65/87.
///   A `u`-spelled classical key (Ed25519, P-256, secp256k1) is rejected so
///   the single-spelling invariant holds in both directions.
///
/// Anything else, including a `#vm` fragment in bare DID position, is
/// rejected.
#[cfg(any(feature = "keygraft", test))]
pub fn resolve_did_key_material(did: &Did) -> crate::Result<ResolvedDidKey> {
    let invalid = |why: &str| crate::Error::InvalidDid(why.to_string());
    let Some(method_id) = did.as_str().strip_prefix("did:key:") else {
        return Err(invalid("expected a did:key"));
    };
    if method_id.contains('#') {
        return Err(invalid(
            "a verification-method fragment is not part of the DID",
        ));
    }
    if method_id.starts_with('z') {
        return did.decode_did_key().map(ResolvedDidKey::Ed25519);
    }
    if method_id.starts_with('u') {
        // `PublicKey::parse` caps the input before decoding and validates the
        // canonical encoding; what remains is pinning the algorithm family.
        let pk = keygraft::keys::PublicKey::parse(method_id)
            .map_err(|err| invalid(&format!("invalid ML-DSA did:key: {err}")))?;
        if !is_ml_dsa(pk.algorithm()) {
            return Err(invalid(
                "classical did:key must use base58btc (z-prefix); the u spelling is ML-DSA only",
            ));
        }
        return Ok(ResolvedDidKey::MlDsa(pk));
    }
    Err(invalid(
        "did:key must use base58btc (z-prefix) for Ed25519 or base64url (u-prefix) for ML-DSA",
    ))
}

/// The ML-DSA algorithm family, matched explicitly rather than through
/// `is_quantum_resistant`: the registry may gain another quantum-resistant
/// family (SLH-DSA is already assigned a multicodec upstream), and the
/// single-spelling invariant is about ML-DSA, not about quantum policy.
#[cfg(any(feature = "keygraft", test))]
fn is_ml_dsa(algorithm: keygraft::registry::Algorithm) -> bool {
    use keygraft::registry::Algorithm;
    matches!(
        algorithm,
        Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87
    )
}

impl fmt::Display for Did {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for Did {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        if !s.starts_with("did:") {
            return Err(Error::InvalidDid(format!(
                "'{s}' does not start with 'did:'"
            )));
        }
        let did = Self(s.to_string());
        did.validate()?;
        Ok(did)
    }
}

impl From<Did> for String {
    fn from(did: Did) -> String {
        did.0
    }
}

/// A DID Document for a Twigpine actor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DidDocument {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    pub id: Did,
    #[serde(rename = "verificationMethod")]
    pub verification_method: Vec<VerificationMethod>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub service: Vec<ServiceEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<DidMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationMethod {
    pub id: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub controller: Did,
    #[serde(rename = "publicKeyMultibase")]
    pub public_key_multibase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceEndpoint {
    pub id: String,
    #[serde(rename = "type")]
    pub type_: String,
    #[serde(rename = "serviceEndpoint")]
    pub service_endpoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DidMetadata {
    #[serde(rename = "type")]
    pub actor_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_score: Option<f64>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub capabilities: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

impl DidDocument {
    pub fn new(did: Did, verifying_key: &VerifyingKey) -> Self {
        let key_bytes = verifying_key.to_bytes();
        let mut prefixed = Vec::with_capacity(ED25519_MULTICODEC.len() + key_bytes.len());
        prefixed.extend_from_slice(ED25519_MULTICODEC);
        prefixed.extend_from_slice(&key_bytes);
        let public_key_multibase = multibase::encode(Base::Base58Btc, &prefixed);

        Self {
            context: vec!["https://www.w3.org/ns/did/v1".to_string()],
            id: did.clone(),
            verification_method: vec![VerificationMethod {
                id: format!("{}#signing-key", did),
                type_: "Ed25519VerificationKey2020".to_string(),
                controller: did,
                public_key_multibase,
            }],
            service: vec![],
            metadata: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Keypair;

    #[test]
    fn did_key_round_trip() {
        let kp = Keypair::generate();
        let vk = kp.verifying_key();
        let did = Did::from_verifying_key(&vk);

        assert!(did.is_did_key());
        assert!(did.to_string().starts_with("did:key:z6Mk"));

        let recovered = did.to_verifying_key().unwrap();
        assert_eq!(vk.to_bytes(), recovered.to_bytes());
    }

    #[test]
    fn did_parse_roundtrip() {
        let kp = Keypair::generate();
        let did = kp.did();
        let s = did.to_string();
        let parsed: Did = s.parse().unwrap();
        assert_eq!(did, parsed);
    }

    #[test]
    fn decode_did_key_requires_the_full_did_key_prefix() {
        let key = Keypair::generate().verifying_key();
        let did = Did::from_verifying_key(&key);
        assert_eq!(did.decode_did_key().unwrap(), key);

        for prefix in ["did:gitlawb:", "did:twigpine:", "did:web:", "not-did:key:"] {
            let wire = serde_json::json!(format!("{prefix}{}", did.method_id()));
            let other: Did = serde_json::from_value(wire).unwrap();
            assert!(matches!(other.decode_did_key(), Err(Error::InvalidDid(_))));
            assert!(matches!(
                other.to_verifying_key(),
                Err(Error::InvalidDid(_))
            ));
        }
    }

    #[test]
    fn did_methods() {
        let web = Did::web("agents.example.com");
        assert_eq!(web.method(), "web");

        let native = Did::gitlawb("z6MkSomeKey");
        assert_eq!(native.method(), "gitlawb");
    }

    #[test]
    fn did_document_serializes() {
        let kp = Keypair::generate();
        let did = kp.did();
        let vk = kp.verifying_key();
        let doc = DidDocument::new(did, &vk);
        let json = serde_json::to_string_pretty(&doc).unwrap();
        assert!(json.contains("Ed25519VerificationKey2020"));
    }

    #[test]
    fn to_verifying_key_fails_for_did_web() {
        let web = Did::web("example.com");
        let result = web.to_verifying_key();
        assert!(
            result.is_err(),
            "did:web cannot resolve to a verifying key locally"
        );
    }

    #[test]
    fn to_verifying_key_fails_for_did_gitlawb() {
        let native = Did::gitlawb("z6MkSomeKey");
        let result = native.to_verifying_key();
        assert!(
            result.is_err(),
            "did:gitlawb cannot resolve to a verifying key locally"
        );
    }

    #[test]
    fn from_str_rejects_missing_did_prefix() {
        let result = "key:z6MkABCD".parse::<Did>();
        assert!(result.is_err());
    }

    #[test]
    fn from_str_rejects_unsupported_method() {
        let result = "did:ethr:0x1234abcd".parse::<Did>();
        assert!(result.is_err());
    }

    #[test]
    fn validate_accepts_all_supported_methods() {
        Did::web("example.com").validate().unwrap();
        Did::gitlawb("z6MkSomeKey").validate().unwrap();
        Keypair::generate().did().validate().unwrap();
    }

    #[test]
    fn is_did_key_and_is_did_gitlawb_predicates() {
        let key_did = Keypair::generate().did();
        assert!(key_did.is_did_key());
        assert!(!key_did.is_did_gitlawb());

        let native = Did::gitlawb("z6MkSomeKey");
        assert!(!native.is_did_key());
        assert!(native.is_did_gitlawb());
    }

    #[test]
    fn method_id_extraction() {
        assert_eq!(Did::web("example.com").method_id(), "example.com");
        assert_eq!(Did::gitlawb("z6MkSomeKey").method_id(), "z6MkSomeKey");
    }

    /// An oversized method-specific id is refused on its length, before the
    /// base58 decode runs.
    ///
    /// base58 decoding is quadratic in the input, and `to_verifying_key` is
    /// reached from two places that take an attacker-supplied string: the
    /// unauthenticated peer-announce gate, and the HTTP-signature keyid. A
    /// 64k-character DID measured 8s through the router without this guard
    /// against 4.6ms with it, on a tokio worker with no spawn_blocking, so a
    /// single caller could buy CPU-seconds by the thousand.
    ///
    /// Asserting the MESSAGE is what makes this load-bearing: an oversized id
    /// errors either way, so a test that only checked `is_err()` would pass
    /// with the guard removed, having merely paid the cost it exists to avoid.
    #[test]
    fn to_verifying_key_rejects_an_oversized_method_id_before_decoding() {
        let oversized = format!("did:key:z{}", "z".repeat(64_000));
        let did: Did = oversized.parse().expect("method is still `key`");

        let start = std::time::Instant::now();
        let err = did.to_verifying_key().expect_err("must be refused");
        let elapsed = start.elapsed();

        assert!(
            err.to_string().contains("too long"),
            "must be refused on length, not after the decode: {err}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "refusal must not pay the quadratic decode: took {elapsed:?}"
        );
    }

    /// The bound must not reject a real key. Every `did:key` this project
    /// mints is a fixed 48 characters, so the limit is slack, not a behavior
    /// change.
    #[test]
    fn to_verifying_key_still_accepts_a_real_did_key() {
        use ed25519_dalek::SigningKey;
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let did = Did::from_verifying_key(&signing.verifying_key());
        assert_eq!(
            did.method_id().len(),
            48,
            "did:key method-id is fixed-width"
        );
        did.to_verifying_key().expect("a real did:key must resolve");
    }

    /// `multibase::decode` accepts every alphabet, so the same Ed25519 key can
    /// be spelled as several `did:key` strings. Only base58btc is canonical;
    /// the rest must be refused so one identity cannot appear as several to
    /// gates and allowlists that compare DID strings.
    #[test]
    fn to_verifying_key_rejects_non_base58btc_multibase() {
        use ed25519_dalek::SigningKey;
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let mut prefixed = ED25519_MULTICODEC.to_vec();
        prefixed.extend_from_slice(&signing.verifying_key().to_bytes());

        let canonical = Did::from_verifying_key(&signing.verifying_key());
        assert_eq!(
            canonical.to_verifying_key().unwrap().to_bytes(),
            signing.verifying_key().to_bytes(),
            "base58btc is the accepted spelling"
        );

        // These spellings fit inside the method-id bound, so they reach the
        // canonical-prefix check and must be refused there.
        for base in [Base::Base64Url, Base::Base32Lower] {
            let alternative = format!("did:key:{}", multibase::encode(base, &prefixed));
            let did: Did = alternative.parse().expect("method is still `key`");
            assert_ne!(
                did.as_str(),
                canonical.as_str(),
                "the same key must not compare equal under another spelling"
            );

            let err = did
                .to_verifying_key()
                .expect_err("non-canonical multibase must be refused");
            assert!(
                matches!(err, Error::InvalidDid(_)),
                "must be an InvalidDid, got {err:?}"
            );
            assert!(
                err.to_string().contains("base58btc"),
                "the error must name the canonical encoding: {err}"
            );
        }

        // A base16 spelling of the same key is longer than the method-id
        // bound, so it is refused by the length guard before the prefix check.
        // Either way it must not resolve.
        for base in [Base::Base16Lower, Base::Base16Upper] {
            let alternative = format!("did:key:{}", multibase::encode(base, &prefixed));
            let did: Did = alternative.parse().expect("method is still `key`");
            assert!(
                matches!(did.to_verifying_key(), Err(Error::InvalidDid(_))),
                "a base16 spelling of a real key must not resolve"
            );
        }
    }

    /// base58flickr (`Z`) is the non-bitcoin sibling alphabet. Its spelling of
    /// a real key fits under the length bound, so it must be refused for the
    /// prefix, not merely for its size.
    #[test]
    fn to_verifying_key_rejects_a_base58flickr_spelling() {
        use ed25519_dalek::SigningKey;
        let signing = SigningKey::from_bytes(&[11u8; 32]);
        let mut prefixed = ED25519_MULTICODEC.to_vec();
        prefixed.extend_from_slice(&signing.verifying_key().to_bytes());

        let did: Did = format!(
            "did:key:{}",
            multibase::encode(Base::Base58Flickr, &prefixed)
        )
        .parse()
        .expect("method is still `key`");

        let err = did
            .to_verifying_key()
            .expect_err("base58flickr must be refused");
        assert!(
            err.to_string().contains("base58btc"),
            "the error must name the canonical encoding: {err}"
        );
    }

    /// An empty method-specific id must be refused by the prefix rule without
    /// panicking on a missing first character.
    #[test]
    fn to_verifying_key_rejects_an_empty_method_id() {
        let did: Did = "did:key:".parse().expect("method is still `key`");
        let err = did
            .to_verifying_key()
            .expect_err("an empty method id must be refused");
        assert!(
            err.to_string().contains("base58btc"),
            "the error must name the canonical encoding: {err}"
        );
    }

    /// A canonical base58btc spelling is not enough on its own: the bytes must
    /// also carry the ed25519-pub multicodec. This pins the check that stops a
    /// key of another type from resolving as an Ed25519 key.
    #[test]
    fn to_verifying_key_rejects_base58btc_with_a_wrong_multicodec() {
        use ed25519_dalek::SigningKey;
        let signing = SigningKey::from_bytes(&[12u8; 32]);
        let mut buf = vec![0x12, 0x00]; // sha2-256, not ed25519-pub
        buf.extend_from_slice(&signing.verifying_key().to_bytes());

        let did: Did = format!("did:key:{}", multibase::encode(Base::Base58Btc, &buf))
            .parse()
            .expect("method is still `key`");

        let err = did
            .to_verifying_key()
            .expect_err("a non-ed25519 multicodec must be refused");
        assert!(
            err.to_string().contains("ed25519"),
            "the error must name the expected multicodec: {err}"
        );
    }

    /// A `did:key` can encode a small-order (weak) Ed25519 point. Such a key
    /// satisfies the verification equation for any message and, converted to
    /// Montgomery form for X25519, yields the all-zero shared secret, so an
    /// envelope sealed to it is decryptable by anyone. Resolution is the choke
    /// point every `Did`-based consumer shares, so it fails closed here.
    #[test]
    fn to_verifying_key_rejects_a_small_order_key() {
        // The compressed identity point, the canonical small-order key.
        let mut weak = [0u8; 32];
        weak[0] = 1;
        let mut prefixed = Vec::with_capacity(ED25519_MULTICODEC.len() + 32);
        prefixed.extend_from_slice(ED25519_MULTICODEC);
        prefixed.extend_from_slice(&weak);
        let did: Did = format!(
            "did:key:{}",
            multibase::encode(multibase::Base::Base58Btc, &prefixed)
        )
        .parse()
        .expect("a small-order did:key is still well-formed");

        let err = did
            .to_verifying_key()
            .expect_err("a small-order did:key must not resolve");
        match err {
            Error::InvalidDid(msg) => assert!(
                msg.contains("small-order"),
                "rejection must name the small-order key, got: {msg}"
            ),
            other => panic!("expected Error::InvalidDid, got {other:?}"),
        }
    }

    // ---- native ML-DSA did:key resolution (did-key-spec #78) ----
    use super::ResolvedDidKey;
    use keygraft::crypto::aws_lc::AwsLcBackend;
    use keygraft::crypto::CryptoBackend;
    use keygraft::keys::PublicKey;
    use keygraft::registry::Algorithm;

    fn ml_dsa_keypair(backend: &AwsLcBackend, algorithm: Algorithm) -> (PublicKey, Vec<u8>) {
        let pair = backend.generate_keypair(algorithm).unwrap();
        (
            PublicKey::from_bytes(algorithm, pair.public_key).unwrap(),
            pair.secret_key,
        )
    }

    #[test]
    fn native_ml_dsa_dids_round_trip_with_spec_prefixes() {
        let backend = AwsLcBackend;
        // The leading characters are pinned by w3c-ccg/did-key-spec #78 test
        // vectors: ukC for ML-DSA-44, ukS for ML-DSA-65, uki for ML-DSA-87.
        for (algorithm, prefix) in [
            (Algorithm::MlDsa44, "did:key:ukC"),
            (Algorithm::MlDsa65, "did:key:ukS"),
            (Algorithm::MlDsa87, "did:key:uki"),
        ] {
            let (public, _secret) = ml_dsa_keypair(&backend, algorithm);
            let did = Did::from_ml_dsa_public_key(&public).unwrap();
            assert!(
                did.as_str().starts_with(prefix),
                "{} must start with {prefix}",
                did.as_str()
            );
            match super::resolve_did_key_material(&did).unwrap() {
                ResolvedDidKey::MlDsa(decoded) => {
                    assert_eq!(decoded.algorithm(), algorithm);
                    assert_eq!(decoded.bytes(), public.bytes());
                }
                ResolvedDidKey::Ed25519(_) => panic!("ML-DSA did resolved as Ed25519"),
            }
        }
    }

    #[test]
    fn from_ml_dsa_public_key_rejects_classical_keys() {
        let backend = AwsLcBackend;
        let pair = backend.generate_keypair(Algorithm::Ed25519).unwrap();
        let ed_pub = PublicKey::from_bytes(Algorithm::Ed25519, pair.public_key).unwrap();
        assert!(Did::from_ml_dsa_public_key(&ed_pub).is_err());
    }

    #[test]
    fn resolver_rejects_a_u_spelled_ed25519_key() {
        let backend = AwsLcBackend;
        let pair = backend.generate_keypair(Algorithm::Ed25519).unwrap();
        // PublicKey::from_bytes always encodes with the u prefix, so this is
        // exactly the dual spelling the single-spelling invariant exists to
        // refuse: the same Ed25519 key under a second DID string.
        let ed_pub = PublicKey::from_bytes(Algorithm::Ed25519, pair.public_key).unwrap();
        let did: Did = format!("did:key:{}", ed_pub.multibase()).parse().unwrap();
        let err = super::resolve_did_key_material(&did).unwrap_err();
        assert!(
            matches!(err, crate::Error::InvalidDid(_)),
            "u-spelled Ed25519 must be rejected: {err}"
        );
    }

    #[test]
    fn resolver_rejects_a_z_spelled_mldsa_key() {
        let backend = AwsLcBackend;
        let (public, _secret) = ml_dsa_keypair(&backend, Algorithm::MlDsa65);
        // Rebuild the key bytes under base58btc: varint multicodec then key,
        // the same layout the u spelling carries, so the only difference is
        // the alphabet. decode_did_key must refuse it before any of that.
        let mut varint_key =
            keygraft::registry::encode_varint(Algorithm::MlDsa65.multicodec_code());
        varint_key.extend_from_slice(public.bytes());
        let z_spelled = multibase::encode(multibase::Base::Base58Btc, &varint_key);
        let did: Did = format!("did:key:{z_spelled}").parse().unwrap();
        assert!(super::resolve_did_key_material(&did).is_err());
    }

    #[test]
    fn resolver_rejects_an_oversized_u_method_id() {
        let oversized = format!("did:key:u{}", "A".repeat(3461));
        let did: Did = oversized.parse().unwrap();
        assert!(super::resolve_did_key_material(&did).is_err());
    }

    #[test]
    fn resolver_rejects_a_verification_method_fragment() {
        let backend = AwsLcBackend;
        let (public, _secret) = ml_dsa_keypair(&backend, Algorithm::MlDsa65);
        let did = Did::from_ml_dsa_public_key(&public).unwrap();
        let with_fragment: Did = format!("{}#vm", did.as_str()).parse().unwrap();
        assert!(super::resolve_did_key_material(&with_fragment).is_err());
    }

    #[test]
    fn resolver_accepts_canonical_ed25519_unchanged() {
        let keypair = crate::identity::Keypair::generate();
        let did = keypair.did();
        match super::resolve_did_key_material(&did).unwrap() {
            ResolvedDidKey::Ed25519(vk) => {
                assert_eq!(vk.to_bytes(), keypair.verifying_key().to_bytes());
            }
            ResolvedDidKey::MlDsa(_) => panic!("Ed25519 did resolved as ML-DSA"),
        }
    }
}
