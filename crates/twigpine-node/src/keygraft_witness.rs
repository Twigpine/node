//! Opt-in keygraft witness identity for this node.
//!
//! A node configured with `TWIGPINE_KEYGRAFT_WITNESS_KEY` signs, persists, and
//! serves immutable `keygraft/v0/receipt` receipts for accepted identity logs,
//! which is what gives a keygraft binding cryptographic pre-break anchoring
//! instead of best-effort first-seen gossip. The wire format is byte-for-byte
//! the reference `keygraft-witness` crate's, so receipts this node mints are
//! interchangeable with receipts any other witness mints.
//!
//! Unlike the node's Ed25519 identity, a witness key is never auto-generated:
//! witnessing is an explicit operator decision, and the key IS the witness
//! identity other verifiers must pin in `trusted_witnesses`, so silently
//! minting one on boot would anchor logs under a key nobody configured or
//! backed up.

use std::path::Path;

use anyhow::{Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use keygraft::crypto::aws_lc::AwsLcBackend;
use keygraft::crypto::{signing_bytes, CryptoBackend, SignatureType};
use keygraft::keys::PublicKey;
use keygraft::registry::Algorithm;
use zeroize::{Zeroize, Zeroizing};

/// Upper bound on the witness key file. The real file is two short fields of
/// JSON; a larger file is a misconfiguration or a mistake, not a key.
const MAX_WITNESS_KEY_BYTES: u64 = 64 * 1024;

pub struct KeygraftWitness {
    public: PublicKey,
    secret: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for KeygraftWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeygraftWitness")
            .field("public", &self.public.multibase())
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// `secret_b64` wrapper that wipes its contents on drop. Field-level so the
/// wipe also happens when deserialization fails partway through the struct
/// (for example `secret_b64` present but `public` missing): the completed
/// `StoredWitnessKey` is never constructed on that path, so wrapping the whole
/// struct would leave the partially deserialized secret in an ordinary
/// `String`.
#[derive(Default)]
struct SecretB64(String);

impl Drop for SecretB64 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<'de> serde::Deserialize<'de> for SecretB64 {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        serde::Deserialize::deserialize(deserializer).map(Self)
    }
}

#[derive(serde::Deserialize)]
struct StoredWitnessKey {
    public: String,
    secret_b64: SecretB64,
}

impl KeygraftWitness {
    /// Load and validate a witness key file in the `keygraft-witness` format
    /// (`{"public": "ukS...", "secret_b64": "..."}`). Startup fails rather than
    /// running unwitnessed or, worse, signing under a key that does not match
    /// the advertised public key.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let data = read_key_file(path)?;
        let mut stored: StoredWitnessKey = serde_json::from_slice(&data)
            .with_context(|| format!("parse witness key {}", path.display()))?;
        let secret_b64 = Zeroizing::new(std::mem::take(&mut stored.secret_b64.0));
        let public = PublicKey::parse(&stored.public)
            .map_err(|err| anyhow::anyhow!("invalid witness public key: {err}"))?;
        if public.algorithm() != Algorithm::MlDsa65 {
            anyhow::bail!(
                "witness key must be ML-DSA-65, got {}",
                public.algorithm().tag()
            );
        }
        let secret = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(secret_b64.as_bytes())
                .context("decode witness secret_b64")?,
        );
        if secret.len() != 32 {
            anyhow::bail!(
                "witness secret must be a 32-byte seed, got {} bytes",
                secret.len()
            );
        }
        let derived = AwsLcBackend
            .public_from_secret(Algorithm::MlDsa65, &secret)
            .map_err(|err| anyhow::anyhow!("derive witness public key: {err}"))?;
        if derived != public.bytes() {
            anyhow::bail!(
                "witness secret does not match the advertised public key; refusing to start \
                 rather than sign receipts a verifier cannot validate"
            );
        }
        Ok(Self { public, secret })
    }

    pub(crate) fn public_key(&self) -> &str {
        self.public.multibase()
    }

    /// Sign one receipt exactly as `keygraft-witness` does: the canonical body
    /// and envelope serialization come from `keygraft::record` itself, so this
    /// node cannot drift from the wire format the verifier canonicalizes. The
    /// signed bytes carry the `keygraft/v0/receipt\n` domain prefix. `time` is
    /// the node's own clock reading, never a record-supplied timestamp.
    pub(crate) fn sign_receipt(
        &self,
        did: &str,
        seq: u64,
        record_id: &str,
        time: u64,
    ) -> Result<String> {
        let body = keygraft::record::build_receipt_body(
            did,
            seq,
            record_id,
            self.public.multibase(),
            time,
        );
        let msg = signing_bytes(SignatureType::Receipt, &body);
        let sig = AwsLcBackend
            .sign(Algorithm::MlDsa65, &self.secret, &msg)
            .map_err(|err| anyhow::anyhow!("sign receipt: {err}"))?;
        let envelope = keygraft::record::build_envelope(
            &body,
            &[keygraft::record::SigEntry {
                key: self.public.multibase().to_owned(),
                sig: URL_SAFE_NO_PAD.encode(sig),
            }],
        )
        .map_err(|err| anyhow::anyhow!("encode receipt envelope: {err}"))?;
        String::from_utf8(envelope).context("receipt envelope is not valid UTF-8")
    }

    #[cfg(test)]
    pub(crate) fn generate_for_test() -> Self {
        let generated = AwsLcBackend
            .generate_keypair(Algorithm::MlDsa65)
            .expect("ML-DSA-65 key generation");
        Self {
            public: PublicKey::from_bytes(Algorithm::MlDsa65, generated.public_key)
                .expect("generated key parses"),
            secret: Zeroizing::new(generated.secret_key),
        }
    }
}

/// Read the key file with the same refusal contract the node identity load
/// uses: no symlink at the final component, no group/other permission bits, and
/// a bounded size. Opening with `O_NOFOLLOW` and then `fstat`ing the descriptor
/// keeps the permission check on the same object the bytes came from.
#[cfg(unix)]
fn read_key_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    // `O_NONBLOCK` so a FIFO left at the key path cannot park startup inside
    // `open(2)` waiting for a writer; whether the opened object is actually a
    // regular file is judged by `fstat` below, before a byte is consumed.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| {
            format!(
                "open witness key {} (a symlink at the final component is refused)",
                path.display()
            )
        })?;
    let metadata = file
        .metadata()
        .with_context(|| format!("stat witness key {}", path.display()))?;
    if !metadata.is_file() {
        anyhow::bail!(
            "witness key {} must be a regular file; directories, FIFOs, and special files are refused",
            path.display()
        );
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "witness key {} is group/other accessible (mode {:04o}); chmod it 0600 — \
             the seed inside is the whole witness identity",
            path.display(),
            mode
        );
    }
    // Reserve the bounded read up front: `read_to_end` never has to grow, so
    // the seed bytes are only ever held in one allocation that `Zeroizing`
    // wipes, instead of copies left behind in freed ones.
    let mut data = Zeroizing::new(Vec::with_capacity(MAX_WITNESS_KEY_BYTES as usize + 2));
    file.take(MAX_WITNESS_KEY_BYTES + 1)
        .read_to_end(&mut data)
        .with_context(|| format!("read witness key {}", path.display()))?;
    if data.len() as u64 > MAX_WITNESS_KEY_BYTES {
        anyhow::bail!(
            "witness key {} exceeds {} bytes",
            path.display(),
            MAX_WITNESS_KEY_BYTES
        );
    }
    Ok(data)
}

#[cfg(not(unix))]
fn read_key_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;

    let file = std::fs::File::open(path)
        .with_context(|| format!("open witness key {}", path.display()))?;
    let mut data = Zeroizing::new(Vec::with_capacity(MAX_WITNESS_KEY_BYTES as usize + 2));
    file.take(MAX_WITNESS_KEY_BYTES + 1)
        .read_to_end(&mut data)
        .with_context(|| format!("read witness key {}", path.display()))?;
    if data.len() as u64 > MAX_WITNESS_KEY_BYTES {
        anyhow::bail!(
            "witness key {} exceeds {} bytes",
            path.display(),
            MAX_WITNESS_KEY_BYTES
        );
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keygraft::crypto::aws_lc::AwsLcBackend;
    use keygraft::record::WitnessReceipt;

    fn write_key_file(dir: &Path, public: &str, secret_b64: &str, mode: u32) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let path = dir.join("witness-key.json");
        let body = serde_json::json!({
            "public": public,
            "secret_b64": secret_b64,
        })
        .to_string();
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn witness_file_keypair() -> (String, String) {
        let generated = AwsLcBackend.generate_keypair(Algorithm::MlDsa65).unwrap();
        let public = PublicKey::from_bytes(Algorithm::MlDsa65, generated.public_key).unwrap();
        (
            public.multibase().to_owned(),
            URL_SAFE_NO_PAD.encode(&generated.secret_key),
        )
    }

    #[test]
    fn valid_key_file_loads_and_signs_a_verifiable_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let (public, secret_b64) = witness_file_keypair();
        let path = write_key_file(dir.path(), &public, &secret_b64, 0o600);

        let witness = KeygraftWitness::load(&path).expect("valid key file loads");
        assert_eq!(witness.public_key(), public);

        let receipt = witness
            .sign_receipt("did:key:zTestDid", 0, "uEiTestRecordId", 1_700_000_000)
            .expect("receipt signs");
        let parsed = WitnessReceipt::parse(receipt.as_bytes()).expect("receipt parses");
        assert_eq!(parsed.did, "did:key:zTestDid");
        assert_eq!(parsed.seq, 0);
        assert_eq!(parsed.id, "uEiTestRecordId");
        assert_eq!(parsed.witness, public);
        assert_eq!(parsed.time, 1_700_000_000);

        let witness_key = PublicKey::parse(&parsed.witness).unwrap();
        let signature =
            keygraft::keys::SignatureBytes::parse(witness_key.algorithm(), &parsed.sig.sig)
                .unwrap();
        let message = signing_bytes(SignatureType::Receipt, &parsed.canonical_body);
        assert!(
            AwsLcBackend
                .verify(&witness_key, &message, signature.bytes())
                .unwrap(),
            "receipt signature verifies under the advertised witness key"
        );
    }

    #[test]
    fn receipt_envelope_matches_keygraft_witness_byte_layout() {
        let witness = KeygraftWitness::generate_for_test();
        let receipt = witness
            .sign_receipt("did:key:zLayout", 3, "uEiLayoutId", 42)
            .unwrap();

        // The expectation is a literal string, not keygraft's serialization
        // helpers: building it with build_receipt_body would make the test its
        // own oracle, blind to a canonicalization regression in the very
        // functions production uses. Only the signature value is dynamic; the
        // cryptographic validity of that value is covered by the parse-and-
        // verify test above.
        let public = witness.public_key();
        let expected_prefix = format!(
            concat!(
                r#"{{"body":{{"did":"did:key:zLayout","id":"uEiLayoutId","seq":3,"#,
                r#""time":42,"type":"receipt","v":0,"witness":"{public}"}},"#,
                r#""sigs":[{{"key":"{public}","sig":""#
            ),
            public = public
        );
        assert!(
            receipt.starts_with(&expected_prefix),
            "envelope bytes open with the canonical layout:\nreceipt:  {receipt}\nexpected: {expected_prefix}..."
        );
        assert!(
            receipt.ends_with(r#""}]}"#),
            "envelope closes with the canonical layout: {receipt}"
        );

        let sig_start = expected_prefix.len();
        let sig_end = receipt.len() - r#""}]}"#.len();
        let sig = &receipt[sig_start..sig_end];
        assert!(
            !sig.is_empty()
                && sig
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "the signature is unpadded base64url: {sig}"
        );
    }

    #[test]
    fn rejects_non_ml_dsa_65_witness_keys() {
        // Both realistic misconfigurations: a classical key, and the wrong
        // ML-DSA parameter size.
        for algorithm in [Algorithm::Ed25519, Algorithm::MlDsa44] {
            let dir = tempfile::tempdir().unwrap();
            let generated = AwsLcBackend.generate_keypair(algorithm).unwrap();
            let public = PublicKey::from_bytes(algorithm, generated.public_key).unwrap();
            let path = write_key_file(
                dir.path(),
                public.multibase(),
                &URL_SAFE_NO_PAD.encode(&generated.secret_key),
                0o600,
            );
            let err = KeygraftWitness::load(&path)
                .expect_err("non-ML-DSA-65 witness key must be refused");
            assert!(
                format!("{err:#}").contains("ML-DSA-65"),
                "{algorithm:?}: error names the algorithm requirement: {err:#}"
            );
        }
    }

    #[test]
    fn rejects_secret_that_does_not_match_public_key() {
        let dir = tempfile::tempdir().unwrap();
        let (public, _) = witness_file_keypair();
        let (_, other_secret_b64) = witness_file_keypair();
        let path = write_key_file(dir.path(), &public, &other_secret_b64, 0o600);
        let err = KeygraftWitness::load(&path).expect_err("mismatched seed is refused");
        assert!(
            format!("{err:#}").contains("does not match"),
            "error names the mismatch: {err:#}"
        );
    }

    #[test]
    fn rejects_wrong_length_secret() {
        let dir = tempfile::tempdir().unwrap();
        let (public, _) = witness_file_keypair();
        let path = write_key_file(
            dir.path(),
            &public,
            &URL_SAFE_NO_PAD.encode([7u8; 16]),
            0o600,
        );
        let err = KeygraftWitness::load(&path).expect_err("16-byte seed is refused");
        assert!(format!("{err:#}").contains("32-byte seed"), "{err:#}");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_world_readable_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let (public, secret_b64) = witness_file_keypair();
        let path = write_key_file(dir.path(), &public, &secret_b64, 0o644);
        let err = KeygraftWitness::load(&path).expect_err("0644 key file is refused");
        assert!(
            format!("{err:#}").contains("group/other"),
            "error names the permission failure: {err:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_at_final_component() {
        let dir = tempfile::tempdir().unwrap();
        let (public, secret_b64) = witness_file_keypair();
        let real = write_key_file(dir.path(), &public, &secret_b64, 0o600);
        let link = dir.path().join("linked-key.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = KeygraftWitness::load(&link).expect_err("symlink key path is refused");
        assert!(
            format!("{err:#}").contains("symlink") || format!("{err:#}").contains("open witness"),
            "error names the refusal: {err:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_a_fifo_at_the_key_path_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo-key.json");
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: c_path is a valid NUL-terminated path inside a fresh tempdir.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let err = KeygraftWitness::load(&path).expect_err("a FIFO key path is refused");
        assert!(
            format!("{err:#}").contains("regular file"),
            "error names the regular-file requirement: {err:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_modes_load() {
        for mode in [0o600u32, 0o400, 0o000] {
            let dir = tempfile::tempdir().unwrap();
            let (public, secret_b64) = witness_file_keypair();
            let path = write_key_file(dir.path(), &public, &secret_b64, mode);
            if mode == 0o000 {
                // Root (or CAP_DAC_OVERRIDE) reads a 0000 file regardless of
                // the mode bits, so the expected outcome is whatever access
                // the process actually has: a failed open without it, and a
                // successful load with it (0000 has no group/other bits, which
                // is all the loader's mode check rejects).
                let readable = std::fs::File::open(&path).is_ok();
                assert_eq!(
                    KeygraftWitness::load(&path).is_ok(),
                    readable,
                    "0000 load outcome must match actual read access"
                );
            } else {
                KeygraftWitness::load(&path).unwrap_or_else(|err| {
                    panic!("mode {mode:04o} is owner-only and loads: {err:#}")
                });
            }
        }
    }

    #[test]
    fn debug_output_redacts_the_secret() {
        let witness = KeygraftWitness::generate_for_test();
        let rendered = format!("{witness:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains(&URL_SAFE_NO_PAD.encode(&*witness.secret)));
    }
}
