//! Tests for key resolution and the basic commands, plus the fixtures the
//! submodules' tests share.

use super::*;
use tempfile::TempDir;

#[test]
fn load_optional_keypair_honors_gitlawb_key_basename() {
    let dir = TempDir::new().unwrap();
    let kp = Keypair::generate();
    let custom = dir.path().join("ci-agent.pem");
    std::fs::write(&custom, kp.to_pem().unwrap()).unwrap();
    crate::identity::test_env::with_key(Some(custom.as_os_str()), || {
        let loaded = load_optional_keypair(None).unwrap();
        assert_eq!(
            loaded.map(|k| k.did().to_string()),
            Some(kp.did().to_string()),
            "the configured basename must be read, not ~/.twigpine/identity.pem"
        );
    });
}

#[test]
fn load_optional_keypair_none_when_unset_and_missing() {
    let dir = TempDir::new().unwrap();
    crate::identity::test_env::with_key(Some(dir.path().join("absent.pem").as_os_str()), || {
        assert!(
            load_optional_keypair(None).unwrap().is_none(),
            "a configured-but-absent key resolves anonymous, not an error"
        );
    });
}

#[tokio::test]
async fn test_cmd_new_creates_pem() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    assert!(dir.path().join("identity.pem").exists());
}

#[tokio::test]
async fn test_cmd_new_force_overwrites_on_confirm() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let pem1 = std::fs::read_to_string(dir.path().join("identity.pem")).unwrap();
    // Simulate user typing "y" at the --force prompt
    let mut reader = std::io::Cursor::new(b"y\n");
    cmd_new_with_reader(Some(dir.path().to_path_buf()), true, &mut reader)
        .await
        .unwrap();
    let pem2 = std::fs::read_to_string(dir.path().join("identity.pem")).unwrap();
    assert_ne!(pem1, pem2);
}

#[tokio::test]
async fn test_cmd_new_force_aborts_on_n() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let pem1 = std::fs::read_to_string(dir.path().join("identity.pem")).unwrap();
    // Simulate user typing "n" — should abort even with --force
    let mut reader = std::io::Cursor::new(b"n\n");
    cmd_new_with_reader(Some(dir.path().to_path_buf()), true, &mut reader)
        .await
        .unwrap();
    let pem2 = std::fs::read_to_string(dir.path().join("identity.pem")).unwrap();
    assert_eq!(pem1, pem2);
}

#[tokio::test]
async fn test_cmd_new_no_force_aborts_on_n() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let pem1 = std::fs::read_to_string(dir.path().join("identity.pem")).unwrap();
    let mut reader = std::io::Cursor::new(b"n\n");
    cmd_new_with_reader(Some(dir.path().to_path_buf()), false, &mut reader)
        .await
        .unwrap();
    let pem2 = std::fs::read_to_string(dir.path().join("identity.pem")).unwrap();
    assert_eq!(pem1, pem2);
}

#[tokio::test]
async fn test_cmd_show_succeeds() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    cmd_show(Some(dir.path().to_path_buf())).await.unwrap();
}

#[tokio::test]
async fn test_cmd_export_produces_did_document() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    cmd_export(Some(dir.path().to_path_buf())).await.unwrap();
}

#[tokio::test]
async fn test_cmd_sign_succeeds() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    cmd_sign("hello gitlawb".to_string(), Some(dir.path().to_path_buf()))
        .await
        .unwrap();
}

#[test]
fn test_load_keypair_missing_returns_error() {
    let dir = TempDir::new().unwrap();
    let result = load_keypair_from_dir(Some(dir.path()));
    assert!(result.is_err());
    let msg = result.err().unwrap().to_string();
    assert!(msg.contains("no identity found") || msg.contains("identity.pem"));
}

#[tokio::test]
async fn test_pem_roundtrip() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    // Loading the keypair back should succeed and produce a valid DID
    let kp = load_keypair_from_dir(Some(dir.path())).unwrap();
    let did = kp.did().to_string();
    assert!(did.starts_with("did:key:"));
}

/// Mock the node's log fetch for `did`, serving `envelopes` as the
/// published chain. The wire path percent-encodes the DID's colons, so the
/// mock path must be built through the same encoder as the client.
pub(super) async fn mock_keygraft_fetch(
    server: &mut mockito::ServerGuard,
    did: &str,
    envelopes: &[String],
) -> mockito::Mock {
    server
        .mock(
            "GET",
            format!(
                "/api/v1/identity/{}/keygraft",
                crate::http::path_segment(did).unwrap()
            )
            .as_str(),
        )
        .with_status(200)
        .with_body(serde_json::to_string(envelopes).unwrap())
        .create_async()
        .await
}

pub(super) fn bind_keygraft_fixture(dir: &Path, published: bool) -> Keypair {
    let kp = load_keypair_from_dir(Some(dir)).unwrap();
    let keys = crate::keygraft_store::KeyMaterial::for_root_ed25519(&kp.to_seed()[..]).unwrap();
    let next = crate::keygraft_store::NextKeygraft::new(
        kp.did().to_string(),
        crate::keygraft_store::KeyMaterial::generate().unwrap(),
    );
    let commitment = crate::keygraft_store::next_commitment(&next).unwrap();
    let binding = crate::keygraft_store::sign_record(
        keygraft::crypto::SignatureType::Binding,
        &kp.did().to_string(),
        0,
        None,
        &keys,
        Some(&commitment),
    )
    .unwrap();
    let mut current =
        crate::keygraft_store::CurrentKeygraft::new(kp.did().to_string(), keys, vec![binding]);
    current.published_records = usize::from(published);
    crate::keygraft_store::store_next(dir, &next).unwrap();
    crate::keygraft_store::store_current(dir, &current).unwrap();
    kp
}

/// anyhow's Display shows only the outermost context; the KG_* code and
/// the anchoring explanation live down the chain.
pub(super) fn chain_text(err: &anyhow::Error) -> String {
    format!("{err:#}")
}

pub(super) struct WitnessFixture {
    pub(super) public: String,
    pub(super) secret: Vec<u8>,
}

pub(super) fn witness_fixture() -> WitnessFixture {
    use keygraft::crypto::CryptoBackend;
    let generated = keygraft::crypto::aws_lc::AwsLcBackend
        .generate_keypair(keygraft::registry::Algorithm::MlDsa65)
        .unwrap();
    let public = keygraft::keys::PublicKey::from_bytes(
        keygraft::registry::Algorithm::MlDsa65,
        generated.public_key,
    )
    .unwrap();
    WitnessFixture {
        public: public.multibase().to_owned(),
        secret: generated.secret_key,
    }
}

/// Sign a receipt exactly as the node's witness does, so the test wire
/// format cannot drift from what a real node emits.
pub(super) fn sign_test_receipt(
    witness: &WitnessFixture,
    did: &str,
    seq: u64,
    id: &str,
    time: u64,
) -> String {
    use base64::Engine;
    use keygraft::crypto::CryptoBackend;
    let body = keygraft::record::build_receipt_body(did, seq, id, &witness.public, time);
    let msg = keygraft::crypto::signing_bytes(keygraft::crypto::SignatureType::Receipt, &body);
    let sig = keygraft::crypto::aws_lc::AwsLcBackend
        .sign(
            keygraft::registry::Algorithm::MlDsa65,
            &witness.secret,
            &msg,
        )
        .unwrap();
    let envelope = keygraft::record::build_envelope(
        &body,
        &[keygraft::record::SigEntry {
            key: witness.public.clone(),
            sig: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig),
        }],
    )
    .unwrap();
    String::from_utf8(envelope).unwrap()
}

pub(super) struct LogFixture {
    pub(super) did: String,
    pub(super) envelopes: Vec<String>,
    /// The key set the latest record was signed with: after a rotation this
    /// is the current operational key set, which also signs revocations.
    pub(super) current_keys: keygraft_store::KeyMaterial,
}

pub(super) fn binding_log_fixture() -> LogFixture {
    let kp = Keypair::generate();
    let did = kp.did().to_string();
    let keys = keygraft_store::KeyMaterial::for_root_ed25519(&kp.to_seed()[..]).unwrap();
    let next = keygraft_store::NextKeygraft::new(
        did.clone(),
        keygraft_store::KeyMaterial::generate().unwrap(),
    );
    let commitment = keygraft_store::next_commitment(&next).unwrap();
    let binding = keygraft_store::sign_record(
        keygraft::crypto::SignatureType::Binding,
        &did,
        0,
        None,
        &keys,
        Some(&commitment),
    )
    .unwrap();
    LogFixture {
        did,
        envelopes: vec![binding],
        current_keys: next.keys,
    }
}

/// Extend the fixture by one rotation, mirroring cmd_rotate: the record is
/// signed by the pre-committed next key set and commits to a replacement.
pub(super) fn rotate_log_fixture(fixture: &mut LogFixture) {
    let last =
        keygraft::record::Envelope::parse(fixture.envelopes.last().unwrap().as_bytes()).unwrap();
    let replacement = keygraft_store::NextKeygraft::new(
        fixture.did.clone(),
        keygraft_store::KeyMaterial::generate().unwrap(),
    );
    let replacement_commitment = keygraft_store::next_commitment(&replacement).unwrap();
    let rotation = keygraft_store::sign_record(
        keygraft::crypto::SignatureType::Rotation,
        &fixture.did,
        last.body.seq + 1,
        Some(last.record_id().as_str()),
        &fixture.current_keys,
        Some(&replacement_commitment),
    )
    .unwrap();
    fixture.envelopes.push(rotation);
    fixture.current_keys = replacement.keys;
}

pub(super) fn revoke_log_fixture(fixture: &mut LogFixture) {
    let last =
        keygraft::record::Envelope::parse(fixture.envelopes.last().unwrap().as_bytes()).unwrap();
    let revocation = keygraft_store::sign_record(
        keygraft::crypto::SignatureType::Revocation,
        &fixture.did,
        last.body.seq + 1,
        Some(last.record_id().as_str()),
        &fixture.current_keys,
        None,
    )
    .unwrap();
    fixture.envelopes.push(revocation);
}

pub(super) fn record_ids(fixture: &LogFixture) -> Vec<String> {
    fixture
        .envelopes
        .iter()
        .map(|envelope| {
            keygraft::record::Envelope::parse(envelope.as_bytes())
                .unwrap()
                .record_id()
                .as_str()
                .to_owned()
        })
        .collect()
}

pub(super) fn witness_config(
    witnesses: Vec<String>,
    anchor_threshold: usize,
) -> keygraft::verify::VerifierConfig {
    keygraft::verify::VerifierConfig {
        classical_cutoff: None,
        trusted_witnesses: witnesses,
        anchor_threshold,
        max_record_version: 1,
    }
}

pub(super) async fn mock_receipts_fetch(
    server: &mut mockito::ServerGuard,
    did: &str,
    receipts: &[String],
) -> mockito::Mock {
    server
        .mock(
            "GET",
            format!(
                "/api/v1/identity/{}/keygraft/receipts",
                crate::http::path_segment(did).unwrap()
            )
            .as_str(),
        )
        .with_status(200)
        .with_body(serde_json::to_string(receipts).unwrap())
        .match_query(mockito::Matcher::Any)
        .create_async()
        .await
}
