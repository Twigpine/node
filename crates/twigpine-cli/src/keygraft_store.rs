use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use keygraft::crypto::aws_lc::AwsLcBackend;
use keygraft::crypto::{signing_bytes, CryptoBackend, SignatureType};
use keygraft::keys::PublicKey;
use keygraft::record::{
    build_envelope, build_record_body, build_record_body_with_version, commitment_for_keys,
    Envelope, SigEntry,
};
use keygraft::registry::Algorithm;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub(crate) const CURRENT_FILE: &str = "keygraft-pq.json";
pub(crate) const NEXT_FILE: &str = "keygraft-next.json";
pub(crate) const PENDING_FILE: &str = "keygraft-pending.json";
const CURRENT_SCHEMA: &str = "twigpine-keygraft-current-v1";
const NEXT_SCHEMA: &str = "twigpine-keygraft-next-v1";
const PENDING_SCHEMA: &str = "twigpine-keygraft-pending-v1";
const RECOVERY_SCHEMA: &str = "twigpine-keygraft-recovery-v1";
/// The node's `MAX_KEYGRAFT_INPUT_BYTES`: a publish body above this is refused
/// with "keygraft input exceeds the 10 MiB limit".
pub(crate) const MAX_PUBLISH_BYTES: usize = 10 * 1024 * 1024;
/// The node's `MAX_LOG_RECORDS`: a log longer than this is refused, so the
/// local store must never grow past it (and revocation needs one spare slot).
pub(crate) const MAX_RECORDS: usize = 1024;
/// The local store holds the publish body plus key material and metadata, so it
/// is bounded by the same figure: a log that cannot be published must not be
/// stored as if it could.
const MAX_STORE_BYTES: u64 = MAX_PUBLISH_BYTES as u64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct KeyMaterial {
    pub ed25519_secret: String,
    pub ml_dsa_65_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CurrentKeygraft {
    schema: String,
    pub did: String,
    pub keys: KeyMaterial,
    pub envelopes: Vec<String>,
    pub published_records: usize,
}

#[derive(Deserialize)]
pub(crate) struct CachedKeygraftLog {
    schema: String,
    pub did: String,
    pub envelopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct NextKeygraft {
    schema: String,
    pub did: String,
    pub keys: KeyMaterial,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct RecoveryKeygraft {
    schema: String,
    pub did: String,
    pub keys: KeyMaterial,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PendingRotation {
    schema: String,
    pub did: String,
    pub current: CurrentKeygraft,
    pub next: NextKeygraft,
}

impl KeyMaterial {
    pub(crate) fn generate() -> Result<Self> {
        let backend = AwsLcBackend;
        let ed = backend.generate_keypair(Algorithm::Ed25519)?;
        let pq = backend.generate_keypair(Algorithm::MlDsa65)?;
        Ok(Self {
            ed25519_secret: URL_SAFE_NO_PAD.encode(ed.secret_key),
            ml_dsa_65_secret: URL_SAFE_NO_PAD.encode(pq.secret_key),
        })
    }

    pub(crate) fn for_root_ed25519(root_seed: &[u8]) -> Result<Self> {
        let backend = AwsLcBackend;
        backend.public_from_secret(Algorithm::Ed25519, root_seed)?;
        let pq = backend.generate_keypair(Algorithm::MlDsa65)?;
        Ok(Self {
            ed25519_secret: URL_SAFE_NO_PAD.encode(root_seed),
            ml_dsa_65_secret: URL_SAFE_NO_PAD.encode(pq.secret_key),
        })
    }

    pub(crate) fn ed25519_secret_bytes(&self) -> Result<Vec<u8>> {
        decode_secret(&self.ed25519_secret, "ed25519")
    }

    pub(crate) fn ml_dsa_65_secret_bytes(&self) -> Result<Vec<u8>> {
        decode_secret(&self.ml_dsa_65_secret, "ml-dsa-65")
    }

    pub(crate) fn public_keys(&self) -> Result<[PublicKey; 2]> {
        let backend = AwsLcBackend;
        let ed_public =
            backend.public_from_secret(Algorithm::Ed25519, &self.ed25519_secret_bytes()?)?;
        let pq_public =
            backend.public_from_secret(Algorithm::MlDsa65, &self.ml_dsa_65_secret_bytes()?)?;
        Ok([
            PublicKey::from_bytes(Algorithm::Ed25519, ed_public)?,
            PublicKey::from_bytes(Algorithm::MlDsa65, pq_public)?,
        ])
    }

    pub(crate) fn public_key_strings(&self) -> Result<[String; 2]> {
        let [ed, pq] = self.public_keys()?;
        Ok([ed.multibase().to_owned(), pq.multibase().to_owned()])
    }
}

impl CurrentKeygraft {
    pub(crate) fn new(did: String, keys: KeyMaterial, envelopes: Vec<String>) -> Self {
        Self {
            schema: CURRENT_SCHEMA.to_owned(),
            did,
            keys,
            envelopes,
            published_records: 0,
        }
    }
}

impl NextKeygraft {
    pub(crate) fn new(did: String, keys: KeyMaterial) -> Self {
        Self {
            schema: NEXT_SCHEMA.to_owned(),
            did,
            keys,
        }
    }
}

impl RecoveryKeygraft {
    pub(crate) fn new(did: String, keys: KeyMaterial) -> Self {
        Self {
            schema: RECOVERY_SCHEMA.to_owned(),
            did,
            keys,
        }
    }
}

impl PendingRotation {
    pub(crate) fn new(did: String, current: CurrentKeygraft, next: NextKeygraft) -> Self {
        Self {
            schema: PENDING_SCHEMA.to_owned(),
            did,
            current,
            next,
        }
    }
}

pub(crate) fn current_path(dir: &Path) -> PathBuf {
    dir.join(CURRENT_FILE)
}

pub(crate) fn next_path(dir: &Path) -> PathBuf {
    dir.join(NEXT_FILE)
}

pub(crate) fn pending_path(dir: &Path) -> PathBuf {
    dir.join(PENDING_FILE)
}

pub(crate) fn load_current(dir: &Path) -> Result<Option<CurrentKeygraft>> {
    load_json(&current_path(dir), CURRENT_SCHEMA)
}

pub(crate) fn load_cached_log(dir: &Path) -> Result<Option<CachedKeygraftLog>> {
    load_json(&current_path(dir), CURRENT_SCHEMA)
}

pub(crate) fn load_next(dir: &Path) -> Result<Option<NextKeygraft>> {
    load_json(&next_path(dir), NEXT_SCHEMA)
}

pub(crate) fn load_pending(dir: &Path) -> Result<Option<PendingRotation>> {
    load_json(&pending_path(dir), PENDING_SCHEMA)
}

pub(crate) fn store_current(dir: &Path, current: &CurrentKeygraft) -> Result<()> {
    validate_current(current)?;
    store_json(&current_path(dir), current)
}

pub(crate) fn store_next(dir: &Path, next: &NextKeygraft) -> Result<()> {
    validate_next(next)?;
    store_json(&next_path(dir), next)
}

pub(crate) fn store_pending(dir: &Path, pending: &PendingRotation) -> Result<()> {
    validate_pending(pending)?;
    store_json(&pending_path(dir), pending)
}

pub(crate) fn load_recovery_file(path: &Path) -> Result<RecoveryKeygraft> {
    load_json(path, RECOVERY_SCHEMA)?.ok_or_else(|| {
        anyhow!(
            "keygraft recovery key file {} does not exist",
            path.display()
        )
    })
}

pub(crate) fn store_new_recovery_file(path: &Path, recovery: &RecoveryKeygraft) -> Result<()> {
    validate_recovery(recovery)?;
    let bytes = serde_json::to_vec_pretty(recovery)?;
    if bytes.len() as u64 > MAX_STORE_BYTES {
        bail!("keygraft recovery key file exceeds the local store limit");
    }
    crate::secret_file::write_new(path, &bytes)
        .with_context(|| format!("failed to create {}", path.display()))
}

pub(crate) fn validate_pending(pending: &PendingRotation) -> Result<()> {
    if pending.schema != PENDING_SCHEMA {
        bail!("keygraft pending file has the wrong schema");
    }
    validate_current(&pending.current)?;
    validate_next(&pending.next)?;
    if pending.current.did != pending.did || pending.next.did != pending.did {
        bail!("keygraft pending file mixes DIDs");
    }
    Ok(())
}

/// Parse and validate a keygraft sidecar from a backup bundle, using the same
/// checks as the on-disk store. Restore must not write a component that the
/// next lifecycle command would refuse to load.
pub(crate) fn parse_current(text: &str) -> Result<CurrentKeygraft> {
    let value: CurrentKeygraft =
        serde_json::from_str(text).context("backup keygraft current state is not valid JSON")?;
    if value.schema != CURRENT_SCHEMA {
        bail!("backup keygraft current state has the wrong schema");
    }
    validate_current(&value)?;
    Ok(value)
}

pub(crate) fn parse_next(text: &str) -> Result<NextKeygraft> {
    let value: NextKeygraft =
        serde_json::from_str(text).context("backup keygraft next state is not valid JSON")?;
    if value.schema != NEXT_SCHEMA {
        bail!("backup keygraft next state has the wrong schema");
    }
    validate_next(&value)?;
    Ok(value)
}

pub(crate) fn parse_pending(text: &str) -> Result<PendingRotation> {
    let value: PendingRotation =
        serde_json::from_str(text).context("backup keygraft pending state is not valid JSON")?;
    validate_pending(&value)?;
    Ok(value)
}

pub(crate) fn remove_pending(dir: &Path) -> Result<()> {
    match std::fs::remove_file(pending_path(dir)) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).context("failed to remove keygraft pending rotation"),
    }
}

pub(crate) fn validate_current(current: &CurrentKeygraft) -> Result<()> {
    if current.schema != CURRENT_SCHEMA {
        bail!("keygraft current file has the wrong schema");
    }
    if current.envelopes.is_empty() {
        bail!("keygraft current file has no log envelopes");
    }
    if current.published_records > current.envelopes.len() {
        bail!("keygraft current file records an impossible publication state");
    }
    for envelope in &current.envelopes {
        let envelope = Envelope::parse(envelope.as_bytes())?;
        if envelope.body.did != current.did {
            bail!("keygraft current file mixes DIDs");
        }
    }
    let first = Envelope::parse(current.envelopes[0].as_bytes())?;
    let root = keygraft::keys::RootDid::parse(&current.did)?;
    if first.body.record_type != SignatureType::Binding
        || first.body.keys.first().map(String::as_str) != Some(root.key().multibase())
    {
        bail!("keygraft current file does not start with the DID binding");
    }
    let last = Envelope::parse(
        current
            .envelopes
            .last()
            .expect("checked nonempty")
            .as_bytes(),
    )?;
    let keys = current.keys.public_key_strings()?;
    if last.body.keys != keys {
        bail!("keygraft current secrets do not match the latest log key set");
    }
    Ok(())
}

pub(crate) fn validate_next(next: &NextKeygraft) -> Result<()> {
    if next.schema != NEXT_SCHEMA {
        bail!("keygraft next file has the wrong schema");
    }
    next.keys.public_key_strings()?;
    Ok(())
}

pub(crate) fn validate_recovery(recovery: &RecoveryKeygraft) -> Result<()> {
    if recovery.schema != RECOVERY_SCHEMA {
        bail!("keygraft recovery key file has the wrong schema");
    }
    recovery.keys.public_key_strings()?;
    Ok(())
}

fn keyset_commitment(keys: &KeyMaterial) -> Result<String> {
    let keys = keys.public_key_strings()?;
    Ok(commitment_for_keys(&keys).encoded().to_owned())
}

pub(crate) fn next_commitment(next: &NextKeygraft) -> Result<String> {
    keyset_commitment(&next.keys)
}

pub(crate) fn recovery_commitment(recovery: &RecoveryKeygraft) -> Result<String> {
    keyset_commitment(&recovery.keys)
}

pub(crate) fn sign_record(
    record_type: SignatureType,
    did: &str,
    seq: u64,
    prev: Option<&str>,
    keys: &KeyMaterial,
    next: Option<&str>,
) -> Result<String> {
    sign_record_with_version(record_type, did, seq, prev, keys, next, None, 0)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_record_with_version(
    record_type: SignatureType,
    did: &str,
    seq: u64,
    prev: Option<&str>,
    keys: &KeyMaterial,
    next: Option<&str>,
    recovery: Option<&str>,
    version: u64,
) -> Result<String> {
    let key_strings = keys.public_key_strings()?;
    let body = if version == 0 {
        build_record_body(record_type, did, seq, prev, now_unix()?, &key_strings, next)
    } else {
        build_record_body_with_version(
            record_type,
            did,
            seq,
            prev,
            now_unix()?,
            &key_strings,
            next,
            recovery,
            version,
        )
    };
    let message = signing_bytes(record_type, &body);
    let backend = AwsLcBackend;
    let ed_sig = backend.sign(Algorithm::Ed25519, &keys.ed25519_secret_bytes()?, &message)?;
    let pq_sig = backend.sign(
        Algorithm::MlDsa65,
        &keys.ml_dsa_65_secret_bytes()?,
        &message,
    )?;
    let sigs = vec![
        SigEntry {
            key: key_strings[0].clone(),
            sig: URL_SAFE_NO_PAD.encode(ed_sig),
        },
        SigEntry {
            key: key_strings[1].clone(),
            sig: URL_SAFE_NO_PAD.encode(pq_sig),
        },
    ];
    let bytes = build_envelope(&body, &sigs)?;
    String::from_utf8(bytes).context("keygraft envelope was not UTF-8")
}

pub(crate) fn last_envelope(envelopes: &[String]) -> Result<Envelope> {
    let last = envelopes
        .last()
        .ok_or_else(|| anyhow!("keygraft log is empty"))?;
    Ok(Envelope::parse(last.as_bytes())?)
}

fn decode_secret(encoded: &str, name: &str) -> Result<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .with_context(|| format!("keygraft {name} secret is not valid base64url"))?;
    if bytes.len() != 32 {
        bail!("keygraft {name} secret must be 32 bytes");
    }
    Ok(bytes)
}

pub(crate) fn now_unix() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

fn load_json<T>(path: &Path, schema: &str) -> Result<Option<T>>
where
    T: DeserializeOwned + HasSchema,
{
    let text = match crate::secret_file::read(path, MAX_STORE_BYTES) {
        Ok(text) => text,
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None)
        }
        Err(err) => return Err(err).with_context(|| format!("failed to read {}", path.display())),
    };
    let value: T = serde_json::from_str(&text)
        .with_context(|| format!("failed to parse {}", path.display()))?;
    if value.schema() != schema {
        bail!("{} has the wrong schema", path.display());
    }
    Ok(Some(value))
}

fn store_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    if bytes.len() as u64 > MAX_STORE_BYTES {
        bail!(
            "keygraft state would exceed the node's 10 MiB publish limit; \
             rotate or compact the log before adding more records"
        );
    }
    crate::secret_file::write_atomic(path, &bytes)
        .with_context(|| format!("failed to write {}", path.display()))
}

trait HasSchema {
    fn schema(&self) -> &str;
}

impl HasSchema for CurrentKeygraft {
    fn schema(&self) -> &str {
        &self.schema
    }
}

impl HasSchema for CachedKeygraftLog {
    fn schema(&self) -> &str {
        &self.schema
    }
}

impl HasSchema for NextKeygraft {
    fn schema(&self) -> &str {
        &self.schema
    }
}

impl HasSchema for PendingRotation {
    fn schema(&self) -> &str {
        &self.schema
    }
}

impl HasSchema for RecoveryKeygraft {
    fn schema(&self) -> &str {
        &self.schema
    }
}
