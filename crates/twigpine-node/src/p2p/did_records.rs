use std::borrow::Cow;
use std::collections::HashMap;
use std::time::Instant;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, FixedOffset};
use libp2p_identity::PeerId;
use libp2p_kad::store::{MemoryStore, RecordStore};
use libp2p_kad::{self as kad};
use serde::{Deserialize, Serialize};
use twigpine_core::{
    did::Did,
    identity::{verify, Keypair},
};

use super::{did_to_kad_key, DidRecord};

const VERSION: u8 = 1;
const SIGNING_DOMAIN: &[u8] = b"twigpine/dht-did-record/v1\0";

#[derive(Serialize, Deserialize)]
struct SignedDidRecord {
    version: u8,
    #[serde(flatten)]
    record: DidRecord,
    sig: String,
}

fn signing_bytes(record: &DidRecord) -> serde_json::Result<Vec<u8>> {
    let mut bytes = SIGNING_DOMAIN.to_vec();
    serde_json::to_writer(&mut bytes, record)?;
    Ok(bytes)
}

pub(super) fn sign(record: DidRecord, keypair: &Keypair) -> Option<kad::Record> {
    if record.did != keypair.did().as_str() {
        return None;
    }
    DateTime::parse_from_rfc3339(&record.timestamp).ok()?;
    let sig = keypair.sign_b64(&signing_bytes(&record).ok()?);
    let key = did_to_kad_key(&record.did);
    let value = serde_json::to_vec(&SignedDidRecord {
        version: VERSION,
        record,
        sig,
    })
    .ok()?;
    Some(kad::Record::new(key, value))
}

pub(super) struct VerifiedDidRecord {
    pub(super) record: DidRecord,
    timestamp: DateTime<FixedOffset>,
}

impl VerifiedDidRecord {
    pub(super) fn newer_than(&self, current: &Self) -> bool {
        self.timestamp > current.timestamp
    }
}

pub(super) fn verify_record(
    record: &kad::Record,
    expected_key: &kad::RecordKey,
    now: Instant,
) -> Option<VerifiedDidRecord> {
    if record.is_expired(now) {
        return None;
    }
    verify_signature(record, expected_key)
}

/// Checks a DID record's key binding and signature, whether or not the record
/// has expired. The expiry is not signed, so an expired record still proves
/// which timestamp its DID last published.
fn verify_signature(
    record: &kad::Record,
    expected_key: &kad::RecordKey,
) -> Option<VerifiedDidRecord> {
    if &record.key != expected_key {
        return None;
    }
    let signed: SignedDidRecord = serde_json::from_slice(&record.value).ok()?;
    if signed.version != VERSION || signed.sig.len() != 86 {
        return None;
    }
    let key = signed
        .record
        .did
        .parse::<Did>()
        .ok()?
        .to_verifying_key()
        .ok()?;
    if &did_to_kad_key(&signed.record.did) != expected_key {
        return None;
    }
    let timestamp = DateTime::parse_from_rfc3339(&signed.record.timestamp).ok()?;
    let signature = URL_SAFE_NO_PAD.decode(signed.sig).ok()?.try_into().ok()?;
    verify(&key, &signing_bytes(&signed.record).ok()?, &signature).ok()?;
    Some(VerifiedDidRecord {
        record: signed.record,
        timestamp,
    })
}

/// The Kademlia record store, plus the newest signed timestamp this node has
/// accepted for each DID record key.
///
/// Kademlia drops a record from the store once it expires, and the expiry is
/// not covered by the DID's signature. The high-water mark outlives the record,
/// so an older signed record replayed with a fresh expiry can't replace a newer
/// one after the newer one has expired or been removed.
///
/// Marks live in memory only, like the records themselves, and are lost on
/// restart. They are bounded by `max_marks`: when full, the mark whose record
/// was stored or refreshed least recently is dropped, so flooding the store
/// with fresh DIDs can evict a mark, but only after as many distinct DIDs.
pub(super) struct DidRecordStore {
    inner: MemoryStore,
    marks: HashMap<kad::RecordKey, HighWater>,
    max_marks: usize,
    clock: u64,
}

struct HighWater {
    timestamp: DateTime<FixedOffset>,
    seen: u64,
}

/// `MemoryStoreConfig::default().max_records`, the store's record capacity.
const DEFAULT_MAX_RECORDS: usize = 1024;
/// Multiple of the store's record capacity kept as high-water marks.
const MARKS_PER_RECORD: usize = 16;

impl DidRecordStore {
    pub(super) fn new(local_id: PeerId) -> Self {
        let inner = MemoryStore::new(local_id);
        let max_marks = DEFAULT_MAX_RECORDS * MARKS_PER_RECORD;
        Self {
            inner,
            marks: HashMap::new(),
            max_marks,
            clock: 0,
        }
    }

    /// Raises the mark for `key` to `timestamp` if it is newer, and notes that
    /// the key was touched.
    fn note(&mut self, key: &kad::RecordKey, timestamp: DateTime<FixedOffset>) {
        self.clock += 1;
        let clock = self.clock;
        if let Some(mark) = self.marks.get_mut(key) {
            mark.timestamp = mark.timestamp.max(timestamp);
            mark.seen = clock;
            return;
        }
        if self.marks.len() >= self.max_marks {
            if let Some(oldest) = self
                .marks
                .iter()
                .min_by_key(|(_, mark)| mark.seen)
                .map(|(key, _)| key.clone())
            {
                self.marks.remove(&oldest);
            }
        }
        self.marks.insert(
            key.clone(),
            HighWater {
                timestamp,
                seen: clock,
            },
        );
    }

    fn high_water(&self, key: &kad::RecordKey) -> Option<DateTime<FixedOffset>> {
        self.marks.get(key).map(|mark| mark.timestamp)
    }
}

impl RecordStore for DidRecordStore {
    type RecordsIter<'a> = <MemoryStore as RecordStore>::RecordsIter<'a>;
    type ProvidedIter<'a> = <MemoryStore as RecordStore>::ProvidedIter<'a>;

    fn get(&self, k: &kad::RecordKey) -> Option<Cow<'_, kad::Record>> {
        self.inner.get(k)
    }

    fn put(&mut self, r: kad::Record) -> Result<(), kad::store::Error> {
        self.inner.put(r)
    }

    fn remove(&mut self, k: &kad::RecordKey) {
        self.inner.remove(k);
    }

    fn records(&self) -> Self::RecordsIter<'_> {
        self.inner.records()
    }

    fn add_provider(&mut self, record: kad::ProviderRecord) -> Result<(), kad::store::Error> {
        self.inner.add_provider(record)
    }

    fn providers(&self, key: &kad::RecordKey) -> Vec<kad::ProviderRecord> {
        self.inner.providers(key)
    }

    fn provided(&self) -> Self::ProvidedIter<'_> {
        self.inner.provided()
    }

    fn remove_provider(&mut self, k: &kad::RecordKey, p: &PeerId) {
        self.inner.remove_provider(k, p);
    }
}

/// What the store should do with a signed DID record offered to it.
enum Merge {
    /// Not a valid signed record for its key; the store is left alone.
    Reject,
    /// A verified record the store already holds wins; it stays as is.
    Keep(kad::Record),
    /// Store this record (the offered one, or the held one with a later expiry).
    Store(kad::Record),
}

/// The one merge policy for a DID record, shared by inbound replicas and this
/// node's own publishes: the signature must verify, a strictly newer timestamp
/// replaces the held record, and the same value may only extend its TTL.
fn merge(store: &mut DidRecordStore, incoming: kad::Record) -> Merge {
    let now = Instant::now();
    let Some(candidate) = verify_record(&incoming, &incoming.key, now) else {
        return Merge::Reject;
    };
    // A held record counts toward the high-water mark even after it expires.
    if let Some(held) = store
        .get(&incoming.key)
        .and_then(|current| verify_signature(&current, &incoming.key))
    {
        store.note(&incoming.key, held.timestamp);
    }
    if store
        .high_water(&incoming.key)
        .is_some_and(|high| candidate.timestamp < high)
    {
        return match store.get(&incoming.key) {
            Some(current) => Merge::Keep(current.into_owned()),
            None => Merge::Reject,
        };
    }
    store.note(&incoming.key, candidate.timestamp);
    if let Some(current) = store.get(&incoming.key) {
        if let Some(verified) = verify_record(&current, &incoming.key, now) {
            if candidate.newer_than(&verified) {
                return Merge::Store(incoming);
            }
            // A republication can refresh the same value's TTL, but can't
            // change the publisher or replace a different value at the same time.
            if current.value == incoming.value
                && current.expires.is_some_and(|expires| {
                    incoming.expires.is_some_and(|proposed| proposed > expires)
                })
            {
                let mut refreshed = current.into_owned();
                refreshed.expires = incoming.expires;
                return Merge::Store(refreshed);
            }
            return Merge::Keep(current.into_owned());
        }
    }
    Merge::Store(incoming)
}

pub(super) fn store_inbound(
    store: &mut DidRecordStore,
    incoming: kad::Record,
) -> Result<(), kad::store::Error> {
    match merge(store, incoming) {
        Merge::Store(record) => store.put(record),
        Merge::Reject | Merge::Keep(_) => Ok(()),
    }
}

/// The record this node should hand to `put_record` for a locally signed one.
/// `put_record` writes to the local store unconditionally, so a stale local
/// record (a startup publish that lost a race with a newer replica) would
/// replace a newer verified entry. When the store already holds a newer record
/// for the key, that record is the one to publish. `None` means the record
/// failed verification and must not be published.
pub(super) fn for_local_publish(
    store: &mut DidRecordStore,
    local: kad::Record,
) -> Option<kad::Record> {
    match merge(store, local) {
        Merge::Store(record) | Merge::Keep(record) => Some(record),
        Merge::Reject => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(did: &str, timestamp: &str, signer: Option<&Keypair>) -> kad::Record {
        let json = format!(
            concat!(
                r#"{{"did":"{}","http_url":"https://node.example.com","#,
                r#""peer_id":"peer","p2p_port":9000,"timestamp":"{}"}}"#,
            ),
            did, timestamp
        );
        let mut wire: serde_json::Value = serde_json::from_str(&json).unwrap();
        if let Some(signer) = signer {
            let mut bytes = b"twigpine/dht-did-record/v1\0".to_vec();
            bytes.extend_from_slice(json.as_bytes());
            wire["sig"] = signer.sign_b64(&bytes).into();
            wire["version"] = 1.into();
        }
        kad::Record::new(did_to_kad_key(did), serde_json::to_vec(&wire).unwrap())
    }

    #[test]
    fn inbound_store_only_accepts_a_newer_record_signed_by_the_did() {
        let owner = Keypair::generate();
        let other = Keypair::generate();
        let did = owner.did().to_string();
        let mut store = DidRecordStore::new(PeerId::random());
        let first = fixture(&did, "2026-01-01T00:00:00Z", Some(&owner));
        store_inbound(&mut store, first.clone()).unwrap();
        assert_eq!(store.get(&first.key).unwrap().as_ref(), &first);

        let newer = fixture(&did, "2026-01-02T00:00:00Z", Some(&owner));
        let mut wrong_key = newer.clone();
        wrong_key.key = did_to_kad_key(other.did().as_str());
        let mut tampered = newer.clone();
        let mut wire: serde_json::Value = serde_json::from_slice(&tampered.value).unwrap();
        wire["p2p_port"] = 9001.into();
        tampered.value = serde_json::to_vec(&wire).unwrap();
        for invalid in [
            fixture(&did, "2026-01-03T00:00:00Z", None),
            fixture(&did, "2026-01-03T00:00:00Z", Some(&other)),
            wrong_key.clone(),
            tampered,
        ] {
            store_inbound(&mut store, invalid).unwrap();
            assert_eq!(store.get(&first.key).unwrap().as_ref(), &first);
            assert!(store.get(&wrong_key.key).is_none());
        }

        store_inbound(&mut store, newer.clone()).unwrap();
        store_inbound(&mut store, first).unwrap();
        assert_eq!(store.get(&newer.key).unwrap().as_ref(), &newer);
    }

    #[test]
    fn local_publish_cannot_downgrade_a_newer_verified_entry() {
        let owner = Keypair::generate();
        let did = owner.did().to_string();
        let mut store = DidRecordStore::new(PeerId::random());
        let newer = fixture(&did, "2026-01-02T00:00:00Z", Some(&owner));
        store_inbound(&mut store, newer.clone()).unwrap();

        // An older local record hands back the newer one to publish.
        let older = fixture(&did, "2026-01-01T00:00:00Z", Some(&owner));
        let publish = for_local_publish(&mut store, older).unwrap();
        assert_eq!(publish.value, newer.value);
        assert_eq!(store.get(&newer.key).unwrap().as_ref(), &newer);

        // A newer local record is published as is.
        let latest = fixture(&did, "2026-01-03T00:00:00Z", Some(&owner));
        assert_eq!(
            for_local_publish(&mut store, latest.clone()).unwrap().value,
            latest.value
        );

        // An unsigned or foreign-signed record is refused.
        assert!(
            for_local_publish(&mut store, fixture(&did, "2026-01-04T00:00:00Z", None)).is_none()
        );
        let other = Keypair::generate();
        assert!(for_local_publish(
            &mut store,
            fixture(&did, "2026-01-04T00:00:00Z", Some(&other))
        )
        .is_none());

        // With nothing stored the record is published as is.
        let mut empty = DidRecordStore::new(PeerId::random());
        let first = fixture(&did, "2026-01-01T00:00:00Z", Some(&owner));
        assert_eq!(for_local_publish(&mut empty, first.clone()), Some(first));
    }

    #[test]
    fn inbound_store_rejects_older_record_after_newer_record_expires() {
        let owner = Keypair::generate();
        let did = owner.did().to_string();
        let mut store = DidRecordStore::new(PeerId::random());

        // The DID publishes a record and later a newer one.
        let older = fixture(&did, "2026-01-01T00:00:00Z", Some(&owner));
        let mut newer = fixture(&did, "2026-01-02T00:00:00Z", Some(&owner));
        newer.expires = Some(Instant::now() + std::time::Duration::from_millis(25));

        store_inbound(&mut store, newer.clone()).unwrap();
        // While newer is unexpired, older is rejected.
        store_inbound(&mut store, older.clone()).unwrap();
        assert_eq!(store.get(&newer.key).unwrap().value, newer.value);

        // After the newer record expires, the older signed record arrives again
        // with a fresh TTL.
        std::thread::sleep(std::time::Duration::from_millis(40));
        let mut replayed = older.clone();
        replayed.expires = Some(Instant::now() + std::time::Duration::from_secs(3600));
        store_inbound(&mut store, replayed).unwrap();

        // The older record must not replace the newer one, even after the
        // newer record's TTL has expired.
        let held = store.get(&older.key).unwrap();
        assert_eq!(
            held.value, newer.value,
            "store rolled back to older signed DID record"
        );
        assert_ne!(held.value, older.value);
    }

    #[test]
    fn older_record_is_rejected_after_expired_newer_record_is_removed() {
        let owner = Keypair::generate();
        let did = owner.did().to_string();
        let mut store = DidRecordStore::new(PeerId::random());
        let older = fixture(&did, "2026-01-01T00:00:00Z", Some(&owner));
        let mut newer = fixture(&did, "2026-01-02T00:00:00Z", Some(&owner));
        newer.expires = Some(Instant::now() + std::time::Duration::from_millis(25));
        store_inbound(&mut store, newer.clone()).unwrap();

        // Kademlia removes an expired record when it is looked up.
        std::thread::sleep(std::time::Duration::from_millis(40));
        store.remove(&newer.key);
        assert!(store.get(&newer.key).is_none());

        let mut replayed = older.clone();
        replayed.expires = Some(Instant::now() + std::time::Duration::from_secs(3600));
        store_inbound(&mut store, replayed).unwrap();
        assert!(store.get(&older.key).is_none());

        // A local publish of the older record is refused too.
        assert!(for_local_publish(&mut store, older.clone()).is_none());

        // The newer record itself is accepted again with a fresh TTL.
        let mut refreshed = newer.clone();
        refreshed.expires = Some(Instant::now() + std::time::Duration::from_secs(3600));
        store_inbound(&mut store, refreshed.clone()).unwrap();
        assert_eq!(store.get(&newer.key).unwrap().value, newer.value);

        // And so is a strictly newer one.
        let latest = fixture(&did, "2026-01-03T00:00:00Z", Some(&owner));
        store_inbound(&mut store, latest.clone()).unwrap();
        assert_eq!(store.get(&newer.key).unwrap().value, latest.value);
    }
}
