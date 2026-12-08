use std::time::Instant;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, FixedOffset};
use libp2p_kad::{self as kad, store::RecordStore as _};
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
    if &record.key != expected_key || record.is_expired(now) {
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

pub(super) fn store_inbound(
    store: &mut kad::store::MemoryStore,
    incoming: kad::Record,
) -> Result<(), kad::store::Error> {
    let now = Instant::now();
    let Some(candidate) = verify_record(&incoming, &incoming.key, now) else {
        return Ok(());
    };
    if let Some(current) = store.get(&incoming.key) {
        if let Some(verified) = verify_record(&current, &incoming.key, now) {
            if candidate.newer_than(&verified) {
                return store.put(incoming);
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
                return store.put(refreshed);
            }
            return Ok(());
        }
    }
    store.put(incoming)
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
        let mut store = kad::store::MemoryStore::new(libp2p_identity::PeerId::random());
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
}
