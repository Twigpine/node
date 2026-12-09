use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use libp2p_kad as kad;
use sha2::{Digest, Sha256};
use tokio::sync::{oneshot, OwnedSemaphorePermit};

use super::{did_records, DidRecord};

pub const MAX_INFLIGHT_DID_LOOKUPS: usize = 16;
pub const DID_LOOKUP_REAP_INTERVAL: Duration = Duration::from_secs(1);
pub const DID_NEGATIVE_TTL: Duration = Duration::from_secs(30);
pub const DID_NEGATIVE_CACHE_MAX: usize = 1024;
pub const RESOLVE_RATE_LIMIT_PER_HOUR: usize = 600;

#[derive(Debug)]
pub enum DidOutcome {
    Found(DidRecord),
    NotFound,
    Failed,
}

#[derive(Debug)]
pub enum DidLookup {
    Found(DidRecord),
    NotFound,
    AtCapacity,
}

struct PendingDidEntry {
    reply: Option<oneshot::Sender<DidOutcome>>,
    _permit: OwnedSemaphorePermit,
    cancelled: bool,
    record_key: kad::RecordKey,
    best: Option<did_records::VerifiedDidRecord>,
}

pub struct PendingDidLookups<K> {
    entries: HashMap<K, PendingDidEntry>,
}

impl<K: Eq + Hash + Copy> Default for PendingDidLookups<K> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash + Copy> PendingDidLookups<K> {
    pub fn insert(
        &mut self,
        key: K,
        record_key: kad::RecordKey,
        reply: oneshot::Sender<DidOutcome>,
        permit: OwnedSemaphorePermit,
    ) {
        self.entries.insert(
            key,
            PendingDidEntry {
                reply: Some(reply),
                _permit: permit,
                cancelled: false,
                record_key,
                best: None,
            },
        );
    }

    /// Admit a dequeued lookup only if its caller is still waiting. An abandoned
    /// command drops its permit here and never starts a query.
    pub fn admit_live(
        &mut self,
        record_key: kad::RecordKey,
        reply: oneshot::Sender<DidOutcome>,
        permit: OwnedSemaphorePermit,
        start: impl FnOnce(kad::RecordKey) -> K,
    ) -> bool {
        if reply.is_closed() {
            return false;
        }
        self.insert(start(record_key.clone()), record_key, reply, permit);
        true
    }

    pub fn observe_record(&mut self, key: &K, record: &kad::Record) -> bool {
        let Some(entry) = self.entries.get_mut(key).filter(|entry| !entry.cancelled) else {
            return false;
        };
        let Some(candidate) = did_records::verify_record(record, &entry.record_key, Instant::now())
        else {
            return false;
        };
        if entry
            .best
            .as_ref()
            .is_none_or(|best| candidate.newer_than(best))
        {
            entry.best = Some(candidate);
            return true;
        }
        false
    }

    pub fn reap_closed(&mut self) -> Vec<K> {
        let mut abandoned = Vec::new();
        for (key, entry) in &mut self.entries {
            if !entry.cancelled && entry.reply.as_ref().is_some_and(oneshot::Sender::is_closed) {
                entry.cancelled = true;
                abandoned.push(*key);
            }
        }
        abandoned
    }

    pub fn complete(&mut self, key: &K, outcome: DidOutcome) {
        if let Some(entry) = self.entries.remove(key) {
            if let Some(reply) = entry.reply {
                let outcome = entry
                    .best
                    .map_or(outcome, |best| DidOutcome::Found(best.record));
                let _ = reply.send(outcome);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

#[derive(Default)]
pub struct DidNegativeCache {
    entries: Mutex<HashMap<[u8; 32], Instant>>,
}

impl DidNegativeCache {
    fn key(did: &str) -> [u8; 32] {
        Sha256::digest(did.as_bytes()).into()
    }

    pub fn is_negative(&self, did: &str, now: Instant) -> bool {
        let key = Self::key(did);
        let entries = self.entries.lock().unwrap();
        entries
            .get(&key)
            .is_some_and(|inserted| now.duration_since(*inserted) < DID_NEGATIVE_TTL)
    }

    pub fn insert(&self, did: &str, now: Instant) {
        let key = Self::key(did);
        let mut entries = self.entries.lock().unwrap();
        entries.retain(|_, inserted| now.duration_since(*inserted) < DID_NEGATIVE_TTL);
        if entries.len() >= DID_NEGATIVE_CACHE_MAX {
            return;
        }
        entries.insert(key, now);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::sync::Semaphore;
    use twigpine_core::identity::Keypair;

    fn lookup_key() -> kad::RecordKey {
        crate::p2p::did_to_kad_key("did:key:zLookup")
    }

    fn permit(semaphore: &Arc<Semaphore>) -> OwnedSemaphorePermit {
        semaphore.clone().try_acquire_owned().unwrap()
    }

    fn entry() -> (
        oneshot::Sender<DidOutcome>,
        oneshot::Receiver<DidOutcome>,
        Arc<Semaphore>,
        OwnedSemaphorePermit,
    ) {
        let (tx, rx) = oneshot::channel();
        let semaphore = Arc::new(Semaphore::new(1));
        let permit = permit(&semaphore);
        (tx, rx, semaphore, permit)
    }

    #[test]
    fn cap_plus_one_admission_is_refused() {
        let semaphore = Arc::new(Semaphore::new(3));
        let first = semaphore.clone().try_acquire_owned().unwrap();
        let second = semaphore.clone().try_acquire_owned().unwrap();
        let third = semaphore.clone().try_acquire_owned().unwrap();
        assert!(semaphore.clone().try_acquire_owned().is_err());
        drop((first, second, third));
    }

    #[test]
    fn permit_is_not_released_when_the_caller_drops() {
        let (tx, rx, semaphore, permit) = entry();
        let mut pending = PendingDidLookups::default();
        pending.insert(1_u64, lookup_key(), tx, permit);
        drop(rx);
        assert_eq!(semaphore.available_permits(), 0);
    }

    #[tokio::test]
    async fn lookup_keeps_the_newest_verified_record_and_permit_until_complete() {
        let (tx, mut rx, semaphore, permit) = entry();
        let mut pending = PendingDidLookups::default();
        let owner = Keypair::generate();
        let did = owner.did().to_string();
        let expected_key = crate::p2p::did_to_kad_key(&did);
        pending.insert(1_u64, expected_key.clone(), tx, permit);
        let mut payload = DidRecord {
            did,
            http_url: "https://node.example.com".into(),
            peer_id: libp2p_identity::PeerId::random().to_string(),
            p2p_port: 9000,
            timestamp: "2026-01-02T00:00:00Z".into(),
        };
        let unsigned = kad::Record::new(expected_key, serde_json::to_vec(&payload).unwrap());
        assert!(!pending.observe_record(&1, &unsigned));
        let old = did_records::sign(payload.clone(), &owner).unwrap();
        assert!(pending.observe_record(&1, &old));
        payload.timestamp = "2026-01-01T20:00:00-05:00".into();
        let newest = did_records::sign(payload.clone(), &owner).unwrap();
        assert!(pending.observe_record(&1, &newest));
        assert!(!pending.observe_record(&1, &old));
        assert!(matches!(
            rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(pending.len(), 1);
        assert_eq!(semaphore.available_permits(), 0);
        pending.complete(&1, DidOutcome::NotFound);
        assert!(
            matches!(rx.try_recv(), Ok(DidOutcome::Found(record)) if record.timestamp == payload.timestamp)
        );
        assert_eq!(pending.len(), 0);
        assert_eq!(semaphore.available_permits(), 1);
        pending.complete(&1, DidOutcome::NotFound);
        assert_eq!(pending.len(), 0);
        assert_eq!(semaphore.available_permits(), 1);
    }

    #[test]
    fn admit_live_skips_the_query_and_frees_the_permit_when_the_caller_is_gone() {
        let mut pending = PendingDidLookups::<u32>::default();
        let (tx, rx, semaphore, permit) = entry();
        drop(rx);
        let mut started = false;
        let admitted = pending.admit_live(lookup_key(), tx, permit, |_| {
            started = true;
            1
        });
        assert!(!admitted, "an abandoned command must not be admitted");
        assert!(!started, "no Kad query may start for an abandoned command");
        assert_eq!(pending.len(), 0);
        assert_eq!(
            semaphore.available_permits(),
            1,
            "the permit must come back at dequeue"
        );
    }

    #[test]
    fn admit_live_starts_the_query_and_tracks_a_live_caller() {
        let mut pending = PendingDidLookups::<u32>::default();
        let (tx, _rx, semaphore, permit) = entry();
        let admitted = pending.admit_live(lookup_key(), tx, permit, |key| {
            assert_eq!(key, lookup_key());
            7
        });
        assert!(admitted);
        assert_eq!(pending.len(), 1);
        assert_eq!(
            semaphore.available_permits(),
            0,
            "a live lookup keeps its permit"
        );
    }

    #[test]
    fn reap_closed_marks_cancelled_returns_each_key_once_and_keeps_permits() {
        let semaphore = Arc::new(Semaphore::new(2));
        let first_permit = semaphore.clone().try_acquire_owned().unwrap();
        let second_permit = semaphore.clone().try_acquire_owned().unwrap();
        let (first_tx, first_rx) = oneshot::channel();
        let (second_tx, second_rx) = oneshot::channel();
        let mut pending = PendingDidLookups::default();
        pending.insert(1_u64, lookup_key(), first_tx, first_permit);
        pending.insert(2_u64, lookup_key(), second_tx, second_permit);
        drop(first_rx);
        assert_eq!(pending.reap_closed(), vec![1_u64]);
        assert!(pending.reap_closed().is_empty());
        assert_eq!(pending.len(), 2);
        assert_eq!(semaphore.available_permits(), 0);
        pending.complete(&1, DidOutcome::Failed);
        assert_eq!(semaphore.available_permits(), 1);
        drop(second_rx);
    }

    #[test]
    fn complete_removes_and_frees_the_permit() {
        let (tx, _rx, semaphore, permit) = entry();
        let mut pending = PendingDidLookups::default();
        pending.insert(1_u64, lookup_key(), tx, permit);
        pending.complete(&1, DidOutcome::Failed);
        assert_eq!(pending.len(), 0);
        assert_eq!(semaphore.available_permits(), 1);
    }

    #[tokio::test]
    async fn complete_delivers_the_outcome_if_the_reply_is_unsent() {
        let (tx, mut rx, _semaphore, permit) = entry();
        let mut pending = PendingDidLookups::default();
        pending.insert(1_u64, lookup_key(), tx, permit);
        pending.complete(&1, DidOutcome::NotFound);
        assert!(matches!(rx.try_recv(), Ok(DidOutcome::NotFound)));
    }

    #[test]
    fn negative_cache_hits_within_ttl_and_expires_after() {
        let cache = DidNegativeCache::default();
        let now = Instant::now();
        cache.insert("did:key:zOne", now);
        assert!(cache.is_negative(
            "did:key:zOne",
            now + DID_NEGATIVE_TTL - Duration::from_secs(1)
        ));
        assert!(!cache.is_negative("did:key:zOne", now + DID_NEGATIVE_TTL));
    }

    #[test]
    fn negative_cache_is_bounded_and_never_evicts_live_entries() {
        let cache = DidNegativeCache::default();
        let now = Instant::now();
        for index in 0..DID_NEGATIVE_CACHE_MAX + 50 {
            cache.insert(&format!("did:key:z{index}"), now);
        }
        assert!(cache.len() <= DID_NEGATIVE_CACHE_MAX);
        assert!(cache.is_negative("did:key:z0", now));
    }

    #[test]
    fn negative_cache_drops_expired_entries_to_make_room() {
        let cache = DidNegativeCache::default();
        let now = Instant::now();
        for index in 0..DID_NEGATIVE_CACHE_MAX {
            cache.insert(&format!("did:key:z{index}"), now);
        }
        cache.insert("did:key:zNew", now + DID_NEGATIVE_TTL);
        assert!(cache.is_negative("did:key:zNew", now + DID_NEGATIVE_TTL));
    }

    #[test]
    fn negative_cache_key_is_fixed_size_for_any_input_length() {
        let short = DidNegativeCache::key("did:key:zShort");
        let long_input = format!("did:key:z{}", "x".repeat(4 * 1024 * 1024));
        let long = DidNegativeCache::key(&long_input);
        assert_eq!(short.len(), 32);
        assert_eq!(long.len(), 32);
        assert_ne!(short, long);
    }
}
