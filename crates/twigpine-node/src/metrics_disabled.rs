use std::time::Duration;

pub fn init(_version: &str, _node_did: &str) {}
pub fn record_push(_repo: &str) {}
pub fn record_fetch(_repo: &str) {}
pub fn observe_push_duration(_duration: Duration) {}
pub fn observe_fetch_duration(_duration: Duration) {}
pub fn observe_sync_lag(_duration: Duration) {}
pub fn record_signature_ledger(_outcome: &str) {}
pub fn record_sync_processed(_status: &str) {}
pub fn record_webhook_delivery(_result: &str) {}
pub(crate) fn record_webhook_event_dropped() {}
#[cfg(feature = "p2p")]
pub fn record_gossip_ingest(_outcome: &str) {}
#[cfg(feature = "p2p")]
pub fn record_gossip_replay_guard_saturated() {}
pub fn observe_pack_size(_bytes: f64) {}
pub fn record_reconciliation_gaps_found(_count: u64) {}
pub fn record_reconciliation_gaps_filled(_count: u64) {}
#[cfg(feature = "p2p")]
pub fn set_p2p_key_load_failed(_failed: bool) {}
