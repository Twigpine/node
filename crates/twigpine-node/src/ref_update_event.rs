/// The event format version this build emits and understands.
///
/// 0 is the versionless form: the field set this struct shipped with, before
/// `v` existed. It is not a placeholder for "unset", it is a real version whose
/// wire encoding happens to omit the key. 1 adds `lag_origin`, the first
/// version-gated field: it is emitted and verified only under v1.
pub(crate) const CURRENT_REF_UPDATE_VERSION: u32 = 1;

/// True for the version whose key is omitted from the wire form. Free function
/// because `skip_serializing_if` takes a path, not a closure.
fn is_zero(v: &u32) -> bool {
    *v == 0
}

/// A ref-update event published to Gossipsub when a push lands.
///
/// The signing bytes are this struct serialized with `sig` set to None (see
/// [`signing_bytes`]), so the FIELD SET IS A WIRE FORMAT, not a struct that can
/// be extended. Any field added here changes the signing bytes for every event
/// that carries it: a node that does not know the new field re-serializes
/// without it, computes different bytes, and rejects the event as a bad
/// signature. That failure names forgery while describing a version skew, which
/// is the worst direction for it to fail in.
///
/// So `v` carries the format version INSIDE the signed bytes, and a field
/// addition means bumping it and keeping a verification path for every version
/// still in the wild, not just editing this struct. A version alongside the
/// signature rather than under it would be attacker-mutable and prove nothing.
/// `ingest_ref_update` refuses anything above [`CURRENT_REF_UPDATE_VERSION`] in
/// its own words, so a newer publisher's events fail as an unsupported version
/// rather than as a signature mismatch; that guard is what makes the loud
/// failure real, and it cannot be retrofitted into receivers already deployed.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RefUpdateEvent {
    /// Format version of the signed field set, 0 being the versionless form
    /// this struct shipped with.
    ///
    /// Declared FIRST so a later version's signing bytes lead with it, and
    /// skipped when zero so a v0 event's wire bytes and signing bytes stay
    /// byte-identical to what the pre-version build emits: no `"v"` key
    /// appears, `GOLDEN_SIGNING_BYTES` is unchanged, and every signature
    /// already in flight still verifies. `#[serde(default)]` is the other half:
    /// an event from a peer that predates the field parses as 0, and
    /// re-serializing reproduces its exact original bytes, which IS the v0
    /// verification path.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub v: u32,
    /// Twigpine DID of the node publishing the event
    pub node_did: String,
    /// DID of the agent who pushed
    pub pusher_did: String,
    /// Repository identifier (owner/name)
    pub repo: String,
    /// Full owner DID — added in #144 for display and storage; not yet
    /// wired into the feed gate matcher. Optional for backward compat with
    /// older peers that don't include it.
    #[serde(default)]
    pub owner_did: Option<String>,
    /// Git ref that changed (e.g., "refs/heads/main")
    pub ref_name: String,
    /// SHA before the push (all-zeros for new ref)
    pub old_sha: String,
    /// SHA after the push
    pub new_sha: String,
    /// RFC-3339 timestamp of the publish, freshness-checked at ingest
    pub timestamp: String,
    /// RFC-3339 instant the origin push landed, for sync-lag measurement only.
    /// Kept out of `timestamp` so `check_freshness` still sees the publish
    /// instant: a push whose durability wait ran long would otherwise sign an
    /// already-stale event. Optional for older peers; ingest falls back to
    /// `timestamp` when it is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lag_origin: Option<String>,
    /// Certificate ID (from the ref certificate, if issued)
    pub cert_id: Option<String>,
    /// IPFS CID of the latest commit object (set after pinning completes)
    pub cid: Option<String>,
    /// Ed25519 signature (base64url, no padding) by the key behind `node_did`,
    /// over the signing bytes defined by `signing_bytes` (this struct serialized
    /// with `sig` set to None). Optional for backward compat with older peers
    /// that don't include it; enforcement is the operator flag's job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

/// The bytes a `RefUpdateEvent` signature is computed over: the event
/// serialized with `sig` set to None.
///
/// This is the ONLY producer of signing input on either side. Emit and verify
/// both call it, so the two cannot drift. `skip_serializing_if` on `sig` keeps
/// the output byte-identical to the legacy wire form (no `"sig": null`), and
/// serde's derive serializes in declaration order, so both sides re-serializing
/// the same struct definition agree regardless of the order fields arrived in.
pub(crate) fn signing_bytes(event: &RefUpdateEvent) -> serde_json::Result<Vec<u8>> {
    let mut unsigned = event.clone();
    unsigned.sig = None;
    serde_json::to_vec(&unsigned)
}

/// The seen-set key for one signed ref-update: the full SHA-256 of its
/// canonical [`signing_bytes`].
///
/// Three choices are load-bearing here.
///
/// SIGNING BYTES, not the raw `msg.data` the message arrived as. The signature
/// covers a re-serialization of the parsed struct, so one signature verifies
/// against a whole family of wire encodings (injecting `"v":0` into a v0
/// artifact is the demonstrated case: different bytes, different gossipsub
/// message id, same struct, same signature). Keyed on raw bytes, every member
/// of that family gets its own slot and the guard deduplicates nothing.
///
/// FULL SHA-256, not a truncation and not the `DefaultHasher` idiom this file
/// uses for node-identity seeding and `message_id_fn`. Those are keyed on
/// attacker-supplied bytes too, but a collision there costs a routing hiccup.
/// A collision here drops a DISTINCT legitimate event as a replay, which is
/// censorship: strictly worse than the replay the guard is refusing. Derived by
/// calling `twigpine_core::cid::sha256_bytes` rather than by an open-coded sha2
/// sequence, so there is one digest implementation to audit.
///
/// Not the event's identity fields either. There is no `id` on
/// `RefUpdateEvent` and the row UUID is minted per ingest, so any id-derived
/// key is fresh on every replay by construction; and `(repo, ref_name,
/// new_sha)` would silently censor a legitimate revert republishing an earlier
/// sha for the same ref.
pub(crate) fn replay_key(event: &RefUpdateEvent) -> serde_json::Result<[u8; 32]> {
    Ok(twigpine_core::cid::sha256_bytes(&signing_bytes(event)?))
}

pub(crate) fn ref_update_id(key: &[u8; 32]) -> String {
    let mut id = [0u8; 16];
    id.copy_from_slice(&key[..16]);
    uuid::Uuid::from_bytes(id).to_string()
}
