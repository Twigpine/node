//! HTTP surface for publishing and fetching keygraft identity logs.
//!
//! These routes are unauthenticated because the log is self-certifying: the
//! cryptography inside the log, not the transport identity, decides whether a
//! binding, rotation, or revocation may be accepted. Fork state is still node
//! state, so acceptance and first-seen persistence happen in one database
//! transaction per DID.

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use keygraft::verify::MAX_LOG_RECORDS;
use serde_json::json;

use crate::db::KeygraftSnapshotRead;
use crate::keygraft_log::{accept_log, KeygraftAcceptError};
use crate::state::AppState;

/// Outer POST body cap, counted before JSON parsing. The array wrapper adds
/// quoting overhead, so this is deliberately larger than the keygraft log's own
/// per-envelope caps rather than an exact theoretical maximum.
pub const MAX_KEYGRAFT_INPUT_BYTES: usize = 10 * 1024 * 1024;

pub async fn post_keygraft_log(State(state): State<AppState>, body: Bytes) -> Response {
    if body.len() > MAX_KEYGRAFT_INPUT_BYTES {
        return keygraft_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "KG_BAD_ENCODING",
            "keygraft input exceeds the 10 MiB limit",
        );
    }
    let envelopes: Vec<String> = match serde_json::from_slice(&body) {
        Ok(envelopes) => envelopes,
        Err(_) => {
            return keygraft_error(
                StatusCode::BAD_REQUEST,
                "KG_BAD_ENCODING",
                "body must be a JSON array of canonical envelope strings",
            )
        }
    };
    if envelopes.is_empty() || envelopes.len() > MAX_LOG_RECORDS {
        return keygraft_error(
            StatusCode::BAD_REQUEST,
            "KG_BAD_ENCODING",
            "log is empty or exceeds 1024 records",
        );
    }

    let accepted = match accept_log(&state.db, &envelopes, state.keygraft_witness.as_deref()).await
    {
        Ok(accepted) => accepted,
        Err(KeygraftAcceptError::BadLog(err)) => return verification_error(err),
        Err(KeygraftAcceptError::ShortLog) => {
            return keygraft_error(
                StatusCode::BAD_REQUEST,
                "KG_STALE",
                "submitted log is shorter than the stored log",
            )
        }
        Err(KeygraftAcceptError::Fork(message)) => {
            return keygraft_error(StatusCode::CONFLICT, "KG_FORK", &message)
        }
        Err(KeygraftAcceptError::Internal(action, err)) => return internal_error(action, err),
    };

    // Gossip only after the transaction committed, and only when this POST
    // taught the node new records. A duplicate publication is valid but carries
    // no replication value, while broadcasting before commit would advertise
    // state this node does not actually anchor.
    #[cfg(feature = "p2p")]
    if accepted.new_records > 0 {
        if let Some(p2p) = &state.p2p {
            p2p.publish_keygraft_log(crate::p2p::KeygraftLogRecord {
                did: accepted.did.clone(),
                envelopes: envelopes.clone(),
            })
            .await;
        }
    }

    // `receipts` is present only when this node witnesses: an unconfigured
    // deployment's response is byte-for-byte what it was before witnessing
    // existed, and an empty vec never serializes as a meaningless empty key.
    let mut body = json!({
        "did": accepted.did,
        "current_keys": accepted.output.current_keys().iter().map(|key| key.multibase()).collect::<Vec<_>>(),
        "revoked": accepted.output.revoked(),
        "anchored": accepted.output.anchored(),
    });
    if !accepted.receipts.is_empty() {
        body["receipts"] = json!(accepted.receipts);
    }

    (StatusCode::OK, Json(body)).into_response()
}

/// `GET /api/v1/identity/keygraft/witness`: the witness public key a verifier
/// pins in `trusted_witnesses` to accept this node's receipts. 404 when the
/// operator never configured a witness key, because there is nothing to pin.
pub async fn get_keygraft_witness_key(State(state): State<AppState>) -> Response {
    match &state.keygraft_witness {
        Some(witness) => (
            StatusCode::OK,
            Json(json!({ "witness": witness.public_key() })),
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "witness_disabled",
                "message": "this node does not have a keygraft witness key configured",
            })),
        )
            .into_response(),
    }
}

/// Optional filters for the receipts endpoint. `seq` is a comma-separated
/// list of record sequences; when omitted every stored receipt is served, so
/// existing witness software keeps the unfiltered contract.
#[derive(serde::Deserialize)]
pub struct KeygraftReceiptsQuery {
    seq: Option<String>,
}

/// Parse the optional `seq` filter. A blank value is rejected rather than
/// treated as "all": a verifier that meant to narrow the response and sent an
/// empty list should learn it did not, not silently download everything.
fn parse_receipt_seqs(raw: Option<&str>) -> Result<Option<Vec<i64>>, &'static str> {
    let Some(raw) = raw else { return Ok(None) };
    // Bound admission before allocating: the log is capped at MAX_LOG_RECORDS,
    // so a verifier can never need more sequences than that, and an unbounded
    // list would be quadratic to dedupe and oversized to bind as a bigint[].
    if raw.split(',').count() > MAX_LOG_RECORDS {
        return Err("seq exceeds 1024 entries");
    }
    let mut seqs = Vec::new();
    for part in raw.split(',') {
        let seq: i64 = part
            .trim()
            .parse()
            .map_err(|_| "seq must be a comma-separated list of non-negative integers")?;
        if seq < 0 {
            return Err("seq must be a comma-separated list of non-negative integers");
        }
        if !seqs.contains(&seq) {
            seqs.push(seq);
        }
    }
    Ok(Some(seqs))
}

/// `GET /api/v1/identity/{did}/keygraft/receipts`: every witness receipt this
/// node holds for the DID, as canonical envelope strings consumable directly
/// by `keygraft verify --receipts`. An optional `seq` query parameter (a
/// comma-separated list) narrows the answer to those record sequences, which
/// lets a verifier fetch only the binding and latest receipts it can check
/// instead of an unbounded list. Forked DIDs fail closed exactly like the
/// log endpoint: serving receipts for a forked identity would lend the
/// witness's signature to one side of a split.
pub async fn get_keygraft_receipts(
    State(state): State<AppState>,
    Path(did): Path<String>,
    Query(query): Query<KeygraftReceiptsQuery>,
) -> Response {
    let seqs = match parse_receipt_seqs(query.seq.as_deref()) {
        Ok(seqs) => seqs,
        Err(message) => return keygraft_error(StatusCode::BAD_REQUEST, "KG_BAD_ENCODING", message),
    };
    match state
        .db
        .keygraft_witness_receipts(&did, seqs.as_deref())
        .await
    {
        Ok(KeygraftSnapshotRead::Forked) => keygraft_error(
            StatusCode::CONFLICT,
            "KG_FORK",
            "keygraft identity is forked",
        ),
        // A filtered miss is an empty answer, not "this DID has no receipts":
        // the caller asked for specific sequences and none matched.
        Ok(KeygraftSnapshotRead::Ok(receipts)) if receipts.is_empty() && seqs.is_none() => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": "no keygraft witness receipts exist for this DID",
            })),
        )
            .into_response(),
        Ok(KeygraftSnapshotRead::Ok(receipts)) => (StatusCode::OK, Json(receipts)).into_response(),
        Err(err) => internal_error("loading keygraft witness receipts", err),
    }
}

pub async fn get_keygraft_log(State(state): State<AppState>, Path(did): Path<String>) -> Response {
    // A forked DID has no trustworthy log: the node refuses it for auth and
    // for writes, so serving stored envelopes here would hand a client one
    // side of the fork with no signal. Match the write path's 409.
    match state.db.keygraft_log_rows_if_unforked(&did).await {
        Ok(KeygraftSnapshotRead::Forked) => keygraft_error(
            StatusCode::CONFLICT,
            "KG_FORK",
            "keygraft identity is forked",
        ),
        Ok(KeygraftSnapshotRead::Ok(rows)) if rows.is_empty() => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": "no keygraft log exists for this DID",
            })),
        )
            .into_response(),
        Ok(KeygraftSnapshotRead::Ok(rows)) => (
            StatusCode::OK,
            Json(
                rows.into_iter()
                    .map(|row| row.envelope_json)
                    .collect::<Vec<_>>(),
            ),
        )
            .into_response(),
        Err(err) => internal_error("loading keygraft log", err),
    }
}

fn verification_error(err: keygraft::Error) -> Response {
    keygraft_error(StatusCode::BAD_REQUEST, err.code().as_str(), err.message())
}

fn keygraft_error(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({
            "error_code": code,
            "message": message,
        })),
    )
        .into_response()
}

fn internal_error(action: &str, err: anyhow::Error) -> Response {
    tracing::warn!(action, error = %err, "keygraft identity endpoint failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({
            "error": "internal_error",
            "message": crate::error::INTERNAL_ERROR_MESSAGE,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use keygraft::crypto::aws_lc::AwsLcBackend;
    use keygraft::crypto::{signing_bytes, CryptoBackend, SignatureType};
    use keygraft::keys::{PublicKey, RootDid};
    use keygraft::record::{build_envelope, build_record_body_with_version, Envelope, SigEntry};
    use keygraft::registry::Algorithm;
    use tower::ServiceExt;

    #[cfg(feature = "p2p")]
    use super::*;

    pub(super) struct KeyMaterial {
        pub(super) public: PublicKey,
        pub(super) secret: Vec<u8>,
    }

    pub(super) struct IdentityFixture {
        pub(super) did: String,
        pub(super) binding: String,
        pub(super) rotation: String,
        pub(super) revocation: String,
        pub(super) rival_binding: String,
        pub(super) ed_secret: Vec<u8>,
        pub(super) pq_secret: Vec<u8>,
        pub(super) next_pq_secret: Vec<u8>,
    }

    pub(super) fn keypair(backend: &AwsLcBackend, algorithm: Algorithm) -> KeyMaterial {
        let generated = backend.generate_keypair(algorithm).unwrap();
        KeyMaterial {
            public: PublicKey::from_bytes(algorithm, generated.public_key).unwrap(),
            secret: generated.secret_key,
        }
    }

    fn key_commitment(keys: &[&KeyMaterial]) -> String {
        let names = keys
            .iter()
            .map(|key| key.public.multibase().to_owned())
            .collect::<Vec<_>>();
        keygraft::record::commitment_for_keys(&names)
            .encoded()
            .to_owned()
    }

    fn sign_record(
        record_type: SignatureType,
        did: &str,
        seq: u64,
        prev: Option<&str>,
        created: u64,
        keys: &[&KeyMaterial],
        next_keys: Option<&[&KeyMaterial]>,
    ) -> String {
        sign_record_with_version(
            record_type,
            did,
            seq,
            prev,
            created,
            keys,
            next_keys,
            None,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_record_with_version(
        record_type: SignatureType,
        did: &str,
        seq: u64,
        prev: Option<&str>,
        created: u64,
        keys: &[&KeyMaterial],
        next_keys: Option<&[&KeyMaterial]>,
        recovery_keys: Option<&[&KeyMaterial]>,
        version: u64,
    ) -> String {
        let backend = AwsLcBackend;
        let key_names = keys
            .iter()
            .map(|key| key.public.multibase().to_owned())
            .collect::<Vec<_>>();
        let next = next_keys.map(key_commitment);
        let recovery = recovery_keys.map(key_commitment);
        let body = build_record_body_with_version(
            record_type,
            did,
            seq,
            prev,
            created,
            &key_names,
            next.as_deref(),
            recovery.as_deref(),
            version,
        );
        let message = signing_bytes(record_type, &body);
        let sigs = keys
            .iter()
            .map(|key| {
                let sig = backend
                    .sign(key.public.algorithm(), &key.secret, &message)
                    .unwrap();
                SigEntry {
                    key: key.public.multibase().to_owned(),
                    sig: URL_SAFE_NO_PAD.encode(sig),
                }
            })
            .collect::<Vec<_>>();
        let bytes = build_envelope(&body, &sigs).unwrap();
        String::from_utf8(bytes).unwrap()
    }

    pub(super) fn fixture() -> IdentityFixture {
        let backend = AwsLcBackend;
        let ed = keypair(&backend, Algorithm::Ed25519);
        let pq = keypair(&backend, Algorithm::MlDsa65);
        let next_ed = keypair(&backend, Algorithm::Ed25519);
        let next_pq = keypair(&backend, Algorithm::MlDsa65);
        let third_ed = keypair(&backend, Algorithm::Ed25519);
        let third_pq = keypair(&backend, Algorithm::MlDsa65);
        let rival_pq = keypair(&backend, Algorithm::MlDsa65);
        let root = RootDid::from_key(&ed.public).unwrap();
        let did = root.as_str().to_owned();

        let binding = sign_record(
            SignatureType::Binding,
            &did,
            0,
            None,
            1_700_000_000,
            &[&ed, &pq],
            Some(&[&next_ed, &next_pq]),
        );
        let binding_id = Envelope::parse(binding.as_bytes())
            .unwrap()
            .record_id()
            .as_str()
            .to_owned();
        let rotation = sign_record(
            SignatureType::Rotation,
            &did,
            1,
            Some(&binding_id),
            1_700_000_100,
            &[&next_ed, &next_pq],
            Some(&[&third_ed, &third_pq]),
        );
        let revocation = sign_record(
            SignatureType::Revocation,
            &did,
            1,
            Some(&binding_id),
            1_700_000_200,
            &[&ed, &pq],
            None,
        );
        let rival_binding = sign_record(
            SignatureType::Binding,
            &did,
            0,
            None,
            1_700_000_001,
            &[&ed, &rival_pq],
            Some(&[&third_ed, &third_pq]),
        );

        IdentityFixture {
            did,
            binding,
            rotation,
            revocation,
            rival_binding,
            ed_secret: ed.secret,
            pq_secret: pq.secret,
            next_pq_secret: next_pq.secret,
        }
    }

    pub(super) struct RecoveryFixture {
        pub(super) did: String,
        pub(super) binding: String,
        pub(super) recovery: String,
        pub(super) pq_secret: Vec<u8>,
        pub(super) recovery_pq_secret: Vec<u8>,
    }

    pub(super) fn recovery_fixture() -> RecoveryFixture {
        let backend = AwsLcBackend;
        let ed = keypair(&backend, Algorithm::Ed25519);
        let pq = keypair(&backend, Algorithm::MlDsa65);
        let next_ed = keypair(&backend, Algorithm::Ed25519);
        let next_pq = keypair(&backend, Algorithm::MlDsa65);
        let recovery_ed = keypair(&backend, Algorithm::Ed25519);
        let recovery_pq = keypair(&backend, Algorithm::MlDsa65);
        let replacement_ed = keypair(&backend, Algorithm::Ed25519);
        let replacement_pq = keypair(&backend, Algorithm::MlDsa65);
        let root = RootDid::from_key(&ed.public).unwrap();
        let did = root.as_str().to_owned();

        let binding = sign_record_with_version(
            SignatureType::Binding,
            &did,
            0,
            None,
            1_700_000_000,
            &[&ed, &pq],
            Some(&[&next_ed, &next_pq]),
            Some(&[&recovery_ed, &recovery_pq]),
            1,
        );
        let binding_id = Envelope::parse(binding.as_bytes())
            .unwrap()
            .record_id()
            .as_str()
            .to_owned();
        let recovery = sign_record_with_version(
            SignatureType::Recovery,
            &did,
            1,
            Some(&binding_id),
            1_700_000_100,
            &[&recovery_ed, &recovery_pq],
            Some(&[&replacement_ed, &replacement_pq]),
            None,
            1,
        );

        RecoveryFixture {
            did,
            binding,
            recovery,
            pq_secret: pq.secret,
            recovery_pq_secret: recovery_pq.secret,
        }
    }

    pub(super) fn post_log(log: Vec<&str>) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/api/v1/identity/keygraft")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_string(&log).unwrap()))
            .unwrap()
    }

    fn get_log(did: &str) -> Request<Body> {
        Request::builder()
            .method("GET")
            .uri(format!("/api/v1/identity/{did}/keygraft"))
            .body(Body::empty())
            .unwrap()
    }

    #[sqlx::test]
    async fn binding_get_and_rotation_append(pool: sqlx::PgPool) {
        let fixture = fixture();
        let app = crate::test_support::app(pool).await;

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding, &fixture.rotation]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app.oneshot(get_log(&fixture.did)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let stored: Vec<String> = serde_json::from_slice(&body).unwrap();
        assert_eq!(stored, vec![fixture.binding, fixture.rotation]);
    }

    #[sqlx::test]
    async fn accepts_signed_v0_log_from_before_recovery_support(pool: sqlx::PgPool) {
        // Signed by the binding and rotation fixture at bdaa54f5 (keygraft 0.1.0).
        let frozen = include_str!("../../tests/fixtures/keygraft-v0-log.json");
        let records: Vec<String> = serde_json::from_str(frozen).unwrap();
        let did = Envelope::parse(records[0].as_bytes()).unwrap().body.did;
        let app = crate::test_support::app(pool).await;

        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/identity/keygraft")
            .header("content-type", "application/json")
            .body(Body::from(frozen))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app.oneshot(get_log(&did)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let stored: Vec<String> = serde_json::from_slice(&body).unwrap();
        assert_eq!(stored, records);
    }

    #[sqlx::test]
    async fn forked_identity_get_returns_conflict(pool: sqlx::PgPool) {
        let fixture = fixture();
        let app = crate::test_support::app(pool).await;
        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.rival_binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);

        let response = app.oneshot(get_log(&fixture.did)).await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error_code"], "KG_FORK");
    }

    #[sqlx::test]
    async fn rival_binding_marks_fork_and_later_posts_fail_closed(pool: sqlx::PgPool) {
        let fixture = fixture();
        let app = crate::test_support::app(pool).await;
        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.rival_binding]))
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error_code"], "KG_FORK");

        let response = app.oneshot(post_log(vec![&fixture.binding])).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "{}",
            String::from_utf8_lossy(&body)
        );
    }

    #[sqlx::test]
    async fn short_rival_binding_marks_fork_instead_of_only_failing_length(pool: sqlx::PgPool) {
        let fixture = fixture();
        let app = crate::test_support::app(pool).await;
        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding, &fixture.rotation]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .oneshot(post_log(vec![&fixture.rival_binding]))
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error_code"], "KG_FORK");
    }

    #[sqlx::test]
    async fn log_missing_stored_records_is_rejected_as_stale(pool: sqlx::PgPool) {
        let fixture = fixture();
        let app = crate::test_support::app(pool).await;
        let full = vec![fixture.binding.as_str(), fixture.rotation.as_str()];
        let response = app.clone().oneshot(post_log(full.clone())).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error_code"], "KG_STALE");
        assert_eq!(
            error["message"],
            "submitted log is shorter than the stored log"
        );

        // Neither the stored log nor the fork state changed.
        let response = app.clone().oneshot(get_log(&fixture.did)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let stored: Vec<String> = serde_json::from_slice(&body).unwrap();
        assert_eq!(stored, full);
        let response = app.oneshot(post_log(full)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[cfg(feature = "p2p")]
    #[sqlx::test]
    async fn accepted_post_enqueues_verified_log_for_gossip(pool: sqlx::PgPool) {
        let fixture = recovery_fixture();
        let mut state = crate::test_support::test_state(pool).await;
        let (p2p, mut commands) = crate::p2p::P2pHandle::test_channel();
        let p2p = std::sync::Arc::new(p2p);
        // Keep one Arc outside the router: `oneshot` consumes the router and
        // drops its state before the no-second-publication assertion reads the
        // command channel.
        state.p2p = Some(p2p.clone());
        let app = axum::Router::new()
            .route(
                "/api/v1/identity/keygraft",
                axum::routing::post(post_keygraft_log),
            )
            .with_state(state);

        let envelopes = vec![fixture.binding.clone(), fixture.recovery.clone()];
        let response = app
            .clone()
            .oneshot(post_log(envelopes.iter().map(String::as_str).collect()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let command = tokio::time::timeout(std::time::Duration::from_secs(1), commands.recv())
            .await
            .expect("accepted new keygraft records must be enqueued for gossip")
            .expect("p2p command channel must stay open");
        match command {
            crate::p2p::P2pCommand::PublishKeygraftLog(record) => {
                assert_eq!(record.did, fixture.did);
                assert_eq!(record.envelopes, envelopes);
            }
            other => panic!("unexpected p2p command: {other:?}"),
        }

        let response = app
            .oneshot(post_log(vec![&fixture.binding, &fixture.recovery]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        if let Ok(duplicate) =
            tokio::time::timeout(std::time::Duration::from_millis(100), commands.recv()).await
        {
            panic!("a duplicate post must not enqueue another gossip publication: {duplicate:?}");
        }
    }

    #[sqlx::test]
    async fn oversized_post_is_rejected_without_persisting_state(pool: sqlx::PgPool) {
        let fixture = fixture();
        let app = crate::test_support::app(pool).await;
        let oversized = vec![b'x'; super::MAX_KEYGRAFT_INPUT_BYTES + 1];
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/identity/keygraft")
                    .header("content-type", "application/json")
                    .body(Body::from(oversized))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let response = app.oneshot(get_log(&fixture.did)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test]
    async fn corrupted_log_is_rejected_without_persisting_state(pool: sqlx::PgPool) {
        let fixture = fixture();
        let app = crate::test_support::app(pool).await;
        let mut corrupted = fixture.binding.into_bytes();
        let index = corrupted.len() - 10;
        corrupted[index] = if corrupted[index] == b'A' { b'B' } else { b'A' };
        let corrupted = String::from_utf8(corrupted).unwrap();

        let response = app
            .clone()
            .oneshot(post_log(vec![&corrupted]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error_code"], "KG_BAD_SIG");

        let response = app.oneshot(get_log(&fixture.did)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// A native ML-DSA `did:key:u...` (did-key-spec #78) carries its key
    /// inline and is never a keygraft root: [KG-1] restricts roots to
    /// classical `did:key:z...`. Publishing a log rooted at one must fail
    /// closed rather than anchor state for an identifier the log format does
    /// not cover.
    #[sqlx::test]
    async fn native_pq_rooted_log_is_rejected_without_persisting_state(pool: sqlx::PgPool) {
        let backend = AwsLcBackend;
        let pq = keypair(&backend, Algorithm::MlDsa65);
        let next_pq = keypair(&backend, Algorithm::MlDsa65);
        let u_did = format!("did:key:{}", pq.public.multibase());
        assert!(u_did.starts_with("did:key:ukS"));
        let binding = sign_record_with_version(
            SignatureType::Binding,
            &u_did,
            0,
            None,
            1_700_000_000,
            &[&pq],
            Some(&[&next_pq]),
            None,
            1,
        );

        let app = crate::test_support::app(pool).await;
        let response = app.clone().oneshot(post_log(vec![&binding])).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error_code"], "KG_BAD_DID");

        let response = app.oneshot(get_log(&u_did)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// A recovery record only rotates control when its key set matches the
    /// recovery commitment the previous record published. Two forgeries must
    /// both fail with KG_BAD_COMMITMENT and persist nothing: keys the attacker
    /// minted for the attempt, and the identity's own operational keys, which
    /// are legitimate but are not the offline recovery keys.
    #[sqlx::test]
    async fn forged_and_self_signed_recovery_are_rejected_without_persisting_state(
        pool: sqlx::PgPool,
    ) {
        let backend = AwsLcBackend;
        let ed = keypair(&backend, Algorithm::Ed25519);
        let pq = keypair(&backend, Algorithm::MlDsa65);
        let next_ed = keypair(&backend, Algorithm::Ed25519);
        let next_pq = keypair(&backend, Algorithm::MlDsa65);
        let recovery_ed = keypair(&backend, Algorithm::Ed25519);
        let recovery_pq = keypair(&backend, Algorithm::MlDsa65);
        let attacker_ed = keypair(&backend, Algorithm::Ed25519);
        let attacker_pq = keypair(&backend, Algorithm::MlDsa65);
        let replacement_ed = keypair(&backend, Algorithm::Ed25519);
        let replacement_pq = keypair(&backend, Algorithm::MlDsa65);
        let root = RootDid::from_key(&ed.public).unwrap();
        let did = root.as_str().to_owned();

        let binding = sign_record_with_version(
            SignatureType::Binding,
            &did,
            0,
            None,
            1_700_000_000,
            &[&ed, &pq],
            Some(&[&next_ed, &next_pq]),
            Some(&[&recovery_ed, &recovery_pq]),
            1,
        );
        let binding_id = Envelope::parse(binding.as_bytes())
            .unwrap()
            .record_id()
            .as_str()
            .to_owned();
        let forged = sign_record_with_version(
            SignatureType::Recovery,
            &did,
            1,
            Some(&binding_id),
            1_700_000_100,
            &[&attacker_ed, &attacker_pq],
            Some(&[&replacement_ed, &replacement_pq]),
            None,
            1,
        );
        let self_signed = sign_record_with_version(
            SignatureType::Recovery,
            &did,
            1,
            Some(&binding_id),
            1_700_000_100,
            &[&ed, &pq],
            Some(&[&replacement_ed, &replacement_pq]),
            None,
            1,
        );

        let app = crate::test_support::app(pool).await;
        for (label, record) in [("forged", forged), ("self-signed", self_signed)] {
            let response = app
                .clone()
                .oneshot(post_log(vec![&binding, &record]))
                .await
                .unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), 4096).await.unwrap();
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{label}: {}",
                String::from_utf8_lossy(&body)
            );
            let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(error["error_code"], "KG_BAD_COMMITMENT", "{label}");
        }

        let response = app.oneshot(get_log(&did)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    // ── Witness receipt surface ─────────────────────────────────────────────

    fn witness_key_for_test() -> std::sync::Arc<crate::keygraft_witness::KeygraftWitness> {
        std::sync::Arc::new(crate::keygraft_witness::KeygraftWitness::generate_for_test())
    }

    async fn witness_app(
        pool: sqlx::PgPool,
    ) -> (
        axum::Router,
        std::sync::Arc<crate::keygraft_witness::KeygraftWitness>,
    ) {
        let witness = witness_key_for_test();
        let mut state = crate::test_support::test_state(pool).await;
        state.keygraft_witness = Some(witness.clone());
        (crate::server::build_router(state), witness)
    }

    fn get_witness_key_request() -> Request<Body> {
        Request::builder()
            .method("GET")
            .uri("/api/v1/identity/keygraft/witness")
            .body(Body::empty())
            .unwrap()
    }

    fn get_receipts(did: &str) -> Request<Body> {
        Request::builder()
            .method("GET")
            .uri(format!("/api/v1/identity/{did}/keygraft/receipts"))
            .body(Body::empty())
            .unwrap()
    }

    fn get_receipts_filtered(did: &str, seq: &str) -> Request<Body> {
        Request::builder()
            .method("GET")
            .uri(format!(
                "/api/v1/identity/{did}/keygraft/receipts?seq={seq}"
            ))
            .body(Body::empty())
            .unwrap()
    }

    async fn receipt_count(pool: &sqlx::PgPool, did: &str) -> i64 {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM keygraft_witness_receipts WHERE did = $1",
        )
        .bind(did)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    fn verify_with_receipts(
        log: &[String],
        receipts: &[String],
        witness_public: &str,
        cutoff: u64,
        now: u64,
    ) -> keygraft::verify::VerifyOutput {
        let log_refs: Vec<&[u8]> = log.iter().map(|e| e.as_bytes()).collect();
        let receipt_refs: Vec<&[u8]> = receipts.iter().map(|r| r.as_bytes()).collect();
        keygraft::verify::verify_log(
            &log_refs,
            &receipt_refs,
            None,
            now,
            &keygraft::verify::VerifierConfig {
                classical_cutoff: Some(cutoff),
                trusted_witnesses: vec![witness_public.to_owned()],
                anchor_threshold: 1,
                max_record_version: 1,
            },
            &AwsLcBackend,
        )
        .expect("log with valid receipts verifies")
    }

    fn now_unix() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[sqlx::test]
    async fn unconfigured_node_omits_the_witness_surface(pool: sqlx::PgPool) {
        let fixture = fixture();
        let app = crate::test_support::app(pool).await;

        let response = app
            .clone()
            .oneshot(get_witness_key_request())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let error = crate::test_support::body_json(response).await;
        assert_eq!(error["error"], "witness_disabled");

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = crate::test_support::body_json(response).await;
        assert!(
            body.get("receipts").is_none(),
            "an unwitnessed node never emits a receipts key: {body}"
        );

        let response = app.oneshot(get_receipts(&fixture.did)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test]
    async fn witnessed_log_anchors_end_to_end(pool: sqlx::PgPool) {
        let fixture = fixture();
        let (app, witness) = witness_app(pool).await;

        let response = app
            .clone()
            .oneshot(get_witness_key_request())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = crate::test_support::body_json(response).await;
        assert_eq!(body["witness"], witness.public_key());

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = crate::test_support::body_json(response).await;
        let receipts = body["receipts"].as_array().expect("receipts present");
        assert_eq!(receipts.len(), 1, "a bare binding anchors seq 0 only");
        let first_receipt = receipts[0].as_str().unwrap().to_owned();
        let parsed = keygraft::record::WitnessReceipt::parse(first_receipt.as_bytes()).unwrap();
        assert_eq!(parsed.did, fixture.did);
        assert_eq!(parsed.seq, 0);
        assert_eq!(parsed.witness, witness.public_key());

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding, &fixture.rotation]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = crate::test_support::body_json(response).await;
        let receipts = body["receipts"].as_array().unwrap();
        assert_eq!(
            receipts.len(),
            2,
            "rotation anchors the binding AND the latest record"
        );

        // The seq filter returns only the requested record's receipts and
        // keeps the unfiltered default intact for other consumers.
        let filtered: Vec<String> = {
            let response = app
                .clone()
                .oneshot(get_receipts_filtered(&fixture.did, "1"))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), 10 * 1024 * 1024)
                .await
                .unwrap();
            serde_json::from_slice(&body).unwrap()
        };
        assert_eq!(filtered.len(), 1);
        assert_eq!(
            keygraft::record::WitnessReceipt::parse(filtered[0].as_bytes())
                .unwrap()
                .seq,
            1
        );
        let response = app
            .clone()
            .oneshot(get_receipts_filtered(&fixture.did, "7"))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "a filtered miss is an empty answer, not the unfiltered 404"
        );
        let response = app
            .clone()
            .oneshot(get_receipts_filtered(&fixture.did, "not-a-seq"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // An overlong seq list is refused at admission, before the handler
        // allocates the vector or binds it as a bigint[].
        let overlong = (0..=keygraft::verify::MAX_LOG_RECORDS as i64)
            .map(|seq| seq.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let response = app
            .clone()
            .oneshot(get_receipts_filtered(&fixture.did, &overlong))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error = crate::test_support::body_json(response).await;
        assert_eq!(error["error_code"], "KG_BAD_ENCODING");

        let response = app
            .clone()
            .oneshot(get_receipts(&fixture.did))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let served: Vec<String> = {
            let body = to_bytes(response.into_body(), 10 * 1024 * 1024)
                .await
                .unwrap();
            serde_json::from_slice(&body).unwrap()
        };
        assert_eq!(served.len(), 2);

        let log = vec![fixture.binding.clone(), fixture.rotation.clone()];
        let output = verify_with_receipts(
            &log,
            &served,
            witness.public_key(),
            now_unix() + 100,
            now_unix(),
        );
        assert!(
            output.anchored(),
            "the served receipts anchor the log under anchor_threshold 1"
        );
    }

    #[sqlx::test]
    async fn resubmission_returns_identical_receipt_bytes(pool: sqlx::PgPool) {
        let fixture = fixture();
        let (app, _witness) = witness_app(pool).await;

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        let first = crate::test_support::body_json(response).await["receipts"][0]
            .as_str()
            .unwrap()
            .to_owned();

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        let second = crate::test_support::body_json(response).await["receipts"][0]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(first, second, "resubmission returns the immutable receipt");

        let response = app.oneshot(get_receipts(&fixture.did)).await.unwrap();
        let served: Vec<String> = {
            let body = to_bytes(response.into_body(), 10 * 1024 * 1024)
                .await
                .unwrap();
            serde_json::from_slice(&body).unwrap()
        };
        assert_eq!(served.len(), 1, "no duplicate receipts accumulate");
    }

    #[sqlx::test]
    async fn reposting_a_preexisting_log_mints_receipts_without_duplicating_rows(
        pool: sqlx::PgPool,
    ) {
        let fixture = fixture();
        let log = vec![fixture.binding.clone(), fixture.rotation.clone()];

        let unwitnessed = crate::test_support::app(pool.clone()).await;
        let response = unwitnessed
            .oneshot(post_log(log.iter().map(String::as_str).collect()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(receipt_count(&pool, &fixture.did).await, 0);

        let (app, witness) = witness_app(pool.clone()).await;
        let response = app
            .clone()
            .oneshot(post_log(log.iter().map(String::as_str).collect()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = crate::test_support::body_json(response).await;
        let receipts = body["receipts"].as_array().expect("receipts minted");
        assert_eq!(receipts.len(), 2, "seq 0 and the latest record anchor");

        let response = app.clone().oneshot(get_log(&fixture.did)).await.unwrap();
        let stored: Vec<String> = {
            let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            serde_json::from_slice(&body).unwrap()
        };
        assert_eq!(stored, log, "no duplicate log rows were written");
        assert_eq!(receipt_count(&pool, &fixture.did).await, 2);

        let output = verify_with_receipts(
            &log,
            &receipts
                .iter()
                .map(|r| r.as_str().unwrap().to_owned())
                .collect::<Vec<_>>(),
            witness.public_key(),
            now_unix() + 100,
            now_unix(),
        );
        assert!(output.anchored());
    }

    #[sqlx::test]
    async fn forked_identity_gets_no_rival_receipts_and_receipts_endpoint_conflicts(
        pool: sqlx::PgPool,
    ) {
        let fixture = fixture();
        let (app, _witness) = witness_app(pool.clone()).await;

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(receipt_count(&pool, &fixture.did).await, 1);

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.rival_binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            receipt_count(&pool, &fixture.did).await,
            1,
            "the rival record never earns a receipt"
        );

        let response = app.oneshot(get_receipts(&fixture.did)).await.unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let error = crate::test_support::body_json(response).await;
        assert_eq!(error["error_code"], "KG_FORK");
    }

    #[sqlx::test]
    async fn invalid_log_mints_no_receipts(pool: sqlx::PgPool) {
        let fixture = fixture();
        let (app, _witness) = witness_app(pool.clone()).await;

        let marker = "\"sig\":\"";
        let at = fixture.binding.find(marker).expect("sig entry present") + marker.len();
        let mut corrupted = fixture.binding.clone();
        let byte = corrupted.as_bytes()[at];
        let replacement: u8 = if byte == b'A' { b'B' } else { b'A' };
        corrupted.replace_range(at..at + 1, &(replacement as char).to_string());
        assert_ne!(corrupted, fixture.binding);
        assert!(
            serde_json::from_str::<serde_json::Value>(&corrupted).is_ok(),
            "the corruption must hit a signature byte, not the JSON structure, or the \
             test passes on the parse-error path instead of verification failure"
        );

        let response = app.oneshot(post_log(vec![&corrupted])).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            receipt_count(&pool, &fixture.did).await,
            0,
            "a rejected log leaves no witness rows"
        );
    }

    #[sqlx::test]
    async fn pre_cutoff_receipt_anchors_post_cutoff_verification(pool: sqlx::PgPool) {
        let fixture = fixture();
        let (app, witness) = witness_app(pool).await;

        let minted_at = now_unix();
        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        let receipts: Vec<String> = crate::test_support::body_json(response).await["receipts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(receipts.len(), 1);

        let log = vec![fixture.binding.clone()];
        let output = verify_with_receipts(
            &log,
            &receipts,
            witness.public_key(),
            minted_at + 60,
            minted_at + 120,
        );
        assert!(
            output.anchored(),
            "a pre-cutoff receipt anchors even when verified after the cutoff"
        );
    }

    #[sqlx::test]
    async fn witness_route_is_not_captured_by_the_did_parameter_route(pool: sqlx::PgPool) {
        let (app, witness) = witness_app(pool).await;

        let response = app.oneshot(get_witness_key_request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = crate::test_support::body_json(response).await;
        assert_eq!(body["witness"], witness.public_key());
    }

    async fn wait_for_blocked_table_read(pool: &sqlx::PgPool, table: &str) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                    SELECT 1 FROM pg_locks
                    WHERE relation = $1::regclass
                      AND mode = 'AccessShareLock'
                      AND NOT granted
                )",
            )
            .bind(table)
            .fetch_one(pool)
            .await
            .unwrap();
            if blocked {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for blocked AccessShareLock on {table}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[sqlx::test]
    async fn receipts_get_fails_closed_when_fork_commits_before_receipt_read(pool: sqlx::PgPool) {
        let fixture = fixture();
        let (app, _witness) = witness_app(pool.clone()).await;

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // Hold an ACCESS EXCLUSIVE lock on keygraft_witness_receipts so the
        // receipts query pauses right after any prior fork check without
        // blocking a rival POST (which only touches keygraft_logs and
        // keygraft_fork_state when recording a fork).
        let mut blocker = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE keygraft_witness_receipts IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *blocker)
            .await
            .unwrap();

        let get_task = tokio::spawn({
            let app = app.clone();
            let did = fixture.did.clone();
            async move { app.oneshot(get_receipts(&did)).await.unwrap() }
        });
        wait_for_blocked_table_read(&pool, "keygraft_witness_receipts").await;

        let fork_response = app
            .clone()
            .oneshot(post_log(vec![&fixture.rival_binding]))
            .await
            .unwrap();
        assert_eq!(fork_response.status(), StatusCode::CONFLICT);
        let fork_body = crate::test_support::body_json(fork_response).await;
        assert_eq!(fork_body["error_code"], "KG_FORK");

        blocker.rollback().await.unwrap();

        let response = get_task.await.unwrap();
        let status = response.status();
        let body = crate::test_support::body_json(response).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "receipts GET must fail closed once the DID is forked: {body}"
        );
        assert_eq!(body["error_code"], "KG_FORK");
    }

    #[sqlx::test]
    async fn log_get_fails_closed_when_fork_commits_before_log_read(pool: sqlx::PgPool) {
        let fixture = fixture();
        let app = crate::test_support::app(pool.clone()).await;

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // Hold an ACCESS EXCLUSIVE lock on keygraft_logs so the log query
        // pauses after any separate fork check, then commit the fork row
        // directly (accept_log reads keygraft_logs and would block on the
        // same table lock).
        let mut blocker = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE keygraft_logs IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *blocker)
            .await
            .unwrap();

        let get_task = tokio::spawn({
            let app = app.clone();
            let did = fixture.did.clone();
            async move { app.oneshot(get_log(&did)).await.unwrap() }
        });
        wait_for_blocked_table_read(&pool, "keygraft_logs").await;

        sqlx::query(
            "INSERT INTO keygraft_fork_state (did, forked_at) VALUES ($1, $2)
             ON CONFLICT (did) DO NOTHING",
        )
        .bind(&fixture.did)
        .bind(now_unix() as i64)
        .execute(&pool)
        .await
        .unwrap();

        blocker.rollback().await.unwrap();

        let response = get_task.await.unwrap();
        let status = response.status();
        let body = crate::test_support::body_json(response).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "log GET must fail closed once the DID is forked: {body}"
        );
        assert_eq!(body["error_code"], "KG_FORK");
    }
}

#[cfg(test)]
mod auth_integration_tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::{Extension, Router};
    use base64::Engine;
    use tower::ServiceExt;
    use twigpine_core::http_sig::{
        sign_request, sign_request_ml_dsa_65, sign_request_ml_dsa_65_for,
    };
    use twigpine_core::identity::Keypair;

    use super::tests::{fixture, keypair, post_log, recovery_fixture};
    use crate::auth::{self, SignatureBodyLimit};

    async fn write_ok() -> impl IntoResponse {
        StatusCode::OK
    }

    async fn report_fingerprint(Extension(identity): Extension<auth::SignatureIdentity>) -> String {
        identity.key_fingerprint
    }

    fn signed_write(did: &str, secret: &[u8]) -> Request<Body> {
        signed_write_path(did, secret, "/write")
    }

    fn signed_write_path(did: &str, secret: &[u8], path: &str) -> Request<Body> {
        let did = did.parse().unwrap();
        let body = b"{}";
        let headers = sign_request_ml_dsa_65(&did, secret, "POST", path, body).unwrap();
        signed_request(&headers, path)
    }

    fn signed_request(
        headers: &twigpine_core::http_sig::SignedHeaders,
        path: &str,
    ) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header("content-digest", &headers.content_digest)
            .header("signature-input", &headers.signature_input)
            .header("signature", &headers.signature)
            .body(Body::from(b"{}".as_slice()))
            .unwrap()
    }

    fn signed_write_ed25519(keypair: &Keypair) -> Request<Body> {
        signed_write_ed25519_path(keypair, "/write")
    }

    fn signed_write_ed25519_path(keypair: &Keypair, path: &str) -> Request<Body> {
        let headers = sign_request(keypair, "POST", path, b"{}");
        signed_request(&headers, path)
    }

    fn auth_test_app(state: crate::state::AppState) -> Router {
        let write = Router::new()
            .route("/write", post(write_ok))
            .route("/fingerprint", post(report_fingerprint))
            .layer(axum::middleware::from_fn_with_state(
                SignatureBodyLimit::standard(),
                auth::require_signature,
            ));
        let persist = Router::new()
            .route("/persist", post(write_ok))
            .layer(axum::middleware::from_fn_with_state(
                SignatureBodyLimit::standard(),
                auth::require_signature,
            ))
            .layer(axum::Extension(auth::PersistsSignedBody));
        Router::new()
            .route(
                "/api/v1/identity/keygraft",
                post(crate::api::keygraft::post_keygraft_log),
            )
            .merge(write)
            .merge(persist)
            .layer(axum::Extension(state.clone()))
            .with_state(state)
    }

    fn auth_test_app_with_authority(state: crate::state::AppState) -> Router {
        auth_test_app(state.clone()).layer(axum::Extension(
            auth::SignatureAuthorities::from_config(&state.config),
        ))
    }

    /// [`crate::test_support::test_state`] with the PQ-auth policy pinned to
    /// its shipped default. Without this an operator's
    /// `TWIGPINE_REQUIRE_PQ_AUTH` silently changes what these tests assert:
    /// legacy Ed25519 success becomes a 403, and the fork/revocation cases stop
    /// reaching log verification.
    async fn default_auth_test_state(pool: sqlx::PgPool) -> crate::state::AppState {
        crate::test_support::test_state_with(pool, |config| {
            config.require_pq_auth = false;
        })
        .await
    }

    fn fixture_ed25519_keypair(fixture: &super::tests::IdentityFixture) -> Keypair {
        let seed: &[u8; 32] = fixture.ed_secret.as_slice().try_into().unwrap();
        Keypair::from_seed(seed).unwrap()
    }

    #[sqlx::test]
    async fn ml_dsa_auth_accepts_current_key_and_rejects_rotated_out_key(pool: sqlx::PgPool) {
        let fixture = fixture();
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state);

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(signed_write(&fixture.did, &fixture.pq_secret))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding, &fixture.rotation]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(signed_write(&fixture.did, &fixture.pq_secret))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = app
            .oneshot(signed_write(&fixture.did, &fixture.next_pq_secret))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[sqlx::test]
    async fn recovery_record_rotates_authentication_to_the_recovery_key(pool: sqlx::PgPool) {
        let fixture = recovery_fixture();
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state.clone());

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .clone()
            .oneshot(signed_write(&fixture.did, &fixture.pq_secret))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding, &fixture.recovery]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let rows = state.db.keygraft_log_rows(&fixture.did).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].envelope_json, fixture.recovery);

        let response = app
            .clone()
            .oneshot(signed_write(&fixture.did, &fixture.pq_secret))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let response = app
            .oneshot(signed_write(&fixture.did, &fixture.recovery_pq_secret))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[sqlx::test]
    async fn pq_identity_fingerprint_stays_on_the_did_key_across_rotation(pool: sqlx::PgPool) {
        let fixture = fixture();
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state);

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(signed_write_path(
                &fixture.did,
                &fixture.pq_secret,
                "/fingerprint",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let before = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding, &fixture.rotation]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .oneshot(signed_write_path(
                &fixture.did,
                &fixture.next_pq_secret,
                "/fingerprint",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let after = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();

        let keypair = fixture_ed25519_keypair(&fixture);
        let expected = hex::encode(keypair.verifying_key().to_bytes());
        assert_eq!(before.as_ref(), expected.as_bytes());
        assert_eq!(after, before);
    }

    #[sqlx::test]
    async fn pq_auth_fails_closed_on_signed_provenance_routes(pool: sqlx::PgPool) {
        let fixture = fixture();
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state);

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(signed_write_path(
                &fixture.did,
                &fixture.pq_secret,
                "/persist",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "pq_provenance_unsupported");

        let keypair = fixture_ed25519_keypair(&fixture);
        let response = app
            .oneshot(signed_write_ed25519_path(&keypair, "/persist"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[sqlx::test]
    async fn production_router_accepts_an_ml_dsa_signed_write(pool: sqlx::PgPool) {
        let fixture = fixture();
        let state = default_auth_test_state(pool).await;
        let app = crate::server::build_router(state.clone());
        let now = chrono::Utc::now();
        let repo = crate::db::RepoRecord {
            id: uuid::Uuid::new_v4().to_string(),
            name: "pq-visibility-repo".to_string(),
            owner_did: fixture.did.clone(),
            description: None,
            is_public: true,
            default_branch: "main".to_string(),
            created_at: now,
            updated_at: now,
            disk_path: "/tmp/pq-visibility-repo".to_string(),
            forked_from: None,
            machine_id: None,
        };
        state.db.create_repo(&repo).await.unwrap();

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let path = format!(
            "/api/v1/repos/{}/pq-visibility-repo/visibility",
            fixture.did
        );
        let body = br#"{"path_glob":"/","reader_dids":[]}"#;
        let did = fixture.did.parse().unwrap();
        let headers = sign_request_ml_dsa_65(&did, &fixture.pq_secret, "PUT", &path, body).unwrap();
        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(path)
                    .header("content-type", "application/json")
                    .header("content-digest", headers.content_digest)
                    .header("signature-input", headers.signature_input)
                    .header("signature", headers.signature)
                    .body(Body::from(body.as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    #[sqlx::test]
    async fn pq_signed_write_binds_to_the_node_authority(pool: sqlx::PgPool) {
        let fixture = fixture();
        let state = crate::test_support::test_state_with(pool, |c| {
            c.public_url = Some("https://node-a.example".to_string());
            c.require_signature_authority = true;
            c.require_pq_auth = false;
        })
        .await;
        let app = auth_test_app_with_authority(state);

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let did = fixture.did.parse().unwrap();
        let signed_write_for = |target: &str| {
            let body = b"{}";
            let headers = sign_request_ml_dsa_65_for(
                &did,
                &fixture.pq_secret,
                "POST",
                "/write",
                body,
                target,
            )
            .unwrap();
            Request::builder()
                .method("POST")
                .uri("/write")
                .header("content-type", "application/json")
                .header("content-digest", headers.content_digest)
                .header("signature-input", headers.signature_input)
                .header("signature", headers.signature)
                .body(Body::from(body.as_slice()))
                .unwrap()
        };

        let response = app
            .clone()
            .oneshot(signed_write_for("https://node-a.example"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .oneshot(signed_write_for("https://node-b.example"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "invalid_signature");
    }

    #[sqlx::test]
    async fn revoked_identity_rejects_pq_and_ed25519_auth(pool: sqlx::PgPool) {
        let fixture = fixture();
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state);

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding, &fixture.revocation]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(signed_write(&fixture.did, &fixture.pq_secret))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let keypair = fixture_ed25519_keypair(&fixture);
        let response = app.oneshot(signed_write_ed25519(&keypair)).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// A push that passes signature middleware and parks on the per-repo write
    /// lease must be refused if the pusher's keygraft identity is revoked
    /// before the write lock is acquired.
    #[sqlx::test]
    async fn parked_push_is_refused_when_keygraft_identity_revoked_before_lease(
        pool: sqlx::PgPool,
    ) {
        use std::io::Write as _;
        use std::process::Command;

        const ZERO: &str = "0000000000000000000000000000000000000000";

        let fixture = fixture();
        let owner = fixture_ed25519_keypair(&fixture);
        let owner_did = owner.did().to_string();
        assert_eq!(owner_did, fixture.did);
        let short = owner_did.split(':').next_back().unwrap().to_string();

        let repos_tmp = tempfile::tempdir().unwrap();
        let mut state = default_auth_test_state(pool.clone()).await;
        state.repo_store =
            crate::git::repo_store::RepoStore::for_testing(repos_tmp.path().to_path_buf(), pool);

        // Publish the initial active keygraft binding before the push starts.
        let kg_app = auth_test_app(state.clone());
        let response = kg_app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let bare_path = repos_tmp
            .path()
            .join(owner_did.replace([':', '/'], "_"))
            .join("revokerepo.git");
        std::fs::create_dir_all(bare_path.parent().unwrap()).unwrap();
        crate::git::store::init_bare(&bare_path).expect("init bare");
        let now = chrono::Utc::now();
        let rec = crate::db::RepoRecord {
            id: uuid::Uuid::new_v4().to_string(),
            name: "revokerepo".to_string(),
            owner_did: owner_did.clone(),
            description: None,
            is_public: true,
            default_branch: "main".to_string(),
            created_at: now,
            updated_at: now,
            disk_path: bare_path.to_string_lossy().to_string(),
            forked_from: None,
            machine_id: None,
        };
        state.db.create_repo(&rec).await.expect("seed repo");

        // Build a valid git receive-pack payload on refs/heads/main.
        let work = tempfile::tempdir().unwrap();
        let run_git = |args: &[&str]| {
            let out = Command::new(&state.git_bin)
                .current_dir(work.path())
                .args(args)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            out.stdout
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.name", "test"]);
        run_git(&["config", "user.email", "test@example.com"]);
        std::fs::write(work.path().join("README.md"), "hello before revoke\n").unwrap();
        run_git(&["add", "README.md"]);
        run_git(&["commit", "-m", "owner commit"]);
        let new_sha = String::from_utf8(run_git(&["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_string();
        let revs = format!("{new_sha}\n").into_bytes();
        let mut pack_child = Command::new(&state.git_bin)
            .current_dir(work.path())
            .args(["pack-objects", "--revs", "--stdout", "--quiet"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        pack_child.stdin.take().unwrap().write_all(&revs).unwrap();
        let pack_out = pack_child.wait_with_output().unwrap();
        assert!(pack_out.status.success());

        let cmd_line = format!("{ZERO} {new_sha} refs/heads/main\0report-status\n");
        let mut body = format!("{:04x}{}0000", cmd_line.len() + 4, cmd_line).into_bytes();
        body.extend_from_slice(&pack_out.stdout);

        let router = Router::new()
            .route(
                "/{owner}/{repo}/git-receive-pack",
                post(crate::api::repos::git_receive_pack),
            )
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                auth::require_ucan_chain,
            ))
            .layer(axum::middleware::from_fn_with_state(
                SignatureBodyLimit::standard(),
                auth::require_signature,
            ))
            .layer(axum::Extension(state.clone()))
            .with_state(state.clone());

        let path = format!("/{short}/revokerepo.git/git-receive-pack");
        let signed = twigpine_core::http_sig::sign_request(&owner, "POST", &path, &body);
        let req = Request::builder()
            .method("POST")
            .uri(&path)
            .header("content-type", "application/x-git-receive-pack-request")
            .header("content-digest", signed.content_digest)
            .header("signature-input", signed.signature_input)
            .header("signature", signed.signature)
            .body(Body::from(body))
            .unwrap();

        // Hold the repo write lease so the push parks after passing auth middleware.
        let repo_key = crate::state::repo_identity_key(&rec.owner_did, &rec.name);
        let held_lease = state
            .repo_write_leases
            .try_acquire(&repo_key)
            .await
            .expect("acquire initial lease");

        let push_task = tokio::spawn(async move { router.oneshot(req).await.unwrap() });

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM receive_pack_requests")
                .fetch_one(state.db.pool())
                .await
                .unwrap();
            if count >= 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "push never reached durable intent"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        // Revoke the pusher's keygraft identity while the push is parked on the lease.
        let revoke_resp = kg_app
            .oneshot(post_log(vec![&fixture.binding, &fixture.revocation]))
            .await
            .unwrap();
        assert_eq!(revoke_resp.status(), StatusCode::OK);

        // Release the lease and verify the parked push is refused without landing refs.
        drop(held_lease);
        let resp = push_task.await.unwrap();
        let status = resp.status();
        let resp_body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
        let text = String::from_utf8_lossy(&resp_body);
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "parked push must be refused after keygraft revocation; got {status} {text}"
        );
        assert!(
            text.contains("keygraft_identity_rejected"),
            "the refusal must come from keygraft identity rejection; got {text}"
        );
        let landed = crate::git::store::read_ref(&bare_path, "refs/heads/main").expect("read_ref");
        assert_eq!(
            landed, None,
            "refs/heads/main must not be updated by a revoked identity's parked push"
        );
        // The refusal must terminalize the durable intent synchronously with
        // the keygraft rejection reason, not fall back to the drop guard's
        // generic "handler dropped before git started" cleanup.
        let (intent_state, last_error): (String, Option<String>) = sqlx::query_as(
            "SELECT state, last_error FROM receive_pack_requests WHERE repo_id = $1",
        )
        .bind(&rec.id)
        .fetch_one(state.db.pool())
        .await
        .expect("intent row");
        assert_eq!(intent_state, crate::db::request_state::REJECTED_AT_GIT);
        assert_eq!(
            last_error.as_deref(),
            Some("keygraft identity rejected before write"),
            "the refusal must terminalize the intent with the keygraft rejection reason"
        );
    }

    #[sqlx::test]
    async fn forked_identity_rejects_pq_and_ed25519_auth(pool: sqlx::PgPool) {
        let fixture = fixture();
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state);

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.rival_binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);

        let response = app
            .clone()
            .oneshot(signed_write(&fixture.did, &fixture.pq_secret))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let keypair = fixture_ed25519_keypair(&fixture);
        let response = app.oneshot(signed_write_ed25519(&keypair)).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[sqlx::test]
    async fn ml_dsa_auth_rejects_wrong_signature_length(pool: sqlx::PgPool) {
        let fixture = fixture();
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state);

        let response = app
            .clone()
            .oneshot(post_log(vec![&fixture.binding]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let did = fixture.did.parse().unwrap();
        let body = b"{}";
        let mut headers =
            sign_request_ml_dsa_65(&did, &fixture.pq_secret, "POST", "/write", body).unwrap();
        let encoded = headers
            .signature
            .strip_prefix("sig1=:")
            .and_then(|rest| rest.strip_suffix(':'))
            .unwrap();
        let signature = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        let truncated =
            base64::engine::general_purpose::STANDARD.encode(&signature[..signature.len() - 1]);
        headers.signature = format!("sig1=:{truncated}:");

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/write")
                    .header("content-type", "application/json")
                    .header("content-digest", headers.content_digest)
                    .header("signature-input", headers.signature_input)
                    .header("signature", headers.signature)
                    .body(Body::from(body.as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "invalid_signature");
        assert_eq!(error["message"], "ml-dsa-65 signature length is wrong");
    }

    #[sqlx::test]
    async fn ml_dsa_auth_without_a_published_log_is_unauthorized(pool: sqlx::PgPool) {
        let fixture = fixture();
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state);

        let response = app
            .oneshot(signed_write(&fixture.did, &fixture.pq_secret))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test]
    async fn legacy_ed25519_actor_without_log_still_authenticates(pool: sqlx::PgPool) {
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state);
        let keypair = Keypair::generate();

        let response = app.oneshot(signed_write_ed25519(&keypair)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[sqlx::test]
    async fn require_pq_auth_rejects_legacy_ed25519_actor(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state_with(pool, |config| {
            config.require_pq_auth = true;
        })
        .await;
        let app = auth_test_app(state);
        let keypair = Keypair::generate();

        let response = app.oneshot(signed_write_ed25519(&keypair)).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            error["error"], "classical_auth_disabled",
            "the flag must refuse the algorithm, not fail for another reason"
        );
    }

    /// A native ML-DSA identity per did-key-spec #78: the key is inline in
    /// the DID, so no keygraft log exists or is needed for it.
    fn native_pq_identity() -> (String, Vec<u8>, keygraft::keys::PublicKey) {
        let material = keypair(
            &keygraft::crypto::aws_lc::AwsLcBackend,
            keygraft::registry::Algorithm::MlDsa65,
        );
        let did = format!("did:key:{}", material.public.multibase());
        assert!(did.starts_with("did:key:ukS"));
        (did, material.secret, material.public)
    }

    fn signed_write_with_alg_rewritten(
        did: &str,
        secret: &[u8],
        from: &str,
        to: &str,
    ) -> Request<Body> {
        let did_parsed = did.parse().unwrap();
        let headers = sign_request_ml_dsa_65(&did_parsed, secret, "POST", "/write", b"{}").unwrap();
        let signature_input = headers
            .signature_input
            .replace(&format!("alg=\"{from}\""), &format!("alg=\"{to}\""));
        assert_ne!(signature_input, headers.signature_input);
        let mut rewritten = headers.clone();
        rewritten.signature_input = signature_input;
        signed_request(&rewritten, "/write")
    }

    #[sqlx::test]
    async fn native_pq_did_key_authenticates_without_a_keygraft_log(pool: sqlx::PgPool) {
        let (did, secret, _) = native_pq_identity();
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state);

        let response = app.oneshot(signed_write(&did, &secret)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[sqlx::test]
    async fn native_pq_did_key_authenticates_when_pq_auth_is_required(pool: sqlx::PgPool) {
        let (did, secret, _) = native_pq_identity();
        let state = crate::test_support::test_state_with(pool, |config| {
            config.require_pq_auth = true;
        })
        .await;
        let app = auth_test_app(state);

        let response = app.oneshot(signed_write(&did, &secret)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[sqlx::test]
    async fn native_pq_binds_the_created_timestamp(pool: sqlx::PgPool) {
        let (did, secret, _) = native_pq_identity();
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state);
        let mut headers =
            sign_request_ml_dsa_65(&did.parse().unwrap(), &secret, "POST", "/write", b"{}")
                .unwrap();

        let response = app
            .clone()
            .oneshot(signed_request(&headers, "/write"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let (head, rest) = headers.signature_input.split_once(";created=").unwrap();
        let (created, tail) = rest.split_once(';').unwrap();
        let created = created.parse::<u64>().unwrap() + 1;
        headers.signature_input = format!("{head};created={created};{tail}");

        let response = app
            .oneshot(signed_request(&headers, "/write"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "invalid_signature");
    }

    #[sqlx::test]
    async fn native_pq_rejects_a_mismatched_algorithm(pool: sqlx::PgPool) {
        let (did, secret, _) = native_pq_identity();
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state);

        for alg in ["ed25519", "ml-dsa-44", "ml-dsa-87"] {
            let response = app
                .clone()
                .oneshot(signed_write_with_alg_rewritten(
                    &did,
                    &secret,
                    "ml-dsa-65",
                    alg,
                ))
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "alg {alg} must fail closed for an ML-DSA-65 did:key"
            );
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(error["error"], "unsupported_algorithm", "alg {alg}");
        }
    }

    #[sqlx::test]
    async fn native_pq_rejects_a_signature_from_the_wrong_key(pool: sqlx::PgPool) {
        let (did, _secret, _) = native_pq_identity();
        let (_, wrong_secret, _) = native_pq_identity();
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state);

        let response = app
            .oneshot(signed_write(&did, &wrong_secret))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "invalid_signature");
    }

    #[sqlx::test]
    async fn native_pq_rejects_a_wrong_length_signature(pool: sqlx::PgPool) {
        let (did, secret, _) = native_pq_identity();
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state);

        let did_parsed: twigpine_core::did::Did = did.parse().unwrap();
        let body = b"{}";
        let mut headers =
            sign_request_ml_dsa_65(&did_parsed, &secret, "POST", "/write", body).unwrap();
        let encoded = headers
            .signature
            .strip_prefix("sig1=:")
            .and_then(|rest| rest.strip_suffix(':'))
            .unwrap();
        let signature = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        let truncated =
            base64::engine::general_purpose::STANDARD.encode(&signature[..signature.len() - 1]);
        headers.signature = format!("sig1=:{truncated}:");

        let response = app
            .oneshot(signed_request(&headers, "/write"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "invalid_signature");
        assert_eq!(error["message"], "ml-dsa-65 signature length is wrong");
    }

    #[sqlx::test]
    async fn native_pq_fingerprint_is_stable_and_domain_separated(pool: sqlx::PgPool) {
        use sha2::{Digest, Sha256};
        let (did, secret, public) = native_pq_identity();
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state);

        let did_parsed: twigpine_core::did::Did = did.parse().unwrap();
        let fingerprint_of = |headers: twigpine_core::http_sig::SignedHeaders| {
            signed_request(&headers, "/fingerprint")
        };
        let first =
            sign_request_ml_dsa_65(&did_parsed, &secret, "POST", "/fingerprint", b"{}").unwrap();
        let second =
            sign_request_ml_dsa_65(&did_parsed, &secret, "POST", "/fingerprint", b"{}").unwrap();

        let mut fingerprints = Vec::new();
        for headers in [first, second] {
            let response = app.clone().oneshot(fingerprint_of(headers)).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            fingerprints.push(String::from_utf8(body.to_vec()).unwrap());
        }
        assert_eq!(fingerprints[0], fingerprints[1], "same key, same budget");
        assert_eq!(fingerprints[0].len(), 64);
        assert!(fingerprints[0].chars().all(|c| c.is_ascii_hexdigit()));

        // The fingerprint is the domain-separated digest of the key's
        // multibase string, never raw key material, so it shares no input
        // space with the raw 32-byte Ed25519 fingerprints the ledger uses
        // for classical identities.
        let expected = hex::encode(Sha256::digest(
            [
                b"twigpine/did-key-u/v1\0".as_slice(),
                public.multibase().as_bytes(),
            ]
            .concat(),
        ));
        assert_eq!(fingerprints[0], expected);
        let ed = Keypair::generate();
        assert_ne!(fingerprints[0], hex::encode(ed.verifying_key().to_bytes()));
    }

    #[sqlx::test]
    async fn native_pq_signed_provenance_routes_still_fail_closed(pool: sqlx::PgPool) {
        let (did, secret, _) = native_pq_identity();
        let state = default_auth_test_state(pool).await;
        let app = auth_test_app(state);

        let response = app
            .oneshot(signed_write_path(&did, &secret, "/persist"))
            .await
            .unwrap();
        // Native ML-DSA signatures stay gated out of persisted-provenance
        // routes, same as keygraft ones, until a provenance format can
        // re-verify them.
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["error"], "pq_provenance_unsupported");
    }
}
