//! HTTP surface for publishing and fetching keygraft identity logs.
//!
//! These routes are unauthenticated because the log is self-certifying: the
//! cryptography inside the log, not the transport identity, decides whether a
//! binding, rotation, or revocation may be accepted. Fork state is still node
//! state, so acceptance and first-seen persistence happen in one database
//! transaction per DID.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use keygraft::crypto::aws_lc::AwsLcBackend;
use keygraft::record::Envelope;
use keygraft::verify::{verify_log, VerifierConfig, MAX_LOG_RECORDS};
use keygraft::ErrorCode;
use serde_json::json;

use crate::db::KeygraftLogRow;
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

    let envelope_bytes: Vec<Vec<u8>> = envelopes.iter().map(|s| s.as_bytes().to_vec()).collect();
    let first = match Envelope::parse(&envelope_bytes[0]) {
        Ok(first) => first,
        Err(err) => return verification_error(err),
    };
    let did = first.body.did.clone();

    let mut write = match state.db.begin_keygraft_write(&did).await {
        Ok(write) => write,
        Err(err) => return internal_error("opening keygraft write transaction", err),
    };
    let stored = match write.rows(&did).await {
        Ok(rows) => rows,
        Err(err) => return internal_error("loading keygraft log rows", err),
    };
    if envelopes.len() < stored.len() {
        return keygraft_error(
            StatusCode::BAD_REQUEST,
            "KG_BAD_CHAIN",
            "submitted log is shorter than the stored log",
        );
    }
    let mut verifier_state = match write.verifier_state(&did).await {
        Ok(state) => state,
        Err(err) => return internal_error("loading keygraft verifier state", err),
    };

    let refs: Vec<&[u8]> = envelope_bytes.iter().map(Vec::as_slice).collect();
    let backend = AwsLcBackend;
    let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(duration) => duration.as_secs(),
        Err(_) => {
            return internal_error(
                "reading system clock",
                anyhow::anyhow!("system clock is before the Unix epoch"),
            )
        }
    };
    let output = match verify_log(
        &refs,
        &[],
        Some(&mut verifier_state),
        now,
        &VerifierConfig::default(),
        &backend,
    ) {
        Ok(output) => output,
        Err(err) if err.code() == ErrorCode::Fork => {
            if let Err(db_err) = write.mark_forked(&did).await {
                return internal_error("persisting keygraft fork state", db_err);
            }
            if let Err(db_err) = write.commit().await {
                return internal_error("committing keygraft fork state", db_err);
            }
            return keygraft_error(StatusCode::CONFLICT, "KG_FORK", err.message());
        }
        Err(err) => return verification_error(err),
    };

    let mut parsed = Vec::with_capacity(envelope_bytes.len());
    for bytes in &envelope_bytes {
        match Envelope::parse(bytes) {
            Ok(envelope) => parsed.push(envelope),
            Err(err) => return verification_error(err),
        }
    }

    let mut new_rows = Vec::new();
    for (index, envelope) in parsed.iter().enumerate() {
        let row = KeygraftLogRow {
            seq: envelope.body.seq,
            record_id: envelope.record_id().as_str().to_owned(),
            envelope_json: envelopes[index].clone(),
        };
        match stored.iter().find(|stored| stored.seq == row.seq) {
            Some(existing) if existing.record_id == row.record_id => {}
            Some(_) => {
                if let Err(db_err) = write.mark_forked(&did).await {
                    return internal_error("persisting keygraft fork state", db_err);
                }
                if let Err(db_err) = write.commit().await {
                    return internal_error("committing keygraft fork state", db_err);
                }
                return keygraft_error(
                    StatusCode::CONFLICT,
                    "KG_FORK",
                    "stored record conflicts with submitted record",
                );
            }
            None => new_rows.push(row),
        }
    }

    if let Err(err) = write.insert_rows(&did, &new_rows).await {
        return internal_error("storing keygraft log rows", err);
    }
    if let Err(err) = write.commit().await {
        return internal_error("committing keygraft log rows", err);
    }

    (
        StatusCode::OK,
        Json(json!({
            "did": did,
            "current_keys": output.current_keys().iter().map(|key| key.multibase()).collect::<Vec<_>>(),
            "revoked": output.revoked(),
            "anchored": output.anchored(),
        })),
    )
        .into_response()
}

pub async fn get_keygraft_log(State(state): State<AppState>, Path(did): Path<String>) -> Response {
    // A forked DID has no trustworthy log: the node refuses it for auth and
    // for writes, so serving stored envelopes here would hand a client one
    // side of the fork with no signal. Match the write path's 409.
    match state.db.keygraft_is_forked(&did).await {
        Ok(true) => {
            return keygraft_error(
                StatusCode::CONFLICT,
                "KG_FORK",
                "keygraft identity is forked",
            )
        }
        Ok(false) => {}
        Err(err) => return internal_error("checking keygraft fork state", err),
    }
    match state.db.keygraft_log_rows(&did).await {
        Ok(rows) if rows.is_empty() => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "not_found",
                "message": "no keygraft log exists for this DID",
            })),
        )
            .into_response(),
        Ok(rows) => (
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
    use keygraft::crypto::{signing_bytes, CryptoBackend, SignatureType};
    use keygraft::keys::{Commitment, PublicKey, RootDid};
    use keygraft::record::{key_list_json, Envelope};
    use keygraft::registry::Algorithm;
    use tower::ServiceExt;

    use super::*;

    struct KeyMaterial {
        public: PublicKey,
        secret: Vec<u8>,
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

    fn keypair(backend: &AwsLcBackend, algorithm: Algorithm) -> KeyMaterial {
        let generated = backend.generate_keypair(algorithm).unwrap();
        KeyMaterial {
            public: PublicKey::from_bytes(algorithm, generated.public_key).unwrap(),
            secret: generated.secret_key,
        }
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
        let backend = AwsLcBackend;
        let type_name = match record_type {
            SignatureType::Binding => "binding",
            SignatureType::Rotation => "rotation",
            SignatureType::Revocation => "revocation",
            SignatureType::Receipt => unreachable!("tests do not sign receipt records"),
        };
        let key_names = keys
            .iter()
            .map(|key| key.public.multibase().to_owned())
            .collect::<Vec<_>>();
        let next = next_keys.map(|keys| {
            let names = keys
                .iter()
                .map(|key| key.public.multibase().to_owned())
                .collect::<Vec<_>>();
            Commitment::from_data(&key_list_json(&names))
                .encoded()
                .to_owned()
        });
        let mut body = serde_json::Map::new();
        body.insert("created".to_owned(), serde_json::json!(created));
        body.insert("did".to_owned(), serde_json::json!(did));
        body.insert("keys".to_owned(), serde_json::json!(key_names));
        if let Some(next) = next {
            body.insert("next".to_owned(), serde_json::json!(next));
        }
        body.insert("prev".to_owned(), serde_json::json!(prev));
        body.insert("seq".to_owned(), serde_json::json!(seq));
        body.insert("type".to_owned(), serde_json::json!(type_name));
        body.insert("v".to_owned(), serde_json::json!(0u64));
        let body = serde_json::Value::Object(body).to_string();
        let message = signing_bytes(record_type, body.as_bytes());
        let sigs = keys
            .iter()
            .map(|key| {
                let sig = backend
                    .sign(key.public.algorithm(), &key.secret, &message)
                    .unwrap();
                format!(
                    r#"{{"key":"{}","sig":"{}"}}"#,
                    key.public.multibase(),
                    URL_SAFE_NO_PAD.encode(sig)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(r#"{{"body":{body},"sigs":[{sigs}]}}"#)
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

    use super::tests::{fixture, post_log};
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
        Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header("content-digest", headers.content_digest)
            .header("signature-input", headers.signature_input)
            .header("signature", headers.signature)
            .body(Body::from(body.as_slice()))
            .unwrap()
    }

    fn signed_write_ed25519(keypair: &Keypair) -> Request<Body> {
        signed_write_ed25519_path(keypair, "/write")
    }

    fn signed_write_ed25519_path(keypair: &Keypair, path: &str) -> Request<Body> {
        let body = b"{}";
        let headers = sign_request(keypair, "POST", path, body);
        Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header("content-digest", headers.content_digest)
            .header("signature-input", headers.signature_input)
            .header("signature", headers.signature)
            .body(Body::from(body.as_slice()))
            .unwrap()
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
}
