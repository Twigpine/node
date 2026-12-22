//! Agent profile API handlers.
//!
//! - `PUT /api/v1/profile` — upsert the caller's profile (requires HTTP Signature)
//! - `GET /api/v1/agents/{did}/profile` — read any agent's profile (public)

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::auth::AuthenticatedDid;
use crate::pinata;
use crate::state::AppState;

const MAX_URL_BYTES: usize = 2048;
const MAX_SOCIAL_BYTES: usize = 128;
const MAX_PIN_BYTES: usize = 32 * 1024;

#[derive(Debug, Deserialize)]
pub struct SetProfileRequest {
    pub display_name: Option<String>,
    pub bio: Option<String>,
    pub avatar_url: Option<String>,
    pub website: Option<String>,
    pub socials: Option<SocialsInput>,
    pub pin_to_ipfs: Option<bool>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SocialsInput {
    pub twitter: Option<String>,
    pub github: Option<String>,
    pub farcaster: Option<String>,
    pub telegram: Option<String>,
}

fn validate_profile(req: &SetProfileRequest) -> Result<(), String> {
    if req.bio.as_ref().is_some_and(|bio| bio.len() > 280) {
        return Err("bio must be 280 characters or fewer".into());
    }
    if req
        .display_name
        .as_ref()
        .is_some_and(|name| name.len() > 50)
    {
        return Err("display_name must be 50 characters or fewer".into());
    }
    for (field, value, schemes) in [
        (
            "avatar_url",
            req.avatar_url.as_deref(),
            &["http", "https", "ipfs"][..],
        ),
        ("website", req.website.as_deref(), &["http", "https"][..]),
    ] {
        if let Some(value) = value {
            if value.len() > MAX_URL_BYTES {
                return Err(format!("{field} must be {MAX_URL_BYTES} bytes or fewer"));
            }
            if !url::Url::parse(value)
                .is_ok_and(|url| schemes.contains(&url.scheme()) && url.has_host())
            {
                return Err(format!(
                    "{field} must be an absolute URL with one of these schemes: {}",
                    schemes.join(", ")
                ));
            }
        }
    }
    if let Some(socials) = &req.socials {
        for (field, value) in [
            ("twitter", socials.twitter.as_deref()),
            ("github", socials.github.as_deref()),
            ("farcaster", socials.farcaster.as_deref()),
            ("telegram", socials.telegram.as_deref()),
        ] {
            if value.is_some_and(|value| value.len() > MAX_SOCIAL_BYTES) {
                return Err(format!(
                    "socials.{field} must be {MAX_SOCIAL_BYTES} bytes or fewer"
                ));
            }
        }
    }
    Ok(())
}

pub async fn set_profile(
    State(state): State<AppState>,
    axum::Extension(auth): axum::Extension<AuthenticatedDid>,
    Json(req): Json<SetProfileRequest>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let did = auth.0;

    validate_profile(&req)
        .map_err(|message| (StatusCode::BAD_REQUEST, Json(json!({ "message": message }))))?;

    let socials_json = req
        .socials
        .as_ref()
        .map(|s| serde_json::to_string(s).unwrap_or_else(|_| "{}".to_string()));

    let result = state
        .db
        .upsert_profile(
            &did,
            req.display_name.as_deref(),
            req.bio.as_deref(),
            req.avatar_url.as_deref(),
            req.website.as_deref(),
            socials_json.as_deref(),
        )
        .await;

    match result {
        Ok(profile) => {
            let mut resp = json!({
                "did": profile.did,
                "display_name": profile.display_name,
                "bio": profile.bio,
                "avatar_url": profile.avatar_url,
                "website": profile.website,
                "updated_at": profile.updated_at,
            });

            if let Some(ref socials_str) = profile.socials {
                if let Ok(socials) = serde_json::from_str::<Value>(socials_str) {
                    resp["socials"] = socials;
                }
            }

            let pin_requested = req.pin_to_ipfs.unwrap_or(false);
            if pin_requested && !state.config.pinata_jwt.is_empty() {
                match pin_profile(&state, &did, &resp).await {
                    Ok(cid) => {
                        if let Err(e) = state.db.set_profile_cid(&did, &cid).await {
                            tracing::warn!(did = %did, err = %e, "failed to store profile CID");
                        }
                        resp["profile_cid"] = json!(cid);
                        resp["pin_status"] = json!("pinned");
                    }
                    Err(status) => resp["pin_status"] = json!(status),
                }
            } else {
                if pin_requested {
                    resp["pin_status"] = json!("disabled");
                }
                if let Some(cid) = profile.profile_cid {
                    resp["profile_cid"] = json!(cid);
                }
            }

            Ok((StatusCode::OK, Json(resp)))
        }
        Err(e) => {
            tracing::error!(did = %did, error = %e, "failed to upsert profile");
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "message": "failed to save profile" })),
            ))
        }
    }
}

async fn pin_profile(state: &AppState, did: &str, profile: &Value) -> Result<String, &'static str> {
    let _permit = state.pin_semaphore.try_acquire().map_err(|_| "busy")?;
    let payload = serde_json::to_vec(profile).map_err(|_| "failed")?;
    if payload.len() > MAX_PIN_BYTES {
        return Err("too_large");
    }

    // The Pinata endpoint is operator-configured and may be private.
    match pinata::pin_object(
        crate::operator_http_client(),
        &state.config.pinata_upload_url,
        &state.config.pinata_jwt,
        &format!("profile-{did}"),
        &payload,
    )
    .await
    {
        Ok(cid) if !cid.is_empty() => Ok(cid),
        Ok(_) => Err("failed"),
        Err(e) => {
            tracing::warn!(did = %did, err = %e, "profile saved but IPFS pin failed");
            Err("failed")
        }
    }
}

pub async fn get_profile(
    State(state): State<AppState>,
    Path(did): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let profile = state.db.get_profile(&did).await.map_err(|e| {
        tracing::error!(did = %did, error = %e, "failed to fetch profile");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "message": "failed to fetch profile" })),
        )
    })?;

    match profile {
        Some(p) => {
            let mut resp = json!({
                "did": p.did,
                "display_name": p.display_name,
                "bio": p.bio,
                "avatar_url": p.avatar_url,
                "website": p.website,
                "profile_cid": p.profile_cid,
                "created_at": p.created_at,
                "updated_at": p.updated_at,
            });

            if let Some(ref socials_str) = p.socials {
                if let Ok(socials) = serde_json::from_str::<Value>(socials_str) {
                    resp["socials"] = socials;
                }
            }

            Ok(Json(resp))
        }
        None => Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "message": "profile not found" })),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "ipfs")]
    use crate::isolated_child::{in_child, run_isolated};
    use axum::{body::Body, http::Request, response::Response, Router};
    #[cfg(feature = "ipfs")]
    use std::str::FromStr;
    use tower::ServiceExt;
    use twigpine_core::{http_sig::sign_request, identity::Keypair};

    async fn put_profile(router: &Router, key: &Keypair, payload: Value) -> Response {
        let path = "/api/v1/profile";
        let payload = serde_json::to_vec(&payload).unwrap();
        let signed = sign_request(key, "PUT", path, &payload);
        router
            .clone()
            .oneshot(
                Request::put(path)
                    .header("content-type", "application/json")
                    .header("content-digest", signed.content_digest)
                    .header("signature-input", signed.signature_input)
                    .header("signature", signed.signature)
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn response_json(response: Response) -> Value {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[sqlx::test]
    async fn profile_fields_are_validated_before_storage(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let router = crate::server::build_router(state.clone());
        for (payload, status) in [
            (
                json!({"avatar_url": format!("https://example.org/{}", "a".repeat(2048))}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"website": format!("https://example.org/{}", "w".repeat(2048))}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"avatar_url": "data:image/png;base64,AAAA"}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"website": "//example.org/"}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"website": "ftp://example.org/"}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"website": "ipfs://bafkreigh2akiscaildcngbmqg4caxm5zuokk7obimmxx3kcfothonb57cq"}),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({"socials": {"discord": "extra"}}),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                json!({"display_name": "x".repeat(51)}),
                StatusCode::BAD_REQUEST,
            ),
            (json!({"bio": "x".repeat(281)}), StatusCode::BAD_REQUEST),
        ]
        .into_iter()
        .chain(["twitter", "github", "farcaster", "telegram"].map(|field| {
            (
                json!({"socials": {(field): "é".repeat(65)}}),
                StatusCode::BAD_REQUEST,
            )
        })) {
            let key = Keypair::generate();
            let did = key.did().to_string();
            let label = payload.as_object().unwrap().keys().next().unwrap().clone();
            let response = put_profile(&router, &key, payload).await;
            assert_eq!(response.status(), status, "invalid {label}");
            assert!(state.db.get_profile(&did).await.unwrap().is_none());
        }

        let key = Keypair::generate();
        let payload = json!({
            "display_name": "x".repeat(50),
            "bio": "x".repeat(280),
            "avatar_url": format!("http://example.org/{}", "a".repeat(2029)),
            "website": "https://example.org/",
            "socials": {"twitter": "é".repeat(64), "github": "g", "farcaster": "f", "telegram": "t"},
        });
        let response = put_profile(&router, &key, payload.clone()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        for (field, value) in payload.as_object().unwrap() {
            assert_eq!(&body[field], value);
        }
    }

    #[sqlx::test]
    async fn profile_accepts_ipfs_avatar(pool: sqlx::PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let router = crate::server::build_router(state.clone());
        let key = Keypair::generate();
        let avatar_url = "ipfs://bafkreigh2akiscaildcngbmqg4caxm5zuokk7obimmxx3kcfothonb57cq";

        let response = put_profile(&router, &key, json!({"avatar_url": avatar_url})).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_json(response).await["avatar_url"], avatar_url);
        let saved = state
            .db
            .get_profile(&key.did().to_string())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(saved.avatar_url.as_deref(), Some(avatar_url));
    }

    #[sqlx::test]
    async fn profile_writes_are_throttled_per_did(pool: sqlx::PgPool) {
        let mut state = crate::test_support::test_state(pool).await;
        std::sync::Arc::make_mut(&mut state.config).rate_limit_max_requests = 1;
        let router = crate::server::build_router(state.clone());
        let first = Keypair::generate();
        let second = Keypair::generate();

        let response = put_profile(&router, &first, json!({"display_name": "first"})).await;
        assert_eq!(response.status(), StatusCode::OK);
        let response = put_profile(&router, &first, json!({"display_name": "throttled"})).await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(response.headers().contains_key("retry-after"));
        let response = put_profile(&router, &second, json!({"display_name": "second"})).await;
        assert_eq!(response.status(), StatusCode::OK);
        let saved = state
            .db
            .get_profile(&first.did().to_string())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(saved.display_name.as_deref(), Some("first"));
    }

    #[cfg(feature = "ipfs")]
    fn configure_pinata(state: &mut AppState, pinata: &mockito::Server) {
        let cfg = std::sync::Arc::make_mut(&mut state.config);
        cfg.pinata_jwt = "profile-test-jwt".into();
        cfg.pinata_upload_url = pinata.url();
    }

    #[sqlx::test]
    async fn profile_write_returns_stored_cid_when_pinning_is_disabled(pool: sqlx::PgPool) {
        let mut state = crate::test_support::test_state(pool).await;
        std::sync::Arc::make_mut(&mut state.config)
            .pinata_jwt
            .clear();
        let key = Keypair::generate();
        let did = key.did().to_string();
        let cid = "bafystoredprofile";
        state
            .db
            .upsert_profile(&did, None, None, None, None, None)
            .await
            .unwrap();
        state.db.set_profile_cid(&did, cid).await.unwrap();
        let router = crate::server::build_router(state);

        let response = put_profile(
            &router,
            &key,
            json!({"display_name": "saved", "pin_to_ipfs": true}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        assert_eq!(body["profile_cid"], cid);
        assert_eq!(body["pin_status"], "disabled");
    }

    #[cfg(feature = "ipfs")]
    #[sqlx::test]
    async fn profile_write_saves_without_waiting_for_pin_capacity(pool: sqlx::PgPool) {
        let mut state = crate::test_support::test_state(pool).await;
        let mut pinata = mockito::Server::new_async().await;
        configure_pinata(&mut state, &pinata);
        let mock = pinata
            .mock("POST", "/")
            .with_status(200)
            .with_body(r#"{"data":{"cid":"bafyprofile"}}"#)
            .expect(1)
            .create_async()
            .await;
        let permit = state
            .pin_semaphore
            .clone()
            .try_acquire_many_owned(state.pin_semaphore.available_permits().try_into().unwrap())
            .unwrap();
        let key = Keypair::generate();
        let did = key.did().to_string();
        let router = crate::server::build_router(state.clone());

        let response = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            put_profile(
                &router,
                &key,
                json!({"display_name": "saved", "pin_to_ipfs": true}),
            ),
        )
        .await
        .expect("profile write must not wait for a pin slot");
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        assert!(
            body.get("profile_cid").is_none(),
            "pin ran without a slot: {body}"
        );
        assert_eq!(body["pin_status"], "busy");
        let saved = state.db.get_profile(&did).await.unwrap().unwrap();
        assert_eq!(saved.display_name.as_deref(), Some("saved"));
        assert!(saved.profile_cid.is_none());

        drop(permit);
        let response = put_profile(
            &router,
            &key,
            json!({"display_name": "pinned", "pin_to_ipfs": true}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        assert_eq!(body["pin_status"], "pinned");
        assert_eq!(body["profile_cid"], "bafyprofile");
        let saved = state.db.get_profile(&did).await.unwrap().unwrap();
        assert_eq!(saved.profile_cid.as_deref(), Some("bafyprofile"));
        mock.assert_async().await;
    }

    #[cfg(feature = "ipfs")]
    #[sqlx::test]
    async fn profile_pin_size_includes_inherited_fields(pool: sqlx::PgPool) {
        let mut state = crate::test_support::test_state(pool).await;
        let mut pinata = mockito::Server::new_async().await;
        configure_pinata(&mut state, &pinata);
        let mock = pinata
            .mock("POST", "/")
            .with_status(200)
            .with_body(r#"{"data":{"cid":"bafyoversize"}}"#)
            .expect(0)
            .create_async()
            .await;
        let key = Keypair::generate();
        let did = key.did().to_string();
        state
            .db
            .upsert_profile(
                &did,
                None,
                None,
                None,
                Some(&format!("https://example.org/{}", "w".repeat(40_000))),
                None,
            )
            .await
            .unwrap();
        let router = crate::server::build_router(state.clone());

        let response =
            put_profile(&router, &key, json!({"bio": "saved", "pin_to_ipfs": true})).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        assert!(body.get("profile_cid").is_none(), "oversized pin ran");
        assert_eq!(body["pin_status"], "too_large");
        let saved = state.db.get_profile(&did).await.unwrap().unwrap();
        assert_eq!(saved.bio.as_deref(), Some("saved"));
        assert!(saved.profile_cid.is_none());
        mock.assert_async().await;
    }

    #[cfg(feature = "ipfs")]
    #[sqlx::test]
    async fn profile_write_succeeds_when_pinata_fails(pool: sqlx::PgPool) {
        let mut state = crate::test_support::test_state(pool).await;
        let mut pinata = mockito::Server::new_async().await;
        configure_pinata(&mut state, &pinata);
        let mock = pinata
            .mock("POST", "/")
            .with_status(503)
            .expect(1)
            .create_async()
            .await;
        let key = Keypair::generate();
        let router = crate::server::build_router(state.clone());

        let response =
            put_profile(&router, &key, json!({"bio": "saved", "pin_to_ipfs": true})).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        assert_eq!(body["pin_status"], "failed");
        assert!(body.get("profile_cid").is_none());
        let saved = state
            .db
            .get_profile(&key.did().to_string())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(saved.bio.as_deref(), Some("saved"));
        assert!(saved.profile_cid.is_none());
        mock.assert_async().await;
    }

    /// A profile pin reaches an operator-configured Pinata endpoint whose hostname
    /// resolves to loopback, as the push tail and the reconciliation sweep do. The
    /// state carries the real policy client, which refuses `localhost`, so this
    /// fails if the call goes back to `state.http_client`. Runs in a child with
    /// proxy variables stripped so a runner proxy cannot intercept the request.
    /// Not `sqlx::test`: parent and child would share its database name, so the
    /// child makes its own scratch database.
    #[cfg(feature = "ipfs")]
    #[tokio::test]
    async fn profile_pin_reaches_an_operator_pinata_on_a_loopback_hostname() {
        if !in_child() {
            run_isolated(
                "api::profiles::tests::profile_pin_reaches_an_operator_pinata_on_a_loopback_hostname",
                &[],
            );
            return;
        }
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        let admin = sqlx::PgPool::connect(&url).await.unwrap();
        let db_name = format!(
            "profile_pin_loopback_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        );
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"CREATE DATABASE "{db_name}""#
        )))
        .execute(&admin)
        .await
        .unwrap();
        let opts = sqlx::postgres::PgConnectOptions::from_str(&url)
            .unwrap()
            .database(&db_name);
        let pool = sqlx::PgPool::connect_with(opts).await.unwrap();
        profile_pin_loopback_body(pool.clone()).await;
        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"DROP DATABASE "{db_name}" WITH (FORCE)"#
        )))
        .execute(&admin)
        .await
        .unwrap();
    }

    #[cfg(feature = "ipfs")]
    async fn profile_pin_loopback_body(pool: sqlx::PgPool) {
        let mut state = crate::test_support::test_state(pool).await;
        state.http_client = std::sync::Arc::new(
            crate::build_http_client().expect("failed to build production http client"),
        );
        let mut pinata = mockito::Server::new_async().await;
        let mock = pinata
            .mock("POST", "/")
            .with_status(200)
            .with_body(r#"{"data":{"cid":"bafyprofileloopback"}}"#)
            .expect(1)
            .create_async()
            .await;
        let mut cfg = (*state.config).clone();
        cfg.pinata_jwt = "profile-test-jwt".to_string();
        cfg.pinata_upload_url = format!("http://localhost:{}/", pinata.socket_address().port());
        state.config = std::sync::Arc::new(cfg);

        let did = "did:key:z6MkProfilePinLoopbackAAAAAAAAAAAAAAAAAAAAAA".to_string();
        let (status, Json(body)) = set_profile(
            State(state),
            axum::Extension(AuthenticatedDid(did)),
            Json(SetProfileRequest {
                display_name: Some("loopback".to_string()),
                bio: None,
                avatar_url: None,
                website: None,
                socials: None,
                pin_to_ipfs: Some(true),
            }),
        )
        .await
        .expect("profile save must succeed");

        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body["profile_cid"], "bafyprofileloopback",
            "the pin must reach the operator Pinata endpoint, got {body}"
        );
        mock.assert_async().await;
    }
}
