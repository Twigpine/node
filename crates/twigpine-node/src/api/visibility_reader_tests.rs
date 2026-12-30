//! A reader may be named by full `did:key:` DID or by bare key, as an owner can
//! be. Signed callers always carry the full DID, so rules store that form.

use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use twigpine_core::identity::Keypair;

use crate::state::AppState;

fn did(key: &Keypair) -> String {
    key.did().to_string()
}

fn bare(key: &Keypair) -> String {
    did(key).strip_prefix("did:key:").unwrap().to_string()
}

async fn send(
    state: &AppState,
    key: &Keypair,
    method: &str,
    uri: &str,
    body: Value,
) -> (u16, Value) {
    let body = serde_json::to_vec(&body).unwrap();
    let signed = twigpine_core::http_sig::sign_request(key, method, uri, &body);
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("content-digest", signed.content_digest)
        .header("signature-input", signed.signature_input)
        .header("signature", signed.signature)
        .body(Body::from(body))
        .unwrap();
    let response = crate::server::build_router(state.clone())
        .oneshot(request)
        .await
        .unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A node with one public repo, `src`. Returns the repo's API path and row id.
async fn node(pool: PgPool, owner: &Keypair) -> (AppState, tempfile::TempDir, String, String) {
    let dir = tempfile::TempDir::new().unwrap();
    let repos_dir = dir.path().to_path_buf();
    let mut state = crate::test_support::test_state_with(pool.clone(), |c| {
        c.repos_dir = repos_dir.clone();
    })
    .await;
    state.repo_store = crate::git::repo_store::RepoStore::for_testing(repos_dir, pool);
    let (status, body) = send(
        &state,
        owner,
        "POST",
        "/api/v1/repos",
        json!({"name": "src"}),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let id = state
        .db
        .get_repo(&bare(owner), "src")
        .await
        .unwrap()
        .unwrap()
        .id;
    let base = format!("/api/v1/repos/{}/src", bare(owner));
    (state, dir, base, id)
}

/// Whether `caller` finds the repo in the listing, which decides in SQL rather
/// than through `visibility_check`.
async fn listed(state: &AppState, caller: &Keypair) -> bool {
    let (status, body) = send(state, caller, "GET", "/api/v1/repos", json!({})).await;
    assert_eq!(status, 200, "{body}");
    body.to_string().contains("\"src\"")
}

#[sqlx::test]
async fn a_reader_named_by_bare_key_can_read(pool: PgPool) {
    let (owner, reader, stranger) = (
        Keypair::generate(),
        Keypair::generate(),
        Keypair::generate(),
    );
    let (state, _dir, base, _) = node(pool, &owner).await;
    let uri = format!("{base}/visibility");
    let other = "did:gitlawb:z6MkOther".to_string();

    for (named, stored) in [
        (vec![did(&reader)], vec![did(&reader)]),
        (vec![bare(&reader)], vec![did(&reader)]),
        (vec![did(&reader), bare(&reader)], vec![did(&reader)]),
        (
            vec![other.clone(), bare(&reader)],
            vec![other.clone(), did(&reader)],
        ),
    ] {
        let rule = json!({"path_glob": "/", "mode": "a", "reader_dids": named});
        let (status, body) = send(&state, &owner, "PUT", &uri, rule).await;
        assert_eq!(status, 201, "{body}");
        assert_eq!(body["reader_dids"], json!(stored), "reply for {named:?}");
        let (_, rules) = send(&state, &owner, "GET", &uri, json!({})).await;
        assert_eq!(rules["rules"][0]["reader_dids"], json!(stored));

        let (status, _) = send(&state, &reader, "GET", &base, json!({})).await;
        assert_eq!(status, 200, "reader named as {named:?}");
        assert!(listed(&state, &reader).await, "listing for {named:?}");

        let (status, _) = send(&state, &stranger, "GET", &base, json!({})).await;
        assert_eq!(status, 404, "stranger with {named:?}");
        assert!(!listed(&state, &stranger).await, "stranger listing");
    }
}

/// The same characters under another DID method are a different identity.
#[sqlx::test]
async fn a_reader_of_another_method_does_not_admit_the_key(pool: PgPool) {
    let (owner, reader) = (Keypair::generate(), Keypair::generate());
    let (state, _dir, base, _) = node(pool, &owner).await;
    let rule = json!({
        "path_glob": "/", "mode": "a",
        "reader_dids": [format!("did:gitlawb:{}", bare(&reader))],
    });
    let (status, _) = send(&state, &owner, "PUT", &format!("{base}/visibility"), rule).await;
    assert_eq!(status, 201);
    let (status, _) = send(&state, &reader, "GET", &base, json!({})).await;
    assert_eq!(status, 404);
    assert!(!listed(&state, &reader).await);
}

/// Rules stored before readers were canonicalized are repaired on upgrade, and
/// everything else in the table is left byte for byte as it was.
#[sqlx::test]
async fn upgrade_repairs_stored_bare_key_readers(pool: PgPool) {
    let (owner, reader, stranger) = (
        Keypair::generate(),
        Keypair::generate(),
        Keypair::generate(),
    );
    let (state, _dir, base, id) = node(pool.clone(), &owner).await;
    let full = did(&reader);
    let key = bare(&reader);

    let insert = |repo: String, glob: &'static str, readers: String| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO visibility_rules
                     (id, repo_id, path_glob, mode, reader_dids, created_by, created_at)
                 VALUES ($1 || $2, $1, $2, 'b', $3, 'o', '2026-01-01T00:00:00Z')",
            )
            .bind(repo)
            .bind(glob)
            .bind(readers)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    insert(id.clone(), "/", format!(r#"["{key}"]"#)).await;
    insert(
        id.clone(),
        "/mixed",
        format!(r#"["did:web:b.example", "{key}", "{full}", "did:gitlawb:{key}"]"#),
    )
    .await;
    let untouched = [
        ("/empty", "[]".to_string()),
        ("/full", format!(r#"[ "{full}" ]"#)),
        ("/invalid", "not json".to_string()),
        ("/object", r#"{"a":"b"}"#.to_string()),
        ("/scalar", r#""zKey""#.to_string()),
        ("/nonstring", format!(r#"["{key}", 7]"#)),
    ];
    for (glob, readers) in &untouched {
        insert("other".to_string(), glob, readers.clone()).await;
    }
    assert_eq!(
        send(&state, &reader, "GET", &base, json!({})).await.0,
        404,
        "control: the stored bare key does not admit the reader before the upgrade"
    );
    let epoch = state.db.repo_policy_epoch(&id).await.unwrap();

    sqlx::query("DELETE FROM schema_migrations WHERE name = 'canonical_visibility_readers'")
        .execute(&pool)
        .await
        .unwrap();
    state.db.run_migrations().await.unwrap();

    let readers = |repo: String, glob: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT reader_dids FROM visibility_rules WHERE repo_id = $1 AND path_glob = $2",
            )
            .bind(repo)
            .bind(glob)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let parse = |s: String| serde_json::from_str::<Vec<String>>(&s).unwrap();
    assert_eq!(parse(readers(id.clone(), "/").await), vec![full.clone()]);
    assert_eq!(
        parse(readers(id.clone(), "/mixed").await),
        vec![
            "did:web:b.example".to_string(),
            full.clone(),
            format!("did:gitlawb:{key}"),
        ],
        "order kept, the duplicate dropped, other methods left alone"
    );
    for (glob, before) in untouched {
        assert_eq!(readers("other".to_string(), glob).await, before, "{glob}");
    }
    assert_eq!(
        state.db.repo_policy_epoch(&id).await.unwrap(),
        epoch + 1,
        "one bump for the repo, however many of its rules changed"
    );

    assert_eq!(send(&state, &reader, "GET", &base, json!({})).await.0, 200);
    assert!(listed(&state, &reader).await);
    assert_eq!(
        send(&state, &stranger, "GET", &base, json!({})).await.0,
        404
    );
}
