use std::sync::Arc;
use std::time::Duration;

use futures::{stream, StreamExt};
use serde::{Deserialize, Serialize};
use twigpine_core::did::Did;
use twigpine_core::identity::{Keypair, Signed};
use uuid::Uuid;

use crate::db::{Db, MirrorVisibilityTarget};

const VERSION: u8 = 1;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RECEIPT_BYTES: usize = 1024;
const SWEEP_BATCH: i64 = 32;
const SWEEP_CONCURRENCY: usize = 8;

#[derive(Deserialize)]
pub(crate) struct Challenge {
    pub(crate) nonce: Uuid,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Policy {
    nonce: Uuid,
    repo: String,
    restricted: bool,
    version: u8,
}

pub(crate) fn receipt(
    nonce: Uuid,
    repo: String,
    restricted: bool,
    signer: &Keypair,
) -> twigpine_core::Result<Signed<Policy>> {
    Signed::new(
        Policy {
            nonce,
            repo,
            restricted,
            version: VERSION,
        },
        signer,
    )
}

pub(crate) async fn probe(
    client: &reqwest::Client,
    origin_url: &str,
    origin_node_did: &str,
    repo: &str,
) -> Option<bool> {
    let did: Did = origin_node_did.parse().ok()?;
    let key = did.decode_did_key().ok()?;
    let nonce = Uuid::new_v4();
    let url = format!(
        "{}/api/v1/repos/{repo}/mirror-visibility",
        origin_url.trim_end_matches('/')
    );
    let resp = client
        .get(url)
        .query(&[("nonce", nonce)])
        .timeout(PROBE_TIMEOUT)
        .send()
        .await
        .ok()?;
    let restricted = match resp.status() {
        reqwest::StatusCode::OK => false,
        reqwest::StatusCode::NOT_FOUND => true,
        _ => return None,
    };
    let receipt: Signed<Policy> = crate::sync::read_peer_json(resp, MAX_RECEIPT_BYTES)
        .await
        .ok()?;
    let policy = &receipt.payload;
    if receipt.signer != did
        || policy.version != VERSION
        || policy.nonce != nonce
        || policy.repo != repo
        || policy.restricted != restricted
        || receipt.verify(&key).is_err()
    {
        return None;
    }
    Some(restricted)
}

pub(crate) async fn refresh(
    db: &Db,
    client: &reqwest::Client,
    target: &MirrorVisibilityTarget,
) -> anyhow::Result<()> {
    let repo = crate::db::normalize_repo_slug(&target.id);
    if crate::git::repo_store::validate_repo_slug(&repo).is_ok() {
        if let Some(blocked) = probe(client, &target.http_url, &target.origin_node_did, &repo).await
        {
            db.record_mirror_visibility(target, blocked).await?;
        }
    }
    Ok(())
}

fn allowed_origin(url: &str) -> bool {
    if url.contains('\\') {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(url) else {
        return false;
    };
    matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.host_str().is_some_and(|host| {
            host.trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .map_or(true, crate::api::peers::mirror_upstream_ip_permitted)
        })
}

pub(crate) fn start(db: Arc<Db>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    tokio::spawn(async move {
        let client = crate::sync::build_sync_http_client();
        let mut cursor = String::new();
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if let Err(err) = sweep(&db, &client, &mut cursor).await {
                        tracing::warn!(%err, "mirror visibility sweep failed");
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
            }
        }
    });
}

async fn sweep(db: &Db, client: &reqwest::Client, cursor: &mut String) -> anyhow::Result<()> {
    let targets = db
        .mirror_visibility_targets(cursor, false, SWEEP_BATCH)
        .await?;
    if targets.len() < SWEEP_BATCH as usize {
        cursor.clear();
    } else if let Some(last) = targets.last() {
        cursor.clone_from(&last.id);
    }
    stream::iter(targets)
        .for_each_concurrent(SWEEP_CONCURRENCY, |target| async move {
            if allowed_origin(&target.http_url) {
                if let Err(err) = refresh(db, client, &target).await {
                    tracing::warn!(repo = %target.id, %err, "cannot update mirror visibility");
                }
            }
        })
        .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Query;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::{routing::get, Json, Router};
    use sqlx::PgPool;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[sqlx::test]
    async fn mirror_visibility_preserves_last_verified_policy_without_ref_updates(pool: PgPool) {
        let state = crate::test_support::test_state(pool).await;
        let db = &state.db;
        let signer = Keypair::generate();
        let did = signer.did().to_string();
        let mode = Arc::new(AtomicUsize::new(0));
        let app = Router::new().route(
            "/api/v1/repos/zOwner/hello/mirror-visibility",
            get({
                let mode = mode.clone();
                move |Query(challenge): Query<Challenge>| {
                    let signer = signer.clone();
                    let mode = mode.load(Ordering::SeqCst);
                    async move {
                        let restricted = mode != 4;
                        let status = if restricted {
                            StatusCode::NOT_FOUND
                        } else {
                            StatusCode::OK
                        };
                        let (nonce, signer) = match mode {
                            0 => return StatusCode::NOT_FOUND.into_response(),
                            1 => (challenge.nonce, Keypair::generate()),
                            2 => (Uuid::new_v4(), signer),
                            5 => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
                            _ => (challenge.nonce, signer),
                        };
                        (
                            status,
                            Json(
                                receipt(nonce, "zOwner/hello".into(), restricted, &signer).unwrap(),
                            ),
                        )
                            .into_response()
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let host = "mirror-origin.example.com";
        let url = format!("http://{host}:{}", addr.port());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        db.upsert_peer(&did, &url, crate::db::PeerWriteAuthority::Proven(&did))
            .await
            .unwrap();
        db.upsert_mirror_repo_with_origin("zOwner", "hello", "/cached", None, false, Some(&did))
            .await
            .unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .resolve(host, addr)
            .build()
            .unwrap();
        for (response, blocked) in [
            (0, false),
            (1, false),
            (2, false),
            (3, true),
            (5, true),
            (4, false),
        ] {
            mode.store(response, Ordering::SeqCst);
            let targets = db
                .mirror_visibility_targets("", false, SWEEP_BATCH)
                .await
                .unwrap();
            assert_eq!(targets.len(), 1);
            refresh(db, &client, &targets[0]).await.unwrap();
            assert_eq!(
                db.is_repo_quarantined("zOwner/hello").await.unwrap(),
                blocked
            );
        }

        let older = db
            .mirror_visibility_targets("", false, SWEEP_BATCH)
            .await
            .unwrap();
        let newer = db
            .mirror_visibility_targets("", false, SWEEP_BATCH)
            .await
            .unwrap();
        db.record_mirror_visibility(&newer[0], true).await.unwrap();
        db.record_mirror_visibility(&older[0], false).await.unwrap();
        assert!(db.is_repo_quarantined("zOwner/hello").await.unwrap());

        db.set_repo_quarantine("zOwner/hello", true).await.unwrap();
        let targets = db
            .mirror_visibility_targets("", false, SWEEP_BATCH)
            .await
            .unwrap();
        refresh(db, &client, &targets[0]).await.unwrap();
        assert!(db.is_repo_quarantined("zOwner/hello").await.unwrap());
        db.set_repo_quarantine("zOwner/hello", false).await.unwrap();
        assert!(!db.is_repo_quarantined("zOwner/hello").await.unwrap());
        server.abort();
    }
}
