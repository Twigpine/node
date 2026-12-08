//! Outbound webhook delivery.
//!
//! Events fired:
//!   pull_request.opened   — PR created
//!   pull_request.reviewed — review submitted
//!   pull_request.merged   — PR merged
//!   pull_request.closed   — PR closed without merging
//!   push                  — branch pushed
//!
//! Payload headers:
//!   Content-Type: application/json
//!   X-Twigpine-Event: <event>
//!   X-Twigpine-Delivery: <uuid>
//!   X-Twigpine-Signature-256: sha256=<hmac-sha256-hex>  (only if secret set)

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};

use crate::db::Db;
use crate::state::AppState;
use twigpine_core::legacy_headers;

type HmacSha256 = Hmac<Sha256>;

const MAX_ADMITTED_EVENTS: usize = 64;
const MAX_ADMITTED_EVENTS_PER_REPO: usize = 8;
const MAX_ACTIVE_EVENTS: usize = 16;
const MAX_ACTIVE_EVENTS_PER_REPO: usize = 2;

pub(crate) struct WebhookDispatch {
    admitted: Arc<Semaphore>,
    active: Semaphore,
    repos: Mutex<HashMap<String, RepoDispatch>>,
}

struct RepoDispatch {
    admitted: usize,
    active: Arc<Semaphore>,
}

impl Default for WebhookDispatch {
    fn default() -> Self {
        Self {
            admitted: Arc::new(Semaphore::new(MAX_ADMITTED_EVENTS)),
            active: Semaphore::new(MAX_ACTIVE_EVENTS),
            repos: Mutex::new(HashMap::new()),
        }
    }
}

pub(crate) struct WebhookAdmission {
    dispatch: Arc<WebhookDispatch>,
    repo_id: String,
    repo_active: Arc<Semaphore>,
    _admitted: OwnedSemaphorePermit,
}

impl WebhookDispatch {
    /// Admit events, including queued work, before allocating a background task.
    /// On overload drop the new event; never wait in the request or push tail.
    pub(crate) fn admit(self: &Arc<Self>, repo_id: &str) -> Option<WebhookAdmission> {
        let result = self.try_admit(repo_id);
        if result.is_none() {
            crate::metrics::record_webhook_event_dropped();
        }
        result
    }

    fn try_admit(self: &Arc<Self>, repo_id: &str) -> Option<WebhookAdmission> {
        let admitted = self.admitted.clone().try_acquire_owned().ok()?;
        let mut repos = self.repos.lock().unwrap_or_else(|e| e.into_inner());
        let repo = repos
            .entry(repo_id.to_owned())
            .or_insert_with(|| RepoDispatch {
                admitted: 0,
                active: Arc::new(Semaphore::new(MAX_ACTIVE_EVENTS_PER_REPO)),
            });
        if repo.admitted == MAX_ADMITTED_EVENTS_PER_REPO {
            return None;
        }
        repo.admitted += 1;
        Some(WebhookAdmission {
            dispatch: self.clone(),
            repo_id: repo_id.to_owned(),
            repo_active: repo.active.clone(),
            _admitted: admitted,
        })
    }
}

impl WebhookAdmission {
    async fn activate(&self) -> (SemaphorePermit<'_>, SemaphorePermit<'_>) {
        // A repo waiting on its own cap must not occupy a global active slot.
        let repo = self.repo_active.acquire().await.expect("never closed");
        let global = self.dispatch.active.acquire().await.expect("never closed");
        (repo, global)
    }
}

impl Drop for WebhookAdmission {
    fn drop(&mut self) {
        let mut repos = self
            .dispatch
            .repos
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let repo = repos.get_mut(&self.repo_id).expect("admitted repo");
        repo.admitted -= 1;
        if repo.admitted == 0 {
            repos.remove(&self.repo_id);
        }
    }
}

/// Compute `sha256=<hex>` HMAC signature for a webhook payload.
fn sign_payload(secret: &str, payload: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(payload);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// What the signing step decided for one hook. Keeping this a decision (not a
/// bare `Option`) lets the delivery path tell "hook has no secret" (send
/// unsigned) apart from "hook has a secret that could not be opened" (withhold:
/// an unsigned POST would present a broken hook as working while the ledger
/// marks the event delivered).
enum SigningOutcome {
    NoSecret,
    Signed(String),
    Withhold,
}

fn signing_decision(
    secret_key: &[u8; 32],
    secret: Option<&crate::webhook_secret::WebhookSecret>,
    bytes: &[u8],
) -> SigningOutcome {
    match secret {
        None => SigningOutcome::NoSecret,
        Some(s) => match crate::webhook_secret::reveal(secret_key, s) {
            Some(plain) => SigningOutcome::Signed(sign_payload(&plain, bytes)),
            None => SigningOutcome::Withhold,
        },
    }
}

/// Fire webhooks for `event` on `repo_id`, without waiting for queue space.
pub fn fire_event(state: &AppState, repo_id: &str, event: &str, payload: serde_json::Value) {
    if let Some(admission) = state.webhook_dispatch.admit(repo_id) {
        fire_event_occurrence(state, admission, event, payload, None);
    }
}

pub(crate) fn fire_tracked_pr_merge(state: &AppState, repo_id: &str, payload: serde_json::Value) {
    if let Some(admission) = state.webhook_dispatch.admit(repo_id) {
        state.pr_merge_tasks.spawn(deliver_admitted(
            state.clone(),
            admission,
            "pull_request.merged".into(),
            payload,
            None,
            None,
        ));
    }
}

pub(crate) fn fire_event_occurrence(
    state: &AppState,
    admission: WebhookAdmission,
    event: &str,
    payload: serde_json::Value,
    occurrence: Option<(&str, &str)>,
) {
    tokio::spawn(deliver_admitted(
        state.clone(),
        admission,
        event.into(),
        payload,
        occurrence.map(|(request, reference)| (request.into(), reference.into())),
        None,
    ));
}

/// Variant for durable outbox: only spawn HTTP POST for previously claimed hooks.
pub(crate) fn fire_event_occurrence_with_claimed_hooks(
    state: &AppState,
    admission: WebhookAdmission,
    event: &str,
    payload: serde_json::Value,
    occurrence: (&str, &str),
    claimed_hooks: Vec<crate::db::Webhook>,
) {
    tokio::spawn(deliver_admitted(
        state.clone(),
        admission,
        event.into(),
        payload,
        Some((occurrence.0.into(), occurrence.1.into())),
        Some(claimed_hooks),
    ));
}

async fn deliver_admitted(
    state: AppState,
    admission: WebhookAdmission,
    event: String,
    payload: serde_json::Value,
    occurrence: Option<(String, String)>,
    claimed_hooks: Option<Vec<crate::db::Webhook>>,
) {
    let _active = admission.activate().await;
    fire_event_async_occurrence(
        &state,
        &admission.repo_id,
        &event,
        payload,
        occurrence
            .as_ref()
            .map(|(request, reference)| (request.as_str(), reference.as_str())),
        claimed_hooks,
    )
    .await;
}

/// Claim webhook delivery before spawning HTTP POST.
/// Returns `Some(hook rows)` successfully claimed, or `None` when the hook
/// list itself could not be read (transient DB error, unknown membership).
/// A `None` caller must fall back to best-effort send rather than dropping
/// the delivery: children are still deleted downstream, so an empty claim
/// set on DB error would lose the webhook permanently.
/// This synchronous claim phase must be awaited before child deletion to prevent
/// permanent webhook loss on crash between deletion and claim.
pub(crate) async fn claim_webhook_delivery_before_spawn(
    db: &Db,
    admission: &WebhookAdmission,
    event: &str,
    occurrence: (&str, &str),
) -> Option<Vec<crate::db::Webhook>> {
    let repo_id = admission.repo_id.as_str();
    let (req, reference) = occurrence;
    let mut claimed_hooks = Vec::new();

    let hooks = match db.list_webhooks_for_event(repo_id, event).await {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(err = %e, "failed to list webhooks for event {event}");
            return None;
        }
    };

    for hook in hooks {
        let delivery_id = crate::db::deterministic_id(&["webhook", req, reference, &hook.id]);
        match db
            .claim_webhook_delivery(&delivery_id, req, repo_id, event)
            .await
        {
            Ok(true) => claimed_hooks.push(hook),
            Ok(false) => continue, // Already claimed
            // Send fallback (legacy best-effort): a transient claim
            // error must not drop the delivery while children are
            // still deleted. The in-task claimer this replaced sent
            // anyway on claim error; keep that here.
            Err(e) => {
                tracing::warn!(err = %e, hook_id = %hook.id, "webhook claim failed; sending anyway");
                claimed_hooks.push(hook);
            }
        }
    }
    Some(claimed_hooks)
}

async fn fire_event_async_occurrence(
    state: &AppState,
    repo_id: &str,
    event: &str,
    payload: serde_json::Value,
    occurrence: Option<(&str, &str)>,
    claimed_hooks: Option<Vec<crate::db::Webhook>>,
) {
    let db = &state.db;
    // A caller that already claimed deliveries hands the claimed hook rows
    // through; the send path must not re-list, because a list failure here
    // would silently drop deliveries already claimed in the ledger.
    let already_claimed = claimed_hooks.is_some();
    let hooks = match claimed_hooks {
        Some(h) => h,
        None => match db.list_webhooks_for_event(repo_id, event).await {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(err = %e, "failed to list webhooks for event {event}");
                return;
            }
        },
    };

    if hooks.is_empty() {
        return;
    }

    let payload_bytes = match serde_json::to_vec(&payload) {
        Ok(b) => Bytes::from(b),
        Err(e) => {
            tracing::warn!(err = %e, "failed to serialize webhook payload");
            return;
        }
    };

    for hook in hooks {
        // Stable occurrence delivery key when request context exists;
        // random UUID otherwise (legacy callers without occurrence).
        let delivery_id = match occurrence {
            Some((req, reference)) => {
                let id = crate::db::deterministic_id(&["webhook", req, reference, &hook.id]);
                if !already_claimed
                    && matches!(
                        db.claim_webhook_delivery(&id, req, repo_id, event).await,
                        Ok(false)
                    )
                {
                    continue;
                }
                id
            }
            None => uuid::Uuid::new_v4().to_string(),
        };
        deliver_hook(state, &hook, event, &delivery_id, payload_bytes.clone()).await;
    }
}

async fn deliver_hook(
    state: &AppState,
    hook: &crate::db::Webhook,
    event: &str,
    delivery_id: &str,
    bytes: Bytes,
) {
    // Policy skip, not a delivery failure: the stored URL predates the
    // create-time gate. The "invalid_url" label is documented on
    // record_webhook_delivery in metrics.rs.
    if !crate::api::peers::is_public_http_url(&hook.url) {
        crate::metrics::record_webhook_delivery("invalid_url");
        tracing::warn!(
            url = %hook.url,
            event,
            "webhook delivery skipped: stored URL is not a public http(s) target"
        );
        return;
    }

    // Open the secret only at signing time; at rest it stays sealed.
    let signature = match signing_decision(&state.webhook_secret_key, hook.secret.as_ref(), &bytes)
    {
        SigningOutcome::NoSecret => None,
        SigningOutcome::Signed(sig) => Some(sig),
        // A hook that HAS a secret must sign with it or not deliver at
        // all: `reveal` returning None means the stored value could
        // not be opened (a foreign or rotated key, a truncated
        // ciphertext), and sending unsigned would present a broken
        // hook as a working one while the ledger marks the event
        // delivered. The row stays pending, like a network error, so
        // a fixed key can still land it.
        SigningOutcome::Withhold => {
            crate::metrics::record_webhook_delivery("secret_unopenable");
            tracing::warn!(
                hook_id = %hook.id,
                delivery_id,
                "webhook secret could not be opened; delivery withheld"
            );
            return;
        }
    };

    let mut req = state
        .http_client
        .post(&hook.url)
        .header("Content-Type", "application/json")
        .body(bytes);
    // Every header goes out under its current name and the name it had
    // before the rename: receivers verify the signature header by
    // name, and they are not ours to update.
    for (name, value) in delivery_headers(event, delivery_id, signature.as_deref()) {
        req = req.header(name, value);
    }

    match req.send().await {
        Ok(resp) => {
            let result_label = if resp.status().is_success() {
                "ok"
            } else {
                "http_error"
            };
            crate::metrics::record_webhook_delivery(result_label);
            // Any HTTP response proves the delivery fired; mark
            // sent so the ledger never claims an unsent delivery.
            // Network errors stay pending for stale-reclaim.
            let _ = state.db.mark_webhook_sent(delivery_id).await;
            tracing::info!(
                url = %hook.url,
                event,
                status = %resp.status(),
                "webhook delivered"
            )
        }
        Err(e) => {
            crate::metrics::record_webhook_delivery("network_error");
            tracing::warn!(
                url = %hook.url,
                event,
                err = %e,
                "webhook delivery failed"
            )
        }
    }
}

/// The headers one delivery carries: each under its current name and under
/// the name it had before the rename, with the same value. The signature pair
/// is present only when the hook has a secret.
fn delivery_headers<'a>(
    event: &'a str,
    delivery_id: &'a str,
    signature: Option<&'a str>,
) -> Vec<(&'static str, &'a str)> {
    let mut headers = Vec::with_capacity(6);
    for (pair, value) in [
        (legacy_headers::WEBHOOK_EVENT, Some(event)),
        (legacy_headers::WEBHOOK_DELIVERY, Some(delivery_id)),
        (legacy_headers::WEBHOOK_SIGNATURE, signature),
    ] {
        if let Some(value) = value {
            headers.push((pair.0, value));
            headers.push((pair.1, value));
        }
    }
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn webhook_bounds_queued_and_active_work() {
        let dispatch = Arc::new(WebhookDispatch::default());
        let admitted: Vec<_> = (0..MAX_ADMITTED_EVENTS_PER_REPO)
            .map(|_| dispatch.admit("busy-repo").unwrap())
            .collect();
        assert!(dispatch.admit("busy-repo").is_none());

        let other: Vec<_> = (0..MAX_ADMITTED_EVENTS - admitted.len())
            .map(|i| dispatch.admit(&format!("repo-{i}")).unwrap())
            .collect();
        assert!(dispatch.admit("new-repo").is_none());

        let mut active = Vec::new();
        for admission in admitted.iter().take(MAX_ACTIVE_EVENTS_PER_REPO) {
            active.push(admission.activate().await);
        }
        let per_repo_waiter = admitted[MAX_ACTIVE_EVENTS_PER_REPO].activate();
        tokio::pin!(per_repo_waiter);
        assert!(futures::poll!(&mut per_repo_waiter).is_pending());

        // The blocked repo doesn't hold a global active slot.
        for admission in other.iter().take(MAX_ACTIVE_EVENTS - active.len()) {
            let activation = admission.activate();
            tokio::pin!(activation);
            let std::task::Poll::Ready(permits) = futures::poll!(&mut activation) else {
                panic!("repo waiter occupied a global slot");
            };
            active.push(permits);
        }
        {
            let global_waiter = other[MAX_ACTIVE_EVENTS - MAX_ACTIVE_EVENTS_PER_REPO].activate();
            tokio::pin!(global_waiter);
            assert!(futures::poll!(&mut global_waiter).is_pending());
        }
        drop(active);
        drop(per_repo_waiter.await);
        drop(other);
        assert!(dispatch.admit("new-repo").is_some());
        assert!(dispatch.admit("busy-repo").is_none());
    }

    #[sqlx::test]
    async fn webhook_bounds_tracked_delivery_burst(pool: sqlx::PgPool) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let mut state = crate::test_support::test_state(pool).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        state.http_client = Arc::new(
            reqwest::Client::builder()
                .no_proxy()
                .resolve("webhook.example", addr)
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap(),
        );
        state
            .db
            .create_webhook(&crate::db::Webhook {
                id: "burst-hook".into(),
                repo_id: "burst-repo".into(),
                url: format!("http://webhook.example:{}", addr.port()),
                secret: None,
                events: vec!["pull_request.merged".into()],
                created_by_did: "did:key:test".into(),
                created_at: chrono::Utc::now().to_rfc3339(),
                active: true,
            })
            .await
            .unwrap();

        let attempts = Arc::new(AtomicUsize::new(0));
        let app = axum::Router::new().route(
            "/",
            axum::routing::post({
                let attempts = attempts.clone();
                move || {
                    attempts.fetch_add(1, Ordering::Relaxed);
                    async { axum::http::StatusCode::INTERNAL_SERVER_ERROR }
                }
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        // No yield between submissions: the current-thread test runtime cannot
        // start the workers (or free queue slots) until all are submitted.
        for _ in 0..16 {
            fire_tracked_pr_merge(&state, "burst-repo", serde_json::json!({}));
        }
        tokio::time::timeout(
            Duration::from_secs(10),
            crate::drain_pr_merges(&state.pr_merge_tasks, Duration::ZERO),
        )
        .await
        .unwrap();
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            8,
            "burst exceeded repository admission"
        );

        fire_tracked_pr_merge(&state, "burst-repo", serde_json::json!({}));
        tokio::time::timeout(
            Duration::from_secs(10),
            crate::drain_pr_merges(&state.pr_merge_tasks, Duration::ZERO),
        )
        .await
        .unwrap();
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            9,
            "failed deliveries leaked capacity"
        );
        server.abort();
    }

    #[test]
    fn a_delivery_carries_every_header_under_both_names() {
        let signed = delivery_headers("push", "d-1", Some("sha256=abc"));
        assert_eq!(
            signed,
            vec![
                ("X-Twigpine-Event", "push"),
                ("X-Gitlawb-Event", "push"),
                ("X-Twigpine-Delivery", "d-1"),
                ("X-Gitlawb-Delivery", "d-1"),
                ("X-Twigpine-Signature-256", "sha256=abc"),
                ("X-Gitlawb-Signature-256", "sha256=abc"),
            ]
        );
        // No secret: no signature header under either name.
        let unsigned = delivery_headers("push", "d-1", None);
        assert_eq!(unsigned.len(), 4);
        assert!(unsigned.iter().all(|(name, _)| !name.contains("Signature")));
    }
    use rand::Rng;

    fn key() -> [u8; 32] {
        chacha20poly1305::aead::OsRng.gen()
    }

    /// A hook with no secret delivers unsigned, as before.
    #[test]
    fn signing_decision_no_secret_is_unsigned() {
        assert!(matches!(
            signing_decision(&key(), None, b"{}"),
            SigningOutcome::NoSecret
        ));
    }

    /// A sealed secret that opens signs with the revealed plaintext.
    #[test]
    fn signing_decision_sealed_secret_signs() {
        let k = key();
        let sealed =
            crate::webhook_secret::WebhookSecret::new(crate::webhook_secret::seal(&k, "topsecret"));
        match signing_decision(&k, Some(&sealed), b"{}") {
            SigningOutcome::Signed(sig) => {
                assert_eq!(sig, sign_payload("topsecret", b"{}"))
            }
            _ => panic!("an openable sealed secret must produce a signature"),
        }
    }

    /// A stored value that carries the sealed prefix but cannot be opened
    /// (foreign key, truncated ciphertext) must withhold, never send unsigned.
    #[test]
    fn signing_decision_unopenable_secret_withholds() {
        let garbage =
            crate::webhook_secret::WebhookSecret::new("enc:v1:bm90LWNoaXBoZXJ0ZXh0".to_string());
        assert!(matches!(
            signing_decision(&key(), Some(&garbage), b"{}"),
            SigningOutcome::Withhold
        ));
    }

    /// A legacy plaintext value signs with itself unchanged.
    #[test]
    fn signing_decision_legacy_plaintext_signs() {
        let legacy = crate::webhook_secret::WebhookSecret::new("plainsecret".to_string());
        match signing_decision(&key(), Some(&legacy), b"{}") {
            SigningOutcome::Signed(sig) => {
                assert_eq!(sig, sign_payload("plainsecret", b"{}"))
            }
            _ => panic!("legacy plaintext must keep signing"),
        }
    }
}
