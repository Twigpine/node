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
use futures::{stream, StreamExt};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::sync::{Semaphore, SemaphorePermit};

use crate::db::{Db, Webhook, WebhookClaim};
use crate::state::AppState;
use twigpine_core::legacy_headers;

type HmacSha256 = Hmac<Sha256>;

const MAX_ADMITTED_EVENTS: usize = 64;
const MAX_ADMITTED_EVENTS_PER_REPO: usize = 8;
const MAX_ACTIVE_REQUESTS: usize = 16;
const MAX_ACTIVE_REQUESTS_PER_REPO: usize = 2;

pub(crate) struct WebhookDispatch {
    queue: Mutex<AdmissionQueue>,
    active: Semaphore,
}

#[derive(Default)]
struct AdmissionQueue {
    admitted: usize,
    repos: HashMap<String, RepoDispatch>,
}

struct RepoDispatch {
    admitted: usize,
    active: Arc<Semaphore>,
}

impl Default for WebhookDispatch {
    fn default() -> Self {
        Self {
            queue: Mutex::default(),
            active: Semaphore::new(MAX_ACTIVE_REQUESTS),
        }
    }
}

pub(crate) struct WebhookAdmission {
    dispatch: Arc<WebhookDispatch>,
    repo_id: String,
    repo_active: Arc<Semaphore>,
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
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        if queue
            .repos
            .get(repo_id)
            .is_some_and(|repo| repo.admitted == MAX_ADMITTED_EVENTS_PER_REPO)
            || queue.admitted == MAX_ADMITTED_EVENTS
        {
            return None;
        }
        queue.admitted += 1;
        debug_assert!(
            queue.admitted <= MAX_ADMITTED_EVENTS,
            "admitted webhook events {} exceeded cap {}",
            queue.admitted,
            MAX_ADMITTED_EVENTS
        );
        let repo = queue
            .repos
            .entry(repo_id.to_owned())
            .or_insert_with(|| RepoDispatch {
                admitted: 0,
                active: Arc::new(Semaphore::new(MAX_ACTIVE_REQUESTS_PER_REPO)),
            });
        repo.admitted += 1;
        debug_assert!(
            repo.admitted <= MAX_ADMITTED_EVENTS_PER_REPO,
            "repo {repo_id} admitted {} webhook events, cap {}",
            repo.admitted,
            MAX_ADMITTED_EVENTS_PER_REPO
        );
        Some(WebhookAdmission {
            dispatch: self.clone(),
            repo_id: repo_id.to_owned(),
            repo_active: repo.active.clone(),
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
        let mut queue = self
            .dispatch
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        queue.admitted -= 1;
        let repo = queue.repos.get_mut(&self.repo_id).expect("admitted repo");
        repo.admitted -= 1;
        if repo.admitted == 0 {
            queue.repos.remove(&self.repo_id);
        }
    }
}

pub(crate) struct QueuedHook {
    hook: Webhook,
    claim: Option<WebhookClaim>,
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
/// `payload` runs only once the event is admitted, so a shed event builds nothing.
pub fn fire_event(
    state: &AppState,
    repo_id: &str,
    event: &str,
    payload: impl FnOnce() -> serde_json::Value,
) {
    if let Some(admission) = state.webhook_dispatch.admit(repo_id) {
        fire_event_occurrence(state, admission, event, payload(), None);
    }
}

/// `payload` runs only once the event is admitted, as in [`fire_event`].
pub(crate) fn fire_tracked_pr_merge(
    state: &AppState,
    repo_id: &str,
    payload: impl FnOnce() -> serde_json::Value,
) {
    if let Some(admission) = state.webhook_dispatch.admit(repo_id) {
        state.pr_merge_tasks.spawn(deliver_admitted(
            state.clone(),
            admission,
            "pull_request.merged".into(),
            payload(),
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

/// Variant for durable outbox: use the hook snapshot taken during claiming.
pub(crate) fn fire_event_occurrence_with_claimed_hooks(
    state: &AppState,
    admission: WebhookAdmission,
    event: &str,
    payload: serde_json::Value,
    occurrence: (&str, &str),
    claimed_hooks: Vec<QueuedHook>,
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
    claimed_hooks: Option<Vec<QueuedHook>>,
) {
    fire_event_async_occurrence(
        &state,
        &admission,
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
/// Returns the hook rows and their claims. The worker retries any claim
/// that failed with a database error. `None` means the hook list could not
/// be read and the worker must retry listing before claiming.
/// This synchronous claim phase must be awaited before child deletion to prevent
/// permanent webhook loss on crash between deletion and claim.
pub(crate) async fn claim_webhook_delivery_before_spawn(
    db: &Db,
    admission: &WebhookAdmission,
    event: &str,
    occurrence: (&str, &str),
) -> Option<Vec<QueuedHook>> {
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
            Ok(Some(claim)) => claimed_hooks.push(QueuedHook {
                hook,
                claim: Some(claim),
            }),
            Ok(None) => continue, // Already claimed
            Err(e) => {
                tracing::warn!(err = %e, hook_id = %hook.id, "webhook claim failed; will retry before sending");
                claimed_hooks.push(QueuedHook { hook, claim: None });
            }
        }
    }
    Some(claimed_hooks)
}

async fn fire_event_async_occurrence(
    state: &AppState,
    admission: &WebhookAdmission,
    event: &str,
    payload: serde_json::Value,
    occurrence: Option<(&str, &str)>,
    claimed_hooks: Option<Vec<QueuedHook>>,
) {
    let db = &state.db;
    let repo_id = admission.repo_id.as_str();
    // A caller that already claimed deliveries hands the claimed hook rows
    // through; the send path must not re-list, because a list failure here
    // would silently drop deliveries already claimed in the ledger.
    let hooks = match claimed_hooks {
        Some(h) => h,
        None => {
            let _listing = admission.activate().await;
            match db.list_webhooks_for_event(repo_id, event).await {
                Ok(h) => h
                    .into_iter()
                    .map(|hook| QueuedHook { hook, claim: None })
                    .collect(),
                Err(e) => {
                    tracing::warn!(err = %e, "failed to list webhooks for event {event}");
                    return;
                }
            }
        }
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

    stream::iter(hooks)
        .for_each_concurrent(MAX_ACTIVE_REQUESTS_PER_REPO, |hook| {
            let payload_bytes = &payload_bytes;
            async move {
                let _active = admission.activate().await;
                deliver_hook(
                    state,
                    hook,
                    repo_id,
                    event,
                    occurrence,
                    payload_bytes.clone(),
                )
                .await;
            }
        })
        .await;
}

async fn deliver_hook(
    state: &AppState,
    QueuedHook { hook, claim }: QueuedHook,
    repo_id: &str,
    event: &str,
    occurrence: Option<(&str, &str)>,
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

    let delivery_id = match occurrence {
        Some((request, reference)) => {
            crate::db::deterministic_id(&["webhook", request, reference, &hook.id])
        }
        None => uuid::Uuid::new_v4().to_string(),
    };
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
                delivery_id = %delivery_id,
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
    for (name, value) in delivery_headers(event, &delivery_id, signature.as_deref()) {
        req = req.header(name, value);
    }

    let claim = if let Some((request, _)) = occurrence {
        let claimed = match claim {
            Some(claim) => state.db.start_webhook_delivery(&delivery_id, claim).await,
            None => {
                state
                    .db
                    .claim_webhook_delivery(&delivery_id, request, repo_id, event)
                    .await
            }
        };
        match claimed {
            Ok(Some(claim)) => Some(claim),
            Ok(None) => return,
            Err(err) => {
                tracing::warn!(%err, %delivery_id, "could not establish webhook claim; delivery withheld");
                return;
            }
        }
    } else {
        None
    };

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
            if let Some(claim) = claim {
                let _ = state.db.mark_webhook_sent(&delivery_id, claim).await;
            }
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

        let mut other: Vec<_> = (0..MAX_ADMITTED_EVENTS - admitted.len() - 1)
            .map(|i| dispatch.admit(&format!("repo-{i}")).unwrap())
            .collect();
        assert!(dispatch.admit("busy-repo").is_none());
        other.push(dispatch.admit("last-slot").unwrap());
        assert!(dispatch.admit("new-repo").is_none());

        let mut active = Vec::new();
        for admission in admitted.iter().take(MAX_ACTIVE_REQUESTS_PER_REPO) {
            active.push(admission.activate().await);
        }
        let per_repo_waiter = admitted[MAX_ACTIVE_REQUESTS_PER_REPO].activate();
        tokio::pin!(per_repo_waiter);
        assert!(futures::poll!(&mut per_repo_waiter).is_pending());

        // The blocked repo doesn't hold a global active slot.
        for admission in other.iter().take(MAX_ACTIVE_REQUESTS - active.len()) {
            let activation = admission.activate();
            tokio::pin!(activation);
            let std::task::Poll::Ready(permits) = futures::poll!(&mut activation) else {
                panic!("repo waiter occupied a global slot");
            };
            active.push(permits);
        }
        {
            let global_waiter =
                other[MAX_ACTIVE_REQUESTS - MAX_ACTIVE_REQUESTS_PER_REPO].activate();
            tokio::pin!(global_waiter);
            assert!(futures::poll!(&mut global_waiter).is_pending());
        }
        drop(active);
        drop(per_repo_waiter.await);
        drop(other);
        assert!(dispatch.admit("new-repo").is_some());
        assert!(dispatch.admit("busy-repo").is_none());
    }

    #[tokio::test]
    async fn webhook_payload_is_built_only_after_admission() {
        let state = crate::test_support::test_state_lazy();
        let held: Vec<_> = (0..MAX_ADMITTED_EVENTS_PER_REPO)
            .map(|_| state.webhook_dispatch.admit("busy-repo").unwrap())
            .collect();
        let built = std::cell::Cell::new(0);
        let payload = || {
            built.set(built.get() + 1);
            serde_json::json!({})
        };
        fire_event(&state, "busy-repo", "pull_request.opened", payload);
        fire_tracked_pr_merge(&state, "busy-repo", payload);
        assert_eq!(built.get(), 0, "a shed event must not build its payload");

        drop(held);
        fire_event(&state, "busy-repo", "pull_request.opened", payload);
        assert_eq!(built.get(), 1);
    }

    async fn test_receiver(pool: sqlx::PgPool) -> (AppState, tokio::net::TcpListener) {
        let mut state = crate::test_support::test_state(pool).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        state.http_client = Arc::new(
            reqwest::Client::builder()
                .no_proxy()
                .resolve("webhook.example", listener.local_addr().unwrap())
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap(),
        );
        (state, listener)
    }

    async fn add_test_hook(
        state: &AppState,
        listener: &tokio::net::TcpListener,
        ordinal: u32,
        event: &str,
    ) {
        let port = listener.local_addr().unwrap().port();
        state
            .db
            .create_webhook(&Webhook {
                id: ordinal.to_string(),
                repo_id: "repo".into(),
                url: format!("http://webhook.example:{port}/{ordinal}"),
                secret: None,
                events: vec![event.into()],
                created_by_did: "did:key:test".into(),
                created_at: format!("2026-01-01T00:00:{ordinal:02}Z"),
                active: true,
            })
            .await
            .unwrap();
    }

    #[sqlx::test]
    async fn webhook_review_reclaimed_worker_cannot_send_stale_claim(pool: sqlx::PgPool) {
        let (state, listener) = test_receiver(pool).await;
        add_test_hook(&state, &listener, 1, "push").await;
        let (received, mut attempts) = tokio::sync::mpsc::unbounded_channel();
        let app = axum::Router::new().route(
            "/1",
            axum::routing::post(
                move |headers: axum::http::HeaderMap,
                      axum::Json(payload): axum::Json<serde_json::Value>| {
                    received
                        .send((
                            headers["x-twigpine-delivery"].to_str().unwrap().to_owned(),
                            payload,
                        ))
                        .unwrap();
                    async { axum::http::StatusCode::NO_CONTENT }
                },
            ),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let event = "push";
        let occurrence = ("request", "refs/heads/main");
        let first = state.webhook_dispatch.admit("repo").unwrap();
        let original = claim_webhook_delivery_before_spawn(&state.db, &first, event, occurrence)
            .await
            .unwrap();
        assert_eq!(original.len(), 1);

        let id = crate::db::deterministic_id(&["webhook", occurrence.0, occurrence.1, "1"]);
        sqlx::query("UPDATE webhook_deliveries SET created_at = '2000-01-01T00:00:00+00:00' WHERE delivery_id = $1")
            .bind(&id).execute(state.db.pool()).await.unwrap();
        let second = state.webhook_dispatch.admit("repo").unwrap();
        let replacement =
            claim_webhook_delivery_before_spawn(&state.db, &second, event, occurrence)
                .await
                .unwrap();
        assert_eq!(replacement.len(), 1);

        for (admission, hooks, attempt) in [(first, original, 1), (second, replacement, 2)] {
            deliver_admitted(
                state.clone(),
                admission,
                event.into(),
                serde_json::json!({"attempt": attempt}),
                Some((occurrence.0.into(), occurrence.1.into())),
                Some(hooks),
            )
            .await;
        }
        assert_eq!(
            attempts.try_recv().unwrap(),
            (id.clone(), serde_json::json!({"attempt": 2}))
        );
        assert!(attempts.try_recv().is_err());
        assert!(state
            .db
            .claim_webhook_delivery(&id, occurrence.0, "repo", event)
            .await
            .unwrap()
            .is_none());
        let sent: bool = sqlx::query_scalar(
            "SELECT sent_at IS NOT NULL FROM webhook_deliveries WHERE delivery_id = $1",
        )
        .bind(&id)
        .fetch_one(state.db.pool())
        .await
        .unwrap();
        assert!(sent);
        server.abort();
    }

    #[sqlx::test]
    async fn webhook_review_drain_runs_two_hooks_then_starts_the_third(pool: sqlx::PgPool) {
        use std::time::Duration;

        let (state, listener) = test_receiver(pool).await;
        for ordinal in 1..=3 {
            add_test_hook(&state, &listener, ordinal, "pull_request.merged").await;
        }
        let (started, mut arrivals) = tokio::sync::mpsc::unbounded_channel();
        let release = Arc::new(Semaphore::new(0));
        let app = axum::Router::new().route(
            "/{ordinal}",
            axum::routing::post({
                let release = release.clone();
                move |axum::extract::Path(ordinal): axum::extract::Path<u32>| {
                    let release = release.clone();
                    started.send(ordinal).unwrap();
                    async move {
                        if ordinal != 3 {
                            release.acquire().await.unwrap().forget();
                        }
                        axum::http::StatusCode::NO_CONTENT
                    }
                }
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        fire_tracked_pr_merge(&state, "repo", || serde_json::json!({}));
        tokio::time::timeout(Duration::from_secs(8), async {
            let drain = crate::drain_pr_merges(&state.pr_merge_tasks, Duration::ZERO);
            tokio::pin!(drain);
            let mut first = [
                arrivals.recv().await.unwrap(),
                arrivals.recv().await.unwrap(),
            ];
            first.sort_unstable();
            assert_eq!(first, [1, 2]);
            assert!(arrivals.try_recv().is_err());
            assert!(futures::poll!(&mut drain).is_pending());

            release.add_permits(1);
            assert_eq!(arrivals.recv().await, Some(3));
            assert!(futures::poll!(&mut drain).is_pending());
            release.add_permits(1);
            drain.await;
        })
        .await
        .expect("merge drain serialized or stalled hook delivery");
        server.abort();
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
            fire_tracked_pr_merge(&state, "burst-repo", || serde_json::json!({}));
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

        fire_tracked_pr_merge(&state, "burst-repo", || serde_json::json!({}));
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
