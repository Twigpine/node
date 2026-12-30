use async_graphql::futures_util::Stream;
use async_graphql::{Context, ErrorExtensions, Result, Subscription};
use tokio_stream::wrappers::{errors::BroadcastStreamRecvError, BroadcastStream};
use tokio_stream::StreamExt as _;

use crate::db::normalize_repo_slug;
use crate::state::{RefUpdateBroadcast, TaskEventBroadcast};

use super::types::{RefUpdateType, TaskEventType};

const LAGGED_ERROR_CODE: &str = "LAGGED";

fn subscription_lag_error(stream: &'static str, skipped: u64) -> async_graphql::Error {
    tracing::warn!(
        stream,
        skipped,
        "graphql subscription lagged; dropped broadcast events"
    );
    async_graphql::Error::new(format!(
        "subscription lagged: dropped {skipped} event(s); resync required"
    ))
    .extend_with(|_, e| {
        e.set("code", LAGGED_ERROR_CODE);
        e.set("skipped", skipped);
    })
}

pub struct SubscriptionRoot;

#[Subscription]
impl SubscriptionRoot {
    /// Live ref-update stream. `/graphql/ws` is mounted under the
    /// `optional_signature` layer and carries optional caller identity, but this
    /// resolver does not inspect it — it relays whatever enters the broadcast
    /// channel to any anonymous client. Its visibility safety therefore rests
    /// entirely on the WRITE side: the push handler only sends a
    /// `RefUpdateBroadcast` for repos the anonymous public may read (inside its
    /// `if announce` block, `api/repos.rs`). This is a single-point invariant —
    /// any new sender to `ref_update_tx` MUST be `announce`-gated, or private-repo
    /// ref metadata leaks here to unauthenticated subscribers (#112/#114 class).
    #[graphql(complexity = "50 + child_complexity")]
    async fn ref_updates(
        &self,
        ctx: &Context<'_>,
        repo: Option<String>,
    ) -> impl Stream<Item = Result<RefUpdateType>> {
        let rx = ctx
            .data_unchecked::<tokio::sync::broadcast::Sender<RefUpdateBroadcast>>()
            .subscribe();
        // Either spelling of the owner names the repo, as in the `refUpdates` query.
        let repo = repo.as_deref().map(normalize_repo_slug);
        BroadcastStream::new(rx).filter_map(move |r| match r {
            Ok(ev)
                if repo
                    .as_ref()
                    .is_none_or(|r| normalize_repo_slug(&ev.repo) == *r) =>
            {
                Some(Ok(RefUpdateType {
                    repo: ev.repo,
                    ref_name: ev.ref_name,
                    old_sha: ev.old_sha,
                    new_sha: ev.new_sha,
                    pusher_did: ev.pusher_did,
                    node_did: ev.node_did,
                    timestamp: ev.timestamp,
                    owner_did: Some(ev.owner_did),
                }))
            }
            Ok(_) => None,
            Err(BroadcastStreamRecvError::Lagged(skipped)) => {
                Some(Err(subscription_lag_error("refUpdates", skipped)))
            }
        })
    }

    #[graphql(complexity = "50 + child_complexity")]
    async fn task_events(
        &self,
        ctx: &Context<'_>,
        task_id: Option<String>,
    ) -> impl Stream<Item = Result<TaskEventType>> {
        let rx = ctx
            .data_unchecked::<tokio::sync::broadcast::Sender<TaskEventBroadcast>>()
            .subscribe();
        BroadcastStream::new(rx).filter_map(move |r| match r {
            Ok(ev) if task_id.as_deref().is_none_or(|id| ev.task_id == id) => {
                Some(Ok(TaskEventType {
                    task_id: ev.task_id,
                    old_status: ev.old_status,
                    new_status: ev.new_status,
                    by_did: ev.by_did,
                    at: ev.at,
                }))
            }
            Ok(_) => None,
            Err(BroadcastStreamRecvError::Lagged(skipped)) => {
                Some(Err(subscription_lag_error("taskEvents", skipped)))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use async_graphql::{Response, Value};
    use futures::StreamExt;
    use tokio::sync::broadcast;

    use crate::db::Db;
    use crate::graphql::{build_ws_schema, GitlawbWsSchema};
    use crate::state::{RefUpdateBroadcast, TaskEventBroadcast};

    fn test_ws_schema(
        capacity: usize,
    ) -> (
        GitlawbWsSchema,
        broadcast::Sender<RefUpdateBroadcast>,
        broadcast::Sender<TaskEventBroadcast>,
    ) {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost/unused")
            .unwrap();
        let (ref_tx, _) = broadcast::channel(capacity);
        let (task_tx, _) = broadcast::channel(capacity);
        let schema = build_ws_schema(
            Arc::new(Db::for_testing(pool)),
            ref_tx.clone(),
            task_tx.clone(),
            crate::api::task_cursor::TaskCursorKey::derive(&[42u8; 32]),
        );
        (schema, ref_tx, task_tx)
    }

    /// The socket handler attaches a budget to every connection; the WS schema
    /// refuses operations on a session without one (#843).
    fn budgeted_session() -> Arc<async_graphql::Data> {
        let mut data = async_graphql::Data::default();
        data.insert(crate::rate_limit::WsQueryBudget {
            limiter: crate::rate_limit::RateLimiter::new(100, std::time::Duration::from_secs(60)),
            key: "test".into(),
        });
        Arc::new(data)
    }

    fn ref_event(repo: &str, seq: u8) -> RefUpdateBroadcast {
        RefUpdateBroadcast {
            repo: repo.into(),
            ref_name: "refs/heads/main".into(),
            old_sha: format!("{:040x}", seq),
            new_sha: format!("{:040x}", seq + 1),
            pusher_did: "did:key:pusher".into(),
            node_did: "did:key:node".into(),
            timestamp: "2026-01-01T00:00:00Z".into(),
            owner_did: "did:key:owner".into(),
        }
    }

    fn task_event(task_id: &str, status: &str) -> TaskEventBroadcast {
        TaskEventBroadcast {
            task_id: task_id.into(),
            old_status: "pending".into(),
            new_status: status.into(),
            by_did: "did:key:worker".into(),
            at: "2026-01-01T00:00:00Z".into(),
        }
    }

    fn assert_lagged_error(resp: &Response, expected_skipped: u64) {
        assert_eq!(
            resp.errors.len(),
            1,
            "expected a single lag error frame, got data={:?} errors={:?}",
            resp.data,
            resp.errors
        );
        let err = &resp.errors[0];
        assert!(
            err.message.contains("lagged"),
            "lag error message should explain lag: {}",
            err.message
        );
        let ext = err
            .extensions
            .as_ref()
            .expect("lag error must carry extensions");
        assert_eq!(ext.get("code"), Some(&Value::from("LAGGED")));
        assert_eq!(ext.get("skipped"), Some(&Value::from(expected_skipped)));
    }

    fn field_str<'a>(resp: &'a Response, root: &str, field: &str) -> &'a str {
        assert!(
            resp.errors.is_empty(),
            "unexpected errors: {:?}",
            resp.errors
        );
        let Value::Object(top) = &resp.data else {
            panic!("expected object data, got {:?}", resp.data);
        };
        let Value::Object(inner) = top.get(root).expect("missing root field") else {
            panic!("expected object for {root}, got {:?}", top.get(root));
        };
        let Value::String(s) = inner.get(field).expect("missing subfield") else {
            panic!("expected string for {field}, got {:?}", inner.get(field));
        };
        s.as_str()
    }

    #[tokio::test]
    async fn ref_updates_surfaces_lag_error_and_recovers() {
        let (schema, ref_tx, _) = test_ws_schema(2);
        let mut stream = Box::pin(schema.execute_stream_with_session_data(
            "subscription { refUpdates { repo newSha } }",
            budgeted_session(),
        ));

        // Poll far enough to register the broadcast receiver.
        assert!(
            tokio::time::timeout(Duration::from_millis(30), stream.next())
                .await
                .is_err()
        );
        assert_eq!(ref_tx.receiver_count(), 1);

        // Overrun the 2-slot buffer with 4 events: 2 dropped, events 3 and 4 remain.
        for seq in 1..=4 {
            let _ = ref_tx.send(ref_event("owner/repo", seq));
        }

        let first = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("lag frame must arrive")
            .expect("stream must stay open");
        assert_lagged_error(&first, 2);

        // The surviving buffered events still arrive after the lag signal.
        let third = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            field_str(&third, "refUpdates", "newSha"),
            format!("{:040x}", 4)
        );

        let fourth = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            field_str(&fourth, "refUpdates", "newSha"),
            format!("{:040x}", 5)
        );

        // Subsequent live events continue flowing on the same subscription.
        let _ = ref_tx.send(ref_event("owner/repo", 5));
        let fifth = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            field_str(&fifth, "refUpdates", "newSha"),
            format!("{:040x}", 6)
        );
    }

    #[tokio::test]
    async fn ref_updates_filter_matches_either_owner_spelling() {
        for (filter, sent, matches) in [
            ("did:key:zABC/widget", "zABC/widget", true),
            ("zABC/widget", "did:key:zABC/widget", true),
            ("zABC/widget", "zABC/widget", true),
            ("did:gitlawb:zABC/widget", "zABC/widget", false),
            ("did:key:zABC/widget", "did:gitlawb:zABC/widget", false),
            ("did:key:zABC/widget", "zABC/gadget", false),
            ("did:key:zABC/widget", "zXYZ/widget", false),
            ("widget", "zABC/widget", false),
        ] {
            let (schema, ref_tx, _) = test_ws_schema(4);
            let mut stream = Box::pin(schema.execute_stream_with_session_data(
                format!(r#"subscription {{ refUpdates(repo: "{filter}") {{ repo newSha }} }}"#),
                budgeted_session(),
            ));
            assert!(
                tokio::time::timeout(Duration::from_millis(30), stream.next())
                    .await
                    .is_err()
            );
            assert_eq!(ref_tx.receiver_count(), 1);

            let _ = ref_tx.send(ref_event(sent, 1));
            let got = tokio::time::timeout(Duration::from_millis(500), stream.next()).await;
            assert_eq!(got.is_ok(), matches, "filter {filter}, event {sent}");
            if let Ok(resp) = got {
                assert_eq!(field_str(&resp.unwrap(), "refUpdates", "repo"), sent);
            }
        }
    }

    #[tokio::test]
    async fn task_events_surfaces_lag_error_and_recovers() {
        let (schema, _, task_tx) = test_ws_schema(2);
        let mut stream = Box::pin(schema.execute_stream_with_session_data(
            "subscription { taskEvents { taskId newStatus } }",
            budgeted_session(),
        ));

        assert!(
            tokio::time::timeout(Duration::from_millis(30), stream.next())
                .await
                .is_err()
        );
        assert_eq!(task_tx.receiver_count(), 1);

        for idx in 1..=4 {
            let _ = task_tx.send(task_event(&format!("task-{idx}"), "claimed"));
        }

        let first = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("lag frame must arrive")
            .expect("stream must stay open");
        assert_lagged_error(&first, 2);

        let third = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(field_str(&third, "taskEvents", "taskId"), "task-3");

        let fourth = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(field_str(&fourth, "taskEvents", "taskId"), "task-4");

        let _ = task_tx.send(task_event("task-5", "completed"));
        let fifth = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(field_str(&fifth, "taskEvents", "taskId"), "task-5");
    }

    #[tokio::test]
    async fn filtered_subscriptions_surface_lag_even_when_burst_is_for_other_targets() {
        let (schema, ref_tx, task_tx) = test_ws_schema(2);
        let mut ref_stream = Box::pin(schema.execute_stream_with_session_data(
            r#"subscription { refUpdates(repo: "owner/target") { repo newSha } }"#,
            budgeted_session(),
        ));
        let mut task_stream = Box::pin(schema.execute_stream_with_session_data(
            r#"subscription { taskEvents(taskId: "target") { taskId newStatus } }"#,
            budgeted_session(),
        ));

        assert!(
            tokio::time::timeout(Duration::from_millis(30), ref_stream.next())
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(30), task_stream.next())
                .await
                .is_err()
        );

        // Overrun both channels with non-matching events followed by one matching event.
        for seq in 1..=3 {
            let _ = ref_tx.send(ref_event("owner/other", seq));
            let _ = task_tx.send(task_event(&format!("other-{seq}"), "claimed"));
        }
        let _ = ref_tx.send(ref_event("owner/target", 4));
        let _ = task_tx.send(task_event("target", "completed"));

        let ref_lag = tokio::time::timeout(Duration::from_secs(1), ref_stream.next())
            .await
            .unwrap()
            .unwrap();
        assert_lagged_error(&ref_lag, 2);

        let ref_match = tokio::time::timeout(Duration::from_secs(1), ref_stream.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(field_str(&ref_match, "refUpdates", "repo"), "owner/target");

        let task_lag = tokio::time::timeout(Duration::from_secs(1), task_stream.next())
            .await
            .unwrap()
            .unwrap();
        assert_lagged_error(&task_lag, 2);

        let task_match = tokio::time::timeout(Duration::from_secs(1), task_stream.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(field_str(&task_match, "taskEvents", "taskId"), "target");
    }
}
