//! S3-compatible blob backend.
//!
//! Works with S3-compatible object stores that enforce BOTH conditional
//! `PutObject` (`If-Match`, `If-None-Match: *`) AND conditional `DeleteObject`
//! (`If-Match`) — for example AWS S3, or Tigris / self-hosted S3 endpoints
//! verified with the live conditional-operations probe in this module.
//! Endpoints that ignore `If-Match` on `DeleteObject` (such as Cloudflare R2)
//! cannot enforce guarded archive deletion fences.
//!
//! Credentials and (for Tigris on Fly) the endpoint are read from standard AWS
//! environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
//! `AWS_ENDPOINT_URL_S3`, `AWS_REGION`). `endpoint` and `force_path_style`
//! override those for custom S3-compatible endpoints.

use std::io;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use aws_sdk_s3::error::ProvideErrorMetadata;
use aws_sdk_s3::Client as S3Client;
use bytes::Bytes;
use futures::stream::try_unfold;
use tracing::{debug, info, warn};

use crate::git::publish::{
    DispatchKnowledge, PublishAttemptId, PublishStage, PublishStageCell, UploadError,
    UploadPrecondition, UploadReceipt, ATTEMPT_METADATA_KEY,
};

use super::{validate_key, BlobStore, BlobStream, DeleteOutcome, ObjectMeta};

/// THE ONLY BACKEND-AWARE CLASSIFIER in the S3 publish path.
///
/// It answers one question: does this failure PROVE the request never committed?
/// Anything short of proof is [`DispatchKnowledge::MaybeSent`], because the
/// caller's next move on a definite failure is destructive (delete the object,
/// drop the only local clone, invalidate the cache) and being wrong there
/// destroys published state.
///
/// - An HTTP status means the server answered. A 4xx is a refusal it took
///   BEFORE storing anything, so it proves non-publication. A 5xx does not: the
///   store can commit and then fail to report it.
/// - No status at all means no response was read. Only a construction failure
///   proves the request never left; Smithy's timeout, dispatch and response
///   errors all allow that the bytes arrived and committed while the answer was
///   lost, corrupted, or never parsed.
/// - `SdkError` is `#[non_exhaustive]`, so the fallback arm must be the CAUTIOUS
///   one. A future variant defaulting to "definitely failed" would silently
///   re-open exactly the class this closes.
fn classify_put_failure<E, R>(
    err: &aws_sdk_s3::error::SdkError<E, R>,
    status: Option<u16>,
) -> DispatchKnowledge {
    if let Some(status) = status {
        return if (400..500).contains(&status) {
            DispatchKnowledge::NeverSent
        } else {
            DispatchKnowledge::MaybeSent
        };
    }
    match err {
        aws_sdk_s3::error::SdkError::ConstructionFailure(_) => DispatchKnowledge::NeverSent,
        _ => DispatchKnowledge::MaybeSent,
    }
}

fn validate_s3_region(conf: &aws_sdk_s3::Config, bucket: &str) -> Result<()> {
    if conf.region().is_none() {
        anyhow::bail!(
            "S3 storage configured for bucket '{bucket}' but no AWS region was resolved \
             (set AWS_REGION, e.g. 'auto' for Tigris or 'us-east-1' for AWS S3)"
        );
    }
    Ok(())
}

/// S3-compatible [`BlobStore`] implementation.
#[derive(Clone)]
pub struct S3BlobStore {
    s3: S3Client,
    bucket: String,
    /// Whole-operation wall-clock bound applied to metadata and upload calls
    /// (`head`, `put_conditional`, `delete_if_match`), but deliberately NOT to
    /// streaming `get_stream`, which is governed by `connect_timeout` plus the
    /// caller's per-call / per-chunk `stall_timeout`.
    operation_timeout: Option<Duration>,
}

impl S3BlobStore {
    /// Build a production S3 client. `endpoint` overrides `AWS_ENDPOINT_URL_S3`;
    /// `force_path_style` is required by MinIO and some S3-compatibles.
    pub async fn new(
        bucket: &str,
        endpoint: Option<String>,
        force_path_style: bool,
        operation_timeout: Duration,
    ) -> Result<Self> {
        let shared = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
        Self::from_sdk_config(
            &shared,
            bucket,
            endpoint,
            force_path_style,
            operation_timeout,
        )
    }

    fn from_sdk_config(
        shared: &aws_config::SdkConfig,
        bucket: &str,
        endpoint: Option<String>,
        force_path_style: bool,
        operation_timeout: Duration,
    ) -> Result<Self> {
        let mut builder = aws_sdk_s3::config::Builder::from(shared);
        if let Some(ep) = endpoint {
            builder = builder.endpoint_url(ep);
        }
        if force_path_style {
            builder = builder.force_path_style(true);
        }
        // Bound TCP/TLS connect setup globally; whole-operation timeouts are
        // applied per-operation on HEAD/PUT/DELETE so streaming GETs remain
        // governed by the configured `stall_timeout` (e.g.
        // `TWIGPINE_GIT_ACQUIRE_TIMEOUT_SECS`) and byte cap.
        let timeouts = aws_sdk_s3::config::timeout::TimeoutConfig::builder()
            .connect_timeout(Duration::from_secs(10))
            .build();
        builder = builder.timeout_config(timeouts);
        let conf = builder.build();
        // Fail closed at startup when no region was resolved rather than
        // starting with a client whose first S3 request will fail in endpoint
        // resolution.
        validate_s3_region(&conf, bucket)?;
        let s3 = S3Client::from_conf(conf);
        info!(bucket = %bucket, "S3 storage client initialized");
        Ok(Self {
            s3,
            bucket: bucket.to_string(),
            operation_timeout: Some(operation_timeout),
        })
    }

    fn op_timeout_override(&self) -> Option<aws_sdk_s3::config::Builder> {
        self.operation_timeout.map(|timeout| {
            aws_sdk_s3::config::Builder::new().timeout_config(
                aws_sdk_s3::config::timeout::TimeoutConfig::builder()
                    .operation_timeout(timeout)
                    .build(),
            )
        })
    }

    /// Build a client pointed at an arbitrary endpoint, for tests.
    ///
    /// The production constructor reads the endpoint and credentials from the
    /// environment, which a test cannot steer without mutating process-global
    /// state. `RetryConfig::disabled()` is load-bearing: the SDK's default
    /// policy retries a connection refusal with backoff, turning each failing
    /// call into seconds of waiting. Deliberately sets no operation timeout so
    /// stall tests are bounded only by the caller's own deadline.
    #[cfg(test)]
    pub fn for_testing_with_endpoint(bucket: &str, endpoint: &str) -> Self {
        use aws_sdk_s3::config::{retry::RetryConfig, Credentials, Region};

        let config = aws_sdk_s3::config::Config::builder()
            .endpoint_url(endpoint)
            .credentials_provider(Credentials::new("test", "test", None, None, "test"))
            .region(Region::new("auto"))
            .retry_config(RetryConfig::disabled())
            .behavior_version_latest()
            .build();
        Self {
            s3: S3Client::from_conf(config),
            bucket: bucket.to_string(),
            operation_timeout: None,
        }
    }
}

#[async_trait]
impl BlobStore for S3BlobStore {
    fn backend_name(&self) -> &'static str {
        "s3"
    }

    async fn get_stream(&self, key: &str, stall_timeout: Duration) -> Result<Option<BlobStream>> {
        validate_key(key)?;
        let resp = match tokio::time::timeout(
            stall_timeout,
            self.s3.get_object().bucket(&self.bucket).key(key).send(),
        )
        .await
        {
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) => {
                if e.as_service_error().is_some_and(|e| e.is_no_such_key()) {
                    return Ok(None);
                }
                return Err(anyhow::Error::new(e).context(format!("S3 GET {key}")));
            }
            Err(_) => {
                anyhow::bail!("S3 GET {key}: no response within {stall_timeout:?}");
            }
        };

        let etag = resp.e_tag().map(str::to_owned);
        let content_length = resp
            .content_length()
            .and_then(|len| u64::try_from(len).ok());
        let body = try_unfold(resp.body, |mut stream| async move {
            match stream.try_next().await {
                Ok(Some(chunk)) => Ok(Some((chunk, stream))),
                Ok(None) => Ok(None),
                Err(err) => Err(io::Error::other(err)),
            }
        });
        Ok(Some(BlobStream {
            etag,
            content_length,
            body: Box::pin(body),
        }))
    }

    async fn put_conditional(
        &self,
        key: &str,
        body: Bytes,
        precondition: UploadPrecondition,
        attempt: &PublishAttemptId,
        stage: Option<&PublishStageCell>,
    ) -> std::result::Result<UploadReceipt, UploadError> {
        if let Err(e) = validate_key(key) {
            return Err(UploadError::NotPublished(e));
        }

        let size = body.len();
        let mut req = self
            .s3
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            // The attempt identity travels WITH the bytes so a lost response can
            // be reconciled via HEAD rather than guessed.
            .metadata(ATTEMPT_METADATA_KEY, attempt.as_str())
            .body(aws_sdk_s3::primitives::ByteStream::from(body))
            .content_type("application/zstd");
        match &precondition {
            UploadPrecondition::IfMatch(etag) => req = req.if_match(etag),
            UploadPrecondition::IfAbsent => req = req.if_none_match("*"),
            UploadPrecondition::Unconditional => {}
        }

        // From HERE the HTTP request may reach S3 even if this future is
        // dropped before a response arrives.
        if let Some(stage) = stage {
            stage.set(PublishStage::PutDispatched {
                attempt: attempt.clone(),
            });
        }

        let res = match self.op_timeout_override() {
            Some(ov) => req.customize().config_override(ov).send().await,
            None => req.send().await,
        };
        match res {
            Ok(out) => {
                let etag = out.e_tag().map(str::to_string);
                debug!(key = %key, size, attempt = %attempt, "S3 PUT succeeded");
                Ok(UploadReceipt {
                    attempt: attempt.clone(),
                    etag,
                })
            }
            Err(e) => {
                // `PutObjectError` models no PreconditionFailed variant, so a
                // refused precondition arrives as `Unhandled` (or `ResponseError`
                // if the error body is unparsable). Read the raw HTTP status
                // across both via `raw_response()`.
                let status = e.raw_response().map(|raw| raw.status().as_u16());
                let lost = match status {
                    Some(412) => true,
                    Some(409) => match &precondition {
                        UploadPrecondition::IfAbsent => true,
                        UploadPrecondition::IfMatch(_) => {
                            ProvideErrorMetadata::code(&e) == Some("ConditionalRequestConflict")
                        }
                        UploadPrecondition::Unconditional => false,
                    },
                    _ => false,
                };
                if lost {
                    return Err(UploadError::PreconditionLost {
                        status: status.expect("a lost precondition came from a status"),
                    });
                }
                let knowledge = classify_put_failure(&e, status);
                let ctx = anyhow::Error::new(e).context(format!("S3 PUT {key}"));
                Err(match knowledge {
                    DispatchKnowledge::NeverSent => UploadError::NotPublished(ctx),
                    DispatchKnowledge::MaybeSent => {
                        warn!(
                            key = %key,
                            attempt = %attempt,
                            status = ?status,
                            "S3 PUT failed WITHOUT proving it did not commit — the outcome \
                             is ambiguous and must be reconciled, not compensated"
                        );
                        UploadError::Ambiguous {
                            attempt: attempt.clone(),
                            source: ctx,
                        }
                    }
                })
            }
        }
    }

    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>> {
        validate_key(key)?;
        let req = self.s3.head_object().bucket(&self.bucket).key(key);
        let res = match self.op_timeout_override() {
            Some(ov) => req.customize().config_override(ov).send().await,
            None => req.send().await,
        };
        match res {
            Ok(out) => {
                let etag = out.e_tag().map(str::to_string);
                let attempt = out
                    .metadata()
                    .and_then(|m| m.get(ATTEMPT_METADATA_KEY))
                    .cloned();
                Ok(Some(ObjectMeta {
                    size: out.content_length().unwrap_or(0).max(0) as u64,
                    etag,
                    attempt,
                }))
            }
            Err(e) => {
                if e.as_service_error().is_some_and(|e| e.is_not_found()) {
                    Ok(None)
                } else {
                    Err(anyhow::Error::new(e).context(format!("S3 HEAD {key}")))
                }
            }
        }
    }

    async fn delete_if_match(
        &self,
        key: &str,
        expected_etag: Option<&str>,
    ) -> Result<DeleteOutcome> {
        validate_key(key)?;
        let mut req = self.s3.delete_object().bucket(&self.bucket).key(key);
        if let Some(etag) = expected_etag {
            req = req.if_match(etag);
        }
        let res = match self.op_timeout_override() {
            Some(ov) => req.customize().config_override(ov).send().await,
            None => req.send().await,
        };
        match res {
            Ok(_) => Ok(DeleteOutcome::Deleted),
            Err(e) => {
                let status = e.raw_response().map(|raw| raw.status().as_u16());
                // Only HTTP 412 proves a conditional `If-Match` fence failed
                // because the object's generation changed. HTTP 409 (e.g.
                // `OperationAborted` from a transient conflicting operation)
                // must remain an error so callers like fork compensation
                // recheck generation and retry instead of abandoning cleanup.
                if expected_etag.is_some() && status == Some(412) {
                    return Ok(DeleteOutcome::PreconditionLost);
                }
                // Only treat 404 as Absent when S3 specifically identifies the
                // object key itself as missing (`NoSuchKey`). An untyped 404
                // (proxy/misrouted endpoint) or `NoSuchBucket` must remain an
                // error so cleanup retries can recheck ownership instead of
                // falsely assuming the archive is gone.
                if status == Some(404) && ProvideErrorMetadata::code(&e) == Some("NoSuchKey") {
                    return Ok(DeleteOutcome::Absent);
                }
                Err(anyhow::Error::new(e).context(format!("S3 DELETE {key}")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_s3::primitives::ByteStream;
    use futures::FutureExt;

    #[test]
    fn from_sdk_config_validates_region_and_fails_closed_when_missing() {
        let missing = aws_config::SdkConfig::builder()
            .behavior_version(aws_config::BehaviorVersion::latest())
            .build();
        let err = S3BlobStore::from_sdk_config(
            &missing,
            "test-bucket",
            None,
            false,
            Duration::from_secs(30),
        )
        .err()
        .expect("S3BlobStore constructor must fail closed when no AWS region is resolved");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("test-bucket") && msg.contains("AWS_REGION"),
            "unexpected region error: {msg}"
        );

        let present = aws_config::SdkConfig::builder()
            .region(aws_sdk_s3::config::Region::new("auto"))
            .behavior_version(aws_config::BehaviorVersion::latest())
            .build();
        let store = S3BlobStore::from_sdk_config(
            &present,
            "test-bucket",
            None,
            false,
            Duration::from_secs(30),
        )
        .expect("S3BlobStore constructor should succeed when region is present");
        assert_eq!(store.backend_name(), "s3");
    }

    #[tokio::test]
    async fn get_stream_error_preserves_sdk_error_source() {
        let mut server = mockito::Server::new_async().await;
        let store = S3BlobStore::for_testing_with_endpoint("test-bucket", &server.url());
        let key = "repos/v1/alice/error-source.tar.zst";

        let _fail = server
            .mock("GET", mockito::Matcher::Any)
            .with_status(500)
            .with_header("content-type", "application/xml")
            .with_body("<Error><Code>InternalError</Code><Message>boom</Message></Error>")
            .expect(1)
            .create_async()
            .await;

        let err = match store.get_stream(key, Duration::from_secs(5)).await {
            Ok(_) => panic!("500 on GET must return an error"),
            Err(err) => err,
        };
        assert!(
            err.downcast_ref::<aws_sdk_s3::error::SdkError<
                aws_sdk_s3::operation::get_object::GetObjectError,
            >>()
            .is_some(),
            "S3 GET error must preserve underlying SdkError source chain, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn get_stream_and_streaming_download_are_not_clipped_by_operation_timeout() {
        use axum::response::IntoResponse;
        use futures::StreamExt;

        let payload = b"slow-but-progressing-archive-payload";
        let app = axum::Router::new().route(
            "/{*key}",
            axum::routing::any(move |method: axum::http::Method| async move {
                // Delay response headers longer than `operation_timeout` (120ms),
                // but well inside `stall_timeout` (500ms).
                tokio::time::sleep(Duration::from_millis(200)).await;
                if method == axum::http::Method::HEAD {
                    return (
                        axum::http::StatusCode::OK,
                        [("etag", "\"e1\""), ("content-length", "36")],
                    )
                        .into_response();
                }
                let chunks: Vec<Bytes> = payload.chunks(9).map(Bytes::copy_from_slice).collect();
                let stream =
                    futures::stream::unfold((chunks, 0usize), |(chunks, idx)| async move {
                        if idx >= chunks.len() {
                            return None;
                        }
                        tokio::time::sleep(Duration::from_millis(45)).await;
                        let chunk = chunks[idx].clone();
                        Some((Ok::<_, io::Error>(chunk), (chunks, idx + 1)))
                    });
                (
                    axum::http::StatusCode::OK,
                    axum::body::Body::from_stream(stream),
                )
                    .into_response()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let sdk = aws_config::SdkConfig::builder()
            .region(aws_sdk_s3::config::Region::new("auto"))
            .credentials_provider(aws_sdk_s3::config::SharedCredentialsProvider::new(
                aws_sdk_s3::config::Credentials::new("test", "test", None, None, "test"),
            ))
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
            .behavior_version(aws_config::BehaviorVersion::latest())
            .build();
        let store = S3BlobStore::from_sdk_config(
            &sdk,
            "test-bucket",
            Some(endpoint),
            true,
            Duration::from_millis(120),
        )
        .unwrap();
        let key = "repos/v1/alice/slow-stream.tar.zst";

        // Metadata HEAD still enforces the 120ms operation_timeout and aborts.
        assert!(
            store.head(key).await.is_err(),
            "HEAD must still be bounded by operation_timeout"
        );

        // Streaming GET honors stall_timeout (500ms) even though headers (200ms)
        // and total body stream (~380ms) both exceed operation_timeout (120ms).
        let mut stream = store
            .get_stream(key, Duration::from_millis(500))
            .await
            .expect("GET must not be clipped by operation_timeout")
            .expect("object present");
        let mut received = Vec::new();
        while let Some(chunk) = stream.body.next().await {
            received.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(received, payload);

        server.abort();
    }

    #[tokio::test]
    async fn delete_if_match_treats_only_412_as_precondition_lost_and_errors_on_409() {
        let mut server = mockito::Server::new_async().await;
        let store = S3BlobStore::for_testing_with_endpoint("test-bucket", &server.url());
        let key = "repos/v1/alice/del-conflict.tar.zst";

        // 412 with expected_etag -> PreconditionLost.
        let _m412 = server
            .mock("DELETE", mockito::Matcher::Any)
            .with_status(412)
            .with_header("content-type", "application/xml")
            .with_body("<Error><Code>PreconditionFailed</Code><Message>mismatch</Message></Error>")
            .expect(1)
            .create_async()
            .await;
        assert_eq!(
            store
                .delete_if_match(key, Some("\"etag-1\""))
                .await
                .unwrap(),
            DeleteOutcome::PreconditionLost
        );

        // 409 OperationAborted with expected_etag -> Err so fork compensation retries.
        let _m409 = server
            .mock("DELETE", mockito::Matcher::Any)
            .with_status(409)
            .with_header("content-type", "application/xml")
            .with_body("<Error><Code>OperationAborted</Code><Message>conflict</Message></Error>")
            .expect(1)
            .create_async()
            .await;
        assert!(
            store
                .delete_if_match(key, Some("\"etag-1\""))
                .await
                .is_err(),
            "transient 409 on conditional DELETE must error so callers re-HEAD and retry"
        );

        // Unconditional DELETE getting 412 or 409 must also error, never PreconditionLost.
        let _m412_uncond = server
            .mock("DELETE", mockito::Matcher::Any)
            .with_status(412)
            .with_body("unexpected 412")
            .expect(1)
            .create_async()
            .await;
        assert!(
            store.delete_if_match(key, None).await.is_err(),
            "412 on unconditional DELETE must error"
        );
    }

    #[tokio::test]
    async fn put_conditional_routes_409_conditional_request_conflict_on_if_match_to_precondition_lost(
    ) {
        let mut server = mockito::Server::new_async().await;
        let store = S3BlobStore::for_testing_with_endpoint("test-bucket", &server.url());
        let key = "repos/v1/alice/conflict.tar.zst";
        let attempt = PublishAttemptId::from_owned("att-409");

        // 409 ConditionalRequestConflict on IfMatch -> PreconditionLost (triggers re-HEAD + retry).
        let _conflict = server
            .mock("PUT", mockito::Matcher::Any)
            .with_status(409)
            .with_header("content-type", "application/xml")
            .with_body(
                "<Error><Code>ConditionalRequestConflict</Code><Message>conflict</Message></Error>",
            )
            .expect(1)
            .create_async()
            .await;
        let err = store
            .put_conditional(
                key,
                Bytes::from_static(b"data"),
                UploadPrecondition::IfMatch("\"etag-1\"".into()),
                &attempt,
                None,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, UploadError::PreconditionLost { status: 409 }),
            "409 ConditionalRequestConflict on IfMatch must route to PreconditionLost, got: {err:?}"
        );

        // Other 409 codes on IfMatch stay on NotPublished.
        let _other = server
            .mock("PUT", mockito::Matcher::Any)
            .with_status(409)
            .with_header("content-type", "application/xml")
            .with_body("<Error><Code>OperationAborted</Code><Message>aborted</Message></Error>")
            .expect(1)
            .create_async()
            .await;
        let err = store
            .put_conditional(
                key,
                Bytes::from_static(b"data"),
                UploadPrecondition::IfMatch("\"etag-1\"".into()),
                &attempt,
                None,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, UploadError::NotPublished(_)),
            "non-ConditionalRequestConflict 409 on IfMatch must remain NotPublished, got: {err:?}"
        );

        // Unconditional PUT with 409 ConditionalRequestConflict stays on NotPublished.
        let _uncond = server
            .mock("PUT", mockito::Matcher::Any)
            .with_status(409)
            .with_header("content-type", "application/xml")
            .with_body(
                "<Error><Code>ConditionalRequestConflict</Code><Message>conflict</Message></Error>",
            )
            .expect(1)
            .create_async()
            .await;
        let err = store
            .put_conditional(
                key,
                Bytes::from_static(b"data"),
                UploadPrecondition::Unconditional,
                &attempt,
                None,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, UploadError::NotPublished(_)),
            "409 on Unconditional PUT must remain NotPublished, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn delete_if_match_treats_only_nosuchkey_404_as_absent() {
        let mut server = mockito::Server::new_async().await;
        let store = S3BlobStore::for_testing_with_endpoint("test-bucket", &server.url());
        let key = "repos/v1/alice/demo.tar.zst";

        // Untyped 404 (e.g. proxy or misrouted endpoint) must error, NOT Absent.
        let _untyped = server
            .mock("DELETE", mockito::Matcher::Any)
            .with_status(404)
            .with_body("not found")
            .expect(1)
            .create_async()
            .await;
        assert!(
            store
                .delete_if_match(key, Some("\"etag-1\""))
                .await
                .is_err(),
            "untyped 404 on DELETE must remain an error"
        );

        // NoSuchBucket 404 must also error, NOT Absent.
        let _no_bucket = server
            .mock("DELETE", mockito::Matcher::Any)
            .with_status(404)
            .with_header("content-type", "application/xml")
            .with_body("<Error><Code>NoSuchBucket</Code><Message>bucket missing</Message></Error>")
            .expect(1)
            .create_async()
            .await;
        assert!(
            store
                .delete_if_match(key, Some("\"etag-1\""))
                .await
                .is_err(),
            "NoSuchBucket 404 on DELETE must remain an error"
        );

        // Explicit NoSuchKey 404 identifies the object itself as absent.
        let _no_key = server
            .mock("DELETE", mockito::Matcher::Any)
            .with_status(404)
            .with_header("content-type", "application/xml")
            .with_body("<Error><Code>NoSuchKey</Code><Message>key missing</Message></Error>")
            .expect(1)
            .create_async()
            .await;
        assert_eq!(
            store
                .delete_if_match(key, Some("\"etag-1\""))
                .await
                .unwrap(),
            DeleteOutcome::Absent
        );
    }

    struct ProbeEnv {
        bucket: String,
        endpoint: Option<String>,
        force_path_style: bool,
    }

    /// Resolve a non-empty setting under either `TWIGPINE_*` or `GITLAWB_*`,
    /// treating blank/empty values as unset so fallback matches daemon config.
    fn probe_setting(rest: &str) -> Option<String> {
        twigpine_core::legacy_env::read(rest)
            .and_then(|v| v.into_string().ok())
            .filter(|s| !s.trim().is_empty())
    }

    /// Resolve probe configuration.
    ///
    /// Returns `Ok(None)` when `TWIGPINE_TIGRIS_PROBE` is not `"1"` (probe not
    /// requested). When explicitly enabled (`TWIGPINE_TIGRIS_PROBE=1`), a
    /// missing bucket returns `Err` so a misconfigured live probe fails loudly
    /// instead of silently reporting success. Credentials are resolved through
    /// the SDK's default chain (supporting both env vars and shared AWS
    /// profiles), matching daemon startup. Custom endpoint overrides
    /// (`TWIGPINE_S3_ENDPOINT` / `AWS_ENDPOINT_URL_S3`) are optional so plain
    /// AWS S3 endpoints work via the SDK's default resolver.
    fn probe_env() -> Result<Option<ProbeEnv>, String> {
        if probe_setting("TIGRIS_PROBE").as_deref() != Some("1") {
            return Ok(None);
        }
        let Some(bucket) = probe_setting("S3_BUCKET").or_else(|| probe_setting("TIGRIS_BUCKET"))
        else {
            return Err(
                "TWIGPINE_TIGRIS_PROBE=1 but neither TWIGPINE_S3_BUCKET nor TWIGPINE_TIGRIS_BUCKET is set"
                    .to_string(),
            );
        };
        let endpoint = probe_setting("S3_ENDPOINT");
        let force_path_style = probe_setting("S3_FORCE_PATH_STYLE")
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
        Ok(Some(ProbeEnv {
            bucket,
            endpoint,
            force_path_style,
        }))
    }

    async fn conditional_put(
        s3: &S3Client,
        bucket: &str,
        key: &str,
        body: &'static [u8],
        if_match: Option<&str>,
        if_none_match: Option<&str>,
    ) -> Result<Option<u16>, String> {
        let mut req = s3
            .put_object()
            .bucket(bucket)
            .key(key)
            .body(ByteStream::from_static(body));
        if let Some(v) = if_match {
            req = req.if_match(v);
        }
        if let Some(v) = if_none_match {
            req = req.if_none_match(v);
        }
        match req.send().await {
            Ok(_) => Ok(None),
            Err(e) => match e.raw_response() {
                Some(raw) => Ok(Some(raw.status().as_u16())),
                None => Err(format!("conditional PUT {key}: no HTTP response: {e}")),
            },
        }
    }

    async fn conditional_delete(
        s3: &S3Client,
        bucket: &str,
        key: &str,
        if_match: &str,
    ) -> Result<Option<u16>, String> {
        match s3
            .delete_object()
            .bucket(bucket)
            .key(key)
            .if_match(if_match)
            .send()
            .await
        {
            Ok(_) => Ok(None),
            Err(e) => match e.raw_response() {
                Some(raw) => Ok(Some(raw.status().as_u16())),
                None => Err(format!("conditional DELETE {key}: no HTTP response: {e}")),
            },
        }
    }

    async fn conditional_ops_probe(s3: &S3Client, bucket: &str, key: &str) -> Result<(), String> {
        // 1. Seed object with a create-only PUT (`If-None-Match: *`), stamping
        //    an attempt metadata value and reading its ETag so endpoints that
        //    unconditionally reject create-only PUTs cannot pass the probe.
        let seeded = s3
            .put_object()
            .bucket(bucket)
            .key(key)
            .if_none_match("*")
            .metadata(ATTEMPT_METADATA_KEY, "probe-attempt-seed")
            .body(ByteStream::from_static(b"probe-one"))
            .send()
            .await
            .map_err(|e| format!("create-only seeding PUT {key}: {e}"))?;

        let etag_old = seeded
            .e_tag()
            .ok_or_else(|| format!("seeding PUT {key} returned no ETag"))?
            .to_string();

        // 2. Stale If-Match on PUT must be refused with 412.
        let wrong = format!("\"{}\"", "0".repeat(32));
        if etag_old.trim_matches('"') == wrong.trim_matches('"') {
            return Err(format!(
                "the seeded ETag {etag_old} collides with the deliberately wrong one"
            ));
        }
        match conditional_put(s3, bucket, key, b"probe-two", Some(&wrong), None).await? {
            Some(412) => {}
            Some(status) => {
                return Err(format!(
                    "a stale If-Match PUT must be refused with 412, the endpoint answered {status}"
                ))
            }
            None => {
                return Err(
                    "a stale If-Match PUT was ACCEPTED: this endpoint does not honor If-Match"
                        .to_string(),
                )
            }
        }

        // 3. If-None-Match `*` over an existing object must be refused with 412/409.
        match conditional_put(s3, bucket, key, b"probe-three", None, Some("*")).await? {
            Some(412) | Some(409) => {}
            Some(status) => {
                return Err(format!(
                    "create-only PUT over an existing object must be refused with 412 or 409, \
                     the endpoint answered {status}"
                ))
            }
            None => {
                return Err(
                    "If-None-Match * was ACCEPTED over an existing object: this endpoint does \
                     not honor create-only"
                        .to_string(),
                )
            }
        }

        // 4. Replace the object with a new generation and distinct attempt
        //    metadata, then send DeleteObject carrying the STALE ETag.
        //    Endpoints that ignore If-Match on DELETE (e.g. Cloudflare R2)
        //    silently delete the replacement here.
        let replaced_attempt = "probe-attempt-replace";
        let replaced = s3
            .put_object()
            .bucket(bucket)
            .key(key)
            .if_match(&etag_old)
            .metadata(ATTEMPT_METADATA_KEY, replaced_attempt)
            .body(ByteStream::from_static(b"probe-four"))
            .send()
            .await
            .map_err(|e| format!("replacement PUT {key}: {e}"))?;
        let etag_new = replaced
            .e_tag()
            .ok_or_else(|| format!("replacement PUT {key} returned no ETag"))?
            .to_string();
        if etag_new == etag_old {
            return Err(format!(
                "replacement PUT returned identical ETag {etag_new}, cannot test stale DELETE"
            ));
        }

        match conditional_delete(s3, bucket, key, &etag_old).await? {
            Some(412) => {}
            Some(status) => {
                return Err(format!(
                    "stale If-Match DELETE must be refused with 412, \
                     endpoint answered {status}"
                ));
            }
            None => {
                return Err(
                    "stale If-Match DELETE was ACCEPTED: this endpoint does not enforce \
                     conditional DeleteObject, so guarded archive cleanup cannot hold here"
                        .to_string(),
                )
            }
        }

        // Confirm the replacement object survived the refused DELETE with both
        // its ETag and custom publication attempt metadata intact.
        let head = s3
            .head_object()
            .bucket(bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| format!("replacement object did not survive stale DELETE: {e}"))?;
        if head.e_tag() != Some(etag_new.as_str()) {
            return Err(format!(
                "replacement ETag changed after refused DELETE: expected {etag_new}, got {:?}",
                head.e_tag()
            ));
        }
        let observed_attempt = head
            .metadata()
            .and_then(|m| m.get(ATTEMPT_METADATA_KEY))
            .map(String::as_str);
        if observed_attempt != Some(replaced_attempt) {
            return Err(format!(
                "endpoint did not round-trip {ATTEMPT_METADATA_KEY} metadata on HEAD: \
                 expected Some({replaced_attempt:?}), got {observed_attempt:?}"
            ));
        }

        // 5. DeleteObject with the matching current ETag must succeed AND
        //    actually remove the object before cleanup runs.
        match conditional_delete(s3, bucket, key, &etag_new).await? {
            None => {}
            Some(status) => {
                return Err(format!(
                    "matching If-Match DELETE was refused with {status}"
                ))
            }
        }

        match s3.head_object().bucket(bucket).key(key).send().await {
            Ok(_) => {
                return Err(format!(
                    "matching If-Match DELETE returned success, yet {key} still exists on HEAD"
                ))
            }
            Err(e) if e.as_service_error().is_some_and(|se| se.is_not_found()) => {}
            Err(e) => {
                return Err(format!(
                    "unexpected HEAD error verifying deletion of {key}: {e}"
                ))
            }
        }

        Ok(())
    }

    /// Probe the REAL S3-compatible endpoint for BOTH conditional PUT
    /// (`If-Match`, `If-None-Match: *`) AND conditional DELETE (`If-Match`)
    /// semantics required by the release and cleanup fences.
    ///
    /// On Tigris, bucket placement matters: Tigris supports conditional
    /// operations only on Single-region and Multi-region buckets. Global and
    /// Dual-region buckets evaluate conditional writes against stale
    /// cross-region state, turning the fence into a silent no-op. Point the
    /// probe at a throwaway bucket of the same placement type production uses.
    ///
    /// Ignored by default and gated on `TWIGPINE_TIGRIS_PROBE=1`. Run with:
    /// `TWIGPINE_TIGRIS_PROBE=1 cargo test -p twigpine-node --lib
    /// tigris_honors_conditional_writes -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "writes to a real S3 bucket; needs TWIGPINE_TIGRIS_PROBE=1 plus credentials"]
    async fn tigris_honors_conditional_writes() {
        let env = match probe_env() {
            Ok(Some(env)) => env,
            Ok(None) => {
                eprintln!(
                    "s3 conditional-ops probe: skipped (set TWIGPINE_TIGRIS_PROBE=1 to run)."
                );
                return;
            }
            Err(msg) => panic!("s3 conditional-ops probe misconfigured: {msg}"),
        };

        let shared = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
        let mut builder = aws_sdk_s3::config::Builder::from(&shared);
        if let Some(ep) = env.endpoint {
            builder = builder.endpoint_url(ep);
        }
        if env.force_path_style {
            builder = builder.force_path_style(true);
        }
        let s3 = S3Client::from_conf(builder.build());
        let key = format!("probe/conditional-ops-{}.bin", uuid::Uuid::new_v4());

        let outcome = std::panic::AssertUnwindSafe(conditional_ops_probe(&s3, &env.bucket, &key))
            .catch_unwind()
            .await;

        if let Err(e) = s3
            .delete_object()
            .bucket(&env.bucket)
            .key(&key)
            .send()
            .await
        {
            eprintln!("s3 conditional-ops probe: cleanup of {key} failed: {e}");
        }

        match outcome {
            Ok(Ok(())) => {}
            Ok(Err(msg)) => panic!("s3 conditional-ops probe: {msg}"),
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }
}
