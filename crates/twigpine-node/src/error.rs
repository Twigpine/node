use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use thiserror::Error;
use twigpine_core::node_denial::NodeDenial;

#[derive(Debug, Error)]
#[error("{message}")]
pub struct LedgerRejection {
    pub(crate) denial: NodeDenial,
    pub(crate) message: String,
    pub(crate) retry_after_secs: Option<i64>,
}

impl LedgerRejection {
    pub(crate) fn new(denial: NodeDenial, message: impl Into<String>) -> Self {
        Self {
            denial,
            message: message.into(),
            retry_after_secs: None,
        }
    }
}

#[derive(Debug, Error)]
pub enum AppError {
    #[error("repo not found: {0}")]
    RepoNotFound(String),

    #[error("repo already exists: {0}")]
    RepoExists(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("unauthorized: {0}")]
    #[allow(dead_code)]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    #[allow(dead_code)]
    Forbidden(String),

    #[error("icaptcha proof required: {message}")]
    IcaptchaProofRequired {
        message: String,
        /// iCaptcha service base URL the client should solve against.
        url: String,
        /// Minimum proof level this node requires.
        level: u32,
    },

    #[error("iCaptcha verification is unavailable")]
    IcaptchaUnavailable,

    #[error("invalid request: {0}")]
    BadRequest(String),

    /// A DID was well-formed enough to carry to a resolver but no verifying key
    /// could be derived from it. Its own code rather than plain `bad_request`
    /// because the auth middleware already answers `unresolvable_did` for the
    /// same failure on a request's keyid, and a client should not have to
    /// substring-match a message to tell this apart from the other validation
    /// failures on the same route.
    #[error("unresolvable did: {0}")]
    UnresolvableDid(String),

    #[error("too many requests: {0}")]
    TooManyRequests(String),

    /// A 429 from a per-IP limiter that knows when its window frees a slot, so
    /// the response advertises that delay as `Retry-After` the way the router
    /// middleware's 429s do. `TooManyRequests` stays for limiters that have no
    /// such delay to give.
    #[error("too many requests: retry in {}s", .0.as_secs())]
    RateLimited(std::time::Duration),

    /// A signature ledger refusal, shared by the middleware and handler spends.
    #[error("signature ledger refused: {0}")]
    LedgerDenial(#[from] LedgerRejection),

    #[error("incomplete: {0}")]
    Incomplete(String),

    /// A bounded search that could not complete. `continuation`, when present, is the
    /// sealed scan position the caller echoes as `?scan=` to resume where the search
    /// stopped (#173 round 13, F2). It is AEAD-sealed at the mint site, never plaintext:
    /// the row it names is by construction one the caller was denied (INV-13).
    #[error("search incomplete: {message}")]
    SearchIncomplete {
        message: String,
        continuation: Option<String>,
    },

    #[error("pull request diff exceeds the {0}-byte limit")]
    DiffTooLarge(usize),

    #[error("git error: {0}")]
    Git(String),

    #[error("git error: {0}")]
    GitClientMessage(&'static str),

    #[error("git service failed: {0}")]
    SmartHttpGit(anyhow::Error),

    #[error("git service timed out: {0}")]
    Timeout(String),

    #[error("server overloaded: {0}")]
    Overloaded(String),

    #[error("repository is busy")]
    RepoBusy,

    #[error("repository is temporarily unavailable")]
    RepoUnavailable,

    #[error("repository write was fenced by a concurrent publish")]
    RepoWriteFenced,

    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),

    #[error("internal error: {0}")]
    Internal(anyhow::Error),
}

/// Shared error code/message for "the database is unreachable", also used by
/// the degraded startup server (main.rs) and the readiness probe (server.rs)
/// so clients see one vocabulary for the condition.
pub const DB_UNAVAILABLE_CODE: &str = "db_unavailable";
pub const DB_UNAVAILABLE_MESSAGE: &str = "database is temporarily unavailable";

/// Generic client-facing message for `AppError::Internal`. The real error is
/// logged server-side; never put sqlx/anyhow detail in the HTTP body (#226).
pub const INTERNAL_ERROR_MESSAGE: &str = "an internal error occurred";

pub(crate) const GIT_SERVICE_FAILED_MESSAGE: &str = "git service failed";

/// Generic client-facing message for non-unavailable `AppError::Db`. Query /
/// schema errors stay in logs; the HTTP body must not leak them (#226).
pub const DB_ERROR_MESSAGE: &str = "a database error occurred";

/// Pool and transport failures, plus server-reported Postgres shutdown/startup
/// errors, mean the database is temporarily unavailable (retryable, 503).
/// Other server-reported errors, such as query errors, are not retryable here.
pub(crate) fn db_unavailable(e: &sqlx::Error) -> bool {
    match e {
        sqlx::Error::PoolTimedOut
        | sqlx::Error::PoolClosed
        | sqlx::Error::Io(_)
        | sqlx::Error::Tls(_) => true,
        // admin_shutdown, crash_shutdown, cannot_connect_now
        sqlx::Error::Database(db) => db
            .try_downcast_ref::<sqlx::postgres::PgDatabaseError>()
            .is_some_and(|pg| matches!(pg.code(), "57P01" | "57P02" | "57P03")),
        _ => false,
    }
}

/// The db layer returns `anyhow::Result`, so sqlx errors reach handlers inside
/// anyhow chains. Downcast them back out so the status mapping below can see
/// them — without this, every database outage surfaces as a 500 instead of a
/// 503. anyhow preserves downcastability through `.context()` layers.
impl From<anyhow::Error> for AppError {
    fn from(err: anyhow::Error) -> Self {
        match err.downcast::<sqlx::Error>() {
            Ok(sql) => AppError::Db(sql),
            // Lock contention is transient and ordinary, so it must not land as a
            // 500. The internal message names the owner slug and repo, so the
            // variant carries nothing: the detail stays in the log at the raise
            // site and the client gets a fixed retryable body.
            Err(err) => match err.downcast::<crate::git::repo_store::LockPoolBusy>() {
                Ok(_) => AppError::Overloaded("git write locks at capacity, retry shortly".into()),
                Err(err) => match err.downcast::<crate::git::repo_store::RepoBusy>() {
                    Ok(_) => AppError::RepoBusy,
                    // Same reasoning one rung down: a refused under-lock refresh is a
                    // transient storage condition, and its internal message names the
                    // owner slug and repo, so the variant carries nothing.
                    Err(err) => match err.downcast::<crate::git::repo_store::RepoUnavailable>() {
                        Ok(_) => AppError::RepoUnavailable,
                        // And one more rung: a publish the store refused twice is
                        // transient in the same way, and the retry is the client's
                        // to make. The variant carries nothing for the same reason
                        // as the two above.
                        Err(err) => match err.downcast::<crate::git::repo_store::RepoWriteFenced>()
                        {
                            Ok(_) => AppError::RepoWriteFenced,
                            Err(err) => AppError::Internal(err),
                        },
                    },
                },
            },
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, code, message) = match &self {
            AppError::RepoNotFound(r) => (
                StatusCode::NOT_FOUND,
                "repo_not_found",
                format!("repository '{r}' not found"),
            ),
            AppError::RepoExists(r) => (
                StatusCode::CONFLICT,
                "repo_exists",
                format!("repository '{r}' already exists"),
            ),
            AppError::Conflict(msg) => (StatusCode::CONFLICT, "conflict", msg.clone()),
            AppError::NotFound(msg) => (StatusCode::NOT_FOUND, "not_found", msg.clone()),
            AppError::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, "not_an_agent", msg.clone()),
            AppError::Forbidden(msg) => (StatusCode::FORBIDDEN, "forbidden", msg.clone()),
            // iCaptcha challenges carry structured discovery so clients don't have to
            // scrape the message: the service URL and required level are returned as
            // both JSON fields and `x-icaptcha-url` / `x-icaptcha-level` headers
            // (mirroring the header-bearing `human_detected` response in auth/mod.rs).
            AppError::IcaptchaProofRequired {
                message,
                url,
                level,
            } => {
                use axum::http::HeaderValue;
                let body = Json(json!({
                    "error": "icaptcha_proof_required",
                    "message": message,
                    "icaptcha_url": url,
                    "required_level": level,
                }));
                let mut resp = (StatusCode::FORBIDDEN, body).into_response();
                let headers = resp.headers_mut();
                if let Ok(v) = HeaderValue::from_str(url) {
                    headers.insert("x-icaptcha-url", v);
                }
                if let Ok(v) = HeaderValue::from_str(&level.to_string()) {
                    headers.insert("x-icaptcha-level", v);
                }
                return resp;
            }
            AppError::IcaptchaUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "icaptcha_unavailable",
                "iCaptcha verification is unavailable".into(),
            ),
            AppError::BadRequest(msg) => (StatusCode::BAD_REQUEST, "bad_request", msg.clone()),
            AppError::UnresolvableDid(msg) => {
                (StatusCode::BAD_REQUEST, "unresolvable_did", msg.clone())
            }
            // Same wire code as the flood brake's `too_many_requests`, taken
            // from the shared enum rather than retyped so the two cannot drift.
            AppError::TooManyRequests(msg) => (
                StatusCode::TOO_MANY_REQUESTS,
                twigpine_core::node_denial::NodeDenial::RateLimited.as_str(),
                msg.clone(),
            ),
            AppError::RateLimited(_) => (
                StatusCode::TOO_MANY_REQUESTS,
                twigpine_core::node_denial::NodeDenial::RateLimited.as_str(),
                crate::rate_limit::RATE_LIMIT_MESSAGE.to_string(),
            ),
            AppError::LedgerDenial(LedgerRejection {
                denial, message, ..
            }) => (
                StatusCode::from_u16(denial.status())
                    .expect("NodeDenial status is a valid HTTP code"),
                denial.as_str(),
                message.clone(),
            ),
            AppError::Incomplete(msg) => {
                (StatusCode::UNPROCESSABLE_ENTITY, "incomplete", msg.clone())
            }
            // A bounded search that could not complete (the CID resolver hit its
            // legacy-probe or walk ceiling), distinct from the 404 that asserts a
            // definitive not-found: absence was NOT proven, so the caller should
            // retry rather than treat it as gone (#173, F2). 503, retryable.
            AppError::SearchIncomplete { message, .. } => (
                StatusCode::SERVICE_UNAVAILABLE,
                "search_incomplete",
                message.clone(),
            ),
            AppError::DiffTooLarge(limit) => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "diff_too_large",
                format!("pull request diff exceeds the {limit}-byte limit"),
            ),
            AppError::Git(msg) => {
                tracing::error!(error = %msg, "git failure");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "git_error",
                    GIT_SERVICE_FAILED_MESSAGE.into(),
                )
            }
            AppError::GitClientMessage(msg) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "git_error",
                (*msg).into(),
            ),
            AppError::SmartHttpGit(e) => {
                tracing::error!(error = %format!("{e:#}"), "smart HTTP git failure");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "git_error",
                    GIT_SERVICE_FAILED_MESSAGE.into(),
                )
            }
            // 504, distinct from the 500 git_error and from the read-gate's 404 /
            // the auth 401, so the client can tell a deadline from a failure.
            AppError::Timeout(msg) => (StatusCode::GATEWAY_TIMEOUT, "git_timeout", msg.clone()),
            // 503, retryable: a transient resource contention (e.g. the repo lock
            // pool is pinned by a write burst or a purge holds the key), distinct
            // from the 500 git_error so the client knows to back off and retry.
            // 503 with a FIXED body: the caller should retry, and must not be told
            // which repo is contended or for how long.
            AppError::RepoBusy => (
                StatusCode::SERVICE_UNAVAILABLE,
                "repo_busy",
                "repository is busy — retry".into(),
            ),
            // 503 with a FIXED body for the same reason: the caller should retry, and
            // must not be told which repo could not be refreshed or why.
            AppError::RepoUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "repo_unavailable",
                "repository is temporarily unavailable, retry".into(),
            ),
            // 503 with a FIXED body again, and its own code: the caller should
            // retry, but the condition is not contention, so a client that
            // distinguishes them should be able to. The body must not say which
            // repo lost its publish or to whom.
            AppError::RepoWriteFenced => (
                StatusCode::SERVICE_UNAVAILABLE,
                "repo_write_fenced",
                "repository changed underneath this write, retry".into(),
            ),
            AppError::Db(e) if db_unavailable(e) => (
                StatusCode::SERVICE_UNAVAILABLE,
                DB_UNAVAILABLE_CODE,
                DB_UNAVAILABLE_MESSAGE.into(),
            ),
            // 503 with a Retry-After (attached after this match — the shared tail
            // can't carry per-variant headers). This is the single place Overloaded
            // becomes a response, so it can never ship a 503 without the retry hint.
            AppError::Overloaded(msg) => {
                (StatusCode::SERVICE_UNAVAILABLE, "overloaded", msg.clone())
            }
            // Opaque body + server log: bare `?` on sqlx paths becomes `AppError::Db`
            // via `From`, so this arm (not `Internal`) is the common leak for open
            // routes like GET /api/v1/repos and GET /api/v1/peers (#226).
            AppError::Db(e) => {
                tracing::error!(error = %e, "database error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    DB_ERROR_MESSAGE.into(),
                )
            }
            // Opaque body: handlers that map with `.map_err(AppError::Internal)`
            // (e.g. GET /ipfs/{cid}) land here; other DB failures usually hit `Db`.
            // Log `{e:#}` so context-wrapped anyhow chains keep the leaf cause
            // (Display alone is only the outermost layer; see api/repos.rs).
            AppError::Internal(e) => {
                tracing::error!(error = %format!("{e:#}"), "internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    INTERNAL_ERROR_MESSAGE.into(),
                )
            }
        };

        let mut body = json!({
            "error": code,
            "message": message,
        });
        // A truncated CID search may carry the sealed position the caller echoes as
        // `?scan=` to resume. Rendered as a third body field, present only when the
        // shed actually left something to resume: a wrapped scan and a throttled
        // request both omit it, and its ABSENCE is what tells a caller the ladder is
        // over. It is opaque ciphertext; see `twigpine_core::scan_token`.
        if let AppError::SearchIncomplete {
            continuation: Some(token),
            ..
        } = &self
        {
            body["continuation"] = json!(token);
        }

        let mut resp = (status, Json(body)).into_response();
        if matches!(
            self,
            AppError::TooManyRequests(_) | AppError::RateLimited(_)
        ) {
            use axum::http::HeaderValue;
            let code = twigpine_core::node_denial::NodeDenial::RateLimited.as_str();
            if let Ok(v) = HeaderValue::from_str(code) {
                resp.headers_mut().insert("X-Twigpine-Error", v);
            }
        }
        if let AppError::LedgerDenial(rejection) = &self {
            let headers = resp.headers_mut();
            headers.insert(
                "X-Twigpine-Error",
                axum::http::HeaderValue::from_static(code),
            );
            if let Some(seconds) = rejection.retry_after_secs {
                headers.insert(
                    axum::http::header::RETRY_AFTER,
                    axum::http::HeaderValue::from(seconds),
                );
            }
        }
        // Both retryable 503s advertise when to retry: Overloaded (capacity shed) and
        // SearchIncomplete (a bounded CID search cut short by a cap — retry may complete
        // it). They ride the shared tail above for body/status, so the header is attached
        // here rather than in bespoke early returns, keeping each variant handled once.
        if matches!(
            self,
            AppError::Overloaded(_)
                | AppError::SearchIncomplete { .. }
                | AppError::RepoBusy
                | AppError::RepoUnavailable
                | AppError::RepoWriteFenced
        ) {
            resp.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from_static("1"),
            );
        }
        if let AppError::RateLimited(retry_after) = &self {
            resp.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from(retry_after.as_secs().max(1)),
            );
        }
        resp
    }
}

pub type Result<T> = std::result::Result<T, AppError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflict_maps_to_409() {
        assert_eq!(
            AppError::Conflict("task not claimable".into())
                .into_response()
                .status(),
            StatusCode::CONFLICT
        );
    }

    #[test]
    fn timeout_maps_to_504_distinct_from_git_500() {
        assert_eq!(
            AppError::Timeout("x".into()).into_response().status(),
            StatusCode::GATEWAY_TIMEOUT
        );
        // Guard against a swap with the generic git failure (500).
        assert_eq!(
            AppError::Git("x".into()).into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[tokio::test]
    async fn git_error_body_is_opaque() {
        use serde_json::{json, Value};

        let resp =
            AppError::Git("git log failed for HEAD: fatal: loose object abc123 is corrupt".into())
                .into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let v: Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(
            v,
            json!({
                "error": "git_error",
                "message": GIT_SERVICE_FAILED_MESSAGE,
            })
        );
    }

    #[test]
    fn too_many_requests_carries_rate_limited_header() {
        use axum::http::HeaderValue;
        let resp = AppError::TooManyRequests("slow down".into()).into_response();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers().get("X-Twigpine-Error"),
            Some(&HeaderValue::from_static("rate_limited"))
        );
    }

    #[test]
    fn rate_limited_carries_header_and_retry_after() {
        use axum::http::HeaderValue;
        let resp = AppError::RateLimited(std::time::Duration::from_secs(7)).into_response();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers().get("X-Twigpine-Error"),
            Some(&HeaderValue::from_static("rate_limited"))
        );
        assert_eq!(
            resp.headers().get("retry-after"),
            Some(&HeaderValue::from_static("7"))
        );
    }

    #[test]
    fn overloaded_maps_to_503_with_retry_after() {
        let resp = AppError::Overloaded("x".into()).into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get("retry-after").unwrap().to_str().unwrap(),
            "1"
        );
    }

    /// A 429 does not advertise a retry interval: the status-claim caps behind
    /// it are per-commit and append-only, so a client honoring a 1s hint would
    /// retry a request that can never succeed.
    #[test]
    fn too_many_requests_carries_no_retry_after() {
        let resp = AppError::TooManyRequests("x".into()).into_response();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().get("retry-after").is_none());
    }

    /// #226: raw sqlx/DB detail must never appear in the Internal 500 body.
    #[tokio::test]
    async fn internal_error_body_is_opaque() {
        use serde_json::{json, Value};

        let leak = "error returned from database: relation \"repos\" does not exist";
        let resp = AppError::Internal(anyhow::anyhow!("{leak}")).into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let v: Value = serde_json::from_slice(&bytes).expect("json body");
        // Exact object: a new `detail` field with different sensitive text must
        // also fail, not only a repeat of the original error string.
        assert_eq!(
            v,
            json!({
                "error": "internal_error",
                "message": INTERNAL_ERROR_MESSAGE,
            })
        );
    }

    /// #226: `AppError::Db` query errors (the common `?` path) must also be opaque.
    #[tokio::test]
    async fn db_error_body_is_opaque() {
        use serde_json::{json, Value};

        let resp = AppError::Db(sqlx::Error::Protocol(
            "error returned from database: column \"is_public\" does not exist".into(),
        ))
        .into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let v: Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(
            v,
            json!({
                "error": "db_error",
                "message": DB_ERROR_MESSAGE,
            })
        );
    }

    /// Connection-level failures must stay 503 `db_unavailable`, not collapse
    /// into the opaque 500 `db_error` arm if `db_unavailable` loses a variant.
    #[tokio::test]
    async fn db_pool_timeout_stays_503_unavailable() {
        use serde_json::{json, Value};

        let resp = AppError::Db(sqlx::Error::PoolTimedOut).into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let v: Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(
            v,
            json!({
                "error": DB_UNAVAILABLE_CODE,
                "message": DB_UNAVAILABLE_MESSAGE,
            })
        );
    }

    async fn assert_postgres_sqlstate_response(
        pool: &sqlx::PgPool,
        code: &str,
        status: StatusCode,
        body: serde_json::Value,
    ) {
        let sql =
            format!("DO $$ BEGIN RAISE EXCEPTION 'server detail' USING ERRCODE = '{code}'; END $$");
        let err = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .execute(pool)
            .await
            .unwrap_err();
        assert_eq!(
            err.as_database_error()
                .and_then(|err| err.code())
                .as_deref(),
            Some(code)
        );

        let err = AppError::from(anyhow::Error::new(err).context("running query"));
        let resp = err.into_response();
        assert_eq!(resp.status(), status, "SQLSTATE {code}");

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).expect("json body"),
            body,
            "SQLSTATE {code}"
        );
    }

    async fn assert_postgres_shutdown_response(pool: &sqlx::PgPool, code: &str) {
        assert_postgres_sqlstate_response(
            pool,
            code,
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "error": DB_UNAVAILABLE_CODE,
                "message": DB_UNAVAILABLE_MESSAGE,
            }),
        )
        .await;
    }

    #[sqlx::test(migrations = false)]
    async fn postgres_sqlstate_admin_shutdown_is_retryable(pool: sqlx::PgPool) {
        assert_postgres_shutdown_response(&pool, "57P01").await;
    }

    #[sqlx::test(migrations = false)]
    async fn postgres_sqlstate_crash_shutdown_is_retryable(pool: sqlx::PgPool) {
        assert_postgres_shutdown_response(&pool, "57P02").await;
    }

    #[sqlx::test(migrations = false)]
    async fn postgres_sqlstate_cannot_connect_now_is_retryable(pool: sqlx::PgPool) {
        assert_postgres_shutdown_response(&pool, "57P03").await;
    }

    #[sqlx::test(migrations = false)]
    async fn postgres_sqlstate_other_errors_stay_opaque_500(pool: sqlx::PgPool) {
        for code in ["57014", "57P04", "57P05", "08P01", "42703", "53300"] {
            assert_postgres_sqlstate_response(
                &pool,
                code,
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "error": "db_error",
                    "message": DB_ERROR_MESSAGE,
                }),
            )
            .await;
        }
    }

    /// #251: bare `?` on anyhow-wrapped sqlx relies on this downcast so a
    /// closed pool becomes 503 `db_unavailable`, not 500 `internal_error`.
    #[test]
    fn pool_closed_via_anyhow_from_is_503_db_unavailable() {
        let err: AppError = anyhow::Error::from(sqlx::Error::PoolClosed).into();
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn db_io_error_stays_503_unavailable_direct_and_via_anyhow() {
        use serde_json::{json, Value};

        let expected = json!({
            "error": DB_UNAVAILABLE_CODE,
            "message": DB_UNAVAILABLE_MESSAGE,
        });

        let direct = AppError::Db(sqlx::Error::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        )))
        .into_response();
        assert_eq!(direct.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(direct.into_body(), usize::MAX)
            .await
            .expect("read body");
        let v: Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(v, expected);

        let wrapped: AppError = anyhow::Error::from(sqlx::Error::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "broken pipe",
        )))
        .context("running query")
        .into();
        let resp = wrapped.into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let v: Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(v, expected);
    }

    #[tokio::test]
    async fn db_row_not_found_stays_opaque_500() {
        use serde_json::{json, Value};

        let expected = json!({
            "error": "db_error",
            "message": DB_ERROR_MESSAGE,
        });

        let direct = AppError::Db(sqlx::Error::RowNotFound).into_response();
        assert_eq!(direct.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(direct.into_body(), usize::MAX)
            .await
            .expect("read body");
        let v: Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(v, expected);

        let wrapped: AppError = anyhow::Error::from(sqlx::Error::RowNotFound)
            .context("fetching row")
            .into();
        let resp = wrapped.into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let v: Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(v, expected);
    }

    #[test]
    fn lock_pool_busy_via_anyhow_from_is_503_overloaded() {
        let err: AppError = anyhow::Error::new(crate::git::repo_store::LockPoolBusy).into();
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get("retry-after").unwrap().to_str().unwrap(),
            "1"
        );
    }

    #[test]
    fn repo_busy_unavailable_and_fenced_advertise_retry_after() {
        for err in [
            AppError::RepoBusy,
            AppError::RepoUnavailable,
            AppError::RepoWriteFenced,
        ] {
            let resp = err.into_response();
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                resp.headers().get("retry-after").unwrap().to_str().unwrap(),
                "1"
            );
        }
    }
}
