use async_graphql::http::ALL_WEBSOCKET_PROTOCOLS;
use async_graphql_axum::{GraphQLProtocol, GraphQLRequest, GraphQLResponse, GraphQLWebSocket};
use axum::extract::{DefaultBodyLimit, WebSocketUpgrade};
use axum::{
    extract::State,
    middleware,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use futures::StreamExt as _;
use serde_json::json;
use std::time::Duration;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::{DefaultOnFailure, DefaultOnResponse, TraceLayer};
use tracing::Level;

use crate::api::{
    agents, arweave, bounties, certs, changelog, events, hf, ipfs, issues, keygraft, labels,
    models, peers, profiles, protect, pulls, register, replicas, repos, resolve, stars, status,
    tasks, visibility, webhooks,
};
use crate::auth;
use crate::rate_limit;
use crate::state::AppState;

fn graphql_ledger_denial(
    denial: twigpine_core::node_denial::NodeDenial,
    message: String,
) -> GraphQLResponse {
    let mut extensions = async_graphql::ErrorExtensionValues::default();
    extensions.set("code", denial.as_str());
    let mut error = async_graphql::ServerError::new(message, None);
    error.extensions = Some(extensions);
    async_graphql::Response::from_errors(vec![error]).into()
}

async fn graphql_handler(
    State(state): State<AppState>,
    auth: Option<axum::Extension<crate::auth::AuthenticatedDid>>,
    signature_identity: Option<axum::Extension<crate::auth::SignatureIdentity>>,
    headers: axum::http::HeaderMap,
    rate_limit::PeerAddr(peer): rate_limit::PeerAddr,
    req: GraphQLRequest,
) -> GraphQLResponse {
    // `optional_signature` attaches the verified DID when a signature is present.
    // Thread it into request-scoped GraphQL data; mutations spend that signature
    // below and enforce the DID in-resolver while queries stay open.
    let mut inner = req.into_inner();
    let has_authenticated_did = auth.is_some();
    if let Some(axum::Extension(did)) = auth {
        inner = inner.data(did);
    }
    // The anonymous `tasks`/`task` resolvers run the same #268 visibility gate
    // as the REST read routes and cost the node the same queries, so they carry
    // the same per-IP brake. It rides as request data rather than a router layer
    // because /graphql is one endpoint for every operation — see `TaskReadBrake`
    // (#327 review). It debits before the gate runs, but unlike the REST layer
    // it sits inside `optional_signature`, so it brakes the gate's query cost
    // and not signature verification.
    inner = inner.data(rate_limit::TaskReadBrake {
        limiter: state.task_read_rate_limiter.clone(),
        key: state.client_key(&headers, peer),
        request_count: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    });

    // Classify the whole document rather than the selected operation: spending
    // for an unused mutation is safer than trusting operationName routing.
    let contains_mutation = inner
        .parsed_query()
        .map(|document| {
            document.operations.iter().any(|(_, operation)| {
                operation.node.ty == async_graphql::parser::types::OperationType::Mutation
            })
        })
        .unwrap_or(false);
    if contains_mutation {
        if let Some(axum::Extension(identity)) = signature_identity {
            // Spend before resolver validation, as REST does: a signed mutation
            // refused for ownership or input is still single-use.
            if let Err(rejection) = auth::spend_signature(&state, &identity).await {
                return graphql_ledger_denial(rejection.denial, rejection.message);
            }
        } else if has_authenticated_did {
            return graphql_ledger_denial(
                twigpine_core::node_denial::NodeDenial::IdentityMissing,
                "the request reached the signature ledger without a verified identity".to_string(),
            );
        }
    }
    state.graphql_schema.execute(inner).await.into()
}

async fn graphql_ws_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    rate_limit::PeerAddr(peer): rate_limit::PeerAddr,
    auth: Option<axum::Extension<auth::AuthenticatedDid>>,
    protocol: GraphQLProtocol,
    upgrade: WebSocketUpgrade,
) -> axum::response::Response {
    let key = state.client_key(&headers, peer);
    let Some(permit) = state.graphql_ws_per_client.try_acquire(&key) else {
        // A shed is retried by clients, so it refunds the upgrade the middleware
        // already charged, as the encrypted blob serve path does.
        state.graphql_ws_rate_limiter.refund(&key).await;
        return crate::error::AppError::Overloaded(
            "GraphQL WebSocket connections at capacity for this source, retry shortly".into(),
        )
        .into_response();
    };
    let mut data = async_graphql::Data::default();
    if let Some(axum::Extension(did)) = auth {
        data.insert(did);
    }
    data.insert(rate_limit::WsQueryBudget {
        limiter: state.write_rate_limiter.clone(),
        key: key.clone(),
    });
    data.insert(rate_limit::TaskReadBrake {
        limiter: state.task_read_rate_limiter.clone(),
        key,
        request_count: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    });
    let schema = state.graphql_ws_schema.as_ref().clone();
    let idle_timeout = Duration::from_secs(state.config.graphql_ws_idle_timeout_secs);
    // The same bound a POST body gets. A frame over it is refused on its declared
    // length; the message limit stops fragments adding up past it.
    upgrade
        .max_frame_size(SIGNED_BODY_LIMIT)
        .max_message_size(SIGNED_BODY_LIMIT)
        .protocols(ALL_WEBSOCKET_PROTOCOLS)
        .on_upgrade(move |stream| async move {
            let _permit = permit;
            let (sink, input) = stream.split();
            let (activity, last_activity) =
                tokio::sync::watch::channel(tokio::time::Instant::now());
            let input = input.inspect(move |message| {
                if message.is_ok() {
                    activity.send_replace(tokio::time::Instant::now());
                }
            });
            let idle = async {
                loop {
                    let deadline = *last_activity.borrow() + idle_timeout;
                    tokio::time::sleep_until(deadline).await;
                    if *last_activity.borrow() + idle_timeout <= tokio::time::Instant::now() {
                        break;
                    }
                }
            };
            // The deadline also runs while sending is stalled and before connection_init.
            tokio::select! {
                () = GraphQLWebSocket::new_with_pair(sink, input, schema, protocol)
                    .with_data(data)
                    .serve() => {}
                () = idle => {}
            }
        })
        .into_response()
}

async fn graphql_playground() -> impl IntoResponse {
    axum::response::Html(async_graphql::http::playground_source(
        async_graphql::http::GraphQLPlaygroundConfig::new("/graphql")
            .subscription_endpoint("/graphql/ws"),
    ))
}

/// Pre-auth body-buffer ceiling for every signed route group except the git write
/// routes. Deliberately equal to axum's `DefaultBodyLimit` (2 MB), which is what
/// these groups' `Bytes`/`Json` extractors already enforce: that default works
/// through a request extension the extractors consult, and `require_signature`
/// collects the raw body itself, so it never saw the cap. Matching the number
/// keeps this change behavior-preserving on the response path (nothing that used
/// to be accepted starts failing) and purely a memory fix.
pub const SIGNED_BODY_LIMIT: usize = 2 * 1024 * 1024;

/// Wall-clock deadline for buffering a non-git signed request body in
/// [`auth::require_signature`] and [`auth::optional_signature`]. Caps slow-loris
/// and stalled senders on the 2 MB API routes while keeping the git smart-HTTP
/// groups on their configured `git_service_timeout_secs` budget.
pub const SIGNED_BODY_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Applies the standard auth middleware stack to a router. Axum runs the LAST
/// `.layer` first, so the three below run in this order for every matched
/// request: `require_signature` (verifies the RFC 9421 signature, sets
/// `AuthenticatedDid` and `SignatureIdentity`), then `require_ucan_chain`
/// (reads the DID), then `consume_signature` (spends the signature).
///
/// The ledger runs last of the three on purpose. If it ran before
/// `require_ucan_chain`, a request with a good signature but a rejected UCAN
/// would burn its key and the client could not retry those exact bytes.
/// Consuming before the handler, rather than inside it, is what closes the
/// concurrent-replay race: two copies of the same signature race the ledger, not
/// the handler.
///
/// It is not the last check overall, so some rejections do still cost a ledger
/// row. Any layer added inside the router passed in runs AFTER the ledger
/// (`creation_routes` puts `rate_limit_by_did` there), and every check the
/// handler itself makes (the iCaptcha 403, ownership, existence) runs later
/// still. A request refused by the per-DID throttle, by iCaptcha, or by the
/// handler has already spent its signature and must re-sign to retry. Only a
/// per-IP brake layered outside this stack rejects a request before the ledger
/// is charged.
///
/// `body_limit` bounds both the bytes and wall-clock read time `require_signature`
/// spends buffering the request body before it has authenticated anything (see
/// [`auth::SignatureBodyLimit`]): `max_pack_bytes` with `git_service_timeout_secs`
/// for the git write group, [`auth::SignatureBodyLimit::standard`] for every
/// other group.
fn add_auth_layers(
    router: Router<AppState>,
    state: AppState,
    body_limit: auth::SignatureBodyLimit,
) -> Router<AppState> {
    router
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::consume_signature,
        ))
        .layer(middleware::from_fn_with_state(
            state,
            auth::require_ucan_chain,
        ))
        .layer(middleware::from_fn_with_state(
            body_limit,
            auth::require_signature,
        ))
}

/// Attach the shared per-IP write brake to an authenticated write-route group,
/// outermost so a flood is rejected before signature verification. Every
/// authenticated non-creation write group MUST call this or it silently ships
/// unbraked with no compile error. Deliberately a separate call, NOT folded into
/// `add_auth_layers`: the creation routes use a different bucket
/// (`create_ip_rate_limiter`) and the graphql group is not built through
/// `add_auth_layers`, so a helper keyed on auth would attach the wrong limiter.
trait WriteBraked {
    fn write_braked(self, limiter: &rate_limit::IpRateLimiter) -> Self;
}

impl WriteBraked for Router<AppState> {
    fn write_braked(self, limiter: &rate_limit::IpRateLimiter) -> Self {
        self.layer(middleware::from_fn(rate_limit::rate_limit_by_ip))
            .layer(axum::Extension(limiter.clone()))
    }
}

pub fn build_router(state: AppState) -> Router {
    // ── GraphQL routes ─────────────────────────────────────────────────────
    // Per-IP write brake, shared across every authenticated non-creation write
    // group (see `AppState::write_rate_limiter`). Built once here so each group
    // clones the same bucket; attached outermost on each group so a flood is
    // rejected before auth runs. Separate bucket from the creation brake.
    let write_ip_limiter = rate_limit::IpRateLimiter {
        limiter: state.write_rate_limiter.clone(),
        trust: state.push_limiter_trust,
        trusted_peers: state.push_limiter_trusted_peers.clone(),
    };

    let graphql_http = Router::new()
        // `GraphQLRequest` reads the raw body to its end, past axum's default
        // limit, so the POST carries its own bound for unsigned callers.
        .route(
            "/graphql",
            post(graphql_handler)
                .route_layer(middleware::from_fn_with_state(
                    auth::SignatureBodyLimit::standard(),
                    auth::limit_body,
                ))
                .get(graphql_playground),
        )
        // Attach the verified DID when a signature is present. The write brake
        // counts every /graphql request because it cannot tell a query POST from
        // a mutation POST. WebSocket upgrades have their own budget below.
        .layer(middleware::from_fn_with_state(
            auth::SignatureBodyLimit::standard(),
            auth::optional_signature,
        ))
        .write_braked(&write_ip_limiter);
    let graphql_ws_limiter = rate_limit::IpRateLimiter {
        limiter: state.graphql_ws_rate_limiter.clone(),
        trust: state.push_limiter_trust,
        trusted_peers: state.push_limiter_trusted_peers.clone(),
    };
    let graphql_ws = Router::new()
        .route("/graphql/ws", get(graphql_ws_handler))
        .layer(middleware::from_fn_with_state(
            auth::SignatureBodyLimit::standard(),
            auth::optional_signature,
        ))
        .layer(middleware::from_fn(rate_limit::rate_limit_by_ip))
        .layer(axum::Extension(graphql_ws_limiter));
    let graphql_routes = graphql_http.merge(graphql_ws);

    // ── Task routes (write — require HTTP Signature + per-IP write brake) ──
    let task_write_routes = add_auth_layers(
        Router::new()
            .route("/api/v1/tasks", post(tasks::create_task))
            .route("/api/v1/tasks/{id}/claim", post(tasks::claim_task))
            .route("/api/v1/tasks/{id}/complete", post(tasks::complete_task))
            .route("/api/v1/tasks/{id}/fail", post(tasks::fail_task)),
        state.clone(),
        auth::SignatureBodyLimit::standard(),
    )
    .write_braked(&write_ip_limiter);

    // ── Task routes (read — open, but scoped) ──────────────────────────────
    // `optional_signature` attaches the verified DID when a signature is present
    // so the handlers can identify the caller; the routes stay anonymous-reachable,
    // but each task/row is gated to its delegator, its assignee, or (for a
    // repo-scoped task) whoever can read that repo (#268 — these routes previously
    // carried no gate and no identity at all).
    // Both routes also carry a per-IP flood brake, mirroring `/ipfs/{cid}`: they are
    // anon-reachable and the gate above costs a task lookup plus deduped-repo and
    // visibility-rule queries *before* the opaque 404, so a prober pays nothing and
    // the node pays per request. The limiter is the outermost layer so a flood is
    // rejected before signature verification and the visibility queries run. The
    // extension MUST be attached or `rate_limit_by_ip` is a silent no-op.
    let task_read_limiter = rate_limit::IpRateLimiter {
        limiter: state.task_read_rate_limiter.clone(),
        trust: state.push_limiter_trust,
        trusted_peers: state.push_limiter_trusted_peers.clone(),
        // Braking reads is this limiter's job; no write-only exemption.
    };
    let task_read_routes = Router::new()
        .route("/api/v1/tasks", get(tasks::list_tasks))
        .route("/api/v1/tasks/{id}", get(tasks::get_task))
        .layer(middleware::from_fn_with_state(
            auth::SignatureBodyLimit::standard(),
            auth::optional_signature,
        ))
        .layer(middleware::from_fn(rate_limit::rate_limit_by_ip))
        .layer(axum::Extension(task_read_limiter));

    // keygraft identity logs: self-certifying writes, but still per-IP
    // braked because verification is unauthenticated cryptographic work. The
    // body limit is the endpoint's documented outer input bound plus JSON
    // quoting slack; the handler checks the exact bound before parsing.
    let keygraft_routes = Router::new()
        .route(
            "/api/v1/identity/keygraft",
            post(keygraft::post_keygraft_log),
        )
        .route(
            "/api/v1/identity/keygraft/witness",
            get(keygraft::get_keygraft_witness_key),
        )
        .route(
            "/api/v1/identity/{did}/keygraft",
            get(keygraft::get_keygraft_log),
        )
        .route(
            "/api/v1/identity/{did}/keygraft/receipts",
            get(keygraft::get_keygraft_receipts),
        )
        .layer(DefaultBodyLimit::max(
            keygraft::MAX_KEYGRAFT_INPUT_BYTES + 1024,
        ))
        .write_braked(&write_ip_limiter);

    // ── Rate-limited creation routes — require HTTP Signature, plus a per-DID
    // throttle AND a per-IP flood brake. The per-DID limiter (inner) caps a
    // single identity; the per-IP limiter (outer) caps a DID farm that mints a
    // fresh throwaway did:key per repo to slip past both the per-DID limit and
    // the iCaptcha gate — the mechanism behind the recurring spam-repo floods.
    // The per-IP layer wraps the auth layer (outermost = runs first) so flood
    // traffic is rejected before signature verification burns CPU, matching the
    // push path.
    let limiter = state.rate_limiter.clone();
    let create_ip_limiter = rate_limit::IpRateLimiter {
        limiter: state.create_ip_rate_limiter.clone(),
        trust: state.push_limiter_trust,
        trusted_peers: state.push_limiter_trusted_peers.clone(),
    };
    let creation_routes = add_auth_layers(
        Router::new()
            .route("/api/v1/repos", post(repos::create_repo))
            .route("/api/register", post(register::register))
            .route("/api/v1/repos/{owner}/{repo}/fork", post(repos::fork_repo))
            .route(
                "/api/v1/repos/{owner}/{repo}/issues",
                post(issues::create_issue),
            )
            .route("/api/v1/repos/{owner}/{repo}/pulls", post(pulls::create_pr))
            .layer(middleware::from_fn(rate_limit::rate_limit_by_did))
            .layer(axum::Extension(limiter)),
        state.clone(),
        auth::SignatureBodyLimit::standard(),
    )
    .layer(middleware::from_fn(rate_limit::rate_limit_by_ip))
    .layer(axum::Extension(create_ip_limiter));

    // ── Write routes — require HTTP Signature + per-IP write brake ────────
    // Same per-IP flood defense as the creation routes, on its own `write`
    // bucket (see `AppState::write_rate_limiter`). Per-DID is deliberately not
    // paired (a DID farm never trips it; busy legitimate agents would false-
    // positive). The bundled visibility GET is a read that also draws from the
    // write bucket — harmless, since the bucket is sized far above any legit
    // per-IP read rate.
    let write_routes = add_auth_layers(
        Router::new()
            .route(
                "/api/v1/repos/{owner}/{repo}/pulls/{number}/merge",
                post(pulls::merge_pr),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/pulls/{number}/close",
                post(pulls::close_pr),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/pulls/{number}/reviews",
                post(pulls::create_review),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/pulls/{number}/comments",
                post(pulls::create_comment),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/hooks",
                post(webhooks::create_webhook),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/hooks/{id}",
                axum::routing::delete(webhooks::delete_webhook),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/branches/{branch}/protect",
                post(protect::protect_branch),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/branches/{branch}/protect",
                axum::routing::delete(protect::unprotect_branch),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/star",
                axum::routing::put(stars::star_repo),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/star",
                axum::routing::delete(stars::unstar_repo),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/replicas",
                axum::routing::put(replicas::register_replica),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/replicas",
                axum::routing::delete(replicas::unregister_replica),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/labels",
                post(labels::add_label),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/labels/{label}",
                axum::routing::delete(labels::remove_label),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/homepage",
                axum::routing::put(repos::set_homepage),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/visibility",
                axum::routing::put(visibility::set_visibility)
                    .delete(visibility::remove_visibility)
                    .get(visibility::list_visibility),
            )
            .route(
                "/api/v1/agents/{did}",
                axum::routing::delete(agents::deregister_agent),
            ),
        state.clone(),
        auth::SignatureBodyLimit::standard(),
    )
    .write_braked(&write_ip_limiter);

    // ── Status claim writes — signature, plus the per-DID throttle AND the
    // per-IP flood brake `creation_routes` carries. Not in `write_routes`, which
    // has neither: every call here appends a row, so an unthrottled writer grows
    // the claim log on demand and the three per-repo caps would be the only bound.
    let status_write_routes = add_auth_layers(
        Router::new()
            .route(
                "/api/v1/repos/{owner}/{repo}/statuses/{sha}",
                post(status::create_status),
            )
            .layer(middleware::from_fn(rate_limit::rate_limit_by_did))
            .layer(axum::Extension(state.rate_limiter.clone())),
        state.clone(),
        auth::SignatureBodyLimit::standard(),
    )
    // The route's advertised body bound, applied at the transport. It sits
    // OUTSIDE the auth layers because `require_signature` collects and hashes
    // the whole body before any handler runs: the handler's own check measures
    // an allocation that has already happened, so without this layer the 8 KiB
    // figure bounded what gets stored and not what gets buffered, and
    // concurrent requests multiplied exactly the cost it was written to
    // prevent. It sits INSIDE the rate limiters so an oversized request is
    // still counted by the per-IP brake before it is refused.
    //
    // A declared Content-Length over the limit is answered 413 without reading
    // a byte; a body that declares nothing (or understates) is truncated at the
    // limit and fails where it is read, which `require_signature` reports as an
    // unreadable body.
    .layer(RequestBodyLimitLayer::new(status::MAX_REQUEST_BODY_BYTES))
    // The one route that persists the signed request body, so the one route
    // whose signature material carries it. Applied OUTSIDE `add_auth_layers`
    // (outermost = runs first) because `require_signature` reads this marker to
    // decide whether to carry the body; a layer added inside the auth pair runs
    // after the middleware and is never seen. `create_status` refuses an absent
    // body rather than storing an empty column, so getting this order wrong
    // fails loudly instead of quietly writing unverifiable claims.
    .layer(axum::Extension(auth::PersistsSignedBody))
    // The claim write dedups on a unique `request_digest` under a repo lock, which
    // is atomic and permanent and answers a replay 200 with the original claim, so
    // the ledger stands aside (see `auth::OwnsReplayDefense`).
    .layer(axum::Extension(auth::OwnsReplayDefense))
    .layer(middleware::from_fn(rate_limit::rate_limit_by_ip))
    .layer(axum::Extension(rate_limit::IpRateLimiter {
        limiter: state.create_ip_rate_limiter.clone(),
        trust: state.push_limiter_trust,
        trusted_peers: state.push_limiter_trusted_peers.clone(),
    }));

    // ── Status claim reads — open, behind `optional_signature` so the handler
    // sees the caller when one signs and still answers a public repo for an
    // anonymous reader. Without the layer the handler's optional auth extension
    // is None for EVERY caller, including the owner, and every private repo
    // reads as not-found.
    let status_read_routes = Router::new()
        .route(
            "/api/v1/repos/{owner}/{repo}/commits/{sha}/status",
            get(status::commit_status),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/pulls/{number}/status",
            get(status::pull_request_status),
        )
        .layer(middleware::from_fn_with_state(
            auth::SignatureBodyLimit::standard(),
            auth::optional_signature,
        ));

    // Body limit is raised to TWIGPINE_MAX_PACK_BYTES (default 2 GB) for git
    // routes only — all other API routes keep axum's default 2 MB cap.
    // HTTP Signature is enforced on receive-pack (push) — the git-remote-twigpine
    // helper signs requests with RFC 9421 signatures using the agent's keypair.
    let pack_limit = state.config.max_pack_bytes;
    let pack_read_timeout = std::time::Duration::from_secs(state.config.git_service_timeout_secs);
    let pack_body_limit = auth::SignatureBodyLimit::new(pack_limit, pack_read_timeout);
    // Per-IP throttle wraps the auth layer (outermost = runs first): flood
    // traffic is rejected before signature verification burns CPU. Per-DID
    // limiting is deliberately NOT used here — a DID farm (one throwaway
    // identity per repo, as in the June 2026 push flood) never trips it.
    let push_limiter = rate_limit::IpRateLimiter {
        limiter: state.push_rate_limiter.clone(),
        trust: state.push_limiter_trust,
        trusted_peers: state.push_limiter_trusted_peers.clone(),
    };
    let git_write_routes = add_auth_layers(
        Router::new()
            .route(
                "/{owner}/{repo}/git-receive-pack",
                post(repos::git_receive_pack).layer(middleware::from_fn_with_state(
                    state.clone(),
                    repos::keep_receive_pack_alive,
                )),
            )
            .layer(DefaultBodyLimit::disable())
            .layer(RequestBodyLimitLayer::new(pack_limit)),
        state.clone(),
        pack_body_limit,
    )
    .layer(middleware::from_fn(rate_limit::rate_limit_by_ip))
    .layer(axum::Extension(push_limiter));

    // ── IPFS content-addressed retrieval and pin listing ──────────────────
    // Two independent sub-routers, then merged. They share a URL prefix family
    // but have separate rate-limit policies and must not share a bucket.
    //
    // `/ipfs/{cid}` (CID resolver): carries `optional_signature` so `get_by_cid`
    // sees the caller identity and can apply per-repo visibility (#110); anon
    // callers stay anonymous and still read genuinely public content. The
    // per-IP flood brake is layered on because the resolver is anon-reachable
    // and each request can drive a full-history git walk — the brake is the
    // outermost layer (rejects a flood before the walk-admission work), mirroring
    // the push/create routers. The `IpRateLimiter` extension MUST be attached
    // or `rate_limit_by_ip` is a silent no-op.
    //
    // `/api/v1/ipfs/pins` (pin listing): now carries `optional_signature` only
    // (#121). The handler rejects requests without a verified `AuthenticatedDid`
    // with 401. It does NOT carry the CID flood brake — `list_pins` is a single
    // database query, no walk, and routing pins through the resolver's
    // bucket would let `/ipfs/{cid}` traffic exhaust the bucket and 429 the
    // pins endpoint, or let signed pin polling exhaust the bucket for legitimate
    // CID reads. The two surfaces have separate availability contracts.
    //
    // Both sub-routers are built first with their own layer sets, then merged.
    // This is the structure the prior routing guidance called for and the
    // earlier 429 test for `/ipfs/{cid}` (test_support.rs) assumes.
    let ipfs_limiter = rate_limit::IpRateLimiter {
        limiter: state.ipfs_rate_limiter.clone(),
        trust: state.push_limiter_trust,
        trusted_peers: state.push_limiter_trusted_peers.clone(),
    };
    let ipfs_cid_routes = Router::new()
        .route("/ipfs/{cid}", get(ipfs::get_by_cid))
        .layer(middleware::from_fn_with_state(
            auth::SignatureBodyLimit::standard(),
            auth::optional_signature,
        ))
        .layer(middleware::from_fn(rate_limit::rate_limit_by_ip))
        .layer(axum::Extension(ipfs_limiter));
    let ipfs_pins_routes = Router::new()
        .route("/api/v1/ipfs/pins", get(ipfs::list_pins))
        .layer(middleware::from_fn_with_state(
            auth::SignatureBodyLimit::standard(),
            auth::optional_signature,
        ));
    let ipfs_routes = ipfs_cid_routes.merge(ipfs_pins_routes);

    let resolve_limiter = rate_limit::IpRateLimiter {
        limiter: state.resolve_rate_limiter.clone(),
        trust: state.push_limiter_trust,
        trusted_peers: state.push_limiter_trusted_peers.clone(),
    };
    let resolve_routes = Router::new()
        .route("/api/v1/resolve/{did}", get(resolve::resolve_did))
        .layer(middleware::from_fn_with_state(
            auth::SignatureBodyLimit::standard(),
            auth::optional_signature,
        ))
        .layer(middleware::from_fn(rate_limit::rate_limit_by_ip))
        .layer(axum::Extension(resolve_limiter));

    // ── Arweave permanent anchors ──────────────────────────────────────────
    // `list_anchors` rejects callers without a verified `AuthenticatedDid`, so
    // unsigned enumeration is denied. The same `optional_signature` layer used
    // on the other read surfaces is applied here, closing the anonymous
    // anchor-listing gap alongside `/api/v1/ipfs/pins`. The CLI verifies
    // known item IDs independently of this local index.
    let arweave_routes = Router::new()
        .route("/api/v1/arweave/anchors", get(arweave::list_anchors))
        .layer(middleware::from_fn_with_state(
            auth::SignatureBodyLimit::standard(),
            auth::optional_signature,
        ));

    // ── Bounty routes (write — require HTTP Signature) ─────────────────
    let bounty_write_routes = add_auth_layers(
        Router::new()
            .route(
                "/api/v1/repos/{owner}/{repo}/bounties",
                post(bounties::create_bounty),
            )
            .route("/api/v1/bounties/{id}/claim", post(bounties::claim_bounty))
            .route(
                "/api/v1/bounties/{id}/submit",
                post(bounties::submit_bounty),
            )
            .route(
                "/api/v1/bounties/{id}/approve",
                post(bounties::approve_bounty),
            )
            .route(
                "/api/v1/bounties/{id}/cancel",
                post(bounties::cancel_bounty),
            )
            .route(
                "/api/v1/bounties/{id}/dispute",
                post(bounties::dispute_bounty),
            ),
        state.clone(),
        auth::SignatureBodyLimit::standard(),
    )
    .write_braked(&write_ip_limiter);

    // ── Bounty routes (read — open) ──────────────────────────────────────
    let bounty_read_routes = Router::new()
        .route(
            "/api/v1/repos/{owner}/{repo}/bounties",
            get(bounties::list_repo_bounties),
        )
        .route("/api/v1/bounties", get(bounties::list_all_bounties))
        .route("/api/v1/bounties/{id}", get(bounties::get_bounty))
        .route("/api/v1/bounties/stats", get(bounties::bounty_stats))
        .route(
            "/api/v1/agents/{did}/bounties",
            get(bounties::agent_bounty_stats),
        )
        .layer(middleware::from_fn_with_state(
            auth::SignatureBodyLimit::standard(),
            auth::optional_signature,
        ));

    let profile_write_limiter = rate_limit::RateLimiter::new_bounded(
        state.config.rate_limit_max_requests as usize,
        std::time::Duration::from_secs(state.config.rate_limit_window_secs),
        10_000,
    );
    let profile_write_routes = add_auth_layers(
        Router::new()
            .route("/api/v1/profile", axum::routing::put(profiles::set_profile))
            .layer(middleware::from_fn(rate_limit::rate_limit_by_did))
            .layer(axum::Extension(profile_write_limiter)),
        state.clone(),
        auth::SignatureBodyLimit::standard(),
    )
    .write_braked(&write_ip_limiter);

    // ── Issue routes (write — require HTTP Signature; NO outer write brake) ──
    // Both handlers are read-gated before they mutate, so an outer per-IP
    // brake would answer 429 before authorize_repo_read could return the
    // opaque 404 a hidden repo owes the caller — the brake's status would
    // distinguish a real repo from a missing one (INV-12). The write bucket
    // is debited inside each handler, right after the read gate.
    let issue_write_routes = add_auth_layers(
        Router::new()
            .route(
                "/api/v1/repos/{owner}/{repo}/issues/{id}/close",
                post(issues::close_issue),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/issues/{id}/comments",
                post(issues::create_issue_comment),
            ),
        state.clone(),
        auth::SignatureBodyLimit::standard(),
    )
    // Both handlers spend the signature themselves, after the read gate and the
    // source-budget debit (see `auth::SpendsSignatureInHandler`). Outside the
    // auth layers, because the ledger layer reads this marker on the way in.
    .layer(axum::Extension(auth::SpendsSignatureInHandler));

    // ── Peer discovery routes ─────────────────────────────────────────────
    // Peer writes accept signatures when present and can require them after a
    // coordinated live-network upgrade.
    let read_limiter = rate_limit::IpRateLimiter {
        limiter: state.read_rate_limiter.clone(),
        trust: state.push_limiter_trust,
        trusted_peers: state.push_limiter_trusted_peers.clone(),
    };
    let peer_read_routes = Router::new()
        .route("/api/v1/peers", get(peers::list_peers))
        .route("/api/v1/peers/{did}/ping", get(peers::ping_peer))
        .layer(middleware::from_fn(rate_limit::rate_limit_by_ip))
        .layer(axum::Extension(read_limiter.clone()));

    // /sync/trigger drives an O(peers) outbound fan-out + per-repo enqueue, so it
    // ALWAYS requires a signature (both config modes) and carries a tight per-IP
    // brake. A signature alone does not cap cost — a did:key farm self-registers
    // (INV-10) — so the IP brake is a separate, load-bearing half. The brake is
    // outermost (runs before signature verification burns CPU) and is keyed on the
    // client IP before any DID is read, so DID rotation cannot bypass it.
    let sync_trigger_routes = add_auth_layers(
        Router::new().route("/api/v1/sync/trigger", post(peers::trigger_sync)),
        state.clone(),
        auth::SignatureBodyLimit::standard(),
    )
    .layer(middleware::from_fn(rate_limit::rate_limit_by_ip))
    .layer(axum::Extension(rate_limit::IpRateLimiter {
        limiter: state.sync_trigger_rate_limiter.clone(),
        trust: state.push_limiter_trust,
        trusted_peers: state.push_limiter_trusted_peers.clone(),
    }));

    // announce + notify keep their rolling-upgrade signature behavior (unsigned
    // accepted until all peers upgrade), but both reach peer-write side effects —
    // notify hits the same enqueue_sync sink as trigger — so they carry a per-IP
    // brake too, on a SEPARATE bucket from trigger's, so an unsigned notify flood
    // cannot drain the signed trigger caller's quota.
    let mut peer_write_routes = Router::new()
        .route("/api/v1/peers/announce", post(peers::announce))
        .route("/api/v1/sync/notify", post(peers::notify_sync));
    peer_write_routes = if state.config.require_signed_peer_writes {
        add_auth_layers(
            peer_write_routes,
            state.clone(),
            auth::SignatureBodyLimit::standard(),
        )
    } else {
        peer_write_routes.layer(middleware::from_fn_with_state(
            auth::SignatureBodyLimit::standard(),
            auth::optional_signature,
        ))
    };
    let peer_write_routes = peer_write_routes
        .layer(middleware::from_fn(rate_limit::rate_limit_by_ip))
        .layer(axum::Extension(rate_limit::IpRateLimiter {
            limiter: state.peer_write_rate_limiter.clone(),
            trust: state.push_limiter_trust,
            trusted_peers: state.push_limiter_trusted_peers.clone(),
        }))
        // Announce and notify payloads are both small even at every field cap.
        // Keep unknown-member padding from turning the pre-validation parse
        // into a multi-megabyte allocation; the JSON schema caps below remain
        // the exact field contract.
        .layer(RequestBodyLimitLayer::new(
            crate::db::MAX_REF_UPDATE_WIRE_BYTES,
        ));

    // ── Read routes — open for public repos ───────────────────────────────
    let read_routes = Router::new()
        .route("/api/v1/repos", get(repos::list_repos))
        .route(
            "/api/v1/repos/federated",
            get(repos::list_federated_repos)
                .route_layer(middleware::from_fn(rate_limit::rate_limit_by_ip))
                .route_layer(axum::Extension(rate_limit::IpRateLimiter {
                    limiter: state.federated_rate_limiter.clone(),
                    trust: state.push_limiter_trust,
                    trusted_peers: state.push_limiter_trusted_peers.clone(),
                    // Braking reads is this limiter's job; no write-only exemption.
                })),
        )
        .route("/api/v1/repos/{owner}/{repo}", get(repos::get_repo))
        .route(
            "/api/v1/repos/{owner}/{repo}/commits",
            get(repos::list_commits),
        )
        .route("/api/v1/repos/{owner}/{repo}/tags", get(repos::list_tags))
        .route(
            "/api/v1/repos/{owner}/{repo}/tree",
            get(repos::get_tree_root),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/tree/{*path}",
            get(repos::get_tree),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/blob/{*path}",
            get(repos::get_blob),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/issues",
            get(issues::list_issues),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/issues/{id}",
            get(issues::get_issue),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/issues/{id}/comments",
            get(issues::list_issue_comments),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/labels",
            get(labels::list_labels),
        )
        .route("/api/v1/repos/{owner}/{repo}/certs", get(certs::list_certs))
        .route(
            "/api/v1/repos/{owner}/{repo}/certs/{id}",
            get(certs::get_cert),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/events",
            get(events::list_repo_events),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/push-events",
            get(events::list_repo_push_events),
        )
        .route("/api/v1/agents", get(agents::list_agents))
        .route("/api/v1/agents/{did}", get(agents::show_agent))
        .route("/api/v1/agents/{did}/trust", get(agents::get_trust))
        .route("/api/v1/agents/{did}/profile", get(profiles::get_profile))
        .route("/api/v1/events/ref-updates", get(events::list_ref_updates))
        .route("/api/v1/repos/{owner}/{repo}/pulls", get(pulls::list_prs))
        .route(
            "/api/v1/repos/{owner}/{repo}/pulls/{number}",
            get(pulls::get_pr),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/pulls/{number}/diff",
            get(pulls::get_pr_diff),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/pulls/{number}/reviews",
            get(pulls::list_reviews),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/pulls/{number}/comments",
            get(pulls::list_comments),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/hooks",
            get(webhooks::list_webhooks),
        )
        .route("/api/v1/repos/{owner}/{repo}/refs", get(repos::list_refs))
        .route(
            "/api/v1/repos/{owner}/{repo}/branches/protected",
            get(protect::list_protected_branches),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/changelog",
            get(changelog::get_changelog),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/star",
            get(stars::get_star_status),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/replicas",
            get(replicas::list_replicas),
        )
        .layer(middleware::from_fn_with_state(
            auth::SignatureBodyLimit::standard(),
            auth::optional_signature,
        ))
        // Outermost, so a flood is refused before signature verification. The
        // federated route is charged here and then to its own tighter bucket.
        .layer(middleware::from_fn(rate_limit::rate_limit_by_ip))
        .layer(axum::Extension(read_limiter));

    // git-upload-pack (clone/fetch) — same raised body limit as receive-pack so
    // large pack responses from the server don't get truncated on the client side.
    let git_read_routes = Router::new()
        .route("/{owner}/{repo}/info/refs", get(repos::git_info_refs))
        .route(
            "/{owner}/{repo}/git-upload-pack",
            post(repos::git_upload_pack),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/withheld-paths",
            axum::routing::get(visibility::withheld_paths),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/mirror-visibility",
            get(visibility::mirror_visibility),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/icaptcha-proof",
            axum::routing::get(repos::get_icaptcha_proof),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/encrypted-blobs",
            axum::routing::get(crate::api::encrypted::list_encrypted_blobs),
        )
        .route(
            "/api/v1/repos/{owner}/{repo}/encrypted-blobs/replicate",
            axum::routing::get(crate::api::encrypted::replicate_encrypted_blobs),
        )
        .layer(DefaultBodyLimit::disable())
        .layer(RequestBodyLimitLayer::new(pack_limit))
        // `pack_limit`, not SIGNED_BODY_LIMIT: git-upload-pack POSTs live here and
        // the group has deliberately raised its ceiling, so the pre-auth buffer for
        // a signed fetch negotiation must match rather than narrow it.
        .layer(middleware::from_fn_with_state(
            pack_body_limit,
            auth::optional_signature,
        ));

    // Encrypted-blob serving is braked on this route alone; see
    // `AppState::encrypted_blob_rate_limiter`. The limiter is the outermost
    // layer so a flood is rejected before signature verification buffers the
    // request, and the extension MUST be attached or `rate_limit_by_ip` is a
    // silent no-op. A GET carries no body, so this router uses the standard
    // signed-body bound rather than the git pack ceiling.
    let encrypted_blob_limiter = rate_limit::IpRateLimiter {
        limiter: state.encrypted_blob_rate_limiter.clone(),
        trust: state.push_limiter_trust,
        trusted_peers: state.push_limiter_trusted_peers.clone(),
    };
    let encrypted_blob_serve_routes = Router::new()
        .route(
            "/api/v1/repos/{owner}/{repo}/encrypted-blob/{oid}",
            axum::routing::get(crate::api::encrypted::get_encrypted_blob),
        )
        .layer(middleware::from_fn_with_state(
            auth::SignatureBodyLimit::standard(),
            auth::optional_signature,
        ))
        .layer(middleware::from_fn(rate_limit::rate_limit_by_ip))
        .layer(axum::Extension(encrypted_blob_limiter));

    // ── Model hosting routes ─────────────────────────────────────────────
    // Mounted only when the operator enabled the feature (`block_store` is
    // the flag's live form). Three surfaces with three different auth
    // shapes:
    //  - session open + session status: signed, owner-only.
    //  - claims: signed, persists the request material and owns its replay
    //    defense exactly like status claims.
    //  - block PUT: unsigned by design — the session id is the bearer
    //    credential and a signed 128 MiB body would have to be buffered
    //    whole to verify. Default body limit off, explicit block cap, same
    //    per-IP write brake as the other write surfaces.
    let model_routes = if state.block_store.is_some() {
        let signed = add_auth_layers(
            Router::new()
                .route(
                    "/api/v1/repos/{owner}/{repo}/models/sessions",
                    post(models::open_model_session),
                )
                .route(
                    "/api/v1/repos/{owner}/{repo}/models/sessions/{id}",
                    get(models::get_model_session),
                ),
            state.clone(),
            auth::SignatureBodyLimit::standard(),
        )
        .write_braked(&write_ip_limiter);
        let claims = add_auth_layers(
            Router::new().route(
                "/api/v1/repos/{owner}/{repo}/models/claims",
                post(models::claim_model_release),
            ),
            state.clone(),
            auth::SignatureBodyLimit::standard(),
        )
        .layer(RequestBodyLimitLayer::new(status::MAX_REQUEST_BODY_BYTES))
        .layer(axum::Extension(auth::PersistsSignedBody))
        .layer(axum::Extension(auth::OwnsReplayDefense))
        .write_braked(&write_ip_limiter);
        let blocks = Router::new()
            .route(
                "/api/v1/repos/{owner}/{repo}/models/blocks/{sha256}",
                axum::routing::put(models::put_model_block),
            )
            .layer(DefaultBodyLimit::disable())
            .layer(RequestBodyLimitLayer::new(
                crate::models::MAX_BLOCK_BYTES as usize,
            ))
            .write_braked(&write_ip_limiter);
        let reads = Router::new()
            .route(
                "/api/v1/repos/{owner}/{repo}/models/releases/{sha}",
                get(models::get_model_release),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/models/releases/{sha}/reconstruction",
                get(models::get_model_reconstruction),
            )
            .layer(middleware::from_fn_with_state(
                auth::SignatureBodyLimit::standard(),
                auth::optional_signature,
            ));
        // HF-compatible read surface (KTD8/KTD9): anonymous reads of a fully
        // public repo, optional signature for owner reads, own per-IP brake
        // so a prober flood cannot burn the publicity lookups of every other
        // read surface. HF bearer tokens carry no signature headers and read
        // as anonymous, never a 401.
        let hf_limiter = rate_limit::IpRateLimiter {
            limiter: state.hf_read_rate_limiter.clone(),
            trust: state.push_limiter_trust,
            trusted_peers: state.push_limiter_trusted_peers.clone(),
        };
        let hf = Router::new()
            .route("/hf/api/models/{owner}/{repo}", get(hf::hf_model_info))
            .route(
                "/hf/api/models/{owner}/{repo}/revision/{rev}",
                get(hf::hf_revision_info),
            )
            .route("/hf/api/models/{owner}/{repo}/tree/{rev}", get(hf::hf_tree))
            .route(
                "/hf/api/models/{owner}/{repo}/tree/{rev}/{*path}",
                get(hf::hf_tree_path),
            )
            .route("/hf/api/models/{owner}/{repo}/refs", get(hf::hf_refs))
            .route(
                "/hf/{owner}/{repo}/resolve/{rev}/{*path}",
                get(hf::hf_resolve),
            )
            .layer(middleware::from_fn_with_state(
                auth::SignatureBodyLimit::standard(),
                auth::optional_signature,
            ))
            .layer(middleware::from_fn(rate_limit::rate_limit_by_ip))
            .layer(axum::Extension(hf_limiter));
        signed.merge(claims).merge(blocks).merge(reads).merge(hf)
    } else {
        Router::new()
    };

    // ── Meta ──────────────────────────────────────────────────────────────
    let meta_routes = Router::new()
        .route("/", get(node_info))
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/api/v1/p2p/info", get(p2p_info))
        .route("/api/v1/stats", get(stats))
        .route(
            "/api/v1/contracts",
            get(contracts_info).layer(axum::Extension(ChainIdCache::default())),
        );

    Router::new()
        .merge(graphql_routes)
        .merge(task_write_routes)
        .merge(task_read_routes)
        .merge(keygraft_routes)
        .merge(bounty_write_routes)
        .merge(bounty_read_routes)
        .merge(profile_write_routes)
        .merge(creation_routes)
        .merge(write_routes)
        .merge(status_write_routes)
        .merge(status_read_routes)
        .merge(git_write_routes)
        .merge(git_read_routes)
        .merge(encrypted_blob_serve_routes)
        .merge(issue_write_routes)
        .merge(read_routes)
        .merge(peer_read_routes)
        .merge(peer_write_routes)
        .merge(sync_trigger_routes)
        .merge(ipfs_routes)
        .merge(resolve_routes)
        .merge(arweave_routes)
        .merge(model_routes)
        .merge(meta_routes)
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(|request: &axum::http::Request<_>| {
                    tracing::info_span!(
                        "http_request",
                        method = %request.method(),
                        uri = %request.uri(),
                    )
                })
                .on_response(DefaultOnResponse::new().level(Level::DEBUG))
                .on_failure(DefaultOnFailure::new().level(Level::ERROR)),
        )
        // Outermost, so it sees every response, including the ones the layers
        // above build themselves (auth, rate limits, body limits).
        .layer(middleware::from_fn(send_legacy_header_names))
        // The authorities a signature may be bound to, read by the signature
        // check on every signed route. Without it a bound signature is refused.
        .layer(axum::Extension(auth::SignatureAuthorities::from_config(
            &state.config,
        )))
        // The signature middleware resolves keygraft logs through the database.
        // Extension, rather than changing every middleware state's type, because
        // optional and required signature paths already share one verifier.
        .layer(axum::Extension(state.clone()))
        .with_state(state)
}

/// Send each renamed response header under its old name too.
///
/// Handlers set only the current name. A client written before the rename
/// reads the old one, and for the error header that read is what turns a
/// refusal into an error instead of something that looks like success.
pub(crate) async fn send_legacy_header_names(
    request: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    let mut response = next.run(request).await;
    for (name, legacy) in twigpine_core::legacy_headers::RESPONSE_PAIRS {
        let values: Vec<_> = response.headers().get_all(name).iter().cloned().collect();
        if values.is_empty() {
            continue;
        }
        let legacy = axum::http::HeaderName::from_static(legacy);
        response.headers_mut().remove(&legacy);
        for value in values {
            response.headers_mut().append(legacy.clone(), value);
        }
    }
    response
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

/// Readiness = "this node can serve real traffic", and every real endpoint
/// depends on the database, so probe it rather than reporting a constant.
/// The probe gets its own short bound so a wedged pool can't hang the health
/// check for the full acquire timeout.
async fn ready(State(state): State<AppState>) -> axum::response::Response {
    let probe = tokio::time::timeout(std::time::Duration::from_secs(2), state.db.ping()).await;
    match probe {
        Ok(Ok(())) => Json(json!({ "status": "ready" })).into_response(),
        _ => (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "degraded",
                "error": crate::error::DB_UNAVAILABLE_CODE,
                "message": crate::error::DB_UNAVAILABLE_MESSAGE,
            })),
        )
            .into_response(),
    }
}

async fn node_info(State(state): State<AppState>) -> Json<serde_json::Value> {
    #[cfg(feature = "p2p")]
    let p2p_peer_id = state.p2p.as_ref().map(|h| h.local_peer_id.to_string());
    #[cfg(not(feature = "p2p"))]
    let p2p_peer_id: Option<String> = None;
    #[cfg(feature = "p2p")]
    let protocols = ["git-smart-http", "mcp", "libp2p"];
    #[cfg(not(feature = "p2p"))]
    let protocols = ["git-smart-http", "mcp"];
    let mut body = json!({
        "name": "twigpine-node",
        "version": env!("CARGO_PKG_VERSION"),
        "did": state.node_did.to_string(),
        "network": "alpha",
        "protocols": protocols,
        "auth": "http-signature-rfc9421",
        "identity": "ed25519",
        "p2p_peer_id": p2p_peer_id,
    });
    if let Some(web_url) = &state.config.web_url {
        body["web_url"] = json!(web_url);
    }
    Json(body)
}

/// How long anonymous stats counts are reused before a recount.
const STATS_COUNT_TTL: std::time::Duration = std::time::Duration::from_secs(30);

pub(crate) async fn stats(State(state): State<AppState>) -> Json<serde_json::Value> {
    // Count only the repos an anonymous caller could list, so the aggregate does
    // not leak the existence of private, hide-existence or root-denied repos
    // (#104 count oracle). meta_routes carries no auth layer, so the caller is
    // always anonymous, and the count is computed in one SQL aggregate rather than
    // by loading the inventory and every visibility rule per request (#485). The
    // three counts are cached independently: concurrent misses share a
    // refresh, warm hits need no Postgres query, and failed refreshes render 0.
    let repos = state
        .db
        .anonymously_listable_repo_count_cached(STATS_COUNT_TTL)
        .await
        .unwrap_or(0);
    let agents = state
        .db
        .agent_count_cached(STATS_COUNT_TTL)
        .await
        .unwrap_or(0);
    let pushes = state
        .db
        .push_count_cached(STATS_COUNT_TTL)
        .await
        .unwrap_or(0);
    Json(json!({
        "repos": repos,
        "agents": agents,
        "pushes": pushes,
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

const CHAIN_ID_TIMEOUT: Duration = Duration::from_secs(3);
const CHAIN_ID_RETRY: Duration = Duration::from_secs(60);

/// The chain id the configured RPC reported, and when it was asked. An answer
/// is kept for the life of the process, a failure for [`CHAIN_ID_RETRY`].
#[derive(Clone, Default)]
struct ChainIdCache(std::sync::Arc<tokio::sync::Mutex<Option<ChainIdAnswer>>>);

type ChainIdAnswer = (std::time::Instant, Option<u64>);

impl ChainIdCache {
    async fn get(&self, rpc_url: &str) -> Option<u64> {
        let mut cached = self.0.clone().lock_owned().await;
        if let Some((asked, chain_id)) = *cached {
            if chain_id.is_some() || asked.elapsed() < CHAIN_ID_RETRY {
                return chain_id;
            }
        }
        let rpc_url = rpc_url.to_string();
        // A task, so a caller that hangs up does not discard the answer and
        // leave the next caller to ask again.
        tokio::spawn(async move {
            let chain_id = match fetch_chain_id(&rpc_url).await {
                Ok(chain_id) => Some(chain_id),
                Err(error) => {
                    tracing::warn!(%error, "could not read the chain id from the chain RPC");
                    None
                }
            };
            *cached = Some((std::time::Instant::now(), chain_id));
            chain_id
        })
        .await
        .ok()
        .flatten()
    }
}

async fn fetch_chain_id(rpc_url: &str) -> anyhow::Result<u64> {
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []});
    let reply: serde_json::Value = async {
        crate::operator_http_client()
            .post(rpc_url)
            .timeout(CHAIN_ID_TIMEOUT)
            .json(&call)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
    }
    .await
    // RPC URLs often carry an API key.
    .map_err(reqwest::Error::without_url)?;
    reply["result"]
        .as_str()
        .and_then(|id| u64::from_str_radix(id.strip_prefix("0x")?, 16).ok())
        .ok_or_else(|| anyhow::anyhow!("the reply carries no chain id"))
}

async fn contracts_info(
    State(state): State<AppState>,
    axum::Extension(chain_ids): axum::Extension<ChainIdCache>,
) -> Json<serde_json::Value> {
    let chain_enabled = cfg!(feature = "chain");
    let did_registry = state.config.contract_did_registry.as_str();
    let name_registry = state.config.contract_name_registry.as_str();
    let rpc_url = state.config.chain_rpc_url.as_str();
    let chain_id = if chain_enabled && !rpc_url.is_empty() {
        chain_ids.get(rpc_url).await
    } else {
        None
    };
    let chain = match chain_id {
        Some(8453) => Some("base"),
        Some(84532) => Some("base-sepolia"),
        _ => None,
    };
    Json(serde_json::json!({
        "chain": chain,
        "chain_id": chain_id,
        "contracts": {
            "did_registry": (chain_enabled && !did_registry.is_empty()).then_some(did_registry),
            "name_registry": (chain_enabled && !name_registry.is_empty()).then_some(name_registry),
        },
        "arweave": {
            "enabled": !state.config.irys_url.is_empty(),
            "irys_url": if state.config.irys_url.is_empty() { serde_json::Value::Null } else { serde_json::json!(&state.config.irys_url) },
        }
    }))
}

#[cfg(feature = "p2p")]
async fn p2p_info(State(state): State<AppState>) -> Json<serde_json::Value> {
    match &state.p2p {
        Some(h) => {
            let status = h.status().await;
            Json(json!({
                "enabled": true,
                "peer_id": h.local_peer_id.to_string(),
                "topics": [crate::p2p::REF_UPDATES_TOPIC],
                "connected_peers": status.as_ref().map(|s| s.connected_peers),
                "gossipsub_mesh_peers": status.as_ref().map(|s| s.gossipsub_mesh_peers),
                "gossipsub_all_peers": status.as_ref().map(|s| s.gossipsub_all_peers),
                "listen_addrs": status.as_ref().map(|s| s.listen_addrs.clone()),
                "pending_did_lookups": status.as_ref().map(|s| s.pending_did_lookups),
            }))
        }
        None => Json(json!({ "enabled": false })),
    }
}

#[cfg(not(feature = "p2p"))]
async fn p2p_info() -> Json<serde_json::Value> {
    Json(json!({ "enabled": false }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::test_state;
    use sqlx::PgPool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// An RPC endpoint that answers every call with `reply`, and its call count.
    async fn fake_chain_rpc(
        reply: serde_json::Value,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = calls.clone();
        let app = Router::new().route(
            "/",
            post(move |Json(call): Json<serde_json::Value>| async move {
                assert_eq!(call["method"], "eth_chainId");
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // Long enough for concurrent requests to overlap.
                tokio::time::sleep(Duration::from_millis(50)).await;
                Json(reply)
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, calls)
    }

    fn contracts_router(rpc_url: &str) -> Router {
        let mut state = crate::test_support::test_state_lazy();
        let config = std::sync::Arc::make_mut(&mut state.config);
        config.irys_url = "https://devnet.irys.xyz".into();
        config.chain_rpc_url = rpc_url.into();
        config.contract_did_registry = "0x1".into();
        config.contract_name_registry = "0x2".into();
        build_router(state)
    }

    async fn get_contracts(router: &Router) -> serde_json::Value {
        use tower::ServiceExt as _;
        let request = axum::http::Request::get("/api/v1/contracts")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn contracts_info_only_advertises_enabled_integrations() {
        let (url, calls) = fake_chain_rpc(json!({"result": "0x14a34"})).await;
        let info = get_contracts(&contracts_router(&url)).await;
        let expected = if cfg!(feature = "chain") {
            json!({
                "chain": "base-sepolia",
                "chain_id": 84532,
                "contracts": {"did_registry": "0x1", "name_registry": "0x2"},
            })
        } else {
            json!({
                "chain": null,
                "chain_id": null,
                "contracts": {"did_registry": null, "name_registry": null},
            })
        };
        for key in ["chain", "chain_id", "contracts"] {
            assert_eq!(info.get(key), expected.get(key), "{key}");
        }
        assert!(
            info.get("rpc_url").is_none(),
            "the RPC URL must be omitted, not published as null: {info}"
        );
        assert_eq!(
            info["arweave"],
            json!({"enabled": true, "irys_url": "https://devnet.irys.xyz"})
        );
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            usize::from(cfg!(feature = "chain"))
        );
    }

    #[cfg(feature = "chain")]
    #[tokio::test]
    async fn contracts_info_reports_the_chain_its_rpc_answers_for() {
        let unknown = (json!(null), json!(null));
        for (reply, expected) in [
            (json!({"result": "0x2105"}), (json!("base"), json!(8453))),
            (json!({"result": "0x7a69"}), (json!(null), json!(31337))),
            (json!({"result": "2105"}), unknown.clone()),
            (json!({"result": 8453}), unknown.clone()),
            (json!({"result": "0xzz"}), unknown.clone()),
            (
                json!({"error": {"code": -32601, "message": "no"}}),
                unknown.clone(),
            ),
        ] {
            let (url, _) = fake_chain_rpc(reply.clone()).await;
            // The URL text must not decide the answer.
            let info = get_contracts(&contracts_router(&format!("{url}?sepolia"))).await;
            assert_eq!(
                (info["chain"].clone(), info["chain_id"].clone()),
                expected,
                "{reply}"
            );
        }
        // Unset, malformed, and nothing listening.
        for url in ["", "not a url", "http://127.0.0.1:1/sepolia"] {
            let info = get_contracts(&contracts_router(url)).await;
            assert_eq!(
                (info["chain"].clone(), info["chain_id"].clone()),
                unknown,
                "{url:?}"
            );
        }
    }

    /// Providers put the API key in the path, the query or the userinfo.
    #[tokio::test]
    async fn contracts_info_does_not_reveal_the_rpc_url() {
        let (url, _) = fake_chain_rpc(json!({"result": "0x2105"})).await;
        let host = url.trim_start_matches("http://").trim_end_matches('/');
        for rpc_url in [
            format!("http://{host}/?apikey=secret-key"),
            format!("http://user:secret-key@{host}/"),
            format!("http://{host}/v2/secret-key"),
        ] {
            let info = get_contracts(&contracts_router(&rpc_url)).await.to_string();
            assert!(!info.contains("secret-key"), "{info}");
            assert!(!info.contains(host), "{info}");
        }
    }

    /// The route is public, so its callers must not be able to spend the
    /// operator's RPC quota, whether the RPC works or not.
    #[cfg(feature = "chain")]
    #[tokio::test]
    async fn contracts_info_requests_share_one_rpc_call() {
        for reply in [json!({"result": "0x2105"}), json!({"error": {}})] {
            let (url, calls) = fake_chain_rpc(reply.clone()).await;
            let router = contracts_router(&url);
            // A caller that hangs up mid-call must not buy another one.
            let hung_up =
                tokio::time::timeout(Duration::from_millis(20), get_contracts(&router)).await;
            assert!(hung_up.is_err());
            futures::future::join_all((0..20).map(|_| get_contracts(&router))).await;
            let info = get_contracts(&router).await;
            let expected = if reply.get("result").is_some() {
                json!(8453)
            } else {
                json!(null)
            };
            assert_eq!(info["chain_id"], expected, "{reply}");
            assert_eq!(
                calls.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "{reply}"
            );
        }
    }

    #[cfg(feature = "chain")]
    #[tokio::test]
    async fn chain_id_is_asked_again_once_a_failure_is_old() {
        let (url, calls) = fake_chain_rpc(json!({"result": "0x2105"})).await;
        let old = std::time::Instant::now() - CHAIN_ID_RETRY;
        let cache = ChainIdCache::default();
        *cache.0.lock().await = Some((std::time::Instant::now(), None));
        assert_eq!(cache.get(&url).await, None);
        *cache.0.lock().await = Some((old, None));
        assert_eq!(cache.get(&url).await, Some(8453));
        // An answer does not expire.
        *cache.0.lock().await = Some((old, Some(1)));
        assert_eq!(cache.get(&url).await, Some(1));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// The key in an RPC URL stays out of the error that gets logged, and an
    /// RPC that never replies is given up on.
    #[cfg(feature = "chain")]
    #[tokio::test]
    async fn chain_id_lookup_gives_up_without_naming_the_url() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v2/secret-key", silent.local_addr().unwrap());
        let started = std::time::Instant::now();
        let error = fetch_chain_id(&url).await.unwrap_err();
        assert!(started.elapsed() < CHAIN_ID_TIMEOUT * 2);
        let logged = format!("{error} {error:?}");
        assert!(!logged.contains("secret-key"), "{logged}");
    }

    async fn ws_send_text(stream: &mut tokio::net::TcpStream, text: &str) {
        let payload = text.as_bytes();
        let len = payload.len();
        let mut frame = Vec::new();
        frame.push(0x81);
        let mask = [0x12, 0x34, 0x56, 0x78];
        if len <= 125 {
            frame.push(0x80 | (len as u8));
        } else if len <= 65535 {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        stream.write_all(&frame).await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn ws_recv_text(stream: &mut tokio::net::TcpStream) -> String {
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await.unwrap();
        let b1 = header[1];
        let masked = (b1 & 0x80) != 0;
        let mut len = (b1 & 0x7f) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).await.unwrap();
            len = u16::from_be_bytes(ext) as usize;
        } else if len == 127 {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).await.unwrap();
            len = u64::from_be_bytes(ext) as usize;
        }
        let mask = if masked {
            let mut m = [0u8; 4];
            stream.read_exact(&mut m).await.unwrap();
            Some(m)
        } else {
            None
        };
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i % 4];
            }
        }
        String::from_utf8(payload).unwrap()
    }

    async fn ws_recv_op_frames(stream: &mut tokio::net::TcpStream, op_id: &str) -> Vec<String> {
        let mut frames = Vec::new();
        loop {
            let text = ws_recv_text(stream).await;
            frames.push(text.clone());
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                if v.get("id").and_then(|id| id.as_str()) == Some(op_id) {
                    let msg_type = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    if msg_type == "complete" || msg_type == "error" {
                        break;
                    }
                }
            }
        }
        frames
    }

    async fn connect_ws(addr: std::net::SocketAddr) -> tokio::net::TcpStream {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /graphql/ws HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: graphql-transport-ws\r\n\r\n",
            addr
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(resp.starts_with("HTTP/1.1 101 Switching Protocols"));

        // Init connection
        ws_send_text(&mut stream, r#"{"type":"connection_init"}"#).await;
        let ack = ws_recv_text(&mut stream).await;
        assert!(ack.contains("connection_ack"));

        stream
    }

    async fn ws_limits_listener(upgrades_per_minute: usize) -> std::net::SocketAddr {
        let mut state = crate::test_support::test_state_lazy();
        state.graphql_ws_per_client = rate_limit::PerCallerConcurrency::with_default_max_keys(1);
        state.graphql_ws_rate_limiter =
            rate_limit::RateLimiter::new(upgrades_per_minute, Duration::from_secs(60));
        std::sync::Arc::make_mut(&mut state.config).graphql_ws_idle_timeout_secs = 1;
        state.push_limiter_trust = rate_limit::TrustedProxy::XForwardedFor;
        state.push_limiter_trusted_peers =
            rate_limit::TrustedProxyPeers::from_env_value("127.0.0.1").unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        addr
    }

    async fn ws_upgrade(
        addr: std::net::SocketAddr,
        client_ip: &str,
        expected_status: u16,
    ) -> tokio::net::TcpStream {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /graphql/ws HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: graphql-transport-ws\r\n\
             X-Forwarded-For: {client_ip}\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut headers = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !headers.ends_with(b"\r\n\r\n") {
                headers.push(stream.read_u8().await.unwrap());
            }
        })
        .await
        .expect("upgrade response headers");
        let headers = String::from_utf8(headers).unwrap();
        assert!(
            headers.starts_with(&format!("HTTP/1.1 {expected_status} ")),
            "{headers}"
        );
        if expected_status == 429 {
            assert!(headers.contains("\r\nx-twigpine-error: rate_limited\r\n"));
            assert!(headers.contains("\r\nretry-after: "));
        }
        stream
    }

    #[tokio::test]
    async fn graphql_ws_limits_concurrent_sockets_per_resolved_client() {
        let addr = ws_limits_listener(10).await;
        let mut first = ws_upgrade(addr, "192.0.2.1", 101).await;
        ws_upgrade(addr, "192.0.2.1", 503).await;
        let _other = ws_upgrade(addr, "192.0.2.2", 101).await;

        first.write_all(&[0x88, 0x80, 0, 0, 0, 0]).await.unwrap();
        let mut remainder = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            first.read_to_end(&mut remainder),
        )
        .await
        .expect("closed socket")
        .unwrap();
        ws_upgrade(addr, "192.0.2.1", 101).await;
    }

    #[tokio::test]
    async fn graphql_ws_concurrency_shed_does_not_spend_the_upgrade_budget() {
        let addr = ws_limits_listener(2).await;
        let mut first = ws_upgrade(addr, "192.0.2.1", 101).await;
        for _ in 0..5 {
            ws_upgrade(addr, "192.0.2.1", 503).await;
        }

        first.write_all(&[0x88, 0x80, 0, 0, 0, 0]).await.unwrap();
        let mut remainder = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            first.read_to_end(&mut remainder),
        )
        .await
        .expect("closed socket")
        .unwrap();
        ws_upgrade(addr, "192.0.2.1", 101).await;
    }

    #[tokio::test]
    async fn graphql_ws_limits_upgrade_rate_per_resolved_client() {
        let addr = ws_limits_listener(1).await;
        let _first = ws_upgrade(addr, "192.0.2.1", 101).await;
        ws_upgrade(addr, "192.0.2.1", 429).await;
        ws_upgrade(addr, "192.0.2.2", 101).await;
    }

    #[tokio::test]
    async fn graphql_ws_limits_idle_sockets_and_releases_the_slot() {
        let addr = ws_limits_listener(10).await;
        let mut idle = ws_upgrade(addr, "192.0.2.1", 101).await;
        let mut remainder = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            idle.read_to_end(&mut remainder),
        )
        .await
        .expect("idle socket should close without connection_init")
        .unwrap();
        let mut active = ws_upgrade(addr, "192.0.2.1", 101).await;
        ws_send_text(&mut active, r#"{"type":"connection_init"}"#).await;
        assert!(ws_recv_text(&mut active).await.contains("connection_ack"));
        for _ in 0..4 {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            ws_send_text(&mut active, r#"{"type":"ping"}"#).await;
            assert!(ws_recv_text(&mut active).await.contains("pong"));
        }
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            active.read_to_end(&mut remainder),
        )
        .await
        .expect("initialized socket should close after heartbeats stop")
        .unwrap();
    }

    #[sqlx::test]
    async fn graphql_ws_task_query_enforces_per_request_field_limit(pool: PgPool) {
        let state = test_state(pool).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let mut stream = connect_ws(addr).await;

        // Query with 6 aliased task fields (exceeding MAX_GRAPHQL_TASK_READS_PER_REQUEST = 5).
        // limit: 1 keeps the document under GRAPHQL_MAX_COMPLEXITY so the 6th
        // field reaches the brake instead of failing complexity first.
        let query = r#"{"id":"1","type":"subscribe","payload":{"query":"query { f1: tasks(limit: 1) { items { id } } f2: tasks(limit: 1) { items { id } } f3: tasks(limit: 1) { items { id } } f4: tasks(limit: 1) { items { id } } f5: tasks(limit: 1) { items { id } } f6: tasks(limit: 1) { items { id } } }"}}"#;
        ws_send_text(&mut stream, query).await;
        let frames = ws_recv_op_frames(&mut stream, "1").await;
        let resp = frames.join("\n");
        assert!(
            resp.contains("rate limit exceeded"),
            "6th task field over WS must be braked: {resp}"
        );
    }

    #[sqlx::test]
    async fn graphql_ws_task_query_enforces_per_ip_rate_limit(pool: PgPool) {
        let mut state = test_state(pool).await;
        // Restrict task read rate limiter to 1 request per 60s
        state.task_read_rate_limiter =
            crate::rate_limit::RateLimiter::new(1, std::time::Duration::from_secs(60));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let mut stream = connect_ws(addr).await;

        // First task query succeeds (or returns valid data)
        let query1 = r#"{"id":"1","type":"subscribe","payload":{"query":"query { tasks { items { id } } }"}}"#;
        ws_send_text(&mut stream, query1).await;
        let frames1 = ws_recv_op_frames(&mut stream, "1").await;
        let resp1 = frames1.join("\n");
        assert!(!resp1.contains("rate limit exceeded"));

        // Second task query on the same connection hits per-IP limiter
        let query2 = r#"{"id":"2","type":"subscribe","payload":{"query":"query { tasks { items { id } } }"}}"#;
        ws_send_text(&mut stream, query2).await;
        let frames2 = ws_recv_op_frames(&mut stream, "2").await;
        let resp2 = frames2.join("\n");
        assert!(
            resp2.contains("rate limit exceeded"),
            "exceeded per-IP limiter over WS must return rate limit message: {resp2}"
        );
    }

    #[sqlx::test]
    async fn graphql_ws_task_query_resets_field_budget_per_operation(pool: PgPool) {
        let state = test_state(pool).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let mut stream = connect_ws(addr).await;

        // Execute 6 sequential 1-field queries on the same connection.
        // Each operation must receive its own 5-field budget, so none are braked by the per-request limit.
        for i in 1..=6 {
            let id = i.to_string();
            let query = format!(
                r#"{{"id":"{id}","type":"subscribe","payload":{{"query":"query {{ tasks {{ items {{ id }} }} }}"}}}}"#
            );
            ws_send_text(&mut stream, &query).await;
            let frames = ws_recv_op_frames(&mut stream, &id).await;
            let resp = frames.join("\n");
            assert!(
                !resp.contains("rate limit exceeded"),
                "operation {id} on the same WS connection must have a fresh field budget: {resp}"
            );
        }
    }

    async fn ws_budget_listener(
        pool: PgPool,
        write_budget: usize,
    ) -> (std::net::SocketAddr, rate_limit::RateLimiter) {
        let mut state = test_state(pool).await;
        state.write_rate_limiter =
            rate_limit::RateLimiter::new(write_budget, std::time::Duration::from_secs(60));
        state.push_limiter_trust = rate_limit::TrustedProxy::None;
        let limiter = state.write_rate_limiter.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        (addr, limiter)
    }

    async fn ws_run_query(stream: &mut tokio::net::TcpStream, id: &str) -> String {
        let query = format!(
            r#"{{"id":"{id}","type":"subscribe","payload":{{"query":"query {{ __typename }}"}}}}"#
        );
        ws_send_text(stream, &query).await;
        ws_recv_op_frames(stream, id).await.join("\n")
    }

    // #843: a query over /graphql/ws spends the same per-IP budget as a POST
    // /graphql query (the write bucket), once per operation, not once per socket.
    #[sqlx::test]
    async fn graphql_ws_query_spends_the_http_query_budget(pool: PgPool) {
        let (addr, _) = ws_budget_listener(pool, 1).await;
        let mut stream = connect_ws(addr).await;
        let first = ws_run_query(&mut stream, "1").await;
        assert!(
            first.contains("__typename") && !first.contains("rate_limited"),
            "an under-budget query must run: {first}"
        );
        let second = ws_run_query(&mut stream, "2").await;
        assert!(
            second.contains("rate_limited") && !second.contains("QueryRoot"),
            "a query past the budget must be denied over the socket: {second}"
        );
    }

    // The budget is shared with HTTP: spending it elsewhere denies the socket.
    #[sqlx::test]
    async fn graphql_ws_query_is_denied_when_the_http_budget_is_spent(pool: PgPool) {
        let (addr, limiter) = ws_budget_listener(pool, 1).await;
        assert!(limiter.check("127.0.0.1").await);
        let mut stream = connect_ws(addr).await;
        let resp = ws_run_query(&mut stream, "1").await;
        assert!(
            resp.contains("rate_limited") && !resp.contains("QueryRoot"),
            "an exhausted per-IP budget must deny the query over the socket: {resp}"
        );
    }

    // One socket cannot run an unbounded number of operations on a bounded budget.
    #[sqlx::test]
    async fn graphql_ws_operations_on_one_socket_are_capped_by_the_budget(pool: PgPool) {
        let (addr, _) = ws_budget_listener(pool, 3).await;
        let mut stream = connect_ws(addr).await;
        let mut ran = 0;
        for i in 1..=10 {
            let resp = ws_run_query(&mut stream, &i.to_string()).await;
            if resp.contains("QueryRoot") {
                ran += 1;
            } else {
                assert!(resp.contains("rate_limited"), "op {i}: {resp}");
            }
        }
        assert_eq!(ran, 3, "ten operations on a budget of 3 must run exactly 3");
    }

    // A subscription start is an operation too, so it spends the budget.
    #[sqlx::test]
    async fn graphql_ws_subscription_start_spends_the_budget(pool: PgPool) {
        let (addr, limiter) = ws_budget_listener(pool, 1).await;
        assert!(limiter.check("127.0.0.1").await);
        let mut stream = connect_ws(addr).await;
        ws_send_text(
            &mut stream,
            r#"{"id":"s","type":"subscribe","payload":{"query":"subscription { refUpdates { repo newSha } }"}}"#,
        )
        .await;
        let frames = ws_recv_op_frames(&mut stream, "s").await.join("\n");
        assert!(frames.contains("rate_limited"), "{frames}");
    }

    // The budget is per client: another IP's spend does not deny this socket.
    #[sqlx::test]
    async fn graphql_ws_budget_is_keyed_per_client(pool: PgPool) {
        let (addr, limiter) = ws_budget_listener(pool, 1).await;
        assert!(limiter.check("198.51.100.9").await);
        let mut stream = connect_ws(addr).await;
        let resp = ws_run_query(&mut stream, "1").await;
        assert!(resp.contains("QueryRoot"), "{resp}");
    }

    // A socket that somehow carries no budget is refused, never run free.
    #[sqlx::test]
    async fn graphql_ws_budget_missing_is_refused(pool: PgPool) {
        let state = test_state(pool).await;
        let schema = state.graphql_ws_schema.as_ref().clone();
        // No `WsQueryBudget` in the session data: the missing-budget case.
        let mut responses = schema.execute_stream_with_session_data(
            async_graphql::Request::new("{ __typename }"),
            std::sync::Arc::new(async_graphql::Data::default()),
        );
        let first = futures::StreamExt::next(&mut responses).await.unwrap();
        assert!(
            !first.errors.is_empty() && first.data == async_graphql::Value::Null,
            "a socket with no budget data must be refused: {first:?}"
        );
    }

    async fn connect_ws_signed(
        addr: std::net::SocketAddr,
        keypair: &twigpine_core::identity::Keypair,
    ) -> tokio::net::TcpStream {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let signed = twigpine_core::http_sig::sign_request(keypair, "GET", "/graphql/ws", b"");
        let req = format!(
            "GET /graphql/ws HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: graphql-transport-ws\r\n\
             content-digest: {}\r\n\
             signature-input: {}\r\n\
             signature: {}\r\n\r\n",
            addr, signed.content_digest, signed.signature_input, signed.signature
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(resp.starts_with("HTTP/1.1 101 Switching Protocols"));

        // Init connection
        ws_send_text(&mut stream, r#"{"type":"connection_init"}"#).await;
        let ack = ws_recv_text(&mut stream).await;
        assert!(ack.contains("connection_ack"));

        stream
    }

    #[sqlx::test]
    async fn graphql_ws_authenticated_query_accesses_private_task(pool: PgPool) {
        let state = test_state(pool).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state.clone());
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let keypair = twigpine_core::identity::Keypair::generate();
        let delegator_did = keypair.did().to_string();

        let task = crate::db::AgentTask {
            id: "ws-auth-task-01".into(),
            repo_id: None,
            delegator_did: delegator_did.clone(),
            kind: "test".into(),
            capability: "read".into(),
            status: "pending".into(),
            assignee_did: Some(delegator_did.clone()),
            ucan_token: None,
            payload: None,
            result: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
            deadline: None,
        };
        state.db.create_task(&task).await.unwrap();

        // 1. Unauthenticated WS connection cannot see the private task
        let mut unauth_stream = connect_ws(addr).await;
        let query = r#"{"id":"1","type":"subscribe","payload":{"query":"query { tasks { items { id } } }"}}"#;
        ws_send_text(&mut unauth_stream, query).await;
        let unauth_frames = ws_recv_op_frames(&mut unauth_stream, "1").await;
        let unauth_resp = unauth_frames.join("\n");
        assert!(
            !unauth_resp.contains("ws-auth-task-01"),
            "unauthenticated WS must not disclose private task: {unauth_resp}"
        );

        // 2. Forged signature claiming the delegator DID must be rejected at handshake
        let attacker_keypair = twigpine_core::identity::Keypair::generate();
        let attacker_signed =
            twigpine_core::http_sig::sign_request(&attacker_keypair, "GET", "/graphql/ws", b"");
        let forged_sig_input = attacker_signed
            .signature_input
            .replace(&attacker_keypair.did().to_string(), &delegator_did);
        let mut forged_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let forged_req = format!(
            "GET /graphql/ws HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: graphql-transport-ws\r\n\
             content-digest: {}\r\n\
             signature-input: {}\r\n\
             signature: {}\r\n\r\n",
            addr, attacker_signed.content_digest, forged_sig_input, attacker_signed.signature
        );
        forged_stream
            .write_all(forged_req.as_bytes())
            .await
            .unwrap();
        forged_stream.flush().await.unwrap();
        let mut forged_bytes = Vec::new();
        let mut chunk = [0u8; 1024];
        while !forged_bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = forged_stream.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            forged_bytes.extend_from_slice(&chunk[..n]);
        }
        let forged_resp = String::from_utf8_lossy(&forged_bytes);
        assert!(
            forged_resp.starts_with("HTTP/1.1 401 Unauthorized"),
            "forged WS signature must be rejected with 401: {forged_resp}"
        );

        // 3. Signed WS connection authenticates caller and retrieves the private task
        let mut auth_stream = connect_ws_signed(addr, &keypair).await;
        ws_send_text(&mut auth_stream, query).await;
        let auth_frames = ws_recv_op_frames(&mut auth_stream, "1").await;
        let auth_resp = auth_frames.join("\n");
        assert!(
            auth_resp.contains("ws-auth-task-01"),
            "signed WS must authenticate delegator and return private task: {auth_resp}"
        );
    }

    #[sqlx::test]
    async fn graphql_ws_surfaces_subscription_lag_error_and_continues(pool: PgPool) {
        let state = test_state(pool).await;
        let ref_tx = state.ref_update_tx.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let mut stream = connect_ws(addr).await;
        ws_send_text(
            &mut stream,
            r#"{"id":"sub-1","type":"subscribe","payload":{"query":"subscription { refUpdates { repo newSha } }"}}"#,
        )
        .await;

        // Wait until the server registers the broadcast receiver for this subscription.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while ref_tx.receiver_count() == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for refUpdates receiver"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        // test_state uses a 1-slot broadcast buffer; send 3 events synchronously
        // so 2 are dropped before the WS task polls the stream.
        for seq in 1u8..=3 {
            let _ = ref_tx.send(crate::state::RefUpdateBroadcast {
                repo: "owner/repo".into(),
                ref_name: "refs/heads/main".into(),
                old_sha: format!("{:040x}", seq),
                new_sha: format!("{:040x}", seq + 1),
                pusher_did: "did:key:pusher".into(),
                node_did: "did:key:node".into(),
                timestamp: "2026-01-01T00:00:00Z".into(),
                owner_did: "did:key:owner".into(),
            });
        }

        let first_frame = ws_recv_text(&mut stream).await;
        let first_json: serde_json::Value = serde_json::from_str(&first_frame).unwrap();
        assert_eq!(first_json["id"], "sub-1");
        assert_eq!(first_json["type"], "next");
        assert_eq!(
            first_json["payload"]["errors"][0]["extensions"]["code"],
            "LAGGED"
        );
        assert_eq!(
            first_json["payload"]["errors"][0]["extensions"]["skipped"],
            2
        );

        // The surviving event still arrives on the same subscription after the lag frame.
        let second_frame = ws_recv_text(&mut stream).await;
        let second_json: serde_json::Value = serde_json::from_str(&second_frame).unwrap();
        assert_eq!(second_json["id"], "sub-1");
        assert_eq!(second_json["type"], "next");
        assert!(second_json["payload"]["errors"].is_null());
        assert_eq!(
            second_json["payload"]["data"]["refUpdates"]["newSha"],
            format!("{:040x}", 4)
        );
    }

    fn graphql_mutation_query(delegator_did: &str) -> String {
        format!(
            r#"mutation {{ createTask(delegatorDid: "{delegator_did}", input: {{ kind: "build", capability: "repo:write" }}) {{ id }} }}"#
        )
    }

    fn build_graphql_request(
        body: &str,
        signed: Option<&twigpine_core::http_sig::SignedHeaders>,
    ) -> Request<Body> {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/graphql")
            .header("content-type", "application/json");
        if let Some(signed) = signed {
            builder = builder
                .header("content-digest", &signed.content_digest)
                .header("signature-input", &signed.signature_input)
                .header("signature", &signed.signature);
        }
        let mut req = builder.body(Body::from(body.to_string())).unwrap();
        req.extensions_mut().insert(axum::extract::ConnectInfo(
            "203.0.113.10:5000".parse::<std::net::SocketAddr>().unwrap(),
        ));
        req
    }

    fn signed_graphql_request(
        keypair: &twigpine_core::identity::Keypair,
        body: &str,
    ) -> Request<Body> {
        let signed =
            twigpine_core::http_sig::sign_request(keypair, "POST", "/graphql", body.as_bytes());
        build_graphql_request(body, Some(&signed))
    }

    /// A masked client frame header with a 64-bit length.
    fn ws_frame_header(first_byte: u8, len: usize) -> Vec<u8> {
        let mut header = vec![first_byte, 0x80 | 127];
        header.extend_from_slice(&(len as u64).to_be_bytes());
        // A zero mask leaves the payload bytes as they are.
        header.extend_from_slice(&[0; 4]);
        header
    }

    /// `message` as client frames of at most `frame_len` bytes.
    fn ws_message_frames(message: &[u8], frame_len: usize) -> Vec<u8> {
        let count = message.len().div_ceil(frame_len);
        let mut frames = Vec::new();
        for (i, chunk) in message.chunks(frame_len).enumerate() {
            let opcode = u8::from(i == 0);
            let fin = if i + 1 == count { 0x80 } else { 0 };
            frames.extend(ws_frame_header(fin | opcode, chunk.len()));
            frames.extend_from_slice(chunk);
        }
        frames
    }

    /// An initialized, unsigned `/graphql/ws` socket on the full router.
    async fn ws_message_limit_socket() -> tokio::net::TcpStream {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(crate::test_support::test_state_lazy());
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        connect_ws(addr).await
    }

    /// A subscribe message padded with whitespace to `total` bytes.
    fn padded_ws_subscribe(total: usize) -> Vec<u8> {
        let mut message =
            br#"{"id":"1","type":"subscribe","payload":{"query":"{ __typename }"}}"#.to_vec();
        message.resize(total, b' ');
        message
    }

    async fn assert_ws_closes(mut stream: tokio::net::TcpStream, case: &str) {
        // A reset counts as closed; a reply followed by silence does not.
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
            .await
            .unwrap_or_else(|_| panic!("{case}: socket stayed open"));
        assert!(
            !String::from_utf8_lossy(&rest).contains("__typename"),
            "{case}: the message was executed"
        );
    }

    /// The frame is refused on its declared length, before any payload arrives.
    #[tokio::test]
    async fn graphql_ws_refuses_an_oversized_frame_before_its_payload() {
        let mut stream = ws_message_limit_socket().await;
        stream
            .write_all(&ws_frame_header(0x81, SIGNED_BODY_LIMIT + 1))
            .await
            .unwrap();
        assert_ws_closes(stream, "oversized frame").await;
    }

    /// Fragments each within the frame limit must not add up past the message limit.
    #[tokio::test]
    async fn graphql_ws_refuses_an_oversized_fragmented_message() {
        let mut stream = ws_message_limit_socket().await;
        let message = padded_ws_subscribe(SIGNED_BODY_LIMIT + 1);
        let frames = ws_message_frames(&message, SIGNED_BODY_LIMIT);
        stream.write_all(&frames).await.unwrap();
        assert_ws_closes(stream, "oversized message").await;
    }

    #[tokio::test]
    async fn graphql_ws_message_limit_is_inclusive() {
        for frame_len in [SIGNED_BODY_LIMIT, SIGNED_BODY_LIMIT / 2] {
            let mut stream = ws_message_limit_socket().await;
            let message = padded_ws_subscribe(SIGNED_BODY_LIMIT);
            let frames = ws_message_frames(&message, frame_len);
            stream.write_all(&frames).await.unwrap();
            let reply =
                tokio::time::timeout(Duration::from_secs(5), ws_recv_op_frames(&mut stream, "1"))
                    .await
                    .expect("a message at the limit is answered");
            assert!(
                reply[0].contains("QueryRoot"),
                "{frame_len}-byte frames: {reply:?}"
            );
        }
    }

    /// A chunked `POST /graphql` body of `total` bytes, and a count of the bytes
    /// the server pulled from it.
    fn counted_graphql_request(
        headers: &[(&str, &str)],
        prefix: &str,
        total: usize,
    ) -> (
        Request<Body>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let read = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = read.clone();
        let padding = bytes::Bytes::from(vec![b' '; 64 * 1024]);
        let first = bytes::Bytes::from(prefix.to_string());
        let mut left = total - first.len();
        let chunks = std::iter::once(first).chain(std::iter::from_fn(move || {
            let n = left.min(padding.len());
            left -= n;
            (n > 0).then(|| padding.slice(..n))
        }));
        let body = Body::from_stream(futures::stream::iter(chunks.map(move |chunk| {
            counter.fetch_add(chunk.len(), Ordering::SeqCst);
            Ok::<_, std::io::Error>(chunk)
        })));
        let mut builder = Request::builder().method("POST").uri("/graphql");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let mut req = builder.body(body).unwrap();
        req.extensions_mut().insert(axum::extract::ConnectInfo(
            "203.0.113.10:5000".parse::<std::net::SocketAddr>().unwrap(),
        ));
        (req, read)
    }

    /// The GraphQL extractor reads the raw body to its end and never consults
    /// axum's `DefaultBodyLimit`, so an unsigned caller needs its own bound. The
    /// byte count matters as much as the status: a limit checked after the read
    /// would return the same 413 having buffered everything.
    #[tokio::test]
    async fn graphql_post_refuses_an_oversized_body_from_every_caller() {
        let json = ("content-type", "application/json");
        let multipart = ("content-type", "multipart/form-data; boundary=b");
        let query = r#"{"query":"{ __typename }"}"#;
        let part = "--b\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n";
        let understated = [json, ("content-length", "26")];
        let signature = [json, ("signature-input", "sig1=()")];
        for (name, headers, prefix) in [
            ("unsigned json", &[json][..], query),
            ("unsigned, no content type", &[][..], query),
            ("unsigned multipart", &[multipart][..], part),
            ("unsigned, understated length", &understated[..], query),
            ("signature headers", &signature[..], query),
        ] {
            let app = build_router(crate::test_support::test_state_lazy());
            let (req, read) = counted_graphql_request(headers, prefix, 4 * SIGNED_BODY_LIMIT);
            let response = app.oneshot(req).await.unwrap();
            let read = read.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                response.status(),
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                "{name}: status after reading {read} bytes"
            );
            assert!(
                read <= SIGNED_BODY_LIMIT + 64 * 1024,
                "{name}: read {read} bytes past the {SIGNED_BODY_LIMIT}-byte limit"
            );
            assert_eq!(read_graphql_json(response).await["error"], "body_too_large");
        }
    }

    #[tokio::test]
    async fn graphql_post_unsigned_body_limit_is_inclusive() {
        for (total, expected) in [
            (SIGNED_BODY_LIMIT, axum::http::StatusCode::OK),
            (
                SIGNED_BODY_LIMIT + 1,
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            ),
        ] {
            let app = build_router(crate::test_support::test_state_lazy());
            let (req, _) = counted_graphql_request(
                &[("content-type", "application/json")],
                r#"{"query":"{ __typename }"}"#,
                total,
            );
            let response = app.oneshot(req).await.unwrap();
            assert_eq!(response.status(), expected, "{total} bytes");
            if expected == axum::http::StatusCode::OK {
                let body = read_graphql_json(response).await;
                assert_eq!(body["data"]["__typename"], "QueryRoot", "{body}");
            }
        }
    }

    /// A stalled unsigned sender is dropped at the same deadline as a signed one.
    #[tokio::test(start_paused = true)]
    async fn graphql_post_times_out_a_stalled_unsigned_body() {
        let app = build_router(crate::test_support::test_state_lazy());
        let mut req = build_graphql_request("", None);
        *req.body_mut() = Body::from_stream(futures::stream::pending::<
            Result<bytes::Bytes, std::io::Error>,
        >());
        let response = tokio::time::timeout(SIGNED_BODY_READ_TIMEOUT * 2, app.oneshot(req))
            .await
            .expect("a stalled unsigned body must not hold the request open")
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::REQUEST_TIMEOUT);
        assert_eq!(
            read_graphql_json(response).await["error"],
            "body_read_timeout"
        );
    }

    async fn read_graphql_json(response: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn graphql_task_count(pool: &PgPool, delegator_did: &str) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM agent_tasks WHERE delegator_did = $1")
            .bind(delegator_did)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn graphql_ledger_rows(pool: &PgPool) -> i64 {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM consumed_signatures")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    fn graphql_error_code(json: &serde_json::Value) -> Option<&str> {
        json.pointer("/errors/0/extensions/code")
            .and_then(|code| code.as_str())
    }

    fn sign_graphql_nonceless(
        keypair: &twigpine_core::identity::Keypair,
        body: &str,
    ) -> twigpine_core::http_sig::SignedHeaders {
        use base64::Engine as _;

        let did = keypair.did().to_string();
        let created = chrono::Utc::now().timestamp();
        let signature_input = format!(
            r#"sig1=("@method" "@path" "content-digest");keyid="{did}";alg="ed25519";created={created}"#
        );
        let content_digest = twigpine_core::http_sig::compute_content_digest(body.as_bytes());
        let sig_params_value = &signature_input["sig1=".len()..];
        let mut values = std::collections::HashMap::new();
        values.insert("@method".to_string(), "POST".to_string());
        values.insert("@path".to_string(), "/graphql".to_string());
        values.insert("content-digest".to_string(), content_digest.clone());
        let signing_string = twigpine_core::http_sig::build_signing_string(
            twigpine_core::http_sig::COVERED_COMPONENTS,
            sig_params_value,
            &values,
        )
        .unwrap();
        let signature = format!(
            "sig1=:{}:",
            base64::engine::general_purpose::STANDARD
                .encode(keypair.sign(signing_string.as_bytes()).to_bytes())
        );
        twigpine_core::http_sig::SignedHeaders {
            content_digest,
            signature_input,
            signature,
            nonce: String::new(),
        }
    }

    async fn inject_authenticated_did(
        axum::extract::State(did): axum::extract::State<String>,
        mut request: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        request
            .extensions_mut()
            .insert(crate::auth::AuthenticatedDid(did));
        next.run(request).await
    }

    /// A second, independent node database, so a test can stand up two nodes
    /// that share nothing, the way two operators' nodes share nothing.
    async fn second_node_pool() -> (PgPool, PgPool, String) {
        use std::str::FromStr as _;
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        let admin = PgPool::connect(&url).await.unwrap();
        let db_name = format!(
            "second_node_{}_{}",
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
        let pool = PgPool::connect_with(opts).await.unwrap();
        (admin, pool, db_name)
    }

    #[sqlx::test]
    async fn a_signature_for_one_node_is_refused_by_another(pool: PgPool) {
        let (admin, pool_b, db_b) = second_node_pool().await;
        let node_a = authority_node(pool.clone(), Some("https://node-a.example"), &[], false).await;
        let node_b =
            authority_node(pool_b.clone(), Some("https://node-b.example"), &[], false).await;
        let keypair = twigpine_core::identity::Keypair::generate();
        let delegator_did = keypair.did().to_string();
        let body =
            serde_json::json!({ "query": graphql_mutation_query(&delegator_did) }).to_string();
        // The client means this write for node A only.
        let signed = twigpine_core::http_sig::sign_request_for(
            &keypair,
            "POST",
            "/graphql",
            body.as_bytes(),
            "https://node-a.example",
        )
        .unwrap();

        let at_a = node_a
            .oneshot(build_graphql_request(&body, Some(&signed)))
            .await
            .unwrap();
        assert_eq!(at_a.status(), StatusCode::OK);
        assert_eq!(graphql_task_count(&pool, &delegator_did).await, 1);

        // Node A's operator replays the captured bytes against node B.
        let at_b = node_b
            .oneshot(build_graphql_request(&body, Some(&signed)))
            .await
            .unwrap();
        let status_at_b = at_b.status();
        let replayed_on_b = graphql_task_count(&pool_b, &delegator_did).await;

        pool_b.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"DROP DATABASE "{db_b}" WITH (FORCE)"#
        )))
        .execute(&admin)
        .await
        .unwrap();
        assert_eq!(
            replayed_on_b, 0,
            "a signature the client made for node A must not execute on node B"
        );
        assert_eq!(status_at_b, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn two_node_fixture_ignores_inherited_authority_aliases() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "server::tests::a_signature_for_one_node_is_refused_by_another",
            ])
            .env("TWIGPINE_SIGNATURE_AUTHORITIES", "https://node-a.example")
            .output()
            .expect("run the two-node test with an inherited alias");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{stderr}"
        );
    }

    /// A router for one node whose authority configuration the test states.
    async fn authority_node(
        pool: PgPool,
        public_url: Option<&str>,
        aliases: &[&str],
        require: bool,
    ) -> axum::Router {
        let public_url = public_url.map(str::to_string);
        let aliases: Vec<String> = aliases.iter().map(|a| a.to_string()).collect();
        build_router(
            crate::test_support::test_state_with(pool, |c| {
                c.public_url = public_url;
                c.signature_authorities = aliases;
                c.require_signature_authority = require;
            })
            .await,
        )
    }

    fn sign_graphql_for(
        keypair: &twigpine_core::identity::Keypair,
        body: &str,
        target: &str,
    ) -> twigpine_core::http_sig::SignedHeaders {
        twigpine_core::http_sig::sign_request_for(
            keypair,
            "POST",
            "/graphql",
            body.as_bytes(),
            target,
        )
        .unwrap()
    }

    fn with_host(mut req: Request<Body>, host: &str) -> Request<Body> {
        req.headers_mut()
            .insert(axum::http::header::HOST, host.parse().unwrap());
        req
    }

    /// Send one signed createTask mutation; return the status, the JSON body
    /// and how many tasks the caller's DID now has on this node.
    async fn send_mutation(
        router: axum::Router,
        pool: &PgPool,
        keypair: &twigpine_core::identity::Keypair,
        signed: impl FnOnce(&str) -> twigpine_core::http_sig::SignedHeaders,
        host: Option<&str>,
    ) -> (StatusCode, serde_json::Value, i64) {
        let did = keypair.did().to_string();
        let body = serde_json::json!({ "query": graphql_mutation_query(&did) }).to_string();
        let signed = signed(&body);
        let mut req = build_graphql_request(&body, Some(&signed));
        if let Some(host) = host {
            req = with_host(req, host);
        }
        let resp = router.oneshot(req).await.unwrap();
        let status = resp.status();
        let json = read_graphql_json(resp).await;
        (status, json, graphql_task_count(pool, &did).await)
    }

    #[sqlx::test]
    async fn a_host_header_naming_the_signed_node_does_not_bind_another(pool: PgPool) {
        let node_b = authority_node(pool.clone(), Some("https://node-b.example"), &[], false).await;
        let kp = twigpine_core::identity::Keypair::generate();
        let (status, json, tasks) = send_mutation(
            node_b,
            &pool,
            &kp,
            |b| sign_graphql_for(&kp, b, "https://node-a.example"),
            Some("node-a.example"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
        assert_eq!(tasks, 0);
        assert_eq!(json["error"], "invalid_signature");
        let text = json.to_string();
        assert!(
            !text.contains("node-b.example"),
            "a refusal must not list the node's accepted authorities: {text}"
        );
    }

    #[sqlx::test]
    async fn an_alias_accepts_a_signature_for_that_name(pool: PgPool) {
        let node = authority_node(
            pool.clone(),
            Some("https://node.example"),
            &["https://node.fly.dev"],
            false,
        )
        .await;
        let kp = twigpine_core::identity::Keypair::generate();
        let (status, json, tasks) = send_mutation(
            node,
            &pool,
            &kp,
            |b| sign_graphql_for(&kp, b, "https://node.fly.dev"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(tasks, 1);
    }

    #[sqlx::test]
    async fn authority_case_and_default_port_normalize_but_other_ports_do_not(pool: PgPool) {
        let kp = twigpine_core::identity::Keypair::generate();
        let node = authority_node(pool.clone(), Some("https://node-a.example"), &[], false).await;
        let (status, json, tasks) = send_mutation(
            node.clone(),
            &pool,
            &kp,
            |b| sign_graphql_for(&kp, b, "https://Node-A.Example:443"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(tasks, 1);

        let other = twigpine_core::identity::Keypair::generate();
        let (status, _, tasks) = send_mutation(
            node,
            &pool,
            &other,
            |b| sign_graphql_for(&other, b, "https://node-a.example:8443"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(tasks, 0, "a non-default port names a different node");
    }

    #[sqlx::test]
    async fn a_node_with_no_authority_refuses_a_bound_signature_whatever_the_host(pool: PgPool) {
        let node = authority_node(pool.clone(), None, &[], false).await;
        let kp = twigpine_core::identity::Keypair::generate();
        let (status, json, tasks) = send_mutation(
            node.clone(),
            &pool,
            &kp,
            |b| sign_graphql_for(&kp, b, "https://node-a.example"),
            Some("node-a.example"),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{json}");
        assert_eq!(json["error"], "signature_authority_unconfigured");
        assert_eq!(tasks, 0);

        // An unbound signature still verifies there while the flag is off.
        let legacy = twigpine_core::identity::Keypair::generate();
        let (status, json, tasks) = send_mutation(
            node,
            &pool,
            &legacy,
            |b| sign_graphql_for_legacy(&legacy, b),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(tasks, 1);
    }

    fn sign_graphql_for_legacy(
        keypair: &twigpine_core::identity::Keypair,
        body: &str,
    ) -> twigpine_core::http_sig::SignedHeaders {
        twigpine_core::http_sig::sign_request(keypair, "POST", "/graphql", body.as_bytes())
    }

    #[sqlx::test]
    async fn an_unbound_signature_passes_until_the_flag_requires_binding(pool: PgPool) {
        let kp = twigpine_core::identity::Keypair::generate();
        let off = authority_node(pool.clone(), Some("https://node.example"), &[], false).await;
        let (status, json, tasks) =
            send_mutation(off, &pool, &kp, |b| sign_graphql_for_legacy(&kp, b), None).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(tasks, 1);

        let on = authority_node(pool.clone(), Some("https://node.example"), &[], true).await;
        let ledger_before = graphql_ledger_rows(&pool).await;
        let other = twigpine_core::identity::Keypair::generate();
        let (status, json, tasks) = send_mutation(
            on.clone(),
            &pool,
            &other,
            |b| sign_graphql_for_legacy(&other, b),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["error"], "signature_authority_required");
        assert_eq!(tasks, 0);
        assert_eq!(graphql_ledger_rows(&pool).await, ledger_before);

        // A signed read is refused the same way: binding protects reads too.
        let body = serde_json::json!({ "query": "query { __typename }" }).to_string();
        let signed = sign_graphql_for_legacy(&other, &body);
        let resp = on
            .clone()
            .oneshot(build_graphql_request(&body, Some(&signed)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.headers().get("x-twigpine-error").unwrap(),
            "signature_authority_required"
        );

        // And a bound signature passes with the flag on.
        let (status, json, tasks) = send_mutation(
            on,
            &pool,
            &other,
            |b| sign_graphql_for(&other, b, "https://node.example"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(tasks, 1);
    }

    #[sqlx::test]
    async fn an_unknown_covered_component_is_still_rejected(pool: PgPool) {
        use base64::Engine as _;
        let node = authority_node(pool.clone(), Some("https://node.example"), &[], false).await;
        let kp = twigpine_core::identity::Keypair::generate();
        let did = kp.did().to_string();
        let body = serde_json::json!({ "query": graphql_mutation_query(&did) }).to_string();
        let content_digest = twigpine_core::http_sig::compute_content_digest(body.as_bytes());
        let created = chrono::Utc::now().timestamp();
        let signature_input = format!(
            r#"sig1=("@method" "@path" "content-digest" "@target-uri");keyid="{did}";alg="ed25519";created={created}"#
        );
        let signed = twigpine_core::http_sig::SignedHeaders {
            content_digest,
            signature_input,
            signature: format!(
                "sig1=:{}:",
                base64::engine::general_purpose::STANDARD.encode([0u8; 64])
            ),
            nonce: String::new(),
        };
        let resp = node
            .oneshot(build_graphql_request(&body, Some(&signed)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let json = read_graphql_json(resp).await;
        assert_eq!(json["error"], "signing_string_error");
        assert_eq!(graphql_task_count(&pool, &did).await, 0);
    }

    #[sqlx::test]
    async fn graphql_mutation_signature_is_single_use(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let router = build_router(state);
        let keypair = twigpine_core::identity::Keypair::generate();
        let delegator_did = keypair.did().to_string();
        let body =
            serde_json::json!({ "query": graphql_mutation_query(&delegator_did) }).to_string();
        let signed =
            twigpine_core::http_sig::sign_request(&keypair, "POST", "/graphql", body.as_bytes());
        let make_request = || build_graphql_request(&body, Some(&signed));

        let first_response = router.clone().oneshot(make_request()).await.unwrap();
        assert_eq!(first_response.status(), StatusCode::OK);
        let first_json = read_graphql_json(first_response).await;
        assert!(
            first_json
                .pointer("/data/createTask/id")
                .and_then(|id| id.as_str())
                .is_some(),
            "first signed mutation must create its task: {first_json}"
        );

        let second_response = router.oneshot(make_request()).await.unwrap();
        assert_eq!(second_response.status(), StatusCode::OK);
        let second_json = read_graphql_json(second_response).await;

        assert_eq!(
            graphql_task_count(&pool, &delegator_did).await,
            1,
            "replaying one signed GraphQL mutation must not execute it twice"
        );
        assert!(
            second_json.pointer("/data/createTask").is_none(),
            "replayed signed mutation must not return a created task: {second_json}"
        );
        assert_eq!(
            second_json
                .get("errors")
                .and_then(|errors| errors.as_array())
                .map(|errors| errors.len()),
            Some(1),
            "the replay denial must carry exactly one GraphQL error: {second_json}"
        );
        assert_eq!(
            graphql_error_code(&second_json),
            Some("signature_replayed"),
            "replay denial must carry the shared wire code: {second_json}"
        );
    }

    #[sqlx::test]
    async fn graphql_multi_mutation_document_spends_signature_once(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let router = build_router(state);
        let keypair = twigpine_core::identity::Keypair::generate();
        let delegator_did = keypair.did().to_string();
        let input = r#"input: { kind: "build", capability: "repo:write" }"#;
        let query = format!(
            r#"mutation {{ first: createTask(delegatorDid: "{delegator_did}", {input}) {{ id }} second: createTask(delegatorDid: "{delegator_did}", {input}) {{ id }} }}"#
        );
        let body = serde_json::json!({ "query": query }).to_string();

        let response = router
            .oneshot(signed_graphql_request(&keypair, &body))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = read_graphql_json(response).await;
        assert!(
            json.pointer("/data/first/id").is_some() && json.pointer("/data/second/id").is_some(),
            "both fields in one mutation document must execute: {json}"
        );
        assert_eq!(graphql_task_count(&pool, &delegator_did).await, 2);
        assert_eq!(
            graphql_ledger_rows(&pool).await,
            1,
            "one HTTP request must spend one signature no matter how many mutation fields it has"
        );
    }

    #[sqlx::test]
    async fn graphql_signed_query_replay_never_spends_signature(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let router = build_router(state);
        let keypair = twigpine_core::identity::Keypair::generate();
        let body = serde_json::json!({ "query": "query { __typename }" }).to_string();
        let signed =
            twigpine_core::http_sig::sign_request(&keypair, "POST", "/graphql", body.as_bytes());

        for attempt in 1..=2 {
            let response = router
                .clone()
                .oneshot(build_graphql_request(&body, Some(&signed)))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let json = read_graphql_json(response).await;
            assert!(
                json.pointer("/data/__typename")
                    .and_then(|v| v.as_str())
                    .is_some(),
                "signed query attempt {attempt} must execute: {json}"
            );
        }
        assert_eq!(graphql_ledger_rows(&pool).await, 0);
    }

    #[sqlx::test]
    async fn graphql_unsigned_requests_never_spend_signature(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let router = build_router(state);
        let keypair = twigpine_core::identity::Keypair::generate();
        let delegator_did = keypair.did().to_string();

        let query_body = serde_json::json!({ "query": "query { __typename }" }).to_string();
        let query_response = router
            .clone()
            .oneshot(build_graphql_request(&query_body, None))
            .await
            .unwrap();
        assert_eq!(query_response.status(), StatusCode::OK);
        let query_json = read_graphql_json(query_response).await;
        assert!(
            query_json.pointer("/data/__typename").is_some(),
            "unsigned query must still execute: {query_json}"
        );

        let mutation_body =
            serde_json::json!({ "query": graphql_mutation_query(&delegator_did) }).to_string();
        let mutation_response = router
            .oneshot(build_graphql_request(&mutation_body, None))
            .await
            .unwrap();
        assert_eq!(mutation_response.status(), StatusCode::OK);
        let mutation_json = read_graphql_json(mutation_response).await;
        assert!(
            mutation_json
                .get("errors")
                .and_then(|errors| errors.as_array())
                .is_some_and(|errors| errors.iter().any(|error| error
                    .get("message")
                    .and_then(|message| message.as_str())
                    .is_some_and(|message| message.contains("authentication required")))),
            "unsigned mutation must keep the resolver auth refusal: {mutation_json}"
        );
        assert_eq!(graphql_task_count(&pool, &delegator_did).await, 0);
        assert_eq!(graphql_ledger_rows(&pool).await, 0);
    }

    #[sqlx::test]
    async fn graphql_unparseable_signed_document_spends_nothing(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let router = build_router(state);
        let keypair = twigpine_core::identity::Keypair::generate();
        let body = serde_json::json!({ "query": "mutation {" }).to_string();

        let response = router
            .oneshot(signed_graphql_request(&keypair, &body))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = read_graphql_json(response).await;
        assert!(
            json.get("errors")
                .and_then(|errors| errors.as_array())
                .is_some_and(|errors| !errors.is_empty()),
            "an unparseable signed document must be a GraphQL error: {json}"
        );
        assert_eq!(graphql_ledger_rows(&pool).await, 0);
    }

    #[sqlx::test]
    async fn graphql_nonce_less_mutation_is_refused_when_nonce_is_required(pool: PgPool) {
        let base_state = test_state(pool.clone()).await;
        let mut config = (*base_state.config).clone();
        config.require_signature_nonce = true;
        let state = crate::state::AppState {
            config: std::sync::Arc::new(config),
            ..base_state
        };
        let router = build_router(state);
        let keypair = twigpine_core::identity::Keypair::generate();
        let delegator_did = keypair.did().to_string();
        let body =
            serde_json::json!({ "query": graphql_mutation_query(&delegator_did) }).to_string();
        let signed = sign_graphql_nonceless(&keypair, &body);

        let response = router
            .oneshot(build_graphql_request(&body, Some(&signed)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = read_graphql_json(response).await;
        assert_eq!(
            graphql_error_code(&json),
            Some("signature_nonce_required"),
            "nonce policy must use the shared wire code: {json}"
        );
        assert_eq!(graphql_task_count(&pool, &delegator_did).await, 0);
        assert_eq!(graphql_ledger_rows(&pool).await, 0);
    }

    #[sqlx::test]
    async fn graphql_concurrent_replays_execute_exactly_once(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let router = build_router(state);
        let keypair = twigpine_core::identity::Keypair::generate();
        let delegator_did = keypair.did().to_string();
        let body =
            serde_json::json!({ "query": graphql_mutation_query(&delegator_did) }).to_string();
        let signed =
            twigpine_core::http_sig::sign_request(&keypair, "POST", "/graphql", body.as_bytes());
        let make_request = || build_graphql_request(&body, Some(&signed));

        let (first_response, second_response) = tokio::join!(
            router.clone().oneshot(make_request()),
            router.clone().oneshot(make_request())
        );
        let mut success_count = 0;
        let mut denial_count = 0;
        for response in [first_response.unwrap(), second_response.unwrap()] {
            assert_eq!(response.status(), StatusCode::OK);
            let json = read_graphql_json(response).await;
            if json.pointer("/data/createTask/id").is_some() {
                success_count += 1;
            }
            if graphql_error_code(&json) == Some("signature_replayed") {
                denial_count += 1;
            }
        }
        assert_eq!(
            success_count, 1,
            "exactly one concurrent request may execute"
        );
        assert_eq!(
            denial_count, 1,
            "the losing concurrent request must be a replay denial"
        );
        assert_eq!(graphql_task_count(&pool, &delegator_did).await, 1);
    }

    fn mixed_graphql_document(delegator_did: &str) -> String {
        format!(
            "query ReadOnly {{ __typename }}\nmutation CreateTaskOnce {{ createTask(delegatorDid: \"{delegator_did}\", input: {{ kind: \"build\", capability: \"repo:write\" }}) {{ id }} }}"
        )
    }

    #[sqlx::test]
    async fn graphql_mixed_document_mutation_replay_is_single_use(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let router = build_router(state);
        let keypair = twigpine_core::identity::Keypair::generate();
        let delegator_did = keypair.did().to_string();
        let body = serde_json::json!({
            "query": mixed_graphql_document(&delegator_did),
            "operationName": "CreateTaskOnce"
        })
        .to_string();
        let signed =
            twigpine_core::http_sig::sign_request(&keypair, "POST", "/graphql", body.as_bytes());
        let make_request = || build_graphql_request(&body, Some(&signed));

        let first_response = router.clone().oneshot(make_request()).await.unwrap();
        let first_json = read_graphql_json(first_response).await;
        assert!(
            first_json.pointer("/data/createTask/id").is_some(),
            "the selected mutation operation must execute first: {first_json}"
        );
        let second_response = router.oneshot(make_request()).await.unwrap();
        let second_json = read_graphql_json(second_response).await;
        assert_eq!(graphql_error_code(&second_json), Some("signature_replayed"));
        assert!(second_json.pointer("/data/createTask").is_none());
        assert_eq!(graphql_task_count(&pool, &delegator_did).await, 1);
    }

    #[sqlx::test]
    async fn graphql_mixed_document_query_selection_still_spends_signature(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let router = build_router(state);
        let keypair = twigpine_core::identity::Keypair::generate();
        let delegator_did = keypair.did().to_string();
        let body = serde_json::json!({
            "query": mixed_graphql_document(&delegator_did),
            "operationName": "ReadOnly"
        })
        .to_string();

        let response = router
            .oneshot(signed_graphql_request(&keypair, &body))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = read_graphql_json(response).await;
        assert!(
            json.pointer("/data/__typename").is_some(),
            "the selected query operation must execute: {json}"
        );
        assert_eq!(
            graphql_ledger_rows(&pool).await,
            1,
            "a document containing any mutation spends even when operationName selects the query"
        );
        assert_eq!(graphql_task_count(&pool, &delegator_did).await, 0);
    }

    #[sqlx::test]
    async fn graphql_mutation_with_did_but_no_signature_identity_fails_closed(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let keypair = twigpine_core::identity::Keypair::generate();
        let delegator_did = keypair.did().to_string();
        let router = Router::new()
            .route("/graphql", post(graphql_handler))
            .layer(middleware::from_fn_with_state(
                delegator_did.clone(),
                inject_authenticated_did,
            ))
            .with_state(state);
        let body =
            serde_json::json!({ "query": graphql_mutation_query(&delegator_did) }).to_string();

        let response = router
            .oneshot(build_graphql_request(&body, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = read_graphql_json(response).await;
        assert_eq!(
            graphql_error_code(&json),
            Some("signature_identity_missing"),
            "a mutation must fail closed when auth data has no verified identity: {json}"
        );
        assert_eq!(graphql_task_count(&pool, &delegator_did).await, 0);
        assert_eq!(graphql_ledger_rows(&pool).await, 0);
    }

    #[sqlx::test]
    async fn graphql_resolver_refusal_still_spends_signature(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let router = build_router(state);
        let signer = twigpine_core::identity::Keypair::generate();
        let other = twigpine_core::identity::Keypair::generate();
        let delegator_did = other.did().to_string();
        let body =
            serde_json::json!({ "query": graphql_mutation_query(&delegator_did) }).to_string();
        let signed =
            twigpine_core::http_sig::sign_request(&signer, "POST", "/graphql", body.as_bytes());
        let make_request = || build_graphql_request(&body, Some(&signed));

        let first_response = router.clone().oneshot(make_request()).await.unwrap();
        assert_eq!(first_response.status(), StatusCode::OK);
        let first_json = read_graphql_json(first_response).await;
        assert!(
            first_json
                .get("errors")
                .and_then(|errors| errors.as_array())
                .is_some_and(|errors| errors.iter().any(|error| error
                    .get("message")
                    .and_then(|message| message.as_str())
                    .is_some_and(|message| message
                        .contains("delegator_did must be the authenticated signer")))),
            "the resolver must refuse the foreign delegator: {first_json}"
        );
        assert!(first_json.pointer("/data/createTask").is_none());
        assert_eq!(graphql_task_count(&pool, &delegator_did).await, 0);
        assert_eq!(
            graphql_ledger_rows(&pool).await,
            1,
            "a signed mutation refused by its resolver must still spend its signature"
        );

        let second_response = router.oneshot(make_request()).await.unwrap();
        assert_eq!(second_response.status(), StatusCode::OK);
        let second_json = read_graphql_json(second_response).await;
        assert_eq!(graphql_error_code(&second_json), Some("signature_replayed"));
        assert_eq!(graphql_task_count(&pool, &delegator_did).await, 0);
        assert_eq!(graphql_ledger_rows(&pool).await, 1);
    }

    use axum::body::Body;
    use axum::http::{Request, StatusCode};

    /// Every response carries the renamed headers under their old names too,
    /// with the same values, and an old-name header a handler might still set
    /// cannot disagree with the current one.
    #[tokio::test]
    async fn renamed_response_headers_also_go_out_under_their_old_names() {
        let app = Router::new()
            .route(
                "/refused",
                get(|| async {
                    (
                        StatusCode::CONFLICT,
                        [
                            ("X-Twigpine-Error", "signature_replayed"),
                            ("X-Gitlawb-Error", "stale"),
                        ],
                    )
                }),
            )
            .route("/plain", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn(send_legacy_header_names));

        let refused = app
            .clone()
            .oneshot(Request::get("/refused").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let h = refused.headers();
        assert_eq!(h.get("x-twigpine-error").unwrap(), "signature_replayed");
        let old: Vec<_> = h.get_all("x-gitlawb-error").iter().collect();
        assert_eq!(old, ["signature_replayed"]);

        let plain = app
            .oneshot(Request::get("/plain").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert!(plain.headers().get("x-gitlawb-error").is_none());
        assert!(plain.headers().get("x-twigpine-error").is_none());
    }
    use tower::ServiceExt;

    use crate::db::RepoRecord;

    #[sqlx::test]
    async fn mirror_visibility_receipt_does_not_disclose_private_repos_or_paths(pool: PgPool) {
        use crate::db::VisibilityMode;
        use twigpine_core::identity::{Keypair, Signed};

        let state = test_state(pool).await;
        let owner = Keypair::generate();
        let owner_did = owner.did().to_string();
        let short = crate::db::normalize_owner_key(&owner_did);
        let repo = seed_repo_inline(&owner_did, "mirror-policy");
        let nonce = uuid::Uuid::new_v4();
        let path = format!(
            "/api/v1/repos/{short}/{}/mirror-visibility?nonce={nonce}",
            repo.name
        );
        let router = build_router(state.clone());
        let read = async |signed: bool| {
            let mut req = Request::get(&path);
            if signed {
                let sig = twigpine_core::http_sig::sign_request(&owner, "GET", &path, b"");
                req = req
                    .header("content-digest", sig.content_digest)
                    .header("signature", sig.signature)
                    .header("signature-input", sig.signature_input);
            }
            let response = router
                .clone()
                .oneshot(req.body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = response.status();
            assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            let receipt: Signed<crate::mirror_visibility::Policy> =
                serde_json::from_slice(&body).unwrap();
            receipt.verify(&state.node_keypair.verifying_key()).unwrap();
            (status, body)
        };
        let missing = read(false).await;
        assert_eq!(missing.0, StatusCode::NOT_FOUND);

        let mut private = repo.clone();
        private.is_public = false;
        state.db.create_repo(&private).await.unwrap();
        assert_eq!(read(false).await, missing);
        assert_eq!(read(true).await, missing);

        sqlx::query("UPDATE repos SET is_public = TRUE WHERE id = $1")
            .bind(&repo.id)
            .execute(state.db.pool())
            .await
            .unwrap();
        assert_eq!(read(false).await.0, StatusCode::OK);
        state
            .db
            .set_visibility_rule(&repo.id, "/hidden/**", VisibilityMode::B, &[], &owner_did)
            .await
            .unwrap();
        assert_eq!(read(false).await, missing);
    }

    /// The real router, not a hand-built one: a refusal carries its code under
    /// the error header's current name and under the name from before the
    /// rename. Removing the layer from `build_router` fails this.
    #[sqlx::test]
    async fn a_refusal_through_build_router_carries_both_error_header_names(pool: PgPool) {
        let state = test_state(pool).await;
        let router = build_router(state);
        // An unsigned write: refused by the auth layer before any handler runs.
        let resp = router
            .oneshot(
                Request::post("/api/v1/bounties/some-id/claim")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(resp.status().is_client_error(), "{}", resp.status());
        let code = resp
            .headers()
            .get("x-twigpine-error")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .expect("the refusal names its reason in x-twigpine-error");
        assert_eq!(
            resp.headers()
                .get("x-gitlawb-error")
                .and_then(|v| v.to_str().ok()),
            Some(code.as_str()),
            "the old header name must carry the same code"
        );
    }

    /// Regression: anonymous callers must not see the pin/anchor index (#121, #134).
    #[sqlx::test]
    async fn unsigned_get_pins_and_anchors_is_401_through_build_router(pool: PgPool) {
        let state = test_state(pool).await;

        // Seed identifiable rows so the denial oracle proves the 401 body omits
        // them: a status-only check would stay green if a later change served
        // the listing before the auth layer rejected.
        state
            .db
            .record_pinned_cid("seeded-pin-oid", "bafyPIN-SECRET-DO-NOT-LEAK", None)
            .await
            .expect("seed pin");
        let owner_did = "did:key:zSEEDOWNERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let repo = seed_repo_inline(owner_did, "seeded-repo");
        state.db.create_repo(&repo).await.expect("seed repo");
        state
            .db
            .record_arweave_anchor(&crate::db::RecordAnchorInput {
                repo: "zSEEDOWNERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/seeded-repo",
                owner_did,
                ref_name: "refs/heads/secret",
                old_sha: "0".repeat(64).as_str(),
                new_sha: "1".repeat(64).as_str(),
                cid: Some("bafytest"),
                irys_tx_id: "irys-secret-tx-DO-NOT-LEAK",
                arweave_url: "https://arweave.net/secret-tx",
                node_did: "did:key:zNODE",
            })
            .await
            .expect("seed anchor");

        let router = build_router(state);

        let pins = Request::builder()
            .method("GET")
            .uri("/api/v1/ipfs/pins?limit=50")
            .body(Body::empty())
            .unwrap();
        let pins_resp = router.clone().oneshot(pins).await.unwrap();
        assert_eq!(
            pins_resp.status(),
            StatusCode::UNAUTHORIZED,
            "anonymous pin listing must be rejected"
        );
        let bytes = axum::body::to_bytes(pins_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&bytes);
        assert!(
            !body.contains("bafyPIN-SECRET-DO-NOT-LEAK"),
            "the 401 body must not leak the seeded pin cid; body was: {body}"
        );

        let anchors = Request::builder()
            .method("GET")
            .uri("/api/v1/arweave/anchors?limit=50")
            .body(Body::empty())
            .unwrap();
        let anchors_resp = router.oneshot(anchors).await.unwrap();
        assert_eq!(
            anchors_resp.status(),
            StatusCode::UNAUTHORIZED,
            "anonymous anchors listing must be rejected"
        );
        let bytes = axum::body::to_bytes(anchors_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&bytes);
        assert!(
            !body.contains("irys-secret-tx-DO-NOT-LEAK"),
            "the 401 body must not leak the anchor's irys tx id; body was: {body}"
        );
    }

    /// Regression: a real RFC-9421 signature produced exactly as `twigpine` does — built
    /// with `twigpine_core::http_sig::sign_request` over a GET, headers attached,
    /// and sent through the actual `build_router` — is verified by the
    /// `optional_signature` layer that wraps the pin/anchor routes, and the
    /// handler returns 200. Pairs with the anonymous-denial test above; one
    /// proves headers are required, the other proves a valid header is honored.
    /// Without this test the unsigned-denial test would stay green even if the
    /// `optional_signature` layer were never wired onto these routes, because
    /// signed and unsigned requests would fail identically (#134 review).
    #[sqlx::test]
    async fn signed_get_pins_and_anchors_succeeds_through_build_router(pool: PgPool) {
        use twigpine_core::http_sig::sign_request;
        use twigpine_core::identity::Keypair;

        let state = test_state(pool).await;
        let router = build_router(state);

        let kp = Keypair::generate();

        let pins_path = "/api/v1/ipfs/pins";
        let signed = sign_request(&kp, "GET", pins_path, b"");
        let pins = Request::builder()
            .method("GET")
            .uri(pins_path)
            .header("content-digest", signed.content_digest)
            .header("signature-input", signed.signature_input)
            .header("signature", signed.signature)
            .body(Body::empty())
            .unwrap();
        let pins_resp = router.clone().oneshot(pins).await.unwrap();
        assert_eq!(
            pins_resp.status(),
            StatusCode::OK,
            "a valid signature on /api/v1/ipfs/pins must be honored through build_router"
        );

        let anchors_path = "/api/v1/arweave/anchors";
        let signed = sign_request(&kp, "GET", anchors_path, b"");
        let anchors = Request::builder()
            .method("GET")
            .uri(anchors_path)
            .header("content-digest", signed.content_digest)
            .header("signature-input", signed.signature_input)
            .header("signature", signed.signature)
            .body(Body::empty())
            .unwrap();
        let anchors_resp = router.oneshot(anchors).await.unwrap();
        assert_eq!(
            anchors_resp.status(),
            StatusCode::OK,
            "a valid signature on /api/v1/arweave/anchors must be honored through build_router"
        );
    }

    /// Companion to the two regressions above: a request that *carries* signature
    /// headers but whose signature does not verify (here, garbled) must be denied
    /// with 401, not silently treated as anonymous and re-checked by the handler.
    /// This pins the failure mode of the `optional_signature` layer: when the
    /// caller claims to be signed, the layer must commit to verifying — there is
    /// no fall-through path that lets a bad signature bypass auth.
    #[sqlx::test]
    async fn malformed_signature_on_pins_is_401_through_build_router(pool: PgPool) {
        use twigpine_core::http_sig::sign_request;
        use twigpine_core::identity::Keypair;

        let state = test_state(pool).await;
        let router = build_router(state);

        let kp = Keypair::generate();
        let path = "/api/v1/ipfs/pins";
        let mut signed = sign_request(&kp, "GET", path, b"");
        // Flip a character well inside the signature value (base64) so the header
        // still parses but does not verify against the key.
        let mut tampered = signed.signature.clone();
        let mid = tampered.len() / 2;
        let flipped = if tampered.as_bytes()[mid] == b'A' {
            'B'
        } else {
            'A'
        };
        tampered.replace_range(mid..mid + 1, &flipped.to_string());
        signed.signature = tampered;

        let req = Request::builder()
            .method("GET")
            .uri(path)
            .header("content-digest", signed.content_digest)
            .header("signature-input", signed.signature_input)
            .header("signature", signed.signature)
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "a malformed signature must be rejected by the auth layer, not silently accepted"
        );
    }

    /// The same malformed-signature rejection must hold on the anchors route,
    /// which carries its own `optional_signature` layer beside pins: a later
    /// edit that dropped the layer here (but not on pins) would otherwise stay
    /// green.
    #[sqlx::test]
    async fn malformed_signature_on_anchors_is_401_through_build_router(pool: PgPool) {
        use twigpine_core::http_sig::sign_request;
        use twigpine_core::identity::Keypair;

        let state = test_state(pool).await;
        let router = build_router(state);

        let kp = Keypair::generate();
        let path = "/api/v1/arweave/anchors";
        let mut signed = sign_request(&kp, "GET", path, b"");
        let mut tampered = signed.signature.clone();
        let mid = tampered.len() / 2;
        let flipped = if tampered.as_bytes()[mid] == b'A' {
            'B'
        } else {
            'A'
        };
        tampered.replace_range(mid..mid + 1, &flipped.to_string());
        signed.signature = tampered;

        let req = Request::builder()
            .method("GET")
            .uri(path)
            .header("content-digest", signed.content_digest)
            .header("signature-input", signed.signature_input)
            .header("signature", signed.signature)
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "a malformed signature must be rejected by the auth layer, not silently accepted"
        );
    }

    // ── Scoped anchor contract (P1 follow-up: ?repo= must authorize_repo_read) ──
    //
    // The follow-up review (after the auth-layer wiring landed) found that a
    // signed but unauthorized caller could still obtain scoped anchor metadata
    // because the `?repo=` branch handed the user-supplied string straight to
    // the SQL filter. These tests exercise the full production contract end to
    // end: real RFC-9421 signature → `optional_signature` layer →
    // `authorize_repo_read` → SQL. They fail closed if the authz call is moved
    // after the query or removed entirely.

    /// Inline repo seed for the scoped-anchor tests. Mirrors the shape in
    /// `test_support::tests::seed_repo` without taking a cross-module private
    /// helper as a dependency.
    fn seed_repo_inline(owner_did: &str, name: &str) -> RepoRecord {
        let now = chrono::Utc::now();
        RepoRecord {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.to_string(),
            owner_did: owner_did.to_string(),
            description: None,
            is_public: true,
            default_branch: "main".to_string(),
            created_at: now,
            updated_at: now,
            disk_path: format!("/tmp/{name}"),
            forked_from: None,
            machine_id: None,
        }
    }

    async fn signed_stale_metadata_listing(
        router: &Router,
        key: &twigpine_core::identity::Keypair,
        path: &str,
    ) -> serde_json::Value {
        let signature = twigpine_core::http_sig::sign_request(key, "GET", path, b"");
        let request = Request::builder()
            .uri(path)
            .header("content-digest", signature.content_digest)
            .header("signature-input", signature.signature_input)
            .header("signature", signature.signature)
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[sqlx::test]
    async fn stale_metadata_pins_require_a_readable_recorded_source(pool: PgPool) {
        use crate::db::VisibilityMode;
        use twigpine_core::identity::Keypair;

        let owner = Keypair::generate();
        let owner_did = owner.did().to_string();
        let reader = Keypair::generate();
        let outsider = Keypair::generate();
        let state = test_state(pool).await;
        let db = state.db.clone();
        let repo = seed_repo_inline(&owner_did, "old-pins");
        let public = seed_repo_inline(&owner_did, "public-pins");
        db.create_repo(&repo).await.unwrap();
        db.create_repo(&public).await.unwrap();

        for oid in ["local", "shared"] {
            db.record_pinned_cid_with_source(
                oid,
                twigpine_core::cid::Cid::from_git_object_bytes(oid.as_bytes()).as_str(),
                &repo.id,
            )
            .await
            .unwrap();
        }
        db.record_pin_source("shared", &public.id).await.unwrap();
        db.record_pinata_cid("pinata", "provider", "provider", Some(&repo.id), i64::MAX)
            .await
            .unwrap();
        db.record_pinned_cid("legacy", "legacy-provider", Some(&repo.id))
            .await
            .unwrap();
        db.record_pinned_cid("secondary-only", "secondary-provider", None)
            .await
            .unwrap();
        db.record_pin_source("secondary-only", &public.id)
            .await
            .unwrap();

        let router = build_router(state);
        let path = "/api/v1/ipfs/pins";
        assert_eq!(
            signed_stale_metadata_listing(&router, &outsider, path).await["count"],
            5
        );

        db.set_visibility_rule(
            &repo.id,
            "/",
            VisibilityMode::A,
            &[reader.did().to_string()],
            &owner_did,
        )
        .await
        .unwrap();
        db.record_pinned_cid("source-less", "source-less-provider", None)
            .await
            .unwrap();
        db.record_pinned_cid("missing-source", "missing-provider", Some("deleted-repo"))
            .await
            .unwrap();
        let response = signed_stale_metadata_listing(&router, &outsider, path).await;
        let mut visible: Vec<_> = response["pins"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pin| pin["sha256_hex"].as_str().unwrap())
            .collect();
        visible.sort_unstable();
        assert_eq!(visible, ["secondary-only", "shared"]);
        assert_eq!(response["count"], 2);
        for allowed in [&owner, &reader] {
            assert_eq!(
                signed_stale_metadata_listing(&router, allowed, path).await["count"],
                5
            );
        }
        db.set_repo_quarantine(&repo.id, true).await.unwrap();
        assert_eq!(
            signed_stale_metadata_listing(&router, &owner, path).await["count"],
            2
        );
    }

    #[sqlx::test]
    async fn stale_metadata_pins_use_canonical_repo_policy_for_mirror_sources(pool: PgPool) {
        use twigpine_core::identity::Keypair;

        let owner = Keypair::generate();
        let owner_did = owner.did().to_string();
        let owner_key = crate::db::normalize_owner_key(&owner_did);
        let outsider = Keypair::generate();
        let state = test_state(pool).await;
        let db = state.db.clone();
        let mut canonical = seed_repo_inline(&owner_did, "mirror-pins");
        let mirror_id = format!("{owner_key}/{}", canonical.name);
        db.upsert_mirror_repo(owner_key, &canonical.name, "/srv/mirror", None, false)
            .await
            .unwrap();
        db.record_pinned_cid("first-pinner", "legacy-first", Some(&mirror_id))
            .await
            .unwrap();
        db.record_pinned_cid("later-source", "legacy-later", None)
            .await
            .unwrap();
        db.record_pin_source("later-source", &mirror_id)
            .await
            .unwrap();

        let router = build_router(state);
        let path = "/api/v1/ipfs/pins";
        assert_eq!(
            signed_stale_metadata_listing(&router, &outsider, path).await["count"],
            2
        );

        canonical.is_public = false;
        db.create_repo(&canonical).await.unwrap();
        let response = signed_stale_metadata_listing(&router, &outsider, path).await;
        assert_eq!(response, serde_json::json!({ "pins": [], "count": 0 }));
        assert_eq!(
            signed_stale_metadata_listing(&router, &owner, path).await["count"],
            2
        );

        db.set_repo_quarantine(&canonical.id, true).await.unwrap();
        let response = signed_stale_metadata_listing(&router, &owner, path).await;
        assert_eq!(response, serde_json::json!({ "pins": [], "count": 0 }));
    }

    #[sqlx::test]
    async fn stale_metadata_anchors_filter_before_limit(pool: PgPool) {
        use crate::db::{RecordAnchorInput, VisibilityMode};
        use twigpine_core::identity::Keypair;

        let owner = Keypair::generate();
        let owner_did = owner.did().to_string();
        let owner_key = crate::db::normalize_owner_key(&owner_did);
        let outsider = Keypair::generate();
        let reader = Keypair::generate();
        let state = test_state(pool).await;
        let db = state.db.clone();
        let public = seed_repo_inline(&owner_did, "public-anchors");
        let repo = seed_repo_inline(&owner_did, "old-anchors");
        db.create_repo(&public).await.unwrap();
        db.create_repo(&repo).await.unwrap();
        let public_slug = format!("{owner_key}/{}", public.name);
        let repo_slug = format!("{owner_key}/{}", repo.name);
        let orphan_slug = format!("{owner_key}/missing");
        let other_key = Keypair::generate().did().to_string();
        let seed = |slug, did, tx| RecordAnchorInput {
            repo: slug,
            owner_did: did,
            ref_name: "refs/heads/main",
            old_sha: "old",
            new_sha: "new",
            cid: Some("anchor-cid"),
            irys_tx_id: tx,
            arweave_url: "https://arweave.net/test",
            node_did: "did:key:zNODE",
        };
        db.record_arweave_anchor(&seed(&public_slug, &owner_did, "public"))
            .await
            .unwrap();
        db.record_arweave_anchor(&seed(&repo_slug, &owner_did, "stale"))
            .await
            .unwrap();
        let router = build_router(state);
        let path = "/api/v1/arweave/anchors?limit=1";
        let response = signed_stale_metadata_listing(&router, &outsider, path).await;
        assert_eq!(response["anchors"][0]["irys_tx_id"], "stale");

        db.set_visibility_rule(
            &repo.id,
            "/",
            VisibilityMode::B,
            &[reader.did().to_string()],
            &owner_did,
        )
        .await
        .unwrap();
        let response = signed_stale_metadata_listing(&router, &outsider, path).await;
        assert_eq!(response["anchors"][0]["irys_tx_id"], "public");

        db.record_arweave_anchor(&seed(&orphan_slug, &owner_did, "orphan"))
            .await
            .unwrap();
        db.record_arweave_anchor(&seed(&public_slug, &other_key, "owner-mismatch"))
            .await
            .unwrap();
        let response = signed_stale_metadata_listing(&router, &outsider, path).await;
        assert_eq!(response["anchors"][0]["irys_tx_id"], "public");
        assert_eq!(response["count"], 1);
        for allowed in [&owner, &reader] {
            let response = signed_stale_metadata_listing(&router, allowed, path).await;
            assert_eq!(response["anchors"][0]["irys_tx_id"], "stale");
        }
        db.set_repo_quarantine(&repo.id, true).await.unwrap();
        let response = signed_stale_metadata_listing(&router, &owner, path).await;
        assert_eq!(response["anchors"][0]["irys_tx_id"], "public");
    }

    /// Unsigned scoped anchor request → 401, identical to the global anchor
    /// 401 test. Proves the auth layer fires before any scope decision (no
    /// existence oracle via the `?repo=` path either).
    #[sqlx::test]
    async fn unsigned_scoped_anchors_is_401_through_build_router(pool: PgPool) {
        let state = test_state(pool).await;

        // Seed an anchor under a repo the request claims to scope to, so the
        // denial oracle proves the 401 body omits it rather than merely
        // returning the right status over an empty table.
        let owner_did = "did:key:zSCOPEDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let repo = seed_repo_inline(owner_did, "priv");
        state.db.create_repo(&repo).await.expect("seed repo");
        state
            .db
            .record_arweave_anchor(&crate::db::RecordAnchorInput {
                repo: "zSCOPEDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/priv",
                owner_did,
                ref_name: "refs/heads/secret",
                old_sha: "0".repeat(64).as_str(),
                new_sha: "1".repeat(64).as_str(),
                cid: Some("bafytest"),
                irys_tx_id: "irys-scoped-secret-DO-NOT-LEAK",
                arweave_url: "https://arweave.net/scoped-secret",
                node_did: "did:key:zNODE",
            })
            .await
            .expect("seed anchor");

        let router = build_router(state);

        let resp = router
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/arweave/anchors?repo=did:key:zSCOPED%2Fpriv")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "unsigned scoped anchor request must be 401, before any scope lookup"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&bytes);
        assert!(
            !body.contains("irys-scoped-secret-DO-NOT-LEAK"),
            "the 401 body must not leak the anchor's irys tx id; body was: {body}"
        );
    }

    /// Signed owner on a private repo → 200, anchor metadata returned. Mirrors
    /// the existing `list_webhooks_accepts_a_real_gl_signature_e2e` shape: real
    /// signature, real middleware, real `authorize_repo_read`.
    #[sqlx::test]
    async fn signed_scoped_anchors_owner_succeeds_through_build_router(pool: PgPool) {
        use twigpine_core::http_sig::sign_request;
        use twigpine_core::identity::Keypair;

        let kp = Keypair::generate();
        let owner_did = kp.did().to_string();
        let state = test_state(pool).await;

        let mut repo = seed_repo_inline(&owner_did, "scoped-priv");
        repo.is_public = false;
        state.db.create_repo(&repo).await.expect("seed repo");
        let short = owner_did.split(':').next_back().unwrap().to_string();
        state
            .db
            .record_arweave_anchor(&crate::db::RecordAnchorInput {
                repo: &format!("{short}/scoped-priv"),
                owner_did: &owner_did,
                ref_name: "refs/heads/main",
                old_sha: "0".repeat(64).as_str(),
                new_sha: "1".repeat(64).as_str(),
                cid: Some("bafytest"),
                irys_tx_id: "irys-owner-tx",
                arweave_url: "https://arweave.net/owner-tx",
                node_did: "did:key:zNODE",
            })
            .await
            .expect("seed anchor");

        let path = format!("/api/v1/arweave/anchors?repo={short}/scoped-priv");
        let signed = sign_request(&kp, "GET", &path, b"");
        let req = Request::builder()
            .method("GET")
            .uri(&path)
            .header("content-digest", signed.content_digest)
            .header("signature-input", signed.signature_input)
            .header("signature", signed.signature)
            .body(Body::empty())
            .unwrap();

        let router = build_router(state);
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "the owner of a private repo must see their scoped anchors"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&bytes);
        assert!(
            body.contains("irys-owner-tx"),
            "owner must see the anchor's irys tx id; body was: {body}"
        );
        // Owner must see the ref name + new SHA so this is not just a count oracle.
        assert!(
            body.contains("refs/heads/main"),
            "owner must see the ref name; body was: {body}"
        );

        // Sanity: a second test would need a different repo name to avoid
        // colliding on `did:key:zSCOPED/scoped-priv` in the anchors table.
        // Distinct repo names per test keep the rows queryable in isolation.
        let _ = repo;
    }

    /// #121 R3: the SQL filter must use the canonical stored slug, not the
    /// user-supplied `?repo=` string. Anchor rows are stored as
    /// `{normalize_owner_key(owner_did)}/{name}` (the short form). Authz
    /// passes for the full-DID form, but a literal `WHERE repo=$1` against
    /// the full DID would match zero rows and return a false empty page,
    /// breaking callers that legitimately use the full `did:key:…/name`
    /// form in `?repo=`. RED before the fix: handler built the filter from
    /// the raw `?repo=` string, so this query returned `anchors: []`.
    #[sqlx::test]
    async fn signed_scoped_anchors_full_did_form_matches_stored_slug_through_build_router(
        pool: PgPool,
    ) {
        use twigpine_core::http_sig::sign_request;
        use twigpine_core::identity::Keypair;

        let kp = Keypair::generate();
        let owner_did = kp.did().to_string();
        let state = test_state(pool).await;

        let mut repo = seed_repo_inline(&owner_did, "scoped-did-form");
        repo.is_public = false;
        state.db.create_repo(&repo).await.expect("seed repo");
        // Use the same slug-construction the writer uses
        // (`db::normalize_owner_key`) so the test reader and the production
        // writer can't drift if a future change moves the slug off the
        // short-form. P3 (reviewer-3): the previous `split(':').next_back()`
        // hand-rolled a third convention that agreed with the writer for
        // `did:key` owners and diverged for every other method.
        let short = crate::db::normalize_owner_key(&owner_did).to_string();
        state
            .db
            .record_arweave_anchor(&crate::db::RecordAnchorInput {
                repo: &format!("{short}/scoped-did-form"),
                owner_did: &owner_did,
                ref_name: "refs/heads/main",
                old_sha: "0".repeat(64).as_str(),
                new_sha: "1".repeat(64).as_str(),
                cid: Some("bafytest"),
                irys_tx_id: "irys-did-form-tx",
                arweave_url: "https://arweave.net/did-form-tx",
                node_did: "did:key:zNODE",
            })
            .await
            .expect("seed anchor");

        // P2 (reviewer-3): the previous suite only proved the authorized
        // row is present. A correct filter must ALSO prove that anchors
        // for OTHER repos do not leak into the response — the failure
        // mode of the original bug was a cross-repo leak, not a
        // fail-safe empty page. Seed a second repo (also under the
        // same owner, so the authz test stays scoped) with its own
        // irys_tx_id and assert it is absent from the body.
        let other_owner = {
            let kp2 = Keypair::generate();
            kp2.did().to_string()
        };
        let mut other_repo = seed_repo_inline(&other_owner, "other-repo");
        other_repo.is_public = true;
        state
            .db
            .create_repo(&other_repo)
            .await
            .expect("seed other repo");
        state
            .db
            .record_arweave_anchor(&crate::db::RecordAnchorInput {
                repo: &format!(
                    "{}/other-repo",
                    crate::db::normalize_owner_key(&other_owner)
                ),
                owner_did: &other_owner,
                ref_name: "refs/heads/main",
                old_sha: "0".repeat(64).as_str(),
                new_sha: "2".repeat(64).as_str(),
                cid: Some("bafyother"),
                irys_tx_id: "irys-other-repo-tx",
                arweave_url: "https://arweave.net/other-tx",
                node_did: "did:key:zNODE",
            })
            .await
            .expect("seed other anchor");

        // The caller passes the FULL DID form in ?repo=. validate_repo_slug
        // accepts it, authorize_repo_read resolves it, and the handler MUST
        // then translate to the canonical stored slug (short form) before
        // running the SQL — otherwise this returns 200 with anchors: [].
        let path = format!("/api/v1/arweave/anchors?repo={owner_did}/scoped-did-form");
        let signed = sign_request(&kp, "GET", &path, b"");
        let req = Request::builder()
            .method("GET")
            .uri(&path)
            .header("content-digest", signed.content_digest)
            .header("signature-input", signed.signature_input)
            .header("signature", signed.signature)
            .body(Body::empty())
            .unwrap();

        let router = build_router(state);
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "authz passed via the full DID form, so the response must be 200"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&bytes);
        assert!(
            body.contains("irys-did-form-tx"),
            "the SQL filter must use the stored short slug, not the full DID — \
             a false-empty page would break callers that pass ?repo=did:key:…/name. \
             body was: {body}"
        );
        assert!(
            !body.contains("irys-other-repo-tx"),
            "the scoped anchor filter must exclude other repos' anchors — \
             a cross-repo leak would expose metadata of repos the caller \
             did not authorize. body was: {body}"
        );

        let _ = repo;
    }

    /// Signed non-reader on a private repo → 404, anchor metadata MUST NOT
    /// leak. This is the test that catches the "auth-but-no-authz" bug if
    /// the gate is moved after the SQL query or removed entirely. The 404
    /// is the standard `repo_not_found` shape — indistinguishable from the
    /// missing-repo case below.
    #[sqlx::test]
    async fn signed_scoped_anchors_non_reader_is_404_no_leak_through_build_router(pool: PgPool) {
        use twigpine_core::http_sig::sign_request;
        use twigpine_core::identity::Keypair;

        let owner_kp = Keypair::generate();
        let stranger_kp = Keypair::generate();
        let owner_did = owner_kp.did().to_string();
        let stranger_did = stranger_kp.did().to_string();
        let state = test_state(pool).await;

        let mut repo = seed_repo_inline(&owner_did, "scoped-priv-nr");
        repo.is_public = false;
        state.db.create_repo(&repo).await.expect("seed repo");
        let short_owner = owner_did.split(':').next_back().unwrap().to_string();
        state
            .db
            .record_arweave_anchor(&crate::db::RecordAnchorInput {
                repo: &format!("{short_owner}/scoped-priv-nr"),
                owner_did: &owner_did,
                ref_name: "refs/heads/secret",
                old_sha: "2".repeat(64).as_str(),
                new_sha: "3".repeat(64).as_str(),
                cid: Some("bafytest"),
                irys_tx_id: "irys-secret-tx-DO-NOT-LEAK",
                arweave_url: "https://arweave.net/secret-tx",
                node_did: "did:key:zNODE",
            })
            .await
            .expect("seed anchor");

        let _ = stranger_did; // signature carries the DID; this is just documentation
        let path = format!("/api/v1/arweave/anchors?repo={short_owner}/scoped-priv-nr");
        let signed = sign_request(&stranger_kp, "GET", &path, b"");
        let req = Request::builder()
            .method("GET")
            .uri(&path)
            .header("content-digest", signed.content_digest)
            .header("signature-input", signed.signature_input)
            .header("signature", signed.signature)
            .body(Body::empty())
            .unwrap();

        let router = build_router(state);
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "a signed non-reader must be 404 on a private repo's anchors"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&bytes);
        assert!(
            !body.contains("irys-secret-tx-DO-NOT-LEAK"),
            "the 404 body must not leak the anchor's irys tx id; body was: {body}"
        );
        assert!(
            !body.contains("refs/heads/secret"),
            "the 404 body must not leak the ref name; body was: {body}"
        );
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(
            v["error"], "repo_not_found",
            "non-reader denial must carry the same error code as a missing repo"
        );
    }

    /// Signed caller on a missing repo → 404, same shape as the non-reader
    /// case. This is the indistinguishability half: a probe cannot tell
    /// "private" from "absent" from the response.
    #[sqlx::test]
    async fn signed_scoped_anchors_missing_repo_is_404_through_build_router(pool: PgPool) {
        use twigpine_core::http_sig::sign_request;
        use twigpine_core::identity::Keypair;

        let kp = Keypair::generate();
        let state = test_state(pool).await;

        let short = kp
            .did()
            .to_string()
            .split(':')
            .next_back()
            .unwrap()
            .to_string();
        let path = format!("/api/v1/arweave/anchors?repo={short}/does-not-exist");
        let signed = sign_request(&kp, "GET", &path, b"");
        let req = Request::builder()
            .method("GET")
            .uri(&path)
            .header("content-digest", signed.content_digest)
            .header("signature-input", signed.signature_input)
            .header("signature", signed.signature)
            .body(Body::empty())
            .unwrap();

        let router = build_router(state);
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "a missing repo must 404 indistinguishably from a non-readable private repo"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(
            v["error"], "repo_not_found",
            "the 404 body must carry the standard repo_not_found error code"
        );
    }

    /// `?limit=-1` must not crash as `LIMIT -1` (Postgres 500). It clamps to
    /// zero and returns 200 with an empty list — the same shape as a valid
    /// listing that happens to have no rows in the configured range.
    #[sqlx::test]
    async fn signed_anchors_negative_limit_clamps_to_zero_through_build_router(pool: PgPool) {
        use twigpine_core::http_sig::sign_request;
        use twigpine_core::identity::Keypair;

        let kp = Keypair::generate();
        let state = test_state(pool).await;

        let path = "/api/v1/arweave/anchors?limit=-1";
        let signed = sign_request(&kp, "GET", path, b"");
        let req = Request::builder()
            .method("GET")
            .uri(path)
            .header("content-digest", signed.content_digest)
            .header("signature-input", signed.signature_input)
            .header("signature", signed.signature)
            .body(Body::empty())
            .unwrap();

        let router = build_router(state);
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "?limit=-1 must clamp, not 500"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(v["count"], 0, "clamped limit yields an empty list");
        assert_eq!(v["anchors"].as_array().map(|a| a.len()), Some(0));
    }

    #[tokio::test]
    async fn health_stays_200_and_ready_returns_503_when_db_unreachable() {
        let router = build_router(crate::test_support::test_state_lazy());

        let health_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(health_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(v, serde_json::json!({ "status": "ok" }));

        let ready_resp = router
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ready_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(ready_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(
            v,
            serde_json::json!({
                "status": "degraded",
                "error": crate::error::DB_UNAVAILABLE_CODE,
                "message": crate::error::DB_UNAVAILABLE_MESSAGE,
            })
        );
    }

    #[sqlx::test]
    async fn ready_returns_200_when_db_live_and_503_after_pool_closes(pool: PgPool) {
        let state = test_state(pool.clone()).await;
        let router = build_router(state);

        let ready_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ready_resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(ready_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(v, serde_json::json!({ "status": "ready" }));

        pool.close().await;

        let health_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);

        let degraded_ready = router
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(degraded_ready.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(degraded_ready.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(v["status"], "degraded");
        assert_eq!(v["error"], crate::error::DB_UNAVAILABLE_CODE);
    }
}
