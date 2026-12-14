//! DID resolution — look up a node by its Twigpine DID.
//!
//! Checks the local peers table (HTTP-layer peer discovery) first.
#![cfg_attr(
    feature = "p2p",
    doc = "Falls back to the Kademlia DHT when the libp2p swarm is running."
)]
//!
//! Routes:
//!   GET /api/v1/resolve/{did}

use axum::extract::{Path, State};
use axum::Json;

#[cfg(feature = "p2p")]
use crate::api::peers::is_public_http_url;
#[cfg(feature = "p2p")]
use crate::error::AppError;
use crate::error::Result;
#[cfg(feature = "p2p")]
use crate::p2p::did_lookups::DidLookup;

use crate::state::AppState;

pub(crate) const RESOLVE_RATE_LIMIT_PER_HOUR: usize = 600;

/// GET /api/v1/resolve/{did}
///
/// Resolves a Twigpine DID to peer contact information.
pub async fn resolve_did(
    State(state): State<AppState>,
    Path(did): Path<String>,
) -> Result<Json<serde_json::Value>> {
    // 1. Check local peers table
    if let Ok(Some(peer)) = state.db.get_peer_by_did(&did).await {
        return Ok(Json(serde_json::json!({
            "did": did,
            "http_url": peer.http_url,
            "source": "local_peers",
            "last_seen": peer.last_seen,
            "reachable": peer.last_ping_ok,
        })));
    }

    // 2. Fall back to Kademlia DHT lookup
    #[cfg(feature = "p2p")]
    if let Some(p2p) = &state.p2p {
        match p2p.get_did(did.clone()).await {
            DidLookup::Found(record) if is_public_http_url(&record.http_url) => {
                return Ok(Json(serde_json::json!({
                    "did": record.did,
                    "http_url": record.http_url,
                    "peer_id": record.peer_id,
                    "p2p_port": record.p2p_port,
                    "source": "kademlia_dht",
                    "timestamp": record.timestamp,
                })));
            }
            DidLookup::AtCapacity => {
                return Err(AppError::Overloaded("did resolution is busy".into()));
            }
            DidLookup::Found(_) | DidLookup::NotFound => {}
        }
    }

    #[cfg(feature = "p2p")]
    let error = "DID not found in local peers or Kademlia DHT";
    #[cfg(not(feature = "p2p"))]
    let error = "DID not found in local peers";
    Ok(Json(serde_json::json!({
        "did": did,
        "http_url": null,
        "source": null,
        "error": error,
    })))
}
