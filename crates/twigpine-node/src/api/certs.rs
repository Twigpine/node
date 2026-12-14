//! API handlers for ref certificates.

use std::collections::HashMap;

use axum::extract::{Extension, Path, Query, State};
use axum::Json;

use crate::auth::AuthenticatedDid;
use crate::db::RefCertificate;
use crate::error::{AppError, Result};
use crate::state::AppState;

/// GET /api/v1/repos/{owner}/{repo}/certs?limit=50&before=<certificate-id>
pub async fn list_certs(
    State(state): State<AppState>,
    Path((owner, name)): Path<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
    auth: Option<Extension<AuthenticatedDid>>,
) -> Result<Json<serde_json::Value>> {
    let limit = params
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .map(|v| v.max(1))
        .unwrap_or(50)
        .min(200);

    let caller = auth.as_ref().map(|e| e.0 .0.as_str());
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &name, caller, "/").await?;

    // When a prefix is given (short-ID resolution from the CLI) use a
    // generous limit and delegate to the prefix-matched query so the
    // caller can resolve IDs regardless of how many certs exist.
    let prefix = params.get("prefix").filter(|p| !p.is_empty());
    let before = params.get("before");
    let (certs, next_before) = if let Some(prefix) = prefix {
        if before.is_some() {
            return Err(AppError::BadRequest(
                "before cannot be combined with prefix".into(),
            ));
        }
        let certs = state
            .db
            .list_ref_certificates_by_prefix(&record.id, prefix, 200)
            .await?;
        (certs, None)
    } else {
        let cursor = match before {
            Some(id) => Some(
                state
                    .db
                    .get_ref_certificate(id)
                    .await?
                    .filter(|cert| cert.repo_id == record.id)
                    .ok_or_else(|| AppError::BadRequest("invalid before certificate".into()))?,
            ),
            None => None,
        };
        let mut certs = state
            .db
            .list_ref_certificate_history(&record.id, cursor.as_ref(), limit + 1)
            .await?;
        let next_before = if certs.len() > limit as usize {
            certs.pop();
            certs.last().map(|cert| cert.id.clone())
        } else {
            None
        };
        (certs, next_before)
    };
    let certs_json: Vec<serde_json::Value> = certs.iter().map(certificate_json).collect();

    let count = certs_json.len();
    Ok(Json(serde_json::json!({
        "certificates": certs_json,
        "count": count,
        "next_before": next_before,
    })))
}

/// GET /api/v1/repos/{owner}/{repo}/certs/{id}
pub async fn get_cert(
    State(state): State<AppState>,
    Path((owner, name, id)): Path<(String, String, String)>,
    auth: Option<Extension<AuthenticatedDid>>,
) -> Result<Json<serde_json::Value>> {
    let caller = auth.as_ref().map(|e| e.0 .0.as_str());
    let (record, _rules) =
        crate::api::authorize_repo_read(&state, &owner, &name, caller, "/").await?;

    let cert = state
        .db
        .get_ref_certificate(&id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("certificate {id}")))?;

    if cert.repo_id != record.id {
        return Err(AppError::NotFound(format!("certificate {id}")));
    }

    Ok(Json(certificate_json(&cert)))
}

fn certificate_json(cert: &RefCertificate) -> serde_json::Value {
    let attribution = if cert.pusher_evidence.is_some() {
        "pusher_evidence"
    } else {
        "node_only"
    };
    serde_json::json!({
        "id":         cert.id,
        "repo_id":    cert.repo_id,
        "ref_name":   cert.ref_name,
        "old_sha":    cert.old_sha,
        "new_sha":    cert.new_sha,
        "pusher_did": cert.pusher_did,
        "node_did":   cert.node_did,
        "signature":  cert.signature,
        "issued_at":  cert.issued_at,
        "version":    cert.version,
        "pusher_attribution": attribution,
        "pusher_evidence": cert.pusher_evidence,
    })
}
