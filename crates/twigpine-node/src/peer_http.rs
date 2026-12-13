use anyhow::{Context, Result};
use axum::body::Bytes;
use reqwest::{RequestBuilder, Response};
use twigpine_core::http_sig::{
    refuses_authority_binding, sign_request, sign_request_for, SignedHeaders,
};
use twigpine_core::identity::Keypair;
use url::Position;

const REFUSAL_BODY_LIMIT: usize = 8 * 1024;

/// Send signed JSON over the caller's no-redirect peer client. A peer without
/// authority support or configuration rejects the write before dispatch. Only
/// on those refusals, resend once with a fresh, unbound signature.
///
/// Each send gets the request builder's timeout or the client's default.
/// A refusal body may be consumed. Callers only read bodies on success.
pub(crate) async fn send_signed_json(
    builder: RequestBuilder,
    keypair: &Keypair,
    body: Vec<u8>,
) -> Result<Response> {
    let (client, request) = builder.build_split();
    let request = request?;
    let url = request.url();
    let path_and_query = &url[Position::BeforePath..Position::AfterQuery];
    let method = request.method().as_str();
    let bound = sign_request_for(keypair, method, path_and_query, &body, url.as_str())?;
    let body = Bytes::from(body);
    let send = |request, signed: SignedHeaders| {
        RequestBuilder::from_parts(client.clone(), request)
            .header("Content-Type", "application/json")
            .header("Content-Digest", signed.content_digest)
            .header("Signature-Input", signed.signature_input)
            .header("Signature", signed.signature)
            .body(body.clone())
            .send()
    };
    let mut response = send(
        request
            .try_clone()
            .context("clone peer request without its body")?,
        bound,
    )
    .await?;
    if !peer_needs_legacy_signature(&mut response).await {
        return Ok(response);
    }

    let unbound = sign_request(keypair, method, path_and_query, &body);
    Ok(send(request, unbound).await?)
}

async fn peer_needs_legacy_signature(response: &mut Response) -> bool {
    let status = response.status().as_u16();
    // A 401 is not evidence that a peer lacks binding support. In particular,
    // a configured peer that rejects the signed destination must stay a denial.
    if !matches!(status, 400 | 500) {
        return false;
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if chunk.len() <= REFUSAL_BODY_LIMIT - body.len() => {
                body.extend_from_slice(&chunk);
            }
            Ok(None) => return refuses_authority_binding(status, &body),
            Ok(Some(_)) | Err(_) => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::extract::Request;
    use axum::http::{HeaderMap, StatusCode};
    use axum::Router;
    use std::collections::HashMap;
    use tokio::net::TcpListener;
    use twigpine_core::http_sig::{build_signing_string, compute_content_digest, HttpSignature};
    use twigpine_core::identity::verify;

    const PATH: &str = "/peer/write?one=two";
    const BODY: &[u8] = br#"{"node":"sender"}"#;

    fn verify_request(
        headers: &HeaderMap,
        authority: Option<&str>,
        signer: &Keypair,
    ) -> HttpSignature {
        let input = headers["signature-input"].to_str().unwrap();
        let signature =
            HttpSignature::parse(input, headers["signature"].to_str().unwrap()).unwrap();
        let digest = compute_content_digest(BODY);
        assert_eq!(headers["content-digest"], digest);
        assert_eq!(signature.key_id.as_str(), signer.did().as_str());
        let mut values = HashMap::from([
            ("@method".to_owned(), "POST".to_owned()),
            ("@path".to_owned(), PATH.to_owned()),
            ("content-digest".to_owned(), digest),
        ]);
        if let Some(authority) = authority {
            values.insert("@authority".to_owned(), authority.to_owned());
        }
        let components: Vec<_> = signature.components.iter().map(String::as_str).collect();
        assert_eq!(components.contains(&"@authority"), authority.is_some());
        let params = input.strip_prefix("sig1=").unwrap();
        let message = build_signing_string(&components, params, &values).unwrap();
        let bytes = signature.signature_bytes.as_slice().try_into().unwrap();
        verify(&signer.verifying_key(), message.as_bytes(), bytes).unwrap();
        assert!(verify(
            &Keypair::generate().verifying_key(),
            message.as_bytes(),
            bytes
        )
        .is_err());
        if authority.is_some() {
            values.insert("@authority".to_owned(), "other.example".to_owned());
            let other = build_signing_string(&components, params, &values).unwrap();
            assert!(verify(&signer.verifying_key(), other.as_bytes(), bytes).is_err());
        }
        signature
    }

    #[tokio::test]
    async fn peer_authority_resends_only_on_binding_compatibility_refusals() {
        let cases = [
            (200, "accepted", false),
            (
                400,
                r#"{"error":"signing_string_error","message":"HTTP signature error: missing component '@authority'"}"#,
                true,
            ),
            (500, r#"{"error":"signature_authority_unconfigured"}"#, true),
            (401, r#"{"error":"invalid_signature"}"#, false),
            (400, r#"{"error":"signature_authority_required"}"#, false),
            (
                400,
                r#"{"error":"signing_string_error","message":"unrelated component"}"#,
                false,
            ),
            (500, r#"{"error":"internal_error"}"#, false),
            (409, r#"{"error":"signature_replayed"}"#, false),
        ];
        let signer = Keypair::generate();
        let client = reqwest::Client::new();
        for (status, response_body, resends) in cases {
            let status = StatusCode::from_u16(status).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
            let app = Router::new().fallback(move |request: Request| {
                let sent = sent.clone();
                async move {
                    let (parts, body) = request.into_parts();
                    assert_eq!(parts.uri.to_string(), PATH);
                    assert_eq!(to_bytes(body, BODY.len()).await.unwrap(), BODY);
                    let bound = parts.headers["signature-input"]
                        .to_str()
                        .unwrap()
                        .contains("\"@authority\"");
                    sent.send(parts.headers).unwrap();
                    if bound {
                        (status, response_body)
                    } else {
                        (StatusCode::CREATED, "legacy")
                    }
                }
            });
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

            let response = send_signed_json(
                client.post(format!("http://{addr}{PATH}")),
                &signer,
                BODY.to_vec(),
            )
            .await
            .unwrap();
            let bound = received.try_recv().unwrap();
            let bound = verify_request(&bound, Some(&addr.to_string()), &signer);
            if resends {
                assert_eq!(response.status(), StatusCode::CREATED);
                assert_eq!(response.text().await.unwrap(), "legacy");
                let unbound = verify_request(&received.try_recv().unwrap(), None, &signer);
                assert_ne!(bound.nonce.unwrap(), unbound.nonce.unwrap());
            } else {
                assert_eq!(response.status(), status);
                if status.is_success() {
                    assert_eq!(response.text().await.unwrap(), response_body);
                }
            }
            assert!(received.try_recv().is_err());
            server.abort();
        }
    }
}
