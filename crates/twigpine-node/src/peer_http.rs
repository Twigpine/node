use anyhow::Result;
use reqwest::{RequestBuilder, Response};
use twigpine_core::http_sig::sign_request_for;
use twigpine_core::identity::Keypair;
use url::Position;

/// Send signed JSON over the caller's no-redirect peer client, with a
/// signature bound to the destination. The binding is never dropped: a peer
/// that cannot verify it gets a refusal, not an unbound resend, because the
/// peer's answer must not decide how this node signs.
pub(crate) async fn send_signed_json(
    builder: RequestBuilder,
    keypair: &Keypair,
    body: Vec<u8>,
) -> Result<Response> {
    let (client, request) = builder.build_split();
    let request = request?;
    let url = request.url();
    let path_and_query = &url[Position::BeforePath..Position::AfterQuery];
    let signed = sign_request_for(
        keypair,
        request.method().as_str(),
        path_and_query,
        &body,
        url.as_str(),
    )?;
    Ok(RequestBuilder::from_parts(client, request)
        .header("Content-Type", "application/json")
        .header("Content-Digest", signed.content_digest)
        .header("Signature-Input", signed.signature_input)
        .header("Signature", signed.signature)
        .body(body)
        .send()
        .await?)
}

#[cfg(test)]
mod tests {
    use super::*;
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
    async fn peer_cannot_decline_the_destination_binding() {
        for (status, body) in [
            (200, "accepted"),
            (
                400,
                r#"{"error":"signing_string_error","message":"HTTP signature error: missing component '@authority'"}"#,
            ),
            (500, r#"{"error":"signature_authority_unconfigured"}"#),
            (401, r#"{"error":"invalid_signature"}"#),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
            let app = Router::new().fallback(move |request: Request| {
                let sent = sent.clone();
                async move {
                    sent.send(request.headers().clone()).unwrap();
                    (StatusCode::from_u16(status).unwrap(), body)
                }
            });
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

            let signer = Keypair::generate();
            let response = send_signed_json(
                reqwest::Client::new().post(format!("http://{addr}{PATH}")),
                &signer,
                BODY.to_vec(),
            )
            .await
            .unwrap();

            assert_eq!(response.status().as_u16(), status);
            let first = received.try_recv().unwrap();
            verify_request(&first, Some(&addr.to_string()), &signer);
            assert!(received.try_recv().is_err(), "peer got an unbound resend");
            server.abort();
        }
    }
}
