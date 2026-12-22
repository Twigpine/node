use super::*;
use crate::identity::tests::*;

#[tokio::test]
async fn keygraft_requests_reject_invalid_bases_before_sending() {
    for base in ["http://", "file:///tmp", "https://localhost/#fragment"] {
        let err = publish_keygraft_log(base, "did:key:zTest", &["{}".to_owned()])
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("invalid keygraft node base URL"),
            "{err:#}"
        );
        let err = fetch_keygraft_log(base, "did:key:zTest").await.unwrap_err();
        assert!(
            err.to_string().contains("invalid keygraft node base URL"),
            "{err:#}"
        );
    }
}

#[tokio::test]
async fn keygraft_fetch_rejects_a_complete_json_prefix_of_a_short_body() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let response = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0; 1024];
        assert!(socket.read(&mut request).await.unwrap() > 0);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n[\"{}\"]")
            .await
            .unwrap();
        socket.shutdown().await.unwrap();
    });
    let err = fetch_keygraft_log(&format!("http://{addr}"), "did:key:zTest")
        .await
        .unwrap_err();
    response.await.unwrap();
    assert!(
        err.to_string()
            .contains("could not read complete keygraft log"),
        "{err:#}"
    );
}

#[tokio::test]
async fn keygraft_publish_accepts_a_large_witnessing_node_ack() {
    // A witnessing node answers with two ML-DSA-65 receipt envelopes in
    // the acknowledgment: the body is ~17 KiB, far over the old 8 KiB cap.
    let mut server = mockito::Server::new_async().await;
    let did = "did:key:zTestWitness";
    let large_receipt = format!(r#"{{"body":"{}"}}"#, "r".repeat(8 * 1024));
    let ack = format!(
        r#"{{"did":"{did}","receipts":[{},{}],"current_keys":["z{}"]}}"#,
        large_receipt,
        large_receipt,
        "k".repeat(2600)
    );
    assert!(
        ack.len() > 16 * 1024,
        "fixture must exercise the witnessing-node size class"
    );
    let post = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(ack)
        .expect(1)
        .create_async()
        .await;
    publish_keygraft_log(&server.url(), did, &["{}".to_owned()])
        .await
        .expect("a large witnessing-node acknowledgment still parses");
    post.assert_async().await;
}

#[tokio::test]
async fn keygraft_publish_rejects_an_oversized_ack_explicitly() {
    let mut server = mockito::Server::new_async().await;
    let did = "did:key:zTestWitness";
    let ack = format!(r#"{{"did":"{did}","pad":"{}"}}"#, "p".repeat(80 * 1024));
    let post = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(ack)
        .expect(1)
        .create_async()
        .await;
    let err = publish_keygraft_log(&server.url(), did, &["{}".to_owned()])
        .await
        .expect_err("an acknowledgment past the 64 KiB cap is refused");
    assert!(
        format!("{err:#}").contains("exceeds"),
        "the failure names the size bound, not a JSON parse error: {err:#}"
    );
    post.assert_async().await;
}

#[tokio::test]
async fn keygraft_publish_refuses_plaintext_remote_before_sending() {
    let _env = crate::identity::test_env::set_insecure_http(None);
    let err = publish_keygraft_log(
        "http://keygraft-publish.invalid",
        "did:key:zTest",
        &["{}".to_owned()],
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("plaintext http"),
        "expected the transport refusal, got: {err:#}"
    );
}

#[tokio::test]
async fn keygraft_publish_attempts_plaintext_remote_only_with_opt_in() {
    let _env = crate::identity::test_env::set_insecure_http(Some("1"));
    // `.invalid` resolution fails quickly. Under a proxy the hop can fail
    // differently; either error proves the guard let the request leave.
    if let Err(err) = publish_keygraft_log(
        "http://keygraft-publish.invalid",
        "did:key:zTest",
        &["{}".to_owned()],
    )
    .await
    {
        assert!(
            !format!("{err:#}").contains("plaintext http"),
            "the opt-in should let the request attempt the hop, got: {err:#}"
        );
    }
}

#[tokio::test]
async fn witness_key_fetch_rejects_an_oversized_response() {
    let mut server = mockito::Server::new_async().await;
    server
        .mock("GET", "/api/v1/identity/keygraft/witness")
        .with_status(200)
        .with_body(format!(
            r#"{{"witness":"{}"}}"#,
            "z".repeat(MAX_WITNESS_KEY_RESPONSE_BYTES + 1)
        ))
        .create_async()
        .await;
    let err = fetch_keygraft_witness_key(&server.url()).await.unwrap_err();
    assert!(
        chain_text(&err).contains("exceeds") || chain_text(&err).contains("larger"),
        "oversized witness key responses must fail explicitly: {err}"
    );
}

#[tokio::test]
async fn receipts_fetch_treats_not_found_as_empty_and_caps_the_response() {
    let fixture = binding_log_fixture();
    let witness = witness_fixture();
    let ids = record_ids(&fixture);
    let receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);

    let mut server = mockito::Server::new_async().await;
    let mock = mock_receipts_fetch(&mut server, &fixture.did, std::slice::from_ref(&receipt)).await;
    let receipts = fetch_keygraft_receipts(&server.url(), &fixture.did, &[0])
        .await
        .unwrap();
    assert_eq!(receipts, vec![receipt]);
    mock.assert_async().await;

    let mut server = mockito::Server::new_async().await;
    server
        .mock(
            "GET",
            format!(
                "/api/v1/identity/{}/keygraft/receipts",
                crate::http::path_segment(&fixture.did).unwrap()
            )
            .as_str(),
        )
        .with_status(404)
        .match_query(mockito::Matcher::Any)
        .create_async()
        .await;
    let receipts = fetch_keygraft_receipts(&server.url(), &fixture.did, &[0])
        .await
        .unwrap();
    assert!(receipts.is_empty(), "404 means no receipts, not an error");

    let mut server = mockito::Server::new_async().await;
    server
        .mock(
            "GET",
            format!(
                "/api/v1/identity/{}/keygraft/receipts",
                crate::http::path_segment(&fixture.did).unwrap()
            )
            .as_str(),
        )
        .with_status(200)
        .with_body(format!(
            r#"["{}"]"#,
            "z".repeat(MAX_RECEIPTS_RESPONSE_BYTES + 1)
        ))
        .match_query(mockito::Matcher::Any)
        .create_async()
        .await;
    let err = fetch_keygraft_receipts(&server.url(), &fixture.did, &[0])
        .await
        .unwrap_err();
    assert!(
        chain_text(&err).contains("exceeds") || chain_text(&err).contains("larger"),
        "an oversized receipts response must fail explicitly: {err}"
    );
}

#[tokio::test]
async fn receipts_fetch_narrows_the_request_to_the_requested_seqs() {
    let fixture = binding_log_fixture();
    let mut server = mockito::Server::new_async().await;
    let mock = server
        .mock(
            "GET",
            format!(
                "/api/v1/identity/{}/keygraft/receipts",
                crate::http::path_segment(&fixture.did).unwrap()
            )
            .as_str(),
        )
        .match_query(mockito::Matcher::UrlEncoded(
            "seq".to_owned(),
            "0,7".to_owned(),
        ))
        .with_status(200)
        .with_body("[]")
        .create_async()
        .await;
    let receipts = fetch_keygraft_receipts(&server.url(), &fixture.did, &[0, 7])
        .await
        .unwrap();
    assert!(receipts.is_empty());
    mock.assert_async().await;
}

#[tokio::test]
async fn receipts_fetch_surfaces_a_fork_denial() {
    let fixture = binding_log_fixture();
    let mut server = mockito::Server::new_async().await;
    server
        .mock(
            "GET",
            format!(
                "/api/v1/identity/{}/keygraft/receipts",
                crate::http::path_segment(&fixture.did).unwrap()
            )
            .as_str(),
        )
        .with_status(409)
        .with_body(r#"{"error":"conflict","message":"KG_FORK: keygraft log is forked"}"#)
        .match_query(mockito::Matcher::Any)
        .create_async()
        .await;
    let err = fetch_keygraft_receipts(&server.url(), &fixture.did, &[0])
        .await
        .unwrap_err();
    assert!(
        chain_text(&err).contains("409") && chain_text(&err).contains("KG_FORK"),
        "a fork denial must surface to the user, not vanish: {err}"
    );
}

#[tokio::test]
async fn witness_key_fetch_rejects_plaintext_remote_before_requesting() {
    let _env = crate::identity::test_env::set_insecure_http(None);
    let err = fetch_keygraft_witness_key("http://example.com")
        .await
        .unwrap_err();
    assert!(
        chain_text(&err).contains("plaintext") || chain_text(&err).contains("http"),
        "plaintext remote transport must be refused: {err}"
    );
}
