use super::*;
use crate::identity::tests::*;
use crate::identity::IdentityCmd;

#[test]
fn witness_key_canonicalization_dedupes_and_rejects_garbage() {
    let one = witness_fixture();
    let two = witness_fixture();
    let entries = vec![
        one.public.clone(),
        one.public.clone(),
        format!("  {}  ", two.public),
    ];
    let witnesses = canonicalize_trusted_witnesses(&entries).unwrap();
    assert_eq!(witnesses, vec![one.public.clone(), two.public.clone()]);

    for blank in [String::new(), "   ".to_owned()] {
        let err = canonicalize_trusted_witnesses(&[one.public.clone(), blank]).unwrap_err();
        assert!(
            chain_text(&err).contains("blank trusted witness"),
            "unexpected error: {err}"
        );
    }

    let err = canonicalize_trusted_witnesses(&["not-a-key".to_owned()]).unwrap_err();
    assert!(
        chain_text(&err).contains("does not parse"),
        "unexpected error: {err}"
    );
}

#[test]
fn verify_with_receipts_anchors_a_bound_log() {
    let fixture = binding_log_fixture();
    let witness = witness_fixture();
    let ids = record_ids(&fixture);
    let receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
    let config = witness_config(vec![witness.public.clone()], 1);
    let output = verify_chain_with_receipts(&fixture.envelopes, &[receipt], &config).unwrap();
    assert!(output.anchored());
    assert!(!output.revoked());
}

#[test]
fn verify_with_receipts_requires_both_binding_and_latest_on_rotated_logs() {
    let mut fixture = binding_log_fixture();
    rotate_log_fixture(&mut fixture);
    let witness = witness_fixture();
    let ids = record_ids(&fixture);
    let config = witness_config(vec![witness.public.clone()], 1);

    for (covered, missing_seq) in [(&ids[0], 1u64), (&ids[1], 0u64)] {
        let receipt = sign_test_receipt(
            &witness,
            &fixture.did,
            missing_seq ^ 1,
            covered,
            1_700_000_000,
        );
        let err = verify_chain_with_receipts(&fixture.envelopes, &[receipt], &config).unwrap_err();
        assert!(
            chain_text(&err).contains("KG_NOT_ANCHORED"),
            "receipt only on one record must not anchor: {err}"
        );
    }

    let binding_receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
    let latest_receipt = sign_test_receipt(&witness, &fixture.did, 1, &ids[1], 1_700_000_000);
    let output = verify_chain_with_receipts(
        &fixture.envelopes,
        &[binding_receipt, latest_receipt],
        &config,
    )
    .unwrap();
    assert!(output.anchored());
}

#[test]
fn verify_with_receipts_rejects_missing_or_untrusted_receipts() {
    let fixture = binding_log_fixture();
    let witness = witness_fixture();
    let untrusted = witness_fixture();
    let ids = record_ids(&fixture);
    let config = witness_config(vec![witness.public.clone()], 1);

    let err = verify_chain_with_receipts(&fixture.envelopes, &[], &config).unwrap_err();
    assert!(
        chain_text(&err).contains("KG_NOT_ANCHORED"),
        "no receipts must not anchor: {err}"
    );
    assert!(
        chain_text(&err).contains("distinct trusted witnesses"),
        "the anchoring explanation must survive: {err}"
    );

    let forgery = sign_test_receipt(&untrusted, &fixture.did, 0, &ids[0], 1_700_000_000);
    let err = verify_chain_with_receipts(&fixture.envelopes, &[forgery], &config).unwrap_err();
    assert!(
        chain_text(&err).contains("KG_NOT_ANCHORED"),
        "a receipt from an untrusted witness must not anchor: {err}"
    );
}

#[test]
fn verify_with_receipts_counts_distinct_witnesses_for_higher_thresholds() {
    let fixture = binding_log_fixture();
    let one = witness_fixture();
    let two = witness_fixture();
    let ids = record_ids(&fixture);
    let config = witness_config(vec![one.public.clone(), two.public.clone()], 2);

    // Both receipts from the same witness can never meet a threshold of 2.
    let first = sign_test_receipt(&one, &fixture.did, 0, &ids[0], 1_700_000_000);
    let second = sign_test_receipt(&one, &fixture.did, 0, &ids[0], 1_700_000_001);
    let err =
        verify_chain_with_receipts(&fixture.envelopes, &[first, second], &config).unwrap_err();
    assert!(
        chain_text(&err).contains("KG_NOT_ANCHORED"),
        "one witness twice must not satisfy threshold 2: {err}"
    );

    let first = sign_test_receipt(&one, &fixture.did, 0, &ids[0], 1_700_000_000);
    let second = sign_test_receipt(&two, &fixture.did, 0, &ids[0], 1_700_000_001);
    let output = verify_chain_with_receipts(&fixture.envelopes, &[first, second], &config).unwrap();
    assert!(output.anchored());
}

#[test]
fn verify_with_receipts_accepts_a_revoked_log_as_revoked() {
    let mut fixture = binding_log_fixture();
    revoke_log_fixture(&mut fixture);
    let witness = witness_fixture();
    let ids = record_ids(&fixture);
    let config = witness_config(vec![witness.public.clone()], 1);
    let binding_receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
    let latest_seq = fixture.envelopes.len() as u64 - 1;
    let latest_receipt = sign_test_receipt(
        &witness,
        &fixture.did,
        latest_seq,
        ids.last().unwrap(),
        1_700_000_001,
    );
    let output = verify_chain_with_receipts(
        &fixture.envelopes,
        &[binding_receipt, latest_receipt],
        &config,
    )
    .unwrap();
    assert!(output.revoked());
    assert!(output.anchored());
}

#[tokio::test]
async fn witness_key_command_fetches_and_validates_the_node_key() {
    let witness = witness_fixture();
    let mut server = mockito::Server::new_async().await;
    let discovery = server
        .mock("GET", "/api/v1/identity/keygraft/witness")
        .with_status(200)
        .with_body(format!(r#"{{"witness":"{}"}}"#, witness.public))
        .create_async()
        .await;
    cmd_witness_key(server.url()).await.unwrap();
    discovery.assert_async().await;

    let mut server = mockito::Server::new_async().await;
    server
        .mock("GET", "/api/v1/identity/keygraft/witness")
        .with_status(404)
        .with_body(r#"{"error":"witness_disabled"}"#)
        .create_async()
        .await;
    let err = cmd_witness_key(server.url()).await.unwrap_err();
    assert!(
        chain_text(&err).contains("does not have a keygraft witness key"),
        "unexpected error: {err}"
    );

    let mut server = mockito::Server::new_async().await;
    server
        .mock("GET", "/api/v1/identity/keygraft/witness")
        .with_status(200)
        .with_body(r#"{"witness":"garbage"}"#)
        .create_async()
        .await;
    let err = cmd_witness_key(server.url()).await.unwrap_err();
    assert!(
        chain_text(&err).contains("does not parse"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn cmd_verify_anchors_a_bound_log_end_to_end() {
    let fixture = binding_log_fixture();
    let witness = witness_fixture();
    let ids = record_ids(&fixture);
    let receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
    let mut server = mockito::Server::new_async().await;
    let log = mock_keygraft_fetch(&mut server, &fixture.did, &fixture.envelopes).await;
    let receipts =
        mock_receipts_fetch(&mut server, &fixture.did, std::slice::from_ref(&receipt)).await;
    cmd_verify(
        fixture.did.clone(),
        server.url(),
        vec![witness.public.clone()],
        None,
        false,
    )
    .await
    .unwrap();
    log.assert_async().await;
    receipts.assert_async().await;
}

#[tokio::test]
async fn cmd_verify_json_output_reports_anchor_metadata() {
    let fixture = binding_log_fixture();
    let witness = witness_fixture();
    let ids = record_ids(&fixture);
    let receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
    let mut server = mockito::Server::new_async().await;
    mock_keygraft_fetch(&mut server, &fixture.did, &fixture.envelopes).await;
    mock_receipts_fetch(&mut server, &fixture.did, std::slice::from_ref(&receipt)).await;
    cmd_verify(
        fixture.did.clone(),
        server.url(),
        vec![witness.public.clone()],
        Some(1),
        true,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn cmd_verify_sanitizes_hostile_log_fields_in_errors() {
    let fixture = binding_log_fixture();
    let mut server = mockito::Server::new_async().await;
    // A hostile node serves a log whose did carries a JSON-escaped
    // terminal control character. The mismatch error must never echo it
    // raw: sanitize_node_msg strips control characters before rendering.
    let hostile = fixture.envelopes[0].replace(
        &format!("\"did\":\"{}\"", fixture.did),
        "\"did\":\"did:key:z\\u001bEVIL\"",
    );
    assert_ne!(
        hostile, fixture.envelopes[0],
        "the did substitution must apply"
    );
    mock_keygraft_fetch(&mut server, &fixture.did, &[hostile]).await;
    let err = cmd_verify(fixture.did.clone(), server.url(), Vec::new(), None, false)
        .await
        .unwrap_err();
    let rendered = chain_text(&err);
    // The mismatch error path itself must be what fired: a parse failure
    // elsewhere would satisfy the escape assertion vacuously.
    assert!(
        rendered.contains("not the requested"),
        "expected the did-mismatch error path: {rendered}"
    );
    assert!(
        !rendered.contains('\u{1b}'),
        "no raw escape may reach the terminal: {rendered:?}"
    );
}

#[test]
fn counted_receipts_excludes_receipts_the_verifier_would_skip() {
    let fixture = binding_log_fixture();
    let pinned = witness_fixture();
    let other = witness_fixture();
    let ids = record_ids(&fixture);
    let witnesses = vec![pinned.public.clone()];

    // Control: a genuine receipt from the pinned witness is listed.
    let valid = sign_test_receipt(&pinned, &fixture.did, 0, &ids[0], 1_700_000_000);
    // Attack: the body names the pinned witness, but the signature entry
    // is a different key, so the verifier skips it without counting it.
    use base64::Engine;
    use keygraft::crypto::CryptoBackend;
    let body = keygraft::record::build_receipt_body(
        &fixture.did,
        0,
        &ids[0],
        &pinned.public,
        1_700_000_000,
    );
    let msg = keygraft::crypto::signing_bytes(keygraft::crypto::SignatureType::Receipt, &body);
    let sig = keygraft::crypto::aws_lc::AwsLcBackend
        .sign(keygraft::registry::Algorithm::MlDsa65, &other.secret, &msg)
        .unwrap();
    let mismatched = String::from_utf8(
        keygraft::record::build_envelope(
            &body,
            &[keygraft::record::SigEntry {
                key: other.public.clone(),
                sig: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig),
            }],
        )
        .unwrap(),
    )
    .unwrap();
    // Attack: a correctly signed receipt for a different DID.
    let wrong_did = sign_test_receipt(&pinned, "did:key:zSomebodyElse", 0, &ids[0], 1_700_000_000);

    let matched = counted_receipts(
        &[valid, mismatched, wrong_did],
        &fixture.did,
        &witnesses,
        (0, &ids[0]),
        (0, &ids[0]),
    );
    assert_eq!(matched.len(), 1, "only the genuine receipt may be listed");
    assert_eq!(matched[0].2, pinned.public);
}

#[test]
fn verify_report_json_pins_the_output_shape() {
    let matched = vec![(
        0u64,
        "uEiRecordId".to_owned(),
        "zWitnessKey".to_owned(),
        1_700_000_000u64,
    )];
    let keys = vec!["zKeyA".to_owned(), "zKeyB".to_owned()];
    let report = verify_report_json(&VerifyReport {
        did: "did:key:zTest",
        records: 2,
        latest_seq: 1,
        current_keys: &keys,
        revoked: false,
        anchored: true,
        anchor_threshold: 1,
        matched_receipts: &matched,
    });
    assert_eq!(report["did"], "did:key:zTest");
    assert_eq!(report["records"], 2);
    assert_eq!(report["latest_seq"], 1);
    assert_eq!(
        report["current_keys"],
        serde_json::json!(["zKeyA", "zKeyB"])
    );
    assert_eq!(report["revoked"], false);
    assert_eq!(report["anchored"], true);
    assert_eq!(report["anchor_threshold"], 1);
    assert_eq!(
        report["matched_receipts"],
        serde_json::json!([{
            "seq": 0,
            "id": "uEiRecordId",
            "witness": "zWitnessKey",
            "time": 1_700_000_000u64,
        }])
    );
    let empty = verify_report_json(&VerifyReport {
        did: "did:key:zTest",
        records: 1,
        latest_seq: 0,
        current_keys: &[],
        revoked: true,
        anchored: false,
        anchor_threshold: 0,
        matched_receipts: &[],
    });
    assert_eq!(empty["matched_receipts"], serde_json::json!([]));
    assert_eq!(empty["revoked"], true);
    assert_eq!(empty["anchored"], false);
}

#[tokio::test]
async fn cmd_verify_never_contacts_the_nodes_witness_discovery_endpoint() {
    let fixture = binding_log_fixture();
    let witness = witness_fixture();
    let ids = record_ids(&fixture);
    let receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
    let mut server = mockito::Server::new_async().await;
    mock_keygraft_fetch(&mut server, &fixture.did, &fixture.envelopes).await;
    mock_receipts_fetch(&mut server, &fixture.did, std::slice::from_ref(&receipt)).await;
    // The whole point of pinning: trusting a key the receipt host serves
    // would anchor nothing, so verification must never even look. A single
    // hit fails this test.
    let discovery = server
        .mock("GET", "/api/v1/identity/keygraft/witness")
        .expect(0)
        .create_async()
        .await;
    cmd_verify(
        fixture.did.clone(),
        server.url(),
        vec![witness.public.clone()],
        None,
        false,
    )
    .await
    .unwrap();
    discovery.assert_async().await;
}

#[tokio::test]
async fn cmd_verify_without_witnesses_never_fetches_receipts() {
    let fixture = binding_log_fixture();
    let mut server = mockito::Server::new_async().await;
    mock_keygraft_fetch(&mut server, &fixture.did, &fixture.envelopes).await;
    let receipts = server
        .mock(
            "GET",
            format!(
                "/api/v1/identity/{}/keygraft/receipts",
                crate::http::path_segment(&fixture.did).unwrap()
            )
            .as_str(),
        )
        .expect(0)
        .create_async()
        .await;
    cmd_verify(fixture.did.clone(), server.url(), Vec::new(), None, false)
        .await
        .unwrap();
    receipts.assert_async().await;
}

#[tokio::test]
async fn cmd_verify_rejects_a_threshold_above_the_distinct_witness_count() {
    let fixture = binding_log_fixture();
    let witness = witness_fixture();
    let mut server = mockito::Server::new_async().await;
    let log = server
        .mock(
            "GET",
            format!(
                "/api/v1/identity/{}/keygraft",
                crate::http::path_segment(&fixture.did).unwrap()
            )
            .as_str(),
        )
        .expect(0)
        .create_async()
        .await;
    // The same key pinned twice is one witness; threshold 2 must fail
    // before any network traffic, or a single signer could pass as two.
    let err = cmd_verify(
        fixture.did.clone(),
        server.url(),
        vec![witness.public.clone(), witness.public.clone()],
        Some(2),
        false,
    )
    .await
    .unwrap_err();
    assert!(
        chain_text(&err).contains("exceeds"),
        "unexpected error: {err}"
    );
    log.assert_async().await;
}

#[tokio::test]
async fn cmd_verify_fails_when_receipts_do_not_anchor() {
    let fixture = binding_log_fixture();
    let witness = witness_fixture();
    let mut server = mockito::Server::new_async().await;
    mock_keygraft_fetch(&mut server, &fixture.did, &fixture.envelopes).await;
    mock_receipts_fetch(&mut server, &fixture.did, &[]).await;
    let err = cmd_verify(
        fixture.did.clone(),
        server.url(),
        vec![witness.public.clone()],
        None,
        false,
    )
    .await
    .unwrap_err();
    assert!(
        chain_text(&err).contains("KG_NOT_ANCHORED"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn cmd_verify_rejects_a_substituted_log_for_a_different_did() {
    let fixture = binding_log_fixture();
    let mut server = mockito::Server::new_async().await;
    // A log for a different DID is well-formed and verifies internally,
    // but it is not this identity's: the requested DID is the anchor.
    let other = binding_log_fixture();
    mock_keygraft_fetch(&mut server, &fixture.did, &other.envelopes).await;
    let err = cmd_verify(fixture.did.clone(), server.url(), Vec::new(), None, false)
        .await
        .unwrap_err();
    assert!(
        chain_text(&err).contains("not the requested"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn cmd_verify_rejects_a_tampered_record_signature() {
    let fixture = binding_log_fixture();
    let mut server = mockito::Server::new_async().await;
    // Corrupt one character inside the binding envelope's signature
    // section without touching the body's DID, so the log itself must
    // fail verification. A controlled swap keeps the character inside the
    // base64url alphabet, isolating the corruption to the signature.
    let mut tampered = fixture.envelopes[0].clone().into_bytes();
    let n = tampered.len();
    tampered[n - 20] = if tampered[n - 20] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(tampered).unwrap();
    mock_keygraft_fetch(&mut server, &fixture.did, &[tampered]).await;
    let err = cmd_verify(fixture.did.clone(), server.url(), Vec::new(), None, false)
        .await
        .unwrap_err();
    assert!(
        chain_text(&err).contains("failed verification"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn cmd_verify_revoked_log_exits_zero_and_reports_revocation() {
    let mut fixture = binding_log_fixture();
    revoke_log_fixture(&mut fixture);
    let witness = witness_fixture();
    let ids = record_ids(&fixture);
    let latest_seq = fixture.envelopes.len() as u64 - 1;
    let receipts = vec![
        sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000),
        sign_test_receipt(
            &witness,
            &fixture.did,
            latest_seq,
            ids.last().unwrap(),
            1_700_000_001,
        ),
    ];
    let mut server = mockito::Server::new_async().await;
    mock_keygraft_fetch(&mut server, &fixture.did, &fixture.envelopes).await;
    mock_receipts_fetch(&mut server, &fixture.did, &receipts).await;
    // Revocation is a terminal valid state, not a verification failure:
    // the command reports revoked:true and exits zero.
    cmd_verify(
        fixture.did.clone(),
        server.url(),
        vec![witness.public.clone()],
        None,
        false,
    )
    .await
    .unwrap();
}

#[test]
fn verify_with_receipts_rejects_a_tampered_receipt_signature() {
    let fixture = binding_log_fixture();
    let witness = witness_fixture();
    let ids = record_ids(&fixture);
    let config = witness_config(vec![witness.public.clone()], 1);
    // A receipt naming the pinned witness whose signature bytes are
    // corrupted is a well-formed forgery, not merely a missing anchor.
    let mut forged =
        sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000).into_bytes();
    // A controlled swap keeps the character inside the base64url alphabet,
    // so the envelope still parses and only the signature is wrong.
    let n = forged.len();
    forged[n - 20] = if forged[n - 20] == b'A' { b'B' } else { b'A' };
    let forged = String::from_utf8(forged).unwrap();
    // Positive control in the same test: the untampered receipt verifies,
    // so the failure below is the corruption, not a broken fixture.
    let valid = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
    verify_chain_with_receipts(&fixture.envelopes, &[valid], &config).unwrap();
    let err = verify_chain_with_receipts(&fixture.envelopes, &[forged], &config).unwrap_err();
    assert!(
        chain_text(&err).contains("KG_BAD_SIG"),
        "a forged receipt must fail as a bad signature: {err}"
    );
}

#[test]
fn verify_with_receipts_rejects_a_malformed_receipt_cleanly() {
    let fixture = binding_log_fixture();
    let witness = witness_fixture();
    let config = witness_config(vec![witness.public.clone()], 1);
    let err = verify_chain_with_receipts(
        &fixture.envelopes,
        &["not a receipt envelope".to_owned()],
        &config,
    )
    .unwrap_err();
    assert!(
        chain_text(&err).contains("KG_"),
        "a malformed receipt must fail cleanly with a keygraft error: {err}"
    );
}

#[tokio::test]
async fn cmd_verify_rejects_a_threshold_with_no_witnesses_before_network_io() {
    let fixture = binding_log_fixture();
    let mut server = mockito::Server::new_async().await;
    let log = server
        .mock(
            "GET",
            format!(
                "/api/v1/identity/{}/keygraft",
                crate::http::path_segment(&fixture.did).unwrap()
            )
            .as_str(),
        )
        .expect(0)
        .create_async()
        .await;
    let err = cmd_verify(
        fixture.did.clone(),
        server.url(),
        Vec::new(),
        Some(1),
        false,
    )
    .await
    .unwrap_err();
    assert!(
        chain_text(&err).contains("exceeds"),
        "unexpected error: {err}"
    );
    log.assert_async().await;
}

#[test]
fn verify_cli_parses_repeated_witness_flags() {
    #[derive(clap::Parser)]
    struct TestCli {
        #[command(subcommand)]
        cmd: IdentityCmd,
    }
    use clap::Parser;
    let one = witness_fixture();
    let two = witness_fixture();
    let cli = TestCli::try_parse_from([
        "test",
        "verify",
        "did:key:zTest",
        "--trusted-witness",
        &one.public,
        "--trusted-witness",
        &two.public,
        "--anchor-threshold",
        "2",
        "--json",
    ])
    .unwrap();
    let IdentityCmd::Verify {
        trusted_witnesses,
        anchor_threshold,
        json,
        ..
    } = cli.cmd
    else {
        panic!("expected the verify subcommand");
    };
    assert_eq!(trusted_witnesses, vec![one.public, two.public]);
    assert_eq!(anchor_threshold, Some(2));
    assert!(json);
}

#[test]
fn verify_cli_splits_the_trusted_witnesses_env_var_on_commas() {
    #[derive(clap::Parser)]
    struct TestCli {
        #[command(subcommand)]
        cmd: IdentityCmd,
    }
    use clap::Parser;
    let one = witness_fixture();
    let two = witness_fixture();
    let _guard = crate::identity::test_env::set_trusted_witnesses(Some(&format!(
        "{},{}",
        one.public, two.public
    )));
    let cli = TestCli::try_parse_from(["test", "verify", "did:key:zTest"]).unwrap();
    let IdentityCmd::Verify {
        trusted_witnesses, ..
    } = cli.cmd
    else {
        panic!("expected the verify subcommand");
    };
    assert_eq!(trusted_witnesses, vec![one.public, two.public]);
}

#[tokio::test]
async fn cmd_verify_refuses_witness_input_that_names_no_key() {
    let fixture = binding_log_fixture();
    for blank in [vec![String::new()], vec![" ".to_owned(), String::new()]] {
        for threshold in [None, Some(0)] {
            let mut server = mockito::Server::new_async().await;
            let log = server
                .mock("GET", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            // An unset shell variable must not turn a pinned check into an
            // unanchored success.
            let err = cmd_verify(
                fixture.did.clone(),
                server.url(),
                blank.clone(),
                threshold,
                false,
            )
            .await
            .expect_err("blank witness input must not verify unanchored");
            assert!(
                chain_text(&err).contains("no witness key"),
                "unexpected error: {err:#}"
            );
            log.assert_async().await;
        }
    }
}

/// Rename one body field to a terminal escape, keeping the field count and
/// canonical key order so the parser reaches its unknown-field error.
fn rename_body_field_to_escape(envelope: &str, field: &str) -> String {
    let mut value: serde_json::Value = serde_json::from_str(envelope).unwrap();
    let body = value["body"].as_object_mut().unwrap();
    let old = body.remove(field).expect("the fixture carries the field");
    body.insert("\u{1b}[2JEVIL".to_owned(), old);
    serde_json::to_string(&value).unwrap()
}

#[tokio::test]
async fn cmd_verify_sanitizes_keygraft_parse_errors() {
    let mut fixture = binding_log_fixture();
    rotate_log_fixture(&mut fixture);
    let witness = witness_fixture();
    let ids = record_ids(&fixture);
    let receipt = sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000);
    let hostile_first = rename_body_field_to_escape(&fixture.envelopes[0], "created");
    let hostile_later = rename_body_field_to_escape(&fixture.envelopes[1], "created");
    let hostile_receipt = rename_body_field_to_escape(&receipt, "time");
    let good = &fixture.envelopes;

    // The binding is parsed before verification; later records and
    // receipts are parsed inside it.
    for (log, receipts) in [
        (vec![hostile_first], vec![receipt.clone()]),
        (vec![good[0].clone(), hostile_later], vec![receipt.clone()]),
        (good.clone(), vec![hostile_receipt]),
    ] {
        let mut server = mockito::Server::new_async().await;
        mock_keygraft_fetch(&mut server, &fixture.did, &log).await;
        mock_receipts_fetch(&mut server, &fixture.did, &receipts).await;
        let err = cmd_verify(
            fixture.did.clone(),
            server.url(),
            vec![witness.public.clone()],
            None,
            false,
        )
        .await
        .unwrap_err();
        let rendered = chain_text(&err);
        assert!(
            rendered.contains("KG_BAD_ENCODING") && rendered.contains("EVIL"),
            "expected the unknown-field error path: {rendered:?}"
        );
        assert!(
            !rendered.contains('\u{1b}') && !format!("{err:?}").contains('\u{1b}'),
            "no raw escape may reach the terminal: {rendered:?}"
        );
    }
}

#[test]
fn counted_receipts_excludes_a_forged_receipt_with_the_wrong_seq() {
    let mut fixture = binding_log_fixture();
    revoke_log_fixture(&mut fixture);
    let witness = witness_fixture();
    let absent = witness_fixture();
    let ids = record_ids(&fixture);
    let witnesses = vec![witness.public.clone(), absent.public.clone()];
    let mut receipts = vec![
        sign_test_receipt(&witness, &fixture.did, 0, &ids[0], 1_700_000_000),
        sign_test_receipt(&witness, &fixture.did, 1, &ids[1], 1_700_000_000),
    ];
    // The verifier skips a receipt whose seq is not the record's before it
    // checks the signature, so these reach the listing unverified. They use
    // each other's seq, which on its own is a sequence the log does have.
    for (seq, id) in [(1, &ids[0]), (0, &ids[1]), (7, &ids[0])] {
        let mut forged =
            sign_test_receipt(&absent, &fixture.did, seq, id, 1_700_000_000).into_bytes();
        let n = forged.len();
        forged[n - 20] = if forged[n - 20] == b'A' { b'B' } else { b'A' };
        receipts.push(String::from_utf8(forged).unwrap());
    }
    let config = witness_config(witnesses.clone(), 1);
    let output = verify_chain_with_receipts(&fixture.envelopes, &receipts, &config).unwrap();
    assert!(output.anchored());

    let matched = counted_receipts(
        &receipts,
        &fixture.did,
        &witnesses,
        (0, &ids[0]),
        (1, &ids[1]),
    );
    let listed: Vec<_> = matched.iter().map(|m| (m.0, m.2.as_str())).collect();
    let genuine = witness.public.as_str();
    assert_eq!(listed, vec![(0, genuine), (1, genuine)]);
}

#[test]
fn counted_receipts_lists_a_repeated_receipt_once() {
    let fixture = binding_log_fixture();
    let one = witness_fixture();
    let two = witness_fixture();
    let ids = record_ids(&fixture);
    let first = sign_test_receipt(&one, &fixture.did, 0, &ids[0], 1_700_000_000);
    let second = sign_test_receipt(&two, &fixture.did, 0, &ids[0], 1_700_000_000);
    let matched = counted_receipts(
        &[first.clone(), second, first],
        &fixture.did,
        &[one.public.clone(), two.public.clone()],
        (0, &ids[0]),
        (0, &ids[0]),
    );
    let listed: Vec<&str> = matched.iter().map(|entry| entry.2.as_str()).collect();
    assert_eq!(listed, vec![one.public.as_str(), two.public.as_str()]);
}

#[test]
fn verify_help_says_anchored_is_not_latest() {
    #[derive(clap::Parser)]
    struct TestCli {
        #[command(subcommand)]
        _cmd: IdentityCmd,
    }
    use clap::CommandFactory;
    let mut cli = TestCli::command();
    let help = cli
        .find_subcommand_mut("verify")
        .unwrap()
        .render_long_help()
        .to_string();
    assert!(
        help.contains("does not prove the log is the latest"),
        "{help}"
    );
}
