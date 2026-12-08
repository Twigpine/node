use super::*;
use crate::clone::{
    setup_partial_clone,
    tests::{bare_remote, reset_warnings, warnings},
};
use tempfile::TempDir;

async fn mock_discovery_page(
    server: &mut mockito::ServerGuard,
    after: Option<&str>,
    end_cursor: &str,
    has_next: bool,
    ids: &[&str],
    requests: usize,
) -> mockito::Mock {
    let edges: Vec<_> = ids
        .iter()
        .map(|id| serde_json::json!({"cursor": end_cursor, "node": {"id": id}}))
        .collect();
    server
        .mock("POST", "/graphql")
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "variables": {"cursor": after},
        })))
        .expect(requests)
        .with_status(200)
        .with_body(
            serde_json::json!({
                "data": {"transactions": {
                    "pageInfo": {"hasNextPage": has_next},
                    "edges": edges,
                }},
            })
            .to_string(),
        )
        .create_async()
        .await
}

async fn discover_ids(
    server: &mockito::ServerGuard,
    limits: &DiscoveryLimits,
) -> (Vec<String>, DiscoveryStop) {
    let (refs, stop) = discover_tx_refs(
        &reqwest::Client::new(),
        &server.url(),
        "owner/repo",
        std::time::Instant::now(),
        limits,
    )
    .await;
    (refs.into_iter().map(|r| r.id).collect(), stop)
}

#[tokio::test]
async fn discover_tx_refs_stops_at_page_cap() {
    let mut server = mockito::Server::new_async().await;
    let first = valid_txid("first");
    let second = valid_txid("second");
    let page = mock_discovery_page(&mut server, None, "c1", true, &[&first], 1).await;
    let next = mock_discovery_page(&mut server, Some("c1"), "c2", false, &[&second], 0).await;
    let limits = DiscoveryLimits {
        max_pages: 1,
        ..DiscoveryLimits::production()
    };
    assert_eq!(
        discover_ids(&server, &limits).await,
        (vec![first], DiscoveryStop::PageCap)
    );
    page.assert_async().await;
    next.assert_async().await;
}

#[tokio::test]
async fn discover_tx_refs_caps_unique_ids_across_pages() {
    let mut server = mockito::Server::new_async().await;
    let first = valid_txid("first");
    let second = valid_txid("second");
    let overflow = valid_txid("overflow");
    let page = mock_discovery_page(&mut server, None, "c1", true, &[&first], 1).await;
    let next = mock_discovery_page(
        &mut server,
        Some("c1"),
        "c2",
        false,
        &[&first, "bad", &second, &overflow],
        1,
    )
    .await;
    let limits = DiscoveryLimits {
        max_tx_ids: 2,
        ..DiscoveryLimits::production()
    };
    assert_eq!(
        discover_ids(&server, &limits).await,
        (vec![first, second], DiscoveryStop::TransactionCap)
    );
    page.assert_async().await;
    next.assert_async().await;
}

#[tokio::test]
async fn discover_tx_refs_at_exact_id_cap_checks_for_next_page() {
    let limits = DiscoveryLimits {
        max_tx_ids: 1,
        ..DiscoveryLimits::production()
    };
    let id = valid_txid("first");
    for (has_next, stop) in [
        (false, DiscoveryStop::Complete),
        (true, DiscoveryStop::TransactionCap),
    ] {
        let mut server = mockito::Server::new_async().await;
        let page = mock_discovery_page(&mut server, None, "c1", has_next, &[&id], 1).await;
        assert_eq!(
            discover_ids(&server, &limits).await,
            (vec![id.clone()], stop)
        );
        page.assert_async().await;
    }
}

#[tokio::test]
async fn discover_tx_refs_stops_on_repeated_cursor() {
    let mut server = mockito::Server::new_async().await;
    let first = valid_txid("first");
    let second = valid_txid("second");
    let page = mock_discovery_page(&mut server, None, "c1", true, &[&first], 1).await;
    let repeated = mock_discovery_page(&mut server, Some("c1"), "c1", true, &[&second], 1).await;
    assert_eq!(
        discover_ids(&server, &DiscoveryLimits::production()).await,
        (vec![first, second], DiscoveryStop::NonAdvancingCursor)
    );
    page.assert_async().await;
    repeated.assert_async().await;
}

#[test]
fn discovery_query_uses_edge_cursor_not_pageinfo_endcursor() {
    assert!(!ARWEAVE_DISCOVERY_QUERY.contains("endCursor"));
    assert!(ARWEAVE_DISCOVERY_QUERY.contains("edges{cursor"));
}

#[test]
fn parse_tx_page_extracts_node_ids_and_heights() {
    let v: serde_json::Value = serde_json::from_str(
        r#"{"data":{"transactions":{"pageInfo":{"hasNextPage":true},"edges":[{"cursor":"C0","node":{"id":"TX1","block":{"height":100}}},{"cursor":"C1","node":{"id":"TX2","block":null}}]}}}"#,
    )
    .unwrap();
    let page = parse_tx_page(&v);
    let ids: Vec<&str> = page.refs.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, vec!["TX1", "TX2"]);
    assert_eq!(page.refs[0].height, Some(100));
    assert_eq!(page.refs[1].height, None); // null block -> pending -> None
    assert_eq!(page.has_next, Some(true));
    assert_eq!(page.end_cursor.as_deref(), Some("C1"));
}

#[test]
fn parse_tx_page_empty_on_no_edges() {
    let v: serde_json::Value =
        serde_json::from_str(r#"{"data":{"transactions":{"edges":[]}}}"#).unwrap();
    let page = parse_tx_page(&v);
    assert!(page.refs.is_empty());
    // No pageInfo present -> has_next None (the loop treats it as terminal).
    assert_eq!(page.has_next, None);
    assert_eq!(page.end_cursor, None);
}

#[test]
fn parse_tx_page_missing_block_is_none() {
    let v: serde_json::Value =
        serde_json::from_str(r#"{"data":{"transactions":{"edges":[{"node":{"id":"TX1"}}]}}}"#)
            .unwrap();
    let page = parse_tx_page(&v);
    assert_eq!(page.refs[0].height, None);
}

#[test]
fn parse_tx_page_height_parsing_is_robust() {
    // A gateway that serializes height as a JSON string (a habit to dodge
    // 53-bit float precision) must still parse to the real height, not
    // collapse to None and masquerade as a pending/newest anchor.
    let v: serde_json::Value = serde_json::from_str(
        r#"{"data":{"transactions":{"edges":[
            {"node":{"id":"TXSTR","block":{"height":"12345"}}},
            {"node":{"id":"TXBAD","block":{"height":"not-a-number"}}},
            {"node":{"id":"TXNOH","block":{}}}
        ]}}}"#,
    )
    .unwrap();
    let page = parse_tx_page(&v);
    // Numeric string parses to the real height.
    assert_eq!(page.refs[0].height, Some(12345));
    // A present block with an unreadable/absent height is mined-but-unknown:
    // it ranks lowest (Some(0)), NOT None/newest, so it can't steal a tie.
    assert_eq!(page.refs[1].height, Some(0));
    assert_eq!(page.refs[2].height, Some(0));
}

#[test]
fn parse_tx_page_bounds_edges_per_page() {
    // A hostile gateway returning more than ARWEAVE_PAGE_SIZE edges on one
    // page must not defeat the MAX_TX_IDS budget: parse caps per-page refs so
    // the downstream fetch loop stays bounded.
    let edges: String = (0..ARWEAVE_PAGE_SIZE + 50)
        .map(|i| format!(r#"{{"node":{{"id":"TX{i}"}}}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let v: serde_json::Value = serde_json::from_str(&format!(
        r#"{{"data":{{"transactions":{{"edges":[{edges}]}}}}}}"#
    ))
    .unwrap();
    let page = parse_tx_page(&v);
    assert_eq!(page.refs.len(), ARWEAVE_PAGE_SIZE);
}

#[test]
fn query_first_matches_page_size() {
    // The `first:N` the discovery query requests must equal the per-page bound
    // enforced in parse_tx_page, or full-page detection and the cap drift.
    assert!(
        ARWEAVE_DISCOVERY_QUERY.contains(&format!("first:{ARWEAVE_PAGE_SIZE}")),
        "discovery query `first:` must equal ARWEAVE_PAGE_SIZE ({ARWEAVE_PAGE_SIZE})"
    );
}

// ── signed v2 fixture helpers ────────────────────────────────────────

/// A CIDv1 raw cid for fixture use. Manifest verification requires CIDv1
/// shape, so tests cannot use the old bare strings like "cid123".
fn test_cid(byte: u8) -> String {
    twigpine_core::cid::Cid::from_git_object_bytes(&[byte])
        .as_str()
        .to_string()
}

/// A syntactically valid Arweave transaction id: exactly 43 base64url
/// characters, so discovery accepts it and it can appear in `/raw/` URLs.
fn valid_txid(seed: &str) -> String {
    let mut s = seed.to_string();
    while s.len() < 43 {
        s.push('x');
    }
    s.truncate(43);
    s
}

/// Build a signed v2 manifest body exactly as the node writer would:
/// canonical repo slug derived from owner DID and repo name, signed by
/// `signer` (whose DID becomes the signed `node_did`).
fn signed_manifest_json(
    signer: &twigpine_core::identity::Keypair,
    owner: &str,
    name: &str,
    timestamp: &str,
    blobs: &[(&str, &str)],
) -> String {
    let repo = canonical_repo_slug(owner, name);
    let entries: Vec<twigpine_core::encrypted_manifest::EncryptedBlobRef> = blobs
        .iter()
        .map(
            |(oid, cid)| twigpine_core::encrypted_manifest::EncryptedBlobRef {
                oid: oid.to_string(),
                cid: cid.to_string(),
            },
        )
        .collect();
    String::from_utf8(
        twigpine_core::encrypted_manifest::build_signed_manifest(
            &repo, owner, timestamp, &entries, signer,
        )
        .unwrap(),
    )
    .unwrap()
}

/// Clone a repo whose `/secret/**` is withheld and then delete the promisor
/// remote, so the withheld blobs are genuinely absent locally and only
/// gateway recovery can restore them (the B3 premise).
fn clone_with_missing_secrets(files: &[(&str, &[u8])]) -> (TempDir, std::path::PathBuf) {
    let (td, url) = bare_remote(files);
    let dest = td.path().join("dest");
    let bare = url.strip_prefix("file://").unwrap().to_string();
    assert!(Command::new("git")
        .args(["-C", &bare, "config", "uploadpack.allowFilter", "true"])
        .status()
        .unwrap()
        .success());
    setup_partial_clone(&dest, &url, &["/secret/**".to_string()], &[], None).unwrap();
    std::fs::remove_dir_all(&bare).unwrap();
    (td, dest)
}

fn oid_of(dest: &Path, path: &str) -> String {
    let out = Command::new("git")
        .args([
            "-C",
            dest.to_str().unwrap(),
            "rev-parse",
            &format!("HEAD:{path}"),
        ])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// The B3 actor triple fixture tests need: the signing node keypair (the
/// trust anchor), the repo owner's DID (valid DID shape, because the v2
/// payload validates it), and the reader the envelopes are sealed to.
struct B3Actors {
    signer: twigpine_core::identity::Keypair,
    owner: String,
    reader: twigpine_core::identity::Keypair,
}

fn b3_actors() -> B3Actors {
    let signer = twigpine_core::identity::Keypair::from_seed(&[11; 32]).unwrap();
    let owner_kp = twigpine_core::identity::Keypair::from_seed(&[12; 32]).unwrap();
    B3Actors {
        owner: owner_kp.did().to_string(),
        signer,
        reader: twigpine_core::identity::Keypair::from_seed(&[13; 32]).unwrap(),
    }
}

/// A one-page GraphQL discovery response listing the given tx ids with no
/// block (pending) or at the given heights.
fn gql_page(ids_and_heights: &[(&str, Option<u64>)]) -> String {
    let edges: Vec<String> = ids_and_heights
        .iter()
        .map(|(id, h)| match h {
            Some(h) => format!(r#"{{"node":{{"id":"{id}","block":{{"height":{h}}}}}}}"#),
            None => format!(r#"{{"node":{{"id":"{id}"}}}}"#),
        })
        .collect();
    format!(
        r#"{{"data":{{"transactions":{{"edges":[{}]}}}}}}"#,
        edges.join(",")
    )
}

// ── merge ordering over authenticated v2 manifests ───────────────────

/// A verified-manifest-shaped merge input. Merge tests construct these
/// directly because the signature verification itself is pinned in
/// `twigpine-core` and in the through-the-real-path tests below; what is
/// under test here is ordering and filtering AFTER authentication.
fn vmanifest(timestamp: &str, oid: &str, cid: &str) -> VerifiedManifest {
    VerifiedManifest {
        repo: "owner/repo".to_string(),
        owner_did: "did:key:zOwner".to_string(),
        node_did: "did:key:zNode".to_string(),
        timestamp: timestamp.to_string(),
        blobs: vec![twigpine_core::encrypted_manifest::EncryptedBlobRef {
            oid: oid.to_string(),
            cid: cid.to_string(),
        }],
    }
}

fn tree(oids: &[&str]) -> std::collections::HashMap<String, String> {
    oids.iter()
        .map(|s| (s.to_string(), s.to_string()))
        .collect()
}

#[test]
fn merge_signed_timestamp_beats_replayed_height() {
    // A public signed manifest can be copied byte for byte into a new
    // Arweave transaction. That replay must not displace a newer signed
    // payload merely because the copy has a greater inclusion height.
    let newer_ts_lo_block = vmanifest("2026-06-11T00:00:00Z", "o1", "cidNEWERTS");
    let mut older_ts_hi_block = vmanifest("2026-06-10T00:00:00Z", "o1", "cidHIBLOCK");
    older_ts_hi_block
        .blobs
        .push(twigpine_core::encrypted_manifest::EncryptedBlobRef {
            oid: "o2".to_string(),
            cid: "cid2".to_string(),
        });
    let merged = merge_authenticated(
        vec![
            (newer_ts_lo_block.clone(), Some(1)),
            (older_ts_hi_block.clone(), Some(9999)),
        ],
        &tree(&["o1", "o2"]),
    );
    assert_eq!(merged.get("o1").map(String::as_str), Some("cidNEWERTS"));
    assert_eq!(merged.get("o2").map(String::as_str), Some("cid2"));
    let reverse = merge_authenticated(
        vec![
            (older_ts_hi_block.clone(), Some(9999)),
            (newer_ts_lo_block.clone(), Some(1)),
        ],
        &tree(&["o1", "o2"]),
    );
    assert_eq!(reverse.get("o1").map(String::as_str), Some("cidNEWERTS"));
}

#[test]
fn merge_pending_anchor_beats_any_mined_anchor() {
    // At the same signed timestamp, a pending (not yet mined) anchor ranks
    // newest, order-independently, even against a far higher mined block.
    let mined = vmanifest("2026-06-11T00:00:00Z", "o1", "cidMINED");
    let pending = vmanifest("2026-06-11T00:00:00Z", "o1", "cidPENDING");
    let a = merge_authenticated(vec![(mined, Some(99)), (pending, None)], &tree(&["o1"]));
    assert_eq!(a.get("o1").map(String::as_str), Some("cidPENDING"));
    let mined2 = vmanifest("2026-06-11T00:00:00Z", "o1", "cidMINED");
    let pending2 = vmanifest("2026-06-11T00:00:00Z", "o1", "cidPENDING");
    let b = merge_authenticated(vec![(pending2, None), (mined2, Some(99))], &tree(&["o1"]));
    assert_eq!(b.get("o1").map(String::as_str), Some("cidPENDING"));
}

#[test]
fn merge_equal_height_breaks_by_timestamp_instant() {
    let earlier = vmanifest("2026-06-10T00:00:00Z", "o1", "cidZZZ");
    let later = vmanifest("2026-06-11T00:00:00Z", "o1", "cidAAA");
    let a = merge_authenticated(vec![(earlier, Some(5)), (later, Some(5))], &tree(&["o1"]));
    assert_eq!(a.get("o1").map(String::as_str), Some("cidAAA"));
}

#[test]
fn merge_timestamp_comparison_uses_instants_not_strings() {
    // "2026-06-11T00:30:00+01:00" is string-wise LARGER than
    // "2026-06-11T00:00:00Z" but its instant is 2026-06-10T23:30:00Z, which
    // is earlier. Instant comparison must pick the Zulu one.
    let offset = vmanifest("2026-06-11T00:30:00+01:00", "o1", "cidOFFSET");
    let zulu = vmanifest("2026-06-11T00:00:00Z", "o1", "cidZULU");
    let merged = merge_authenticated(vec![(offset, Some(5)), (zulu, Some(5))], &tree(&["o1"]));
    assert_eq!(merged.get("o1").map(String::as_str), Some("cidZULU"));
    // Fractional seconds: .500 is the later instant at equal height.
    let plain = vmanifest("2026-06-11T00:00:00Z", "o1", "cidPLAIN");
    let frac = vmanifest("2026-06-11T00:00:00.500Z", "o1", "cidFRAC");
    let merged2 = merge_authenticated(vec![(plain, Some(5)), (frac, Some(5))], &tree(&["o1"]));
    assert_eq!(merged2.get("o1").map(String::as_str), Some("cidFRAC"));
}

#[test]
fn merge_equal_height_and_instant_breaks_by_larger_cid() {
    // Two spellings of the same instant compare equal as instants, so the
    // lexicographically larger cid wins deterministically in both orders.
    let a = merge_authenticated(
        vec![
            (
                vmanifest("2026-06-11T01:00:00+01:00", "o1", "cidAAA"),
                Some(5),
            ),
            (vmanifest("2026-06-11T00:00:00Z", "o1", "cidBBB"), Some(5)),
        ],
        &tree(&["o1"]),
    );
    let b = merge_authenticated(
        vec![
            (vmanifest("2026-06-11T00:00:00Z", "o1", "cidBBB"), Some(5)),
            (
                vmanifest("2026-06-11T01:00:00+01:00", "o1", "cidAAA"),
                Some(5),
            ),
        ],
        &tree(&["o1"]),
    );
    assert_eq!(a.get("o1"), b.get("o1"));
    assert_eq!(a.get("o1").map(String::as_str), Some("cidBBB"));
}

#[test]
fn merge_drops_entries_absent_from_the_tree() {
    // Fabricated oids can never become valid recovered paths, so they are
    // discarded on insertion: with none of the entries in the tree, the
    // merge is empty even across many manifests, and with an empty merge
    // no `git cat-file` or IPFS fetch can be triggered downstream.
    let m1 = vmanifest("2026-06-11T00:00:00Z", "fabricated1", "cidA");
    let mut m2 = vmanifest("2026-06-11T00:00:00Z", "fabricated2", "cidB");
    m2.blobs
        .push(twigpine_core::encrypted_manifest::EncryptedBlobRef {
            oid: "real".to_string(),
            cid: "cidREAL".to_string(),
        });
    let merged = merge_authenticated(vec![(m1, Some(1)), (m2, Some(2))], &tree(&["real"]));
    assert_eq!(merged.len(), 1);
    assert_eq!(merged.get("real").map(String::as_str), Some("cidREAL"));
    let all_fake = merge_authenticated(
        vec![(
            vmanifest("2026-06-11T00:00:00Z", "fabricated", "cidA"),
            Some(1),
        )],
        &tree(&[]),
    );
    assert!(all_fake.is_empty());
}

// ── through-the-real-path recovery tests (signed v2 fixtures) ────────

/// A gateway that refuses one blob must SAY so, and must not take the rest of the
/// recovery down with it.
///
/// The IPFS fetch used to leave through a bare `_ => continue` on every
/// non-success, so a 503 (the truncation status a tuned node makes more likely),
/// a 404, and a dead connection all reached the caller as the same silent "blob
/// not recoverable". Three withheld blobs here: the gateway answers 503 for two
/// and serves one. Candidates are visited in no fixed order, so with two refusals a
/// loop that stops at the first one always misses a request. The warning proves each
/// skip was reported and names both the object and the status.
#[tokio::test]
async fn recover_from_arweave_reports_a_refusing_gateway_and_continues() {
    use twigpine_core::encrypt::seal_blob;

    reset_warnings();
    let (_td, dest) = clone_with_missing_secrets(&[
        ("public/a.txt", b"pub\n"),
        ("secret/b.txt", b"SECRET B\n"),
        ("secret/c.txt", b"SECRET C\n"),
        ("secret/d.txt", b"SECRET D\n"),
    ]);
    let refused_oid = oid_of(&dest, "secret/b.txt");
    let served_oid = oid_of(&dest, "secret/c.txt");
    let also_refused_oid = oid_of(&dest, "secret/d.txt");

    let actors = b3_actors();
    let envelope = seal_blob(b"SECRET C\n", &[actors.reader.verifying_key()]).unwrap();

    let refused_cid = test_cid(1);
    let served_cid = test_cid(2);
    let also_refused_cid = test_cid(4);
    let txid = valid_txid("txmain");
    let mut server = mockito::Server::new_async().await;
    let _gql = server
        .mock("POST", "/graphql")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(gql_page(&[(txid.as_str(), None)]))
        .create_async()
        .await;
    let manifest_body = signed_manifest_json(
        &actors.signer,
        &actors.owner,
        "myrepo",
        "2026-06-11T00:00:00Z",
        &[
            (refused_oid.as_str(), refused_cid.as_str()),
            (served_oid.as_str(), served_cid.as_str()),
            (also_refused_oid.as_str(), also_refused_cid.as_str()),
        ],
    );
    let _tx = server
        .mock("GET", format!("/raw/{txid}").as_str())
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(manifest_body)
        .create_async()
        .await;
    let refusal = server
        .mock("GET", format!("/ipfs/{refused_cid}").as_str())
        .with_status(503)
        .with_header("content-type", "application/json")
        .with_body(r#"{"error":"search_incomplete","message":"scan truncated"}"#)
        .expect(1)
        .create_async()
        .await;
    let also_refusal = server
        .mock("GET", format!("/ipfs/{also_refused_cid}").as_str())
        .with_status(503)
        .expect(1)
        .create_async()
        .await;
    let ok = server
        .mock("GET", format!("/ipfs/{served_cid}").as_str())
        .with_status(200)
        .with_body(envelope)
        .expect(1)
        .create_async()
        .await;

    let paths = recover_from_arweave(
        &server.url(),
        &server.url(),
        &actors.owner,
        "myrepo",
        &dest,
        &actors.reader,
        &actors.signer.did().to_string(),
    )
    .await
    .unwrap();

    refusal.assert_async().await;
    also_refusal.assert_async().await;
    ok.assert_async().await;
    assert_eq!(
        paths,
        vec!["secret/c.txt".to_string()],
        "a refused candidate must not stop the loop reaching the next one"
    );

    let warnings = warnings();
    assert!(
        warnings.contains(&refused_oid) && warnings.contains(&also_refused_oid),
        "the skip must name the object it could not fetch, got: {warnings}"
    );
    assert!(
        warnings.contains("503"),
        "the skip must name the gateway's status rather than failing silently, \
         got: {warnings}"
    );
    assert!(
        !warnings.contains(&served_oid),
        "the blob that was served must not be reported as skipped, got: {warnings}"
    );
}

/// Read-path end-to-end over a mocked Arweave + IPFS gateway: discover the
/// manifest via GraphQL, fetch it, fetch the envelope, decrypt with the
/// caller's key, and install the previously-withheld blob.
#[tokio::test]
async fn recover_from_arweave_installs_authorized_blob() {
    use twigpine_core::encrypt::seal_blob;

    let (_td, dest) =
        clone_with_missing_secrets(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
    assert!(
        !dest.join("secret/b.txt").exists(),
        "secret starts withheld"
    );
    let oid = oid_of(&dest, "secret/b.txt");

    let actors = b3_actors();
    let envelope = seal_blob(b"SECRET\n", &[actors.reader.verifying_key()]).unwrap();
    let cid = test_cid(3);
    let txid = valid_txid("txinstall");

    let mut server = mockito::Server::new_async().await;
    let digest = repo_digest(&canonical_repo_slug(&actors.owner, "myrepo"));
    let _gql = server
        .mock("POST", "/graphql")
        .match_body(mockito::Matcher::PartialJsonString(format!(
            r#"{{"variables":{{"digest":"{digest}"}}}}"#
        )))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(gql_page(&[(txid.as_str(), None)]))
        .create_async()
        .await;
    let manifest_body = signed_manifest_json(
        &actors.signer,
        &actors.owner,
        "myrepo",
        "2026-06-11T00:00:00Z",
        &[(oid.as_str(), cid.as_str())],
    );
    let _tx = server
        .mock("GET", format!("/raw/{txid}").as_str())
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(manifest_body)
        .create_async()
        .await;
    let _blob = server
        .mock("GET", format!("/ipfs/{cid}").as_str())
        .with_status(200)
        .with_body(envelope)
        .create_async()
        .await;

    let paths = recover_from_arweave(
        &server.url(),
        &server.url(),
        &actors.owner,
        "myrepo",
        &dest,
        &actors.reader,
        &actors.signer.did().to_string(),
    )
    .await
    .unwrap();
    assert_eq!(paths, vec!["secret/b.txt".to_string()]);

    let present = Command::new("git")
        .args(["-C", dest.to_str().unwrap(), "cat-file", "-e", &oid])
        .env("GIT_NO_LAZY_FETCH", "1")
        .output()
        .unwrap()
        .status
        .success();
    assert!(
        present,
        "authorized reader's blob must be installed locally"
    );
}

/// The reproduction carried forward from `65d55405`, updated for the signed
/// wire: a forged manifest (cryptographically valid but self-signed by an
/// attacker, carrying a far-future timestamp and a bogus cid for the real
/// oid) enters discovery alongside the honest signed manifest. Under the
/// unsigned wire the forged future anchor displaced the honest mapping and
/// recovery returned no paths. Now the forgery is rejected before merge,
/// so only the honest mapping survives and the withheld file is recovered.
#[tokio::test]
async fn forged_future_manifest_cannot_displace_honest_anchor() {
    use twigpine_core::encrypt::seal_blob;

    reset_warnings();
    let (_td, dest) =
        clone_with_missing_secrets(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
    let oid = oid_of(&dest, "secret/b.txt");

    let actors = b3_actors();
    let attacker = twigpine_core::identity::Keypair::generate();
    let envelope = seal_blob(b"SECRET\n", &[actors.reader.verifying_key()]).unwrap();
    let honest_cid = test_cid(4);
    let bogus_cid = test_cid(5);
    let tx_honest = valid_txid("txhonest");
    let tx_forged = valid_txid("txforged");

    let mut server = mockito::Server::new_async().await;
    let _gql = server
        .mock("POST", "/graphql")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(gql_page(&[
            (tx_forged.as_str(), Some(9999)),
            (tx_honest.as_str(), Some(10)),
        ]))
        .create_async()
        .await;
    // The forgery is well-formed and cryptographically valid, but signed
    // by the attacker's key rather than the expected node, and carries a
    // far-future timestamp that would have won the old timestamp-first
    // merge. It must be rejected before merge.
    let forged_body = signed_manifest_json(
        &attacker,
        &actors.owner,
        "myrepo",
        "2999-01-01T00:00:00Z",
        &[(oid.as_str(), bogus_cid.as_str())],
    );
    let _tx_forged = server
        .mock("GET", format!("/raw/{tx_forged}").as_str())
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(forged_body)
        .create_async()
        .await;
    let honest_body = signed_manifest_json(
        &actors.signer,
        &actors.owner,
        "myrepo",
        "2026-06-11T00:00:00Z",
        &[(oid.as_str(), honest_cid.as_str())],
    );
    let _tx_honest = server
        .mock("GET", format!("/raw/{tx_honest}").as_str())
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(honest_body)
        .create_async()
        .await;
    let bogus_fetch = server
        .mock("GET", format!("/ipfs/{bogus_cid}").as_str())
        .with_status(200)
        .with_body(b"bogus")
        .expect(0)
        .create_async()
        .await;
    let _blob = server
        .mock("GET", format!("/ipfs/{honest_cid}").as_str())
        .with_status(200)
        .with_body(envelope)
        .create_async()
        .await;

    let paths = recover_from_arweave(
        &server.url(),
        &server.url(),
        &actors.owner,
        "myrepo",
        &dest,
        &actors.reader,
        &actors.signer.did().to_string(),
    )
    .await
    .unwrap();
    assert_eq!(
        paths,
        vec!["secret/b.txt".to_string()],
        "only the honest signed mapping may survive; the forgery is rejected before merge"
    );
    bogus_fetch.assert_async().await;
    assert!(
        warnings().contains("not a trusted signed manifest"),
        "the rejection must be reported, got: {:?}",
        warnings()
    );
}

/// A replayed stale manifest is still correctly signed, so signature
/// verification alone cannot order it away. Its older signed timestamp must
/// lose to the newer payload even when the replay carries a far greater
/// inclusion height.
#[tokio::test]
async fn replayed_stale_signed_manifest_cannot_displace_newer_payload() {
    use twigpine_core::encrypt::seal_blob;

    let (_td, dest) = clone_with_missing_secrets(&[
        (
            "public/a.txt",
            b"pub
",
        ),
        (
            "secret/b.txt",
            b"SECRET
",
        ),
    ]);
    let oid = oid_of(&dest, "secret/b.txt");

    let actors = b3_actors();
    let envelope = seal_blob(
        b"SECRET
",
        &[actors.reader.verifying_key()],
    )
    .unwrap();
    let new_cid = test_cid(14);
    let stale_cid = test_cid(15);
    let tx_new = valid_txid("txnewsign");
    let tx_stale = valid_txid("txstaletx");

    let mut server = mockito::Server::new_async().await;
    let _gql = server
        .mock("POST", "/graphql")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(gql_page(&[
            (tx_stale.as_str(), Some(9999)),
            (tx_new.as_str(), Some(10)),
        ]))
        .create_async()
        .await;
    let stale_body = signed_manifest_json(
        &actors.signer,
        &actors.owner,
        "myrepo",
        "2026-06-10T00:00:00Z",
        &[(oid.as_str(), stale_cid.as_str())],
    );
    let _tx_stale = server
        .mock("GET", format!("/raw/{tx_stale}").as_str())
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(stale_body)
        .create_async()
        .await;
    let new_body = signed_manifest_json(
        &actors.signer,
        &actors.owner,
        "myrepo",
        "2026-06-11T00:00:00Z",
        &[(oid.as_str(), new_cid.as_str())],
    );
    let _tx_new = server
        .mock("GET", format!("/raw/{tx_new}").as_str())
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(new_body)
        .create_async()
        .await;
    let stale_fetch = server
        .mock("GET", format!("/ipfs/{stale_cid}").as_str())
        .expect(0)
        .create_async()
        .await;
    let _blob = server
        .mock("GET", format!("/ipfs/{new_cid}").as_str())
        .with_status(200)
        .with_body(envelope)
        .create_async()
        .await;

    let paths = recover_from_arweave(
        &server.url(),
        &server.url(),
        &actors.owner,
        "myrepo",
        &dest,
        &actors.reader,
        &actors.signer.did().to_string(),
    )
    .await
    .unwrap();
    assert_eq!(paths, vec!["secret/b.txt".to_string()]);
    stale_fetch.assert_async().await;
}

/// A correctly signed manifest for a DIFFERENT repo must be rejected before
/// merge even when the gateway's tags were right: tags are hints, the
/// signed payload is the authority.
#[tokio::test]
async fn recover_from_arweave_rejects_correct_signer_wrong_repo() {
    use twigpine_core::encrypt::seal_blob;

    reset_warnings();
    let (_td, dest) =
        clone_with_missing_secrets(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
    let oid = oid_of(&dest, "secret/b.txt");

    let actors = b3_actors();
    let envelope = seal_blob(b"SECRET\n", &[actors.reader.verifying_key()]).unwrap();
    let cid = test_cid(6);
    let txid = valid_txid("txwrongrepo");

    let mut server = mockito::Server::new_async().await;
    let _gql = server
        .mock("POST", "/graphql")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(gql_page(&[(txid.as_str(), None)]))
        .create_async()
        .await;
    let wrong_repo_body = signed_manifest_json(
        &actors.signer,
        &actors.owner,
        "otherrepo",
        "2026-06-11T00:00:00Z",
        &[(oid.as_str(), cid.as_str())],
    );
    let _tx = server
        .mock("GET", format!("/raw/{txid}").as_str())
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(wrong_repo_body)
        .create_async()
        .await;
    let ipfs = server
        .mock("GET", format!("/ipfs/{cid}").as_str())
        .with_status(200)
        .with_body(envelope)
        .expect(0)
        .create_async()
        .await;

    let paths = recover_from_arweave(
        &server.url(),
        &server.url(),
        &actors.owner,
        "myrepo",
        &dest,
        &actors.reader,
        &actors.signer.did().to_string(),
    )
    .await
    .unwrap();
    assert!(paths.is_empty(), "a wrong-repo manifest must be rejected");
    ipfs.assert_async().await;
}

/// Unsigned legacy v1 data is never recovery authority: when the v2
/// discovery finds nothing but the cheap metadata-only probe finds v1
/// candidates, the caller is told legacy anchors are ignored rather than
/// left with silent absence. No v1 body is ever fetched.
#[tokio::test]
async fn recover_from_arweave_warns_when_only_unsigned_legacy_exists() {
    use twigpine_core::identity::Keypair;

    reset_warnings();
    let (_td, dest) =
        clone_with_missing_secrets(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);

    let actors = b3_actors();
    let reader = Keypair::generate();
    let slug = canonical_repo_slug(&actors.owner, "myrepo");
    let legacy_tag = legacy_repo_tag(&slug);
    assert_eq!(
        legacy_tag,
        "z6MkfDSNRs2i9S6LZ5vd4RbpZ6754H7R3btDqRTeHhamqvuJ/myrepo"
    );

    let mut server = mockito::Server::new_async().await;
    // v2 discovery (carries the digest variable): no candidates.
    let _gql_v2 = server
        .mock("POST", "/graphql")
        .match_body(mockito::Matcher::PartialJsonString(
            r#"{"variables":{"cursor":null}}"#.into(),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"data":{"transactions":{"edges":[]}}}"#)
        .create_async()
        .await;
    // The legacy probe (carries the repo variable, no cursor): one v1 hit.
    let probe = server
        .mock("POST", "/graphql")
        .match_body(mockito::Matcher::PartialJsonString(format!(
            r#"{{"variables":{{"repo":"{legacy_tag}"}}}}"#
        )))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"data":{"transactions":{"edges":[{"node":{"id":"legacytx"}}]}}}"#)
        .expect(1)
        .create_async()
        .await;
    let no_raw_fetch = server
        .mock("GET", mockito::Matcher::Regex(r"^/raw/.*".into()))
        .expect(0)
        .create_async()
        .await;

    let paths = recover_from_arweave(
        &server.url(),
        &server.url(),
        &actors.owner,
        "myrepo",
        &dest,
        &reader,
        &actors.signer.did().to_string(),
    )
    .await
    .unwrap();
    assert!(paths.is_empty());
    probe.assert_async().await;
    no_raw_fetch.assert_async().await;
    assert!(
        warnings().contains("unsigned legacy"),
        "the legacy-presence warning must fire, got: {:?}",
        warnings()
    );
}

/// Runs recovery against one signed v2 manifest naming `secret/b.txt` or an
/// oid absent from HEAD, with a legacy anchor also present.
async fn legacy_probe_with_signed_manifest(applies_to_head: bool, probes: usize) {
    use twigpine_core::identity::Keypair;

    reset_warnings();
    let (_td, dest) =
        clone_with_missing_secrets(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
    let oid = if applies_to_head {
        oid_of(&dest, "secret/b.txt")
    } else {
        "0123456789abcdef0123456789abcdef01234567".to_string()
    };
    let actors = b3_actors();
    let reader = Keypair::generate();
    let legacy_tag = legacy_repo_tag(&canonical_repo_slug(&actors.owner, "myrepo"));
    let cid = test_cid(3);
    let txid = valid_txid("txsigned");

    let mut server = mockito::Server::new_async().await;
    let _gql_v2 = server
        .mock("POST", "/graphql")
        .match_body(mockito::Matcher::PartialJsonString(
            r#"{"variables":{"cursor":null}}"#.into(),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(gql_page(&[(txid.as_str(), None)]))
        .create_async()
        .await;
    let probe = server
        .mock("POST", "/graphql")
        .match_body(mockito::Matcher::PartialJsonString(format!(
            r#"{{"variables":{{"repo":"{legacy_tag}"}}}}"#
        )))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"data":{"transactions":{"edges":[{"node":{"id":"legacytx"}}]}}}"#)
        .expect(probes)
        .create_async()
        .await;
    let _tx = server
        .mock("GET", format!("/raw/{txid}").as_str())
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(signed_manifest_json(
            &actors.signer,
            &actors.owner,
            "myrepo",
            "2026-06-11T00:00:00Z",
            &[(oid.as_str(), cid.as_str())],
        ))
        .create_async()
        .await;

    recover_from_arweave(
        &server.url(),
        &server.url(),
        &actors.owner,
        "myrepo",
        &dest,
        &reader,
        &actors.signer.did().to_string(),
    )
    .await
    .unwrap();
    probe.assert_async().await;
    assert_eq!(
        warnings().contains("unsigned legacy"),
        probes > 0,
        "got: {:?}",
        warnings()
    );
}

#[tokio::test]
async fn recover_from_arweave_probes_legacy_when_no_signed_entry_is_in_head() {
    legacy_probe_with_signed_manifest(false, 1).await;
}

#[tokio::test]
async fn recover_from_arweave_skips_legacy_probe_when_a_signed_entry_is_in_head() {
    legacy_probe_with_signed_manifest(true, 0).await;
}

/// A gateway-invented malformed transaction id must never appear in a
/// request URL: exactly-43-base64url validation drops it before the fetch.
#[tokio::test]
async fn recover_from_arweave_never_fetches_a_malformed_txid() {
    use twigpine_core::identity::Keypair;

    reset_warnings();
    let (_td, dest) =
        clone_with_missing_secrets(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
    let reader = Keypair::generate();
    let actors = b3_actors();

    let mut server = mockito::Server::new_async().await;
    let _gql = server
        .mock("POST", "/graphql")
        .with_status(200)
        .with_header("content-type", "application/json")
        // "TX1" is 3 chars, "lorem" is 5: both invalid.
        .with_body(
            r#"{"data":{"transactions":{"edges":[{"node":{"id":"TX1"}},{"node":{"id":"lorem"}},{"node":{"id":"../..//../..//../..//../..//../..//../"} }]}}}"#,
        )
        .create_async()
        .await;
    let any_raw = server
        .mock("GET", mockito::Matcher::Regex(r"^/raw/.*".into()))
        .with_status(200)
        .expect(0)
        .create_async()
        .await;

    let paths = recover_from_arweave(
        &server.url(),
        &server.url(),
        &actors.owner,
        "myrepo",
        &dest,
        &reader,
        &actors.signer.did().to_string(),
    )
    .await
    .unwrap();
    assert!(paths.is_empty());
    any_raw.assert_async().await;
}

/// Discovery must follow cursor pagination: a blob whose manifest is anchored
/// only on the SECOND page is still recovered. If the loop stopped at page 1
/// (the old `first:100` behavior), this blob would be lost.
#[tokio::test]
async fn recover_from_arweave_paginates_to_later_page() {
    use twigpine_core::encrypt::seal_blob;

    let (_td, dest) =
        clone_with_missing_secrets(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
    let oid = oid_of(&dest, "secret/b.txt");

    let actors = b3_actors();
    let envelope = seal_blob(b"SECRET\n", &[actors.reader.verifying_key()]).unwrap();
    let cid = test_cid(7);
    let tx_p1 = valid_txid("txpageone");
    let tx_p2 = valid_txid("txpagetwo");

    let mut server = mockito::Server::new_async().await;
    // Page 1 (cursor null): hasNextPage=true, edge cursor C1, an empty-manifest
    // anchor that does NOT carry the withheld blob.
    let _gql_p1 = server
        .mock("POST", "/graphql")
        .match_body(mockito::Matcher::PartialJsonString(
            r#"{"variables":{"cursor":null}}"#.into(),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{"data":{{"transactions":{{"pageInfo":{{"hasNextPage":true}},"edges":[{{"cursor":"C1","node":{{"id":"{tx_p1}","block":{{"height":10}}}}}}]}}}}}}"#
        ))
        .create_async()
        .await;
    // Page 2 (cursor "C1"): hasNextPage=false, the anchor with the blob.
    let _gql_p2 = server
        .mock("POST", "/graphql")
        .match_body(mockito::Matcher::PartialJsonString(
            r#"{"variables":{"cursor":"C1"}}"#.into(),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{"data":{{"transactions":{{"pageInfo":{{"hasNextPage":false}},"edges":[{{"cursor":"C2","node":{{"id":"{tx_p2}","block":{{"height":20}}}}}}]}}}}}}"#
        ))
        .create_async()
        .await;
    let empty_body = signed_manifest_json(
        &actors.signer,
        &actors.owner,
        "myrepo",
        "2026-06-10T00:00:00Z",
        &[],
    );
    let _tx_p1 = server
        .mock("GET", format!("/raw/{tx_p1}").as_str())
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(empty_body)
        .create_async()
        .await;
    let manifest_body = signed_manifest_json(
        &actors.signer,
        &actors.owner,
        "myrepo",
        "2026-06-11T00:00:00Z",
        &[(oid.as_str(), cid.as_str())],
    );
    let _tx_p2 = server
        .mock("GET", format!("/raw/{tx_p2}").as_str())
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(manifest_body)
        .create_async()
        .await;
    let _blob = server
        .mock("GET", format!("/ipfs/{cid}").as_str())
        .with_status(200)
        .with_body(envelope)
        .create_async()
        .await;

    let paths = recover_from_arweave(
        &server.url(),
        &server.url(),
        &actors.owner,
        "myrepo",
        &dest,
        &actors.reader,
        &actors.signer.did().to_string(),
    )
    .await
    .unwrap();
    assert_eq!(
        paths,
        vec!["secret/b.txt".to_string()],
        "blob anchored only on page 2 must be recovered via pagination"
    );
}

async fn first_page_response(status: usize, body: &str) -> String {
    reset_warnings();
    let (_td, dest) =
        clone_with_missing_secrets(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
    let actors = b3_actors();
    let mut server = mockito::Server::new_async().await;
    let discovery = server
        .mock("POST", "/graphql")
        .match_body(mockito::Matcher::PartialJsonString(
            r#"{"variables":{"cursor":null}}"#.into(),
        ))
        .with_status(status)
        .with_body(body)
        .create_async()
        .await;
    let _legacy = server
        .mock("POST", "/graphql")
        .with_status(200)
        .with_body(r#"{"data":{"transactions":{"edges":[]}}}"#)
        .create_async()
        .await;

    let paths = recover_from_arweave(
        &server.url(),
        &server.url(),
        &actors.owner,
        "myrepo",
        &dest,
        &actors.reader,
        &actors.signer.did().to_string(),
    )
    .await
    .expect("discovery failure must not abort recovery");
    assert!(paths.is_empty());
    discovery.assert_async().await;
    warnings()
}

#[tokio::test]
async fn recover_from_arweave_warns_on_invalid_first_page() {
    for body in ["not JSON", r#"{"data":{"transactions":{"edges":null}}}"#] {
        let warnings = first_page_response(200, body).await;
        assert!(
            warnings.contains("Arweave manifest discovery was interrupted"),
            "invalid discovery page {body:?} must warn, got: {warnings:?}"
        );
        assert_eq!(warnings.lines().count(), 1);
    }
}

#[tokio::test]
async fn recover_from_arweave_stays_silent_on_empty_first_page() {
    let warnings = first_page_response(200, r#"{"data":{"transactions":{"edges":[]}}}"#).await;
    assert!(warnings.is_empty(), "got unexpected warnings: {warnings:?}");
}

#[tokio::test]
async fn recover_from_arweave_stays_silent_without_a_gateway() {
    reset_warnings();
    let dest = TempDir::new().unwrap();
    let actors = b3_actors();
    let paths = recover_from_arweave(
        "",
        "",
        &actors.owner,
        "myrepo",
        dest.path(),
        &actors.reader,
        &actors.signer.did().to_string(),
    )
    .await
    .unwrap();
    assert!(paths.is_empty());
    assert!(warnings().is_empty());
}

/// Best-effort on mid-pagination failure: page 1 already yielded a usable
/// anchor; page 2 fails. Recovery still installs page 1's blob (partial Ok),
/// never aborts the clone.
async fn second_page_response_keeps_page_one(status: usize, page2: &str) -> String {
    use twigpine_core::encrypt::seal_blob;

    let (_td, dest) =
        clone_with_missing_secrets(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
    let oid = oid_of(&dest, "secret/b.txt");

    let actors = b3_actors();
    let envelope = seal_blob(b"SECRET\n", &[actors.reader.verifying_key()]).unwrap();
    let cid = test_cid(8);
    let txid = valid_txid("txpartial");

    reset_warnings();
    let mut server = mockito::Server::new_async().await;
    // Page 1 (cursor null): the blob anchor, hasNextPage=true.
    let manifest_body = signed_manifest_json(
        &actors.signer,
        &actors.owner,
        "myrepo",
        "2026-06-11T00:00:00Z",
        &[(oid.as_str(), cid.as_str())],
    );
    let _gql_p1 = server
        .mock("POST", "/graphql")
        .match_body(mockito::Matcher::PartialJsonString(
            r#"{"variables":{"cursor":null}}"#.into(),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{"data":{{"transactions":{{"pageInfo":{{"hasNextPage":true}},"edges":[{{"cursor":"C1","node":{{"id":"{txid}","block":{{"height":20}}}}}}]}}}}}}"#
        ))
        .create_async()
        .await;
    // Page 2 (cursor "C1"): the response under test.
    let _gql_p2 = server
        .mock("POST", "/graphql")
        .match_body(mockito::Matcher::PartialJsonString(
            r#"{"variables":{"cursor":"C1"}}"#.into(),
        ))
        .with_status(status)
        .with_header("content-type", "application/json")
        .with_body(page2)
        .create_async()
        .await;
    let _tx1 = server
        .mock("GET", format!("/raw/{txid}").as_str())
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(manifest_body)
        .create_async()
        .await;
    let _blob = server
        .mock("GET", format!("/ipfs/{cid}").as_str())
        .with_status(200)
        .with_body(envelope)
        .create_async()
        .await;

    let paths = recover_from_arweave(
        &server.url(),
        &server.url(),
        &actors.owner,
        "myrepo",
        &dest,
        &actors.reader,
        &actors.signer.did().to_string(),
    )
    .await
    .expect("mid-pagination failure must not abort recovery");
    assert_eq!(
        paths,
        vec!["secret/b.txt".to_string()],
        "page-1 blob must still be recovered when page 2 fails"
    );
    warnings()
}

#[tokio::test]
async fn recover_from_arweave_partial_on_midpagination_failure() {
    let warnings = second_page_response_keeps_page_one(500, "").await;
    assert!(
        warnings.contains("interrupted"),
        "mid-pagination failure must surface as partial discovery, got: {warnings:?}"
    );
}

/// A 200 whose `transactions` carries no `edges` array is a failed page, not
/// an empty last one.
#[tokio::test]
async fn recover_from_arweave_partial_on_page_without_edges_array() {
    for page2 in [
        r#"{"data":{"transactions":{"edges":null}},"errors":[{"message":"x"}]}"#,
        r#"{"data":{"transactions":{}}}"#,
        r#"{"data":{"transactions":null}}"#,
    ] {
        let warnings = second_page_response_keeps_page_one(200, page2).await;
        assert!(
            warnings.contains("interrupted"),
            "{page2} must surface as partial discovery, got: {warnings:?}"
        );
    }
}

#[tokio::test]
async fn recover_from_arweave_accepts_an_empty_last_page() {
    let warnings =
        second_page_response_keeps_page_one(200, r#"{"data":{"transactions":{"edges":[]}}}"#).await;
    assert!(
        !warnings.contains("interrupted"),
        "an empty edges array is a complete last page, got: {warnings:?}"
    );
}

/// A gateway that reports `hasNextPage=true` but never advances the cursor
/// (returns the same edge cursor every page) must not loop forever: the
/// degenerate-cursor guard terminates the loop and recovery returns based on
/// what was seen. The test completing at all proves no hang.
#[tokio::test]
async fn recover_from_arweave_terminates_on_nonadvancing_cursor() {
    use twigpine_core::encrypt::seal_blob;

    let (_td, dest) =
        clone_with_missing_secrets(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
    let oid = oid_of(&dest, "secret/b.txt");

    let actors = b3_actors();
    let envelope = seal_blob(b"SECRET\n", &[actors.reader.verifying_key()]).unwrap();
    let cid = test_cid(9);
    let txid = valid_txid("txstuck");

    // Every GraphQL POST returns hasNextPage=true with the SAME edge cursor.
    // The guard fires on the second page (cursor repeats prev_cursor) and
    // breaks, so discovery makes exactly two POSTs: page 1 (cursor null) records
    // STUCK, page 2 (cursor STUCK) sees the repeat and stops. We assert that
    // exact count below — a regression in the advance logic that loops extra
    // times in the happy path fails the expect(2). (MAX_PAGES is the hard
    // infinite-loop backstop independent of this guard.)
    let mut server = mockito::Server::new_async().await;
    let manifest_body = signed_manifest_json(
        &actors.signer,
        &actors.owner,
        "myrepo",
        "2026-06-11T00:00:00Z",
        &[(oid.as_str(), cid.as_str())],
    );
    let gql = server
        .mock("POST", "/graphql")
        .expect(2)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{"data":{{"transactions":{{"pageInfo":{{"hasNextPage":true}},"edges":[{{"cursor":"STUCK","node":{{"id":"{txid}","block":{{"height":20}}}}}}]}}}}}}"#
        ))
        .create_async()
        .await;
    let _tx1 = server
        .mock("GET", format!("/raw/{txid}").as_str())
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(manifest_body)
        .create_async()
        .await;
    let _blob = server
        .mock("GET", format!("/ipfs/{cid}").as_str())
        .with_status(200)
        .with_body(envelope)
        .create_async()
        .await;

    let paths = recover_from_arweave(
        &server.url(),
        &server.url(),
        &actors.owner,
        "myrepo",
        &dest,
        &actors.reader,
        &actors.signer.did().to_string(),
    )
    .await
    .expect("non-advancing cursor must terminate, not hang or error");
    assert_eq!(paths, vec!["secret/b.txt".to_string()]);
    gql.assert_async().await; // exactly two discovery POSTs, then the guard breaks
}

/// A tx id repeated across pages must be fetched only once: the cross-page
/// dedup bounds the downstream per-id manifest fetch loop.
#[tokio::test]
async fn recover_from_arweave_dedups_tx_ids_across_pages() {
    use twigpine_core::encrypt::seal_blob;

    let (_td, dest) =
        clone_with_missing_secrets(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
    let oid = oid_of(&dest, "secret/b.txt");

    let actors = b3_actors();
    let envelope = seal_blob(b"SECRET\n", &[actors.reader.verifying_key()]).unwrap();
    let cid = test_cid(10);
    let txid = valid_txid("txdup");

    let mut server = mockito::Server::new_async().await;
    // Page 1 and page 2 both list the same tx (cursor advances); the dedup
    // must fetch the manifest exactly once.
    let _gql_p1 = server
        .mock("POST", "/graphql")
        .match_body(mockito::Matcher::PartialJsonString(
            r#"{"variables":{"cursor":null}}"#.into(),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{"data":{{"transactions":{{"pageInfo":{{"hasNextPage":true}},"edges":[{{"cursor":"C1","node":{{"id":"{txid}","block":{{"height":20}}}}}}]}}}}}}"#
        ))
        .create_async()
        .await;
    let _gql_p2 = server
        .mock("POST", "/graphql")
        .match_body(mockito::Matcher::PartialJsonString(
            r#"{"variables":{"cursor":"C1"}}"#.into(),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{"data":{{"transactions":{{"pageInfo":{{"hasNextPage":false}},"edges":[{{"cursor":"C2","node":{{"id":"{txid}","block":{{"height":20}}}}}}]}}}}}}"#
        ))
        .create_async()
        .await;
    let manifest_body = signed_manifest_json(
        &actors.signer,
        &actors.owner,
        "myrepo",
        "2026-06-11T00:00:00Z",
        &[(oid.as_str(), cid.as_str())],
    );
    let tx1 = server
        .mock("GET", format!("/raw/{txid}").as_str())
        .expect(1) // dedup: fetched once despite appearing on both pages
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(manifest_body)
        .create_async()
        .await;
    let _blob = server
        .mock("GET", format!("/ipfs/{cid}").as_str())
        .with_status(200)
        .with_body(envelope)
        .create_async()
        .await;

    let paths = recover_from_arweave(
        &server.url(),
        &server.url(),
        &actors.owner,
        "myrepo",
        &dest,
        &actors.reader,
        &actors.signer.did().to_string(),
    )
    .await
    .unwrap();
    assert_eq!(paths, vec!["secret/b.txt".to_string()]);
    tx1.assert_async().await; // exactly one manifest fetch
}

/// A caller who is not a recipient cannot decrypt the envelope, so nothing is
/// recovered even though the manifest and envelope are reachable.
#[tokio::test]
async fn recover_from_arweave_skips_unauthorized() {
    use twigpine_core::encrypt::seal_blob;
    use twigpine_core::identity::Keypair;

    let (_td, dest) =
        clone_with_missing_secrets(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
    let oid = oid_of(&dest, "secret/b.txt");

    let actors = b3_actors();
    // Sealed to a different reader; the caller below is not a recipient.
    let authorized = Keypair::generate();
    let envelope = seal_blob(b"SECRET\n", &[authorized.verifying_key()]).unwrap();
    let intruder = Keypair::generate();

    let cid = test_cid(11);
    let txid = valid_txid("txunauth");
    let mut server = mockito::Server::new_async().await;
    let _gql = server
        .mock("POST", "/graphql")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(gql_page(&[(txid.as_str(), None)]))
        .create_async()
        .await;
    let manifest_body = signed_manifest_json(
        &actors.signer,
        &actors.owner,
        "myrepo",
        "2026-06-11T00:00:00Z",
        &[(oid.as_str(), cid.as_str())],
    );
    let _tx = server
        .mock("GET", format!("/raw/{txid}").as_str())
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(manifest_body)
        .create_async()
        .await;
    let _blob = server
        .mock("GET", format!("/ipfs/{cid}").as_str())
        .with_status(200)
        .with_body(envelope)
        .create_async()
        .await;

    let paths = recover_from_arweave(
        &server.url(),
        &server.url(),
        &actors.owner,
        "myrepo",
        &dest,
        &intruder,
        &actors.signer.did().to_string(),
    )
    .await
    .unwrap();
    assert!(paths.is_empty(), "non-recipient must recover nothing");

    let present = Command::new("git")
        .args(["-C", dest.to_str().unwrap(), "cat-file", "-e", &oid])
        .env("GIT_NO_LAZY_FETCH", "1")
        .output()
        .unwrap()
        .status
        .success();
    assert!(!present, "non-recipient must not install the blob");
}
#[test]
fn txid_validation_requires_exactly_43_base64url() {
    assert!(is_valid_txid(&valid_txid("anything")));
    assert!(is_valid_txid(&"a".repeat(43)));
    assert!(is_valid_txid(&format!("{}-_", "a".repeat(41))));
    for bad in [
        "",
        "TX1",
        &"a".repeat(42),
        &"a".repeat(44),
        &format!("{}!", "a".repeat(42)),
        &format!("{}/", "a".repeat(42)),
    ] {
        assert!(!is_valid_txid(bad), "{bad:?}");
    }
}

/// Detailed B3 warnings are capped: at most 20 detail lines reach the
/// terminal, then one aggregate line reports the suppressed remainder.
#[test]
fn warning_cap_limits_detail_lines_and_aggregates() {
    reset_warnings();
    let mut cap = WarningCap::new();
    for i in 0..25 {
        cap.warn(&format!("warning: detail line {i}"));
    }
    cap.flush();
    let w = warnings();
    assert!(w.contains("detail line 0"));
    assert!(w.contains("detail line 19"));
    assert!(
        !w.contains("detail line 20"),
        "line 21 onward must be suppressed, got: {w}"
    );
    assert!(
        w.contains("5 further arweave recovery warning(s) suppressed"),
        "the aggregate must report the suppressed count, got: {w}"
    );
}

/// An exhausted metadata budget stops discovery before the first page and
/// warns that recovery is incomplete; no transaction is ever fetched.
#[tokio::test]
async fn metadata_budget_expiry_stops_discovery_with_a_warning() {
    use twigpine_core::identity::Keypair;

    reset_warnings();
    let (_td, dest) =
        clone_with_missing_secrets(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
    let reader = Keypair::generate();
    let actors = b3_actors();

    let mut server = mockito::Server::new_async().await;
    let gql = server
        .mock("POST", "/graphql")
        .expect(0)
        .create_async()
        .await;

    let limits = DiscoveryLimits {
        max_pages: 8,
        max_tx_ids: 512,
        metadata_budget: std::time::Duration::ZERO,
    };
    let paths = recover_from_arweave_inner(
        &server.url(),
        &server.url(),
        &canonical_repo_slug(&actors.owner, "myrepo"),
        &dest,
        &reader,
        &actors.signer.did().to_string(),
        &limits,
    )
    .await
    .unwrap();
    assert!(paths.is_empty());
    gql.assert_async().await;
    assert!(
        warnings().contains("time budget"),
        "the incomplete recovery must be warned, got: {:?}",
        warnings()
    );
}

/// The transaction ceiling is exact even when one page would overflow it:
/// only the first `max_tx_ids` unique valid ids may enter the fetch stage.
#[tokio::test]
async fn discovery_transaction_cap_is_exact_across_a_page_boundary() {
    use twigpine_core::identity::Keypair;

    reset_warnings();
    let (_td, dest) = clone_with_missing_secrets(&[
        (
            "public/a.txt",
            b"pub
",
        ),
        (
            "secret/b.txt",
            b"SECRET
",
        ),
    ]);
    let reader = Keypair::generate();
    let actors = b3_actors();
    let tx1 = valid_txid("txcapone");
    let tx2 = valid_txid("txcaptwo");
    let tx3 = valid_txid("txcapthree");

    let mut server = mockito::Server::new_async().await;
    let _gql = server
        .mock("POST", "/graphql")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(gql_page(&[
            (tx1.as_str(), Some(1)),
            (tx2.as_str(), Some(2)),
            (tx3.as_str(), Some(3)),
        ]))
        .create_async()
        .await;
    let first = server
        .mock("GET", format!("/raw/{tx1}").as_str())
        .with_status(200)
        .with_body("not a manifest")
        .expect(1)
        .create_async()
        .await;
    let second = server
        .mock("GET", format!("/raw/{tx2}").as_str())
        .with_status(200)
        .with_body("not a manifest")
        .expect(1)
        .create_async()
        .await;
    let third = server
        .mock("GET", format!("/raw/{tx3}").as_str())
        .expect(0)
        .create_async()
        .await;

    let limits = DiscoveryLimits {
        max_pages: 8,
        max_tx_ids: 2,
        metadata_budget: std::time::Duration::from_secs(60),
    };
    let paths = recover_from_arweave_inner(
        &server.url(),
        &server.url(),
        &canonical_repo_slug(&actors.owner, "myrepo"),
        &dest,
        &reader,
        &actors.signer.did().to_string(),
        &limits,
    )
    .await
    .unwrap();
    assert!(paths.is_empty());
    first.assert_async().await;
    second.assert_async().await;
    third.assert_async().await;
    assert!(
        warnings().contains("2-transaction cap"),
        "the exact transaction cap must warn, got: {:?}",
        warnings()
    );
}

/// Discovery stops at the page cap and warns, even when the gateway keeps
/// offering a fresh cursor.
#[tokio::test]
async fn discovery_page_cap_is_enforced_with_a_warning() {
    use twigpine_core::identity::Keypair;

    reset_warnings();
    let (_td, dest) =
        clone_with_missing_secrets(&[("public/a.txt", b"pub\n"), ("secret/b.txt", b"SECRET\n")]);
    let reader = Keypair::generate();
    let actors = b3_actors();
    let txid = valid_txid("txpagecap");

    let mut server = mockito::Server::new_async().await;
    // The page claims hasNextPage, so an uncapped loop would continue; the
    // page cap of 1 must end discovery after this first page either way.
    let _gql = server
        .mock("POST", "/graphql")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{"data":{{"transactions":{{"pageInfo":{{"hasNextPage":true}},"edges":[{{"cursor":"C1","node":{{"id":"{txid}","block":{{"height":1}}}}}}]}}}}}}"#
        ))
        .create_async()
        .await;

    let limits = DiscoveryLimits {
        max_pages: 1,
        max_tx_ids: 512,
        metadata_budget: std::time::Duration::from_secs(60),
    };
    let paths = recover_from_arweave_inner(
        &server.url(),
        &server.url(),
        &canonical_repo_slug(&actors.owner, "myrepo"),
        &dest,
        &reader,
        &actors.signer.did().to_string(),
        &limits,
    )
    .await
    .unwrap();
    assert!(paths.is_empty());
    assert!(
        warnings().contains("1-page cap"),
        "the page cap must warn, got: {:?}",
        warnings()
    );
}
