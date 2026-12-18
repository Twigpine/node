//! Browser-safety coverage for the REST blob route: repository bytes are
//! attacker-controlled, so the route must never label them as executable
//! content on the node origin. Requires `--features test-harness`.

use twigpine_core::identity::Keypair;
use twigpine_node::test_harness::spawn_node;

#[sqlx::test]
async fn blob_route_neutralizes_active_content_types(pool: sqlx::PgPool) {
    let node = spawn_node(pool).await;
    let owner = Keypair::generate();
    let owner_did = owner.did().to_string();
    node.seed_repo(&owner_did, "blob-security", true).await;
    node.seed_bare_repo(
        &owner_did,
        "blob-security",
        &[
            ("index.html", "<script>alert(1)</script>\n"),
            ("style.css", "body { background: url(//evil.example) }\n"),
            ("evil.js", "alert(1)\n"),
            ("payload", "<script>alert(1)</script>\n"),
        ],
        "sha1",
    );

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .expect("client builds");
    for (path, expected_type) in [
        ("index.html", "text/plain; charset=utf-8"),
        ("style.css", "text/plain; charset=utf-8"),
        ("evil.js", "text/plain; charset=utf-8"),
        ("payload", "application/octet-stream"),
    ] {
        let resp = client
            .get(format!(
                "{}/api/v1/repos/{owner_did}/blob-security/blob/{path}",
                node.base_url
            ))
            .send()
            .await
            .expect("request sends");
        assert_eq!(resp.status().as_u16(), 200, "{path} must be readable");
        let headers = resp.headers().clone();
        let body = resp.text().await.expect("body reads");
        assert_eq!(
            headers["content-type"], expected_type,
            "{path} content type"
        );
        let nosniff = headers
            .get("x-content-type-options")
            .and_then(|value| value.to_str().ok());
        assert_eq!(nosniff, Some("nosniff"), "{path} must forbid MIME sniffing");
        assert!(
            body.contains(match path {
                "style.css" => "background",
                _ => "alert(1)",
            }),
            "{path} bytes round-trip"
        );
    }

    node.shutdown().await;
}
