use mockito::{Matcher, Request};
use serde_json::json;
use tempfile::TempDir;
use tokio::process::Command;
use twigpine_core::http_sig::{
    build_signing_string, compute_content_digest, HttpSignature, AUTHORITY_COMPONENT,
};
use twigpine_core::identity::{verify, Keypair};

fn verifies_as(request: &Request, keypair: &Keypair) -> Option<()> {
    let header = |name: &str| request.headers().get(name)?.to_str().ok();
    let input = header("signature-input")?;
    let signature = HttpSignature::parse(input, header("signature")?).ok()?;
    let digest = header("content-digest")?;
    if signature.key_id != keypair.did()
        || !signature.missing_components().is_empty()
        || digest != compute_content_digest(b"")
    {
        return None;
    }

    let values = [
        ("@method".to_string(), request.method().to_string()),
        ("@path".to_string(), request.path_and_query().to_string()),
        ("content-digest".to_string(), digest.to_string()),
        (AUTHORITY_COMPONENT.to_string(), header("host")?.to_string()),
    ]
    .into();
    let components: Vec<_> = signature.components.iter().map(String::as_str).collect();
    let message = build_signing_string(&components, input.strip_prefix("sig1=")?, &values).ok()?;
    let bytes = signature.signature_bytes.try_into().ok()?;
    verify(&keypair.verifying_key(), message.as_bytes(), &bytes).ok()
}

async fn list_repos(owners: &[(&str, &Keypair); 2], caller: usize) -> String {
    let dir = TempDir::new().unwrap();
    std::fs::write(
        dir.path().join("identity.pem"),
        owners[caller].1.to_pem().unwrap(),
    )
    .unwrap();
    let mut server = mockito::Server::new_async().await;
    let mut mocks = Vec::new();
    for &(private, keypair) in owners {
        let did = keypair.did();
        let path = format!("/api/v1/repos?owner={}", did.method_id());
        let public = json!({"name": "public-repo", "is_public": true});
        mocks.push(
            server
                .mock("GET", path.as_str())
                .match_header("signature", Matcher::Missing)
                .with_body(json!([public]).to_string())
                .create_async()
                .await,
        );
        let verifying_identity = keypair.clone();
        mocks.push(
            server
                .mock("GET", path.as_str())
                .match_request(move |req| verifies_as(req, &verifying_identity).is_some())
                .with_body(json!([public, {"name": private, "is_public": false}]).to_string())
                .create_async()
                .await,
        );
    }

    let output = Command::new(env!("CARGO_BIN_EXE_twigpine"))
        .args(["repo", "list", "--node", &server.url(), "--dir"])
        .arg(dir.path())
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "repo list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[tokio::test]
async fn repo_list_includes_own_private_repos() {
    let alice = Keypair::generate();
    let bob = Keypair::generate();
    let output = list_repos(&[("alice-private", &alice), ("bob-private", &bob)], 0).await;
    assert!(output.contains("public-repo"), "{output}");
    assert!(output.contains("alice-private"), "{output}");
    assert!(!output.contains("bob-private"), "{output}");
}

#[tokio::test]
async fn repo_list_excludes_another_callers_private_repos() {
    let alice = Keypair::generate();
    let bob = Keypair::generate();
    let output = list_repos(&[("alice-private", &alice), ("bob-private", &bob)], 1).await;
    assert!(output.contains("public-repo"), "{output}");
    assert!(!output.contains("alice-private"), "{output}");
    assert!(output.contains("bob-private"), "{output}");
}
