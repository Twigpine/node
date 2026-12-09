use std::{fs, path::Path, process::Command};
use twigpine_core::identity::Keypair;

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {:?}", out.stderr);
}

#[tokio::test]
async fn recover_from_arweave_warns_on_first_page_http_failure() {
    let dir = tempfile::tempdir().unwrap();
    let origin = dir.path().join("origin");
    fs::create_dir(&origin).unwrap();
    git(&origin, &["init", "-b", "main"]);
    git(&origin, &["config", "uploadpack.allowFilter", "true"]);
    fs::create_dir(origin.join("secret")).unwrap();
    fs::write(origin.join("secret/file"), "private contents").unwrap();
    git(&origin, &["add", "secret/file"]);
    git(
        &origin,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-m",
            "Fixture",
        ],
    );

    let reader = Keypair::generate();
    let key = dir.path().join("identity.pem");
    fs::write(&key, reader.to_pem().unwrap()).unwrap();
    let signer = Keypair::generate().did().to_string();
    let repo = format!("{signer}/repo");
    let api_repo = format!("{}/repo", urlencoding::encode(&signer));
    let mut server = mockito::Server::new_async().await;
    let _withheld = server
        .mock(
            "GET",
            format!("/api/v1/repos/{api_repo}/withheld-paths").as_str(),
        )
        .with_body(r#"{"withheld":["/secret/**"],"reinclude":[]}"#)
        .create_async()
        .await;
    let _inventory = server
        .mock(
            "GET",
            format!("/api/v1/repos/{api_repo}/encrypted-blobs").as_str(),
        )
        .with_body(r#"{"blobs":[]}"#)
        .create_async()
        .await;
    let discovery = server
        .mock("POST", "/graphql")
        .match_body(mockito::Matcher::PartialJsonString(
            r#"{"variables":{"cursor":null}}"#.into(),
        ))
        .with_status(503)
        .with_body("gateway unavailable")
        .create_async()
        .await;

    let origin_url = reqwest::Url::from_file_path(&origin).unwrap();
    let dest = dir.path().join("clone");
    let out = Command::new(env!("CARGO_BIN_EXE_twigpine"))
        .args(["clone", &repo])
        .arg(&dest)
        .args(["--node", &server.url()])
        .args(["--arweave-gateway", &server.url()])
        .args(["--expect-node", &signer])
        .env("TWIGPINE_KEY", &key)
        .env("NO_PROXY", "127.0.0.1")
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", format!("url.{origin_url}.insteadOf"))
        .env("GIT_CONFIG_VALUE_0", format!("gitlawb://{repo}"))
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "clone failed: {stderr}");
    discovery.assert_async().await;
    assert!(dest.join(".git").exists());
    assert!(!dest.join("secret/file").exists());
    assert!(
        stderr.contains("Arweave manifest discovery was interrupted"),
        "expected a discovery warning, got: {stderr:?}"
    );
    assert_eq!(stderr.lines().count(), 1, "unexpected stderr: {stderr:?}");
}
