use tempfile::TempDir;
use tokio::process::Command;
use twigpine_core::identity::Keypair;

async fn check_target(
    args: &[&str],
    repo: &str,
    expected_owner: Option<&str>,
    method: &str,
    suffixes: &[&str],
) {
    let dir = TempDir::new().unwrap();
    let keypair = Keypair::generate();
    std::fs::write(dir.path().join("identity.pem"), keypair.to_pem().unwrap()).unwrap();
    let did = keypair.did().to_string();
    let owner = expected_owner.unwrap_or_else(|| did.rsplit(':').next().unwrap());

    let mut server = mockito::Server::new_async().await;
    let mut mocks = Vec::new();
    for suffix in suffixes {
        let target = format!("/api/v1/repos/{owner}/myrepo/pulls{suffix}");
        mocks.push(
            server
                .mock(method, target.as_str())
                .match_header("signature", mockito::Matcher::Any)
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(r#"{"number":7,"pulls":[],"reviews":[],"comments":[]}"#)
                .expect(1)
                .create_async()
                .await,
        );
    }

    let output = Command::new(env!("CARGO_BIN_EXE_twigpine"))
        .args(["pr", args[0], repo])
        .args(&args[1..])
        .args(["--node", &server.url(), "--dir"])
        .arg(dir.path())
        .current_dir(dir.path())
        .output()
        .await
        .unwrap();

    assert!(
        output.status.success(),
        "pr {} {repo}: {}",
        args[0],
        String::from_utf8_lossy(&output.stderr)
    );
    for mock in mocks {
        mock.assert_async().await;
    }
}

macro_rules! qualified {
    ($name:ident, $method:literal, [$($arg:literal),+], [$($suffix:literal),+]) => {
        #[tokio::test]
        async fn $name() {
            check_target(&[$($arg),+], "z6MkOther/myrepo", Some("z6MkOther"), $method, &[$($suffix),+]).await;
        }
    };
}

qualified!(
    qualified_create,
    "POST",
    ["create", "--head", "feature", "--title", "Title"],
    [""]
);
qualified!(qualified_list, "GET", ["list"], [""]);
qualified!(
    qualified_view,
    "GET",
    ["view", "7"],
    ["/7", "/7/reviews", "/7/comments"]
);
qualified!(qualified_diff, "GET", ["diff", "7"], ["/7/diff"]);
qualified!(qualified_merge, "POST", ["merge", "7"], ["/7/merge"]);
qualified!(qualified_review, "POST", ["review", "7"], ["/7/reviews"]);
qualified!(
    qualified_comment,
    "POST",
    ["comment", "7", "--body", "Comment"],
    ["/7/comments"]
);
qualified!(
    qualified_comments,
    "GET",
    ["comments", "7"],
    ["/7/comments"]
);

#[tokio::test]
async fn bare_repo_uses_caller_owner() {
    check_target(&["list"], "myrepo", None, "GET", &[""]).await;
}

#[tokio::test]
async fn create_keeps_owner_flag_for_bare_repo() {
    check_target(
        &[
            "create",
            "--head",
            "feature",
            "--title",
            "Title",
            "--owner",
            "z6MkOther",
        ],
        "myrepo",
        Some("z6MkOther"),
        "POST",
        &[""],
    )
    .await;
}
