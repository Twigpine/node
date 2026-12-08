use std::process::{Command, Output};

use serde_json::json;
use tempfile::TempDir;
use twigpine_core::identity::Keypair;

const BIN: &str = env!("CARGO_BIN_EXE_twigpine");

fn twigpine(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("run twigpine")
}

#[test]
fn ethereum_signing_commands_reject_private_keys_in_argv() {
    for command in [
        &["name", "register", "example"][..],
        &["name", "register-did"],
        &["node", "register"],
        &["node", "heartbeat"],
        &["node", "claim"],
        &["node", "unstake-request"],
        &["node", "unstake"],
    ] {
        for secret_args in [
            &["--private-key", "test-key-placeholder"][..],
            &["--private-key=test-key-placeholder"],
        ] {
            let output = twigpine(&[command, secret_args].concat());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success());
            assert!(
                stderr.contains("unexpected argument '--private-key'"),
                "{command:?}: {stderr}"
            );
            assert!(!stderr.contains("test-key-placeholder"));
        }
    }
}

#[test]
fn signing_command_help_names_the_key_environment_variable() {
    for (command, env) in [
        (&["name", "register"][..], "ETH_PRIVATE_KEY"),
        (&["name", "register-did"], "ETH_PRIVATE_KEY"),
        (&["node", "register"], "TWIGPINE_OPERATOR_PRIVATE_KEY"),
        (&["node", "heartbeat"], "TWIGPINE_OPERATOR_PRIVATE_KEY"),
        (&["node", "claim"], "TWIGPINE_OPERATOR_PRIVATE_KEY"),
        (
            &["node", "unstake-request"],
            "TWIGPINE_OPERATOR_PRIVATE_KEY",
        ),
        (&["node", "unstake"], "TWIGPINE_OPERATOR_PRIVATE_KEY"),
    ] {
        let output = twigpine(&[command, &["--help"]].concat());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{command:?}");
        assert!(
            stdout.contains(&format!("Set {env} or pass --private-key-file <PATH>.")),
            "{command:?}: {stdout}"
        );
    }
}

#[test]
fn task_create_rejects_tokens_in_argv() {
    for flag in ["--ucan-token", "--ucan_token"] {
        let output = twigpine(&["task", "create", "review", flag, "test-placeholder"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(
            stderr.contains(&format!("unexpected argument '{flag}'")),
            "{stderr}"
        );
        assert!(!stderr.contains("test-placeholder"));
    }
}

fn identity() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("identity.pem"),
        Keypair::generate().to_pem().unwrap(),
    )
    .unwrap();
    dir
}

#[test]
fn name_registration_reads_keys_from_file_or_environment() {
    let dir = identity();
    let path = dir.path().join("eth-key");
    let key = format!("0x{}", "01".repeat(32));
    std::fs::write(&path, format!("{key}\n")).unwrap();

    // An invalid RPC URL stops the command after signer creation, before any request.
    for from_file in [false, true] {
        let mut cmd = Command::new(BIN);
        cmd.args(["name", "register-did", "--rpc-url", "invalid", "--dir"])
            .arg(dir.path())
            .env("ETH_PRIVATE_KEY", &key);
        if from_file {
            cmd.arg("--private-key-file")
                .arg(&path)
                .env("ETH_PRIVATE_KEY", "not-a-key");
        }
        let output = cmd.output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(stderr.contains("Invalid RPC URL"), "{stderr}");
        assert!(!stderr.contains(&key));
    }
}

#[tokio::test]
async fn task_create_only_attaches_an_explicit_token_file() {
    let dir = identity();
    let saved = dir.path().join("ucan.json");
    let raw = dir.path().join("task.ucan");
    std::fs::write(&saved, json!({"ucan": "saved-token"}).to_string()).unwrap();
    std::fs::write(&raw, "raw-token\n").unwrap();

    let mut server = mockito::Server::new_async().await;
    for (path, token) in [
        (None, None),
        (Some(raw.as_path()), Some("raw-token")),
        (Some(saved.as_path()), Some("saved-token")),
    ] {
        let request = server
            .mock("POST", "/api/v1/tasks")
            .match_body(mockito::Matcher::PartialJson(json!({
                "kind": "review",
                "capability": "repo:review",
                "ucan_token": token,
            })))
            .with_status(201)
            .with_header("content-type", "application/json")
            .with_body(r#"{"id":"task-1"}"#)
            .create_async()
            .await;
        let mut cmd = tokio::process::Command::new(BIN);
        cmd.args(["task", "create", "review", "--capability", "repo:review"])
            .arg("--node")
            .arg(server.url())
            .arg("--dir")
            .arg(dir.path());
        if let Some(path) = path {
            cmd.arg("--ucan-token-file").arg(path);
        }
        let output = cmd.output().await.unwrap();
        request.assert_async().await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
