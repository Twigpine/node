//! Commands must report what happened, driven through the real binary: a
//! reverted transaction is not a success, and a printed URL or retry command
//! has to work when the user pastes it.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;
use twigpine_core::identity::Keypair;

const ADDRESS: &str = "0x00000000000000000000000000000000000000aa";
const TX: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

fn identity_dir() -> (TempDir, String) {
    let dir = TempDir::new().unwrap();
    let kp = Keypair::generate();
    std::fs::write(
        dir.path().join("identity.pem"),
        kp.to_pem().unwrap().as_bytes(),
    )
    .unwrap();
    (dir, kp.did().to_string())
}

fn twigpine(args: &[&str], dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_twigpine"))
        .args(args)
        .arg("--dir")
        .arg(dir)
        .env(
            "TWIGPINE_OPERATOR_PRIVATE_KEY",
            format!("0x{}", "11".repeat(32)),
        )
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// An Ethereum RPC on `chain_id` that mines every transaction with `status`.
async fn rpc(chain_id: &'static str, status: &'static str) -> mockito::ServerGuard {
    let mut server = mockito::Server::new_async().await;
    server
        .mock("POST", "/")
        .with_header("content-type", "application/json")
        .with_body_from_request(move |req| {
            let call: Value = serde_json::from_slice(req.body().unwrap()).unwrap();
            let answer = |call: &Value| {
                let result = match call["method"].as_str().unwrap() {
                    "eth_chainId" => json!(chain_id),
                    "eth_feeHistory" => json!({
                        "oldestBlock": "0x1",
                        "baseFeePerGas": ["0x1", "0x1"],
                        "gasUsedRatio": [0.1],
                        "reward": [["0x1"]],
                    }),
                    "eth_sendRawTransaction" => json!(TX),
                    "eth_getTransactionReceipt" => json!({
                        "transactionHash": TX,
                        "transactionIndex": "0x0",
                        "blockHash": TX,
                        "blockNumber": "0x1",
                        "from": ADDRESS,
                        "to": ADDRESS,
                        "cumulativeGasUsed": "0x1",
                        "gasUsed": "0x1",
                        "effectiveGasPrice": "0x1",
                        "contractAddress": null,
                        "logs": [],
                        "logsBloom": format!("0x{}", "00".repeat(256)),
                        "status": status,
                        "type": "0x2",
                    }),
                    // The balance is ample; the allowance (selector dd62ed3e)
                    // is zero, so `register` has to approve first.
                    "eth_call" => {
                        let tx = &call["params"][0];
                        let data = tx["input"].as_str().or(tx["data"].as_str()).unwrap();
                        let byte = if data.starts_with("0xdd62ed3e") {
                            "00"
                        } else {
                            "0f"
                        };
                        json!(format!("0x{}", byte.repeat(32)))
                    }
                    "eth_getBlockByNumber" => Value::Null,
                    _ => json!("0x1"),
                };
                json!({"jsonrpc": "2.0", "id": call["id"], "result": result})
            };
            let body = match call.as_array() {
                Some(batch) => batch.iter().map(answer).collect(),
                None => answer(&call),
            };
            body.to_string().into_bytes()
        })
        .create_async()
        .await;
    server
}

const STAKE_COMMANDS: [(&[&str], &str); 5] = [
    (&["heartbeat"], "heartbeat sent"),
    (&["claim"], "rewards claimed"),
    (&["unstake-request"], "unstake requested"),
    (&["unstake"], "unstaked"),
    (
        &[
            "register",
            "--stake",
            "1",
            "--http-url",
            "https://n.example",
            "--token",
            ADDRESS,
        ],
        "Node registered",
    ),
];

fn stake(command: &[&str], rpc_url: &str) -> (Output, String) {
    let (dir, _) = identity_dir();
    let mut args = vec!["node"];
    args.extend(command);
    args.extend(["--contract", ADDRESS, "--rpc-url", rpc_url]);
    let out = twigpine(&args, dir.path());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out, text)
}

#[tokio::test]
async fn a_reverted_transaction_is_a_failure() {
    let server = rpc("0x2105", "0x0").await;
    for (command, success) in STAKE_COMMANDS {
        let (out, text) = stake(command, &server.url());
        assert!(!out.status.success(), "{command:?} exited 0:\n{text}");
        assert!(
            !text.contains(success),
            "{command:?} claimed success:\n{text}"
        );
        assert!(
            text.contains("reverted") && text.contains(TX),
            "{command:?} must say what failed and where:\n{text}"
        );
    }
}

#[tokio::test]
async fn a_mined_transaction_is_a_success_linked_on_its_own_chain() {
    for (chain_id, link) in [
        ("0x2105", format!("https://basescan.org/tx/{TX}")),
        ("0x14a34", format!("https://sepolia.basescan.org/tx/{TX}")),
        // A chain with no known explorer gets the bare hash, not a dead link.
        ("0x7a69", format!(" {TX}")),
    ] {
        let server = rpc(chain_id, "0x1").await;
        for (command, success) in STAKE_COMMANDS {
            let (out, text) = stake(command, &server.url());
            assert!(out.status.success(), "{command:?} failed:\n{text}");
            assert!(text.contains(success), "{command:?}:\n{text}");
            assert!(text.contains(&link), "{command:?} on {chain_id}:\n{text}");
        }
    }
}

/// The node files a repo under the DID that created it, so a URL naming the
/// node's own DID points at nothing.
#[tokio::test]
async fn quickstart_prints_a_url_owned_by_the_user() {
    let mut server = mockito::Server::new_async().await;
    let node = Keypair::generate().did().to_string();
    server
        .mock("GET", "/")
        .with_body(json!({ "did": node }).to_string())
        .create_async()
        .await;
    server
        .mock("POST", "/api/register")
        .with_body(json!({"ucan": "token", "trust_score": 0.1}).to_string())
        .create_async()
        .await;
    server
        .mock("POST", "/api/v1/repos")
        .with_status(201)
        .with_body("{}")
        .create_async()
        .await;
    let (dir, did) = identity_dir();
    let out = twigpine(
        &["quickstart", "--yes", "--node", &server.url()],
        dir.path(),
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(
        text.contains(&format!("git clone gitlawb://{did}/my-first-repo")),
        "{text}"
    );
    assert!(!text.contains(&node), "the node owns no repo here:\n{text}");
}

fn git(args: &[&str], dir: &Path) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
}

/// The path argument of the first POSIX `cd '...'` retry command, following
/// shell single quoting (`'\''` is an embedded quote). Splitting on ` && `
/// would cut inside a directory named like that.
fn quoted_cd_path(err: &str) -> Option<PathBuf> {
    let mut rest = err.lines().find_map(|l| l.trim().strip_prefix("cd '"))?;
    let mut path = String::new();
    loop {
        let pos = rest.find('\'')?;
        path.push_str(&rest[..pos]);
        rest = &rest[pos + 1..];
        if let Some(after) = rest.strip_prefix("\\''") {
            path.push('\'');
            rest = after;
        } else {
            return Some(PathBuf::from(path));
        }
    }
}

/// The failure message tells the user to `cd` into the clone and push again, so
/// the clone has to still be there.
#[tokio::test]
async fn a_failed_mirror_push_leaves_the_clone_it_points_at() {
    let mut server = mockito::Server::new_async().await;
    server
        .mock("POST", "/api/v1/repos")
        .with_status(201)
        .with_body("{}")
        .create_async()
        .await;
    let (dir, _) = identity_dir();
    let source = dir.path().join("source");
    std::fs::create_dir(&source).unwrap();
    git(&["init", "-q"], &source);
    git(&["config", "user.email", "t@t"], &source);
    git(&["config", "user.name", "t"], &source);
    git(&["commit", "-q", "--allow-empty", "-m", "one"], &source);
    let tmp = TempDir::new().unwrap();

    // Every other route is unmocked, so the push itself is refused.
    let out = Command::new(env!("CARGO_BIN_EXE_twigpine"))
        .args(["mirror", source.to_str().unwrap(), "--node", &server.url()])
        .arg("--dir")
        .arg(dir.path())
        .env("TMPDIR", tmp.path())
        // The same setting on Windows.
        .env("TMP", tmp.path())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    let clone = quoted_cd_path(&err).unwrap_or_else(|| panic!("no retry command in:\n{err}"));
    assert!(clone.starts_with(tmp.path()), "{clone:?}");
    let clone = clone.as_path();
    git(&["rev-parse", "--verify", "HEAD"], clone);

    // It outlives the command, so it must not expose the source or its URL.
    let config = std::fs::read_to_string(clone.join("config")).unwrap();
    assert!(!config.contains(source.to_str().unwrap()), "{config}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = clone
            .parent()
            .unwrap()
            .metadata()
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "other users can read the clone");
    }
}
