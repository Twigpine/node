use std::process::Command;

#[test]
fn verify_requires_an_independently_pinned_issuer() {
    let output = Command::new(env!("CARGO_BIN_EXE_twigpine"))
        .args(["verify", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--expect-node <EXPECT_NODE>"), "{stderr}");
}
