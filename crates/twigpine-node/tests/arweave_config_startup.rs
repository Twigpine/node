use std::process::Command;

#[test]
fn invalid_bundler_url_blocks_only_daemon_startup() {
    for (args, expected_error) in [
        (&[][..], "invalid ref-anchor bundler URL"),
        (
            &["recover-quarantined-repo", "did:key:z6MkRecover", "demo"],
            "recover-quarantined-repo requires configured repo object storage",
        ),
        (&["purge-spam"], "connecting to database for purge-spam"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_twigpine-node"))
            .env_clear()
            .env("TWIGPINE_BUNDLER_URL", "not-a-url")
            .env("DATABASE_URL", "not-a-postgres-url")
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}");
        assert!(stderr.contains(expected_error), "{args:?}: {stderr}");
    }
}
