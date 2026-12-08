#![cfg(unix)]

use std::process::{Command, Output};

fn run_helper(home: Option<&str>) -> Output {
    let cwd = tempfile::tempdir().unwrap();
    let mut helper = Command::new(env!("CARGO_BIN_EXE_git-remote-twigpine"));
    helper
        .args(["origin", "twigpine://did:key:z6MkTest/repo"])
        .current_dir(cwd.path())
        .env_remove("TWIGPINE_KEY")
        .env_remove("GITLAWB_KEY")
        .env_remove("GITLAWB_NODE")
        .env("TWIGPINE_NODE", "http://127.0.0.1:7545")
        .env("TWIGPINE_LOG", "debug");
    match home {
        Some(home) => helper.env("HOME", home),
        None => helper.env_remove("HOME"),
    };
    let output = helper.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn relative_home_is_refused() {
    let output = run_helper(Some("."));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("home directory must be an absolute path"),
        "{stderr}"
    );
}

#[test]
fn unset_home_does_not_use_the_working_directory() {
    let output = run_helper(None);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("at \"./.") && !stderr.contains("at \".twigpine/"),
        "{stderr}"
    );
}
