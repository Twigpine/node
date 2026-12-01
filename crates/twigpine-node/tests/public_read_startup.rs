use std::process::Command;

#[test]
fn warns_once_for_either_removed_public_read_env_var() {
    let warning = "TWIGPINE_PUBLIC_READ and GITLAWB_PUBLIC_READ were removed and have no effect. Reads follow each repository's visibility.";
    for (current, legacy) in [
        (None, None),
        (Some(""), None),
        (None, Some("false")),
        (Some("true"), Some("false")),
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_twigpine-node"));
        cmd.env_clear().env("RUST_LOG", "info").args([
            "--upstream-mirror-enabled",
            "--enforce-owner-push",
            "false",
        ]);
        if let Some(value) = current {
            cmd.env("TWIGPINE_PUBLIC_READ", value);
        }
        if let Some(value) = legacy {
            cmd.env("GITLAWB_PUBLIC_READ", value);
        }
        let output = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(stderr.contains("invalid configuration: TWIGPINE_UPSTREAM_MIRROR_ENABLED requires"));
        assert_eq!(
            stdout.matches(warning).count(),
            usize::from(current.is_some() || legacy.is_some()),
            "{stdout}"
        );
        assert!(!stdout.contains("these settings were given under their old GITLAWB_ names"));
        assert!(
            !stdout.contains("these settings have a different value under their old GITLAWB_ name")
        );
    }
}
