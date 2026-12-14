#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[test]
fn setup_does_not_register_until_the_existing_pem_parent_can_be_synced() {
    let dir = tempfile::tempdir().unwrap();
    let identity = dir.path().join("identity");
    fs::create_dir(&identity).unwrap();
    let pem = twigpine_core::identity::Keypair::generate()
        .to_pem()
        .unwrap();
    let path = identity.join("identity.pem");
    fs::write(&path, pem.as_bytes()).unwrap();

    let mut server = mockito::Server::new();
    let registration = server.mock("POST", "/api/register").expect(0).create();
    fs::set_permissions(&identity, fs::Permissions::from_mode(0o100)).unwrap();
    if fs::File::open(&identity).is_ok() {
        fs::set_permissions(&identity, fs::Permissions::from_mode(0o700)).unwrap();
        return;
    }
    let outputs: Vec<_> = ["init", "quickstart"]
        .into_iter()
        .map(|command| {
            let mut process = Command::new(env!("CARGO_BIN_EXE_twigpine"));
            process
                .arg(command)
                .arg("--dir")
                .arg(&identity)
                .args(["--node", &server.url()])
                .current_dir(dir.path());
            if command == "quickstart" {
                process.arg("--yes");
            }
            process.output()
        })
        .collect();
    fs::set_permissions(&identity, fs::Permissions::from_mode(0o700)).unwrap();
    for output in outputs {
        let output = output.unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(stderr.contains("failed to sync identity at"), "{stderr}");
    }
    registration.assert();
    assert_eq!(fs::read(path).unwrap(), pem.as_bytes());
}
