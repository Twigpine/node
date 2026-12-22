use super::*;
use crate::identity::cmd_new;
use crate::identity::tests::*;
use tempfile::TempDir;
use twigpine_core::identity::Keypair;

#[tokio::test]
async fn keygraft_revoke_does_not_require_the_next_key() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    let post = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(1)
        .create_async()
        .await;
    bind_keygraft_fixture(dir.path(), true);
    std::fs::remove_file(keygraft_store::next_path(dir.path())).unwrap();

    cmd_revoke(Some(dir.path().to_path_buf()), server.url())
        .await
        .unwrap();
    post.assert_async().await;
    let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    assert_eq!(current.envelopes.len(), 2);
    assert_eq!(current.published_records, 2);
}

#[tokio::test]
async fn keygraft_bind_republishes_a_published_log_to_another_node() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    let post = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(1)
        .create_async()
        .await;
    bind_keygraft_fixture(dir.path(), true);

    cmd_bind(Some(dir.path().to_path_buf()), server.url(), None)
        .await
        .unwrap();
    post.assert_async().await;
}

#[tokio::test]
async fn keygraft_bind_rotate_revoke_lifecycle_verifies() {
    use keygraft::crypto::aws_lc::AwsLcBackend;
    use keygraft::verify::{verify_log, VerifierConfig};

    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    let post = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(4)
        .create_async()
        .await;

    cmd_bind(Some(dir.path().to_path_buf()), server.url(), None)
        .await
        .unwrap();
    cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, false)
        .await
        .unwrap();
    cmd_revoke(Some(dir.path().to_path_buf()), server.url())
        .await
        .unwrap();
    post.assert_async().await;

    let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    assert_eq!(current.envelopes.len(), 3);
    assert_eq!(current.published_records, 3);
    assert!(!keygraft_store::pending_path(dir.path()).exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [
            keygraft_store::current_path(dir.path()),
            keygraft_store::next_path(dir.path()),
        ] {
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    let bytes: Vec<Vec<u8>> = current
        .envelopes
        .iter()
        .map(|envelope| envelope.as_bytes().to_vec())
        .collect();
    let refs: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
    let output = verify_log(
        &refs,
        &[],
        None,
        1_800_000_000,
        &VerifierConfig::default(),
        &AwsLcBackend,
    )
    .unwrap();
    assert!(output.revoked());
    assert_eq!(output.current_keys().len(), 2);
}

#[test]
fn recovery_key_creation_accepts_a_bare_relative_path() {
    let path = PathBuf::from(format!(
        "keygraft-recovery-test-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let did = Keypair::generate().did().to_string();
    let result = load_or_create_recovery_keys(&path, &did);
    let cleanup = std::fs::remove_file(&path);
    let recovery = result.unwrap();
    cleanup.unwrap();
    assert_eq!(recovery.did, did);
}

#[test]
fn recovery_key_creation_reuses_the_existing_file_in_nested_directories() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("safe/offline/recovery.json");
    let did = Keypair::generate().did().to_string();
    let original = load_or_create_recovery_keys(&path, &did).unwrap();
    let contents = std::fs::read(&path).unwrap();

    let reused = load_or_create_recovery_keys(&path, &did).unwrap();
    assert_eq!(
        keygraft_store::recovery_commitment(&original).unwrap(),
        keygraft_store::recovery_commitment(&reused).unwrap()
    );
    assert!(std::fs::read(&path).unwrap() == contents);
}

#[tokio::test]
async fn keygraft_bind_and_rotate_reject_recovery_paths_that_alias_state() {
    let dir = TempDir::new().unwrap();
    let identity_dir = Some(dir.path().to_path_buf());
    cmd_new(identity_dir.clone(), false).await.unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    let publish = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .create_async()
        .await;
    let next_path = dir.path().join("offline/../keygraft-next.json");
    let err = cmd_bind(identity_dir.clone(), server.url(), Some(next_path))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("must not alias"));
    assert!(!keygraft_store::next_path(dir.path()).exists());
    cmd_bind(identity_dir.clone(), server.url(), None)
        .await
        .unwrap();

    #[cfg(unix)]
    let pending_alias = {
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(dir.path(), &alias).unwrap();
        keygraft_store::pending_path(&alias)
    };
    #[cfg(not(unix))]
    let pending_alias = keygraft_store::pending_path(dir.path());
    let err = cmd_rotate(identity_dir, server.url(), Some(pending_alias), false)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("must not alias"));
    assert!(!keygraft_store::pending_path(dir.path()).exists());
    publish.assert_async().await;
}

#[tokio::test]
async fn keygraft_rotate_with_recovery_keys_replaces_the_commitment() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    let publish = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(4)
        .create_async()
        .await;
    let recovery_path = dir.path().join("offline").join("recovery.json");

    cmd_bind(Some(dir.path().to_path_buf()), server.url(), None)
        .await
        .unwrap();
    cmd_rotate(
        Some(dir.path().to_path_buf()),
        server.url(),
        Some(recovery_path.clone()),
        false,
    )
    .await
    .unwrap();
    cmd_bind(
        Some(dir.path().to_path_buf()),
        server.url(),
        Some(recovery_path.clone()),
    )
    .await
    .unwrap();
    publish.assert_async().await;

    assert!(recovery_path.exists());
    let recovery = keygraft_store::load_recovery_file(&recovery_path).unwrap();
    let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    let binding = keygraft::record::Envelope::parse(current.envelopes[0].as_bytes()).unwrap();
    let rotation = keygraft::record::Envelope::parse(current.envelopes[1].as_bytes()).unwrap();
    assert_eq!(binding.body.version, 0);
    assert_eq!(binding.body.recovery, None);
    assert_eq!(rotation.body.version, 1);
    assert_eq!(
        rotation.body.recovery.as_deref(),
        Some(
            keygraft_store::recovery_commitment(&recovery)
                .unwrap()
                .as_str()
        )
    );
}

#[tokio::test]
async fn keygraft_recovery_lifecycle_rotates_to_recovery_keys_and_signs_write() {
    use keygraft::crypto::aws_lc::AwsLcBackend;
    use keygraft::verify::{verify_log, VerifierConfig};

    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let mut server = mockito::Server::new_async().await;
    let kp = load_keypair_from_dir(Some(dir.path())).unwrap();
    let did = kp.did().to_string();
    let publish = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(2)
        .create_async()
        .await;
    let write = server
        .mock("POST", "/write")
        .match_header(
            "signature-input",
            mockito::Matcher::Regex(r#"alg="ml-dsa-65""#.to_string()),
        )
        .with_status(200)
        .expect(1)
        .create_async()
        .await;
    let recovery_dir = dir.path().join("offline");
    std::fs::create_dir(&recovery_dir).unwrap();
    let recovery_path = recovery_dir.join("keygraft-recovery.json");

    cmd_bind(
        Some(dir.path().to_path_buf()),
        server.url(),
        Some(recovery_path.clone()),
    )
    .await
    .unwrap();
    assert!(recovery_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&recovery_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let recovery = keygraft_store::load_recovery_file(&recovery_path).unwrap();
    let recovery_keys = recovery.keys.public_key_strings().unwrap();
    let bound = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    let original_keys = bound.keys.public_key_strings().unwrap();
    assert_ne!(original_keys, recovery_keys);
    let binding = keygraft::record::Envelope::parse(bound.envelopes[0].as_bytes()).unwrap();
    assert_eq!(binding.body.version, 1);
    assert_eq!(
        binding.body.recovery.as_deref(),
        Some(
            keygraft_store::recovery_commitment(&recovery)
                .unwrap()
                .as_str()
        )
    );

    let published = keygraft_store::load_current(dir.path())
        .unwrap()
        .unwrap()
        .envelopes;
    let fetch = mock_keygraft_fetch(&mut server, &did, &published).await;
    cmd_recover(
        recovery_path.clone(),
        Some(dir.path().to_path_buf()),
        server.url(),
    )
    .await
    .unwrap();
    publish.assert_async().await;
    fetch.assert_async().await;

    let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    assert_eq!(current.envelopes.len(), 2);
    assert_eq!(current.published_records, 2);
    assert!(!keygraft_store::pending_path(dir.path()).exists());
    assert_eq!(current.keys.public_key_strings().unwrap(), recovery_keys);
    let recovery_record =
        keygraft::record::Envelope::parse(current.envelopes[1].as_bytes()).unwrap();
    assert_eq!(
        recovery_record.body.record_type,
        keygraft::crypto::SignatureType::Recovery
    );
    assert_eq!(recovery_record.body.version, 1);
    assert_eq!(recovery_record.body.keys, recovery_keys);
    let next = keygraft_store::load_next(dir.path()).unwrap().unwrap();
    assert_eq!(
        recovery_record.body.next.as_deref(),
        Some(keygraft_store::next_commitment(&next).unwrap().as_str())
    );

    let bytes: Vec<Vec<u8>> = current
        .envelopes
        .iter()
        .map(|envelope| envelope.as_bytes().to_vec())
        .collect();
    let refs: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
    let output = verify_log(
        &refs,
        &[],
        None,
        1_800_000_000,
        &VerifierConfig::default(),
        &AwsLcBackend,
    )
    .unwrap();
    assert_eq!(
        output
            .current_keys()
            .iter()
            .map(|key| key.multibase().to_owned())
            .collect::<Vec<_>>(),
        recovery_keys
    );

    let client = crate::http::NodeClient::new(server.url(), Some(kp));
    let response = client.post("/write", b"{}").await.unwrap();
    assert_eq!(response.status(), 200);
    write.assert_async().await;
}

#[tokio::test]
async fn keygraft_rotate_rejects_reusing_the_binding_recovery_commitment() {
    let dir = TempDir::new().unwrap();
    let identity_dir = Some(dir.path().to_path_buf());
    cmd_new(identity_dir.clone(), false).await.unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    let publish = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(2)
        .create_async()
        .await;
    let recovery_path = dir.path().join("keygraft-recovery.json");
    cmd_bind(
        identity_dir.clone(),
        server.url(),
        Some(recovery_path.clone()),
    )
    .await
    .unwrap();
    let binding = keygraft_store::load_current(dir.path()).unwrap().unwrap();

    let err = cmd_rotate(identity_dir, server.url(), Some(recovery_path), false)
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "recovery keys have already been published; use a fresh recovery key file"
    );
    let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    assert_eq!(current.envelopes, binding.envelopes);
    assert!(!keygraft_store::pending_path(dir.path()).exists());
    publish.assert_async().await;
}

#[tokio::test]
async fn keygraft_rotate_rejects_recovery_keys_that_were_already_published() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    let publish = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(2)
        .create_async()
        .await;
    let recovery_path = dir.path().join("keygraft-recovery.json");
    cmd_bind(
        Some(dir.path().to_path_buf()),
        server.url(),
        Some(recovery_path.clone()),
    )
    .await
    .unwrap();
    let published = keygraft_store::load_current(dir.path())
        .unwrap()
        .unwrap()
        .envelopes;
    mock_keygraft_fetch(&mut server, &did, &published).await;
    cmd_recover(
        recovery_path.clone(),
        Some(dir.path().to_path_buf()),
        server.url(),
    )
    .await
    .unwrap();
    publish.assert_async().await;

    let err = cmd_rotate(
        Some(dir.path().to_path_buf()),
        server.url(),
        Some(recovery_path),
        false,
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("recovery keys have already been published"),
        "{err:#}"
    );
    let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    assert_eq!(current.envelopes.len(), 2);
    assert!(!keygraft_store::pending_path(dir.path()).exists());
}

#[tokio::test]
async fn keygraft_rotate_preserves_the_recovery_commitment() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    let publish = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(3)
        .create_async()
        .await;
    let recovery_path = dir.path().join("keygraft-recovery.json");

    cmd_bind(
        Some(dir.path().to_path_buf()),
        server.url(),
        Some(recovery_path),
    )
    .await
    .unwrap();
    cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, false)
        .await
        .unwrap();
    publish.assert_async().await;

    let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    let binding = keygraft::record::Envelope::parse(current.envelopes[0].as_bytes()).unwrap();
    let rotation = keygraft::record::Envelope::parse(current.envelopes[1].as_bytes()).unwrap();
    assert_eq!(rotation.body.version, 1);
    assert_eq!(rotation.body.recovery, binding.body.recovery);
}

#[tokio::test]
async fn keygraft_recover_rejects_keys_that_do_not_match_the_commitment() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    let publish = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(1)
        .create_async()
        .await;
    let recovery_path = dir.path().join("keygraft-recovery.json");
    cmd_bind(
        Some(dir.path().to_path_buf()),
        server.url(),
        Some(recovery_path),
    )
    .await
    .unwrap();
    publish.assert_async().await;

    let published = keygraft_store::load_current(dir.path())
        .unwrap()
        .unwrap()
        .envelopes;
    mock_keygraft_fetch(&mut server, &did, &published).await;
    let wrong_path = dir.path().join("wrong-recovery.json");
    let wrong = keygraft_store::RecoveryKeygraft::new(
        did,
        keygraft_store::KeyMaterial::generate().unwrap(),
    );
    keygraft_store::store_new_recovery_file(&wrong_path, &wrong).unwrap();
    let err = cmd_recover(wrong_path, Some(dir.path().to_path_buf()), server.url())
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("does not match the latest recovery commitment"),
        "{err:#}"
    );

    let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    assert_eq!(current.envelopes.len(), 1);
    assert!(!keygraft_store::pending_path(dir.path()).exists());
}

#[tokio::test]
async fn keygraft_recover_works_without_local_identity_or_state() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    let publish = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(3)
        .create_async()
        .await;
    let offline = TempDir::new().unwrap();
    let recovery_path = offline.path().join("keygraft-recovery.json");
    cmd_bind(
        Some(dir.path().to_path_buf()),
        server.url(),
        Some(recovery_path.clone()),
    )
    .await
    .unwrap();

    let envelopes = keygraft_store::load_current(dir.path())
        .unwrap()
        .unwrap()
        .envelopes;
    let fetch = mock_keygraft_fetch(&mut server, &did, &envelopes).await;

    // The disaster case recovery exists for: a fresh directory holding
    // neither identity.pem nor the keygraft store.
    let fresh = TempDir::new().unwrap();
    cmd_recover(
        recovery_path.clone(),
        Some(fresh.path().to_path_buf()),
        server.url(),
    )
    .await
    .unwrap();
    fetch.assert_async().await;

    let recovery = keygraft_store::load_recovery_file(&recovery_path).unwrap();
    let current = keygraft_store::load_current(fresh.path()).unwrap().unwrap();
    assert_eq!(current.envelopes.len(), 2);
    assert_eq!(current.published_records, 2);
    assert_eq!(current.did, did);
    assert_eq!(
        current.keys.public_key_strings().unwrap(),
        recovery.keys.public_key_strings().unwrap()
    );
    let record = keygraft::record::Envelope::parse(current.envelopes[1].as_bytes()).unwrap();
    assert_eq!(
        record.body.record_type,
        keygraft::crypto::SignatureType::Recovery
    );
    assert!(keygraft_store::load_next(fresh.path()).unwrap().is_some());
    assert!(!keygraft_store::pending_path(fresh.path()).exists());
    assert!(!fresh.path().join("identity.pem").exists());
    cmd_revoke(Some(fresh.path().to_path_buf()), server.url())
        .await
        .unwrap();
    publish.assert_async().await;
    let revoked = keygraft_store::load_current(fresh.path()).unwrap().unwrap();
    assert_eq!(revoked.envelopes.len(), 3);
    assert_eq!(revoked.published_records, 3);
    assert_eq!(
        keygraft_store::last_envelope(&revoked.envelopes)
            .unwrap()
            .body
            .record_type,
        keygraft::crypto::SignatureType::Revocation
    );
}

#[tokio::test]
async fn keygraft_recover_rejects_a_recovery_file_for_the_wrong_identity() {
    // identity.pem is present and names a different DID than the recovery
    // file: the file is not this identity's, and the mismatch must stop
    // the recovery rather than silently adopting the recovery file's DID.
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let server = mockito::Server::new_async().await;
    let other = Keypair::generate().did().to_string();
    let offline = TempDir::new().unwrap();
    let recovery_path = offline.path().join("keygraft-recovery.json");
    let recovery = keygraft_store::RecoveryKeygraft::new(
        other,
        keygraft_store::KeyMaterial::generate().unwrap(),
    );
    keygraft_store::store_new_recovery_file(&recovery_path, &recovery).unwrap();

    let err = cmd_recover(recovery_path, Some(dir.path().to_path_buf()), server.url())
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("belongs to a different DID"),
        "{err:#}"
    );
    assert!(!keygraft_store::pending_path(dir.path()).exists());
}

#[tokio::test]
async fn keygraft_recover_bails_on_a_revoked_identity() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(2)
        .create_async()
        .await;
    let offline = TempDir::new().unwrap();
    let recovery_path = offline.path().join("keygraft-recovery.json");
    cmd_bind(
        Some(dir.path().to_path_buf()),
        server.url(),
        Some(recovery_path.clone()),
    )
    .await
    .unwrap();
    cmd_revoke(Some(dir.path().to_path_buf()), server.url())
        .await
        .unwrap();

    let envelopes = keygraft_store::load_current(dir.path())
        .unwrap()
        .unwrap()
        .envelopes;
    mock_keygraft_fetch(&mut server, &did, &envelopes).await;
    let err = cmd_recover(recovery_path, Some(dir.path().to_path_buf()), server.url())
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("revoked"), "{err:#}");
    assert!(!keygraft_store::pending_path(dir.path()).exists());
}

#[tokio::test]
async fn keygraft_recover_keeps_a_verified_local_extension_without_operational_keys() {
    let dir = TempDir::new().unwrap();
    let identity_dir = Some(dir.path().to_path_buf());
    cmd_new(identity_dir.clone(), false).await.unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    let publish = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(4)
        .create_async()
        .await;
    let recovery_path = dir.path().join("recovery.json");
    cmd_bind(
        identity_dir.clone(),
        server.url(),
        Some(recovery_path.clone()),
    )
    .await
    .unwrap();
    cmd_rotate(identity_dir.clone(), server.url(), None, false)
        .await
        .unwrap();
    let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    let path = keygraft_store::current_path(dir.path());
    let mut cached: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    cached.as_object_mut().unwrap().remove("keys");
    fs::write(path, cached.to_string()).unwrap();
    let respelled_binding = format!(" {}\n", current.envelopes[0]);
    let fetch = mock_keygraft_fetch(&mut server, &did, &[respelled_binding]).await;

    cmd_recover(recovery_path, identity_dir, server.url())
        .await
        .unwrap();
    publish.assert_async().await;
    fetch.assert_async().await;
    let recovered = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    assert_eq!(recovered.envelopes.len(), 3);
    assert!(recovered.envelopes.starts_with(&current.envelopes));
    verify_chain(&recovered.envelopes).unwrap();
}

#[tokio::test]
async fn keygraft_recover_refuses_an_invalid_longer_local_chain() {
    let dir = TempDir::new().unwrap();
    let identity_dir = Some(dir.path().to_path_buf());
    cmd_new(identity_dir.clone(), false).await.unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    let publish = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(3)
        .create_async()
        .await;
    let recovery_path = dir.path().join("keygraft-recovery.json");
    cmd_bind(
        identity_dir.clone(),
        server.url(),
        Some(recovery_path.clone()),
    )
    .await
    .unwrap();
    cmd_rotate(identity_dir.clone(), server.url(), None, false)
        .await
        .unwrap();

    let mut current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    verify_chain(&current.envelopes).unwrap();
    let mut rotation: serde_json::Value = serde_json::from_str(&current.envelopes[1]).unwrap();
    let mut sig = rotation["sigs"][0]["sig"].as_str().unwrap().to_owned();
    sig.replace_range(..1, if sig.starts_with('A') { "B" } else { "A" });
    rotation["sigs"][0]["sig"] = sig.into();
    current.envelopes[1] = rotation.to_string();
    keygraft_store::store_current(dir.path(), &current).unwrap();
    assert!(verify_chain(&current.envelopes).is_err());
    let fetch = mock_keygraft_fetch(&mut server, &did, &current.envelopes[..1]).await;

    let err = cmd_recover(recovery_path, identity_dir, server.url())
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("longer local keygraft log failed verification"),
        "{err:#}"
    );
    publish.assert_async().await;
    fetch.assert_async().await;
    assert!(!keygraft_store::pending_path(dir.path()).exists());
}

#[tokio::test]
async fn keygraft_recover_and_abandon_refuse_plaintext_remote_log_fetches() {
    let dir = TempDir::new().unwrap();
    let (_server, did, _base) = deadlocked_rotation_fixture(dir.path()).await;
    let pending = keygraft_store::load_pending(dir.path()).unwrap().unwrap();
    let offline = TempDir::new().unwrap();
    let recovery_path = offline.path().join("keygraft-recovery.json");
    load_or_create_recovery_keys(&recovery_path, &did).unwrap();

    let _env = crate::identity::test_env::set_insecure_http(None);
    let remote = "http://keygraft-fetch.invalid";
    let err = abandon_pending_rotation(remote, &pending)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("plaintext http"), "{err:#}");
    let err = cmd_recover(
        recovery_path,
        Some(offline.path().to_path_buf()),
        remote.to_owned(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("plaintext http"), "{err:#}");
}

#[tokio::test]
async fn keygraft_rotate_without_recovery_keys_stays_version_zero() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(3)
        .create_async()
        .await;

    cmd_bind(Some(dir.path().to_path_buf()), server.url(), None)
        .await
        .unwrap();
    cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, false)
        .await
        .unwrap();

    let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    assert_eq!(current.envelopes.len(), 2);
    let binding = keygraft::record::Envelope::parse(current.envelopes[0].as_bytes()).unwrap();
    let rotation = keygraft::record::Envelope::parse(current.envelopes[1].as_bytes()).unwrap();
    assert_eq!(binding.body.version, 0);
    // A chain that never committed recovery keys must stay on version 0:
    // writing version 1 records into it would break keygraft 0.1 verifiers
    // for no gain.
    assert_eq!(rotation.body.version, 0);
    assert!(rotation.body.recovery.is_none());
}

#[tokio::test]
async fn keygraft_recover_keeps_pending_state_when_publish_fails() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(1)
        .create_async()
        .await;
    let offline = TempDir::new().unwrap();
    let recovery_path = offline.path().join("keygraft-recovery.json");
    cmd_bind(
        Some(dir.path().to_path_buf()),
        server.url(),
        Some(recovery_path.clone()),
    )
    .await
    .unwrap();

    let envelopes = keygraft_store::load_current(dir.path())
        .unwrap()
        .unwrap()
        .envelopes;
    mock_keygraft_fetch(&mut server, &did, &envelopes).await;
    // The satisfied 200 mock above has no missing hits, so mockito prefers
    // this unmet one for the recovery's publish.
    server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(500)
        .with_body(r#"{"message":"database unavailable"}"#)
        .expect(1)
        .create_async()
        .await;

    let fresh = TempDir::new().unwrap();
    let err = cmd_recover(
        recovery_path.clone(),
        Some(fresh.path().to_path_buf()),
        server.url(),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("node rejected keygraft identity log"),
        "{err:#}"
    );
    // The signed recovery record survives locally as a pending rotation,
    // and no half-written current file was left behind.
    assert!(keygraft_store::pending_path(fresh.path()).exists());
    assert!(keygraft_store::load_current(fresh.path())
        .unwrap()
        .is_none());

    // `rotate` finishes the pending recovery once the node is healthy.
    server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(1)
        .create_async()
        .await;
    cmd_rotate(Some(fresh.path().to_path_buf()), server.url(), None, false)
        .await
        .unwrap();
    let current = keygraft_store::load_current(fresh.path()).unwrap().unwrap();
    assert_eq!(current.envelopes.len(), 2);
    assert_eq!(current.published_records, 2);
    assert!(!keygraft_store::pending_path(fresh.path()).exists());
}

/// Bind, then rotate against a node that durably rejects the rotation's
/// publish, leaving a pending rotation behind. Returns the server, the
/// base chain as the node committed it, and the recovery-less fixture dir.
async fn deadlocked_rotation_fixture(dir: &Path) -> (mockito::ServerGuard, String, Vec<String>) {
    cmd_new(Some(dir.to_path_buf()), false).await.unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir)).unwrap().did().to_string();
    server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(2)
        .create_async()
        .await;
    cmd_bind(Some(dir.to_path_buf()), server.url(), None)
        .await
        .unwrap();
    let base = keygraft_store::load_current(dir)
        .unwrap()
        .unwrap()
        .envelopes;

    // The satisfied 200 mock has no missing hits, so mockito prefers this
    // unmet rejection for the rotation's finalize publish.
    server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(400)
        .with_body(r#"{"error_code":"KG_FORK","message":"conflicting record"}"#)
        .expect(1)
        .create_async()
        .await;
    let err = cmd_rotate(Some(dir.to_path_buf()), server.url(), None, false)
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("node rejected keygraft identity log"),
        "{err:#}"
    );
    assert!(keygraft_store::pending_path(dir).exists());
    (server, did, base)
}

#[tokio::test]
async fn keygraft_rotate_creates_and_locks_a_missing_identity_directory() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("identity");

    let err = cmd_rotate(Some(dir.clone()), "http://127.0.0.1".into(), None, false)
        .await
        .unwrap_err();
    assert!(err
        .to_string()
        .contains("no identity found and no keygraft binding exists"));
    assert!(dir.join(KEYGRAFT_LOCK_FILE).is_file());
}

#[tokio::test]
async fn keygraft_rotate_abandon_discards_an_uncommitted_pending_rotation() {
    let dir = TempDir::new().unwrap();
    let (mut server, did, base) = deadlocked_rotation_fixture(dir.path()).await;
    let respelled_base: Vec<_> = base
        .iter()
        .map(|envelope| format!(" {envelope}\n"))
        .collect();
    mock_keygraft_fetch(&mut server, &did, &respelled_base).await;

    cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, true)
        .await
        .unwrap();
    assert!(!keygraft_store::pending_path(dir.path()).exists());
    // The pre-rotation state is untouched, so a fresh rotation can be
    // signed from it.
    let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    assert_eq!(current.envelopes.len(), 1);
}

#[tokio::test]
async fn keygraft_rotate_abandon_refuses_an_empty_pending_journal() {
    let dir = TempDir::new().unwrap();
    let (mut server, did, base) = deadlocked_rotation_fixture(dir.path()).await;
    let path = keygraft_store::pending_path(dir.path());
    let mut pending: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    pending["current"]["envelopes"] = serde_json::json!([]);
    fs::write(&path, pending.to_string()).unwrap();
    let fetch = server
        .mock(
            "GET",
            format!(
                "/api/v1/identity/{}/keygraft",
                crate::http::path_segment(&did).unwrap()
            )
            .as_str(),
        )
        .with_status(200)
        .with_body(serde_json::to_string(&base).unwrap())
        .expect(0)
        .create_async()
        .await;
    let err = cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, true)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("invalid keygraft pending journal"));
    fetch.assert_async().await;
    assert!(path.exists());
}

#[tokio::test]
async fn keygraft_rotate_abandon_reports_a_missing_published_log() {
    let dir = TempDir::new().unwrap();
    let (mut server, did, _base) = deadlocked_rotation_fixture(dir.path()).await;
    let segment = crate::http::path_segment(&did).unwrap();
    let missing = server
        .mock(
            "GET",
            format!("/api/v1/identity/{segment}/keygraft").as_str(),
        )
        .with_status(404)
        .create_async()
        .await;
    let err = cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, true)
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("the node has no published keygraft log for {did}")
    );
    missing.assert_async().await;
    assert!(keygraft_store::pending_path(dir.path()).exists());
}

#[tokio::test]
async fn keygraft_rotate_abandon_refuses_when_the_rotation_is_committed() {
    let dir = TempDir::new().unwrap();
    let (mut server, did, _base) = deadlocked_rotation_fixture(dir.path()).await;
    // The node's chain already carries the pending record: abandoning
    // would strand local state behind it and fork the identity on the next
    // rotation.
    let committed = keygraft_store::load_pending(dir.path())
        .unwrap()
        .unwrap()
        .current
        .envelopes;
    mock_keygraft_fetch(&mut server, &did, &committed).await;

    let err = cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, true)
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("cannot be abandoned"),
        "{err:#}"
    );
    assert!(keygraft_store::pending_path(dir.path()).exists());
}

#[tokio::test]
async fn keygraft_rotate_abandon_refuses_a_diverged_node_chain() {
    let dir = TempDir::new().unwrap();
    let (mut server, did, _base) = deadlocked_rotation_fixture(dir.path()).await;
    // A valid chain of the same length but different content: a rival
    // binding signed by the same root keys with a different next
    // commitment. Neither finish nor discard is safe against a forked
    // base, so the command must refuse rather than pick a side.
    let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    let rival_next = keygraft_store::NextKeygraft::new(
        did.clone(),
        keygraft_store::KeyMaterial::generate().unwrap(),
    );
    let rival = keygraft_store::sign_record_with_version(
        keygraft::crypto::SignatureType::Binding,
        &did,
        0,
        None,
        &current.keys,
        Some(&keygraft_store::next_commitment(&rival_next).unwrap()),
        None,
        0,
    )
    .unwrap();
    assert_ne!(rival, current.envelopes[0]);
    mock_keygraft_fetch(&mut server, &did, &[rival]).await;

    let err = cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, true)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("histories diverge"), "{err:#}");
    assert!(keygraft_store::pending_path(dir.path()).exists());
}

#[tokio::test]
async fn keygraft_rotate_abandon_without_a_pending_rotation_is_an_error() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let server = mockito::Server::new_async().await;
    let err = cmd_rotate(Some(dir.path().to_path_buf()), server.url(), None, true)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("nothing to abandon"), "{err:#}");
}

#[tokio::test]
async fn keygraft_recover_rejects_a_valid_chain_for_the_wrong_did() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(1)
        .create_async()
        .await;
    let offline = TempDir::new().unwrap();
    let recovery_path = offline.path().join("keygraft-recovery.json");
    cmd_bind(
        Some(dir.path().to_path_buf()),
        server.url(),
        Some(recovery_path.clone()),
    )
    .await
    .unwrap();

    // A hostile or misconfigured node serves a valid chain for a different
    // identity, with the victim's recovery commitment copied in so the
    // commitment check alone would pass. The DID check is what stops the
    // recovery record from being signed over the foreign chain.
    let recovery = keygraft_store::load_recovery_file(&recovery_path).unwrap();
    let foreign = Keypair::generate();
    let foreign_keys =
        keygraft_store::KeyMaterial::for_root_ed25519(&foreign.to_seed()[..]).unwrap();
    let foreign_next = keygraft_store::NextKeygraft::new(
        foreign.did().to_string(),
        keygraft_store::KeyMaterial::generate().unwrap(),
    );
    let foreign_binding = keygraft_store::sign_record_with_version(
        keygraft::crypto::SignatureType::Binding,
        &foreign.did().to_string(),
        0,
        None,
        &foreign_keys,
        Some(&keygraft_store::next_commitment(&foreign_next).unwrap()),
        Some(&keygraft_store::recovery_commitment(&recovery).unwrap()),
        1,
    )
    .unwrap();
    mock_keygraft_fetch(&mut server, &did, &[foreign_binding]).await;

    let fresh = TempDir::new().unwrap();
    let err = cmd_recover(
        recovery_path,
        Some(fresh.path().to_path_buf()),
        server.url(),
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("different DID"), "{err:#}");
    assert!(!keygraft_store::pending_path(fresh.path()).exists());
}

#[tokio::test]
async fn keygraft_bind_reposts_an_unpublished_existing_binding() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let mut server = mockito::Server::new_async().await;
    let did = load_keypair_from_dir(Some(dir.path()))
        .unwrap()
        .did()
        .to_string();
    let post = server
        .mock("POST", "/api/v1/identity/keygraft")
        .with_status(200)
        .with_body(format!(r#"{{"did":"{did}"}}"#))
        .expect(2)
        .create_async()
        .await;

    cmd_bind(Some(dir.path().to_path_buf()), server.url(), None)
        .await
        .unwrap();
    let mut current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    current.published_records = 0;
    keygraft_store::store_current(dir.path(), &current).unwrap();
    cmd_bind(Some(dir.path().to_path_buf()), server.url(), None)
        .await
        .unwrap();
    post.assert_async().await;

    let current = keygraft_store::load_current(dir.path()).unwrap().unwrap();
    assert_eq!(current.envelopes.len(), 1);
    assert_eq!(current.published_records, 1);
}
