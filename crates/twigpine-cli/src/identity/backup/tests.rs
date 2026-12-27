use super::*;
use crate::identity::tests::*;
use crate::identity::{cmd_new, load_keypair_from_dir};
use tempfile::TempDir;

#[tokio::test]
async fn test_cmd_restore_success() {
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();

    // Create an identity and back it up
    cmd_new(Some(src_dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let backup_path = src_dir.path().join("identity.pem.bak");
    cmd_backup(
        Some(backup_path.clone()),
        Some(src_dir.path().to_path_buf()),
    )
    .await
    .unwrap();

    // Restore to a fresh directory
    cmd_restore(backup_path, Some(dst_dir.path().to_path_buf()), false)
        .await
        .unwrap();

    // The restored DID should match the original
    let orig = load_keypair_from_dir(Some(src_dir.path())).unwrap();
    let restored = load_keypair_from_dir(Some(dst_dir.path())).unwrap();
    assert_eq!(orig.did(), restored.did());
}

#[tokio::test]
async fn test_backup_restore_round_trips_keygraft_state() {
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    cmd_new(Some(src_dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let kp = bind_keygraft_fixture(src_dir.path(), true);

    let backup_path = src_dir.path().join("identity.backup.json");
    cmd_backup(
        Some(backup_path.clone()),
        Some(src_dir.path().to_path_buf()),
    )
    .await
    .unwrap();

    // Restore on a host that never had the keygraft sidecars.
    cmd_restore(backup_path, Some(dst_dir.path().to_path_buf()), false)
        .await
        .unwrap();

    let restored = load_keypair_from_dir(Some(dst_dir.path())).unwrap();
    assert_eq!(kp.did(), restored.did());
    let current = crate::keygraft_store::load_current(dst_dir.path())
        .unwrap()
        .expect("keygraft current state restored");
    let next = crate::keygraft_store::load_next(dst_dir.path())
        .unwrap()
        .expect("keygraft next state restored");
    crate::keygraft_store::validate_current(&current).unwrap();
    crate::keygraft_store::validate_next(&next).unwrap();
    assert_eq!(current.did, kp.did().to_string());
    assert_eq!(next.did, kp.did().to_string());
    // The PQ signing path requires a fully published binding for this DID.
    assert_eq!(current.published_records, current.envelopes.len());
}

#[tokio::test]
async fn test_restore_legacy_pem_backup_removes_stale_keygraft_state() {
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    cmd_new(Some(src_dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let pem = std::fs::read_to_string(src_dir.path().join("identity.pem")).unwrap();
    let legacy = src_dir.path().join("legacy.pem.bak");
    std::fs::write(&legacy, pem).unwrap();

    // Stale keygraft state from a different identity sits at the target.
    cmd_new(Some(dst_dir.path().to_path_buf()), false)
        .await
        .unwrap();
    bind_keygraft_fixture(dst_dir.path(), true);

    let mut input = std::io::Cursor::new(b"y\n");
    cmd_restore_with_reader(
        legacy,
        Some(dst_dir.path().to_path_buf()),
        false,
        &mut input,
    )
    .await
    .unwrap();

    assert!(crate::keygraft_store::load_current(dst_dir.path())
        .unwrap()
        .is_none());
    assert!(crate::keygraft_store::load_next(dst_dir.path())
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn test_restore_legacy_pem_preserves_matching_keygraft_state() {
    let dir = TempDir::new().unwrap();
    cmd_new(Some(dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let kp = bind_keygraft_fixture(dir.path(), true);
    let pem = std::fs::read_to_string(dir.path().join("identity.pem")).unwrap();
    let legacy = dir.path().join("legacy.pem.bak");
    std::fs::write(&legacy, pem).unwrap();

    let mut input = std::io::Cursor::new(b"y\n");
    cmd_restore_with_reader(legacy, Some(dir.path().to_path_buf()), false, &mut input)
        .await
        .unwrap();

    let current = crate::keygraft_store::load_current(dir.path())
        .unwrap()
        .expect("matching keygraft state kept");
    assert_eq!(current.did, kp.did().to_string());
    assert!(crate::keygraft_store::load_next(dir.path())
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn test_restore_versioned_bundle_drops_an_omitted_pending_journal() {
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    cmd_new(Some(src_dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let kp = bind_keygraft_fixture(src_dir.path(), true);
    let backup_path = src_dir.path().join("identity.backup.json");
    cmd_backup(
        Some(backup_path.clone()),
        Some(src_dir.path().to_path_buf()),
    )
    .await
    .unwrap();

    cmd_restore(
        backup_path.clone(),
        Some(dst_dir.path().to_path_buf()),
        false,
    )
    .await
    .unwrap();

    // The destination holds an in-flight rotation the bundle does not.
    let current = crate::keygraft_store::load_current(dst_dir.path())
        .unwrap()
        .unwrap();
    let next = crate::keygraft_store::load_next(dst_dir.path())
        .unwrap()
        .unwrap();
    let pending = crate::keygraft_store::PendingRotation::new(kp.did().to_string(), current, next);
    crate::keygraft_store::store_pending(dst_dir.path(), &pending).unwrap();

    let mut input = std::io::Cursor::new(b"y\n");
    cmd_restore_with_reader(
        backup_path,
        Some(dst_dir.path().to_path_buf()),
        false,
        &mut input,
    )
    .await
    .unwrap();

    // A versioned bundle is authoritative: keeping the obsolete journal
    // would publish a shorter log on the next rotate.
    assert!(!crate::keygraft_store::pending_path(dst_dir.path()).exists());
    assert!(crate::keygraft_store::load_current(dst_dir.path())
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn test_restore_rejects_a_malformed_keygraft_component_before_writing() {
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    cmd_new(Some(src_dir.path().to_path_buf()), false)
        .await
        .unwrap();
    cmd_new(Some(dst_dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let original_did = load_keypair_from_dir(Some(dst_dir.path())).unwrap().did();
    let pem = std::fs::read_to_string(src_dir.path().join("identity.pem")).unwrap();
    let bundle = IdentityBackup {
        schema: BACKUP_SCHEMA.to_owned(),
        identity_pem: pem,
        keygraft_current: Some("{}".to_owned()),
        keygraft_next: None,
        keygraft_pending: None,
    };
    let backup = src_dir.path().join("bad.backup.json");
    std::fs::write(&backup, serde_json::to_vec(&bundle).unwrap()).unwrap();

    let mut input = std::io::Cursor::new(b"y\n");
    let err = cmd_restore_with_reader(
        backup,
        Some(dst_dir.path().to_path_buf()),
        false,
        &mut input,
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("keygraft current state"));
    // The destination PEM is untouched.
    assert_eq!(
        load_keypair_from_dir(Some(dst_dir.path())).unwrap().did(),
        original_did
    );
}

#[tokio::test]
async fn test_restore_preflights_non_file_destinations() {
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    cmd_new(Some(src_dir.path().to_path_buf()), false)
        .await
        .unwrap();
    cmd_new(Some(dst_dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let original_did = load_keypair_from_dir(Some(dst_dir.path())).unwrap().did();
    // A directory where keygraft-pq.json should be: removal would fail
    // after the PEM had already been replaced.
    std::fs::create_dir(dst_dir.path().join("keygraft-pq.json")).unwrap();
    let pem = std::fs::read_to_string(src_dir.path().join("identity.pem")).unwrap();
    let legacy = src_dir.path().join("legacy.pem.bak");
    std::fs::write(&legacy, pem).unwrap();

    let mut input = std::io::Cursor::new(b"y\n");
    let err = cmd_restore_with_reader(
        legacy,
        Some(dst_dir.path().to_path_buf()),
        false,
        &mut input,
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("not a regular file"));
    assert_eq!(
        load_keypair_from_dir(Some(dst_dir.path())).unwrap().did(),
        original_did
    );
}

#[tokio::test]
async fn test_restore_rejects_an_oversized_keygraft_component_before_writing() {
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    cmd_new(Some(src_dir.path().to_path_buf()), false)
        .await
        .unwrap();
    cmd_new(Some(dst_dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let original_did = load_keypair_from_dir(Some(dst_dir.path())).unwrap().did();
    let pem = std::fs::read_to_string(src_dir.path().join("identity.pem")).unwrap();
    bind_keygraft_fixture(src_dir.path(), true);
    let mut current =
        std::fs::read_to_string(crate::keygraft_store::current_path(src_dir.path())).unwrap();
    // Whitespace padding still parses, but the component is over the
    // store's bound and the next lifecycle read would reject it.
    current.push_str(&" ".repeat(crate::keygraft_store::MAX_PUBLISH_BYTES + 1 - current.len()));
    let bundle = IdentityBackup {
        schema: BACKUP_SCHEMA.to_owned(),
        identity_pem: pem,
        keygraft_current: Some(current),
        keygraft_next: None,
        keygraft_pending: None,
    };
    let backup = src_dir.path().join("oversized.backup.json");
    std::fs::write(&backup, serde_json::to_vec(&bundle).unwrap()).unwrap();

    let mut input = std::io::Cursor::new(b"y\n");
    let err = cmd_restore_with_reader(
        backup,
        Some(dst_dir.path().to_path_buf()),
        false,
        &mut input,
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("10 MiB"), "{err:#}");
    // The destination PEM is untouched.
    assert_eq!(
        load_keypair_from_dir(Some(dst_dir.path())).unwrap().did(),
        original_did
    );
}

#[tokio::test]
async fn test_cmd_restore_invalid_pem_fails() {
    let dir = TempDir::new().unwrap();
    let bad_pem = dir.path().join("bad.pem");
    std::fs::write(&bad_pem, b"this is not a valid PEM file").unwrap();

    let err = cmd_restore(bad_pem, Some(dir.path().to_path_buf()), false).await;
    assert!(err.is_err());
    assert!(err.unwrap_err().to_string().contains("valid identity PEM"));
}

#[tokio::test]
async fn test_cmd_restore_missing_file_fails() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("does_not_exist.pem");

    let err = cmd_restore(missing, Some(dir.path().to_path_buf()), false).await;
    assert!(err.is_err());
    assert!(err.unwrap_err().to_string().contains("backup file"));
}

#[tokio::test]
async fn test_cmd_restore_force_overwrites_on_confirm() {
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();

    cmd_new(Some(src_dir.path().to_path_buf()), false)
        .await
        .unwrap();
    cmd_new(Some(dst_dir.path().to_path_buf()), false)
        .await
        .unwrap();

    let backup = src_dir.path().join("identity.pem.bak");
    cmd_backup(Some(backup.clone()), Some(src_dir.path().to_path_buf()))
        .await
        .unwrap();

    // Simulate user typing "y" at the --force prompt
    let mut reader = std::io::Cursor::new(b"y\n");
    cmd_restore_with_reader(
        backup,
        Some(dst_dir.path().to_path_buf()),
        true,
        &mut reader,
    )
    .await
    .unwrap();

    let src_kp = load_keypair_from_dir(Some(src_dir.path())).unwrap();
    let dst_kp = load_keypair_from_dir(Some(dst_dir.path())).unwrap();
    assert_eq!(src_kp.did(), dst_kp.did());
}

#[tokio::test]
async fn test_cmd_restore_force_aborts_on_n() {
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();

    cmd_new(Some(src_dir.path().to_path_buf()), false)
        .await
        .unwrap();
    cmd_new(Some(dst_dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let original_did = load_keypair_from_dir(Some(dst_dir.path())).unwrap().did();

    let backup = src_dir.path().join("identity.pem.bak");
    cmd_backup(Some(backup.clone()), Some(src_dir.path().to_path_buf()))
        .await
        .unwrap();

    // Simulate user typing "n" — should abort
    let mut reader = std::io::Cursor::new(b"n\n");
    cmd_restore_with_reader(
        backup,
        Some(dst_dir.path().to_path_buf()),
        true,
        &mut reader,
    )
    .await
    .unwrap();

    let dst_kp = load_keypair_from_dir(Some(dst_dir.path())).unwrap();
    assert_eq!(original_did, dst_kp.did());
}

/// Restore replaces the files a bind or rotate in another process may be about
/// to write, so it has to wait for the lock those commands hold.
#[tokio::test(flavor = "multi_thread")]
async fn restore_waits_for_a_running_keygraft_command() {
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    cmd_new(Some(src_dir.path().to_path_buf()), false)
        .await
        .unwrap();
    let backup_path = src_dir.path().join("identity.backup.json");
    cmd_backup(
        Some(backup_path.clone()),
        Some(src_dir.path().to_path_buf()),
    )
    .await
    .unwrap();

    let running = KeygraftLock::acquire(dst_dir.path()).unwrap();
    let dest = dst_dir.path().to_path_buf();
    let restore = tokio::spawn(async move {
        cmd_restore_with_reader(backup_path, Some(dest), false, &mut std::io::empty()).await
    });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        !dst_dir.path().join("identity.pem").exists(),
        "restore wrote the identity while another command held the lock"
    );

    drop(running);
    tokio::time::timeout(std::time::Duration::from_secs(20), restore)
        .await
        .expect("restore must finish once the lock is free")
        .unwrap()
        .unwrap();
    assert_eq!(
        load_keypair_from_dir(Some(src_dir.path())).unwrap().did(),
        load_keypair_from_dir(Some(dst_dir.path())).unwrap().did()
    );
}
