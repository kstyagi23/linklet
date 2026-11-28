use linklet_node::store::ProtectedStore;
use linklet_node::store::StateStore;
use serde_json::json;

#[test]
fn protected_store_round_trips_and_atomically_replaces_without_plaintext_windows_secret() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("node");
    let store = ProtectedStore::open(&path).unwrap();
    store
        .write_json(
            "secret.json",
            &json!({"private_key":"PUBLIC_TEST_SECRET_VALUE"}),
        )
        .unwrap();
    let raw = std::fs::read(path.join("secret.json")).unwrap();
    #[cfg(windows)]
    assert!(!String::from_utf8_lossy(&raw).contains("PUBLIC_TEST_SECRET_VALUE"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(path.join("secret.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(String::from_utf8_lossy(&raw).contains("PUBLIC_TEST_SECRET_VALUE"));
    }
    store
        .write_json("secret.json", &json!({"private_key":"replacement"}))
        .unwrap();
    assert_eq!(
        store
            .read_json::<serde_json::Value>("secret.json")
            .unwrap()
            .unwrap()["private_key"],
        "replacement"
    );
}

#[test]
fn protected_state_is_exclusively_locked_and_malformed_json_never_restored() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("node");
    let store = ProtectedStore::open(&path).unwrap();
    assert!(ProtectedStore::open(&path).is_err());
    store
        .write_private("desired-state.json", b"{\"grant\":true}")
        .unwrap();
    assert!(
        store
            .read_json::<linklet_node::reconcile::DurableState>("desired-state.json")
            .is_err()
    );
}

#[test]
fn store_rejects_path_traversal_and_never_accepts_unknown_private_state() {
    let temp = tempfile::tempdir().unwrap();
    let store = ProtectedStore::open(&temp.path().join("node")).unwrap();
    assert!(store.write_private("../outside", b"secret").is_err());
    assert!(store.read_private("a/b").is_err());
    store
        .write_private(
            "identity.json",
            b"{\"worker_id\":\"not-an-id\",\"private_key\":\"unknown\"}",
        )
        .unwrap();
    assert!(linklet_node::transport::Credentials::load(&store).is_err());
}

#[cfg(windows)]
#[test]
fn tampered_dpapi_storage_fails_closed() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("node");
    let store = ProtectedStore::open(&path).unwrap();
    store.write_private("state.json", b"protected").unwrap();
    let mut bytes = std::fs::read(path.join("state.json")).unwrap();
    let length = bytes.len();
    bytes[length / 2] ^= 1;
    std::fs::write(path.join("state.json"), bytes).unwrap();
    assert!(store.read_private("state.json").is_err());
}

#[cfg(unix)]
#[test]
fn permissive_or_symlinked_unix_storage_fails_closed() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("node");
    let store = ProtectedStore::open(&path).unwrap();
    store.write_private("key", b"secret").unwrap();
    std::fs::set_permissions(path.join("key"), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store.read_private("key").is_err());
    symlink(temp.path().join("outside"), path.join("link")).unwrap();
    assert!(store.write_private("link", b"secret").is_err());
}

#[test]
fn cli_diagnose_never_claims_native_verification_or_provisioning() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_linklet-node"))
        .arg("diagnose")
        .output()
        .unwrap();
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["native_verified"], false);
    assert_eq!(value["applied_revision"], 0);
    #[cfg(not(target_os = "linux"))]
    assert_eq!(value["error_code"], "unsupported_platform");
}

#[cfg(not(target_os = "linux"))]
#[test]
fn cli_production_run_returns_unsupported_before_any_network_or_storage_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("must-not-be-created");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_linklet-node"))
        .args(["run", "--state-dir"])
        .arg(&state)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unsupported_platform"));
    assert!(!state.exists());
}

#[test]
fn protected_loader_pending_journal_discards_authorization_and_keeps_committed_highwater() {
    let temp = tempfile::tempdir().unwrap();
    let store = ProtectedStore::open(&temp.path().join("node")).unwrap();
    let id = |n| uuid::Uuid::from_u128(n).to_string();
    let scope = linklet_core::WorkerScope {
        organization_id: id(1),
        worker_id: id(2),
    };
    let mut pending =
        linklet_node::reconcile::DurableState::empty(scope.clone(), Default::default());
    pending.observed = Some(linklet_core::RevisionRecord {
        revision: 1,
        semantic_hash: [1; 32],
    });
    pending.inventory.push(linklet_node::firewall::RoutingSlot {
        vpn_id: id(3),
        interface_name: "llwg0".into(),
        slot: 1,
    });
    let mut committed = pending.clone();
    committed.observed = Some(linklet_core::RevisionRecord {
        revision: 2,
        semantic_hash: [2; 32],
    });
    committed
        .inventory
        .push(linklet_node::firewall::RoutingSlot {
            vpn_id: id(4),
            interface_name: "llwg1".into(),
            slot: 2,
        });
    store.begin_apply(&pending).unwrap();
    store.save(&committed).unwrap();
    let recovered = store.load().unwrap().unwrap();
    assert!(recovered.applied.is_none());
    assert_eq!(recovered.observed.unwrap().revision, 2);
    assert_eq!(recovered.inventory.len(), 2);
}

#[test]
fn shared_enforcement_directory_lock_is_independent_of_private_worker_directories() {
    let temp = tempfile::tempdir().unwrap();
    let _worker_a = ProtectedStore::open(&temp.path().join("worker-a")).unwrap();
    let _worker_b = ProtectedStore::open(&temp.path().join("worker-b")).unwrap();
    let path = temp.path().join("shared-namespace");
    let owner = ProtectedStore::open(&path).unwrap();
    assert!(ProtectedStore::open(&path).is_err());
    drop(owner);
    assert!(ProtectedStore::open(&path).is_ok());
}
