mod common;

use std::process::Command;
#[cfg(windows)]
use std::{
    process::{Child, Stdio},
    time::Duration,
};

use common::signing_public_key;

const BINARY: &str = env!("CARGO_BIN_EXE_linklet-connect-service");

#[test]
fn cli_requires_explicit_dry_run_or_native_enablement_and_production_identity() {
    let temp = tempfile::tempdir().unwrap();
    let key = temp.path().join("signing.pub");
    std::fs::write(&key, signing_public_key()).unwrap();
    let output = Command::new(BINARY)
        .args([
            "run",
            "--server-url",
            "https://example.invalid",
            "--signing-key-id",
            "test-key",
            "--signing-public-key-file",
        ])
        .arg(&key)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        std::str::from_utf8(&output.stderr)
            .unwrap()
            .contains("explicitly enabled")
    );
    let output = Command::new(BINARY)
        .args([
            "run",
            "--enable-native",
            "--server-url",
            "https://example.invalid",
            "--signing-key-id",
            "test-key",
            "--signing-public-key-file",
        ])
        .arg(&key)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        std::str::from_utf8(&output.stderr)
            .unwrap()
            .contains("configuration is invalid")
    );
    let output = Command::new(BINARY)
        .args([
            "run",
            "--insecure-loopback",
            "--server-url",
            "http://127.0.0.1:9",
            "--signing-key-id",
            "test-key",
            "--signing-public-key-file",
        ])
        .arg(&key)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        std::str::from_utf8(&output.stderr)
            .unwrap()
            .contains("--dry-run")
    );
}

#[cfg(windows)]
struct ChildGuard(Child);
#[cfg(windows)]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
#[cfg(windows)]
#[ignore = "Fixed-port actual dry-run daemon smoke; explicitly opted in, never activates a VPN"]
async fn actual_independent_dry_run_daemon_cli_status_and_diagnostics_over_pinned_tls() {
    let temp = tempfile::tempdir().unwrap();
    let key = temp.path().join("signing.pub");
    std::fs::write(&key, signing_public_key()).unwrap();
    let state = temp.path().join("state");
    let token = temp.path().join("ipc/ipc.token");
    let child = Command::new(BINARY)
        .args([
            "run",
            "--dry-run",
            "--server-url",
            "https://127.0.0.1:9",
            "--signing-key-id",
            "test-key",
            "--signing-public-key-file",
        ])
        .arg(&key)
        .arg("--state-dir")
        .arg(state)
        .arg("--ipc-token-file")
        .arg(&token)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut child = ChildGuard(child);
    let ca = token.parent().unwrap().join("ipc-ca.pem");
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "dry-run daemon exited before readiness"
            );
            if let (Ok(client), Ok(token)) = (
                linklet_connect::backend::ipc_client(&ca),
                linklet_connect::store::read_ipc_token(&token),
            ) && client
                .get("https://127.0.0.1:43129/ipc/v1/status")
                .bearer_auth(token.expose())
                .send()
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    for command in ["status", "diagnostics"] {
        let output = Command::new(BINARY)
            .arg(command)
            .arg("--ipc-token-file")
            .arg(&token)
            .output()
            .unwrap();
        assert!(output.status.success(), "safe CLI query failed");
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let status = if command == "diagnostics" {
            &value["status"]
        } else {
            &value
        };
        assert_eq!(status["simulation"], true);
        assert_eq!(status["state"], "disconnected");
        assert_eq!(status["authenticated"], false);
        assert_eq!(status["selected_configurations"], serde_json::json!([]));
    }
}
