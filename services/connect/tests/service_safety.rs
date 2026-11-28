mod common;

use std::{sync::atomic::Ordering, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use common::*;
use linklet_connect::{
    model::{ConnectionState, SelectRequest},
    store::{DeviceIdentity, StoredSession},
};
use linklet_core::DnsRule;

#[tokio::test]
async fn login_approval_catalog_selection_and_actual_handshake_are_separate() {
    let h = harness(false).await;
    enroll(&h).await;
    assert!(h.service.status().await.authenticated);
    assert_eq!(h.service.status().await.device.unwrap().status, "pending");
    assert_eq!(
        h.service.catalog().await.unwrap_err().0,
        "device_not_approved"
    );
    h.backend.approved.store(true, Ordering::SeqCst);
    assert_eq!(
        h.service.catalog().await.unwrap().vpns[0]
            .configurations
            .len(),
        2
    );
    let pending = h
        .service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    assert!(pending.operation_pending);
    assert_eq!(pending.state, ConnectionState::Provisioning);
    let status = settled(&h.service).await;
    assert_eq!(status.state, ConnectionState::Connecting);
    assert_eq!(status.selected_configurations, vec![id(21)]);
    let diagnostics = h.service.diagnostics().await.unwrap();
    assert_eq!(diagnostics.peers[0].rx_bytes, 1337);
    assert_eq!(diagnostics.peers[0].last_handshake_at, None);
    assert_eq!(diagnostics.status.state, ConnectionState::Connecting);
    assert_eq!(diagnostics.status.reachability, "unchecked");
    assert!(
        diagnostics.traffic.is_none(),
        "Trait mocks are not native measurements"
    );
    h.adapter.handshake.store(true, Ordering::SeqCst);
    assert_eq!(
        h.service.diagnostics().await.unwrap().status.state,
        ConnectionState::Connected
    );
    let network = serde_json::to_string(&*h.backend.requests.lock().await).unwrap();
    assert!(!network.contains(&private_key()));
    assert!(network.contains(&public_key()));
    let validate = h
        .backend
        .requests
        .lock()
        .await
        .iter()
        .find_map(|r| r.get("validate"))
        .unwrap()
        .clone();
    assert_eq!(
        validate["local_subnets"],
        serde_json::json!(["192.168.10.0/24"])
    );
    let public = serde_json::to_string(&h.service.diagnostics().await.unwrap()).unwrap();
    for secret in [
        private_key(),
        public_key(),
        "access-secret".to_owned(),
        "refresh-secret".to_owned(),
    ] {
        assert!(!public.contains(&secret));
    }
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn dry_run_never_claims_applied_selection_or_connected() {
    let h = harness(true).await;
    approve(&h).await;
    h.adapter.handshake.store(true, Ordering::SeqCst);
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    let status = settled(&h.service).await;
    assert!(status.simulation);
    assert_eq!(status.state, ConnectionState::Disconnected);
    assert!(status.selected_configurations.is_empty());
    let diagnostics = h.service.diagnostics().await.unwrap();
    assert_eq!(diagnostics.status.state, ConnectionState::Disconnected);
    assert!(!diagnostics.native_verified);
    assert!(diagnostics.traffic.is_none());
    assert!(
        h.executor
            .commands
            .lock()
            .await
            .iter()
            .all(
                |(tool, args, _)| *tool == linklet_connect::command::Tool::Wg
                    && (args == &vec!["genkey".to_owned()] || args == &vec!["pubkey".to_owned()])
            )
    );
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn signed_plan_tamper_expiry_key_binding_dns_and_endpoint_conflicts_fail_before_apply() {
    for case in 0..8 {
        let h = harness(false).await;
        approve(&h).await;
        let mut signed = plan(vec![id(21)], 1, 50);
        match case {
            0 => signed.plan.gateways[0].routes[0] = "10.99.0.0/16".to_owned(),
            1 => {
                signed.plan.expires_at = chrono::Utc::now() - chrono::Duration::seconds(1);
                signed = sign(signed.plan);
            }
            2 => {
                signed.plan.device_public_key = STANDARD.encode([8u8; 32]);
                signed = sign(signed.plan);
            }
            3 => signed.key_id = "replacement-key".to_owned(),
            4 => {
                signed.plan.gateways[0].dns = vec![DnsRule {
                    suffix: "private.example".to_owned(),
                    servers: vec!["10.50.0.53".to_owned()],
                }];
                signed = sign(signed.plan);
            }
            5 => {
                signed.plan.gateways[0].endpoint = "10.50.0.1:51820".to_owned();
                signed = sign(signed.plan);
            }
            6 => {
                signed.plan.client_tunnel_address = "100.96.0.3/32".to_owned();
                signed = sign(signed.plan);
            }
            7 => {
                signed.plan.gateways[0].endpoint = "203.0.113.1:51820;whoami".to_owned();
                signed = sign(signed.plan);
            }
            _ => unreachable!(),
        }
        h.backend.responses.lock().await.push_back(ready(signed));
        h.service
            .select(SelectRequest {
                selected_configurations: vec![id(21)],
            })
            .await
            .unwrap();
        let status = settled(&h.service).await;
        assert_ne!(status.state, ConnectionState::Connected);
        assert!(status.error.is_some());
        assert!(h.adapter.attempts.lock().await.is_empty(), "case {case}");
        h.service.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn duplicate_and_unknown_signed_fields_are_not_erased_before_core_validation() {
    for duplicate in [true, false] {
        let h = harness(false).await;
        approve(&h).await;
        let signed = plan(vec![id(21)], 1, 50);
        let mut response = ready(signed);
        let raw = response.signed_plan.as_ref().unwrap().get().to_owned();
        let raw = if duplicate {
            raw.replacen("\"revision\":1", "\"revision\":1,\"revision\":1", 1)
        } else {
            raw.replacen(
                "\"schema_version\":1",
                "\"schema_version\":1,\"private_key\":\"not-allowed\"",
                1,
            )
        };
        response.signed_plan = Some(serde_json::value::RawValue::from_string(raw).unwrap());
        h.backend.responses.lock().await.push_back(response);
        h.service
            .select(SelectRequest {
                selected_configurations: vec![id(21)],
            })
            .await
            .unwrap();
        assert_eq!(
            settled(&h.service).await.error.unwrap().code,
            "invalid_plan"
        );
        assert!(h.adapter.attempts.lock().await.is_empty());
        h.service.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn fresh_local_conflict_and_ungranted_configuration_never_mutate_tunnel() {
    let h = harness(false).await;
    approve(&h).await;
    *h.networks.subnets.lock().await = vec!["10.50.1.0/24".to_owned()];
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    let status = settled(&h.service).await;
    assert_eq!(status.state, ConnectionState::Conflict);
    assert_eq!(status.error.unwrap().conflicts, vec!["10.50.1.0/24"]);
    *h.networks.subnets.lock().await = vec!["192.168.1.0/24".to_owned()];
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(999)],
        })
        .await
        .unwrap();
    assert_eq!(
        settled(&h.service).await.error.unwrap().code,
        "backend_denied"
    );
    assert!(h.adapter.attempts.lock().await.is_empty());
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn failed_staged_apply_rolls_back_previous_valid_plan_and_keeps_high_water_revision() {
    let h = harness(false).await;
    approve(&h).await;
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    settled(&h.service).await;
    h.adapter.fail_once.store(2, Ordering::SeqCst);
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(22)],
        })
        .await
        .unwrap();
    let status = settled(&h.service).await;
    assert_eq!(status.selected_configurations, vec![id(21)]);
    assert_eq!(status.revision, Some(1));
    assert_eq!(status.state, ConnectionState::Degraded);
    assert_eq!(status.error.unwrap().code, "apply_failed");
    assert_eq!(*h.adapter.attempts.lock().await, vec![1, 2, 1]);
    let identity: DeviceIdentity = h.store.load("identity.json").unwrap().unwrap();
    assert_eq!(identity.highest_revision, 2);
    h.backend
        .responses
        .lock()
        .await
        .push_back(ready(plan(vec![id(21)], 1, 50)));
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    assert_eq!(settled(&h.service).await.error.unwrap().code, "stale_plan");
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn same_revision_changed_payload_fails_but_fresh_same_payload_lease_can_renew() {
    let h = harness(false).await;
    approve(&h).await;
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    let first = settled(&h.service).await;
    let mut signed = plan(vec![id(21)], 1, 55);
    signed.plan.policy_revision = 2;
    signed = sign(signed.plan);
    h.backend.responses.lock().await.push_back(ready(signed));
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    assert_eq!(settled(&h.service).await.error.unwrap().code, "stale_plan");
    let signed = plan(vec![id(21)], 1, 55);
    h.backend.responses.lock().await.push_back(ready(signed));
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    let renewed = settled(&h.service).await;
    assert_eq!(renewed.revision, Some(1));
    assert!(renewed.expires_at > first.expires_at);
    assert_eq!(*h.adapter.attempts.lock().await, vec![1]);
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn bounded_pending_backend_does_not_block_status_or_disconnect() {
    let h = harness_with_timeout(false, Duration::from_millis(80)).await;
    approve(&h).await;
    let mut response = ready(plan(vec![id(21)], 1, 50));
    response.status = "provisioning".to_owned();
    response.signed_plan = None;
    h.backend.responses.lock().await.push_back(response);
    h.backend.hang_poll.store(true, Ordering::SeqCst);
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    let status = tokio::time::timeout(Duration::from_millis(10), h.service.status())
        .await
        .unwrap();
    assert!(status.operation_pending);
    assert_eq!(
        settled(&h.service).await.state,
        ConnectionState::WorkerUnavailable
    );
    assert!(h.adapter.attempts.lock().await.is_empty());
    h.service.disconnect(false).await.unwrap();
    assert_eq!(
        settled(&h.service).await.state,
        ConnectionState::Disconnected
    );
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn disconnect_cancels_provisioning_and_apply_without_late_reactivation() {
    let h = harness(false).await;
    approve(&h).await;
    h.adapter.hang_apply.store(true, Ordering::SeqCst);
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while h.adapter.attempts.lock().await.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    h.service.disconnect(false).await.unwrap();
    let status = settled(&h.service).await;
    assert_eq!(status.state, ConnectionState::Disconnected);
    assert_eq!(*h.adapter.current.lock().await, None);
    assert!(status.selected_configurations.is_empty());
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn offline_disconnect_and_logout_remove_local_tunnel_and_session_key_secrets() {
    let h = harness(false).await;
    approve(&h).await;
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    settled(&h.service).await;
    h.backend.available.store(false, Ordering::SeqCst);
    h.service.disconnect(true).await.unwrap();
    let status = settled(&h.service).await;
    assert_eq!(status.state, ConnectionState::Disconnected);
    assert!(!status.authenticated);
    assert!(status.device.is_none());
    assert_eq!(status.error.unwrap().code, "deprovision_pending");
    assert!(
        h.store
            .load::<StoredSession>("session.json")
            .unwrap()
            .is_none()
    );
    assert!(h.store.read_secret("wg.key").unwrap().is_none());
    assert!(
        h.store
            .load::<DeviceIdentity>("identity.json")
            .unwrap()
            .is_none()
    );
    assert_eq!(*h.adapter.current.lock().await, None);
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn failed_refresh_drops_rotating_session_instead_of_reusing_secret() {
    let h = harness(false).await;
    let mut session = session();
    session.expires_at = chrono::Utc::now() - chrono::Duration::seconds(1);
    h.store.save("session.json", &session).unwrap();
    drop(h.service);
    let config = linklet_connect::config::ServiceConfig {
        backend: linklet_connect::config::BackendConfig {
            server_url: "https://198.51.100.10".parse().unwrap(),
            trusted_ca: None,
            insecure_loopback: false,
            signing_public_key: signing_public_key(),
            signing_key_id: "test-key".to_owned(),
        },
        platform: linklet_connect::config::Platform::current().unwrap(),
        simulation: false,
        provisioning_timeout: Duration::from_secs(1),
        poll_interval: Duration::from_millis(10),
        monitor_interval: Duration::from_millis(25),
        renewal_margin: Duration::from_secs(2),
    };
    h.backend.available.store(false, Ordering::SeqCst);
    let service = linklet_connect::service::Service::new(
        config,
        h.backend.clone(),
        h.adapter.clone(),
        h.networks.clone(),
        h.executor.clone(),
        h.store.clone(),
    )
    .await
    .unwrap();
    assert!(service.catalog().await.is_err());
    assert!(!service.status().await.authenticated);
    assert!(
        h.store
            .load::<StoredSession>("session.json")
            .unwrap()
            .is_none()
    );
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn watchdog_removes_expired_tunnel_without_backend_and_conflicting_network_change() {
    let h = harness(false).await;
    approve(&h).await;
    h.backend.lease.store(5, Ordering::SeqCst);
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    settled(&h.service).await;
    h.backend.available.store(false, Ordering::SeqCst);
    let tasks = h.service.start_monitors();
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let status = h.service.status().await;
            if status.state == ConnectionState::AuthorizationExpired {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(*h.adapter.current.lock().await, None);
    assert!(h.service.status().await.selected_configurations.is_empty());
    h.service.shutdown().await.unwrap();
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    let h = harness(false).await;
    approve(&h).await;
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    settled(&h.service).await;
    *h.networks.subnets.lock().await = vec!["10.50.1.0/24".to_owned()];
    let tasks = h.service.start_monitors();
    tokio::time::timeout(Duration::from_secs(1), async {
        while h.service.status().await.state != ConnectionState::Conflict {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(*h.adapter.current.lock().await, None);
    h.service.shutdown().await.unwrap();
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
}

#[tokio::test]
async fn explicit_authenticated_expiry_rotates_once_across_concurrent_catalog_requests() {
    let h = harness(false).await;
    approve(&h).await;
    h.backend.expired_access.store(true, Ordering::SeqCst);
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let service = h.service.clone();
        tasks.push(tokio::spawn(async move { service.catalog().await }));
    }
    for task in tasks {
        assert!(task.await.unwrap().is_ok());
    }
    assert_eq!(h.backend.refreshes.load(Ordering::SeqCst), 1);
    assert!(h.service.status().await.authenticated);
    let session: StoredSession = h.store.load("session.json").unwrap().unwrap();
    assert!(session.refresh_token.expose() == "rotated-refresh-secret");
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn diagnostic_read_is_discarded_across_lease_renewal_or_disconnect_without_blocking_cleanup()
{
    for renewal in [true, false] {
        let h = harness(false).await;
        approve(&h).await;
        h.service
            .select(SelectRequest {
                selected_configurations: vec![id(21)],
            })
            .await
            .unwrap();
        let first = settled(&h.service).await;
        h.adapter.hang_diagnostics.store(true, Ordering::SeqCst);
        let service = h.service.clone();
        let reading = tokio::spawn(async move { service.diagnostics().await.unwrap() });
        tokio::time::timeout(
            Duration::from_secs(1),
            h.adapter.diagnostic_started.notified(),
        )
        .await
        .unwrap();
        if renewal {
            h.backend
                .responses
                .lock()
                .await
                .push_back(ready(plan(vec![id(21)], 1, 55)));
            h.service
                .select(SelectRequest {
                    selected_configurations: vec![id(21)],
                })
                .await
                .unwrap();
            let renewed = settled(&h.service).await;
            assert_eq!(renewed.plan_id, first.plan_id);
            assert!(renewed.expires_at > first.expires_at);
            assert_eq!(*h.adapter.attempts.lock().await, vec![1]);
        } else {
            tokio::time::timeout(Duration::from_secs(1), async {
                h.service.disconnect(false).await.unwrap();
                assert_eq!(
                    settled(&h.service).await.state,
                    ConnectionState::Disconnected
                );
            })
            .await
            .expect("Diagnostic reads must not delay local cleanup");
        }
        h.adapter.diagnostic_gate.notify_one();
        let diagnostics = reading.await.unwrap();
        assert!(diagnostics.peers.is_empty());
        assert!(diagnostics.traffic.is_none());
        assert!(!diagnostics.native_verified);
        h.service.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn diagnostic_failure_has_no_zeros_or_authorization_side_effects_and_heartbeat_continues() {
    let h = harness(false).await;
    approve(&h).await;
    h.adapter.handshake.store(true, Ordering::SeqCst);
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    settled(&h.service).await;
    assert_eq!(
        h.service.diagnostics().await.unwrap().status.state,
        ConnectionState::Connected
    );
    h.adapter.diagnostics_failure.store(true, Ordering::SeqCst);
    let unavailable = h.service.diagnostics().await.unwrap();
    assert!(unavailable.peers.is_empty());
    assert!(unavailable.traffic.is_none());
    let tasks = h.service.start_monitors();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if h.backend
                .requests
                .lock()
                .await
                .iter()
                .any(|request| request.get("heartbeat").is_some())
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let status = h.service.status().await;
    assert!(status.authenticated);
    assert_eq!(status.state, ConnectionState::Degraded);
    assert!(status.error.is_none());
    let requests = h.backend.requests.lock().await;
    let heartbeat = requests
        .iter()
        .find_map(|request| request.get("heartbeat"))
        .unwrap();
    assert_eq!(heartbeat["plan_id"], status.plan_id.unwrap());
    assert!(heartbeat.get("traffic").is_none());
    drop(requests);
    h.service.shutdown().await.unwrap();
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
}
