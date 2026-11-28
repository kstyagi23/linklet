mod common;

use std::{sync::atomic::Ordering, time::Duration};

use common::*;
use linklet_connect::{
    model::{ConnectionState, LoginRequest, SecretString, SelectRequest},
    store::StoredSession,
};

#[test]
fn wall_elapsed_detects_suspend_even_when_monotonic_clock_stops() {
    use linklet_connect::service::clock_discontinuity;
    assert!(clock_discontinuity(
        chrono::Duration::seconds(10),
        Duration::from_millis(500)
    ));
    assert!(clock_discontinuity(
        chrono::Duration::seconds(-1),
        Duration::from_millis(500)
    ));
    assert!(!clock_discontinuity(
        chrono::Duration::milliseconds(500),
        Duration::from_millis(500)
    ));
}

#[tokio::test(start_paused = true)]
async fn revocation_ack_is_polled_without_reposting_disconnect_or_extending_a_ready_lease() {
    let h = harness(false).await;
    approve(&h).await;
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    settled(&h.service).await;
    h.backend.deprovision_pending.store(true, Ordering::SeqCst);
    h.service.disconnect(false).await.unwrap();
    let status = settled(&h.service).await;
    assert_eq!(status.state, ConnectionState::Disconnected);
    assert_eq!(status.error.unwrap().code, "deprovision_pending");
    assert_eq!(h.backend.disconnect_posts.load(Ordering::SeqCst), 1);
    let tasks = h.service.start_monitors();
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(h.backend.revocation_polls.load(Ordering::SeqCst) > 0);
    assert_eq!(h.backend.disconnect_posts.load(Ordering::SeqCst), 1);
    h.backend.deprovision_pending.store(false, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(6)).await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(h.service.status().await.error.is_none());
    assert_eq!(h.backend.disconnect_posts.load(Ordering::SeqCst), 1);
    assert!(h.store.read_secret("revocations.json").unwrap().is_none());
    h.service.shutdown().await.unwrap();
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_previous_plan_expired_during_failed_apply_is_never_rolled_back() {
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
    h.backend.lease.store(50, Ordering::SeqCst);
    h.adapter.fail_once.store(2, Ordering::SeqCst);
    *h.adapter.apply_delay.lock().await = Some(Duration::from_secs(6));
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(22)],
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while h.service.status().await.operation_pending {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let status = h.service.status().await;
    assert_eq!(status.state, ConnectionState::Failed);
    assert!(status.selected_configurations.is_empty());
    assert_eq!(*h.adapter.attempts.lock().await, vec![1, 2]);
    assert_eq!(*h.adapter.current.lock().await, None);
    h.service.shutdown().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn route_table_changes_remove_access_even_when_direct_subnets_are_unchanged() {
    let h = harness(false).await;
    approve(&h).await;
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    settled(&h.service).await;
    h.adapter.route_conflict.store(true, Ordering::SeqCst);
    let tasks = h.service.start_monitors();
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert_eq!(h.service.status().await.state, ConnectionState::Conflict);
    assert_eq!(*h.adapter.current.lock().await, None);
    h.service.shutdown().await.unwrap();
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
}

#[tokio::test]
async fn logout_during_refresh_does_not_resurrect_rotated_secrets_and_status_stays_responsive() {
    let h = harness(false).await;
    h.backend.access_lifetime.store(1, Ordering::SeqCst);
    h.service
        .login(LoginRequest {
            email: "person@example.com".to_owned(),
            password: SecretString::new("a-test-password".to_owned()),
            totp_code: None,
        })
        .await
        .unwrap();
    h.backend.hang_refresh.store(true, Ordering::SeqCst);
    let service = h.service.clone();
    let refresh = tokio::spawn(async move { service.catalog().await });
    tokio::time::timeout(Duration::from_secs(1), async {
        while h.backend.refreshes.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    h.service.disconnect(true).await.unwrap();
    let status = tokio::time::timeout(Duration::from_millis(10), h.service.status())
        .await
        .unwrap();
    assert!(!status.authenticated);
    h.backend.hang_refresh.store(false, Ordering::SeqCst);
    h.backend.refresh_gate.notify_waiters();
    assert!(refresh.await.unwrap().is_err());
    let status = settled(&h.service).await;
    assert!(!status.authenticated);
    assert!(
        h.store
            .load::<StoredSession>("session.json")
            .unwrap()
            .is_none()
    );
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn worker_unavailable_and_revoked_responses_never_supply_or_apply_usable_plan() {
    for state in [
        "worker_unavailable",
        "revocation_pending",
        "revoked",
        "superseded",
    ] {
        let h = harness(false).await;
        approve(&h).await;
        let mut response = ready(plan(vec![id(21)], 1, 50));
        response.status = state.to_owned();
        response.signed_plan = None;
        h.backend.responses.lock().await.push_back(response);
        h.service
            .select(SelectRequest {
                selected_configurations: vec![id(21)],
            })
            .await
            .unwrap();
        let status = settled(&h.service).await;
        assert!(matches!(
            status.state,
            ConnectionState::WorkerUnavailable | ConnectionState::AuthorizationExpired
        ));
        assert!(h.adapter.attempts.lock().await.is_empty());
        h.service.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn an_old_worker_ack_horizon_does_not_extend_local_expiry_until_a_fresh_signed_horizon() {
    let h = harness(false).await;
    approve(&h).await;
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    let first = settled(&h.service).await;
    let response = h.backend.current.lock().await.as_ref().unwrap().clone();
    h.backend.responses.lock().await.push_back(response);
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    let old_horizon = settled(&h.service).await;
    assert_eq!(old_horizon.expires_at, first.expires_at);
    assert_eq!(*h.adapter.attempts.lock().await, vec![1]);
    let mut signed: linklet_core::SignedPlan = serde_json::from_str(
        h.backend
            .current
            .lock()
            .await
            .as_ref()
            .unwrap()
            .signed_plan
            .as_ref()
            .unwrap()
            .get(),
    )
    .unwrap();
    signed.plan.expires_at = first.expires_at.unwrap() + chrono::Duration::seconds(5);
    h.backend
        .responses
        .lock()
        .await
        .push_back(ready(sign(signed.plan)));
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    let fresh_horizon = settled(&h.service).await;
    assert!(fresh_horizon.expires_at > old_horizon.expires_at);
    assert_eq!(*h.adapter.attempts.lock().await, vec![1]);
    h.service.shutdown().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn rollback_renews_applied_selection_with_a_higher_revision_not_the_failed_draft() {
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
    h.adapter.fail_once.store(2, Ordering::SeqCst);
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(22)],
        })
        .await
        .unwrap();
    settled(&h.service).await;
    let tasks = h.service.start_monitors();
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(3)).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    let status = h.service.status().await;
    assert_eq!(status.revision, Some(3));
    assert_eq!(status.selected_configurations, vec![id(21)]);
    let requests = h.backend.requests.lock().await;
    let last = requests
        .iter()
        .filter_map(|r| r.get("select"))
        .next_back()
        .unwrap();
    assert_eq!(last["selected_configurations"], serde_json::json!([id(21)]));
    drop(requests);
    h.service.shutdown().await.unwrap();
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
}

#[tokio::test]
async fn cleanup_failure_is_never_reported_as_disconnected_or_connected() {
    let h = harness(false).await;
    approve(&h).await;
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    settled(&h.service).await;
    h.adapter.cleanup_failure.store(true, Ordering::SeqCst);
    h.service.disconnect(false).await.unwrap();
    let status = settled(&h.service).await;
    assert_eq!(status.state, ConnectionState::Failed);
    assert_eq!(status.error.unwrap().code, "cleanup_failed");
    assert_eq!(*h.adapter.current.lock().await, Some(1));
    h.adapter.cleanup_failure.store(false, Ordering::SeqCst);
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn failed_rollback_removes_candidate_and_never_invents_previous_connectivity() {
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
    h.adapter.fail_rollback.store(true, Ordering::SeqCst);
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(22)],
        })
        .await
        .unwrap();
    let status = settled(&h.service).await;
    assert_eq!(status.state, ConnectionState::Failed);
    assert_eq!(status.error.unwrap().code, "rollback_failed");
    assert_eq!(*h.adapter.current.lock().await, None);
    assert!(status.selected_configurations.is_empty());
    h.service.shutdown().await.unwrap();
}
