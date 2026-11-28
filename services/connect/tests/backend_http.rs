mod common;

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use common::*;
use linklet_connect::{
    backend::{Backend, DeviceEnrollment, Heartbeat, HttpBackend, SelectionInput},
    config::{BackendConfig, Platform},
    model::{ConnectionState, LoginRequest, PeerTraffic, SecretString, TrafficSnapshot},
    store::ProtectedStore,
    tls,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex, watch};

struct Api {
    approved: AtomicBool,
    enrolled: AtomicBool,
    ready: AtomicBool,
    extra_auth: AtomicBool,
    redirect: AtomicBool,
    requests: Mutex<Vec<(String, Value, bool)>>,
}

fn device_json(approved: bool) -> Value {
    json!({"id":id(3),"organization_id":id(1),"user_id":id(2),"name":"Workstation","platform":Platform::current().unwrap().as_str(),"public_key":public_key(),"os_version":null,"client_version":"0.1.0","status":if approved{"approved"}else{"pending"},"tunnel_address":if approved{Some("100.96.0.2/32")}else{None},"selection_revision":0,"last_seen_at":null,"diagnostic_state":null,"created_at":"2026-11-27T12:00:00Z"})
}

async fn api(State(state): State<Arc<Api>>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let method = request.method().clone();
    let bearer = request.headers().get("authorization").is_some();
    let bytes = to_bytes(request.into_body(), 65536).await.unwrap();
    let body: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    state
        .requests
        .lock()
        .await
        .push((format!("{method} {path}"), body, bearer));
    match path.as_str(){
        "/api/v1/auth/login"|"/api/v1/auth/refresh"=>{
            if state.redirect.load(Ordering::SeqCst){return(StatusCode::TEMPORARY_REDIRECT,[("location","https://127.0.0.1:9/credential-leak")]).into_response();}
            let mut value=json!({"access_token":if path.ends_with("refresh"){"rotated-access-12345678901234567890"}else{"access-123456789012345678901234567890"},"refresh_token":if path.ends_with("refresh"){"rotated-refresh-12345678901234567890"}else{"refresh-123456789012345678901234567890"},"expires_in":900,"user":{"id":id(2),"email":"person@example.com","display_name":"Test","email_verified":true,"mfa_enabled":false},"mfa_setup_required":false});
            if state.extra_auth.load(Ordering::SeqCst){value["unsafe_extra"]=json!(true);}Json(value).into_response()
        },
        "/api/v1/devices" if method==axum::http::Method::POST=>{state.enrolled.store(true,Ordering::SeqCst);Json(device_json(state.approved.load(Ordering::SeqCst))).into_response()},
        "/api/v1/devices"=>Json(json!({"items":if state.enrolled.load(Ordering::SeqCst){vec![device_json(state.approved.load(Ordering::SeqCst))]}else{vec![]}})).into_response(),
        "/api/v1/catalog"=>{if !state.approved.load(Ordering::SeqCst){return(StatusCode::FORBIDDEN,Json(json!({"error":{"code":"membership_pending","message":"do not echo secret backend detail"}}))).into_response();}Json(serde_json::to_value(catalog()).unwrap()).into_response()},
        "/api/v1/connection-plans/validate"=>Json(json!({"valid":true,"candidate":null,"conflicts":[]})).into_response(),
        "/api/v1/connection-plans"=>{let response=if state.ready.load(Ordering::SeqCst){ready(plan(vec![id(21)],1,50))}else{let mut r=ready(plan(vec![id(21)],1,50));r.status="provisioning".to_owned();r.signed_plan=None;r};Json(json!({"id":response.id,"revision":response.revision,"status":response.status,"error":null,"signed_plan":response.signed_plan,"previous_plan_id":null,"enforcement_deadline":null})).into_response()},
        "/api/v1/heartbeats"=>Json(json!({"accepted":true,"reachability":"unchecked"})).into_response(),
        "/api/v1/auth/logout"=>Json(json!({"status":"logged_out"})).into_response(),
        _ if path.starts_with("/api/v1/connection-plans/")&&path.ends_with("/disconnect")=>Json(json!({"id":id(101),"revision":1,"status":"disconnecting","error":null,"signed_plan":null,"previous_plan_id":null,"enforcement_deadline":"2030-01-01T12:00:00Z"})).into_response(),
        _ if path.starts_with("/api/v1/connection-plans/")=>{let signed=plan(vec![id(21)],1,50);Json(json!({"id":signed.plan.plan_id,"revision":1,"status":"ready","error":null,"signed_plan":signed,"previous_plan_id":null,"enforcement_deadline":null})).into_response()},
        _=>(StatusCode::NOT_FOUND,Json(json!({"error":{"code":"not_found","message":"unsupported"}}))).into_response(),
    }
}

#[tokio::test]
async fn backend_https_login_rotating_refresh_approval_catalog_candidate_and_poll_use_only_public_key()
 {
    let temp = tempfile::tempdir().unwrap();
    let store = ProtectedStore::open(
        temp.path().join("state"),
        temp.path().join("ipc/ipc.token"),
        None,
        false,
    )
    .unwrap();
    let tls_config = tls::initialize(&store).unwrap();
    let ca = store.token_file().parent().unwrap().join("ipc-ca.pem");
    let state = Arc::new(Api {
        approved: AtomicBool::new(false),
        enrolled: AtomicBool::new(false),
        ready: AtomicBool::new(false),
        extra_auth: AtomicBool::new(false),
        redirect: AtomicBool::new(false),
        requests: Mutex::new(Vec::new()),
    });
    let router = Router::new().fallback(api).with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, receiver) = watch::channel(false);
    let server = tokio::spawn(tls::serve(listener, router, tls_config, receiver));
    let config = BackendConfig {
        server_url: format!("https://{address}").parse().unwrap(),
        trusted_ca: Some(ca),
        insecure_loopback: false,
        signing_public_key: signing_public_key(),
        signing_key_id: "test-key".to_owned(),
    };
    let backend = HttpBackend::new(config.clone(), false).unwrap();
    let auth = backend
        .login(&LoginRequest {
            email: "person@example.com".to_owned(),
            password: SecretString::new("a-test-password".to_owned()),
            totp_code: Some(SecretString::new("123456".to_owned())),
        })
        .await
        .unwrap();
    let rotated = backend.refresh(&auth.refresh_token).await.unwrap();
    assert_ne!(rotated.refresh_token.expose(), auth.refresh_token.expose());
    let device = backend
        .enroll(
            &rotated.access_token,
            &DeviceEnrollment {
                name: "Workstation".to_owned(),
                platform: Platform::current().unwrap().as_str().to_owned(),
                public_key: public_key(),
                client_version: "0.1.0".to_owned(),
            },
        )
        .await
        .unwrap();
    assert_eq!(device.status, "pending");
    assert_eq!(
        backend.devices(&rotated.access_token).await.unwrap().len(),
        1
    );
    let denied = backend
        .catalog(&rotated.access_token, &id(3))
        .await
        .unwrap_err();
    assert_eq!(denied.0, "membership_pending");
    assert!(!denied.safe().message.contains("secret backend"));
    state.approved.store(true, Ordering::SeqCst);
    assert_eq!(
        backend
            .catalog(&rotated.access_token, &id(3))
            .await
            .unwrap()
            .vpns
            .len(),
        1
    );
    let selection = SelectionInput {
        device_id: id(3),
        selected_configurations: vec![id(21)],
        local_subnets: vec!["192.168.1.0/24".to_owned()],
        selection_revision: None,
    };
    assert!(
        backend
            .validate_selection(&rotated.access_token, &selection)
            .await
            .unwrap()
            .valid
    );
    let candidate = backend
        .create_plan(&rotated.access_token, &selection)
        .await
        .unwrap();
    assert_eq!(candidate.status, "provisioning");
    assert!(candidate.signed_plan.is_none());
    state.ready.store(true, Ordering::SeqCst);
    let ready = backend
        .get_plan(&rotated.access_token, &candidate.id)
        .await
        .unwrap();
    assert_eq!(ready.status, "ready");
    assert!(ready.signed_plan.is_some());
    backend
        .heartbeat(
            &rotated.access_token,
            &Heartbeat {
                device_id: id(3),
                plan_id: Some(candidate.id.clone()),
                state: ConnectionState::Connecting,
                traffic: None,
            },
        )
        .await
        .unwrap();
    let traffic = traffic_fixture(&candidate.id);
    backend
        .heartbeat(
            &rotated.access_token,
            &Heartbeat {
                device_id: id(3),
                plan_id: Some(candidate.id.clone()),
                state: ConnectionState::Connecting,
                traffic: Some(traffic.clone()),
            },
        )
        .await
        .unwrap();
    let mut invalid = traffic;
    invalid.peers[0].rx_bytes = "18446744073709551616".to_owned();
    backend
        .heartbeat(
            &rotated.access_token,
            &Heartbeat {
                device_id: id(3),
                plan_id: Some(candidate.id.clone()),
                state: ConnectionState::Connecting,
                traffic: Some(invalid),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        backend
            .disconnect(&rotated.access_token, &candidate.id)
            .await
            .unwrap()
            .status,
        "disconnecting"
    );
    backend.logout(&rotated.refresh_token).await.unwrap();
    let requests = state.requests.lock().await;
    let public =
        serde_json::to_string(&requests.iter().map(|(_, body, _)| body).collect::<Vec<_>>())
            .unwrap();
    assert!(!public.contains(&private_key()));
    let enrollment = requests
        .iter()
        .find(|(path, _, _)| path == "POST /api/v1/devices")
        .unwrap();
    assert_eq!(enrollment.1["public_key"], public_key());
    assert!(enrollment.2);
    assert!(enrollment.1.get("private_key").is_none());
    let heartbeats: Vec<_> = requests
        .iter()
        .filter(|(path, _, _)| path == "POST /api/v1/heartbeats")
        .collect();
    assert_eq!(heartbeats.len(), 3);
    assert!(heartbeats.iter().all(|(_, _, bearer)| *bearer));
    assert!(heartbeats[0].1.get("traffic").is_none());
    assert_eq!(heartbeats[1].1["traffic"]["plan_id"], candidate.id);
    assert_eq!(
        heartbeats[1].1["traffic"]["peers"][0]["rx_bytes"],
        "18446744073709551615"
    );
    assert!(heartbeats[2].1.get("traffic").is_none());
    drop(requests);
    state.extra_auth.store(true, Ordering::SeqCst);
    assert_eq!(
        backend
            .login(&LoginRequest {
                email: "person@example.com".to_owned(),
                password: SecretString::new("a-test-password".to_owned()),
                totp_code: None
            })
            .await
            .unwrap_err()
            .0,
        "backend_invalid"
    );
    state.extra_auth.store(false, Ordering::SeqCst);
    state.redirect.store(true, Ordering::SeqCst);
    assert_eq!(
        backend
            .login(&LoginRequest {
                email: "person@example.com".to_owned(),
                password: SecretString::new("a-test-password".to_owned()),
                totp_code: None
            })
            .await
            .unwrap_err()
            .0,
        "backend_denied"
    );
    let other = tempfile::tempdir().unwrap();
    let other_store = ProtectedStore::open(
        other.path().join("state"),
        other.path().join("ipc/ipc.token"),
        None,
        false,
    )
    .unwrap();
    tls::initialize(&other_store).unwrap();
    let mut wrong = config;
    wrong.trusted_ca = Some(
        other_store
            .token_file()
            .parent()
            .unwrap()
            .join("ipc-ca.pem"),
    );
    let wrong = HttpBackend::new(wrong, false).unwrap();
    let before = state.requests.lock().await.len();
    assert_eq!(
        wrong
            .login(&LoginRequest {
                email: "person@example.com".to_owned(),
                password: SecretString::new("never-transmit".to_owned()),
                totp_code: None
            })
            .await
            .unwrap_err()
            .0,
        "backend_unavailable"
    );
    assert_eq!(state.requests.lock().await.len(), before);
    stop.send(true).unwrap();
    server.await.unwrap().unwrap();
}

fn traffic_fixture(plan_id: &str) -> TrafficSnapshot {
    TrafficSnapshot {
        schema_version: 1,
        plan_id: uuid::Uuid::parse_str(plan_id).unwrap(),
        counter_epoch: uuid::Uuid::new_v4(),
        sampled_at: chrono::Utc::now(),
        sample_tick_ms: 9_007_199_254_740_991,
        peers: vec![PeerTraffic {
            vpn_id: uuid::Uuid::parse_str(&id(31)).unwrap(),
            last_handshake_at: None,
            rx_bytes: u64::MAX.to_string(),
            tx_bytes: "9007199254740992".to_owned(),
        }],
    }
}

#[test]
fn heartbeat_traffic_has_exact_decimal_totals_and_no_optional_zero_sample() {
    let mut heartbeat = Heartbeat {
        device_id: id(3),
        plan_id: Some(id(101)),
        state: ConnectionState::Connected,
        traffic: None,
    };
    assert!(
        serde_json::to_value(&heartbeat)
            .unwrap()
            .get("traffic")
            .is_none()
    );
    let traffic = traffic_fixture(&id(101));
    heartbeat.traffic = Some(traffic.clone());
    let value = serde_json::to_value(&heartbeat).unwrap();
    assert_eq!(
        value["traffic"],
        json!({
            "schema_version": 1,
            "plan_id": id(101),
            "counter_epoch": traffic.counter_epoch,
            "sampled_at": traffic.sampled_at,
            "sample_tick_ms": 9_007_199_254_740_991u64,
            "peers": [{
                "vpn_id": id(31), "last_handshake_at": null,
                "rx_bytes": "18446744073709551615", "tx_bytes": "9007199254740992"
            }]
        })
    );
    assert_eq!(value.as_object().unwrap().len(), 4);
    assert_eq!(value["traffic"].as_object().unwrap().len(), 6);
    assert_eq!(value["traffic"]["peers"][0].as_object().unwrap().len(), 4);
    let decoded: TrafficSnapshot = serde_json::from_value(value["traffic"].clone()).unwrap();
    assert_eq!(decoded.peers[0].rx_bytes.parse::<u64>().unwrap(), u64::MAX);
}
