mod common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode},
    routing::post,
};
use common::*;
use linklet_connect::{
    backend::ipc_client,
    config::{IPC_ADDRESS, IPC_BODY_LIMIT},
    ipc,
    model::SecretString,
    store::ProtectedStore,
    tls,
};
use tokio::sync::watch;
use tower::ServiceExt;

fn request(method: Method, path: &str, body: &str, authorized: bool) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", IPC_ADDRESS)
        .header("content-type", "application/json");
    if authorized {
        request = request.header("authorization", format!("Bearer {}", "a".repeat(64)));
    }
    request.body(Body::from(body.to_owned())).unwrap()
}

#[tokio::test]
async fn every_ipc_operation_and_unknown_path_requires_constant_length_bearer() {
    let h = harness(true).await;
    let router = ipc::router(h.service.clone(), SecretString::new("a".repeat(64))).unwrap();
    for (method, path) in [
        (Method::GET, "/ipc/v1/status"),
        (Method::POST, "/ipc/v1/login"),
        (Method::POST, "/ipc/v1/logout"),
        (Method::POST, "/ipc/v1/enroll"),
        (Method::GET, "/ipc/v1/catalog"),
        (Method::POST, "/ipc/v1/select"),
        (Method::POST, "/ipc/v1/disconnect"),
        (Method::POST, "/ipc/v1/diagnostics"),
        (Method::GET, "/ipc/v1/private-key"),
    ] {
        let response = router
            .clone()
            .oneshot(request(method, path, "{}", false))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            response
                .headers()
                .get("access-control-allow-origin")
                .is_none()
        );
    }
    for token in ["a".repeat(63), "b".repeat(64), "a".repeat(65)] {
        let mut req = request(Method::GET, "/ipc/v1/status", "", true);
        req.headers_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        assert_eq!(
            router.clone().oneshot(req).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let response = router
        .oneshot(request(Method::GET, "/ipc/v1/status", "", true))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn ipc_strict_unknown_fields_body_limit_host_origin_and_no_cors() {
    let h = harness(true).await;
    let router = ipc::router(h.service.clone(), SecretString::new("a".repeat(64))).unwrap();
    for (path, body) in [
        (
            "/ipc/v1/login",
            r#"{"email":"person@example.com","password":"a-password","server_url":"https://evil.example"}"#,
        ),
        (
            "/ipc/v1/enroll",
            r#"{"name":"Device","executable_path":"cmd.exe"}"#,
        ),
        (
            "/ipc/v1/select",
            r#"{"selected_configurations":[],"routes":["0.0.0.0/0"]}"#,
        ),
        ("/ipc/v1/logout", r#"{"private_key":"must-not-echo"}"#),
        ("/ipc/v1/diagnostics", r#"{"command":"dump"}"#),
    ] {
        let response = router
            .clone()
            .oneshot(request(Method::POST, path, body, true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        assert!(
            !std::str::from_utf8(&bytes)
                .unwrap()
                .contains("must-not-echo")
        );
    }
    let response = router
        .clone()
        .oneshot(request(
            Method::POST,
            "/ipc/v1/login",
            &"x".repeat(IPC_BODY_LIMIT + 1),
            true,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let mut origin = request(Method::OPTIONS, "/ipc/v1/login", "{}", true);
    origin
        .headers_mut()
        .insert("origin", "https://browser.example".parse().unwrap());
    let response = router.clone().oneshot(origin).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(
        response
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );
    let mut host = request(Method::GET, "/ipc/v1/status", "", true);
    host.headers_mut()
        .insert("host", "attacker.example:43129".parse().unwrap());
    assert_eq!(
        router.clone().oneshot(host).await.unwrap().status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        router
            .clone()
            .oneshot(request(Method::OPTIONS, "/ipc/v1/login", "{}", true))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        router
            .clone()
            .oneshot(request(Method::GET, "/ipc/v1/private-key", "", true))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        router
            .oneshot(request(Method::GET, "/ipc/v1/status?url=evil", "", true))
            .await
            .unwrap()
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn ipc_login_and_enroll_return_safe_status_never_api_session_secrets() {
    let h = harness(true).await;
    let router = ipc::router(h.service.clone(), SecretString::new("a".repeat(64))).unwrap();
    let response = router
        .clone()
        .oneshot(request(
            Method::POST,
            "/ipc/v1/login",
            r#"{"email":"person@example.com","password":"a-password","totp_code":"123456"}"#,
            true,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 16384).await.unwrap();
    let status: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status["authenticated"], true);
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(!text.contains("access-secret"));
    assert!(!text.contains("refresh-secret"));
    assert!(!text.contains("a-password"));
    let response = router
        .oneshot(request(
            Method::POST,
            "/ipc/v1/enroll",
            r#"{"name":"Workstation"}"#,
            true,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 16384).await.unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(!text.contains(&private_key()));
    assert!(!text.contains(&public_key()));
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn persistent_ipc_certificate_authenticates_service_before_bearer_is_sent() {
    let h = harness(true).await;
    let config = tls::initialize(&h.store).unwrap();
    let pin = h.store.token_file().parent().unwrap().join("ipc-ca.pem");
    let first = std::fs::read(&pin).unwrap();
    tls::initialize(&h.store).unwrap();
    assert!(first == std::fs::read(&pin).unwrap());
    let token = h.store.rotate_ipc_token().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = ipc::router(h.service.clone(), token.clone()).unwrap();
    let (stop, receiver) = watch::channel(false);
    let server = tokio::spawn(tls::serve(listener, router, config, receiver));
    let client = ipc_client(&pin).unwrap();
    let response = client
        .get(format!("https://{address}/ipc/v1/status"))
        .header("host", IPC_ADDRESS)
        .bearer_auth(token.expose())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: linklet_connect::model::Status = response.json().await.unwrap();
    assert!(value.simulation);
    assert!(
        client
            .get(format!("http://{address}/ipc/v1/status"))
            .bearer_auth(token.expose())
            .send()
            .await
            .is_err()
    );
    stop.send(true).unwrap();
    server.await.unwrap().unwrap();
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn squatting_tls_server_with_wrong_pin_receives_no_bearer_or_password() {
    let h = harness(true).await;
    tls::initialize(&h.store).unwrap();
    let trusted_pin = h.store.token_file().parent().unwrap().join("ipc-ca.pem");
    let rogue_temp = tempfile::tempdir().unwrap();
    let rogue_store = ProtectedStore::open(
        rogue_temp.path().join("state"),
        rogue_temp.path().join("ipc/ipc.token"),
        None,
        false,
    )
    .unwrap();
    let rogue_config = tls::initialize(&rogue_store).unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let capture = hits.clone();
    let router = Router::new().route(
        "/ipc/v1/login",
        post(move || {
            let capture = capture.clone();
            async move {
                capture.fetch_add(1, Ordering::SeqCst);
                "must never receive a request"
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, receiver) = watch::channel(false);
    let server = tokio::spawn(tls::serve(listener, router, rogue_config, receiver));
    let client = ipc_client(&trusted_pin).unwrap();
    let result=tokio::time::timeout(Duration::from_secs(5),client.post(format!("https://{address}/ipc/v1/login")).bearer_auth("secret-ipc-bearer").json(&serde_json::json!({"email":"person@example.com","password":"secret-login-password"})).send()).await.unwrap();
    assert!(result.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    stop.send(true).unwrap();
    server.await.unwrap().unwrap();
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_matching_public_pin_with_wrong_san_still_receives_no_credentials() {
    let h = harness(true).await;
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    let certificate = params.self_signed(&key).unwrap();
    let pin = h
        .store
        .publish_ipc_certificate(certificate.pem().as_bytes())
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let capture = hits.clone();
    let router = Router::new().route(
        "/ipc/v1/login",
        post(move || {
            let capture = capture.clone();
            async move {
                capture.fetch_add(1, Ordering::SeqCst);
                "must not receive credentials"
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, receiver) = watch::channel(false);
    let server = tokio::spawn(tls::serve(listener, router, Arc::new(config), receiver));
    let result = ipc_client(&pin)
        .unwrap()
        .post(format!("https://{address}/ipc/v1/login"))
        .bearer_auth("ipc-secret")
        .json(&serde_json::json!({"password":"login-secret"}))
        .send()
        .await;
    assert!(result.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    stop.send(true).unwrap();
    server.await.unwrap().unwrap();
    h.service.shutdown().await.unwrap();
}
