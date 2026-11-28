use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::{Duration, Timelike, Utc};
use linklet_core::{DesiredState, WorkerHeartbeat};
use linklet_node::store::ProtectedStore;
use linklet_node::transport::{
    ControlClient, Credentials, backoff, enroll, rotate_credentials, validate_certificate,
    validate_remote_url,
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

fn id(n: u128) -> String {
    uuid::Uuid::from_u128(n).to_string()
}

struct Authority {
    key: KeyPair,
    certificate: Certificate,
}
impl Authority {
    fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![]).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "Linklet public test CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let certificate = params.self_signed(&key).unwrap();
        Self { key, certificate }
    }
    fn issue(&self, server: bool) -> (KeyPair, Certificate) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(if server {
            vec!["127.0.0.1".into(), "localhost".into()]
        } else {
            vec![]
        })
        .unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![if server {
            ExtendedKeyUsagePurpose::ServerAuth
        } else {
            ExtendedKeyUsagePurpose::ClientAuth
        }];
        let certificate = params
            .signed_by(&key, &self.certificate, &self.key)
            .unwrap();
        (key, certificate)
    }
    fn acceptor(&self, mutual: bool) -> TlsAcceptor {
        let (key, certificate) = self.issue(true);
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap();
        let builder = if mutual {
            let mut roots = RootCertStore::empty();
            roots.add(self.certificate.der().clone()).unwrap();
            let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
                .build()
                .unwrap();
            builder.with_client_cert_verifier(verifier)
        } else {
            builder.with_no_client_auth()
        };
        let config = builder
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        TlsAcceptor::from(Arc::new(config))
    }
    fn credentials(&self, url: String) -> (Credentials, CertificateDer<'static>) {
        let (key, certificate) = self.issue(false);
        let der = certificate.der().clone();
        (
            Credentials {
                worker_id: id(2),
                organization_id: id(1),
                worker_url: url,
                private_key_pem: key.serialize_pem(),
                certificate_pem: certificate.pem(),
                ca_certificate_pem: self.certificate.pem(),
            },
            der,
        )
    }
}

fn desired() -> DesiredState {
    let issued_at = Utc::now().with_nanosecond(0).unwrap();
    DesiredState {
        schema_version: 1,
        organization_id: id(1),
        worker_id: id(2),
        revision: 1,
        issued_at,
        expires_at: issued_at + Duration::seconds(60),
        gateways: vec![],
    }
}

async fn request(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let read = stream.read(&mut buffer).await.unwrap();
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..read]);
        assert!(bytes.len() <= 1024 * 1024);
        if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            let header = std::str::from_utf8(&bytes[..end]).unwrap();
            let length = header
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            if bytes.len() >= end + 4 + length {
                return bytes;
            }
        }
    }
    bytes
}

async fn reply(stream: &mut (impl AsyncWrite + Unpin), status: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let _ = stream.shutdown().await;
}

#[tokio::test]
async fn genuine_mutual_tls_heartbeat_uses_worker_identity_and_gets_full_snapshot() {
    let authority = Authority::new();
    let acceptor = authority.acceptor(true);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let (credentials, certificate) = authority.credentials(url);
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        assert_eq!(
            stream.get_ref().1.peer_certificates().unwrap()[0],
            certificate
        );
        let bytes = request(&mut stream).await;
        assert!(bytes.starts_with(b"POST /worker/v1/heartbeat HTTP/1.1"));
        let body = bytes
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap()
            + 4;
        let heartbeat: WorkerHeartbeat = serde_json::from_slice(&bytes[body..]).unwrap();
        assert_eq!(heartbeat.worker_id, id(2));
        reply(
            &mut stream,
            "200 OK",
            &serde_json::to_vec(&desired()).unwrap(),
        )
        .await;
    });
    let heartbeat = WorkerHeartbeat {
        worker_id: id(2),
        version: "0.1.0".into(),
        capabilities: vec!["simulation".into()],
        applied_revision: 0,
        gateway_status: vec![],
        error_code: Some("simulation".into()),
    };
    let snapshot = ControlClient::new(&credentials)
        .unwrap()
        .heartbeat(&heartbeat)
        .await
        .unwrap();
    assert_eq!(snapshot.worker_id, id(2));
    assert_eq!(snapshot.revision, 1);
    task.await.unwrap();
}

#[tokio::test]
async fn worker_listener_rejects_client_without_certificate() {
    let authority = Authority::new();
    let acceptor = authority.acceptor(true);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://{}/worker/v1/desired-state",
        listener.local_addr().unwrap()
    );
    let ca = reqwest::Certificate::from_pem(authority.certificate.pem().as_bytes()).unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        assert!(acceptor.accept(stream).await.is_err());
    });
    let client = reqwest::Client::builder()
        .no_proxy()
        .tls_built_in_root_certs(false)
        .add_root_certificate(ca)
        .build()
        .unwrap();
    assert!(client.get(url).send().await.is_err());
    task.await.unwrap();
}

#[tokio::test]
async fn wrong_worker_server_ca_fails_closed() {
    let authority = Authority::new();
    let wrong = Authority::new();
    let acceptor = authority.acceptor(true);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let (mut credentials, _) = authority.credentials(url);
    credentials.ca_certificate_pem = wrong.certificate.pem();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        assert!(acceptor.accept(stream).await.is_err());
    });
    assert_eq!(
        ControlClient::new(&credentials)
            .unwrap()
            .desired_state()
            .await
            .unwrap_err()
            .code(),
        "control_plane_unavailable"
    );
    task.await.unwrap();
}

#[tokio::test]
async fn remote_revocation_error_and_body_are_sanitized() {
    let authority = Authority::new();
    let acceptor = authority.acceptor(true);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let (credentials, _) = authority.credentials(url);
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        request(&mut stream).await;
        reply(
            &mut stream,
            "403 Forbidden",
            b"{\"error\":\"PrivateKey = DO_NOT_LOG\"}",
        )
        .await;
    });
    let error = ControlClient::new(&credentials)
        .unwrap()
        .desired_state()
        .await
        .unwrap_err();
    assert_eq!(error.code(), "control_plane_rejected");
    assert!(!error.to_string().contains("DO_NOT_LOG"));
    task.await.unwrap();
}

#[tokio::test]
async fn unknown_snapshot_fields_are_rejected_after_real_tls() {
    let authority = Authority::new();
    let acceptor = authority.acceptor(true);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let (credentials, _) = authority.credentials(url);
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        request(&mut stream).await;
        let mut value = serde_json::to_value(desired()).unwrap();
        value["command"] = json!("allow_everything");
        reply(&mut stream, "200 OK", &serde_json::to_vec(&value).unwrap()).await;
    });
    assert_eq!(
        ControlClient::new(&credentials)
            .unwrap()
            .desired_state()
            .await
            .unwrap_err()
            .code(),
        "invalid_control_plane_response"
    );
    task.await.unwrap();
}

#[tokio::test]
async fn enrollment_sends_token_once_and_only_public_csr_over_https() {
    let authority = Arc::new(Authority::new());
    let acceptor = authority.acceptor(false);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let task_calls = calls.clone();
    let task_authority = authority.clone();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        let bytes = request(&mut stream).await;
        task_calls.fetch_add(1, Ordering::SeqCst);
        assert!(bytes.starts_with(b"POST /api/v1/workers/enroll HTTP/1.1"));
        let body = bytes
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap()
            + 4;
        let value: Value = serde_json::from_slice(&bytes[body..]).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 3);
        assert!(value.get("private_key_pem").is_none());
        let csr = value["csr_pem"].as_str().unwrap();
        assert!(csr.contains("BEGIN CERTIFICATE REQUEST"));
        assert!(!csr.contains("PRIVATE KEY"));
        let mut request = CertificateSigningRequestParams::from_pem(csr).unwrap();
        request.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        request.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let certificate = request
            .signed_by(&task_authority.certificate, &task_authority.key)
            .unwrap();
        let response = json!({"worker_id":id(2),"organization_id":id(1),"certificate_pem":certificate.pem(),"ca_certificate_pem":task_authority.certificate.pem(),"worker_url":"https://127.0.0.1:8443"});
        reply(
            &mut stream,
            "200 OK",
            &serde_json::to_vec(&response).unwrap(),
        )
        .await;
    });
    let temp = tempfile::tempdir().unwrap();
    let store = ProtectedStore::open(&temp.path().join("node")).unwrap();
    let credentials = enroll(
        &store,
        &url,
        "test-node",
        Zeroizing::new("PUBLIC_TEST_ONE_TIME_TOKEN".into()),
        Some(authority.certificate.pem().as_bytes()),
        false,
    )
    .await
    .unwrap();
    assert_eq!(credentials.worker_id, id(2));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    credentials.validate().unwrap();
    assert!(
        store
            .read_private("enrollment-pending.json")
            .unwrap()
            .is_none()
    );
    assert!(Credentials::load(&store).is_ok());
    task.await.unwrap();
}

#[tokio::test]
async fn ambiguous_enrollment_response_never_retries_token_and_keeps_pending_key() {
    let authority = Authority::new();
    let acceptor = authority.acceptor(false);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let task_calls = calls.clone();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        request(&mut stream).await;
        task_calls.fetch_add(1, Ordering::SeqCst);
        reply(&mut stream, "200 OK", b"{\"unexpected\":true}").await;
    });
    let temp = tempfile::tempdir().unwrap();
    let store = ProtectedStore::open(&temp.path().join("node")).unwrap();
    let result = enroll(
        &store,
        &url,
        "test-node",
        Zeroizing::new("PUBLIC_TEST_ONE_TIME_TOKEN".into()),
        Some(authority.certificate.pem().as_bytes()),
        false,
    )
    .await;
    assert!(result.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(store.read_private("identity.json").unwrap().is_none());
    let pending = store
        .read_private("enrollment-pending.json")
        .unwrap()
        .unwrap();
    assert!(
        !std::str::from_utf8(&pending)
            .unwrap()
            .contains("PUBLIC_TEST_ONE_TIME_TOKEN")
    );
    task.await.unwrap();
}

#[test]
fn certificate_must_match_local_key_and_client_usage() {
    let authority = Authority::new();
    let (key, certificate) = authority.issue(false);
    let (wrong, server) = authority.issue(true);
    validate_certificate(&key.serialize_pem(), &certificate.pem(), Utc::now()).unwrap();
    assert!(validate_certificate(&wrong.serialize_pem(), &certificate.pem(), Utc::now()).is_err());
    assert!(validate_certificate(&wrong.serialize_pem(), &server.pem(), Utc::now()).is_err());
}

#[test]
fn remote_https_and_explicit_numeric_loopback_exception_are_strict() {
    for url in [
        "http://example.com",
        "http://localhost",
        "ftp://127.0.0.1",
        "https://user:password@example.com",
        "https://x/path",
        "https://x?token=abc",
        "https://x#trust",
    ] {
        assert!(validate_remote_url(url, true).is_err());
    }
    assert!(validate_remote_url("http://127.0.0.1:8080", false).is_err());
    validate_remote_url("http://127.0.0.1:8080", true).unwrap();
    validate_remote_url("http://[::1]:8080", true).unwrap();
    validate_remote_url("https://workers.example.com:8443", false).unwrap();
}

#[test]
fn reconnect_backoff_is_jittered_and_bounded() {
    for attempt in [0, 1, 2, 10, u32::MAX] {
        for jitter in [0.0, 0.5, 1.0] {
            let delay = backoff(attempt, jitter);
            assert!(delay.as_secs_f64() >= 1.0 && delay.as_secs_f64() <= 30.0);
        }
    }
    assert_ne!(backoff(2, 0.0), backoff(2, 1.0));
}

#[tokio::test]
async fn rotation_persists_replacement_before_activation_and_atomically_replaces_identity() {
    let authority = Arc::new(Authority::new());
    let acceptor = authority.acceptor(true);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let (old, old_certificate) = authority.credentials(url);
    let temp = tempfile::tempdir().unwrap();
    let store = ProtectedStore::open(&temp.path().join("node")).unwrap();
    store.write_json("identity.json", &old).unwrap();
    let task_store = store.clone();
    let task_authority = authority.clone();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        assert_eq!(
            stream.get_ref().1.peer_certificates().unwrap()[0],
            old_certificate
        );
        let bytes = request(&mut stream).await;
        assert!(bytes.starts_with(b"POST /worker/v1/rotate HTTP/1.1"));
        let offset = bytes
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap()
            + 4;
        let value: Value = serde_json::from_slice(&bytes[offset..]).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 1);
        let mut csr =
            CertificateSigningRequestParams::from_pem(value["csr_pem"].as_str().unwrap()).unwrap();
        csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let certificate = csr
            .signed_by(&task_authority.certificate, &task_authority.key)
            .unwrap();
        reply(
            &mut stream,
            "200 OK",
            &serde_json::to_vec(&json!({"certificate_pem":certificate.pem()})).unwrap(),
        )
        .await;
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        assert_eq!(
            stream.get_ref().1.peer_certificates().unwrap()[0],
            certificate.der().clone()
        );
        let pending = task_store
            .read_json::<Value>("rotation-pending.json")
            .unwrap()
            .unwrap();
        assert!(pending["certificate_pem"].is_string());
        request(&mut stream).await;
        reply(
            &mut stream,
            "200 OK",
            &serde_json::to_vec(&desired()).unwrap(),
        )
        .await;
    });
    let replacement = rotate_credentials(&store, &old).await.unwrap();
    assert!(replacement.private_key_pem != old.private_key_pem);
    replacement.validate().unwrap();
    let loaded = Credentials::load(&store).unwrap();
    assert!(loaded.certificate_pem == replacement.certificate_pem);
    assert!(
        store
            .read_private("rotation-pending.json")
            .unwrap()
            .is_none()
    );
    task.await.unwrap();
}

#[tokio::test]
async fn lost_rotation_response_retries_identical_durable_csr_with_old_certificate() {
    let authority = Arc::new(Authority::new());
    let acceptor = authority.acceptor(true);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let (old, _) = authority.credentials(url);
    let task_authority = authority.clone();
    let task = tokio::spawn(async move {
        let mut original = String::new();
        let mut certificate = String::new();
        for attempt in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            let bytes = request(&mut stream).await;
            let offset = bytes
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .unwrap()
                + 4;
            let value: Value = serde_json::from_slice(&bytes[offset..]).unwrap();
            let csr_pem = value["csr_pem"].as_str().unwrap();
            if attempt == 0 {
                original = csr_pem.into();
                let mut csr = CertificateSigningRequestParams::from_pem(csr_pem).unwrap();
                csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
                certificate = csr
                    .signed_by(&task_authority.certificate, &task_authority.key)
                    .unwrap()
                    .pem();
                reply(&mut stream, "200 OK", b"{\"lost\":true}").await;
            } else {
                assert!(csr_pem == original);
                reply(
                    &mut stream,
                    "200 OK",
                    &serde_json::to_vec(&json!({"certificate_pem":certificate})).unwrap(),
                )
                .await;
            }
        }
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        request(&mut stream).await;
        reply(
            &mut stream,
            "200 OK",
            &serde_json::to_vec(&desired()).unwrap(),
        )
        .await;
    });
    let temp = tempfile::tempdir().unwrap();
    let store = ProtectedStore::open(&temp.path().join("node")).unwrap();
    store.write_json("identity.json", &old).unwrap();
    assert!(rotate_credentials(&store, &old).await.is_err());
    assert!(
        store
            .read_json::<Value>("rotation-pending.json")
            .unwrap()
            .unwrap()["certificate_pem"]
            .is_null()
    );
    rotate_credentials(&store, &old).await.unwrap();
    assert!(
        store
            .read_private("rotation-pending.json")
            .unwrap()
            .is_none()
    );
    task.await.unwrap();
}

#[tokio::test]
async fn failed_replacement_probe_preserves_old_identity_and_pending_replacement() {
    let authority = Authority::new();
    let acceptor = authority.acceptor(true);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let (old, _) = authority.credentials(url.clone());
    let (replacement, _) = authority.credentials(url);
    let temp = tempfile::tempdir().unwrap();
    let store = ProtectedStore::open(&temp.path().join("node")).unwrap();
    store.write_json("identity.json", &old).unwrap();
    store.write_json("rotation-pending.json", &json!({"name":"Linklet Node","control_plane_url":old.worker_url,"private_key_pem":replacement.private_key_pem,"csr_pem":"retained-public-csr","certificate_pem":replacement.certificate_pem})).unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        request(&mut stream).await;
        reply(&mut stream, "403 Forbidden", b"{}").await;
    });
    assert!(rotate_credentials(&store, &old).await.is_err());
    assert!(Credentials::load(&store).unwrap().certificate_pem == old.certificate_pem);
    assert!(
        store
            .read_private("rotation-pending.json")
            .unwrap()
            .is_some()
    );
    task.await.unwrap();
}
