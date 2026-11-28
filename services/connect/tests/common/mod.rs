#![allow(dead_code)]

use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{Timelike, Utc};
use ed25519_dalek::{Signer, SigningKey};
use linklet_connect::{
    ConnectError, Result,
    adapter::{LocalNetworks, NetworkAdapter, ResolvedPlan},
    backend::{
        Backend, DeviceEnrollment, DeviceRecord, Heartbeat, PlanResponse, SelectionInput,
        ValidationResponse,
    },
    command::{CommandExecutor, CommandOutput, CommandSpec, Tool},
    config::{BackendConfig, Platform, ServiceConfig},
    model::{
        Catalog, CatalogConfiguration, CatalogResource, CatalogVpn, LoginRequest, PeerDiagnostics,
        SecretString,
    },
    service::Service,
    store::{ProtectedStore, StoredSession},
};
use linklet_core::{
    ConnectionPlan, PlanGateway, Protocol, ResourceRule, RuleAction, SignedPlan, canonical_json,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify};
use zeroize::Zeroizing;

pub fn id(value: u128) -> String {
    uuid::Uuid::from_u128(value).to_string()
}
pub fn private_key() -> String {
    STANDARD.encode([5u8; 32])
}
pub fn public_key() -> String {
    STANDARD.encode([7u8; 32])
}
pub fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[11u8; 32])
}
pub fn signing_public_key() -> String {
    STANDARD.encode(signing_key().verifying_key().as_bytes())
}

pub fn plan(selected: Vec<String>, revision: u64, lease: i64) -> SignedPlan {
    let routes: Vec<_> = selected
        .iter()
        .map(|value| {
            if value == &id(21) {
                "10.50.0.0/16".to_owned()
            } else {
                "10.60.0.0/16".to_owned()
            }
        })
        .collect();
    let resources = routes
        .iter()
        .map(|destination| ResourceRule {
            destination: destination.clone(),
            protocol: Protocol::Tcp,
            port_from: Some(443),
            port_to: Some(443),
            action: RuleAction::Allow,
        })
        .collect();
    sign(ConnectionPlan {
        schema_version: 1,
        plan_id: id(100 + revision as u128),
        organization_id: id(1),
        revision,
        device_id: id(3),
        device_public_key: public_key(),
        client_tunnel_address: "100.96.0.2/32".to_owned(),
        expires_at: Utc::now().with_nanosecond(0).unwrap() + chrono::Duration::seconds(lease),
        selected_configurations: selected,
        gateways: vec![PlanGateway {
            vpn_id: id(31),
            worker_id: id(41),
            endpoint: "203.0.113.10:51820".to_owned(),
            server_public_key: STANDARD.encode([9u8; 32]),
            routes,
            dns: Vec::new(),
            resources,
        }],
        policy_revision: 1,
    })
}

pub fn sign(plan: ConnectionPlan) -> SignedPlan {
    let signature = STANDARD.encode(
        signing_key()
            .sign(&canonical_json(&plan).unwrap())
            .to_bytes(),
    );
    SignedPlan {
        plan,
        signature,
        key_id: "test-key".to_owned(),
    }
}

pub fn ready(signed: SignedPlan) -> PlanResponse {
    PlanResponse {
        id: signed.plan.plan_id.clone(),
        revision: signed.plan.revision,
        status: "ready".to_owned(),
        error: None,
        signed_plan: Some(
            serde_json::value::RawValue::from_string(serde_json::to_string(&signed).unwrap())
                .unwrap(),
        ),
        previous_plan_id: None,
        enforcement_deadline: None,
    }
}

pub fn device(approved: bool) -> DeviceRecord {
    DeviceRecord {
        id: id(3),
        organization_id: id(1),
        user_id: id(2),
        name: "Workstation".to_owned(),
        platform: Platform::current().unwrap().as_str().to_owned(),
        public_key: public_key(),
        os_version: None,
        client_version: Some("0.1.0".to_owned()),
        status: if approved { "approved" } else { "pending" }.to_owned(),
        tunnel_address: if approved {
            Some("100.96.0.2/32".to_owned())
        } else {
            None
        },
        selection_revision: 0,
        last_seen_at: None,
        diagnostic_state: None,
        created_at: Utc::now(),
    }
}

pub fn catalog() -> Catalog {
    Catalog {
        vpns: vec![CatalogVpn {
            id: id(31),
            name: "Private resources".to_owned(),
            country_code: Some("US".to_owned()),
            city: Some("Test".to_owned()),
            configurations: vec![21u128, 22]
                .into_iter()
                .map(|value| CatalogConfiguration {
                    id: id(value),
                    name: format!("Configuration {value}"),
                    resources: vec![CatalogResource {
                        id: id(value + 1000),
                        name: "HTTPS".to_owned(),
                        destination: if value == 21 {
                            "10.50.0.0/16"
                        } else {
                            "10.60.0.0/16"
                        }
                        .to_owned(),
                        protocol: "tcp".to_owned(),
                        port_from: Some(443),
                        port_to: Some(443),
                    }],
                })
                .collect(),
        }],
    }
}

pub fn session() -> StoredSession {
    StoredSession {
        access_token: SecretString::new("access-secret".to_owned()),
        refresh_token: SecretString::new("refresh-secret".to_owned()),
        expires_at: Utc::now() + chrono::Duration::minutes(10),
    }
}

pub struct MockBackend {
    pub available: AtomicBool,
    pub approved: AtomicBool,
    pub enrolled: AtomicBool,
    pub hang_poll: AtomicBool,
    pub renew: AtomicBool,
    pub requests: Mutex<Vec<Value>>,
    pub responses: Mutex<VecDeque<PlanResponse>>,
    pub polls: Mutex<VecDeque<PlanResponse>>,
    pub current: Mutex<Option<PlanResponse>>,
    pub revision: AtomicU64,
    pub refreshes: AtomicUsize,
    pub logouts: AtomicUsize,
    pub lease: AtomicU64,
    pub deprovision_pending: AtomicBool,
    pub disconnect_posts: AtomicUsize,
    pub revocation_polls: AtomicUsize,
    pub hang_refresh: AtomicBool,
    pub refresh_gate: Notify,
    pub access_lifetime: AtomicU64,
    pub expired_access: AtomicBool,
}

impl Default for MockBackend {
    fn default() -> Self {
        Self {
            available: AtomicBool::new(true),
            approved: AtomicBool::new(false),
            enrolled: AtomicBool::new(false),
            hang_poll: AtomicBool::new(false),
            renew: AtomicBool::new(false),
            requests: Mutex::new(Vec::new()),
            responses: Mutex::new(VecDeque::new()),
            polls: Mutex::new(VecDeque::new()),
            current: Mutex::new(None),
            revision: AtomicU64::new(0),
            refreshes: AtomicUsize::new(0),
            logouts: AtomicUsize::new(0),
            lease: AtomicU64::new(50),
            deprovision_pending: AtomicBool::new(false),
            disconnect_posts: AtomicUsize::new(0),
            revocation_polls: AtomicUsize::new(0),
            hang_refresh: AtomicBool::new(false),
            refresh_gate: Notify::new(),
            access_lifetime: AtomicU64::new(600),
            expired_access: AtomicBool::new(false),
        }
    }
}

impl MockBackend {
    fn check(&self) -> Result<()> {
        if self.available.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(ConnectError::new("backend_unavailable"))
        }
    }
}

#[async_trait]
impl Backend for MockBackend {
    async fn login(&self, request: &LoginRequest) -> Result<StoredSession> {
        self.check()?;
        self.requests.lock().await.push(json!({"login":request}));
        let mut session = session();
        session.expires_at = Utc::now()
            + chrono::Duration::seconds(self.access_lifetime.load(Ordering::SeqCst) as i64);
        Ok(session)
    }
    async fn refresh(&self, _refresh: &SecretString) -> Result<StoredSession> {
        self.check()?;
        self.refreshes.fetch_add(1, Ordering::SeqCst);
        if self.hang_refresh.load(Ordering::SeqCst) {
            self.refresh_gate.notified().await;
        }
        let mut session = session();
        session.access_token = SecretString::new("rotated-access-secret".to_owned());
        session.refresh_token = SecretString::new("rotated-refresh-secret".to_owned());
        Ok(session)
    }
    async fn logout(&self, _refresh: &SecretString) -> Result<()> {
        self.logouts.fetch_add(1, Ordering::SeqCst);
        self.check()
    }
    async fn enroll(
        &self,
        _access: &SecretString,
        request: &DeviceEnrollment,
    ) -> Result<DeviceRecord> {
        self.check()?;
        self.requests.lock().await.push(json!({"enroll":request}));
        self.enrolled.store(true, Ordering::SeqCst);
        Ok(device(self.approved.load(Ordering::SeqCst)))
    }
    async fn devices(&self, access: &SecretString) -> Result<Vec<DeviceRecord>> {
        self.check()?;
        if self.expired_access.load(Ordering::SeqCst) && !access.expose().starts_with("rotated-") {
            return Err(ConnectError::new("session_expired"));
        }
        Ok(if self.enrolled.load(Ordering::SeqCst) {
            vec![device(self.approved.load(Ordering::SeqCst))]
        } else {
            Vec::new()
        })
    }
    async fn catalog(&self, access: &SecretString, _id: &str) -> Result<Catalog> {
        self.check()?;
        if self.expired_access.load(Ordering::SeqCst) && !access.expose().starts_with("rotated-") {
            return Err(ConnectError::new("session_expired"));
        }
        if !self.approved.load(Ordering::SeqCst) {
            return Err(ConnectError::new("device_not_approved"));
        }
        Ok(catalog())
    }
    async fn validate_selection(
        &self,
        _access: &SecretString,
        request: &SelectionInput,
    ) -> Result<ValidationResponse> {
        self.check()?;
        self.requests.lock().await.push(json!({"validate":request}));
        Ok(ValidationResponse {
            valid: true,
            candidate: None,
            conflicts: Vec::new(),
        })
    }
    async fn create_plan(
        &self,
        _access: &SecretString,
        request: &SelectionInput,
    ) -> Result<PlanResponse> {
        self.check()?;
        self.requests.lock().await.push(json!({"select":request}));
        if request.selected_configurations.is_empty() {
            return Ok(PlanResponse {
                id: id(500),
                revision: 100,
                status: "disconnected".to_owned(),
                error: None,
                signed_plan: None,
                previous_plan_id: None,
                enforcement_deadline: None,
            });
        }
        let response = if let Some(response) = self.responses.lock().await.pop_front() {
            response
        } else {
            ready(plan(
                request.selected_configurations.clone(),
                self.revision.fetch_add(1, Ordering::SeqCst) + 1,
                self.lease.load(Ordering::SeqCst) as i64,
            ))
        };
        *self.current.lock().await = Some(response.clone());
        Ok(response)
    }
    async fn get_plan(&self, _access: &SecretString, _id: &str) -> Result<PlanResponse> {
        self.check()?;
        if self.hang_poll.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if let Some(response) = self.polls.lock().await.pop_front() {
            *self.current.lock().await = Some(response.clone());
            return Ok(response);
        }
        let mut response = self
            .current
            .lock()
            .await
            .clone()
            .ok_or_else(|| ConnectError::new("backend_invalid"))?;
        if response.status == "disconnecting" {
            self.revocation_polls.fetch_add(1, Ordering::SeqCst);
            if !self.deprovision_pending.load(Ordering::SeqCst) {
                response.status = "disconnected".to_owned();
            }
            return Ok(response);
        }
        if self.renew.load(Ordering::SeqCst) {
            let mut signed: SignedPlan =
                serde_json::from_str(response.signed_plan.as_ref().unwrap().get()).unwrap();
            signed.plan.expires_at = Utc::now().with_nanosecond(0).unwrap()
                + chrono::Duration::seconds(self.lease.load(Ordering::SeqCst) as i64);
            response = ready(sign(signed.plan));
        }
        Ok(response)
    }
    async fn disconnect(&self, _access: &SecretString, plan_id: &str) -> Result<PlanResponse> {
        self.check()?;
        self.disconnect_posts.fetch_add(1, Ordering::SeqCst);
        self.requests
            .lock()
            .await
            .push(json!({"disconnect":plan_id}));
        let response = PlanResponse {
            id: plan_id.to_owned(),
            revision: 100,
            status: if self.deprovision_pending.load(Ordering::SeqCst) {
                "disconnecting"
            } else {
                "disconnected"
            }
            .to_owned(),
            error: None,
            signed_plan: None,
            previous_plan_id: None,
            enforcement_deadline: None,
        };
        *self.current.lock().await = Some(response.clone());
        Ok(response)
    }
    async fn heartbeat(&self, _access: &SecretString, request: &Heartbeat) -> Result<()> {
        self.check()?;
        self.requests
            .lock()
            .await
            .push(json!({"heartbeat":request}));
        Ok(())
    }
}

#[derive(Default)]
pub struct MockExecutor {
    pub commands: Mutex<Vec<(Tool, Vec<String>, bool)>>,
}

#[async_trait]
impl CommandExecutor for MockExecutor {
    async fn execute(&self, spec: CommandSpec) -> Result<CommandOutput> {
        let args: Vec<_> = spec
            .args
            .iter()
            .map(|v| v.to_string_lossy().to_string())
            .collect();
        assert!(!args.iter().any(|v| v.contains(&private_key())));
        assert!(!format!("{spec:?}").contains(&private_key()));
        self.commands
            .lock()
            .await
            .push((spec.tool, args.clone(), spec.stdin.is_some()));
        let output = match args.as_slice() {
            [genkey] if genkey == "genkey" => private_key(),
            [pubkey] if pubkey == "pubkey" => {
                assert_eq!(spec.stdin.as_ref().unwrap().expose().trim(), private_key());
                public_key()
            }
            _ => panic!("unexpected mock command"),
        };
        Ok(CommandOutput {
            success: true,
            stdout: Zeroizing::new(format!("{output}\n").into_bytes()),
        })
    }
}

pub struct MockNetworks {
    pub subnets: Mutex<Vec<String>>,
}
impl Default for MockNetworks {
    fn default() -> Self {
        Self {
            subnets: Mutex::new(vec!["192.168.10.0/24".to_owned(), "fe80::/64".to_owned()]),
        }
    }
}
#[async_trait]
impl LocalNetworks for MockNetworks {
    async fn directly_connected(&self) -> Result<Vec<String>> {
        Ok(self.subnets.lock().await.clone())
    }
}

pub struct MockAdapter {
    pub simulation: bool,
    pub attempts: Mutex<Vec<u64>>,
    pub current: Mutex<Option<u64>>,
    pub fail_once: AtomicU64,
    pub hang_apply: AtomicBool,
    pub handshake: AtomicBool,
    pub removals: AtomicUsize,
    pub route_conflict: AtomicBool,
    pub apply_delay: Mutex<Option<Duration>>,
    pub cleanup_failure: AtomicBool,
    pub fail_rollback: AtomicBool,
    pub hang_diagnostics: AtomicBool,
    pub diagnostic_started: Notify,
    pub diagnostic_gate: Notify,
    pub diagnostics_failure: AtomicBool,
}
impl MockAdapter {
    fn new(simulation: bool) -> Self {
        Self {
            simulation,
            attempts: Mutex::new(Vec::new()),
            current: Mutex::new(None),
            fail_once: AtomicU64::new(0),
            hang_apply: AtomicBool::new(false),
            handshake: AtomicBool::new(false),
            removals: AtomicUsize::new(0),
            route_conflict: AtomicBool::new(false),
            apply_delay: Mutex::new(None),
            cleanup_failure: AtomicBool::new(false),
            fail_rollback: AtomicBool::new(false),
            hang_diagnostics: AtomicBool::new(false),
            diagnostic_started: Notify::new(),
            diagnostic_gate: Notify::new(),
            diagnostics_failure: AtomicBool::new(false),
        }
    }
}
#[async_trait]
impl NetworkAdapter for MockAdapter {
    fn simulation(&self) -> bool {
        self.simulation
    }
    async fn recover(&self) -> Result<()> {
        Ok(())
    }
    async fn preflight(&self, _plan: &ConnectionPlan) -> Result<()> {
        if self.route_conflict.load(Ordering::SeqCst) {
            Err(ConnectError::conflicts(vec!["10.50.0.0/16".to_owned()]))
        } else {
            Ok(())
        }
    }
    async fn apply(&self, plan: &ResolvedPlan, _key: &SecretString) -> Result<()> {
        self.attempts.lock().await.push(plan.plan.revision);
        let delay = *self.apply_delay.lock().await;
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        if self.hang_apply.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self.fail_once.load(Ordering::SeqCst) == plan.plan.revision {
            self.fail_once.store(
                if self.fail_rollback.load(Ordering::SeqCst) && plan.plan.revision == 2 {
                    1
                } else {
                    0
                },
                Ordering::SeqCst,
            );
            return Err(ConnectError::new("apply_failed"));
        }
        *self.current.lock().await = Some(plan.plan.revision);
        Ok(())
    }
    async fn remove(&self) -> Result<()> {
        self.removals.fetch_add(1, Ordering::SeqCst);
        if self.cleanup_failure.load(Ordering::SeqCst) {
            return Err(ConnectError::new("cleanup_failed"));
        }
        *self.current.lock().await = None;
        Ok(())
    }
    async fn diagnostics(&self, plan: &ConnectionPlan) -> Result<Vec<PeerDiagnostics>> {
        if self.hang_diagnostics.load(Ordering::SeqCst) {
            self.diagnostic_started.notify_one();
            self.diagnostic_gate.notified().await;
        }
        if self.diagnostics_failure.load(Ordering::SeqCst) {
            return Err(ConnectError::new("diagnostics_unavailable"));
        }
        Ok(plan
            .gateways
            .iter()
            .map(|g| PeerDiagnostics {
                vpn_id: g.vpn_id.clone(),
                last_handshake_at: if self.handshake.load(Ordering::SeqCst) {
                    Some(Utc::now().with_nanosecond(0).unwrap())
                } else {
                    None
                },
                rx_bytes: 1337,
                tx_bytes: 456,
            })
            .collect())
    }
}

pub struct Harness {
    pub temp: tempfile::TempDir,
    pub store: Arc<ProtectedStore>,
    pub backend: Arc<MockBackend>,
    pub adapter: Arc<MockAdapter>,
    pub networks: Arc<MockNetworks>,
    pub executor: Arc<MockExecutor>,
    pub service: Arc<Service>,
}

pub async fn harness(simulation: bool) -> Harness {
    harness_with_timeout(simulation, Duration::from_secs(1)).await
}
pub async fn harness_with_timeout(simulation: bool, provisioning_timeout: Duration) -> Harness {
    let temp = tempfile::tempdir().unwrap();
    let store = Arc::new(
        ProtectedStore::open(
            temp.path().join("state"),
            temp.path().join("ipc/ipc.token"),
            None,
            false,
        )
        .unwrap(),
    );
    let backend = Arc::new(MockBackend::default());
    let adapter = Arc::new(MockAdapter::new(simulation));
    let networks = Arc::new(MockNetworks::default());
    let executor = Arc::new(MockExecutor::default());
    let config = service_config(simulation, provisioning_timeout);
    let service = Service::new(
        config,
        backend.clone(),
        adapter.clone(),
        networks.clone(),
        executor.clone(),
        store.clone(),
    )
    .await
    .unwrap();
    Harness {
        temp,
        store,
        backend,
        adapter,
        networks,
        executor,
        service,
    }
}

pub fn service_config(simulation: bool, provisioning_timeout: Duration) -> ServiceConfig {
    ServiceConfig {
        backend: BackendConfig {
            server_url: "https://198.51.100.10".parse().unwrap(),
            trusted_ca: None,
            insecure_loopback: false,
            signing_public_key: signing_public_key(),
            signing_key_id: "test-key".to_owned(),
        },
        platform: Platform::current().unwrap(),
        simulation,
        provisioning_timeout,
        poll_interval: Duration::from_millis(10),
        monitor_interval: Duration::from_millis(25),
        renewal_margin: Duration::from_secs(2),
    }
}

pub async fn enroll(h: &Harness) {
    h.service
        .login(LoginRequest {
            email: "person@example.com".to_owned(),
            password: SecretString::new("a-test-password".to_owned()),
            totp_code: Some(SecretString::new("123456".to_owned())),
        })
        .await
        .unwrap();
    h.service
        .enroll(linklet_connect::model::EnrollRequest {
            name: "Workstation".to_owned(),
        })
        .await
        .unwrap();
}

pub async fn approve(h: &Harness) {
    enroll(h).await;
    h.backend.approved.store(true, Ordering::SeqCst);
}

pub async fn settled(service: &Service) -> linklet_connect::model::Status {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let status = service.status().await;
            if !status.operation_pending {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("operation must settle")
}
