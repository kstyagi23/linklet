use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use linklet_core::{
    PlanTrust, RevisionRecord, SignedPlan, check_revision, detect_local_conflicts,
    semantic_plan_hash, validate_initial_adapter, verify_signed_plan_json,
};
use tokio::{
    sync::{Mutex, RwLock},
    task::JoinHandle,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use crate::{
    ConnectError, Result,
    adapter::{AdapterDiagnostics, LocalNetworks, NetworkAdapter, ResolvedPlan, route_contains_ip},
    backend::{Backend, DeviceEnrollment, DeviceRecord, Heartbeat, PlanResponse, SelectionInput},
    command::{CommandExecutor, generate_key},
    config::ServiceConfig,
    model::{
        Catalog, ConnectionState, Diagnostics, EnrollRequest, LoginRequest, PeerDiagnostics,
        SecretString, SelectRequest, Status, TrafficSnapshot,
    },
    store::{DeviceIdentity, ProtectedStore, StoredSession},
};

#[derive(Clone)]
struct ActivePlan {
    signed: SignedPlan,
    resolved: ResolvedPlan,
    deadline: Instant,
    applied_at: DateTime<Utc>,
    local_subnets: Vec<String>,
    semantic_hash: [u8; 32],
}

impl ActivePlan {
    fn valid(&self) -> bool {
        self.deadline > Instant::now() && self.signed.plan.expires_at > Utc::now()
    }

    fn same_generation(&self, other: &Self) -> bool {
        self.deadline == other.deadline
            && self.applied_at == other.applied_at
            && self.semantic_hash == other.semantic_hash
            && self.signed.plan.plan_id == other.signed.plan.plan_id
            && self.signed.plan.revision == other.signed.plan.revision
    }
}

#[derive(Clone)]
struct CachedDiagnostics {
    active: ActivePlan,
    generation: u64,
    acquired_at: Instant,
    sample: AdapterDiagnostics,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingRevocation {
    plan_id: Option<String>,
    device_id: Option<String>,
    requested: bool,
}

pub struct Service {
    config: ServiceConfig,
    backend: Arc<dyn Backend>,
    adapter: Arc<dyn NetworkAdapter>,
    networks: Arc<dyn LocalNetworks>,
    executor: Arc<dyn CommandExecutor>,
    store: Arc<ProtectedStore>,
    status: RwLock<Status>,
    session: Mutex<Option<StoredSession>>,
    identity: Mutex<Option<DeviceIdentity>>,
    active: Mutex<Option<ActivePlan>>,
    diagnostic_cache: Mutex<Option<CachedDiagnostics>>,
    diagnostic_poll: Mutex<()>,
    desired: Mutex<Vec<String>>,
    pending_plan: Mutex<Option<String>>,
    revocations: Mutex<Vec<PendingRevocation>>,
    operation: Arc<Mutex<()>>,
    network_gate: Mutex<()>,
    selection_task: Mutex<Option<(u64, CancellationToken)>>,
    generation: AtomicU64,
    credential_epoch: AtomicU64,
    reconnect: AtomicBool,
    stop: CancellationToken,
}

impl Service {
    pub async fn new(
        config: ServiceConfig,
        backend: Arc<dyn Backend>,
        adapter: Arc<dyn NetworkAdapter>,
        networks: Arc<dyn LocalNetworks>,
        executor: Arc<dyn CommandExecutor>,
        store: Arc<ProtectedStore>,
    ) -> Result<Arc<Self>> {
        config.validate()?;
        if adapter.simulation() != config.simulation {
            return Err(ConnectError::new("configuration_invalid"));
        }
        let session = store.load::<StoredSession>("session.json")?;
        let identity = store.load::<DeviceIdentity>("identity.json")?;
        let revocations = store
            .load::<Vec<PendingRevocation>>("revocations.json")?
            .unwrap_or_default();
        if revocations.len() > 64
            || revocations.iter().any(|r| {
                (r.plan_id.is_none() && r.device_id.is_none())
                    || r.plan_id
                        .iter()
                        .chain(r.device_id.iter())
                        .any(|id| uuid::Uuid::parse_str(id).is_err())
            })
        {
            return Err(ConnectError::new("storage_failed"));
        }
        if let Some(identity) = &identity {
            crate::command::validate_wg_key(&identity.public_key)?;
            if identity
                .device_id
                .as_ref()
                .is_some_and(|id| uuid::Uuid::parse_str(id).is_err())
                || identity.platform != config.platform.as_str()
            {
                return Err(ConnectError::new("storage_failed"));
            }
            if let Some(address) = &identity.client_tunnel_address {
                let source = address
                    .parse::<ipnet::Ipv4Net>()
                    .map_err(|_| ConnectError::new("storage_failed"))?;
                let pool = linklet_core::CLIENT_POOL
                    .parse::<ipnet::IpNet>()
                    .map_err(|_| ConnectError::new("storage_failed"))?;
                if source.prefix_len() != 32
                    || source.to_string() != *address
                    || !pool.contains(&IpAddr::V4(source.addr()))
                {
                    return Err(ConnectError::new("storage_failed"));
                }
            }
        }
        let mut status = Status::new(config.simulation);
        status.authenticated = session.is_some();
        let service = Arc::new(Self {
            config,
            backend,
            adapter,
            networks,
            executor,
            store,
            status: RwLock::new(status),
            session: Mutex::new(session),
            identity: Mutex::new(identity),
            active: Mutex::new(None),
            diagnostic_cache: Mutex::new(None),
            diagnostic_poll: Mutex::new(()),
            desired: Mutex::new(Vec::new()),
            pending_plan: Mutex::new(None),
            revocations: Mutex::new(revocations),
            operation: Arc::new(Mutex::new(())),
            network_gate: Mutex::new(()),
            selection_task: Mutex::new(None),
            generation: AtomicU64::new(0),
            credential_epoch: AtomicU64::new(0),
            reconnect: AtomicBool::new(false),
            stop: CancellationToken::new(),
        });
        // Restart never restores networking from a cached signed plan.
        service.adapter.recover().await?;
        Ok(service)
    }

    pub async fn status(&self) -> Status {
        self.status.read().await.clone()
    }

    async fn access(&self) -> Result<SecretString> {
        let epoch = self.credential_epoch.load(Ordering::SeqCst);
        let mut session = self.session.lock().await;
        let current = session
            .as_ref()
            .ok_or_else(|| ConnectError::new("authentication_required"))?;
        if current.expires_at > Utc::now() + chrono::Duration::seconds(10) {
            return Ok(current.access_token.clone());
        }
        let refreshed = self.backend.refresh(&current.refresh_token).await;
        if self.credential_epoch.load(Ordering::SeqCst) != epoch {
            if let Ok(refreshed) = refreshed {
                let backend = self.backend.clone();
                tokio::spawn(async move {
                    let _ = backend.logout(&refreshed.refresh_token).await;
                });
            }
            *session = None;
            let _ = self.store.remove("session.json");
            return Err(ConnectError::new("authentication_required"));
        }
        match refreshed {
            Ok(refreshed) => {
                if let Err(error) = self.store.save("session.json", &refreshed) {
                    *session = None;
                    let _ = self.store.remove("session.json");
                    self.status.write().await.authenticated = false;
                    return Err(error);
                }
                let access = refreshed.access_token.clone();
                *session = Some(refreshed);
                self.status.write().await.authenticated = true;
                Ok(access)
            }
            Err(error) => {
                // A lost rotating-refresh response is not replayed as if it were still valid.
                *session = None;
                let _ = self.store.remove("session.json");
                self.status.write().await.authenticated = false;
                Err(error)
            }
        }
    }

    async fn authenticated<T, F, Fut>(&self, token: &SecretString, operation: F) -> Result<T>
    where
        F: Fn(SecretString) -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let result = operation(token.clone()).await;
        if result
            .as_ref()
            .is_err_and(|error| error.0 == "authentication_required")
        {
            let mut session = self.session.lock().await;
            if session
                .as_ref()
                .is_some_and(|s| s.access_token.expose() == token.expose())
            {
                *session = None;
                let _ = self.store.remove("session.json");
                self.status.write().await.authenticated = false;
            }
            return result;
        }
        if !result
            .as_ref()
            .is_err_and(|error| error.0 == "session_expired")
        {
            return result;
        }
        // Only an authenticated endpoint's explicit expiry may rotate/retry. Login/TOTP
        // failures never enter this path, and concurrent callers reuse the first rotation.
        {
            let mut session = self.session.lock().await;
            let current = session
                .as_mut()
                .ok_or_else(|| ConnectError::new("authentication_required"))?;
            if current.access_token.expose() == token.expose() {
                current.expires_at = Utc::now();
            }
        }
        let fresh = self.access().await?;
        let retried = operation(fresh.clone()).await;
        if retried
            .as_ref()
            .is_err_and(|error| matches!(error.0, "session_expired" | "authentication_required"))
        {
            let mut session = self.session.lock().await;
            if session
                .as_ref()
                .is_some_and(|s| s.access_token.expose() == fresh.expose())
            {
                *session = None;
                let _ = self.store.remove("session.json");
                self.status.write().await.authenticated = false;
            }
        }
        retried
    }

    pub async fn login(self: &Arc<Self>, request: LoginRequest) -> Result<Status> {
        request.validate()?;
        let _guard = self
            .operation
            .clone()
            .try_lock_owned()
            .map_err(|_| ConnectError::new("busy"))?;
        {
            let mut status = self.status.write().await;
            if status.operation_pending {
                return Err(ConnectError::new("busy"));
            }
            status.operation_pending = true;
        }
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let cancel = CancellationToken::new();
        *self.selection_task.lock().await = Some((generation, cancel.clone()));
        let operation = async {
            let _network = self.network_gate.lock().await;
            self.adapter
                .remove()
                .await
                .map_err(|_| ConnectError::new("cleanup_failed"))?;
            *self.active.lock().await = None;
            self.desired.lock().await.clear();
            self.clear_plan_status(ConnectionState::Disconnected, None)
                .await;
            self.credential_epoch.fetch_add(1, Ordering::SeqCst);
            let old = self.session.lock().await.take();
            self.store.remove("session.json")?;
            self.status.write().await.authenticated = false;
            if let Some(old) = old {
                let backend = self.backend.clone();
                tokio::spawn(async move {
                    let _ = backend.logout(&old.refresh_token).await;
                });
            }
            let session = self.backend.login(&request).await?;
            self.store.save("session.json", &session)?;
            *self.session.lock().await = Some(session);
            self.status.write().await.authenticated = true;
            Ok(())
        };
        let result: Result<()> = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ConnectError::new("busy")),
            result = operation => result,
        };
        if self.generation.load(Ordering::SeqCst) != generation {
            return Err(ConnectError::new("busy"));
        }
        *self.selection_task.lock().await = None;
        self.status.write().await.operation_pending = false;
        if let Err(error) = result {
            self.status.write().await.error = Some(error.safe());
            return Err(error);
        }
        self.status.write().await.error = None;
        Ok(self.status().await)
    }

    pub async fn enroll(self: &Arc<Self>, request: EnrollRequest) -> Result<Status> {
        request.validate()?;
        let _guard = self
            .operation
            .clone()
            .try_lock_owned()
            .map_err(|_| ConnectError::new("busy"))?;
        {
            let mut status = self.status.write().await;
            if status.operation_pending {
                return Err(ConnectError::new("busy"));
            }
            status.operation_pending = true;
        }
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let cancel = CancellationToken::new();
        *self.selection_task.lock().await = Some((generation, cancel.clone()));
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ConnectError::new("busy")),
            result = self.enroll_inner(request) => result,
        };
        if self.generation.load(Ordering::SeqCst) != generation {
            return Err(ConnectError::new("busy"));
        }
        *self.selection_task.lock().await = None;
        self.status.write().await.operation_pending = false;
        if let Err(error) = result {
            self.status.write().await.error = Some(error.safe());
            return Err(error);
        }
        self.status.write().await.error = None;
        Ok(self.status().await)
    }

    async fn enroll_inner(&self, request: EnrollRequest) -> Result<()> {
        let access = self.access().await?;
        let existing = self.identity.lock().await.clone();
        if existing.as_ref().is_some_and(|i| i.device_id.is_some()) {
            let _ = self.authorized_device(&access, false).await?;
            return Ok(());
        }
        let mut identity = if let Some(identity) = existing {
            identity
        } else {
            let (private, public_key) = generate_key(self.executor.as_ref()).await?;
            self.store
                .write_secret("wg.key", private.expose().as_bytes())?;
            let identity = DeviceIdentity {
                device_id: None,
                public_key,
                name: request.name.clone(),
                platform: self.config.platform.as_str().to_owned(),
                client_tunnel_address: None,
                highest_revision: 0,
                semantic_hash: None,
            };
            self.store.save("identity.json", &identity)?;
            *self.identity.lock().await = Some(identity.clone());
            identity
        };
        if self.store.read_secret("wg.key")?.is_none() {
            return Err(ConnectError::new("key_unavailable"));
        }
        // A response lost after enrollment is recovered by its public identity, never by regenerating a key.
        let records = self
            .authenticated(&access, |access| {
                let backend = self.backend.clone();
                async move { backend.devices(&access).await }
            })
            .await?;
        let record = if let Some(record) = records
            .into_iter()
            .find(|r| r.public_key == identity.public_key)
        {
            record
        } else {
            let request = DeviceEnrollment {
                name: identity.name.clone(),
                platform: identity.platform.clone(),
                public_key: identity.public_key.clone(),
                client_version: env!("CARGO_PKG_VERSION").to_owned(),
            };
            self.authenticated(&access, |access| {
                let backend = self.backend.clone();
                let request = request.clone();
                async move { backend.enroll(&access, &request).await }
            })
            .await?
        };
        validate_device(&record, &identity)?;
        if record.status == "revoked" {
            return Err(ConnectError::new("device_not_approved"));
        }
        identity.device_id = Some(record.id.clone());
        self.store.save("identity.json", &identity)?;
        *self.identity.lock().await = Some(identity);
        self.status.write().await.device = Some(record.view());
        Ok(())
    }

    async fn authorized_device(
        &self,
        access: &SecretString,
        require_approved: bool,
    ) -> Result<DeviceRecord> {
        let identity = self
            .identity
            .lock()
            .await
            .clone()
            .ok_or_else(|| ConnectError::new("device_required"))?;
        let id = identity
            .device_id
            .as_ref()
            .ok_or_else(|| ConnectError::new("device_required"))?;
        let records = self
            .authenticated(access, |access| {
                let backend = self.backend.clone();
                async move { backend.devices(&access).await }
            })
            .await?;
        let record = records
            .into_iter()
            .find(|r| &r.id == id)
            .ok_or_else(|| ConnectError::new("device_not_approved"))?;
        validate_device(&record, &identity)?;
        self.status.write().await.device = Some(record.view());
        if record.status == "revoked" || (require_approved && record.status != "approved") {
            return Err(ConnectError::new("device_not_approved"));
        }
        Ok(record)
    }

    pub async fn catalog(&self) -> Result<Catalog> {
        let access = self.access().await?;
        let device = self.authorized_device(&access, true).await?;
        let catalog = self
            .authenticated(&access, |access| {
                let backend = self.backend.clone();
                let id = device.id.clone();
                async move { backend.catalog(&access, &id).await }
            })
            .await?;
        validate_catalog(&catalog)?;
        Ok(catalog)
    }

    pub async fn select(self: &Arc<Self>, request: SelectRequest) -> Result<Status> {
        request.validate()?;
        if request.selected_configurations.is_empty() {
            return self.disconnect(false).await;
        }
        self.begin_selection(request.selected_configurations, false, false)
            .await
    }

    async fn begin_selection(
        self: &Arc<Self>,
        selected: Vec<String>,
        renewal: bool,
        force_reapply: bool,
    ) -> Result<Status> {
        if self.session.lock().await.is_none() {
            return Err(ConnectError::new("authentication_required"));
        }
        if self
            .identity
            .lock()
            .await
            .as_ref()
            .is_none_or(|i| i.device_id.is_none())
        {
            return Err(ConnectError::new("device_required"));
        }
        let guard = self
            .operation
            .clone()
            .try_lock_owned()
            .map_err(|_| ConnectError::new("busy"))?;
        if self.status.read().await.operation_pending {
            return Err(ConnectError::new("busy"));
        }
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let cancel = CancellationToken::new();
        *self.selection_task.lock().await = Some((generation, cancel.clone()));
        *self.desired.lock().await = selected.clone();
        self.reconnect.store(false, Ordering::SeqCst);
        {
            let mut status = self.status.write().await;
            status.operation_pending = true;
            if !renewal {
                status.state = ConnectionState::Provisioning;
            }
            status.error = None;
        }
        let service = self.clone();
        tokio::spawn(async move {
            let result = tokio::select! {
                biased;
                _ = cancel.cancelled() => None,
                _ = service.stop.cancelled() => None,
                result = service.provision(&selected, renewal, force_reapply) => Some(result),
            };
            if service.generation.load(Ordering::SeqCst) == generation {
                if let Some(Err(error)) = result {
                    service.selection_failed(error).await;
                }
                service.status.write().await.operation_pending = false;
                *service.selection_task.lock().await = None;
            }
            drop(guard);
        });
        Ok(self.status().await)
    }

    async fn fetch_candidate(
        &self,
        selected: &[String],
        renewal: bool,
    ) -> Result<(PlanResponse, DeviceRecord)> {
        let access = self.access().await?;
        let device = self.authorized_device(&access, true).await?;
        let catalog = self
            .authenticated(&access, |access| {
                let backend = self.backend.clone();
                let id = device.id.clone();
                async move { backend.catalog(&access, &id).await }
            })
            .await?;
        validate_catalog(&catalog)?;
        let allowed: BTreeSet<_> = catalog
            .vpns
            .iter()
            .flat_map(|v| &v.configurations)
            .map(|c| &c.id)
            .collect();
        if selected.iter().any(|id| !allowed.contains(id)) {
            return Err(ConnectError::new("backend_denied"));
        }
        let local_subnets = backend_subnets(self.networks.directly_connected().await?)?;
        let request = SelectionInput {
            device_id: device.id.clone(),
            selected_configurations: selected.to_vec(),
            local_subnets,
            selection_revision: None,
        };
        let validation = self
            .authenticated(&access, |access| {
                let backend = self.backend.clone();
                let request = request.clone();
                async move { backend.validate_selection(&access, &request).await }
            })
            .await?;
        if !validation.valid || !validation.conflicts.is_empty() {
            let mut destinations = BTreeSet::new();
            for conflict in validation.conflicts {
                for destination in conflict.destinations {
                    if let Ok(destination) = destination.parse::<ipnet::IpNet>() {
                        destinations.insert(destination.trunc().to_string());
                    }
                }
            }
            return Err(ConnectError::conflicts(
                destinations.into_iter().take(64).collect(),
            ));
        }
        let prior_id = if renewal {
            let highest = self
                .identity
                .lock()
                .await
                .as_ref()
                .map(|i| i.highest_revision);
            self.active
                .lock()
                .await
                .as_ref()
                .filter(|p| Some(p.signed.plan.revision) == highest)
                .map(|p| p.signed.plan.plan_id.clone())
        } else {
            None
        };
        let mut response = if let Some(id) = prior_id {
            self.authenticated(&access, |access| {
                let backend = self.backend.clone();
                let id = id.clone();
                async move { backend.get_plan(&access, &id).await }
            })
            .await?
        } else {
            self.authenticated(&access, |access| {
                let backend = self.backend.clone();
                let request = request.clone();
                async move { backend.create_plan(&access, &request).await }
            })
            .await?
        };
        response.validate()?;
        *self.pending_plan.lock().await = Some(response.id.clone());
        loop {
            match response.status.as_str() {
                "ready" => return Ok((response, device)),
                "provisioning" => {
                    tokio::time::sleep(self.config.poll_interval).await;
                    let access = self.access().await?;
                    let previous_id = response.id.clone();
                    response = self
                        .authenticated(&access, |access| {
                            let backend = self.backend.clone();
                            let id = previous_id.clone();
                            async move { backend.get_plan(&access, &id).await }
                        })
                        .await?;
                    response.validate()?;
                    if response.id != previous_id {
                        return Err(ConnectError::new("backend_invalid"));
                    }
                }
                "failed" | "rollback_pending" | "worker_unavailable" => {
                    return Err(ConnectError::new("worker_unavailable"));
                }
                "revocation_pending" | "revoked" | "superseded" => {
                    return Err(ConnectError::new("authorization_expired"));
                }
                _ => return Err(ConnectError::new("backend_denied")),
            }
        }
    }

    async fn provision(
        &self,
        selected: &[String],
        renewal: bool,
        force_reapply: bool,
    ) -> Result<()> {
        let (response, device) = tokio::time::timeout(
            self.config.provisioning_timeout,
            self.fetch_candidate(selected, renewal),
        )
        .await
        .map_err(|_| ConnectError::new("worker_unavailable"))??;
        let identity = self
            .identity
            .lock()
            .await
            .clone()
            .ok_or_else(|| ConnectError::new("device_required"))?;
        let trust = PlanTrust {
            public_key: self.config.backend.signing_public_key.clone(),
            key_id: self.config.backend.signing_key_id.clone(),
            device_id: device.id.clone(),
            device_public_key: identity.public_key.clone(),
        };
        let raw = response
            .signed_plan
            .as_ref()
            .ok_or_else(|| ConnectError::new("invalid_plan"))?;
        let signed = verify_signed_plan_json(raw.get().as_bytes(), &trust, Utc::now())
            .map_err(|_| ConnectError::new("invalid_plan"))?;
        validate_initial_adapter(&signed.plan)
            .map_err(|_| ConnectError::new("unsupported_plan"))?;
        let requested: BTreeSet<_> = selected.iter().collect();
        let delivered: BTreeSet<_> = signed.plan.selected_configurations.iter().collect();
        if requested != delivered
            || signed.plan.plan_id != response.id
            || signed.plan.revision != response.revision
            || signed.plan.organization_id != device.organization_id
            || device.tunnel_address.as_ref() != Some(&signed.plan.client_tunnel_address)
            || identity
                .client_tunnel_address
                .as_ref()
                .is_some_and(|address| address != &signed.plan.client_tunnel_address)
        {
            return Err(ConnectError::new("invalid_plan"));
        }
        let source = signed
            .plan
            .client_tunnel_address
            .parse::<ipnet::Ipv4Net>()
            .map_err(|_| ConnectError::new("invalid_plan"))?;
        let local_subnets = self.check_local(&signed.plan).await?;
        let resolved = self.resolve_plan(&signed.plan, source.addr()).await?;
        self.adapter.preflight(&signed.plan).await?;
        let hash =
            semantic_plan_hash(&signed.plan).map_err(|_| ConnectError::new("invalid_plan"))?;
        let prior_record = revision_record(&identity)?;
        check_revision(prior_record.as_ref(), signed.plan.revision, hash)
            .map_err(|_| ConnectError::new("stale_plan"))?;
        let private_bytes = self
            .store
            .read_secret("wg.key")?
            .ok_or_else(|| ConnectError::new("key_unavailable"))?;
        let private = SecretString::new(
            std::str::from_utf8(&private_bytes)
                .map_err(|_| ConnectError::new("key_unavailable"))?
                .trim()
                .to_owned(),
        );
        let remaining = (signed.plan.expires_at - Utc::now())
            .to_std()
            .map_err(|_| ConnectError::new("authorization_expired"))?;
        let deadline = Instant::now() + remaining;
        let _network = self.network_gate.lock().await;
        self.check_local(&signed.plan).await?;
        self.adapter.preflight(&signed.plan).await?;
        let previous = self.active.lock().await.clone().filter(ActivePlan::valid);
        if previous
            .as_ref()
            .is_some_and(|p| p.signed.plan.organization_id != signed.plan.organization_id)
        {
            return Err(ConnectError::new("invalid_plan"));
        }
        let lease_only = !force_reapply
            && previous.as_ref().is_some_and(|p| {
                p.semantic_hash == hash && p.resolved.endpoints == resolved.endpoints
            });
        if deadline <= Instant::now()
            || signed.plan.expires_at <= Utc::now()
            || (!lease_only && remaining < Duration::from_secs(3))
        {
            return Err(ConnectError::new("authorization_expired"));
        }
        // Persist the high-water mark before mutation so a failed apply cannot permit replay.
        let mut next_identity = identity;
        next_identity.client_tunnel_address = Some(signed.plan.client_tunnel_address.clone());
        next_identity.highest_revision = signed.plan.revision;
        next_identity.semantic_hash = Some(STANDARD.encode(hash));
        self.store.save("identity.json", &next_identity)?;
        *self.identity.lock().await = Some(next_identity);
        let applied_at = if lease_only {
            previous.as_ref().unwrap().applied_at
        } else {
            Utc::now()
        };
        if !lease_only {
            self.adapter
                .remove()
                .await
                .map_err(|_| ConnectError::new("cleanup_failed"))?;
            self.status.write().await.state = ConnectionState::Connecting;
            let result = tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => Err(ConnectError::new("authorization_expired")),
                result = self.adapter.apply(&resolved, &private) => result,
            };
            if let Err(error) = result {
                self.rollback(previous, &private).await?;
                return Err(error);
            }
        }
        if deadline <= Instant::now() || signed.plan.expires_at <= Utc::now() {
            self.adapter
                .remove()
                .await
                .map_err(|_| ConnectError::new("cleanup_failed"))?;
            *self.active.lock().await = None;
            return Err(ConnectError::new("authorization_expired"));
        }
        let active = ActivePlan {
            signed,
            resolved,
            deadline,
            applied_at,
            local_subnets,
            semantic_hash: hash,
        };
        self.set_active(active, lease_only).await;
        *self.pending_plan.lock().await = None;
        Ok(())
    }

    async fn rollback(&self, previous: Option<ActivePlan>, private: &SecretString) -> Result<()> {
        self.adapter
            .remove()
            .await
            .map_err(|_| ConnectError::new("cleanup_failed"))?;
        *self.active.lock().await = None;
        if let Some(previous) = previous.filter(ActivePlan::valid) {
            let source = previous
                .signed
                .plan
                .client_tunnel_address
                .parse::<ipnet::Ipv4Net>()
                .map_err(|_| ConnectError::new("rollback_failed"))?;
            let validation = async {
                self.check_local(&previous.signed.plan).await?;
                self.adapter.preflight(&previous.signed.plan).await?;
                self.resolve_plan(&previous.signed.plan, source.addr())
                    .await
            }
            .await;
            if let Ok(resolved) = validation {
                let result = tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(previous.deadline) => Err(ConnectError::new("rollback_failed")),
                    result = self.adapter.apply(&resolved, private) => result,
                };
                if result.is_ok() && previous.valid() {
                    let mut previous = previous;
                    previous.resolved = resolved;
                    previous.applied_at = Utc::now();
                    self.set_active(previous, false).await;
                    return Ok(());
                }
            }
            self.adapter
                .remove()
                .await
                .map_err(|_| ConnectError::new("cleanup_failed"))?;
            self.clear_plan_status(
                ConnectionState::Failed,
                Some(ConnectError::new("rollback_failed")),
            )
            .await;
            return Err(ConnectError::new("rollback_failed"));
        }
        self.clear_plan_status(ConnectionState::Failed, None).await;
        Ok(())
    }

    async fn set_active(&self, active: ActivePlan, lease_only: bool) {
        *self.active.lock().await = Some(active.clone());
        {
            let mut status = self.status.write().await;
            status.selected_configurations = if self.config.simulation {
                Vec::new()
            } else {
                active.signed.plan.selected_configurations.clone()
            };
            status.plan_id = Some(active.signed.plan.plan_id.clone());
            status.revision = Some(active.signed.plan.revision);
            status.expires_at = Some(active.signed.plan.expires_at);
            status.error = None;
            if self.config.simulation {
                status.state = ConnectionState::Disconnected;
            } else if !lease_only {
                status.state = ConnectionState::Connecting;
            }
        }
    }

    async fn selection_failed(&self, error: ConnectError) {
        if matches!(error.0, "device_not_approved" | "authorization_expired") {
            let _network = self.network_gate.lock().await;
            if self.adapter.remove().await.is_err() {
                self.status.write().await.state = ConnectionState::Failed;
                self.status.write().await.error = Some(ConnectError::new("cleanup_failed").safe());
                return;
            }
            *self.active.lock().await = None;
            self.clear_plan_status(ConnectionState::AuthorizationExpired, Some(error))
                .await;
            return;
        }
        let previous = self.active.lock().await.clone().filter(ActivePlan::valid);
        let valid = previous.is_some();
        if let Some(previous) = previous {
            *self.desired.lock().await = previous.signed.plan.selected_configurations;
        }
        let mut status = self.status.write().await;
        status.state = match error.0 {
            "local_conflict" => ConnectionState::Conflict,
            "worker_unavailable" => ConnectionState::WorkerUnavailable,
            "cleanup_failed" | "rollback_failed" => ConnectionState::Failed,
            _ if valid => ConnectionState::Degraded,
            _ => ConnectionState::Failed,
        };
        status.error = Some(error.safe());
        if !valid {
            status.selected_configurations.clear();
            status.plan_id = None;
            status.revision = None;
            status.expires_at = None;
        }
        if matches!(
            error.0,
            "backend_unavailable" | "worker_unavailable" | "network_changed"
        ) {
            self.reconnect.store(true, Ordering::SeqCst);
        }
    }

    async fn check_local(&self, plan: &linklet_core::ConnectionPlan) -> Result<Vec<String>> {
        let subnets = self.networks.directly_connected().await?;
        let conflicts = detect_local_conflicts(plan, &subnets)
            .map_err(|_| ConnectError::new("invalid_plan"))?;
        if !conflicts.is_empty() {
            return Err(ConnectError::conflicts(
                conflicts
                    .into_iter()
                    .map(|c| c.local_subnet)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .take(64)
                    .collect(),
            ));
        }
        Ok(subnets)
    }

    async fn resolve_plan(
        &self,
        plan: &linklet_core::ConnectionPlan,
        source: Ipv4Addr,
    ) -> Result<ResolvedPlan> {
        let mut endpoints = BTreeMap::new();
        let mut keys = BTreeSet::new();
        for gateway in &plan.gateways {
            if !keys.insert(&gateway.server_public_key) {
                return Err(ConnectError::new("invalid_plan"));
            }
            let (host, port) = gateway
                .endpoint
                .rsplit_once(':')
                .ok_or_else(|| ConnectError::new("unsupported_plan"))?;
            if host.contains(':') {
                return Err(ConnectError::new("unsupported_plan"));
            }
            let port = port
                .parse::<u16>()
                .map_err(|_| ConnectError::new("invalid_plan"))?;
            let ips = resolve_ipv4(host, port).await?;
            for ip in &ips {
                if ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_loopback()
                    || *ip == Ipv4Addr::BROADCAST
                    || *ip == source
                    || route_contains_ip(plan, *ip)
                {
                    return Err(ConnectError::new("invalid_plan"));
                }
            }
            endpoints.insert(gateway.vpn_id.clone(), SocketAddrV4::new(ips[0], port));
        }
        let host = self
            .config
            .backend
            .server_url
            .host_str()
            .ok_or_else(|| ConnectError::new("configuration_invalid"))?;
        let port = self
            .config
            .backend
            .server_url
            .port_or_known_default()
            .ok_or_else(|| ConnectError::new("configuration_invalid"))?;
        for ip in resolve_ipv4(host, port).await? {
            if route_contains_ip(plan, ip) || ip == source {
                return Err(ConnectError::new("invalid_plan"));
            }
        }
        Ok(ResolvedPlan {
            plan: plan.clone(),
            endpoints,
        })
    }

    async fn cancel_selection(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        if let Some((_, token)) = self.selection_task.lock().await.take() {
            token.cancel();
        }
    }

    pub async fn disconnect(self: &Arc<Self>, logout: bool) -> Result<Status> {
        {
            let mut status = self.status.write().await;
            if status.operation_pending && self.selection_task.lock().await.is_none() {
                return Err(ConnectError::new("busy"));
            }
            status.operation_pending = true;
        }
        self.cancel_selection().await;
        self.desired.lock().await.clear();
        self.reconnect.store(false, Ordering::SeqCst);
        let active_id = self
            .active
            .lock()
            .await
            .as_ref()
            .map(|p| p.signed.plan.plan_id.clone());
        let pending_id = self.pending_plan.lock().await.take();
        let identity = self.identity.lock().await.clone();
        let session = self.session.try_lock().ok().and_then(|s| s.clone());
        let prior = self.revocations.lock().await.first().cloned();
        let plan_id = pending_id
            .or(active_id)
            .or_else(|| prior.as_ref().and_then(|r| r.plan_id.clone()));
        let device_id = identity
            .as_ref()
            .and_then(|i| i.device_id.clone())
            .or_else(|| prior.and_then(|r| r.device_id));
        let mut revocations = if plan_id.is_some() || device_id.is_some() {
            vec![PendingRevocation {
                plan_id,
                device_id,
                requested: false,
            }]
        } else {
            Vec::new()
        };
        let mut storage_failed = self.store.save("revocations.json", &revocations).is_err();
        *self.revocations.lock().await = revocations.clone();
        if logout {
            self.credential_epoch.fetch_add(1, Ordering::SeqCst);
            if let Ok(mut session) = self.session.try_lock() {
                *session = None;
            }
            storage_failed |= self.store.remove("session.json").is_err();
            self.status.write().await.authenticated = false;
        }
        {
            let mut status = self.status.write().await;
            status.operation_pending = true;
            if self.active.lock().await.is_some() {
                status.state = ConnectionState::Degraded;
            }
            status.error = None;
        }
        let generation = self.generation.load(Ordering::SeqCst);
        let service = self.clone();
        tokio::spawn(async move {
            let _operation = service.operation.clone().lock_owned().await;
            let local = async {
                let _network = service.network_gate.lock().await;
                let result = service.adapter.remove().await;
                if result.is_ok() {
                    *service.active.lock().await = None;
                    service
                        .clear_plan_status(ConnectionState::Disconnected, None)
                        .await;
                }
                if logout {
                    let cleared = service.store.clear_credentials();
                    *service.session.lock().await = None;
                    *service.identity.lock().await = None;
                    service.status.write().await.device = None;
                    if cleared.is_err() {
                        return Err(ConnectError::new("storage_failed"));
                    }
                }
                if result.is_err() {
                    return Err(ConnectError::new("cleanup_failed"));
                }
                Ok(())
            };
            let remote = async {
                let access = if let Some(session) = &session {
                    Some(session.access_token.clone())
                } else if !logout {
                    service.access().await.ok()
                } else {
                    None
                };
                let mut confirmed = revocations.is_empty();
                if let (Some(access), Some(pending)) = (access, revocations.first_mut()) {
                    confirmed = service
                        .advance_revocation(&access, pending)
                        .await
                        .unwrap_or(false);
                }
                if let Some(session) = session.filter(|_| logout) {
                    let _ = service.backend.logout(&session.refresh_token).await;
                }
                if confirmed {
                    revocations.clear();
                }
                *service.revocations.lock().await = revocations;
                if confirmed {
                    Ok(())
                } else {
                    Err(ConnectError::new("deprovision_pending"))
                }
            };
            let remote = async {
                tokio::time::timeout(Duration::from_secs(12), remote)
                    .await
                    .unwrap_or_else(|_| Err(ConnectError::new("deprovision_pending")))
            };
            let (local, remote) = tokio::join!(local, remote);
            if service.generation.load(Ordering::SeqCst) == generation {
                if let Err(error) = local {
                    let mut status = service.status.write().await;
                    status.state = ConnectionState::Failed;
                    status.error = Some(error.safe());
                } else if storage_failed {
                    service.status.write().await.error =
                        Some(ConnectError::new("storage_failed").safe());
                } else if let Err(error) = remote {
                    service.status.write().await.error = Some(error.safe());
                } else {
                    service.revocations.lock().await.clear();
                    let _ = service.store.remove("revocations.json");
                }
                let pending = service.revocations.lock().await.clone();
                if !pending.is_empty() {
                    let _ = service.store.save("revocations.json", &pending);
                }
                service.status.write().await.operation_pending = false;
            }
        });
        Ok(self.status().await)
    }

    async fn clear_plan_status(&self, state: ConnectionState, error: Option<ConnectError>) {
        let mut status = self.status.write().await;
        status.state = state;
        status.selected_configurations.clear();
        status.plan_id = None;
        status.revision = None;
        status.expires_at = None;
        status.error = error.map(|e| e.safe());
        status.reachability = "unchecked".to_owned();
    }

    pub async fn diagnostics(&self) -> Result<Diagnostics> {
        match self.collect_diagnostics(true).await {
            Ok(diagnostics) => Ok(diagnostics),
            Err(_) => Ok(self.empty_diagnostics().await),
        }
    }

    async fn empty_diagnostics(&self) -> Diagnostics {
        Diagnostics {
            status: self.status().await,
            peers: Vec::new(),
            native_verified: false,
            traffic: None,
        }
    }

    async fn collect_diagnostics(&self, reuse_cache: bool) -> Result<Diagnostics> {
        let generation = self.generation.load(Ordering::SeqCst);
        let Some(active) = self.active.lock().await.clone().filter(ActivePlan::valid) else {
            return Ok(self.empty_diagnostics().await);
        };
        let cached = self.diagnostic_cache.lock().await.clone().filter(|cached| {
            cached.generation == generation
                && cached.active.same_generation(&active)
                && cached.acquired_at.elapsed()
                    < Duration::from_secs(if reuse_cache { 3 } else { 1 })
                && cached.sample.traffic.as_ref().is_some_and(|traffic| {
                    self.adapter.counter_epoch() == Some(traffic.counter_epoch)
                })
        });
        let sample = if let Some(cached) = cached {
            cached.sample
        } else {
            let Ok(_poll) = self.diagnostic_poll.try_lock() else {
                return Ok(self.empty_diagnostics().await);
            };
            let sample = self
                .adapter
                .diagnostics_snapshot(&active.signed.plan)
                .await;
            let sample = match sample {
                Ok(sample) => sample,
                Err(_) => {
                    *self.diagnostic_cache.lock().await = None;
                    return Err(ConnectError::new("diagnostics_unavailable"));
                }
            };
            if !self.config.simulation && sample.traffic.is_some() {
                *self.diagnostic_cache.lock().await = Some(CachedDiagnostics {
                    active: active.clone(),
                    generation,
                    acquired_at: Instant::now(),
                    sample: sample.clone(),
                });
            }
            sample
        };
        let status = self
            .update_handshake_state(&active, &sample.peers, generation)
            .await;
        let still_current = self
            .active
            .lock()
            .await
            .as_ref()
            .is_some_and(|current| current.same_generation(&active) && current.valid());
        if !still_current
            || self.generation.load(Ordering::SeqCst) != generation
            || status.plan_id.as_ref() != Some(&active.signed.plan.plan_id)
            || status.revision != Some(active.signed.plan.revision)
            || status.expires_at != Some(active.signed.plan.expires_at)
            || sample.traffic.as_ref().is_some_and(|traffic| {
                self.adapter.counter_epoch() != Some(traffic.counter_epoch)
            })
        {
            return Ok(self.empty_diagnostics().await);
        }
        let traffic = sample.traffic.filter(|traffic| {
            !self.config.simulation
                && !status.simulation
                && !status.operation_pending
                && traffic.valid_for_plan(&active.signed.plan.plan_id)
                && traffic.sampled_at < active.signed.plan.expires_at
                && traffic.peers.len() == active.signed.plan.gateways.len()
                && traffic.peers.iter().all(|peer| {
                    active.signed.plan.gateways.iter().any(|gateway| {
                        uuid::Uuid::parse_str(&gateway.vpn_id).ok() == Some(peer.vpn_id)
                    })
                })
        });
        Ok(Diagnostics {
            status,
            peers: sample.peers,
            native_verified: false,
            traffic,
        })
    }

    async fn update_handshake_state(
        &self,
        active: &ActivePlan,
        peers: &[PeerDiagnostics],
        generation: u64,
    ) -> Status {
        let now = Utc::now();
        let recent = peers
            .iter()
            .filter(|p| {
                p.last_handshake_at.is_some_and(|time| {
                    time >= active.applied_at - chrono::Duration::seconds(1)
                        && time <= now + chrono::Duration::seconds(2)
                        && now - time <= chrono::Duration::seconds(120)
                })
            })
            .count();
        let mut status = self.status.write().await;
        if status.operation_pending
            || status.error.is_some()
            || self.generation.load(Ordering::SeqCst) != generation
            || !active.valid()
            || status.plan_id.as_ref() != Some(&active.signed.plan.plan_id)
            || status.revision != Some(active.signed.plan.revision)
            || status.expires_at != Some(active.signed.plan.expires_at)
        {
            return status.clone();
        }
        status.state = if self.config.simulation {
            ConnectionState::Disconnected
        } else if peers.len() == active.signed.plan.gateways.len()
            && recent == peers.len()
            && recent > 0
        {
            ConnectionState::Connected
        } else if recent > 0 || status.state == ConnectionState::Connected {
            ConnectionState::Degraded
        } else {
            ConnectionState::Connecting
        };
        status.reachability = "unchecked".to_owned();
        status.clone()
    }

    async fn heartbeat_traffic(
        &self,
        diagnostics: &Diagnostics,
        status: &Status,
        generation: u64,
        acquired_at: Instant,
    ) -> Option<TrafficSnapshot> {
        let traffic = diagnostics.traffic.as_ref()?;
        if self.config.simulation
            || diagnostics.status != *status
            || self.status().await != *status
            || acquired_at.elapsed() > Duration::from_secs(3)
        {
            return None;
        }
        let current = self.active.lock().await.as_ref().is_some_and(|active| {
            active.valid()
                && status.plan_id.as_ref() == Some(&active.signed.plan.plan_id)
                && status.revision == Some(active.signed.plan.revision)
                && status.expires_at == Some(active.signed.plan.expires_at)
                && traffic.valid_for_plan(&active.signed.plan.plan_id)
                && traffic.sampled_at < active.signed.plan.expires_at
        });
        if current
            && self.generation.load(Ordering::SeqCst) == generation
            && self.adapter.counter_epoch() == Some(traffic.counter_epoch)
        {
            Some(traffic.clone())
        } else {
            None
        }
    }

    pub fn start_monitors(self: &Arc<Self>) -> Vec<JoinHandle<()>> {
        let watchdog = self.clone();
        let lease_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(watchdog.config.monitor_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_tick = Instant::now();
            let mut last_wall = Utc::now();
            let mut last_retry = Instant::now() - Duration::from_secs(10);
            loop {
                tokio::select! { _ = watchdog.stop.cancelled() => break, _ = interval.tick() => {} }
                let now = Instant::now();
                let wall = Utc::now();
                let resumed = clock_discontinuity(wall - last_wall, now.duration_since(last_tick));
                last_tick = now;
                last_wall = wall;
                let active = watchdog.active.lock().await.clone();
                if let Some(active) = active {
                    let networks = watchdog.networks.directly_connected().await;
                    let conflict = networks
                        .as_ref()
                        .ok()
                        .and_then(|n| detect_local_conflicts(&active.signed.plan, n).ok())
                        .is_some_and(|c| !c.is_empty());
                    let changed = networks.as_ref().is_ok_and(|n| *n != active.local_subnets);
                    if !active.valid() || resumed || conflict || networks.is_err() || changed {
                        watchdog.cancel_selection().await;
                        let _network = watchdog.network_gate.lock().await;
                        let removed = watchdog.adapter.remove().await;
                        if removed.is_ok() {
                            *watchdog.active.lock().await = None;
                            let (state, error) = if !active.valid() {
                                (
                                    ConnectionState::AuthorizationExpired,
                                    ConnectError::new("authorization_expired"),
                                )
                            } else if conflict {
                                (
                                    ConnectionState::Conflict,
                                    ConnectError::conflicts(networks.unwrap_or_default()),
                                )
                            } else {
                                (
                                    ConnectionState::Degraded,
                                    ConnectError::new("network_changed"),
                                )
                            };
                            watchdog.clear_plan_status(state, Some(error)).await;
                        } else {
                            let mut status = watchdog.status.write().await;
                            status.state = ConnectionState::Failed;
                            status.error = Some(ConnectError::new("cleanup_failed").safe());
                        }
                        watchdog.status.write().await.operation_pending = false;
                        watchdog.reconnect.store(true, Ordering::SeqCst);
                    } else if active.deadline.saturating_duration_since(now)
                        <= watchdog.config.renewal_margin
                        && !watchdog.status.read().await.operation_pending
                        && now.duration_since(last_retry) >= Duration::from_secs(5)
                    {
                        let selected = watchdog.desired.lock().await.clone();
                        last_retry = now;
                        let _ = watchdog.begin_selection(selected, true, false).await;
                    }
                }
                if watchdog.reconnect.load(Ordering::SeqCst)
                    && watchdog.active.lock().await.is_none()
                    && now.duration_since(last_retry) >= Duration::from_secs(5)
                {
                    let desired = watchdog.desired.lock().await.clone();
                    if !desired.is_empty() && watchdog.session.lock().await.is_some() {
                        last_retry = now;
                        let _ = watchdog.begin_selection(desired, false, true).await;
                    }
                }
                if watchdog.desired.lock().await.is_empty()
                    && !watchdog.revocations.lock().await.is_empty()
                    && now.duration_since(last_retry) >= Duration::from_secs(5)
                    && let Ok(guard) = watchdog.operation.clone().try_lock_owned()
                {
                    last_retry = now;
                    let service = watchdog.clone();
                    tokio::spawn(async move {
                        let _guard = guard;
                        service.retry_revocations().await;
                    });
                }
            }
        });
        let monitor = self.clone();
        let health_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(3));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! { _ = monitor.stop.cancelled() => break, _ = interval.tick() => {} }
                if monitor.active.lock().await.is_some() {
                    let generation = monitor.generation.load(Ordering::SeqCst);
                    let diagnostics = monitor.collect_diagnostics(false).await;
                    let acquired_at = Instant::now();
                    if diagnostics.is_err() {
                        let mut status = monitor.status.write().await;
                        if !status.operation_pending && status.state == ConnectionState::Connected {
                            status.state = ConnectionState::Degraded;
                        }
                    }
                    if let Ok(access) = monitor.access().await {
                        let status = monitor.status().await;
                        if let Some(device) = &status.device {
                            let heartbeat = Heartbeat {
                                device_id: device.id.clone(),
                                plan_id: status.plan_id.clone(),
                                state: status.state,
                                traffic: None,
                            };
                            let diagnostics = diagnostics.ok();
                            let _ = monitor
                                .authenticated(&access, |access| {
                                    let backend = monitor.backend.clone();
                                    let monitor = monitor.clone();
                                    let mut request = heartbeat.clone();
                                    let diagnostics = diagnostics.clone();
                                    let status = status.clone();
                                    async move {
                                        if let Some(diagnostics) = diagnostics {
                                            request.traffic = monitor
                                                .heartbeat_traffic(
                                                    &diagnostics,
                                                    &status,
                                                    generation,
                                                    acquired_at,
                                                )
                                                .await;
                                        }
                                        backend.heartbeat(&access, &request).await
                                    }
                                })
                                .await;
                        }
                    }
                }
            }
        });
        let environment = self.clone();
        let route_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! { _ = environment.stop.cancelled() => break, _ = interval.tick() => {} }
                let Some(active) = environment.active.lock().await.clone() else {
                    continue;
                };
                if !active.valid() {
                    continue;
                }
                let checked = async {
                    environment.adapter.preflight(&active.signed.plan).await?;
                    let source = active
                        .signed
                        .plan
                        .client_tunnel_address
                        .parse::<ipnet::Ipv4Net>()
                        .map_err(|_| ConnectError::new("invalid_plan"))?;
                    let resolved = environment
                        .resolve_plan(&active.signed.plan, source.addr())
                        .await?;
                    if resolved.endpoints != active.resolved.endpoints {
                        return Err(ConnectError::new("network_changed"));
                    }
                    Ok(())
                }
                .await;
                if let Err(error) = checked {
                    if !matches!(
                        error.0,
                        "local_conflict"
                            | "network_changed"
                            | "invalid_plan"
                            | "unsupported_plan"
                            | "backend_unavailable"
                    ) {
                        continue;
                    }
                    let current = environment.active.lock().await.as_ref().is_some_and(|p| {
                        p.deadline == active.deadline
                            && p.signed.plan.plan_id == active.signed.plan.plan_id
                    });
                    if !current {
                        continue;
                    }
                    environment.cancel_selection().await;
                    let _network = environment.network_gate.lock().await;
                    let removed = environment.adapter.remove().await;
                    if removed.is_ok() {
                        *environment.active.lock().await = None;
                        environment
                            .clear_plan_status(ConnectionState::Conflict, Some(error))
                            .await;
                    } else {
                        let mut status = environment.status.write().await;
                        status.state = ConnectionState::Failed;
                        status.error = Some(ConnectError::new("cleanup_failed").safe());
                    }
                    environment.status.write().await.operation_pending = false;
                    environment.reconnect.store(true, Ordering::SeqCst);
                }
            }
        });
        vec![lease_task, health_task, route_task]
    }

    async fn retry_revocations(&self) {
        let Ok(access) = self.access().await else {
            return;
        };
        let records = self.revocations.lock().await.clone();
        let mut pending = Vec::new();
        for mut record in records {
            if !self
                .advance_revocation(&access, &mut record)
                .await
                .unwrap_or(false)
            {
                pending.push(record);
            }
        }
        *self.revocations.lock().await = pending.clone();
        if pending.is_empty() {
            let _ = self.store.remove("revocations.json");
            if self
                .status
                .read()
                .await
                .error
                .as_ref()
                .is_some_and(|e| e.code == "deprovision_pending")
            {
                self.status.write().await.error = None;
            }
        } else {
            let _ = self.store.save("revocations.json", &pending);
        }
    }

    async fn advance_revocation(
        &self,
        access: &SecretString,
        pending: &mut PendingRevocation,
    ) -> Result<bool> {
        let response = if pending.requested {
            let id = pending
                .plan_id
                .as_ref()
                .ok_or_else(|| ConnectError::new("backend_invalid"))?;
            self.authenticated(access, |access| {
                let backend = self.backend.clone();
                let id = id.clone();
                async move { backend.get_plan(&access, &id).await }
            })
            .await?
        } else if let Some(id) = &pending.plan_id {
            self.authenticated(access, |access| {
                let backend = self.backend.clone();
                let id = id.clone();
                async move { backend.disconnect(&access, &id).await }
            })
            .await?
        } else {
            let request = SelectionInput {
                device_id: pending
                    .device_id
                    .clone()
                    .ok_or_else(|| ConnectError::new("device_required"))?,
                selected_configurations: Vec::new(),
                local_subnets: backend_subnets(
                    self.networks.directly_connected().await.unwrap_or_default(),
                )
                .unwrap_or_default(),
                selection_revision: None,
            };
            self.authenticated(access, |access| {
                let backend = self.backend.clone();
                let request = request.clone();
                async move { backend.create_plan(&access, &request).await }
            })
            .await?
        };
        response.validate()?;
        pending.plan_id = Some(response.id);
        if matches!(response.status.as_str(), "disconnected" | "revoked") {
            return Ok(true);
        }
        if matches!(
            response.status.as_str(),
            "disconnecting" | "revocation_pending"
        ) {
            pending.requested = true;
        }
        Ok(false)
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.stop.cancel();
        self.cancel_selection().await;
        let _network = self.network_gate.lock().await;
        self.adapter
            .remove()
            .await
            .map_err(|_| ConnectError::new("cleanup_failed"))?;
        *self.active.lock().await = None;
        Ok(())
    }
}

pub fn clock_discontinuity(wall_elapsed: chrono::Duration, monotonic_elapsed: Duration) -> bool {
    let Ok(monotonic) = chrono::Duration::from_std(monotonic_elapsed) else {
        return true;
    };
    monotonic_elapsed > Duration::from_secs(5)
        || wall_elapsed < chrono::Duration::zero()
        || (wall_elapsed - monotonic).num_milliseconds().unsigned_abs() > 2000
}

fn revision_record(identity: &DeviceIdentity) -> Result<Option<RevisionRecord>> {
    if identity.highest_revision == 0 {
        return Ok(None);
    }
    let hash = identity
        .semantic_hash
        .as_ref()
        .ok_or_else(|| ConnectError::new("storage_failed"))?;
    let hash: [u8; 32] = STANDARD
        .decode(hash)
        .map_err(|_| ConnectError::new("storage_failed"))?
        .try_into()
        .map_err(|_| ConnectError::new("storage_failed"))?;
    Ok(Some(RevisionRecord {
        revision: identity.highest_revision,
        semantic_hash: hash,
    }))
}

fn backend_subnets(subnets: Vec<String>) -> Result<Vec<String>> {
    let mut ipv4 = BTreeSet::new();
    for subnet in subnets {
        let network = subnet
            .parse::<ipnet::IpNet>()
            .map_err(|_| ConnectError::new("network_changed"))?;
        if let ipnet::IpNet::V4(network) = network {
            if network.prefix_len() == 0 {
                return Err(ConnectError::new("network_changed"));
            }
            ipv4.insert(network.trunc().to_string());
        }
    }
    if ipv4.len() > 64 {
        return Err(ConnectError::new("network_changed"));
    }
    Ok(ipv4.into_iter().collect())
}

fn validate_device(record: &DeviceRecord, identity: &DeviceIdentity) -> Result<()> {
    if record.public_key != identity.public_key
        || record.platform != identity.platform
        || record.name.len() > 100
        || !matches!(record.status.as_str(), "pending" | "approved" | "revoked")
        || uuid::Uuid::parse_str(&record.id).is_err()
        || uuid::Uuid::parse_str(&record.organization_id).is_err()
        || uuid::Uuid::parse_str(&record.user_id).is_err()
    {
        return Err(ConnectError::new("backend_invalid"));
    }
    Ok(())
}

pub fn validate_catalog(catalog: &Catalog) -> Result<()> {
    let mut ids = BTreeSet::new();
    if catalog.vpns.len() > 256 {
        return Err(ConnectError::new("backend_invalid"));
    }
    for vpn in &catalog.vpns {
        if uuid::Uuid::parse_str(&vpn.id).is_err()
            || vpn.name.len() > 256
            || vpn.configurations.len() > 256
        {
            return Err(ConnectError::new("backend_invalid"));
        }
        for configuration in &vpn.configurations {
            if uuid::Uuid::parse_str(&configuration.id).is_err()
                || !ids.insert(&configuration.id)
                || configuration.name.len() > 256
                || configuration.resources.len() > 256
            {
                return Err(ConnectError::new("backend_invalid"));
            }
            for resource in &configuration.resources {
                if uuid::Uuid::parse_str(&resource.id).is_err()
                    || resource.name.len() > 256
                    || resource.destination.parse::<ipnet::IpNet>().is_err()
                    || !matches!(resource.protocol.as_str(), "tcp" | "udp" | "icmp")
                {
                    return Err(ConnectError::new("backend_invalid"));
                }
            }
        }
    }
    Ok(())
}

async fn resolve_ipv4(host: &str, port: u16) -> Result<Vec<Ipv4Addr>> {
    if let Ok(IpAddr::V4(ip)) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    if host.parse::<IpAddr>().is_ok()
        || host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(ConnectError::new("unsupported_plan"));
    }
    let resolved = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| ConnectError::new("backend_unavailable"))?
    .map_err(|_| ConnectError::new("backend_unavailable"))?;
    let ips: BTreeSet<_> = resolved
        .filter_map(|a| {
            if let IpAddr::V4(ip) = a.ip() {
                Some(ip)
            } else {
                None
            }
        })
        .collect();
    if ips.is_empty() || ips.len() > 16 {
        return Err(ConnectError::new("unsupported_plan"));
    }
    Ok(ips.into_iter().collect())
}
