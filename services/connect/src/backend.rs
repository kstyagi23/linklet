use std::{path::Path, time::Duration};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    ConnectError, Result,
    config::BackendConfig,
    model::{
        Catalog, ConnectionState, DeviceView, LoginRequest, SafeError, SecretString,
        TrafficSnapshot,
    },
    store::{StoredSession, reject_links},
};

const RESPONSE_LIMIT: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRecord {
    pub id: String,
    pub organization_id: String,
    pub user_id: String,
    pub name: String,
    pub platform: String,
    pub public_key: String,
    pub os_version: Option<String>,
    pub client_version: Option<String>,
    pub status: String,
    pub tunnel_address: Option<String>,
    pub selection_revision: u64,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub diagnostic_state: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl DeviceRecord {
    pub fn view(&self) -> DeviceView {
        DeviceView {
            id: self.id.clone(),
            name: self.name.clone(),
            platform: self.platform.clone(),
            status: self.status.clone(),
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceEnrollment {
    pub name: String,
    pub platform: String,
    pub public_key: String,
    pub client_version: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionInput {
    pub device_id: String,
    pub selected_configurations: Vec<String>,
    pub local_subnets: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection_revision: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendConflict {
    pub code: String,
    pub vpn_ids: Vec<String>,
    pub destinations: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationResponse {
    pub valid: bool,
    pub candidate: Option<Value>,
    pub conflicts: Vec<BackendConflict>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanResponse {
    pub id: String,
    pub revision: u64,
    pub status: String,
    pub error: Option<SafeError>,
    pub signed_plan: Option<Box<serde_json::value::RawValue>>,
    pub previous_plan_id: Option<String>,
    pub enforcement_deadline: Option<DateTime<Utc>>,
}

impl PlanResponse {
    pub fn validate(&self) -> Result<()> {
        if uuid::Uuid::parse_str(&self.id).is_err()
            || self.revision == 0
            || !matches!(
                self.status.as_str(),
                "provisioning"
                    | "ready"
                    | "failed"
                    | "disconnecting"
                    | "disconnected"
                    | "rollback_pending"
                    | "worker_unavailable"
                    | "revocation_pending"
                    | "revoked"
                    | "superseded"
            )
            || (self.status != "ready" && self.signed_plan.is_some())
            || (self.status == "ready" && self.signed_plan.is_none())
            || self
                .previous_plan_id
                .as_ref()
                .is_some_and(|id| uuid::Uuid::parse_str(id).is_err())
        {
            return Err(ConnectError::new("backend_invalid"));
        }
        Ok(())
    }
}

#[derive(Clone, Serialize)]
pub struct Heartbeat {
    pub device_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    pub state: ConnectionState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic: Option<TrafficSnapshot>,
}

#[async_trait]
pub trait Backend: Send + Sync {
    async fn login(&self, request: &LoginRequest) -> Result<StoredSession>;
    async fn refresh(&self, refresh_token: &SecretString) -> Result<StoredSession>;
    async fn logout(&self, refresh_token: &SecretString) -> Result<()>;
    async fn enroll(
        &self,
        access: &SecretString,
        request: &DeviceEnrollment,
    ) -> Result<DeviceRecord>;
    async fn devices(&self, access: &SecretString) -> Result<Vec<DeviceRecord>>;
    async fn catalog(&self, access: &SecretString, device_id: &str) -> Result<Catalog>;
    async fn validate_selection(
        &self,
        access: &SecretString,
        request: &SelectionInput,
    ) -> Result<ValidationResponse>;
    async fn create_plan(
        &self,
        access: &SecretString,
        request: &SelectionInput,
    ) -> Result<PlanResponse>;
    async fn get_plan(&self, access: &SecretString, id: &str) -> Result<PlanResponse>;
    async fn disconnect(&self, access: &SecretString, id: &str) -> Result<PlanResponse>;
    async fn heartbeat(&self, access: &SecretString, request: &Heartbeat) -> Result<()>;
}

pub struct HttpBackend {
    config: BackendConfig,
    client: reqwest::Client,
}

impl HttpBackend {
    pub fn new(config: BackendConfig, simulation: bool) -> Result<Self> {
        config.validate(simulation)?;
        let mut client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(!config.insecure_loopback)
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(8))
            .pool_max_idle_per_host(2)
            .tls_built_in_root_certs(config.trusted_ca.is_none());
        if let Some(path) = &config.trusted_ca {
            reject_links(path)?;
            let bytes =
                std::fs::read(path).map_err(|_| ConnectError::new("configuration_invalid"))?;
            if bytes.len() > 1024 * 1024 {
                return Err(ConnectError::new("configuration_invalid"));
            }
            let certs = reqwest::Certificate::from_pem_bundle(&bytes)
                .map_err(|_| ConnectError::new("configuration_invalid"))?;
            if certs.is_empty() {
                return Err(ConnectError::new("configuration_invalid"));
            }
            for certificate in certs {
                client = client.add_root_certificate(certificate);
            }
        }
        let client = client
            .build()
            .map_err(|_| ConnectError::new("configuration_invalid"))?;
        Ok(Self { config, client })
    }

    async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        access: Option<&SecretString>,
        body: Option<&impl Serialize>,
    ) -> Result<T> {
        if !path.starts_with("/api/v1/") {
            return Err(ConnectError::new("configuration_invalid"));
        }
        let url = self
            .config
            .server_url
            .join(path)
            .map_err(|_| ConnectError::new("configuration_invalid"))?;
        let mut request = self
            .client
            .request(method, url)
            .header("Accept", "application/json");
        if let Some(access) = access {
            request = request.bearer_auth(access.expose());
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let mut response = request
            .send()
            .await
            .map_err(|_| ConnectError::new("backend_unavailable"))?;
        let status = response.status();
        if response
            .content_length()
            .is_some_and(|n| n > RESPONSE_LIMIT as u64)
        {
            return Err(ConnectError::new("backend_invalid"));
        }
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| ConnectError::new("backend_unavailable"))?
        {
            if bytes.len() + chunk.len() > RESPONSE_LIMIT {
                return Err(ConnectError::new("backend_invalid"));
            }
            bytes.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            let known_code = serde_json::from_slice::<Value>(&bytes).ok().and_then(|v| {
                v.get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(|c| c.as_str())
                    .map(str::to_owned)
            });
            let code = match known_code.as_deref() {
                Some("email_verification_required") => "email_verification_required",
                Some("membership_pending") => "membership_pending",
                Some("mfa_required") => "mfa_required",
                Some("invalid_totp") => "mfa_required",
                Some("mfa_setup_required") => "mfa_setup_required",
                Some("session_expired") => "session_expired",
                Some("invalid_refresh_token" | "refresh_replay" | "authentication_required") => {
                    "authentication_required"
                }
                Some("device_approval_required" | "device_revoked" | "device_not_approved") => {
                    "device_not_approved"
                }
                Some("rate_limited") => "rate_limited",
                Some("invalid_credentials") => "invalid_credentials",
                _ if status == StatusCode::UNAUTHORIZED => "authentication_required",
                _ if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS => {
                    "backend_unavailable"
                }
                _ => "backend_denied",
            };
            return Err(ConnectError::new(code));
        }
        serde_json::from_slice(&bytes).map_err(|_| ConnectError::new("backend_invalid"))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthResponse {
    access_token: SecretString,
    refresh_token: SecretString,
    expires_in: u64,
    user: Value,
    #[serde(default)]
    mfa_setup_required: bool,
}

impl AuthResponse {
    fn session(self) -> Result<StoredSession> {
        let _mfa_setup_required = self.mfa_setup_required;
        if self.expires_in == 0
            || self.expires_in > 3600
            || !self.user.is_object()
            || self.access_token.expose().is_empty()
            || self.access_token.expose().len() > 8192
            || self.refresh_token.expose().is_empty()
            || self.refresh_token.expose().len() > 8192
        {
            return Err(ConnectError::new("backend_invalid"));
        }
        Ok(StoredSession {
            access_token: self.access_token,
            refresh_token: self.refresh_token,
            expires_at: Utc::now() + chrono::Duration::seconds(self.expires_in as i64),
        })
    }
}

#[derive(Serialize)]
struct RefreshRequest<'a> {
    refresh_token: &'a SecretString,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Items<T> {
    items: Vec<T>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeartbeatResponse {
    accepted: bool,
    reachability: String,
}

fn valid_id(id: &str) -> Result<()> {
    uuid::Uuid::parse_str(id)
        .map(|_| ())
        .map_err(|_| ConnectError::new("invalid_request"))
}

#[async_trait]
impl Backend for HttpBackend {
    async fn login(&self, request: &LoginRequest) -> Result<StoredSession> {
        let response: AuthResponse = self
            .request(Method::POST, "/api/v1/auth/login", None, Some(request))
            .await?;
        response.session()
    }
    async fn refresh(&self, token: &SecretString) -> Result<StoredSession> {
        let response: AuthResponse = self
            .request(
                Method::POST,
                "/api/v1/auth/refresh",
                None,
                Some(&RefreshRequest {
                    refresh_token: token,
                }),
            )
            .await?;
        response.session()
    }
    async fn logout(&self, token: &SecretString) -> Result<()> {
        let _: Value = self
            .request(
                Method::POST,
                "/api/v1/auth/logout",
                None,
                Some(&RefreshRequest {
                    refresh_token: token,
                }),
            )
            .await?;
        Ok(())
    }
    async fn enroll(
        &self,
        access: &SecretString,
        request: &DeviceEnrollment,
    ) -> Result<DeviceRecord> {
        self.request(Method::POST, "/api/v1/devices", Some(access), Some(request))
            .await
    }
    async fn devices(&self, access: &SecretString) -> Result<Vec<DeviceRecord>> {
        let response: Items<DeviceRecord> = self
            .request(Method::GET, "/api/v1/devices", Some(access), None::<&()>)
            .await?;
        if response.items.len() > 1024 {
            return Err(ConnectError::new("backend_invalid"));
        }
        Ok(response.items)
    }
    async fn catalog(&self, access: &SecretString, id: &str) -> Result<Catalog> {
        valid_id(id)?;
        self.request(
            Method::GET,
            &format!("/api/v1/catalog?device_id={id}"),
            Some(access),
            None::<&()>,
        )
        .await
    }
    async fn validate_selection(
        &self,
        access: &SecretString,
        request: &SelectionInput,
    ) -> Result<ValidationResponse> {
        self.request(
            Method::POST,
            "/api/v1/connection-plans/validate",
            Some(access),
            Some(request),
        )
        .await
    }
    async fn create_plan(
        &self,
        access: &SecretString,
        request: &SelectionInput,
    ) -> Result<PlanResponse> {
        let response: PlanResponse = self
            .request(
                Method::POST,
                "/api/v1/connection-plans",
                Some(access),
                Some(request),
            )
            .await?;
        response.validate()?;
        Ok(response)
    }
    async fn get_plan(&self, access: &SecretString, id: &str) -> Result<PlanResponse> {
        valid_id(id)?;
        let response: PlanResponse = self
            .request(
                Method::GET,
                &format!("/api/v1/connection-plans/{id}"),
                Some(access),
                None::<&()>,
            )
            .await?;
        response.validate()?;
        Ok(response)
    }
    async fn disconnect(&self, access: &SecretString, id: &str) -> Result<PlanResponse> {
        valid_id(id)?;
        let response: PlanResponse = self
            .request(
                Method::POST,
                &format!("/api/v1/connection-plans/{id}/disconnect"),
                Some(access),
                Some(&serde_json::json!({})),
            )
            .await?;
        response.validate()?;
        Ok(response)
    }
    async fn heartbeat(&self, access: &SecretString, request: &Heartbeat) -> Result<()> {
        let mut request = request.clone();
        request.traffic = request.traffic.filter(|traffic| {
            !matches!(
                request.state,
                ConnectionState::Disconnected | ConnectionState::AuthorizationExpired
            ) && request
                .plan_id
                .as_ref()
                .is_some_and(|id| traffic.valid_for_plan(id))
        });
        let response: HeartbeatResponse = self
            .request(
                Method::POST,
                "/api/v1/heartbeats",
                Some(access),
                Some(&request),
            )
            .await?;
        if !response.accepted || response.reachability != "unchecked" {
            return Err(ConnectError::new("backend_invalid"));
        }
        Ok(())
    }
}

pub fn ipc_client(pin_path: &Path) -> Result<reqwest::Client> {
    reject_links(pin_path)?;
    crate::permissions::validate_ipc_file(pin_path)?;
    let pem = std::fs::read(pin_path).map_err(|_| ConnectError::new("storage_failed"))?;
    if pem.len() > 256 * 1024 {
        return Err(ConnectError::new("storage_failed"));
    }
    let certificate =
        reqwest::Certificate::from_pem(&pem).map_err(|_| ConnectError::new("storage_failed"))?;
    reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_built_in_root_certs(false)
        .add_root_certificate(certificate)
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| ConnectError::new("configuration_invalid"))
}
