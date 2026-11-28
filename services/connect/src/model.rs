use std::fmt;

use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;
use zeroize::Zeroizing;

pub type Result<T> = std::result::Result<T, ConnectError>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SafeError {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub conflicts: Vec<String>,
}

#[derive(Clone, Debug, thiserror::Error)]
#[error("{0}")]
pub struct ConnectError(pub &'static str, pub Vec<String>);

impl ConnectError {
    pub fn new(code: &'static str) -> Self {
        Self(code, Vec::new())
    }

    pub fn conflicts(conflicts: Vec<String>) -> Self {
        Self("local_conflict", conflicts)
    }

    pub fn safe(&self) -> SafeError {
        let message = match self.0 {
            "unauthorized" => "Local IPC authentication is required.",
            "browser_forbidden" => "Browser-origin IPC requests are not permitted.",
            "invalid_request" => "The request does not match the allowlisted schema.",
            "body_too_large" => "The IPC request exceeds the size limit.",
            "not_found" => "The IPC operation is not supported.",
            "busy" => "Another account or selection operation is in progress.",
            "authentication_required" => "Sign in to the control plane again.",
            "backend_unavailable" => "The control plane is unavailable.",
            "backend_denied" => "The control plane denied this operation.",
            "email_verification_required" => "Verify the account email before signing in.",
            "membership_pending" => "Organization membership approval is required.",
            "mfa_required" => "A valid authenticator code is required.",
            "mfa_setup_required" => {
                "Set up an authenticator in Linklet Console before using Connect."
            }
            "session_expired" => "The control-plane session expired; sign in again.",
            "rate_limited" => "The control plane requires a pause before retrying authentication.",
            "invalid_credentials" => "The supplied account credentials were not accepted.",
            "backend_invalid" => "The control plane returned an invalid response.",
            "device_required" => "Enroll this device before selecting resources.",
            "device_not_approved" => "Device approval is required or has been revoked.",
            "key_unavailable" => "The protected device key is unavailable.",
            "key_tool_failed" => "The official WireGuard key tool failed.",
            "invalid_plan" => "The signed plan failed trust or compatibility validation.",
            "stale_plan" => "The plan revision is stale or changed without a revision.",
            "local_conflict" => "Authorized routes conflict with the current local network.",
            "unsupported_plan" => "This adapter does not support the requested network features.",
            "worker_unavailable" => {
                "Workers did not acknowledge the candidate before the deadline."
            }
            "authorization_expired" => "The authorization lease expired; local access was removed.",
            "apply_failed" => "The native adapter could not apply the plan.",
            "rollback_failed" => "Local rollback failed; the tunnel was removed.",
            "cleanup_failed" => "Local tunnel removal failed; access removal is not confirmed.",
            "deprovision_pending" => {
                "Local access is removed; remote revocation is not yet confirmed."
            }
            "diagnostics_unavailable" => {
                "Native handshake and transfer diagnostics are unavailable."
            }
            "network_changed" => "The network changed; a fresh authorization is required.",
            "storage_failed" => "Protected local storage failed.",
            "unsafe_permissions" => {
                "A local path or executable has unsafe ownership or permissions."
            }
            "configuration_invalid" => "The daemon configuration is invalid.",
            "native_disabled" => {
                "Native networking must be explicitly enabled by the administrator."
            }
            _ => "The operation failed safely.",
        };
        SafeError {
            code: self.0.to_owned(),
            message: message.to_owned(),
            conflicts: self.1.clone(),
        }
    }
}

#[derive(Clone, Default)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Serialize for SecretString {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.expose())
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    pub email: String,
    pub password: SecretString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<SecretString>,
}

impl LoginRequest {
    pub fn validate(&self) -> Result<()> {
        if self.email.is_empty()
            || self.email.len() > 254
            || !self.email.contains('@')
            || self.email.chars().any(char::is_control)
            || self.password.expose().is_empty()
            || self.password.expose().len() > 128
            || self.totp_code.as_ref().is_some_and(|v| {
                v.expose().len() != 6 || !v.expose().bytes().all(|b| b.is_ascii_digit())
            })
        {
            return Err(ConnectError::new("invalid_request"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    pub name: String,
}

impl EnrollRequest {
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty()
            || self.name.len() > 80
            || self.name.trim() != self.name
            || self.name.chars().any(char::is_control)
        {
            return Err(ConnectError::new("invalid_request"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectRequest {
    pub selected_configurations: Vec<String>,
}

impl SelectRequest {
    pub fn validate(&self) -> Result<()> {
        let unique: std::collections::BTreeSet<_> = self.selected_configurations.iter().collect();
        if self.selected_configurations.len() > 64
            || unique.len() != self.selected_configurations.len()
            || self
                .selected_configurations
                .iter()
                .any(|id| uuid::Uuid::parse_str(id).is_err())
        {
            return Err(ConnectError::new("invalid_request"));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyRequest {}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Disconnected,
    Provisioning,
    Connecting,
    Connected,
    Degraded,
    Conflict,
    AuthorizationExpired,
    WorkerUnavailable,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceView {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub schema_version: u32,
    pub state: ConnectionState,
    pub simulation: bool,
    pub authenticated: bool,
    pub device: Option<DeviceView>,
    pub selected_configurations: Vec<String>,
    pub plan_id: Option<String>,
    pub revision: Option<u64>,
    pub expires_at: Option<DateTime<Utc>>,
    pub reachability: String,
    pub error: Option<SafeError>,
    pub operation_pending: bool,
}

impl Status {
    pub fn new(simulation: bool) -> Self {
        Self {
            schema_version: 1,
            state: ConnectionState::Disconnected,
            simulation,
            authenticated: false,
            device: None,
            selected_configurations: Vec::new(),
            plan_id: None,
            revision: None,
            expires_at: None,
            reachability: "unchecked".to_owned(),
            error: None,
            operation_pending: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub vpns: Vec<CatalogVpn>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogVpn {
    pub id: String,
    pub name: String,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub configurations: Vec<CatalogConfiguration>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogConfiguration {
    pub id: String,
    pub name: String,
    pub resources: Vec<CatalogResource>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogResource {
    pub id: String,
    pub name: String,
    pub destination: String,
    pub protocol: String,
    pub port_from: Option<u16>,
    pub port_to: Option<u16>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerDiagnostics {
    pub vpn_id: String,
    pub last_handshake_at: Option<DateTime<Utc>>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

pub const MAX_TRAFFIC_PEERS: usize = 16;
pub const MAX_SAMPLE_TICK_MS: u64 = 9_007_199_254_740_991;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerTraffic {
    pub vpn_id: Uuid,
    pub last_handshake_at: Option<DateTime<Utc>>,
    pub rx_bytes: String,
    pub tx_bytes: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficSnapshot {
    pub schema_version: u32,
    pub plan_id: Uuid,
    pub counter_epoch: Uuid,
    pub sampled_at: DateTime<Utc>,
    pub sample_tick_ms: u64,
    pub peers: Vec<PeerTraffic>,
}

impl TrafficSnapshot {
    pub(crate) fn valid_for_plan(&self, plan_id: &str) -> bool {
        let now = Utc::now();
        let mut ids = std::collections::BTreeSet::new();
        self.schema_version == 1
            && Uuid::parse_str(plan_id).is_ok_and(|id| id == self.plan_id)
            && self.sample_tick_ms <= MAX_SAMPLE_TICK_MS
            && !self.peers.is_empty()
            && self.peers.len() <= MAX_TRAFFIC_PEERS
            && (1970..=9999).contains(&self.sampled_at.year())
            && self.sampled_at >= now - chrono::Duration::seconds(30)
            && self.sampled_at <= now + chrono::Duration::seconds(5)
            && self.peers.iter().all(|peer| {
                ids.insert(peer.vpn_id)
                    && valid_u64_decimal(&peer.rx_bytes)
                    && valid_u64_decimal(&peer.tx_bytes)
                    && peer.last_handshake_at.is_none_or(|time| {
                        time.timestamp() >= 0
                            && time <= self.sampled_at + chrono::Duration::seconds(5)
                            && time <= now + chrono::Duration::seconds(5)
                    })
            })
    }
}

pub(crate) fn valid_u64_decimal(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 20
        && (value == "0" || !value.starts_with('0'))
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostics {
    pub status: Status,
    pub peers: Vec<PeerDiagnostics>,
    pub native_verified: bool,
    #[serde(default)]
    pub traffic: Option<TrafficSnapshot>,
}
