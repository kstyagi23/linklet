use crate::protected_file::{self, FileError};
use chrono::{DateTime, Datelike, FixedOffset, Utc};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use reqwest::{Certificate, Client, Method};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::HashSet;
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroize;

const IPC_BASE: &str = "https://127.0.0.1:43129/ipc/v1";
const MAX_RESPONSE: usize = 512 * 1024;

#[derive(Debug, Serialize)]
pub struct BridgeError {
    code: String,
    message: String,
    conflicts: Vec<String>,
}

impl BridgeError {
    fn new(code: &str) -> Self {
        let message = match code {
            "token_unavailable" => "The protected local service credential is unavailable.",
            "token_permissions" => "The local credential or service pin is not owner-protected.",
            "pin_unavailable" => "The protected local service certificate is unavailable.",
            "invalid_input" => "The operation contains an invalid value.",
            "invalid_response" => "The local service returned an unsupported response.",
            "service_unavailable" => "The authenticated local service is unavailable.",
            _ => "The local service could not complete this operation.",
        };
        Self {
            code: code.to_owned(),
            message: message.to_owned(),
            conflicts: Vec::new(),
        }
    }
}

impl From<FileError> for BridgeError {
    fn from(error: FileError) -> Self {
        Self::new(match error {
            FileError::Unavailable => "token_unavailable",
            FileError::Permissions => "token_permissions",
        })
    }
}

#[derive(Clone, Copy)]
enum Operation {
    Status,
    Login,
    Logout,
    Enroll,
    Catalog,
    Select,
    Disconnect,
    Diagnostics,
}

impl Operation {
    fn spec(self) -> (Method, &'static str) {
        match self {
            Self::Status => (Method::GET, "/status"),
            Self::Login => (Method::POST, "/login"),
            Self::Logout => (Method::POST, "/logout"),
            Self::Enroll => (Method::POST, "/enroll"),
            Self::Catalog => (Method::GET, "/catalog"),
            Self::Select => (Method::POST, "/select"),
            Self::Disconnect => (Method::POST, "/disconnect"),
            Self::Diagnostics => (Method::POST, "/diagnostics"),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    email: String,
    password: String,
    totp_code: Option<String>,
}

impl Drop for LoginRequest {
    fn drop(&mut self) {
        self.password.zeroize();
        if let Some(code) = &mut self.totp_code {
            code.zeroize();
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    name: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectRequest {
    selected_configurations: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ConnectionState {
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

#[derive(Deserialize, Serialize)]
pub struct PublicStatus {
    schema_version: u32,
    state: ConnectionState,
    simulation: bool,
    authenticated: bool,
    device: Option<PublicDevice>,
    selected_configurations: Vec<String>,
    plan_id: Option<String>,
    revision: Option<u64>,
    expires_at: Option<String>,
    reachability: String,
    error: Option<PublicError>,
    operation_pending: bool,
}

#[derive(Deserialize, Serialize)]
struct PublicDevice {
    id: String,
    name: String,
    platform: Platform,
    status: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Platform {
    Windows,
    Linux,
    Macos,
}

#[derive(Deserialize, Serialize)]
struct PublicError {
    code: String,
    #[serde(default, skip_deserializing)]
    message: String,
    #[serde(default)]
    conflicts: Vec<String>,
}

#[derive(Deserialize, Serialize)]
pub struct PublicCatalog {
    vpns: Vec<PublicVpn>,
}

#[derive(Deserialize, Serialize)]
struct PublicVpn {
    id: String,
    name: String,
    #[serde(deserialize_with = "null_to_empty_string")]
    country_code: String,
    #[serde(deserialize_with = "null_to_empty_string")]
    city: String,
    configurations: Vec<PublicConfiguration>,
}

fn null_to_empty_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize, Serialize)]
struct PublicConfiguration {
    id: String,
    name: String,
    resources: Vec<PublicResource>,
}

#[derive(Deserialize, Serialize)]
struct PublicResource {
    id: String,
    name: String,
    destination: String,
    protocol: Protocol,
    port_from: Option<u16>,
    port_to: Option<u16>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Protocol {
    Tcp,
    Udp,
    Icmp,
}

#[derive(Deserialize, Serialize)]
#[serde(try_from = "DiagnosticsResponse")]
pub struct PublicDiagnostics {
    status: PublicStatus,
    peers: Vec<PublicPeer>,
    native_verified: bool,
    traffic: Option<PublicTraffic>,
}

#[derive(Deserialize)]
struct DiagnosticsResponse {
    status: PublicStatus,
    peers: Vec<PublicPeer>,
    native_verified: bool,
    #[serde(default)]
    traffic: Option<serde_json::Value>,
}

impl TryFrom<DiagnosticsResponse> for PublicDiagnostics {
    type Error = serde_json::Error;

    fn try_from(response: DiagnosticsResponse) -> Result<Self, Self::Error> {
        // Discard simulated measurements before parsing even a hostile traffic payload.
        let traffic = if response.status.simulation {
            None
        } else {
            response.traffic.map(serde_json::from_value).transpose()?
        };
        Ok(Self {
            status: response.status,
            peers: response.peers,
            native_verified: response.native_verified,
            traffic,
        })
    }
}

#[derive(Deserialize, Serialize)]
struct PublicTraffic {
    schema_version: u32,
    plan_id: String,
    counter_epoch: String,
    sampled_at: String,
    sample_tick_ms: u64,
    peers: Vec<PublicTrafficPeer>,
}

#[derive(Deserialize, Serialize)]
struct PublicTrafficPeer {
    vpn_id: String,
    last_handshake_at: Option<String>,
    rx_bytes: String,
    tx_bytes: String,
}

#[derive(Deserialize, Serialize)]
struct PublicPeer {
    vpn_id: String,
    last_handshake_at: Option<String>,
    rx_bytes: Option<u64>,
    tx_bytes: Option<u64>,
}

trait PublicResponse: DeserializeOwned {
    fn validate(&mut self) -> Result<(), BridgeError>;
}

impl PublicResponse for PublicStatus {
    fn validate(&mut self) -> Result<(), BridgeError> {
        if self.schema_version != 1 || self.selected_configurations.len() > 64 {
            return Err(BridgeError::new("invalid_response"));
        }
        for id in &self.selected_configurations {
            check_id(id)?;
        }
        if let Some(id) = &self.plan_id {
            check_id(id)?;
        }
        if let Some(expires) = &self.expires_at {
            check_time(expires)?;
        }
        if let Some(device) = &mut self.device {
            check_id(&device.id)?;
            clean_text(&mut device.name, 80);
            if !["pending", "approved", "revoked"].contains(&device.status.as_str()) {
                return Err(BridgeError::new("invalid_response"));
            }
        }
        // A dry-run service cannot cause the webview to claim a native connection.
        if self.simulation && matches!(self.state, ConnectionState::Connected) {
            self.state = ConnectionState::Disconnected;
        }
        self.reachability = "unchecked".to_owned();
        if let Some(error) = &mut self.error {
            sanitize_error(error);
        }
        Ok(())
    }
}

impl PublicResponse for PublicCatalog {
    fn validate(&mut self) -> Result<(), BridgeError> {
        if self.vpns.len() > 256 {
            return Err(BridgeError::new("invalid_response"));
        }
        for vpn in &mut self.vpns {
            check_id(&vpn.id)?;
            clean_text(&mut vpn.name, 120);
            clean_text(&mut vpn.city, 120);
            if vpn.country_code.len() != 2
                || !vpn
                    .country_code
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase())
            {
                vpn.country_code.clear();
            }
            if vpn.configurations.len() > 512 {
                return Err(BridgeError::new("invalid_response"));
            }
            for config in &mut vpn.configurations {
                check_id(&config.id)?;
                clean_text(&mut config.name, 120);
                if config.resources.len() > 1024 {
                    return Err(BridgeError::new("invalid_response"));
                }
                for resource in &mut config.resources {
                    check_id(&resource.id)?;
                    clean_text(&mut resource.name, 120);
                    let destination_valid = match resource.destination.parse::<ipnet::IpNet>() {
                        Ok(ipnet::IpNet::V4(network)) => {
                            network.prefix_len() > 0 && network.addr() == network.network()
                        }
                        _ => resource.destination.parse::<std::net::Ipv4Addr>().is_ok(),
                    };
                    if !destination_valid {
                        return Err(BridgeError::new("invalid_response"));
                    }
                    let ports_valid = match resource.protocol {
                        Protocol::Icmp => {
                            resource.port_from.is_none() && resource.port_to.is_none()
                        }
                        Protocol::Tcp | Protocol::Udp => {
                            matches!((resource.port_from, resource.port_to), (Some(from), Some(to)) if from > 0 && to >= from)
                        }
                    };
                    if !ports_valid {
                        return Err(BridgeError::new("invalid_response"));
                    }
                }
            }
        }
        Ok(())
    }
}

impl PublicResponse for PublicDiagnostics {
    fn validate(&mut self) -> Result<(), BridgeError> {
        self.status.validate()?;
        if self.peers.len() > 256 {
            return Err(BridgeError::new("invalid_response"));
        }
        for peer in &self.peers {
            check_id(&peer.vpn_id)?;
            if let Some(time) = &peer.last_handshake_at {
                check_time(time)?;
            }
        }
        if self.status.simulation {
            self.native_verified = false;
            self.traffic = None;
        } else if let Some(traffic) = &self.traffic {
            let plan_id = check_traffic_id(&traffic.plan_id)?;
            check_traffic_id(&traffic.counter_epoch)?;
            if traffic.schema_version != 1
                || traffic.sample_tick_ms > 9_007_199_254_740_991
                || traffic.peers.is_empty()
                || traffic.peers.len() > 16
                || self
                    .status
                    .plan_id
                    .as_ref()
                    .and_then(|id| Uuid::parse_str(id).ok())
                    != Some(plan_id)
                || matches!(
                    self.status.state,
                    ConnectionState::Disconnected | ConnectionState::AuthorizationExpired
                )
            {
                return Err(BridgeError::new("invalid_response"));
            }
            let sampled_at = check_traffic_time(&traffic.sampled_at)?;
            let now = Utc::now();
            let expires_at = self
                .status
                .expires_at
                .as_ref()
                .and_then(|time| DateTime::parse_from_rfc3339(time).ok())
                .ok_or_else(|| BridgeError::new("invalid_response"))?;
            if sampled_at < now - chrono::Duration::seconds(30)
                || sampled_at > now + chrono::Duration::seconds(5)
                || expires_at <= sampled_at
                || expires_at <= now
            {
                return Err(BridgeError::new("invalid_response"));
            }
            let mut ids = HashSet::new();
            for peer in &traffic.peers {
                if !ids.insert(check_traffic_id(&peer.vpn_id)?) {
                    return Err(BridgeError::new("invalid_response"));
                }
                check_traffic_total(&peer.rx_bytes)?;
                check_traffic_total(&peer.tx_bytes)?;
                if let Some(time) = &peer.last_handshake_at {
                    let time = check_traffic_time(time)?;
                    if time > sampled_at + chrono::Duration::seconds(5)
                        || time > now + chrono::Duration::seconds(5)
                    {
                        return Err(BridgeError::new("invalid_response"));
                    }
                }
            }
        }
        Ok(())
    }
}

fn check_id(id: &str) -> Result<(), BridgeError> {
    Uuid::parse_str(id)
        .map(|_| ())
        .map_err(|_| BridgeError::new("invalid_response"))
}
fn check_time(value: &str) -> Result<(), BridgeError> {
    DateTime::parse_from_rfc3339(value)
        .map(|_| ())
        .map_err(|_| BridgeError::new("invalid_response"))
}
fn check_traffic_id(value: &str) -> Result<Uuid, BridgeError> {
    if value.len() != 36 {
        return Err(BridgeError::new("invalid_response"));
    }
    Uuid::parse_str(value).map_err(|_| BridgeError::new("invalid_response"))
}
fn check_traffic_time(value: &str) -> Result<DateTime<FixedOffset>, BridgeError> {
    let local = value
        .strip_suffix('Z')
        .or_else(|| value.strip_suffix("+00:00"))
        .ok_or_else(|| BridgeError::new("invalid_response"))?;
    let (base, fraction) = local.split_once('.').unwrap_or((local, ""));
    if base.len() != 19
        || base.as_bytes().get(10) != Some(&b'T')
        || (local.contains('.')
            && (fraction.is_empty()
                || fraction.len() > 9
                || !fraction.bytes().all(|byte| byte.is_ascii_digit())))
    {
        return Err(BridgeError::new("invalid_response"));
    }
    let time =
        DateTime::parse_from_rfc3339(value).map_err(|_| BridgeError::new("invalid_response"))?;
    if time.offset().local_minus_utc() != 0
        || time.timestamp() < 0
        || time.year() > 9999
        || time.timestamp_subsec_nanos() >= 1_000_000_000
    {
        return Err(BridgeError::new("invalid_response"));
    }
    Ok(time)
}
fn check_traffic_total(value: &str) -> Result<(), BridgeError> {
    if value.is_empty()
        || value.len() > 20
        || (value != "0" && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || value.parse::<u64>().is_err()
    {
        return Err(BridgeError::new("invalid_response"));
    }
    Ok(())
}
fn clean_text(value: &mut String, limit: usize) {
    *value = value
        .chars()
        .filter(|character| !character.is_control())
        .take(limit)
        .collect();
}

fn sanitize_error(error: &mut PublicError) {
    let allowed = [
        "invalid_credentials",
        "email_not_verified",
        "email_unverified",
        "email_verification_required",
        "membership_pending",
        "pending_approval",
        "device_pending",
        "device_revoked",
        "unauthorized",
        "authorization_expired",
        "worker_unavailable",
        "conflict",
        "selection_conflict",
        "route_conflict",
        "operation_pending",
        "unsupported_platform",
        "native_unavailable",
        "backend_unavailable",
        "mfa_required",
        "invalid_totp",
        "invalid_input",
        "failed",
    ];
    if !allowed.contains(&error.code.as_str()) {
        error.code = "service_error".to_owned();
    }
    error.message =
        "The local service reported an error. Review status before retrying.".to_owned();
    error.conflicts = error
        .conflicts
        .iter()
        .filter_map(|value| {
            value
                .parse::<ipnet::IpNet>()
                .ok()
                .map(|network| network.to_string())
        })
        .take(20)
        .collect();
}

fn pinned_client(certificate: &[u8]) -> Result<Client, BridgeError> {
    let certificate =
        Certificate::from_pem(certificate).map_err(|_| BridgeError::new("pin_unavailable"))?;
    Client::builder()
        .https_only(true)
        .tls_built_in_root_certs(false)
        .add_root_certificate(certificate)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|_| BridgeError::new("service_unavailable"))
}

async fn request<T: PublicResponse>(
    operation: Operation,
    body: Option<&impl Serialize>,
) -> Result<T, BridgeError> {
    let path = protected_file::token_path()?;
    let pin = protected_file::read_pin(&path).map_err(|error| match error {
        FileError::Permissions => BridgeError::new("token_permissions"),
        FileError::Unavailable => BridgeError::new("pin_unavailable"),
    })?;
    let client = pinned_client(&pin)?;
    let token = protected_file::read_token(&path)?;
    let mut authorization = HeaderValue::from_str(&format!("Bearer {}", token.as_str()))
        .map_err(|_| BridgeError::new("token_unavailable"))?;
    authorization.set_sensitive(true);
    let (method, route) = operation.spec();
    let mut request = client
        .request(method, format!("{IPC_BASE}{route}"))
        .header(AUTHORIZATION, authorization);
    if let Some(body) = body {
        request = request.json(body);
    }
    let mut response = request
        .send()
        .await
        .map_err(|_| BridgeError::new("service_unavailable"))?;
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE as u64)
    {
        return Err(BridgeError::new("invalid_response"));
    }
    let success = response.status().is_success();
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| BridgeError::new("service_unavailable"))?
    {
        if bytes.len() + chunk.len() > MAX_RESPONSE {
            return Err(BridgeError::new("invalid_response"));
        }
        bytes.extend_from_slice(&chunk);
    }
    if !success {
        #[derive(Deserialize)]
        struct ErrorEnvelope {
            error: PublicError,
        }
        if let Ok(mut envelope) = serde_json::from_slice::<ErrorEnvelope>(&bytes) {
            sanitize_error(&mut envelope.error);
            return Err(BridgeError {
                code: envelope.error.code,
                message: envelope.error.message,
                conflicts: envelope.error.conflicts,
            });
        }
        return Err(BridgeError::new("service_unavailable"));
    }
    let mut public: T =
        serde_json::from_slice(&bytes).map_err(|_| BridgeError::new("invalid_response"))?;
    public.validate()?;
    Ok(public)
}

#[tauri::command]
pub async fn linklet_status() -> Result<PublicStatus, BridgeError> {
    request(Operation::Status, None::<&()>).await
}

#[tauri::command]
pub async fn linklet_login(request: LoginRequest) -> Result<PublicStatus, BridgeError> {
    if request.email.len() > 254
        || !request.email.contains('@')
        || request.password.is_empty()
        || request.password.chars().count() > 128
        || request.totp_code.as_ref().is_some_and(|value| {
            value.len() != 6 || !value.bytes().all(|byte| byte.is_ascii_digit())
        })
    {
        return Err(BridgeError::new("invalid_input"));
    }
    self::request(Operation::Login, Some(&request)).await
}

#[tauri::command]
pub async fn linklet_logout() -> Result<PublicStatus, BridgeError> {
    request(Operation::Logout, Some(&serde_json::json!({}))).await
}

#[tauri::command]
pub async fn linklet_enroll(request: EnrollRequest) -> Result<PublicStatus, BridgeError> {
    if request.name.trim().is_empty()
        || request.name.chars().count() > 80
        || request.name.chars().any(char::is_control)
    {
        return Err(BridgeError::new("invalid_input"));
    }
    self::request(Operation::Enroll, Some(&request)).await
}

#[tauri::command]
pub async fn linklet_catalog() -> Result<PublicCatalog, BridgeError> {
    request(Operation::Catalog, None::<&()>).await
}

#[tauri::command]
pub async fn linklet_select(request: SelectRequest) -> Result<PublicStatus, BridgeError> {
    let unique: HashSet<_> = request.selected_configurations.iter().collect();
    if request.selected_configurations.len() > 64
        || unique.len() != request.selected_configurations.len()
        || request
            .selected_configurations
            .iter()
            .any(|id| Uuid::parse_str(id).is_err())
    {
        return Err(BridgeError::new("invalid_input"));
    }
    self::request(Operation::Select, Some(&request)).await
}

#[tauri::command]
pub async fn linklet_disconnect() -> Result<PublicStatus, BridgeError> {
    request(Operation::Disconnect, Some(&serde_json::json!({}))).await
}

#[tauri::command]
pub async fn linklet_diagnostics() -> Result<PublicDiagnostics, BridgeError> {
    request(Operation::Diagnostics, Some(&serde_json::json!({}))).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn responses_never_serialize_secrets_or_raw_plans() {
        let mut status: PublicStatus = serde_json::from_value(json!({
            "schema_version": 1, "state": "disconnected", "simulation": false, "authenticated": true,
            "device": null, "selected_configurations": [], "plan_id": null, "revision": null,
            "expires_at": null, "reachability": "unchecked", "error": null, "operation_pending": false,
            "access_token": "should-never-cross", "ipc_token": "should-never-cross", "private_key": "should-never-cross", "signed_plan": {"secret": "should-never-cross"}
        })).unwrap();
        status.validate().unwrap();
        let serialized = serde_json::to_string(&status).unwrap();
        for forbidden in [
            "should-never-cross",
            "private_key",
            "access_token",
            "ipc_token",
            "signed_plan",
        ] {
            assert!(!serialized.contains(forbidden));
        }
    }

    #[test]
    fn catalog_null_geography_preserves_public_strings_and_filters_unknown_fields() {
        let id = Uuid::from_u128(31).to_string();
        for (country_code, city, expected_country, expected_city) in [
            (json!(null), json!(null), "", ""),
            (json!(null), json!("Seattle"), "", "Seattle"),
            (json!("US"), json!(null), "US", ""),
            (json!("US"), json!("Seattle"), "US", "Seattle"),
        ] {
            let mut catalog: PublicCatalog = serde_json::from_value(json!({
                "vpns": [{
                    "id": id, "name": "VPN", "country_code": country_code,
                    "city": city, "configurations": [], "public_key": "should-never-cross"
                }]
            }))
            .unwrap();
            catalog.validate().unwrap();
            assert_eq!(
                serde_json::to_value(&catalog).unwrap(),
                json!({"vpns": [{
                    "id": id, "name": "VPN", "country_code": expected_country,
                    "city": expected_city, "configurations": []
                }]})
            );
        }
    }

    #[test]
    fn catalog_geography_still_rejects_other_types_and_missing_fields() {
        let catalog = json!({"vpns": [{
            "id": Uuid::from_u128(31).to_string(), "name": "VPN",
            "country_code": "US", "city": "Seattle", "configurations": []
        }]});
        for field in ["country_code", "city"] {
            for invalid in [json!(42), json!(true), json!([]), json!({})] {
                let mut value = catalog.clone();
                value["vpns"][0][field] = invalid;
                assert!(serde_json::from_value::<PublicCatalog>(value).is_err());
            }
            let mut missing = catalog.clone();
            missing["vpns"][0].as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<PublicCatalog>(missing).is_err());
        }
    }

    #[test]
    fn unknown_input_fields_and_raw_plan_submission_are_rejected() {
        assert!(
            serde_json::from_value::<SelectRequest>(
                json!({"selected_configurations": [], "signed_plan": {}})
            )
            .is_err()
        );
        assert!(serde_json::from_value::<LoginRequest>(json!({"email": "a@example.com", "password": "example", "url": "http://example.com"})).is_err());
        assert!(
            serde_json::from_value::<EnrollRequest>(
                json!({"name": "Desktop", "private_key": "secret"})
            )
            .is_err()
        );
    }

    #[test]
    fn errors_only_forward_normalized_conflict_routes() {
        let mut error = PublicError {
            code: "route_conflict".into(),
            message: "secret-password".into(),
            conflicts: vec!["10.50.0.0/16".into(), "secret-password".into()],
        };
        sanitize_error(&mut error);
        assert_eq!(error.conflicts, ["10.50.0.0/16"]);
        assert!(
            !serde_json::to_string(&error)
                .unwrap()
                .contains("secret-password")
        );
    }

    #[test]
    fn allowlist_has_only_fixed_get_and_post_operations() {
        for operation in [
            Operation::Status,
            Operation::Login,
            Operation::Logout,
            Operation::Enroll,
            Operation::Catalog,
            Operation::Select,
            Operation::Disconnect,
            Operation::Diagnostics,
        ] {
            let (method, path) = operation.spec();
            assert!(method == Method::GET || method == Method::POST);
            assert!(path.starts_with('/') && !path.contains("..") && !path.contains(':'));
        }
        assert_eq!(IPC_BASE, "https://127.0.0.1:43129/ipc/v1");
    }

    #[test]
    fn simulated_connected_state_is_never_forwarded_as_connected() {
        let mut status: PublicStatus = serde_json::from_value(json!({
            "schema_version": 1, "state": "connected", "simulation": true, "authenticated": true,
            "device": null, "selected_configurations": [], "plan_id": null, "revision": null,
            "expires_at": null, "reachability": "invented", "error": null, "operation_pending": false
        })).unwrap();
        status.validate().unwrap();
        assert!(matches!(status.state, ConnectionState::Disconnected));
        assert_eq!(status.reachability, "unchecked");
    }

    fn diagnostics_fixture() -> serde_json::Value {
        let plan_id = Uuid::from_u128(101).to_string();
        let vpn_id = "abababab-abab-4bab-8bab-abababababab";
        json!({
            "status": {
                "schema_version": 1, "state": "connected", "simulation": false,
                "authenticated": true, "device": null, "selected_configurations": [],
                "plan_id": plan_id, "revision": 1,
                "expires_at": (Utc::now() + chrono::Duration::seconds(60)).to_rfc3339(),
                "reachability": "unchecked", "error": null, "operation_pending": false
            },
            "peers": [{"vpn_id": vpn_id, "last_handshake_at": null,
                "rx_bytes": u64::MAX, "tx_bytes": 0}],
            "native_verified": false,
            "traffic": {
                "schema_version": 1, "plan_id": plan_id,
                "counter_epoch": Uuid::new_v4().to_string(),
                "sampled_at": Utc::now().to_rfc3339(),
                "sample_tick_ms": 9_007_199_254_740_991u64,
                "peers": [{"vpn_id": vpn_id, "last_handshake_at": null,
                    "rx_bytes": "18446744073709551615", "tx_bytes": "9007199254740992"}]
            }
        })
    }

    #[test]
    fn traffic_dto_preserves_u64_strings_and_recursively_filters_secret_fields() {
        let mut value = diagnostics_fixture();
        value["private_key"] = json!("should-never-cross");
        value["status"]["access_token"] = json!("should-never-cross");
        value["peers"][0]["public_key"] = json!("should-never-cross");
        value["traffic"]["signed_plan"] = json!({"private_key": "should-never-cross"});
        value["traffic"]["raw_transfer"] = json!("should-never-cross");
        value["traffic"]["peers"][0]["server_public_key"] = json!("should-never-cross");
        value["traffic"]["peers"][0]["ipc_token"] = json!("should-never-cross");
        let mut diagnostics: PublicDiagnostics = serde_json::from_value(value).unwrap();
        diagnostics.validate().unwrap();
        let serialized = serde_json::to_string(&diagnostics).unwrap();
        for forbidden in [
            "should-never-cross",
            "private_key",
            "public_key",
            "access_token",
            "signed_plan",
            "raw_transfer",
            "server_public_key",
            "ipc_token",
        ] {
            assert!(!serialized.contains(forbidden), "{forbidden}");
        }
        let public = serde_json::to_value(&diagnostics).unwrap();
        assert_eq!(
            public["traffic"]["peers"][0]["rx_bytes"],
            "18446744073709551615"
        );
        assert_eq!(
            public["traffic"]["peers"][0]["tx_bytes"],
            "9007199254740992"
        );
        assert_eq!(
            public["traffic"]["peers"][0]["last_handshake_at"],
            serde_json::Value::Null
        );
        assert_eq!(public["traffic"].as_object().unwrap().len(), 6);
        assert_eq!(public["traffic"]["peers"][0].as_object().unwrap().len(), 4);
        assert!(!diagnostics.native_verified);
    }

    #[test]
    fn simulation_discards_even_hostile_traffic_before_deserialization() {
        for payload in [
            diagnostics_fixture()["traffic"].clone(),
            json!("should-never-cross"),
            json!({"private_key": "should-never-cross", "schema_version": 999}),
        ] {
            let mut value = diagnostics_fixture();
            value["status"]["simulation"] = json!(true);
            value["native_verified"] = json!(true);
            value["traffic"] = payload;
            let mut diagnostics: PublicDiagnostics = serde_json::from_value(value).unwrap();
            diagnostics.validate().unwrap();
            assert!(diagnostics.traffic.is_none());
            assert!(!diagnostics.native_verified);
            assert!(matches!(
                diagnostics.status.state,
                ConnectionState::Disconnected
            ));
            assert_eq!(
                serde_json::to_value(&diagnostics).unwrap()["traffic"],
                serde_json::Value::Null
            );
            assert!(
                !serde_json::to_string(&diagnostics)
                    .unwrap()
                    .contains("should-never-cross")
            );
        }
    }

    #[test]
    fn traffic_requires_consistent_plan_unique_bounded_rows_safe_tick_and_valid_totals() {
        for case in 0..14 {
            let mut value = diagnostics_fixture();
            match case {
                0 => value["traffic"]["schema_version"] = json!(2),
                1 => value["traffic"]["plan_id"] = json!(Uuid::from_u128(102).to_string()),
                2 => value["traffic"]["counter_epoch"] = json!("should-never-cross"),
                3 => value["traffic"]["sample_tick_ms"] = json!(9_007_199_254_740_992u64),
                4 => value["traffic"]["sample_tick_ms"] = json!(-1),
                5 => value["traffic"]["sample_tick_ms"] = json!(1.0),
                6 => value["traffic"]["peers"][0]["rx_bytes"] = json!(u64::MAX),
                7 => value["traffic"]["peers"][0]["rx_bytes"] = json!("18446744073709551616"),
                8 => value["traffic"]["peers"][0]["tx_bytes"] = json!("01"),
                9 => {
                    let mut duplicate = value["traffic"]["peers"][0].clone();
                    duplicate["vpn_id"] =
                        json!(duplicate["vpn_id"].as_str().unwrap().to_uppercase());
                    value["traffic"]["peers"]
                        .as_array_mut()
                        .unwrap()
                        .push(duplicate);
                }
                10 => {
                    let peer = value["traffic"]["peers"][0].clone();
                    value["traffic"]["peers"] = serde_json::Value::Array(
                        (0..17)
                            .map(|id| {
                                let mut row = peer.clone();
                                row["vpn_id"] = json!(Uuid::from_u128(id).to_string());
                                row
                            })
                            .collect(),
                    );
                }
                11 => value["status"]["plan_id"] = serde_json::Value::Null,
                12 => value["status"]["state"] = json!("disconnected"),
                13 => value["traffic"]["peers"] = json!([]),
                _ => unreachable!(),
            }
            let invalid = serde_json::from_value::<PublicDiagnostics>(value)
                .map_or(true, |mut diagnostics| diagnostics.validate().is_err());
            assert!(invalid, "case {case}");
        }
        for value in [
            "",
            "-1",
            "+1",
            "00",
            "1.0",
            "1e3",
            " 1",
            "1 ",
            "18446744073709551616",
        ] {
            assert!(check_traffic_total(value).is_err(), "{value}");
        }
        for value in ["0", "9007199254740992", "18446744073709551615"] {
            check_traffic_total(value).unwrap();
        }
    }

    #[test]
    fn traffic_dates_are_utc_bounded_rfc3339_and_fresh_with_nullable_handshakes() {
        for time in [
            "2026-11-28T09:00:00Z",
            "2026-11-28T09:00:00.123456789+00:00",
        ] {
            check_traffic_time(time).unwrap();
        }
        for time in [
            "2026-11-28T09:00:00+01:00",
            "2026-11-28T09:00:00-00:00",
            "2026-11-28t09:00:00Z",
            "2026-11-28T09:00:00z",
            "2026-11-28T09:00:00.1234567890Z",
            "2026-11-28T09:00:00.Z",
            "2026-02-30T09:00:00Z",
            "1969-12-31T23:59:59Z",
            "2016-12-31T23:59:60Z",
            "should-never-cross",
        ] {
            assert!(check_traffic_time(time).is_err(), "{time}");
        }
        for case in 0..5 {
            let mut value = diagnostics_fixture();
            match case {
                0 => {
                    value["traffic"]["sampled_at"] =
                        json!((Utc::now() - chrono::Duration::seconds(31)).to_rfc3339())
                }
                1 => {
                    value["traffic"]["sampled_at"] =
                        json!((Utc::now() + chrono::Duration::seconds(6)).to_rfc3339())
                }
                2 => {
                    value["traffic"]["peers"][0]["last_handshake_at"] =
                        json!((Utc::now() + chrono::Duration::seconds(6)).to_rfc3339())
                }
                3 => {
                    value["status"]["expires_at"] =
                        json!((Utc::now() - chrono::Duration::seconds(1)).to_rfc3339())
                }
                4 => value["status"]["expires_at"] = serde_json::Value::Null,
                _ => unreachable!(),
            }
            let mut diagnostics: PublicDiagnostics = serde_json::from_value(value).unwrap();
            assert!(diagnostics.validate().is_err(), "case {case}");
        }
    }

    async fn tls_server(host: &str) -> (String, String, tokio::task::JoinHandle<bool>) {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let generated = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
        let pem = generated.cert.pem();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![generated.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()).into(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let Ok(Ok(mut stream)) =
                tokio::time::timeout(Duration::from_secs(3), acceptor.accept(socket)).await
            else {
                return false;
            };
            let mut bytes = [0u8; 4096];
            let read = stream.read(&mut bytes).await.unwrap_or(0);
            if read == 0 {
                return false;
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
            true
        });
        (format!("https://{address}/ipc/v1/login"), pem, task)
    }

    #[tokio::test]
    async fn wrong_service_pin_prevents_bearer_and_login_disclosure() {
        let (url, _imposter_pin, server) = tls_server("127.0.0.1").await;
        let expected = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let result = pinned_client(expected.cert.pem().as_bytes())
            .unwrap()
            .post(url)
            .header(AUTHORIZATION, "Bearer test-credential-not-a-real-token")
            .json(&json!({"email": "test@example.test", "password": "test-only-password"}))
            .send()
            .await;
        assert!(result.is_err());
        assert!(
            !server.await.unwrap(),
            "An untrusted server must not receive any HTTP request"
        );
    }

    #[tokio::test]
    async fn matching_pin_and_loopback_san_authenticate_the_service() {
        let (url, pin, server) = tls_server("127.0.0.1").await;
        let response = pinned_client(pin.as_bytes())
            .unwrap()
            .post(url)
            .header(AUTHORIZATION, "Bearer test-credential-not-a-real-token")
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success());
        assert!(server.await.unwrap());
    }

    #[tokio::test]
    async fn matching_pin_with_wrong_san_is_rejected_without_http() {
        let (url, pin, server) = tls_server("wrong-service.example.test").await;
        let response = pinned_client(pin.as_bytes())
            .unwrap()
            .post(url)
            .header(AUTHORIZATION, "Bearer test-credential-not-a-real-token")
            .json(&json!({}))
            .send()
            .await;
        assert!(response.is_err());
        assert!(!server.await.unwrap());
    }

    #[tokio::test]
    async fn plaintext_is_never_a_fallback() {
        let certificate = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let client = pinned_client(certificate.cert.pem().as_bytes()).unwrap();
        assert!(
            client
                .get("http://127.0.0.1:9/ipc/v1/status")
                .send()
                .await
                .is_err()
        );
    }
}
