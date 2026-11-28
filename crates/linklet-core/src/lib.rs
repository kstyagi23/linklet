//! Version-one wire contracts and fail-closed networking validation.

mod validation;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub use validation::*;

pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_LEASE_SECONDS: i64 = 60;
pub const CLIENT_POOL: &str = "100.96.0.0/16";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredState {
    pub schema_version: u32,
    pub organization_id: String,
    pub worker_id: String,
    pub revision: u64,
    #[serde(deserialize_with = "utc_timestamp")]
    pub issued_at: DateTime<Utc>,
    #[serde(deserialize_with = "utc_timestamp")]
    pub expires_at: DateTime<Utc>,
    pub gateways: Vec<GatewayDesired>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayDesired {
    pub vpn_id: String,
    pub interface_name: String,
    pub listen_port: u16,
    pub server_address: String,
    pub peers: Vec<PeerDesired>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerDesired {
    pub device_id: String,
    pub public_key: String,
    pub allowed_ips: Vec<String>,
    #[serde(deserialize_with = "utc_timestamp")]
    pub expires_at: DateTime<Utc>,
    pub resources: Vec<ResourceRule>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Deny,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceRule {
    pub destination: String,
    pub protocol: Protocol,
    #[serde(default)]
    pub port_from: Option<u16>,
    #[serde(default)]
    pub port_to: Option<u16>,
    pub action: RuleAction,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionPlan {
    pub schema_version: u32,
    pub plan_id: String,
    pub organization_id: String,
    pub revision: u64,
    pub device_id: String,
    pub device_public_key: String,
    pub client_tunnel_address: String,
    #[serde(deserialize_with = "utc_timestamp")]
    pub expires_at: DateTime<Utc>,
    pub selected_configurations: Vec<String>,
    pub gateways: Vec<PlanGateway>,
    pub policy_revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanGateway {
    pub vpn_id: String,
    pub worker_id: String,
    pub endpoint: String,
    pub server_public_key: String,
    pub routes: Vec<String>,
    pub dns: Vec<DnsRule>,
    pub resources: Vec<ResourceRule>,
}

/// Reserved structured DNS schema. Initial adapters reject every nonempty DNS list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRule {
    pub suffix: String,
    pub servers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPlan {
    pub plan: ConnectionPlan,
    pub signature: String,
    pub key_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayStatus {
    pub vpn_id: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerHeartbeat {
    pub worker_id: String,
    pub version: String,
    pub capabilities: Vec<String>,
    pub applied_revision: u64,
    pub gateway_status: Vec<GatewayStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentResponse {
    pub worker_id: String,
    pub organization_id: String,
    pub certificate_pem: String,
    pub ca_certificate_pem: String,
    pub worker_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotationResponse {
    pub certificate_pem: String,
}

fn utc_timestamp<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<DateTime<Utc>, D::Error> {
    let text = String::deserialize(deserializer)?;
    let parsed = DateTime::parse_from_rfc3339(&text).map_err(serde::de::Error::custom)?;
    if parsed.offset().local_minus_utc() != 0 {
        return Err(serde::de::Error::custom("timestamp_must_be_utc"));
    }
    Ok(parsed.with_timezone(&Utc))
}
