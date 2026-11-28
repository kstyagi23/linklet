use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::*;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("{code} at {field}")]
pub struct ValidationError {
    pub code: &'static str,
    pub field: &'static str,
}

pub type ValidationResult<T = ()> = Result<T, ValidationError>;

fn invalid(code: &'static str, field: &'static str) -> ValidationError {
    ValidationError { code, field }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerScope {
    pub organization_id: String,
    pub worker_id: String,
}

/// Trust comes from privileged local configuration, never from a delivered plan.
#[derive(Clone, Debug)]
pub struct PlanTrust {
    pub public_key: String,
    pub key_id: String,
    pub device_id: String,
    pub device_public_key: String,
}

pub fn validate_id(value: &str) -> ValidationResult {
    let id = Uuid::parse_str(value).map_err(|_| invalid("invalid_id", "id"))?;
    if id.is_nil() || id.hyphenated().to_string() != value {
        return Err(invalid("invalid_id", "id"));
    }
    Ok(())
}

pub fn decode_public_key(value: &str) -> ValidationResult<[u8; 32]> {
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| invalid("invalid_key", "public_key"))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| invalid("invalid_key", "public_key"))?;
    if bytes == [0; 32] || STANDARD.encode(bytes) != value {
        return Err(invalid("invalid_key", "public_key"));
    }
    Ok(bytes)
}

pub fn validate_interface(value: &str) -> ValidationResult {
    if !value.starts_with("llwg")
        || !(5..=15).contains(&value.len())
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return Err(invalid("invalid_interface", "interface_name"));
    }
    Ok(())
}

pub fn validate_endpoint(value: &str) -> ValidationResult {
    if value.len() > 300 || !value.is_ascii() || value.bytes().any(|c| c.is_ascii_whitespace()) {
        return Err(invalid("invalid_endpoint", "endpoint"));
    }
    if let Ok(socket) = value.parse::<SocketAddr>() {
        if socket.port() == 0 || socket.ip().is_unspecified() || socket.ip().is_multicast() {
            return Err(invalid("invalid_endpoint", "endpoint"));
        }
        return Ok(());
    }
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| invalid("invalid_endpoint", "endpoint"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| invalid("invalid_endpoint", "endpoint"))?;
    if port == 0 || port.to_string() != value.rsplit_once(':').unwrap().1 || !valid_hostname(host) {
        return Err(invalid("invalid_endpoint", "endpoint"));
    }
    Ok(())
}

fn valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

/// IP destinations become host routes; CIDRs must already be canonical networks.
pub fn parse_network(value: &str) -> ValidationResult<IpNet> {
    if value.contains('/') {
        let net: IpNet = value
            .parse()
            .map_err(|_| invalid("invalid_network", "network"))?;
        if net.addr() != net.network() || net.to_string() != value {
            return Err(invalid("noncanonical_network", "network"));
        }
        Ok(net)
    } else {
        let ip: IpAddr = value
            .parse()
            .map_err(|_| invalid("invalid_network", "network"))?;
        if ip.to_string() != value {
            return Err(invalid("noncanonical_network", "network"));
        }
        Ok(IpNet::from(ip))
    }
}

pub fn networks_overlap(left: &IpNet, right: &IpNet) -> bool {
    match (left, right) {
        (IpNet::V4(a), IpNet::V4(b)) => a.contains(&b.network()) || b.contains(&a.network()),
        (IpNet::V6(a), IpNet::V6(b)) => a.contains(&b.network()) || b.contains(&a.network()),
        _ => false,
    }
}

fn source_address(value: &str) -> ValidationResult<IpNet> {
    let net = parse_network(value)?;
    let IpNet::V4(v4) = net else {
        return Err(invalid("unauthorized_source", "allowed_ips"));
    };
    let pool: IpNet = CLIENT_POOL.parse().unwrap();
    if v4.prefix_len() != 32 || !value.ends_with("/32") || !pool.contains(&IpAddr::V4(v4.addr())) {
        return Err(invalid("unauthorized_source", "allowed_ips"));
    }
    if v4.addr() == Ipv4Addr::new(100, 96, 0, 0) || v4.addr() == Ipv4Addr::new(100, 96, 255, 255) {
        return Err(invalid("unauthorized_source", "allowed_ips"));
    }
    Ok(net)
}

fn server_address(value: &str) -> ValidationResult<IpNet> {
    let net = parse_network(value)?;
    let IpNet::V4(v4) = net else {
        return Err(invalid("invalid_server_address", "server_address"));
    };
    if v4.prefix_len() != 32
        || !value.ends_with("/32")
        || v4.addr().is_unspecified()
        || v4.addr().is_loopback()
        || v4.addr().is_link_local()
        || v4.addr().is_multicast()
        || v4.addr().is_broadcast()
        || CLIENT_POOL
            .parse::<IpNet>()
            .unwrap()
            .contains(&IpAddr::V4(v4.addr()))
    {
        return Err(invalid("invalid_server_address", "server_address"));
    }
    Ok(net)
}

pub fn validate_resource_rule(rule: &ResourceRule) -> ValidationResult {
    parse_network(&rule.destination)?;
    match (rule.protocol, rule.port_from, rule.port_to) {
        (Protocol::Icmp, None, None) => Ok(()),
        (Protocol::Tcp | Protocol::Udp, Some(first), Some(last)) if first > 0 && first <= last => {
            Ok(())
        }
        _ => Err(invalid("invalid_ports", "resources")),
    }
}

fn validate_resources(rules: &[ResourceRule]) -> ValidationResult {
    if rules.len() > 256 {
        return Err(invalid("limit_exceeded", "resources"));
    }
    let mut seen = HashSet::new();
    for rule in rules {
        validate_resource_rule(rule)?;
        if !seen.insert(canonical_json(rule)?) {
            return Err(invalid("duplicate_rule", "resources"));
        }
    }
    Ok(())
}

fn lease(expires_at: DateTime<Utc>, now: DateTime<Utc>, field: &'static str) -> ValidationResult {
    if expires_at <= now {
        return Err(invalid("authorization_expired", field));
    }
    if expires_at > now + Duration::seconds(MAX_LEASE_SECONDS) {
        return Err(invalid("lease_too_long", field));
    }
    Ok(())
}

/// Structural validation is also used for protected, possibly expired restart state.
pub fn validate_desired_state_structure(
    state: &DesiredState,
    scope: &WorkerScope,
) -> ValidationResult {
    validate_id(&state.organization_id)?;
    validate_id(&state.worker_id)?;
    if state.organization_id != scope.organization_id || state.worker_id != scope.worker_id {
        return Err(invalid("ownership_mismatch", "worker_id"));
    }
    if state.schema_version != SCHEMA_VERSION || state.revision == 0 {
        return Err(invalid("unsupported_schema_or_revision", "schema_version"));
    }
    if state.gateways.len() > 16 {
        return Err(invalid("limit_exceeded", "gateways"));
    }
    let mut vpns = HashSet::new();
    let mut interfaces = HashSet::new();
    let mut ports = HashSet::new();
    let mut servers = HashSet::new();
    let mut source_owners = HashMap::<String, String>::new();
    let mut key_owners = HashMap::<String, String>::new();
    let mut devices = HashMap::<String, (String, String)>::new();
    let mut total_peers = 0;
    for gateway in &state.gateways {
        validate_id(&gateway.vpn_id)?;
        validate_interface(&gateway.interface_name)?;
        let server = server_address(&gateway.server_address)?;
        if gateway.listen_port == 0 {
            return Err(invalid("invalid_port", "listen_port"));
        }
        if !vpns.insert(&gateway.vpn_id)
            || !interfaces.insert(&gateway.interface_name)
            || !ports.insert(gateway.listen_port)
            || !servers.insert(&gateway.server_address)
        {
            return Err(invalid("duplicate_gateway", "gateways"));
        }
        total_peers += gateway.peers.len();
        if gateway.peers.len() > 256 || total_peers > 1024 {
            return Err(invalid("limit_exceeded", "peers"));
        }
        let mut local_devices = HashSet::new();
        let mut local_sources = HashSet::new();
        let mut local_keys = HashSet::new();
        for peer in &gateway.peers {
            validate_id(&peer.device_id)?;
            decode_public_key(&peer.public_key)?;
            if peer.allowed_ips.len() != 1 {
                return Err(invalid("unauthorized_source", "allowed_ips"));
            }
            let source = &peer.allowed_ips[0];
            source_address(source)?;
            if !local_devices.insert(&peer.device_id)
                || !local_sources.insert(source)
                || !local_keys.insert(&peer.public_key)
            {
                return Err(invalid("duplicate_peer", "peers"));
            }
            if let Some(owner) = source_owners.insert(source.clone(), peer.device_id.clone())
                && owner != peer.device_id
            {
                return Err(invalid("cross_peer_source_overlap", "allowed_ips"));
            }
            if let Some(owner) = key_owners.insert(peer.public_key.clone(), peer.device_id.clone())
                && owner != peer.device_id
            {
                return Err(invalid("duplicate_peer_key", "public_key"));
            }
            if let Some(identity) = devices.insert(
                peer.device_id.clone(),
                (source.clone(), peer.public_key.clone()),
            ) && identity != (source.clone(), peer.public_key.clone())
            {
                return Err(invalid("inconsistent_device_identity", "peers"));
            }
            validate_resources(&peer.resources)?;
            for rule in &peer.resources {
                let destination = parse_network(&rule.destination)?;
                if networks_overlap(&destination, &CLIENT_POOL.parse().unwrap())
                    || networks_overlap(&destination, &server)
                {
                    return Err(invalid("protected_network_overlap", "resources"));
                }
            }
        }
    }
    // Every gateway address is protected, not just the address of the current VPN.
    for gateway in &state.gateways {
        for peer in &gateway.peers {
            for rule in &peer.resources {
                let destination = parse_network(&rule.destination)?;
                if servers
                    .iter()
                    .any(|s| networks_overlap(&destination, &parse_network(s).unwrap()))
                {
                    return Err(invalid("protected_network_overlap", "resources"));
                }
            }
        }
    }
    Ok(())
}

pub fn validate_desired_state(
    state: &DesiredState,
    scope: &WorkerScope,
    now: DateTime<Utc>,
) -> ValidationResult {
    validate_desired_state_structure(state, scope)?;
    lease(state.expires_at, now, "expires_at")?;
    if state.issued_at > now + Duration::seconds(5)
        || state.expires_at <= state.issued_at
        || state.expires_at > state.issued_at + Duration::seconds(MAX_LEASE_SECONDS)
    {
        return Err(invalid("invalid_snapshot_lease", "issued_at"));
    }
    for gateway in &state.gateways {
        for peer in &gateway.peers {
            lease(peer.expires_at, now, "peers.expires_at")?;
            if peer.expires_at > state.expires_at {
                return Err(invalid("invalid_peer_lease", "peers.expires_at"));
            }
        }
    }
    Ok(())
}

pub fn validate_connection_plan(plan: &ConnectionPlan, now: DateTime<Utc>) -> ValidationResult {
    if plan.schema_version != SCHEMA_VERSION || plan.revision == 0 || plan.policy_revision == 0 {
        return Err(invalid("unsupported_schema_or_revision", "schema_version"));
    }
    for id in [&plan.plan_id, &plan.organization_id, &plan.device_id] {
        validate_id(id)?;
    }
    decode_public_key(&plan.device_public_key)?;
    let source = source_address(&plan.client_tunnel_address)?;
    lease(plan.expires_at, now, "expires_at")?;
    if plan.selected_configurations.len() > 256 || plan.gateways.len() > 16 {
        return Err(invalid("limit_exceeded", "gateways"));
    }
    let mut selections = HashSet::new();
    for id in &plan.selected_configurations {
        validate_id(id)?;
        if !selections.insert(id) {
            return Err(invalid(
                "duplicate_configuration",
                "selected_configurations",
            ));
        }
    }
    if plan.selected_configurations.is_empty() != plan.gateways.is_empty() {
        return Err(invalid("inconsistent_selection", "selected_configurations"));
    }
    let mut vpns = HashSet::new();
    let mut keys = HashSet::new();
    let mut all_routes: Vec<(String, IpNet)> = Vec::new();
    for gateway in &plan.gateways {
        validate_id(&gateway.vpn_id)?;
        validate_id(&gateway.worker_id)?;
        validate_endpoint(&gateway.endpoint)?;
        decode_public_key(&gateway.server_public_key)?;
        if !vpns.insert(&gateway.vpn_id) || !keys.insert(&gateway.server_public_key) {
            return Err(invalid("duplicate_gateway", "gateways"));
        }
        validate_resources(&gateway.resources)?;
        if gateway.routes.len() > 256 || gateway.dns.len() > 64 {
            return Err(invalid("limit_exceeded", "routes"));
        }
        let mut routes = HashSet::new();
        for route in &gateway.routes {
            let net = parse_network(route)?;
            if !routes.insert(net) {
                return Err(invalid("duplicate_route", "routes"));
            }
            if networks_overlap(&net, &source)
                || networks_overlap(&net, &CLIENT_POOL.parse().unwrap())
            {
                return Err(invalid("protected_network_overlap", "routes"));
            }
            if all_routes
                .iter()
                .any(|(vpn, prior)| vpn != &gateway.vpn_id && networks_overlap(&net, prior))
            {
                return Err(invalid("cross_gateway_route_overlap", "routes"));
            }
            all_routes.push((gateway.vpn_id.clone(), net));
        }
        // Routes cannot silently widen the signed resource bundle, or omit resources.
        for route in &routes {
            if !gateway.resources.iter().any(|r| {
                r.action == RuleAction::Allow && parse_network(&r.destination).ok() == Some(*route)
            }) {
                return Err(invalid("unauthorized_route", "routes"));
            }
        }
        for resource in &gateway.resources {
            let destination = parse_network(&resource.destination)?;
            if resource.action == RuleAction::Allow && !routes.contains(&destination) {
                return Err(invalid("missing_resource_route", "routes"));
            }
        }
        for dns in &gateway.dns {
            if !valid_hostname(&dns.suffix) || dns.servers.is_empty() || dns.servers.len() > 8 {
                return Err(invalid("invalid_dns", "dns"));
            }
            let mut seen = HashSet::new();
            for server in &dns.servers {
                let ip: IpAddr = server.parse().map_err(|_| invalid("invalid_dns", "dns"))?;
                if ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.to_string() != *server
                    || !seen.insert(ip)
                {
                    return Err(invalid("invalid_dns", "dns"));
                }
            }
        }
    }
    Ok(())
}

fn initial_destination(value: &str) -> ValidationResult {
    let network = parse_network(value)?;
    match network {
        IpNet::V6(_) => Err(invalid("unsupported_ipv6", "routes")),
        IpNet::V4(net) if net.prefix_len() == 0 => {
            Err(invalid("unsupported_full_tunnel", "routes"))
        }
        IpNet::V4(net) if !net.network().is_private() || !net.broadcast().is_private() => {
            Err(invalid("unsupported_nonprivate_destination", "routes"))
        }
        _ => Ok(()),
    }
}

pub fn validate_initial_adapter(plan: &ConnectionPlan) -> ValidationResult {
    for gateway in &plan.gateways {
        if !gateway.dns.is_empty() {
            return Err(invalid("unsupported_dns", "dns"));
        }
        for route in &gateway.routes {
            initial_destination(route)?;
        }
        for resource in &gateway.resources {
            initial_destination(&resource.destination)?;
        }
    }
    Ok(())
}

pub fn validate_initial_worker_adapter(state: &DesiredState) -> ValidationResult {
    for gateway in &state.gateways {
        for peer in &gateway.peers {
            for resource in &peer.resources {
                initial_destination(&resource.destination)?;
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalConflictKind {
    RouteOverlap,
    SourceOverlap,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConflict {
    pub kind: LocalConflictKind,
    pub vpn_id: Option<String>,
    pub destination: String,
    pub local_subnet: String,
}

pub fn detect_local_conflicts(
    plan: &ConnectionPlan,
    local_subnets: &[String],
) -> ValidationResult<Vec<LocalConflict>> {
    if local_subnets.len() > 1024 {
        return Err(invalid("limit_exceeded", "local_subnets"));
    }
    let source = parse_network(&plan.client_tunnel_address)?;
    let mut conflicts = Vec::new();
    for local in local_subnets {
        let subnet = parse_network(local)?;
        if networks_overlap(&source, &subnet) {
            conflicts.push(LocalConflict {
                kind: LocalConflictKind::SourceOverlap,
                vpn_id: None,
                destination: plan.client_tunnel_address.clone(),
                local_subnet: local.clone(),
            });
        }
        for gateway in &plan.gateways {
            for route in &gateway.routes {
                if networks_overlap(&parse_network(route)?, &subnet) {
                    conflicts.push(LocalConflict {
                        kind: LocalConflictKind::RouteOverlap,
                        vpn_id: Some(gateway.vpn_id.clone()),
                        destination: route.clone(),
                        local_subnet: local.clone(),
                    });
                }
            }
        }
    }
    Ok(conflicts)
}

fn sorted_json(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<_, _> = map
                .into_iter()
                .map(|(key, value)| (key, sorted_json(value)))
                .collect();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(values) => Value::Array(values.into_iter().map(sorted_json).collect()),
        value => value,
    }
}

pub fn canonical_json<T: Serialize>(value: &T) -> ValidationResult<Vec<u8>> {
    let value = serde_json::to_value(value).map_err(|_| invalid("invalid_json", "json"))?;
    serde_json::to_vec(&sorted_json(value)).map_err(|_| invalid("invalid_json", "json"))
}

fn hash_value(value: Value) -> ValidationResult<[u8; 32]> {
    Ok(Sha256::digest(canonical_json(&value)?).into())
}

pub fn semantic_desired_hash(state: &DesiredState) -> ValidationResult<[u8; 32]> {
    let mut value = serde_json::to_value(state).map_err(|_| invalid("invalid_json", "json"))?;
    let map = value.as_object_mut().unwrap();
    map.remove("issued_at");
    map.remove("expires_at");
    for gateway in map.get_mut("gateways").unwrap().as_array_mut().unwrap() {
        for peer in gateway.get_mut("peers").unwrap().as_array_mut().unwrap() {
            peer.as_object_mut().unwrap().remove("expires_at");
        }
    }
    hash_value(value)
}

pub fn semantic_plan_hash(plan: &ConnectionPlan) -> ValidationResult<[u8; 32]> {
    let mut value = serde_json::to_value(plan).map_err(|_| invalid("invalid_json", "json"))?;
    value.as_object_mut().unwrap().remove("expires_at");
    hash_value(value)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionRecord {
    pub revision: u64,
    pub semantic_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevisionDisposition {
    New,
    LeaseRenewal,
}

/// Checking does not acknowledge application. Persist the record before mutations.
pub fn check_revision(
    previous: Option<&RevisionRecord>,
    revision: u64,
    hash: [u8; 32],
) -> ValidationResult<RevisionDisposition> {
    if revision == 0 {
        return Err(invalid("invalid_revision", "revision"));
    }
    match previous {
        Some(prior) if revision < prior.revision => Err(invalid("stale_revision", "revision")),
        Some(prior) if revision == prior.revision && hash != prior.semantic_hash => {
            Err(invalid("revision_payload_changed", "revision"))
        }
        Some(prior) if revision == prior.revision => Ok(RevisionDisposition::LeaseRenewal),
        _ => Ok(RevisionDisposition::New),
    }
}

fn verify_signature(
    signed: &SignedPlan,
    trust: &PlanTrust,
    bytes: &[u8],
    now: DateTime<Utc>,
) -> ValidationResult {
    if signed.key_id != trust.key_id || trust.key_id.is_empty() || trust.key_id.len() > 128 {
        return Err(invalid("untrusted_signing_key", "key_id"));
    }
    if signed.plan.device_id != trust.device_id
        || signed.plan.device_public_key != trust.device_public_key
    {
        return Err(invalid("device_binding_mismatch", "device_id"));
    }
    let public_key = VerifyingKey::from_bytes(&decode_public_key(&trust.public_key)?)
        .map_err(|_| invalid("invalid_signing_key", "public_key"))?;
    let signature = STANDARD
        .decode(&signed.signature)
        .map_err(|_| invalid("invalid_signature", "signature"))?;
    if STANDARD.encode(&signature) != signed.signature {
        return Err(invalid("invalid_signature", "signature"));
    }
    let signature =
        Signature::from_slice(&signature).map_err(|_| invalid("invalid_signature", "signature"))?;
    public_key
        .verify_strict(bytes, &signature)
        .map_err(|_| invalid("invalid_signature", "signature"))?;
    validate_connection_plan(&signed.plan, now)
}

pub fn verify_signed_plan<'a>(
    signed: &'a SignedPlan,
    trust: &PlanTrust,
    now: DateTime<Utc>,
) -> ValidationResult<&'a ConnectionPlan> {
    verify_signature(signed, trust, &canonical_json(&signed.plan)?, now)?;
    Ok(&signed.plan)
}

/// Preserve the literal RFC3339 representation when verifying non-Rust producers.
pub fn verify_signed_plan_json(
    bytes: &[u8],
    trust: &PlanTrust,
    now: DateTime<Utc>,
) -> ValidationResult<SignedPlan> {
    if bytes.len() > 4 * 1024 * 1024 {
        return Err(invalid("limit_exceeded", "json"));
    }
    // Typed deserialization rejects duplicate and unknown fields before Value can erase duplicates.
    let signed: SignedPlan =
        serde_json::from_slice(bytes).map_err(|_| invalid("invalid_plan_json", "json"))?;
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| invalid("invalid_plan_json", "json"))?;
    let raw_plan = value
        .get("plan")
        .ok_or_else(|| invalid("invalid_plan_json", "plan"))?;
    verify_signature(&signed, trust, &canonical_json(raw_plan)?, now)?;
    Ok(signed)
}
