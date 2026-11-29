use std::collections::BTreeSet;
use std::fmt::Write;

use chrono::{DateTime, Utc};
use linklet_core::{
    DesiredState, Protocol, ResourceRule, RuleAction, WorkerScope, validate_id, validate_interface,
};
use serde::{Deserialize, Serialize};

use crate::{NodeError, Result};

pub const TABLE_NAME: &str = "linklet";
pub const TABLE_COMMENT: &str = "Linklet Node v1";
pub const ROUTE_PROTOCOL: u32 = 186;

pub fn table_owner_comment(scope: &WorkerScope) -> Result<String> {
    validate_id(&scope.organization_id)?;
    validate_id(&scope.worker_id)?;
    Ok(format!(
        "{TABLE_COMMENT} organization={} worker={}",
        scope.organization_id, scope.worker_id
    ))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingSlot {
    pub vpn_id: String,
    pub interface_name: String,
    pub slot: u32,
}

impl RoutingSlot {
    pub fn table(&self) -> u32 {
        518_200 + self.slot
    }
    pub fn priority(&self) -> u32 {
        30_000 + self.slot
    }
    pub fn mark(&self) -> u32 {
        0x4c4c_0000 + self.slot
    }
    pub fn mark_text(&self) -> String {
        format!("0x{:08x}", self.mark())
    }

    pub fn validate(&self) -> Result {
        linklet_core::validate_id(&self.vpn_id)?;
        validate_interface(&self.interface_name)?;
        if !(1..=64).contains(&self.slot) {
            return Err(NodeError::InvalidRestartState);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum ForwardingMode {
    #[default]
    Routed,
    Snat,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicy {
    pub forwarding_mode: ForwardingMode,
    pub egress_interface: Option<String>,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            forwarding_mode: ForwardingMode::Routed,
            egress_interface: None,
        }
    }
}

impl NetworkPolicy {
    pub fn validate(&self) -> Result {
        if self.forwarding_mode == ForwardingMode::Snat && self.egress_interface.is_none() {
            return Err(NodeError::InvalidConfiguration);
        }
        if let Some(egress) = &self.egress_interface
            && (egress.starts_with("llwg")
                || egress.is_empty()
                || egress.len() > 15
                || !egress
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                || egress.starts_with('-'))
        {
            return Err(NodeError::InvalidConfiguration);
        }
        Ok(())
    }
}

fn protocol_scope(rule: &ResourceRule, returning: bool) -> String {
    let protocol = match rule.protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Icmp => "icmp",
    };
    let mut scope = format!("meta l4proto {protocol}");
    if let (Some(first), Some(last)) = (rule.port_from, rule.port_to) {
        let side = if returning { "sport" } else { "dport" };
        let port = if first == last {
            first.to_string()
        } else {
            format!("{first}-{last}")
        };
        write!(scope, " {protocol} {side} {port}").unwrap();
    }
    scope
}

/// One atomic nft transaction replaces only the owned table; no global flushes.
/// A previous-state barrier can include staged interfaces without leasing them.
pub fn render_nft(
    state: Option<&DesiredState>,
    inventory: &[RoutingSlot],
    policy: &NetworkPolicy,
    scope: &WorkerScope,
    now: DateTime<Utc>,
    table_exists: bool,
) -> Result<String> {
    policy.validate()?;
    let owner = table_owner_comment(scope)?;
    if state.is_some_and(|state| {
        state.organization_id != scope.organization_id || state.worker_id != scope.worker_id
    }) {
        return Err(NodeError::InvalidConfiguration);
    }
    let mut interfaces = BTreeSet::new();
    for slot in inventory {
        slot.validate()?;
        interfaces.insert(slot.interface_name.as_str());
    }
    if let Some(state) = state {
        for gateway in &state.gateways {
            validate_interface(&gateway.interface_name)?;
            interfaces.insert(&gateway.interface_name);
        }
    }
    let mut output = String::new();
    if table_exists {
        writeln!(output, "delete table inet {TABLE_NAME}").unwrap();
    }
    // Create exclusively with the comment in the same declaration. A later
    // declaration of an existing table does not update its ownership metadata.
    let declaration = if table_exists {
        "table"
    } else {
        "create table"
    };
    writeln!(output, "{declaration} inet {TABLE_NAME} {{\n  comment \"{owner}\"\n  set managed_ifaces {{\n    type ifname").unwrap();
    if !interfaces.is_empty() {
        let names: Vec<_> = interfaces
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect();
        writeln!(output, "    elements = {{ {} }}", names.join(", ")).unwrap();
    }
    output.push_str(
        "  }\n  set leases {\n    type ifname . ipv4_addr\n    flags timeout\n    timeout 60s\n",
    );
    let mut lease_elements = Vec::new();
    let mut return_elements = Vec::new();
    if let Some(state) = state {
        for gateway in &state.gateways {
            for peer in &gateway.peers {
                let seconds = (peer.expires_at.min(state.expires_at) - now)
                    .num_seconds()
                    .clamp(0, 60);
                if seconds == 0 {
                    continue;
                }
                let source = peer
                    .allowed_ips
                    .first()
                    .ok_or(NodeError::InvalidRestartState)?;
                let source = linklet_core::parse_network(source)?;
                if !source.addr().is_ipv4() || source.prefix_len() != 32 {
                    return Err(NodeError::InvalidRestartState);
                }
                let slot = inventory
                    .iter()
                    .find(|slot| {
                        slot.vpn_id == gateway.vpn_id
                            && slot.interface_name == gateway.interface_name
                    })
                    .ok_or(NodeError::InvalidRestartState)?;
                lease_elements.push(format!(
                    "\"{}\" . {} timeout {seconds}s",
                    gateway.interface_name,
                    source.addr()
                ));
                return_elements.push(format!(
                    "{} . {} timeout {seconds}s",
                    slot.mark_text(),
                    source.addr()
                ));
            }
        }
    }
    if !lease_elements.is_empty() {
        writeln!(output, "    elements = {{ {} }}", lease_elements.join(", ")).unwrap();
    }
    output.push_str("  }\n  set return_leases {\n    type mark . ipv4_addr\n    flags timeout\n    timeout 60s\n");
    if !return_elements.is_empty() {
        writeln!(
            output,
            "    elements = {{ {} }}",
            return_elements.join(", ")
        )
        .unwrap();
    }
    // Conntrack reverse-SNAT rewrites reply destinations at priority -100.
    // Gate the restored client /32 after DNAT, but before the route lookup.
    output.push_str("  }\n  chain input {\n    type filter hook input priority -10; policy accept;\n    iifname \"llwg*\" drop\n  }\n  chain output {\n    type filter hook output priority -10; policy accept;\n    oifname \"llwg*\" drop\n  }\n  chain forward {\n    type filter hook forward priority -10; policy accept;\n    iifname @managed_ifaces jump wg_from\n    oifname @managed_ifaces jump wg_to\n    iifname \"llwg*\" drop\n    oifname \"llwg*\" drop\n  }\n  chain wg_from {\n    ct state invalid drop\n    oifname @managed_ifaces drop\n    meta nfproto ipv4 iifname . ip saddr @leases jump from_active\n    drop\n  }\n  chain wg_to {\n    ct state invalid drop\n    meta nfproto ipv4 oifname . ip daddr @leases jump to_active\n    drop\n  }\n  chain restore_return_mark {\n    type filter hook prerouting priority -90; policy accept;\n");
    for slot in inventory {
        // src_valid_mark on the owned interface makes source validation use its
        // per-gateway source route, even under strict host reverse-path filtering.
        writeln!(
            output,
            "    iifname \"{}\" meta mark set {} return",
            slot.interface_name,
            slot.mark_text()
        )
        .unwrap();
    }
    output.push_str("    iifname \"llwg*\" return\n    meta nfproto ipv4 ct mark . ip daddr @return_leases meta mark set ct mark return\n    ct mark & 0xffff0000 == 0x4c4c0000 drop\n");
    output.push_str("  }\n  chain from_active {\n");
    render_rules(&mut output, state, inventory, policy, now, false)?;
    output.push_str("    drop\n  }\n  chain to_active {\n");
    render_rules(&mut output, state, inventory, policy, now, true)?;
    output.push_str("    drop\n  }\n");
    if policy.forwarding_mode == ForwardingMode::Snat {
        writeln!(output, "  chain snat {{\n    type nat hook postrouting priority 100; policy accept;\n    meta nfproto ipv4 iifname . ip saddr @leases oifname \"{}\" masquerade\n  }}", policy.egress_interface.as_ref().unwrap()).unwrap();
    }
    output.push_str("}\n");
    Ok(output)
}

fn render_rules(
    output: &mut String,
    state: Option<&DesiredState>,
    inventory: &[RoutingSlot],
    policy: &NetworkPolicy,
    now: DateTime<Utc>,
    returning: bool,
) -> Result {
    let Some(state) = state else {
        return Ok(());
    };
    // Put every explicit deny before every allow, including established returns.
    for action in [RuleAction::Deny, RuleAction::Allow] {
        for gateway in &state.gateways {
            let slot = inventory
                .iter()
                .find(|slot| {
                    slot.vpn_id == gateway.vpn_id && slot.interface_name == gateway.interface_name
                })
                .ok_or(NodeError::InvalidRestartState)?;
            for peer in &gateway.peers {
                if (peer.expires_at.min(state.expires_at) - now).num_seconds() < 1 {
                    continue;
                }
                let source = linklet_core::parse_network(&peer.allowed_ips[0])?.addr();
                for rule in peer.resources.iter().filter(|rule| rule.action == action) {
                    linklet_core::validate_resource_rule(rule)?;
                    let destination = linklet_core::parse_network(&rule.destination)?;
                    if !destination.addr().is_ipv4() {
                        return Err(NodeError::InvalidConfiguration);
                    }
                    let scope = protocol_scope(rule, returning);
                    if returning {
                        write!(
                            output,
                            "    oifname \"{}\" ip daddr {source} ip saddr {destination} {scope}",
                            gateway.interface_name
                        )
                        .unwrap();
                    } else {
                        write!(
                            output,
                            "    iifname \"{}\" ip saddr {source} ip daddr {destination} {scope}",
                            gateway.interface_name
                        )
                        .unwrap();
                        if let Some(egress) = &policy.egress_interface {
                            write!(output, " oifname \"{egress}\"").unwrap();
                        }
                    }
                    if action == RuleAction::Deny {
                        output.push_str(" drop\n");
                    } else if returning {
                        writeln!(
                            output,
                            " ct state established ct mark {} accept",
                            slot.mark_text()
                        )
                        .unwrap();
                    } else {
                        writeln!(output, " ct mark set {} accept", slot.mark_text()).unwrap();
                    }
                }
            }
        }
    }
    Ok(())
}

/// Used only after positively identifying the existing table's ownership comment.
pub fn emergency_deny(scope: &WorkerScope, table_exists: bool) -> Result<String> {
    let owner = table_owner_comment(scope)?;
    let prefix = if table_exists {
        "delete table inet linklet\n"
    } else {
        ""
    };
    let declaration = if table_exists {
        "table"
    } else {
        "create table"
    };
    Ok(format!(
        "{prefix}{declaration} inet linklet {{\n  comment \"{owner}\"\n  chain input {{ type filter hook input priority -10; policy accept; iifname \"llwg*\" drop; }}\n  chain output {{ type filter hook output priority -10; policy accept; oifname \"llwg*\" drop; }}\n  chain forward {{ type filter hook forward priority -10; policy accept; iifname \"llwg*\" drop; oifname \"llwg*\" drop; }}\n}}\n"
    ))
}
