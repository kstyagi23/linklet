use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::rc::Rc;

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{Duration, TimeZone, Utc};
use linklet_core::{
    DesiredState, GatewayDesired, PeerDesired, Protocol, ResourceRule, RevisionRecord, RuleAction,
    WorkerScope, semantic_desired_hash,
};
use linklet_node::command::{CommandOutput, CommandSpec, Executor, Tool, ToolFailure};
use linklet_node::firewall::{
    ForwardingMode, NetworkPolicy, RoutingSlot, emergency_deny, render_nft, table_owner_comment,
};
use linklet_node::reconcile::{
    DurableState, Reconciler, fail_closed_owned_firewall, recover_restart_state, slots_for,
};
use linklet_node::store::{ProtectedConfig, StateStore};
use linklet_node::{NodeError, Result};
use serde_json::{Value, json};
use zeroize::Zeroizing;

fn id(n: u128) -> String {
    uuid::Uuid::from_u128(n).to_string()
}
fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 11, 27, 15, 0, 0).unwrap()
}
fn scope() -> WorkerScope {
    WorkerScope {
        organization_id: id(1),
        worker_id: id(2),
    }
}
fn state(revision: u64) -> DesiredState {
    DesiredState {
        schema_version: 1,
        organization_id: id(1),
        worker_id: id(2),
        revision,
        issued_at: now(),
        expires_at: now() + Duration::seconds(60),
        gateways: vec![GatewayDesired {
            vpn_id: id(3),
            interface_name: "llwg0".into(),
            listen_port: 51820,
            server_address: "10.254.0.1/32".into(),
            peers: vec![PeerDesired {
                device_id: id(4),
                public_key: STANDARD.encode([7; 32]),
                allowed_ips: vec!["100.96.0.2/32".into()],
                expires_at: now() + Duration::seconds(60),
                resources: vec![ResourceRule {
                    destination: "10.50.0.0/16".into(),
                    protocol: Protocol::Tcp,
                    port_from: Some(443),
                    port_to: Some(443),
                    action: RuleAction::Allow,
                }],
            }],
        }],
    }
}

#[derive(Default)]
struct Memory {
    durable: Option<DurableState>,
    journal: Option<DurableState>,
    keys: BTreeMap<String, Zeroizing<String>>,
    configs: BTreeMap<PathBuf, Zeroizing<String>>,
    saves: usize,
    fail_save: Option<usize>,
    ambiguous_write_failure: bool,
    fail_finish: bool,
    fail_finish_after_unlink: bool,
    unlinked_journal: Option<DurableState>,
    invalid: bool,
}
#[derive(Clone, Default)]
struct MemoryStore(Rc<RefCell<Memory>>);
impl StateStore for MemoryStore {
    fn load(&self) -> Result<Option<DurableState>> {
        if self.0.borrow().invalid {
            return Err(NodeError::InvalidRestartState);
        }
        let memory = self.0.borrow();
        recover_restart_state(memory.durable.clone(), memory.journal.clone())
    }
    fn save(&self, state: &DurableState) -> Result {
        let mut memory = self.0.borrow_mut();
        memory.saves += 1;
        if memory.fail_save == Some(memory.saves) {
            if memory.ambiguous_write_failure {
                memory.durable = Some(state.clone());
            }
            return Err(NodeError::Storage);
        }
        memory.durable = Some(state.clone());
        Ok(())
    }
    fn begin_apply(&self, previous_safe: &DurableState) -> Result {
        self.0.borrow_mut().journal = Some(previous_safe.clone());
        Ok(())
    }
    fn finish_apply(&self) -> Result {
        let mut memory = self.0.borrow_mut();
        if memory.fail_finish {
            return Err(NodeError::Storage);
        }
        let removed = memory.journal.take();
        if memory.fail_finish_after_unlink {
            memory.unlinked_journal = removed;
            return Err(NodeError::Storage);
        }
        Ok(())
    }
    fn key(&self, vpn_id: &str) -> Result<Option<Zeroizing<String>>> {
        Ok(self.0.borrow().keys.get(vpn_id).cloned())
    }
    fn save_key(&self, vpn_id: &str, key: &str) -> Result {
        self.0
            .borrow_mut()
            .keys
            .insert(vpn_id.into(), Zeroizing::new(key.into()));
        Ok(())
    }
    fn stage_config(&self, configuration: &str) -> Result<ProtectedConfig> {
        let path = PathBuf::from(format!(
            "mock-protected-state/sync-{}.conf",
            self.0.borrow().configs.len()
        ));
        self.0
            .borrow_mut()
            .configs
            .insert(path.clone(), Zeroizing::new(configuration.into()));
        Ok(ProtectedConfig {
            path,
            remove_on_drop: false,
        })
    }
}

#[derive(Default)]
struct Gateway {
    public_key: String,
    listen_port: String,
    peers: BTreeMap<String, String>,
    addresses: Vec<String>,
    src_valid_mark: bool,
}
struct Record {
    tool: Tool,
    args: Vec<String>,
    nft: Option<String>,
}
struct ModelExecutor {
    store: MemoryStore,
    links: BTreeMap<String, Gateway>,
    routes: BTreeSet<(u32, String, String)>,
    rules: Vec<Value>,
    records: Vec<Record>,
    nft_exists: bool,
    owned_table: bool,
    table_scope: WorkerScope,
    deny_claim: bool,
    fail: Option<(Tool, String)>,
    fail_mutations: bool,
    forwarding: bool,
    default_src_valid_mark: bool,
    sysctls_read_only: bool,
    generated: u8,
}
impl ModelExecutor {
    fn new(store: MemoryStore) -> Self {
        Self {
            store,
            links: BTreeMap::new(),
            routes: BTreeSet::new(),
            rules: vec![],
            records: vec![],
            nft_exists: false,
            owned_table: true,
            table_scope: scope(),
            deny_claim: false,
            fail: None,
            fail_mutations: false,
            forwarding: true,
            default_src_valid_mark: false,
            sysctls_read_only: false,
            generated: 40,
        }
    }
    fn json(value: Value) -> Result<CommandOutput> {
        Ok(CommandOutput {
            stdout: Zeroizing::new(serde_json::to_vec(&value).unwrap()),
        })
    }
    fn text(text: &str) -> Result<CommandOutput> {
        Ok(CommandOutput {
            stdout: Zeroizing::new(text.as_bytes().to_vec()),
        })
    }
    fn value(args: &[String], key: &str) -> String {
        args[args.iter().position(|arg| arg == key).unwrap() + 1].clone()
    }
}
impl Executor for ModelExecutor {
    fn claim_namespace(&mut self, _scope: &WorkerScope) -> Result {
        if self.deny_claim {
            Err(NodeError::Storage)
        } else {
            Ok(())
        }
    }
    fn execute(&mut self, command: CommandSpec) -> Result<CommandOutput> {
        let args = &command.args;
        let mutation = match command.tool {
            Tool::Nft => args.first().is_some_and(|arg| arg == "--file"),
            Tool::Wg => args.first().is_some_and(|arg| arg == "syncconf"),
            Tool::Ip => args
                .iter()
                .any(|arg| matches!(arg.as_str(), "add" | "replace" | "del" | "delete" | "set")),
            _ => false,
        };
        let nft = if command.tool == Tool::Nft {
            command
                .input
                .as_ref()
                .map(|input| String::from_utf8(input.to_vec()).unwrap())
        } else {
            None
        };
        self.records.push(Record {
            tool: command.tool,
            args: args.clone(),
            nft,
        });
        if self
            .fail
            .as_ref()
            .is_some_and(|(tool, word)| *tool == command.tool && args.contains(word))
        {
            self.fail = None;
            return Err(NodeError::Tool {
                tool: command.tool,
                reason: ToolFailure::Exit,
            });
        }
        if self.fail_mutations && mutation {
            return Err(NodeError::Tool {
                tool: command.tool,
                reason: ToolFailure::Exit,
            });
        }
        match command.tool {
            Tool::Sysctl => {
                if args == &["-n", "net.ipv4.ip_forward"] {
                    return Self::text(if self.forwarding { "1\n" } else { "0\n" });
                }
                let (setting, write) = if args[0] == "-w" {
                    (args[1].strip_suffix("=1").unwrap(), true)
                } else {
                    assert_eq!(args[0], "-n");
                    (args[1].as_str(), false)
                };
                let interface = setting
                    .strip_prefix("net.ipv4.conf.")
                    .and_then(|setting| setting.strip_suffix(".src_valid_mark"))
                    .expect("only per-interface source mark sysctls may be changed");
                if write {
                    if self.sysctls_read_only {
                        return Err(NodeError::Tool {
                            tool: Tool::Sysctl,
                            reason: ToolFailure::Exit,
                        });
                    }
                    self.links.get_mut(interface).unwrap().src_valid_mark = true;
                }
                Self::text(if self.links[interface].src_valid_mark {
                    "1\n"
                } else {
                    "0\n"
                })
            }
            Tool::Nft => {
                if args == &["-j", "list", "tables"] {
                    return Self::json(
                        json!({"nftables":if self.nft_exists { vec![json!({"table":{"family":"inet","name":"linklet"}})] } else { vec![] }}),
                    );
                }
                if args.first().is_some_and(|arg| arg == "-j") {
                    return Self::json(
                        json!({"nftables":[{"table":{"family":"inet","name":"linklet","comment":if self.owned_table { table_owner_comment(&self.table_scope).unwrap() } else { "foreign".into() }}}]}),
                    );
                }
                if args.first().is_some_and(|arg| arg == "--file") {
                    self.nft_exists = true;
                }
                Self::text("")
            }
            Tool::Wg => match args[0].as_str() {
                "genkey" => {
                    self.generated += 1;
                    Self::text(&STANDARD.encode([self.generated; 32]))
                }
                "pubkey" => {
                    let key = std::str::from_utf8(command.input.as_ref().unwrap())
                        .unwrap()
                        .trim();
                    let bytes = STANDARD.decode(key).unwrap();
                    Self::text(&STANDARD.encode([bytes[0] + 1; 32]))
                }
                "syncconf" => {
                    let memory = self.store.0.borrow();
                    let config = memory.configs.get(&PathBuf::from(&args[2])).unwrap();
                    let gateway = self.links.get_mut(&args[1]).unwrap();
                    gateway.peers.clear();
                    let mut peer_key = String::new();
                    for line in config.lines() {
                        if let Some(key) = line.strip_prefix("PrivateKey = ") {
                            let bytes = STANDARD.decode(key).unwrap();
                            gateway.public_key = STANDARD.encode([bytes[0] + 1; 32]);
                        } else if let Some(port) = line.strip_prefix("ListenPort = ") {
                            gateway.listen_port = port.into();
                        } else if let Some(key) = line.strip_prefix("PublicKey = ") {
                            peer_key = key.into();
                        } else if let Some(source) = line.strip_prefix("AllowedIPs = ") {
                            gateway.peers.insert(peer_key.clone(), source.into());
                        }
                    }
                    Self::text("")
                }
                "show" => {
                    let gateway = self.links.get(&args[1]).unwrap();
                    match args[2].as_str() {
                        "public-key" => Self::text(&gateway.public_key),
                        "listen-port" => Self::text(&gateway.listen_port),
                        "allowed-ips" => Self::text(
                            &gateway
                                .peers
                                .iter()
                                .map(|(key, source)| format!("{key}\t{source}\n"))
                                .collect::<String>(),
                        ),
                        _ => panic!("unexpected public diagnostic"),
                    }
                }
                _ => panic!("unexpected wg operation"),
            },
            Tool::Ip => {
                if args == &["-j", "link", "show"] || args == &["-j", "-d", "link", "show"] {
                    return Self::json(json!(
                        self.links
                            .keys()
                            .map(|name| {
                                if args.contains(&"-d".into()) {
                                    json!({"ifname":name,"linkinfo":{"info_kind":"wireguard"}})
                                } else {
                                    json!({"ifname":name})
                                }
                            })
                            .collect::<Vec<_>>()
                    ));
                }
                if args.contains(&"route".into()) && args.contains(&"show".into()) {
                    return Self::json(json!(self.routes.iter().map(|(table, destination, interface)| json!({"table":table,"dst":destination,"dev":interface,"protocol":186})).collect::<Vec<_>>()));
                }
                if args.contains(&"route".into()) && args.contains(&"get".into()) {
                    let mark = Self::value(args, "mark");
                    let slot = u32::from_str_radix(mark.trim_start_matches("0x"), 16).unwrap()
                        - 0x4c4c0000;
                    let destination = Self::value(args, "get");
                    let route = self
                        .routes
                        .iter()
                        .find(|(table, source, _)| {
                            *table == 518200 + slot && source == &destination
                        })
                        .unwrap();
                    return Self::json(json!([{"table":route.0,"dst":route.1,"dev":route.2}]));
                }
                if args.contains(&"rule".into()) && args.contains(&"show".into()) {
                    return Self::json(json!(self.rules));
                }
                if args.first().is_some_and(|arg| arg == "-j") && args.contains(&"address".into()) {
                    let interface = Self::value(args, "dev");
                    return Self::json(
                        json!([{"addr_info":self.links[&interface].addresses.iter().map(|address| {
                        let (local, prefix) = address.split_once('/').unwrap(); json!({"local":local,"prefixlen":prefix.parse::<u32>().unwrap()})
                    }).collect::<Vec<_>>()}]),
                    );
                }
                if args.contains(&"rule".into()) {
                    let priority = Self::value(args, "priority").parse::<u32>().unwrap();
                    if args.contains(&"add".into()) {
                        self.rules.push(json!({"priority":priority,"table":Self::value(args,"lookup").parse::<u32>().unwrap(),"fwmark":Self::value(args,"fwmark"),"src":"all"}));
                    } else {
                        self.rules
                            .retain(|rule| rule["priority"].as_u64() != Some(priority as u64));
                    }
                } else if args.first().is_some_and(|arg| arg == "route") {
                    let tuple = (
                        Self::value(args, "table").parse().unwrap(),
                        args[2].clone(),
                        Self::value(args, "dev"),
                    );
                    if args[1] == "replace" {
                        self.routes.insert(tuple);
                    } else {
                        self.routes.remove(&tuple);
                    }
                } else if args.first().is_some_and(|arg| arg == "link") {
                    let interface = Self::value(args, "dev");
                    if args[1] == "add" {
                        self.links.insert(
                            interface,
                            Gateway {
                                src_valid_mark: self.default_src_valid_mark,
                                ..Gateway::default()
                            },
                        );
                    } else if args[1] == "delete" {
                        self.links.remove(&interface);
                    }
                } else if args.first().is_some_and(|arg| arg == "address") {
                    let interface = Self::value(args, "dev");
                    let addresses = &mut self.links.get_mut(&interface).unwrap().addresses;
                    if args[1] == "replace" {
                        if !addresses.contains(&args[2]) {
                            addresses.push(args[2].clone());
                        }
                    } else {
                        addresses.retain(|address| address != &args[2]);
                    }
                } else {
                    panic!("unexpected ip operation");
                }
                Self::text("")
            }
        }
    }
}

fn engine() -> Reconciler<ModelExecutor, MemoryStore> {
    let store = MemoryStore::default();
    Reconciler::open(
        ModelExecutor::new(store.clone()),
        store,
        scope(),
        NetworkPolicy::default(),
    )
    .unwrap()
}

#[test]
fn nft_denies_before_both_outbound_and_established_return_allows() {
    let mut desired = state(1);
    let mut deny = desired.gateways[0].peers[0].resources[0].clone();
    deny.action = RuleAction::Deny;
    deny.destination = "10.50.1.0/24".into();
    desired.gateways[0].peers[0].resources.push(deny);
    let rendered = render_nft(
        Some(&desired),
        &slots_for(&desired, &[]).unwrap(),
        &NetworkPolicy::default(),
        &scope(),
        now(),
        false,
    )
    .unwrap();
    let from = rendered
        .split("chain from_active")
        .nth(1)
        .unwrap()
        .split("chain to_active")
        .next()
        .unwrap();
    let to = rendered.split("chain to_active").nth(1).unwrap();
    assert!(from.find("10.50.1.0/24").unwrap() < from.find("ct mark set").unwrap());
    assert!(to.find("10.50.1.0/24").unwrap() < to.find("ct state established").unwrap());
    assert!(to.contains("tcp sport 443"));
    assert!(from.contains("tcp dport 443"));
}

#[test]
fn nft_timeout_gates_every_direction_including_established_returns() {
    let desired = state(1);
    let rendered = render_nft(
        Some(&desired),
        &slots_for(&desired, &[]).unwrap(),
        &NetworkPolicy::default(),
        &scope(),
        now() + Duration::seconds(10),
        false,
    )
    .unwrap();
    assert!(rendered.contains("iifname . ip saddr @leases jump from_active"));
    assert!(rendered.contains("oifname . ip daddr @leases jump to_active"));
    assert!(rendered.contains("ct mark . ip daddr @return_leases meta mark set ct mark return"));
    assert!(rendered.contains("ct mark & 0xffff0000 == 0x4c4c0000 drop"));
    assert!(rendered.contains("timeout 50s"));
    assert!(!rendered.contains("ct state established accept"));
}

#[test]
fn nft_does_not_open_worker_management_ingress_or_flush_unrelated_tables() {
    let desired = state(1);
    let batch = render_nft(
        Some(&desired),
        &slots_for(&desired, &[]).unwrap(),
        &NetworkPolicy::default(),
        &scope(),
        now(),
        true,
    )
    .unwrap();
    assert!(batch.starts_with("delete table inet linklet\n"));
    assert!(!batch.contains("flush ruleset"));
    assert!(batch.contains("iifname \"llwg*\" drop"));
    assert!(batch.contains("oifname \"llwg*\" drop"));
    assert!(!batch.contains("udp dport 51820 accept"));
}

#[test]
fn exclusive_firewall_creation_includes_ownership_comment() {
    let owner = table_owner_comment(&scope()).unwrap();
    let expected = format!("create table inet linklet {{\n  comment \"{owner}\"\n");
    for batch in [
        render_nft(None, &[], &NetworkPolicy::default(), &scope(), now(), false).unwrap(),
        emergency_deny(&scope(), false).unwrap(),
    ] {
        assert!(batch.starts_with(&expected));
        assert_eq!(batch.matches("table inet linklet").count(), 1);
    }
}

#[test]
fn expired_lease_renders_no_accept_rules_or_lease_elements() {
    let desired = state(1);
    let rendered = render_nft(
        Some(&desired),
        &slots_for(&desired, &[]).unwrap(),
        &NetworkPolicy::default(),
        &scope(),
        now() + Duration::seconds(60),
        false,
    )
    .unwrap();
    assert!(!rendered.contains("ct mark set"));
    assert!(!rendered.contains("ct state established"));
    assert!(!rendered.contains("100.96.0.2 timeout"));
}

#[test]
fn snat_is_explicit_and_limited_to_egress_and_active_peers() {
    let invalid = NetworkPolicy {
        forwarding_mode: ForwardingMode::Snat,
        egress_interface: None,
    };
    assert!(invalid.validate().is_err());
    let desired = state(1);
    let policy = NetworkPolicy {
        forwarding_mode: ForwardingMode::Snat,
        egress_interface: Some("eth0".into()),
    };
    let batch = render_nft(
        Some(&desired),
        &slots_for(&desired, &[]).unwrap(),
        &policy,
        &scope(),
        now(),
        false,
    )
    .unwrap();
    assert!(batch.contains("iifname . ip saddr @leases oifname \"eth0\" masquerade"));
    assert!(
        !render_nft(
            Some(&desired),
            &slots_for(&desired, &[]).unwrap(),
            &NetworkPolicy::default(),
            &scope(),
            now(),
            false
        )
        .unwrap()
        .contains("masquerade")
    );
}

#[test]
fn injection_in_egress_or_snapshot_fails_before_commands() {
    for egress in ["eth0;id", "--help", "llwg0", "eth0\n"] {
        assert!(
            NetworkPolicy {
                forwarding_mode: ForwardingMode::Snat,
                egress_interface: Some(egress.into())
            }
            .validate()
            .is_err()
        );
    }
    let mut engine = engine();
    let mut desired = state(1);
    desired.gateways[0].interface_name = "llwg0;id".into();
    assert!(engine.reconcile(desired, now()).is_err());
    assert!(engine.executor().records.is_empty());
    assert_eq!(engine.applied_revision(), 0);
}

#[test]
fn default_deny_is_applied_before_first_wireguard_or_route_mutation() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let records = &engine.executor().records;
    let barrier = records
        .iter()
        .position(|r| r.tool == Tool::Nft && r.args.first().is_some_and(|arg| arg == "--file"))
        .unwrap();
    let creation = records
        .iter()
        .position(|r| r.tool == Tool::Ip && r.args.contains(&"add".into()))
        .unwrap();
    assert!(barrier < creation);
    assert!(
        !records[barrier]
            .nft
            .as_ref()
            .unwrap()
            .contains("ct mark set")
    );
}

#[test]
fn official_wg_generates_local_key_and_gateway_status_reports_public_only() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    assert!(
        engine
            .executor()
            .records
            .iter()
            .any(|r| r.tool == Tool::Wg && r.args == ["genkey"])
    );
    assert!(engine.store().0.borrow().keys.contains_key(&id(3)));
    assert_eq!(engine.gateway_status().len(), 1);
    let key = engine.store().0.borrow().keys[&id(3)].to_string();
    assert_ne!(engine.gateway_status()[0].public_key, key);
    for record in &engine.executor().records {
        assert!(!record.args.iter().any(|arg| arg.contains(&key)));
    }
}

#[test]
fn wg_allowed_ips_and_routes_are_source_host_masks_not_resource_destinations() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let memory = engine.store().0.borrow();
    let configuration = memory.configs.values().last().unwrap();
    assert!(configuration.contains("AllowedIPs = 100.96.0.2/32"));
    assert!(!configuration.contains("10.50.0.0/16"));
    assert_eq!(
        engine.executor().routes,
        BTreeSet::from([(518201, "100.96.0.2/32".into(), "llwg0".into())])
    );
}

#[test]
fn successful_revision_advances_only_after_actual_tool_verification_and_durable_commit() {
    let mut engine = engine();
    assert_eq!(engine.applied_revision(), 0);
    assert_eq!(engine.reconcile(state(3), now()).unwrap(), 3);
    assert_eq!(engine.applied_revision(), 3);
    assert_eq!(
        engine
            .store()
            .0
            .borrow()
            .durable
            .as_ref()
            .unwrap()
            .applied
            .as_ref()
            .unwrap()
            .revision,
        3
    );
    assert!(
        engine
            .executor()
            .records
            .iter()
            .any(|r| r.tool == Tool::Wg && r.args.contains(&"allowed-ips".into()))
    );
}

#[test]
fn stale_and_changed_same_revision_do_not_mutate_network() {
    let mut engine = engine();
    engine.reconcile(state(3), now()).unwrap();
    let count = engine.executor().records.len();
    assert_eq!(
        engine.reconcile(state(2), now()).unwrap_err().code(),
        "stale_revision"
    );
    let mut changed = state(3);
    changed.gateways[0].peers.clear();
    assert_eq!(
        engine.reconcile(changed, now()).unwrap_err().code(),
        "revision_payload_changed"
    );
    assert_eq!(engine.executor().records.len(), count);
    assert_eq!(engine.applied_revision(), 3);
}

#[test]
fn idempotent_same_revision_renews_bounded_leases_without_new_private_key() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let key = engine.store().0.borrow().keys[&id(3)].to_string();
    let mut renewal = state(1);
    renewal.issued_at += Duration::seconds(10);
    renewal.expires_at += Duration::seconds(10);
    renewal.gateways[0].peers[0].expires_at += Duration::seconds(10);
    engine
        .reconcile(renewal, now() + Duration::seconds(10))
        .unwrap();
    assert_eq!(engine.store().0.borrow().keys[&id(3)].as_str(), key);
    assert_eq!(engine.applied_revision(), 1);
}

#[test]
fn empty_full_snapshot_removes_all_managed_peers_interfaces_routes_and_rules() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let mut empty = state(2);
    empty.gateways.clear();
    engine.reconcile(empty, now()).unwrap();
    assert!(engine.executor().links.is_empty());
    assert!(engine.executor().routes.is_empty());
    assert!(engine.executor().rules.is_empty());
    assert_eq!(engine.applied_revision(), 2);
    assert!(
        !engine
            .executor()
            .records
            .last()
            .unwrap()
            .nft
            .as_ref()
            .unwrap()
            .contains("ct mark set")
    );
}

#[test]
fn removed_peer_is_deleted_by_syncconf_and_its_source_route_removed() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let mut empty = state(2);
    empty.gateways[0].peers.clear();
    engine.reconcile(empty, now()).unwrap();
    assert!(engine.executor().links["llwg0"].peers.is_empty());
    assert!(engine.executor().routes.is_empty());
}

#[test]
fn lease_timer_removes_expired_peers_and_then_interfaces_without_control_plane() {
    let mut engine = engine();
    let mut desired = state(1);
    desired.gateways[0].peers[0].expires_at = now() + Duration::seconds(20);
    engine.reconcile(desired, now()).unwrap();
    engine.expire(now() + Duration::seconds(21)).unwrap();
    assert!(engine.executor().links["llwg0"].peers.is_empty());
    assert!(engine.executor().routes.is_empty());
    engine.expire(now() + Duration::seconds(60)).unwrap();
    assert!(engine.executor().links.is_empty());
    assert_eq!(engine.error_code, Some("authorization_expired"));
}

#[test]
fn failed_apply_restores_previous_safe_state_and_never_acknowledges_candidate() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    engine.executor_mut().fail = Some((Tool::Wg, "syncconf".into()));
    let mut changed = state(2);
    let mut addition = changed.gateways[0].peers[0].resources[0].clone();
    addition.destination = "10.60.0.0/16".into();
    changed.gateways[0].peers[0].resources.push(addition);
    assert!(engine.reconcile(changed, now()).is_err());
    assert_eq!(engine.applied_revision(), 1);
    assert_eq!(
        engine.executor().links["llwg0"]
            .peers
            .values()
            .next()
            .unwrap(),
        "100.96.0.2/32"
    );
    let last_batch = engine
        .executor()
        .records
        .iter()
        .rev()
        .find_map(|record| record.nft.as_ref())
        .unwrap();
    assert!(!last_batch.contains("10.60.0.0/16"));
}

#[test]
fn failed_durable_commit_revokes_new_lease_and_restores_previous_state() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let next_save = engine.store().0.borrow().saves + 2;
    engine.store().0.borrow_mut().fail_save = Some(next_save);
    let mut changed = state(2);
    let mut addition = changed.gateways[0].peers[0].resources[0].clone();
    addition.destination = "10.60.0.0/16".into();
    changed.gateways[0].peers[0].resources.push(addition);
    assert!(engine.reconcile(changed, now()).is_err());
    assert_eq!(engine.applied_revision(), 1);
    assert_eq!(
        engine.executor().links["llwg0"]
            .peers
            .values()
            .next()
            .unwrap(),
        "100.96.0.2/32"
    );
}

#[test]
fn observed_revision_survives_failed_commit_and_restart_rejects_older_snapshot() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let next_save = engine.store().0.borrow().saves + 2;
    engine.store().0.borrow_mut().fail_save = Some(next_save);
    let mut changed = state(2);
    changed.gateways[0].peers.clear();
    assert!(engine.reconcile(changed, now()).is_err());
    let (executor, store) = engine.into_parts();
    let mut restarted =
        Reconciler::open(executor, store, scope(), NetworkPolicy::default()).unwrap();
    restarted.restore(now()).unwrap();
    assert_eq!(restarted.applied_revision(), 0);
    assert!(restarted.executor().links.is_empty());
    assert!(restarted.executor().routes.is_empty());
    assert_eq!(
        restarted.reconcile(state(1), now()).unwrap_err().code(),
        "stale_revision"
    );
}

#[test]
fn restart_restores_unexpired_state_but_never_expired_authorization() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let (executor, store) = engine.into_parts();
    let mut restarted =
        Reconciler::open(executor, store, scope(), NetworkPolicy::default()).unwrap();
    assert_eq!(restarted.applied_revision(), 0);
    restarted.restore(now() + Duration::seconds(61)).unwrap();
    assert!(restarted.executor().links.is_empty());
    assert!(restarted.executor().routes.is_empty());
    assert_eq!(restarted.error_code, Some("authorization_expired"));
}

#[test]
fn malformed_restart_state_emergency_denies_verified_owned_table() {
    let store = MemoryStore::default();
    store.0.borrow_mut().invalid = true;
    let mut executor = ModelExecutor::new(store.clone());
    executor.nft_exists = true;
    assert!(Reconciler::open(executor, store, scope(), NetworkPolicy::default()).is_err());
    assert!(
        emergency_deny(&scope(), true)
            .unwrap()
            .contains("iifname \"llwg*\" drop")
    );
}

#[test]
fn foreign_nft_table_and_policy_rules_are_never_overwritten() {
    let store = MemoryStore::default();
    let mut executor = ModelExecutor::new(store.clone());
    executor.nft_exists = true;
    executor.owned_table = false;
    let mut engine = Reconciler::open(executor, store, scope(), NetworkPolicy::default()).unwrap();
    assert_eq!(
        engine.reconcile(state(1), now()).unwrap_err().code(),
        "ownership_collision"
    );
    assert!(
        !engine
            .executor()
            .records
            .iter()
            .any(|r| r.tool == Tool::Nft && r.args == ["--file", "-"])
    );
}

#[test]
fn common_source_on_multiple_gateways_uses_distinct_stable_routing_tables_and_marks() {
    let mut engine = engine();
    let mut desired = state(1);
    let mut second = desired.gateways[0].clone();
    second.vpn_id = id(8);
    second.interface_name = "llwg1".into();
    second.listen_port += 1;
    second.server_address = "10.254.0.2/32".into();
    desired.gateways.push(second);
    engine.reconcile(desired, now()).unwrap();
    assert!(
        engine
            .executor()
            .routes
            .contains(&(518201, "100.96.0.2/32".into(), "llwg0".into()))
    );
    assert!(
        engine
            .executor()
            .routes
            .contains(&(518202, "100.96.0.2/32".into(), "llwg1".into()))
    );
    let mut next = state(2);
    next.gateways[0].vpn_id = id(8);
    next.gateways[0].interface_name = "llwg1".into();
    next.gateways[0].listen_port += 1;
    next.gateways[0].server_address = "10.254.0.2/32".into();
    engine.reconcile(next, now()).unwrap();
    assert!(
        engine
            .executor()
            .routes
            .contains(&(518202, "100.96.0.2/32".into(), "llwg1".into()))
    );
    assert!(
        !engine
            .executor()
            .routes
            .iter()
            .any(|route| route.0 == 518201)
    );
}

#[test]
fn forwarding_is_never_globally_enabled_by_worker() {
    let store = MemoryStore::default();
    let mut executor = ModelExecutor::new(store.clone());
    executor.forwarding = false;
    let mut engine = Reconciler::open(executor, store, scope(), NetworkPolicy::default()).unwrap();
    assert!(engine.reconcile(state(1), now()).is_err());
    assert!(
        !engine
            .executor()
            .records
            .iter()
            .any(|r| r.tool == Tool::Sysctl && r.args.iter().any(|arg| arg.contains('=')))
    );
    assert_eq!(engine.applied_revision(), 0);
}

#[test]
fn inherited_source_mark_supports_read_only_docker_sysctls() {
    let mut engine = engine();
    engine.executor_mut().default_src_valid_mark = true;
    engine.executor_mut().sysctls_read_only = true;
    engine.reconcile(state(1), now()).unwrap();
    engine.reconcile(state(1), now()).unwrap();
    assert_eq!(engine.applied_revision(), 1);
    assert!(engine.executor().records.iter().any(|record| {
        record.tool == Tool::Sysctl && record.args == ["-n", "net.ipv4.conf.llwg0.src_valid_mark"]
    }));
    assert!(!engine.executor().records.iter().any(|record| {
        record.tool == Tool::Sysctl && record.args.first().is_some_and(|arg| arg == "-w")
    }));
    engine.shutdown(now()).unwrap();
    assert!(engine.executor().links.is_empty());
}

#[test]
fn native_source_mark_is_enabled_and_verified_only_on_owned_interface() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let settings: Vec<_> = engine
        .executor()
        .records
        .iter()
        .filter(|record| {
            record.tool == Tool::Sysctl
                && record.args.iter().any(|arg| arg.contains("src_valid_mark"))
        })
        .map(|record| record.args.clone())
        .collect();
    assert_eq!(
        settings,
        [
            vec![
                "-n".to_owned(),
                "net.ipv4.conf.llwg0.src_valid_mark".to_owned()
            ],
            vec![
                "-w".to_owned(),
                "net.ipv4.conf.llwg0.src_valid_mark=1".to_owned(),
            ],
            vec![
                "-n".to_owned(),
                "net.ipv4.conf.llwg0.src_valid_mark".to_owned()
            ],
        ]
    );
}

#[test]
fn source_mark_write_failure_rolls_back_owned_wireguard_interface() {
    let mut engine = engine();
    engine.executor_mut().sysctls_read_only = true;
    assert_eq!(
        engine.reconcile(state(1), now()).unwrap_err().code(),
        "network_tool_failed"
    );
    assert_eq!(engine.applied_revision(), 0);
    assert!(engine.executor().links.is_empty());
    assert!(engine.executor().routes.is_empty());
    assert!(engine.executor().rules.is_empty());
}

#[test]
fn table_mark_and_interface_mapping_are_not_sorted_position_dependent() {
    let inventory = vec![RoutingSlot {
        vpn_id: id(8),
        interface_name: "llwg1".into(),
        slot: 9,
    }];
    let mut desired = state(1);
    desired.gateways[0].vpn_id = id(8);
    desired.gateways[0].interface_name = "llwg1".into();
    let slots = slots_for(&desired, &inventory).unwrap();
    assert_eq!(slots[0].table(), 518209);
    assert_eq!(slots[0].mark(), 0x4c4c0009);
}

#[test]
fn runtime_tool_errors_are_static_and_cannot_contain_private_output() {
    let error = NodeError::Tool {
        tool: Tool::Wg,
        reason: ToolFailure::Exit,
    };
    assert_eq!(error.to_string(), "network_tool_failed: wg");
    assert!(!error.to_string().contains("PrivateKey"));
}

#[test]
fn failed_rollback_keeps_default_deny_and_does_not_claim_applied_state() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    engine.executor_mut().fail_mutations = true;
    let mut changed = state(2);
    let mut addition = changed.gateways[0].peers[0].resources[0].clone();
    addition.destination = "10.60.0.0/16".into();
    changed.gateways[0].peers[0].resources.push(addition);
    assert_eq!(
        engine.reconcile(changed, now()).unwrap_err().code(),
        "rollback_failed"
    );
    assert_eq!(engine.applied_revision(), 0);
}

#[test]
fn foreign_masked_mark_and_rule_collisions_fail_under_default_deny() {
    let mut engine = engine();
    engine.executor_mut().rules.push(
        json!({"priority":123,"table":123,"fwmark":"0x4c000000","fwmask":"0xff000000","src":"all"}),
    );
    assert!(engine.reconcile(state(1), now()).is_err());
    assert_eq!(engine.applied_revision(), 0);
    assert_eq!(engine.executor().rules[0]["table"], 123);
}

#[test]
fn staged_replacement_key_cannot_inherit_previous_source_lease() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let recorded = engine.executor().records.len();
    let mut replacement = state(2);
    replacement.gateways[0].peers[0].public_key = STANDARD.encode([9; 32]);
    engine.reconcile(replacement, now()).unwrap();
    let barrier = engine.executor().records[recorded..]
        .iter()
        .find(|record| record.tool == Tool::Nft && record.args == ["--file", "-"])
        .unwrap()
        .nft
        .as_ref()
        .unwrap();
    assert!(!barrier.contains("100.96.0.2 timeout"));
    assert!(!barrier.contains("ct mark set"));
}

#[test]
fn expired_or_retired_return_marks_never_fall_through_to_main_default_route() {
    let desired = state(1);
    let batch = render_nft(
        Some(&desired),
        &slots_for(&desired, &[]).unwrap(),
        &NetworkPolicy::default(),
        &scope(),
        now() + Duration::seconds(61),
        false,
    )
    .unwrap();
    assert!(batch.contains("ct mark & 0xffff0000 == 0x4c4c0000 drop"));
    assert!(!batch.contains("0x4c4c0001 . 100.96.0.2 timeout"));
}

#[test]
fn ambiguous_state_write_failure_restarts_deny_only_not_old_or_candidate() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let fail_at = engine.store().0.borrow().saves + 2;
    {
        let mut memory = engine.store().0.borrow_mut();
        memory.fail_save = Some(fail_at);
        memory.ambiguous_write_failure = true;
    }
    let mut candidate = state(2);
    candidate.gateways[0].peers[0].allowed_ips = vec!["100.96.0.3/32".into()];
    assert!(engine.reconcile(candidate, now()).is_err());
    assert_eq!(
        engine
            .store()
            .0
            .borrow()
            .journal
            .as_ref()
            .unwrap()
            .applied
            .as_ref()
            .unwrap()
            .revision,
        1
    );
    let (executor, store) = engine.into_parts();
    let mut restarted =
        Reconciler::open(executor, store, scope(), NetworkPolicy::default()).unwrap();
    restarted.restore(now()).unwrap();
    assert_eq!(restarted.applied_revision(), 0);
    assert!(restarted.executor().links.is_empty());
    assert!(restarted.executor().routes.is_empty());
    let count = restarted.executor().records.len();
    restarted.expire(now() + Duration::seconds(1)).unwrap();
    assert_eq!(restarted.executor().records.len(), count);
}

#[test]
fn acknowledged_revocation_with_journal_removal_failure_cannot_resurrect() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    engine.store().0.borrow_mut().fail_finish = true;
    let mut revoked = state(2);
    revoked.gateways.clear();
    assert_eq!(engine.reconcile(revoked.clone(), now()).unwrap(), 2);
    assert_eq!(engine.applied_revision(), 2);
    let (executor, store) = engine.into_parts();
    let start = executor.records.len();
    let mut restarted =
        Reconciler::open(executor, store, scope(), NetworkPolicy::default()).unwrap();
    restarted.restore(now() + Duration::seconds(1)).unwrap();
    restarted.expire(now() + Duration::seconds(2)).unwrap();
    assert_eq!(restarted.applied_revision(), 0);
    assert!(restarted.executor().links.is_empty());
    assert!(restarted.executor().records[start..].iter().all(|record| {
        record
            .nft
            .as_ref()
            .is_none_or(|batch| !batch.contains("ct mark set"))
    }));
    assert_eq!(
        restarted
            .reconcile(state(1), now() + Duration::seconds(2))
            .unwrap_err()
            .code(),
        "stale_revision"
    );
    assert_eq!(
        restarted
            .reconcile(revoked, now() + Duration::seconds(2))
            .unwrap(),
        2
    );
}

#[test]
fn post_unlink_fsync_failure_resurrected_journal_denies_old_and_new_until_fresh_snapshot() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    engine.store().0.borrow_mut().fail_finish_after_unlink = true;
    let mut replacement = state(2);
    replacement.gateways[0].vpn_id = id(8);
    replacement.gateways[0].interface_name = "llwg1".into();
    replacement.gateways[0].listen_port += 1;
    replacement.gateways[0].server_address = "10.254.0.2/32".into();
    assert_eq!(engine.reconcile(replacement.clone(), now()).unwrap(), 2);
    assert!(engine.executor().links.contains_key("llwg1"));
    {
        let mut memory = engine.store().0.borrow_mut();
        memory.journal = memory.unlinked_journal.clone();
        memory.fail_finish_after_unlink = false;
    }
    let recovered = engine.store().load().unwrap().unwrap();
    assert!(recovered.applied.is_none());
    assert_eq!(recovered.observed.as_ref().unwrap().revision, 2);
    assert_eq!(recovered.inventory.len(), 2);
    let (executor, store) = engine.into_parts();
    let start = executor.records.len();
    let mut restarted =
        Reconciler::open(executor, store, scope(), NetworkPolicy::default()).unwrap();
    restarted.restore(now() + Duration::seconds(1)).unwrap();
    assert!(restarted.executor().links.is_empty());
    assert!(restarted.executor().routes.is_empty());
    assert!(restarted.executor().rules.is_empty());
    assert_eq!(restarted.applied_revision(), 0);
    assert!(restarted.executor().records[start..].iter().all(|record| {
        record
            .nft
            .as_ref()
            .is_none_or(|batch| !batch.contains("ct mark set"))
    }));
    assert_eq!(
        restarted
            .reconcile(replacement, now() + Duration::seconds(1))
            .unwrap(),
        2
    );
    assert!(restarted.executor().links.contains_key("llwg1"));
}

#[test]
fn recovery_keeps_higher_committed_highwater_and_union_inventory() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let old = engine.store().0.borrow().durable.clone().unwrap();
    let mut current = old.clone();
    current.observed = Some(RevisionRecord {
        revision: 3,
        semantic_hash: [3; 32],
    });
    current.inventory.push(RoutingSlot {
        vpn_id: id(8),
        interface_name: "llwg1".into(),
        slot: 2,
    });
    let loaded = recover_restart_state(Some(current), Some(old))
        .unwrap()
        .unwrap();
    assert_eq!(loaded.observed.as_ref().unwrap().revision, 3);
    assert_eq!(loaded.inventory.len(), 2);
    assert!(loaded.applied.is_none());
}

#[test]
fn crash_after_new_interface_creation_cleans_orphan_without_old_permissions() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let mut candidate = state(2);
    candidate.gateways[0].vpn_id = id(8);
    candidate.gateways[0].interface_name = "llwg1".into();
    let mut staged = engine.store().0.borrow().durable.clone().unwrap();
    staged.observed = Some(RevisionRecord {
        revision: 2,
        semantic_hash: semantic_desired_hash(&candidate).unwrap(),
    });
    staged
        .inventory
        .extend(slots_for(&candidate, &staged.inventory).unwrap());
    {
        let mut memory = engine.store().0.borrow_mut();
        memory.durable = Some(staged.clone());
        memory.journal = Some(staged);
    }
    engine
        .executor_mut()
        .links
        .insert("llwg1".into(), Gateway::default());
    engine
        .executor_mut()
        .routes
        .insert((518202, "100.96.0.2/32".into(), "llwg1".into()));
    let (executor, store) = engine.into_parts();
    let start = executor.records.len();
    let mut restarted =
        Reconciler::open(executor, store, scope(), NetworkPolicy::default()).unwrap();
    restarted.restore(now()).unwrap();
    assert!(restarted.executor().links.is_empty());
    assert!(restarted.executor().routes.is_empty());
    assert!(restarted.executor().records[start..].iter().all(|record| {
        record
            .nft
            .as_ref()
            .is_none_or(|batch| !batch.contains("ct mark set"))
    }));
}

#[test]
fn clock_rewind_after_peer_expiry_never_readds_from_durable_state() {
    let mut engine = engine();
    let mut initial = state(1);
    initial.gateways[0].peers[0].expires_at = now() + Duration::seconds(30);
    engine.reconcile(initial, now()).unwrap();
    engine.expire(now() + Duration::seconds(40)).unwrap();
    assert!(engine.executor().links["llwg0"].peers.is_empty());
    let start = engine.executor().records.len();
    assert_eq!(
        engine.expire(now()).unwrap_err().code(),
        "clock_changed_reauthorization_required"
    );
    engine.expire(now() + Duration::seconds(1)).unwrap();
    assert!(engine.executor().links.is_empty());
    assert_eq!(engine.applied_revision(), 0);
    assert!(engine.executor().records[start..].iter().all(|record| {
        record
            .nft
            .as_ref()
            .is_none_or(|batch| !batch.contains("ct mark set"))
    }));
}

#[test]
fn clean_restart_with_backward_wall_clock_still_requires_fresh_authorization() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let (executor, store) = engine.into_parts();
    let start = executor.records.len();
    let mut restarted =
        Reconciler::open(executor, store, scope(), NetworkPolicy::default()).unwrap();
    restarted.restore(now() - Duration::seconds(10)).unwrap();
    assert!(restarted.executor().links.is_empty());
    assert_eq!(restarted.applied_revision(), 0);
    assert!(restarted.executor().records[start..].iter().all(|record| {
        record
            .nft
            .as_ref()
            .is_none_or(|batch| !batch.contains("ct mark set"))
    }));
}

#[test]
fn other_worker_cannot_emergency_deny_or_replace_scoped_table() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let (executor, _old_store) = engine.into_parts();
    let start = executor.records.len();
    let other = WorkerScope {
        organization_id: id(10),
        worker_id: id(20),
    };
    let store = MemoryStore::default();
    let mut intruder =
        Reconciler::open(executor, store, other.clone(), NetworkPolicy::default()).unwrap();
    assert_eq!(
        intruder.restore(now()).unwrap_err().code(),
        "ownership_collision"
    );
    assert_eq!(
        fail_closed_owned_firewall(intruder.executor_mut(), &other)
            .unwrap_err()
            .code(),
        "ownership_collision"
    );
    assert!(intruder.executor().links.contains_key("llwg0"));
    assert!(
        intruder.executor().records[start..]
            .iter()
            .all(|record| record.tool != Tool::Nft || record.args != ["--file", "-"])
    );
}

#[test]
fn namespace_claim_failure_precedes_malformed_other_worker_state() {
    let store = MemoryStore::default();
    store.0.borrow_mut().invalid = true;
    let mut executor = ModelExecutor::new(store.clone());
    executor.deny_claim = true;
    match Reconciler::open(executor, store, scope(), NetworkPolicy::default()) {
        Err(error) => assert_eq!(error.code(), "protected_state_io_failed"),
        Ok(_) => panic!("namespace must be claimed before loading worker state"),
    }
}

#[test]
fn retired_marks_are_tombstones_not_reassigned_to_new_gateway() {
    let mut engine = engine();
    let mut first = state(1);
    let mut second = first.gateways[0].clone();
    second.vpn_id = id(8);
    second.interface_name = "llwg1".into();
    second.listen_port += 1;
    second.server_address = "10.254.0.2/32".into();
    second.peers[0].resources[0].destination = "10.60.0.0/16".into();
    first.gateways.push(second.clone());
    engine.reconcile(first, now()).unwrap();
    let mut without_old = state(2);
    without_old.gateways = vec![second.clone()];
    engine.reconcile(without_old, now()).unwrap();
    let mut third = state(3);
    third.gateways[0].vpn_id = id(9);
    third.gateways[0].interface_name = "llwg2".into();
    third.gateways[0].listen_port += 2;
    third.gateways[0].server_address = "10.254.0.3/32".into();
    third.gateways.push(second);
    engine.reconcile(third, now()).unwrap();
    let stored = engine.store().0.borrow();
    let inventory = &stored.durable.as_ref().unwrap().inventory;
    assert_eq!(
        inventory
            .iter()
            .find(|slot| slot.vpn_id == id(3))
            .unwrap()
            .slot,
        1
    );
    assert_eq!(
        inventory
            .iter()
            .find(|slot| slot.vpn_id == id(9))
            .unwrap()
            .slot,
        3
    );
    let last = engine
        .executor()
        .records
        .iter()
        .rev()
        .find_map(|record| record.nft.as_ref())
        .unwrap();
    assert!(!last.contains("0x4c4c0001 . 100.96.0.2 timeout"));
    assert!(last.contains("0x4c4c0003 . 100.96.0.2 timeout"));
}

#[test]
fn retired_mark_exhaustion_fails_closed_instead_of_recycling() {
    let inventory: Vec<_> = (1..=64)
        .map(|slot| RoutingSlot {
            vpn_id: id(100 + slot as u128),
            interface_name: format!("llwg{slot}"),
            slot,
        })
        .collect();
    assert!(slots_for(&state(1), &inventory).is_err());
}

#[test]
fn same_policy_new_revision_applies_extended_peer_horizon() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let before = engine.executor().records.len();
    let mut renewed = state(2);
    renewed.issued_at += Duration::seconds(10);
    renewed.expires_at += Duration::seconds(10);
    renewed.gateways[0].peers[0].expires_at += Duration::seconds(10);
    assert_eq!(
        engine
            .reconcile(renewed, now() + Duration::seconds(10))
            .unwrap(),
        2
    );
    assert_eq!(engine.applied_revision(), 2);
    assert!(
        engine.executor().records[before..]
            .iter()
            .any(|record| record.tool == Tool::Wg && record.args.contains(&"syncconf".into()))
    );
    assert!(engine.executor().records[before..].iter().any(|record| {
        record
            .nft
            .as_ref()
            .is_some_and(|batch| batch.contains("ct mark set"))
    }));
}

#[test]
fn snat_return_gate_is_after_reverse_dnat_before_routing() {
    let desired = state(1);
    let policy = NetworkPolicy {
        forwarding_mode: ForwardingMode::Snat,
        egress_interface: Some("eth0".into()),
    };
    let batch = render_nft(
        Some(&desired),
        &slots_for(&desired, &[]).unwrap(),
        &policy,
        &scope(),
        now(),
        false,
    )
    .unwrap();
    assert!(batch.contains("hook prerouting priority -90"));
    assert!(!batch.contains("priority -150"));
    assert!(batch.contains("ct mark . ip daddr @return_leases"));
    assert!(batch.contains("oifname . ip daddr @leases jump to_active"));
}

#[test]
fn failed_revocation_never_restores_removed_peer_from_previous_lease() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    let fail_at = engine.store().0.borrow().saves + 2;
    engine.store().0.borrow_mut().fail_save = Some(fail_at);
    let start = engine.executor().records.len();
    let mut revoked = state(2);
    revoked.gateways[0].peers.clear();
    assert!(engine.reconcile(revoked, now()).is_err());
    assert!(engine.executor().links["llwg0"].peers.is_empty());
    assert!(engine.executor().routes.is_empty());
    assert!(engine.executor().records[start..].iter().all(|record| {
        record
            .nft
            .as_ref()
            .is_none_or(|batch| !batch.contains("ct mark set"))
    }));
    engine.expire(now() + Duration::seconds(1)).unwrap();
    assert!(engine.executor().links["llwg0"].peers.is_empty());
}

#[test]
fn failed_resource_narrowing_preserves_new_explicit_deny_in_live_rollback() {
    let mut engine = engine();
    engine.reconcile(state(1), now()).unwrap();
    engine.executor_mut().fail = Some((Tool::Wg, "syncconf".into()));
    let mut narrowed = state(2);
    let mut deny = narrowed.gateways[0].peers[0].resources[0].clone();
    deny.destination = "10.50.1.0/24".into();
    deny.action = RuleAction::Deny;
    narrowed.gateways[0].peers[0].resources.push(deny);
    assert!(engine.reconcile(narrowed, now()).is_err());
    let last = engine
        .executor()
        .records
        .iter()
        .rev()
        .find_map(|record| record.nft.as_ref())
        .unwrap();
    let from = last
        .split("chain from_active")
        .nth(1)
        .unwrap()
        .split("chain to_active")
        .next()
        .unwrap();
    let to = last.split("chain to_active").nth(1).unwrap();
    assert!(from.find("10.50.1.0/24").unwrap() < from.find("ct mark set").unwrap());
    assert!(to.find("10.50.1.0/24").unwrap() < to.find("ct state established").unwrap());
}
