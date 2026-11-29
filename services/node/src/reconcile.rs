use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use linklet_core::{
    DesiredState, GatewayDesired, GatewayStatus, ResourceRule, RevisionRecord, RuleAction,
    WorkerScope, check_revision, decode_public_key, networks_overlap, parse_network,
    semantic_desired_hash, validate_desired_state, validate_desired_state_structure,
    validate_initial_worker_adapter,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::command::{CommandOutput, CommandSpec, Executor, Tool};
use crate::firewall::{
    NetworkPolicy, ROUTE_PROTOCOL, RoutingSlot, TABLE_NAME, emergency_deny, render_nft,
    table_owner_comment,
};
use crate::store::StateStore;
use crate::{NodeError, Result};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurableState {
    pub schema_version: u32,
    pub scope: WorkerScope,
    pub observed: Option<RevisionRecord>,
    pub applied: Option<DesiredState>,
    pub inventory: Vec<RoutingSlot>,
    pub network_policy: NetworkPolicy,
}

impl DurableState {
    pub fn empty(scope: WorkerScope, network_policy: NetworkPolicy) -> Self {
        Self {
            schema_version: 1,
            scope,
            observed: None,
            applied: None,
            inventory: vec![],
            network_policy,
        }
    }

    fn validate(&self, scope: &WorkerScope) -> Result {
        if self.schema_version != 1 || &self.scope != scope || self.inventory.len() > 64 {
            return Err(NodeError::InvalidRestartState);
        }
        linklet_core::validate_id(&scope.organization_id)?;
        linklet_core::validate_id(&scope.worker_id)?;
        self.network_policy.validate()?;
        let mut slots = BTreeSet::new();
        let mut interfaces = BTreeSet::new();
        for slot in &self.inventory {
            slot.validate()?;
            if !slots.insert(slot.slot) || !interfaces.insert(&slot.interface_name) {
                return Err(NodeError::InvalidRestartState);
            }
        }
        if let Some(observed) = &self.observed
            && observed.revision == 0
        {
            return Err(NodeError::InvalidRestartState);
        }
        if let Some(applied) = &self.applied {
            validate_desired_state_structure(applied, scope)?;
            validate_initial_worker_adapter(applied)?;
            let observed = self
                .observed
                .as_ref()
                .ok_or(NodeError::InvalidRestartState)?;
            if applied.expires_at <= applied.issued_at
                || applied.expires_at > applied.issued_at + chrono::Duration::seconds(60)
                || applied.gateways.iter().any(|g| {
                    g.peers.iter().any(|p| {
                        p.expires_at > applied.expires_at || p.expires_at <= applied.issued_at
                    })
                })
                || observed.revision < applied.revision
                || (observed.revision == applied.revision
                    && observed.semantic_hash != semantic_desired_hash(applied)?)
                || applied.gateways.iter().any(|gateway| {
                    !self.inventory.iter().any(|slot| {
                        slot.vpn_id == gateway.vpn_id
                            && slot.interface_name == gateway.interface_name
                    })
                })
            {
                return Err(NodeError::InvalidRestartState);
            }
        }
        Ok(())
    }
}

/// A pending journal proves that restart authorization is uncertain, not that
/// its older permissions are still safe. Retain ownership/replay evidence only.
pub fn recover_restart_state(
    committed: Option<DurableState>,
    pending: Option<DurableState>,
) -> Result<Option<DurableState>> {
    let Some(mut recovered) = pending else {
        return Ok(committed);
    };
    let scope = recovered.scope.clone();
    recovered.validate(&scope)?;
    if let Some(committed) = committed {
        committed.validate(&scope)?;
        if committed.network_policy != recovered.network_policy {
            return Err(NodeError::InvalidRestartState);
        }
        if let Some(record) = committed.observed {
            match &recovered.observed {
                Some(previous)
                    if previous.revision == record.revision
                        && previous.semantic_hash != record.semantic_hash =>
                {
                    return Err(NodeError::InvalidRestartState);
                }
                Some(previous) if previous.revision > record.revision => {}
                _ => recovered.observed = Some(record),
            }
        }
        for slot in committed.inventory {
            if let Some(previous) = recovered
                .inventory
                .iter()
                .find(|previous| previous.slot == slot.slot)
            {
                if previous != &slot {
                    return Err(NodeError::InvalidRestartState);
                }
            } else {
                recovered.inventory.push(slot);
            }
        }
    }
    recovered.applied = None;
    recovered.validate(&scope)?;
    Ok(Some(recovered))
}

pub struct Reconciler<E, S> {
    executor: E,
    store: S,
    durable: DurableState,
    active: Option<DesiredState>,
    public_keys: BTreeMap<String, String>,
    restored: bool,
    deadline: Option<Instant>,
    clock: Option<(DateTime<Utc>, Instant)>,
    authorization_clock: Option<(DateTime<Utc>, Instant)>,
    last_wall_clock: Option<DateTime<Utc>>,
    fresh_issued_after: Option<DateTime<Utc>>,
    pub error_code: Option<&'static str>,
}

impl<E: Executor, S: StateStore> Reconciler<E, S> {
    pub fn open(
        mut executor: E,
        store: S,
        scope: WorkerScope,
        policy: NetworkPolicy,
    ) -> Result<Self> {
        policy.validate()?;
        executor.claim_namespace(&scope)?;
        let loaded = store.load().and_then(|state| {
            let state = state.unwrap_or_else(|| DurableState::empty(scope.clone(), policy.clone()));
            state.validate(&scope)?;
            Ok(state)
        });
        let durable = match loaded {
            Ok(state) => state,
            Err(error) => {
                let _ = fail_closed_owned_firewall(&mut executor, &scope);
                return Err(error);
            }
        };
        if durable.network_policy != policy {
            return Err(NodeError::InvalidConfiguration);
        }
        Ok(Self {
            executor,
            store,
            durable,
            active: None,
            public_keys: BTreeMap::new(),
            restored: false,
            deadline: None,
            clock: None,
            authorization_clock: None,
            last_wall_clock: None,
            fresh_issued_after: None,
            error_code: None,
        })
    }

    pub fn store(&self) -> &S {
        &self.store
    }
    pub fn executor(&self) -> &E {
        &self.executor
    }
    pub fn executor_mut(&mut self) -> &mut E {
        &mut self.executor
    }
    pub fn into_parts(self) -> (E, S) {
        (self.executor, self.store)
    }
    pub fn scope(&self) -> &WorkerScope {
        &self.durable.scope
    }
    pub fn applied_revision(&self) -> u64 {
        if self.restored {
            self.durable
                .applied
                .as_ref()
                .map(|state| state.revision)
                .unwrap_or(0)
        } else {
            0
        }
    }
    pub fn gateway_status(&self) -> Vec<GatewayStatus> {
        self.public_keys
            .iter()
            .map(|(vpn_id, public_key)| GatewayStatus {
                vpn_id: vpn_id.clone(),
                public_key: public_key.clone(),
                error_code: self.error_code.map(str::to_owned),
            })
            .collect()
    }

    /// Restart has no proof that cached wall-clock leases are still fresh.
    /// Preserve keys/highwater/ownership, deny and await a new authenticated snapshot.
    pub fn restore(&mut self, now: DateTime<Utc>) -> Result {
        let was_expired = self
            .durable
            .applied
            .as_ref()
            .is_some_and(|state| state.expires_at <= now);
        self.clock = Some((now, Instant::now()));
        self.authorization_clock = Some((now, Instant::now()));
        self.last_wall_clock = Some(now);
        let inventory = self.durable.inventory.clone();
        self.deadline = Some(Instant::now() + Duration::from_secs(20));
        if let Err(error) = self.check_reserved_rules(&inventory) {
            let _ = fail_closed_owned_firewall(&mut self.executor, &self.durable.scope);
            return Err(error);
        }
        self.install_firewall(None, &inventory, now)?;
        self.durable.applied = None;
        self.active = None;
        self.public_keys.clear();
        self.store.begin_apply(&self.durable)?;
        for slot in &inventory {
            self.remove_slot(slot)?;
        }
        self.restored = true;
        self.deadline = None;
        self.error_code = Some(if was_expired {
            "authorization_expired"
        } else {
            "fresh_snapshot_required"
        });
        Ok(())
    }

    pub fn reconcile(&mut self, state: DesiredState, now: DateTime<Utc>) -> Result<u64> {
        let result = self.reconcile_inner(state, now);
        self.deadline = None;
        if let Err(error) = &result {
            self.error_code = Some(error.code());
        }
        result
    }

    fn reconcile_inner(&mut self, state: DesiredState, now: DateTime<Utc>) -> Result<u64> {
        let entered = Instant::now();
        let (now, rewound) = self.authorization_time(now)?;
        if rewound {
            self.deny_cached_authorization(now)?;
        }
        if self
            .fresh_issued_after
            .is_some_and(|after| state.issued_at < after - chrono::Duration::seconds(5))
        {
            return Err(NodeError::ClockChanged);
        }
        validate_desired_state(&state, &self.durable.scope, now)?;
        let hash = semantic_desired_hash(&state)?;
        check_revision(self.durable.observed.as_ref(), state.revision, hash)?;
        self.durable.observed = Some(RevisionRecord {
            revision: state.revision,
            semantic_hash: hash,
        });
        // Remember every authenticated, valid revision even if native preflight fails.
        self.store.begin_apply(&self.durable)?;
        if let Some(active) = &self.active {
            let restricted = staging_barrier(active, &state, now);
            if &restricted != active {
                let inventory = self.durable.inventory.clone();
                self.clock = Some((now, Instant::now()));
                self.install_firewall(Some(&restricted), &inventory, now)?;
                self.active = Some(restricted);
            }
        }
        validate_initial_worker_adapter(&state)?;
        applicable_leases(&state, now)?;
        if !self.restored {
            self.restore(now)?;
        }
        let now =
            now + chrono::Duration::from_std(entered.elapsed()).map_err(|_| NodeError::Deadline)?;
        validate_desired_state(&state, &self.durable.scope, now)?;
        let started = Instant::now();
        self.clock = Some((now, started));
        self.deadline = Some(started + Duration::from_secs(20));
        let previous = self.durable.applied.clone();
        let previous_slots = self.durable.inventory.clone();
        let desired_slots = slots_for(&state, &previous_slots)?;
        let mut inventory = previous_slots.clone();
        for slot in &desired_slots {
            if !inventory.iter().any(|old| old.slot == slot.slot) {
                inventory.push(slot.clone());
            }
        }
        // Reject unowned interface collisions before recording a claim.
        self.check_interfaces(&desired_slots, &previous_slots)?;
        for slot in &desired_slots {
            self.routes(slot)?;
            self.rule_exists(slot)?;
        }
        self.durable.inventory = inventory.clone();
        // An fsync error after rename is ambiguous. A separate durable journal
        // preserves all staged ownership and highwater for deny-only recovery.
        self.store.begin_apply(&self.durable)?;
        self.store.save(&self.durable)?;
        let safe_previous = previous
            .as_ref()
            .map(|previous| staging_barrier(previous, &state, now));
        let result = (|| {
            // Staged peers receive no leases until every WG/address/route operation succeeds.
            self.install_firewall(safe_previous.as_ref(), &inventory, now)?;
            if !state.gateways.is_empty() {
                let forwarding = self.execute(CommandSpec::new(
                    Tool::Sysctl,
                    ["-n", "net.ipv4.ip_forward"],
                ))?;
                if forwarding.text()?.trim() != "1" {
                    return Err(NodeError::ForwardingDisabled);
                }
            }
            self.apply_network(&state, &inventory, &desired_slots, now)?;
            let commit_now = now
                + chrono::Duration::from_std(started.elapsed()).map_err(|_| NodeError::Deadline)?;
            validate_desired_state(&state, &self.durable.scope, commit_now)?;
            applicable_leases(&state, commit_now)?;
            let mut committed = self.durable.clone();
            committed.applied = Some(state.clone());
            // Retired marks are tombstones until an owned conntrack drain is proved.
            committed.inventory = inventory.clone();
            // A pending journal makes restart deny-only, even after this save.
            self.store.save(&committed)?;
            self.install_firewall(Some(&state), &inventory, commit_now)?;
            self.durable = committed;
            if self.store.finish_apply().is_err() {
                // The live commit succeeded, but restart may not trust either
                // authorization record until a fresh authoritative snapshot.
                tracing::warn!("apply_journal_cleanup_pending_restart_denies_authorization");
            }
            self.active = Some(state.clone());
            self.authorization_clock = Some((commit_now, Instant::now()));
            self.fresh_issued_after = None;
            self.error_code = None;
            self.restored = true;
            Ok(state.revision)
        })();
        self.deadline = None;
        if let Err(error) = result {
            // If a late commit/storage failure happened, first revoke all staged leases.
            let rollback_now = now
                + chrono::Duration::from_std(started.elapsed()).map_err(|_| NodeError::Deadline)?;
            let safe_previous = previous
                .as_ref()
                .map(|previous| staging_barrier(previous, &state, rollback_now));
            let rollback: Result = (|| {
                self.install_firewall(None, &inventory, rollback_now)?;
                if let Some(previous) = &safe_previous {
                    let slots = slots_for(previous, &previous_slots)?;
                    self.apply_network(previous, &inventory, &slots, rollback_now)?;
                    self.install_firewall(Some(previous), &inventory, rollback_now)?;
                } else {
                    for slot in &inventory {
                        self.remove_slot(slot)?;
                    }
                }
                self.active = safe_previous;
                Ok(())
            })();
            if rollback.is_err() {
                let _ = self.install_firewall(None, &inventory, rollback_now);
                self.active = None;
                self.restored = false;
                return Err(NodeError::Rollback);
            }
            // Keep the higher observed revision and full staged inventory for restart cleanup.
            self.durable.applied = previous;
            let _ = self.store.save(&self.durable);
            return Err(error);
        }
        result
    }

    pub fn expire(&mut self, now: DateTime<Utc>) -> Result {
        let (now, rewound) = self.authorization_time(now)?;
        if rewound {
            self.deny_cached_authorization(now)?;
            return Err(NodeError::ClockChanged);
        }
        self.clock = Some((now, Instant::now()));
        let Some(current) = &self.active else {
            return Ok(());
        };
        // Expiry only removes from the effective state; it cannot resurrect a peer.
        let target = unexpired(current, now);
        if self.active.as_ref() == Some(&target) {
            return Ok(());
        }
        let inventory = self.durable.inventory.clone();
        let slots = slots_for(&target, &inventory)?;
        // nft timeout already denied traffic if we were blocked or the process died.
        self.install_firewall(Some(&target), &inventory, now)?;
        if let Err(error) = self.apply_network(&target, &inventory, &slots, now) {
            self.error_code = Some(error.code());
            return Err(error);
        }
        if original_expired(&self.durable, now) {
            self.error_code = Some("authorization_expired");
        }
        self.active = Some(target);
        Ok(())
    }

    fn authorization_time(&mut self, wall: DateTime<Utc>) -> Result<(DateTime<Utc>, bool)> {
        let rewound = self
            .last_wall_clock
            .is_some_and(|last| wall + chrono::Duration::seconds(1) < last);
        let floor = match self.authorization_clock {
            Some((anchor, started)) => {
                anchor
                    + chrono::Duration::from_std(started.elapsed())
                        .map_err(|_| NodeError::Deadline)?
            }
            None => wall,
        };
        let effective = wall.max(floor);
        self.last_wall_clock = Some(wall);
        self.authorization_clock = Some((effective, Instant::now()));
        Ok((effective, rewound))
    }

    fn deny_cached_authorization(&mut self, now: DateTime<Utc>) -> Result {
        let inventory = self.durable.inventory.clone();
        self.clock = Some((now, Instant::now()));
        self.active = None;
        self.durable.applied = None;
        self.public_keys.clear();
        self.fresh_issued_after = Some(now);
        self.error_code = Some("clock_changed_reauthorization_required");
        self.install_firewall(None, &inventory, now)?;
        self.store.begin_apply(&self.durable)?;
        for slot in &inventory {
            self.remove_slot(slot)?;
        }
        Ok(())
    }

    pub fn shutdown(&mut self, now: DateTime<Utc>) -> Result {
        self.clock = Some((now, Instant::now()));
        let inventory = self.durable.inventory.clone();
        self.install_firewall(None, &inventory, now)?;
        for slot in &inventory {
            self.remove_slot(slot)?;
        }
        self.active = None;
        self.restored = false;
        Ok(())
    }

    fn execute(&mut self, mut command: CommandSpec) -> Result<CommandOutput> {
        if let Some(deadline) = self.deadline {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(NodeError::Deadline)?;
            command.timeout = command.timeout.min(remaining);
        }
        self.executor.execute(command)
    }

    fn json(&mut self, command: CommandSpec) -> Result<Value> {
        let output = self.execute(command)?;
        serde_json::from_slice(&output.stdout).map_err(|_| NodeError::InvalidResponse)
    }

    fn install_firewall(
        &mut self,
        state: Option<&DesiredState>,
        inventory: &[RoutingSlot],
        now: DateTime<Utc>,
    ) -> Result {
        let exists = owned_table_exists(&mut self.executor, &self.durable.scope)?;
        let current_now = match self.clock {
            Some((anchor, started)) => {
                anchor
                    + chrono::Duration::from_std(started.elapsed())
                        .map_err(|_| NodeError::Deadline)?
            }
            None => now,
        };
        // Check + apply each have a five-second deadline. Subtract a conservative
        // transaction budget so a slow nft invocation cannot extend authorization.
        let batch = render_nft(
            state,
            inventory,
            &self.durable.network_policy,
            &self.durable.scope,
            current_now + chrono::Duration::seconds(12),
            exists,
        )?;
        self.execute(
            CommandSpec::new(Tool::Nft, ["--check", "--file", "-"]).input(batch.as_bytes()),
        )?;
        self.execute(CommandSpec::new(Tool::Nft, ["--file", "-"]).input(batch.into_bytes()))?;
        Ok(())
    }

    fn links(&mut self) -> Result<BTreeMap<String, String>> {
        // iproute2 only includes linkinfo/info_kind when details are requested.
        let value = self.json(CommandSpec::new(Tool::Ip, ["-j", "-d", "link", "show"]))?;
        let mut links = BTreeMap::new();
        for link in value.as_array().ok_or(NodeError::InvalidResponse)? {
            let name = link
                .get("ifname")
                .and_then(Value::as_str)
                .ok_or(NodeError::InvalidResponse)?;
            let kind = link
                .pointer("/linkinfo/info_kind")
                .and_then(Value::as_str)
                .unwrap_or("");
            links.insert(name.into(), kind.into());
        }
        Ok(links)
    }

    fn check_interfaces(&mut self, desired: &[RoutingSlot], previous: &[RoutingSlot]) -> Result {
        let links = self.links()?;
        for slot in desired {
            if let Some(kind) = links.get(&slot.interface_name)
                && (kind != "wireguard"
                    || !previous.iter().any(|old| {
                        old.interface_name == slot.interface_name && old.vpn_id == slot.vpn_id
                    }))
            {
                return Err(NodeError::OwnershipCollision);
            }
        }
        Ok(())
    }

    fn check_reserved_rules(&mut self, inventory: &[RoutingSlot]) -> Result {
        for family in ["-4", "-6"] {
            let value = self.json(CommandSpec::new(
                Tool::Ip,
                ["-N", "-j", family, "rule", "show"],
            ))?;
            for rule in value.as_array().ok_or(NodeError::InvalidResponse)? {
                let Some(mark) = number(rule.get("fwmark")) else {
                    continue;
                };
                let mask = number(rule.get("fwmask")).unwrap_or(u32::MAX);
                if (mark & mask & 0xffff0000) != (0x4c4c0000 & mask & 0xffff0000) {
                    continue;
                }
                let owned = inventory.iter().any(|slot| {
                    mark == slot.mark()
                        && mask == u32::MAX
                        && number(rule.get("priority")) == Some(slot.priority())
                        && number(rule.get("table")) == Some(slot.table())
                        && rule
                            .get("src")
                            .and_then(Value::as_str)
                            .is_none_or(|source| source == "all")
                        && rule
                            .get("dst")
                            .and_then(Value::as_str)
                            .is_none_or(|destination| destination == "all")
                        && ![
                            "iif", "oif", "ipproto", "sport", "dport", "uidrange", "goto", "not",
                            "l3mdev",
                        ]
                        .iter()
                        .any(|field| rule.get(field).is_some())
                });
                if !owned {
                    return Err(NodeError::OwnershipCollision);
                }
            }
        }
        Ok(())
    }

    fn apply_network(
        &mut self,
        state: &DesiredState,
        inventory: &[RoutingSlot],
        desired: &[RoutingSlot],
        _now: DateTime<Utc>,
    ) -> Result {
        self.check_interfaces(desired, inventory)?;
        for slot in inventory {
            if !desired.iter().any(|desired| desired.slot == slot.slot) {
                self.remove_slot(slot)?;
            }
        }
        for gateway in &state.gateways {
            let slot = desired
                .iter()
                .find(|slot| {
                    slot.vpn_id == gateway.vpn_id && slot.interface_name == gateway.interface_name
                })
                .ok_or(NodeError::InvalidRestartState)?;
            self.sync_gateway(gateway, slot)?;
        }
        self.public_keys
            .retain(|vpn, _| state.gateways.iter().any(|gateway| &gateway.vpn_id == vpn));
        Ok(())
    }

    fn local_key(&mut self, vpn_id: &str) -> Result<(Zeroizing<String>, String)> {
        let private = match self.store.key(vpn_id)? {
            Some(key) => key,
            None => {
                let output = self.execute(CommandSpec::new(Tool::Wg, ["genkey"]))?;
                let key = Zeroizing::new(output.text()?.trim().to_owned());
                decode_public_key(&key)?;
                self.store.save_key(vpn_id, &key)?;
                key
            }
        };
        decode_public_key(&private)?;
        let public = self.execute(
            CommandSpec::new(Tool::Wg, ["pubkey"])
                .input(format!("{}\n", private.as_str()).into_bytes()),
        )?;
        let public = public.text()?.trim().to_owned();
        decode_public_key(&public)?;
        Ok((private, public))
    }

    fn sync_gateway(&mut self, gateway: &GatewayDesired, slot: &RoutingSlot) -> Result {
        let links = self.links()?;
        if !links.contains_key(&gateway.interface_name) {
            self.execute(CommandSpec::new(
                Tool::Ip,
                [
                    "link",
                    "add",
                    "dev",
                    &gateway.interface_name,
                    "type",
                    "wireguard",
                ],
            ))?;
        }
        let mark_setting = format!("net.ipv4.conf.{}.src_valid_mark", gateway.interface_name);
        let current = self.execute(CommandSpec::new(Tool::Sysctl, ["-n", &mark_setting]))?;
        match current.text()?.trim() {
            // Docker can set the namespace's default before /proc/sys is read-only;
            // newly created interfaces inherit it without requiring a runtime write.
            "1" => {}
            "0" => {
                self.execute(CommandSpec::new(
                    Tool::Sysctl,
                    ["-w", &format!("{mark_setting}=1")],
                ))?;
                let verified =
                    self.execute(CommandSpec::new(Tool::Sysctl, ["-n", &mark_setting]))?;
                if verified.text()?.trim() != "1" {
                    return Err(NodeError::InvalidResponse);
                }
            }
            _ => return Err(NodeError::InvalidResponse),
        }
        self.ensure_rule(slot)?;
        let (private, public) = self.local_key(&gateway.vpn_id)?;
        let mut config = Zeroizing::new(format!(
            "[Interface]\nPrivateKey = {}\nListenPort = {}\n",
            private.as_str(),
            gateway.listen_port
        ));
        for peer in &gateway.peers {
            config.push_str(&format!(
                "\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\n",
                peer.public_key,
                peer.allowed_ips.join(", ")
            ));
        }
        let file = self.store.stage_config(&config)?;
        self.execute(CommandSpec::new(
            Tool::Wg,
            [
                "syncconf",
                &gateway.interface_name,
                file.path.to_str().ok_or(NodeError::Storage)?,
            ],
        ))?;
        self.sync_address(gateway)?;
        self.execute(CommandSpec::new(
            Tool::Ip,
            [
                "link",
                "set",
                "dev",
                &gateway.interface_name,
                "mtu",
                "1420",
                "up",
            ],
        ))?;
        self.sync_routes(gateway, slot)?;
        // Public-only diagnostics verify actual peer source masks and server identity.
        let actual = self.execute(CommandSpec::new(
            Tool::Wg,
            ["show", &gateway.interface_name, "public-key"],
        ))?;
        if actual.text()?.trim() != public {
            return Err(NodeError::InvalidResponse);
        }
        let actual = self.execute(CommandSpec::new(
            Tool::Wg,
            ["show", &gateway.interface_name, "allowed-ips"],
        ))?;
        let mut peers = BTreeMap::new();
        for line in actual.text()?.lines().filter(|line| !line.is_empty()) {
            let (key, source) = line.split_once('\t').ok_or(NodeError::InvalidResponse)?;
            decode_public_key(key)?;
            let source = source.trim();
            if peers.insert(key.to_owned(), source.to_owned()).is_some() {
                return Err(NodeError::InvalidResponse);
            }
        }
        let expected: BTreeMap<_, _> = gateway
            .peers
            .iter()
            .map(|peer| (peer.public_key.clone(), peer.allowed_ips.join(" ")))
            .collect();
        if peers != expected {
            return Err(NodeError::InvalidResponse);
        }
        let actual = self.execute(CommandSpec::new(
            Tool::Wg,
            ["show", &gateway.interface_name, "listen-port"],
        ))?;
        if actual.text()?.trim() != gateway.listen_port.to_string() {
            return Err(NodeError::InvalidResponse);
        }
        self.public_keys.insert(gateway.vpn_id.clone(), public);
        Ok(())
    }

    fn sync_address(&mut self, gateway: &GatewayDesired) -> Result {
        let addresses = self.json(CommandSpec::new(
            Tool::Ip,
            [
                "-j",
                "-4",
                "address",
                "show",
                "dev",
                &gateway.interface_name,
            ],
        ))?;
        for interface in addresses.as_array().ok_or(NodeError::InvalidResponse)? {
            for address in interface
                .get("addr_info")
                .and_then(Value::as_array)
                .ok_or(NodeError::InvalidResponse)?
            {
                let local = address
                    .get("local")
                    .and_then(Value::as_str)
                    .ok_or(NodeError::InvalidResponse)?;
                let prefix = number(address.get("prefixlen")).ok_or(NodeError::InvalidResponse)?;
                let address = format!("{local}/{prefix}");
                let parsed: ipnet::IpNet =
                    address.parse().map_err(|_| NodeError::InvalidResponse)?;
                if !parsed.addr().is_ipv4() {
                    return Err(NodeError::InvalidResponse);
                }
                if address != gateway.server_address {
                    self.execute(CommandSpec::new(
                        Tool::Ip,
                        ["address", "del", &address, "dev", &gateway.interface_name],
                    ))?;
                }
            }
        }
        self.execute(CommandSpec::new(
            Tool::Ip,
            [
                "address",
                "replace",
                &gateway.server_address,
                "dev",
                &gateway.interface_name,
                "noprefixroute",
            ],
        ))?;
        Ok(())
    }

    fn routes(&mut self, slot: &RoutingSlot) -> Result<BTreeSet<String>> {
        // Showing all tables avoids iproute2's error for a not-yet-created empty table.
        let value = self.json(CommandSpec::new(
            Tool::Ip,
            ["-N", "-j", "-4", "route", "show", "table", "all"],
        ))?;
        let mut routes = BTreeSet::new();
        for route in value.as_array().ok_or(NodeError::InvalidResponse)? {
            if number(route.get("table")) != Some(slot.table()) {
                continue;
            }
            if route.get("dev").and_then(Value::as_str) != Some(&slot.interface_name)
                || number(route.get("protocol")) != Some(ROUTE_PROTOCOL)
            {
                return Err(NodeError::OwnershipCollision);
            }
            let network = linklet_core::parse_network(
                route
                    .get("dst")
                    .and_then(Value::as_str)
                    .ok_or(NodeError::InvalidResponse)?,
            )?;
            if !network.addr().is_ipv4()
                || network.prefix_len() != 32
                || !linklet_core::CLIENT_POOL
                    .parse::<ipnet::IpNet>()
                    .unwrap()
                    .contains(&network.addr())
            {
                return Err(NodeError::OwnershipCollision);
            }
            routes.insert(network.to_string());
        }
        Ok(routes)
    }

    fn sync_routes(&mut self, gateway: &GatewayDesired, slot: &RoutingSlot) -> Result {
        let routes = self.routes(slot)?;
        let desired: BTreeSet<_> = gateway
            .peers
            .iter()
            .flat_map(|peer| peer.allowed_ips.clone())
            .collect();
        for stale in routes.difference(&desired) {
            self.execute(CommandSpec::new(
                Tool::Ip,
                [
                    "route",
                    "del",
                    stale,
                    "dev",
                    &gateway.interface_name,
                    "table",
                    &slot.table().to_string(),
                    "proto",
                    &ROUTE_PROTOCOL.to_string(),
                ],
            ))?;
        }
        for source in &desired {
            self.execute(CommandSpec::new(
                Tool::Ip,
                [
                    "route",
                    "replace",
                    source,
                    "dev",
                    &gateway.interface_name,
                    "table",
                    &slot.table().to_string(),
                    "proto",
                    &ROUTE_PROTOCOL.to_string(),
                    "scope",
                    "link",
                ],
            ))?;
        }
        if self.routes(slot)? != desired {
            return Err(NodeError::InvalidResponse);
        }
        for source in &desired {
            let result = self.json(CommandSpec::new(
                Tool::Ip,
                [
                    "-N",
                    "-j",
                    "-4",
                    "route",
                    "get",
                    source,
                    "mark",
                    &slot.mark_text(),
                ],
            ))?;
            let routes = result.as_array().ok_or(NodeError::InvalidResponse)?;
            if routes.len() != 1
                || routes[0].get("dev").and_then(Value::as_str) != Some(&slot.interface_name)
                || number(routes[0].get("table")) != Some(slot.table())
            {
                return Err(NodeError::OwnershipCollision);
            }
        }
        Ok(())
    }

    fn rule_exists(&mut self, slot: &RoutingSlot) -> Result<bool> {
        let value = self.json(CommandSpec::new(
            Tool::Ip,
            ["-N", "-j", "-4", "rule", "show"],
        ))?;
        let mut exists = false;
        for rule in value.as_array().ok_or(NodeError::InvalidResponse)? {
            let priority = number(rule.get("priority"));
            let table = number(rule.get("table"));
            let mark = number(rule.get("fwmark"));
            let overlaps_mark = mark.is_some_and(|mark| {
                let mask = number(rule.get("fwmask")).unwrap_or(u32::MAX);
                (mark & mask) == (slot.mark() & mask)
            });
            if priority == Some(slot.priority()) || table == Some(slot.table()) || overlaps_mark {
                if priority != Some(slot.priority())
                    || table != Some(slot.table())
                    || mark != Some(slot.mark())
                    || number(rule.get("fwmask")).is_some_and(|mask| mask != u32::MAX)
                    || rule
                        .get("src")
                        .and_then(Value::as_str)
                        .is_some_and(|source| source != "all")
                    || rule
                        .get("dst")
                        .and_then(Value::as_str)
                        .is_some_and(|destination| destination != "all")
                    || exists
                {
                    return Err(NodeError::OwnershipCollision);
                }
                exists = true;
            }
        }
        Ok(exists)
    }

    fn ensure_rule(&mut self, slot: &RoutingSlot) -> Result {
        self.routes(slot)?;
        if !self.rule_exists(slot)? {
            self.execute(CommandSpec::new(
                Tool::Ip,
                [
                    "-4",
                    "rule",
                    "add",
                    "priority",
                    &slot.priority().to_string(),
                    "fwmark",
                    &slot.mark_text(),
                    "lookup",
                    &slot.table().to_string(),
                ],
            ))?;
        }
        if !self.rule_exists(slot)? {
            return Err(NodeError::InvalidResponse);
        }
        Ok(())
    }

    fn remove_slot(&mut self, slot: &RoutingSlot) -> Result {
        let links = self.links()?;
        if links
            .get(&slot.interface_name)
            .is_some_and(|kind| kind != "wireguard")
        {
            return Err(NodeError::OwnershipCollision);
        }
        for route in self.routes(slot)? {
            self.execute(CommandSpec::new(
                Tool::Ip,
                [
                    "route",
                    "del",
                    &route,
                    "dev",
                    &slot.interface_name,
                    "table",
                    &slot.table().to_string(),
                    "proto",
                    &ROUTE_PROTOCOL.to_string(),
                ],
            ))?;
        }
        if self.rule_exists(slot)? {
            self.execute(CommandSpec::new(
                Tool::Ip,
                [
                    "-4",
                    "rule",
                    "del",
                    "priority",
                    &slot.priority().to_string(),
                    "fwmark",
                    &slot.mark_text(),
                    "lookup",
                    &slot.table().to_string(),
                ],
            ))?;
        }
        if links.contains_key(&slot.interface_name) {
            self.execute(CommandSpec::new(
                Tool::Ip,
                ["link", "delete", "dev", &slot.interface_name],
            ))?;
        }
        Ok(())
    }
}

fn original_expired(state: &DurableState, now: DateTime<Utc>) -> bool {
    state
        .applied
        .as_ref()
        .is_some_and(|state| state.expires_at <= now)
}

fn applicable_leases(state: &DesiredState, now: DateTime<Utc>) -> Result {
    if state.gateways.iter().any(|gateway| {
        gateway.peers.iter().any(|peer| {
            peer.expires_at.min(state.expires_at) <= now + chrono::Duration::seconds(13)
        })
    }) {
        return Err(NodeError::Validation(linklet_core::ValidationError {
            code: "lease_too_short_to_apply_safely",
            field: "peers.expires_at",
        }));
    }
    Ok(())
}

pub fn unexpired(state: &DesiredState, now: DateTime<Utc>) -> DesiredState {
    let mut state = state.clone();
    if state.expires_at <= now {
        state.gateways.clear();
    } else {
        for gateway in &mut state.gateways {
            gateway.peers.retain(|peer| peer.expires_at > now);
        }
    }
    state
}

fn staging_barrier(
    previous: &DesiredState,
    candidate: &DesiredState,
    now: DateTime<Utc>,
) -> DesiredState {
    let mut safe = unexpired(previous, now);
    let authorization_deadline = previous.expires_at.min(candidate.expires_at);
    safe.expires_at = authorization_deadline;
    if authorization_deadline <= now {
        safe.gateways.clear();
        return safe;
    }
    for gateway in &mut safe.gateways {
        let candidate = candidate.gateways.iter().find(|desired| {
            desired.vpn_id == gateway.vpn_id && desired.interface_name == gateway.interface_name
        });
        gateway.peers.retain(|peer| {
            candidate.is_some_and(|desired| {
                desired.peers.iter().any(|next| {
                    next.device_id == peer.device_id
                        && next.public_key == peer.public_key
                        && next.allowed_ips == peer.allowed_ips
                })
            })
        });
        if let Some(candidate) = candidate {
            for peer in &mut gateway.peers {
                let next = candidate
                    .peers
                    .iter()
                    .find(|next| next.device_id == peer.device_id)
                    .expect("retained peer identity checked");
                peer.expires_at = peer
                    .expires_at
                    .min(next.expires_at)
                    .min(authorization_deadline);
                let mut rules = Vec::new();
                for denied in peer
                    .resources
                    .iter()
                    .chain(&next.resources)
                    .filter(|rule| rule.action == RuleAction::Deny)
                {
                    if parse_network(&denied.destination).is_ok_and(|net| net.addr().is_ipv4())
                        && !rules.contains(denied)
                    {
                        rules.push(denied.clone());
                    }
                }
                for old in peer
                    .resources
                    .iter()
                    .filter(|rule| rule.action == RuleAction::Allow)
                {
                    for new in next
                        .resources
                        .iter()
                        .filter(|rule| rule.action == RuleAction::Allow)
                    {
                        if let Some(allowed) = intersect_allow(old, new)
                            && !rules.contains(&allowed)
                        {
                            rules.push(allowed);
                        }
                    }
                }
                peer.resources = rules;
            }
            gateway.peers.retain(|peer| peer.expires_at > now);
        }
    }
    safe
}

fn intersect_allow(old: &ResourceRule, new: &ResourceRule) -> Option<ResourceRule> {
    if old.protocol != new.protocol {
        return None;
    }
    let old_net = parse_network(&old.destination).ok()?;
    let new_net = parse_network(&new.destination).ok()?;
    if !old_net.addr().is_ipv4()
        || !new_net.addr().is_ipv4()
        || !networks_overlap(&old_net, &new_net)
    {
        return None;
    }
    let destination = if old_net.prefix_len() >= new_net.prefix_len() {
        old.destination.clone()
    } else {
        new.destination.clone()
    };
    let (port_from, port_to) = match (old.port_from, old.port_to, new.port_from, new.port_to) {
        (None, None, None, None) => (None, None),
        (Some(a), Some(b), Some(c), Some(d)) if a.max(c) <= b.min(d) => {
            (Some(a.max(c)), Some(b.min(d)))
        }
        _ => return None,
    };
    Some(ResourceRule {
        destination,
        protocol: old.protocol,
        port_from,
        port_to,
        action: RuleAction::Allow,
    })
}

pub fn slots_for(state: &DesiredState, inventory: &[RoutingSlot]) -> Result<Vec<RoutingSlot>> {
    let mut desired = Vec::new();
    let mut used: BTreeSet<_> = inventory.iter().map(|slot| slot.slot).collect();
    for gateway in &state.gateways {
        if let Some(slot) = inventory.iter().find(|slot| {
            slot.vpn_id == gateway.vpn_id && slot.interface_name == gateway.interface_name
        }) {
            desired.push(slot.clone());
        } else {
            let slot = (1..=64)
                .find(|slot| !used.contains(slot))
                .ok_or(NodeError::InvalidRestartState)?;
            used.insert(slot);
            desired.push(RoutingSlot {
                vpn_id: gateway.vpn_id.clone(),
                interface_name: gateway.interface_name.clone(),
                slot,
            });
        }
    }
    Ok(desired)
}

fn number(value: Option<&Value>) -> Option<u32> {
    let value = value?;
    if let Some(value) = value.as_u64() {
        return value.try_into().ok();
    }
    let value = value.as_str()?;
    if let Some(hex) = value.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}

fn owned_table_exists<E: Executor>(executor: &mut E, scope: &WorkerScope) -> Result<bool> {
    let owner = table_owner_comment(scope)?;
    let output = executor.execute(CommandSpec::new(Tool::Nft, ["-j", "list", "tables"]))?;
    let value: Value =
        serde_json::from_slice(&output.stdout).map_err(|_| NodeError::InvalidResponse)?;
    let entries = value
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or(NodeError::InvalidResponse)?;
    if !entries.iter().any(|entry| {
        entry.pointer("/table/family").and_then(Value::as_str) == Some("inet")
            && entry.pointer("/table/name").and_then(Value::as_str) == Some(TABLE_NAME)
    }) {
        return Ok(false);
    }
    let output = executor.execute(CommandSpec::new(
        Tool::Nft,
        ["-j", "list", "table", "inet", TABLE_NAME],
    ))?;
    let value: Value =
        serde_json::from_slice(&output.stdout).map_err(|_| NodeError::InvalidResponse)?;
    let entries = value
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or(NodeError::InvalidResponse)?;
    if !entries.iter().any(|entry| {
        entry.pointer("/table/family").and_then(Value::as_str) == Some("inet")
            && entry.pointer("/table/name").and_then(Value::as_str) == Some(TABLE_NAME)
            && entry.pointer("/table/comment").and_then(Value::as_str) == Some(owner.as_str())
    }) {
        return Err(NodeError::OwnershipCollision);
    }
    Ok(true)
}

pub fn fail_closed_owned_firewall<E: Executor>(executor: &mut E, scope: &WorkerScope) -> Result {
    if owned_table_exists(executor, scope)? {
        executor.execute(
            CommandSpec::new(Tool::Nft, ["--file", "-"])
                .input(emergency_deny(scope, true)?.into_bytes()),
        )?;
    }
    Ok(())
}
