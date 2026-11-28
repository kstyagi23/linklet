use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    path::PathBuf,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use linklet_core::{
    ConnectionPlan, semantic_plan_hash, validate_connection_plan, validate_initial_adapter,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::time::Instant;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    ConnectError, Result,
    command::{CommandExecutor, CommandSpec, Tool, validate_wg_key},
    config::Platform,
    model::{
        MAX_SAMPLE_TICK_MS, MAX_TRAFFIC_PEERS, PeerDiagnostics, PeerTraffic, SecretString,
        TrafficSnapshot, valid_u64_decimal,
    },
    store::ProtectedStore,
};

pub const WINDOWS_ROUTES_SCRIPT: &str = "Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop | Select-Object DestinationPrefix,InterfaceAlias,NextHop | ConvertTo-Json -Compress";

#[derive(Clone, Debug)]
pub struct ResolvedPlan {
    pub plan: ConnectionPlan,
    pub endpoints: BTreeMap<String, SocketAddrV4>,
}

#[async_trait]
pub trait LocalNetworks: Send + Sync {
    async fn directly_connected(&self) -> Result<Vec<String>>;
}

pub struct DirectNetworks {
    store: Arc<ProtectedStore>,
}

impl DirectNetworks {
    pub fn new(_platform: Platform, store: Arc<ProtectedStore>) -> Self {
        Self { store }
    }
}

#[async_trait]
impl LocalNetworks for DirectNetworks {
    async fn directly_connected(&self) -> Result<Vec<String>> {
        let owned = self
            .store
            .load::<OwnedTunnel>("tunnel.json")?
            .map(|t| t.interface);
        let mut result = BTreeSet::new();
        for iface in if_addrs::get_if_addrs().map_err(|_| ConnectError::new("network_changed"))? {
            if iface.is_loopback() || owned.as_ref() == Some(&iface.name) {
                continue;
            }
            match iface.addr {
                if_addrs::IfAddr::V4(addr) => {
                    if addr.ip.is_unspecified() || addr.ip.is_loopback() {
                        continue;
                    }
                    let mask = u32::from(addr.netmask);
                    let prefix = mask.leading_ones() as u8;
                    let expected = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    if mask != expected {
                        return Err(ConnectError::new("network_changed"));
                    }
                    result.insert(
                        Ipv4Net::new(addr.ip, prefix)
                            .map_err(|_| ConnectError::new("network_changed"))?
                            .trunc()
                            .to_string(),
                    );
                }
                if_addrs::IfAddr::V6(addr) => {
                    if addr.ip.is_unspecified() || addr.ip.is_loopback() {
                        continue;
                    }
                    let mask = u128::from(addr.netmask);
                    let prefix = mask.leading_ones() as u8;
                    let expected = if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    if mask != expected {
                        return Err(ConnectError::new("network_changed"));
                    }
                    result.insert(
                        Ipv6Net::new(addr.ip, prefix)
                            .map_err(|_| ConnectError::new("network_changed"))?
                            .trunc()
                            .to_string(),
                    );
                }
            }
        }
        if result.len() > 256 {
            return Err(ConnectError::new("network_changed"));
        }
        Ok(result.into_iter().collect())
    }
}

#[async_trait]
pub trait NetworkAdapter: Send + Sync {
    fn simulation(&self) -> bool;
    async fn recover(&self) -> Result<()>;
    async fn preflight(&self, plan: &ConnectionPlan) -> Result<()>;
    async fn apply(&self, plan: &ResolvedPlan, private_key: &SecretString) -> Result<()>;
    async fn remove(&self) -> Result<()>;
    async fn diagnostics(&self, plan: &ConnectionPlan) -> Result<Vec<PeerDiagnostics>>;
    async fn diagnostics_snapshot(&self, plan: &ConnectionPlan) -> Result<AdapterDiagnostics> {
        Ok(AdapterDiagnostics {
            peers: self.diagnostics(plan).await?,
            traffic: None,
        })
    }
    fn counter_epoch(&self) -> Option<Uuid> {
        None
    }
}

#[derive(Clone)]
pub struct AdapterDiagnostics {
    pub peers: Vec<PeerDiagnostics>,
    pub traffic: Option<TrafficSnapshot>,
}

pub struct DryRunAdapter {
    inventory: Option<NativeAdapter>,
}

impl DryRunAdapter {
    pub fn new(inventory: Option<NativeAdapter>) -> Self {
        Self { inventory }
    }
}

#[async_trait]
impl NetworkAdapter for DryRunAdapter {
    fn simulation(&self) -> bool {
        true
    }
    async fn recover(&self) -> Result<()> {
        Ok(())
    }
    async fn preflight(&self, plan: &ConnectionPlan) -> Result<()> {
        initial_validation(plan)?;
        if let Some(inventory) = &self.inventory {
            inventory.preflight(plan).await?;
        }
        Ok(())
    }
    async fn apply(&self, plan: &ResolvedPlan, private_key: &SecretString) -> Result<()> {
        let _rendered = render_config(plan, private_key, Platform::Linux)?;
        Ok(())
    }
    async fn remove(&self) -> Result<()> {
        Ok(())
    }
    async fn diagnostics(&self, plan: &ConnectionPlan) -> Result<Vec<PeerDiagnostics>> {
        Ok(plan
            .gateways
            .iter()
            .map(|g| PeerDiagnostics {
                vpn_id: g.vpn_id.clone(),
                last_handshake_at: None,
                rx_bytes: 0,
                tx_bytes: 0,
            })
            .collect())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedTunnel {
    platform: String,
    interface: String,
    routes: Vec<String>,
    source_address: String,
    alias: Option<String>,
}

struct NativeCounters {
    generation: u64,
    counter_epoch: Uuid,
    started_at: Instant,
    plan_hash: [u8; 32],
    previous: BTreeMap<String, (u64, u64)>,
}

pub struct NativeAdapter {
    platform: Platform,
    executor: Arc<dyn CommandExecutor>,
    store: Arc<ProtectedStore>,
    owned: Mutex<Option<OwnedTunnel>>,
    counter_generation: AtomicU64,
    counters: StdMutex<Option<NativeCounters>>,
    diagnostic_poll: Mutex<()>,
    wireguard_go: Option<PathBuf>,
    #[cfg(windows)]
    wireguard_executable: Option<PathBuf>,
}

impl NativeAdapter {
    pub fn new(
        platform: Platform,
        executor: Arc<dyn CommandExecutor>,
        store: Arc<ProtectedStore>,
        wireguard_go: Option<PathBuf>,
        _wireguard_executable: Option<PathBuf>,
    ) -> Self {
        Self {
            platform,
            executor,
            store,
            owned: Mutex::new(None),
            counter_generation: AtomicU64::new(0),
            counters: StdMutex::new(None),
            diagnostic_poll: Mutex::new(()),
            wireguard_go,
            #[cfg(windows)]
            wireguard_executable: _wireguard_executable,
        }
    }

    async fn command(
        &self,
        tool: Tool,
        args: impl IntoIterator<Item = impl Into<std::ffi::OsString>> + Send,
    ) -> Result<()> {
        let output = self.executor.execute(CommandSpec::new(tool, args)).await?;
        if !output.success {
            return Err(ConnectError::new("apply_failed"));
        }
        Ok(())
    }

    fn validate_owned(&self, owned: &OwnedTunnel) -> Result<()> {
        let valid_iface = match self.platform {
            Platform::Windows | Platform::Linux => owned.interface == self.platform.interface(),
            Platform::Macos => owned.interface == "utun" || valid_utun(&owned.interface),
        };
        if owned.platform != self.platform.as_str()
            || !valid_iface
            || owned.routes.len() > 256
            || owned.routes.iter().any(|r| r.parse::<Ipv4Net>().is_err())
        {
            return Err(ConnectError::new("storage_failed"));
        }
        let source = owned
            .source_address
            .parse::<Ipv4Net>()
            .map_err(|_| ConnectError::new("storage_failed"))?;
        if source.prefix_len() != 32
            || source.to_string() != owned.source_address
            || (self.platform == Platform::Linux
                && owned.alias.as_ref().is_none_or(|a| {
                    a.strip_prefix("linklet-connect:")
                        .is_none_or(|id| uuid::Uuid::parse_str(id).is_err())
                }))
        {
            return Err(ConnectError::new("storage_failed"));
        }
        Ok(())
    }

    async fn save_owned(&self, owned: OwnedTunnel) -> Result<()> {
        self.validate_owned(&owned)?;
        self.store.save("tunnel.json", &owned)?;
        *self.owned.lock().await = Some(owned);
        Ok(())
    }

    async fn existing_routes(&self) -> Result<Vec<ExistingRoute>> {
        match self.platform {
            Platform::Linux => {
                let rules = self
                    .executor
                    .execute(CommandSpec::new(Tool::Ip, ["-j", "-4", "rule", "show"]))
                    .await?;
                if !rules.success {
                    return Err(ConnectError::new("network_changed"));
                }
                validate_linux_rules(rules.text()?)?;
                let output = self
                    .executor
                    .execute(CommandSpec::new(
                        Tool::Ip,
                        ["-j", "-4", "route", "show", "table", "all"],
                    ))
                    .await?;
                if !output.success {
                    return Err(ConnectError::new("network_changed"));
                }
                parse_linux_routes(output.text()?)
            }
            Platform::Windows => {
                let output = self
                    .executor
                    .execute(CommandSpec::new(
                        Tool::PowerShell,
                        [
                            "-NoLogo",
                            "-NoProfile",
                            "-NonInteractive",
                            "-Command",
                            WINDOWS_ROUTES_SCRIPT,
                        ],
                    ))
                    .await?;
                if !output.success {
                    return Err(ConnectError::new("network_changed"));
                }
                parse_windows_routes(output.text()?)
            }
            Platform::Macos => {
                let output = self
                    .executor
                    .execute(CommandSpec::new(Tool::Netstat, ["-rn", "-f", "inet"]))
                    .await?;
                if !output.success {
                    return Err(ConnectError::new("network_changed"));
                }
                parse_macos_routes(output.text()?)
            }
        }
    }

    async fn ensure_absent(&self) -> Result<()> {
        if self.platform == Platform::Linux {
            let links = self.linux_links().await?;
            if links
                .iter()
                .any(|l| l.get("ifname").and_then(|v| v.as_str()) == Some("llconnect"))
            {
                return Err(ConnectError::new("cleanup_failed"));
            }
            return Ok(());
        }
        let output = match self.platform {
            Platform::Windows => {
                self.executor
                    .execute(CommandSpec::new(
                        Tool::Sc,
                        ["query", "WireGuardTunnel$LinkletConnect"],
                    ))
                    .await?
            }
            Platform::Linux => {
                self.executor
                    .execute(CommandSpec::new(
                        Tool::Ip,
                        ["-j", "link", "show", "dev", "llconnect"],
                    ))
                    .await?
            }
            Platform::Macos => {
                self.executor
                    .execute(CommandSpec::new(
                        Tool::Launchctl,
                        ["print", "system/com.linklet.connect.tunnel"],
                    ))
                    .await?
            }
        };
        let absent = match self.platform {
            Platform::Windows => {
                !output.success
                    && output
                        .text()?
                        .split(|c: char| !c.is_ascii_digit())
                        .any(|v| v == "1060")
            }
            Platform::Linux | Platform::Macos => !output.success,
        };
        if !absent {
            return Err(ConnectError::new("cleanup_failed"));
        }
        Ok(())
    }

    async fn linux_links(&self) -> Result<Vec<serde_json::Value>> {
        let output = self
            .executor
            .execute(CommandSpec::new(Tool::Ip, ["-j", "link", "show"]))
            .await?;
        if !output.success {
            return Err(ConnectError::new("cleanup_failed"));
        }
        let links: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout)
            .map_err(|_| ConnectError::new("cleanup_failed"))?;
        if links.len() > 4096 {
            return Err(ConnectError::new("cleanup_failed"));
        }
        Ok(links)
    }

    async fn owned_present(&self, owned: &OwnedTunnel) -> Result<Option<String>> {
        match self.platform {
            Platform::Linux => {
                let links = self.linux_links().await?;
                let alias = owned
                    .alias
                    .as_deref()
                    .ok_or_else(|| ConnectError::new("cleanup_failed"))?;
                if let Some(link) = links
                    .iter()
                    .find(|l| l.get("ifalias").and_then(|v| v.as_str()) == Some(alias))
                {
                    let name = link
                        .get("ifname")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| ConnectError::new("cleanup_failed"))?;
                    if name.is_empty()
                        || name.len() > 15
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                        || name.starts_with('-')
                    {
                        return Err(ConnectError::new("cleanup_failed"));
                    }
                    return Ok(Some(name.to_owned()));
                }
                if links.iter().any(|l| {
                    l.get("ifname").and_then(|v| v.as_str()) == Some(owned.interface.as_str())
                }) {
                    return Err(ConnectError::new("cleanup_failed"));
                }
                Ok(None)
            }
            Platform::Windows => {
                #[cfg(windows)]
                {
                    use windows_service::{
                        service::ServiceAccess,
                        service_manager::{ServiceManager, ServiceManagerAccess},
                    };
                    let manager =
                        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
                            .map_err(|_| ConnectError::new("cleanup_failed"))?;
                    let service = match manager.open_service(
                        "WireGuardTunnel$LinkletConnect",
                        ServiceAccess::QUERY_CONFIG,
                    ) {
                        Ok(service) => service,
                        Err(windows_service::Error::Winapi(error))
                            if error.raw_os_error() == Some(1060) =>
                        {
                            return Ok(None);
                        }
                        Err(_) => return Err(ConnectError::new("cleanup_failed")),
                    };
                    let config = service
                        .query_config()
                        .map_err(|_| ConnectError::new("cleanup_failed"))?;
                    let executable = self
                        .wireguard_executable
                        .as_ref()
                        .ok_or_else(|| ConnectError::new("cleanup_failed"))?;
                    if !windows_service_matches(
                        config.executable_path.as_os_str(),
                        executable,
                        &self.store.private_dir().join("LinkletConnect.conf.dpapi"),
                    )? {
                        return Err(ConnectError::new("cleanup_failed"));
                    }
                    Ok(Some(owned.interface.clone()))
                }
                #[cfg(not(windows))]
                Err(ConnectError::new("unsupported_plan"))
            }
            Platform::Macos => {
                let output = self
                    .executor
                    .execute(CommandSpec::new(
                        Tool::Launchctl,
                        ["print", "system/com.linklet.connect.tunnel"],
                    ))
                    .await?;
                if !output.success {
                    return Ok(None);
                }
                let program = self
                    .wireguard_go
                    .as_ref()
                    .ok_or_else(|| ConnectError::new("cleanup_failed"))?;
                if !macos_job_matches(
                    output.text()?,
                    program,
                    &self.store.private_dir().join("llconnect.name"),
                ) {
                    return Err(ConnectError::new("cleanup_failed"));
                }
                Ok(Some(owned.interface.clone()))
            }
        }
    }

    async fn apply_inner(&self, plan: &ResolvedPlan, config_path: PathBuf) -> Result<()> {
        let source = plan.plan.client_tunnel_address.clone();
        let source_ip = source
            .split('/')
            .next()
            .ok_or_else(|| ConnectError::new("invalid_plan"))?
            .to_owned();
        let routes: BTreeSet<_> = plan
            .plan
            .gateways
            .iter()
            .flat_map(|g| g.routes.iter().cloned())
            .collect();
        let mut owned = OwnedTunnel {
            platform: self.platform.as_str().to_owned(),
            interface: self.platform.interface().to_owned(),
            routes: Vec::new(),
            source_address: source.clone(),
            alias: if self.platform == Platform::Linux {
                Some(format!("linklet-connect:{}", uuid::Uuid::new_v4()))
            } else {
                None
            },
        };
        self.ensure_absent().await?;
        match self.platform {
            Platform::Windows => {
                owned.routes = routes.iter().cloned().collect();
                self.save_owned(owned.clone()).await?;
                #[cfg(windows)]
                {
                    use windows_service::{
                        service::{ServiceAccess, ServiceState},
                        service_manager::{ServiceManager, ServiceManagerAccess},
                    };
                    let executable = self
                        .wireguard_executable
                        .as_ref()
                        .ok_or_else(|| ConnectError::new("configuration_invalid"))?;
                    let info = windows_tunnel_service(executable.clone(), config_path)?;
                    let manager = ServiceManager::local_computer(
                        None::<&str>,
                        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
                    )
                    .map_err(|_| ConnectError::new("apply_failed"))?;
                    let service = manager
                        .create_service(
                            &info,
                            ServiceAccess::START
                                | ServiceAccess::QUERY_STATUS
                                | ServiceAccess::DELETE,
                        )
                        .map_err(|_| ConnectError::new("apply_failed"))?;
                    if plan.plan.expires_at <= Utc::now() {
                        let _ = service.delete();
                        return Err(ConnectError::new("authorization_expired"));
                    }
                    service
                        .start::<&str>(&[])
                        .map_err(|_| ConnectError::new("apply_failed"))?;
                    if service
                        .query_status()
                        .map_err(|_| ConnectError::new("apply_failed"))?
                        .current_state
                        == ServiceState::Stopped
                    {
                        return Err(ConnectError::new("apply_failed"));
                    }
                }
                #[cfg(not(windows))]
                return Err(ConnectError::new("unsupported_plan"));
            }
            Platform::Linux => {
                self.save_owned(owned.clone()).await?;
                let alias = owned
                    .alias
                    .as_ref()
                    .ok_or_else(|| ConnectError::new("apply_failed"))?;
                self.command(
                    Tool::Ip,
                    [
                        "link",
                        "add",
                        "dev",
                        "llconnect",
                        "alias",
                        alias,
                        "type",
                        "wireguard",
                    ],
                )
                .await?;
                self.command(
                    Tool::Ip,
                    [
                        "address",
                        "add",
                        &source,
                        "dev",
                        "llconnect",
                        "noprefixroute",
                    ],
                )
                .await?;
                self.command(
                    Tool::Wg,
                    [
                        std::ffi::OsString::from("setconf"),
                        "llconnect".into(),
                        config_path.into_os_string(),
                    ],
                )
                .await?;
                self.command(
                    Tool::Ip,
                    ["link", "set", "dev", "llconnect", "mtu", "1420", "up"],
                )
                .await?;
                for route in &routes {
                    self.command(
                        Tool::Ip,
                        [
                            "route",
                            "add",
                            route,
                            "dev",
                            "llconnect",
                            "src",
                            &source_ip,
                            "proto",
                            "static",
                        ],
                    )
                    .await?;
                    owned.routes.push(route.clone());
                    self.save_owned(owned.clone()).await?;
                }
            }
            Platform::Macos => {
                let wireguard_go = self
                    .wireguard_go
                    .as_ref()
                    .ok_or_else(|| ConnectError::new("configuration_invalid"))?;
                let name_path = self.store.write_tool_file("llconnect.name", b"")?;
                let plist = launchd_plist(wireguard_go, &name_path)?;
                let plist_path = self
                    .store
                    .write_tool_file("com.linklet.connect.tunnel.plist", plist.as_bytes())?;
                self.command(
                    Tool::Launchctl,
                    [
                        "bootstrap".into(),
                        "system".into(),
                        plist_path.into_os_string(),
                    ],
                )
                .await?;
                self.save_owned(owned.clone()).await?;
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    let data = self
                        .store
                        .read_tool_file("llconnect.name")?
                        .ok_or_else(|| ConnectError::new("apply_failed"))?;
                    let name = std::str::from_utf8(&data)
                        .map_err(|_| ConnectError::new("apply_failed"))?
                        .trim();
                    if valid_utun(name) {
                        owned.interface = name.to_owned();
                        break;
                    }
                    if tokio::time::Instant::now() >= deadline {
                        return Err(ConnectError::new("apply_failed"));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                self.save_owned(owned.clone()).await?;
                self.command(
                    Tool::Wg,
                    [
                        "setconf".into(),
                        owned.interface.clone().into(),
                        config_path.into_os_string(),
                    ],
                )
                .await?;
                self.command(
                    Tool::Ifconfig,
                    [&owned.interface, "inet", &source, &source_ip, "alias"],
                )
                .await?;
                self.command(Tool::Ifconfig, [&owned.interface, "mtu", "1420", "up"])
                    .await?;
                for route in &routes {
                    self.command(
                        Tool::Route,
                        ["-n", "add", "-inet", route, "-interface", &owned.interface],
                    )
                    .await?;
                    owned.routes.push(route.clone());
                    self.save_owned(owned.clone()).await?;
                }
            }
        }
        if self.platform != Platform::Windows {
            self.store.remove("candidate.conf")?;
        }
        Ok(())
    }
}

#[async_trait]
impl NetworkAdapter for NativeAdapter {
    fn simulation(&self) -> bool {
        false
    }

    async fn recover(&self) -> Result<()> {
        let owned = self.store.load::<OwnedTunnel>("tunnel.json")?;
        if let Some(ref owned) = owned {
            self.validate_owned(owned)?;
        }
        *self.owned.lock().await = owned;
        self.remove().await
    }

    async fn preflight(&self, plan: &ConnectionPlan) -> Result<()> {
        initial_validation(plan)?;
        let owned = self.owned.lock().await.clone();
        let mut owned_routes = Vec::new();
        if let Some(owned) = &owned {
            if self.owned_present(owned).await?.is_none() {
                return Err(ConnectError::new("network_changed"));
            }
            owned_routes = owned.routes.clone();
            owned_routes.push(owned.source_address.clone());
        }
        let routes = self.existing_routes().await?;
        check_existing_routes(
            plan,
            &routes,
            owned
                .as_ref()
                .map(|o| (o.interface.as_str(), owned_routes.as_slice())),
        )
    }

    async fn apply(&self, plan: &ResolvedPlan, private_key: &SecretString) -> Result<()> {
        if self.owned.lock().await.is_some() {
            return Err(ConnectError::new("apply_failed"));
        }
        let config = render_config(plan, private_key, self.platform)?;
        let path = if self.platform == Platform::Windows {
            self.store.write_windows_tunnel_config(config.as_bytes())?
        } else {
            self.store
                .write_tool_file("candidate.conf", config.as_bytes())?
        };
        let result = self.apply_inner(plan, path).await;
        if result.is_err() {
            let cleanup = self.remove().await;
            if cleanup.is_err() {
                return Err(ConnectError::new("cleanup_failed"));
            }
            self.store.remove("candidate.conf")?;
            self.store.remove("LinkletConnect.conf.dpapi")?;
        } else if let Ok(plan_hash) = semantic_plan_hash(&plan.plan)
            && let Ok(mut counters) = self.counters.lock()
        {
            *counters = Some(NativeCounters {
                generation: self.counter_generation.load(Ordering::SeqCst),
                counter_epoch: Uuid::new_v4(),
                started_at: Instant::now(),
                plan_hash,
                previous: BTreeMap::new(),
            });
        }
        result
    }

    async fn remove(&self) -> Result<()> {
        // Invalidate reads immediately; cleanup never waits for a diagnostic subprocess/lock.
        self.counter_generation.fetch_add(1, Ordering::SeqCst);
        let Some(owned) = self.owned.lock().await.clone() else {
            return Ok(());
        };
        self.validate_owned(&owned)?;
        let present = self.owned_present(&owned).await?;
        match self.platform {
            Platform::Windows => {
                if present.is_some() {
                    let _ = self
                        .executor
                        .execute(CommandSpec::new(
                            Tool::Wireguard,
                            ["/uninstalltunnelservice", "LinkletConnect"],
                        ))
                        .await?;
                }
            }
            Platform::Linux => {
                if let Some(name) = &present {
                    self.command(Tool::Ip, ["link", "delete", "dev", name])
                        .await?;
                }
            }
            Platform::Macos => {
                let existing = self.existing_routes().await?;
                for route in &owned.routes {
                    if existing.iter().any(|r| {
                        r.interface == owned.interface && r.destination.to_string() == *route
                    }) {
                        let _ = self
                            .executor
                            .execute(CommandSpec::new(
                                Tool::Route,
                                [
                                    "-n",
                                    "delete",
                                    "-inet",
                                    route,
                                    "-interface",
                                    &owned.interface,
                                ],
                            ))
                            .await?;
                    }
                }
                if present.is_some() {
                    let _ = self
                        .executor
                        .execute(CommandSpec::new(
                            Tool::Launchctl,
                            ["bootout", "system/com.linklet.connect.tunnel"],
                        ))
                        .await?;
                }
            }
        }
        if self.owned_present(&owned).await?.is_some() {
            return Err(ConnectError::new("cleanup_failed"));
        }
        if self.platform == Platform::Macos && owned.interface != "utun" {
            let output = self
                .executor
                .execute(CommandSpec::new(Tool::Ifconfig, [&owned.interface]))
                .await?;
            if output.success {
                return Err(ConnectError::new("cleanup_failed"));
            }
        }
        for name in [
            "tunnel.json",
            "candidate.conf",
            "LinkletConnect.conf.dpapi",
            "llconnect.name",
            "com.linklet.connect.tunnel.plist",
        ] {
            self.store.remove(name)?;
        }
        *self.owned.lock().await = None;
        Ok(())
    }

    async fn diagnostics(&self, plan: &ConnectionPlan) -> Result<Vec<PeerDiagnostics>> {
        Ok(self.diagnostics_snapshot(plan).await?.peers)
    }

    fn counter_epoch(&self) -> Option<Uuid> {
        let counters = self.counters.try_lock().ok()?;
        counters.as_ref().and_then(|counters| {
            (counters.generation == self.counter_generation.load(Ordering::SeqCst))
                .then_some(counters.counter_epoch)
        })
    }

    async fn diagnostics_snapshot(&self, plan: &ConnectionPlan) -> Result<AdapterDiagnostics> {
        let _poll = self
            .diagnostic_poll
            .try_lock()
            .map_err(|_| ConnectError::new("diagnostics_unavailable"))?;
        let generation = self.counter_generation.load(Ordering::SeqCst);
        let plan_hash =
            semantic_plan_hash(plan).map_err(|_| ConnectError::new("diagnostics_unavailable"))?;
        let epoch = {
            let counters = self
                .counters
                .lock()
                .map_err(|_| ConnectError::new("diagnostics_unavailable"))?;
            let counters = counters
                .as_ref()
                .filter(|c| c.generation == generation && c.plan_hash == plan_hash)
                .ok_or_else(|| ConnectError::new("diagnostics_unavailable"))?;
            counters.counter_epoch
        };
        let owned = self
            .owned
            .lock()
            .await
            .clone()
            .ok_or_else(|| ConnectError::new("diagnostics_unavailable"))?;
        let handshakes = self
            .executor
            .execute(CommandSpec::new(
                Tool::Wg,
                ["show", &owned.interface, "latest-handshakes"],
            ))
            .await?;
        let transfer = self
            .executor
            .execute(CommandSpec::new(
                Tool::Wg,
                ["show", &owned.interface, "transfer"],
            ))
            .await?;
        if !handshakes.success || !transfer.success {
            return Err(ConnectError::new("diagnostics_unavailable"));
        }
        let sampled_at = Utc::now();
        let sampled_tick = Instant::now();
        let peers = parse_diagnostics(plan, handshakes.text()?, transfer.text()?)?;
        let plan_id = Uuid::parse_str(&plan.plan_id)
            .map_err(|_| ConnectError::new("diagnostics_unavailable"))?;
        let traffic_peers = peers
            .iter()
            .map(|peer| {
                Ok(PeerTraffic {
                    vpn_id: Uuid::parse_str(&peer.vpn_id)
                        .map_err(|_| ConnectError::new("diagnostics_unavailable"))?,
                    last_handshake_at: peer.last_handshake_at,
                    rx_bytes: peer.rx_bytes.to_string(),
                    tx_bytes: peer.tx_bytes.to_string(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut counters = self
            .counters
            .lock()
            .map_err(|_| ConnectError::new("diagnostics_unavailable"))?;
        let counters = counters
            .as_mut()
            .filter(|c| {
                c.generation == generation
                    && c.counter_epoch == epoch
                    && generation == self.counter_generation.load(Ordering::SeqCst)
                    && plan.expires_at > Utc::now()
            })
            .ok_or_else(|| ConnectError::new("diagnostics_unavailable"))?;
        if peers.iter().any(|peer| {
            counters
                .previous
                .get(&peer.vpn_id)
                .is_some_and(|(rx, tx)| peer.rx_bytes < *rx || peer.tx_bytes < *tx)
        }) {
            counters.counter_epoch = Uuid::new_v4();
            counters.started_at = sampled_tick;
        }
        let tick_ms = sampled_tick
            .saturating_duration_since(counters.started_at)
            .as_millis();
        if tick_ms > u128::from(MAX_SAMPLE_TICK_MS) {
            return Err(ConnectError::new("diagnostics_unavailable"));
        }
        let traffic = TrafficSnapshot {
            schema_version: 1,
            plan_id,
            counter_epoch: counters.counter_epoch,
            sampled_at,
            sample_tick_ms: tick_ms as u64,
            peers: traffic_peers,
        };
        if !traffic.valid_for_plan(&plan.plan_id) {
            return Err(ConnectError::new("diagnostics_unavailable"));
        }
        counters.previous = peers
            .iter()
            .map(|peer| (peer.vpn_id.clone(), (peer.rx_bytes, peer.tx_bytes)))
            .collect();
        Ok(AdapterDiagnostics {
            peers,
            traffic: Some(traffic),
        })
    }
}

fn initial_validation(plan: &ConnectionPlan) -> Result<()> {
    validate_connection_plan(plan, Utc::now()).map_err(|_| ConnectError::new("invalid_plan"))?;
    validate_initial_adapter(plan).map_err(|_| ConnectError::new("unsupported_plan"))
}

pub fn render_config(
    plan: &ResolvedPlan,
    key: &SecretString,
    platform: Platform,
) -> Result<Zeroizing<String>> {
    initial_validation(&plan.plan)?;
    validate_wg_key(key.expose())?;
    if plan.endpoints.len() != plan.plan.gateways.len() {
        return Err(ConnectError::new("invalid_plan"));
    }
    let mut config = Zeroizing::new(format!("[Interface]\nPrivateKey = {}\n", key.expose()));
    if platform == Platform::Windows {
        config.push_str(&format!("Address = {}\n", plan.plan.client_tunnel_address));
    }
    for gateway in &plan.plan.gateways {
        let endpoint = plan
            .endpoints
            .get(&gateway.vpn_id)
            .ok_or_else(|| ConnectError::new("invalid_plan"))?;
        let source = plan
            .plan
            .client_tunnel_address
            .parse::<Ipv4Net>()
            .map_err(|_| ConnectError::new("invalid_plan"))?;
        if endpoint.ip().is_unspecified()
            || endpoint.ip().is_multicast()
            || endpoint.ip().is_loopback()
            || *endpoint.ip() == Ipv4Addr::BROADCAST
            || *endpoint.ip() == source.addr()
            || route_contains_ip(&plan.plan, *endpoint.ip())
            || endpoint.port() == 0
        {
            return Err(ConnectError::new("invalid_plan"));
        }
        config.push_str(&format!(
            "\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\nEndpoint = {}\nPersistentKeepalive = 25\n",
            gateway.server_public_key,
            gateway.routes.join(", "),
            endpoint
        ));
    }
    Ok(config)
}

pub fn parse_diagnostics(
    plan: &ConnectionPlan,
    handshakes: &str,
    transfers: &str,
) -> Result<Vec<PeerDiagnostics>> {
    let mut ids = BTreeSet::new();
    if plan.gateways.is_empty()
        || plan.gateways.len() > MAX_TRAFFIC_PEERS
        || plan.gateways.iter().any(|gateway| {
            Uuid::parse_str(&gateway.vpn_id).is_err() || !ids.insert(gateway.vpn_id.as_str())
        })
    {
        return Err(ConnectError::new("diagnostics_unavailable"));
    }
    let mut times = BTreeMap::new();
    let mut bytes = BTreeMap::new();
    for line in handshakes.lines().filter(|v| !v.is_empty()) {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() != 2
            || times.len() >= MAX_TRAFFIC_PEERS
            || times.contains_key(fields[0])
            || !valid_u64_decimal(fields[1])
        {
            return Err(ConnectError::new("diagnostics_unavailable"));
        }
        let time = fields[1]
            .parse::<i64>()
            .map_err(|_| ConnectError::new("diagnostics_unavailable"))?;
        if time < 0 {
            return Err(ConnectError::new("diagnostics_unavailable"));
        }
        times.insert(
            fields[0],
            if time == 0 {
                None
            } else {
                Some(
                    DateTime::from_timestamp(time, 0)
                        .ok_or_else(|| ConnectError::new("diagnostics_unavailable"))?,
                )
            },
        );
    }
    for line in transfers.lines().filter(|v| !v.is_empty()) {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() != 3
            || bytes.len() >= MAX_TRAFFIC_PEERS
            || bytes.contains_key(fields[0])
            || !valid_u64_decimal(fields[1])
            || !valid_u64_decimal(fields[2])
        {
            return Err(ConnectError::new("diagnostics_unavailable"));
        }
        let rx = fields[1]
            .parse::<u64>()
            .map_err(|_| ConnectError::new("diagnostics_unavailable"))?;
        let tx = fields[2]
            .parse::<u64>()
            .map_err(|_| ConnectError::new("diagnostics_unavailable"))?;
        bytes.insert(fields[0], (rx, tx));
    }
    if times.len() != plan.gateways.len() || bytes.len() != plan.gateways.len() {
        return Err(ConnectError::new("diagnostics_unavailable"));
    }
    plan.gateways
        .iter()
        .map(|g| {
            let time = times
                .get(g.server_public_key.as_str())
                .ok_or_else(|| ConnectError::new("diagnostics_unavailable"))?;
            let (rx_bytes, tx_bytes) = *bytes
                .get(g.server_public_key.as_str())
                .ok_or_else(|| ConnectError::new("diagnostics_unavailable"))?;
            Ok(PeerDiagnostics {
                vpn_id: g.vpn_id.clone(),
                last_handshake_at: *time,
                rx_bytes,
                tx_bytes,
            })
        })
        .collect()
}

#[derive(Clone, Debug)]
pub struct ExistingRoute {
    pub destination: Ipv4Net,
    pub interface: String,
}

pub fn parse_linux_routes(text: &str) -> Result<Vec<ExistingRoute>> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|_| ConnectError::new("network_changed"))?;
    let routes = value
        .as_array()
        .ok_or_else(|| ConnectError::new("network_changed"))?;
    routes
        .iter()
        .filter(|v| v.get("dst").and_then(|v| v.as_str()) != Some("default"))
        .map(|v| {
            let destination = v
                .get("dst")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ConnectError::new("network_changed"))?;
            let interface = v.get("dev").and_then(|v| v.as_str()).unwrap_or("");
            Ok(ExistingRoute {
                destination: parse_v4_route(destination)?,
                interface: interface.to_owned(),
            })
        })
        .collect()
}

pub fn parse_windows_routes(text: &str) -> Result<Vec<ExistingRoute>> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|_| ConnectError::new("network_changed"))?;
    let entries: Vec<_> = match &value {
        serde_json::Value::Array(v) => v.iter().collect(),
        serde_json::Value::Object(_) => vec![&value],
        serde_json::Value::Null => vec![],
        _ => return Err(ConnectError::new("network_changed")),
    };
    entries
        .iter()
        .map(|v| {
            let destination = v
                .get("DestinationPrefix")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ConnectError::new("network_changed"))?;
            let interface = v
                .get("InterfaceAlias")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ConnectError::new("network_changed"))?;
            Ok(ExistingRoute {
                destination: parse_v4_route(destination)?,
                interface: interface.to_owned(),
            })
        })
        .collect()
}

pub fn parse_macos_routes(text: &str) -> Result<Vec<ExistingRoute>> {
    let mut result = Vec::new();
    let mut interface_column = None;
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.first() == Some(&"Destination") {
            interface_column = fields.iter().position(|v| *v == "Netif");
            continue;
        }
        let Some(column) = interface_column else {
            continue;
        };
        if fields.is_empty() || fields[0] == "default" {
            continue;
        }
        if fields.len() <= column {
            return Err(ConnectError::new("network_changed"));
        }
        let value = fields[0];
        let (address, prefix) = value
            .split_once('/')
            .map_or((value, None), |(a, p)| (a, Some(p)));
        let mut octets: Vec<_> = address.split('.').collect();
        if octets.is_empty() || octets.len() > 4 {
            return Err(ConnectError::new("network_changed"));
        }
        let inferred_prefix = octets.len() * 8;
        while octets.len() < 4 {
            octets.push("0");
        }
        let destination = format!(
            "{}/{}",
            octets.join("."),
            prefix.map_or_else(|| inferred_prefix.to_string(), str::to_owned)
        );
        result.push(ExistingRoute {
            destination: parse_v4_route(&destination)?,
            interface: fields[column].to_owned(),
        });
    }
    if interface_column.is_none() {
        return Err(ConnectError::new("network_changed"));
    }
    Ok(result)
}

fn parse_v4_route(value: &str) -> Result<Ipv4Net> {
    let value = if value.contains('/') {
        value.to_owned()
    } else {
        format!("{value}/32")
    };
    value
        .parse::<Ipv4Net>()
        .map(|v| v.trunc())
        .map_err(|_| ConnectError::new("network_changed"))
}

pub fn check_existing_routes(
    plan: &ConnectionPlan,
    existing: &[ExistingRoute],
    owned: Option<(&str, &[String])>,
) -> Result<()> {
    if existing.len() > 8192 {
        return Err(ConnectError::new("network_changed"));
    }
    let mut conflicts = BTreeSet::new();
    let source = plan
        .client_tunnel_address
        .parse::<Ipv4Net>()
        .map_err(|_| ConnectError::new("invalid_plan"))?;
    for route in existing {
        if route.destination.prefix_len() == 0
            || owned.is_some_and(|(iface, routes)| {
                iface == route.interface
                    && routes.iter().any(|r| *r == route.destination.to_string())
            })
        {
            continue;
        }
        let target: IpNet = route.destination.into();
        if target.contains(&IpAddr::V4(source.addr())) {
            conflicts.insert(route.destination.to_string());
        }
        for desired in plan.gateways.iter().flat_map(|g| &g.routes) {
            let desired = desired
                .parse::<Ipv4Net>()
                .map_err(|_| ConnectError::new("invalid_plan"))?;
            if route.destination.contains(&desired.network())
                || desired.contains(&route.destination.network())
            {
                conflicts.insert(route.destination.to_string());
            }
        }
    }
    if !conflicts.is_empty() {
        return Err(ConnectError::conflicts(
            conflicts.into_iter().take(64).collect(),
        ));
    }
    Ok(())
}

pub fn valid_utun(value: &str) -> bool {
    value
        .strip_prefix("utun")
        .is_some_and(|v| !v.is_empty() && v.len() <= 5 && v.bytes().all(|b| b.is_ascii_digit()))
}

pub fn launchd_plist(executable: &std::path::Path, name_file: &std::path::Path) -> Result<String> {
    fn xml(value: &str) -> String {
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    }
    let executable = executable
        .to_str()
        .ok_or_else(|| ConnectError::new("configuration_invalid"))?;
    let name_file = name_file
        .to_str()
        .ok_or_else(|| ConnectError::new("configuration_invalid"))?;
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>com.linklet.connect.tunnel</string><key>ProgramArguments</key><array><string>{}</string><string>-f</string><string>utun</string></array><key>EnvironmentVariables</key><dict><key>WG_TUN_NAME_FILE</key><string>{}</string></dict><key>RunAtLoad</key><true/><key>KeepAlive</key><false/><key>Umask</key><integer>63</integer></dict></plist>\n",
        xml(executable),
        xml(name_file)
    ))
}

#[cfg(windows)]
pub fn windows_tunnel_service(
    executable: PathBuf,
    config_path: PathBuf,
) -> Result<windows_service::service::ServiceInfo> {
    if !config_path.is_absolute()
        || config_path.file_name().and_then(|v| v.to_str()) != Some("LinkletConnect.conf.dpapi")
    {
        return Err(ConnectError::new("configuration_invalid"));
    }
    use windows_service::service::{
        ServiceDependency, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceType,
    };
    Ok(ServiceInfo {
        name: "WireGuardTunnel$LinkletConnect".into(),
        display_name: "Linklet Connect Tunnel".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::OnDemand,
        error_control: ServiceErrorControl::Normal,
        executable_path: executable,
        launch_arguments: vec!["/tunnelservice".into(), config_path.into_os_string()],
        dependencies: vec![
            ServiceDependency::Service("Nsi".into()),
            ServiceDependency::Service("TcpIp".into()),
        ],
        account_name: None,
        account_password: None,
    })
}

pub fn validate_linux_rules(text: &str) -> Result<()> {
    let rules: Vec<serde_json::Value> =
        serde_json::from_str(text).map_err(|_| ConnectError::new("network_changed"))?;
    if rules.len() != 3 {
        return Err(ConnectError::new("network_changed"));
    }
    let mut seen = BTreeSet::new();
    for rule in rules {
        let rule = rule
            .as_object()
            .ok_or_else(|| ConnectError::new("network_changed"))?;
        if rule.keys().any(|k| {
            !matches!(
                k.as_str(),
                "priority" | "src" | "from" | "table" | "protocol"
            )
        }) || rule.get("src").is_some_and(|v| v != "all")
            || rule.get("from").is_some_and(|v| v != "all")
        {
            return Err(ConnectError::new("network_changed"));
        }
        let priority = rule
            .get("priority")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| ConnectError::new("network_changed"))?;
        let expected = match priority {
            0 => ("local", 255),
            32766 => ("main", 254),
            32767 => ("default", 253),
            _ => return Err(ConnectError::new("network_changed")),
        };
        let table = rule
            .get("table")
            .ok_or_else(|| ConnectError::new("network_changed"))?;
        if table.as_str() != Some(expected.0) && table.as_u64() != Some(expected.1)
            || !seen.insert(priority)
        {
            return Err(ConnectError::new("network_changed"));
        }
    }
    Ok(())
}

pub fn macos_job_matches(
    text: &str,
    executable: &std::path::Path,
    name_file: &std::path::Path,
) -> bool {
    let Some(executable) = executable.to_str() else {
        return false;
    };
    let Some(name_file) = name_file.to_str() else {
        return false;
    };
    let programs: Vec<_> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("program = "))
        .collect();
    let names: Vec<_> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("WG_TUN_NAME_FILE => "))
        .collect();
    programs.len() == 1
        && programs[0].trim_matches('"') == executable
        && names.len() == 1
        && names[0].trim_matches('"') == name_file
        && text.lines().any(|l| l.trim() == "-f")
        && text.lines().any(|l| l.trim() == "utun")
}

#[cfg(windows)]
pub fn windows_service_matches(
    command_line: &std::ffi::OsStr,
    executable: &std::path::Path,
    config: &std::path::Path,
) -> Result<bool> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::{Foundation::LocalFree, UI::Shell::CommandLineToArgvW};
    let wide: Vec<_> = command_line
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut argc = 0;
    // SAFETY: Windows returns a counted argv allocation; it is copied and freed once.
    let args = unsafe {
        let raw = CommandLineToArgvW(wide.as_ptr(), &mut argc);
        if raw.is_null() || !(0..=8).contains(&argc) {
            if !raw.is_null() {
                LocalFree(raw.cast());
            }
            return Err(ConnectError::new("cleanup_failed"));
        }
        let mut args = Vec::new();
        for index in 0..argc as usize {
            let string = *raw.add(index);
            let mut len = 0;
            while *string.add(len) != 0 {
                len += 1;
            }
            args.push(std::ffi::OsString::from_wide(std::slice::from_raw_parts(
                string, len,
            )));
        }
        LocalFree(raw.cast());
        args
    };
    if args.len() != 3 || args[1] != "/tunnelservice" {
        return Ok(false);
    }
    let actual_exe =
        std::fs::canonicalize(&args[0]).map_err(|_| ConnectError::new("cleanup_failed"))?;
    let actual_config =
        std::fs::canonicalize(&args[2]).map_err(|_| ConnectError::new("cleanup_failed"))?;
    Ok(actual_exe
        == std::fs::canonicalize(executable).map_err(|_| ConnectError::new("cleanup_failed"))?
        && actual_config
            == std::fs::canonicalize(config).map_err(|_| ConnectError::new("cleanup_failed"))?)
}

pub fn route_contains_ip(plan: &ConnectionPlan, ip: Ipv4Addr) -> bool {
    plan.gateways
        .iter()
        .flat_map(|g| &g.routes)
        .any(|r| r.parse::<Ipv4Net>().is_ok_and(|r| r.contains(&ip)))
}
