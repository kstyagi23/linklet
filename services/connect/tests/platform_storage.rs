mod common;

#[cfg(windows)]
use std::path::PathBuf;
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use common::*;
use linklet_connect::{
    Result,
    adapter::{
        ExistingRoute, NativeAdapter, NetworkAdapter, ResolvedPlan, check_existing_routes,
        launchd_plist, macos_job_matches, parse_diagnostics, parse_linux_routes,
        parse_macos_routes, parse_windows_routes, render_config, valid_utun, validate_linux_rules,
    },
    command::{
        CommandExecutor, CommandOutput, CommandSpec, SystemExecutor, Tool, generate_key,
        validate_executable,
    },
    config::{BackendConfig, Platform, default_token_path_for},
    model::{ConnectionState, SecretString, SelectRequest},
    service::Service,
    store::{ProtectedStore, read_ipc_token},
};
use tokio::sync::{Mutex, Notify};
use zeroize::Zeroizing;

fn resolved() -> ResolvedPlan {
    let signed = plan(vec![id(21)], 1, 50);
    ResolvedPlan {
        endpoints: BTreeMap::from([(id(31), "203.0.113.10:51820".parse().unwrap())]),
        plan: signed.plan,
    }
}

#[test]
fn only_windows_raw_config_has_one_shared_address_and_no_shell_fields() {
    let mut resolved = resolved();
    let mut peer = resolved.plan.gateways[0].clone();
    peer.vpn_id = id(32);
    peer.worker_id = id(42);
    peer.server_public_key =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [10u8; 32]);
    peer.routes = vec!["10.60.0.0/16".to_owned()];
    peer.resources[0].destination = peer.routes[0].clone();
    resolved.plan.gateways.push(peer);
    resolved
        .endpoints
        .insert(id(32), "203.0.113.11:51820".parse().unwrap());
    for platform in [Platform::Linux, Platform::Macos, Platform::Windows] {
        let config = render_config(&resolved, &SecretString::new(private_key()), platform).unwrap();
        assert_eq!(config.matches("[Interface]").count(), 1);
        assert_eq!(config.matches("[Peer]").count(), 2);
        assert_eq!(
            config.matches("Address = ").count(),
            usize::from(platform == Platform::Windows)
        );
        assert!(!config.contains("PostUp"));
        assert!(!config.contains("DNS"));
        assert!(!config.contains("PresharedKey"));
    }
}

#[test]
fn unsupported_dns_ipv6_default_and_command_injection_fail_closed() {
    for case in 0..5 {
        let mut resolved = resolved();
        match case {
            0 => resolved.plan.gateways[0].dns.push(linklet_core::DnsRule {
                suffix: "private.example".to_owned(),
                servers: vec!["10.50.0.53".to_owned()],
            }),
            1 => {
                resolved.plan.gateways[0].routes = vec!["2001:db8::/64".to_owned()];
                resolved.plan.gateways[0].resources[0].destination = "2001:db8::/64".to_owned();
            }
            2 => {
                resolved.plan.gateways[0].routes = vec!["0.0.0.0/0".to_owned()];
                resolved.plan.gateways[0].resources[0].destination = "0.0.0.0/0".to_owned();
            }
            3 => resolved.plan.gateways[0].server_public_key = "key\nPostUp=whoami".to_owned(),
            4 => resolved.plan.gateways[0].endpoint = "203.0.113.10:51820 & whoami".to_owned(),
            _ => unreachable!(),
        }
        assert!(
            render_config(
                &resolved,
                &SecretString::new(private_key()),
                Platform::Linux
            )
            .is_err()
        );
    }
    let mut resolved = resolved();
    resolved
        .endpoints
        .insert(id(31), "10.50.0.1:51820".parse().unwrap());
    assert!(
        render_config(
            &resolved,
            &SecretString::new(private_key()),
            Platform::Windows
        )
        .is_err()
    );
}

#[test]
fn diagnostics_never_use_dump_and_keep_zero_handshake_distinct_from_bytes() {
    let resolved = resolved();
    let key = &resolved.plan.gateways[0].server_public_key;
    let parsed = parse_diagnostics(
        &resolved.plan,
        &format!("{key}\t0\n"),
        &format!("{key}\t123\t456\n"),
    )
    .unwrap();
    assert_eq!(parsed[0].last_handshake_at, None);
    assert_eq!(parsed[0].rx_bytes, 123);
    assert_eq!(parsed[0].tx_bytes, 456);
    assert!(
        parse_diagnostics(
            &resolved.plan,
            &format!("{key}\t0\n{key}\t0\n"),
            &format!("{key}\t1\t2\n")
        )
        .is_err()
    );
    assert!(
        parse_diagnostics(
            &resolved.plan,
            &format!("{key}\t-1\n"),
            &format!("{key}\t1\t2\n")
        )
        .is_err()
    );
    assert!(parse_diagnostics(&resolved.plan, "unknown\t10\n", "unknown\t1\t2\n").is_err());
}

#[test]
fn native_route_parsers_preserve_foreign_routes_and_detect_overlap() {
    let linux=parse_linux_routes(r#"[{"dst":"default","dev":"eth0","gateway":"192.168.1.1"},{"dst":"10.50.0.0/16","dev":"other-vpn"},{"dst":"192.168.1.2","dev":"eth0"}]"#).unwrap();
    assert_eq!(linux.len(), 2);
    assert_eq!(linux[1].destination.to_string(), "192.168.1.2/32");
    let windows=parse_windows_routes(r#"[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Ethernet","NextHop":"192.168.1.1"},{"DestinationPrefix":"10.50.0.0/16","InterfaceAlias":"Foreign VPN","NextHop":"0.0.0.0"}]"#).unwrap();
    let mac=parse_macos_routes("Routing tables\nInternet:\nDestination Gateway Flags Netif Expire\ndefault 192.168.1.1 UGScg en0\n10.50/16 link#9 UCS utun9\n127 127.0.0.1 UCS lo0\n").unwrap();
    assert_eq!(mac[0].destination.to_string(), "10.50.0.0/16");
    for routes in [&linux, &windows, &mac] {
        assert_eq!(
            check_existing_routes(&resolved().plan, routes, None)
                .unwrap_err()
                .0,
            "local_conflict"
        );
    }
    assert!(
        check_existing_routes(
            &resolved().plan,
            &linux,
            Some(("other-vpn", &["10.50.0.0/16".to_owned()]))
        )
        .is_ok()
    );
    let foreign_specific = ExistingRoute {
        destination: "10.50.1.0/24".parse().unwrap(),
        interface: "other-vpn".to_owned(),
    };
    assert!(
        check_existing_routes(
            &resolved().plan,
            &[foreign_specific],
            Some(("other-vpn", &["10.50.0.0/16".to_owned()]))
        )
        .is_err()
    );
    let source = ExistingRoute {
        destination: "100.96.0.2/32".parse().unwrap(),
        interface: "foreign".to_owned(),
    };
    assert!(check_existing_routes(&resolved().plan, &[source], None).is_err());
    assert!(
        parse_windows_routes(r#"{"DestinationPrefix":"10.50.0.0/16;whoami","InterfaceAlias":"x"}"#)
            .is_err()
    );
    assert!(parse_macos_routes("unexpected output").is_err());
}

#[test]
#[cfg(windows)]
fn windows_service_args_are_fixed_demand_start_and_config_basename_bound() {
    use linklet_connect::adapter::{windows_service_matches, windows_tunnel_service};
    let temp = tempfile::tempdir().unwrap();
    let config = temp
        .path()
        .join("path with spaces")
        .join("LinkletConnect.conf.dpapi");
    let executable = temp.path().join("wireguard.exe");
    let info = windows_tunnel_service(executable.clone(), config.clone()).unwrap();
    assert_eq!(
        info.start_type,
        windows_service::service::ServiceStartType::OnDemand
    );
    assert_eq!(info.name, "WireGuardTunnel$LinkletConnect");
    assert_eq!(info.launch_arguments[0], "/tunnelservice");
    assert_eq!(info.launch_arguments[1], config);
    assert!(info.account_name.is_none());
    assert!(windows_tunnel_service(executable.clone(), PathBuf::from("other.conf")).is_err());
    std::fs::create_dir(config.parent().unwrap()).unwrap();
    std::fs::write(&config, b"test").unwrap();
    std::fs::write(&executable, b"test").unwrap();
    let command = format!(
        "\"{}\" /tunnelservice \"{}\"",
        executable.display(),
        config.display()
    );
    assert!(windows_service_matches(std::ffi::OsStr::new(&command), &executable, &config).unwrap());
    assert!(
        !windows_service_matches(
            std::ffi::OsStr::new(&format!("{command} /unexpected")),
            &executable,
            &config
        )
        .unwrap()
    );
}

#[test]
fn macos_supervisor_xml_is_escaped_and_utun_discovery_never_becomes_a_command() {
    let temp = tempfile::tempdir().unwrap();
    let executable = temp.path().join("wg<&>.bin");
    let name = temp.path().join("tunnel&name");
    let plist = launchd_plist(&executable, &name).unwrap();
    assert!(plist.contains("&lt;&amp;&gt;"));
    assert!(plist.contains("WG_TUN_NAME_FILE"));
    assert!(plist.contains("<string>-f</string><string>utun</string>"));
    assert!(plist.contains("<key>KeepAlive</key><false/>"));
    for name in ["utun0", "utun42"] {
        assert!(valid_utun(name));
    }
    for name in [
        "utun",
        "llconnect",
        "utun1;whoami",
        "utun1\n",
        "../../utun1",
    ] {
        assert!(!valid_utun(name));
    }
    let printed = format!(
        "program = {}\narguments = {{\n{}\n-f\nutun\n}}\nWG_TUN_NAME_FILE => {}\n",
        executable.display(),
        executable.display(),
        name.display()
    );
    assert!(macos_job_matches(&printed, &executable, &name));
    assert!(!macos_job_matches(
        &printed.replace("WG_TUN_NAME_FILE", "OTHER_NAME"),
        &executable,
        &name
    ));
}

#[test]
fn backend_tls_and_explicit_development_loopback_rules_are_strict() {
    let config = BackendConfig {
        server_url: "https://control.example.com".parse().unwrap(),
        trusted_ca: None,
        insecure_loopback: false,
        signing_public_key: signing_public_key(),
        signing_key_id: "test-key".to_owned(),
    };
    assert!(config.validate(false).is_ok());
    for url in [
        "http://control.example.com",
        "http://127.0.0.1",
        "https://user:password@control.example.com",
        "https://control.example.com/path",
        "https://control.example.com/?query=1",
    ] {
        let mut c = config.clone();
        c.server_url = url.parse().unwrap();
        assert!(c.validate(false).is_err());
    }
    let mut dev = config.clone();
    dev.server_url = "http://127.0.0.1:8080".parse().unwrap();
    dev.insecure_loopback = true;
    assert!(dev.validate(true).is_ok());
    assert!(dev.validate(false).is_err());
    dev.server_url = "http://localhost:8080".parse().unwrap();
    assert!(dev.validate(true).is_err());
}

#[test]
fn protected_store_has_singleton_lock_bounded_names_and_shared_token_defaults() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("state");
    let token = temp.path().join("ipc/ipc.token");
    let store = ProtectedStore::open(state.clone(), token.clone(), None, false).unwrap();
    store
        .write_secret("wg.key", private_key().as_bytes())
        .unwrap();
    assert!(store.read_secret("wg.key").unwrap().is_some());
    assert!(store.write_secret("../escape", b"not-allowed").is_err());
    assert!(ProtectedStore::open(state, token.clone(), None, false).is_err());
    let generated = store.rotate_ipc_token().unwrap();
    assert_eq!(generated.expose().len(), 64);
    assert!(read_ipc_token(&token).is_ok());
    assert!(!format!("{generated:?}").contains(generated.expose()));
    for platform in [Platform::Windows, Platform::Linux, Platform::Macos] {
        let path = default_token_path_for(platform, |_| Some(temp.path().to_path_buf())).unwrap();
        assert!(path.ends_with("ipc.token"));
    }
    #[cfg(windows)]
    {
        let encrypted = std::fs::read(store.private_dir().join("wg.key")).unwrap();
        assert!(
            !encrypted
                .windows(private_key().len())
                .any(|bytes| bytes == private_key().as_bytes())
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let path = store.private_dir().join("wg.key");
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(store.read_secret("wg.key").is_err());
    }
}

#[test]
fn executable_checks_reject_relative_or_user_mutable_paths() {
    assert!(validate_executable(Path::new("wg.exe")).is_err());
    let temp = tempfile::tempdir().unwrap();
    let executable = temp.path().join("wg.exe");
    std::fs::write(&executable, b"not-a-trusted-executable").unwrap();
    assert!(validate_executable(&executable).is_err());
}

#[derive(Default)]
struct ScriptExecutor {
    commands: Mutex<Vec<(Tool, Vec<String>)>>,
    exists: AtomicBool,
    fail_route: AtomicBool,
    alias: Mutex<String>,
    race: AtomicBool,
    samples: Mutex<(String, String)>,
    hang_transfer: AtomicBool,
    transfer_started: Notify,
    transfer_gate: Notify,
}

impl ScriptExecutor {
    async fn set_counters(&self, handshake: i64, rx: u64, tx: u64) {
        let key = &resolved().plan.gateways[0].server_public_key;
        *self.samples.lock().await = (
            format!("{key}\t{handshake}\n"),
            format!("{key}\t{rx}\t{tx}\n"),
        );
    }
}
#[async_trait]
impl CommandExecutor for ScriptExecutor {
    async fn execute(&self, spec: CommandSpec) -> Result<CommandOutput> {
        let args = spec
            .args
            .iter()
            .map(|v| v.to_string_lossy().to_string())
            .collect::<Vec<_>>();
        assert!(!args.iter().any(|v| v.contains(&private_key())));
        self.commands.lock().await.push((spec.tool, args.clone()));
        let mut success = true;
        let mut stdout = String::new();
        if args == vec!["-j", "link", "show"] {
            stdout = if self.exists.load(Ordering::SeqCst) {
                serde_json::json!([{"ifname":"llconnect","ifindex":42,"ifalias":self.alias.lock().await.clone()}]).to_string()
            } else {
                "[]".to_owned()
            };
        } else if args.starts_with(&[
            "link".to_owned(),
            "add".to_owned(),
            "dev".to_owned(),
            "llconnect".to_owned(),
        ]) {
            *self.alias.lock().await = if self.race.load(Ordering::SeqCst) {
                "foreign-owner".to_owned()
            } else {
                args[5].clone()
            };
            self.exists.store(true, Ordering::SeqCst);
            success = !self.race.load(Ordering::SeqCst);
        } else if args == vec!["link", "delete", "dev", "llconnect"] {
            self.exists.store(false, Ordering::SeqCst);
        } else if args.first().is_some_and(|v| v == "route")
            && args.get(1).is_some_and(|v| v == "add")
            && self.fail_route.swap(false, Ordering::SeqCst)
        {
            success = false;
        } else if args == vec!["-j", "-4", "route", "show", "table", "all"] {
            stdout = "[]".to_owned();
        } else if args == vec!["-j", "-4", "rule", "show"] {
            stdout = r#"[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"},{"priority":32767,"src":"all","table":"default"}]"#.to_owned();
        } else if spec.tool == Tool::Wg && args == vec!["show", "llconnect", "latest-handshakes"] {
            stdout = self.samples.lock().await.0.clone();
            success = self.exists.load(Ordering::SeqCst);
        } else if spec.tool == Tool::Wg && args == vec!["show", "llconnect", "transfer"] {
            stdout = self.samples.lock().await.1.clone();
            success = self.exists.load(Ordering::SeqCst);
            if self.hang_transfer.load(Ordering::SeqCst) {
                self.transfer_started.notify_one();
                self.transfer_gate.notified().await;
            }
        }
        Ok(CommandOutput {
            success,
            stdout: Zeroizing::new(stdout.into_bytes()),
        })
    }
}

#[tokio::test]
async fn linux_adapter_uses_one_source_safe_argv_protected_files_and_owned_cleanup() {
    for fail in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let store = Arc::new(
            ProtectedStore::open(
                temp.path().join("state"),
                temp.path().join("ipc/ipc.token"),
                None,
                false,
            )
            .unwrap(),
        );
        let executor = Arc::new(ScriptExecutor {
            commands: Mutex::new(Vec::new()),
            exists: AtomicBool::new(false),
            fail_route: AtomicBool::new(fail),
            alias: Mutex::new(String::new()),
            race: AtomicBool::new(false),
            ..Default::default()
        });
        let adapter =
            NativeAdapter::new(Platform::Linux, executor.clone(), store.clone(), None, None);
        let resolved = resolved();
        adapter.preflight(&resolved.plan).await.unwrap();
        let result = adapter
            .apply(&resolved, &SecretString::new(private_key()))
            .await;
        assert_eq!(result.is_err(), fail);
        let commands = executor.commands.lock().await.clone();
        assert_eq!(
            commands
                .iter()
                .filter(|(_, args)| args.first().is_some_and(|v| v == "address"))
                .count(),
            1
        );
        let route = commands
            .iter()
            .find(|(_, args)| args.first().is_some_and(|v| v == "route"))
            .unwrap();
        assert!(route.1.windows(2).any(|args| args == ["src", "100.96.0.2"]));
        assert!(commands.iter().all(|(_, args)| {
            !args.iter().any(|v| {
                v.contains("wg-quick") || v.contains("sh -c") || v.contains(&private_key())
            })
        }));
        assert!(store.read_tool_file("candidate.conf").unwrap().is_none());
        adapter.remove().await.unwrap();
        assert!(!executor.exists.load(Ordering::SeqCst));
        assert!(
            store
                .load::<serde_json::Value>("tunnel.json")
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn all_table_routes_and_nonstandard_policy_rules_fail_closed() {
    let defaults = r#"[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"},{"priority":32767,"src":"all","table":"default"}]"#;
    validate_linux_rules(defaults).unwrap();
    let mut custom: serde_json::Value = serde_json::from_str(defaults).unwrap();
    custom
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"priority":100,"dst":"10.50.1.0/24","table":123}));
    assert!(validate_linux_rules(&custom.to_string()).is_err());
    let routes =
        parse_linux_routes(r#"[{"dst":"10.50.1.0/24","dev":"corpwg","table":123}]"#).unwrap();
    assert!(check_existing_routes(&resolved().plan, &routes, None).is_err());
}

#[tokio::test]
async fn failed_interface_create_never_deletes_a_foreign_reserved_name() {
    let temp = tempfile::tempdir().unwrap();
    let store = Arc::new(
        ProtectedStore::open(
            temp.path().join("state"),
            temp.path().join("ipc/ipc.token"),
            None,
            false,
        )
        .unwrap(),
    );
    let executor = Arc::new(ScriptExecutor {
        commands: Mutex::new(Vec::new()),
        exists: AtomicBool::new(false),
        fail_route: AtomicBool::new(false),
        alias: Mutex::new(String::new()),
        race: AtomicBool::new(true),
        ..Default::default()
    });
    let adapter = NativeAdapter::new(Platform::Linux, executor.clone(), store, None, None);
    assert!(
        adapter
            .apply(&resolved(), &SecretString::new(private_key()))
            .await
            .is_err()
    );
    assert!(executor.exists.load(Ordering::SeqCst));
    assert!(
        !executor
            .commands
            .lock()
            .await
            .iter()
            .any(|(_, args)| args.starts_with(&["link".to_owned(), "delete".to_owned()]))
    );
}

#[tokio::test]
async fn native_counter_epoch_survives_lease_only_and_resets_on_decrease_or_interface_replacement()
{
    let (h, adapter, executor) = native_harness().await;
    let resolved = resolved();
    adapter
        .apply(&resolved, &SecretString::new(private_key()))
        .await
        .unwrap();
    executor
        .set_counters(0, 9_007_199_254_740_992, u64::MAX)
        .await;
    let first = adapter.diagnostics_snapshot(&resolved.plan).await.unwrap();
    assert_eq!(first.peers[0].rx_bytes, 9_007_199_254_740_992);
    let first = first.traffic.unwrap();
    assert_eq!(first.peers[0].rx_bytes, "9007199254740992");
    assert_eq!(first.peers[0].tx_bytes, "18446744073709551615");
    assert_eq!(first.peers[0].last_handshake_at, None);
    assert_eq!(adapter.counter_epoch(), Some(first.counter_epoch));
    let mut renewed = resolved.plan.clone();
    renewed.expires_at += chrono::Duration::seconds(10);
    tokio::time::sleep(Duration::from_millis(10)).await;
    executor
        .set_counters(0, 9_007_199_254_741_248, u64::MAX)
        .await;
    let next = adapter
        .diagnostics_snapshot(&renewed)
        .await
        .unwrap()
        .traffic
        .unwrap();
    assert_eq!(next.counter_epoch, first.counter_epoch);
    assert!(next.sample_tick_ms > first.sample_tick_ms);
    assert!(next.sampled_at >= first.sampled_at);
    executor.set_counters(0, 1, 2).await;
    let reset = adapter
        .diagnostics_snapshot(&renewed)
        .await
        .unwrap()
        .traffic
        .unwrap();
    assert_ne!(reset.counter_epoch, first.counter_epoch);
    assert_eq!(reset.sample_tick_ms, 0);
    adapter.remove().await.unwrap();
    assert_eq!(adapter.counter_epoch(), None);
    adapter
        .apply(&resolved, &SecretString::new(private_key()))
        .await
        .unwrap();
    executor
        .set_counters(chrono::Utc::now().timestamp(), 12, 34)
        .await;
    let replaced = adapter
        .diagnostics_snapshot(&resolved.plan)
        .await
        .unwrap()
        .traffic
        .unwrap();
    assert_ne!(replaced.counter_epoch, reset.counter_epoch);
    assert!(replaced.peers[0].last_handshake_at.is_some());
    let public = serde_json::to_string(&replaced).unwrap();
    assert!(!public.contains(&resolved.plan.gateways[0].server_public_key));
    assert!(!public.contains(&private_key()));
    let commands = executor.commands.lock().await;
    let reads: Vec<_> = commands
        .iter()
        .filter(|(_, args)| args.first().is_some_and(|arg| arg == "show"))
        .collect();
    assert_eq!(reads.len(), 8);
    assert!(reads.iter().all(|(tool, args)| {
        *tool == Tool::Wg
            && (args == &["show", "llconnect", "latest-handshakes"]
                || args == &["show", "llconnect", "transfer"])
    }));
    assert!(
        !commands
            .iter()
            .any(|(_, args)| args.iter().any(|arg| arg == "dump" || arg == "showconf"))
    );
    drop(commands);
    h.service.shutdown().await.unwrap();
}

async fn native_harness() -> (Harness, Arc<NativeAdapter>, Arc<ScriptExecutor>) {
    let mut h = harness(false).await;
    let executor = Arc::new(ScriptExecutor::default());
    let adapter = Arc::new(NativeAdapter::new(
        Platform::Linux,
        executor.clone(),
        h.store.clone(),
        None,
        None,
    ));
    h.service = Service::new(
        service_config(false, Duration::from_secs(1)),
        h.backend.clone(),
        adapter.clone(),
        h.networks.clone(),
        h.executor.clone(),
        h.store.clone(),
    )
    .await
    .unwrap();
    (h, adapter, executor)
}

#[tokio::test]
async fn native_health_sample_is_cached_forwarded_on_heartbeat_and_rollback_gets_a_new_epoch() {
    let (h, adapter, executor) = native_harness().await;
    approve(&h).await;
    executor
        .set_counters(
            chrono::Utc::now().timestamp(),
            u64::MAX,
            9_007_199_254_740_992,
        )
        .await;
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    settled(&h.service).await;
    let tasks = h.service.start_monitors();
    let heartbeat = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(heartbeat) = h
                .backend
                .requests
                .lock()
                .await
                .iter()
                .find_map(|request| request.get("heartbeat"))
                .cloned()
            {
                break heartbeat;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(heartbeat["traffic"]["plan_id"], heartbeat["plan_id"]);
    assert_eq!(
        heartbeat["traffic"]["peers"][0]["rx_bytes"],
        "18446744073709551615"
    );
    assert_eq!(
        heartbeat["traffic"]["peers"][0]["tx_bytes"],
        "9007199254740992"
    );
    assert_eq!(heartbeat["state"], "connected");
    let read_count = executor
        .commands
        .lock()
        .await
        .iter()
        .filter(|(tool, args)| *tool == Tool::Wg && args.first().is_some_and(|arg| arg == "show"))
        .count();
    let first = h.service.diagnostics().await.unwrap();
    assert!(!first.native_verified);
    assert_eq!(first.status.state, ConnectionState::Connected);
    assert_eq!(
        serde_json::to_value(first.traffic.as_ref().unwrap()).unwrap(),
        heartbeat["traffic"]
    );
    for _ in 0..3 {
        let diagnostics = h.service.diagnostics().await.unwrap();
        assert_eq!(
            serde_json::to_value(diagnostics.traffic.unwrap()).unwrap(),
            heartbeat["traffic"]
        );
    }
    assert_eq!(
        executor
            .commands
            .lock()
            .await
            .iter()
            .filter(
                |(tool, args)| *tool == Tool::Wg && args.first().is_some_and(|arg| arg == "show")
            )
            .count(),
        read_count
    );
    let first_epoch = first.traffic.unwrap().counter_epoch;
    let first_expires = first.status.expires_at;
    h.backend
        .responses
        .lock()
        .await
        .push_back(ready(plan(vec![id(21)], 1, 60)));
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    let renewed = settled(&h.service).await;
    assert!(renewed.expires_at > first_expires);
    let renewed = h.service.diagnostics().await.unwrap();
    assert_eq!(renewed.traffic.unwrap().counter_epoch, first_epoch);
    assert_eq!(adapter.counter_epoch(), Some(first_epoch));
    executor.fail_route.store(true, Ordering::SeqCst);
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(22)],
        })
        .await
        .unwrap();
    let rolled_back = settled(&h.service).await;
    assert_eq!(rolled_back.selected_configurations, vec![id(21)]);
    assert_eq!(rolled_back.error.as_ref().unwrap().code, "apply_failed");
    let diagnostic = h.service.diagnostics().await.unwrap();
    let traffic = diagnostic.traffic.unwrap();
    assert_ne!(traffic.counter_epoch, first_epoch);
    assert_eq!(traffic.plan_id.to_string(), rolled_back.plan_id.unwrap());
    assert_eq!(diagnostic.status.state, ConnectionState::Degraded);
    let serialized = heartbeat.to_string();
    for forbidden in [
        private_key(),
        public_key(),
        resolved().plan.gateways[0].server_public_key.clone(),
        "access-secret".to_owned(),
        "refresh-secret".to_owned(),
    ] {
        assert!(!serialized.contains(&forbidden));
    }
    h.service.shutdown().await.unwrap();
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
}

#[tokio::test]
async fn native_inflight_read_rejects_replaced_interface_without_holding_cleanup() {
    let (h, adapter, executor) = native_harness().await;
    let resolved = resolved();
    adapter
        .apply(&resolved, &SecretString::new(private_key()))
        .await
        .unwrap();
    executor.set_counters(0, 123, 456).await;
    let old_epoch = adapter.counter_epoch().unwrap();
    executor.hang_transfer.store(true, Ordering::SeqCst);
    let reader = adapter.clone();
    let plan = resolved.plan.clone();
    let reading = tokio::spawn(async move { reader.diagnostics_snapshot(&plan).await });
    tokio::time::timeout(Duration::from_secs(1), executor.transfer_started.notified())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), adapter.remove())
        .await
        .unwrap()
        .unwrap();
    adapter
        .apply(&resolved, &SecretString::new(private_key()))
        .await
        .unwrap();
    assert_ne!(adapter.counter_epoch(), Some(old_epoch));
    executor.hang_transfer.store(false, Ordering::SeqCst);
    executor.transfer_gate.notify_one();
    assert_eq!(
        reading.await.unwrap().err().unwrap().0,
        "diagnostics_unavailable"
    );
    h.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn health_read_racing_disconnect_never_forwards_old_native_traffic() {
    let (h, _adapter, executor) = native_harness().await;
    approve(&h).await;
    executor.set_counters(0, u64::MAX, u64::MAX).await;
    h.service
        .select(SelectRequest {
            selected_configurations: vec![id(21)],
        })
        .await
        .unwrap();
    settled(&h.service).await;
    executor.hang_transfer.store(true, Ordering::SeqCst);
    let tasks = h.service.start_monitors();
    tokio::time::timeout(Duration::from_secs(1), executor.transfer_started.notified())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        h.service.disconnect(false).await.unwrap();
        assert_eq!(
            settled(&h.service).await.state,
            ConnectionState::Disconnected
        );
    })
    .await
    .unwrap();
    executor.hang_transfer.store(false, Ordering::SeqCst);
    executor.transfer_gate.notify_one();
    let heartbeat = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(heartbeat) = h
                .backend
                .requests
                .lock()
                .await
                .iter()
                .find_map(|request| request.get("heartbeat"))
                .cloned()
            {
                break heartbeat;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(heartbeat.get("traffic").is_none());
    assert!(heartbeat.get("plan_id").is_none());
    assert_eq!(heartbeat["state"], "disconnected");
    let diagnostics = h.service.diagnostics().await.unwrap();
    assert!(diagnostics.traffic.is_none());
    assert!(diagnostics.peers.is_empty());
    assert!(diagnostics.status.authenticated);
    h.service.shutdown().await.unwrap();
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
}

#[test]
fn native_counter_parser_rejects_overflow_nondecimal_or_nonunique_plan_peers() {
    let resolved = resolved();
    let key = &resolved.plan.gateways[0].server_public_key;
    for value in ["18446744073709551616", "-1", "+1", "00", "01", "1.0", "1e3"] {
        assert!(
            parse_diagnostics(
                &resolved.plan,
                &format!("{key}\t0\n"),
                &format!("{key}\t{value}\t2\n")
            )
            .is_err(),
            "{value}"
        );
    }
    let mut duplicate = resolved.plan.clone();
    duplicate.gateways.push(duplicate.gateways[0].clone());
    assert!(
        parse_diagnostics(
            &duplicate,
            &format!("{key}\t0\n"),
            &format!("{key}\t1\t2\n")
        )
        .is_err()
    );
    let mut too_many = resolved.plan;
    too_many.gateways = (0..17)
        .map(|value| {
            let mut gateway = duplicate.gateways[0].clone();
            gateway.vpn_id = id(value);
            gateway
        })
        .collect();
    assert!(parse_diagnostics(&too_many, "", "").is_err());
}

#[tokio::test]
#[ignore = "Explicit opt-in official wg genkey/pubkey only; never activates networking"]
async fn official_windows_key_generation_only() {
    #[cfg(windows)]
    {
        let temp = tempfile::tempdir().unwrap();
        let executor = SystemExecutor::discover(
            Platform::Windows,
            temp.path().to_path_buf(),
            false,
            BTreeMap::new(),
        )
        .unwrap();
        let (private, public) = generate_key(&executor).await.unwrap();
        assert!(private.expose().len() == 44);
        assert!(public.len() == 44);
        assert!(private.expose() != public);
        assert!(format!("{private:?}") == "[REDACTED]");
    }
    #[cfg(not(windows))]
    {
        let _ = std::any::type_name::<SystemExecutor>();
        let _ = generate_key;
    }
}
