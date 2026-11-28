#[cfg(target_os = "linux")]
mod linux {
    use std::path::PathBuf;
    use std::time::Duration;

    use base64::{Engine, engine::general_purpose::STANDARD};
    use chrono::{Timelike, Utc};
    use linklet_core::{
        DesiredState, GatewayDesired, PeerDesired, Protocol, ResourceRule, RuleAction, WorkerScope,
    };
    use linklet_node::Result;
    use linklet_node::command::{CommandOutput, CommandSpec, Executor, NativeExecutor, Tool};
    use linklet_node::firewall::NetworkPolicy;
    use linklet_node::reconcile::Reconciler;
    use linklet_node::store::ProtectedStore;

    struct Namespace {
        native: NativeExecutor,
        name: String,
        ip: PathBuf,
    }
    impl Executor for Namespace {
        fn execute(&mut self, mut command: CommandSpec) -> Result<CommandOutput> {
            let mut args = vec![
                "netns".to_owned(),
                "exec".to_owned(),
                self.name.clone(),
                self.native
                    .tool_path(command.tool)?
                    .to_string_lossy()
                    .into_owned(),
            ];
            args.extend(command.args);
            let mut wrapped = CommandSpec::new(Tool::Ip, args);
            wrapped.input = command.input.take();
            wrapped.timeout = command.timeout;
            self.native.execute(wrapped)
        }
    }
    impl Drop for Namespace {
        fn drop(&mut self) {
            let _ = std::process::Command::new(&self.ip)
                .args(["netns", "delete", &self.name])
                .output();
        }
    }

    #[test]
    #[ignore = "opt-in Linux root/kernel WireGuard/iproute2/nftables network-namespace smoke; no default host mutation"]
    fn actual_kernel_wireguard_nft_timeouts_and_restart_cleanup() {
        assert_eq!(
            std::env::var("LINKLET_RUN_PRIVILEGED_TESTS").as_deref(),
            Ok("1"),
            "explicit LINKLET_RUN_PRIVILEGED_TESTS=1 required"
        );
        NativeExecutor::check_root().expect("root and native Linux required");
        let mut native = NativeExecutor::discover()
            .expect("official wg, iproute2, nftables and sysctl required");
        let name = format!("lltest-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        let ip = native.tool_path(Tool::Ip).unwrap().to_path_buf();
        native
            .execute(CommandSpec::new(Tool::Ip, ["netns", "add", &name]))
            .unwrap();
        let mut namespace = Namespace { native, name, ip };
        // Administrative forwarding is configured only inside this disposable namespace.
        namespace
            .execute(CommandSpec::new(
                Tool::Sysctl,
                ["-w", "net.ipv4.ip_forward=1"],
            ))
            .unwrap();
        let temp = tempfile::tempdir().unwrap();
        let store = ProtectedStore::open(&temp.path().join("node")).unwrap();
        let id = |n| uuid::Uuid::from_u128(n).to_string();
        let scope = WorkerScope {
            organization_id: id(1),
            worker_id: id(2),
        };
        let now = Utc::now().with_nanosecond(0).unwrap();
        let state = DesiredState {
            schema_version: 1,
            organization_id: id(1),
            worker_id: id(2),
            revision: 1,
            issued_at: now,
            expires_at: now + chrono::Duration::seconds(40),
            gateways: vec![GatewayDesired {
                vpn_id: id(3),
                interface_name: "llwg0".into(),
                listen_port: 51820,
                server_address: "10.254.0.1/32".into(),
                peers: vec![PeerDesired {
                    device_id: id(4),
                    public_key: STANDARD.encode([7; 32]),
                    allowed_ips: vec!["100.96.0.2/32".into()],
                    expires_at: now + chrono::Duration::seconds(40),
                    resources: vec![ResourceRule {
                        destination: "10.50.0.0/16".into(),
                        protocol: Protocol::Tcp,
                        port_from: Some(443),
                        port_to: Some(443),
                        action: RuleAction::Allow,
                    }],
                }],
            }],
        };
        let mut engine =
            Reconciler::open(namespace, store, scope.clone(), NetworkPolicy::default()).unwrap();
        assert_eq!(engine.reconcile(state, Utc::now()).unwrap(), 1);
        assert_eq!(engine.gateway_status().len(), 1);
        let output = engine
            .executor_mut()
            .execute(CommandSpec::new(
                Tool::Nft,
                ["-j", "list", "set", "inet", "linklet", "return_leases"],
            ))
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(value["nftables"].as_array().unwrap().iter().any(|entry| {
            entry
                .pointer("/set/elem")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|elements| !elements.is_empty())
        }));
        // No reconciliation is running: timeout protection must survive a worker crash.
        std::thread::sleep(Duration::from_secs(42));
        let output = engine
            .executor_mut()
            .execute(CommandSpec::new(
                Tool::Nft,
                ["-j", "list", "set", "inet", "linklet", "return_leases"],
            ))
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(!value["nftables"].as_array().unwrap().iter().any(|entry| {
            entry
                .pointer("/set/elem")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|elements| !elements.is_empty())
        }));
        let (namespace, store) = engine.into_parts();
        let mut restarted =
            Reconciler::open(namespace, store, scope, NetworkPolicy::default()).unwrap();
        restarted.restore(Utc::now()).unwrap();
        let output = restarted
            .executor_mut()
            .execute(CommandSpec::new(Tool::Ip, ["-j", "link", "show"]))
            .unwrap();
        let links: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            !links
                .as_array()
                .unwrap()
                .iter()
                .any(|link| link["ifname"] == "llwg0")
        );
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
#[ignore = "unsupported platform: privileged Node integration requires actual Linux, not Windows/macOS emulation"]
fn actual_kernel_wireguard_nft_timeouts_and_restart_cleanup() {
    panic!("unsupported_platform: this test requires a real privileged Linux host");
}
