#[cfg(target_os = "linux")]
mod linux {
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    use base64::{Engine, engine::general_purpose::STANDARD};
    use chrono::Utc;
    use linklet_core::{
        DesiredState, GatewayDesired, PeerDesired, Protocol, ResourceRule, RuleAction, WorkerScope,
        validate_desired_state,
    };
    use linklet_node::command::{CommandSpec, Executor, NativeExecutor, Tool};
    use linklet_node::firewall::{ForwardingMode, NetworkPolicy, render_nft};
    use linklet_node::reconcile::slots_for;

    struct Namespace {
        name: String,
        ip: PathBuf,
        native: NativeExecutor,
    }
    impl Namespace {
        fn create(suffix: &str) -> Self {
            let mut native = NativeExecutor::discover().unwrap();
            let ip = native.tool_path(Tool::Ip).unwrap().to_path_buf();
            let name = format!(
                "llpkt-{suffix}-{}",
                &uuid::Uuid::new_v4().simple().to_string()[..8]
            );
            native
                .execute(CommandSpec::new(Tool::Ip, ["netns", "add", &name]))
                .unwrap();
            let mut namespace = Self { name, ip, native };
            namespace.run(Tool::Ip, &["link", "set", "lo", "up"]);
            namespace
        }
        fn run(&mut self, tool: Tool, args: &[&str]) {
            self.input(tool, args, None);
        }
        fn input(&mut self, tool: Tool, args: &[&str], input: Option<Vec<u8>>) {
            let mut wrapped = vec![
                "netns".into(),
                "exec".into(),
                self.name.clone(),
                self.native
                    .tool_path(tool)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
            ];
            wrapped.extend(args.iter().map(|arg| (*arg).to_owned()));
            let mut command = CommandSpec::new(Tool::Ip, wrapped);
            if let Some(input) = input {
                command = command.input(input);
            }
            self.native.execute(command).unwrap();
        }
        fn python(&self, python: &PathBuf, script: &str, args: &[&str]) -> Command {
            let mut command = Command::new(&self.ip);
            command
                .args(["netns", "exec", &self.name])
                .arg(python)
                .args(["-u", "-c", script])
                .args(args)
                .env_clear()
                .env("LANG", "C")
                .stderr(Stdio::null());
            command
        }
    }
    impl Drop for Namespace {
        fn drop(&mut self) {
            let _ = Command::new(&self.ip)
                .args(["netns", "delete", &self.name])
                .output();
        }
    }
    struct Process(Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    const SERVER: &str = r#"
import socket, threading, time
def udp(s):
    while True:
        data, peer = s.recvfrom(4096)
        if peer[0] == '10.50.0.1':
            s.sendto(data, peer)
def tcp_client(c, peer):
    if peer[0] != '10.50.0.1':
        c.close(); return
    with c:
        data = c.recv(4096)
        c.sendall(data)
        if data == b'expire':
            time.sleep(20)
            try: c.sendall(b'after')
            except OSError: pass
def tcp(s):
    while True:
        c, peer = s.accept()
        threading.Thread(target=tcp_client, args=(c, peer), daemon=True).start()
for port in (39001, 39003):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('10.50.0.2', port))
    threading.Thread(target=udp, args=(s,), daemon=True).start()
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(('10.50.0.2', 39002)); s.listen()
threading.Thread(target=tcp, args=(s,), daemon=True).start()
print('READY', flush=True)
while True: time.sleep(60)
"#;
    const CLIENT: &str = r#"
import socket, sys
mode = sys.argv[1]
if mode in ('udp', 'deny'):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('0.0.0.0', 0)); s.settimeout(2)
    s.sendto(b'linklet', ('10.50.0.2', 39001 if mode == 'udp' else 39003))
    try:
        data, peer = s.recvfrom(4096)
        sys.exit(0 if mode == 'udp' and data == b'linklet' else 3)
    except socket.timeout: sys.exit(0 if mode == 'deny' else 4)
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(3)
    s.connect(('10.50.0.2', 39002))
    data = b'expire' if mode == 'expire' else b'linklet'
    s.sendall(data)
    if s.recv(4096) != data: sys.exit(5)
    if mode == 'expire':
        s.settimeout(23)
        try:
            s.recv(1); sys.exit(6)
        except socket.timeout: pass
"#;

    #[test]
    #[ignore = "explicit Linux/root nft conntrack SNAT packet test; isolated veth tunnel surrogate, not WG acceptance"]
    fn snat_udp_tcp_return_and_established_expiry_after_reverse_dnat() {
        assert_eq!(
            std::env::var("LINKLET_RUN_PRIVILEGED_TESTS").as_deref(),
            Ok("1")
        );
        NativeExecutor::check_root().unwrap();
        let python = ["/usr/bin/python3", "/usr/local/bin/python3"]
            .iter()
            .find_map(|path| {
                let path = std::fs::canonicalize(path).ok()?;
                let metadata = std::fs::metadata(&path).ok()?;
                (metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0)
                    .then_some(path)
            })
            .expect("root-owned Python3 required only for packet test helpers");
        let mut node = Namespace::create("node");
        let mut peer = Namespace::create("peer");
        let mut resource = Namespace::create("resource");
        node.run(Tool::Sysctl, &["-w", "net.ipv4.ip_forward=1"]);
        node.run(
            Tool::Ip,
            &[
                "link", "add", "dev", "llwg0", "type", "veth", "peer", "name", "pwg",
            ],
        );
        node.run(Tool::Ip, &["link", "set", "pwg", "netns", &peer.name]);
        node.run(
            Tool::Ip,
            &[
                "link", "add", "dev", "nres", "type", "veth", "peer", "name", "rnode",
            ],
        );
        node.run(Tool::Ip, &["link", "set", "rnode", "netns", &resource.name]);
        for (namespace, interface, address) in [
            (&mut node, "llwg0", "10.254.0.1/32"),
            (&mut peer, "pwg", "100.96.0.2/32"),
            (&mut resource, "rnode", "10.50.0.2/24"),
        ] {
            namespace.run(Tool::Ip, &["address", "add", address, "dev", interface]);
            namespace.run(Tool::Ip, &["link", "set", interface, "up"]);
        }
        node.run(Tool::Ip, &["address", "add", "10.50.0.1/24", "dev", "nres"]);
        node.run(Tool::Ip, &["link", "set", "nres", "up"]);
        node.run(
            Tool::Sysctl,
            &["-w", "net.ipv4.conf.llwg0.src_valid_mark=1"],
        );
        peer.run(Tool::Ip, &["route", "add", "10.254.0.1/32", "dev", "pwg"]);
        peer.run(
            Tool::Ip,
            &[
                "route",
                "add",
                "10.50.0.2/32",
                "via",
                "10.254.0.1",
                "dev",
                "pwg",
                "onlink",
                "src",
                "100.96.0.2",
            ],
        );
        node.run(
            Tool::Ip,
            &[
                "route",
                "add",
                "100.96.0.2/32",
                "dev",
                "llwg0",
                "table",
                "518201",
                "proto",
                "186",
            ],
        );
        node.run(
            Tool::Ip,
            &[
                "rule",
                "add",
                "priority",
                "30001",
                "fwmark",
                "0x4c4c0001",
                "lookup",
                "518201",
            ],
        );
        let id = |n| uuid::Uuid::from_u128(n).to_string();
        let scope = WorkerScope {
            organization_id: id(1),
            worker_id: id(2),
        };
        let now = Utc::now();
        let desired = DesiredState {
            schema_version: 1,
            organization_id: id(1),
            worker_id: id(2),
            revision: 1,
            issued_at: now,
            expires_at: now + chrono::Duration::seconds(20),
            gateways: vec![GatewayDesired {
                vpn_id: id(3),
                interface_name: "llwg0".into(),
                listen_port: 51820,
                server_address: "10.254.0.1/32".into(),
                peers: vec![PeerDesired {
                    device_id: id(4),
                    public_key: STANDARD.encode([7; 32]),
                    allowed_ips: vec!["100.96.0.2/32".into()],
                    expires_at: now + chrono::Duration::seconds(20),
                    resources: vec![
                        ResourceRule {
                            destination: "10.50.0.2/32".into(),
                            protocol: Protocol::Udp,
                            port_from: Some(39001),
                            port_to: Some(39003),
                            action: RuleAction::Allow,
                        },
                        ResourceRule {
                            destination: "10.50.0.2/32".into(),
                            protocol: Protocol::Udp,
                            port_from: Some(39003),
                            port_to: Some(39003),
                            action: RuleAction::Deny,
                        },
                        ResourceRule {
                            destination: "10.50.0.2/32".into(),
                            protocol: Protocol::Tcp,
                            port_from: Some(39002),
                            port_to: Some(39002),
                            action: RuleAction::Allow,
                        },
                    ],
                }],
            }],
        };
        validate_desired_state(&desired, &scope, now).unwrap();
        let policy = NetworkPolicy {
            forwarding_mode: ForwardingMode::Snat,
            egress_interface: Some("nres".into()),
        };
        let batch = render_nft(
            Some(&desired),
            &slots_for(&desired, &[]).unwrap(),
            &policy,
            &scope,
            Utc::now() + chrono::Duration::seconds(5),
            false,
        )
        .unwrap();
        node.input(Tool::Nft, &["--file", "-"], Some(batch.into_bytes()));
        let mut server = Process(
            resource
                .python(&python, SERVER, &[])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let output = server.0.stdout.take().unwrap();
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(output).read_line(&mut line);
            let _ = sender.send(line);
        });
        assert_eq!(
            receiver
                .recv_timeout(Duration::from_secs(10))
                .unwrap()
                .trim(),
            "READY"
        );
        for mode in ["udp", "tcp", "deny", "expire"] {
            let output = peer.python(&python, CLIENT, &[mode]).output().unwrap();
            assert!(
                output.status.success(),
                "isolated SNAT packet/lease check failed for {mode}"
            );
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
#[ignore = "unsupported platform: SNAT packet/conntrack test requires explicit real Linux/root namespace opt-in"]
fn snat_udp_tcp_return_and_established_expiry_after_reverse_dnat() {
    panic!("unsupported_platform: real Linux kernel packet qualification required");
}
