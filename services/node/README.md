# Linklet Node

Independent Rust enforcement worker. Production networking is Linux-only and requires root, kernel WireGuard, official `wg`, iproute2, nftables, and administrator-enabled `net.ipv4.ip_forward=1`. Windows/macOS support enrollment, certificate rotation, diagnostics, and explicit transport simulation, not production networking. Node opens no management listener; all management uses outbound HTTPS mutual TLS. The WireGuard UDP listener is the data plane, and any host-level permission for that UDP port remains administrator-controlled.

## Commands

```text
linklet-node enroll --control-plane-url https://console.example.com --name node-1 --state-dir /var/lib/linklet-node --token-stdin
linklet-node run --state-dir /var/lib/linklet-node --forwarding-mode routed
linklet-node run --state-dir /var/lib/linklet-node --forwarding-mode snat --egress-interface eth0
linklet-node run --state-dir <protected-state-directory> --dry-run
linklet-node rotate --state-dir <protected-state-directory>
linklet-node diagnose
linklet-node render --snapshot <snapshot.json> --organization-id <UUID> --worker-id <UUID>
```

Enrollment reads the one-time token from stdin and sends exactly one request. `--enrollment-ca <PEM>` pins a private enrollment-server CA. HTTP enrollment is rejected except a numeric loopback URL with explicit `--insecure-loopback-dev`; the worker listener always requires verified HTTPS and an actual client certificate. Redirects, proxies, credentials in URLs, query parameters, and base-path URLs are rejected or disabled. The CSR and private identity key are generated locally; only the CSR reaches Console.

Defaults: `LINKLET_NODE_STATE_DIR=/var/lib/linklet/node`, `LINKLET_NODE_FORWARDING_MODE=routed`, `LINKLET_NODE_HEARTBEAT_SECONDS=10` (range 5..20). `LINKLET_NODE_EGRESS_INTERFACE` optionally restricts routed egress and is mandatory for SNAT. The forwarding choice is persisted; subsequent runs require the same mode/egress settings. Enrollment accepts `LINKLET_CONTROL_PLANE_URL`. Deployment may override the state path. Standalone `rotate` requires the daemon to release its exclusive store lock; a running daemon rotates automatically before certificate expiry.

## Enforcement

- Owns the `inet linklet` table, the `llwg*` interface namespace, route protocol 186, per-VPN tables 518201..518264, priorities 30001..30064, and conntrack mark block `0x4c4c0000/0xffff0000`. The table ownership comment binds organization and worker; a foreign worker's table is never changed, including emergency denial. Initial table creation is exclusive. Native startup holds one root-protected network-namespace lock under `/run/linklet-node-enforcement/net-<device>-<inode>`, before state recovery. Host-network deployments with separate mount namespaces must share that root-protected directory. Foreign objects or conflicting policy rules cause failure, never adoption or a global firewall flush.
- Default-deny is installed before WG/address/route changes. Staged replacement keys or removed peers cannot inherit old source leases. Every outbound packet matches device source, resource destination, protocol, and port; explicit denies precede all allows. TCP/UDP require both explicit ports; all ports are deliberately represented as 1..65535. ICMP has no ports.
- Server WG AllowedIPs and owned routes contain only approved client source `/32`s in `100.96.0.0/16`, never resource destinations. Public server keys are reported through `gateway_status`; server private keys never reach Console.
- Common device sources at several gateways use stable per-gateway routing tables. Allowed flows carry a conntrack mark; timeout-gated return-mark restoration runs after reverse DNAT at priority -90 and selects the correct gateway. Expired/retired marks are dropped before routing and cannot fall through to a host default route.
- Both outbound and established reverse traffic require nft timeout leases. Reverse ACLs check resource source/protocol/source port and connection state. WireGuard input to the worker and locally originated output to tunnel peers are denied, including management services.
- Routed mode performs no NAT: resource networks need a return path via Node. SNAT is explicit, restricted to the configured egress interface and active authorized forwarding. Incoming tunnel packets receive their gateway mark before route/source validation; `src_valid_mark=1` is set only on owned tunnel interfaces so strict reverse-path filtering can use the matching source table. Node never changes host-global forwarding sysctls or unrelated routes/tables.
- IPv6 destinations, DNS, non-RFC1918 destinations, and full-tunnel resources are unsupported in the initial adapter and rejected before mutation.

Snapshot revisions are monotonic, including after native preflight failures. Same revision may renew only clock/lease fields; changed identity, sources, or ACLs are rejected. A same-policy higher revision still applies the extended peer horizon before acknowledgment. Snapshots and peers have at most 60-second authorization. nft timeouts subtract a conservative 12-second check/apply budget so slow tools cannot extend a grant deadline; during an outage access may end early, never late. Peers with 13 seconds or less remaining cannot be staged safely and are rejected without acknowledgment. A one-second process timer only removes from active state, uses a monotonic logical-clock floor, and denies/re-authorizes after a backward wall-clock step. It cannot reconstruct expired peers. Heartbeats acknowledge only actually verified, durably committed application; neither heartbeat nor application acknowledgment asserts resource reachability.

Live failures install denial and may restore only the unexpired intersection of previous and latest validated authorization, never a known removed peer or newly denied resource. CIDR/protocol/port allows are intersected, old/new explicit denies are retained, and both lease horizons cap rollback. Failed rollback does not claim application. A separate protected apply journal preserves ownership/revision evidence across ambiguous write/fsync failures. Any pending journal merges the highest committed/journal highwater and union of old/staged interfaces/routes for cleanup, but never restores its older permissions. All restarts are deny-only until a fresh authoritative snapshot, because cached wall-clock leases cannot establish freshness across a clock correction/reboot. This includes a journal left after a successful commit or resurrected after an unlink/fsync failure. Keys, highwater, and ownership are retained. Retired routing marks remain tombstones; they are not reused without a proved owned conntrack drain, and exhaustion of 64 slots fails closed. Malformed restart state triggers emergency denial only for a positively identified table belonging to the same worker.

## Secrets

Unix directories/files require current ownership and mode 0700/0600, no symlinks or extra hard links, atomic replacement and fsync, and an exclusive flock. Windows simulation/enrollment storage uses current-user DPAPI, restrictive owner/SYSTEM/Administrators ACL checks, protected directory creation, an exclusive file lock, and atomic write-through replacement. It is not a Windows Node networking adapter.

Rotation persists the pending CSR/key, retries that identical CSR within Console's bounded transition, persists the returned replacement before using it, probes with genuine replacement mTLS, and atomically replaces the credential bundle. A restart can recover a persisted replacement even if its first use revoked the old certificate. CA/key trust replacement is not accepted from arbitrary snapshots. WireGuard syncconf reads short-lived protected files; no private key enters argv, logs, heartbeat JSON, or process stderr diagnostics.

## Verification

```text
cargo fmt --package linklet-core --package linklet-node -- --check
cargo clippy -p linklet-core -p linklet-node --all-targets -- -D warnings
cargo test -p linklet-core -p linklet-node
```

Default tests use a mocked network executor plus real loopback HTTPS/mTLS and OS-protected storage. They never activate a host tunnel. The privileged Linux smoke is ignored by default and unsupported on Windows/macOS:

```sh
LINKLET_RUN_PRIVILEGED_TESTS=1 cargo test -p linklet-node --test linux_privileged -- --ignored
LINKLET_RUN_PRIVILEGED_TESTS=1 cargo test -p linklet-node --test linux_packets -- --ignored
```

The first opt-in smoke uses a disposable network namespace and actual kernel WG, routing, nft atomic batches, lease expiry without running reconciliation, and restart cleanup. The second uses isolated veth tunnel surrogates, actual nft/conntrack SNAT, unbound UDP/TCP sockets, explicit denial, and a server-initiated established TCP reply after kernel lease expiry. It specifically checks reverse-DNAT ordering, not WG cryptographic acceptance, and needs root-owned Python3 only for test socket helpers. Both require real Linux/root/tools and fail rather than emulating missing support. Full encrypted WG TCP/UDP/ICMP authorization, multi-gateway conntrack return-path, host-firewall coexistence, and kill/reboot acceptance still require privileged Linux qualification; compilation and mock tests do not qualify a production release.
