# Native Networking Acceptance

These tests require controlled hosts and explicit administrator privileges. Do not run them against existing personal/company tunnels or production resources. Portable builds and mocks are not substitutes for these tests.

## Controlled Topology

```mermaid
flowchart LR
    GUI[Unprivileged Linklet Connect] -->|Pinned local TLS IPC| Agent[Privileged Connect service]
    Agent -->|HTTPS auth / enrollment / selection| Console[Linklet Console]
    Node[Linux Linklet Node] -->|Outbound mutual TLS| Console
    Agent -->|WireGuard UDP| Node
    Node -->|Approved TCP port only| Resource[Private test resource]
    Node -. Denied .-> Other[Ungrantable resource / port]
```

Use separate Linux network namespaces/VMs for worker, client, and private TCP resource. Record the expected source /32, gateway public key, endpoint, required worker revision, firewall table, and grant expiry before testing.

## Node Packet Tests

1. Enroll with a fresh short-lived token and confirm token replay/expiry rejection.
2. Assign one managed interface and resource; confirm its server public key came from Node, not Console private material.
3. Approve a device and grant a profile; verify a normal unbound TCP socket reaches only the approved destination/port.
4. Manually broaden client AllowedIPs/routes. An ungranted IP and port must still fail at Node.
5. Attempt source spoofing with a second device address. WireGuard and firewall must reject it.
6. Add an explicit deny overlapping an allow; both new and existing forbidden flows must stop.
7. Revoke the device/grant, wait for applied revision, and verify traffic fails. Unreachable Node must display pending enforcement, not success.
8. Stop Node/control plane without removing the firewall. After the signed lease deadline, both new and established traffic must fail through kernel timeout gating.
9. Restart Node; expired persisted policy must not be resurrected. Replaying stale/modified-same-revision snapshots must fail.
10. Verify an unrelated host firewall table/interface/route remains unchanged.

## Desktop Matrix

Run these on Windows, Linux, and macOS individually:

- Fresh GUI install, separate background-service install, authenticated pinned local IPC; wrong pin/missing token/pre-bound fake service must fail before credentials are sent.
- Local key generation/storage inspect; only public key reaches backend/worker/logs/diagnostics. Windows native WireGuard DPAPI config must be generated as SYSTEM with the correct description.
- Manual enrollment pending/approved/denied/revoked flows.
- Single gateway, two same-VPN profiles, duplicate-resource merging, and two non-overlapping gateway peers with one consistent device source address.
- Overlap with another gateway or currently connected local subnet rejects the candidate without silently displacing existing traffic.
- Unsupported DNS/IPv6/default-route plans reject explicitly, rather than applying only part.
- GUI crash, background service crash, reboot with expired saved config, sleep/wake, Wi-Fi change, endpoint reachability loss, and grant expiry.
- Candidate networking failure restores only an unexpired authorized prior plan; otherwise disconnect.
- Disconnect/logout removes Linklet-owned routes/peers/config and retains unrelated networking.
- UI distinguishes provisioning, interface-up, recent handshake, unchecked resource reachability, and simulation. No fabricated latency/traffic.

## Windows Specific

Use the official signed WireGuard installation, protected ProgramData storage, and the `LinkletConnect` tunnel basename. Its underlying SCM service is `WireGuardTunnel$LinkletConnect`. Configure demand-start under the Linklet supervisor; the official install command otherwise enables automatic boot startup. A running service is not proof of a working handshake.

Never query `wg dump`, `showconf`, `private-key`, or `preshared-keys` through diagnostics. Query only explicit public counters/handshake fields. Do not use machine-wide DPAPI as a substitute for SYSTEM-isolated storage.

## macOS Specific

Verify the supervised foreground userspace process returns its actual `utunN`. Validate that name against the live process/control socket, and remove only owned routes/processes. Test actual network transitions and MTU behavior. Developer ID distribution requires signing/notarization of the app and privileged helper; an unsigned local build is not release-qualified. A future Network Extension adapter has separate entitlement/system-extension requirements.

## Evidence

Record OS/tool versions, exact commands, pass/fail results, packet-level destination/source/port evidence, applied revisions, expiry timing, and secret/ACL inspection. Do not mark a platform supported in a production release until its native matrix passes.
