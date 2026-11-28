# Linklet MVP Threat Model

Status: initial engineering threat model, not a production security certification.

## Assets And Trust

Assets include organization membership, grants, device private keys, worker identity/server keys, Console CA/signing secrets, API sessions, approved private resources, host network state, and append-only application audit history.

Console is trusted to authorize. Node is trusted to enforce on its assigned host. Connect's background service is trusted locally to protect keys and apply signed plans; its GUI is unprivileged. Root/administrator access to a worker or client is outside the local isolation guarantee. A compromised Node can attack its own reachable networks and falsify telemetry; worker isolation is not remote attestation.

## Threats And Controls

| Threat | MVP control | Residual risk / release requirement |
|---|---|---|
| Stolen password | Strong password hash, rotating short-lived sessions, separate device approval and WireGuard key | Admin MFA and recovery policy must be tested before production |
| Unauthorized enrollment | Verified email, manual membership/device approval, scoped registration token | SMTP abuse controls and operational approval procedures |
| Registration replay | Short lifetime, hashed token, atomic one-time consumption | Enrollment response loss must require deliberate replacement, not token reuse |
| Forged worker | Genuine mutual TLS and active exact certificate fingerprint | CA theft compromises all worker identities; protect and rotate CA |
| Worker credential theft | Restricted local storage, certificate expiry/rotation/revocation | Root on Node can steal its keys |
| Tenant IDOR | Scoped queries, subject/parent constraints, authorization per endpoint | PostgreSQL integration and adversarial multi-tenant tests |
| Modified client selection | Backend recomputes grants, full-set validation, signed plans | GUI hiding alone provides no protection |
| Malicious local IPC caller/server | Loopback-only TLS, pinned service certificate before credentials, protected random token, strict fixed operations, no CORS | Processes running as the authorized local user share that principal; unpinned/plaintext loopback is forbidden |
| Stolen client key | Local protected store, public material only on server, prompt device revocation | One device key spans all authorized gateways |
| Peer source spoofing | Server WireGuard AllowedIPs only assigned /32 plus matching firewall source | Privileged Linux packet-level tests required |
| Unselected or denied resource | Worker default-deny, protocol/port ACLs, deny precedence | OS routes and remote resource firewalls must be tested together |
| Expired access after outage/crash | Short leases, nftables timeout gates including return traffic | Kernel timers, monotonic handling, and clock skew require native tests |
| Stale/altered desired state | Typed fields, scoped identity, revision+semantic digest, idempotent replay | Persisted-state corruption must fail closed |
| Route/DNS ambiguity | Canonical route ownership and local-subnet validation, reject unsupported features | Native subnet discovery must cover current OS/network adapters |
| Worker command injection | Fixed tool paths, argument arrays, validated interfaces/addresses, no shell channel | Trusted tool replacement and overly broad OS privileges |
| Privileged service abuse | GUI separation, protected key store, narrow local operations | Native service installation ACLs and artifact signing |
| Secret disclosure | Redacted errors/logs, private keys never in argv/API/UI, protected files | Crash dumps, backups, and OS tool behavior require review |
| Compromised Console | No client private keys; constrained schemas and immutable worker safety checks | Console can authorize access and sign malicious but schema-valid plans |
| Resource reachability overclaim | Heartbeat/interface/handshake/resource checks shown separately | Probe coverage remains resource-specific, never general proof |
| Public ingress / SSRF | Ingress and service publishing are not implemented in MVP | Separate threat review before Linklet Tunnel is enabled |
| Denial of service | Bounded request bodies, bounded polling/retries, auth/session limits | Production load/rate-limit testing and reverse-proxy limits |

## Required Release Evidence

- Native authorized/denied/spoofed/revoked packet tests on a Linux Node.
- Windows, Linux, and macOS privileged client connect/disconnect, expiry, GUI crash, sleep/wake, network change, and rollback tests.
- Cross-language canonical-plan signature and snapshot validation tests.
- Real PostgreSQL migrations, duplicate/tenant constraints, concurrency, backup/restore, and upgrade tests.
- Worker certificate expiry/rotation/revocation and TLS trust failure tests against the actual listener.
- Secret/permission inspection, signed desktop artifacts, macOS notarization where distributed, dependency review, and an independent security review.

Until this evidence exists, the repository is a development MVP, not a security-audited production release.
