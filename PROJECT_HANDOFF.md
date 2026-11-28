# Identity-Aware Networking Platform — Engineering Handoff

> **Document type:** Product + technical architecture + implementation brief  
> **Audience:** AI coding agent, technical lead, backend, networking, desktop and mobile engineers  
> **Status:** Initial implementation specification  
> **Revision:** 1.0  
> **Prepared:** 27 November 2026  
> **Project name:** Linklet

## Confirmed Product Scope (27 November 2026)

The following user-confirmed decisions supersede the initial recommendations below:

- Linklet is the platform; Linklet Console is its dashboard/control plane.
- Linklet Node is the infrastructure worker; Linklet Connect is the client.
- Linklet Mesh names private networking; Linklet Tunnel names service publishing. These are capabilities, not extra user-facing applications.
- Current desktop targets are Windows, Linux, and macOS, including a separate privileged background networking service.
- Mobile implementation is deferred. Preserve portable identity, enrollment, and connection-plan contracts for future Android/iOS clients, but do not create mobile applications now.
- Deliver the desktop-first MVP incrementally. Ingress, direct mesh/NAT traversal, relay, high availability, and enterprise identity remain later roadmap work.
- Implementation decisions and native-platform verification limits are recorded in `docs/adr/` and `README.md`.

---

## 0. Instructions to the AI Engineering Agent

Treat this document as the initial source of truth for the project. The goal is to build a **self-hostable, identity-aware private networking and service-exposure platform** using WireGuard as the encrypted data-plane technology.

Do not reduce the product to a basic VPN configuration manager. The product includes identity, enrollment, grants, groups, VPN gateways, logical access configurations, resource-level authorization, worker orchestration, multi-configuration connection planning, service publishing, observability and administration.

### Required working method

1. **Inspect the existing repository first.** Do not overwrite an existing structure or discard work. Report the current state, languages, build commands and tests before making structural changes.
2. **Convert this specification into tracked implementation work.** Create an architecture decision record (ADR) for decisions that materially affect networking, key scope, route handling, mobile VPN integration, worker communication and deployment.
3. **Build vertical slices.** Each phase must produce a runnable, testable system. Do not create empty folders for every future feature and call the project complete.
4. **Keep the control plane, worker and clients as distinct deployable components.** A monorepo is acceptable; runtime coupling is not.
5. **Use real WireGuard tooling/implementations.** Do not implement a replacement cryptographic tunnel protocol.
6. **Enforce authorization on trusted infrastructure.** Hiding a configuration in the UI or filtering data in the client is not an access-control boundary.
7. **Fail closed.** On invalid grants, malformed policies, stale authorization, ambiguous routing, unknown worker commands or failed validation, do not grant access.
8. **Never transmit a client WireGuard private key to the dashboard or worker.** Generate and protect private keys on the client device.
9. **Do not expose arbitrary shell execution over the worker control channel.** Use typed, validated, allowlisted operations and declarative desired state.
10. **Keep tests and documentation current.** Include unit, integration, end-to-end and platform-specific test coverage for each delivered feature.
11. **Do not silently make unresolved product decisions.** Record assumptions, propose an ADR and choose the safest minimal behaviour for the first release.
12. **Do not implement every future feature in the MVP.** Follow the roadmap and acceptance criteria in this document.

### Definition of done for each work item

- Code is implemented and formatted.
- Relevant tests pass.
- Failure paths are handled and surfaced clearly.
- Authorization checks exist at the trusted boundary.
- Logs are useful but do not leak private keys, tokens or sensitive payloads.
- API/schema changes are documented and migration-safe.
- README/developer instructions are updated.
- The feature is demoable locally or in the test environment.

---

# 1. Product Vision

Build a **self-hostable, identity-aware networking platform** that combines:

- WireGuard-based encrypted connectivity.
- Tailscale-like device and network coordination.
- Organization/user/group-based access control.
- Administrator-approved user and device enrollment.
- Grant-based access to specific VPNs and specific configurations within those VPNs.
- Multiple simultaneously active logical configurations, subject to deterministic conflict validation.
- Public/private service publishing from local machines through reverse tunnels.
- A central dashboard that shows workers, VPNs, devices, users, grants, services, connectivity and audit activity.

This is **not primarily a consumer privacy VPN or an anonymity product**. The core purpose is controlled connectivity to authorized private networks, machines and services. Optional full-tunnel internet egress can be supported as a separately authorized configuration type, but it must not be the default assumption.

A useful product shorthand is:

- **Connect:** Securely connect authorized devices and networks.
- **Control:** Decide which users and devices can reach which resources.
- **Expose:** Publish approved local services without ordinary inbound port-forwarding.

The product is conceptually in the space of Tailscale/NetBird plus a managed WireGuard control plane and Cloudflare-Tunnel-style ingress, but it should own its product model and authorization semantics.

## 1.1 Core product principles

1. **Identity before connectivity.** A downloaded client is not an authorized client.
2. **Grant-based access.** Users see and can activate only the VPNs/configurations granted to them.
3. **Least privilege.** Default deny; grant only the required resources and protocols.
4. **Configuration composition.** Multiple logical configurations can be enabled together where their network effects are compatible.
5. **Deterministic conflicts.** Never silently choose one route when two active configurations claim an incompatible destination.
6. **Control plane is not data plane.** The dashboard authorizes and coordinates; WireGuard transports encrypted packets.
7. **Workers are independent agents.** A worker can run beside the control plane or on a remote host and connects outbound to the control plane.
8. **Service publishing is separate from VPN membership.** Publishing one local service must not expose the whole host or its private network.
9. **Portable product model.** Desktop and mobile use the same backend concepts and connection-planning contract, with platform-specific tunnel adapters.
10. **Self-hostability.** The architecture must support one-machine development and split deployments, with a future path to multiple workers and high availability.

---

# 2. Product Components and Deployment Boundaries

There are exactly **four product components** from the user's perspective:

1. Admin Dashboard.
2. WireGuard Worker.
3. Desktop Application.
4. Mobile Application.

The backend API, database, queue and dashboard frontend are subcomponents of the **Admin Dashboard / Control Plane**, not additional end-user products. Ingress and relay functionality can be implemented as worker capabilities or worker-adjacent infrastructure services; they are not additional user-facing apps.

## 2.1 Component 1 — Admin Dashboard / Control Plane

The control plane is the authoritative source for identity, grants, policy, catalog and desired configuration state.

### Responsibilities

- Organization and tenant management.
- Admin and user authentication.
- Email verification and invitation.
- User access request workflow.
- Device enrollment and device approval.
- User groups and membership.
- Worker registration, credentials, status and capability reporting.
- VPN gateway registration and metadata.
- Country, region, city and location labels.
- WireGuard interface and endpoint inventory.
- Logical configuration/profile creation.
- Resource catalogue (CIDRs, IPs, hostnames, services, protocol/port definitions).
- Access grants and revocations.
- Policy evaluation and connection-plan generation.
- Service publishing approvals, domains and routing metadata.
- Dashboard telemetry, audit events and notifications.
- Desired-state revisions distributed to workers.

### Non-responsibilities

- It must not transport ordinary user application packets.
- It must not need access to client private WireGuard keys.
- It must not accept arbitrary remote shell commands as a worker API.
- It must not assume that a successful API response means a WireGuard handshake or end-to-end service is healthy.

## 2.2 Component 2 — WireGuard Worker

A worker is an independently deployable infrastructure agent installed on a machine that can manage one or more WireGuard server interfaces and the associated networking configuration.

A worker may run:

- On the same machine as the dashboard/control-plane deployment.
- On a separate VM or bare-metal host.
- At a remote site or in a different country.
- In a future deployment, as one of multiple workers supporting a logical VPN/network.

### Worker responsibilities

- Register with the control plane.
- Authenticate using a worker-specific identity (mTLS certificate or equivalent strong machine identity).
- Maintain an outbound secure management connection to the control plane.
- Send heartbeat, health, capacity and version telemetry.
- Receive versioned desired state and typed commands.
- Reconcile WireGuard interfaces, peers, routes and firewall state.
- Allocate or apply addresses supplied by the control plane's allocation service.
- Enforce server-side network access policies using firewall/network controls.
- Report peer handshakes and transfer counters.
- Optionally host ingress/reverse-tunnel and relay capabilities.
- Preserve last-known-good configuration when disconnected from control plane, subject to grant expiry/revocation policy.
- Report actual state and errors so the dashboard can compare desired and applied state.

### Worker non-responsibilities

- It must not decide user identity or invent grants.
- It must not issue itself new privileges.
- It must not receive client private keys.
- It must not execute arbitrary dashboard-provided shell strings.
- It must not assume that a client is online solely because a peer entry exists.

### Worker-to-control-plane connectivity

Workers should initiate outbound connectivity to a configured public control-plane URL. Prefer gRPC over mutually authenticated TLS for streaming/control messages, or HTTPS plus a long-lived WebSocket if operational simplicity is more important initially.

Do not require an inbound administrative port on the worker for ordinary management. The worker must have a stable authenticated identity, certificate rotation/revocation, heartbeat timeout, reconnect/backoff and desired-state reconciliation.

Important: the worker's outbound control connection is **not** the WireGuard data path. Clients still need a reachable WireGuard UDP endpoint or an explicit NAT traversal/relay path. If a worker is behind NAT, a control-plane connection alone does not make its UDP listener reachable.

## 2.3 Component 3 — Desktop Application

Target platforms: Windows and Linux initially; macOS can follow once the networking adapter is stable.

### Responsibilities

- Sign-in, sign-out and token refresh.
- Device registration and pending/approved/denied state.
- Locally generate and protect WireGuard key material.
- Fetch the user's authorized VPN/configuration catalogue.
- Display country flags, country names, city/region, worker/gateway health and latency where measured.
- Let users activate/deactivate multiple logical configurations.
- Use the Connection Orchestrator to build and validate an effective connection plan.
- Apply approved peers, routes, DNS and local networking state through a privileged background service/agent.
- Report device heartbeat and connection health.
- Show active VPNs/configurations, connected resources and clear conflict messages.
- Support local service registration/publishing in a later phase.
- Provide diagnostics without exposing secrets.

The GUI must not be responsible for privileged route, firewall or WireGuard operations. Use a background service with a narrow, authenticated local IPC interface. The service must validate every request and should run with only the privileges necessary for network changes.

## 2.4 Component 4 — Mobile Application

Target platforms: Android and iOS.

### Responsibilities

- Sign-in and device enrollment.
- Display only authorized VPNs/configurations.
- Allow multiple logical configurations to be selected.
- Submit selections to the connection planner.
- Apply the resulting aggregate plan through a single OS-level VPN service/provider per app session.
- Report connection state and diagnostics.
- Handle OS permission, battery and lifecycle constraints.

### Platform constraint

Do not attempt to start one independent OS VPN service for every selected logical configuration. Android's `VpnService` is the app's VPN service and Android documents that only one VPN connection is active at a time; creating another deactivates the existing interface. iOS packet-tunnel integration uses Network Extension and a `NEPacketTunnelProvider` session. Therefore, the product should expose **one logical OS VPN session** and aggregate compatible WireGuard peers/routes/configuration into it.

The mobile implementation must be validated against the current Android and Apple platform documentation and the selected WireGuard library. Do not assume desktop networking APIs or privileges exist on mobile.

---

# 3. Terminology and Domain Model

Use these terms consistently in code, API schemas and UI.

| Term | Definition |
|---|---|
| Organization | Tenant/security boundary containing users, devices, workers, VPNs and policies. |
| User | Human identity authenticated by the control plane. |
| Group | Collection of users used for grant assignment. |
| Device | An enrolled desktop/mobile machine with a device identity and public key material. |
| Worker | Infrastructure agent that manages one or more VPN gateways/interfaces. |
| VPN | Product-level logical gateway/network, usually hosted by a worker and presented with country/city metadata. |
| WireGuard interface | Actual OS-level WireGuard interface managed by a worker or client tunnel engine. |
| Configuration (access profile) | Logical bundle of resources and allowed access that the user may activate. It is **not necessarily a standalone `.conf` file or independent OS VPN**. |
| Resource | A destination: host IP, CIDR subnet, hostname/domain, or named service with protocol/port constraints. |
| Grant | Authorization that makes a VPN/configuration available to a user, group or device. |
| Policy | Rule evaluated by the control plane and enforced at the trusted network boundary. |
| Connection plan | Server-authorized, revisioned aggregate representation of the currently selected logical configurations and the resulting peers/routes/DNS/resources. |
| Published service | A local service deliberately exposed through a private or public reverse tunnel. |
| Ingress | Public or private entry point that accepts service traffic and forwards it over an authenticated tunnel. |
| Relay | Fallback transport path where direct peer-to-peer connectivity is not possible. |

## 3.1 Required relationship model

```text
Organization
  ├── Users
  │    ├── Group memberships
  │    ├── Devices
  │    └── Grants
  ├── Workers
  │    └── VPNs
  │         ├── WireGuard interfaces
  │         ├── Configurations (access profiles)
  │         │    └── Resources
  │         └── Published services (where applicable)
  └── Policies / Audit events
```

A user can have multiple devices. A device can be enrolled in an organization and authorized for multiple VPNs. A VPN has multiple access configurations. A configuration contains one or more resources. Grants determine which configurations are visible/activatable. A worker can manage multiple VPNs; a VPN may later have multiple workers for high availability, but MVP should use one active owner worker per VPN.

---

# 4. Identity, Authentication, Enrollment and Approval

## 4.1 User registration and authentication

A downloaded client does not confer access. A user must authenticate against the control plane.

Recommended initial flow:

1. User enters email and password or uses an approved identity provider.
2. Control plane verifies email ownership.
3. User requests access to an organization or accepts an invitation.
4. Admin policy determines whether the user is automatically accepted or requires approval.
5. User receives only the organizations and resources they are authorized to see.

Future authentication: OIDC/SSO, passkeys, MFA and SCIM. Do not block MVP on enterprise SSO.

## 4.2 Device enrollment

User approval and device approval are separate decisions.

Example:

- Alice is an approved user.
- Alice registers a new laptop.
- Organization policy may still require an administrator to approve that laptop.
- Admin can revoke the laptop without deleting Alice's account or revoking her other devices.

Supported device-enrollment policies:

| Policy | Behaviour |
|---|---|
| Manual | Every newly registered device requires administrator approval. |
| User-approved | Approved users may register their own additional devices. |
| Automatic | Users matching an explicitly configured organization/domain/group rule may enroll automatically. |

### Device key management

- Generate WireGuard key material on the device using a cryptographically secure source.
- Private key must remain in OS-protected local storage (e.g. OS keychain/credential vault or a protected service account store).
- Send only public key material to the control plane/worker.
- Never place private keys in logs, crash reports, telemetry or API responses.
- Support rotation and revocation.
- Use a separate application/device identity credential for API authentication; do not treat the WireGuard public key as a user login credential.

**MVP key-scope recommendation:** use one WireGuard client keypair per enrolled device's logical client tunnel identity and register its public key with each authorized gateway. Each gateway still has an independent peer record and separate assigned tunnel address/policy. This makes it possible to aggregate multiple gateway peers in one client WireGuard interface. Document the cross-gateway blast radius: revoking/rotating the device key requires updating all gateway peer records. A future high-isolation mode may use separate tunnel engines/keys per network, but that adds platform complexity and must be designed explicitly.

## 4.3 Enrollment state machine

```mermaid
stateDiagram-v2
    [*] --> Requested
    Requested --> PendingEmailVerification
    PendingEmailVerification --> PendingUserApproval: Email verified
    PendingEmailVerification --> Rejected: Verification expired/failed
    PendingUserApproval --> Approved: Admin approves
    PendingUserApproval --> Rejected: Admin denies
    Approved --> DevicePending: Device registers
    DevicePending --> DeviceApproved: Device approval succeeds
    DevicePending --> DeviceDenied: Device denied
    DeviceApproved --> Active: Valid grant + valid device
    Active --> Suspended: Admin/user suspension
    Active --> Revoked: Device or user revoked
    Suspended --> Active: Reinstated after revalidation
    Revoked --> [*]
    Rejected --> [*]
    DeviceDenied --> [*]
```

Approval and denial actions must be audited. Re-enrollment after revocation must be an explicit policy decision, not an accidental reuse of an old device record.

---

# 5. VPN Gateways, Workers, Locations and Country Presentation

## 5.1 VPN gateway object

A VPN is a logical network/gateway with fields such as:

- Stable ID and organization ID.
- Display name.
- Worker owner ID.
- Country code (ISO 3166-1 alpha-2).
- Country display name and flag derived from country code.
- City/region/optional site label.
- Public WireGuard endpoint hostname/IP and UDP port.
- Supported protocols/capabilities.
- Interface/network pool information.
- Optional internet egress capability.
- Health and status.
- Created/updated timestamps.

Country and city must be administrator-managed metadata. Do not infer the country exclusively from the server's public IP. The displayed location is a label for the gateway's configured/verified location; it is not automatically a guarantee that traffic exits to the internet from that country.

If internet egress is supported, expose separate fields for the egress IP and last verification time. Do not label a gateway as a confirmed country-specific internet exit unless that is checked.

## 5.2 Worker-to-VPN relationship

- One worker can manage multiple VPNs/interfaces.
- MVP: each VPN has one active worker owner.
- Future: a VPN may have active/standby or clustered workers.
- A worker can be in a different country from the control plane.
- Dashboard URL is the worker's management destination, not necessarily the clients' WireGuard UDP endpoint.

## 5.3 One WireGuard server, multiple configurations

This is explicitly supported.

A single VPN/gateway can have multiple logical access configurations, for example:

- Engineering Access.
- Database Access.
- Monitoring.
- Production Access.

When a user activates two configurations belonging to the same VPN:

1. The backend verifies grants for both.
2. It calculates the union of resources/permissions.
3. Duplicate identical resources are deduplicated.
4. Compatible routes are aggregated.
5. The worker applies the peer's combined network/firewall authorization.
6. The client maintains one logical peer connection to that VPN, not two competing OS VPNs.

A profile toggle changes the user's desired access set; it should not create a second server for the same gateway.

## 5.4 Multiple VPNs

A user may activate configurations from different VPNs simultaneously where the resulting connection plan is compatible. Each VPN may correspond to a separate remote WireGuard server peer in the aggregate client tunnel.

WireGuard supports multiple peers on one interface. A WireGuard interface has one local private key and multiple remote peers; `AllowedIPs` associates tunnel IP prefixes with peers and participates in cryptokey routing. The client connection planner must produce non-conflicting destination prefixes for the peers in an aggregate interface, or use a more isolated platform-specific design.

Do not confuse:

- Client-side `AllowedIPs`: destinations routed to a particular remote peer, plus cryptokey routing semantics.
- Server-side `AllowedIPs`: the client tunnel address(es)/source prefixes associated with that client peer.
- Firewall policy: the authoritative allow/deny enforcement for resources and ports.

WireGuard `AllowedIPs` alone is not the product's user/group/service authorization system.

---

# 6. Grants, Groups and Authorization Engine

## 6.1 Grant targets

A grant can target:

- A user.
- A group.
- A device (optional narrowing/exception).

A grant references a VPN and one or more configurations. Do not grant an entire VPN by default merely because one configuration is granted.

Grant fields should include:

- Organization ID.
- Subject type and subject ID.
- VPN ID.
- Configuration ID (one record per grant target/profile is acceptable).
- Status: pending, active, suspended, revoked, expired.
- Optional valid-from and valid-until.
- Created by and audit metadata.
- Optional justification/ticket reference.

## 6.2 Authorization evaluation

Use default-deny. Effective permission is calculated on the backend. Client catalog filtering is a UX feature, not the security boundary.

Recommended deterministic rule semantics:

1. User/device must be active and belong to the organization.
2. Device must be approved and not revoked.
3. Grant must be active and within its validity window.
4. Organization/VPN/configuration must be active.
5. Resource and protocol/port permission must be allowed by policy.
6. Explicit deny policies override applicable allows.
7. Missing/ambiguous/invalid policy results in deny.

Group membership and grant changes should trigger a new authorization/connection-plan revision and reconciliation at affected workers.

## 6.3 Example grant model

```yaml
subject:
  type: group
  id: developers
vpn_id: germany-frankfurt
configuration_ids:
  - engineering-access
  - development-servers
validity:
  not_before: null
  expires_at: null
status: active
```

Illustrative only; implement a validated schema and store normalized records in the database.

## 6.4 Access policy dimensions

At minimum:

- Source subject: user, group, device or derived device tag.
- Destination: resource, resource group, CIDR, service or VPN.
- Protocol: TCP, UDP, ICMP where supported.
- Port/port range where applicable.
- Action: allow/deny.
- Optional conditions: validity period, device approval/posture, source network or other future attributes.

MVP should keep conditions limited and deterministic. Do not introduce a complex policy language before basic resource-level ACLs work.

## 6.5 Enforcement location

- Control plane validates grants and generates authorized connection plans.
- Worker enforces network-layer restrictions using nftables or an equivalent platform firewall.
- Client applies routes to avoid sending unrelated traffic through the tunnel.
- Ingress enforces service-level authentication/authorization for published services.
- Sensitive resources may additionally enforce their own authentication.

The worker must not rely only on client-provided claims. Each peer is bound to a server-side device record and a server-side permitted resource set.

---

# 7. Logical Configurations and the Connection Orchestrator

The Connection Orchestrator is a first-class subsystem in desktop and mobile clients. The backend provides a server-authorized connection plan; the client validates platform-specific route compatibility and applies it atomically.

## 7.1 Configuration definition

A configuration/profile is a named access bundle associated with one VPN. It may contain:

- Resource IDs.
- Destination CIDRs/IPs.
- DNS suffixes/resolvers.
- Protocol/port permissions.
- Optional access conditions.
- Optional route priority (only where explicitly designed).
- Optional full-tunnel internet egress flag (separate privileged profile type).

It does not need to contain a complete standalone WireGuard private key or independently activated OS VPN profile.

## 7.2 Selection model

The client stores a desired set of selected configuration IDs, but the backend revalidates the whole set every time it is changed or renewed.

Example:

```json
{
  "device_id": "device_123",
  "selection_revision": 42,
  "selected_configurations": [
    "germany.engineering",
    "germany.database",
    "india.monitoring"
  ]
}
```

The server returns an approved, versioned connection plan. The above is a request, not proof of authorization.

## 7.3 Case A — Multiple configurations from the same VPN

This must work when their access profiles are compatible.

Example:

- Germany / Engineering Access grants `10.50.0.0/16`.
- Germany / Database Access grants `10.60.0.0/16`.
- Both selected: one logical Germany gateway connection with both routes/resources.

Rules:

- Merge the effective resource set.
- Deduplicate identical resource IDs and identical resource definitions.
- Merge permissions according to policy semantics.
- Denies override allows.
- If the profiles define genuinely incompatible metadata for the same resource, reject the selection and report the data conflict.
- One user/device peer at the gateway is enough; update the peer's authorization set rather than creating duplicate peer identities for each profile.

## 7.4 Case B — Configurations from different VPNs

Different VPNs may be selected together only if their effective network effects are compatible.

Examples of conflicts:

- Two VPNs claim the same resource or destination IP/CIDR but route it through different gateways.
- Overlapping CIDR routes create ambiguous peer selection.
- Two private DNS configurations claim the same suffix with different resolvers.
- Two full-tunnel profiles both claim the default route.
- A VPN route collides with a locally connected network (e.g. user's Wi-Fi subnet).
- Incompatible routes or service bindings create a local port conflict.

MVP behaviour: reject the new selection atomically with a clear explanation. Do not silently replace or reroute existing traffic.

Future options (not MVP): route priority, active/standby ownership, explicit split-horizon DNS, network namespaces/VRFs, address translation or policy routing. These require a deliberate design and user/admin visibility.

## 7.5 Conflict detection model

Conflict checks should include at least:

| Conflict class | Detection |
|---|---|
| Same resource | Stable resource ID or canonical identity matches but ownership/path differs. |
| Exact route collision | Identical CIDR claimed by different VPN peers. |
| Overlapping CIDR | CIDR overlap across different gateway peers. |
| DNS suffix collision | Same/overlapping domain suffix mapped to incompatible resolvers. |
| Default route collision | More than one selected profile claims `0.0.0.0/0` or `::/0`. |
| Local subnet collision | Selected tunnel prefix overlaps a currently connected local subnet. |
| Local port collision | Two local listeners/proxies need the same bind address/port. |
| Resource metadata collision | Same canonical resource has inconsistent protocol, port, owner or gateway metadata. |

Important nuance: the product may treat an identical resource exposed through two paths as an intentional HA/failover case in the future. MVP must treat duplicate ownership across different VPNs as a conflict unless an administrator explicitly marks the routes as a shared failover set.

## 7.6 Connection-plan calculation flow

```mermaid
flowchart TD
    A[User toggles a configuration] --> B[Client submits desired selection set]
    B --> C[Control plane authenticates user and device]
    C --> D{Device and grants valid?}
    D -- No --> X[Reject: unauthorized]
    D -- Yes --> E[Load configurations and resource definitions]
    E --> F[Expand groups and effective policies]
    F --> G[Merge configurations per VPN]
    G --> H[Deduplicate same-VPN resources]
    H --> I[Build aggregate routes, DNS and peer plan]
    I --> J{Cross-VPN and local-network conflicts?}
    J -- Yes --> Y[Reject atomically with conflict details]
    J -- No --> K[Issue signed/versioned connection plan]
    K --> L[Worker reconciles peer and firewall state]
    L --> M{Worker applied desired revision?}
    M -- No --> N[Report provisioning failure; keep prior plan]
    M -- Yes --> O[Client applies aggregate tunnel plan]
    O --> P{Handshake and reachability checks pass?}
    P -- No --> Q[Show degraded/failed status and diagnostics]
    P -- Yes --> R[Mark selected configurations active]
```

## 7.7 Atomic apply and rollback

Never partially activate a multi-configuration selection.

Recommended sequence:

1. Calculate candidate connection plan.
2. Validate all grants, resources, routes, DNS and local conflicts.
3. Persist desired revision.
4. Instruct all required workers to prepare/apply the revision.
5. Wait for required workers to report successful application or timeout.
6. Deliver the plan to the client.
7. Client applies routes/tunnel configuration atomically where platform APIs allow.
8. Run reachability/health checks.
9. Mark revision active only when the platform reports the tunnel established and the required worker state is applied.
10. On failure, restore last-known-good client plan and instruct workers to roll back or retain the previous safe policy.

The implementation must explicitly handle partial worker success across multiple VPNs. A future implementation may use two-phase prepare/commit; MVP can use revisioned reconciliation with safe rollback.

## 7.8 Connection states

Use clear distinct states rather than one boolean:

- `disconnected`
- `selection_pending`
- `validating`
- `provisioning`
- `connecting`
- `connected`
- `degraded`
- `conflict`
- `authorization_expired`
- `worker_unavailable`
- `failed`
- `disconnecting`

A WireGuard latest handshake is not by itself proof that every resource is reachable. Use agent heartbeat, handshake counters and optional per-resource health probes.

---

# 8. WireGuard and Network Architecture

## 8.1 WireGuard usage

Use WireGuard as the data plane. Use supported upstream tools/implementations for key management, interface creation and peer configuration.

Suggested approach:

- Linux worker: native kernel WireGuard interface where available; manage via `wg`, `ip`/netlink and nftables.
- Non-Linux clients: use appropriate upstream or platform-supported WireGuard implementation/library.
- Go userspace implementation (`wireguard-go`) can be evaluated where a userspace engine is required; prefer native kernel support on Linux for server-side performance/integration.
- Do not write a custom cryptographic transport.

## 8.2 One server interface versus multiple interfaces

A Linux worker can manage multiple WireGuard interfaces, e.g.:

| Interface | Network | UDP port | Purpose |
|---|---|---:|---|
| `wg0` | `10.20.0.0/16` | 51820 | Private engineering network |
| `wg1` | `10.30.0.0/16` | 51821 | Infrastructure network |
| `wg2` | `10.40.0.0/16` | 51822 | Guest network |

For MVP, prefer **one interface per VPN gateway/network**, not one interface per access configuration. Access configurations are profiles/policy bundles within the VPN. Use multiple interfaces only when actual network isolation, independent keys, ports, routing domains or operational boundaries require it.

One worker can manage several VPN interfaces.

## 8.3 Peer model

A device peer contains:

- Device public key.
- Assigned client tunnel IP address(es).
- Allowed source prefixes on the server.
- Device ID and organization ID.
- Effective permitted resources.
- Peer expiry/revocation metadata.

The client-side peer entry contains:

- Worker/gateway public key.
- Endpoint host/port.
- Destination prefixes routed to this gateway.
- Persistent keepalive when required by NAT characteristics.

Use separate address pools per VPN/network to avoid collisions where possible. Ensure the client aggregate plan can distinguish which remote peer owns each destination prefix.

## 8.4 Routing and firewall enforcement

- WireGuard `AllowedIPs` provides cryptokey routing and peer-to-IP association; it is not a substitute for resource-level ACL enforcement.
- The worker must enforce permitted traffic with a firewall/network policy layer.
- Default-deny inbound forwarding from tunnel peers.
- Explicitly allow only approved source device identity, destination resource, protocol and port combinations.
- Ensure peer source IP spoofing is prevented by the WireGuard peer mapping and firewall rules.
- Protect worker management ports from exposure through client VPN networks unless explicitly required.
- Do not accidentally route the control-plane management connection through a VPN that depends on the same worker without an explicit bootstrap/endpoint exclusion strategy.

## 8.5 Direct peer-to-peer and relay evolution

MVP can begin with a central WireGuard gateway/hub model. Later versions may add direct peer-to-peer connectivity:

- Control-plane peer coordination.
- Endpoint discovery/STUN.
- UDP hole punching.
- Direct WireGuard path negotiation.
- Relay fallback when direct connectivity fails.
- Path-health and relay/direct observability.

Do not make NAT traversal a prerequisite for the first useful private-network MVP. A central gateway is easier to validate. Design the peer and endpoint metadata so direct connectivity can be added without changing user/grant concepts.

---

# 9. Service Publishing and Reverse Tunnels

Service publishing is a major product capability, but it is separate from VPN membership and should be phased after the private network foundation.

## 9.1 Use case

A user has a local service:

- Grafana at `localhost:3000`.
- Jupyter at `localhost:8888`.
- Development API at `localhost:8000`.
- SSH at `localhost:22`.

The user registers a service in the client. The service may be exposed privately to authorized organization members or publicly through a domain, depending on administrative grants and policy.

## 9.2 Reverse-tunnel flow

```mermaid
flowchart TD
    A[Internet user or authorized private client] --> B[Public/private DNS name]
    B --> C[Ingress endpoint on worker infrastructure]
    C --> D[Ingress authentication and service policy]
    D --> E[Authenticated persistent reverse tunnel]
    E --> F[Desktop/mobile service agent]
    F --> G[Local service localhost:port]
```

The local machine initiates an outbound connection to the ingress infrastructure. The ingress multiplexes accepted requests over the authenticated tunnel to the local service. The local machine does not need a public inbound port for this path.

## 9.3 Publishing modes

| Mode | Example | Default access |
|---|---|---|
| Private network service | `grafana.internal` | Authorized VPN members only |
| Private reverse tunnel | Private URL through ingress | User/group/device grant required |
| Public HTTP/HTTPS | `app.example.com` | Public or ingress-authenticated, explicitly configured |
| Private TCP forwarding | SSH or database access | Authorized identity only |
| Public TCP forwarding | Explicit external TCP endpoint | Disabled by default; requires elevated admin approval |

## 9.4 Security requirements

- Publishing one service must not expose the host's other ports or subnet.
- Default bind target should be loopback (`127.0.0.1` / `::1`) unless an admin explicitly permits another target.
- Service registration must specify local target, protocol, visibility, owner device and policy.
- Public HTTP should use TLS and a managed certificate lifecycle.
- Ingress must enforce authentication/authorization before forwarding when configured as private/authenticated.
- Apply rate limits, connection limits and request/body limits as appropriate.
- Prevent arbitrary destination forwarding and SSRF-style access to unintended local or cloud metadata addresses.
- Validate hostnames, ports, target addresses and DNS ownership.
- Record publication changes and service access audit events where observable.
- Public SSH should not be a default feature. Prefer private SSH through the overlay; if public TCP/SSH is later supported, require explicit approval and strong independent SSH authentication.

## 9.5 Component ownership

Ingress/reverse-tunnel functionality may be implemented as a worker capability/subsystem or as a separately deployed service managed by the worker. It is not a fifth client-facing product component. The control plane manages registrations, grants, domains and policies; the worker/ingress data path transports traffic.

---

# 10. Admin Dashboard Requirements

The dashboard should be organized around the following sections.

## 10.1 Overview

- Organization/network health.
- Connected/online devices (with source and last-seen semantics).
- Registered devices.
- Pending user/device approvals.
- Online/offline workers.
- VPN count and health.
- Published services and current exposure status.
- Traffic counters.
- Recent security/audit events.
- Alerts: expired certificates, worker lag, failed configuration revisions, suspicious activity.

## 10.2 Users and Groups

- Search/filter users.
- Invite user.
- Approve/deny access request.
- Suspend/restore/revoke user.
- Create groups and manage memberships.
- View devices, grants and recent activity for each user.

## 10.3 Devices

- Device name, platform and OS version.
- Client version.
- Enrollment/approval state.
- Assigned tunnel IP(s).
- Public key fingerprint (never private key).
- Online/last-seen status.
- Last WireGuard handshake per gateway.
- Bytes sent/received per gateway where available.
- Active configuration selection.
- Revoke device / rotate key.

## 10.4 Workers

- Worker name/ID and host metadata.
- Country/city/site label when relevant.
- Agent version and capabilities.
- Control-channel status and last heartbeat.
- Desired revision vs applied revision.
- Managed VPNs and interfaces.
- CPU/memory/disk/network health where appropriate.
- Latest errors and reconciliation history.
- Rotate/revoke worker identity.

## 10.5 VPNs and Configurations

- VPN display name and location/country flag.
- Worker assignment.
- Endpoint host/port and public key.
- Interface/network pools.
- VPN health and active peers.
- Create/edit/disable VPN.
- Create/edit/disable configurations.
- Attach resources and policies to configurations.
- View grants and effective configuration composition.

## 10.6 Grants and Access Policies

- Grant to user/group/device.
- Select VPN.
- Select one or more configurations.
- Optional expiry and justification.
- Suspend/revoke.
- Explain effective access (why a user can access a resource).
- Preview policy impact before applying changes.

## 10.7 Published Services

- Service name and owning device.
- Local target address/port/protocol.
- Private/public visibility.
- Domain and TLS status.
- Authorized users/groups.
- Worker/ingress path status.
- Disable/revoke publication.

## 10.8 Activity and Audit

Capture at least:

- Login and failed login.
- Email verification and invitation.
- Enrollment request/approval/denial.
- Device approval/revocation/key rotation.
- Grant create/update/suspend/revoke/expiry.
- Group membership changes.
- VPN/configuration/resource/policy changes.
- Worker registration/certificate rotation/revocation.
- Worker desired/applied revision events.
- Connection-plan approval/rejection/conflict.
- Published-service create/update/disable.
- Admin actions.

Do not claim visibility into every application-layer packet or command unless that telemetry is actually implemented. WireGuard counters and handshake timestamps do not reveal arbitrary application semantics.

---

# 11. Client UX Requirements

## 11.1 VPN catalogue presentation

Display:

- Country flag based on ISO country code.
- Country name.
- City/region/site.
- VPN/gateway name.
- Health/availability state.
- Measured latency (label it as a measurement and show when it was sampled).
- Available configuration profiles.
- Number of resources in each profile.
- Whether a profile is active, unavailable or in conflict.

Example catalogue entry:

```text
🇩🇪 Germany
Frankfurt — FRA-01
Engineering Access       Active
Database Access          Available
Production Access        Not granted
```

Country flags are presentation metadata, not an authorization or geolocation security mechanism.

## 11.2 Connection screen

Show:

- Current overall connection state.
- VPN gateways selected.
- Active configurations within each VPN.
- Effective resources/routes summary.
- Connection type: direct, hub, relay (when implemented).
- Measured latency and last successful handshake.
- Bytes sent/received.
- Last sync/authorization revision.
- Clear reconnect/disconnect controls.

## 11.3 Conflict UX

Conflict errors must explain:

- Which new configuration was rejected.
- Which existing configuration/gateway conflicts.
- The destination/resource or route that overlaps.
- Whether the issue is a duplicate resource, overlapping CIDR, DNS conflict, default route or local subnet conflict.
- What the user/admin can do next.

Do not display raw internal stack traces or expose resources the user is not allowed to know about. If the conflicting resource is confidential, use a safe generic message while retaining detail in admin diagnostics.

---

# 12. Control-Plane API and Worker Protocol

API paths below are initial design suggestions. The agent should generate OpenAPI definitions and ADRs before treating them as fixed.

## 12.1 User/client API groups

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/auth/register` | Register user / request invitation flow |
| POST | `/api/v1/auth/login` | Authenticate |
| POST | `/api/v1/auth/refresh` | Rotate/refresh session tokens |
| POST | `/api/v1/auth/logout` | Revoke session |
| POST | `/api/v1/enrollments` | Create user/device enrollment request |
| GET | `/api/v1/me` | Current user and organization memberships |
| GET | `/api/v1/devices` | List user's devices |
| POST | `/api/v1/devices` | Register device public key and metadata |
| GET | `/api/v1/catalog` | Authorized VPN/configuration catalogue |
| POST | `/api/v1/connection-plans/validate` | Validate desired configuration selection and return conflicts or candidate plan |
| POST | `/api/v1/connection-plans` | Create/persist desired plan revision |
| GET | `/api/v1/connection-plans/{id}` | Fetch plan status/details |
| POST | `/api/v1/connection-plans/{id}/disconnect` | Request disconnect/deprovision |
| POST | `/api/v1/heartbeats` | Client heartbeat and health summary |
| GET | `/api/v1/services/catalog` | Authorized service catalogue |
| POST | `/api/v1/services` | Register local service (later phase) |

Every endpoint must enforce tenant scoping and authorization. The route list is not a substitute for endpoint-specific access checks.

## 12.2 Admin API groups

- `/api/v1/admin/users`
- `/api/v1/admin/groups`
- `/api/v1/admin/devices`
- `/api/v1/admin/workers`
- `/api/v1/admin/vpns`
- `/api/v1/admin/configurations`
- `/api/v1/admin/resources`
- `/api/v1/admin/grants`
- `/api/v1/admin/policies`
- `/api/v1/admin/published-services`
- `/api/v1/admin/audit-events`

Use explicit RBAC for admin roles (e.g. organization owner, administrator, network operator, auditor). Not every admin should be able to read secrets or alter all security settings.

## 12.3 Worker enrollment protocol

1. Admin creates a one-time, short-lived registration token.
2. Worker is configured with control-plane URL and token.
3. Worker creates/uses a local machine identity and registers.
4. Control plane validates token, organization and worker metadata.
5. Control plane issues a worker-specific certificate/credential.
6. Worker establishes mTLS control channel.
7. Admin approves/assigns worker if required.
8. Worker reports capabilities and actual managed state.
9. Control plane assigns VPNs and desired revisions.

Registration tokens must be single-use, hashed at rest, short-lived and auditable.

## 12.4 Worker command model

Prefer typed desired-state messages over shell commands.

Example (illustrative):

```json
{
  "message_id": "msg_01J...",
  "worker_id": "worker_de_fra_01",
  "organization_id": "org_123",
  "revision": 43,
  "operation": "RECONCILE_VPN_PEER",
  "vpn_id": "germany-frankfurt",
  "device_id": "device_123",
  "peer": {
    "public_key": "CLIENT_PUBLIC_KEY",
    "assigned_tunnel_ip": "10.20.0.12/32",
    "allowed_source_prefixes": ["10.20.0.12/32"]
  },
  "effective_policy_id": "policy_rev_43"
}
```

The worker must validate schema, organization ownership, VPN assignment, monotonic revision, operation allowlist and policy. It must return structured success/failure, applied revision, error code and safe diagnostic details.

## 12.5 Revision and idempotency semantics

- Every desired state has a monotonically increasing revision per worker/VPN scope.
- Replaying the same command/message ID must be idempotent.
- A worker must reject stale revisions.
- Worker reports desired revision and applied revision.
- Control plane must be able to retry safely.
- Worker reconnect must trigger full reconciliation from current desired state, not replay an unbounded sequence of stale shell-like actions.

## 12.6 Example connection plan response

```json
{
  "plan_id": "plan_456",
  "revision": 42,
  "device_id": "device_123",
  "expires_at": "2026-11-27T20:00:00Z",
  "selected_configurations": [
    "germany.engineering",
    "germany.database",
    "india.monitoring"
  ],
  "gateways": [
    {
      "vpn_id": "germany-frankfurt",
      "worker_id": "worker_de_fra_01",
      "endpoint": "de-fra.example.net:51820",
      "server_public_key": "SERVER_PUBLIC_KEY",
      "client_tunnel_address": "10.20.0.12/32",
      "routes": ["10.50.0.0/16", "10.60.0.0/16"],
      "dns": [{"suffix": "de.internal", "servers": ["10.20.0.1"]}]
    },
    {
      "vpn_id": "india-gateway",
      "worker_id": "worker_in_mum_01",
      "endpoint": "in-mum.example.net:51820",
      "server_public_key": "SERVER_PUBLIC_KEY_2",
      "client_tunnel_address": "10.30.0.12/32",
      "routes": ["10.80.0.0/16"],
      "dns": [{"suffix": "in.internal", "servers": ["10.30.0.1"]}]
    }
  ],
  "policy_revision": 91
}
```

This is an example of the logical plan, not a raw WireGuard config. The client adapter derives an implementation-specific tunnel configuration. Never include the client's private key in this response.

---

# 13. Suggested Data Model

Use PostgreSQL with UUID/ULID primary keys, tenant scoping, foreign keys and indexed lookup fields. Store secrets separately or encrypted with a KMS/secret store where applicable. Private client keys are never stored server-side.

## 13.1 Core tables

| Table | Key fields / purpose |
|---|---|
| `organizations` | `id`, `name`, `slug`, `status`, timestamps |
| `users` | `id`, `status`, display name, auth subject, timestamps |
| `user_emails` | `user_id`, normalized email, verified timestamp, primary flag |
| `organization_members` | `organization_id`, `user_id`, role, status |
| `groups` | `id`, `organization_id`, name, description, status |
| `group_members` | `group_id`, `user_id`, membership status |
| `devices` | `id`, `organization_id`, `user_id`, name, platform, OS/client version, approval/status, last seen |
| `device_keys` | `device_id`, public key, key type, fingerprint, created/retired timestamp, status |
| `workers` | `id`, `organization_id`, name, status, version, capabilities, last heartbeat, desired/applied revision |
| `worker_credentials` | worker certificate metadata, serial, validity, revocation status; never expose private certificate key |
| `vpns` | `id`, `organization_id`, `worker_id`, name, country code, city, region, endpoint host/port, server public key, status, type/capabilities |
| `vpn_interfaces` | `id`, `vpn_id`, interface name, listen port, tunnel address pool, network/MTU, state |
| `configurations` | `id`, `vpn_id`, name, description, status, configuration type |
| `resources` | `id`, `organization_id`, canonical identity, type, CIDR/IP/hostname/service metadata, owner VPN, status |
| `configuration_resources` | `configuration_id`, `resource_id`, protocol, ports, access mode |
| `grants` | subject type/id, VPN/config ID, status, validity, created_by, justification |
| `policies` | policy scope, source, destination, protocol, ports, action, priority/deny semantics, revision |
| `ip_allocations` | VPN/interface, device ID, address, allocation status, timestamps |
| `connection_plans` | device, revision, selected configs, status, plan hash, expiry, result summary |
| `connection_plan_gateways` | plan, VPN, worker, address/route/DNS summary, worker revision |
| `published_services` | device, name, target address/port, protocol, visibility, status |
| `published_domains` | service, FQDN, DNS/TLS status, ingress assignment |
| `tunnel_sessions` | device/service, worker/ingress, state, last heartbeat, connection metadata |
| `audit_events` | actor, action, target, organization, timestamp, safe metadata |
| `notifications` | recipient, event type, status, delivery metadata |

## 13.2 Data-model constraints

- Every tenant-owned row must be scoped by `organization_id` directly or through a mandatory parent relationship.
- Use database constraints to prevent duplicate normalized emails within the intended identity scope.
- A VPN's worker assignment must belong to the same organization.
- A configuration must belong to exactly one VPN in MVP.
- Resource canonical identity must be normalized (IP/CIDR using a proper IP network library; DNS names lowercased and IDNA-normalized).
- An active grant must reference a valid subject and configuration/VPN within the same organization.
- IP allocation must be unique within its allocation pool.
- Active peer public keys must be unique within the relevant interface/peer namespace.
- Audit events should be append-only for ordinary application operations.

## 13.3 Resource identity and conflict detection

Do not compare destination strings naively. Normalize and classify resources:

- IP address: canonical IPv4/IPv6 address.
- CIDR: network-normalized prefix.
- DNS hostname: lowercased IDNA-normalized FQDN, with explicit suffix behavior.
- Service: stable resource ID plus protocol/port and host/network target.

A same-resource comparison is distinct from CIDR-overlap detection. Both are required.

---

# 14. Telemetry, Status and Observability

Do not equate all status signals.

| Signal | What it proves | What it does not prove |
|---|---|---|
| Worker heartbeat | Worker control process recently reported alive | WireGuard endpoint or service is reachable |
| Worker control-channel connected | Worker can communicate with control plane | Client can reach WireGuard UDP endpoint |
| WireGuard handshake timestamp | Peer recently completed a handshake | Every resource/application is healthy |
| WireGuard transfer counters | Encrypted bytes passed for peer | Which application action occurred |
| Client heartbeat | Client agent is running and reporting | Tunnel is currently passing data |
| Tunnel interface up | OS has configured the tunnel | End-to-end resource reachability |
| Resource health probe | Specific resource passed a check | Every other resource is healthy |

Dashboard should distinguish:

- Worker online/offline.
- VPN endpoint reachable/unreachable/unknown.
- Peer recently handshaken/stale/never.
- Device agent online/offline.
- Configuration applied/not applied.
- Resource healthy/unhealthy/unchecked.

Use timestamps and thresholds that can be configured. A stale handshake is not automatically a disconnection if the peer is idle.

Metrics to collect where practical:

- Worker CPU, memory, disk and interface throughput.
- Worker heartbeat latency and control-channel reconnect count.
- VPN peer count and handshake age.
- Bytes received/sent.
- Client version distribution.
- Connection-plan validation/apply duration.
- Configuration reconciliation failures.
- Ingress active sessions, request counts and bytes.
- Relay/direct path usage when relay is implemented.

Use structured logs, metrics and traces. Redact tokens, private keys, session credentials and sensitive service payloads.

---

# 15. Security Architecture and Non-Negotiable Requirements

Security must be designed in from the first working slice.

## 15.1 Identity and secrets

- Use strong password hashing or a trusted OIDC provider.
- MFA for administrators; offer passkeys/OIDC in later phase.
- Short-lived access tokens and rotating refresh tokens.
- Worker identities are distinct from user identities.
- Mutual TLS for worker control channel.
- Registration tokens are one-time, short-lived and stored hashed.
- No private WireGuard keys on the server.
- Protect local private keys with OS credential storage.
- Rotate worker credentials and device keys.

## 15.2 Authorization and isolation

- Default deny.
- Tenant isolation in API, database queries, background jobs, worker messages and firewall rules.
- Re-check grant/device state on plan creation and renewal.
- Worker firewall is an enforcement boundary.
- Revocation must remove/disable server peer and update firewall state promptly.
- Public ingress must enforce its own service policy.
- Client UI hiding is never a security boundary.

## 15.3 Worker hardening

- Run the smallest privileged process possible.
- Separate privileged networking helper from unprivileged control/telemetry code if practical.
- Restrict filesystem permissions for keys and config.
- Allow only typed operations; validate every field.
- Avoid shell interpolation and command injection.
- Use safe subprocess invocation or netlink APIs.
- Apply atomic config updates where supported.
- Keep a last-known-good state and rollback strategy.
- Restrict management plane from data-plane peer reachability.

## 15.4 Network hardening

- Firewall default deny for forwarded traffic.
- Explicit ingress/egress rules per peer/resource.
- Prevent IP spoofing and cross-tenant routing.
- Protect DNS resolver and control-plane endpoints.
- Rate limit authentication and enrollment endpoints.
- Validate all user-supplied hostnames, ports, CIDRs and URLs.
- Prevent tunnel clients from reaching cloud metadata/control interfaces unless explicitly granted.
- Do not publish arbitrary host network interfaces by default.

## 15.5 Revocation and expiry

Revocation must propagate through:

1. Control plane marks grant/device/user revoked.
2. New connection plans are denied.
3. Worker removes/updates peer and firewall permission.
4. Client receives revoked status and removes routes/tunnel peer.
5. Existing sessions are terminated where feasible.
6. Audit event is written.

Define maximum propagation times and test them. If a worker is offline, the control plane should mark revocation pending and alert admins; the product must not falsely report that remote enforcement has completed.

## 15.6 Threat model to document

At minimum consider:

- Stolen user credentials.
- Stolen/unlocked client device.
- Malicious or compromised worker.
- Compromised control plane.
- Malicious organization admin.
- Unauthorized enrollment attempts.
- Forged/stale worker messages.
- Replay of old connection plans.
- Compromised public ingress.
- Route/CIDR/DNS conflicts.
- Cross-tenant leakage.
- Denial of service via tunnel or connection exhaustion.
- Malicious local service target/SSRF.

Produce a separate threat-model document before public production release.

---

# 16. Recommended Technology Choices

These are defaults, not reasons to avoid a better-supported choice in the repository. Record deviations in ADRs.

| Area | Initial recommendation | Notes |
|---|---|---|
| Control-plane backend | Python + FastAPI | Good fit for orchestration, auth, policy and CRUD APIs. |
| Database | PostgreSQL | Authoritative relational data and transactions. |
| Cache/ephemeral coordination | Redis | Optional at first; do not use it as source of truth. |
| Frontend | React + TypeScript | Dashboard and optionally desktop UI. |
| UI components | Tailwind + shadcn/ui | Design-system foundation. |
| Worker | Go | Good systems/networking ecosystem and static deployment. |
| Worker protocol | gRPC over mTLS | Typed bidirectional streaming; HTTPS/WebSocket is acceptable for MVP if justified. |
| WireGuard | Upstream WireGuard tooling/implementation | No custom cryptographic transport. |
| Linux firewall | nftables | Generate/manage declarative rules safely. |
| Linux network config | netlink / `iproute2` | Avoid shell strings where APIs are available. |
| Desktop shell | Tauri | Keep GUI separate from privileged network service. |
| Desktop UI | React + TypeScript | Reuse dashboard design primitives where appropriate. |
| Android | Kotlin + `VpnService` | One app VPN service; aggregate compatible peers/routes. |
| iOS | Swift + NetworkExtension / WireGuardKit | Requires Network Extension entitlement and app extension architecture. |
| Ingress proxy | Caddy or Envoy | Evaluate requirements for domain routing, TLS, auth hooks and observability. |
| DNS | CoreDNS or controlled DNS integration | Private DNS needs conflict-aware suffix ownership. |
| NAT traversal/relay | Later phase; study STUN/DERP-like designs | Do not block MVP on it. |

The worker and desktop privileged agent may share Go libraries, but do not assume identical OS operations. Linux, Windows and macOS networking are different adapters behind a common interface.

---

# 17. Repository Layout Proposal

Use a monorepo initially unless the existing repository has a strong reason not to. Keep each deployable component independently buildable.

```text
project/
├── apps/
│   ├── dashboard/                 # React admin dashboard
│   ├── desktop/                   # Tauri desktop app
│   ├── android/                   # Android mobile app
│   └── ios/                       # iOS app + packet tunnel extension
│
├── services/
│   ├── control-plane/             # FastAPI backend
│   ├── worker/                    # Go infrastructure agent
│   ├── ingress/                   # Worker-managed ingress subsystem (later)
│   └── relay/                     # Relay subsystem (later)
│
├── packages/
│   ├── api-contracts/             # OpenAPI/protobuf schemas
│   ├── policy-model/              # Shared policy/resource schemas
│   ├── connection-plan/           # Plan schema and validation fixtures
│   ├── ui/                        # Shared UI components
│   └── test-fixtures/             # Reusable test data
│
├── deploy/
│   ├── docker/
│   ├── compose/
│   ├── systemd/
│   ├── worker-install/
│   └── examples/
│
├── docs/
│   ├── architecture/
│   ├── adr/
│   ├── security/
│   ├── api/
│   └── runbooks/
│
├── scripts/
├── Makefile (or task runner)
└── README.md
```

This is a proposal. Adapt to the current repository after inspection. Keep generated API clients/contracts reproducible.

---

# 18. Development and Delivery Roadmap

Build incrementally. The first useful product does not require every Tailscale-style feature.

## Phase 0 — Repository and architecture foundation

Deliverables:

- Repository audit and development setup.
- ADRs for component boundaries, worker protocol, key model, config semantics and platform tunnel approach.
- OpenAPI/protobuf contract skeleton.
- PostgreSQL schema/migrations.
- Local development environment (Docker Compose is acceptable).
- CI with format, lint, typecheck and tests.
- Basic threat-model outline.

Acceptance criteria:

- New developer/agent can start dependencies and run tests from README.
- No credentials/secrets committed.
- Component boundaries are documented.

## Phase 1 — Control plane and worker registration

Deliverables:

- Authentication and organization membership.
- User access request and admin approval.
- Worker one-time registration token.
- Worker mTLS identity/control channel.
- Worker heartbeat and capabilities.
- Dashboard pages for users, requests and workers.
- Worker desired/applied revision reporting.

Acceptance criteria:

- An unregistered worker cannot join.
- Expired/reused registration token is rejected.
- Worker can connect outbound to a public control-plane URL.
- Worker can be revoked.
- Dashboard accurately shows heartbeat and revision lag.

## Phase 2 — One VPN gateway and one desktop connection

Deliverables:

- Create one VPN and one WireGuard interface on a worker.
- Device enrollment and approval.
- Client key generation/protection.
- Public key registration.
- Server peer provisioning.
- Desktop background networking service.
- One authorized device can connect to one private test resource.
- Device revoke flow.

Acceptance criteria:

- Unauthorized device cannot connect.
- Private key is never sent to backend/worker.
- Authorized device reaches only explicitly permitted destinations.
- Revocation removes peer/firewall access.

## Phase 3 — Configurations, grants, groups and resource ACLs

Deliverables:

- VPN with multiple logical configurations.
- Resource catalogue and CIDR/IP/service definitions.
- User/group/device grants.
- Admin grant UI.
- Authorized catalogue in client.
- Server policy evaluation and nftables enforcement.

Acceptance criteria:

- User sees only configurations they are granted.
- Two configurations from the same VPN can be activated together.
- Their resource set is merged and deduplicated.
- Unselected or ungranted resources remain blocked at worker firewall.
- Group membership/grant changes trigger new policy revision.

## Phase 4 — Multi-VPN connection orchestration and conflicts

Deliverables:

- Multiple VPN gateways/workers.
- Multiple peer aggregation in desktop client.
- Connection-plan API.
- CIDR/resource/DNS/default-route/local-subnet conflict detection.
- Atomic selection validation and rollback.
- Country/city metadata and flag presentation.

Acceptance criteria:

- Compatible configurations from different VPNs can be active together.
- Duplicate/overlapping routes through different gateways are rejected by default.
- Conflict message identifies the cause without leaking unauthorized metadata.
- Existing working connection remains active if a new selection fails.
- VPN country/city labels are sourced from admin-managed metadata.

## Phase 5 — Mobile clients

Deliverables:

- Android app with `VpnService` integration.
- iOS app with `NEPacketTunnelProvider`/WireGuard integration.
- Same login/enrollment/catalog/grant/connection-plan model.
- One OS-level VPN service/session per app, aggregating compatible logical connections.
- Device heartbeat and connection status.

Acceptance criteria:

- Mobile OS grants VPN permission correctly.
- Multiple logical configurations can be selected where route-compatible.
- Platform does not attempt to run multiple competing OS VPN services.
- Key material is stored securely.
- Tunnel lifecycle works across app background/foreground, network changes and device restart according to OS rules.

## Phase 6 — Published services and reverse tunnels

Deliverables:

- Local service registration.
- Outbound persistent tunnel from client agent to ingress.
- Private and public HTTP/HTTPS publishing.
- Domain mapping and TLS lifecycle.
- Ingress-side authentication/policies.
- Service revoke/disable and audit events.
- Private TCP forwarding as a later subfeature.

Acceptance criteria:

- Service can be reached without opening an inbound port on the local network.
- Publishing `localhost:3000` does not expose other host ports.
- Unauthorized requests are rejected.
- Revoking publication disables ingress routing.
- Public publishing is explicit and auditable.

## Phase 7 — Direct peer connectivity, relay and advanced operations

Deliverables:

- Endpoint discovery/STUN.
- UDP hole punching and direct peer connections.
- Relay fallback.
- Connectivity path status in dashboard/client.
- Multiple workers per logical VPN / HA design.
- Advanced telemetry, posture and enterprise SSO.

Acceptance criteria:

- Direct connectivity works where NAT topology allows.
- Relay fallback works when direct paths fail.
- UI truthfully reports direct/relay/hub path.
- Control-plane outage behaviour is defined and tested.

---

# 19. Test Strategy and Acceptance Matrix

## 19.1 Backend tests

- Authentication and email verification.
- Organization and tenant isolation.
- User/device approval state transitions.
- Grant validity and expiry.
- Group membership evaluation.
- Default-deny and deny-overrides-allow semantics.
- Connection plan generation.
- Stale revision rejection.
- Worker registration token replay/expiry.
- Worker certificate revocation.
- Audit-event creation.

## 19.2 Network/policy tests

- Allowed destination succeeds.
- Denied destination fails even if client manually installs a route.
- Peer cannot spoof another assigned tunnel IP.
- Revoked peer cannot pass traffic.
- Configurations within same VPN merge.
- Same resource in two same-VPN profiles deduplicates.
- Same destination claimed by two different VPNs conflicts by default.
- Overlapping CIDRs conflict.
- IPv4 and IPv6 routes are tested separately.
- DNS suffix conflicts are detected.
- Local subnet overlap is detected where platform APIs expose it.
- Full-tunnel/default-route profiles cannot be silently combined.

## 19.3 Worker tests

- Registration and certificate lifecycle.
- Control channel reconnect/backoff.
- Reconciliation is idempotent.
- Stale command rejected.
- Malformed command rejected.
- Reconcile failure retains last-known-good state.
- Worker restart restores desired configuration.
- WireGuard interface/peer create/update/delete.
- Firewall rules applied and removed safely.
- No arbitrary command execution path.

## 19.4 Desktop tests

- Enrollment and approval UI.
- Key generation and protected storage.
- Single gateway connect/disconnect.
- Multiple configurations within one VPN.
- Multiple compatible VPN gateways.
- Conflict rejection and rollback.
- Network changes, sleep/wake and reconnect.
- GUI crash does not leave networking in an unsafe state.

## 19.5 Mobile tests

- VPN permission flow.
- One active app VPN service/session.
- Multi-peer aggregate tunnel.
- App background/foreground and process restart.
- Wi-Fi to cellular transition.
- DNS and IPv4/IPv6 behaviour.
- OS-specific battery/lifecycle restrictions.
- Key storage and secure backup policy.

## 19.6 Service publishing tests

- Correct local service reaches ingress.
- Other local ports remain inaccessible.
- Public/private mode behaves as configured.
- TLS certificate expiry/renewal.
- Unauthorized service access denied.
- Local agent disconnect removes or marks route unavailable.
- SSRF and target validation tests.

---

# 20. Deployment Modes

## 20.1 Single-host development / small deployment

```mermaid
flowchart TB
    subgraph Host[Single Linux host]
        CP[Dashboard + API]
        DB[(PostgreSQL)]
        WK[Worker agent]
        WG[WireGuard interface]
        FW[nftables]
        CP --> DB
        WK --> CP
        WK --> WG
        WK --> FW
    end
    Desktop[Desktop client] -->|HTTPS control/API| CP
    Desktop -->|WireGuard UDP| WG
```

This is the easiest local/dev deployment. The worker still communicates through the same control interface even though it shares a machine.

## 20.2 Split control plane and remote workers

```mermaid
flowchart TB
    subgraph Control[Central management host]
        UI[Admin dashboard]
        API[Control-plane API]
        DB[(PostgreSQL)]
        UI --> API
        API --> DB
    end
    subgraph WorkerDE[Remote worker — Germany]
        WDE[Worker agent]
        WGDE[WireGuard VPN DE]
        FWDE[nftables]
        WDE --> WGDE
        WDE --> FWDE
    end
    subgraph WorkerIN[Remote worker — India]
        WIN[Worker agent]
        WGIN[WireGuard VPN IN]
        FWIN[nftables]
        WIN --> WGIN
        WIN --> FWIN
    end
    API <-->|Outbound mTLS control channel| WDE
    API <-->|Outbound mTLS control channel| WIN
    Client[Desktop/mobile client] -->|HTTPS| API
    Client -->|WireGuard UDP| WGDE
    Client -->|WireGuard UDP| WGIN
```

Remember: worker management connectivity and client WireGuard reachability are separate paths.

## 20.3 Self-hosted deployment

A customer should eventually be able to deploy:

- Control plane/dashboard.
- PostgreSQL.
- One or more workers.
- Optional ingress endpoint.
- Optional relay.

Use environment-driven configuration, migration tooling, health checks, backups and an upgrade/rollback strategy. Do not hard-code the vendor's hosted domain into clients or workers.

---

# 21. Operational Requirements

- Database backups and restore tests.
- Versioned migrations.
- Worker auto-update only with signed artifacts and controlled rollout; support pinning/rollback.
- Client update signing and integrity verification.
- TLS certificate renewal and worker certificate rotation.
- Health/readiness endpoints.
- Configuration export/backup without private client keys.
- Admin audit export.
- Rate limits and abuse controls.
- Log retention and privacy controls.
- Graceful control-plane downtime semantics.
- Worker offline semantics and stale policy handling.
- DNS and endpoint failover strategy.
- Network address pool planning and collision checks.

Define an explicit policy for worker disconnection:

- Existing active peers may continue with last-known-good configuration.
- New grants/configuration changes cannot be applied while the worker is offline.
- Revocations cannot be claimed as enforced until the worker reports them applied; alert if a worker is unreachable.
- Grant expiry should be enforceable locally at the worker based on signed/short-lived authorization leases if the product requires time-bounded access to stop during control-plane outage.

---

# 22. Scope Boundaries: MVP vs Later

## MVP must include

- Control-plane/dashboard.
- Worker registration and secure control channel.
- One or more WireGuard interfaces managed by worker.
- User/email authentication and approval.
- Device enrollment/approval.
- VPN gateway registry.
- Multiple logical configurations per VPN.
- Grants to users/groups.
- Resource-level access control.
- Desktop client.
- Connection plan and same-VPN configuration composition.
- Basic multi-VPN support after single VPN is stable.
- Conflict detection for destination routes and resources.
- Worker/device health and audit basics.

## Later, but architect for it

- Android and iOS clients.
- Reverse tunnels and service publishing.
- Public custom domains and TLS automation.
- SSH/TCP publishing.
- STUN/NAT traversal and relay fallback.
- Direct peer-to-peer mesh.
- Multiple workers per VPN and high availability.
- SSO/SCIM, advanced device posture and enterprise policy conditions.
- Advanced traffic analytics and per-resource health checks.

## Explicitly not a goal for the first release

- Building a new VPN cryptographic protocol.
- Anonymous consumer VPN positioning.
- Arbitrary public port exposure by default.
- Full enterprise NAC/EDR suite.
- Complex network namespace/VRF overlap handling.
- Automatic route selection that silently resolves conflicts.

---

# 23. Critical Architecture Decisions to Record as ADRs

The agent should create and maintain ADRs for these items:

1. **ADR-001: Component boundaries and control/data-plane separation.**
2. **ADR-002: Worker authentication and control protocol (mTLS gRPC vs HTTPS/WebSocket).**
3. **ADR-003: Client WireGuard key scope.** Initial recommendation: one keypair per device tunnel identity registered independently at each authorized gateway; document revocation/key-rotation implications.
4. **ADR-004: VPN/interface/address-pool model.** One VPN gateway per worker interface by default; profiles are logical access bundles.
5. **ADR-005: Connection plan and revision/rollback semantics.**
6. **ADR-006: Multi-VPN peer aggregation and local route conflict algorithm.**
7. **ADR-007: Policy precedence and deny semantics.**
8. **ADR-008: Linux firewall abstraction and nftables rule ownership.**
9. **ADR-009: Desktop privileged agent and local IPC security.**
10. **ADR-010: Android VpnService and iOS NetworkExtension integration.**
11. **ADR-011: Reverse tunnel transport and ingress isolation.**
12. **ADR-012: Worker offline, grant expiry and revocation behaviour.**
13. **ADR-013: Self-hosted packaging, upgrade and backup model.**

Do not treat ADR recommendations as immutable if platform prototypes reveal a better approach. Update this handoff and the ADR when changing direction.

---

# 24. Open Questions / Decisions Requiring Product Confirmation

Use conservative defaults until these are decided. Do not block the MVP on all of them.

1. **Organization model:** Is the first release single-organization/self-hosted, or must multi-tenant SaaS work from day one? Recommended: design tenant scoping now; ship a single-organization deployment first.
2. **Authentication:** Email/password initially, or an external OIDC provider? Recommended: email verification plus secure sessions; OIDC later.
3. **Internet egress:** Are country gateways only private-resource gateways, or should some profiles route all public internet traffic through the gateway? Recommended: private-resource access by default; full-tunnel egress as an explicit separately granted profile type.
4. **Worker placement:** Must the worker always run on the WireGuard host? Recommended: yes for MVP; remote management of an external networking host is a later privileged integration.
5. **Resource types:** Which initial resources are needed: CIDRs, individual IPs, DNS hostnames, TCP services? Recommended: CIDR/IP + TCP port resources first; add domain/service abstractions carefully.
6. **Public service domains:** Will users bring their own domains, or will the platform allocate subdomains? Defer until ingress phase.
7. **SSH:** Private overlay SSH first; public SSH only after threat review.
8. **Mobile simultaneous networks:** Is simultaneous selection across different VPN gateways required in the first mobile release? Recommended: architect the aggregate plan now, but ship after desktop implementation proves the peer-merging model.
9. **High availability:** Is one worker per VPN sufficient for first release? Recommended: yes, with a model that can later support active/standby.
10. **Traffic logging:** What level of observability is desired and legally/organizationally appropriate? Recommended: connection metadata/counters and explicit service logs, not packet-content inspection.

---

# 25. First Engineering Sprint — Concrete Tasks

The first coding agent should not attempt the whole product at once. Start by producing these deliverables:

### Task 1 — Repository audit and design baseline

- Inspect repo and report current state.
- Create `docs/architecture/overview.md` from this handoff.
- Create ADRs 001–005 as drafts.
- Add development setup and CI.

### Task 2 — Minimal control plane

- FastAPI application.
- PostgreSQL migrations.
- Organization/user models.
- Admin authentication/authorization.
- Worker registration-token flow.
- Worker heartbeat endpoint/stream.

### Task 3 — Minimal worker

- Go worker executable.
- Config file with control-plane URL and one-time registration token.
- Secure registration.
- mTLS control channel or documented MVP alternative.
- Heartbeat and version/capability reporting.
- Typed command envelope and revision handling.

### Task 4 — One WireGuard gateway prototype

- Create one Linux WireGuard interface.
- Add/remove one peer from a public key.
- Assign a test tunnel IP.
- Apply one nftables allow rule and one deny rule.
- Verify authorized host reaches a test service and unauthorized host cannot.
- Reconcile after worker restart.

### Task 5 — Document the demonstrated flow

- Provide exact local setup instructions.
- Provide test topology diagram.
- Provide test commands and expected outputs.
- Record limitations and next steps.

Do not start mobile, public ingress or NAT traversal before this vertical slice works.

---

# 26. Useful Mermaid Diagrams

## 26.1 Overall component architecture

```mermaid
flowchart TB
    Admin[Admin Dashboard]
    CP[Control Plane API / Policy Engine]
    DB[(PostgreSQL)]
    Worker1[Worker A]
    Worker2[Worker B]
    WG1[WireGuard Gateway A]
    WG2[WireGuard Gateway B]
    Desktop[Desktop Application]
    Mobile[Mobile Application]
    Ingress[Worker Ingress Capability]
    LocalSvc[Local Services]

    Admin --> CP
    CP <--> DB
    Worker1 <-->|mTLS control channel| CP
    Worker2 <-->|mTLS control channel| CP
    Worker1 --> WG1
    Worker2 --> WG2
    Desktop <-->|HTTPS auth/catalog/plan| CP
    Mobile <-->|HTTPS auth/catalog/plan| CP
    Desktop <-->|WireGuard data plane| WG1
    Desktop <-->|WireGuard data plane| WG2
    Mobile <-->|WireGuard data plane| WG1
    Mobile <-->|WireGuard data plane| WG2
    Desktop -->|optional reverse tunnel| Ingress
    LocalSvc --> Desktop
    Ingress -->|published service traffic| LocalSvc
```

## 26.2 Grant and connection flow

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Client as Desktop/Mobile Client
    participant API as Control Plane
    participant DB as PostgreSQL
    participant Worker
    participant WG as WireGuard/Firewall

    User->>Client: Sign in
    Client->>API: Authenticate + device identity
    API->>DB: Validate user/device
    DB-->>API: User/device status
    API-->>Client: Session + authorized catalogue
    User->>Client: Select configurations
    Client->>API: Submit desired selection set
    API->>DB: Validate grants and load resources
    DB-->>API: Effective authorization data
    API->>API: Merge and conflict-check plan
    alt Invalid grant or conflict
        API-->>Client: Reject with safe reason
    else Valid plan
        API->>Worker: Versioned desired-state update
        Worker->>WG: Reconcile peer/firewall
        WG-->>Worker: Applied state
        Worker-->>API: Applied revision / status
        API-->>Client: Signed/versioned connection plan
        Client->>WG: Establish WireGuard session
        WG-->>Client: Handshake/data path
        Client-->>API: Client health/connection status
    end
```

## 26.3 Worker lifecycle

```mermaid
stateDiagram-v2
    [*] --> Unregistered
    Unregistered --> Registering: One-time token supplied
    Registering --> PendingApproval: Registration valid
    Registering --> Rejected: Invalid/expired token
    PendingApproval --> Connected: Admin approves + credentials issued
    Connected --> Reconciling: Desired revision received
    Reconciling --> Healthy: State applied
    Reconciling --> Degraded: Partial/failure
    Healthy --> Disconnected: Control channel lost
    Degraded --> Disconnected: Control channel lost
    Disconnected --> Reconnecting: Retry/backoff
    Reconnecting --> Reconciling: Channel restored
    Connected --> Revoked: Admin revokes worker
    Healthy --> Revoked: Admin revokes worker
    Degraded --> Revoked: Admin revokes worker
    Revoked --> [*]
    Rejected --> [*]
```

## 26.4 Configuration composition and conflict outcomes

```mermaid
flowchart TD
    A[Selected configuration set] --> B[Group by VPN]
    B --> C[Merge resources within each VPN]
    C --> D[Deduplicate identical same-VPN resources]
    D --> E[Apply deny-overrides-allow policy]
    E --> F[Collect routes and DNS claims]
    F --> G[Compare across VPNs]
    G --> H[Compare with local routes and DNS]
    H --> I{Any conflict?}
    I -- Yes --> J[Reject entire candidate plan]
    I -- No --> K[Return aggregate plan]
```

---

# 27. External Technical References

The following sources support platform and networking implementation decisions. Re-check the official documentation when implementation begins because APIs, entitlements and OS constraints can change.

1. WireGuard overview and Cryptokey Routing: https://www.wireguard.com/
2. WireGuard Quick Start / interface and peer configuration: https://www.wireguard.com/quickstart/
3. Official `wireguard-go` implementation and platform notes: https://github.com/WireGuard/wireguard-go
4. Android VPN developer guide (`VpnService`): https://developer.android.com/develop/connectivity/vpn
5. Android `VpnService` API reference: https://developer.android.com/reference/android/net/VpnService
6. Apple `NEPacketTunnelProvider`: https://developer.apple.com/documentation/networkextension/nepackettunnelprovider
7. Apple Packet Tunnel Provider guide: https://developer.apple.com/documentation/networkextension/packet-tunnel-provider
8. Apple routing VPN traffic: https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic
9. Headscale documentation (useful reference for Tailscale-style control-plane concepts): https://docs.headscale.org/
10. NetBird architecture documentation (useful reference for identity-aware overlay and peer connectivity): https://docs.netbird.io/agent-network/how-it-works

---

# 28. Final Implementation Direction

The project should be built around these separations:

- **Admin Dashboard / Control Plane:** knows identities, grants, policies, resources, workers, VPNs and desired state.
- **Worker:** applies desired networking state on infrastructure hosts and reports actual state.
- **Desktop Application:** manages identity, selected profiles and a privileged local tunnel adapter through the Connection Orchestrator.
- **Mobile Application:** uses the same identity and connection-plan model through one OS-level VPN provider/session, aggregating compatible logical configurations.

The most important product abstraction is:

> A **VPN** is a logical gateway/network. A **configuration** is an access profile within that VPN. A **grant** determines who can activate that profile. A **resource** is the actual destination being protected. The **Connection Orchestrator** composes selected profiles into one validated, authorized connection plan.

Do not collapse these concepts into a collection of downloadable WireGuard `.conf` files. That would undermine group grants, resource-level access, multi-configuration composition, conflict detection, cross-platform behaviour and future service publishing.

**Build the control plane + one worker + one Linux WireGuard gateway + one desktop client vertical slice first.** Once that is secure and repeatable, add configuration grants, multi-VPN composition, mobile, ingress and relay capabilities in the roadmap order above.
