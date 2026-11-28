# Initial Implementation Contracts

All JSON uses snake_case, UUID string identifiers, UTC RFC3339 timestamps, strict unknown-field rejection on security-sensitive input, and schema_version 1. No private client or worker keys cross the control plane. OpenAPI is generated from the running FastAPI application.

## User And Admin API

Base: `/api/v1`. User requests use `Authorization: Bearer <short-lived access token>`. Registration/email verification, login, refresh, and logout are separate from organization/device approval. An admin bootstrap CLI creates the initial organization and owner without default credentials.

- `POST /auth/register`: email, password, display_name. New membership remains pending after email verification.
- `POST /auth/verify-email`: token.
- `POST /auth/login`: email, password, optional totp_code. Returns access_token, refresh_token, expires_in, user.
- `POST /auth/refresh`: refresh_token. Rotating, single-use refresh tokens.
- `POST /auth/logout`: refresh_token.
- `GET /me`: user, memberships, organization_id, role.
- `GET /meta`: product, schema_version, plan_signing_public_key (base64), key_id, worker_url.
- `POST /devices`: name, platform (windows/linux/macos), public_key, optional os_version/client_version. Manual approval; stable client /32 allocated only to approved devices.
- `GET /devices`: owner's devices, public material only.
- `GET /catalog?device_id=...`: approved/authorized catalog; `vpns` each contain configurations and resource summaries.
- `POST /connection-plans/validate`: device_id, selected_configurations, local_subnets. Returns candidate/conflicts without provisioning.
- `POST /connection-plans`: same request plus optional selection_revision. Empty selection disconnects. Returns id, revision, status, safe error, signed_plan only when ready.
- `GET /connection-plans/{id}`: same shape; provisioning/failed plans do not expose usable plan material.
- `POST /connection-plans/{id}/disconnect`: owner-only deprovision.
- `POST /heartbeats`: device_id, optional plan_id, state, optional handshake/traffic diagnostics. Do not infer reachability from heartbeat alone.

Admin collection paths: `/admin/users`, `/admin/groups`, `/admin/devices`, `/admin/workers`, `/admin/vpns`, `/admin/configurations`, `/admin/resources`, `/admin/grants`, `/admin/policies`, `/admin/audit-events`, `/admin/overview`. Ordinary signup defaults to `member`, which has no admin inventory access. Owner, admin, operator, and auditor are explicit privileged roles; auditor is not a default end-user role. Mutation must enforce explicit role and tenant scoping. State changes use `PATCH /{collection}/{id}`. Worker token issuance: `POST /admin/worker-registration-tokens`, input name and optional ttl_seconds; output token exactly once, expires_at, organization_id. Development mail outbox is admin-only and unavailable in production.

VPN creation: name, worker_id, country_code, city, endpoint (hostname/IP:UDP port), interface_name (reserved pattern `^llwg[A-Za-z0-9_]{1,11}$`, maximum 15 characters), listen_port, server_address (IPv4 /32 outside client pool), optional server_public_key. Node reports its actual locally generated public key, which populates inventory before a client plan can be delivered.

Resource creation: name, vpn_id, destination (canonical CIDR or IP), protocol (tcp/udp/icmp). TCP/UDP require explicit port_from and port_to, including deliberate 1..65535 if all ports are intended; ICMP ports are null/omitted. Configuration creation: name, vpn_id, resource_ids. Grant creation: subject_type (user/group/device), subject_id, configuration_id, optional valid_from/valid_until. Policy creation: subject_type/id, resource_id, action (allow/deny), protocol and port scope. A profile resource attachment is the basic allow; matching explicit denies override it.

## Node Enrollment And Mutual TLS

`POST /api/v1/workers/enroll` on normal HTTPS: registration_token, name, csr_pem. Response: worker_id, organization_id, certificate_pem, ca_certificate_pem, worker_url. Worker-generated CSR private key remains local. Supplied metadata cannot choose its tenant or identity.

The separate worker listener requires a certificate signed by the worker CA and exact active fingerprint matching the database:

- `POST /worker/v1/heartbeat`: worker_id, version, capabilities, applied_revision, gateway_status (vpn_id, public_key, optional error_code), optional safe error_code. Response is the current full desired snapshot.
- `GET /worker/v1/desired-state`: full desired snapshot; reconnect never replays arbitrary historical operations.
- `POST /worker/v1/rotate`: csr_pem; response certificate_pem. Old credential is revoked after successful replacement according to the documented retry semantics.

Heartbeat errors never advance applied_revision. Invalid signatures, revoked/expired certificates, tenant mismatch, stale revisions, and unknown fields fail closed.

## Desired Snapshot

```json
{
  "schema_version": 1,
  "organization_id": "UUID",
  "worker_id": "UUID",
  "revision": 1,
  "issued_at": "2026-11-27T15:00:00Z",
  "expires_at": "2026-11-27T15:01:00Z",
  "gateways": [{
    "vpn_id": "UUID",
    "interface_name": "llwg0",
    "listen_port": 51820,
    "server_address": "10.254.0.1/32",
    "peers": [{
      "device_id": "UUID",
      "public_key": "BASE64_32_BYTES",
      "allowed_ips": ["100.96.0.2/32"],
      "expires_at": "2026-11-27T15:01:00Z",
      "resources": [{"destination": "10.50.0.0/16", "protocol": "tcp", "port_from": 443, "port_to": 443, "action": "allow"}]
    }]
  }]
}
```

Snapshot revision is global per worker, not per device. Same revision plus identical semantic desired state renews bounded leases; same revision with a different peer/policy payload is rejected. Clock/lease fields may change on renewal; reconciliation hashes exclude issued_at/expires_at but include peer identity, sources, and ACLs. Removed gateways and peers must be deprovisioned. A successful empty snapshot denies all prior managed peers, not a no-op.

## Signed Client Plan

```json
{
  "plan": {
    "schema_version": 1,
    "plan_id": "UUID",
    "organization_id": "UUID",
    "revision": 1,
    "device_id": "UUID",
    "device_public_key": "BASE64_32_BYTES",
    "client_tunnel_address": "100.96.0.2/32",
    "expires_at": "2026-11-27T15:01:00Z",
    "selected_configurations": ["UUID"],
    "gateways": [{
      "vpn_id": "UUID",
      "worker_id": "UUID",
      "endpoint": "gateway.example.com:51820",
      "server_public_key": "BASE64_32_BYTES",
      "routes": ["10.50.0.0/16"],
      "dns": [],
      "resources": [{"destination": "10.50.0.0/16", "protocol": "tcp", "port_from": 443, "port_to": 443, "action": "allow"}]
    }],
    "policy_revision": 1
  },
  "signature": "BASE64_ED25519_SIGNATURE",
  "key_id": "KEY_FINGERPRINT"
}
```

Signature covers compact UTF-8 JSON with recursively sorted object keys. No names, secrets, or user-provided free text occur inside the signed networking plan. Pin the signing public key in trusted desktop service configuration; never trust a replacement key supplied with an arbitrary plan. Plans are leased, must be renewed through backend reauthorization, and cannot activate until all worker revisions are acknowledged.

## Desktop Local Service

Listen only on `https://127.0.0.1:43129`, with no browser CORS. The service generates a local TLS certificate with a 127.0.0.1 SAN and protects its private key in the service-only store. Publish its public certificate as `ipc-ca.pem` next to the owner-restricted `ipc.token`. Tauri's Rust bridge disables built-in certificate roots and trusts only this local pinned certificate. Authenticate every operation using a random 256-bit IPC token; the bridge, not JavaScript, reads it. Never expose the token or TLS private key to the webview. Plaintext HTTP is forbidden: it permits local pre-bind service impersonation and credential theft. Service mode restricts private state to the privileged service account, while the designated user can read only the IPC token/public pin; development unprivileged mode performs no networking.

Allowlisted endpoints under `/ipc/v1`: `GET /status`, `POST /login`, `POST /logout`, `POST /enroll`, `GET /catalog`, `POST /select`, `POST /disconnect`, `POST /diagnostics`. Login uses email/password/optional totp_code; enroll uses name; select uses selected_configurations. No endpoint accepts private keys, shell commands, arbitrary destinations, server URLs, executable paths, or replacement trust keys.

Status distinguishes disconnected, provisioning, connecting, connected, degraded, conflict, authorization_expired, worker_unavailable, and failed. Mock/dry-run adapters must report simulation, never connected. Platform networking changes use official WireGuard tools with argument arrays, protected local key files, rollback, lease expiry, and current-local-subnet checks.
