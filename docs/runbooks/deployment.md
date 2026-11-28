# Self-Hosted Deployment

These are independently deployable components, not a single privileged dashboard process. Container and native service examples require target-host qualification before production. Do not deploy the development API publicly.

## Console

Use a Linux host with Docker/Compose 2.24+ for the examples under `deploy/compose/console.yml`. API and worker connections both use TLS. Public HTTPS is terminated at Caddy and the API upstream is independently TLS-verified against the exported public worker CA. The separate worker listener at 8443 requires genuine client certificates. Caddy never receives Console private CA/signing/credential keys.

Configure `LINKLET_PUBLIC_HOST`, a unique `LINKLET_POSTGRES_PASSWORD`, and `LINKLET_WORKER_CA_PATH` (an absolute path for the exported **public** CA certificate). Keep credentials in a protected, untracked environment file. Database passwords used in connection URLs must be safely URL-encoded.

Before initialization, configure the required production SMTP fields in `deploy/compose/.env.console`: `LINKLET_SMTP_HOST`, `LINKLET_SMTP_FROM`, and any TLS/auth settings. Production requires email verification and administrator MFA; these cannot be silently disabled. Add `LINKLET_REGISTRATION_ORGANIZATION_ID` after bootstrap if open registration for that organization is intended. Without it, production registration stays closed.

The first-start order is:

1. Build images and start PostgreSQL only.
2. Run `linklet-console init-secrets --worker-hostname <public-host>` in the API container. Preserve its protected named state volume.
3. Run `linklet-console migrate` to apply Alembic migrations.
4. Run `linklet-console bootstrap --email <owner-email> --display-name <owner-name> --organization-name <organization> --mfa-output <protected-new-file>` with `LINKLET_BOOTSTRAP_PASSWORD` supplied only through the environment or secure prompt. Never put it in process arguments or a committed file.
5. Export only `linklet-console export-worker-ca --output <public-output-file>` to the file mounted into Caddy. Use a separate temporary public-output mount writable by API UID 10001; never mount the private state volume into ingress.
6. Enroll the owner's authenticator from the protected seed file through an offline administrator procedure, then protect/remove the temporary provisioning copy. Do not print it into container logs.
7. Start the remaining Console services. Verify HTTPS, SMTP delivery, MFA login, database readiness, and worker listener trust before enrolling devices/workers.

The Compose API has no public 8080 mapping. Public traffic uses HTTPS 443; workers use verified TLS 8443. Use your own stable hostname and reachable WireGuard UDP gateway endpoint. The dashboard URL is not the WireGuard endpoint.

## Node

Production Node requires Linux kernel WireGuard, official `wg`, iproute2, nftables, and root/network capabilities. Configure IPv4 forwarding explicitly through the host's administered sysctl policy. Linklet does not silently change host-global forwarding. Choose routed return paths or explicit SNAT with the correct egress interface.

For a native installation, build `linklet-node`, install the binary into a root-controlled directory, and use `deploy/systemd/linklet-node.service` with the protected `node.env` described by `node.env.example`.

Enrollment uses a one-time token on stdin:

```bash
printf '%s' "$LINKLET_REGISTRATION_TOKEN" | /usr/local/bin/linklet-node enroll \
  --control-plane-url https://YOUR-CONSOLE-HOST \
  --name FRA-01 --state-dir /var/lib/linklet-node --token-stdin
unset LINKLET_REGISTRATION_TOKEN
```

Use `--enrollment-ca <public-ca-file>` for a deliberately self-hosted API CA, never TLS verification bypass. Worker identity/key material remains in the protected local state directory. Start `linklet-node run` after enrollment; it makes outbound authenticated management requests and needs no inbound administration port.

Exactly one enforcement owner can run in a network namespace. The protected `/run/linklet-node-enforcement` directory must be shared by all deployments using the same host network, including separate container mount namespaces. Create it root-owned mode 0700 and never remove/recreate live lock files. `deploy/compose/node.yml` binds this same directory and refuses to create a missing host directory automatically. Namespace ownership and scoped nftables table comments reject foreign takeover.

Node uses its own nftables table and reserved interface/route/mark namespace. Retired return-routing marks remain tombstones rather than being silently reused while old conntrack entries may exist. Capacity exhaustion fails closed and needs an explicit administered drain/replacement procedure.

After a worker/network restart, cached identity/inventory/high-water metadata is retained, but cached authorization does not reactivate without a fresh authoritative snapshot. This favors safe outage behavior over unverified offline restoration.

## Connect

Keep the Tauri GUI unprivileged and run its networking service separately. Supply the HTTPS Console origin and its trusted signed-plan public key/key ID through protected administrator configuration. The GUI never receives the IPC token, private key, or raw plan.

Windows: `deploy/windows/install-connect.ps1` requires administrator execution, the intended desktop user's SID, the signing public key, HTTPS URL, and a trusted release SHA256/signature. `-AllowUnsignedDevelopment` is explicit development-only. It installs the Linklet service as SYSTEM, uses service-owned ProgramData directories, and refuses to overwrite existing Linklet/tunnel installations. The official WireGuard subordinate must be demand-start from initial creation so cached configuration cannot autoactivate on reboot.

Linux: install the Rust helper and the systemd service/env templates. Configure the intended UID, private state directory, and shared IPC path. IPC directories remain service-owned/non-user-writable; the intended user receives read-only token/pin access, not ownership permitting privileged path substitution. Set the GUI's `LINKLET_IPC_TOKEN_FILE` to the administered shared token path.

macOS: fill the explicit values in `deploy/macos/com.linklet.connect.plist.example`, install the signed helper under a root-controlled path, and configure launchd with protected private state and designated-user IPC read access. Use the real foreground `wireguard-go` process/returned `utunN`; don't assume Linux interface deletion applies. Signing/notarization and native lifecycle qualification remain release requirements.

All platforms use `https://127.0.0.1:43129` with a protected service TLS key and public `ipc-ca.pem` next to `ipc.token`. The bridge trusts only that pin before sending credentials. No HTTP fallback, proxy, redirects, or arbitrary URL/method/path operations are allowed. Production Unix ACLs and Windows DACLs must be verified on the target host.

## Backup And Upgrade

Back up PostgreSQL and the matching protected Console CA/signing/credential-encryption material separately. Never include client private WireGuard keys in a Console backup. Back up each Node/client's protected identity according to its local service policy; treat these files as secrets.

Stop or drain incompatible components, apply reviewed versioned migrations, and run authenticated health/authorization checks before resuming access. A restore can revert security history: invalidate affected sessions/credentials and revalidate approvals/grants rather than silently assuming old revocations remain current. Preserve worker revision high-water safety; stale desired state must not overwrite newer enforcement.

There is no unsigned automatic update mechanism or HA deployment in this MVP. Pin tested artifact/image versions and complete `native-acceptance.md` plus an independent security review before a production release.
