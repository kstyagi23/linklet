# Linklet

Self-hostable, identity-aware private networking built on upstream WireGuard. Linklet is not an anonymous consumer VPN and does not turn grants into downloadable private-key configuration files.

Current development scope is **Linklet Console**, **Linklet Node**, and **Linklet Connect for Windows, Linux, and macOS**. **Linklet Mesh** names private networking; **Linklet Tunnel** names future service publishing. Mobile, public ingress, NAT traversal, relay, and high availability are deferred. Portable enrollment and aggregate-plan contracts are preserved for future mobile clients.

## Components

| Component | Source | Runtime boundary |
|---|---|---|
| Console API | `services/control-plane` | FastAPI, database, authorization, signed plans; separate genuine worker mutual-TLS listener |
| Console UI | `apps/console` | React administration UI, no networking privileges |
| Node | `services/node` | Rust Linux WireGuard/firewall worker; outbound management only |
| Connect service | `services/connect` | Rust protected keys and narrow authenticated local networking API |
| Connect desktop | `apps/connect` | React/Tauri unprivileged desktop UI |
| Shared contracts | `crates/linklet-core`, `packages/contracts`, `docs/architecture/contracts.md` | Strict types, canonical signed plans, public cross-language fixtures |

`ext/opentunnel` is an ignored external reference and is not part of a Linklet build. Existing reference code and unrelated local VPNs are not modified.

## Prerequisites

- Python 3.11+ and `uv`.
- Node.js 24+ and npm.
- Stable Rust with Cargo, rustfmt, and clippy.
- Linux Node: kernel WireGuard, official `wg`, iproute2, nftables, and explicitly enabled forwarding on the intended host.
- Windows Connect: official signed WireGuard installation and a properly installed LocalSystem background service for production networking.
- Linux Connect: kernel WireGuard and iproute2; privileged background service separate from the GUI.
- macOS Connect: trusted `wireguard-go` and `wg` tooling, a privileged launchd service, and native route/lifecycle qualification.
- Tauri: Windows WebView2; Linux WebKitGTK 4.1 development libraries; macOS Xcode command-line tools.
- Production database: PostgreSQL. SQLite is explicit development/test mode only, never an automatic fallback.

## Local Development

### Automatic Launcher

Use the root launcher instead of manually installing dependencies and bootstrapping:

```powershell
.\launch.ps1 --default-admin-email admin@example.com
```

```bash
bash ./launch.sh --default-admin-email admin@example.com
```

If no owner exists and a password is not supplied, an interactive terminal receives a hidden prompt. No known default password is generated. An active Conda environment is preferred and receives additive Python dependency installation; unrelated Conda packages are not removed. Without Conda, the control-plane project venv is used.

The launcher checks dependency versions, ports, TLS requirements, startup material, and migrations before starting the API, mTLS worker listener, and built Console. It serves the dashboard and proxies API requests on the same origin, so host/port changes do not leave a hard-coded browser API URL. Ctrl+C stops only its owned processes.

When HTTPS is enabled, HTTP requests on the **same dashboard/API ports** redirect to HTTPS; plaintext requests never receive a login form or API content. The default web certificate uses browser-compatible ECDSA with a separate public CA at `.linklet/console/browser-tls/ca.pem`. Existing worker CA/signing keys and worker identities are preserved. Trust only the displayed **public browser CA** on browser clients, or supply your own administered TLS certificate/key.

| Flag | Purpose |
|---|---|
| `--host` | Bind API, worker listener, and dashboard to the specified IP or localhost |
| `--server-port`, `--dashboard-port`, `--worker-port` | Set distinct service ports |
| `--public-host`, `--public-url` | Advertise the real browser hostname/origin; wildcard binding requires one |
| `--environment development/production` | Select explicit deployment safety rules |
| `--default-admin-email` | Create/update the managed default account, preserving its ID and unrelated accounts |
| `--default-admin-password` | Explicit password argument; prefer the protected environment/file alternatives |
| `--default-admin-password-env`, `--default-admin-password-file` | Read a password without copying it into child process arguments/logs |
| `--enable-mfa`, `--mfa-output` | Require/provision MFA once; output only the protected setup file path, never the seed |
| `--organization-id`, `--organization-name`, `--default-admin-name` | Select the tenant and administrator identity explicitly |
| `--state-dir`, `--database-url` | Select protected state and database; prefer `LINKLET_DATABASE_URL` for credentials |
| `--tls-cert`, `--tls-key`, `--api-ca`, `--self-signed` | Configure verified HTTPS and trust; local CA is preserved |
| `--smtp-host`, `--smtp-from`, `--smtp-port` | Supply production email settings, with other secrets through environment |
| `--ignore-conda`, `--python`, `--upgrade-conda` | Override environment selection or explicitly authorize an incompatible Conda Python upgrade |
| `--no-install`, `--no-system-install`, `--check-only` | Verify existing tools only, block system installers, or perform read-only preflight |
| `--yes`, `--setup-only`, `--api-only`, `--open-browser` | Explicit installer consent, setup without persistent services, API only, or browser launch |
| `--startup-timeout` | Bound service readiness waits |
| `--wg`, `--wg-backend auto/native/docker` | Install/enroll/start one local worker/gateway without granting peer access |
| `--wg-state-dir`, `--wg-endpoint`, `--wg-port`, `--wg-interface`, `--wg-server-address` | Configure protected worker identity, reachable UDP endpoint, and the owned interface |
| `--wg-country-code` | Administrator location metadata; default `ZZ` is unknown, not a verified country exit |
| `--wg-forwarding-mode`, `--wg-egress-interface`, `--enable-forwarding` | Routed/SNAT choice and explicit authorization for host forwarding changes |
| `--wg-dry-run` | Explicit control simulation, never reported as active WireGuard |

`--default-admin-email` and password flags authorize updates only to the managed default administrator. Identical reruns do not rotate its password/MFA or create extra organizations/workers. Conflicting accounts or ambiguous tenants fail with an actionable error rather than deleting or merging accounts. Changing real credentials revokes the old sessions/affected plans.

Non-loopback development listeners use HTTPS. For example:

```powershell
.\launch.ps1 --host 0.0.0.0 --public-host localhost --server-port 8081 --dashboard-port 5174
```

Trust the displayed **public browser CA** certificate on browser clients, or supply an administered TLS certificate/key. The worker CA in `ca.pem` remains separate. Never distribute either private CA key. Native production requires POSIX protected storage, PostgreSQL, SMTP, MFA, and verified TLS; Windows production remains a Linux/container deployment, not an insecure native fallback.

Startup readiness verifies local services, not reachability from your browser's network. Non-loopback deployments also need the dashboard/API TCP ports allowed by host/cloud firewall rules for intended clients. The launcher advertises the public API URL and explicitly reports that external access has not been verified; an Azure NSG rule must target the correct destination ports and client source.

`--wg` uses native Linux enforcement or a Linux Docker worker on Windows/macOS. Docker bridge mode needs a non-loopback host binding and verified `host.docker.internal` access; configure `--host 0.0.0.0 --public-host localhost` and the actual `--wg-endpoint` as needed. Native Linux requires root-authorized worker/system operations, systemd supervision, kernel WireGuard, and forwarding. Only the worker is elevated. Docker/virtualization installation may require explicit license/privilege approval or reboot; failure never falls back to fake connectivity. Existing WireGuard tunnels/firewall tables are not adopted or overwritten.

If another service owns UDP `51820`, choose an unused port and set both `--wg-port 51821` and `--wg-endpoint your-host:51821`; allow that UDP port in the host/cloud firewall for remote clients. Docker forwarding and source-mark defaults are scoped to its isolated network namespace, without `--privileged`. The Node image uses Debian Trixie's nftables because older Bookworm JSON output omits the table comments needed for ownership verification.

### Manual Setup

Install dependencies from the repository root:

```powershell
uv sync --project services/control-plane --group dev
npm ci
cargo build -p linklet-node -p linklet-connect
```

Create the initial owner explicitly. There is no default username/password:

The owner password must contain 12-128 characters. Invalid owner details produce `bootstrap_validation_failed` with safe field-specific hints, never the entered password. Bootstrap refuses to overwrite an existing account; do not delete initialized state to retry a rejected password.

For an explicit local development exception, set `$env:INSECURE_PASS = "true"` (or `"1"`) before bootstrap. This permits nonempty passwords of 1-128 characters for the initial owner only. Production rejects the override; API registration retains its normal policy and hashing is unchanged. Unset the flag afterward with `Remove-Item Env:INSECURE_PASS`. The shorter password continues to work for login without the flag.

```powershell
$env:LINKLET_ENV = "development"
$env:LINKLET_STATE_DIR = "$PWD\.linklet\console"
$env:LINKLET_DATABASE_URL = "sqlite:///$($PWD.Path.Replace('\', '/'))/.linklet/console/console.db"
uv run --project services/control-plane linklet-console init-dev
uv run --project services/control-plane linklet-console migrate
$env:LINKLET_BOOTSTRAP_PASSWORD = "<choose-a-long-unique-development-password>"
uv run --project services/control-plane linklet-console bootstrap --email admin@example.com --display-name "Local Owner" --organization-name "Development"
Remove-Item Env:LINKLET_BOOTSTRAP_PASSWORD
python scripts/dev.py
```

The supervised development runner starts the loopback API and Console UI. It does not register workers, approve devices, install tunnels, modify firewall rules, or activate a VPN. Ctrl+C stops its child processes.

Default endpoints are the Console API at `http://127.0.0.1:8080`, its OpenAPI document at `/openapi.json`, the Vite Console at `http://127.0.0.1:5173`, and the **mutual-TLS** worker listener at `https://localhost:8443`. The desktop service's protected IPC is separate at `https://127.0.0.1:43129`, with a pinned local service certificate; the webview never receives its IPC credential.

The first runnable network topology is one approved desktop, one Linux Node, and one explicitly permitted private TCP resource. Console creates a worker enrollment token; Node generates its own identity key and exchanges only a CSR. After a VPN/profile/resource/grant and approved device are configured, the complete selection is provisioned at Node before Console releases the signed client plan.

See the component CLI help and the deployment/runbook instructions for exact production service parameters. Never send a private key to Console or paste one into a UI.

## Desktop Build

Build the unprivileged desktop executable with embedded frontend assets:

```powershell
npm run build
cargo build -p linklet-connect-ui --features custom-protocol --locked
```

On Windows the development executable is `target/debug/linklet-connect-ui.exe`. It requires the independently configured Connect service; launching the GUI does not elevate it or install a tunnel. Linux/macOS builds require their native Tauri SDKs and target-host qualification. This development executable is not a signed installer or notarized release.

## Validation

```powershell
python scripts/check.py
python scripts/check.py --desktop-shell
uv run --project services/control-plane python scripts/smoke.py --desktop --browser
```

Portable validation covers backend tests, cross-language signatures, Rust format/lint/tests, and both UI builds/tests without activating a VPN. Desktop-shell validation additionally requires the host's native Tauri SDK dependencies.

The process-level smoke uses isolated test identities and real CSR/mutual-TLS, protected desktop IPC, key generation, approval/grant/revocation, and Chromium Console login. It deliberately runs networking adapters in simulation and never claims packet-level acceptance. The browser step requires an installed Playwright Chromium runtime and free local ports 5173/1420/43129.

Real PostgreSQL verification can use an existing isolated `linklet_test` database through `LINKLET_TEST_DATABASE_URL`, or an installation-free vendor runtime:

```powershell
uv run --project services/control-plane python scripts/test_postgres.py --bin-dir "<verified-PostgreSQL-bin-directory>"
```

The helper creates a fresh password-protected loopback cluster, runs migration/authorization/concurrency tests, and stops it afterward without registering an OS service. Never point acceptance tests at a production database.

Protocol fixtures contain public test vectors only. Reproduce them with:

```powershell
uv run --project services/control-plane python scripts/generate_contract_fixtures.py --check
```

CI defines separate Python/PostgreSQL, native Rust, UI, and Tauri platform jobs. A passing unit test or cross-platform build is **not** proof of privileged networking, installers, packet ACL enforcement, or signed release artifacts.

## Security And Behavior

- Console revalidates organization membership, approved device, grants, resources, and explicit denies at the trusted boundary.
- Node server AllowedIPs contain only assigned client sources; resource/protocol/port access is enforced by nftables, not client routes.
- One stable device /32 is independently authorized at each gateway, enabling one aggregate desktop tunnel without ambiguous source selection.
- New selections are validated as a whole. Conflicting routes/resources fail without silently choosing a winner.
- Signed client plans are short-lived and pinned to the enrolled identity and administrator-configured signing key.
- Node timeout sets gate resource and established-return traffic so authorization can expire even if the worker process crashes.
- Worker heartbeat, interface state, handshake, and resource reachability are distinct signals. Simulation never reports connected.
- Revocation/rollback remains pending until affected workers acknowledge it. Unreachable infrastructure is not reported as successfully enforced.
- Initial adapters fail closed on unsupported IPv6, DNS, and full-tunnel profiles instead of silently applying part of a plan.

See `PROJECT_HANDOFF.md`, `docs/architecture/overview.md`, `docs/architecture/contracts.md`, `docs/adr/`, and `docs/security/threat-model.md` for the scope and design decisions.

## Release Qualification

This is a development MVP until native Linux worker packet tests, native Windows/Linux/macOS client lifecycle tests, PostgreSQL concurrency/backup/upgrade tests, artifact signing/notarization, and an independent security review are complete. Platform-specific limitations and the checks actually performed are recorded in the validation runbook. Do not expose the development API or SQLite mode publicly.
