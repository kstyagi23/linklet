# Validation Record

Environment: Windows development host, 27 November 2026. Existing WireGuard tunnels were not changed. No privileged tunnel, route, firewall, or service was installed by the portable validation.

## Confirmed Checks

| Check | Command / evidence | Result |
|---|---|---|
| Console backend | `uv run --project services/control-plane pytest services/control-plane/tests -q` | 89 passed; 1 PostgreSQL case explicitly skipped without an external database, then passed in the real-PostgreSQL run below |
| Core and Node | `cargo test -p linklet-core -p linklet-node --locked` | 101 passed; 2 real Linux privileged tests explicitly ignored on Windows |
| Connect service | `cargo test -p linklet-connect --locked` | 44 passed; 2 fixed-port/key-generation opt-ins ignored in the default run and separately exercised successfully without native networking |
| Public protocol and launcher | `uv run --project services/control-plane pytest tests/interop tests/tooling -q` | 11 passed |
| PostgreSQL 17.12 | `scripts/test_postgres.py --paths services/control-plane/tests/test_worker_concurrency.py tests/postgres` with official checksum-verified isolated binaries | 9 passed: worker slow-body/lock/loop responsiveness, versioned schema, concurrent single-use refresh, concurrent one-use CSR token, member RBAC, tenant group IDOR/mutation isolation |
| Process-level integration | `uv run --project services/control-plane python scripts/smoke.py --desktop --browser` | Passed real Node CSR/mTLS, protected Connect TLS IPC and key generation, approval/grants/catalog/revoke, unavailable-worker denial, and authenticated Chromium Console login/overview/workers/logout |
| UI builds | `npm run build` | Console and Connect passed |
| UI components | `npm test` | 33 passed on final UI sources |
| Tauri Windows | `cargo test -p linklet-connect-ui --locked` | 17 passed, including pin/SAN failures before credential transmission and strict portable Unix ACL/ABI policy checks |
| Browser/accessibility | Playwright Chromium | 4 unauthenticated/responsive/WCAG checks passed; the separately gated real-API authentication test passed through the isolated smoke runner |
| Root tooling | Ruff + Windows PowerShell parser | Passed; installer parsed without execution |
| Native workspace | `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo fmt --all --check` | Passed, including the Windows Tauri shell |
| Standalone Windows GUI | `cargo build -p linklet-connect-ui --features custom-protocol --locked` | Passed with embedded web assets; `target/debug/linklet-connect-ui.exe` built without a GUI/service activation |

PostgreSQL tests used a fresh SCRAM-password cluster on IPv4 loopback, not a system service or production database. Each API acceptance case used its own temporary schema; the cluster was stopped afterward. Vendor archive SHA256 was checked against EDB's published checksum before execution. The test role is a cluster superuser for fixture/migration creation; least-privilege database-role and production database-TLS tests remain release requirements.

## Security Regression Coverage

The Node run includes denial before network mutation, both-direction deny/lease gating, reverse-DNAT ordering, source masks versus destination routes, scoped table/namespace ownership, removed-peer and narrowed-policy rollback, pending-journal/crash/fsync recovery, irreversible expiry/backward-clock rejection, retired-mark tombstones, idempotence/stale revision, protected Windows storage, real TLS trust failures, and certificate-rotation response loss.

The process smoke is deliberately **not** packet acceptance: Node and Connect report simulation and never acknowledge active native networking. It verifies real component/protocol/identity integration without pretending that an API response establishes a healthy tunnel.

## Integration Result

The final suites include independent-review regressions for disabled-parent explicit deny precedence, incremental/chunked API body bounds, worker body reads outside live database locks, immutable acknowledged peer horizons, literal same-VPN route coverage, irreversible Node expiry, scoped namespace/table ownership, rollback revocations, and service-owned handle-based Unix IPC publication/reading. The combined final Connect/Tauri run passed 61 tests with 2 explicitly ignored opt-ins.

Docker/Compose/Caddy config jobs and the Windows/Linux/macOS matrix are defined in CI but were not run on a remote CI service in this workspace. Four CI/deployment YAML files were syntax-parsed locally; the Windows installer was syntax-checked only. A configuration file, successful Rust compile, or simulated command executor is not proof of native installation or enforcement.

## Native Release Gates

- Linux Node: real encrypted allowed/denied/spoofed/revoked TCP/UDP/ICMP, multi-gateway return routing, SNAT, timeout after process death, reboot, and host-firewall coexistence.
- Windows Connect: SYSTEM-scoped DPAPI, initially demand-start subordinate, owned-only installation/cleanup, unbound sockets, grant expiry, suspend/network changes, and rollback.
- Linux/macOS Connect: root-owned named read ACLs, foreign routing rules/all tables, real WireGuard/utun lifetime, suspend and network changes, and owned-only rollback/cleanup.
- Packaging: native installers, code signing, macOS notarization, secret/permission inspection, independent security review, PostgreSQL backup/restore/upgrade/load, and least-privilege deployment roles.

Mobile, Linklet Tunnel/public ingress, NAT traversal/relay, HA, and enterprise identity are not implemented in this desktop-first MVP and are not represented as delivered features.

## Bootstrap Diagnostics Follow-Up (28 November 2026)

The CLI now reports safe field-specific bootstrap validation hints instead of hiding rejected owner details behind a generic startup error. The hidden password prompt states the schema's 12-128 character requirement. Missing credentials and duplicate-account attempts have actionable codes; existing passwords/accounts are never replaced.

- Focused bootstrap regression selection: 9 passed, including password boundaries, secret redaction, interactive prompt, malformed owner details, and duplicate-account protection.
- Full backend regression suite after the change: 98 passed, 1 explicitly skipped PostgreSQL-only test, 1 third-party HTTPX deprecation warning.
- Updated CLI and tests passed Ruff lint/format checks. User development state was inspected read-only; no owner was created or overwritten during diagnosis.

The follow-up `INSECURE_PASS=true` / `1` option relaxes only development bootstrap to nonempty 1-128 character passwords. API registration and Argon2 hashing are unchanged; production rejects the override before requesting a password or accessing the database. The full backend suite after this addition passed 113 tests with 1 explicit PostgreSQL-only skip; the 24-case focused selection covered truth values, prompt behavior, login without the flag, unchanged registration policy, and existing-account protection.

## Automatic Launchers (28 November 2026)

`launch.sh` and `launch.ps1` share Conda-aware dependency management, safe default-administrator provisioning, configurable API/dashboard/worker ports, same-origin dashboard proxying, and optional local Node setup. The launcher migration follows the existing device-traffic migration without modifying it; routine launches do not reset names, passwords, MFA, or unrelated accounts.

- Final backend suite: 190 passed, 1 explicitly skipped PostgreSQL-only regression, 1 third-party deprecation warning.
- Launcher/tooling suite: 243 passed, 1 Windows symlink-privilege skip. This includes 127 dependency/wrapper tests, 83 local-worker tests, and real isolated setup/startup integration.
- Actual Windows PowerShell `--help` and complete `--check-only --no-install` preflight passed. No dependencies or user state were changed by these read-only checks.
- Real isolated launcher initialized a fresh database, replaced only its managed default owner, preserved identity/MFA on repeated launches, started the dashboard/API on custom ports, and authenticated through the same-origin proxy.
- Node public-inspection/runtime-URL storage/CLI suite: 16 passed. Public inspection emits only worker ID, organization ID, and certificate expiry; HTTPS URL overrides preserve private identity and CA trust.
- Ruff lint/format and diff whitespace checks passed. Bash/PowerShell wrapper syntax and quoting tests passed. Bash invocation is documented because executable Git mode has not been changed or staged.

Dependency downloads, OS installers, sudo/systemd, and Docker worker operations were mocked. No real local WireGuard interface, root worker service, Docker engine, or installer was activated on this Windows host. Real Linux/macOS networking and native installer qualification remain required. Existing personal/company tunnels were left untouched.
