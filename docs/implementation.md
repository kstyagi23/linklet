# Desktop-First Implementation Tracker

The current deliverable is the handoff's private-network desktop MVP, not every future roadmap item. Mobile is deferred by the user. Linklet Tunnel, direct peer mesh/STUN, relay, HA, enterprise SSO/SCIM, and advanced analytics remain future work.

| Workstream | Acceptance target | Verification boundary |
|---|---|---|
| Architecture and contracts | Distinct Console/Node/Connect runtimes, scoped schemas, ADRs | Documents and public JSON/signature fixtures |
| Console identity | Secure bootstrap, email verification, membership/device approval, session rotation, admin roles/MFA | API and persistence tests; production SMTP/MFA operations separately qualified |
| Worker identity | One-time token, locally generated CSR, genuine mutual TLS, exact active certificate binding, rotation/revocation | Actual listener tests; no forwarded-cert shortcuts |
| Catalog and access | VPN/profile/resource/grant/group/policy administration, default deny | Tenant/IDOR/validity/deny tests and UI action tests |
| Connection planning | Same-VPN merging, cross-VPN/local conflicts, signed leased plans, required-worker ack/rollback | API and Rust cross-language signature/revision tests |
| Node networking | Kernel WireGuard, owned nftables ACLs and timeout leases, idempotent reconcile | Mock/tool tests plus separately privileged native Linux packet tests |
| Connect service | Protected keys, pinned local TLS IPC, authoritative plans, native adapters, expiry/rollback | Unit/TLS/process tests plus native Windows/Linux/macOS qualification |
| User interfaces | Functional Console and unprivileged Tauri Connect, truthful health/conflicts | Typecheck/build/component/browser tests; no simulated connected claims |
| Deployment | Reproducible dependencies, migrations, Docker/Compose and native service examples | Portable checks; Docker/native service installation require their target hosts |

The desktop-first development MVP is implemented and portable/component integration is verified. Actual commands/results and remaining release qualifications are recorded in `docs/runbooks/validation.md`. Native privileged packet/lifecycle acceptance, signed distributed installers, Docker execution, and production operations are not represented as complete merely because their code/configuration exists.
