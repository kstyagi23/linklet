# ADR-009: Desktop Privileged Service And Native Stack

Status: accepted for implementation; native acceptance remains platform-specific.

Use React/Tauri for Connect's unprivileged GUI and Rust for the independent background service and Node. This replaces the handoff's suggested Go implementation, not its behavior. Rust is available in the development environment, offers typed shared validation, safe secret lifetimes, and a mature HTTPS/native ecosystem. WireGuard remains the actual upstream data plane.

The initial desktop bridge uses loopback-only HTTPS IPC with a pinned service certificate and a per-owner protected random client credential. The service private TLS key is service-only; the public pin and IPC token are designated-user readable. The Rust bridge disables built-in TLS roots and trusts only the pinned certificate before transmitting credentials. Plaintext loopback HTTP is forbidden because a different local user can pre-bind the port and impersonate the service. The webview receives no IPC credential/private key and cannot submit raw tunnel plans or arbitrary commands. Native service installers enforce owner/service-account ACLs and start the daemon separately; the GUI is never elevated to operate networking.

Linux uses kernel WireGuard plus iproute2, Windows uses official WireGuard tunnel services, and macOS uses official userspace WireGuard tooling with launchd and protected files. Unsupported DNS/route features fail closed. Every adapter has validation/process tests, but only native privileged end-to-end testing can qualify the release on that OS.

Consequences: TLS authenticates the service; the protected bearer authenticates the client. Processes running as the authorized desktop user share that local principal, as with typical OS credential stores. Native named-pipe peer-SID, Unix peer-UID, and signed XPC transports are future hardening options, not a reason to ship an unauthenticated server. The daemon accepts only fixed operations and authoritative signed plans. Production packaging requires Windows signing, macOS signing/notarization, and Linux service installation; Windows builds do not verify Linux/macOS behavior.
