# ADR-011: Deferred Service Publishing

Status: deferred implementation.

Linklet Tunnel will be a service-publishing capability of Connect and Node/worker-adjacent ingress, not a fifth product application. Its authentication and grants remain distinct from VPN membership. Publishing one approved loopback service must never expose a host/subnet or arbitrary remote destination.

No public ingress, arbitrary TCP forwarding, custom domains, or reverse-tunnel transport is enabled by this desktop-first networking delivery. The external OpenTunnel checkout is a reference, not a licensed/qualified drop-in component. A transport/ingress-isolation ADR, domain/TLS lifecycle, SSRF checks, public-approval policy, and service-specific tests are prerequisites for activation.
