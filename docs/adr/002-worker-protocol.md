# ADR-002: Worker Identity And Outbound Control

Status: accepted for initial implementation.

Use outbound HTTPS mutual TLS with versioned declarative JSON snapshots and heartbeat-based reconciliation. Enrollment signs a worker-generated CSR after atomic consumption of a short-lived hashed token. A separate TLS listener exposes the verified peer certificate to application authorization. Bind the exact certificate fingerprint to active tenant/worker state on every request.

Reason: HTTP snapshots are simpler to self-host and test than gRPC streaming while retaining typed validation, machine identity, rotation, revocation, and no inbound management port. Never substitute an untrusted forwarded certificate header for transport authentication.

Consequences: polling latency is bounded by heartbeat interval; stale access is bounded by local authorization leases and nftables timeouts. Cert/key material is stored locally with restrictive permissions. Public API enrollment still requires HTTPS except explicit loopback development.
