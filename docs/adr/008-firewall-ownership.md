# ADR-008: Linux Firewall Ownership And Lease Expiry

Status: accepted; privileged Linux acceptance required.

Node owns a dedicated nftables table and only explicitly assigned Linklet interfaces/routes. It never flushes the host ruleset. Each peer is bound to a WireGuard source /32; client resource destinations must never become server AllowedIPs.

The managed table defaults to deny for tunnel input and forwarded traffic from/to a managed interface. Explicit denies precede resource allows. Non-tunnel traffic is left to the existing host firewall. Every allow, including established return traffic, is gated by a source-address authorization set with an nftables timeout no later than the grant/snapshot deadline.

Reason: a worker process timer alone cannot revoke traffic if Node crashes. Kernel-enforced timeout sets close that window. Generic established-connection acceptance before the lease/deny checks is forbidden because it can preserve expired access.

Consequences: reconciliation first installs a deny-safe baseline, then configures peers and applies the declarative ruleset atomically. Failure may deny connectivity but must not widen it. Forwarding/SNAT and resource return routes must be explicitly documented and tested on the target host. Existing firewall chains may further restrict traffic; Linklet does not assume its accept overrides them.
