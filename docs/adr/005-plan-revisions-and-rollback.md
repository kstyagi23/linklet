# ADR-005: Authorized Plans, Revisions, And Rollback

Status: accepted for initial implementation.

Console validates the entire selection before mutation. Persist desired and applied state separately. Each Node receives monotonically revisioned full snapshots. Release an Ed25519-signed, short-lived client plan only after all affected workers acknowledge successful application. A worker heartbeat is not a tunnel-health assertion.

On failure or timeout, retain the previous safe selection and issue higher rollback revisions to every partially updated worker. Mark rollback/revocation pending until acknowledged. Never report it complete just because an API write succeeded. Refreshing a plan rechecks current grants and membership; worker leases expire locally even during a control-plane outage.

Reason: a multi-gateway selection must not silently become partially active or grant access on stale identity. Client apply validates platform capabilities and current local routes, uses a safe rollback strategy, and cannot silently select a winning route.
