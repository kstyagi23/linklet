# ADR-012: Offline Access, Expiry, And Honest Revocation

Status: accepted for short-lived MVP authorization.

Node and client plans use bounded authorization leases, initially at most 60 seconds and never beyond a grant deadline. Renewal revalidates identity, enrollment, selected grants, and policy. Node rejects a stale revision or a same-revision semantic mutation; lease timestamps may be renewed only within the supported bound.

Console marks a revocation requested immediately, denies new/renewed plans, and issues higher desired worker revisions. Enforcement is complete only when affected workers acknowledge it; unreachable workers remain pending and visible. Kernel nftables lease timeouts bound residual forwarding even if both the control plane and Node process are unavailable. Connect removes expired local tunnel state and cannot silently retain a stale signed plan.

Reason: maintaining last-known-good state without an expiry could preserve revoked access indefinitely. Claiming success from a database write would hide unreachable infrastructure.

Consequences: brief outages can interrupt access. Time synchronization is operationally required, renewal must have a safety margin, and tested deadlines include scheduler/network latency. No new profiles are activated on offline workers. Full globally simultaneous multi-worker commit is not promised; revisioned apply/rollback exposes pending enforcement until all acknowledgements arrive.
