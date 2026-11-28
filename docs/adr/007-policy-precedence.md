# ADR-007: Deterministic Resource Policy

Status: accepted for MVP.

An approved active member/device needs an active in-window user, group, or device grant for every selected profile. Active profile attachments supply the basic destination/protocol/port allow. Applicable explicit deny policies override allows; unknown subjects/resources, invalid ranges, missing ownership, ambiguous metadata, and disabled parents deny.

Ordinary users default to the non-administrative `member` role. Organization-wide owner/admin/operator/auditor access must be deliberately assigned, never inferred from membership approval. Approved members cannot read Console administrative inventory or audit data; their client catalog is limited to grants.

MVP supports canonical IPv4 CIDR/IP resources with TCP, UDP, or ICMP. TCP/UDP require valid inclusive ports; ICMP has no port fields. Group membership and grant/policy changes generate new affected desired revisions and invalidate stale client authorization. A grant to one profile does not grant the entire VPN.

Consequences: policy remains an explainable deterministic model rather than a general scripting language. Worker rules enforce effective authorization independently of client routes. Resource metadata must not leak through unauthorized UUIDs/conflicts; detailed administration requires appropriate tenant/role permission.
