# ADR-013: Self-Hosted Packaging And Operations

Status: initial implementation; production qualification pending.

Console, Node, and Connect are independently buildable/deployable. Local development can use explicit SQLite; production uses PostgreSQL. The Console web/API can share an HTTPS ingress, but the worker listener independently authenticates genuine TLS peer certificates and never trusts forwarded identity headers.

Container/service deployment persists database and Console CA/signing/credential-encryption secrets in separately protected volumes/stores. Nodes and clients preserve protected local identity and desired/applied state. Private client keys are never part of a Console export or backup.

Upgrades apply versioned database migrations before incompatible API changes, keep a database backup and protected secret backup, pin deployed versions, and have a documented rollback boundary. Unsigned automatic worker/client updates are not implemented. Distributed desktop packages require native signing/notarization before production release.

Consequences: initial Compose/Docker/systemd/Windows/launchd examples require target-host validation. Backup restoration must test both database and matching CA/signing/credential secrets; restoring only one can invalidate identities or sessions. No script silently enables public development HTTP or defaults a production database password.
