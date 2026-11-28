# ADR-003: Device Tunnel Identity

Status: accepted for MVP.

Use one client WireGuard keypair per enrolled device. Official WireGuard tools generate the key locally. The private key is retained only by Connect's protected service store; backend/Node receive only its public key. Every gateway has its own device peer and permitted resources.

Reason: one aggregate interface with multiple remote peers supports current desktop targets and future single-session mobile VPNs without a custom tunnel protocol.

Consequences: a stolen key affects all gateways authorized for the device; revocation/rotation must update every gateway. API user sessions and worker certificates are separate identities. Re-enrollment of revoked device identity must not silently restore old authorization.
