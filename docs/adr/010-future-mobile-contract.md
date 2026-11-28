# ADR-010: Deferred Mobile Integration

Status: deferred implementation; portable contract accepted.

No Android/iOS application or mobile scaffold is created in the current delivery. Future mobile clients consume the same organization/user/device/enrollment/catalog/grant/signed aggregate-plan model as Connect.

One device tunnel key, multiple compatible remote peers, deterministic conflicts, and bounded authorization leases remain portable. Future adapters use one Android VpnService or one iOS packet-tunnel session, not a VPN service per profile. The current desktop's local IPC, operating-system privileges, storage, and route APIs are not assumed to exist on mobile.

Before implementation, re-check official platform/library docs, entitlements, background/lifecycle constraints, and key storage; record the final native adapter/library choice here. Mobile is not a dependency of the desktop MVP.
