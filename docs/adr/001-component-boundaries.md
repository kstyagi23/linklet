# ADR-001: Component Boundaries

Status: accepted for desktop-first MVP.

Console (API/database/admin UI), Node (infrastructure), and Connect (desktop UI plus background service) are independently deployed. Shared types do not imply runtime coupling. Mesh and Tunnel are capability names. No mobile app is created now; the aggregate plan API remains platform-neutral.

Reason: user-confirmed scope and security isolation require a control plane that is not a packet relay and a GUI that does not hold networking privileges.

Consequences: each component has independent health/config/build commands; integration tests run real API/worker communications rather than direct cross-component imports.
