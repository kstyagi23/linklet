# ADR-004: VPN, Profile, And Source Address Model

Status: accepted for initial IPv4 private-resource slice.

One VPN has one active Node and one server interface. Profiles are access bundles, never independent interfaces. Allocate a stable unique device /32 from the organization's client pool (initial default `100.96.0.0/16`) and register the same source address independently at each authorized gateway.

Reason: several different source addresses on one client interface produce platform-dependent source selection; a server rejects packets whose selected source is not that peer's AllowedIPs. A shared device source avoids this ambiguity on Windows/macOS/mobile and needs no policy-routing workaround.

Consequences: this revises the handoff's separate per-gateway address recommendation. Gateway addresses must be outside the client pool; resource routes overlapping client source/gateway/management networks are rejected. Concurrent organizations and overlapping private routes are not supported. IPv6/full-tunnel/DNS expansion needs explicit native adapter tests before enabling it.
