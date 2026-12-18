# Upstream implementation boundary

The gateway reuses selected, headless Rust implementation fragments from
Cockpit Tools commit `d62beb45f1e4376b00e54615595e9ec087fa0d02`.

Cockpit Tools and `crates/cockpit-core` declare `CC BY-NC-SA-4.0`. This gateway
retains that license declaration and does not vendor the upstream source.
`build.rs` reads the pinned files from the local checkout named by
`COCKPIT_SOURCE` (default `..`) with `git show`, extracts the required ranges
into `OUT_DIR`, and compiles them through `src/upstream.rs`.

Reused areas include:

- account file crypto and Codex account model parsing;
- native proxy/profile validation and asset handling;
- Mihomo network boundary and route binding validation;
- model catalog validation and the offline catalog asset;
- OAuth token expiry helpers and quota window structures;
- request/response transformation helpers.

The gateway-owned adapter remains responsible for SQLite secret isolation,
signed package transport, roster synchronization, process lifecycle, API
authentication, stream leases, and service-specific scheduling. GUI/Tauri
state is intentionally excluded. A build requires the pinned upstream commit
to be present in the checkout; the gateway never copies it into this repo.
