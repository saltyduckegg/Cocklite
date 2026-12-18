# Upstream implementation boundary

The gateway reuses selected, headless Rust implementation fragments from
Cockpit Tools commit `d62beb45f1e4376b00e54615595e9ec087fa0d02`.

Cockpit Tools and `crates/cockpit-core` declare `CC BY-NC-SA-4.0`. This gateway
retains that license declaration. The required headless slices are checked into
`src/upstream_generated/`, so a fresh clone has no dependency on a sibling
checkout, `COCKPIT_SOURCE`, or a network-accessible source tree.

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
state is intentionally excluded. The pinned commit is recorded here for
auditability, while normal builds compile only the checked-in slices. The
checked-in adaptations are: line-range extraction was replaced by stable source
files; desktop path/global-state access was replaced with an explicit gateway
root; Tauri/UI dependencies were omitted; OAuth refresh takes the gateway's
HTTP client and endpoint; catalog/model resolution takes the gateway policy;
and the proxy/profile asset loader takes the gateway root.

The generated files are source, not opaque build artifacts. Reviewers can
compare each file with the named upstream commit and inspect the small adapter
changes in `src/upstream.rs` and the gateway call sites.
