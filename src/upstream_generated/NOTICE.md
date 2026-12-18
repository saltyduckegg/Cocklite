# Included upstream sources

These files are adapted from Cockpit Tools commit
`d62beb45f1e4376b00e54615595e9ec087fa0d02` (repository:
https://github.com/jlcodes99/cockpit-tools), including selected portions of
`crates/cockpit-core` and `src-tauri/src/modules`.

Copyright and license: Cockpit Tools declares **CC BY-NC-SA 4.0**. The same
license applies to these adapted upstream portions. The gateway preserves the
required attribution and does not claim the upstream portions as original
work. Tauri/UI code and unrelated desktop modules are excluded.

Adaptations made for this repository are documented in `UPSTREAM.md` and in
the surrounding `src/upstream.rs` adapter: desktop global/path access is
replaced by explicit gateway-root inputs, OAuth refresh receives the gateway
HTTP client and endpoint, and model/catalog resolution is supplied by the
gateway policy. The former build-time line-range extraction is replaced by
these reviewed, checked-in source files.
