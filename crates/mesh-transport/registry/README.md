# Meshmallow Transport

Bounded peer connection pools, admission limits, key snapshots, carrier
selection, diagnostics, and authenticated HTTP/2. Add it with
`cargo add meshmallow-transport` and import it as `meshmallow_transport`.
Rust 1.95 and newer.

HTTP/2 is enabled by default. Use `default-features = false` for the
transport-independent core. Callers supply their Rustls configuration and
trust policy. The HTTP/2 adapter exposes the authenticated peer certificate
chain before dispatch and enforces bounded head and body admission.

The registry package is built from the same core and HTTP/2 implementation
as Agent Uplink's Git-pinned `mesh-transport` crate. The Git crate provides
the HTTP/3 and QUIC adapters with the project's protocol patches.
