# Redis single-dial TLS storage

Based on the redis 1.8.6 crates.io archive, upstream redis-rs commit
`e47a3730cfa827f565d138020a5f2fa4efaa9ae9`, subdirectory `redis`.
The published archive SHA-256 is
`6643a5433313aed133ba2ef16d3511b4c28b6f2ba10441cd3099d3ff014d29d1`.
The BSD-3-Clause license and published Cargo VCS metadata are included.

In `src/aio/tokio.rs`, disable resumption storage on the rustls client
configuration created for a single Tokio dial. Each dial builds a fresh
configuration, so no subsequent connection can use the tickets. The
certificate verifier, trust roots, SNI, client identity, protocol versions,
connection setup and Redis framing remain upstream behavior. Reevaluate the
patch if upstream starts sharing configurations or exposes a public setting
for single-dial storage.

The normalized Cargo manifest omits dev dependencies and auxiliary
targets. Upstream examples, benches, external tests and the trailing test
modules in `connection.rs` and `cluster_handling/client.rs` are excluded.
Documentation examples with credential-shaped Redis URLs are omitted.

See the [resumption-only comparison](../../docs/exit-resource-profile.md#matched-resumption-only-release-comparison).
