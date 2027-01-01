# Rustls adaptive receive storage

Based on the rustls 0.23.49 crates.io archive, upstream rustls commit
`b2228364e2f5165f81be82d9d1e8f871a22cf190`, subdirectory `rustls`.
The published archive SHA-256 is
`4f50569e424c72a5b49c9f321ca3ecde65f8eb362d4e4c97d651575eb6bec11f`.
The upstream licenses and Cargo VCS metadata are included.
The application workspace lockfile pins this dependency. The upstream
standalone development lockfile is omitted.

After the handshake, buffered reads start with 1,536 bytes of storage.
The buffer grows for a record using the existing validated header length.
An empty buffer releases excess capacity when a nonblocking read returns
`WouldBlock`. The existing handshake buffers and record length limits apply.
The changes are in `src/conn.rs` and `src/msgs/deframer/buffers.rs`.

See the [authenticated resource comparison](../../docs/exit-resource-profile.md#matched-15-kib-release-versus-clean-baseline)
for the measured trade-off. Recheck small-stream tail latency, larger TLS
records, and rotation before replacing the patch with a new upstream release.

## Share verified client-side peer chains on resumption

The client connection and its in-memory session entries share the
immutable verified server certificate chain through an `Arc`. A full
handshake still verifies the chain before constructing it. Compatible
resumptions reuse the existing chain. Compatibility still checks the
original verifier and client credential resolver. The public peer
certificate slice and the serialized server session format stay the same.

See the [matched release and allocation evidence](../../docs/exit-resource-profile.md#share-the-verified-certificate-chain-across-tls-resumption).
