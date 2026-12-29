# Standalone peer identity rotation qualification

This opt-in Rust 1.95 consumer drives `mesh-transport`'s authenticated HTTP/2
and HTTP/3 adapters over real loopback sockets. It uses `mesh-test-support`'s
bounded scenario and JSONL evidence contract. The package is an independent
Cargo workspace with its own lockfile, so its transport, QUIC, PKI and async
dependencies do not enter Agent Uplink's normal dependency graph.

Run both adapter scenarios from the repository root:

```sh
cargo +1.95.0 run --locked \
  --manifest-path tests/peer-identity-rotation/Cargo.toml -- \
  --revision "$(git rev-parse HEAD)" --protocol both
```

The executable prints one JSONL record for each protocol. The certificate
names, generations and pins are synthetic. Each peer has its own pin scope;
the rotating peer's initial pin set contains only the predecessor, then an
overlap revision contains predecessor and successor, and withdrawal retains
only the successor. Pins are exact synthetic leaf-certificate DER values
passed to the shared generic `PinUpdates` API. The fixture does not implement
the relay's SPKI extraction, membership, route or authorization policy.
Each record carries the trust revisions and exact admitted/refused request
counts without certificate bytes or request payloads.

Each protocol case holds a request on the predecessor, starts a successor dial
behind a deterministic server handshake barrier, publishes the overlap, and
then admits the completed dial using the current snapshot. It verifies the
successor request's authenticated generation and lets the held predecessor
request finish during the overlap. A second gated predecessor dial crosses
withdrawal and is refused at completion. The case also tries the retained
predecessor connection and a fresh predecessor handshake after withdrawal,
checks empty and unrelated trust scopes, and sends through an unaffected
control peer. The server-side request counts must remain unchanged for every
refused path.

This is a transport qualification, not a second relay integration test. It
does not use Redis, relay state, the production peer pool or the application
path already qualified for #339 and #342. It covers warm connection reuse and
a fresh handshake; TLS 1.3 ticket resumption is not asserted. Each dial builds
a fresh client TLS configuration and HTTP/3 endpoint, so the run has no
session-ticket reuse. The JSONL evidence records that limitation explicitly.

Source and static metadata checks were completed for this implementation.
Cargo execution on Rust 1.95, live H2/H3 results, strict Clippy, and the full
relay acceptance reruns remain pending for the root verifier.
