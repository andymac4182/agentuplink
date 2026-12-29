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

Each protocol also reconnects with the original client and server TLS session
stores after withdrawal. The initial handshake selects one server
CertificateVerify signer. The completed resumed handshake retains the
predecessor's authenticated identity and performs no second signer selection.
A fresh client configuration then completes a full handshake and increments
the same counter. Both requests are refused against the withdrawal snapshot
before dispatch. The adapter wrappers disable early data.

At `c12119dd964a1535dfea7ba37fe4fc9195165d7a`, Rust 1.95.0 strict
Clippy passed and ten consecutive runs each passed both protocol scenarios.
Each scenario recorded ten checks, including exactly one admitted request
for each of the predecessor, successor, and control identities and zero
requests on refused paths. The independently locked fixture uses the same
three vendored HTTP/3 patches as the application. This scenario exercises
shared adapters and synthetic pin scopes. The relay's production pool,
SPKI extraction, membership and authorization have separate #339 and #342
qualification evidence.
