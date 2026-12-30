# Standalone HTTP/2 gateway consumer

This synthetic consumer compares a direct `h2` client with the shared
`mesh-transport` HTTP/2 adapter and connection pool. It binds only ephemeral
`127.0.0.1` listeners. TLS roots, client credentials, server-name checks,
mutual authentication, peer pins, and request authorization are supplied by
the fixture caller. The transport adapter receives the caller's rustls
configuration and adds HTTP/2 framing and bounds.

The fixture covers a direct HTTP/2 echo, pooled HTTP/2 reuse, a silent
blackholed peer, overlapping and withdrawn server pins, a flow-control-blocked
bulk request cancelled beside a healthy sibling, and a connection loss after
the synthetic service may have applied an effect. It never retries the
ambiguous effect. One sanitized JSON object is written to stdout. A missing or
failed required case exits nonzero. The report contains no certificate bytes,
addresses, credentials, or request bodies.

## Independent profile

The manifest disables defaults and selects only `mesh-transport/http2`.
The resolved graph includes `mesh-http` and the small transitive `mesh-cache`
dependency. The gate excludes distributed caching, Redis, QUIC and HTTP/3.
There is no dependency on the other gateway executable.

`tls.rs` builds ephemeral identities. `adapter.rs` owns the consumer's pin
checks and direct and pooled clients. `servers.rs` drives connection
progress independently of request handlers. In `suite.rs`, the loss case
waits for the server to accept the headers before sending the body. It
requires exactly one attempt, one applied effect, an unknown client outcome,
and a later successful health check. The ninth case returns to the direct
mutually authenticated HTTP/2 client after the pool shuts down.

## Run from the repository root

Install Rust 1.95.0 with rustup, Git and Python 3.11 or later. Populate the
registry from the workspace lock once. Use the same dedicated target for
successive runs, with one writer at a time.

```sh
cargo +1.100.1 fetch --locked
target=$(mktemp -d)
python3 -I -B scripts/mesh-gateway-qualification.py http2 \
  --candidate "$(git rev-parse HEAD)" --target-dir "$target"
```

The runner resolves the selected local Git commit, checks the registry
checksums and the normal feature graph, then builds offline with Rust 1.95.0
and a locked standalone manifest. It emits one filtered JSON report on
success. The source and fixture digests identify what was tested. See
[the gateway instructions](../../docs/shared-mesh.md#independent-gateway-consumers)
for release and previous-pin checks. A candidate run establishes only local
compatibility with that commit.

Only ephemeral loopback TCP is required. The executable's
`mesh-gateway-http2.v1` report lists each required observation and any
missing cases. The outer runner validates all nine cases, including withdrawal
of a pin on an already retained handle, a blocked 8,192-byte window, recovery
of the stream permit and a healthy sibling on the same connection. The
single setup and echo observations are diagnostic timings.
