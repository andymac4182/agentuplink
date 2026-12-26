# Shared mesh components

Agent Uplink owns four small workspace crates also usable from mount-rs
with Cargo Git dependencies pinned to an immutable revision. Keep their
manifests independent of workspace inheritance and check the Rust 1.95
consumer before advancing the pin. These packages are unpublished.

| Crate | Responsibility |
| --- | --- |
| `mesh-http` | Remove connection-specific headers, collect a bounded body, slice large owned records and reserve stream and connection bytes together. |
| `mesh-transport` | Listener capacity, timeouts, overload decisions, request and socket counters, atomic pin snapshots and QUIC connection credit. |
| `mesh-test-support` | Development fixtures for RESP framing and a loopback UDP path with delay, loss, payload limits and reordering. The optional `quic` feature checks initial receive credit. |
| `ninep-wire` | Borrowed reads, little-endian fields, qid and counted string encoding. Each product keeps its own error, name and session policy. |

## Ownership and trust

A snapshot can contain 2,048 dynamic peer pins. A rejected update leaves
the prior set live. The signed Agent Uplink membership record still has its
own 32-node limit. A pin is only part of authentication. The two consumers
continue to decide membership, identity, route freshness and authorization
independently.

Agent Uplink uses Redis as the authority for leases, grants and fences.
A cached route cannot authorize dispatch. In mount-rs discovery locates a
volume's owner and the owner validates the request. Keep lease renewal,
sentinel failover and ambiguous write handling in the respective products.
A retry after an uncertain write can repeat a side effect.

## Buffers and latency

Use borrowed input for an unbounded source. For owned input, bound and
charge the entire backing allocation until its last slice drops. A pending
HTTP/3 write may retain that allocation past cancellation. Drop the send
half on cancellation. Returning application credit does not prove delivery.

Apply the receive window before the handshake and on the live connection.
QUIC cannot retract credit already advertised. Allow at least 3 KiB of
aggregate credit for HTTP/3 control streams while retaining the application's
exact body limits. Use one deadline across the whole operation.

## Verification

Run the shared tests from this checkout.

```sh
cargo test --locked -p mesh-http -p mesh-transport -p mesh-test-support --all-features
cargo test --locked -p ninep-wire -p tunnel-fs-ninep
```

When updating the pin, run the transport suites in both consumers, their
delayed and impaired loopback cases and the mount-rs standalone lock checks.
Injected delays are local test conditions. Record actual queue time and
packet effects separately from application timings. Recheck deployment
latency and throughput on separate hosts before sizing a fleet.

### CONNECT-UDP

On macOS the default UDP send buffer can reject a valid payload with
`EMSGSIZE`. The connector and local forwarding command request room for
one datagram per socket on Apple platforms. Existing larger buffers are
preserved. A full application queue drops the datagram before copying it.
The test echo target must also have room for its reply.

Run these checks with `TUNNEL_CATALOG_REDIS_URL` set to an isolated
disposable Redis primary for the public relay test.

```sh
cargo test --locked -p tunnel-connector --lib
cargo test --locked -p tunnel-relay --test public -- --ignored --exact connect::datagrams_reach_what_the_device_allows
```
