# Shared mesh components

Agent Uplink owns four small workspace crates also usable from mount-rs
with Cargo Git dependencies pinned to an immutable revision. Keep their
manifests independent of workspace inheritance and check the Rust 1.95
consumer before advancing the pin. These packages are unpublished.

The first three crates landed in `768a63f7`. At Agent Uplink `2a3905c7`
only mount-rs consumed those three, starting at `af25669f`. The Agent
Uplink integration connects the transport, HTTP adapters, public edge and
test fixtures. Relay ownership and Redis queries remain separate. The
owned send API lets a caller supply a bounded buffer. The relay still
uses borrowed sends until its record storage carries a reservation through
the last pending write. The two 9P adapters use `ninep-wire` from
`5ed7cb5c` (mount-rs `f7214173`).

| Crate | Responsibility |
| --- | --- |
| `mesh-http` | Remove connection-specific headers, collect a bounded body, slice large owned records and reserve stream and connection bytes together. |
| `mesh-transport` | Listener capacity, timeouts, overload decisions, request and socket counters, atomic pin snapshots and QUIC connection credit. |
| `mesh-test-support` | Development fixtures for RESP framing and a loopback UDP path with delay, loss, payload limits and reordering. The `quic` feature checks initial receive credit. The `listener` feature reads one non-pipelined loopback HTTP/1.1 response at a time. |
| `ninep-wire` | Borrowed reads, little-endian fields, qid and counted string encoding. Each product keeps its own error, name and session policy. |

## Ownership and trust

Before the transport integration (including `451e23b1`), Agent Uplink
accepted 64 dynamic peer pins. The shared transport accepts 2,048 for
parity with mount-rs and to allow overlapping keys during rotation. This
is a storage bound. Agent Uplink still limits signed membership to 32
nodes. Rejection leaves the prior set live. Every successful replacement
advances the revision in the same update, including concurrent refreshes.
A pin is only part of authentication. The two consumers
continue to decide membership, identity, route freshness and authorization
independently.

Agent Uplink uses Redis as the authority for leases, grants and fences.
A cached route cannot authorize dispatch. In mount-rs discovery locates a
volume's owner and the owner validates the request. Keep lease renewal,
sentinel failover and ambiguous write handling in the respective products.
A retry after an uncertain write can repeat a side effect.

## Buffers and latency

On receive, detach slices from larger buffers and release empty frames
immediately. The shared quota covers payload bytes. Stream counts and
transport windows bound other resources separately.

Use borrowed input for an unbounded source. For owned input, bound and
charge the entire backing allocation until its last slice drops. A pending
HTTP/3 write may retain that allocation past cancellation. Drop the send
half on cancellation. Returning application credit does not prove delivery.

Apply the receive window before the handshake and on the live connection.
QUIC cannot retract credit already advertised. Set the aggregate
window to the configured body budget plus 3 KiB of headroom for HTTP/3
control and QPACK. Bound each stream by its own budget with a 1 KiB
minimum for control traffic. QUIC shares connection credit across streams,
so this headroom is not a dedicated reservation. Application body limits
stay exact. The probe uses one deadline for the handshake, setup, request
and response, and drops the driver with the exchange.

## Verification

Run the shared tests from this checkout.

```sh
cargo test --locked -p mesh-http -p mesh-transport -p mesh-test-support --all-features
cargo test --locked -p ninep-wire -p tunnel-fs-ninep
cargo test --locked -p tunnel-transport --test m6_listener_capacity --test m6_listener_turnover --test m7_listener_permits
cargo test --locked -p tunnel-transport --test e1_peer_liveness -- --include-ignored --test-threads=1
```

Each impairment profile runs four waves of eight streams. Check the
connection identifier and cumulative accepted streams after each wave.
Counting one visible connection cannot distinguish reuse from a redial.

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
cargo test --locked -p tunnel-exit-node forward_command
cargo test --locked -p tunnel-relay --test public -- --ignored --exact connect::datagrams_reach_what_the_device_allows
```
