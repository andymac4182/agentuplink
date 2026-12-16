# Device connections over WebSockets and MASQUE

An enrolled computer opens **one control connection and one data connection**
to the same relay service. The relay can accept three ways of reaching it.
The device picks one for the session. During a data rotation it can open
one temporary replacement on that same transport.

| Client setting | What crosses the network | When to use it |
| --- | --- | --- |
| `websocket` (default) | WebSocket over HTTP/1.1 and TLS on TCP | Existing clients, explicit HTTP proxies and embedded relays |
| `masque` | CONNECT-UDP over HTTP/3 and QUIC on UDP | Direct mTLS with an end-to-end UDP path |
| `masque-h2` | CONNECT-UDP over HTTP/2 and TLS on TCP | Direct mTLS where UDP is unavailable and Extended CONNECT works |
| `auto` | Try HTTP/3, then HTTP/2, then WebSocket | Direct mTLS on networks where reachability varies |

For a [CloudFront distribution](cloudfront.md) use `websocket` and
`device_auth = "mtls"`. Its device origin accepts HTTP/1.1 upgrades only.
The MASQUE choices below are for direct connections. Direct device WebSocket
and MASQUE profiles use the AWS-LC provider, TLS 1.3, a strict ML-DSA-65
device certificate chain, and only the `X25519MLKEM768` hybrid key exchange.
CloudFront's classical mTLS viewer/origin path is an explicit compatibility
exception, not a direct-device or private-peer security profile.

**Recommendation.** Enable the relay first. Use `auto` on direct clients
that move between networks. Keep the explicit settings for diagnosis or
networks with a known policy. For a site that always drops UDP, choosing
`masque-h2` or `websocket` saves the initial UDP probe. No performance
advantage is assumed. Both MASQUE modes carry ordered records and incur
additional negotiation and framing work.

## What UDP and TCP mean here

The HTTP version determines how the computer reaches the relay.
[CONNECT-UDP](https://www.rfc-editor.org/rfc/rfc9298.html#section-3.4)
describes the datagrams carried *inside* that connection. HTTP/2 can carry
them on TCP. HTTP/3 uses QUIC on UDP. This profile sends
[DATAGRAM capsules](https://www.rfc-editor.org/rfc/rfc9297.html) on
the reliable HTTP request stream in both cases. The device protocol needs
ordered, bounded delivery even when a record exceeds the network MTU.

The relay implements both the MASQUE endpoint and the destination UDP
service in the same process. Each request gets its own connected pair of
loopback UDP sockets, released with that association. These use local file
descriptors and ephemeral ports. There is **no third deployment**, public
destination port or client-selected forwarding target. The desktop opens
outbound connections only. This profile cannot route arbitrary UDP, TCP
or IP traffic.

```mermaid
flowchart LR
    D["tunnel-exit-node<br/>control + data"]
    R["Device ingress<br/>tunnel-relay"]
    M["tunnel-masque<br/>relay-local UDP destination"]
    A["Shared device admission<br/>and session routing"]
    O["Session owner<br/>streams, credit and rotation"]
    D <-->|"WSS · TCP"| R
    D <-->|"CONNECT-UDP · H3 / UDP or H2 / TCP"| M
    R <--> A
    M <--> A
    A <-->|"local or one private HTTP/3 hop"| O
```

Each path uses the normal device identity, owner checks, stream grants and
queue limits. An ingress can forward control or data to the owner over
[private peer HTTP/3](cluster.md). That link has a separate address,
relay certificates and trust checks. It never accepts a device connection.
Consumer HTTPS and 9P WebSockets keep their existing public APIs.
[See the full request path](crate-data-flow.md).

## Enable a direct relay

Start from the [direct relay example](../examples/m1-relay.toml) or
[cluster example](../examples/m7-cluster-relay.toml). Set these top-level
options before the first TOML table, using the device address for your deployment.

```toml
device_bind = "0.0.0.0:9443"
device_masque = true
```

Serve the device hostname on TCP and UDP at the same port. TCP carries
WebSocket and HTTP/2 traffic. UDP carries HTTP/3. A load balancer must
pass the device TLS handshake through to the relay and keep each QUIC
connection on its selected backend. Control and data may reach different
members of the same cluster. Plan capacity for both listeners and the
local UDP sockets per association. With default listener limits, the
[descriptor warning threshold](operator.md) rises from 160 to 417.
Reserve a different address or port
for the private UDP peer listener.

The switch defaults to `false`. An enabled relay fails startup if the
UDP bind fails. The direct listener requires device mTLS on every
connection. An `[embedded]` deployment terminates TLS upstream and uses
the WebSocket key-proof flow. It rejects `device_masque = true`.

## Configure the client

The CLI and Node packaging workflows enable MASQUE. Existing releases
may predate this feature. The default Rust dependency stays independent
of the HTTP/3 libraries. When building from source, opt in with `masque`
on `tunnel-exit-node` or `client-napi`. External Rust workspaces should
apply the [root overrides](reusable-crates.md#distribution).

```sh
cargo build --locked -p tunnel-relay --bin tunnel-relay
cargo build --locked -p tunnel-exit-node --bin tunnel-exit-node --features masque
```

In a copy of the [enrolled client profile](../examples/m1-client.toml),
keep the existing credentials, device UUID and exports. Use the canonical
control URL as the shared origin. The selected transport determines which
handshake runs.

```toml
relay_url = "wss://devices.example.test:9443/v1/tunnel/control"

[connection]
transport = "auto"
```

The default `device_auth` is `mtls`. MASQUE and `auto` require that mode,
the direct control path and no explicit `connection.proxy`. A build without
the feature rejects those settings during validation. Profiles omitting
`transport` continue to use WebSockets. Inspect the selected mode with
`ConnectionHandle::transport()` in Rust.

The binary package is `tunnel-exit-node` and the Rust library import is
`tunnel_exit_node`; `tunnel_core` remains only the legacy configuration crate
used by `check-config`. Older references to `tunnel-client` are historical
names, not an additional binary or transport.

```sh
target/debug/tunnel-relay check-serve-config --config relay.toml
target/debug/tunnel-exit-node config check --config client.toml
target/debug/tunnel-exit-node connect --config client.toml
```

### When auto can switch

The first control dial uses one handshake budget. An unanswered QUIC
probe can consume up to two seconds. An unavailable UDP path, a supported
TLS connection without HTTP/2, or an unsupported MASQUE offer can move
the dial to the next option. The offer is a GET and contains no ticket.

* A certificate failure, authorization failure, malformed response,
  capacity refusal or lost CONNECT response ends the attempt. Explicit
  429 and 503 responses retain their bounded retry hints.
* The first successful control transport is pinned before HELLO. Data,
  recovery and rotation candidates use it. A ticket never goes through
  transport selection. Normal M2 rules still decide when an explicitly
  refused, unspent ticket is eligible for another dial.
* Only a fresh session can negotiate again. A carrier failure cannot
  authorize reissuing an application operation. Preserve the caller's
  unknown outcome when a write might have been applied.

## Wire profile

1. Negotiate `h3` or `h2` with the device certificate. Direct negotiation is
   TLS 1.3 through AWS-LC, with strict ML-DSA-65 chain validation and the
   `X25519MLKEM768` hybrid group only. The client disables TLS resumption and
   early data. The relay verifies the device role.
2. `GET /v1/tunnel/masque` reserves a relay-local UDP destination. A
   non-cacheable response contains its ephemeral `agent-tunnel-udp-port`.
3. After Extended CONNECT support is advertised, send one CONNECT with
   `:protocol = connect-udp` and `capsule-protocol: ?1`. Its authority and
   `/.well-known/masque/udp/127.0.0.1/{port}/` path must match that exact
   offer on this connection. The `agent-tunnel-protocol` header selects
   `agent-tunnel.control.v1` or `agent-tunnel.data.v1`. Only a data
   association carries the one-use ticket in its Authorization header.
4. The relay reserves a shared device permit. A 200 response confirms the
   profile and capsule protocol. HELLO, WELCOME, owner fencing and
   DATA_READY retain their [normal meanings](protocol.md).
5. Each context-zero datagram starts with a one-byte fragment header.
   Bit 7 marks the end, bit 6 the start. The low nibble identifies
   continuation (0), text (1), binary (2), close (8), ping (9) or pong (10).
   Bits 4 and 5 are zero. Payload fragments hold at most 8,192 bytes.
   Application messages cannot interleave. Limits are 32,768 bytes for
   control, subject to the relay's lower configured limit, and 65,600
   bytes for a complete tunnel frame. Ping, pong and close use one
   fragment of at most 125 bytes.

Both HTTP paths apply flow control. A local UDP delivery failure ends the
association. The adapters preserve heartbeat responses and typed close
reasons, and pass only complete messages to the existing actors.
[The codec](../crates/tunnel-masque/src/codec.rs) bounds reassembly
and skips unknown capsule types and contexts without allocating their
declared payload sizes.

## Verify

Use Rust 1.100.1 and a disposable Redis instance for the harness commands.
The [single-relay gate](../crates/tunnel-test-harness/src/masque.rs)
uses all three carriers, checks negotiation with UDP blocked, exercises
maximum records, waits beyond the idle deadline and verifies rotation.
The [split gate](../crates/tunnel-test-harness/src/production_cluster/masque.rs)
puts MASQUE over TCP through a test load balancer and crosses private
HTTP/3 links between relays. The fault gate injects the same seven TCP
failures as the M2 WebSocket test, including lost data and control
connections. The default-interval run holds one consumer stream open
per MASQUE carrier through three real five-minute rotations. All four
gates use the relay’s own endpoint.

```sh
cargo test --locked -p tunnel-masque
cargo test --locked -p tunnel-exit-node --features masque --lib
cargo run --locked -p tunnel-test-harness --features masque -- verify-masque
cargo run --locked -p tunnel-test-harness --features masque -- verify-masque-split
cargo run --locked -p tunnel-test-harness --features masque -- verify-masque-faults
python3 -P scripts/m0-payload-scan.py --gate verify-masque --gate verify-masque-split --gate verify-masque-faults
cargo run --locked -p tunnel-test-harness --features masque -- verify-masque-default
```

See [the verification plan](testing.md) for the full networking checks and
[the tracker](tasks.md) for observed results. A deployment still needs a
check through its own load balancer and network policy.
