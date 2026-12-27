# Device connections over WebSockets and MASQUE

An exit node on a desktop or server opens **one control connection and one data connection**
to the same relay service. The relay can accept three ways of reaching it.
The device picks one for the session. During a data rotation it can open
one temporary replacement on that same transport.

| Exit setting | What crosses the network | When to use it |
| --- | --- | --- |
| `websocket` (default) | WebSocket over HTTP/1.1 and TLS on TCP | CloudFront, large fleets, explicit HTTP proxies and embedded relays |
| `masque` | CONNECT-UDP over HTTP/3 and QUIC on UDP | Direct mTLS with an end-to-end UDP path |
| `masque-h2` | CONNECT-UDP over HTTP/2 and TLS on TCP | Direct mTLS where UDP is unavailable and Extended CONNECT works |
| `auto` | Try HTTP/3, then HTTP/2, then WebSocket | Direct mTLS on networks where reachability varies |

For a [CloudFront distribution](cloudfront.md) use `websocket` and
`device_auth = "mtls"`. CloudFront supports the
[HTTP/1.1 WebSocket upgrade](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/distribution-working-with.websockets.html).
Both MASQUE modes use [Extended CONNECT](https://www.rfc-editor.org/rfc/rfc9298.html#section-3.4).
CloudFront's [allowed origin methods](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_AllowedMethods.html)
exclude CONNECT. Enabling viewer HTTP/3 alone cannot carry that tunnel.

The MASQUE choices below are for direct connections. Direct device WebSocket
and MASQUE profiles use the AWS-LC provider, TLS 1.3, a strict ML-DSA-65
device certificate chain, and only the `X25519MLKEM768` hybrid key exchange.
The classical mTLS certificate exception applies only to the CloudFront
viewer and origin path. Direct devices and private peers retain their
separate certificate policies.

Start with `websocket` for throughput and large fleets. When a direct
exit must switch between networks, size the [MASQUE listener](#size-a-direct-masque-listener)
and enable it on the relay first. Then use `auto` to try each route in order.
This tests reachability. It does not race transports or pick the fastest
one. If UDP is always blocked, `masque-h2` and `websocket` both skip the UDP probe.

## How fast is each transport?

See the [side-by-side measurements](http-distance.md),
[links that lose packets](http-versions-with-loss.md) and how to
[repeat the comparison](http-load.md#compare-websocket-with-masque).
The HTTP caller can use HTTP/2 in all three tests. Its connection ends
at the relay. Changing the exit transport changes the next leg.

Warm requests on each transport use the same authorization checks and
can use the same [one-round-trip opening](http-forwarding.md#long-distance-http-profiles).
The data connection multiplexes application streams in order. Even on
HTTP/3, the exit carries those streams together in one reliable CONNECT-UDP
stream. A missing part of that stream can delay later requests. MASQUE
also has its own flow control and capsule framing. Compare valid requests
per second and CPU at the same concurrency before changing transport.

## What UDP and TCP mean here

The HTTP version determines how the computer reaches the relay.
[CONNECT-UDP](https://www.rfc-editor.org/rfc/rfc9298.html#section-3.4)
describes the datagrams carried *inside* that connection. HTTP/2 can carry
them on TCP. HTTP/3 uses QUIC on UDP. This profile sends
[DATAGRAM capsules](https://www.rfc-editor.org/rfc/rfc9297.html) on
the reliable HTTP request stream in both cases. The device protocol needs
ordered, bounded delivery even when a record exceeds the network MTU.

The relay implements both the MASQUE endpoint and the destination UDP
service in the same process. It checks each datagram and passes it straight
to the device session, without a socket. Many proxied HTTP requests share
the association until it closes. The port in the CONNECT path only names
that association on its own connection. There is **no third deployment**,
public destination port or caller-selected forwarding target. The exit node opens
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
members of the same cluster. Plan capacity for both listeners. Reserve a different address or port
for the private UDP peer listener.

The switch defaults to `false`. An enabled relay fails startup if the
UDP bind fails. The direct listener requires device mTLS on every
connection. An `[embedded]` deployment terminates TLS upstream and uses
the WebSocket key-proof flow. It rejects `device_masque = true`.

### Size a direct MASQUE listener

A device connection holds a listener slot only until the relay has
admitted it: a WebSocket until its upgrade, a MASQUE association until
its CONNECT is accepted. From then on the device pool counts it, which
has room for `2 x max_devices` sockets and those of the rotations.
So `max_devices` sets how many exits fit, whatever their transport.

HTTP/2 shares the device TCP slots with incoming WebSocket handshakes.
HTTP/3 has as many of its own. Each pool has `listener_max_connections`
slots (64 by default, at most 4,096). Size it for the exits that connect
at the same moment, as after a restart, and not for those that stay.
A connection that finds no slot is refused and tries again.

Before M6-C880 an association kept its slot for as long as it lasted,
so 4,096 slots held at most 2,048 exits. [Relay capacity](relay-capacity.md)
has measurements with 20,000 exits over all transports.

An association uses no UDP port of its own. HTTP/3 connections share
the listener's one UDP socket. A thread of its own reads that socket,
so that a busy relay does not leave packets in it until the kernel drops
them. When 10,200 HTTP/3 exits moved to another address in the same second,
two thirds lost their session before this, and none after it (one run each
on one Linux machine, with changes that are not on main yet). The thread
reads at most 32 MiB before the relay's other tasks have had a turn, then it
waits, and the kernel drops what does not fit. That does not limit the queue
of one slow connection. How packets leave is the same as
[between relays](relay-mesh-http.md#how-they-are-built). The [open-file warning](operator.md)
includes room for upgraded WebSockets as well. With the defaults the
warning threshold is 2,728 descriptors, or 2,729 with MASQUE enabled.

The [20,000-exit trial](exit-fleets.md#20000-online-exits-on-ec2) used
WebSockets. A [mixed fleet of 20,000](relay-capacity.md) with 2,500 exits
over HTTP/2 and 11,000 over HTTP/3 ran on one 4-core machine, over
loopback. No MASQUE fleet has run between separate machines yet.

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

To [generate a profile](https://agentuplink.dev/docs/configure#cfg-connection),
turn off the HTTP-only CloudFront preset and enter a direct relay hostname.
Select the exit transport separately from any MCP backend transport. For
`masque`, `masque-h2` or `auto` the helper generates `device_masque = true`
together with any HTTP tuning. Merge the top-level relay keys once and
enable the listener before starting the exits. Use WebSocket for custom
domains pointing to CloudFront, which the browser cannot detect.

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
`tunnel_exit_node`; `tunnel_core` holds only the rotation settings that the
relay and the client share. Older references to `tunnel-client` are historical
names, not an additional binary or transport.

```sh
target/debug/tunnel-relay check-serve-config --config relay.toml
target/debug/tunnel-exit-node config check --config client.toml
target/debug/tunnel-exit-node connect --config client.toml
```

### Choose a congestion controller

**On a link that loses packets, BBR can carry many times more than CUBIC, on
every transport.** On a clean link the two are about equal. See
[Links that lose packets](lossy-links.md) for the measurements and for what BBR
does to other traffic on the same link.

#### HTTP/3

CUBIC is the default. It treats each lost packet as congestion, which is
slow to recover over a long round trip. BBR estimates the link's bandwidth
instead. It is an opt-in, and the Quinn version we use calls it
experimental. Each end controls only what it sends, so set both:

```toml
# relay.toml, top level: replies to the exits
device_masque = true
device_masque_congestion = "bbr"
```

```toml
# client.toml: uploads to the relay
[connection]
transport = "masque"
masque_congestion = "bbr"
```

The two ends do not negotiate this, so you can change one at a time. It
applies to HTTP/3 only, on every operating system. Validation rejects `masque_congestion` with those transports,
and `device_masque_congestion` without `device_masque = true`. With `auto`,
it takes effect if HTTP/3 is selected.

In [paired tests at 200 ms](http-distance.md#http3-with-bbr), BBR carried three
times the 64 KiB calls of CUBIC on a clean link. **It does not share a link
fairly.** Between two relays, the same HTTP/3 with BBR left other connections 1
to 2% of the link: see
[BBR beside other traffic](http-versions-with-loss.md#bbr-beside-other-traffic).
An exit's uploads usually share a home or office line, so leave it off there.

#### WebSocket and HTTP/2

These run on TCP, so the operating system has the controller. On Linux each
end can ask for BBR on its device connections alone:

```toml
# relay.toml, top level: replies to the exits
device_tcp_congestion = "bbr"
```

```toml
# client.toml: uploads to the relay
[connection]
tcp_congestion = "bbr"
```

The values are `"system"` (default, whatever the host uses), `"cubic"` and
`"bbr"`. Validation rejects `tcp_congestion` with `transport = "masque"`, and
`device_tcp_congestion` on a relay without its own device listener.

**Behind a proxy that ends TCP, the relay's setting does not reach the
device.** Behind CloudFront or Fly Proxy the relay's connection ends at the
proxy, which uses a controller of its own towards the device. The exit's
setting still covers uploads as far as that proxy.

An ordinary process may use only what an administrator allows. If BBR is
missing, the relay or exit prints a warning at startup and keeps the host's own
controller. To offer it on a Linux host:

```sh
sudo modprobe tcp_bbr
sudo tee /etc/sysctl.d/90-agentuplink-bbr.conf >/dev/null <<'CONF'
net.ipv4.tcp_allowed_congestion_control = reno cubic bbr
CONF
sudo sysctl --system
```

This allows BBR without making it the default for anything else. macOS and
Windows offer no such choice for one connection. An exit there can use HTTP/3
with `masque_congestion = "bbr"` instead.

### When a machine changes network

A laptop that moves from Wi-Fi to a phone is unreachable for about 30 seconds
by default. The exit waits 25 seconds for a sign of life, and the relay refuses
it as busy until the old session has been silent for 30. Turn this on at both
ends to shorten that:

```toml
# relay.toml, top level
device_follow_network = true
```

```toml
# client.toml
[connection]
follow_network = true
```

* **HTTP/3 keeps the connection.** The exit asks its own routing table once a
  second which address it would use, without sending anything. When that
  changes it goes on from a new socket, and QUIC proves the new path before the
  relay uses it ([RFC 9000, section 9](https://www.rfc-editor.org/rfc/rfc9000#section-9)).
  Calls in flight continue. In three trials all 22,235 calls succeeded.
* **WebSocket and HTTP/2 reconnect at once.** TCP cannot move. When the exit's
  address is gone and it is on some network again, it ends the session and
  connects again. The relay asks the old session for a sign of life and lets it go after
  three seconds. Calls were back after 5 to 6 seconds. Calls in flight get their
  usual explicit outcome.
* **A sleep of more than 30 seconds ends every session,** because the relay has
  let go by then. The exit reconnects as soon as it runs again. Without the
  setting a Mac can wait another 25 seconds, since its clock for such waits
  stands still while it sleeps.
* **A move is not a failure.** Waits between attempts grow after a session that
  did not last, but not after one that a move or a sleep ended. While the exit
  waits, a new address makes it try again at once. A link that comes back with
  the same address gives no such sign, and then a wait can take 60 seconds.
* **From IPv6 to a network without it,** or the other way round, HTTP/3
  cannot keep its connection either. After three seconds the exit looks the
  relay's name up again and connects anew.
* **A second machine gains nothing.** A device that still answers keeps its
  place, and only a connection that proved the same device key makes the relay
  ask. The two cannot take turns either: whoever has the place answers. Only a
  copy of the key could take it, and only from a machine whose link is so bad that
  for three seconds no answer comes through or nothing more can be sent to it.
* **A load balancer** that spreads UDP by address may send a moved connection to
  another relay. That exit then reconnects as before. The same happens if only
  one end has the setting.
* **Not tested yet:** a real laptop between Wi-Fi and a phone, macOS, Windows, and
  a cluster of relays. [The check for a Mac](network-change-check.md) is ready.

### Keep less memory for quiet exits

A TLS connection over TCP keeps a read buffer of 4 KiB from its first byte on, so
8 KiB for each exit over WebSocket or HTTP/2, however quiet it is. With this
setting the relay keeps none while nothing moves:

```toml
# relay.toml, top level
device_quiet_tls = true
```

It is off by default. All cryptography and every check stay in rustls. Busy exits
cost the same processor time in five rounds of 100 KB and of 1 MB each way.
HTTP/3 has no such buffer, and the listener for T3 Connect doesn't use the setting.
[Memory for an exit](relay-capacity.md#memory-for-an-exit) has the numbers.

### Change how TCP connections start

WebSocket and HTTP/2 MASQUE run on TCP. Their opt-in for long links is
`tcp_slow_start` on the exit and `device_tcp_slow_start` on the relay
([how to use it](long-distance-links.md#keep-a-cold-connection-ramping-up)).
It is separate from the HTTP/3 setting above, and neither changes the other's
transport. With `auto` you can set both, and the one for the selected transport
takes effect.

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
2. `GET /v1/tunnel/masque` asks for a relay-local destination. A
   non-cacheable response names it with an `agent-tunnel-udp-port` value.
   The relay binds no socket for it.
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

Both HTTP paths apply flow control. An invalid datagram ends the
association. The adapters preserve heartbeat responses and typed close
reasons, and pass only complete messages to the existing actors.
[The codec](../crates/tunnel-masque/src/codec.rs) bounds reassembly
and skips unknown capsule types and contexts without allocating their
declared payload sizes.

### A full send window

On an owner-local MASQUE data connection the relay keeps reading while
a send waits for HTTP/2 or HTTP/3 credit. An incoming record can release
receive credit or let the peer make progress. The relay charges the
outgoing message to its queue until the send finishes or the task ends.
The next message and any rotation barrier stay behind the pending send.

The relay keeps at most one unsent Pong while the writer is blocked.
It answers the most recent pending Ping, following the same rule as
[WebSocket Pong](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.5.3).
The [wire tests](../crates/tunnel-relay/src/http/masque/duplex/wire.rs)
fill the standard 256 KiB stream on both carriers. The peer withholds
reads until its own message arrives. Reading only after a completed
send would leave both sides waiting.

On the exit node, the receive task answers Pings on the same writer
that carries replies. If a Ping arrives during a blocked write, either
task can finish the write. The adapter keeps at most one waiting task
per half and wakes both when the carrier resumes. It sends one Pong and
delivers the original Ping to the liveness check after the Pong flushes.
Cancelling one read cannot discard that Ping. See the
[stalled exit measurements](http-distance.md#why-a-ping-could-stop-a-busy-exit)
and [split socket test](../crates/tunnel-masque/tests/device.rs).

## Credit for busy exits

The [large pool settings](http-forwarding.md#long-distance-http-profiles)
also opt direct MASQUE peers into larger **transport** windows. The
tunnel's own grants and replay limits still apply. WebSocket has no
CONNECT stream window to negotiate.

* The exit asks for `agent-tunnel-flow: large-v1` on CONNECT. Only the
  matching success response activates it on the client. An absent or
  duplicate field never enables it. The HTTP caller cannot request it.
* A relay requires direct device mTLS, its normal socket permit, its own
  large-pool setting and available transport credit. An ordinary HTTP/2
  carrier has a 256 KiB stream and 512 KiB connection window. The
  stream limit bounds its one CONNECT stream. The receiver closes a
  connection when buffered DATA frames under 256 bytes use more than
  half of the connection window, so this allowance grows with it. Ordinary HTTP/3
  starts with a 256 KiB stream and 512 KiB connection window. On a
  large-capable HTTP/3 endpoint the stream ceiling must be advertised
  during QUIC setup, so its aggregate connection credit starts at just
  256 KiB until admission. If the other peer declines or the listener
  has no spare budget, this endpoint keeps the 256 KiB aggregate cap
  for that connection. Its one CONNECT stream still fits the ordinary
  256 KiB stream budget. HTTP/2 can increase both windows later using
  its connection update and stream SETTINGS.
* Keep the HTTP/2 offer exchange before CONNECT. Each side
  [acknowledges the initial SETTINGS](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.5.3)
  before processing subsequent frames. The client waits for the offer
  response before sending CONNECT. By the time the relay receives
  CONNECT and the client receives its response, each can issue its
  own window update. A transport error after admission cannot trigger
  an automatic retry on another carrier.
* An accepted large carrier has up to 1 MiB for the control connection
  or 32 MiB for the data connection in each direction. One relay listener
  shares a 512 MiB budget per direction across both MASQUE modes. The
  budget includes the temporary replacement. Credit is an upper bound
  on in-flight data, separate from heap allocation, application queues
  and socket buffers.
* An older peer, a smaller configuration or an exhausted budget leaves
  the carrier on ordinary credit. A replacement can have different
  transport credit from its predecessor. No request or attachment
  ticket is retried to obtain more credit. SDK callers can inspect
  `tunnel_masque::Socket::window_profile()` on the accepted carrier.
  This reports the negotiated setting. A sender still waits for actual
  transport credit before it can write.
* The relay submits all the capsules of one message together to the
  HTTP writer. It never waits for a second message to form a batch.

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
