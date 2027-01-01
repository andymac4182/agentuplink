# HTTP/1.1, HTTP/2 and HTTP/3 between relays

Relays of one cluster forward work to each other. They use HTTP/3 unless you
configure another version, or a list of them. This page says which to choose,
what each costs and how it was measured.

## Choose one

| Where the relays run | Setting |
| --- | --- |
| UDP works between them | `http3`, the default |
| UDP is blocked, slow or limited | `http2` |
| A proxy or platform between them passes only unencrypted HTTP/2 | `http2-plain` |
| It passes only unencrypted HTTP/1.1, with WebSockets | `http1-plain` |
| A firewall lets through only TLS that announces HTTP/1.1 | `http1` |

On a link of 20 ms or more that can lose packets, `peer_congestion = "bbr"`
matters far more than the HTTP version: see [the results](#results). **Set it
only where the relays have the whole path to themselves.** On a shared link it
leaves almost nothing to other traffic, your own exits included: see
[BBR beside other traffic](http-versions-with-loss.md#bbr-beside-other-traffic).

```toml
[cluster]
peer_transport = ["http2", "http3"]  # what this relay reaches the others over, the preferred one first
peer_accept = ["http3", "http2"]     # what it takes from them; absent = what peer_transport names
peer_congestion = "bbr"              # or "cubic", the default
```

One name, such as `peer_transport = "http2"`, is a list of one. A relay inside
your own server reads the same settings: see the
[embedding guide](embedding-guide.md#4-cluster-mode).

- **Each pair of relays uses the first one of the list that works.** The next
  one is tried when a transport is refused, or has not answered after a second.
  A transport that connects and then keeps failing is not left for another one.
- **It returns to a preferred one by itself.** While a relay uses another one,
  it tries those before it again beside it: after 30 seconds, then after twice
  as long each time, up to 10 minutes. One that keeps failing soon after such a
  return is tried less and less often, so calls do not swing back and forth. It
  only tries while two more connections to other relays may be opened, so that
  it never takes the last one.
- **New calls move and open ones stay.** A call is never sent again on another
  transport. The old connection closes with its last call. When a connection
  dies, the calls on it fail, as they do with one transport.
- **Nothing outside the list is used.** Someone between two relays can block a
  transport and so choose among those listed, but nothing else. List a plain
  one only if you would also use it alone.
- **If none of the list works**, `/readyz` fails and the log says what happened
  to each.
- **Ports.** HTTP/3 uses the UDP port in `peer_bind`. The others share the TCP
  port with the same number.
- **To change a running cluster**, first add the new transport to
  `peer_accept` on every relay, restarting one at a time. Then change
  `peer_transport` on each. Relays from before December 26, 2026 take only
  HTTP/3, so keep it in the list until they are gone.

The list is in your order. A relay does not measure which one is faster.

### See what is in use

The log line `chose how to reach a relay peer` names the peer, the transport,
the one before it and the preferred one, each time that changes. The metric
`tunnel_relay_peer_connections{transport="http2"}` counts the connections over
each listed transport.

### How many calls

A pair of relays keeps one connection each way, and it takes 128 calls at a
time, on every transport. The next call waits for a place. A long-lived socket,
such as an open terminal, holds its place as long as it is open.

## What "plain" leaves open

The relays' own mutual TLS 1.3 connection runs end to end on all five. With
`http2-plain` and `http1-plain` it runs inside unencrypted HTTP. So a proxy
that only understands unencrypted HTTP can carry it, and nothing on the way
can read or change a request, pretend to be a relay, or replay one. Key
approval, membership, revocation and the one-hop rule do not differ.

The network does see one fixed path, `/internal/v1/peer/tunnel`, and the
addresses, times and sizes of the traffic. The relay logs a warning at start
when it uses or accepts a plain transport.

## How they are built

HTTP/3 is unchanged: one QUIC connection for each destination and one request
stream for each forwarded call or socket. The TCP ones keep the same requests
as HTTP/2 streams on one connection:

| Transport | From the outside in |
| --- | --- |
| `http2` | TCP, relay TLS, HTTP/2 |
| `http1` | TCP, relay TLS, one HTTP/1.1 WebSocket, HTTP/2 |
| `http2-plain` | TCP, one HTTP/2 request, relay TLS, HTTP/2 |
| `http1-plain` | TCP, one HTTP/1.1 WebSocket, relay TLS, HTTP/2 |

HTTP/1.1 alone carries one exchange at a time, so a relay would need a
connection for each open device socket, and there can be thousands. One
WebSocket with HTTP/2 inside it avoids that.

Each stream may have 384 KiB under way over TCP. Over HTTP/3 it is 258 KiB, and
less while many are unread. A stream that nobody reads holds no more than that,
and never holds up another.

On Linux, QUIC packets leave after the lock on their connection is free, and
packets that follow each other share a send. Quinn's own way holds the lock
while the kernel takes them, and every call on the connection waits. This holds
for MASQUE as well, in relays and exits. `AGENT_TUNNEL_QUIC_BATCHING=0` in the
process's environment gives Quinn's own way back. The switch stays for one
release. macOS and Windows have Quinn's own way.

A relay reads the first byte of a TCP connection to tell them apart. It closes
a connection for one that it does not accept. A TCP peer that stops answering
is noticed in the same 15 seconds as an HTTP/3 one.

## Results

On a clean link the version hardly matters. On a far link that loses packets,
how the sender reacts to loss decides nearly everything.

These numbers are from commit `67972212`, before HTTP/3 between relays got a
smaller window for each stream, which slows one large HTTP/3 transfer. The
others had 1.25 MB then and have 384 KiB now. For later numbers with 0 to 3%
loss see [HTTP versions on links that lose packets](http-versions-with-loss.md).

### Far links

Two relays, 400 Mbit/s each way and 50 ms of queue, middle of three runs. A
small call sends and receives about 1 KB and takes two round trips, as a
forwarded call does today. "HTTP/3 before" is the same with the UDP buffers
that relays used until December 2026.

One large transfer, MB/s:

| Round trip, loss | HTTP/3 before | HTTP/3 | HTTP/3, BBR | HTTP/2 | HTTP/2, BBR | HTTP/1.1 plain | HTTP/1.1 plain, BBR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 20 ms, 0% | 12 | 43 | 41 | 37 | 35 | 36 | 37 |
| 20 ms, 0.1% | 2.6 | 2.6 | 29 | 2.8 | 29 | 2.7 | 28 |
| 80 ms, 0% | 12 | 14 | 14 | 11 | 10 | 11 | 11 |
| 80 ms, 0.1% | 0.6 | 0.7 | 10 | 0.9 | 8.4 | 0.9 | 9.3 |
| 80 ms, 1% | 0.2 | 0.2 | 7.5 | 0.2 | 5.6 | 0.2 | 5.8 |
| 200 ms, 0% | 5.4 | 5.8 | 5.9 | 4.5 | 4.4 | 4.5 | 4.3 |

300 small calls a second, middle / 99th percentile in ms:

| Round trip, loss | HTTP/3 before | HTTP/3 | HTTP/3, BBR | HTTP/2 | HTTP/2, BBR | HTTP/1.1 plain | HTTP/1.1 plain, BBR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 20 ms, 0% | 43 / 49 | 42 / 49 | 42 / 47 | 42 / 47 | 42 / 49 | 42 / 47 | 42 / 47 |
| 20 ms, 0.1% | 42 / 54 | 42 / 55 | 42 / 49 | 43 / 65 | 42 / 65 | 43 / 65 | 42 / 64 |
| 80 ms, 0% | 162 / 169 | 162 / 169 | 162 / 168 | 162 / 169 | 162 / 168 | 162 / 167 | 163 / 168 |
| 80 ms, 0.1% | 337 / 540 | 209 / 373 | 162 / 183 | 168 / 265 | 163 / 250 | 170 / 298 | 163 / 284 |
| 80 ms, 1% | 3121 / 5908 | 3303 / 5696 | 162 / 247 | 2088 / 6540 | 241 / 420 | 2724 / 6918 | 261 / 399 |
| 200 ms, 0% | 1983 / 2885 | 1985 / 2854 | 1552 / 2434 | 503 / 677 | 456 / 606 | 513 / 682 | 446 / 596 |

200 small calls a second beside two large transfers, middle / 99th percentile in ms:

| Round trip, loss | HTTP/3 before | HTTP/3 | HTTP/3, BBR | HTTP/2 | HTTP/2, BBR | HTTP/1.1 plain | HTTP/1.1 plain, BBR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 20 ms, 0% | 46 / 53 | 97 / 112 | 97 / 108 | 84 / 100 | 84 / 97 | 83 / 101 | 82 / 149 |
| 20 ms, 0.1% | 49 / 62 | 49 / 63 | 78 / 108 | 641 / 1141 | 85 / 123 | 597 / 1049 | 84 / 123 |
| 80 ms, 0% | 166 / 174 | 173 / 191 | 172 / 191 | 172 / 194 | 170 / 186 | 168 / 193 | 171 / 190 |
| 80 ms, 0.1% | 427 / 744 | 953 / 1165 | 169 / 196 | 4964 / 5180 | 259 / 391 | 4966 / 5118 | 257 / 378 |
| 80 ms, 1% | 4769 / 6994 | 4258 / 5765 | 167 / 255 | 12130 / 12469 | 480 / 674 | 10755 / 12594 | 431 / 616 |
| 200 ms, 0% | 2407 / 3061 | 2466 / 2929 | 2483 / 3024 | 698 / 896 | 1203 / 1385 | 694 / 887 | 1214 / 1410 |

Those two transfers together, MB/s:

| Round trip, loss | HTTP/3 before | HTTP/3 | HTTP/3, BBR | HTTP/2 | HTTP/2, BBR | HTTP/1.1 plain | HTTP/1.1 plain, BBR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 20 ms, 0% | 14 | 48 | 48 | 48 | 48 | 48 | 46 |
| 20 ms, 0.1% | 2.6 | 2.7 | 43 | 2.1 | 41 | 2.3 | 40 |
| 80 ms, 0% | 9.7 | 27 | 27 | 22 | 22 | 22 | 23 |
| 80 ms, 0.1% | 0.4 | 0.2 | 21 | 0.5 | 14 | 0.6 | 15 |
| 80 ms, 1% | 0.1 | 0.1 | 15 | 0.1 | 10 | 0.2 | 9.9 |
| 200 ms, 0% | 11 | 12 | 11 | 9.3 | 8.6 | 9.4 | 8.3 |

- **Larger UDP buffers** are why HTTP/3 went from 12 to 43 MB/s at 20 ms with
  no loss at all. Linux's usual 208 KiB overflowed on bursts. Relays now ask
  for 4 MiB. Linux gives at most `net.core.rmem_max`, so
  [raise it](#tune-the-hosts).
- **BBR** was 9 to 40 times faster at 80 ms with loss, on every version.
  CUBIC takes each lost packet for a full network. It takes that
  speed [from others on the same link](http-versions-with-loss.md#bbr-beside-other-traffic)
  too.
- **With BBR and loss, HTTP/3 has the lower delays.** On TCP one lost packet
  holds back every call behind it. HTTP/3 delays only the call that lost it.
- **At 200 ms HTTP/3's small calls wait for a free stream.** A connection
  allows 128, and 300 calls a second need 120 of them all the time. With 1,024
  the middle call took 403 ms on HTTP/3 and 402 ms on HTTP/2.
- **One transfer is limited by a window** from 80 ms up: 1.25 MB for each
  stream here. A forwarded request has a smaller one of its own, 192 KiB, which
  gives about 2.4 MB/s at 80 ms on any version.

### Near links

A direct cable between two relays with two processors each, middle of three
runs. Processor time counts both relays.

| | Small calls a second, 32 at once | 99th percentile | Processor per call | One transfer, MB/s | Processor per GB |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTP/3 | 19,900 | 2.6 ms | 149 µs | 548 | 3.6 s |
| HTTP/2 | 25,300 | 2.0 ms | 120 µs | 1,936 | 0.9 s |
| HTTP/1.1 | 21,800 | 2.4 ms | 136 µs | 1,595 | 1.1 s |
| HTTP/2 plain | 24,900 | 2.2 ms | 119 µs | 1,017 | 2.2 s |
| HTTP/1.1 plain | 23,700 | 2.2 ms | 126 µs | 1,468 | 1.3 s |
| *HTTP/1.1, one connection for each call* | 47,800 | 1.1 ms | 76 µs | 2,421 | 0.8 s |
| *The same with no encryption at all* | 57,700 | 0.9 ms | 63 µs | 4,388 | 0.5 s |
| *HTTP/2 with no encryption at all* | 32,200 | 1.7 ms | 95 µs | 958 | 1.4 s |

The rows in italics are not offered. They show what the HTTP versions cost
without what relays need.

- **HTTP/3 costs the most processor time**, about 4 times as much for each
  gigabyte as HTTP/2. QUIC does in the relay what the kernel does for TCP, one
  packet of 1,452 bytes at a time.
- **At 1,000 calls a second** every version uses about half a processor for
  both relays together, and the middle call takes under 2 ms.
- **Encryption is about 15 to 20% of the work for a small call.** So the plain
  transports keep the relays' own: dropping it would gain little.
- **HTTP/1.1 with a connection for each call is the fastest nearby** and the
  most expensive for open sockets: 6,700 of them took 1,135 MiB for both ends,
  against 631 on HTTP/3, 593 on HTTP/2 and 533 on HTTP/1.1 plain.
- **Six relays, each calling the other five** 5,000 times a second in all, used
  the whole test machine. Every call was answered. The middle one took 10 ms on
  HTTP/2, 15 ms on HTTP/1.1 plain and 27 ms on HTTP/3.
- **Sending larger batches to the kernel** made HTTP/3 40% faster in a trial
  with a changed quinn (44 packets instead of 10). It is not in the relay.

### Connections

| | HTTP/3 | HTTP/2 | HTTP/1.1 | HTTP/2 plain | HTTP/1.1 plain |
| --- | ---: | ---: | ---: | ---: | ---: |
| Connect and make the first call, 1 ms | 8 ms | 8 ms | 9 ms | 10 ms | 9 ms |
| The same at 20 ms | 86 ms | 104 ms | 125 ms | 125 ms | 125 ms |
| The same at 80 ms | 326 ms | 404 ms | 446 ms | 486 ms | 485 ms |
| Longest call when the connection is cut, 80 ms | 0.6 s | 0.6 s | 0.6 s | 0.6 s | 0.6 s |
| Longest call around a 3 s outage, 80 ms | 4.3 s | 5.2 s | 5.2 s | 5.2 s | 5.2 s |

A cut connection fails everything that was open on it, whichever the version,
and the next call opens a new one. No version lost its connection in the
outage. HTTP/3 resumed about a second sooner than TCP.

## Tune the hosts

For HTTP/3 between relays, allow larger UDP buffers on each host:

```sh
sudo tee /etc/sysctl.d/90-agentuplink-relays.conf >/dev/null <<'CONF'
net.core.rmem_max = 4194304
net.core.wmem_max = 4194304
CONF
sudo sysctl --system
```

For the TCP ones over distance, use the
[TCP ceilings for long links](long-distance-links.md#linux-host). BBR on TCP
needs the kernel's `tcp_bbr` module. Without it the relay keeps the system's
own choice.

## Where each one runs

| Place | What it allows between relays |
| --- | --- |
| A VPC, a Kubernetes cluster, hosts of your own | All of them, if the firewall passes the port |
| Fly.io private network | [UDP works](https://docs.fly.io/networking/udp-and-tcp), so HTTP/3 does. Packets have about 1,300 usable bytes, which HTTP/3 finds by itself |
| AWS Network Load Balancer | TCP, UDP and [QUIC](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-listeners.html) pass through |
| AWS Application Load Balancer | [Only HTTP to its targets](https://docs.aws.amazon.com/en_us/elasticloadbalancing/latest/application/load-balancer-target-groups.html), so a plain one, reached at an address inside the VPC |
| Google Cloud Run | It [ends TLS itself](https://docs.cloud.google.com/run/docs/container-contract) and routes by host name, which relays cannot use yet (M7-C232) |

`http1-plain` was run through nginx 1.24 and HAProxy 2.8, and `http2-plain`
through HAProxy 2.8. A proxy must allow WebSockets for the first, stream both
ways for the second, and not end a connection that is quiet for less than 15
seconds. The table's hosts themselves were not tried.

### Clusters behind an HTTPS load balancer

An embedded relay using Redis membership can reach another pool through
a WebSocket on its load balancer. The pools must already share one trust
domain, incarnation, catalog and peer lease scope. A cluster here is the
set of relays that can dial one another directly. This feature does not
replicate a catalog between regions.

1. Build a `startup::PeerCluster` for each pool. Use its `node_id` method
   with a unique instance name for the embedded builder and relay options.
   For example, `blue.n2` is a certified member of pool `blue`. Keep this
   identity stable across a process restart. The boot fence still changes.
2. Set `EmbeddedRedisClusterBuilder::with_peer_tunnel_connector`. The
   connector runs once for each new physical connection, including probes.
   Check the verified destination's `peer_id()`. Return `Direct` only for
   a successful local match from `PeerCluster::remote`. For a remote
   member, resolve the cluster through a trusted allowlist, obtain a fresh
   authorization header and call `connect_wss_peer_tunnel` with the chosen
   hostname, verified TLS settings, target node ID and deadline. Reject
   unknown destinations. Treat invalid identities and failed upgrades as
   errors. Never fall back to the remote private address.
3. After installing the application filters, call
   `ingress.with_peer_tunnel(relay.cluster_peer_tunnel(authorize)?)`.
   The separate authorization callback must authenticate the proxy hop or
   validate credentials. Restrict the private route to approved senders.
   An ordinary caller must never be able to reach this handler. Terminate
   outer TLS at the proxy and forward the HTTP/1.1 upgrade unchanged,
   preserving the target and subprotocol headers. Disable proxy retries.
4. Test during warmup. Only an explicitly installed peer tunnel receives
   this additional GET allowance. The owner still requires the existing
   peer certificates and pins. No public caller or device gets a warmup
   exception. Keep the old deployment URL available while its exits drain.

The carrier uses `GET /internal/v1/peer/tunnel`, subprotocol
`agentuplink-peer.v1` and one `x-agentuplink-peer-target` node ID. The
landing relay resolves that ID in its fresh, verified local membership
and streams binary messages to the private listener. It cannot open a
request-supplied host or port. The inner HTTP/2 peer connection runs over
mutual TLS between the source and the selected owner. This preserves the
single peer hop even when the load balancer selected a third relay.
The owner rechecks the caller, grants and ownership as usual. An uncertain
write remains uncertain if the connection breaks.

Introduce a new shared lease scope when moving from isolated rosters.
Direct-only peers need a compatible rollout before the new route can be
used. Each new cluster must be reachable while warming up. Keep the
combined roster within the Redis membership limit. If private addresses
can overlap, allocate distinct peer endpoints before sharing a roster.
Standalone signed endpoints still use an IP address and port.

## How it was measured

`scripts/mesh-bench.py` starts two relay transports in network namespaces of
one Linux machine and takes the versions in turn, in a new order each round.
`veth` is a direct virtual cable. For delay and loss, `scripts/mesh-link.c`
carries every packet: it adds the delay, drops packets at random in both
directions, limits the speed and drops what does not fit the queue.

```sh
cargo build --release --locked -p tunnel-transport --features http3 --example mesh_bench
sudo python3 scripts/mesh-bench.py --link 80:0.1 --rate 400 --buffer-ms 50 \
  --variant "http3:http3 udp-buffer=4194304" --variant "http2-bbr:http2 cc=bbr" \
  --phase "call,rate=300,dur=4,warm=1000" --rounds 3 --out results.jsonl
```

Measured on December 26, 2026, on a 4-core Xeon virtual machine at 2.1 GHz with
Linux 6.18, quinn 0.11.12 and h2 0.4.21. Kernel buffer ceilings were 64 MiB for
TCP with a tuned host and 4 MiB for UDP.

What this does not show:

- **Real networks.** Loss came at random, not in bursts, and the rate never
  changed.
- **BBR beside other traffic,** which is
  [a run of its own](http-versions-with-loss.md#bbr-beside-other-traffic).
- **Network cards** that do part of the work, and hosts with many cores.
- **Whole relays at these loads.** The harness runs three real relays on each
  version and checks that they work, not how fast.

## Verified call measurement

See the [matched concurrency sweep](mesh-measurements.md#forwarded-peer-calls) for HTTP/2 and HTTP/3 queue delay, latency and useful throughput at one to eight callers.

For a small closed-loop measurement, build `mesh_bench`, generate two
synthetic peer identities and start the server on a free loopback UDP
port. Pass the same certificate directory to the client. For example,
with `endpoint` set to the server address and `certs` the private
fixture directory:

```sh
cargo build --locked -p tunnel-transport --features http3 --example mesh_bench
target/debug/examples/mesh_bench gen "$certs" 2
target/debug/examples/mesh_bench server --mode h3 --listen "$endpoint" --certs "$certs" --node 1
```

While the server runs, use a second shell to collect one JSON record per
phase:

```sh
target/debug/examples/mesh_bench client --mode h3 --peer "$endpoint" \
  --certs "$certs" --node 0 --measure 1 \
  --revision "$(git rev-parse HEAD)" --toolchain "$(rustc --version)" \
  --phase 'call,c=8,dur=1,warm=200,in=256,out=1024,min-samples=50'
```

Measured calls check both the reply length and every byte of the
synthetic response. The report includes latency quantiles, sample
adequacy, incomplete outcomes, useful bytes and peak in-flight work.
Each operation gets one recorded attempt. Wire-byte accounting is
unavailable for this fixture.

On Rust 1.100.1 with macOS arm64, the debug smoke at `68161a90` passed
17 example tests and strict Clippy. Six local phases at concurrency 1, 8
and 32 verified 30,945 operations and 39,609,600 useful bytes with zero
failed operations or corrupt responses. An ABBA sequence with two labels
on the same executable checked the paired-report path at concurrency 8.
These runs exercise the workload and report. Comparative measurements
use a matched baseline and candidate under the same limits.
To exercise the direct adapter on the same 127.0.0.1 path, pass
`--adapter standalone` to both the `server` and `client` commands.

## Compare the two HTTP/3 peer adapters

The existing `mesh_bench` example can select either the relay's
`tunnel-transport::PeerClient`/`PeerServer` (`adapter=relay`, the default) or
the direct `mesh-transport::http3` client/server (`adapter=standalone`). Both
use the same generated mTLS identities and allowed SPKI set, one connection
per peer, 128 streams, the relay's default shared 8 MiB connection and 256 KiB
stream budgets, two Tokio workers, a 10-second setup deadline and a 60-second
per-I/O-operation deadline. The standalone mode rejects BBR and unshared stream
window overrides so the fixture cannot silently compare different flow
control policies.

The client verifies every reply byte against its synthetic pattern. The
server verifies the uploaded envelope and request pattern before completing
the response. `scripts/mesh-bench.py` rejects a `call` or `transfer` row unless
verified request and reply counts and byte totals match the requested payload.
Run one phase per invocation; the randomized variant order gives repeated
matched rounds on the same direct virtual link:

```sh
cargo build --release --locked -p tunnel-transport --features http3 --example mesh_bench
export MESH_BENCH="${CARGO_TARGET_DIR:-$PWD/target}/release/examples/mesh_bench"
results=$(mktemp -d)
mkdir -p "$results/work"
for phase in \
  'call,c=8,dur=6,warm=1500,in=1048576,out=4194304,wait=1' \
  'transfer,dir=down,n=6,bytes=4194304' \
  'transfer,dir=up,n=6,bytes=1048576'
do
  name=${phase%%,*}
  case "$phase" in
    transfer,dir=down,*) name=transfer-down ;;
    transfer,dir=up,*) name=transfer-up ;;
  esac
  sudo env MESH_BENCH="$MESH_BENCH" python3 scripts/mesh-bench.py \
    --work "$results/work" --link veth --rate 400 --rounds 6 --tag h3cmp \
    --variant 'relay:h3' \
    --variant 'standalone:h3 adapter=standalone' \
    --phase "$phase" --out "$results/$name.jsonl" || exit 1
done
```

Compare only rows with the same phase, link and round, and require both
adapter rows to have no `failed` field. The `resources` object reports client
and server CPU seconds and machine CPU seconds for the timed window, plus
process RSS and host TCP/UDP socket memory snapshots after load tasks finish.
Each `loads` item reports elapsed time,
useful bytes, throughput, completions, verified request bytes and verified
reply bytes. These fields describe resource use and verified transfer evidence
separately; they do not claim the adapters are equivalent or that one is faster.
The `veth` command uses isolated network namespaces on one Linux host. The
127.0.0.1 commands above remain the loopback smoke path; keep those results
separate from the veth comparison.

### Local H3 adapter smoke

At `4bbc36dc` on macOS arm64, Rust 1.100.1 passed strict example Clippy
and 17 example tests. Two local rounds reversed adapter order. Each adapter
completed six phases covering mixed calls and separate uploads and
downloads. The relay adapter verified 114 operations and 110,166,016
bytes. The standalone adapter verified 121 operations and 117,735,424 bytes.
Both adapters used the same transport policy and established the connection
before each measurement. The supervisor verified all 12 JSONL rows, reaped
all four server processes, and checked that their UDP ports could be bound
again. The loopback test verifies successful transfers. The controlled
Linux namespace resource comparison remains pending.

### HTTP/3 loopback comparison

The standalone adapter and the relay facade at `40f8da48b` each completed
six rounds of authenticated calls, downloads and uploads. A second run
compared the relay at that revision with `0e96d6190`. Each pair ran in both
orders three times. Across the two runs, the clients verified all 1,798
operations and 2,387,804,160 request and reply bytes. No operation failed.

The table reports medians of the six per-round results on a shared 10-core
macOS arm64 host running Darwin 27.0.0. The locked Rust 1.100.1 development
build used no debug info or incremental compilation. MB/s counts decimal
megabytes. CPU includes both processes from startup through teardown divided
by completed operations, including setup and warmup costs. RSS shows the
client and server peaks separately in MiB. The two processes can peak at
different times.

| Comparison | Work | Path | MB/s | p50 ms | p99 ms | CPU ms/op | Peak RSS client / server |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Adapters | Call | Standalone | 36.23 | 109.59 | 223.83 | 59.80 | 14.91 / 17.73 |
| Adapters | Call | Relay | 32.17 | 121.29 | 270.62 | 60.43 | 15.16 / 18.12 |
| Adapters | Download | Standalone | 40.51 | 111.61 | 134.34 | 181.23 | 14.00 / 14.91 |
| Adapters | Download | Relay | 37.41 | 112.32 | 146.90 | 184.17 | 14.86 / 15.95 |
| Adapters | Upload | Standalone | 30.06 | 35.38 | 52.12 | 69.94 | 14.10 / 12.75 |
| Adapters | Upload | Relay | 30.92 | 36.89 | 41.48 | 71.01 | 15.02 / 13.27 |
| Relay revisions | Call | `0e96d6190` | 32.17 | 128.15 | 203.75 | 58.36 | 14.85 / 17.37 |
| Relay revisions | Call | `40f8da48b` | 34.33 | 124.01 | 200.92 | 58.71 | 15.76 / 18.63 |
| Relay revisions | Download | `0e96d6190` | 32.91 | 127.72 | 170.12 | 187.69 | 14.38 / 15.43 |
| Relay revisions | Download | `40f8da48b` | 30.78 | 144.88 | 189.69 | 189.46 | 14.55 / 15.73 |
| Relay revisions | Upload | `0e96d6190` | 19.16 | 52.26 | 82.66 | 72.38 | 14.62 / 12.83 |
| Relay revisions | Upload | `40f8da48b` | 21.35 | 48.78 | 78.07 | 67.15 | 14.95 / 13.27 |

All pairs used one connection per peer, 128 streams, a 256 KiB stream
body budget, 8 MiB per connection, 10 seconds for setup and a 60-second
operation deadline. Calls used concurrency four with a 32 KiB request,
a 1 MiB reply, 500 ms warmup and two measured seconds. Each transfer
phase comprised six 4 MiB downloads or six 1 MiB uploads. With only six
samples per transfer phase the nearest-rank p99 is the slowest transfer
in that phase. Download rates between relay revisions overlapped at
25.98–46.62 and 23.40–40.99 MB/s. The table supports local transfer and
resource comparisons. It cannot establish a throughput gain, a production
tail bound or equivalence on a shaped network.

The raw [adapter pairs](evidence/mesh/http3-adapters.jsonl.gz) and
[relay pairs](evidence/mesh/http3-revisions.jsonl.gz) include exact commits,
binary hashes, phase settings, operation and byte counts, and process
resource measurements. To reproduce, build `mesh_bench` with the same
profile in each clean checkout. Run the following in the candidate
checkout, setting `PREVIOUS_BINARY` to the earlier executable and
`CARGO_TARGET_DIR` to this checkout's target.

```sh
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
cargo +1.100.1 build --locked -p tunnel-transport --features http3 --example mesh_bench
bench="$CARGO_TARGET_DIR/debug/examples/mesh_bench"
out="$(mktemp -d)"
python3.14 -I -B scripts/mesh-loopback.py --binary "$bench" \
  --revision "$(git rev-parse HEAD)" --rounds 6 --out "$out/adapters.jsonl"
python3.14 -I -B scripts/mesh-loopback.py --binary "$bench" \
  --revision "$(git rev-parse HEAD)" --rounds 6 --out "$out/revisions.jsonl" \
  --baseline-binary "$PREVIOUS_BINARY" \
  --baseline-revision 0e96d6190fa24db961583f4b53ab3154465c9cfd
```

## Comparing the relay carriers

Use `http1`, `http2` and `http3` for relay comparisons. Each client warms a
connection to each peer with one small call before the first phase. The default
is two Tokio workers per process and 128 streams per peer connection.

| Mode | Path | Default flow control |
| --- | --- | --- |
| `http1` | TLS, HTTP/1.1 WebSocket, multiplexed HTTP/2 | 384 KiB per stream, 48 MiB initial HTTP/2 connection window |
| `http2` | TLS, multiplexed HTTP/2 | Same as `http1` |
| `http3` | QUIC, HTTP/3 | 258 KiB stream allowance with shared credit, 8 MiB connection budget |

The short `h1` control opens up to 128 separate sockets. The short `h2`
control uses the h2 library's window defaults. `--conns` controls these
short modes. Explicit QUIC `--stream-window` turns off shared credit.
Record those changes separately. On Linux, TCP tries socket-level BBR for
`cc=bbr` and can fall back. Set `net.ipv4.tcp_congestion_control=bbr`
in the same variant to require kernel support.

### Reproduce a paired comparison

Build the example at the revision under test. From that checkout on a
disposable Linux test host, run the namespace harness as root. It appends
to the output file, so start a fresh directory per run. The simulator sets
round-trip delay in milliseconds and independent packet loss in percent.

```sh
cargo build --release --locked -p tunnel-transport --features http3 --example mesh_bench
export MESH_BENCH="${CARGO_TARGET_DIR:-$PWD/target}/release/examples/mesh_bench"
results=$(mktemp -d)
for wait in 1 0
do
  python3 scripts/mesh-bench.py --work "$results/work" \
    --link 1:0 --link 3:0 --link 10:0 --rate 400 --buffer-ms 50 --rounds 6 \
    --variant http1:http1 --variant http2:http2 --variant http3:http3 \
    --phase "call,c=64,dur=6,warm=1500,head=envelope,wait=$wait" \
    --out "$results/call-$wait.jsonl" || exit 1
done
```

Compare matching link and round across carriers. Keep one phase per invocation
so connection history and network counters belong to that phase. Repeat at
`c=1` and reverse the wait order to check drift. These are simulated links.
The fixture excludes route lookup, Redis and work at the final device.

The simulator reports complete IPv4 lengths, including the IP header.
`MESH_MTU` sets the IP limit. The QUIC `mtu` option is an upper bound on
the UDP payload, which excludes IP and UDP headers. Allow for the
headers and any additional encapsulation. Start at 1,200 and let the
path discover a safe size. The previous simulator had a 1,536-byte read
limit. Discard impaired-link jumbo results from that simulator. Check
`max_packet_bytes` per node, invalid packets, queue drops and write
errors. The latter three invalidate a trial. Configured link loss and
rate-buffer drops are separate. Memory remains bounded to 131,072
descriptors and 192 MiB of packet storage per directed pair.

### Read a trial

- `call` defaults to 32 closed-loop callers per peer, 1,000 ms warmup and
  5 seconds measured. A positive `rate` replaces the concurrency limit with
  scheduled arrivals. Latency then starts at the scheduled time.
- The client sends a 1,200-byte envelope. By default the server sends status
  immediately (`head=early`). `head=envelope` waits for the envelope.
  `wait=1` holds the body and request end until status arrives. `wait=0`
  allows both to go ahead. Only `wait=0` supports `head=final`. The difference
  includes scheduling and buffering as well as the response dependency.
- Call `done` and `bytes` count successes completed in the window, including
  warmup spillover. `latency_samples` counts successful calls started or due
  in that window, including late completions. Default payload is 256 bytes
  sent plus 1,024 returned, excluding the envelope and framing.
- For completed downloads try `transfer,dir=down,n=10,bytes=4194304`.
  Repeat with `dir=up`. The server checks the complete upload length. Each transfer waits
  for response end and checks the reply length. Divide payload bytes by the load's `elapsed_ns` converted to seconds.
  The interval includes pauses between transfers. Streaming `bulk` upload
  counts writes accepted locally.
- Check exit status, missing rows, `failed`, load errors and progress before
  comparing. Report medians and ranges across rounds for each mode,
  workload and link.
  One aggregate rate cannot establish progress for every caller.
