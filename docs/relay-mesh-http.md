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

The list is in your order. To let each relay measure its links and choose, use
`"auto"`.

### Let the relay choose

Omitting `peer_transport` keeps HTTP/3 alone. An explicit list keeps its order.
Only `peer_transport = "auto"` enables the experiment. In auto mode the primary
tries HTTP/3 first and falls back to HTTP/2 where UDP is unavailable.
`peer_accept` defaults to both unless you set it.

On Linux, two participating relays can move **new short calls** to a separate
HTTP/2 connection while the link is near and clean. The candidate must prove
the intended relay identity and answer a health request before it carries a
call. An approved key for a different relay fails this check. Exit data,
WebSockets, CONNECT and server-sent events stay on the primary. Open requests
finish on their original connections. Switching never replays a request.

| | Calls go to HTTP/2 | Calls go back to HTTP/3 |
| --- | --- | --- |
| Round trip | under 3 ms | over 6 ms in five looks |
| Packets lost, both ways | under 1 in 50,000, over 300,000 packets and a minute | lost some in three looks, and 1 in 10,000 or more since the first of them |
| No answer from the other relay | | two looks |

Every second the relay schedules up to four concurrent measurements. It
skips a primary with fewer than 100 new packets unless a secondary is in use.
Missing samples, regressing counters or a gap over three seconds invalidate
the evidence for promotion. Only authenticated health requests asking for a
report can receive counts. Each side measures the packets it sends. An older
peer, a fixed list or a host without Linux TCP statistics leaves short calls
on the primary. An explicit `["http3", "http2"]` gives ordinary ordered
fallback without gathering path counts.

Readiness checks the selected connection first. If that transport stops
answering, the primary can still prove reachability within the same deadline.
The next call can use the primary immediately. Only the measurement loop may
approve a new secondary. It backs off from a minute to 30 minutes after
repeated failures. Both pools share the outbound connection limit and extra
connections leave a reserve for first links and replacements. With
`peer_links` configured, participating listeners count inbound links by the
authenticated relay node across both protocols. The two outbound pools also
share one key-rotation budget, at most four simultaneous replacements and
possibly fewer when the link reserve is smaller. Before removing a usable
predecessor the pool reserves a connection permit for that exact link.
If both carriers together fill the pool, an approved predecessor keeps
serving until a permit becomes available or its key retires.

Idle expiry, a close after sustained silence and driver termination wake
the automatic pool to remove ended links. This works without another
checkout or a key change. During shutdown the pool keeps its connections
until it has collected the drivers to join. Only one dial at a time can
use a link's reservation. If that dial fails or is cancelled, the same
link can retry while its predecessor drains. Even if a new peer's first
link has filled the quota for additional links, the reserved successor
already has its permit. The successor takes ownership when the pool
accepts it. An unused reservation returns when the predecessor finishes
draining.

When a handshake holds the final inbound place, both listeners leave
new arrivals in their existing backlogs until the admission decision
frees or fills that place.
After one second continuously full, the listener cancels unfinished
handshakes so another peer has time to prove readiness. This deadline
does not apply to established connections. A dial that returns after its
local generation was retired is closed before it can serve a request.

With both automatic selection and `peer_links` enabled, the relay advances
both pools when it installs a key and at every overlap tick. This also
covers full links that receive no more checkouts. Calls already in flight
get the configured drain interval from the switch, subject to earlier
withdrawal or expiry. Subsequent ticks never extend this initial grace.
The relay divides the remaining overlap among all groups of up to four
links plus one spare group. Each group allows for a rekey tick and a
one-second driver join. The configured drain remains an upper bound.

With a 600-second overlap, one-second tick and 30-second initial grace,
the later drain limits are 30 seconds at 16 links, 20.8 seconds at 96
links and about 2.42 seconds at 512 links. Requests admitted on a busy
predecessor after the switch and longer streams can still be interrupted.
The relay does not replay them. A full pool, a short overlap or a delayed
coordinator can leave predecessors for forced retirement at expiry.

Rust users can still set `ClusterConfig::peer_transport` to a nonempty
`Vec<PeerCarrier>`. Use `ClusterConfig::AUTO_PEER_TRANSPORT` for automatic
selection and `outgoing_peer_transports()` for the effective order. The
reserved Rust value is an empty vector. TOML rejects empty lists.

### See what is in use

The log line `chose how to reach a relay peer` names the peer, the transport,
the one before it and the preferred one, each time that changes. The metric
`tunnel_relay_peer_connections{transport="http2"}` counts the connections over
each listed transport. With `"auto"`,
`tunnel_relay_peer_transport_choices{transport="http2",why="near_and_clean"}`
counts the other relays whose calls take that transport for that reason, and a
log line says each change with the reason and the round trip.

### How many calls

By default a pair of relays keeps one connection each way, and it takes
128 calls at a time, on every transport. The next call waits for a place. A long-lived socket,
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

A signed `peer_endpoint` is an IP address and a port. So a relay behind a
public `https://` host name that the platform serves cannot be a peer yet.

### Check the short-call comparison locally

Run the transport fixture on loopback with a private build target.

```sh
cargo test --locked -p tunnel-transport --test peer_carriers paired_short_calls -- --ignored --exact --nocapture
```

The fixture alternates which transport goes first and checks each echoed
body. It explicitly selects an authenticated secondary to compare call costs.
Testing natural promotion, measured loss and network changes still requires
the Linux `scripts/path-bench.py` fixture and its dedicated `scripts/path-link.c`
simulator. The separate mesh benchmark uses `scripts/mesh-link.c`.

A `mix` schedules 50 small calls per second. Latency includes scheduling and
connection setup. `missed_small` counts scheduled calls that could not begin
before the deadline. Download throughput uses actual completion times. The
optional final `after_window` bucket records late downloads separately. A
worker failure invalidates the run. Run the timing checks with
`cargo test --locked -p tunnel-test-harness --example relay_path`.

## How it was measured

`scripts/mesh-bench.py` starts two relay transports in network namespaces of
one Linux machine and takes the versions in turn, in a new order each round.
`veth` is a direct virtual cable. For delay and loss, `scripts/mesh-link.c`
carries every packet: it adds the delay, drops packets at random in both
directions, limits the speed and drops what does not fit the queue.

```sh
cargo build --release --locked -p tunnel-transport --example mesh_bench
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
cargo build --release --locked -p tunnel-transport --example mesh_bench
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
