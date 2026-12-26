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

On a link of 20 ms or more that can lose packets, also set
`peer_congestion = "bbr"`. It matters far more than the HTTP version: see
[the results](#results).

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

Every forwarded call holds a place on a connection between two relays while it
is open. So does a device whose two connections reached different relays, as
long as it is connected: behind a load balancer that picks at random, two of
three devices with three relays. A connection has 128 places.

A relay opens more connections as places run out, and closes those that nobody
uses. Nothing needs to be set. Memory decides how many there can be:

- One eighth of a relay's memory is for the connections it takes from the
  others, at 3 MiB for each, and one eighth for those it opens. With 4 GiB it
  takes up to 138 from the others together. It reads the limit of a container
  or a service, too. Where the system does not say how much memory there is, as
  on macOS, it counts on 4 GiB.
- Every relay tells each of the others, with the answer to the health probe
  every few seconds, how many connections it takes from it: an equal share. The
  shares change when relays join or leave.
- None of this memory is set aside. A connection with 128 places that move
  nothing takes about 1.4 MiB at each end; a device takes ten times as much as
  its place. When devices or anything else have used up the memory, a relay
  lets the others keep what they have open, and an eighth of what is left
  decides how many more they get.
- An older relay says nothing and gets one connection, as before.

A relay with 1 GiB takes 8 connections from each of two others, 1,008 places.

Three relays with 4 GiB each can so forward 6,600 devices and 2,200 calls from
each one to each other one. 20,000 devices behind such a load balancer need
2,200 places for each direction, and 5,000 with one relay lost.

**When all places are taken:**

- Devices take three quarters of the places at most, so calls to them still get
  through. A device that finds none is answered `503 NO_PLACE_BETWEEN_RELAYS`
  with a `Retry-After` of 5 seconds, or closed with code 1013 and the same
  reason, and tries again later.
- A call waits 2 seconds for a place. Then the caller gets `503
  PEER_UNAVAILABLE` with `not_dispatched`.
- On the first connection 16 places are only for the relays themselves, so a
  full link does not look like a broken one.
- The log says so, at most every 10 seconds, and
  `tunnel_relay_peer_places_refused_total` counts it. Watch
  `tunnel_relay_peer_places_taken` against `tunnel_relay_peer_places` to see it
  come.

To allow fewer connections, or to let more unread data wait:

```toml
[cluster]
peer_connections = 8    # 1 to 512 with each other relay, unset by default

[limits]
peer_hop_mib = 64       # 4 to 1024, for each other relay
```

`peer_hop_mib` is the most memory that forwarded HTTP from one other relay can
hold here while nobody reads it. Every call that nobody reads keeps up to 192 KiB
of it, and less as it fills, so that others still get through. When many calls
are stuck at once, each keeps at least its first piece, up to 64 KiB. So 4 MiB
can be used up by 64 stuck downloads, and 64 MiB by 1,000. The other relay learns
the number when a call is opened. One that is older keeps to 4 MiB.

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

A relay reads the first byte of a TCP connection to tell them apart. It closes
a connection for one that it does not accept. A TCP peer that stops answering
is noticed in the same 15 seconds as an HTTP/3 one.

## Results

On a clean link the version hardly matters. On a far link that loses packets,
how the sender reacts to loss decides nearly everything.

These numbers are from commit `67972212`, before HTTP/3 between relays got a
smaller window for each stream, which slows one large HTTP/3 transfer. The
others had 1.25 MB then and have 384 KiB now.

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
  CUBIC takes each lost packet for a full network.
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
  changed. BBR was not run beside other traffic on the same link.
- **Network cards** that do part of the work, and hosts with many cores.
- **Whole relays at these loads.** The harness runs three real relays on each
  version and checks that they work, not how fast.
