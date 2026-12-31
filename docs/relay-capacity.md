# Relay capacity

One relay holds 20,000 exits over all transports together: WebSocket, MASQUE
over HTTP/2, MASQUE over HTTP/3 and T3 Connect. This page has the settings, the
measurements, every limit on the way, and what a small server can hold.
[Exit fleets](exit-fleets.md) has the larger WebSocket trial on EC2.

The [single-host Graviton trial](#five-minutes-at-40000-offers-per-second)
held 20,000 authenticated WebSocket exits across eight independent
relay processes. Every measured second delivered at least 39,737
verified HTTP responses for five minutes. See the [single-relay results](#how-the-worker-count-and-request-order-affected-the-result)
before applying this to one process.

The [follow-up checks](benchmarks/relay-20261230/verification.md)
cover the updated relay, command buffer costs, connection lifetime and
the local Redis tests. The host results below apply to the exact
executables in the [trial manifest](benchmarks/relay-20261230/manifest.json).

## Settings for 20,000 exits

```toml
# relay.toml, top level
max_devices = 21000
max_devices_per_user = 64
max_pending_operations = 4096
listener_max_connections = 1024
http_wide_credit_mib = 2048
```

```ini
# systemd unit
[Service]
LimitNOFILE=131072
```

```sh
sysctl -w net.core.somaxconn=4096
sysctl -w net.core.rmem_max=8388608 net.core.wmem_max=8388608
```

* `max_devices` counts exits of every kind. Give T3 Connect a third more than
  its machines: on a relay with other devices, connectors can have three
  quarters of it.
* `max_devices_per_user` is one owner's share. Machines of T3 Connect count
  against their owner too.
* `max_pending_operations` bounds the calls that run at once on the whole
  relay. 1,000 calls a second that take a second each need 1,000. One exit
  still gets no more than `max_pending_operations_per_owner`.
* `listener_max_connections` is for connections that are being set up. It
  sets how many exits can come back at once after a restart. With 1,024, 2,515
  connections were refused while 11,000 HTTP/3 exits joined on four cores that
  they shared with the relay, and none with 4,096. But with 4,096 and 600 joins a
  second for 20,000 exits, handshakes ran out of time and only 3,900 got in, so
  keep 1,024. Strangers can fill these places too, so never set more than the
  relay has MiB of memory. See [strangers](#strangers-beside-real-exits).
* `http_wide_credit_mib` bounds the memory that the relay promises to HTTP
  bodies beyond 128 KiB each way. A stream that finds it used up runs with the
  ordinary window, so nothing fails; long links get slower.

## Measurements

On December 26, 2026 the relay, its Redis with TLS, all exits, the callers and
the services behind the exits ran together on one cloud machine with 4 cores
and 16 GB, over loopback. One in eight exits used WebSocket, one in eight HTTP/2, 11 in 20 HTTP/3
and one in five T3 Connect. HTTP/3 has the largest part because this machine
allows 20,000 open files for a process, and the others need two each.

| | 1,000 | 5,000 | 10,000 | 20,000 |
| --- | ---: | ---: | ---: | ---: |
| Relay memory, idle (MiB) | 189 | 885 | 1,856 | 3,590 |
| Relay processor, idle (cores) | 0.05 | 0.24 | 0.43 | 0.77 |
| Relay open files | 921 | 4,521 | 9,021 | 18,021 |
| Redis memory (MiB) | 82 | 88 | 96 | 110 |
| Redis processor, idle (cores) | 0.02 | 0.09 | 0.18 | 0.36 |
| Redis commands a second, idle | 4,900 | 24,300 | 48,400 | 97,100 |
| Time to connect the new ones at 150 a second (s) | 7 | 28 | 61 | 94 |

No exit lost its session in any step. The relay takes about half of this memory since the changes under
[Memory for an exit](#memory-for-an-exit). Redis counts each command inside a script,
so these are about five for each round trip.

Since then an idle relay asks Redis one question for all its exits, and a script
that renews 32 leases checks the relay's own part once (M6-C900, M6-C901). Both
versions with 20,000 exits on another machine of the same size, every disk save
of Redis taking 3 ms at least. It had 4,400 exits over WebSocket, 1,000 over
HTTP/2, 10,200 over HTTP/3 and 4,400 of T3 Connect:

| | Before | Now |
| --- | ---: | ---: |
| Scripts a second, idle | 9,899 | 414 |
| Redis processor, idle (cores) | 0.41 | 0.07 |
| Relay processor, idle (cores) | 0.91 | 0.41 |
| To and from Redis, idle (KiB/s) | 9,053 | 1,114 |
| 1,000 calls a second to all exits in turn, p50 and p99 (ms) | 265, 1,568 | 43, 273 |
| 1,000 calls a second to few exits, p50 and p99 (ms) | 35, 278 | 7, 123 |

`scripts/relay-fleet.py --saves` counts these, and `--faults` breaks something:
with 1,000 exits, a Redis that was killed and started again dropped 322 of them
before and none now.

### 1,000 calls a second for the whole relay

Each row is 20,000 calls in 20 seconds, to all transports. "Spread" sends them
to every connected exit in turn, "busy" to 5 exits of each kind. Every call was
answered. Times are in milliseconds.

| Bytes each way | Exits connected | Calls | Answers in the slowest second | p50 | p99 |
| --- | ---: | --- | ---: | ---: | ---: |
| 256 | 1,000 | spread | 999 | 2.3 | 6.2 |
| 256 | 10,000 | spread | 997 | 7.3 | 28 |
| 256 | 20,000 (*) | spread | 961 | 18 | 191 |
| 256 | 1,000 | busy | 999 | 2.9 | 6.4 |
| 256 | 10,000 | busy | 996 | 3.3 | 12 |
| 256 | 20,000 (*) | busy | 991 | 4.7 | 18 |
| 4 KiB, 16 KiB back | 20,000 (*) | spread | 798 | 276 | 861 |
| 64 KiB | 1,000 | spread | 995 | 4.5 | 15 |
| 64 KiB | 1,000 | busy | 995 | 3.7 | 11 |
| 64 KiB | 10,000 | busy | 935 | 70 | 211 |
| 64 KiB | 20,000 | busy | 954 | 89 | 182 |
| 64 KiB | 10,000 | spread | 637 | 4,209 | 7,964 |
| 64 KiB | 20,000 | spread | 287 | 13,333 | 24,734 |

So 1,000 small calls a second hold with 20,000 exits, and 1,000 of 64 KiB
hold on a few busy ones. 64 KiB to all 20,000 in turn does not hold on this machine: it had no
free processor or memory left, and the relay used 1.6 of the 4 cores. Whether the relay alone
could is not known until the exits run elsewhere (M6-C884). The
[EC2 trial](exit-fleets.md#20000-online-exits-on-ec2) has larger bodies over WebSocket.

(*) A second mix with fewer HTTP/3 exits, which left the machine enough memory:
4,400 WebSocket, 1,000 HTTP/2, 10,200 HTTP/3 and 4,400 T3 Connect. The relay took
3,107 MiB idle and 3,389 MiB after these calls, and 1.55 cores. With the first
mix the machine moved memory to disk, and small calls to all 20,000 fell to 719
in the slowest second.

### How fast Redis has to save

Redis saves its log to disk before it answers (`appendfsync always`), and a
question that arrives during a save waits for it. So the time of a save sets
how many calls a relay can take. 3,000 exits on one machine, 1,000 small calls
a second to all of them in turn, with the renewals and rotations of about
15,000 exits (QUIET-01):

| A save takes | Calls answered a second | p99 (ms) |
| --- | ---: | ---: |
| 1.7 ms | 980 | 157 |
| 3 ms | 752 to 984 | 160 to 414 |
| 5 ms | 802 | 1,234 |

One relay with 20,000 exits and 1,000 calls a second therefore needs a save in
less than about 3 ms, and 2 ms leaves some room. Before the relay asked Redis
less often, 3 ms gave 590 calls a second. Measure the disk of the Redis server
before choosing it: a network disk often takes longer than a local one.

### A relay that crashes

The relay was killed with 20,000 exits connected and started again. It served
after 0.6 s. Half the exits were back after 38 s, 90% after 71 s, 99% after
82 s and all after 114 s. None gave up. All processors were busy the whole time, half
of them with the exits' own side of the handshakes. An exit over HTTP/3
notices a crash only after 25 s without an answer; one over WebSocket or HTTP/2
at once.

When 1,000 or 2,000 exits of one kind dropped at the same moment, the
others kept their sessions.

### Threads

A relay has one runtime with a thread for each processor it may use, and one
thread without a scheduler if that is a single one. A container's limit and the
process's affinity count. `TOKIO_WORKER_THREADS` sets another number.

A program that embeds the relay keeps its own runtime.

Two threads for the sessions' owner and Redis alone, as before (M6-C926), made
a small call wake a sleeping thread for each of its 25 steps. Processor time of
the relay for a call with 100 bytes up and 1 KiB down, the middle of three
runs, on December 27, 2026:

| Processors, exits | Calls a second | Before (µs) | Now (µs) | Slowest 1% before (ms) | Now (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1, WebSocket | 500 | 692 | 631 | 3.2 | 2.9 |
| 1, WebSocket | as many as it can | 275 (3,540 a second) | 257 (3,772) | 32.0 | 33.1 |
| 2, WebSocket | 500 | 1,257 | 933 | 3.5 | 3.7 |
| 2, WebSocket | as many as it can | 398 (4,790 a second) | 387 (4,636) | 19.9 | 24.3 |
| 2, all four kinds | 500 | 1,411 | 1,045 | 4.1 | 3.6 |
| 2, all four kinds | as many as it can | 517 (3,688 a second) | 463 (3,932) | 27.7 | 25.2 |

While 1,500 exits joined at 1,000 a second on one processor, the slowest 1% of
200 other calls a second took, in two runs each:

| Exits that join | Before (ms) | Now (ms) | With handshakes on threads of their own (ms) |
| --- | ---: | ---: | ---: |
| HTTP/3 | 1,708 and 1,843 | 60 and 71 | 1,163 to 1,503 |
| WebSocket | 500 and 500 | 538 and 509 | 764 to 2,096 |

So handshakes have no threads of their own. There they run as fast as the
system lets them, and what a join needs after its handshake piles up in front
of the calls.

After a crash with 10,000 exits of all kinds, which shared four processors
with the relay, the last exit was back after 23 to 28 s in five runs, before
21 to 32 s. Half of them were back after 13 to 17 s, before 11 to 12 s, and more
attempts were wasted. A relay on a processor of its own had 5,000 exits back as
soon as before.

### What one join costs

Processor time for one exit that joins, in milliseconds, on the machine above on December 26, 2026.
Each kind joined alone, slowly enough that no attempt was wasted.

| | Relay | Redis | The exit itself |
| --- | ---: | ---: | ---: |
| WebSocket, HTTP/2 | 2.1 | 0.2 to 0.6 | 2.3 to 6.9 |
| T3 Connect | 2.7 | the same | the same |
| HTTP/3 | 3 to 3.4 | the same | the same |

About 41% of the relay's part of a WebSocket join is certificates, signatures,
key exchange and hashing, and 19% is the network in the system. Over HTTP/3
these are 29% and 16%, and QUIC itself takes 17%. Redis calls are 2% to 3% and
the task that owns the sessions needs 0.08 ms. So 1,000 joins a second over HTTP/3 take
about three cores of the relay. A fleet of 20,000 in the mix above takes about
145 s of processor time with its exits, more than 30 s on four cores that
they share with the relay.

### Strangers beside real exits

Exits joined at 150 a second while 4,096 connections said hello and nothing
more, each again after ten seconds. All places were open to them
(`listener_max_connections = 4096`).

| Strangers | Where | Memory for each (KiB) | What the exits noticed |
| --- | --- | ---: | --- |
| 4,096 with other people's addresses | HTTP/3, before M6-C919 | 127 | 238 failed attempts among 2,000 exits |
| The same | HTTP/3 | They get a quarter of the places | Nothing |
| 4,096 from 1,000 addresses | WebSocket, HTTP/2 | about 32 | 1,055 failed attempts; 1,500 exits took 34 s to join, 10 at the rate they were started |
| 4,096 from 1,000 addresses | Public addresses | about 30 | 1,000 machines took 22 s to join, 7 at the rate they were started |
| 1,500 from one address | Public addresses | about 30 | Nothing: they joined in 8 s |

So a flood from many real addresses still slows down who joins over TCP. Exits
that are connected do not use these places.

### Why a returning exit does a whole handshake

TLS session tickets would let an exit that comes back skip the certificates.
They stay off:

* They save about a fifth to a quarter of the relay's part, by estimate. The
  key exchange stays, and so does all that is not TLS.
* After a crash they only help if their key outlives the relay. Whoever takes
  that key and a ticket can pose as the exit that the ticket was given to. Today nobody can
  without the exit's own private key.
* Every connection of an exit has to prove its key. A ticket proves that it once did.

An exit has two HTTP/3 connections. Carrying both sessions in one
would save a whole handshake for each join. It needs a new protocol feature (M6-C918).

### Memory for an exit

For the next measurements, see [the idle memory plan](idle-exit-measurements.md).
The figures below predate the optional `device_quiet_tls` path.
A later macOS 16-to-48 WebSocket sample of the default relay measured
53.5 KiB per additional idle exit and projects about 1,064 MiB at 20,000
exits. Quiet TLS and the opt-in mimalloc and jemalloc builds did not
beat that slope on the same host. Those figures are small-sample
projections, not a 20,000-exit measurement.

An optional `idle_data_park_seconds` (default `0`) lets a WebSocket exit
that advertised `idle-data-park-v1` keep only its control socket while
idle. The first call after that park waits for an authenticated data
socket to attach. An exit that also advertised `idle-data-park-lazy-v1`
starts parked and never dials the initial data socket. Leave the setting
at `0` to keep the two-socket steady state. [Idle-parked data sockets](protocol.md#idle-parked-data-sockets)
has the protocol.

On 2026-12-28 this Mac measured that opt-in on the device-only WebSocket
fixture at 16 and 48 idle exits. The default path held two device sockets
per exit and 60,928 bytes (59.5 KiB) per additional exit. With
`idle_data_park_seconds = 5` the parked population held one device socket
per exit and 56,320 bytes (55.0 KiB) per additional exit. Closing the idle
data socket is therefore visible in the socket count; this small macOS
sample did not return half the relay RSS.

On 2026-12-29 this Mac measured lazy-from-start park on the same fixture.
Default held 32 and 96 device sockets and 80,896 bytes per additional
exit. Lazy park with quiet TLS off held 16 and 48 sockets from ready and
49,152 bytes per additional exit. Lazy park with quiet TLS on held the
same socket counts and 37,888 bytes per additional exit. Those figures
are small-sample slopes, not a 20,000-exit measurement.

What one more idle exit adds to the relay's memory, from two counts of each
kind (1,000 and 4,000 over WebSocket and T3 Connect, 500 and 2,000 over the
others), on December 26, 2026:

| Transport | Before (KiB) | After (KiB) |
| --- | ---: | ---: |
| WebSocket | 93 | 59 |
| T3 Connect | 99 | 39 |
| HTTP/2 | 170 | 150 |
| HTTP/3 | 201 | 89 |

"Before" is main at `4a0c50c4`. The second mix above, 20,000 exits, took
1,569 MiB idle where main at `caf26bc4` took 3,105, one after the other on the
same machine. Its first 10,000 calls, each to an exit that had had none, took
12 ms at the median and 39 ms at p99, against 13 and 71. After 64 KiB each way
to every one of 2,000 WebSocket exits the relay went back to 174 MiB; before it
stayed at 372.

5,000 exits of each kind, built from `4a0c50c4`, against the new relay took 320
MiB over WebSocket, 222 over T3 Connect, 768 over HTTP/2 and 462 over HTTP/3.
Calls that woke all of them within five seconds were all answered. When the
relay was killed, all came back: after 6 s over WebSocket and HTTP/2, and 31 s
over the other two, where main at `caf26bc4` took as long.

Where the memory went, for each exit (KiB of heap):

| What | WebSocket | T3 Connect | HTTP/2 | HTTP/3 | Now |
| --- | ---: | ---: | ---: | ---: | --- |
| WebSocket read buffers | 20 | 48 | | | None while no frame is on its way ([patch](../vendor/tungstenite/UPSTREAM_PATCH.md)) |
| TLS handshake: buffer and state | | | | 38 | Dropped after the handshake |
| Certificate chain of the exit, one for each connection | 22 | | 22 | 22 | Dropped for HTTP/3. rustls has no way to drop it over TCP |
| QUIC send buffer | | | | 26 | Freed when nothing is in flight ([patch](../vendor/quinn-proto/UPSTREAM_PATCH.md)) |
| Buffers of the h2 library | | | 56 | | As before |
| State of the socket tasks | 17 | 17 | 43 | 28 | 6 over WebSocket: the setup ends before the socket goes idle |
| Places in the table of sessions | 10 | 10 | 10 | 10 | 3 |
| TLS read buffers | 8 | 8 | 8 | | As before |
| Queue between quinn and a connection | | | | 13 | As before |

The kernel's own memory comes on top: 3.7 KiB for each TCP socket, so 7.4 for
an exit, and nothing over HTTP/3. The program at the other end, the exit, takes
13 to 15 MiB whatever it does; its own share of that is under 0.4.

[OpenTunnel](https://github.com/anomalyco/opentunnel/blob/066cbdf/docs/server.md#capacity)
reports 29 KB for an idle connection. It has one connection for each client
where a session here has two, each with a certificate of the exit, a journal
and credit for every stream. Resuming a TLS session is off on purpose, since
every connection of an exit has to prove its key.

#### Exits that mean harm

An exit with a valid certificate can try to cost the relay more. Each attack ran
for about 25 seconds on a fresh relay with 100 other exits, against main at
`2a979a55` and with the changes above. Memory is what the attackers added.

| Attack | Attackers | Main (MiB) | Now (MiB) | Relay cores, main | Now |
| --- | ---: | ---: | ---: | ---: | ---: |
| None: they answer pings and nothing else | 1,000 | 86 | 54 | 0.02 | 0.02 |
| Messages one byte short of the limit that never end | 1,000 | 277 | 225 | 0.02 | 0.02 |
| The same, one more byte every 50 ms | 500 | 138 | 111 | 0.20 | 0.19 |
| A ping every 20 ms | 500 | 42 | 25 | 0.54 | 0.52 |
| Pings whose answers are never read | 1,000 | 124 | 106 | 0.02 | 0.03 |
| Joins and leaves at once, about 400 joins a second | 200 | 12 | 5 | 0.88 | 0.88 |
| New QUIC keys every 20 ms | 500 | 42 | 20 | 0.52 | 0.50 |

No other exit lost its session, and every call to them was answered. While
500 attackers pinged, those calls took 6 to 9 ms at the median where they took 3
to 4, on both versions: the relay, Redis, the attackers and the callers share four
cores here. Seven attacks one after the other on one relay did not make it grow.
What an attacker can hold is bounded by the limits on a message, which are the
same as before, and nothing waits for a quiet time before it frees memory. A
frame's whole length is reserved when its head arrives.

400 real exits of each kind were also stopped in the middle of 64 KiB uploads,
so that they read nothing for 35 seconds. The relay took 79 MiB over WebSocket (main:
99), 96 over HTTP/3 (132), 116 over HTTP/2 (126) and 321 over T3 Connect (352).

#### What could still go

* **30 KiB over WebSocket and HTTP/2**: the certificate chain and the read
  buffer that rustls keeps for each connection. Both need a patched rustls, or
  a change upstream.
* **56 KiB over HTTP/2**: a patched h2. Few exits use HTTP/2, which is there for
  networks without UDP.
* **The idle data connection**: an exit could close it and open it for the next
  call. That would save about 26 KiB over WebSocket, 40 over HTTP/3 and half
  of the sockets. The first call after a quiet time would wait for the message to the
  exit, a new connection with its key proof and the ready message. Counted, not
  measured, that is about four and a half round trips, 360 ms at 80 ms, where
  today it waits for one. When
  all exits are woken together, each costs the relay a handshake and Redis a
  ticket, like a restart. It is not built, because calls to an idle exit are
  the normal case here.

## What stopped a relay before

| Limit | Was | It protects | Now |
| --- | --- | --- | --- |
| MASQUE associations | A place among `listener_max_connections` (4,096 at most) for life: 2,040 exits | The listener, from connections that never finish | The place goes back when the CONNECT is accepted, and the connection keeps one of `max_devices` until it is closed. |
| T3 Connect sockets | 4,096 connections for all public addresses: 2,040 machines, fewer with visitors | The same, on the public listener | A connector's socket leaves the count once its key is proved |
| Machines behind one address | 256 connections for one address: 128 machines | One address from taking the listener | The same: clients still get 256 |
| Sockets that prove their key | 32 for a relay, each for up to 10 s; 16 and 8 of them by network, always for 10 s | CPU and memory, from strangers | 32, or two for each rotation slot. T3 connectors wait for their turn: `max_devices` / 64 at once, 32 at least, half of them for one known address and a quarter for all unknown ones. A proven key makes an address known. A share comes back as soon as the key is proved, and after 10 s otherwise. |
| Rotations that prepare at once | 8 for a relay | The sockets kept for replacements | One for each 128 of `max_devices`, 8 to 256. 20,000 exits need 67 a second. |
| Streams of public addresses | 512, 384 of them for clients | The relay's own routes | `[public] max_streams`; one for each of `max_devices` unless set. One client still gets 96. |
| Ended sockets waiting for the relay's actor | 64. One more made the relay end **every** session: 1,000 HTTP/2 exits that dropped at once did. | Memory | A place in the queue for each socket and stream, taken before it is admitted. `max_devices` × (2 × `max_streams_per_device` + 4) + `max_pending_operations` places; past that a new one is refused, so nothing waits elsewhere. Only an ended one takes memory, 104 bytes: 8 MB when 20,000 exits with four sockets each end together, 275 MB if they also had 128 streams each. Other work goes after 64 of them. |
| Calls at once | 128 unless set, 8,192 at most | Memory and Redis | Unchanged. Set it. |
| Wide windows | One grant for each stream, without a sum | Nothing | `http_wide_credit_mib` |
| Connections the system holds for the relay | 1,024 | The system | 4,096, and no more than `somaxconn` |

An exit could also stop for good in a crowd. When the relay answered after the
exit had given up, the next attempt met the exit's own lease and took it for a
second process with its key. It now tries again until that lease has run out. An attempt
that never reached the relay does not count, so a real second process still stops.

These hold and were left alone:

| Limit | Number | Why it is enough |
| --- | --- | --- |
| Open files | Two for each exit over WebSocket, HTTP/2 or T3; none for HTTP/3, which shares one UDP socket. 4,096 more for visitors of public addresses. The relay warns at its start if it may open fewer. | `LimitNOFILE` |
| Ports | None on the relay. Behind one proxy, 64,000 connections for each address of the relay. | A load balancer has several addresses |
| Owner leases in Redis | 30 s, renewed every 10 s: 2,000 a second | Spread over the interval. Redis used 0.36 of a core. |
| Data connections | Replaced every 300 s: 67 a second | Spread by a phase for each session |
| Certificates | One for the relay's name and a wildcard for T3's addresses, whatever the number of machines. Device certificates are checked without a lookup. | |
| Owner releases when a relay stops | 5 s, 8 at once | Leases that are not released run out in 30 s |

### CloudFront

[AWS's quotas](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html)
as of December 2026: 250,000 requests a second and 150 Gbps for a
distribution, both on request higher, and 10 minutes for a WebSocket on which
nothing is sent, which cannot be raised. Exits send something every 10 s. AWS
gives no number for open WebSockets. MASQUE does not go through CloudFront, so
exits over HTTP/3 need the relay's own address.

An EC2 security group keeps an entry for each connection, and the instance type
sets how many. Watch `conntrack_allowance_available` in `ethtool -S`, or allow
all traffic both ways for the device port, which
[needs no entries](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html).

## Server sizes

These are worked out from the measurements above, except where they say measured.

| | 20,000 exits | Demo server |
| --- | --- | --- |
| Server | `c7g.xlarge` (4 cores, 8 GB) at least, `c7g.2xlarge` (8 cores, 16 GB) with room to spare | `t4g.micro` (2 cores in bursts, 1 GB), with Redis on it |
| Memory | 1.6 GB idle and after small calls (measured), and 119 MB for Redis (measured) | About 5,000 exits in 500 MB, if most use WebSocket or T3 Connect |
| Open files | 40,000 when no exit uses HTTP/3 | 4,096 in its unit: about 1,900 exits |
| Processor, idle | 0.8 cores and 0.4 for Redis (measured) | 0.2 cores are its steady share: about 3,000 idle exits |
| Calls | 1,000 small ones a second take about 1 core more (measured) | About 100 a second for long, more in a burst |
| Set | [Settings](#settings-for-20000-exits) | `max_devices = 1024`, the default |

So the demo server suits up to 1,000 exits. More than that needs
`LimitNOFILE` raised first, and a larger server before 2,000. After a restart
each exit costs the relay about 3 ms of processor time to come back, so
1,000 take a few seconds and 20,000 take a minute of one core, plus Redis.

The transports weigh about the same. HTTP/3 needs no open files and somewhat
more memory. T3 Connect needs the least, WebSocket little more.

## Run it again

```sh
cargo build --release --locked -p tunnel-relay
cargo build --release --locked -p tunnel-test-harness --features fleet --example relay_fleet
echo '127.0.0.1 home.fleet.test relay.fleet.test' | sudo tee -a /etc/hosts
scripts/relay-fleet.py --ws 4400 --h2 1000 --h3 10200 --t3 4400 --rate 180 \
  --per-process 2600 --calls 1000x256/256 --few 5 --restart kill \
  --settings "$(cat fleet.toml)"
```

`fleet.toml` holds the first block of this page. Each step prints a line of
JSON: `slowest_second` is the least number of answers in a whole second, and
`back_seconds` says when each part of the exits was back. 20,000 exits need
16 GB of memory and 20,000 open files for a process. `--hostile holds,deaf` adds
attackers, one kind after the other. `--drop` ends one
process with all its exits at once and checks the others.

## Single-host 20,000-exit and 10,000 RPS test

Use the WebSocket profile below to test **both** limits in one trial. It
starts an isolated, TLS-enabled Redis with AOF and `appendfsync always`,
a real relay, mutually authenticated exit sessions, and an HTTP/2 caller.
All processes run on loopback and compete for the host's CPU and memory.
The test provisions its own synthetic identities and removes the temporary
catalog and credentials on exit.

Use Python with TLS 1.3 and a TLS-enabled Redis on the path. Check the
descriptor limits first. A warmed WebSocket fleet needs 40,000 sockets
in the relay and another 40,000 across the exit workers. Leave room for
rotations, callers, Redis and other host processes. For a single relay the optional
`--loopback-ports` selects available source ports from 4096 through 49151
for these fixture WebSockets. It leaves system settings unchanged.
The default TCP origin would require additional sockets. Here
`--embedded` uses the SDK's in-process HTTP export on each exit. The test
still uses the relay's regular device and consumer listeners. With
`--private` there is no public listener, DNS setup or provider discovery.

Build the relay and the load generator separately so the fixture's test
features stay out of the server binary. Run from the repository root
with an otherwise idle host.

```sh
cargo build --release --locked -p tunnel-relay
cargo build --release --locked -p tunnel-test-harness --features fleet --example relay_fleet
release="${CARGO_TARGET_DIR:-target}/release"
settings='max_devices = 21000
max_devices_per_user = 64
max_pending_operations = 4096
listener_max_connections = 1024
http_wide_credit_mib = 2048
device_quiet_tls = true
idle_data_park_seconds = 120'
TOKIO_WORKER_THREADS=1 python3 -I -B scripts/relay-fleet.py \
  --relay-workers 3 --exit-workers 1 \
  --relay "$release/tunnel-relay" --program "$release/examples/relay_fleet" \
  --private --embedded --loopback-ports --ws 20000 --per-process 2500 \
  --rate 240 --idle 12 --prime-rps 800 --calls 12000x256/256 --callers 256 \
  --call-seconds 70 --trim-seconds 5 --target-rps 10000 --settings "$settings"
```

The manual **HTTP load test** workflow runs this configuration when
`suite` is `relay-fleet`. Separate calls to Cargo keep the loopback
fixture out of the relay. The caller reads a compact destination list
without loading device keys and rejects duplicate clients.

The initial sweep at 800 offers/s opens the lazy data carriers. Its
responses count only for priming. Each measured POST targets one exit
in round-robin order. The handler checks the device and service, reads
the whole upload and verifies its byte pattern. The caller verifies
status 200, the request-specific receipt, the uploaded length and all
response bytes. Scheduled-to-completion latency includes time spent
waiting for a caller to become available.

The command fails if any of the following occurs.

* A full second in the middle 60 has fewer than 10,000 successful
  completions. An empty second counts as zero. The first and last
  five seconds of offers and any drain outside the schedule are excluded
  from the throughput count.
* An exit has no successful response in that interval, a scheduled call
  fails, or the completion counts do not reconcile with all offers.
* Independent exit-worker and private relay samples fail to cover the
  load, show fewer live sessions, or record a loss or reconnect. The
  relay must also stay ready. The test rejects sample gaps over one
  second.

Read `capacity.minimum_rps` and `capacity.verified_rps` for the measured
interval. The top-level latency percentiles include warmup and drain.
Relay RSS and open files are end-of-phase samples. Process CPU rates
cover the whole phase. The idle and calls rows divide the relay's total
RSS and CPU by the ready population, including fixed process overhead.
On macOS, use `relay_footprint_kib_per_exit` alongside RSS to account
for memory the OS compresses. Neither includes kernel socket buffers.
When the number of device sockets stays constant, the report also divides
the relay totals by that count. A parked exit holds only its control
socket. An active WebSocket exit normally holds both control and data
sockets. CPU per answer uses the whole call phase, including setup and
drain, and appears only when every scheduled call succeeds.
Redis and the exit workers have separate counters. The private metrics samples
also include actor utilization and queue depth. This gate measures
owner-local calls on one host. The [three-host shard test](shard-capacity.md)
has separate routing, placement and evidence requirements.

### First measured relay run

The [four-vCPU run at 5fa05858](https://github.com/andymac4182/agentuplink/actions/runs/52636669421/job/162888029077)
**missed the rate target**. All 20,000 exits stayed ready with no reconnects.
The middle minute contained 143,803 verified responses, an average of
2,396.72/s and a minimum of 1,884/s. All 840,000 offered POSTs eventually
succeeded, but 672,037 of them completed after the 70-second schedule.
The calls took 379.25 seconds including the backlog. Scheduled-to-completion
p50 was 144.48 seconds and p99 was 306.44 seconds.

| Phase | Relay RSS per exit | Relay CPU | Exit worker CPU | Redis CPU | Whole host CPU |
| --- | ---: | ---: | ---: | ---: | ---: |
| Idle, one control socket per exit | 18.17 KiB | 0.171 cores | 0.101 cores | 0.051 cores | 0.63 cores |
| POST, including drain and rotation | 45.70 KiB | 1.877 cores | 1.164 cores | 0.492 cores | 3.82 cores |

For each completed call the relay used 850 µs of CPU, the exit workers
527 µs and Redis 223 µs. The relay actor was busy for 40% of the sample.
These totals include background work and the cost of running both sides
on the runner. They describe this saturated workload only.

### Repeat on a four-vCPU runner

The [repeat at `f09b03ebf`](https://github.com/andymac4182/agentuplink/actions/runs/52891512013/job/163744394286)
kept all 20,000 authenticated exits ready without reconnects. The measured
minute contained 143,012 verified replies, averaging 2,383.53/s with a
minimum of 1,781/s. All 840,000 scheduled calls eventually succeeded, with
673,225 replies after the schedule. The whole workload used 3.79 CPU cores.
Relay RSS was 18.16 KiB per exit idle and 45.27 KiB per exit during load.
The runner missed the 10,000/s capacity floor again.

The [HTTP/3 peer run at the same revision](https://github.com/andymac4182/agentuplink/actions/runs/52891506276/job/163744372475)
verified a separate workload of 1 KiB echoes through 20,000 peer connections.
Its slowest second delivered 11,986 replies, with zero errors and a p99 of
2.664 ms. RSS was 120.12 KiB per connection pair idle and 133.64 KiB active.
CPU per reply was 113.81 µs, including both endpoints and the harness.

The [later HTTP/3 run at `eabd4b33`](https://github.com/andymac4182/agentuplink/actions/runs/52901131854)
verified 719,987 replies in 60 seconds, with all 20,000 peers represented.
Its minimum was 11,935/s and p99 was 4.863 ms. One offer went unsent,
12 responses arrived after the window and zero failed. RSS measured
120.18 KiB idle and 133.72 KiB active per pair.

### Measure several independent relays on one host

For deployments partitioned by client population, add `--host-relays 4`
to the private, embedded, WebSocket command above. The default is one.
`--ws`, `--rate`, `--callers`, `--prime-rps` and the offered and required
request rates apply to the host. Split exits and callers evenly between
1 to 32 processes. Each relay has its own TLS Redis, credentials,
listeners and worker processes. Set `--relay-workers` per relay and
`--exit-workers` per exit process. All run on the same machine.

One caller process connects to all relays before starting a single
monotonic clock. Successive offers alternate between relays and cycle
through each relay's destinations. The caller rejects duplicate device
IDs across catalogs. It bins verified replies by their completion times
on that clock. Each relay must hold its assigned population throughout
the same measurement, even if the host total stays constant. The
`relay_samples.by_relay` and `by_relay` arrays preserve individual
session, queue, Redis and process measurements. Host CPU comes from
one interval. Per-exit costs include all relay processes.

This mode measures independently addressed populations. Routing between
relays, shared authorization stores, failover and front-end load balancing
need separate tests. Report the relay count alongside any host result.

### Five minutes above 10,000 verified responses per second on one host

On 30 December 2026 UTC, one **c8g.16xlarge** (64 Graviton cores,
Ubuntu 24.04 arm64) sustained **20,000 authenticated WebSocket exits**
while completing at least **11,917 verified HTTP/2 POSTs in every
measured second**. Four independent relay processes each served 5,000
exits, with two Tokio workers per relay and one TLS Redis per relay.
The same host ran the exits and caller. Redis used disk-backed AOF
with `appendfsync always`. Traffic stayed on loopback.

The [five-minute sample](benchmarks/relay-20261230/four-w2-long.jsonl)
contains all 310 one-second buckets. After trimming five seconds from
each end, **3,599,908** replies landed in the middle 300 seconds
(11,999.69/s). All 20,000 destinations answered in that interval.
All 3,720,000 scheduled calls succeeded. The 84 replies after the
schedule count toward that total only. There were no disconnects or
reconnects. Scheduled-to-completion latency across all offers was
1.72 ms at p50, 17.29 ms at p95, 29.49 ms at p99 and 483.96 ms maximum.

| Phase | Device sockets | Relay RSS per exit | Relay CPU per exit per second | Whole host CPU |
| --- | ---: | ---: | ---: | ---: |
| Idle for 60 s | 20,000 | 22.52 KiB | 5.30 µs | 0.19 cores |
| 12,000 offers/s | 40,000–40,149 | 50.45 KiB | 276.51 µs | 9.17 cores |

Each answer used 463 µs of CPU in the relays, 148 µs in the exit workers
and 95 µs in Redis. The relay column includes process overhead and
excludes kernel socket memory, Redis and the test clients. A client here
means one authenticated exit. The 256 concurrent caller slots drive the
requests. These numbers do not measure 20,000 simultaneous HTTP callers,
WAN latency or a shared cross-relay catalog.

To repeat the five-minute trial, use the two separate release builds,
`release` and `settings` from the single-host command above. Allow at
least 131,072 file descriptors per process, keep the temporary Redis
data on disk and set the following options.

```sh
TOKIO_WORKER_THREADS=6 python3 -I -B scripts/relay-fleet.py \
  --relay "$release/tunnel-relay" --program "$release/examples/relay_fleet" \
  --private --embedded --host-relays 4 --relay-workers 2 --exit-workers 1 \
  --ws 20000 --per-process 1000 --rate 400 --idle 60 --prime-rps 800 \
  --calls 12000x256/256 --callers 256 --call-seconds 310 --trim-seconds 5 \
  --target-rps 10000 --settings "$settings" --out rows.jsonl
```

### How the worker count and request order affected the result

These trials used the same relay executable, 20,000 exits, 256 concurrent
caller slots, 256 bytes in each direction, 12 s idle, 70 s of offers and
60 measured seconds. Each exit worker process used one thread. Each
served 1,000 exits in the one-, two- and four-relay trials and 500 exits
in the eight-relay trials. Rates are totals for the machine.

| Relays × threads | Exit order | Offers/s | Lowest second | Mean/s | p99 | After schedule |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1 × 8 | Contiguous | 12,000 | 7,179 | 7,801 | 37,497 ms | 295,169 |
| 1 × 8 | Interleaved | 12,000 | 10,662 | 11,591 | 2,438 ms | 28,670 |
| 1 × 8 | Interleaved | 10,800 | 9,308 | 10,798 | 166 ms | 825 |
| 1 × 6 | Interleaved | 11,200 | 9,471 | 10,215 | 6,537 ms | 66,900 |
| 1 × 12 | Interleaved | 11,200 | 9,858 | 11,140 | 618 ms | 6,971 |
| 2 × 4 | Contiguous | 12,000 | 11,847 | 12,000 | 55.3 ms | 19 |
| 4 × 4 | Contiguous | 12,000 | 11,951 | 12,000 | 25.5 ms | 20 |
| 4 × 2 | Contiguous | 12,000 | 11,980 | 12,000 | 26.4 ms | 41 |
| 4 × 2 | Interleaved | 12,000 | 11,920 | 12,000 | 26.4 ms | 61 |
| 4 × 4 | Interleaved | 20,000 | 19,798 | 20,000 | 28.5 ms | 33 |
| 8 × 2 | Interleaved | 24,000 | 23,962 | 24,000 | 17.0 ms | 61 |
| 8 × 4 | Interleaved | 36,000 | 35,986 | 36,000 | 17.4 ms | 78 |

The default caller visits adjacent destinations. With a single relay
this sends a run of consecutive requests to the same exit worker.
`--interleave-workers` visits one destination per worker before returning
to the next destination in each worker's slice. This changes the offered
traffic pattern. It does not change the relay code, caller clock, byte
checks or threshold. A single process cleared 10,000/s at 12,000
interleaved offers/s but built a backlog. At 10,800 offers/s it missed
the floor despite a shorter queue. Choose multiple processes for the
tested workload when the population can be partitioned.

In the matched four-relay trials with contiguous traffic, two Tokio
workers per relay took 451 µs of relay CPU per answer compared with
563 µs for four workers. Both sustained 12,000/s. This 20% reduction
is specific to that load. For higher offered rates the table uses
additional threads.

The [manifest](benchmarks/relay-20261230/manifest.json) lists each raw
report, settings, SHA-256 digests, and the revisions of the relay and
test tools. It includes the 1,000-exit pilot, the below-target runs and
a startup failure before any connections. The fixture now reserves
the listener ports during setup. To verify the files and replay the
same acceptance rules run `python3 -IB scripts/test_relay_fleet.py`.

### Five minutes at 40,000 offers per second

The [eight-relay sample](benchmarks/relay-20261230/eight-durable.jsonl)
kept all **20,000 exits** ready and delivered at least **39,737 verified
POST responses in each of 300 consecutive seconds**. The middle five
minutes contained 12,000,085 replies. Completion times can move a
small number of replies between adjacent seconds. All 12,400,000
scheduled calls succeeded with no disconnects or reconnects. The 230
replies after the schedule are excluded from the measured rate. Latency
from the scheduled offer was 1.98 ms at p50, 7.27 ms at p95, 21.82 ms
at p99 and 57.29 ms maximum.

Each process served 2,500 exits with four Tokio workers. To reproduce
this run use the five-minute command above with `--host-relays 8`,
`--relay-workers 4`, `--per-process 500`, `--calls 40000x256/256` and
`--interleave-workers`. The population, request verification, caller
count, clock and 10,000/s minimum stay the same.

| Phase | Device sockets | Relay RSS per exit | Relay CPU per exit per second | Workload CPU |
| --- | ---: | ---: | ---: | ---: |
| Idle for 60 s | 20,000 | 29.22 KiB | 6.84 µs | 0.25 cores |
| 40,000 offers/s | 40,000–40,091 | 58.99 KiB | 1,140 µs | 39.35 cores |

Each answer used 573 µs of relay CPU, 243 µs of exit CPU and 121 µs of
Redis CPU. The 79.91 µs inside Redis scripts are part of the Redis total.
The sample includes maintenance and rotation. Each exit here received
two requests per second on average. These per-exit costs depend on
traffic and include an equal share of fixed process overhead.

On this host, the Linux `/proc/stat` busy-time counter undercounted CPU
during heavy loopback traffic. It reported 33.12 cores here while just
the relays, exits and Redis consumed 37.28. The table uses the non-root
cgroup v2 scheduler counter (`cpu.stat`, `usage_usec`), measured once
over the outer interval. It covers all processes in the runner's group,
including the generator. Three independent three-second samples during
the load found 39.34–39.35 cores in that group and 39.36 in the sum of
process CPU times. On a shared machine, the cgroup can also contain
unrelated work. Isolate it before interpreting `cgroup_cores` as the
cost of the workload. A missing or reset counter produces a null value.
Earlier runs report only the machine counter and separate process costs.
