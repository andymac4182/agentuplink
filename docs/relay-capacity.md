# Relay capacity

One relay holds 20,000 exits over all transports together: WebSocket, MASQUE
over HTTP/2, MASQUE over HTTP/3 and T3 Connect. This page has the settings, the
measurements, every limit on the way, and what a small server can hold.
[Exit fleets](exit-fleets.md) has the larger WebSocket trial on EC2.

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
answered. Times are in milliseconds. These historical minima considered
only seconds with answers. The table alone cannot rule out a second with
no completions. Use the [current calculation](#answers-in-the-slowest-second)
for new stall comparisons.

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

Those times measure connections. A connected exit can still fail to answer.
The [optional restart check](#restart-answer-deadline) measures a complete
response from each exit separately.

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
| Calls at once | 128 unless set, 8,192 at most | Memory and Redis | A relay cannot keep a call open to each of 20,000 exits simultaneously. A restart check probes them in groups. |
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
JSON. The `back_seconds` field says when each part of the exits was back.
20,000 exits need 16 GB of memory and 20,000 open files for a process.
`--hostile holds,deaf` adds attackers, one kind after the other. `--drop` ends one
process with all its exits at once and checks the others.

### Strict idle measurements

Use `--strict-idle` to compare raw relay RSS at two or more fleet sizes.
The ordinary idle report keeps its current timing and fields. Strict runs
use only private WebSocket, HTTP/2 or HTTP/3 exits. Omit calls, faults,
drops, restarts and T3. Use a fresh log directory for each trial.

The Linux driver uses the ordinary `catalog` fixture. Even with zero T3
exits, it provisions a public tenant and can trigger provider discovery.
For a device-only loopback trial, use a fixture that omits the generated
`[public]` table and runs `prepare --step private-catalog` with zero T3
exits. This needs a generator that supports that step. Never fall back to
`catalog` for such a trial.

For an authorized Linux trial with the ordinary fixture, the strict idle
options below use matching release binaries and dedicated loopback Redis.

```sh
python3 -IB scripts/relay-fleet.py --strict-idle --ws 512 --steps 0.25,1 \
  --rate 32 --idle 15 --relay "${CARGO_TARGET_DIR:?}/release/tunnel-relay" \
  --program "${CARGO_TARGET_DIR:?}/release/examples/relay_fleet"
```

Require a successful process exit and exactly two `idle` rows with
`strict_idle` true, first 128 then 512 ready exits. Each row reports
`relay_rss_kib_before` and `relay_rss_kib_after` as integer KiB. Keep both
readings. For an end-of-interval estimate, subtract the first row's final
RSS from the second row's final RSS and divide by 384 additional exits.
The difference includes allocator and other process-wide effects.

Discard all rows if the driver fails or is interrupted, even after the
last row. The driver defers SIGINT, SIGTERM and SIGHUP while registering
a child and during teardown. It stops its own children before waiting for
them to exit, with a shared five-second wait budget. If it cannot confirm
an exit, it fails and reports the retained temporary directory. Preserve
the directory until the child is gone. An external supervisor must handle
an uncatchable kill of the driver itself.

Use one of `--ws`, `--h2` or `--h3` for a single-transport comparison.
With `--steps 0.25,1`, set the final count to 256 for 64 then 256 exits,
or 512 for 128 then 512. The stock device limits cover both pairs. The
driver selects a private loopback `metrics_bind` for `--strict-idle`.
Leave it out of `--settings`. No extra relay setting enables the gauges.

At each level, both `actor_before` and `actor_after` must show N sessions,
2N sockets, 2N slots, zero streams and zero rotating sessions. Both
`ingress_permits_in_use` and `ingress_permits_high_water` must equal 2N.
For 128 then 512 exits the expected values are 256 then 1,024. A short
overlap during rotation can raise the peak even if the third socket has
closed and the freeze counters have yet to update. The peak belongs to
the relay handle and can grow between levels. It cannot identify when an
overlap occurred or exclude an overlap hidden by later growth.

The private `/metrics` scrapes must show a ready relay, ready Redis
authority, no unknown owner writes and an advancing authority check count
across the interval. Application dispatch, rotation fence and commit totals
must remain unchanged. A missing, duplicate or truncated required sample
fails the run. These scrapes add work, so keep strict trials separate
from idle CPU comparisons.

Each generator must stay alive with exactly its own expected ready and
connection counts. The driver polls every 250 ms, reads each complete
500 ms heartbeat once and rejects losses, reconnects or ended exits.
An older generator remains under observation when a new group joins.
The driver bounds the time between reports, their age and the wait for a
fresh heartbeat after each RSS reading to two seconds.

The generator starts its elapsed clock after loading fixtures. Its earliest
possible heartbeat time is the monotonic time immediately before spawn plus
the reported elapsed seconds rounded down to nanoseconds, less one nanosecond
for conversion, clamped to launch. Every generator needs a lower bound
strictly later than the cutoff taken **after** each RSS read. A buffered
line arriving late cannot establish that on its own. This conservative
check includes startup in the age bound and can reject a healthy but slow
generator. An inconclusive run supplies no memory estimate.

### Answers in the slowest second

`slowest_second` is the smallest number of checked replies completed in
any interior second of the scheduled call run, summed across callers.
The first and last scheduled seconds and any later replies are excluded.
An empty interior second counts as zero even if the next second catches
up. A run shorter than three seconds has no interior second and reports
`null`.

For a five-second run, count replies in the intervals [1, 2), [2, 3) and
[3, 4) seconds after the scheduled start. If 1,000 replies complete in the
first interval and 2,000 in the third, with none in the second, the
minimum is zero.

### Concurrent callers

`--beside RATE` adds a second sign-in of the same user with the same
grants. It calls only private exits, so each measured step needs at least
one WebSocket, HTTP/2 or HTTP/3 exit. Supply a positive rate in every
`--calls` offer and positive `--callers`, `--few` and `--call-seconds`.
Omit `--beside` to keep the ordinary single caller and summary.

For each offer at each step, both `many` and `few` need their own pair of
overlapping successful requests. The driver compares individual intervals
on the same host clock, even if responses arrive out of order. Two good
summaries, overlapping process lifetimes or requests that only touch at one
endpoint cannot pass. One pair establishes some concurrency. It cannot
establish sustained contention or fairness across customers.

The main report keeps the totals, first request per exit (`first`) and
subsequent requests (`again`). The second summary stays under `beside`.
`beside_overlap` gives one witness per report. Its `primary` and `beside`
entries contain the worker's zero-based `call` index and `start_ns` and
`answer_ns` relative to the **first worker launch**. Subtract the later
start from the earlier answer to reproduce the positive `overlap_ns`.

Both workers use `--switch-progress true` with separate temporary files.
Each can report at most rate × seconds distinct successes completed inside
its offer. The driver allows a shared ten seconds for setup, a one-second
lead and the requested duration. A further 30 seconds can drain workers
but cannot supply evidence. The driver samples CPU before parsing the files.

Rebuild the joined native caller before measuring. Both HTTP paths now
timestamp immediately before `send_request`, after `sender.ready()`
(REDIS-01-FLEET). The caller at `c3a6fa8f` includes time waiting to dispatch
in the same record format. Its records alone cannot prove HTTP overlap.

Once process tests are authorized, try a short Linux run with the rebuilt
binaries and the driver's disposable loopback Redis. Check the arithmetic
above on both `calls` rows.

```sh
python3 -IB scripts/relay-fleet.py --ws 4 --idle 1 --calls 500x0/256 \
  --beside 500 --callers 8 --call-seconds 2 \
  --relay "${CARGO_TARGET_DIR:?}/release/tunnel-relay" \
  --program "${CARGO_TARGET_DIR:?}/release/examples/relay_fleet"
```

### Restart answer deadline

Without `--within`, a restart keeps the connection check and sends no probe
traffic. On Linux, start with two exits in separate processes and the
disposable loopback Redis that the script starts. Use a matching relay and
example. Use the same isolated target directory throughout. Run these
small trials only when process tests are authorized. The last trial must
fail its one-nanosecond limit with both answers recorded. A startup failure
or a missing exit would leave that check inconclusive.

```sh
set -eu
: "${CARGO_TARGET_DIR:?isolated target required}"
cargo build --release --locked -p tunnel-relay
cargo build --release --locked -p tunnel-test-harness --features fleet --example relay_fleet
run_fleet_mark_smoke() {
  scripts/relay-fleet.py --ws 2 --per-process 1 --idle 6 \
    --restart kill --restart-seconds 45 \
    --relay "$CARGO_TARGET_DIR/release/tunnel-relay" \
    --program "$CARGO_TARGET_DIR/release/examples/relay_fleet" "$@"
}
run_fleet_mark_smoke --within 30
run_fleet_mark_smoke --within 30 --crashes 3 --crash-seconds 3
if rows=$(run_fleet_mark_smoke --within 0.000000001); then
  echo "unexpected pass at 1 ns" >&2
  exit 1
fi
printf '%s\n' "$rows" | python3 -IB -c '
import json, sys
row, = (r for r in map(json.loads, sys.stdin) if r["step"] == "restarted")
assert row["passed"] is False and row["answered"] == row["target"] == 2
assert row["answered_seconds"]["100"] > row["within"] == 1e-9'
```

The mixed trial uses the settings and T3 names above. Its 30-second limit
is an acceptance criterion. It needs a fresh measurement on this revision.

```sh
scripts/relay-fleet.py --ws 1250 --h2 1250 --h3 5500 --t3 2000 --rate 700 \
  --per-process 2750 --idle 6 --restart kill --restart-seconds 45 --within 30 \
  --relay "${CARGO_TARGET_DIR:-target}/release/tunnel-relay" \
  --program "${CARGO_TARGET_DIR:-target}/release/examples/relay_fleet" \
  --settings "$(cat fleet.toml)"
```

The clock starts just before the final stop signal. Once that process has
exited, each exit must become ready again and answer a synthetic GET on that
session. The caller checks the status, request byte count and all 256 bytes
of the reply. Each process starts at most 48 callers after the final exit
of the old relay. Each exit has one turn per round on its assigned caller.
A GET has two seconds and a failed call goes to the back of the queue.
The caller waits 250 ms between rounds. A disconnect cancels an in-flight
request even when its replacement has the same clock reading. A complete
HTTP refusal allows connection reuse and supplies no proof of recovery.
The bounded writer reserves room for the result before each request.

In the `restarted` line, `back_seconds` gives the first fresh readiness
observed for 50%, 90%, 99% and 100% of exits. `answered_seconds` gives the
same shares for complete replies. Each transport and exit index counts once.
The check compares monotonic nanoseconds before display rounding. A reply
exactly on the limit passes. A missing or late reply fails the command.
If the JSON number loses precision, `within_exact` preserves the decimal
limit. The driver publishes the absolute `--restart-seconds` deadline
before arming the workers. The worker timestamps the checked reply once
on that same monotonic clock. The timestamp must fall within both the
two-second GET budget and the observation window, including equality.
A worker that resumes late can retry an expired GET while the window
remains open. A reply after `--within` but inside both budgets still
appears in the report and fails the mark.

One extra 250 ms poll lets the writer flush on-time records. For a 45 s
window, a GET started at 44 s and completed at 45 s still counts when
flushed at 45.2 s. Completion at 45.02 s supplies no answer. The sampled
`exits` counters can lag these events.

* `--crashes 4 --crash-seconds 3` restarts the relay four times with three
  seconds of serving between restarts. Only the last restart arms the check.
* With `--within`, `--log DIR` retains a snapshot in `last-*.jsonl` of each
  exit's latest failure code and readiness, refreshed every two seconds
  when changed. The private exits report cumulative milliseconds spent in
  backoff (`waited`), failed attempts (`failed`) and successful attempts
  (`joined`), plus the number of retries (`attempts`).
* For idle CPU comparisons omit `--within`. A marked run tracks session
  transitions even before callers start. Run the Redis transport log tests
  again when the relay counter and its verifier are joined. The verifier
  must check each intermediate relay before the stop signal and drain its
  log after exit, then require a new startup acknowledgement.

Run the short checks separately from a fleet trial.

```sh
python3 -IB -m unittest discover -s scripts -p 'test_relay_fleet*.py'
cargo test --locked -p tunnel-test-harness --features fleet --example relay_fleet
cargo clippy --locked -p tunnel-test-harness --all-targets --features fleet -- -D warnings
```
