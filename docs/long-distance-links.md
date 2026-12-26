# Tune hosts for long-distance links

If an exit is far from its relay, raise the TCP buffer ceilings on **both
hosts**. The Linux defaults cap how much data one connection can keep in
flight. At a 200 ms round trip that limits throughput long before CPU does.

In a Linux test with 100 ms of packet delay each way and 240 concurrent
calls carrying 64 KiB in both directions, one exit completed:

| TCP send / receive ceiling | WebSocket, calls/s | HTTP/2 MASQUE, calls/s |
| --- | ---: | ---: |
| 4 / 6 MiB (default) | 149–172 | 202–204 |
| 16 / 16 MiB | 127–200 | 118–422 |
| 32 / 32 MiB | 548–595 | 930–997 |
| 64 / 64 MiB | 412–1,014 | 619–1,027 |

Each range covers two to four 15-second runs with 65,536-byte packets. See
[the measurements](http-distance.md#tcp-ceilings-for-a-distant-exit) for
1,500-byte packets, longer runs and limits.

**Is the caller far away too?** With 200 ms on both legs and 64 MiB ceilings,
one exit held 1,000 such calls/s once warm. [Cold starts and rotations at that
load refused calls](http-distance.md#packet-delay-on-both-legs), so raise the
load gradually and retry on `429`.

**Check the caller's own limits.** At 200 ms, 1,000 calls/s keep at least 200
calls in flight, and more while the relay waits for the service.

- One HTTP/2 connection to a `small-256` proxy relay may have 512 requests open
  and 16 MiB of request bodies on the way. That is about 80 MiB/s at 200 ms.
  Set `max_pending_operations = 1024` or more on the relay for 1,024 requests.
  The relay gives this to 16 connections at a time. Later ones get 100 requests
  and 1 MiB.
- The Rust caller in `tunnel-caller` allows 16 calls in flight, which is at
  most 80 calls/s at 200 ms. Set `CallerConfig::http2_max_in_flight`, up to
  1,024, to raise it. Each call can hold a request and a response body, so
  lower those limits as you raise it.

**Use `small-256` on both ends** for this rate. The exit then also queues up to
256 control messages instead of 16, so grant renewals do not wait for each
other. If `renewals_deferred` in the exit's [status](runtime.md) keeps growing,
its control connection is too slow.

These settings help WebSocket and HTTP/2 MASQUE. HTTP/3 MASQUE runs over
UDP and does not use them. It asks for 4 MiB UDP buffers, which Linux limits to
`net.core.rmem_max` and `net.core.wmem_max`. [Try BBR](device-transports.md#choose-the-http3-congestion-controller) there.

## Linux host

```sh
sudo tee /etc/sysctl.d/90-agentuplink-long-distance.conf >/dev/null <<'CONF'
net.ipv4.tcp_rmem = 4096 131072 67108864
net.ipv4.tcp_wmem = 4096 16384 67108864
CONF
sudo sysctl --system
```

New connections use the new ceilings. Restart the relay or exit, or wait
for its next connection.

## Docker

Set them on the container. They apply inside its network namespace and do
not change the host.

```sh
docker run \
  --sysctl net.ipv4.tcp_rmem="4096 131072 67108864" \
  --sysctl net.ipv4.tcp_wmem="4096 16384 67108864" \
  ...
```

Docker does not allow this with `--network host`. Set the host instead.

## Amazon ECS and Fargate

Use [`systemControls`](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_SystemControl.html)
in the task definition. Fargate supports `net.*` settings on Linux platform
version 1.4.0 or later. We have not tested these two on Fargate, so check
them inside a running task before you rely on them.

```json
"systemControls": [
  {"namespace": "net.ipv4.tcp_rmem", "value": "4096 131072 67108864"},
  {"namespace": "net.ipv4.tcp_wmem", "value": "4096 16384 67108864"}
]
```

## macOS exit

macOS has its own ceilings, 4 MiB by default on the Mac we checked. Read
them with `sysctl net.inet.tcp.autorcvbufmax net.inet.tcp.autosndbufmax`.
We have not measured a Mac exit with higher values over a long link.

## Large transfers over a long link

One request moves at most one window in each round trip. The ordinary window
is 128 KiB, so 80 ms allows 1.6 MB/s whatever the link can carry. Windows that
grow lift that. They are new and off by default. Turn them on at both ends:

```toml
# relay, top level
http_flow_window_mib = 128

[cluster]                # relays that forward to each other
peer_transport = "http2"
peer_accept = ["http3", "http2"]
peer_connections = 4

# exit
[limits]
http_flow_window_mib = 128
```

A window follows what the reader takes in a round trip, so a near or slow one
stays small. What it grows by comes out of one budget for the process:
`http_wide_credit_mib` on the relay (2,048) and `limits.http_flow_credit_mib` on
the exit (512). What unread requests on TCP connections between relays may hold
counts against the relay's budget too. One customer never holds more than is
still free, and what all customers get before their readers have read anything
is a quarter of the budget at most. A CONNECT grows to 16 MiB at most, and UDP
through one not at all. An old relay or exit keeps the ordinary window. HTTP/3
between relays still ends at 15 MB/s at 80 ms.

**Requests at once.** A pair of relays carries 128 requests at a time for each
of its `peer_connections`, stopped ones included, and refuses more with
`PEER_UNAVAILABLE`. With one connection and 80 ms between them, short calls
take 165 ms, so that is about 775 calls a second. Four connections take 512.

A TCP connection has to allow as much: 128 MiB on the way needs a ceiling of
256 MiB, set as above with `268435456`. Linux also limits what all sockets of
the host hold together, in pages of 4 KiB:

```sh
cat /proc/sys/net/ipv4/tcp_mem
```

Past the second number every connection of the host slows down, and stays slow
until the total is under the first one. Callers who stop reading get there:
with a machine's default of 998 MiB, 100 stopped downloads held 900 MiB in the
sockets of the relays, the exit and the service, and an upload beside them fell
from 89 to 5 MB/s. With room for 6 GiB nothing slowed down:

```sh
sudo sysctl -w net.ipv4.tcp_mem="1000000 1500000 2000000"
```

It counts for the whole host and can't be set for one container. With growing windows the
relay stops writing to a caller while Linux holds about 256 KiB for it that it
has not sent yet, so that callers who stop reading use up less of it. This is a
mark and not a ceiling: one write may pass it, and what is sent and not yet
acknowledged comes on top. The numbers above still have to fit your callers. In a test, 50 of them had held an upload beside them
to 18 MB/s. With the limit it ran at 166 MB/s.

**A link that loses packets** needs another congestion control. At 80 ms with
0.1% loss, one transfer of 300 MB reached 341 MB/s with BBR. A smaller one
reached 1.5 MB/s with CUBIC, the usual one. For all connections of the host:

```sh
sudo modprobe tcp_bbr
sudo sysctl -w net.ipv4.tcp_congestion_control=bbr
```

`peer_congestion = "bbr"` under `[cluster]` sets it for the connections between
relays alone. It needs the module too.

### Where it breaks

Measured on December 26, 2026 with `scripts/path-bench.py`, in runs of a few
seconds: two relays 80 ms apart, HTTP/2 between them over 4 connections, on one
4-core virtual machine that also ran the caller, the exit and the service. Its
processor was the limit at about 375 MB/s (376 to 391 in three fresh starts).

| Pushed | Holds | Gives |
| --- | --- | --- |
| Distance | 400 ms: 250 MB/s once under way | 800 ms: 52 MB/s when 200 MB ended, still growing |
| Loss with CUBIC | | 0.1%: 1 MB/s. 1%: 0.2 MB/s, and small calls take 2.6 s |
| Loss with BBR | 1%: 26 MB/s first, then 67. 3%: 22 and 46 | 10%: 3 MB/s, small calls 445 ms |
| Readers that stop | 500 at once: 1.5 GiB on the busiest relay, 1.2 on the other, 0.7 on the exit | 512 requests, stopped or not, is what 4 connections take |
| Next to 400 of them | Small calls stay at 166 ms, an upload at 86 MB/s | A download of the same customer starts slowly: 100 MB in 10 s |
| A budget of 64 MiB and 100 stopped readers | Nothing is refused, an upload runs at 62 MB/s | The next download runs at 6 MB/s |

## Choose a size

One connection can keep at most about one buffer in flight per round trip.
Work out the bytes in flight, then allow at least twice that:

> calls per second × body size × round trip time

1,000 calls/s × 64 KiB × 0.2 s is 12.5 MiB in each direction. Linux also
counts bookkeeping against the ceiling, and 16 MiB was not enough here.

**Plan for memory.** Linux grows a buffer only as a connection needs it, so
idle exits do not use 64 MiB. Many busy exits on one relay can. Use a lower
ceiling, or give the relay more memory, if many exits transfer at once.

## Check the setting

```sh
cat /proc/sys/net/ipv4/tcp_rmem /proc/sys/net/ipv4/tcp_wmem
```

The last number on each line is the ceiling in bytes. The relay and the
exit print a warning at startup when `http_window_large_pool` is on and a
Linux ceiling is below 64 MiB. With 32 MiB, WebSocket stopped at 548 to 595
calls/s in the table above.
