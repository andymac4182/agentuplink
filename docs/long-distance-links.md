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

**Does the link also lose packets?** Buffers do not help with that. See
[Links that lose packets](lossy-links.md).

These settings help WebSocket and HTTP/2 MASQUE. HTTP/3 MASQUE runs over
UDP and does not use them. It asks for 4 MiB UDP buffers, which Linux limits to
`net.core.rmem_max` and `net.core.wmem_max`. [Try BBR](device-transports.md#choose-a-congestion-controller) there.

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

## Keep a cold connection ramping up

A new TCP connection sends slowly and doubles its speed every round trip. This
is *slow start*. Linux's default controller, CUBIC, has a delay test that can
end it far too early on a long link. In one recorded run at 200 ms the
connection then needed 15 to 18 seconds to reach full speed, and the relay
refused calls until then ([M6-C824](tasks.md)).

`until-loss` is an opt-in that keeps a long connection on Reno, which has no
such test. After the first confirmed loss it returns to CUBIC. **In our trials it
prevented the collapses, but it did not make every cold start fast**
([results](#what-the-trials-showed)). It is off by default. Each end controls
only what it sends, so set both:

```toml
# relay.toml, top level: replies to the exits
device_tcp_slow_start = "until-loss"
```

```toml
# client.toml: uploads to the relay
[connection]
tcp_slow_start = "until-loss"
```

The two ends do not negotiate this, so you can change one at a time. Restart
each end after the change. The default is `"system"`, which leaves every socket
alone.

- **It needs Linux.** On macOS and Windows the end that sets it prints one
  warning at startup and changes nothing. The other end can still use it.
- **It needs a long link.** A socket changes only if the kernel's lowest
  round-trip time is 50 ms or more and the socket uses CUBIC. The kernel's
  figure includes timer delay, so a link slightly under 50 ms can count as long.
  On a host that uses another controller, such as BBR, set
  [`tcp_congestion = "cubic"`](device-transports.md#websocket-and-http2) as well.
- **It can stay on Reno.** Without a loss, a connection keeps Reno until it closes.
- **If in doubt, it uses CUBIC.** If the system refuses the lookup of a socket's
  state, the socket stays on CUBIC or goes back to it.
- **Prefer Linux 6.9 or later.** On older kernels a lookup can wait while any
  program on the host lists every socket, for example with `ss -ta`. One worker
  thread stalls for that time, and no data is lost. We measured lookups only
  on 7.0. On an older kernel, first measure them while `ss -ta` runs in a loop.

It covers device connections over WebSocket and HTTP/2 MASQUE, also through
`connection.proxy`. It does not cover:

- HTTP/3, which has [its own setting](device-transports.md#http3).
  Validation rejects `tcp_slow_start` with `transport = "masque"`
- connections from callers
- the device end of a [public service](public-services.md) that joined with a
  connector token. It has no profile, so it cannot set this for its own end
- an `[embedded]` relay, or one with only `[public]`. Validation rejects
  `device_tcp_slow_start` there, because the relay has no device listener
- the far side of a proxy that ends TCP, such as Fly's proxy, CloudFront or
  `connection.proxy`. Each end sees only its own hop to the proxy

**Check it.** On a Linux host, list the connections during a transfer. Use the
device port of your relay:

```sh
ss -ti state established '( sport = :9443 or dport = :9443 )'
```

A connection that it changed shows `reno` in place of `cubic`. Then read the
counters: [`tcp_start` in the exit's status](runtime.md#reconnecting-connect)
and [`tunnel_relay_tcp_start` on the relay](production-monitoring.md#how-tcp-device-sockets-started).

### What the trials showed

46 pairs of 20-second cold starts on 26 December 2026, over WebSocket. The delay
was 200 ms on the caller leg and on the exit leg, with no loss. Callers asked
for 1,050 calls/s with 64 KiB each way.

| | `system` | `until-loss` |
| --- | ---: | ---: |
| Calls answered, median | 18,300 | 18,340 |
| Calls answered, worst trial | 2,038 | 13,617 |
| Trials with under 5,000 answered | 8 | 0 |
| Calls refused, all trials | 5,494 | 9 |
| Trials that failed our rule | 13 | 9 |

**It did not pass the rule we set beforehand.** A trial failed if it refused
more than 1,000 calls or needed more than 10 seconds to reach 95% of the rate.
The 9 failures with `until-loss` were slow starts that still answered at least
13,617 calls. In some of them the caller's own connection, which the setting
does not cover, had left slow start early. We chose the 5,000 line after seeing
the results, so treat it as a description and not as a test. The run was stopped
after 92 of 120 planned trials.

One pair on each of six harder 200 ms links showed no large harm. They had a
short queue at 100 Mbit/s and 1 Gbit/s, 0.1% and 1% loss, varying delay, and
another CUBIC flow at 100 Mbit/s. On both 100 Mbit/s links `until-loss` refused more calls: 139
against 91, and 118 against 36 beside the other flow. The host was busy and one
pair cannot show a small difference. **It does not help a link that loses
packets.** There, try [HTTP/3 with BBR](device-transports.md#http3).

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
