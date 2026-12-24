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
Linux ceiling is below 32 MiB.
