# Links that lose packets

**If machines reach your relay over Wi-Fi, a phone or a long distance, try BBR
at both ends.** With 1% of packets lost, 64 KiB calls went 17 to 40 times as
fast as with CUBIC, on every transport. BBR is off by default because it takes
bandwidth from other traffic on the same link. See
[how to turn it on](device-transports.md#choose-a-congestion-controller).

If machines move between networks, also turn on
[`follow_network`](device-transports.md#when-a-machine-changes-network).

These are local measurements of 26 December 2026 on one Linux machine with a
simulated link, not a test on the internet. `scripts/http-load.py` sent the
calls, with `--tcp-congestion` or `--masque-congestion`. The link was a small
program on a network interface, because that machine's kernel had no `netem`. It
is not in the repository.

## CUBIC and BBR on each transport

One exit, a link of 200 Mbit/s each way, 1,500-byte packets and a queue of
50 ms at the slow point. Each number is calls per second, the median of three
12-second runs after a warm-up. A run that gave no result counts as 0.

**64 KiB each way, 16 calls in flight**

| Round trip | Loss | WebSocket CUBIC | WebSocket BBR | HTTP/2 CUBIC | HTTP/2 BBR | HTTP/3 CUBIC | HTTP/3 BBR |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 20 ms | 0% | 321 | 263 | 317 | 302 | 286 | 282 |
| 20 ms | 0.1% | 47 | 203 | 44 | 205 | 39 | 198 |
| 20 ms | 1% | 9.5 | 178 | 11 | 179 | 9.9 | 167 |
| 20 ms | 5% | 3.2 | 141 | 3.3 | 127 | 3.6 | 129 |
| 200 ms | 0% | 72 | 71 | 72 | 72 | 69 | 71 |
| 200 ms | 0.1% | 9.8 | 40 | 12 | 42 | 8.7 | 46 |
| 200 ms | 1% | 1.1 | 23 | 0.7 | 22 | 0.6 | 26 |
| 200 ms | 5% | 0.2 | 15 | 0.2 | 9.8 | 0.3 | 14 |
| 200 ms | 10% | 0 | 5.7 | 0.2 | 6.8 | 0.1 | 9.9 |
| 200 ms | 1%, in bursts | 2.3 | 32 | 5.3 | 31 | 3.4 | 36 |
| 200 ms | 5%, in bursts | 0.4 | 14 | 0.1 | 12 | 0.6 | 21 |

**256-byte answers, 48 calls in flight**

| Round trip | Loss | WebSocket CUBIC | WebSocket BBR | HTTP/2 CUBIC | HTTP/2 BBR | HTTP/3 CUBIC | HTTP/3 BBR |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 20 ms | 0% | 853 | 1015 | 856 | 965 | 992 | 965 |
| 20 ms | 0.1% | 779 | 788 | 908 | 1055 | 916 | 1035 |
| 20 ms | 1% | 416 | 619 | 405 | 741 | 447 | 776 |
| 20 ms | 5% | 154 | 499 | 153 | 517 | 204 | 561 |
| 200 ms | 0% | 220 | 219 | 216 | 224 | 219 | 225 |
| 200 ms | 0.1% | 112 | 162 | 162 | 182 | 146 | 203 |
| 200 ms | 1% | 62 | 101 | 68 | 101 | 49 | 119 |
| 200 ms | 5% | 8.3 | 62 | 15 | 60 | 14 | 68 |
| 200 ms | 10% | 4.8 | 40 | 4.2 | 40 | 10 | 49 |
| 200 ms | 1%, in bursts | 86 | 133 | 119 | 148 | 92 | 163 |
| 200 ms | 5%, in bursts | 24 | 80 | 35 | 83 | 30 | 95 |

- **BBR sends at the rate it measures.** CUBIC takes each lost packet for a full
  link and slows down.
- **Without loss the two are about equal**, except 64 KiB calls over WebSocket
  at 20 ms, where BBR was 18% slower. Software was being compiled on the machine
  during some of these runs, so read small differences with care.
- **5 or 10% loss is still slow at 200 ms.** One tunnel carries all calls in
  one ordered stream, so a lost packet holds up everything behind it.
- **CUBIC also failed calls.** Over all 198 runs with it, 2,279 calls failed and
  the outcome of 82 writes stayed unknown. Two of its runs gave no result. With
  BBR 90 calls failed, all of them small calls over HTTP/2 at 200 ms with 5% loss
  in bursts, and no outcome was unknown.

## What BBR does to other traffic

Plain TCP flows through one link of 50 Mbit/s for 45 seconds, two runs of each.
Rates in Mbit/s, as the range over both runs and both starting orders.

| Round trip | Queue | BBR beside one CUBIC | Two BBR | Two CUBIC |
| ---: | ---: | ---: | ---: | ---: |
| 40 ms | 10 ms | 44 and 3 | 22–25 each | 21–27 each |
| 40 ms | 200 ms | 19–21 and 27–30 | 22–25 each | 34 and 14–15 |
| 200 ms | 50 ms | 43–44 and 1–4 | 21–26 each | 30–32 and 16–18 |
| 200 ms | 400 ms | 21–38 and 8–28 | 38–39 and 8 | 33–35 and 14–15 |

**With a short queue one BBR flow takes about 90% of the link from CUBIC**, and
from four CUBIC flows it still took over 80%. On a home or office line that
can slow someone's other downloads while a tunnel is busy. An idle tunnel takes
nothing. Two BBR flows at 200 ms with a short queue also dropped 10 to 18% of
their packets. This is the kernel's BBR version 1. We have not tested how
HTTP/3's BBR shares a link.

## When the address changes

One exit with a 40 ms round trip took 100 small calls a second for 75 seconds.
Its address was changed after 15. Three runs of each.

| Transport | Default | With `follow_network` at both ends |
| --- | ---: | ---: |
| HTTP/3 MASQUE | 29–30 s without a call | none; all 22,235 calls succeeded |
| WebSocket | 30 s | 5–6 s |
| HTTP/2 MASQUE | 30–31 s | 5–6 s |

No write ended with an unknown outcome.

### Many machines at once

One relay held 20,000 exits: 15,200 over HTTP/3, 2,600 over WebSocket, 700 over
HTTP/2 and 1,500 of T3 Connect. All but 1,300 got another address in the same
second. Relay, Redis and exits shared 4 cores, so this is harder than a relay
with its own computer. One run each, on `96003e7e` joined with
`c952c745`, which lets commands to Redis share a round trip.

| | Setting off | `follow_network` at both ends |
| --- | ---: | ---: |
| Lost their session, of the 15,200 over HTTP/3 | all | none |
| Sessions lost by the 1,300 that stayed | 1,342 | none |
| Attempts that were refused or failed | 109,341 | 17,927 |
| Half were back after | 129 s | 32 s |
| 99% were back after | 162 s | 60 s |
| Gave up for good | 5 | none |

- **The setting makes the crowd smaller.** HTTP/3 exits do not reconnect, and the
  relay lets go of the others' old sessions sooner, so it refuses them less
  often. Without it the relay fell so far behind that exits that had not moved
  lost theirs too, some more than once: its threads waited for each other for
  about 40 seconds, and a lease lasts 30. With main at `40a0f288` in its place,
  and the setting off, none of them did in two runs.
- **Some give up without the setting.** An exit takes a refusal for a second
  process with its key once its own last session or attempt is more than a minute
  old. After about seven failures it waits up to a minute between attempts, so the
  first refusal after such a wait can already be the last. In a run before the
  latest fixes for crowds 171 ended like that.
- **The relay now reads HTTP/3 packets on a thread of its own.** Before, its
  reader waited for its turn among all other tasks and the socket overflowed: of
  10,200 HTTP/3 exits that moved in one second, two thirds lost their session,
  and it took 117 seconds until all 15,000 were back. With the thread none did,
  and it took 58.

### Where a tunnel breaks

One relay and one exit for each transport, both ends with the setting, on a link
with no delay. Each trial made the link bad for 40 seconds and then good again. Five
calls a second, each given up after three seconds. One run each. The rows with
another address were run after the last change below, the others just before it.

| Link | WebSocket | HTTP/2 | HTTP/3 |
| --- | ---: | ---: | ---: |
| 20% loss | 71% of calls | 95% | 100% |
| 40% loss | 3% | 18% | 16% |
| 60% or 80% loss | none | none | none |
| 3 s gone, 3 s there | 87% | 87% | 85% |
| 5 s gone, 5 s there | 71% | 70% | 87% |
| 10 s gone, 5 s there | 13% | 13% | 37% |
| 20 s gone, 5 s there | none | 13% | 43% |
| Another address every 10 s | 57% | 61% | 100% |
| Another address every 5 s | 50% | 44% | 100% |
| Another address every 2 s | 21% | 20% | 100% |
| Another address every 5 s, with 20% loss | 4% | 8% | 80% |

- **Every tunnel came back by itself, and none gave up.** After loss, after 40
  seconds in which one direction was lost, and after up to 35 seconds without a link,
  calls worked again within 10 seconds.
- **After a longer time without a link it takes longer,** because the exit waits up
  to 60 seconds between attempts. The exit cannot see that the link works again when
  its own address stayed: after 60 to 150 seconds without a link the slowest was back
  37 seconds later. If the address went for a minute and came back, all three were
  back within a second, against 9 to 23 before.
- **HTTP/3 is the one to use on a bad link.** It lost no call to a change of address
  alone, and used short good moments that TCP slept through.
- **A move no longer counts as a failure.** It did, and with another address every two
  seconds the exit then waited up to 28 seconds. The longest gap fell from 25 to 11
  seconds.

## What we did not build

- **Repair data sent ahead of loss** (forward error correction, as in
  [RFC 9407](https://www.rfc-editor.org/rfc/rfc9407) and Tambur). It works only
  on HTTP/3 and changes the protocol. In a simple model of a 200 ms link with
  1% loss, it took 64 KiB calls from 27 to 77 a second for about 12% more data.
  When losses came five in a row it gained little, 35 to 40.
- **One QUIC stream for each call.** In the same model with losses in bursts
  this gave 62 a second for no extra data. It is the better next step, and also
  changes the protocol.
- **A fair queue between calls.** Without loss on a 20 ms link, small answers
  took 165 to 244 ms beside 4 MiB downloads on the same tunnel, against about
  20 ms alone. They wait in the tunnel's own first-in, first-out queue. These
  were single runs.

[Tasks LOSS-03 to LOSS-06](tasks.md#links-that-lose-packets) track these.

## Where the ideas came from

The design notes of [tsubasa](https://github.com/AFK-in-RL/tsubasa), a UDP
tunnel for lossy paths, suggested what to look at. Its licence allows only
noncommercial use, so nothing here copies its code or text. What we built uses
Linux's own BBR and connection migration from
[RFC 9000](https://www.rfc-editor.org/rfc/rfc9000#section-9).
