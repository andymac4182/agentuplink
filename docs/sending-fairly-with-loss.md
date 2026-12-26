# Sending fairly on links that lose packets

Status, December 27, 2026: lab results for HTTP/3 between two relays. One result is built, off by default:
[small calls first](#small-calls-first-on-the-same-connection). No default changed.

**The question.** CUBIC, the default, takes every lost packet for a full link and slows down. BBR doesn't, but
[takes the link from everybody else](http-versions-with-loss.md#bbr-beside-other-traffic). What is the best that a
sender can do which leaves others their share?

**The answer, by what people feel first:**

1. **Let small calls go before large transfers.** Beside four downloads, calls on a connection of their own took no longer than with no
   download at all, wherever packets were lost. On the same connection, going first gives about two thirds of that and needs no
   guess about which call is small. Neither takes more of such a link than today.
2. **Take back a slowdown that was a false alarm.** Where 1% of the packets only came 20 ms late, HTTP/3 fell to 0.2
   of 12 MB/s and TCP took the rest. With the undo it got 2.1. This is ordinary, standard behaviour that our QUIC
   library lacks.
3. **Don't slow down for a loss while nothing queues.** This made downloads 30 to 70 times as fast with 1 to 3%
   random loss, and took nothing from the neighbour. **It isn't ready:** behind a line that caps the speed by dropping,
   it took nearly all of it.

More connections for the downloads, and a newer BBR, are worse than these: see [below](#what-we-would-not-do).

## Small calls beside four downloads

Ten small calls a second and four downloads that never end, beside another relay link over HTTP/2 with four downloads
of its own. One bottleneck of 100 Mbit/s with a queue of 50 ms. Middle / slowest 1% in ms:

| Round trip, loss | No download at all | Today | Calls on a connection of their own | Lost pieces of small calls first | No slowdown while nothing queues, and both of the others |
| --- | ---: | ---: | ---: | ---: | ---: |
| 80 ms, 0% | 163 / 164 | 241 / 262 | 232 / 261 | 226 / 265 | 231 / 260 |
| 80 ms, 0.1% | 164 / 263 | 179 / 210 | 163 / 235 | 169 / 226 | 164 / 228 |
| 80 ms, 1% | 164 / 344 | 223 / 398 | 162 / 325 | 186 / 310 | 162 / 250 |
| 80 ms, 3% | 163 / 492 | 291 / 538 | 162 / 356 | 212 / 415 | 163 / 253 |
| 200 ms, 0% | 403 / 404 | 410 / 437 | 433 / 454 | 443 / 485 | 422 / 494 |
| 200 ms, 0.1% | 402 / 408 | 429 / 497 | 402 / 405 | 421 / 458 | 403 / 409 |
| 200 ms, 1% | 402 / 803 | 545 / 1,008 | 403 / 853 | 450 / 714 | 403 / 610 |
| 200 ms, 3% | 430 / 904 | 730 / 1,205 | 404 / 1,018 | 507 / 1,163 | 405 / 638 |

A call here takes two round trips: one to open its stream and one for the answer.

- **Why they wait today:** after a loss the connection may send very little, and the downloads have used that up. A small call
  waits for room, and a lost piece of it goes to the back of the line, behind the downloads.
- **On a clean, full link nothing here helps.** The wait is the queue on the way, which the downloads fill.
- **The slowest calls are slow because their own packet was lost** and nothing follows that would show it sooner.

## Small calls first, on the same connection

A second connection has a flaw: a call must go to one of the two before anyone knows how large it gets, and a download looks
like a small call when it starts. With one of the four downloads on the wrong connection the middle call took 195 instead of 163 ms, at 80 ms and 1% loss.

So we built the other way: `peer_small_calls_first = true`, off by default. On the one connection, each stream goes before
those that sent more, until it has sent 64 KiB itself. Three rounds, middle / slowest 1% in ms:

| Round trip, loss | Today | Small calls first | A second connection | Small calls first, and up to four packets over the limit |
| --- | ---: | ---: | ---: | ---: |
| 80 ms, 1% | 243 / 405 | 186 / 318 | 163 / 343 | 163 / 288 |
| 80 ms, 3% | 296 / 555 | 213 / 399 | 162 / 442 | 164 / 427 |
| 200 ms, 1% | 609 / 1,043 | 458 / 778 | 402 / 730 | 403 / 734 |

- **The last column is not built.** A few packets beyond the congestion window would win the rest, but
  [RFC 9002](https://www.rfc-editor.org/rfc/rfc9002#section-7) allows that only for probes.
- **The neighbour kept what it had** in all these runs. Without loss only the version of the last column was tried, once at 80 and
  once at 200 ms: it shared as today or better.
- **Large transfers don't starve.** While small ones wait, every eighth turn is theirs. With 1,000 calls a second
  beside one download at 20 ms, the download was as fast as today, with and without 0.1% loss. With 250 answers of 60,000 bytes a second,
  more than the link carries, it got 1.54 MB/s, against 0.14 today.
- **When small calls alone fill the link,** they wait for each other as before.
- **It costs** one short queue for each connection, and nothing on the wire. Each relay decides for what it sends itself, so set it on all of them.
- **Not tried:** real networks, and many relays at once.

## What our downloads and the neighbour got

MB/s, ours / the neighbour's. A fair share without loss is about 6 / 6.

| Round trip, loss | Neighbour alone | Today | Calls on their own | No slowdown while nothing queues | Four connections for the downloads | BBR version 3 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 80 ms, 0% | 12.0 | 4.8 / 7.2 | 6.6 / 5.4 | 6.6 / 5.4 | 8.7 / 3.3 | 9.5 / 2.0 |
| 80 ms, 0.1% | 0.87 | 0.91 / 0.86 | 0.83 / 0.98 | 5.2 / 0.96 | 3.0 / 0.73 | 10 / 0.65 |
| 80 ms, 1% | 0.20 | 0.26 / 0.21 | 0.22 / 0.22 | 8.6 / 0.16 | 0.85 / 0.19 | 6.9 / 0.21 |
| 80 ms, 3% | 0.12 | 0.12 / 0.11 | 0.13 / 0.11 | 6.0 / 0.11 | 0.52 / 0.10 | 2.9 / 0.10 |
| 200 ms, 0% | 6.1 | 4.7 / 4.1 | 6.6 / 3.3 | 2.8 / 4.5 | 7.2 / 4.4 | 8.5 / 1.0 |
| 200 ms, 0.1% | 0.28 | 0.56 / 0.80 | 0.81 / 0.73 | 5.8 / 0.79 | 2.6 / 0.61 | 9.2 / 0.39 |
| 200 ms, 1% | 0.10 | 0.10 / 0.08 | 0.10 / 0.10 | 7.2 / 0.12 | 0.41 / 0.10 | 7.8 / 0.11 |
| 200 ms, 3% | 0.05 | 0.04 / 0.04 | 0.05 / 0.05 | 2.1 / 0.05 | not measured | 1.4 / 0.05 |

The rule's column has runs with and without the undo. All three changes at once shared like today's sender at 80 ms. At
200 ms without loss they got 9.5 / 2.0 in two rounds, where today's rounds went from 3.1 / 4.1 to 9.4 / 2.5. So that they share
fairly there isn't shown yet.

With loss, the link is nearly empty today: both together use under 4% of it at 1% loss or more. So a sender can take much more
there and leave the other what it had.

### The rule, and where it fails

When a packet is lost, look at the last 8 packets that arrived. If the quickest took hardly longer than the shortest
round trip ever seen (1 ms, or 2% of it), no queue was there to overflow, so the loss says nothing about others.
Then keep the speed, unless more than 5% of the recent packets were lost. In all other cases slow down as CUBIC does.

| Another kind of link, 80 ms | Today | With the rule | BBR version 3 |
| --- | ---: | ---: | ---: |
| 1% loss in bursts of 8 packets | 0.58 / 0.58 | 3.8 / 0.50 | 7.7 / 0.32 |
| Two links of ours beside each other, 1% loss | 0.23 / 0.23 | 5.0 / 3.3 | not tried |
| Beside HTTP/3 with CUBIC, no loss | 6.0 / 5.9 | 6.6 / 5.4 | 9.5 / 2.0 |
| **A line that drops above 100 Mbit/s and has no queue** | 6.5 / 1.8 | **11 / 0.9** | 4.7 / 1.9 |

**The last line is why it can't be used as it is.** Some providers cap a line that way. No queue ever shows, so the
rule never slows down below 5% loss. It would have to find out whether sending less also loses less: random loss
stays the same, and a cap goes away. That is a next step to try, and not a setting to ship.

## What our QUIC library lacks

Read in `quinn-proto` 0.11.19 as we build it, and tried one by one in the lab:

| Part | There? | What it was worth here |
| --- | --- | --- |
| Loss by later packets and by time, and probes for the last packet ([RFC 9002](https://www.rfc-editor.org/rfc/rfc9002)) | Yes | |
| Undo of a slowdown when the packet arrives after all | No | **10 times the speed with 1% late packets.** Nothing on links that really lose |
| Waiting longer for late packets once some came late | No | Not tried. TCP on Linux does it, which is why it kept its speed |
| Resending lost pieces of small streams first | Only with [small calls first](#small-calls-first-on-the-same-connection). Otherwise they go to the back of the line | 17 to 31% off the middle call with 1 to 3% loss |
| A slow start that stops before the queue is full ([RFC 9406](https://www.rfc-editor.org/rfc/rfc9406)) | No | Nothing that shows in one round |
| Going on evenly while it slows down ([RFC 9937](https://www.rfc-editor.org/rfc/rfc9937)) | No, it pauses first | Nothing that shows in one round |

`noq-proto`, a fork of the same library, has the undo and BBR version 3, under the MIT and Apache licences.

## What we would not do

- **Several connections for the downloads.** Each gets a share of its own, so on a clean link four took 72% of it from one
  neighbour. With 1% loss four times nearly nothing is still 0.85 of 12 MB/s. At 3% loss one of the four sometimes didn't open within
  the time limit.
- **BBR version 3.** It is far better than the BBR we have, which left others about 1%. But with a queue of 50 ms
  it still took 80 to 90% of a clean link.

## The host's own default for TCP

WebSocket and HTTP/2 use what the operating system uses.

- **Fly:** new and updated machines use BBR since June 2024, [as Fly says](https://community.fly.io/t/6pn-networking-just-got-slightly-better/20470).
  `tcp_slow_start` acts only on CUBIC, so there it does nothing on its own.
- **Amazon Linux:** we found no public statement. `sysctl net.ipv4.tcp_congestion_control` on a host tells.

## How it was measured

The transport between two relays alone, on one Linux machine with 4 cores. A packet simulator with 1,500-byte packets
lost packets at random in both directions. Each run took 12 to 15 seconds after 5 to settle. The tables show
the middle of one to three rounds, and one round differed from the next by up to three times in MB/s, most of all without loss at 200 ms. So
differences under two times mean little, and those of small calls are steadier. At times a build shared the machine.

The trial code is on the branch `claude/fair-sender`, for the lab only. Telling a full link from a bad one by its
delay is an old idea. Our question came from reading the design notes of
[tsubasa](https://github.com/AFK-in-RL/tsubasa). None of its code or text is here.

**Not tried:** real networks, mobile links, and an exit's connection, whose calls share one ordered stream.
