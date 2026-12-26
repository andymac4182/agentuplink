# HTTP versions on links that lose packets

**Between relays, HTTP/3 is the right default for small calls on every link that
loses packets.** Beside four downloads, they took 6 to 65 times as long over
HTTP/2 and HTTP/1.1. Only on a clean link that is full do those two answer
sooner. **Large transfers on a long link that loses 1% or more are the
exception:** at 80 ms, four downloads together got half the speed over HTTP/3.
**For an exit the HTTP version changes little**, because all its calls share one
ordered stream.

**The congestion control matters more than the version.** With 1% loss at 20
ms, BBR made four downloads together 42 to 59 times as fast between relays and 8
to 14 times from an exit. **It stays off by default, because it takes nearly
all of a shared link:** over HTTP/3 it left [other connections beside
it](#bbr-beside-other-traffic) about 1%, also on a link that loses nothing itself.
What a sender could do that
leaves others their share is in [sending fairly](sending-fairly-with-loss.md). How to turn BBR on:
[relays](relay-mesh-http.md#choose-one) and
[exits](device-transports.md#choose-the-http3-congestion-controller).

## Which one for which link

| Link | Between relays | From an exit |
| --- | --- | --- |
| Up to 20 ms, no loss | All fine. `http2` halves the wait of small calls at 20 ms while downloads fill the link. HTTP/3 is 2.7 times as fast for one download there | WebSocket |
| 80 ms, no loss | **HTTP/3**: 2 to 3 times the download speed | WebSocket: about twice the speed for four downloads |
| 1 ms, 1% loss or more | **HTTP/3** | **HTTP/3**: up to twice the speed, and the slowest 1% wait half as long or less |
| 20 ms with loss | **HTTP/3** | About equal, and slow on all three. At 3% HTTP/3 refused no call, and the others did |
| 80 ms, 0.1% loss | **HTTP/3** | WebSocket or HTTP/2. HTTP/3 was the slowest: small calls took 11 to 22% longer, and one download got 70 to 75% of their speed |
| 80 ms, 1% loss or more | **HTTP/3** for small calls. HTTP/2 and HTTP/1.1 carry several downloads twice as fast, 0.1 to 0.2 MB/s in place of 0.05 to 0.09 | About equal, and very slow on all three. HTTP/3 refused the fewest calls |
| With loss, and the link is yours alone | **HTTP/3 with BBR** | WebSocket with BBR for speed, HTTP/3 with BBR for the slowest calls at 20 ms |

So the default between relays can stay, because calls are what people wait for. An exit's default is `websocket`, and
that fits clean links. Only exits on near links that lose packets, such as weak
Wi-Fi to a relay close by, gain from `masque` alone.

## Between two relays

One hundred small calls a second beside four downloads that never end. Middle /
slowest 1% in ms:

| Round trip, loss | HTTP/3 | HTTP/2 | HTTP/1.1 | HTTP/3, BBR | HTTP/2, BBR |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 ms, 0% | 82 / 105 | 64 / 67 | 64 / 68 | 41 / 57 | 40 / 143 |
| 1 ms, 0.1% | 5.9 / 10 | 43 / 81 | 44 / 85 | 36 / 50 | 41 / 163 |
| 1 ms, 1% | 6.1 / 28 | 154 / 248 | 157 / 251 | 38 / 60 | 47 / 170 |
| 1 ms, 3% | 6.9 / 47 | 335 / 728 | 363 / 888 | 26 / 55 | 48 / 165 |
| 20 ms, 0% | 129 / 134 | 65 / 67 | 64 / 66 | 129 / 137 | 65 / 222 |
| 20 ms, 0.1% | 49 / 62 | 541 / 922 | 626 / 962 | 103 / 130 | 78 / 263 |
| 20 ms, 1% | 69 / 135 | 3,161 / 4,640 | 3,558 / 5,148 | 79 / 128 | 95 / 286 |
| 20 ms, 3% | 90 / 216 | 5,724 / 7,434 | 5,836 / 7,807 | 73 / 128 | 116 / 298 |
| 80 ms, 0% | 164 / 170 | 163 / 169 | 163 / 168 | 171 / 188 | 163 / 169 |
| 80 ms, 0.1% | 189 / 236 | 3,687 / 5,154 | 3,755 / 5,220 | 171 / 194 | 234 / 463 |
| 80 ms, 1% | 473 / 1,088 | 10,310 / 10,953 | 10,311 / 11,161 | 167 / 262 | 374 / 688 |
| 80 ms, 3% | 2,791 / 4,695 | 17,090 / 19,644 | 16,253 / 19,370 | 167 / 274 | 479 / 802 |

The four downloads together, MB/s:

| Round trip, loss | HTTP/3 | HTTP/2 | HTTP/1.1 | HTTP/3, BBR | HTTP/2, BBR |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 ms, 0% | 48 | 48 | 48 | 47 | 47 |
| 1 ms, 0.1% | 31 | 33 | 34 | 47 | 47 |
| 1 ms, 1% | 12 | 8.6 | 8.6 | 47 | 46 |
| 1 ms, 3% | 6.3 | 3.6 | 3.3 | 46 | 45 |
| 20 ms, 0% | 48 | 48 | 48 | 48 | 47 |
| 20 ms, 0.1% | 2.6 | 2.5 | 2.5 | 47 | 36 |
| 20 ms, 1% | 0.73 | 0.72 | 0.66 | 43 | 30 |
| 20 ms, 3% | 0.39 | 0.38 | 0.36 | 41 | 24 |
| 80 ms, 0% | 37 | 19 | 19 | 35 | 19 |
| 80 ms, 0.1% | 0.69 | 0.66 | 0.70 | 29 | 12 |
| 80 ms, 1% | 0.09 | 0.18 | 0.18 | 21 | 7.6 |
| 80 ms, 3% | 0.05 | 0.11 | 0.12 | 17 | 5.7 |

One download alone, MB/s:

| Round trip, loss | HTTP/3 | HTTP/2 | HTTP/1.1 | HTTP/3, BBR | HTTP/2, BBR |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 ms, 0% | 48 | 48 | 48 | 48 | 48 |
| 1 ms, 0.1% | 30 | 35 | 32 | 47 | 47 |
| 1 ms, 1% | 12 | 8.7 | 8.7 | 47 | 45 |
| 1 ms, 3% | 6.9 | 2.8 | 2.7 | 45 | 39 |
| 20 ms, 0% | 45 | 17 | 17 | 42 | 17 |
| 20 ms, 0.1% | 2.6 | 2.9 | 2.9 | 29 | 14 |
| 20 ms, 1% | 0.93 | 0.81 | 0.80 | 22 | 8.9 |
| 20 ms, 3% | 0.52 | 0.41 | 0.42 | 19 | 6.9 |
| 80 ms, 0% | 15 | 4.7 | 4.7 | 15 | 4.4 |
| 80 ms, 0.1% | 1.6 | 1.0 | 1.00 | 11 | 3.7 |
| 80 ms, 1% | 0.23 | 0.22 | 0.22 | 7.9 | 2.3 |
| 80 ms, 3% | 0.15 | 0.13 | 0.10 | 6.2 | 2.0 |

- **On TCP one lost packet holds back every call behind it.** Four downloads
  keep megabytes under way, and a small call waits for all of it to be sent
  again. HTTP/3 holds back only the call that lost the packet.
- **On a clean, full link HTTP/3's small calls wait longer.** Its downloads fill
  the queue on the way. Over TCP four downloads have at most 1.5 MB under way,
  four windows of 384 KiB, which leaves the queue partly empty.
- **HTTP/2 and HTTP/1.1 are alike,** since `http1` carries HTTP/2 inside one
  WebSocket.
- **At 80 ms with 1% loss or more, four downloads over HTTP/3 got half as much:**
  0.09 against 0.18 MB/s, and 0.05 against 0.11 or 0.12 at 3%. One download
  alone was no slower. Why is not known yet.
- **From 80 ms a window limits TCP:** 384 KiB for each stream, 4.7 MB/s.

No call failed.

## From an exit

A real relay, Redis and one exit. The link between relay and exit has 200
Mbit/s. 25 small calls a second beside four downloads of 16 MiB, one after
another. Middle / slowest 1% in ms:

| Round trip, loss | HTTP/3 | HTTP/2 | HTTP/1.1 | HTTP/3, BBR | HTTP/2, BBR | HTTP/1.1, BBR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 ms, 0% | 36 / 59 | 39 / 67 | 43 / 52 | 38 / 55 | 31 / 90 | 28 / 72 |
| 1 ms, 0.1% | 28 / 42 | 28 / 41 | 26 / 40 | 34 / 46 | 29 / 109 | 29 / 84 |
| 1 ms, 1% | 50 / 78 | 63 / 154 | 65 / 180 | 32 / 82 | 27 / 164 | 36 / 99 |
| 1 ms, 3% | 75 / 131 | 145 / 604 | 143 / 387 | 39 / 95 | 29 / 588 | 30 / 176 |
| 20 ms, 0% | 68 / 84 | 79 / 94 | 48 / 56 | 62 / 76 | 74 / 177 | 58 / 182 |
| 20 ms, 0.1% | 209 / 386 | 213 / 386 | 210 / 392 | 70 / 100 | 80 / 272 | 49 / 237 |
| 20 ms, 1% | 589 / 996 | 669 / 1,180 | 673 / 1,150 | 94 / 159 | 102 / 225 | 68 / 166 |
| 20 ms, 3% | 1,010 / 1,414 | 1,359 / 1,847 | 1,391 / 2,052 | 105 / 176 | 130 / 357 | 85 / 366 |
| 80 ms, 0% | 234 / 283 | 285 / 336 | 166 / 172 | 223 / 300 | 290 / 371 | 166 / 310 |
| 80 ms, 0.1% | 775 / 1,290 | 633 / 892 | 698 / 1,007 | 240 / 336 | 293 / 541 | 165 / 332 |
| 80 ms, 1% | 2,220 / 3,366 | 2,530 / 4,093 | 2,658 / 4,409 | 323 / 503 | 423 / 661 | 253 / 566 |
| 80 ms, 3% | 3,932 / 4,968 | 4,759 / 6,501 | 5,266 / 6,825 | 416 / 634 | 534 / 786 | 326 / 608 |

The four downloads together, MB/s:

| Round trip, loss | HTTP/3 | HTTP/2 | HTTP/1.1 | HTTP/3, BBR | HTTP/2, BBR | HTTP/1.1, BBR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 ms, 0% | 24 | 24 | 24 | 24 | 23 | 24 |
| 1 ms, 0.1% | 22 | 23 | 23 | 23 | 23 | 24 |
| 1 ms, 1% | 11 | 8.0 | 8.0 | 22 | 23 | 23 |
| 1 ms, 3% | 6.5 | 3.2 | 3.3 | 21 | 21 | 23 |
| 20 ms, 0% | 11 | 8.8 | 20 | 11 | 8.8 | 19 |
| 20 ms, 0.1% | 2.5 | 2.5 | 2.5 | 10 | 7.8 | 15 |
| 20 ms, 1% | 0.83 | 0.72 | 0.70 | 6.8 | 5.7 | 9.9 |
| 20 ms, 3% | 0.46 | 0.37 | 0.35 | 5.7 | 4.4 | 7.9 |
| 80 ms, 0% | 3.0 | 2.4 | 5.7 | 3.0 | 2.3 | 5.5 |
| 80 ms, 0.1% | 0.66 | 0.84 | 0.74 | 2.8 | 2.1 | 4.6 |
| 80 ms, 1% | 0.22 | 0.18 | 0.18 | 2.0 | 1.4 | 2.6 |
| 80 ms, 3% | 0.11 | 0.09 | 0.10 | 1.5 | 1.1 | 2.1 |

One download alone, MB/s:

| Round trip, loss | HTTP/3 | HTTP/2 | HTTP/1.1 | HTTP/3, BBR | HTTP/2, BBR | HTTP/1.1, BBR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 ms, 0% | 22 | 21 | 23 | 22 | 23 | 23 |
| 1 ms, 0.1% | 21 | 22 | 22 | 22 | 22 | 23 |
| 1 ms, 1% | 12 | 8.4 | 8.5 | 19 | 18 | 19 |
| 1 ms, 3% | 6.8 | 2.5 | 2.8 | 16 | 13 | 16 |
| 20 ms, 0% | 4.9 | 5.0 | 5.1 | 5.1 | 4.9 | 4.8 |
| 20 ms, 0.1% | 2.6 | 2.6 | 2.8 | 4.9 | 4.7 | 4.1 |
| 20 ms, 1% | 0.90 | 0.77 | 0.78 | 3.1 | 2.8 | 2.9 |
| 20 ms, 3% | 0.49 | 0.35 | 0.35 | 2.7 | 1.9 | 2.2 |
| 80 ms, 0% | 1.3 | 1.4 | 1.4 | 1.4 | 1.2 | 1.2 |
| 80 ms, 0.1% | 0.69 | 0.98 | 0.92 | 1.4 | 1.2 | 1.2 |
| 80 ms, 1% | 0.18 | 0.14 | 0.15 | 0.98 | 0.78 | 0.73 |
| 80 ms, 3% | 0.10 | 0.08 | 0.10 | 0.61 | 0.54 | 0.56 |

- **The tunnel puts all calls in one ordered stream,** also over HTTP/3. So
  HTTP/3 loses here what makes it better between relays. A stream for each call
  would bring it back, and changes the protocol.
- **Without loss, small calls also wait in the tunnel's own queue** behind the
  downloads.
- **WebSocket has no window of its own.** The other two have one of 256 KiB for
  everything an exit sends, which holds back several downloads from 20 ms up.
- **On long links with loss, some of the 375 small calls were refused** (`503`,
  some `429`), because the calls before them had not ended. HTTP/3 had the
  fewest. With BBR none was. In each of three rounds:

  | Round trip, loss | HTTP/3 | HTTP/2 | HTTP/1.1 |
  | --- | ---: | ---: | ---: |
  | 20 ms, 3% | 0, 0, 0 | 0, 0, 10 | 30, 68, 59 |
  | 80 ms, 1% | 64, 51, 59 | 83, 71, 72 | 79, 106, 145 |
  | 80 ms, 3% | 161, 170, 140 | 198, 167, 181 | 236, 205, 197 |

## BBR beside other traffic

Two connections between the same two relays, each with 50 small calls a second
and four downloads, through one bottleneck of 200 Mbit/s (25 MB/s). No packet
was lost on the way: only those that found the queue full. Every connection
here uses CUBIC unless it says BBR.

**Over HTTP/3, BBR leaves the other connection almost nothing,** with a short
queue and with a long one. Over HTTP/2 it is Linux's own BBR, which does the
same with a queue of 5 ms, but shares about evenly with one of 50 ms. The four
downloads of the one / of the other, MB/s:

| Round trip, queue | HTTP/3 beside HTTP/3 | beside HTTP/3, BBR | beside HTTP/2, BBR | HTTP/2 beside HTTP/2 | beside HTTP/3, BBR | beside HTTP/2, BBR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 20 ms, 5 ms | 9.7 / 9.0 | 0.1 / 21 | 1.1 / 22 | 8.4 / 9.1 | 0.1 / 21 | 0.8 / 22 |
| 80 ms, 5 ms | 8.2 / 8.7 | 0.1 / 10 | 0.1 / 9.2 | 6.7 / 7.2 | 0.1 / 11 | 0.1 / 9.3 |
| 20 ms, 50 ms | 11 / 13 | 0.2 / 23 | 15 / 9.0 | 12 / 12 | 0.2 / 23 | 14 / 9.7 |
| 80 ms, 50 ms | 12 / 12 | 0.2 / 23 | 10 / 13 | 12 / 12 | 0.3 / 23 | 11 / 12 |

The small calls of the first one, middle / slowest 1%:

| Round trip, queue | HTTP/3 beside HTTP/3 | beside HTTP/3, BBR | beside HTTP/2, BBR | HTTP/2 beside HTTP/2 | beside HTTP/3, BBR | beside HTTP/2, BBR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 20 ms, 5 ms | 48 ms / 55 ms | 185 ms / 758 ms | 61 ms / 96 ms | 194 ms / 276 ms | 11.1 s / 20.5 s | 1.7 s / 3.0 s |
| 80 ms, 5 ms | 166 ms / 172 ms | 357 ms / 1.1 s | 275 ms / 628 ms | 361 ms / 457 ms | 12.8 s / 21.1 s | 12.2 s / 19.1 s |
| 20 ms, 50 ms | 127 ms / 143 ms | 187 ms / 529 ms | 108 ms / 141 ms | 227 ms / 263 ms | 10.1 s / 16.2 s | 193 ms / 314 ms |
| 80 ms, 50 ms | 225 ms / 261 ms | 314 ms / 569 ms | 223 ms / 246 ms | 250 ms / 334 ms | 7.8 s / 11.1 s | 273 ms / 369 ms |

- **Three neighbours fare no better than one.** Three HTTP/3 connections beside
  one with BBR got 0.1 to 0.3 MB/s each, and BBR took the rest.
- **Small calls alone, with no download of their own, suffer less.** With a
  round trip of 20 ms and a queue of 5 ms the middle one went from 45 to 66 ms,
  and the slowest 1% from 52 ms to 282 ms.

**HTTP/3's BBR also floods the queue.** It sends far more than the link can
carry, and repeats what is dropped. On other networks that is traffic you may
pay for, and loss for everyone who shares the queue. One connection alone, its
downloads in MB/s and the share of its packets that the full queue dropped:

| Round trip, queue | HTTP/3 | HTTP/2 | HTTP/3, BBR | HTTP/2, BBR | Two of HTTP/3, BBR |
| --- | ---: | ---: | ---: | ---: | ---: |
| 20 ms, 5 ms | 18, 0.2% | 20, 0.0% | 21, 58.7% | 23, 3.1% | 12 / 12, 58% |
| 80 ms, 5 ms | 19, 0.3% | 6.9, 0.5% | 12, 37.9% | 9.2, 21.3% | 7.0 / 6.8, 47% |
| 20 ms, 50 ms | 24, 0.3% | 24, 0.0% | 23, 25.7% | 23, 0.0% | 12 / 12, 45% |
| 80 ms, 50 ms | 24, 0.0% | 18, 0.0% | 24, 0.0% | 18, 0.0% | 11 / 11, 32% |

The cause is in the QUIC library, `quinn-proto`. Its BBR takes the speed of the
link from two acknowledgements that follow each other. These come in bursts, so
it measures far too much, and it never forgets a value that was too high. It
also paces by its window, about 2.5 times the speed it means to send at. A trial
fix of both kept one connection alone at 22 to 24 MB/s and brought the drops
from 59% to 2%. It isn't merged, because it doesn't make BBR fair: the
neighbour still got 0.5 MB/s with a short queue, and with a long one it took
nearly everything from BBR instead. With 1% loss at 80 ms the trial was also slower
than the BBR we have. The trial had one round of each.

So use BBR only between relays that have the path to themselves, such as a
leased line or a private network with room to spare.

## How it was measured

On December 26 and 27, 2026, on main at `c9ae02af`, on one Linux machine with 4
cores, three rounds of each, in a new order every round. The tables show the
middle round. Exits with BBR had one round.

- **The link** was a packet simulator with 1,500-byte packets and a queue of 50
  ms. Packets were lost at random in both directions. Relays had 400 Mbit/s.
- **Between relays** it is the transport alone, `scripts/mesh-bench.py`. Its
  small calls take two round trips. A forwarded call takes one since MPATH-02,
  so read the middle times as a comparison.
- **Several runs shared the machine,** and at times a build did. On the 1 ms
  link differences under 20% mean nothing.
- **BBR on an exit:** HTTP/3 used its settings. There is none on main yet for the
  TCP ones, so Linux's own default was set to BBR.
- **BBR beside other traffic** is the transport between two relays alone, with
  `scripts/mesh-share.py`: 20 seconds after 5 to settle, middle of three rounds.
  Three such runs shared the machine.
- **Not tried:** real networks, loss in bursts, and an exit's BBR beside other
  traffic. It is the same code over HTTP/3.

```sh
cargo build --release --locked -p tunnel-transport --example mesh_bench
sudo python3 scripts/mesh-bench.py --link 20:1 --rate 400 --buffer-ms 50 --rounds 3 \
  --variant "HTTP/3:http3 udp-buffer=4194304" --variant "HTTP/2:http2" --variant "HTTP/1.1:http1" \
  --variant "HTTP/3 BBR:http3 udp-buffer=4194304 cc=bbr" --variant "HTTP/2 BBR:http2 cc=bbr" \
  --phase "bulk,dir=down,k=1,dur=5,warm=2000" \
  --phase "call,rate=100,dur=8,warm=3000+bulk,dir=down,k=4,dur=8,warm=3000" --out results.jsonl
sudo python3 scripts/mesh-share.py --link 20:5 --link 80:5 --link 20:50 --link 80:50 \
  --case "h3 h3" --case "h3 h3-bbr" --case "h3 h2-bbr" --case "h2 h2" --case "h2 h3-bbr" \
  --case "h2 h2-bbr" --case "h3-bbr h3-bbr" --case "h3 h3 h3 h3-bbr" --case "h3/small h3-bbr"
```
