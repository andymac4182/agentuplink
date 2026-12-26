# HTTP versions on links that lose packets

**Between relays, HTTP/3 is the right default on every link that loses
packets.** Beside four downloads, small calls took 6 to 65 times as long over
HTTP/2 and HTTP/1.1. Only on a clean link that is full do those two answer
sooner. **For an exit the HTTP version changes little**, because all its calls
share one ordered stream.

**The congestion control matters more than the version.** With 1% loss at 20
ms, BBR made four downloads together 42 to 59 times as fast between relays and 8
to 14 times from an exit. It stays off by default, because it can take
bandwidth from others on the same link. How to turn it on:
[relays](relay-mesh-http.md#choose-one) and
[exits](device-transports.md#choose-the-http3-congestion-controller).

## Which one for which link

| Link | Between relays | From an exit |
| --- | --- | --- |
| Up to 20 ms, no loss | All fine. `http2` halves the wait of small calls at 20 ms while downloads fill the link. HTTP/3 is 2.7 times as fast for one download there | WebSocket |
| 80 ms, no loss | **HTTP/3**: 2 to 3 times the download speed | WebSocket: about twice the speed for four downloads |
| 1 ms, 1% loss or more | **HTTP/3** | **HTTP/3**: up to twice the speed, and the slowest 1% wait half as long or less |
| Any other link with loss | **HTTP/3** | About equal, and slow on all three. HTTP/3 refused the fewest calls |
| With loss, and the link is yours alone | **HTTP/3 with BBR** | WebSocket with BBR for speed, HTTP/3 with BBR for the slowest calls at 20 ms |

So the default between relays can stay. An exit's default is `websocket`, and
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
- **At 80 ms with 1% loss, 58 to 110 of 375 small calls were refused** on CUBIC
  (`503`, some `429`), because the calls before them had not ended. At 3% it was
  157 to 213. HTTP/3 had the fewest. With BBR none was.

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
- **Not tried:** real networks, loss in bursts, and BBR beside other traffic on
  the same link.

```sh
cargo build --release --locked -p tunnel-transport --example mesh_bench
sudo python3 scripts/mesh-bench.py --link 20:1 --rate 400 --buffer-ms 50 --rounds 3 \
  --variant "HTTP/3:http3 udp-buffer=4194304" --variant "HTTP/2:http2" --variant "HTTP/1.1:http1" \
  --variant "HTTP/3 BBR:http3 udp-buffer=4194304 cc=bbr" --variant "HTTP/2 BBR:http2 cc=bbr" \
  --phase "bulk,dir=down,k=1,dur=5,warm=2000" \
  --phase "call,rate=100,dur=8,warm=3000+bulk,dir=down,k=4,dur=8,warm=3000" --out results.jsonl
```
