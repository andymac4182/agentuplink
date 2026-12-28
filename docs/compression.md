# What is compressed, and what is not

This lists every kind of traffic between an app, the relays and an exit, and says for each whether compression helps, whether it is safe and what was chosen (M6-C867). [Compress bodies inside the tunnel](http-proxy.md#compress-bodies-inside-the-tunnel) has the settings.

| Traffic | Compressed? | Why |
| --- | --- | --- |
| HTTP proxy bodies, relay to exit | Yes, by default | JSON shrinks to a third. See [the results](http-load.md#compare-compressed-bodies-off-and-on) |
| The same, over MASQUE | Yes, by default | The records are inside the stream. They do not depend on what carries it |
| The same, forwarded between relays | Yes, once | The first relay compresses a request and the exit compresses a reply. The relay in between passes the records on as they are. Nothing is packed twice |
| Images, video, archives, bodies with a `content-encoding` | No | They are small already. The relay does not try |
| Bodies for an exit less than 2 ms away | No | Compressing costs more time than it saves |
| Bodies of calls that open while the relay is at least 85% busy | No | The relay has no processor time left for it. [See below](#a-busy-relay) |
| Pieces under 512 bytes, such as chat tokens | No | There is nothing to gain |
| Headers, cookies, tokens | Never | They are secrets, and they are short |
| Sign-in, token and key calls, answers that set a cookie, short answers that say `no-store` | Never | See [below](#why-each-piece-stands-alone) |
| WebSocket messages through the proxy | By the app itself | The proxy passes `permessage-deflate` on, so an app and a service that agree on it compress from end to end. Compressing again in the tunnel gains nothing |
| MCP, ACP and computer control | No | See [below](#agents-and-computer-control) |
| Files (`9P2000.L`) | No | See [below](#files) |
| Public addresses and T3 Connect (`byte-stream-v1`) | No | Each stream holds whole HTTP/1.1 connections, with cookies and sign-in tokens beside the text |
| HTTP CONNECT | No | The bytes can be anything, and are mostly encrypted or compressed already |
| App to relay, HTTP proxy | By the service | A service with `pass_through` can answer with a `content-encoding`, which reaches the app unread. Without `pass_through` such a reply is refused. The relay does not compress for the app: that would cost it processor time for each call |

## Why each piece stands alone

The length of compressed data depends on everything that was packed together. If one block holds a secret and text that an outsider chooses, a guess that matches the secret makes the block shorter. The outsider needs only the size, not the content. Packing *more* into one block does not hide this. It puts more secrets within reach of the same guess.

So the tunnel does four things:

- It never compresses headers, where cookies and tokens are.
- It never compresses a body that is likely to hold a password, a session or a token. Those are all bodies of a call whose path is about signing in, tokens or keys, such as `/login`, `/oauth/token` or `/api/auth/session`, and every answer with `Set-Cookie`. An answer that only says `Cache-Control: no-store` stays plain up to 64 KiB. Answers with tokens have to say it and are short, but many services say it of every page and list. If it does not declare its length, exactly its first 64 KiB go plain and only the rest is compressed. An event stream that says `no-store` stays plain, however long it is and whether or not it declares that. The price is that a secret inside a large `no-store` page is treated like one in any other page. The relay decides it for what the caller sends, and the exit for the answer. An exit without this rule gets no compressed bodies.
- It packs each piece of at most 16 KiB by itself. No piece remembers another one, another body or another call.
- It lets you turn compression off for a service whose own bodies mix the two.

### How hard a guess is

The outsider has to see the size of each call on the network, which means being on the path between the relay and the exit. They also have to place text of their choice in the same 16 KiB as the secret, again and again, with the rest of the body almost unchanged. We gave an attacker all of that: a page of 8 KB of JSON with a 32-character key and their echoed text. For each next character they compared the size of a right guess with that of the same letters in another order. This is how many of the characters they got right, when they knew all the ones before it. A blind guess is right 6% of the time.

| Calls watched for the whole key | Exact sizes | Sizes rounded up to 256 bytes |
| ---: | ---: | ---: |
| 4,096 | 85% | 8% |
| 16,384 | 88% | 10% |
| 65,536 | 88% | 20% |
| 262,144 | 87% | 45% |

They read the whole key without a mistake once in 72 tries, at 65,536 calls. Someone who goes back and tries again after a mistake can do better, and so can someone who knows the rest of the page. For them one call is mostly enough to tell a right guess from a wrong one. Take this as a warning and not as a safe distance.

Padding makes it slower and does not end it. It also costs bytes on every call: 4% for steps of 256 bytes. So the tunnel does not pad. Turning compression off for a service that mixes the two is what ends it.

**Blurring the size, looked at and not built.** We also counted the calls that the best possible attacker needs for one guess, one who knows the page and the odds of every size, and may be wrong once in a hundred times:

| Blur of each piece | Calls for one guess, the middle of 40 cases | Extra bytes |
| --- | ---: | ---: |
| None | 1 | 0 |
| Its first 0 to 510 bytes go plain, at random | about 20 | 3% |
| 0 to 255 random bytes are added | 1,000 | 2% |
| 0 to 254 bytes are added, as two dice fall | 29,000, and 2,500 in the easiest case | 2% |

A random plain start would work with every relay and exit, but does little: each cut gives the piece another size, and that says as much as before. Added bytes would help. zstd has frames for that which a decompressor skips, but a relay or exit accepts exactly one block that fills the record, and refuses anything after it as corrupt. So this needs a new version of the format at both ends. It would slow an attacker down and not stop one.

### Which services should turn it off

Turn compression off for a service if one of its larger answers, or an upload, holds both of these close together:

- a secret that stays the same from call to call: a session value, a form's hidden token, an API key, a private address
- text that somebody else can choose: a search term that the page repeats, a comment, a name, a message, a file from outside

Examples are a web app that writes a session value into every page, an admin page that lists keys beside names that users enter, and a page with a hidden form token that also shows what was searched for. Large `no-store` pages are compressed too, so `no-store` does not protect them. A service of files, images, builds, logs without secrets, or an API that carries its token only in headers can stay on. [How to turn it off for one service](http-proxy.md#compress-bodies-inside-the-tunnel).

### What is left

What is left is a body that holds both a secret and an outsider's text within the same 16 KiB, on a path that says nothing about it. A token answer from such a path is one too, if it neither says `no-store` nor sets a cookie. The tunnel cannot see that. The same service has the same problem if it compresses its replies itself, as most web servers do.

## Fast links and busy relays

Short runs of December 26, 2026, on one machine with four cores at 2.1 GHz that held the caller, relay, exit and service. JSON shrank to 35%. The link between relay and exit was a stand-in with a set delay and speed. One to three pairs of 3 or 4 second runs for each row, so read these as directions.

| JSON each way, calls open | Round trip | Link | Calls/s, on / off | Relay processor time, on / off |
| --- | --- | --- | ---: | ---: |
| 1 MiB, 16 | 4 ms | 100 Mbit/s | 2.8 | 0.86 |
| 1 MiB, 16 | 4 ms | 300 Mbit/s | 2.7 | 0.80 |
| 1 MiB, 16 | 4 ms | 1 Gbit/s | 1.6 | 0.96 |
| 1 MiB, 16 | 4 ms | 2.3 Gbit/s | 1.5 | 0.94 |
| 64 KiB, 32 | 4 ms | 2.3 Gbit/s | 1.2 | 0.98 |
| 1 MiB, 16 | 2 ms | no limit | 1.2 | 1.17 |
| 64 KiB, 32 | 2 ms | no limit | 1.0 | 1.09 |
| 1 MiB, 16 | none, compression forced | no limit | 0.93 | 1.36 |
| 64 KiB, 16 | none, compression forced | no limit | 0.91 | 1.17 |

- **By distance:** it pays or breaks even from about 2 ms, where `http_body_zstd_min_rtt_ms` starts it. An exit about 1.6 ms away got plain bodies in every call, also with 32 calls open. At about 2.2 ms bodies were compressed.
- **By speed:** it still paid at 2.3 Gbit/s, the fastest the stand-in reached. Nothing here shows what happens at 10 Gbit/s.
- **By processor:** one core packs 2.6 Gbit/s of JSON in 16 KiB pieces, 1.3 Gbit/s in 1 KiB pieces, and unpacks three times as fast. Bodies that do not shrink cost at most 9% more.
- **A relay with no processor time left would lose calls**, so it stops compressing. [See below](#a-busy-relay).
- **The distance is not known at once.** The first Ping goes out 10 seconds after an exit connects. Until then, and for an exit whose control socket reached another relay of the group, bodies are compressed at any distance.

The stand-in sends smaller packets than a real fast network card would, so it makes plain bytes look dearer. On a real link the processor column will be less kind to compression.

### A busy relay

A relay measures how much of the time its runtime's threads have work, every tenth of a second. From 85% on average it opens new calls without compression, in both directions, until the load has fallen below 45%. Calls that are open go on as they began. When one relay passes a call on to another, the first one packs and unpacks, so its load counts and not the other's. `http_body_zstd_max_busy_percent` at the top level of the relay configuration moves the limit. The lower one moves with it. `100` turns the switch off.

Two runs of 4 or 5 seconds each, with compression allowed at any distance, JSON that shrinks to 35%, and no distance between relay and exit:

| Relay | JSON each way, calls open | Plain, calls/s | Compressed | With the switch |
| --- | --- | ---: | ---: | ---: |
| One core | 1 MiB, 16 | 107, 127 | 84, 70 | 113, 105 |
| One core | 64 KiB, 48 | 641, 792 | 635, 685 | 670, 790 |
| Two cores | 1 MiB, 16 | 127, 130 | 106, 104 | 121, 132 |
| Two cores | 64 KiB, 48 | 938, 1015 | 848, 960 | 938, 1003 |
| A fifth of a core, by the system's limit | 64 KiB, 48 | 185, 178 | 161, 155 | 171, 176 |

In each of these runs it switched once, within about a second of full load, and stayed.

- **Many exits signing in** are load too. 1,000 at once kept one core 60% busy and changed nothing. 4,000 at once filled it, and bodies stayed plain for the 7 seconds that this took.
- **A server slowed from outside** shows as busy once it is full, because a thread that waits for its processor counts as busy. We held a relay to a fifth of a core, with the system's limit and by pausing it, and the signal read 99% at full load both times. Below that it reads too low: at three quarters of what the relay could carry it showed 20% with the limit and 56% with pauses. So on such a server the switch acts only when the relay is full, not shortly before. We have not tried a real AWS server without processor credits.
- **The price:** while the switch is on, a distant exit gets about three times as many bytes, so a large call over a slow link takes longer.

## T3 Code

T3 Code compresses most of its traffic itself: its WebSocket with `permessage-deflate`, which its web, desktop and iOS apps ask for, and its own HTTP replies from 512 bytes up. Two kinds are left: uploads, and the preview of a web server that runs on the machine. Development servers often send plain JavaScript.

How realistic a guess is for each kind of body:

| Body | A secret beside an outsider's text? | Can they repeat it? | In the tunnel |
| --- | --- | --- | --- |
| Uploads of files | Only if the file holds both | No. The user sends each file once | Compressed |
| Previews of a page on the machine | Rarely. The page would have to show a secret and echo text from its address | Only if another website can make the user's browser load it again and again | Compressed |
| Preview of a port in the desktop app | Yes, cookies too, because it carries whole connections in one WebSocket | As above | Left alone. T3 Code compresses its WebSockets itself |
| Chats, tool output, transcripts | Yes. An agent can read a key and a web page in one task | Hard. Each guess needs another answer from the agent | Left alone, for the same reason |
| Sign-in, tokens, keys, pairing | Yes | Yes | Never compressed |

- **On byte streams**, as today, the tunnel leaves all of it alone, because the cookies and tokens are in the same stream.
- **As a service of the HTTP proxy** ([`[http_proxy]`](public-services.md#as-a-service-of-the-http-proxy)), uploads and previews are compressed body by body, without the headers. Replies that already have a coding are left alone. So is every call to T3 Code's sign-in, token and key paths. `http_body_zstd = false` in the tenant's file turns it off for the next call.

## Agents and computer control

An MCP reply or an ACP message often holds a web page or a mail that an outsider wrote, beside the user's own data. That is the risky mix, so these stay plain. ACP gains little in any case, because it arrives in small events. A screenshot is a PNG, which zstd cannot shrink, or only by a quarter when it is sent as base64.

## Files

A file read answers at most 64 KiB at a time, so a read on an open connection already fits in one round trip. Compression would save bytes and not time. It would also need a new version of the file protocol at both ends.

## End-to-end encrypted traffic

For [sealed connections](end-to-end-encryption.md#the-protocol), off by
default, the outer WebSocket carries TLS records. The Rust app and machine
negotiate no WebSocket compression there. The HTTP proxy also skips body
zstd in [both directions](../crates/tunnel-http-bridge/tests/body_zstd.rs)
for WebSockets.

Inside that connection, each end advertises whether it can unpack HTTP
bodies. The sender can [pack an eligible body](../crates/tunnel-sealed/src/packed.rs)
as a separate zstd frame before encryption. For uploads the app checks
Content-Length or, if absent, the body's exact size hint. Known lengths
under 512 bytes stay plain. An unknown length does not require buffering
the stream to decide. An older peer that omits this capability receives
plain bodies. An inner WebSocket keeps the extensions
its own endpoints negotiate, such as `permessage-deflate`. The machine
passes those frames through unchanged. See the [loopback checks](testing.md#sealed-http2-flow-control).
