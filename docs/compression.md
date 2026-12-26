# What is compressed, and what is not

This lists every kind of traffic between an app, the relays and an exit, and says for each whether compression helps, whether it is safe and what was chosen (M6-C867). [Compress bodies inside the tunnel](http-proxy.md#compress-bodies-inside-the-tunnel) has the settings.

| Traffic | Compressed? | Why |
| --- | --- | --- |
| HTTP proxy bodies, relay to exit | Yes, by default | JSON shrinks to a third. See [the results](http-load.md#compare-compressed-bodies-off-and-on) |
| The same, over MASQUE | Yes, by default | The records are inside the stream. They do not depend on what carries it |
| The same, forwarded between relays | Yes, once | The first relay compresses a request and the exit compresses a reply. The relay in between passes the records on as they are. Nothing is packed twice |
| Images, video, archives, bodies with a `content-encoding` | No | They are small already. The relay does not try |
| Bodies for an exit less than 2 ms away | No | Compressing costs more time than it saves |
| Pieces under 512 bytes, such as chat tokens | No | There is nothing to gain |
| Headers, cookies, tokens | Never | They are secrets, and they are short |
| WebSocket messages through the proxy | By the app itself | The proxy passes `permessage-deflate` on, so an app and a service that agree on it compress from end to end. Compressing again in the tunnel gains nothing |
| MCP, ACP and computer control | No | See [below](#agents-and-computer-control) |
| Files (`9P2000.L`) | No | See [below](#files) |
| Public addresses and T3 Connect (`byte-stream-v1`) | No | Each stream holds whole HTTP/1.1 connections, with cookies and sign-in tokens beside the text |
| HTTP CONNECT | No | The bytes can be anything, and are mostly encrypted or compressed already |
| App to relay, HTTP proxy | By the service | A service with `pass_through` can answer with a `content-encoding`, which reaches the app unread. Without `pass_through` such a reply is refused. The relay does not compress for the app: that would cost it processor time for each call |

## Why each piece stands alone

The length of compressed data depends on everything that was packed together. If one block holds a secret and text that an outsider chooses, a guess that matches the secret makes the block shorter. The outsider needs only the size, not the content. Packing *more* into one block does not hide this. It puts more secrets within reach of the same guess.

So the tunnel does three things:

- It never compresses headers, where cookies and tokens are.
- It packs each piece of at most 16 KiB by itself. No piece remembers another one, another body or another call.
- It lets you turn compression off for a service whose own bodies mix the two.

### Padding does not fix it

Rounding sizes up hides small differences, but whoever can repeat the call can average it away. We put one 32-character token and an outsider's echoed text into an 8 KB page of JSON, and guessed the token's next character from the compressed size alone. This is how many of 200 characters the guesses found:

| Sizes rounded up to | Extra bytes | 1 page per guess | 16 pages | 64 pages | 256 pages |
| --- | ---: | ---: | ---: | ---: | ---: |
| not rounded | none | 91 | 171 | 171 | 171 |
| 64 bytes | 1.0% | 1 | 33 | 83 | 145 |
| 256 bytes | 4.0% | 0 | 14 | 52 | 104 |
| 1,024 bytes | 24.3% | 0 | 5 | 19 | 51 |

So the tunnel does not pad. Padding would make the attack slower and every call larger. Turning compression off for such a service stops it.

### What is left

What is left is a body that holds both a secret and an outsider's text within the same 16 KiB. The tunnel cannot see that. The same service has the same problem if it compresses its replies itself, as most web servers do.

## T3 Code

T3 Code compresses most of its traffic itself: its WebSocket with `permessage-deflate`, which its web, desktop and iOS apps ask for, and its own HTTP replies from 512 bytes up. Two kinds are left: uploads, and the preview of a web server that runs on the machine. Development servers often send plain JavaScript.

- **On byte streams**, as today, the tunnel leaves all of it alone, because the cookies and tokens are in the same stream.
- **As a service of the HTTP proxy** ([`[http_proxy]`](public-services.md#as-a-service-of-the-http-proxy)), uploads and previews are compressed body by body, without the headers, and replies that already have a coding are left alone. So is what signs someone in. `http_body_zstd = false` in the tenant's file turns it off.

## Agents and computer control

An MCP reply or an ACP message often holds a web page or a mail that an outsider wrote, beside the user's own data. That is the risky mix, so these stay plain. ACP gains little in any case, because it arrives in small events. A screenshot is a PNG, which zstd cannot shrink, or only by a quarter when it is sent as base64.

## Files

A file read answers at most 64 KiB at a time, so a read on an open connection already fits in one round trip. Compression would save bytes and not time. It would also need a new version of the file protocol at both ends.

## End-to-end encrypted traffic

The relay cannot shrink what it cannot read. For [encrypted traffic](end-to-end-encryption.md) the app and the machine have to do it, before they encrypt:

- Compress each message by itself, with no history, and say in the encrypted part whether it is compressed.
- Never compress a sign-in token, a key or a header in the same block as other text.
- Skip messages under 512 bytes, and content that is compressed already.
- Limit the original size and the ratio before expanding, as [`BODY_ZSTD`](http-forwarding.md#compressed-bodies) does with 16 KiB and 32:1.
- The app needs a zstd decoder. A browser has none built in that every version supports, so agree on the format when the connection opens.

That is not built. Where an encrypted body goes through the HTTP proxy, the tunnel tries each piece once, at 5 µs per 16 KiB, and sends it plain.
