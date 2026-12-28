# End-to-end encryption

As of 27 December 2026 this is an experiment. The [machine's end](#the-machines-end) is in
`tunnel-exit-node` and off unless you ask for it. The [paired loopback test](testing.md#paired-sealed-client-on-loopback-e2ee-15)
uses the desktop connection from a fork. This is not a released app. Nobody outside has reviewed
the experiment, and its protocol can still change.
[What was tested](#what-was-tested).

The recommended way is a second encrypted connection, from the app to the machine, inside the one that exists today. The relay and CloudFront keep carrying it but can no longer open it.

```text
app ══════════════ new: encrypted from app to machine ══════════════ machine
app ──── today's TLS ────> CloudFront and relay ──── today's TLS ────> machine
```

It uses TLS 1.3, the same standard as HTTPS, so there is no new encryption to invent. It works through CloudFront as it is and adds no hosting cost. In a test with a real browser and a real relay it was as fast as today once open.

It costs three things:

- **Opening a machine takes longer:** 2.3 seconds in place of 1.8, at a simulated Australia to US distance.
- **Every app has to change:** web, Mac and phone, and the machine's tunnel program. T3 Code's part belongs in [our fork](https://github.com/andymac4182/t3code).
- **A new device has to be let in:** by scanning a code that the machine shows, or from a device you already use.

**Encryption alone isn't enough.** T3 Code on a linked machine accepts a new device on the relay's word, unless "approve new devices" is on, and it's off by default. A dishonest relay could simply sign itself in. So the design turns that approval on for every encrypted machine. [Tried on a real T3 Code](#a-relay-that-signs-itself-in): it works as described.

Nothing here has been reviewed by a security expert. It shouldn't be called secure until someone outside has done that.

## Open decisions

The owner chose this approach on 26 December 2026. The others can wait until the step they belong to.

1. **What an app does with a machine that isn't encrypted yet.** Suggested: a clear label, "Not end-to-end
   encrypted", and a setting for a tenant that refuses such machines. Refusing them straight away
   would cut off everything linked today.
2. **Where the web app comes from.** Suggested: an address of its own, away from the relay and the
   machine. Whoever serves the page can change what it does.
3. **When an outside review happens.** Suggested: after the Mac app works, and before anyone is told
   that it is encrypted.
4. **Whether plain public addresses need this too.** An address that anyone opens in a browser needs
   the [direct way](#the-direct-way-and-opentunnel). Suggested: later.

## The machine's end

```sh
tunnel-exit-node join https://home.example.com --to 127.0.0.1:3000 --name app --sealed on
tunnel-exit-node apps invite https://home.example.com --name app
```

`apps invite` prints a link for one app. It holds the machine's address, the fingerprint of its key and a
secret that works once, within ten minutes. If the machine can't save an approval, the app is told to try
again, and that app alone can, with the same link, for as long as the link lasts. For any other, make a new link.
`apps list` shows who was let in and `apps remove ID` ends it,
open connections included, within a few seconds.

| `--sealed` | Encrypted connections | What the relay can read |
| --- | --- | --- |
| `off`, the default | None. The path belongs to the service, as before | Everything, as before |
| `on` | For apps that were let in | Whatever comes the old way. The relay can still sign itself in that way |
| `only` | For apps that were let in | Nothing reaches the service the old way: it answers 403. [CONNECT](connect.md) opens nothing |

The choice is kept for the address until another one is given. `only` ends the old way on purpose, so it is
for a machine whose people all have an app that speaks this. With it, T3 Connect shows the machine as offline
and today's apps can't use it, because the relay's own questions to T3 Code are refused too.

| App | Machine `off`, or older | `on` | `only` |
| --- | --- | --- | --- |
| Today's app, or any browser | Works as before | Works as before | 403, and offline in T3 Connect |
| One that was let in | No encrypted connection. It gets an error, and must not go on in the clear | Encrypted | Encrypted |
| One that speaks this and was not let in | No encrypted connection | Refused, `not_approved` | Refused, `not_approved` |

`crates/tunnel-relay/tests/public/sealed.rs` and `crates/tunnel-sealed/src/tests.rs` test the machine's answer in
each of these, and `T3_CONNECT_TEST_SEALED=1` repeats the tests of public addresses with `on`. That an app
does not go on in the clear is a rule for each app, and tested with it.

A program that starts the connector itself uses
[`RELAY_CONNECTOR_SEALED`](public-services.md#connector-protocol).

### The protocol

Version 0, which may change without notice.

1. The app opens a WebSocket at `/agentuplink/sealed/0` of the machine's address, or a TLS connection that
   the relay passes through. The machine takes both, with the same key.
2. Inside is TLS 1.3 with the key exchange X25519MLKEM768 and ALPN `agentuplink-sealed/0`. The app goes on
   only if the machine's P-256 key has the SHA-256 from the link. Nothing is resumed.
3. The app sends its own P-256 public key and a signature over a value that only this TLS connection has
   (RFC 9266's idea, with a label of our own). An app that is new adds the secret. A signature from
   another connection is worthless.
4. The machine answers `welcome`, or `refused` and why. Only then does it read any HTTP/2.
5. HTTP/2 carries requests, and WebSockets as RFC 8441 has them, to the one service on the machine.

It works the same for a service that the relay reaches as byte streams and for one behind the
[HTTP proxy](http-proxy.md), where the relay sees one WebSocket and none of the requests inside it.

The relay needs no change for the WebSocket. What it tells the machine changes nothing here: the service that
encrypted connections lead to is the one named on the machine, and the lists of apps and invites are files
on it, under `sealed` in its state directory.

The service hears the address that the app asked for, as `Host` and `X-Forwarded-Host`, and its scheme as
`X-Forwarded-Proto`. An app that gives its own windows a local address can so sign requests for that one
(DPoP). Every request still carries `X-T3-Relay-Request`, because it did not start on the machine.

An app keeps its private key (`AppKey::to_pkcs8` in the Rust version) in the system's store for secrets. After
a restart it comes back with that key and needs no link. A reinstall that lost the key makes it a new app: it
needs a new link, and the old entry should be removed. So should a lost device's, which also ends its open
connections.

**Bodies are packed with zstd before they are encrypted.** The relay cannot shrink what it cannot read, and its
own compression leaves WebSockets alone, so it never tries. Each end says in the encrypted handshake that it can
unpack, so an older app or machine gets plain bodies.

- Each body is a zstd frame of its own. It shares nothing with another body, person or connection.
- What a service sends goes out at once, so streamed answers wait for nothing.
- That a body is packed, and its real length, are encrypted too. The service and the app's windows see neither.
- Whoever unpacks holds at most a window of 1 MiB and a piece of 64 KiB, however much a body grows.
- Each takes memory while it is under way: 0.1 MiB at each end for 1 KiB, and 1.1 MiB to pack and 0.7 to unpack
  from 256 KiB on, or when nobody knows its length.
- Left as they are: bodies under 512 bytes or with a `Content-Encoding`, images and archives, answers that set a
  cookie or say `no-store`, and addresses about signing in, tokens or keys, by the same rule as for what the
  relay packs itself. Sizes still show, and say a little more about a packed body.
- WebSockets keep the compression that an app and its service agree on. T3 Code has one, and it works as before
  in here. zstd made a chat of 4,000 messages 9% smaller than that at best, which is not worth a second kind.

**Opening costs one round trip more than an unencrypted connection.** The app's first TLS message goes along with
the request for the WebSocket, in the header `X-Sealed-Hello`. A machine that read it says so in its answer, and
otherwise the app sends it again. Nothing of the app's own is in it. Its key and its first request follow once
the machine has proved its key, so nothing that a relay could repeat ever changes anything.

**A crowd of strangers doesn't push an app out.** Anyone can open a connection, and an app far away needs some
round trips to show who it is. So its request also carries `X-Sealed-Pass`: base64url of
`HMAC-SHA256(k, "agentuplink-sealed-pass-1\0" || first TLS message)`. `k` is
`SHA-256("agentuplink-sealed-pass-key-1\0" || x)`, where `x` is the app's public key as an uncompressed point, or for
a new link its secret as text. Both only travel encrypted, so strangers can't make a pass, and
to the relay each one looks new. A pass gives a place to finish the handshake in. It lets nobody in, and one that
somebody read and repeats never costs an app a connection it has. Update app and machine
soon after each other: with a version before 27 December 2026 on one side they still connect, but the pass counts for
nothing, so in a crowd that app waits like a stranger. An app has a key of its own for each machine,
because a machine that knew it could make passes for another one.

The relay carries only 48 streams to one machine at once, for everybody. It takes a stranger's back as soon as the
machine has ended it, even if the stranger ignores that. Someone with enough addresses can still fill those 48
faster than they are given back, as they can for any address of the relay's. An app that the machine let in before
gets a place all the same: it shows the relay [a ticket](sealed-crowds.md).

| Limit | Value |
| --- | --- |
| Connections of strangers | 16. One more, and the longest there leaves |
| Connections that came with one app's or link's pass, before the handshake is done | 32. One more, and the longest there leaves |
| Connections of one app | 32. One more, and its oldest leaves |
| Connections whose request is not there yet | They end after 5 seconds. Beyond 1,024 the longest there leaves |
| Time for TLS, for the hello and for `welcome`, each | 15 seconds |
| The first bytes of a stream from the relay | 30 seconds |
| A service's answer to a WebSocket | 30 seconds, then 504 |
| The other side of a WebSocket after one side ended | 5 seconds |
| A plain request without an answer | None of its own. It ends when the app gives up on it or its connection ends, and an app that is gone without a word is noticed within 2 minutes |
| Requests at once on one connection | 256 |
| Connections to the service that one app may have open, over all of its own, and all apps together | Three eighths of the files that the program may open, and half of that for one app. The program asks the system for 8,192 at its start, which gives 1,536 for one app and 3,072 for all. With the 256 of a macOS that refuses, it's 48 and 96. A request beyond that waits for one, and gets 503 after 10 seconds. An open WebSocket is one of them, and one that no request uses is closed after 4 seconds |
| Bytes in flight for one request, for one connection | 8 MiB, 16 MiB |

### Without the relay

An experiment on top of the experiment, and off unless you ask for it. The machine can take the same connections
itself, at an address and a port that you choose. On a home or office network the app then doesn't need the relay,
and it works when the relay is down.

```sh
# Beside the relay's way
tunnel-exit-node join https://home.example.com --to 127.0.0.1:3000 --name app --sealed on --direct 0.0.0.0:7443
# With no relay at all
tunnel-exit-node direct 0.0.0.0:7443 --to 127.0.0.1:3000 --name desk
tunnel-exit-node apps invite --name desk
```

`0.0.0.0` is every IPv4 address the machine has, and `[::]` every one. A program that starts the connector sets
`RELAY_CONNECTOR_DIRECT`, `RELAY_CONNECTOR_DIRECT_FROM` and `RELAY_CONNECTOR_DIRECT_AT`
([connector protocol](public-services.md#connector-protocol)).

**`--direct ask` keeps the port closed until an app asks for it.** Set it explicitly with `--sealed on` or
`--sealed only`. A later `join` remembers the choice. Use `--direct off` to forget it. The app comes in
by the relay first and names its local addresses in its encrypted hello. Where the machine finds a
possible match, it lets the system choose a port and names it in the welcome. That costs no extra round trip.

Rust callers keep `Direct { listen: SocketAddr, from, at }` for a fixed address. The ordinary
`connector::run` leaves temporary requests off. To opt in, use `connector::run_with_direct_requests`
with `DirectRequests::On` and sealing enabled with `direct: None`. The command remembers ask mode as
an explicit null `listen` inside the saved direct setting. A missing direct setting remains off.

- It listens only at the machine's private, link-local and Tailscale addresses, and never at one that the internet knows.
- The machine binds a new port provisionally. After flushing the relay welcome locally, the writer
  samples the clock and sends that time to the listener owner. The owner starts accepting only after
  it receives a valid receipt. The 30-second offer runs from the sample. This gives no proof that
  the app received the welcome. A failed or cancelled write adds no time. The machine waits up to
  500 ms for addresses and 15 seconds to write a relay welcome.
- At most 16 offers can await confirmation. The owner fixes one expiry cutoff before scanning the
  receipts. It rescans without waiting while each pass removes at least one receipt, then processes
  the collected batch in timestamp order. Each sample must precede its request deadline. A renewal
  must also precede the listener deadline, including any extension earned earlier in the batch.
- A writer can pause between sampling the clock and sending the receipt. Sampling alone cannot
  extend an existing offer or reserve a place in the batch. A later batch can use the sample
  only while the owner still has the request and the same listener. It cannot reopen an expired
  listener or make the owner reconsider an earlier rejection.
- Each listener checks for expiry once a second. An app that wins admission holds the port before the
  first byte of its direct welcome. If idle expiry wins, the machine sends no welcome on that connection.
  A successful direct welcome keeps the port open through the visit and for five minutes after the
  last app leaves. Even a visit between checks counts. TCP alone and a failed welcome earn no idle time.
- The machine drops the listener when its address disappears and drops all temporary listeners on shutdown
  or a detected sleep, including those still waiting for a welcome.
- The fork keeps temporary addresses in memory. It compares local addresses when choosing a route.
  A change during an outstanding request or delayed retry is a separate client case.
- The machine checks at most 32 hints. It compares the first half of a private IPv4 address or the `/64` of a
  private IPv6 address. Shared IPv4 space and Tailscale's IPv6 prefix have special rules. These guesses can
  open a port unnecessarily or leave the app on the relay.
- A port that can't be opened isn't named, and everything goes on by the relay. Without the relay there is no direct way
  either, so a machine that has to work without it needs a fixed port.

**It is the same connection, over plain TCP:** the same request, the same TLS inside, the same key and the same list
of apps. Nothing new decides who gets in. Only the first request can be read on the network, and it says nothing
about the machine, the app or the link: how TLS begins, and a pass that looks new each time.

**Without a pass there is no answer.** The machine reads the whole request first. If the pass isn't one of an app or a
link it knows, it closes the connection without a byte. It does the same for another path and for a request that a
web page made. So a stranger sees neither TLS nor the machine's key. Each pass is good once, for as long as the
machine remembers it, which is the last 512 of each app and link. After a restart one that somebody recorded gets an answer again, but
only the app that made it can open that. A removed app, or whoever comes with a used link, still hears why, though
only twice a second between them all.

**It holds a crowd to a fixed cost.** At most 80 connections are open that aren't let in yet, and 64 that are. While
the 80 are taken, new ones wait with the operating system. The machine compares passes in memory and begins at most 32
handshakes at once and 20 a second. A program that may open 256 files, as on macOS, has more than 100 left, of which
all apps together use at most 96 for the service behind it, by either way. It asks the system for more at its start,
and where it gets them, the apps have more too. Each pass that comes is compared with those of all apps and links, so with
80 of them a stranger costs the machine about three times as much as with a few, and in a crowd an app may need a
second try.

**One app can only hold up itself.** Of those handshakes each app or link gets at most 2 at once and 4 a second, 6
of them together after a quiet while. Nobody waits longer than a second for a turn: the machine closes the connection
instead, and the app goes by the relay or asks again. Who leaves while waiting gives the turn back. An app that takes
a turn and says nothing loses it after 5 seconds, so it takes 16 such apps or links to hold all turns. Once inside,
one app has at most 8 of the 64 places. An app needs two. The machine reserves both the app's place and a
machine-wide place before it sends a direct welcome. If either is unavailable, it closes the new connection.
An app should keep its working relay until direct admission succeeds. When HTTP/2 ends on a direct
connection, the machine waits up to 500 ms for the app to finish its WebSocket close, holding both places.
It discards at most 64 KiB of remaining data without forwarding it to the service.

**What an app gives away by looking.** Each time it connects or changes networks it asks at all addresses it knows for
the machine. In a café somebody else can have `192.168.1.5`, or listen. They learn that address and port, and that
somebody there uses this software. A name from `--direct-at` also goes out as a DNS question. No key, link or name of
the machine is in any of it.

**How an app finds it.** A link names the machine's own addresses beside its name at the relay:
`agentuplink-sealed-0://HOST/KEY.SECRET?direct=192.168.1.5:7443`. A machine without a relay leaves `HOST` out. After
that the machine says in each encrypted answer where it is now, so a new address at home reaches the app with the
next connection by the relay. The relay hears none of these addresses, except the one to listen at when somebody
changes T3 Code's settings over a connection that isn't encrypted to the machine. An app from before takes such a link for
a damaged one.

**An address proves nothing, only the key does.** A café can have another machine at `192.168.1.5`. The app checks
the key before it sends anything of its own, gives up on that one without a warning and goes by the relay. A wrong
key by the relay still stops the app and says so, because the relay finds the machine by its name.

**What an app should do** (T3 Code's Mac app does, on the branch `sealed-direct` of our fork):

1. Try all of the machine's own addresses at once, and the relay 250 ms later, or at once when all of them refuse.
2. Take a direct one that opens after the relay's, for everything new. What is under way ends where it began, and an
   open WebSocket moves when it next opens.
3. When this computer's addresses change or it wakes, ask every open connection whether it's there and end those
   that say nothing for 3 seconds. Look for the direct way again.
4. After a direct connection that died without a word, begin with the relay for 5 minutes, or until the network
   changes. Somebody on it could swallow each one.
5. Never go on without encryption, whatever fails.

**Who can connect at all.** By default only addresses that look near. Others are cut off before a byte is read, so
a port that a router opens by mistake stays shut to the internet. `--direct-from anywhere` turns it off.

**Near is no proof of who somebody is.** The machine goes by the address that a connection comes from, and by nothing
else. It doesn't know your home network from another one. On a café's or hotel's Wi-Fi every guest has a private
address too, so there every stranger counts as near.

| A connection comes from | Near? | What that means |
| --- | --- | --- |
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | Always, also when the machine is on another of them | Your home or office with all its parts, its guest Wi-Fi if the router lets it through, every foreign Wi-Fi, a company VPN |
| `100.64.0.0/10` | Only at an address of the machine in the same range | Tailscale. Some internet providers use the range among customers, who count if the machine has such an address from its provider |
| `169.254.0.0/16`, `fe80::/10` | Always | Whoever is on the same cable or Wi-Fi |
| `fc00::/7` | Always | Private IPv6: a home router's, Tailscale's, a company's |
| Any other IPv6 address | Only in the same `/64` as the address it reached | Your home's network. A second network at home, such as one for guests, isn't. At some hosting companies other customers share a `/64` |
| `127.0.0.0/8`, `::1` | Always | Programs on the machine, and everybody who comes through one: a reverse proxy, an SSH or ngrok tunnel |
| Containers and virtual machines, such as `172.17.0.0/16` | Always | Everything that runs there |
| Any other IPv4 address | Never | The internet |

A connection that is passed on can carry the address of whoever passes it. Docker does that for published ports in
some setups, and so do some routers. Then everybody on the internet looks near.

**What a stranger who counts as near can do:** see that a port is open, and take a little of the machine's time and
some of its places. They hear nothing back, so this port doesn't tell them what listens there, or that it's the laptop
from another café. They can't read a connection, open one without an approved key or an unused link, or push out an app that is
in. With enough traffic they can still slow new connections down. Then the app goes by the relay.

**So for a laptop that travels,** take `--direct ask`, listen at its Tailscale address in place of `0.0.0.0`, or leave
this off. `0.0.0.0`
takes connections on every network it ever joins. Tailscale's is hidden from most strangers, but some systems also
answer there for whoever is on the same Wi-Fi and knows the address. A home address such as `192.168.1.5` is no
protection: another network can hand out the same one.

**A port open to the internet: advised against for now.**

- Everybody can then reach the code that reads the first request, before anyone has shown a pass. It's widely used
  code and there is little of it, but nobody outside has reviewed how it's put together here.
- Whoever looks can tell that a port is open at that address, which is often your home's.
- The relay takes a flood on itself. An open port brings it to your own line, and no limit in the machine helps then.

Away from home, use the relay, or a private network such as Tailscale, whose addresses count as near. If it has to be
open, forward one port, name it with `--direct-at home.example.com:7443`, and keep the machine's software up to date.

**Not solved:** a machine without a relay whose address changes can't tell the app its new one. It needs a fixed
address, a name for `--direct-at`, or a new link. macOS and Windows may ask whether the program may take
connections, and macOS whether the app may look for devices on the network.

| Measured on one computer with four processors, optimized build | Plain http | Encrypted, direct | Encrypted, by a server 80 ms away |
| --- | --- | --- | --- |
| New connection to first answer | 15 ms | 27 ms | 187 ms |
| Small request on an open connection | 0.1 ms | 0.8 ms | 80 ms |
| 200 MB down, already compressed | 4,054 MB/s | 246 MB/s | 50 MB/s |
| 200 MB up, already compressed | 669 MB/s | 85 MB/s | 68 MB/s |

The app's end takes most of that time. A gigabit network carries about 117 MB/s, so downloads there are as fast as
without encryption and uploads reach about three quarters. The server was a stand-in without limits of its own.

`crates/tunnel-exit-node/tests/direct.rs` tests the machine's end over TCP: no relay, a restart, a removed app, strangers
and a crowd of them, and another machine at the address. `experiments/e2e/hard/direct.mjs` on the branch
`claude/e2e-encryption` joins it with the Mac app's own code and moves between networks in the middle of work:

| Case | What came of it |
| --- | --- |
| The address refuses, or another machine has it | By the server, no later than without a direct address |
| The address swallows everything | By the server, 250 ms later |
| The link had no address, and the machine then said one | It moved within a second of a change of network. A 4 MB download and a chat went on where they were |
| The home network vanishes without a word | Noticed after 5 s, and a chat ran again after 6 s |
| Home again, and the server is gone | A request answered after 4.4 s |
| 14 s of constant changes, wrong machines and dead ends | 953 requests right, 6 failed, none wrong |

### Not there

- An app that people can install. T3 Code's desktop app speaks it on the branch `sealed-connections` of our
  fork, and a browser version is on the branch `claude/e2e-encryption` here.
- Passing a machine on from one device to another, planned key changes, and rounding of sizes.

## What the relay can read today

The relay and CloudFront can read everything except phone alerts. Both end the encryption and start it again, so all of this passes through their memory as plain text.

| Traffic | Relay and CloudFront today | With this design |
| --- | --- | --- |
| T3 threads, code, diffs and terminals (WebSocket) | Read everything | Nothing |
| Requests, files, images and uploads | Read everything, with addresses and headers | Nothing |
| Tokens an app uses at a machine | Read them. Most are tied to the app's key, but the ones in image and file addresses aren't | Nothing |
| Sign-in to T3 Connect | The relay does the sign-in itself | The same |
| The one-time pass for a new connection | Pass it on. It's tied to the app's key | The same, and the machine also wants an approved device |
| Activity shown in the apps | The relay gets project title, thread title, status and model from the machine | Switched off for encrypted machines, or sealed like alerts |
| Phone alerts | Can't read them, but could swap the phone's key | Can't read them or swap the key, because the key arrives encrypted |
| Webhooks | Read them, and keep waiting ones in Redis for up to a day | The same. The sender knows only the relay |
| Guest links and public addresses | Read everything | The same, until the separate step for browsers |
| Normal HTTP proxy | Reads everything, and checks and limits it | Nothing, once a caller uses the encrypted way |

The relay is built not to log contents or credentials. This is about what it could read, and what someone who broke into it could read.

### What stays visible whatever we do

- **Who and where:** the account, the network addresses, which machine, and when each is online.
- **How much and when:** sizes and timing. Someone watching could tell that an agent is typing, but not what.
- **Names:** each machine's public hostname. Today a machine's address also shows its name, system and T3 version to anyone who asks. An encrypted machine should stop doing that.

## Ways to do it

| Way | Keeps out the relay | Web browser | CloudFront stays | What it costs |
| --- | --- | --- | --- | --- |
| **TLS inside today's connection (recommended)** | Yes, once the app knows the machine's key | Works with 390 KB of extra code | Yes | Every app changes |
| **Noise inside today's connection** | The same | Works, with less code | Yes | Every app changes, and the main Rust library says it was never audited |
| **Certificate on each machine, relay passes TLS through** ([more](#the-direct-way-and-opentunnel)) | From a passive reader only. Whoever controls the domain can get another certificate | Works with no change at all | No | A second way in beside CloudFront |
| **WebTransport with a pinned certificate** | Yes | Chrome, Firefox and Safari since 26.4 | No, it needs UDP | New transport, and phones need their own |
| **Direct connection (WebRTC)** | Yes, if the keys are checked | Yes | For setup only | Fails on some networks, so a fallback is still needed |
| **Encrypt each message (HPKE or MLS)** | Yes | Yes | Yes | Made for stored messages and groups. Terminals and live streams would need a protocol of our own |

**Why TLS and not Noise.** Both would do the job. TLS is what an outside reviewer already knows, the relay's own code uses the same library, and it brings the post-quantum key exchange that agentuplink already requires on its tunnels.

**Why not certificates on the machines.** It's the only way that covers any browser with no change, so it fits public addresses and guest links later. For T3 it protects less, because the operator, or anyone who got into the domain's settings, could get a second certificate. The next section has the rest.

### The direct way, and OpenTunnel

[OpenTunnel](https://github.com/anomalyco/opentunnel) is the clearest example of certificates on the machine. Its source was read at 066cbdf; none of it was run or copied. The machine makes a key and a signing request. The server gets the certificate with a DNS challenge and never holds the key. A visitor's TLS goes through the server as it is, by the name in its first message.

**It doesn't change the pick for T3.** Its certificate says who controls the name, and the relay's operator does. T3's apps have to know the machine's own key, and then a public certificate adds nothing for them.

**It does show a faster way in for the Mac and phone apps.** They can check the machine's key themselves on a TLS connection that the relay passes straight through, in place of a second one inside today's. Same key, same protocol, no certificate. The machine's end already takes it; the relay's side is only a trial on the branch.

| Middle of seven runs, 100 ms each way on both far links | No distance | Australia to US |
| --- | --- | --- |
| Today, first answer to a request | 0.03 s | 0.91 s |
| Encrypted inside today's connection | 0.06 s | 2.22 s |
| Encrypted, passed straight through | 0.04 s | 1.72 s |

So it saves half a second each time a machine is opened. The inner connection stays the first choice all the same. A web page can't check a key itself, so it needs it. And it works wherever HTTPS does, also through CloudFront and through company networks that open TLS. An app could try the direct way first and fall back.

**For public addresses and guest links it's the right model,** because any browser works with no change. What it takes:

| What | Where it goes |
| --- | --- |
| Certificates | One for each machine, for its name and everything below it, so that service names stay out of public logs. The machine's own name still shows there |
| Issuing | Let's Encrypt allows [50 new ones a week](https://letsencrypt.org/docs/rate-limits/) for a domain. ZeroSSL, which OpenTunnel uses, [announced](https://zerossl.com/p/plans-2027) that its plans' totals will count automatic certificates from early 2027: 3 and no wildcard on the free one |
| Sign-in for owners and members | To the machine, which has to check something that the relay signed. That trusts the relay about who someone is |
| Limits on requests, header rules, second tries | To the machine. The relay can still count connections and bytes |
| Compression | To the service or the machine |
| Webhooks that wait | Can't, because the relay can't read a request in order to keep it. They stay on the old way |
| The visitor's address | The relay has to tell the machine, for example with the PROXY protocol |

**One open port can serve this and CONNECT.** CloudFront ends TLS, so both need a way to the relay that doesn't go through it. The relay looks at the first message of a connection without taking it. If that asks for `agentuplink-sealed`, or for a name whose machine has its own certificate, the bytes go to the machine as they are. Everything else, [CONNECT](connect.md#turn-it-on) included, ends at the relay as today. That can be the same listener as `[public.connect] bind`.

- **Fly** passes TCP on for a service without handlers. On port 443 that takes an IPv4 address of its own, [$2 a month](https://docs.fly.io/about/pricing).
- **AWS** needs one more port open to the internet, and a name that leads to the relay and not to CloudFront. Whoever knows its address can then reach the relay without CloudFront in front.

Both are the owner's decision, and neither is needed for the first version.

**Worth borrowing for the tunnel itself:** a cap on bytes that wait for one slow visitor, with that visitor cut off after a few seconds in place of holding up the others, and renewals spread out so that they don't all come at once.

### The web browser, honestly

A web page can't check itself. Whoever serves its code can change that code to send away what you type or the keys it holds.

| Where the web app comes from | What it protects against |
| --- | --- |
| The relay's own address, or a machine's address through the relay | Someone who only reads traffic or logs. Not a relay that has been taken over |
| An address of its own, hosted somewhere else | A relay or CloudFront that has been taken over. Not the company that hosts the page |
| `localhost` on the same computer | The relay, because the page never passes through it |
| The Mac and phone apps | The relay, because the code is signed and installed. You still trust whoever builds the app |

Browsers can't yet check a page against a public log. Mozilla has an early version in Firefox's test builds, with no release date. So the apps should be the recommended way for sensitive work, and the web app should say so.

## Keys and trust

The rule is that nothing the relay says about a key counts. The app learns a machine's key from the machine, and the machine keeps its own list of who may come in.

### The first device

1. The machine makes its key when it's set up. The key never leaves it.
2. It shows a QR code, and the same thing as a link to copy for a server without a screen. Both hold the machine's address, the fingerprint of its key and a secret that works once.
3. The app connects through the relay and goes on only if the far end proves it has that key.
4. The app then sends the secret through the encrypted connection, so the machine knows this is the device that saw the code. It adds the app's key to its list.

One scan therefore proves both sides. The relay never sees the fingerprint or the secret.

### Everything after that

This is the plan. Of it, the machine's end has the changed key that stops the app, removing one app, and a new
link after all were lost. Passing a machine on from one device to another, rights for another person and a
planned change of key aren't built or tried.

| What happens | What it takes |
| --- | --- |
| A second device of yours | Scan a code shown by a device you already use. It passes on each machine's address and key, and a one-time pass from each machine |
| Another person | The same, with only the rights you choose. Send them the link in a way you trust, not through the relay |
| A machine gets a new key as planned | It tells the apps through the encrypted connection, signed with the old key |
| A machine's key changes without that | The app stops and says so. There's no "continue anyway". Pair again with a new code |
| A lost device | Remove it on the machine, or from another approved device. Its open connections end. Recorded traffic stays closed, because each connection has its own keys |
| Someone leaves | Remove them at the relay, as today, and on each machine. The relay can't add them back |
| A relay swaps keys, or says a machine is too old for encryption | The app refuses. Once paired, it never goes back to the plain way for that machine |
| All devices lost | Show a new code on the machine itself. The relay can't help, by design |

Three existing parts carry over. Each T3 app already has a signing key of its own. T3 Code already has a list of approved devices with a short code to compare. And each machine already has a long-lived key of its own that can vouch for the tunnel's key.

The weak moment is the code itself. Someone who gets the link before you use it can pair in your place, so it works once, expires in minutes, and the machine shows which device came in.

## What it protects against

| Who | Mac and phone apps | Web app on its own address |
| --- | --- | --- |
| Someone reading the relay's traffic, memory or logs | Protected | Protected |
| CloudFront or AWS reading traffic | Protected | Protected |
| A relay that was broken into and changes traffic or keys | Protected | Protected |
| Whoever runs the relay | Protected, unless they also build the app | Not if they also host the web app |
| Someone recording now to decrypt with a future quantum computer | Protected by the key exchange. Signatures are today's kind | The same |
| A relay that delays, drops or blocks | Not protected. It can always refuse | Not protected |
| Guessing from sizes and timing | Not protected, only made harder | Not protected, only made harder |
| Someone on the machine or on your phone | Not protected | Not protected |
| The provider of a rented cloud machine | Not protected. It can look inside the machine | Not protected |

"Protected" here means that the design covers it. It isn't a claim about finished code.

## What changes or stops working

This is about the whole design. What exists is the machine's end above and the browser trial below.

- **Compression moves to the two ends.** The relay can't shrink what it can't read, so the zstd work between relay and machine does nothing for encrypted traffic. App and machine have to compress first and then encrypt.
- **Compression can leak.** If text chosen by an attacker is compressed together with a secret, the size gives hints about the secret. So each message is compressed by itself, tokens and secrets are never compressed, and sizes are rounded up.
- **The relay's checks move to the machine.** That covers header rules, body limits, limits for each request and the automatic second try of a safe request. The relay still decides who may connect, and limits connections and bytes.
- **Fewer connections.** An app needs two for each machine, where today 24 requests at once are 24 streams. That helps a relay with many machines, and the [limit of 32](public-services.md#shares) for one client at one device.
- **A drop ends everything in flight at once.** The app reconnects as it does now, and opening costs about half a second more each time.
- **Images and previews need work.** A page loads images by address, and those requests don't go through the encrypted connection by themselves. The apps need a small piece that catches them.
- **Phones need native code.** The engine in React Native can't be relied on to run the browser version, so the same Rust code has to be built into the iPhone and Android apps.
- **Webhooks stay readable.** GitHub sends them to the relay. The relay could lock waiting ones with the machine's key when they arrive.
- **Guest links stay readable** until there's a way for plain browsers. An encrypted machine should warn before it makes one.
- **Support gets harder.** Nobody can look at the relay to see what went wrong. The machine and the app have to log more.
- **Cloud machines.** The machine manager would pass on each new machine's fingerprint, so it has to be something you trust and not part of the relay.

### Older versions

Nothing released breaks by itself. An older app or machine keeps using today's way, and the relay needs no protocol change, because it already carries plain WebSockets. The one setting that shuts older apps out is `only`, which somebody has to choose for a machine ([table](#the-machines-end)).

### What T3 Code needs

The apps need the encrypted connection in place of their usual one, the pairing code, the label and the key warnings. The machine side needs to show the code, vouch for the tunnel's key and have device approval on. All of it goes in our fork.

## First version, in steps

Everything stays off until it's switched on for a machine.

1. **The machine's end (built, off by default):** `tunnel-exit-node` makes the key, shows the fingerprint, keeps the list of apps and takes encrypted connections.
2. **One shared piece for the apps (begun),** in Rust: the encrypted connection, the check of the machine's key, and two connections so that large transfers don't hold up small ones.
3. **The Mac app and pairing (on a branch of our fork, tried on Linux only):** QR code or link, approval always on, the label, and the stop when a key changes.
4. **Attack tests (begun, for both ends):** a relay that swaps keys, replays, downgrades, drops and signs itself in. Each one has to fail in a test that runs with the project's checks.
5. **Outside review,** then fixes. Only after this does anything say "end-to-end encrypted" to people outside.
6. **iPhone, then the web app** on its own address, then Android.
7. **Later:** the normal HTTP proxy for programs, sealed activity, and certificates on machines for public addresses.

Steps 1 to 3 show whether it's pleasant to use. Step 4 shows whether it holds.

## What was tested

### On-demand direct TCP

The [paired test](testing.md#paired-sealed-client-on-loopback-e2ee-15) on macOS used the fork at
`6d4597b2` and the client before it at `061f64d7`. The earlier client continued over the relay.
With the current client, a GET and a new WebSocket echo succeeded over the relay after both direct
sockets were lost. In a separate run the client's own watcher promoted new traffic to direct TCP
while a relayed upload and WebSocket continued. The connector supplied only loopback as a candidate.
This does not establish which interfaces a real machine would discover.

The test configures the Rust connector directly. In that fork, the managed server's
`SealedConnections.ts` accepts only a fixed listen address, so its settings cannot yet select
`RELAY_CONNECTOR_DIRECT=ask`. The desktop's `sealedConnection.ts` sends interface hints with
every sealed relay hello. A separate client choice would be needed to opt in to sending them.

### Size and speed

T3 Code's own desktop code on one Linux computer, with a debug build of the machine's end, over a simulated line
of 20 Mbit/s with the relay beside the machine. `experiments/e2e/hard/speed.mjs` and `sizes.mjs` on the branch
`claude/e2e-encryption`. A chat made up from real documents, not a recorded one.

| Until the first byte, for a round trip of | 0 ms | 30 ms | 80 ms |
| --- | ---: | ---: | ---: |
| Unencrypted to the machine, new connection | 11 ms | 98 ms | 250 ms |
| Encrypted, before the first message went with the request | 43 ms | 171 ms | 420 ms |
| Encrypted now, new connection | 18 ms | 136 ms | 337 ms |
| Unencrypted, open connection | 3 ms | 32 ms | 82 ms |
| Encrypted, open connection | 4 ms | 33 ms | 83 ms |

| What crosses the line | Unencrypted | Encrypted, without zstd | Encrypted, with zstd |
| --- | ---: | ---: | ---: |
| 5 MB of program text, either way, at 80 ms | 2.09 s | 2.10 s | 0.62 s |
| 4,000 small chat messages at once, 2.9 MB of text | 501 KB | 639 KB | The same: T3 Code packs them |
| Opening a long chat, 547 KB of text | 206 KB | 207 KB | The same |

### A dishonest relay

These run with the project's checks, in `crates/tunnel-sealed` and `crates/tunnel-relay/tests/public/sealed.rs`. In each one the test plays the relay.

| The relay | What happens |
| --- | --- |
| Records everything | It sees neither the requests nor the answers, nor the secret or the app's name |
| Puts its own machine in the middle, or the machine's key changed | The app stops before it sends anything |
| Comes with a key of its own, or makes up a secret | Refused. The service hears nothing |
| Uses an invite a second time, or 16 at once | One gets in |
| Uses an invite whose approval the machine couldn't save | Refused. Only the app that began can finish |
| Replays a recorded connection, or a signature made for another one | Refused |
| Changes bytes, in either direction | The connection ends. Nobody gets changed data |
| Does one of fifteen things to a TLS record of its choice: 600 connections in each run, 48 at a time, from a new seed. It drops, repeats, swaps, changes, relabels, shortens, cuts, holds, sends back, or brings an older record or one of another connection | The service gets each request once, whole and in order, and the app its own answer or an error |
| Splits or joins records, waits, or chatters in between | Everything works |
| Cuts a first link at any of 174 places | The same link works again for the same app, and for no other |
| Cuts an upload short | The service can tell |
| Lets a crowd of strangers in, or never says that an app left | An app or a new link still gets in: 12 of 12 each from 170 ms away, against 7,000 strangers a second. Without the pass 0 of 44 |
| Pushes a new app out at the moment it is approved | The machine still says that it approved it, after a restart if it has to |
| Cuts an answer short, or restarts | The app gets an error, not half an answer, and connects again |
| Still lets in an app that was removed on the machine | The machine doesn't, and ends its open connections |
| Asks the service itself, or by CONNECT, with `only` | 403 |

### A relay that signs itself in

`scripts/t3-connect/dishonest.mjs` runs our T3 Code fork at 00558c9d on a linked machine, and a relay that uses nothing but its own daily signing key.

| T3 Code on the machine | What the relay got |
| --- | --- |
| As it is set up | A session with all rights, terminals, files and settings included. Nobody was asked |
| With "approve new devices" on | Nothing. A person at the machine has to say yes |
| With `--sealed only` | Nothing. The machine refuses before T3 Code hears of it |

### A real browser

Chromium 158 with the browser version of the app's end, a real relay and `tunnel-exit-node` with `--sealed only`. A stand-in took the place of CloudFront. The distance was simulated at 100 ms each way between CloudFront and the relay, on both sides, which makes about 430 ms from the browser to the machine and back.

| Middle of three runs | Today | Encrypted |
| --- | --- | --- |
| Open a machine: first answer and first live message | 1.74 s | 2.29 s |
| One small request | 0.44 s | 0.53 s |
| 24 small requests at once | 1.30 s | 0.44 s |
| A live message there and back | 0.43 s | 0.43 s |
| Download 4 MiB | 2.6 s | 1.3 s |
| A small request during that download | 0.59 s | 0.44 s |
| Upload 4 MiB | 1.8 s | 1.3 s |

One of the three encrypted small requests took 0.43 s and two took 0.53 s. With no distance, opening took 0.07 s in place of 0.05 s. The relay in this run already had the wider windows of the upload work, for both columns. A wrong key, an app that nobody let in and the relay's own request were each refused.

An earlier trial, before the machine's end was built, showed two more things. One connection stayed open for 11 minutes and carried 2,481 messages, none late or changed, while the tunnel changed its own data socket every five minutes. And one connection isn't enough: a small request waited 2.8 seconds behind a download, so apps use a second one for large transfers.

Post-quantum key exchange in the browser needed about 60 lines of our own to join two libraries. That part most needs a reviewer.

### Not tested

T3 Code itself over the encrypted connection, the Mac app, any phone, Safari and Firefox, the real AWS and Fly relays, lost packets and compression.

## How others do it

Every product here that keeps its relay blind either encrypts inside the connection, as recommended here, or keeps the certificate on the machine.

| Product | How | What it admits or leaves out |
| --- | --- | --- |
| [VS Code Remote Tunnels](https://code.visualstudio.com/docs/remote/tunnels) | SSH inside the tunnel | Its page describes no key check by the person. [Forwarded web ports](https://learn.microsoft.com/azure/developer/dev-tunnels/security) aren't end-to-end |
| [Happy](https://happy.engineering/docs/how-it-works), a phone app for coding agents | Encrypts messages, paired by QR code | [The operator still sees](https://github.com/slopus/happy/blob/main/PRIVACY.md) IDs, times and push tokens |
| [Claude Code Remote Control](https://code.claude.com/docs/en/remote-control.md) | TLS to Anthropic's servers, which keep the transcript while connected | Its page makes no end-to-end claim |
| [OpenTunnel](https://github.com/anomalyco/opentunnel) | Certificate on the machine, issued through the server | Anyone with the address gets in. Whoever controls the domain could get another certificate |
| [Tailscale Funnel](https://tailscale.com/docs/features/tailscale-funnel) | Certificate on the machine | [Hostnames become public](https://tailscale.com/kb/1153/enabling-https) |
| [Tailscale Tailnet Lock](https://tailscale.com/docs/features/tailnet-lock) | Your devices sign new ones, so Tailscale can't add any | You trust Tailscale the first time |
| [Home Assistant Cloud](https://nabucasa.com/config/remote) | Certificate on the machine | It says that it could issue another certificate and read everything |
| [ngrok](https://ngrok.com/docs/universal-gateway/tls-termination) | Certificate on the machine, as an option | By default ngrok reads the traffic |
| [Cloudflare](https://developers.cloudflare.com/ssl/keyless-ssl/configuration/cloudflare-tunnel/), which T3's own Connect uses | Ends TLS at its edge | So T3's own Connect isn't end-to-end either |
| [Syncthing relays](https://docs.syncthing.net/users/relaying.html) | TLS between devices that know each other's IDs | The relay sees addresses and amounts |
| [Signal](https://support.signal.org/hc/en-us/articles/360007060632-What-is-a-safety-number-and-why-do-I-see-that-it-changed) | Devices linked by QR code | Warns when a key changes. [Its install page](https://support.signal.org/hc/en-us/articles/360008216551-Installing-Signal) lists no web app |
| [WhatsApp Web](https://engineering.fb.com/2022/03/10/security/code-verify/) | Offers a browser extension that checks the page's code | The page alone can't prove itself |

## Sources

Read on 26 December 2026. The product pages are linked above.

- This repository at 398ad790: [architecture](architecture.md), [public addresses](public-services.md), [T3 Connect](t3-connect.md), [encrypted push](encrypted-push.md) and [CloudFront](cloudfront.md)
- Our T3 Code fork, branch `custom-t3-connect`: `docs/internals/06_t3-connect.md`, `CloudLink.ts`, `EnvironmentAuth.ts`, `relay.ts`
- [CloudFront ends and restarts TLS](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-https.html)
- [Mozilla on checking web app code](https://hacks.mozilla.org/2026/05/trustworthy-javascript-for-the-open-web/)
- [WebTransport and pinned certificates](https://developer.mozilla.org/en-US/docs/Web/API/WebTransport/WebTransport), and [which browsers have them](https://caniuse.com/mdn-api_webtransport_webtransport_options_servercertificatehashes_parameter)
- [Fly's prices](https://docs.fly.io/about/pricing) and [ZeroSSL's plans for 2027](https://zerossl.com/p/plans-2027)
- [Let's Encrypt's limits](https://letsencrypt.org/docs/rate-limits/) and [public logs](https://letsencrypt.org/docs/ct-logs/)
- [BREACH, on compressing secrets](https://www.breachattack.com/)
- [rustls's audit from 2020](https://cure53.de/pentest-report_rustls.pdf) by Cure53, which found no serious flaw but is older than the version used here
- [snow, the Noise library](https://github.com/mcginty/snow), which says it was never formally audited
