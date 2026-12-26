# When the network between relays is bad

What three real relays do when one link between them is cut, frozen, lossy or narrow, measured on 2026-12-26 (M7-C240 to M7-C243). The links between exits and relays are in [long-distance-links.md](long-distance-links.md), and the transports in [relay-mesh-http.md](relay-mesh-http.md).

## What happens now

The same over HTTP/3, HTTP/2 and HTTP/1.1:

| The link | Calls over it | All other calls |
| --- | --- | --- |
| cut for 12 s, both ways | fail within 1.6 s, then at once; back 0.2 to 0.7 s after the cut ends | none failed |
| cut for 2 s, every 5 s | 36 to 60% answered, where the link was good 53% of the time; back 0.3 s after each cut over HTTP/3, and after 0.5 to 2 s over TCP | none failed |
| loses 5% in spells of about 0.2 s | 94% answered | none failed |
| drops all UDP, with `["http3", "http2"]` as transports | go over HTTP/2 after 2.4 s | none failed |
| one of three relays crashes | fail at once, for 25 to 30 s, until its exits have moved | none failed |
| one of two relays crashes | the same | none failed |
| one relay frozen for 2 or 6 s | those the frozen relay still answers wait for it; the others fail within 1.7 s, then at once | none failed between the other two |

Before these changes, over HTTP/2, a call on a dead link waited up to 15 s, and the link stayed out of use for up to 12 s after it worked again.

**With `tolerated_unreachable_peers = 0`, the default until M7-C243, one bad link or one frozen relay stops the healthy relays too.** A relay frozen for 25 s made the two others refuse everything, also for their own exits, for about 15 of those seconds. A link cut for 12 s made both its ends refuse everything for 3 to 5 s, and for 2 to 3 s more after it was mended. After a crash, the calls for the healthy relays' own exits failed for 12 s in a group of three and for 19 s in a group of two.

There is no way round a bad link: a request goes to its owner in one hop or fails ([cluster.md](cluster.md)). It is never sent twice, and an exit keeps its owner until that one's lease ends.

## What stopping the whole group protected

A relay used to refuse everything as soon as one running relay did not answer. That guards against a group that splits in two halves which both think they are right. These runs look for that harm with the setting on, on real relays. Each kept asking all relays for all exits, read the owner of each exit from Redis every 40 ms, and compared it with what each exit's origin had served.

| What happens | What was seen |
| --- | --- |
| A relay is cut off from both others, but not from Redis, for 25 s | it stops within 2 s, the others serve on, its exits stay its own |
| Two relays are cut off from each other for 20 s | each serves its own exits and refuses calls for the other's |
| Two relays, both alive, cannot reach each other: both ways, one way, or in turns every few seconds. Copies of two machines ask both relays at once, and five machines are revoked in the middle | each copied machine keeps the relay that owned it, its copy at the other never gets in, and no revoked machine is served again |
| The same, and one of the two also loses Redis, or freezes, for 38 s | the copy at the other relay gets in when the lease has ended, and the first one is not served again when its relay comes back |
| A relay is cut off from Redis, but not from the others, for 45 s | it can authorize nothing and serves nothing from the start, and says so after 6 s; its exits are at the others after 25 to 28 s, and no other call failed |
| A relay and two of its machines freeze for 40 to 45 s, copies of the machines connect elsewhere, then all wake up | the woken relay served none of these machines' calls, and the copies kept them |
| The same, with Redis cut off when it wakes | the same |
| The same on a suspended computer, whose clocks stood still, with and without Redis | the same; it says it is not ready until its clock is right |
| Six machines are revoked while a relay is cut off from the others, or from Redis | no call was served for any of them after the revocation |
| A relay comes back with a new key, or at a new address with a new key, during the cut, after its machines moved | it serves only what it owns then, and the others stay ready throughout |

In none of the 33 runs, about 241,000 served calls, did an exit serve a call that came through a relay that was not its owner. No call was served twice, and none that was served was reported as not sent. Three things see to that, and none of them asks whether a peer answers:

- Redis holds one owner for each exit. Every write compares the whole owner token, so a relay that lost an exit cannot renew it.
- Every call is authorized in Redis, which also names the owner, before it is sent to an exit. A relay without Redis sends none.
- An owner counts its lease from before it asked for it and stops before it ends.

So the rule protected nothing that these do not. It did keep callers away from a relay that could have reached few exits, and that part stays: a relay that misses more relays than it reaches still stops.

## How a link comes back

- Silence is noticed after a second on every transport, at both ends. Over TCP a relay asks with an HTTP/2 PING as soon as something was sent and nothing came back.
- A route that failed is tried again after 0.1 s and then about once a second, each route by itself.
- Packets that went unanswered are sent again after longer and longer waits, so an old connection can learn seconds late that its path works. Each try therefore makes a new connection beside the silent one, and whichever hears from the peer first is used. What the old one carries stays on it.
- A try takes at most 1.5 s, so that none is stuck waiting to send its handshake again. Every fourth may take 5 s, for a peer that is far or busy.

The log names the bad link, once when it stops and once when it works again:

```text
WARN the link to a relay peer does not work node_id=relay-b error=peer stopped answering
INFO the link to a relay peer works again node_id=relay-b
```

## Loss on near links

One transfer at a time, in MB/s, on one 4-core machine that ran both relays and the link, so the figures without loss are the machine's limit and not the network's. One run of 2 s each.

| There and back, loss | HTTP/3, CUBIC | HTTP/3, BBR | HTTP/2, CUBIC | HTTP/2, BBR |
| --- | ---: | ---: | ---: | ---: |
| 1 ms, none | 91 | 32 | 186 | 181 |
| 1 ms, 0.01% | 101 | 32 | 121 | 181 |
| 1 ms, 0.1% | 35 | 33 | 55 | 208 |
| 1 ms, 1% | 11 | 26 | 9 | 97 |
| 1 ms, 5% | 4 | 12 | 1 | 36 |
| 5 ms, none | 41 | 9 | 67 | 67 |
| 5 ms, 0.1% | 10 | 9 | 9 | 55 |
| 5 ms, 1% | 3 | 8 | 3 | 35 |

Small calls beside two transfers, median in ms: at 1 ms and 1% loss 6.6 over HTTP/3 with CUBIC, 100 over HTTP/2 with CUBIC and 7 over HTTP/2 with BBR. At 5 ms and 5% it was 26, 1,637 and 33. HTTP/2 puts all calls on one TCP connection, so one lost packet holds up all of them; over HTTP/3 only the call it belonged to waits.

Loss in one direction only slows what is sent that way: with 1% on the way of the requests, answers came at full speed.

`peer_congestion = "bbr"` is off by default. Two things speak against turning it on everywhere:

- Over HTTP/3 a single transfer is slower with it on a link without loss: 9 against 46 MB/s at 5 ms, 38 against 162 at 1 ms. It carries about 46 KB in each round trip, and four transfers carry four times that.
- It takes room from others on a full link. Beside one CUBIC transfer on a link of 400 Mbit/s it got 33 of 49 MB/s with a queue of 10 ms, no more than CUBIC took, but 34 of 38 with a queue of 1 ms, and 31 of 32 at 5 ms there and back.

## Packets that are too large

- **UDP.** When a path begins to drop packets over 1,300 bytes, HTTP/3 finds out by itself: no call failed, and the slowest took 90 ms. A path that does not carry 1,200 bytes carries no QUIC at all.
- **TCP.** When a path drops large packets and no router says so, a connection over HTTP/2 or HTTP/1.1 stops, and new ones do not get through their handshake. The link stays out of use until the path is repaired. Linux finds the size by itself with `net.ipv4.tcp_mtu_probing = 1` on the hosts, which is off by default: with it the link worked again after 6 s.

## Not measured

- Which answer is right for a call that reaches a relay in the 3 s after it noticed that Redis is gone. It is refused before anything is sent to an exit, but the caller is told `unknown`, so it cannot know that it may ask again.
- Links of 10 Gbit/s. These runs show what faults do, not how fast a link can be.
- Loss and delay on real AWS links.

## Run it

[`scripts/relay-faults.py`](../scripts/relay-faults.py) starts three relays with exits, plays faults on the link between two of them, and prints how the calls went. With `--owners` it also checks every served call against the owner in Redis, and fails if one had another. `--split` is the test for two relays that both live but cannot reach each other: it fails unless each serves its own exits throughout, refuses the other's within 0.25 s from 2 s after the cut, as `not_dispatched`, and serves everything again 2 s after the link is back. It passes over HTTP/3, HTTP/2 and HTTP/1.1, and fails with `--tolerate 0`. It needs Linux and root, and installs nothing. [`scripts/relay-link.c`](../scripts/relay-link.c) is the bad link.
