# Places at the relay for apps that a machine knows

How E2EE-07 works. [End-to-end encryption](end-to-end-encryption.md) says what sealed connections are. Nobody outside
the project has reviewed either.

## The problem

The relay carries 48 streams to one machine at once, and at most 32 of them for one address. An app needs one of the
48 before the machine can see that it knows this app. So whoever fills them keeps every app out, and an app that lost
its connection for a moment can't come back.

Limits by address alone don't solve it. One customer often has 65,536 IPv6 networks of the size that the relay counts
as one address.

## Tickets

**Up to 16 of the 48 are for apps that show a ticket.** Only the machine makes tickets, and only for apps that it let in
and for its links. The 16 are lent to everyone else until such an app comes. Then it gets its place at once, and one
stranger's exchange ends for it.

1. The machine makes a random **door key** of 32 bytes and keeps it with its other keys. It tells the relay with
   `PUT /agentuplink/connectors/{tunnel_id}/door-key`, under its connector token, when it connects, when the key
   changes and once a week. The relay keeps it for 60 days, where every relay of a deployment finds it. It is no part of
   joining, because joining again ends what is open.
2. A **ticket** is 16 bytes: `day || random || mark || MAC`. `day` is the last day it is good, as two bytes counted from
   1970. `random` is two bytes. `mark` is the first two bytes of an HMAC over them, under a key for each app that only the
   machine has, so to everyone else it is random too. `MAC` is the first ten bytes of
   `HMAC-SHA256(door key, "agentuplink-sealed-ticket-0\0" || day || random || mark)`.
3. An app gets eight new ones inside each sealed connection, with `welcome`. They are good for 30 days.
4. The first 16 of a link's 32 secret bytes are a ticket too, so that a new device can come in during an attack. Links
   look as before. The relay may see that half, and [the other half is enough alone](#what-is-left-of-a-links-secret).
5. An app asks without a ticket first. Only when the relay answers `busy` does it ask again, with a ticket in
   `X-Sealed-Ticket`, and never with the same one twice. The one of a link can be shown again for as long as the link
   lasts.
6. The relay checks it against the door key and takes it off the request. A bad one or none changes nothing.
7. **One ticket is worth two places at once** at most, of the 16. An app shows each once, and a link's may be shown again
   while the relay still counts a broken connection. More with the same ticket are strangers like any other.
8. **Removing an app takes back its tickets, and nobody else's.** The machine tells the relay the removed app's mark key,
   with the door key, within seconds. The relay then knows that app's tickets by their marks and refuses them, for as long
   as they would be good. An app that is away meanwhile keeps its own, and comes in with them. Only after 64 removals
   within 32 days does the machine change the door key, and then each app needs to come in once for new tickets.

### Whose place is taken back

Never that of an app with a ticket. Of the others at the same machine, first a client that keeps the service waiting for
too long ([public-services.md](public-services.md#when-no-place-is-left)), then one of a site that has four places or
more, then whoever came last. Whoever loses a place gets 503 `busy`, or sees the connection end.

The same goes for the other limits that a crowd can fill. Of the account's 128, a stranger at any machine of that account
goes. Of what is kept for each tenant, at most 32, a quarter is lent in the same way to that tenant. Nobody loses a place
to an app of another tenant.

## What is left of a link's secret

**128 bits that the relay can't know.** A link's secret is 256 bits, and all of them have to be right.

| Bits | What | Who can know them |
| --- | --- | --- |
| 1 to 128 | The ticket | The relay. It has the door key, so count all of them as known, also when the link was never used |
| 129 to 256 | From the system's random numbers | The machine, and whoever has the link |

- **The ticket doesn't help to guess the rest.** The two halves are drawn apart: the machine fills the second from the
  random generator and calculates nothing from it. The ticket's MAC covers only its own day and random bytes. So with the
  ticket known, each of the 2^128 second halves is as likely as before.
- **Guesses can't be tried in quiet.** The machine keeps the SHA-256 of a link's secret and sends it to nobody. Each guess
  is a sealed connection to the machine, for a link that works once and for ten minutes. At a million a second for all ten
  minutes, the chance is about 1 in 5 x 10^29.
- **It stays so.** The machine doesn't compile if the ticket ever leaves fewer than 128 bits.

## What it does and doesn't change

- **What the relay learns:** that a request comes from an app or a link that the machine knows, and only while the machine
  is full. Not which one. It never saw the ticket being given, and each says something else.
- **What the relay can still link:** two visits of one app by what it sees without tickets as well, such as the network
  address and the times. By tickets only this: the day in a ticket says on which day the app got it, so at a machine that
  few apps used that day it narrows the choice. A link's ticket is the same each time, for the minutes that a link lasts.
  And once an app is removed, the relay can tell which of the tickets it saw were that app's.
- **What a ticket opens:** nothing. The machine never looks at it, and an app still has to prove its key.
- **Who can misuse one:** the relay and what stands before it, which can refuse service anyway. And an approved app, which
  can take all 16. Its owner can remove it.
- **Not covered:** apps that connect without sealing ([a design for those signed in](#an-app-that-is-signed-in-but-not-sealed)).
  And a flood that fills the relay's network.
- **Compatible both ways:** a relay, a machine or an app that knows no tickets ignores them. Nothing released changes.

## An app that is signed in but not sealed

**A design; nothing of it is built.** It needs no change in T3 Code. When an app signed in through T3 Connect can't get back
to its machine with what it has, it asks the server for new access (`/v1/environments/{id}/connect`). It signs that request
with its own key (DPoP, RFC 9449), and the server checks the signature and that the machine is that user's. That request
goes to the server and not to the machine, and the server's own call to the machine doesn't count among the 48. So it works
while the machine is full, and it is the ticket.

1. When `/connect` succeeds, the server notes the network address it came from (IPv4, or the /64 of IPv6) for that machine,
   for a day. At most eight for a user and machine, the newest stay. Unlinking the machine removes them.
2. Only when the machine is full, the relay looks up the address of a new request. If it is noted, the request gets a lent
   place, as with a ticket. The 16 stay 16 for both kinds together, and at most eight of them go to addresses, so that
   tickets always find some.

**Why the address and not the signature on each request.** The app's later requests carry one too, so the relay could check
those. But not all do: a browser first asks whether it may send such headers (`OPTIONS`), and the app reads the machine's
description, both unsigned, and it waits for both. The signature alone would let in half of what it needs.

- **What it costs:** whoever shares the app's address comes in as well, such as an office or a phone network. An attacker
  there can take those eight.
- **What it doesn't help:** visitors who aren't signed in, apps paired with a code or a link alone, a web page loaded from
  the machine itself before any sign-in, and an app that reaches the server and the machine from two different addresses.
- **What the server keeps that it didn't:** which address used which machine, for a day. It should be kept only as a keyed
  hash.
- **To try before building:** the real app's way back with 48 places taken, once with a kept sign-in and once without; and
  how often a computer with IPv4 and IPv6 uses one for the server and the other for the machine.

## Measured

With T3 Code itself on one computer on December 27, 2026, the version before beside this one. Strangers from 32 addresses
held every place of the machine.

| | Before | With tickets |
| --- | --- | --- |
| The encrypted desktop app, after the relay restarted in the middle of it | never came back in 45 s | back after 3.6 s |
| An ordinary, unencrypted one, after the same | never came back in 45 s | never came back in 45 s |

And a machine that is only busy, with 40 other encrypted apps and then 16 more, which is more than there are places:

| | Before | With tickets |
| --- | --- | --- |
| An ordinary desktop app that was open | never lost its connection | never lost its connection |
| New visits, one after the other for 30 s | 22 of 61 refused | 22 of 58 refused |

## Considered and not chosen

| Idea | Why not |
| --- | --- |
| Keep the 16 empty for such apps | Everyone else would have 32 places in place of 48, also where nobody attacks |
| Show a ticket with every request | An app would use its eight up while its machine is away, and tell the relay more than it needs |
| Lower limits for each address | Addresses are cheap. It makes two into three or six |
| When full, let the longest there go | An app far away is the longest there as well, before it could show who it is. The machine had this fault |
| Let the relay check the pass of today | It would need each app's fingerprint, and could then tell the apps apart |
| Work for the app to do before it may come in | It costs a phone more than an attacker |
| Sign in at the relay first | Sealed connections are there so that nothing depends on whom the relay lets in |

`tests/public/tickets.rs` has the crowds, the bad tickets and a removed app's, on both of the relay's paths.
