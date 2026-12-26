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
2. A **ticket** is 16 bytes: `day || random || MAC`. `day` is the last day it is good, as two bytes counted from 1970.
   `random` is four bytes. `MAC` is the first ten bytes of
   `HMAC-SHA256(door key, "agentuplink-sealed-ticket-0\0" || day || random)`.
3. An app gets eight new ones inside each sealed connection, with `welcome`. They are good for 30 days.
4. The first 16 of a link's 32 secret bytes are a ticket too, so that a new device can come in during an attack. Links
   look as before. The relay may see that half. The other half is never the relay's to know, and at 128 bits nobody
   guesses it.
5. An app asks without a ticket first. Only when the relay answers `busy` does it ask again, with a ticket in
   `X-Sealed-Ticket`, and never with the same one twice. The one of a link can be shown again for as long as the link
   lasts.
6. The relay checks it against the door key and takes it off the request. A bad one or none changes nothing.
7. Removing an app changes the door key. The relay hears of that within seconds, and tickets from before are worth
   nothing. The other apps get new ones when they next connect.

### Whose place is taken back

Never that of an app with a ticket. Of the others at the same machine, first a client that keeps the service waiting for
too long ([public-services.md](public-services.md#when-no-place-is-left)), then one of a site that has four places or
more, then whoever came last. Whoever loses a place gets 503 `busy`, or sees the connection end.

The same goes for the other limits that a crowd can fill. Of the account's 128, a stranger at any machine of that account
goes. Of what is kept for each tenant, at most 32, a quarter is lent in the same way to that tenant. Nobody loses a place
to an app of another tenant.

## What it does and doesn't change

- **What the relay learns:** that a request comes from an app or a link that the machine knows, and only while the machine
  is full. Not which one: it never saw the ticket being given, no two are alike, and a day says little about when.
- **What a ticket opens:** nothing. The machine never looks at it, and an app still has to prove its key.
- **Who can misuse one:** the relay and what stands before it, which can refuse service anyway. And an approved app, which
  can take all 16. Its owner can remove it.
- **Not covered:** apps that connect without sealing. And a flood that fills the relay's network.
- **Compatible both ways:** a relay, a machine or an app that knows no tickets ignores them. Nothing released changes.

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
