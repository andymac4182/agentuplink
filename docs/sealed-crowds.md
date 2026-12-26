# Places at the relay for apps that a machine knows

A design for E2EE-07, not built. [End-to-end encryption](end-to-end-encryption.md) says what sealed connections are.

## The problem

The relay carries 48 streams to one machine at once, and at most 32 of them for one address. An app needs one of the
48 before the machine can see that it knows this app. So whoever fills them keeps every app out, and an app that lost
its connection for a moment can't come back.

Measured on one computer, with a new connection of an approved app tried again and again:

| Who takes the places | `--sealed` | The app got in |
| --- | --- | --- |
| 2 addresses, each asks for sealed connections and says nothing, 200 a second | `on` | 19 of 19 |
| 8 addresses, 800 a second | `on` | 3 of 21 |
| 4 addresses, 300 a second | `only` | 10 of 14 |

Limits by address alone don't solve it. One customer often has 65,536 IPv6 networks of the size that the relay counts
as one address.

## The design: tickets

**The relay keeps 16 of the 48 for requests that show a ticket.** Everyone else shares the other 32. Only the machine
makes tickets, and only for apps that it let in.

1. The machine makes a random **door key** of 32 bytes and keeps it with its other keys. It tells the relay when it
   joins, in a new optional field of `EnrollRequest`. The relay keeps it with the machine's record, so that every relay
   of a deployment has it.
2. A **ticket** is `expiry || nonce || HMAC-SHA256(door key, "agentuplink-sealed-ticket-0\0" || expiry || nonce)`, with a
   nonce of 16 random bytes. It lasts 30 days.
3. An app gets eight new ones inside each sealed connection, with `welcome`. A link carries two, so that a new device
   can come in during an attack too.
4. An app shows one with its request, in `X-Sealed-Ticket`, and never the same one twice.
5. The relay checks it and looks nothing up. A good one gives a place among the 16, whatever the address. A bad one or
   none changes nothing: the request is treated as today.
6. Removing an app changes the door key, so that its tickets are worth nothing. The other apps get new ones when they
   next connect.

The 32 places that each tenant has to itself work the same way: at most 24 of them for requests without a ticket.
Otherwise a crowd at one of its machines takes them all, and a ticket is worth nothing on a busy relay.

## What it does and doesn't change

- **What the relay learns:** that a request comes from an app which was let in before. Not which one: it never saw the
  ticket being given, and no two are alike.
- **What a ticket opens:** nothing. The machine never looks at it, and an app still has to prove its key.
- **Who can misuse one:** the relay and what stands before it, which can refuse service anyway. And an approved app, which
  can take all 16. Its owner can remove it.
- **Not covered:** apps that connect without sealing, which stay among the 32. And a flood that fills the relay's network.
- **Compatible both ways:** a relay, a machine or an app that knows no tickets ignores them. Nothing released changes.

## Considered and not chosen

| Idea | Why not |
| --- | --- |
| Lower limits for each address | Addresses are cheap. It makes two into three or six |
| When full, let the longest there go | An app far away is the longest there as well, before it could show who it is. The machine had this fault |
| Let the relay check the pass of today | It would need each app's fingerprint, and could then tell the apps apart |
| Work for the app to do before it may come in | It costs a phone more than an attacker |
| Sign in at the relay first | Sealed connections are there so that nothing depends on whom the relay lets in |

## Building it

Some 150 lines in the relay (`share.rs`, enrolment), 100 in `tunnel-sealed`, and 40 in each app. In this order: the relay,
the machine, the apps, as each does nothing without the one before. It is done when:

- the app gets in every time in each row above, and with 32 addresses;
- a ticket that is made up, out of date, changed or from another machine gets no place among the 16;
- a removed app's tickets do nothing;
- no two requests of an app carry the same ticket;
- old and new relays, machines and apps work in every mix.
