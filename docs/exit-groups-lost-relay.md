# When a group call may go to another exit

The first of three steps is built. The second is off unless switched on, and
the third is an idea.

A call to an exit group can meet a member whose relay has just died. May it
then go to the next member, without any chance that a service gets it twice?

**Yes, as long as the relay that took the call has not begun to send the
caller's request.** From the first byte of the request on, no: a relay cannot
tell "never arrived" from "arrived, and the answer was lost".

## What is lost today

Three relays 0.5 ms apart there and back, one exit each, 150 calls a second
to the group for 8 s, callers at two relays, the third killed halfway. Failed
calls in the 4 s after that:

| `exit_groups` | `tolerated_unreachable_peers` | Never sent | May have arrived | Longest wait |
| --- | --- | --- | --- | --- |
| `"even"` | 0 (default) | 0 | 128 | 15 s |
| `"even"`, four runs | 1 | 134 to 149 | 57 to 67 | 1.3 s |
| `"local-first"` | 1 | 0 | 0 | none |

- With 0, calls to the dead relay wait for 15 s. They stop at 128 because each
  entry relay gives an exit 64 places by default. Once the waiting calls hold
  them all, the exit counts as full and is passed over.
- With 1, silence is noticed after a second (M7-C237). Each later call that
  picks the dead relay's exit is refused at once, and says `not_dispatched`.
  That goes on until the relay's claim on the exit ends, up to 30 s after the
  kill: 517 in the 12 s after it in one longer run. The first step ends this.
- One of the four runs also lost a call that had no answer after 5.5 s.
- `"local-first"` had no failure in this run, and 2 in each of two others with
  the default. Its callers have a local exit. Where they don't, it is exposed
  as `"even"` is.
- `main` before the group work loses the same 128, so this is not new.

## How a call goes to another relay

1. The entry relay finds or dials the link and opens a stream on it.
2. It sends the *envelope*: which service, whose token, which owner.
3. It sends the request: the head, then the body. Today this follows at once,
   without waiting for step 4, which saves a round trip.
4. The owner checks the envelope and admits or refuses the call. It opens a
   stream at the exit and passes the request on.
5. The exit calls the service once it has read a complete head.

The envelope holds nothing of the request, and an exit without a head has
nothing to call the service with (`serve` in `tunnel-http-bridge`'s
`device.rs` starts the handler from the decoded head only).

Relays never send each other a plain HTTP/1.1 request. The carriers named
`http1` and `http1-plain` are one long WebSocket with TLS and HTTP/2 inside, so
every call is a stream of HTTP/3 or HTTP/2.

## When it is certain that no service got the call

| Case | Why |
| --- | --- |
| **A. The open failed**, for whatever reason: the relay is known to be gone, no free connection or stream, a dial that failed or timed out, a stream or an envelope that could not be sent | Step 3 starts only after steps 1 and 2 reported success (`open_exchange`, then `forward_remote`). |
| **B. Only the envelope went**, and the owner has not answered | The request is still here. If the owner did get the envelope, it may have opened a stream at the exit, which ends without a head. |
| **C. The owner relay said that nothing ran**: not ready, changed, frozen for a rotation, no room | It says so in the head of its *own* answer on the stream between the relays, under a header of its own, before it opens anything at the exit. What an exit or a service answers never gets there: it travels as records inside the body of an accepted stream, so a service's `503` can't be taken for this. |

B exists today only for calls that waited for a place: these send the request
after the owner's answer (`RequestStart::Admitted`). All others are in the
next table after step 2.

In case C a call may follow a moving exit to another relay (M7-C238).
With both `rolling-update` and `exit_group_move`, a group call can first
try a free sibling on an explicit owner change or recovery refusal. A call
sent with its envelope needs the owner's non-dispatch proof and its entire
body back. The same one-move limit covers this and cases A and B. With
no free sibling, the original movement wait still applies. Rechecking
grants, the caller, readiness and ownership uses the original deadline.
Rotation freezes, permission failures and ambiguous outcomes do not qualify.

A stream that is refused below
the relays' own answer (`H3_REQUEST_REJECTED`, `REFUSED_STREAM`, a GOAWAY) is
certain by its protocol, but once the request has begun to go out this page
doesn't use it: the caller gets a refusal.

**A and B hold only without early data** (0-RTT). Early data can reach the owner
before the handshake that then fails, and anyone on the path can send it a
second time. No link between relays has it: both sides turn off session
tickets, without which there is none, and early data itself.
`no_link_between_relays_can_carry_early_data` fails when either comes back.
Whoever wants it on must take those links out of "move once" first.

A must be decided by *where* the failure happened, not by its kind. The same
`Timeout` can come from a dial, when nothing was sent, or from waiting for an
answer, when everything was. Today both tell the caller `unknown`. With A
known, the first can say `not_dispatched`.

## When it is not certain

| Case | Why |
| --- | --- |
| **The request began to go out**, even one byte, and no answer came | Handing bytes to the link is not sending them, but nothing tells us that they were *not* sent. |
| The link never acknowledged those bytes | The dead relay may have passed them on, and died before its acknowledgement got here. |
| The link broke or was reset for another reason than "rejected" | Same. |
| The owner admitted the call and then went silent | The exit may be working on it. |
| It is a `GET` | A relay can't know that a service's `GET` changes nothing. The caller may, and can ask again. |

These calls keep today's answer: `503 PEER_UNAVAILABLE`, `execution: unknown`.

## Proposal

**1. Pass over an exit whose relay is known to be gone** (built). The relay's
own table already says so when a call opens the link. The choice now looks
there first, for each call and also with a kept list, so the call never goes
that way. Nothing is retried, because nothing was tried. The exit is back in
turn with the first probe that its relay answers. Such an exit is still chosen
when there is no other that is connected, so that the caller hears the same
answer as before. A call waits for a full exit that can be reached rather than
go to one that can't.

The same run with it: 0 never sent, and 64 to 67 that may have arrived, all
within 1.5 s of the kill (four runs, one of them 12 s longer and one with a kept
list). One run lost one more call halfway through its answer.

**2. Move once in cases A and B** (built, `exit_group_move`, off by default). For
the few calls that find out while they open:

- Only a call to a group. A call that names an exit stays with it.
- Once. If no other exit has a place, the caller gets the first refusal. If the
  second open fails too, the caller gets that one.
- The next exit must have a free place now, and the call holds its old place
  until it has the new one. No limit is passed over.
- Grant, membership, service, token and owner are read again before the
  second open, as for calls that move today (`check_again`).
- The call's deadline stays. Time spent on the first exit counts.
- Never after an answer about permission or trust: unauthorized, forbidden, a
  peer that is not who it should be, or a relay that is itself not ready. Only
  a short list of failures lets a call move, and anything new is not on it.

**3. Hold the request back while a link is in doubt.** When a peer has owed an
answer for more than 250 ms, a new call on that link sends the envelope alone
and waits for the owner. If the link then turns out silent, the call is case B
and moves as in 2. If it was only slow, the call lost one round trip. This is
for the "may have arrived" column: only calls from the first 250 to 500 ms
should stay there, by my estimate 15 to 30 instead of about 60. It needs a
look at the link before each call, which must cost next to nothing.

3 comes only if a measurement confirms the
estimate, since it touches the path of every call between relays.

None of this helps while `tolerated_unreachable_peers` is 0, because then no
relay is known to be gone until 15 s have passed. Groups across relays should
set it to at least 1. Changing the default is a decision of its own: it also
decides when a relay calls itself ready.

Older relays need no change. All three are decisions of the entry relay, and
an older owner gets the same envelope and request as today.

## Tests

Those of the second step are in `peer_exit_group_tests.rs`, between two relays
over a real link: a call whose way failed arrives once at the other exit; one
whose envelope alone went does too; one that has begun to go out stays, also
when the owner says "request rejected"; a call that names its exit stays; and a
call moves only where it may go now, so not with a withdrawn grant, not to a full
exit, and not from a relay that is itself not ready. No place or permit is left
behind in any of them.

Two more guard rules of step 2 and of the kept list: a call moves only once,
also when the second way fails as well, and a kept list belongs to one caller.
Each fails when its rule is taken out.

**Runs that count every call.** The service gets each call's number and counts
how often it arrives, also when only its head does. Real programs, 150 calls a
second for 8 s, about 1,200 calls a run. To make many calls run into the dead
relay, one relay program was built without step 1:

| The third relay, halfway | `exit_group_move` | Never sent | May have arrived | Arrived twice |
| --- | --- | --- | --- | --- |
| is killed | off | 133 | 67 | 0 |
| is killed | on | 0 | 63 | 0 |
| is killed, 100 KB uploads, callers leave after 1 s | on | 0 | 49, and 14 left | 0 |
| stands still for 2.5 s, then goes on | on | 0 | 70 | 0 |
| the same with 100 KB uploads, callers leave after 1 s | on | 0 | 41, and 9 left | 0 |
| is killed, 400 calls a second for 6 s | on | 0 | 128 of 2,384 | 0 |

With step 1 as built, few calls are left to move. Those runs had none twice
either. A relay that is killed under `peer_transport = "http2"` costs 0 to 2
calls in all, since its host closes the connections at once.

No service got a body whose length was not the one its caller sent.

Still to do before it may be switched on:

- the owner is killed at each step from 1 to 5, a thousand calls each;
- a caller that hangs up while the call moves: no place left behind;
- WebSockets that are opened while the relay goes away.
