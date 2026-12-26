# When a group call may go to another exit

A proposal. Nothing here is built, except where it says so.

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
  kill, so the count in the third column would go on growing after these 4 s.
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

## When it is certain that no service got the call

| Case | Why |
| --- | --- |
| **A. The open failed**, for whatever reason: the relay is known to be gone, no free connection or stream, a dial that failed or timed out, a stream or an envelope that could not be sent | Step 3 starts only after steps 1 and 2 reported success (`open_exchange`, then `forward_remote`). |
| **B. Only the envelope went**, and the owner has not answered | The request is still here. If the owner did get the envelope, it may have opened a stream at the exit, which ends without a head. |
| **C. The owner said that nothing ran**: not ready, changed, frozen for a rotation, no room, or its HTTP/3 "request rejected" | Our relays say so only before any handler sees the request. |

B exists today only for calls that waited for a place: these send the request
after the owner's answer (`RequestStart::Admitted`). All others are in the
next table after step 2.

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

**1. Pass over an exit whose relay is known to be gone.** The relay's own
table already says so when the call opens the link. If the choice looks there
first, the call never goes that way. Nothing is retried, because nothing was
tried. It covers nearly all of the "never sent" column.

**2. Move once in case A.** For the few calls that find out while they open:

- Only a call to a group. A call that names an exit stays with it.
- Once. If the second exit can't take it, the caller gets the first refusal.
- The next exit must have a free place now, and the call holds its old place
  until it has the new one. No limit is passed over.
- Grant, membership, service, token and owner are read again before the
  second open, as for calls that move today (`check_again`).
- The call's deadline stays. Time spent on the first exit counts.
- Never after an answer about permission or trust: unauthorized, forbidden, a
  peer that is not who it should be, or a relay that is itself not ready.

**3. Hold the request back while a link is in doubt.** When a peer has owed an
answer for more than 250 ms, a new call on that link sends the envelope alone
and waits for the owner. If the link then turns out silent, the call is case B
and moves as in 2. If it was only slow, the call lost one round trip. This is
for the "may have arrived" column: only calls from the first 250 to 500 ms
should stay there, by my estimate 15 to 30 instead of about 60. It needs a
look at the link before each call, which must cost next to nothing.

Order: 1 and 2 first, as one change. 3 only if a measurement confirms the
estimate, since it touches the path of every call between relays.

None of this helps while `tolerated_unreachable_peers` is 0, because then no
relay is known to be gone until 15 s have passed. Groups across relays should
set it to at least 1. Changing the default is a decision of its own: it also
decides when a relay calls itself ready.

Older relays need no change. All three are decisions of the entry relay, and
an older owner gets the same envelope and request as today.

## Tests before it may land

A service that counts each call by its id, and must never see one twice:

- the owner is killed at each step from 1 to 5, a thousand calls each;
- the owner's packets are held back, then let through after the call has
  moved: the late envelope must open nothing that reaches the service;
- every refusal in the lists above, one by one: moved, or not;
- the grant is withdrawn between the first and the second open: refused;
- every other exit is full: the first refusal, and no place left behind;
- a caller that hangs up while the call moves: no place left behind;
- uploads and WebSockets: the body is whole at the second exit;
- the run above, again: "never sent" at 0, and no more calls in "may have
  arrived" than now.
