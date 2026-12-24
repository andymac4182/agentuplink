# Cold data connections on a distant link

Status: **a decision for the owner.** Nothing here is built. Tracked as
[M6-C824](tasks.md).

## The problem

A new connection starts slowly and speeds up over several round trips. At a
200 ms round trip that takes seconds. Until then each call holds one of the
exit's 256 slots for seconds instead of about 0.2 s. At 1,050 calls/s the slots
run out and the relay answers `429 ADMISSION_LIMIT`, before it dispatches the
call.

It happens when:

- an exit or a caller connects and gets full load at once
- a scheduled rotation moves full load to a new data connection, every 300 s

[The measurements](http-distance.md#packet-delay-on-both-legs) show both. The
rotation case rests on one run.

## What works today

- Raise the load gradually, and retry on `429` after `Retry-After`.
- Put two or more exits in a group. The relay tries another permitted exit
  when one has no free slot. We have not measured this at 1,000 calls/s.

## Option A: wait briefly before refusing

When an exit is full, hold the call for up to about one second, then refuse
as today.

- **Helps:** cold starts, rotations and the occasional refusal at a steady rate.
- **Costs:** a full exit adds up to a second before the caller learns it.
- **Risk:** a waiting call holds a relay-wide permit. The profile has 512, so
  one busy exit with 256 calls running and 256 waiting would lock out every
  other tenant. The queue needs its own small limit per exit and per tenant.
- **Also needed:** recheck the grant after the wait, keep turns fair within a
  group, and drop the wait if the caller leaves.

## Option B: warm the replacement connection first

Send padding on the new data connection before the switch, so that it is
already fast.

- **Helps:** rotations only.
- **Costs:** several MiB of extra traffic per rotation, in each direction.
- **Risk:** it changes the wire protocol, which today forbids sequenced frames
  on a candidate before the switch. Both ends must negotiate it. The overlap
  of the two data connections also lasts longer.

## Recommendation

Build option A first, with a small limit per exit. It covers all three cases
and does not change the wire protocol. Measure a rotation at full load again,
and build option B only if calls are still refused.
