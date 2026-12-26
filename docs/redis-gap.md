# Design: ride out a short Redis gap (T3C-60)

Status: proposed, not built. Decisions for the owner are at the end.

A restart of Redis takes a fraction of a second, but it can cut off apps and
machines. Two reads of Redis are to blame, and either one is enough:

- **Each open stream** renews its permission about every second. One failed
  read ends the stream.
- **Each machine's session** is checked every 0.5 to 2 seconds. One failed
  check ends the session and every stream in it.

This design repeats both reads for a short, fixed time. **No permission and no
lease lasts longer than it does now.** Streams then survive a gap of up to
about 1 second, and sessions one of about 3 to 4 seconds.

It covers single relays, not clusters. After a restart it only helps with
`redis_restart_continuity_seconds` set. Without it the relay refuses a
restarted Redis (`run_changed`), and sessions end as they do now.

## What was measured

- The limits test (T3C-56) restarted Redis 15 times. At least one of two apps
  was cut off in 8 of them, and came back in at most 8.3 s.
- Ten restarts of an empty Redis on the same Mac took 151 to 181 ms each. The
  tracker called the gap "a second", which was a guess and too long.

**Not known: which of the two reads cut the apps off.** The relay's log showed
sessions ended by a failed check. Nobody counted streams that ended alone.
Counting both is the first step of the build.

## Part 1: streams

The exit asks for a fresh permission 0.5 to 0.9 s after the last one for HTTP,
and 1.5 s before it runs out for others. A permission lasts 2 s by default.
The relay reads the grant, the owner and the device in one step. If that read
fails, it refuses, and the stream ends (`invalidate_stream_challenge`).

**Change:** if a *renewal* gets no answer, the relay reads again every 100 ms
until the first of these, and then refuses as now:

- the end of the permission the stream already has;
- the end of the window of this request for a new one, which started when the
  request arrived.

Neither moves. For HTTP that leaves about 1.1 to 1.5 s, less the time to
reconnect. Each try is a new read and is judged like the first. A refusal ends
the stream at once. The first permission of a new stream is not repeated: that
request fails as now, `not_dispatched`.

This needs no change in the exit, so released connectors gain from it too.

## Part 2: sessions

A check that gets **no answer** puts the session on hold. A check that gets
**a refusal** ends it, as now.

| Failure | Meaning | Session |
| --- | --- | --- |
| Connection refused or lost, or no reply in time | no answer | hold |
| Redis says `LOADING` (reading its file after a restart) | no answer | hold |
| Renewal sent, its answer lost or unreadable | the lease may be longer than we think | hold; the old lease time counts |
| `run_changed`, `continuity`, `persistence`, `unbound` | not proven to be our Redis | end |
| Device, credential, owner, node fence or incarnation differs | refused | end |
| Any other error | not understood | end |

`LOADING` needs a category of its own. Today it counts as `redis_backend`,
together with errors that must end the session. Part 1 uses the same table.

### How long

A hold ends at the earliest of:

1. **5 seconds after the last confirmed identity read was sent.**
   [cluster.md](cluster.md) sets this limit for using an old grant when Redis
   cannot be read. Here it also applies to the device.
2. **The owner lease minus its 9 s safety margin**, from when the last
   successful renewal was *sent*.
3. **The expiry of the device's credential**, by the relay's clock.

Failed tries never move these times. With the default 30 s lease the first
limit normally decides. With the shortest (18 s, safe for 9 s) the second can
leave less than 3 s.

Both send times are new. `last_lease_renewal` is set when the whole check
returns, which can be seconds later. A new session takes them from the reads
and the claim of its registration.

The 5 s count for a session once its check has failed. A check that is still
waiting for a silent Redis takes up to 2 s for each read, 4 s with a renewal.
If the limit has passed when it returns, the session ends at once. So with a
silent Redis a session can go unconfirmed for about 6 s, as it can today. The
second limit must hold in **every** state; today no tick checks it for an
ordinary session.

### What a held session may do

| Work | During the hold |
| --- | --- |
| Open streams | go on for as long as part 1 allows |
| New requests, streams and group choices | refused, `AUTHORITY_UNAVAILABLE`, `not_dispatched` |
| A scheduled rotation that falls due | waits; it is held back before `start_rotation`, also on the refill path |
| A connector's `ROTATE_REQUEST` | not started, and the session stays; the build must choose an answer that released connectors retry |
| A running rotation or recovery | goes on under its own deadlines |
| Attaching a data connection | needs Redis itself, so it fails in the gap and that attempt is lost |
| Loss of the data connection | normal recovery starts |
| Loss of the control connection, or shutdown | session ends |
| Lease renewal | none until the session is confirmed |

### How it ends

The relay reads the device, then the owner. The session goes on only if all of
these hold, which `Confirmation::validate` already checks for idle sessions:

- same device, owner user, credential, key and version, all active;
- the exact same owner token and epoch;
- a lease that is still outside the safety margin.

It also checks that the node is not fenced. The lease read back can shorten
the local lease, never extend it, unless it settles a renewal whose answer was
lost. An answer after the limit ends the session.

### State

`LeaseMaintenance` gets two states. `Hold` carries the fixed deadline and the
lost renewal, if there is one.

| From | Event | To |
| --- | --- | --- |
| `RoundInFlight` | no answer, before the deadline | `Held(hold)` |
| `RoundInFlight` | no answer, deadline passed | session ends |
| `Held(hold)` | a try starts | `Confirming(hold)` |
| `Confirming(hold)` | no answer | `Held(hold)` |
| `Confirming(hold)` | confirmed in time | `Idle` |
| `Confirming(hold)` | refused | session ends |
| `Held` or `Confirming` | deadline passed | session ends |

- On a single relay these replace `RecheckingIdentity` and `OutcomeUnknown`.
  Otherwise the idle recheck would end a session after 2 s, before a hold
  starts. Clusters keep both old states.
- Both new states block admission, fail `only_authority_due` and stay out of
  the ordinary check queue. Otherwise the tick would skip their deadline.
- The deadline gets its own wake-up, as handshakes have. With only the 500 ms
  tick the limit would really be 5.5 s.

### Many machines

The actor keeps one more value: whether the last answer from Redis was a
failure. Any failed check sets it, and any answered check clears it.

- While it is set, **one** held session at a time is tried, at most every
  100 ms. The tries do not take the 64 slots of ordinary checks.
- Once it clears, all held sessions are queued, earliest deadline first, ahead
  of ordinary checks.

A confirmation is two reads, so 20,000 held sessions are 40,000 reads, on top
of the repeated renewals of part 1. That may not fit in the time left. Those
that miss it reconnect, as today. If the load test shows many do, both reads go
into one script.

### What operators see

- One log line when a gap starts and one when it ends, with counts of held,
  confirmed and ended sessions and of streams kept and ended.
- Metrics for the same counts.
- A session that ends at the limit still says `AUTHORITY_UNAVAILABLE`.

## Why this is safe

- **No second owner.** The lease in Redis still names this session. Another
  relay is refused `OWNER_BUSY` until it expires, and we stop 9 s before that.
- **A replaced relay process.** A new process with the same node id can take
  the device over at once. The old session can then live beside it until the
  hold ends. Its device has normally left it by then.
- **Revocation.** While Redis is down for everyone, nobody can revoke anything.
  If only this relay has lost Redis, a revoked device keeps its session for up
  to 5 s after its last check, where a fast failure ends it within about 2 s
  today. Its open streams still end within the 2 s they have now.
- **A Redis with old data.** The connection proves the restart before any read
  runs on it. A Redis that fails the proof ends the session.

## Not covered

- **Clusters.** They never accept a restarted Redis, so this could only help
  with a lost connection, and it needs its own proof with several relays.
- **Longer gaps.** Streams end after about 1 s, sessions after 3 to 4 s, and
  both come back as now. A longer time for streams needs a longer permission
  and a connector that renews it earlier.
- **New requests in the gap.** They fail as they do now.

## Two weaknesses found on the way

Both exist today. They are read from the code, not reproduced.

1. After a lost renewal whose identity read succeeded, the relay repeats only
   the owner read, for up to the full lease, with no safety margin and no new
   identity read. Part 2 fixes this for single relays.
2. When Redis accepts connections but never answers, a check takes 2 to 4 s,
   so only 16 to 32 sessions a second are checked. With thousands of machines
   the rest go unchecked. Enforcing the lease limit in every state bounds
   this at about 21 s. Closing it further is a task of its own.

## Build order

1. **Measure.** Count which read ends what, and time the gap, in the limits
   test. If streams alone explain the cuts, part 1 may be enough.
2. **Part 1**, alone, then measure again.
3. **Part 2.**

## Tests

All are short.

1. Transition table for every state and event.
2. Actor tests with a catalog that can be told to fail:
   - each row of the failure table, for a stream's renewal, for a check alone
     and for a check with a lease renewal;
   - every limit, including an 18 s lease and an answer that comes too late;
   - a device revoked, a credential replaced and an owner changed in the gap;
   - every row of the table of what a held session may do.
3. A gate in front of Redis (`failures.rs`, T3C-48) for 0.5, 2 and 8 s, with
   connections cut, replies held and `LOADING`. After 0.5 s the stream is still
   open. After 2 s the stream has ended and the session has not. After 8 s
   both have ended.
4. `accept.mjs limits`, with a new check that a restart cuts off no app. It
   fails today in about half of the restarts.
5. Load: 20,000 sessions and a 0.5 s gap; count what was kept and lost.
6. The usual full checks with the M7 harness, because this changes when a
   session ends.

The build also updates "Idle identity confirmation" and unknown renewals in
`cluster.md`, and "Redis restarts" in `operator.md`.

## Other ways considered

| Option | Why not |
| --- | --- |
| Leave it | A restart can cut off many machines, and at scale they return together |
| Hold only the session | Its open streams would still end at their next renewal |
| Hold for as long as the lease is safe (up to 21 s) | A revoked device could stay for that long when only this relay has lost Redis |
| Repeat inside the Redis client | It would hide failures from claims and renewals, which must never be repeated blindly |
| One hold for the whole relay | One dropped connection would stop new work on every machine |

## Decisions for the owner

1. **Is 5 seconds right for a session?** Recommended. Longer covers slower
   restarts, but a revoked device may stay connected for as long.
2. **On for every single relay, with no setting?** Recommended. The protocol
   does not change and no released client needs an update.
3. **Leave clusters out for now?** Recommended.
