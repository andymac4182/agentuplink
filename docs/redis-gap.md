# Design: ride out a short Redis gap (T3C-67)

Status: both parts are built, on the branch `claude/redis-use`. The owner chose
to keep machines in use connected (decision 1 at the end). Part 2 is M6-C905
and M6-C906 in the tracker; [cluster.md](cluster.md#idle-identity-confirmation)
says how it behaves.

A restart of Redis takes a fraction of a second, but it can cut off apps and
machines. Two reads of Redis are to blame, and either one is enough:

- **Each open stream** renews its permission about every second. One failed
  read ends the stream.
- **Each machine's session** is checked every 0.5 to 2 seconds. One failed
  check ends the session and every stream in it.

M6-C894 already keeps a session if it is idle and Redis is only *slow*. This
design goes further in two steps: repeat a stream's failed read for as long as
its permission lasts, and hold a session also when Redis is *gone* or streams
are open. **No permission and no lease lasts longer than it does now.**
Streams then survive a gap of up to about 1 second, and sessions usually one of
5 to 11 seconds.

After a restart this only helps on a single relay with
`redis_restart_continuity_seconds` set. Every other relay refuses a restarted
Redis (`run_changed`), and its sessions end as they do now.

## What was measured

- The limits test (T3C-56) restarted Redis 15 times, before M6-C894. At least
  one of two apps was cut off in 8 of them, and came back in at most 8.3 s.
- Ten restarts of an empty Redis on the same Mac took 151 to 181 ms each. The
  tracker called the gap "a second", which was a guess and too long.

- With 20,000 idle exits a restart drops about 1,700. Nearly all of those that
  the relay ended failed in the **lease renewal** while Redis was loading
  (`renew_owner`, `redis_backend`), not in the device read. That fits the
  arithmetic: each lease is renewed every 10 s, so about 2,000 renewals fall
  into any one second. `scripts/relay-fleet.py` repeats it with `--faults redis-restart,redis-restart:3,redis-pause:4`.

**Both reads cut apps off, about equally often.** 24 open streams went through
a relay while its connections to Redis were cut for 0.3 s, eight times:

| | Gaps | Streams still open | Renewals that got no answer |
| --- | --- | --- | --- |
| The session's own check failed | 4 | 0 of 96 | 16 |
| It did not, with part 1 | 4 | 96 of 96 | 50, all answered by a repeat |
| It did not, without part 1 | 1 | 19 of 24 | 5, each ended its stream |

So part 1 alone helps in about half of such gaps, and part 2 is needed for the
others. With both, `open_streams_outlast_a_short_gap` in `failures.rs` lets no
gap end a stream or the session.

## What happens now

| When a check gets no answer | Session |
| --- | --- |
| Reply too late, session idle | held up to 21 s after its last lease renewal, tried again (M6-C894) |
| Renewal never sent in time, device confirmed | goes on, tried again (M6-C894) |
| Reply too late, a stream is open | ends |
| Renewal sent and its answer lost, device not confirmed either | ends |
| Connection refused or lost, or `LOADING`, idle or not | ends |

A restart mostly gives the last row, so M6-C894 does not cover it.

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

Neither moves. For HTTP that leaves about 1.0 to 1.5 s, less the time to
reconnect. This helps when a read fails *at once*: the connection is refused or
lost, or Redis is loading, as in a restart. A read that Redis never answers
fails after 2 s, and with the default window no time is left then. A Redis that
is only silent for a shorter time answers the first read late, as now. Each try is a new read and is judged like the first. A refusal ends
the stream at once. The tries of all streams share 64 turns, and shutdown ends them. The first permission of a new stream is not
repeated: that request fails as now, `not_dispatched`.

This needs no change in the exit, so released connectors gain from it too.

**What counts as "no answer"** is one function for both parts,
`CatalogError::is_no_answer`: no connection, a lost one, a reply that broke
off, no reply in time, or `LOADING`. A write whose reply was lost is not in it, because it may have been
done.

**A Redis run whose proof is under way is no answer either.** A new connection
proves the run before any read uses it. Reads wait for that, and time out if it
takes too long, so they never see a proof that is not finished. Only a proof
that *failed* is an answer.

**Counted:** `tunnel_relay_actor_stream_renewals_unanswered_total` and
`…_answered_late_total`, where an answer is the grant or a refusal. The
difference is the streams that ended for want of an answer, or because the
proof of a new Redis run failed.

## Part 2: sessions

This part builds on the change number (M6-C900) and extends the hold of
M6-C894 (`actor_idle_identity.rs`).

**Most sessions need no hold in a short gap.** With the change number, one
answer of Redis every half second confirms all settled sessions. So a session's
*last confirmed read* is the newer of two times: when its own read was asked
for, and when the last such answer was asked for that left it settled. An
answer holds for 1.25 s. In a gap shorter than that only these are touched: a
session whose own read or lease renewal falls into the gap, and one that is not
settled. An unanswered change number ends nothing by itself.

**A renewal that Redis refused with `LOADING` was never done.** The same goes
for one that found no connection. Nothing is unknown then, the lease is as old
as before, and the renewal is due again. The device still has to be confirmed.
This is what drops the 1,700.

**It starts for every kind of silence, not only a late reply.**

| Failure | Meaning | Session |
| --- | --- | --- |
| Connection refused or lost, or no reply in time | no answer | hold |
| Redis says `LOADING` (reading its file after a restart) | no answer | hold |
| The proof of a new Redis run is under way | no answer | hold |
| The proof failed: `run_changed`, `continuity`, `persistence`, `unbound` | not our Redis | end |
| Device, credential, owner, node fence or incarnation differs | refused | end |
| Any other error | not understood | end |

`LOADING` needs a category of its own. Today it counts as `redis_backend`,
together with errors that must end the session. Part 1 uses the same table,
through `is_no_answer`. `read_until` needs the same change, or a refused connection during a hold still
ends the session.

A renewal that was sent and lost its answer starts a hold too, and the hold
remembers it. Then the device **and** the owner must be confirmed. The owner
alone is not enough: revoking a credential leaves the owner record in place.

**It also takes a session with open streams.** M6-C894 leaves those out for a
good reason: an idle session gives a revoked device nothing, and a stream
would. So one rule comes with it, for every session, held or not:

> The relay ends a stream whose permission ran out more than 0.5 s ago.

Today the relay checks the permission only for what it sends to the device. For
the other direction it relies on the exit, and on the session's check. The rule
cannot wait for a hold to start, because a check of a silent Redis takes 2 to
4 s to fail. The 0.5 s keep a renewal that is just late from ending a stream.
With the 500 ms tick, a device that keeps sending is cut off about 1 s after
its permission. That is 3 s after it was given by default, and 6 s with the
longest `challenge_interval` (5 s).

The details of the rule:

- A stream that never had a permission ends when the hold starts.
- A unary echo is no stream, and accepts its answer without a permission for
  up to 30 s. A session with one in progress is not held and ends as now.
- The stream ends with a RESET. The exit ignores an invalidation that does not
  name its current challenge.
- Ending a stream arms a deadline of 5 s that can close the session. A held
  session must do this work at each tick; today it skips it.
- An ended stream stays in the table until both sides forget it. So the form
  of `only_authority_due` that the hold uses must allow open and ended streams
  and that deadline.
- If only the checks fail and a stream's own renewal succeeds, the stream goes
  on. That renewal has read the grant, the owner and the device.

Everything else stays as M6-C894 has it:

- Nothing new is admitted, and only a confirmed device, credential, owner and
  lease ends the hold.
- **An idle session is held to the safe end of its lease**, as now. A shorter
  limit, such as 5 s, would drop every idle exit when Redis is away for 10 s.
- That is the lease minus its 9 s margin, or earlier if the credential ends or
  the next scheduled rotation is due. With a 30 s lease that is about 11 s
  after a refused connection and 5 to 9 s after a silent check. It is 3 s or
  less with the shortest lease (18 s), or if a rotation is due.
- The checks share 16 turns, wait 250 ms at first and then up to 2 s.
- Loss of either connection, a rotation or recovery in progress, or shutdown
  ends the session.

A rotation in progress is short and rare, so those sessions are left as they
are.

### What operators see

- One log line when a gap starts and one when it ends, with counts of sessions
  held, confirmed and ended and of streams kept and ended. Part 1 only has its
  two counters, because this line belongs to the relay's round of checks.
- Metrics for the same counts.
- A session that ends at the limit still says `AUTHORITY_UNAVAILABLE`.

## Why this is safe

- **No second owner.** The lease in Redis still names this session. Another
  relay is refused `OWNER_BUSY` until it expires, and we stop 9 s before that.
- **A replaced relay process.** A new process with the same node id can take
  the device over at once. The old session can then live beside it until its
  hold ends, with no stream after about 3 s.
- **Revocation.** While Redis is down for everyone, nobody can revoke anything.
  If only this relay has lost Redis, a revoked device keeps its open streams
  for about 3 s by default, and its empty session until the hold ends.
  M6-C894 already allows the second.
- **A Redis with old data.** The connection proves the restart before any read
  runs on it. While that is under way nothing is taken for true, and a Redis
  that fails the proof ends the session.

## Not covered

- **Streams in a longer gap.** They end after about 1 s and the app opens them
  again, on the same session. Longer needs a longer permission and a connector
  that renews it earlier.
- **New requests in the gap.** They fail as they do now.
- **Part 1 between relays of a cluster.** The relay that takes the request has
  a check of its own, so this needs its own design.

## Two weaknesses found on the way

Both exist today. They are read from the code, not reproduced.

1. After a lost renewal whose identity read succeeded, the relay repeats only
   the owner read, for up to the full lease, with no safety margin and no new
   identity read. It should use the hold above instead.
2. A first check of a silent Redis takes 2 to 4 s, so only 16 to 32 sessions a
   second are checked. With thousands of machines the rest go unchecked, and
   no tick ends an ordinary session whose lease has run out. One should.

## Build order

1. **Part 1**, with its counters: `claude/redis-gap-streams`. It leaves
   `finish_maintenance_round` and `pump_maintenance` alone.
2. **Part 2**, with both weaknesses and the rule that ends streams: on
   `claude/redis-use`, which changes those two functions already.

## Tests

All are short.

Part 1 has `actor_renewal_repeat_tests.rs`, `only_silence_is_no_answer` and
the 0.3 s gap above. For part 2:

1. Actor tests with a catalog that can be told to fail:
   - each row of the failure table, for a check alone and for a check with a
     lease renewal, and a proof that is still under way;
   - every limit, including an 18 s lease and an answer that comes too late;
   - a device revoked, a credential replaced and an owner changed in the gap;
   - a stream ends when its permission does, even if the device keeps sending
     and the check has not failed yet;
   - a lost renewal with a credential revoked in the gap.
2. A gate in front of Redis (`failures.rs`, T3C-48) for 0.5, 4 and 30 s, with
   connections cut, replies held and `LOADING`. After 0.5 s the stream is still
   open. After 4 s the stream has ended and the session has not. After 30 s
   both have ended.
3. `accept.mjs limits`, with a new check that a restart cuts off no app.
4. Load: 20,000 sessions and the three faults above; count what was kept and
   lost, against the 1,700 of today.
5. The usual full checks with the M7 harness, because this changes when a
   session ends.

The build also updates "Idle identity confirmation" in `cluster.md`, which
still describes the hold before M6-C894, and "Redis restarts" in
`operator.md`.

## Other ways considered

| Option | Why not |
| --- | --- |
| Leave it | A restart can cut off many machines, and at scale they return together |
| Enforce the permission only while a session is held | A silent check fails after 2 to 4 s, and a device could send until then |
| Hold only the session | Its open streams would still end at their next renewal |
| A second hold with a 5 s limit | The first draft of this design. M6-C894 has a hold already, and the 2 s of a permission are the tighter limit |
| Repeat inside the Redis client | It would hide failures from claims and renewals, which must never be repeated blindly |

## Decisions for the owner

1. **May a session with open streams be held, if the relay ends its streams
   when their permission has run out?** Recommended. It is the one new thing a
   session may do.
2. **On for every relay, with no setting?** Recommended, as M6-C894 is. The
   protocol does not change and no released client needs an update.
