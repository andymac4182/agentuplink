# Design: a relay that stood still for longer than its leases (LOSS-12)

Status: step 1 is built. Step 2 comes with M6-C906, which waits on its branch.
Steps 3 and 4 are not needed after that, see [below](#what-is-left-of-it).

**Yes, a relay can notice its own pause, and it can take most machines back
without a new connection. That only helps when it stood still in part.** After
a full stop of 25 seconds the machines have left by themselves.

## Two kinds of pause

A lease lasts 30 seconds and is renewed every 10. The relay stops relying on it
9 seconds before its end. A machine ends its side when it has heard nothing for
25 seconds, and the relay's Ping comes every 10.

| | What happens | Who ends the sessions |
| --- | --- | --- |
| **Full stop:** the process is stopped, or its computer is | No Pings and no renewals | The machines, 15 to 25 seconds in |
| **Partial stop:** some threads wait, others run | Pings go out and renewals do not | The relay, `OWNER_FENCED`, once the lease has run out |

Full stop, 720 machines on all transports, one run each, on `56366585`:

| Stopped for | Machines that left | All back after it went on |
| --- | ---: | ---: |
| 20 s | 480 | 9 s |
| 28 s | 720 | 9 s |
| 35 s | 720 | 17 s |

The partial stop is what cut off 1,300 machines: a crowd of 18,700 came back,
the threads waited for each other for about 40 seconds, and the 1,300 that had
never moved lost their leases while their connections still worked. On main at
`40a0f288` none was lost in two such runs, but the oldest lease reached 26 of
its 30 seconds. A slower server can still get there.

## Proposal

1. **Notice.** The relay's tick is due every 0.5 seconds. If one comes more than
   5 seconds late, by the steady clock or by the wall clock, the relay writes one
   log line and counts it, with the longest gap as a metric. It needs both
   clocks, because the steady one stands still while a computer sleeps. See
   [Fleet maintenance](production-monitoring.md#fleet-maintenance).
2. **Renew the living first.** Today the oldest lease goes first. After a pause
   those are the ones that are lost already, and leases that could still be saved
   run out behind them. Leases that still run go first, the shortest at the front.
3. **Take the others back.** The renewal script gets one more case. If the owner
   record is gone, it writes the same owner again, provided that:
   - the device's epoch counter still has this session's number;
   - the device is active, and incarnation, Redis run and node fence hold, as for
     every renewal.

   Every claim and every revocation of a device raises that counter. So an
   unchanged number proves that nobody else has owned the device since. A
   revoked *credential* does not raise it, so the device is read again before
   the session serves anything. The script also raises the generation, as a
   claim does, so that other relays drop what they remember.
4. **End the rest in turns.** A session that cannot be taken back stops serving
   at once, as now. Its connection is closed at no more than 200 a second. The
   relay took back about 300 a second on a computer of 4 cores that also ran the
   machines, so they do not meet a full queue.

## What is left of it

M6-C906 keeps sessions through a short silence of Redis. For that it sets a
strict limit: a session ends with its lease, at the next tick, and a lease that
has ended is never renewed. This settles the rest of this design:

- **Step 2** follows from it. Ended leases no longer take a turn, so all turns go
  to those that still run, the shortest first. A test beside that change shows
  it: of 200 ended and 100 running leases, the first 64 turns went to running
  ones. Without M6-C906, running leases would need a place ahead of the ended.
- **Step 3** would go against it. The limit is also how long a revoked device can
  keep its session when the relay hears nothing. Taking an ended session back
  means holding it past that limit until Redis answers.
- **Step 4** has no case that needs it. All ended sessions end in one tick, and
  the relay limits how many join at a time.

I would reopen step 3 only if step 1 shows pauses of more than 20 seconds on a
real server. Then the cause of the pause is the first thing to look at.

## Why this is safe

- **No second owner.** The check and the write are one script. Another relay
  that was faster has raised the counter, and then this session ends as now.
- **Nothing is served without a lease.** The relay's own checks refuse new work
  from 9 seconds before the end of a lease until it is confirmed again.
- **No lease lasts longer.** While the relay stands still, any other relay can
  take the device after 30 seconds, as now.

Streams do not survive: their permission lasts 2 seconds by default. Calls get
their usual explicit outcome.

## What it does not do

- **It does not help after a full stop.** Machines would have to wait longer than
  25 seconds, and would then notice a dead relay later. I would leave that.
- **It does not prevent the pause.** A lease keeper on a thread of its own would,
  but it would also hold machines for a relay that is stuck, and keep other
  relays from taking them.

## Order and tests

Step 1 changes no rule. Should step 3 be built after all, it touches the
ownership script and needs a review of its own, and these tests:

- Hold back only the renewals for 35 seconds while Pings go on: all 720 sessions
  go on, and none reconnects.
- The same, with a second relay that claims half of them meanwhile: that half
  ends `OWNER_FENCED`, and no device ever has two owners.
- The same, with one device and one credential revoked meanwhile: both sessions
  end and serve nothing in between.
- 20,000 machines, 100 leases about to run out: none of the 100 is lost behind
  the others.
