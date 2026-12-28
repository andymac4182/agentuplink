import Backlog
import Idle
import Link
import Owner

/- Kernel reductions of small synthetic schedules. IDs are per acquisition
   or per checkout, not server or connection generation numbers. -/
namespace Redis.Lease.Schedules
open Tickets

def post (i : Nat) : List Waiting.Event :=
  [.enter, .act i .reserve, .act i (.sample 0 ⟨i, 1⟩), .act i .publish]

theorem parked :
    let s := run (Waiting.step 8 1) {} (post 0 ++ [.act 0 .leave] ++ post 1 ++
      [.act 1 .leave] ++ post 2 ++ [.act 2 .leave])
    (s.live, s.used, total Waiting.message s.calls) = (0, 1, 1) := rfl

-- The owner received A and retained it while the only lease was held.
-- A then cancels. B reaches the mailbox before the next owner poll.
theorem separateLine :
    let s := run (Waiting.step 8 1) {} (post 0 ++ [.act 0 .collect, .act 0 .leave] ++ post 1)
    (s.live, s.used, total Waiting.onLine s.calls + total Waiting.message s.calls) =
      (1, 1, 2) := rfl

-- The incoming select arm wins over a coalesced cancellation wake.
-- The owner is preempted after pushing B, before the mandatory sweep.
def beforeSweep : List Backlog.Event :=
  (post 0).map Backlog.Event.call ++ [.call (.act 0 .collect), .sweep, .call (.act 0 .leave)] ++
  (post 1).map Backlog.Event.call ++ [.call (.act 1 .leave), .call (.act 1 .collect)] ++
  (post 2).map Backlog.Event.call

theorem threePhysical :
    let a := run (Backlog.step 8 1) {} beforeSweep
    let b := Backlog.step 8 1 a .sweep
    (a.wait.live, total Waiting.onLine a.wait.calls, total Waiting.message a.wait.calls,
      total Waiting.onLine b.wait.calls, b.wait.used) = (1, 2, 1, 0, 1) := rfl

theorem refusedInFlight :
    let s := run (Waiting.step 8 1) {} [.enter, .enter, .enter]
    (s.live, Waiting.raw s, s.calls.length) = (1, 3, 1) := rfl

theorem zeroWaiting :
    let s := run (Waiting.step 8 0) {} (post 0 ++ [.refusedDrop])
    (s.live, s.used, s.calls.length) = (0, 0, 0) := rfl

theorem smallerMailbox :
    let s := run (Waiting.step 1 3) {} (post 0 ++ post 1 ++ post 2)
    (s.live, s.used, total Waiting.message s.calls) = (3, 1, 1) := rfl

theorem atDeadline :
    let s := run (Waiting.step 8 1) {} [.enter, .act 0 .reserve, .act 0 (.sample 5 ⟨0, 5⟩),
      .act 0 .publish]
    (s.live, s.used) = (0, 0) := rfl

theorem cancelAssigned :
    let p := run (Link.interleave 1 (Waiting.step 8 1) (Link.waitEvents 8 1)) ({}, {})
      [.call .enter, .call (.act 0 .reserve), .call (.act 0 .leave), .finish,
       .call .enter, .call (.act 1 .reserve)]
    (p.1.live, p.2.armed, p.2.queued, p.2.strong) = (1, 1, 0, 2) := rfl

def firstAt (now : Nat) := Deadline.choose [({ id := 0, deadline := 10 }, now),
  ({ id := 1, deadline := 20 }, now)]

theorem unpolledHead :
    ((firstAt 9).map (·.1.id), (firstAt 10).map (·.1.id), (firstAt 11).map (·.1.id)) =
      (some 0, some 1, some 1) := rfl

theorem earlierBehind :
    let ws : List Deadline.Want := [⟨0, 20, false⟩, ⟨1, 10, false⟩, ⟨2, 5, true⟩]
    (Deadline.earliest (Deadline.sweep 0 ws), Deadline.earliest (Deadline.sweep 10 ws)) =
      (some 10, some 20) := rfl

-- A timer response on its own does not drop the caller's Waits object.
theorem answeredStillCharged :
    let s := run (Waiting.step 8 1) {} (post 0 ++ [.act 0 .collect, .act 0 .respond, .enter])
    (s.live, s.used, s.rejecting) = (1, 0, 1) := rfl

def ids (ts : List Waiting.Ticket) := ts.map Waiting.Ticket.id

theorem reversePolling :
    let s := run Order.step {} [.join ⟨2, 10⟩, .join ⟨3, 10⟩, .grant 3, .grant 2, .grant 3,
      .send 3 0, .send 2 0, .grant 3, .release, .grant 3, .send 3 0, .release,
      .receive, .receive, .offer, .offer]
    ids s.offered = [2, 3] := rfl

-- A is counted first and preempted before turn.acquire registers it.
theorem delayedRegistration :
    let calls := run (Waiting.step 8 2) {} [.enter, .enter]
    let order := run Order.step {} [.join ⟨1, 10⟩, .grant 1, .join ⟨0, 10⟩, .send 1 0, .release,
      .grant 0, .send 0 0, .release, .receive, .receive, .offer, .offer]
    (calls.live, ids order.offered) = (2, [1, 0]) := rfl

theorem withdrawHead :
    let s := run Order.step {} [.join ⟨0, 10⟩, .join ⟨1, 10⟩, .join ⟨2, 10⟩, .leave 0, .grant 1,
      .abandon, .grant 2, .send 2 0, .release, .receive, .offer]
    ids s.offered = [2] := rfl

-- Historical available_permits observation and later successful try_reserve.
-- In this projection the owner has reopened a slot at each oldFast call.
def probe (s : Order.State) := s.turns.isEmpty && s.granted.isEmpty && !s.releasing
def oldFast (s : Order.State) (observed : Bool) (i : Nat) :=
  if observed then { s with sent := s.sent ++ [⟨i, 10⟩], box := s.box ++ [⟨i, 10⟩] } else s

theorem overlappingFast :
    let a := probe {}
    let b := probe {}
    let s := oldFast (oldFast {} b 1) a 0
    ids (run Order.step s [.receive, .receive, .offer, .offer]).offered = [1, 0] := rfl

theorem oldProbe :
    let b := probe {}
    let a := run Order.step {} [.join ⟨0, 10⟩, .grant 0]
    let old := run Order.step (oldFast a b 1) [.send 0 0, .release]
    let fixed := run Order.step a [.join ⟨1, 10⟩, .grant 1, .send 1 0, .send 0 0, .release,
      .grant 1, .send 1 0, .release]
    (ids old.sent, ids fixed.sent) = ([1, 0], [0, 1]) := rfl

theorem pausedHead :
    let s := run Order.step {} [.join ⟨0, 10⟩, .grant 0, .join ⟨1, 10⟩, .close, .grant 1, .join ⟨2, 10⟩]
    (ids s.turns, ids s.granted, ids s.sent) = ([], [0], []) := rfl

theorem pruneMiddle :
    let s := run Order.step {} [.join ⟨0, 10⟩, .join ⟨1, 10⟩, .join ⟨2, 10⟩, .grant 0, .send 0 0, .release,
      .grant 1, .send 1 0, .release, .grant 2, .send 2 0, .release, .receive, .receive,
      .prune 1, .receive, .offer, .offer]
    ids s.offered = [0, 2] := rfl

-- Publication at 9 with deadline 10. There is no second deadline input
-- at assignment or receipt, even when both time samples are late.
def beforeCutoff : List Owner.Event :=
  [.select (.arrival ⟨7, 10⟩ 9), .sweep 9 [], .select .connected]

theorem publishedDeadline :
    let p := run (Owner.step 1) {} beforeCutoff
    let expired := run (Owner.step 1) p
      [.probe true false 10, .sweep 10 [], .observe (some 11)]
    let late := run (Owner.step 1) p
      [.probe true false 9, .sweep 9 [], .observe (some 11)]
    (p.order.sent, p.order.line, expired.observed, expired.pool.idle, expired.pool.inUse,
      late.observed, (Pool.claim late.pool 0).posts, late.pool.inUse) =
      ([⟨7, 10⟩], [⟨7, 10⟩], [some .timedOut], 1, 0, [some .timedOut], 1, 1) := rfl

theorem closedBeforeExpiry :
    let p := run (Owner.step 1) {} beforeCutoff
    let s := run (Owner.step 1) p [.probe true true 10, .sweep 10 []]
    (s.replies, s.pool.idle, s.order.line) = ([], 1, []) := rfl

theorem sweptDeadline :
    let p := run (Owner.step 1) {} [.select (.arrival ⟨7, 10⟩ 9), .sweep 10 [],
      .observe (some 11)]
    (p.observed, p.pool.making, p.order.line) = ([some .timedOut], 0, []) := rfl

-- Four callers arrive one at a time, with a service pass after each.
-- Both dials are outstanding before the first completion.
def fourWaiting : List Owner.Event :=
  [.select (.arrival ⟨0, 10⟩ 1), .sweep 1 [], .select (.arrival ⟨1, 20⟩ 2), .sweep 2 [],
   .select (.arrival ⟨2, 21⟩ 3), .sweep 3 [], .select (.arrival ⟨3, 30⟩ 4), .sweep 4 []]

theorem consecutiveCompletions :
    let s := run (Owner.step 2) {} (fourWaiting ++ [.select .connected])
    let blocked := Owner.step 2 s (.select .connected)
    (s.order.line.length, s.pool.making, s.pool.idle, blocked.pool.idle) = (4, 1, 1, 1) := rfl

-- Discard the noisy connection and finish that pass before accepting
-- another completion. Each collected return starts its own service pass.
theorem ownerPasses :
    let s := run (Owner.step 2) {} (fourWaiting ++ [.select .connected])
    let bad := run (Owner.step 2) s [.probe false false 9, .sweep 9 []]
    let ready := Owner.step 2 bad (.select .connected)
    let lost := run (Owner.step 2) ready [.probe true false 10, .probe true false 10,
      .sweep 10 [], .observe (some 10), .observe none]
    let late := run (Owner.step 2) lost [.select (.returned 0), .probe true false 11,
      .sweep 11 [], .observe (some 21)]
    let done := run (Owner.step 2) late [.select (.returned 1), .probe true false 22,
      .sweep 22 [], .observe (some 23)]
    (s.pool.idle, bad.pool.idle, bad.pool.making, ids bad.order.line,
      ready.pool.idle, ids done.order.offered, done.observed, (Pool.claim done.pool 0).posts,
      (Pool.claim done.pool 1).posts, done.pool.inUse, done.pool.making) =
      (1, 0, 2, [0, 1, 2, 3], 1, [1, 2, 3],
       [some .timedOut, none, some .timedOut, some (.success 2)], 1, 1, 1, 1) := rfl

def checkout : List Pool.Event := [.start 1, .connected {}, .offer true]
def give (i : Nat) : List Pool.Event := [.act i .reserve, .act i .send]

theorem lateReceipt :
    let reply := Deadline.receive 10 10 (.lease 0)
    let p := run (Pool.step 1) {} (checkout ++ reply.2 ++ [.act 0 .collect, .offer true])
    (reply.1, (Pool.claim p 0).posts, (Pool.claim p 1).phase, p.inUse) =
      (.timedOut, 1, .held, 1) := rfl

theorem lostOneshot :
    let s := run (Pool.step 1) {} (checkout ++ give 0 ++ give 0 ++ [.act 0 .collect,
      .offer true, .act 0 .collect])
    (s.inUse, s.used, s.idle, (Pool.claim s 0).posts, (Pool.claim s 1).phase) =
      (1, 0, 0, 1, .held) := rfl

def full := checkout ++ checkout ++ [.act 1 (.run .interrupted)]

theorem fullReturn :
    let p := run (Link.paired 2 (Pool.step 2) Link.poolEvents) ({}, {})
      (full ++ give 0 ++ give 1)
    (p.1.inUse, p.2.queued, (Pool.claim p.1 0).packet, (Pool.claim p.1 1).packet) =
      (2, 2, some {}, none) := rfl

theorem eitherReturnOrder :
    let a := run (Pool.step 2) {} (full ++ give 0 ++ give 1 ++ [.act 0 .collect, .act 1 .collect])
    let b := run (Pool.step 2) {} (full ++ give 1 ++ give 0 ++ [.act 1 .collect, .act 0 .collect])
    (a.inUse, a.idle, a.used, b.inUse, b.idle, b.used) = (0, 1, 0, 0, 1, 0) := rfl

theorem pausedReturn :
    let s := run (Link.paired 2 (Pool.step 2) Link.poolEvents) ({}, {})
      (full ++ [.act 1 .reserve] ++ give 0 ++ [.act 0 .collect, .offer true, .act 1 .send])
    (s.1.inUse, s.2.armed, s.2.queued, (Pool.claim s.1 1).posts, (Pool.claim s.1 1).packet,
      (Pool.claim s.1 2).phase) = (2, 0, 1, 1, none, .held) := rfl

theorem notQuiet :
    let s := run (Pool.step 1) {} (checkout ++ give 0 ++ [.act 0 .collect, .offer false])
    (s.inUse, s.idle, s.leases.length) = (0, 0, 1) := rfl

-- Historical open_after, restricted to the MULTI / DISCARD / UNWATCH
-- exchange below. Only the *last* predicted terminator's error was checked.
def lastEnd (multi badEnd : Bool) : Line.Exchange → Bool
  | [] => !multi && !badEnd
  | (.multi, _) :: xs => lastEnd true badEnd xs
  | (.discard, r) :: xs => lastEnd false (match r with | .error => true | _ => false) xs
  | (.unwatch, r) :: xs =>
    if multi then lastEnd multi badEnd xs
    else lastEnd false (match r with | .error => true | _ => false) xs
  | _ :: xs => lastEnd multi badEnd xs

def failedDiscard : Line.Exchange :=
  [(.multi, .ok), (.discard, .error), (.unwatch, .queued)]

theorem oldAndOrdered :
    (lastEnd false false failedDiscard, Line.scan .clear failedDiscard) = (true, .multi) := rfl

def idleAfter (xs : Line.Exchange) :=
  (run (Pool.step 1) {} (checkout ++ [.act 0 (.run (.complete xs))] ++
    give 0 ++ [.act 0 .collect])).idle

theorem terminalReplies :
    (idleAfter failedDiscard, idleAfter (failedDiscard ++ [(.exec, .execAbort)]),
     idleAfter [(.multi, .ok), (.exec, .ok)], idleAfter [(.multi, .ok), (.exec, .array)],
     idleAfter [(.watch, .ok), (.exec, .nullArray)], idleAfter [(.watch, .ok), (.unwatch, .queued)],
     idleAfter [(.multi, .ok), (.discard, .ok), (.watch, .ok)]) =
      (0, 1, 0, 1, 1, 0, 0) := rfl

theorem dirtyFollowedByClean :
    let s := run (Idle.step 2) ({}, []) (checkout ++ checkout ++
      [.act 0 (.run (.complete failedDiscard))] ++ give 0 ++ give 1 ++
      [.act 0 .collect, .act 1 .collect])
    let r := Idle.step 2 s (.offer true)
    ((Pool.claim s.1 0).line.tx, s.2, r.2, (Pool.claim r.1 2).line, r.1.inUse) =
      (.multi, [⟨{}, {}⟩], [], {}, 1) := rfl

def close : List Guard.Event := [.close, .poll false, .dropOwner]
def permit : List Guard.Event := [.reserve, .protect]
def send : List Guard.Event := [.beginSend, .publish, .finish]

-- A posts, pauses and is collected. B checks out the same connection
-- and takes the only slot while A still holds its Arc.
def recycled : List (Link.Event Pool.Event) :=
  (checkout ++ give 0 ++ [.act 0 .collect, .offer true]).map Link.Event.call

theorem collectBeforeFinish :
    let p := run (Link.interleave 1 (Pool.step 1) Link.poolEvents) ({}, {}) recycled
    let r := Link.interleave 1 (Pool.step 1) Link.poolEvents p .finish
    ((Pool.claim p.1 0).phase, (Pool.claim p.1 1).phase, p.1.inUse,
      Guard.occupied p.2, p.2.tail, p.2.strong, r.2.tail, r.2.strong, r.1.inUse) =
      (.retired, .held, 1, 0, 1, 2, 0, 1, 1) := rfl

theorem earlierTailLast :
    let p := run (Link.interleave 1 (Pool.step 1) Link.poolEvents) ({}, {})
      (recycled ++ [.call (.act 1 .reserve)])
    let b := run (Guard.step 1) p.2 (close ++ send)
    let last := Guard.step 1 b .finish
    (p.2.armed, p.2.tail, p.2.strong, b.queued, b.tail, b.strong, b.released,
      last.queued, last.strong, last.released) = (1, 1, 3, 1, 1, 1, 1, 0, 0, 2) := rfl

theorem twoTailsOneSlot :
    let p := run (Link.interleave 1 (Pool.step 1) Link.poolEvents) ({}, {})
      (recycled ++ [.call (.act 1 .reserve), .call (.act 1 .send), .call (.act 1 .collect)])
    (Guard.occupied p.2, p.2.tail, p.2.strong, p.1.idle, p.1.inUse) = (0, 2, 3, 1, 0) := rfl

-- B is a weak sender. It need not return to release A.
theorem lateWithHeld :
    let p := run (Link.paired 2 (Pool.step 2) Link.poolEvents) ({}, {})
      (checkout ++ checkout ++ [.act 0 .reserve])
    let g := run (Guard.step 2) p.2 (close ++ send)
    ((Pool.claim p.1 1).phase, g.strong, g.queued, g.released) = (.held, 0, 0, 1) := rfl

theorem twoLate :
    let a := run (Guard.step 3) {} (permit ++ permit ++ close ++ send)
    let b := run (Guard.step 3) a send
    (a.strong, a.queued, a.released, b.strong, b.queued, b.released) =
      (1, 1, 0, 0, 0, 2) := rfl

theorem readyBeforeLate :
    let a := run (Guard.step 2) {} (permit ++ send ++ permit ++
      [.close, .poll true, .poll false, .dropOwner])
    let b := run (Guard.step 2) a send
    (a.queued, a.released, a.strong, b.released) = (0, 1, 1, 2) := rfl

theorem drainLimit :
    let a := run (Guard.step 2) {} (permit ++ permit ++ [.close])
    let late := send ++ [.poll true] ++ send ++ [.poll true, .poll true, .poll false, .dropOwner]
    let b := run (Guard.step 2) a late
    (Guard.polls 2 a late, b.queued, b.released, b.strong) = (3, 0, 2, 0) := rfl

theorem ownerAfterPublisher :
    let s := run (Guard.step 1) {} (permit ++ [.close, .poll false] ++ send ++ [.dropOwner])
    (s.strong, s.queued, s.released) = (0, 0, 1) := rfl

theorem rawAlone :
    let s := run (Guard.step 1) {} ([.reserve] ++ close ++ [.protect] ++ send)
    (s.strong, s.raw, s.armed, s.posted) = (0, 0, 0, 0) := rfl

theorem racingUpgrade :
    let a := run (Guard.step 2) {} (permit ++ [.reserve] ++ close ++ [.protect] ++ send)
    let b := run (Guard.step 2) a send
    (a.strong, a.queued, b.strong, b.released) = (1, 1, 0, 2) := rfl

theorem insideSend :
    let a := run (Guard.step 2) {} (permit ++ [.beginSend] ++ permit ++ send ++ close)
    let b := run (Guard.step 2) a [.publish, .finish]
    (a.inside, a.queued, b.queued, b.released) = (1, 1, 0, 2) := rfl

end Redis.Lease.Schedules
