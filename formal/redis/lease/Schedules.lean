import Backlog
import Idle
import Link

/- Kernel reductions of small synthetic schedules. IDs are per acquisition
   or per checkout, not server or connection generation numbers. -/
namespace Redis.Lease.Schedules
open Tickets

def post (i : Nat) : List Waiting.Event :=
  [.enter, .act i .reserve, .act i (.sample 0 1), .act i .publish]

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
    let s := run (Waiting.step 8 1) {} [.enter, .act 0 .reserve, .act 0 (.sample 5 5),
      .act 0 .publish]
    (s.live, s.used) = (0, 0) := rfl

theorem cancelAssigned :
    let p := run (Link.paired 1 (Waiting.step 8 1) (Link.waitEvents 8 1)) ({}, {})
      [.enter, .act 0 .reserve, .act 0 .leave, .enter, .act 1 .reserve]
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

theorem reversePolling :
    let s := run Order.step {} [.join 2, .join 3, .grant 3, .grant 2, .grant 3,
      .send 3, .send 2, .grant 3, .release, .grant 3, .send 3, .release,
      .receive, .receive, .offer, .offer]
    s.offered = [2, 3] := rfl

-- A is counted first and preempted before turn.acquire registers it.
theorem delayedRegistration :
    let calls := run (Waiting.step 8 2) {} [.enter, .enter]
    let order := run Order.step {} [.join 1, .grant 1, .join 0, .send 1, .release,
      .grant 0, .send 0, .release, .receive, .receive, .offer, .offer]
    (calls.live, order.offered) = (2, [1, 0]) := rfl

theorem withdrawHead :
    let s := run Order.step {} [.join 0, .join 1, .join 2, .leave 0, .grant 1,
      .abandon, .grant 2, .send 2, .release, .receive, .offer]
    s.offered = [2] := rfl

-- Historical available_permits observation and later successful try_reserve.
-- In this projection the owner has reopened a slot at each oldFast call.
def probe (s : Order.State) := s.turns.isEmpty && s.granted.isEmpty && !s.releasing
def oldFast (s : Order.State) (observed : Bool) (i : Nat) :=
  if observed then { s with sent := s.sent ++ [i], box := s.box ++ [i] } else s

theorem overlappingFast :
    let a := probe {}
    let b := probe {}
    let s := oldFast (oldFast {} b 1) a 0
    (run Order.step s [.receive, .receive, .offer, .offer]).offered = [1, 0] := rfl

theorem oldProbe :
    let b := probe {}
    let a := run Order.step {} [.join 0, .grant 0]
    let old := run Order.step (oldFast a b 1) [.send 0, .release]
    let fixed := run Order.step a [.join 1, .grant 1, .send 1, .send 0, .release,
      .grant 1, .send 1, .release]
    (old.sent, fixed.sent) = ([1, 0], [0, 1]) := rfl

theorem pausedHead :
    let s := run Order.step {} [.join 0, .grant 0, .join 1, .close, .grant 1, .join 2]
    (s.turns, s.granted, s.sent) = ([], [0], []) := rfl

theorem pruneMiddle :
    let s := run Order.step {} [.join 0, .join 1, .join 2, .grant 0, .send 0, .release,
      .grant 1, .send 1, .release, .grant 2, .send 2, .release, .receive, .receive,
      .prune 1, .receive, .offer, .offer]
    s.offered = [0, 2] := rfl

def enqueue (i : Nat) : List Order.Event :=
  [.join i, .grant i, .send i, .release, .receive]

-- The owner discards a noisy stream, skips an expired head, loses one
-- reply and receives a late lease back before giving it to the last caller.
theorem ownerPasses :
    let s := run Order.step {} (enqueue 0 ++ enqueue 1 ++ enqueue 2 ++ enqueue 3)
    let p := run (Pool.step 2) {} [.start 2, .start 2, .connected {}, .connected {}]
    let bad := Service.decideHead s p false false 10 9
    let p₁ := Service.checkout 2 p bad
    let s₁ := Service.advance s bad
    let expiredHead := Service.decideHead s₁ p₁ true false 10 10
    let p₂ := Service.checkout 2 p₁ expiredHead
    let s₂ := Service.advance s₁ expiredHead
    let b := Service.decideHead s₂ p₂ true false 20 10
    let s₃ := Service.advance s₂ b
    let p₃ := run (Pool.step 2) (Service.checkout 2 p₂ b)
      ((Service.deliver 0 20 none).2 ++ [.act 0 .collect])
    let c := Service.decideHead s₃ p₃ true false 21 11
    let s₄ := Service.advance s₃ c
    let late := Service.deliver 1 21 (some 21)
    let p₄ := run (Pool.step 2) (Service.checkout 2 p₃ c) (late.2 ++ [.act 1 .collect])
    let d := Service.decideHead s₄ p₄ true false 30 22
    let p₅ := Service.checkout 2 p₄ d
    (p₁.idle, s₁.line, p₂.idle, (Service.advance s₄ d).offered, (Pool.claim p₅ 0).posts,
      late.1, (Pool.claim p₅ 1).posts, (Service.deliver 2 30 (some 23)).1, p₅.inUse) =
      (1, [0, 1, 2, 3], 1, [1, 2, 3], 1, some .timedOut, 1, some (.success 2), 1) := rfl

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
