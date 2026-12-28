import Deadline
import Order

/- One Owner::serve iteration. Only the head is sampled, after the stream
   probe. A selected request charges the pool even if reply.send fails or
   the answer is dropped without another poll. -/
namespace Redis.Lease.Service
open Tickets

open Waiting (Ticket)

inductive Action
  | stop | discard
  | skip (t : Ticket) (reply : Option Deadline.LeaseError)
  | give (t : Ticket)

def route (t : Ticket) : Deadline.Verdict → Action
  | .live => .give t
  | .abandoned => .skip t none
  | .expired reason => .skip t (some reason)

-- No deadline parameter. The line head is the packet actually published.
def decideHead (s : Order.State) (p : Pool.State) (quiet closed : Bool)
    (now : Nat) : Action :=
  if s.closed then .stop else
  match s.line, p.idle with
  | t :: _, _+1 =>
    if quiet then route t (Deadline.waiting ⟨t.id, t.deadline, closed⟩ now)
    else .discard
  | _, _ => .stop

def advance (s : Order.State) : Action → Order.State
  | .give _ => Order.step s .offer
  | .skip _ _ => Order.step s (.prune 0)
  | _ => s

def checkout (c : Nat) (p : Pool.State) : Action → Pool.State
  | .give _ => Pool.step c p (.offer true)
  | .discard => Pool.step c p (.offer false)
  | _ => p

-- The action owns the caller's ticket. The checkout index is a distinct
-- pool identity. None means a lost send or an unread buffered reply.
def deliver : Action → Nat → Option Nat → Option Deadline.Outcome × List Pool.Event
  | .give _, i, none => (none, [.act i .reserve, .act i .send])
  | .give t, i, some now =>
    let answer := Deadline.receive t.deadline now (.lease i)
    (some answer.1, answer.2)
  | .skip _ (some .timedOutLeaseNo), _, some _ => (some .timedOut, [])
  | .skip _ (some .closedLeaseNo), _, some _ => (some .closed, [])
  | _, _, _ => (none, [])

def returned (s : Pool.State) (i : Nat) : Prop :=
  (Pool.claim s i).phase = .posted ∧ (Pool.claim s i).posts = 1

def result (p : Pool.State) (i due : Nat) (observed : Option Nat) :
    Option Deadline.Outcome → Prop
  | none => observed = none ∧ returned p i
  | some .timedOut => (∃ now, observed = some now ∧ due ≤ now) ∧ returned p i
  | some (.success j) =>
    (∃ now, observed = some now ∧ now < due) ∧ j = i ∧ (Pool.claim p i).phase = .held
  | some (.failed _) | some .closed => False

theorem enabled (s : Order.State) (p : Pool.State) (quiet closed : Bool)
    (now : Nat) (t : Ticket) (selected : decideHead s p quiet closed now = .give t) :
    s.closed = false ∧ (∃ tail, s.line = t :: tail) ∧ (∃ n, p.idle = n+1) ∧
    quiet = true ∧ closed = false ∧ now < t.deadline := by
  rw [decideHead] at selected
  split at selected
  · cases selected
  rename_i opened
  split at selected
  · rename_i head tail n line idle
    split at selected
    · rename_i pending
      cases eq : Deadline.waiting ⟨head.id, head.deadline, closed⟩ now <;> rw [eq] at selected
      case live =>
        cases selected
        have live := (Deadline.eligible _ _).mp eq
        have openEq : s.closed = false := by
          cases eq : s.closed
          · rfl
          · exact False.elim (opened eq)
        exact ⟨openEq, ⟨tail, line⟩, ⟨n, idle⟩, pending, live⟩
      all_goals cases selected
    · cases selected
  · cases selected

theorem probeFirst (c : Nat) (s : Order.State) (p : Pool.State) (closed : Bool)
    (now n : Nat) (t : Ticket) (tail : List Ticket) (opened : s.closed = false)
    (line : s.line = t :: tail) (idle : p.idle = n+1) :
    let a := decideHead s p false closed now
    advance s a = s ∧ checkout c p a = { p with idle := n } := by
  dsimp only
  rw [decideHead, opened, line, idle]
  refine ⟨rfl, ?_⟩
  change Pool.step c p (.offer false) = _
  rw [Pool.step, idle]
  rfl

theorem firstLive (s : Order.State) (p : Pool.State) (now n : Nat)
    (t : Ticket) (tail : List Ticket) (opened : s.closed = false)
    (line : s.line = t :: tail) (idle : p.idle = n+1) (early : now < t.deadline) :
    decideHead s p true false now = .give t := by
  have live := (Deadline.eligible ⟨t.id, t.deadline, false⟩ now).mpr ⟨rfl, early⟩
  rw [decideHead, opened, line, idle]
  dsimp only
  rw [live]
  rfl

-- The timeout must be observable even on a much later poll. Removing the
-- entry without answering would leave the caller with Closed.
theorem expiredReply (s : Order.State) (p : Pool.State) (now n observed : Nat)
    (t : Ticket) (tail : List Ticket) (opened : s.closed = false)
    (line : s.line = t :: tail) (idle : p.idle = n+1) (late : t.deadline ≤ now) :
    let a := decideHead s p true false now
    a = .skip t (some .timedOutLeaseNo) ∧
    deliver a p.leases.length (some observed) = (some .timedOut, []) := by
  have expired := Deadline.expiryResponse ⟨t.id, t.deadline, false⟩ now rfl late
  dsimp only
  rw [decideHead, opened, line, idle]
  dsimp only
  rw [expired]
  exact ⟨rfl, rfl⟩

theorem skip (c : Nat) (s : Order.State) (p : Pool.State) (closed : Bool)
    (now n : Nat) (t : Ticket) (tail : List Ticket) (opened : s.closed = false)
    (line : s.line = t :: tail) (idle : p.idle = n+1) (gone : closed = true ∨ t.deadline ≤ now) :
    let a := decideHead s p true closed now
    a = .skip t (if closed then none else some .timedOutLeaseNo) ∧
    advance s a = { s with line := tail } ∧ checkout c p a = p := by
  have skipped : decideHead s p true closed now =
      .skip t (if closed then none else some .timedOutLeaseNo) := by
    cases closed
    · have late : t.deadline ≤ now := by
        rcases gone with bad | late
        · cases bad
        · exact late
      exact (expiredReply s p now n now t tail opened line idle late).1
    · rw [decideHead, opened, line, idle]
      rfl
  dsimp only
  rw [skipped, advance, Order.step, line]
  exact ⟨rfl, rfl, rfl⟩

theorem minted (xs : List Pool.Claim) :
    read Pool.empty (xs ++ [Pool.fresh]) xs.length = Pool.fresh := by
  induction xs with
  | nil => rfl
  | cons _ _ ih => exact ih

-- Independently scheduled operations may precede receipt. Only the actual
-- ticket needs to be held at this point.
theorem delivery (c : Nat) (p : Pool.State) (i : Nat) (t : Ticket) (observed : Option Nat)
    (ok : Pool.valid c p) (held : (Pool.claim p i).phase = .held) :
    let answer := deliver (.give t) i observed
    let final := run (Pool.step c) p answer.2
    final.inUse = p.inUse ∧ result final i t.deadline observed answer.1 := by
  have back := Pool.returnOnce c p i ok held
  cases observed with
  | none => exact ⟨back.2.1, rfl, back.2.2.2.1, back.2.2.2.2.1⟩
  | some now =>
    dsimp only [deliver, Deadline.receive]
    split
    · rename_i late
      exact ⟨back.2.1, ⟨now, rfl, late⟩, back.2.2.2.1, back.2.2.2.2.1⟩
    · rename_i early
      exact ⟨rfl, ⟨now, rfl, Nat.lt_of_not_ge early⟩, rfl, held⟩

-- An offer identifies the same caller and deadline in both histories.
-- Owner.projections supplies both invariants at every joint prefix.
theorem handoff (c : Nat) (s : Order.State) (p : Pool.State)
    (quiet closed : Bool) (now : Nat) (caller : Ticket) (observed : Option Nat)
    (prior : Order.valid s) (poolOk : Pool.valid c p) :
    let a := decideHead s p quiet closed now
    let index := p.leases.length
    let answer := deliver a index observed
    let final := run (Pool.step c) (checkout c p a) answer.2
    a = .give caller →
      quiet = true ∧ closed = false ∧ now < caller.deadline ∧
      caller ∈ s.sent ∧ caller ∈ s.joined ∧
      (advance s a).offered = s.offered ++ [caller] ∧
      (advance s a).offered.Sublist s.joined ∧
      final.inUse = p.inUse + 1 ∧ result final index caller.deadline observed answer.1 := by
  intro a index answer final give
  obtain ⟨opened, ⟨tail, line⟩, ⟨n, idle⟩, pending, live⟩ := enabled s p _ _ _ _ give
  have visible : caller ∈ Order.visible s := by
    rw [Order.visible, line]
    exact List.mem_append_right _ (.head _)
  have sent := prior.2.1.subset visible
  have joined := ((List.sublist_append_left _ _).trans prior.2.2.1).subset sent
  have orderOk := Order.preserve s .offer prior
  have issued : (advance s a).offered = s.offered ++ [caller] ∧
      (advance s a).offered.Sublist s.joined := by
    rw [give, advance]
    have sub := ((List.sublist_append_left _ _).trans orderOk.2.1).trans
      ((List.sublist_append_left _ _).trans orderOk.2.2.1)
    rw [Order.step, opened, line] at sub ⊢
    exact ⟨rfl, sub⟩
  have charged : (checkout c p a).inUse = p.inUse + 1 ∧
      (Pool.claim (checkout c p a) index).phase = .held := by
    rw [give, checkout, Pool.step, idle]
    refine ⟨rfl, ?_⟩
    change (read Pool.empty (p.leases ++ [Pool.fresh]) p.leases.length).phase = .held
    rw [minted]
    rfl
  have ok : Pool.valid c (checkout c p a) := by
    rw [give, checkout]
    exact Pool.preserve c p _ poolOk
  refine ⟨pending, live.1, live.2, sent, joined, issued.1, issued.2, ?_⟩
  have after := delivery c _ index caller observed ok charged.2
  have receipt : answer = deliver (.give caller) index observed := by
    unfold answer
    rw [give]
  unfold final
  rw [receipt]
  exact ⟨after.1.trans charged.1, after.2⟩

end Redis.Lease.Service
