import Deadline
import Order

/- One Owner::serve iteration. Only the head is sampled, after the stream
   probe. A selected request charges the pool even if reply.send fails or
   the answer is dropped without another poll. -/
namespace Redis.Lease.Service
open Tickets

inductive Action | stop | discard | skip | give (id : Nat)

def decideHead (s : Order.State) (p : Pool.State) (quiet closed : Bool)
    (due now : Nat) : Action :=
  if s.closed then .stop else
  match s.line, p.idle with
  | i :: _, _+1 =>
    if quiet then
      match Deadline.waiting ⟨i, due, closed⟩ now with
      | .live => .give i
      | _ => .skip
    else .discard
  | _, _ => .stop

def advance (s : Order.State) : Action → Order.State
  | .give _ => Order.step s .offer
  | .skip => Order.step s (.prune 0)
  | _ => s

def checkout (c : Nat) (p : Pool.State) : Action → Pool.State
  | .give _ => Pool.step c p (.offer true)
  | .discard => Pool.step c p (.offer false)
  | _ => p

-- None covers a lost send and dropping a buffered answer. Some now is
-- the caller's first observation of a successfully delivered lease.
def deliver (i due : Nat) : Option Nat → Option Deadline.Outcome × List Pool.Event
  | none => (none, [.act i .reserve, .act i .send])
  | some now =>
    let answer := Deadline.receive due now (.lease i)
    (some answer.1, answer.2)

def returned (s : Pool.State) (i : Nat) : Prop :=
  (Pool.claim s i).phase = .posted ∧ (Pool.claim s i).posts = 1

def result (p : Pool.State) (i due : Nat) (observed : Option Nat) :
    Option Deadline.Outcome → Prop
  | none => observed = none ∧ returned p i
  | some .timedOut => (∃ now, observed = some now ∧ due ≤ now) ∧ returned p i
  | some (.success j) =>
    (∃ now, observed = some now ∧ now < due) ∧ j = i ∧ (Pool.claim p i).phase = .held
  | some (.failed _) => False

theorem enabled (s : Order.State) (p : Pool.State) (quiet closed : Bool)
    (due now i : Nat) (selected : decideHead s p quiet closed due now = .give i) :
    s.closed = false ∧ (∃ tail, s.line = i :: tail) ∧ (∃ n, p.idle = n+1) ∧
    quiet = true ∧ closed = false ∧ now < due := by
  rw [decideHead] at selected
  split at selected
  · cases selected
  rename_i opened
  split at selected
  · rename_i head tail n line idle
    split at selected
    · rename_i pending
      split at selected
      · rename_i eligible
        cases selected
        have live := (Deadline.eligible _ _).mp eligible
        have openEq : s.closed = false := by
          cases eq : s.closed
          · rfl
          · exact False.elim (opened eq)
        exact ⟨openEq, ⟨tail, line⟩, ⟨n, idle⟩, pending, live⟩
      · cases selected
    · cases selected
  · cases selected

theorem probeFirst (c : Nat) (s : Order.State) (p : Pool.State) (closed : Bool)
    (due now i n : Nat) (tail : List Nat) (opened : s.closed = false)
    (line : s.line = i :: tail) (idle : p.idle = n+1) :
    let a := decideHead s p false closed due now
    advance s a = s ∧ checkout c p a = { p with idle := n } := by
  dsimp only
  rw [decideHead, opened, line, idle]
  refine ⟨rfl, ?_⟩
  change Pool.step c p (.offer false) = _
  rw [Pool.step, idle]
  rfl

theorem firstLive (s : Order.State) (p : Pool.State) (due now i n : Nat)
    (tail : List Nat) (opened : s.closed = false)
    (line : s.line = i :: tail) (idle : p.idle = n+1) (early : now < due) :
    decideHead s p true false due now = .give i := by
  have live := (Deadline.eligible ⟨i, due, false⟩ now).mpr ⟨rfl, early⟩
  rw [decideHead, opened, line, idle]
  dsimp only
  rw [live]
  rfl

theorem skip (c : Nat) (s : Order.State) (p : Pool.State) (closed : Bool)
    (due now i n : Nat) (tail : List Nat) (opened : s.closed = false)
    (line : s.line = i :: tail) (idle : p.idle = n+1) (gone : closed = true ∨ due ≤ now) :
    let a := decideHead s p true closed due now
    advance s a = { s with line := tail } ∧ checkout c p a = p := by
  have skipped : decideHead s p true closed due now = .skip := by
    rw [decideHead, opened, line, idle]
    dsimp only
    cases eq : Deadline.waiting ⟨i, due, closed⟩ now
    · rfl
    · rfl
    · obtain ⟨openReply, early⟩ := (Deadline.eligible _ _).mp eq
      rcases gone with late | late
      · cases late.symm.trans openReply
      · exact False.elim (Nat.not_lt_of_ge late early)
  dsimp only
  rw [skipped, advance, Order.step, line]
  exact ⟨rfl, rfl⟩

theorem minted (xs : List Pool.Claim) :
    read Pool.empty (xs ++ [Pool.fresh]) xs.length = Pool.fresh := by
  induction xs with
  | nil => rfl
  | cons _ _ ih => exact ih

-- Independently scheduled operations may precede receipt. Only the actual
-- ticket needs to be held at this point.
theorem delivery (c : Nat) (p : Pool.State) (i due : Nat) (observed : Option Nat)
    (ok : Pool.valid c p) (held : (Pool.claim p i).phase = .held) :
    let answer := deliver i due observed
    let final := run (Pool.step c) p answer.2
    final.inUse = p.inUse ∧ result final i due observed answer.1 := by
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

-- The two histories can be any reachable prefixes. This is stronger than
-- requiring a particular interleaving before this owner's decision.
theorem handoff (c : Nat) (order : List Order.Event) (pool : List Pool.Event)
    (quiet closed : Bool) (due now caller : Nat) (observed : Option Nat) :
    let s := run Order.step {} order
    let p := run (Pool.step c) {} pool
    let a := decideHead s p quiet closed due now
    let ticket := p.leases.length
    let answer := deliver ticket due observed
    let final := run (Pool.step c) (checkout c p a) answer.2
    a = .give caller →
      quiet = true ∧ closed = false ∧ now < due ∧
      (advance s a).offered = s.offered ++ [caller] ∧
      (advance s a).offered.Sublist s.joined ∧
      final.inUse = p.inUse + 1 ∧ result final ticket due observed answer.1 := by
  intro s p a ticket answer final give
  obtain ⟨opened, ⟨tail, line⟩, ⟨n, idle⟩, pending, live⟩ := enabled s p _ _ _ _ _ give
  have orderOk := Order.preserve s .offer (Order.reachable order)
  have issued : (advance s a).offered = s.offered ++ [caller] ∧
      (advance s a).offered.Sublist s.joined := by
    rw [give, advance]
    have sub := ((List.sublist_append_left _ _).trans orderOk.2.1).trans
      ((List.sublist_append_left _ _).trans orderOk.2.2.1)
    rw [Order.step, opened, line] at sub ⊢
    exact ⟨rfl, sub⟩
  have charged : (checkout c p a).inUse = p.inUse + 1 ∧
      (Pool.claim (checkout c p a) ticket).phase = .held := by
    rw [give, checkout, Pool.step, idle]
    refine ⟨rfl, ?_⟩
    change (read Pool.empty (p.leases ++ [Pool.fresh]) p.leases.length).phase = .held
    rw [minted]
    rfl
  have ok : Pool.valid c (checkout c p a) := by
    rw [give, checkout]
    exact Pool.preserve c p _ (Pool.reachable c pool)
  have after := delivery c _ ticket due observed ok charged.2
  exact ⟨pending, live.1, live.2, issued.1, issued.2, after.1.trans charged.1, after.2⟩

end Redis.Lease.Service
