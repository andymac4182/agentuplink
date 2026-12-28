import Lifecycle

/- The effective deadline is independent of notification coalescing.
   Use already clamped ticks relative to the driver's clock origin. -/
namespace Redis.Drain

inductive Notice
  | shorten (due : Nat)
  | hear

structure Clock where
  due : Option Nat
  pending : Bool

-- The Boolean output is the decision to send a notice. Only a new
-- minimum can change an idle notification word to pending.
def tick (c : Clock) : Notice → Clock × Bool
  | .hear => (⟨c.due, false⟩, false)
  | .shorten d =>
    match c.due with
    | none => (⟨some d, true⟩, !c.pending)
    | some old =>
      if d < old then (⟨some d, true⟩, !c.pending) else (c, false)

def run (c : Clock) : List Notice → Clock
  | [] => c
  | a :: xs => run (tick c a).1 xs

def before (now : Nat) : Option Nat → Prop
  | none => True
  | some d => now < d

def allows (now : Nat) : Notice → Prop
  | .hear => True
  | .shorten d => now < d

def allFuture (now : Nat) : List Notice → Prop
  | [] => True
  | a :: xs => allows now a ∧ allFuture now xs

theorem coalesced (d : Option Nat) (n : Nat) :
    (tick ⟨d, true⟩ (.shorten n)).2 = false := by
  cases d with
  | none => rfl
  | some old =>
    dsimp only [tick]
    split <;> rfl

theorem restart (d n : Nat) (b : Bool) (early : n < d) :
    tick (tick ⟨some d, b⟩ .hear).1 (.shorten n) = (⟨some n, true⟩, true) := by
  change (if n < d then (Clock.mk (some n) true, true) else (Clock.mk (some d) false, false)) = _
  rw [if_pos early]

theorem one (now : Nat) (c : Clock) (a : Notice) :
    before now (tick c a).1.due ↔ before now c.due ∧ allows now a := by
  cases a with
  | hear => exact ⟨fun h => ⟨h, trivial⟩, fun h => h.1⟩
  | shorten d =>
    cases c with
    | mk old b =>
      cases old with
      | none => exact ⟨fun h => ⟨trivial, h⟩, fun h => h.2⟩
      | some k =>
        dsimp only [tick]
        split
        next early => exact ⟨fun h => ⟨Nat.lt_trans h early, h⟩, fun h => h.2⟩
        next later =>
          exact ⟨fun h => ⟨h, Nat.lt_of_lt_of_le h (Nat.le_of_not_lt later)⟩,
            fun h => h.1⟩

theorem every (now : Nat) (c : Clock) (xs : List Notice) :
    before now (run c xs).due ↔ before now c.due ∧ allFuture now xs := by
  induction xs generalizing c with
  | nil => exact ⟨fun h => ⟨h, trivial⟩, fun h => h.1⟩
  | cons a xs ih =>
    constructor
    · intro h
      have tailOpen := (ih (tick c a).1).mp h
      have first := (one now c a).mp tailOpen.1
      exact ⟨first.1, first.2, tailOpen.2⟩
    · intro h
      exact (ih (tick c a).1).mpr ⟨(one now c a).mpr ⟨h.1, h.2.1⟩, h.2.2⟩

def limit (request : Nat) : Option Nat → Nat
  | none => request
  | some d => if d < request then d else request

def drainDue (xs : List Notice) := (run ⟨none, false⟩ xs).due

theorem collected (now : Nat) (xs : List Notice) :
    before now (drainDue xs) ↔ allFuture now xs :=
  ⟨fun h => ((every now ⟨none, false⟩ xs).mp h).2,
   fun h => (every now ⟨none, false⟩ xs).mpr ⟨trivial, h⟩⟩

theorem effective (now request : Nat) (xs : List Notice) :
    now < limit request (drainDue xs) ↔ now < request ∧ allFuture now xs := by
  have ok := collected now xs
  cases h : drainDue xs with
  | none =>
    rw [h] at ok
    exact ⟨fun p => ⟨p, ok.mp trivial⟩, fun p => p.1⟩
  | some d =>
    rw [h] at ok
    dsimp only [limit]
    split
    next early =>
      exact ⟨fun p => ⟨Nat.lt_trans p early, ok.mp p⟩, fun p => ok.mpr p.2⟩
    next later =>
      exact ⟨fun p => ⟨p, ok.mp (Nat.lt_of_lt_of_le p (Nat.le_of_not_lt later))⟩,
        fun p => p.1⟩

open Lifecycle in
theorem late (now request : Nat) (xs : List Notice)
    (missed : ¬ (now < request ∧ allFuture now xs)) :
    step .waiting (sendAt now (limit request (drainDue xs))) = (.rejected, .finish .unsent) ∧
    step .sent (finishAt now (limit request (drainDue xs))) = (.unknown, .finish .uncertain) :=
  Lifecycle.deadline _ _ (Nat.le_of_not_lt (fun h => missed ((effective now request xs).mp h)))

-- At the first seal, a late success becomes a timeout. Failure keeps
-- its actual reason even when a shorter deadline arrived during cleanup.
def finishAtDrain {α : Type} (now : Nat) (timeout : α) (due : Option Nat) :
    Except α Unit → Except α Unit
  | .error e => .error e
  | .ok () =>
    match due with
    | none => .ok ()
    | some d => if d ≤ now then .error timeout else .ok ()

theorem finish {α : Type} (now : Nat) (timeout reason : α) (xs : List Notice) :
    finishAtDrain now timeout (drainDue xs) (.error reason) = .error reason ∧
    (allFuture now xs → finishAtDrain now timeout (drainDue xs) (.ok ()) = .ok ()) ∧
    (¬ allFuture now xs → finishAtDrain now timeout (drainDue xs) (.ok ()) = .error timeout) := by
  have ok := collected now xs
  refine ⟨rfl, ?_⟩
  cases h : drainDue xs with
  | none =>
    rw [h] at ok
    exact ⟨fun _ => rfl, fun late => False.elim (late (ok.mp trivial))⟩
  | some d =>
    rw [h] at ok
    dsimp only [finishAtDrain]
    constructor
    · intro early
      exact if_neg (Nat.not_le_of_lt (ok.mpr early))
    · intro late
      exact if_pos (Nat.le_of_not_lt (fun early => late (ok.mp early)))

example : drainDue [.shorten 8, .shorten 1, .hear, .shorten 9] = some 1 := rfl

#print axioms coalesced
#print axioms restart
#print axioms one
#print axioms every
#print axioms collected
#print axioms effective
#print axioms late
#print axioms finish
end Redis.Drain
