import Waiting

/- Owner::run can push one Want before Owner::serve removes closed entries.
   A complete sweep removes at least the entries already abandoned at its
   start. A concurrent cancellation may still leave an entry for next time.
   Treat it as occurring just after that sweep, keeping a worst-case count. -/
namespace Redis.Lease.Backlog
open Tickets Waiting

def sweepOne : Phase → Phase
  | .abandoned _ => .done
  | x => x

def trim : List Phase → List Phase
  | [] => []
  | x :: xs => sweepOne x :: trim xs

structure Owner where
  wait : Waiting.State := {}
  owesSweep : Bool := false

inductive Event | sweep | call (e : Waiting.Event)

def receives : Waiting.Event → Bool
  | .act _ .collect => true
  | _ => false

def step (m w : Nat) (s : Owner) : Event → Owner
  | .sweep => ⟨{ s.wait with calls := trim s.wait.calls }, false⟩
  | .call e =>
    if s.owesSweep && receives e then s
    else ⟨Waiting.step m w s.wait e, s.owesSweep || receives e⟩

def valid (m w : Nat) (s : Owner) : Prop :=
  Waiting.valid m w s.wait ∧
  total onLine s.wait.calls ≤ w + (if s.owesSweep then 1 else 0)

theorem trimmed (xs : List Phase) :
    total charged (trim xs) = total charged xs ∧
    total physical (trim xs) = total physical xs ∧
    total onLine (trim xs) ≤ total charged xs := by
  induction xs with
  | nil => exact ⟨rfl, rfl, Nat.le_refl _⟩
  | cons x xs ih =>
    rw [trim, total, total, total, total, total, ih.1, ih.2.1]
    refine ⟨?_, ?_, Nat.add_le_add ih.2.2 ?_⟩
    all_goals cases x <;> first | rfl | exact Nat.le_refl _ | exact Nat.zero_le _

theorem delta (room : Bool) (x : Phase) (op : Op) (i : Nat) :
    onLine (move room x op).next ≤ onLine x + (if receives (.act i op) then 1 else 0) := by
  cases x <;> cases op <;> cases room <;> first
    | exact Nat.le_refl _
    | exact Nat.zero_le _
    | exact Nat.le_succ _
    | dsimp only [move]; split <;> exact Nat.zero_le _

theorem growth (m w : Nat) (s : Waiting.State) (e : Waiting.Event) :
    total onLine (Waiting.step m w s e).calls ≤
    total onLine s.calls + (if receives e then 1 else 0) := by
  cases e with
  | enter =>
    rw [Waiting.step]
    split
    · dsimp only
      rw [issue]
      exact Nat.le_refl _
    · exact Nat.le_refl _
  | refusedDrop => exact Nat.le_refl _
  | act i op =>
    let room := decide (s.used < capacity m w)
    let x := (move room (attempt s i) op).next
    have noCreate : read .done s.calls i = .done → x = .done := by
      intro gone
      change (move room (read .done s.calls i) op).next = .done
      rw [gone, stopped]
    obtain ⟨n, old, new⟩ := frame onLine .done s.calls i x noCreate rfl
    change total onLine (put s.calls i x) ≤ _
    rw [old, new, Nat.add_assoc]
    exact Nat.add_le_add_left (delta _ _ _ _) _

theorem preserve (m w : Nat) (s : Owner) (e : Event) (h : valid m w s) :
    valid m w (step m w s e) := by
  cases e with
  | sweep =>
    obtain ⟨chargedEq, slotsEq, live, room, zero⟩ := h.1
    have ⟨charges, slots, line⟩ := trimmed s.wait.calls
    refine ⟨⟨chargedEq.trans charges.symm, slotsEq.trans slots.symm, live, room, ?_⟩, ?_⟩
    · intro z
      change trim s.wait.calls = []
      rw [zero z]
      rfl
    · rw [chargedEq] at live
      exact Nat.le_trans line live
  | call e =>
    rw [step]
    split
    · exact h
    · rename_i allowed
      refine ⟨Waiting.preserve m w s.wait e h.1, Nat.le_trans (growth m w s.wait e) ?_⟩
      have advance := Nat.add_le_add_right h.2 (if receives e then 1 else 0)
      dsimp only
      cases a : s.owesSweep <;> cases b : receives e <;>
        rw [a, b] at allowed advance <;> first | exact advance | exact False.elim (allowed rfl)

theorem reachable (m w : Nat) (es : List Event) : valid m w (run (step m w) {} es) :=
  invariant (preserve m w) {} es ⟨Waiting.reachable _ _ [], Nat.zero_le _⟩

-- The tighter mailbox-only bound still holds throughout Waiting.bounded.
-- This bound includes the separate line, even mid-turn before the sweep.
theorem combined (m w : Nat) (es : List Event) :
    let s := (run (step m w) {} es).wait
    total onLine s.calls + total message s.calls ≤ w + 1 + capacity m w := by
  have ⟨ok, line⟩ := reachable m w es
  have msgs : ∀ x, message x ≤ physical x := by
    intro x
    cases x <;> first | exact Nat.zero_le _ | exact Nat.le_refl _
  have cap := ok.2.2.2.1
  rw [ok.2.1] at cap
  refine Nat.add_le_add (Nat.le_trans line ?_) (Nat.le_trans (totalBound _ _ msgs _) cap)
  split <;> first | exact Nat.le_refl _ | exact Nat.le_succ _

end Redis.Lease.Backlog
