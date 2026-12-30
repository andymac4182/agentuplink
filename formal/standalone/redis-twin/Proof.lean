import Std.Tactic

namespace RedisTwinAdmission

structure State where
  queueUsed : Nat
  queueLimit : Nat
  bytesUsed : Nat
  byteLimit : Nat
  callersUsed : Nat
  callerLimit : Nat
  waiting : Bool
  closed : Bool
  deriving DecidableEq

abbrev admissible (s : State) (bytes : Nat) (head : Bool) : Prop :=
  s.closed = false ∧
  (head = true ∨ s.waiting = false) ∧
  bytes > 0 ∧
  s.queueUsed < s.queueLimit ∧
  s.bytesUsed + bytes ≤ s.byteLimit ∧
  s.callersUsed < s.callerLimit

def step (s : State) (bytes : Nat) (head : Bool) : Option State :=
  if admissible s bytes head then
    some { s with
      queueUsed := s.queueUsed + 1
      bytesUsed := s.bytesUsed + bytes
      callersUsed := s.callersUsed + 1 }
  else none

theorem accepted_claim_preserves_joint_bounds
    (s : State) (bytes : Nat) (head : Bool) (next : State)
    (h : step s bytes head = some next) :
    next.queueUsed = s.queueUsed + 1 ∧
    next.queueUsed ≤ s.queueLimit ∧
    next.bytesUsed = s.bytesUsed + bytes ∧
    next.bytesUsed ≤ s.byteLimit ∧
    next.callersUsed = s.callersUsed + 1 ∧
    next.callersUsed ≤ s.callerLimit := by
  unfold step at h
  by_cases gate : admissible s bytes head
  · rw [if_pos gate] at h
    injection h with same
    subst next
    unfold admissible at gate
    rcases gate with ⟨_, _, _, hqueue, hbytes, hcallers⟩
    exact ⟨rfl, hqueue, rfl, hbytes, rfl, hcallers⟩
  · rw [if_neg gate] at h
    cases h

theorem closed_word_refuses (s : State) (bytes : Nat) (head : Bool)
    (hclosed : s.closed = true) :
    step s bytes head = none := by
  simp [step, admissible, hclosed]

theorem non_head_waiter_cannot_bypass
    (s : State) (bytes : Nat)
    (hwaiting : s.waiting = true) :
    step s bytes false = none := by
  unfold step
  have gate : ¬ admissible s bytes false := by
    intro h
    unfold admissible at h
    rcases h with ⟨_, turn, _, _, _, _⟩
    simp [hwaiting] at turn
  simp [gate]

theorem full_queue_refuses_nonempty_request
    (s : State) (bytes : Nat)
    (hfull : s.queueUsed ≥ s.queueLimit) :
    step s bytes true = none := by
  unfold step
  have gate : ¬ admissible s bytes true := by
    intro h
    unfold admissible at h
    rcases h with ⟨_, _, _, hqueue, _, _⟩
    omega
  simp [gate]

theorem byte_limit_refuses_overflowing_request
    (s : State) (bytes : Nat)
    (hover : s.bytesUsed + bytes > s.byteLimit) :
    step s bytes true = none := by
  unfold step
  have gate : ¬ admissible s bytes true := by
    intro h
    unfold admissible at h
    rcases h with ⟨_, _, _, _, hbytes, _⟩
    omega
  simp [gate]

theorem head_may_enter_with_armed_waiter
    (s : State) (bytes : Nat)
    (hopen : s.closed = false)
    (hpositive : bytes > 0)
    (hqueue : s.queueUsed < s.queueLimit)
    (hbytes : s.bytesUsed + bytes ≤ s.byteLimit)
    (hcallers : s.callersUsed < s.callerLimit) :
    step s bytes true =
      some { s with
        queueUsed := s.queueUsed + 1
        bytesUsed := s.bytesUsed + bytes
        callersUsed := s.callersUsed + 1 } := by
  unfold step
  rw [if_pos (show admissible s bytes true from
    ⟨hopen, Or.inl rfl, hpositive, hqueue, hbytes, hcallers⟩)]

end RedisTwinAdmission
