import Std

namespace HttpProgress

inductive Kind where
  | firstHead
  | record
  | creditStall
  | finAfterEnd
  deriving DecidableEq

def valid (nanos : Nat) : Prop :=
  0 < nanos ∧ nanos ≤ 600000000000

def replace (before : Kind → Nat) (which : Kind) (nanos : Nat) : Option (Kind → Nat) :=
  if 0 < nanos ∧ nanos ≤ 600000000000 then
    some (fun kind => if kind = which then nanos else before kind)
  else none

theorem rejection_iff_outside_budget (before : Kind → Nat) (which : Kind) (nanos : Nat) :
    replace before which nanos = none ↔ ¬ valid nanos := by
  unfold replace valid
  split <;> simp_all

theorem accepted_field_is_exact (before after : Kind → Nat) (which : Kind) (nanos : Nat)
    (accepted : replace before which nanos = some after) :
    valid nanos ∧ after which = nanos := by
  unfold replace at accepted
  split at accepted
  next h =>
    cases accepted
    exact ⟨h, if_pos rfl⟩
  next => contradiction

theorem other_fields_persist (before after : Kind → Nat) (which other : Kind) (nanos : Nat)
    (accepted : replace before which nanos = some after) (different : other ≠ which) :
    after other = before other := by
  unfold replace at accepted
  split at accepted
  next =>
    cases accepted
    exact if_neg different
  next => contradiction

end HttpProgress
