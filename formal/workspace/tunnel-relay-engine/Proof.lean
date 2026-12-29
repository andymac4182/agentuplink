import Std

namespace RefusalDrain

def mayDrain (declared : Option Nat) (expects : Bool) (limit : Nat) : Prop :=
  expects = false ∧ ∃ length, declared = some length ∧ length ≤ limit

def account (consumed length limit : Nat) : Option Nat :=
  if consumed + length ≤ limit then some (consumed + length) else none

theorem admission_requires_length_and_no_expectation (declared : Option Nat) (expects : Bool)
    (limit : Nat) (admitted : mayDrain declared expects limit) :
    expects = false ∧ declared.isSome := by
  obtain ⟨unconditional, length, hasLength, _⟩ := admitted
  simp [unconditional, hasLength]

theorem accounting_is_exact_and_bounded (consumed length limit total : Nat)
    (accepted : account consumed length limit = some total) :
    consumed ≤ total ∧ total = consumed + length ∧ total ≤ limit := by
  unfold account at accepted
  split at accepted
  next fits =>
    cases accepted
    omega
  next => contradiction

theorem no_allowance_means_no_growth (limit length : Nat) (positive : 0 < length) :
    account limit length limit = none := by
  have over : ¬ limit + length ≤ limit := by omega
  simp [account, over]

end RefusalDrain
