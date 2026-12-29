import Std

namespace PeerFrameAllowance

def charge (current requested maximum : Nat) : Option Nat :=
  if current + requested ≤ maximum then some (current + requested) else none

theorem admitted_charge_matches_exact_balance (current requested maximum next : Nat) :
    charge current requested maximum = some next ↔
      next = current + requested ∧ next ≤ maximum := by
  unfold charge
  split <;> simp only [Option.some.injEq, reduceCtorEq, false_iff] <;> omega

theorem a_refused_charge_exceeds_the_allowance (current requested maximum : Nat) :
    charge current requested maximum = none ↔ maximum < current + requested := by
  unfold charge
  split <;> simp only [reduceCtorEq, false_iff, true_iff] <;> omega

theorem adding_no_charge_may_keep_a_full_counter (maximum : Nat) :
    charge maximum 0 maximum = some maximum := by
  simp [charge]

end PeerFrameAllowance
