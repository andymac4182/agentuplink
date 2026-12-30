import Std.Tactic

namespace RedisBudgets

def checkedTotal (median maximum budget : Nat) (cpu : Bool) : Nat :=
  if cpu then median else if budget = 0 then maximum else median

theorem zero_heap_ceiling_checks_the_worst_repeat (median maximum : Nat) :
    checkedTotal median maximum 0 false = maximum := by
  simp [checkedTotal]

theorem cpu_ceiling_uses_the_median (median maximum budget : Nat) :
    checkedTotal median maximum budget true = median := by
  simp [checkedTotal]

theorem positive_heap_ceiling_uses_the_median
    (median maximum budget : Nat) (h : budget ≠ 0) :
    checkedTotal median maximum budget false = median := by
  simp [checkedTotal, h]

def overBudget (checked budget batches : Nat) : Bool :=
  decide (checked > budget * batches)

theorem exact_allowance_is_inclusive (budget batches : Nat) :
    overBudget (budget * batches) budget batches = false := by
  simp [overBudget]

theorem above_allowance_is_rejected (checked budget batches : Nat)
    (h : budget * batches < checked) :
    overBudget checked budget batches = true := by
  simp [overBudget, h]

def normalizedAllowance (budget count units : Nat) : Nat :=
  budget * (count / units)

theorem normalized_allowance_uses_complete_batch_count
    (budget units batches : Nat) (h : 0 < units) :
    normalizedAllowance budget (units * batches) units = budget * batches := by
  simp [normalizedAllowance, Nat.mul_div_cancel_left batches h]

end RedisBudgets
