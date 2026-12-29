import Std

namespace RefusalWindow

def admit (start used now width burst : Nat) : Option (Nat × Nat) :=
  let (slot, count) := if width ≤ now - start then (now, 0) else (start, used)
  if count < burst then some (slot, count + 1) else none

theorem fresh_window (start used now width burst : Nat) (expired : width ≤ now - start) :
    admit start used now width burst = (if 0 < burst then some (now, 1) else none) := by
  simp [admit, expired]

theorem existing_window (start used now width burst : Nat) (active : now - start < width) :
    admit start used now width burst = (if used < burst then some (start, used + 1) else none) := by
  simp [admit, Nat.not_le.mpr active]

theorem admitted_count_stays_bounded (start used now width burst nextStart nextCount : Nat)
    (accepted : admit start used now width burst = some (nextStart, nextCount)) :
    0 < nextCount ∧ nextCount ≤ burst := by
  by_cases expired : width ≤ now - start
  · rw [fresh_window start used now width burst expired] at accepted
    split at accepted
    next positive =>
      cases accepted
      omega
    next => contradiction
  · rw [existing_window start used now width burst (Nat.lt_of_not_ge expired)] at accepted
    split at accepted
    next room =>
      cases accepted
      omega
    next => contradiction

end RefusalWindow
