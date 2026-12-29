import Std

namespace RelayReleaseBudget

def release (held most keep : Nat) : Nat :=
  min most (held - keep)

def afterDepartures (previous gone held keep : Nat) : Nat :=
  release held (previous - gone) keep

theorem release_respects_budget_and_floor (held most keep : Nat) :
    release held most keep ≤ most ∧ min held keep ≤ held - release held most keep := by
  have budget := Nat.min_le_left most (held - keep)
  have live := Nat.min_le_right most (held - keep)
  unfold release
  by_cases below : held ≤ keep
  · rw [Nat.min_eq_left below]
    omega
  · rw [Nat.min_eq_right (Nat.le_of_not_ge below)]
    omega

theorem departed_exits_cannot_restore_allowance (previous gone held keep : Nat) :
    afterDepartures previous gone held keep ≤ previous - gone := by
  exact Nat.min_le_left _ _

theorem exhausted_or_below_floor_cannot_release (previous gone held keep : Nat)
    (finished : previous ≤ gone ∨ held ≤ keep) :
    afterDepartures previous gone held keep = 0 := by
  rcases finished with spent | floor
  · simp [afterDepartures, release, Nat.sub_eq_zero_of_le spent]
  · simp [afterDepartures, release, Nat.sub_eq_zero_of_le floor]

end RelayReleaseBudget
