import Std.Tactic

namespace MeshCacheBudgets

def maxU64 : Nat := 18446744073709551615

def byteCeiling (allocations : Nat) (calibratedBytes : Option Nat) : Nat :=
  if allocations = 0 then 0 else calibratedBytes.getD maxU64

theorem zero_allocation_rows_keep_a_zero_byte_ceiling (calibratedBytes : Option Nat) :
    byteCeiling 0 calibratedBytes = 0 := by
  simp [byteCeiling]

theorem positive_rows_use_the_reviewed_ceiling
    (allocations calibratedBytes : Nat) (h : 0 < allocations) :
    byteCeiling allocations (some calibratedBytes) = calibratedBytes := by
  simp [byteCeiling, Nat.ne_of_gt h]

theorem unconfigured_positive_rows_use_the_u64_ceiling
    (allocations : Nat) (h : 0 < allocations) :
    byteCeiling allocations none = maxU64 := by
  simp [byteCeiling, maxU64, Nat.ne_of_gt h]

end MeshCacheBudgets
