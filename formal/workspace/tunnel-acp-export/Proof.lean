import Std

namespace AcpExportCapacity

def maxTracked : Nat := 256
def maxPerBinding : Nat := maxTracked / 8

def admits (live held : Nat) : Bool :=
  decide (live < maxTracked) && decide (held < maxPerBinding)

theorem admission_requires_both_caps (live held : Nat) :
    admits live held = true ↔ live < maxTracked ∧ held < maxPerBinding := by
  simp [admits]

theorem principal_cap_is_one_eighth : maxPerBinding = 32 := by
  decide

theorem principal_cap_is_below_global_cap : maxPerBinding < maxTracked := by
  decide

theorem full_global_table_refuses (held : Nat) : admits maxTracked held = false := by
  simp [admits]

theorem full_principal_table_refuses (live : Nat) : admits live maxPerBinding = false := by
  simp [admits]

end AcpExportCapacity
