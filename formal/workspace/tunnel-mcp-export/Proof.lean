import Std

namespace McpExportLimits

def maxChildren : Nat := 64
def defaultChildren : Nat := 8
def maxSessionIdleSeconds : Nat := 86400
def defaultSessionIdleSeconds : Nat := 600

def childrenOk (children : Nat) : Bool :=
  decide (0 < children) && decide (children ≤ maxChildren)

def sessionIdleOk (seconds : Nat) : Bool :=
  decide (0 < seconds) && decide (seconds ≤ maxSessionIdleSeconds)

theorem child_count_iff_inclusive_bounds (children : Nat) :
    childrenOk children = true ↔ 0 < children ∧ children ≤ maxChildren := by
  simp [childrenOk]

theorem session_idle_iff_inclusive_bounds (seconds : Nat) :
    sessionIdleOk seconds = true ↔ 0 < seconds ∧ seconds ≤ maxSessionIdleSeconds := by
  simp [sessionIdleOk]

theorem default_child_count_is_valid : childrenOk defaultChildren = true := by
  decide

theorem default_session_idle_is_valid :
    sessionIdleOk defaultSessionIdleSeconds = true := by
  decide

end McpExportLimits
