import Std

namespace RotationConfig

def valid (interval handshake overlap : Nat) : Prop :=
  0 < interval ∧ interval ≤ 86400 ∧
  0 < handshake ∧ handshake ≤ 300 ∧
  0 < overlap ∧ overlap ≤ 3600 ∧
  handshake < overlap ∧ overlap < interval

theorem exact_ordered_bounds (interval handshake overlap : Nat) :
    valid interval handshake overlap ↔
    0 < handshake ∧ handshake ≤ 300 ∧ handshake < overlap ∧
    overlap ≤ 3600 ∧ overlap < interval ∧ interval ≤ 86400 := by
  unfold valid
  omega

theorem interval_and_overlap_leave_headroom (interval handshake overlap : Nat)
    (accepted : valid interval handshake overlap) :
    0 < overlap - handshake ∧ 0 < interval - overlap ∧ handshake < interval := by
  unfold valid at accepted
  omega

end RotationConfig
