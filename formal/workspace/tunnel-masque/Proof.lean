import Std

namespace MasqueTarget

def port (sequence : Nat) : Nat :=
  49152 + sequence % 16384

theorem dynamic_range (sequence : Nat) :
    49152 ≤ port sequence ∧ port sequence ≤ 65535 := by
  unfold port
  omega

theorem adjacent_offers_differ (sequence : Nat) :
    port sequence ≠ port ((sequence + 1) % 65536) := by
  unfold port
  omega

end MasqueTarget
