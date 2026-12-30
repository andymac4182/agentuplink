import Std.Tactic

namespace RedisTransportMeasure

structure Counts where
  values : Nat
  bytes : Nat
  deriving DecidableEq

def lookupCounts (keys hits bytesPerHit : Nat) : Counts :=
  ⟨keys, hits * bytesPerHit⟩

theorem lookup_counts_all_slots_and_only_found_payload_bytes
    (keys hits bytesPerHit : Nat) :
    (lookupCounts keys hits bytesPerHit).values = keys ∧
      (lookupCounts keys hits bytesPerHit).bytes = hits * bytesPerHit := by
  exact ⟨rfl, rfl⟩

theorem lookup_byte_total_is_bounded_by_all_slots
    (keys hits bytesPerHit : Nat) (h : hits ≤ keys) :
    (lookupCounts keys hits bytesPerHit).bytes ≤ keys * bytesPerHit := by
  simp [lookupCounts]
  exact Nat.mul_le_mul_right bytesPerHit h

end RedisTransportMeasure
