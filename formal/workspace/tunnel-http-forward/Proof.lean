import Std

namespace HttpRecord

def valid (tag flags raw payload : Nat) : Prop :=
  flags = 0 ∧
    ((tag = 1 ∨ tag = 2) ∧ raw = 0 ∧ 0 < payload ∧ payload ≤ 16384 ∨
     tag = 3 ∧ raw = 0 ∧ 0 < payload ∧ payload ≤ 65528 ∨
     tag = 4 ∧ raw = 0 ∧ payload = 0 ∨
     tag = 5 ∧ 512 ≤ raw ∧ raw ≤ 16384 ∧ payload < raw ∧ raw ≤ 32 * payload)

theorem wire_record_fits (tag flags raw payload : Nat)
    (accepted : valid tag flags raw payload) : 8 + payload ≤ 65536 := by
  unfold valid at accepted
  omega

theorem compressed_record_has_positive_bounded_expansion (flags raw payload : Nat)
    (accepted : valid 5 flags raw payload) :
    0 < payload ∧ payload < raw ∧ raw ≤ 16384 ∧ raw ≤ 32 * payload := by
  unfold valid at accepted
  omega

theorem end_record_has_no_payload_or_reserved_bits (flags raw payload : Nat)
    (accepted : valid 4 flags raw payload) : flags = 0 ∧ raw = 0 ∧ payload = 0 := by
  unfold valid at accepted
  omega

end HttpRecord
