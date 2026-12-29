import Std

namespace CapsuleInteger

def tagWidth (value : Nat) : Nat :=
  if value < 64 then 1 else if value < 16384 then 2 else if value < 1073741824 then 4 else 8

theorem width_counts_payload_bits (value : Nat) (bounded : value < 4611686018427387904) :
    value < 2 ^ (8 * tagWidth value - 2) := by
  unfold tagWidth
  split
  next short => exact short
  next =>
    split
    next medium => exact medium
    next =>
      split
      next long => exact long
      next => exact bounded

theorem marker_leaves_payload_unchanged (value marker modulus : Nat)
    (bounded : value < modulus) :
    (value + marker * modulus) % modulus = value := by
  rw [Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt bounded]

end CapsuleInteger
