import Std

namespace BodyCompressionWindow

def choose (rounded : Option Nat) : Nat :=
  match rounded with
  | none => 18
  | some exponent => min (max 10 exponent) 18

theorem encoder_window_is_bounded (rounded : Option Nat) :
    10 ≤ choose rounded ∧ choose rounded ≤ 18 := by
  cases rounded with
  | none => decide
  | some exponent =>
    exact ⟨Nat.le_min.mpr ⟨Nat.le_max_left 10 exponent, by decide⟩,
      Nat.min_le_right (max 10 exponent) 18⟩

theorem encoder_window_fits_decoder_limit (rounded : Option Nat) :
    choose rounded ≤ 20 := by
  exact Nat.le_trans (encoder_window_is_bounded rounded).2 (by decide)

theorem unknown_length_uses_default : choose none = 18 := rfl

end BodyCompressionWindow
