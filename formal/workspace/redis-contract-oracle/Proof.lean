import Std.Tactic

namespace ContractOracle

def threeDigitValue (n : Nat) : Nat :=
  n % 10 + 10 * (n / 10 % 10) + 100 * (n / 100)

theorem three_digit_decimal_reconstruction (n : Nat) :
    threeDigitValue n = n := by
  unfold threeDigitValue
  omega

def shortHeaderLength (n : Nat) : Nat :=
  if n < 10 then 4 else if n < 100 then 5 else if n < 1000 then 6 else 0

theorem supported_short_header_length_is_exactly_four_five_or_six
    (n : Nat) (h : n < 1000) :
    shortHeaderLength n = 4 ∨ shortHeaderLength n = 5 ∨ shortHeaderLength n = 6 := by
  by_cases h1 : n < 10
  · simp [shortHeaderLength, h1]
  · by_cases h2 : n < 100
    · simp [shortHeaderLength, h1, h2]
    · simp [shortHeaderLength, h1, h2, h]

end ContractOracle
