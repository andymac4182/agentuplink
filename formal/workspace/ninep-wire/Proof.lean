namespace NinepWire

-- The Rust Reader starts with offset <= input.len(); raw() advances only
-- after checked_add and slice.get both succeed.
def rawStep (length offset count : Nat) : Nat × Bool :=
  if offset + count ≤ length then (offset + count, true) else (offset, false)

theorem raw_success_is_bounded
    (length offset count : Nat)
    (offsetValid : offset ≤ length)
    (fits : offset + count ≤ length) :
    rawStep length offset count = (offset + count, true) ∧
      offset ≤ length ∧ offset ≤ offset + count ∧ offset + count ≤ length := by
  constructor
  · simp [rawStep, fits]
  · exact ⟨offsetValid, Nat.le_add_right offset count, fits⟩

theorem raw_failure_keeps_cursor
    (length offset count : Nat)
    (doesNotFit : length < offset + count) :
    (rawStep length offset count).1 = offset := by
  simp [rawStep, Nat.not_le_of_gt doesNotFit]

end NinepWire
