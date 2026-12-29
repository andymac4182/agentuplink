import Std

namespace BackendFraming

def lengthMatches (declared : Option Nat) (chunked : Bool) (received : Nat) : Bool :=
  match declared with
  | none => true
  | some expected => !chunked && (expected == received)

def chunkEnd (size received : Nat) : Option Nat :=
  if size + 2 ≤ received then some (size + 2) else none

theorem declared_length_requires_identity_and_equality (expected received : Nat) (chunked : Bool) :
    lengthMatches (some expected) chunked received = true ↔
      chunked = false ∧ expected = received := by
  cases chunked <;> simp [lengthMatches]

theorem chunk_end_includes_both_separator_bytes (size received endIndex : Nat) :
    chunkEnd size received = some endIndex ↔ endIndex = size + 2 ∧ endIndex ≤ received := by
  unfold chunkEnd
  split <;> rename_i h <;> simp only [Option.some.injEq, reduceCtorEq, false_iff] <;> omega

theorem a_chunk_with_one_separator_byte_is_incomplete (size : Nat) :
    chunkEnd size (size + 1) = none := by
  simp [chunkEnd]

end BackendFraming
