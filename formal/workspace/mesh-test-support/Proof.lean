import Std.Tactic

namespace MeshTestSupport

def firstCommandBytes : Nat := 4 + 4 + 5 + 4 + 3

def parsePrefixModel (inputBytes : Nat) : Option Nat :=
  if firstCommandBytes ≤ inputBytes then some firstCommandBytes else none

theorem a_complete_first_command_does_not_consume_the_suffix
    (inputBytes consumed : Nat)
    (h : parsePrefixModel inputBytes = some consumed) :
    consumed = firstCommandBytes ∧ consumed ≤ inputBytes := by
  unfold parsePrefixModel at h
  by_cases hcomplete : firstCommandBytes ≤ inputBytes
  · simp [hcomplete] at h
    subst consumed
    exact ⟨rfl, hcomplete⟩
  · simp [hcomplete] at h

theorem an_incomplete_first_command_is_not_parsed (inputBytes : Nat)
    (h : inputBytes < firstCommandBytes) :
    parsePrefixModel inputBytes = none := by
  simp [parsePrefixModel, h]

end MeshTestSupport
