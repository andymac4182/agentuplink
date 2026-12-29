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

namespace CancellationResourceLedger

def reserve (maximum current added : Nat) : Option Nat :=
  if current + added ≤ maximum then some (current + added) else none

theorem releasing_two_admitted_leases_preserves_the_other_count
    (maximum first second total : Nat)
    (admitted : reserve maximum first second = some total) :
    total - first = second ∧ total - first - second = 0 := by
  unfold reserve at admitted
  split at admitted
  · simp at admitted
    subst total
    simp
  · simp at admitted

theorem overflow_refuses_the_second_reservation
    (maximum first second : Nat) (overflow : maximum < first + second) :
    reserve maximum first second = none := by
  simp [reserve, Nat.not_le_of_lt overflow]

end CancellationResourceLedger
