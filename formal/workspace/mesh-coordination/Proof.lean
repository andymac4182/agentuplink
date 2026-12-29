import Std.Tactic

namespace MeshCoordination

def publicLengthsAllowed (namespaceBytes nameBytes : Nat) : Bool :=
  decide (0 < namespaceBytes ∧ namespaceBytes ≤ 128 ∧
    0 < nameBytes ∧ nameBytes ≤ 512)

theorem accepted_lengths_are_nonempty_and_bounded
    (namespaceBytes nameBytes : Nat)
    (h : publicLengthsAllowed namespaceBytes nameBytes = true) :
    0 < namespaceBytes ∧ namespaceBytes ≤ 128 ∧
      0 < nameBytes ∧ nameBytes ≤ 512 := by
  simpa [publicLengthsAllowed] using h

theorem maximum_public_lengths_are_accepted :
    publicLengthsAllowed 128 512 = true := by
  simp [publicLengthsAllowed]

theorem empty_namespace_is_rejected (nameBytes : Nat) :
    publicLengthsAllowed 0 nameBytes = false := by
  simp [publicLengthsAllowed]

theorem overlong_name_is_rejected (namespaceBytes nameBytes : Nat)
    (h : 512 < nameBytes) : publicLengthsAllowed namespaceBytes nameBytes = false := by
  simp [publicLengthsAllowed]
  omega

end MeshCoordination
