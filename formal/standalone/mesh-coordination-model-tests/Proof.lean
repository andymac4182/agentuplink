import Std.Tactic

namespace MeshCoordinationModel

def leaseIsCurrent (owner : Option (Nat × Nat)) (token generation : Nat) : Prop :=
  match owner with
  | none => False
  | some (ownerToken, ownerGeneration) =>
      ownerToken = token ∧ ownerGeneration = generation

theorem exact_live_owner_fence_is_current (token generation : Nat) :
    leaseIsCurrent (some (token, generation)) token generation := by
  simp [leaseIsCurrent]

theorem absent_owner_is_not_current (token generation : Nat) :
    ¬ leaseIsCurrent none token generation := by
  simp [leaseIsCurrent]

theorem different_token_is_not_current
    (ownerToken leaseToken ownerGeneration leaseGeneration : Nat)
    (different : ownerToken ≠ leaseToken) :
    ¬ leaseIsCurrent (some (ownerToken, ownerGeneration)) leaseToken leaseGeneration := by
  simp [leaseIsCurrent, different]

theorem older_generation_is_not_current
    (ownerToken leaseToken ownerGeneration leaseGeneration : Nat)
    (older : leaseGeneration < ownerGeneration) :
    ¬ leaseIsCurrent (some (ownerToken, ownerGeneration)) leaseToken leaseGeneration := by
  simp [leaseIsCurrent]
  omega

theorem replacement_generation_rejects_stale_lease
    (token oldGeneration replacementGeneration : Nat)
    (replacement_is_newer : oldGeneration < replacementGeneration) :
    ¬ leaseIsCurrent (some (token, replacementGeneration)) token oldGeneration := by
  simp [leaseIsCurrent]
  omega

end MeshCoordinationModel
