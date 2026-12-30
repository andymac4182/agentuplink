import Std.Tactic

namespace PeerIdentityRotationQualification

def admissionDecision (revision actualGeneration : Option Nat) (expectedGeneration : Nat) :
    Option Nat :=
  match revision, actualGeneration with
  | some currentRevision, some actual =>
      if actual = expectedGeneration then some currentRevision else none
  | _, _ => none

theorem approved_matching_generation_returns_current_revision
    (revision expectedGeneration : Nat) :
    admissionDecision (some revision) (some expectedGeneration) expectedGeneration =
      some revision := by
  simp [admissionDecision]

theorem withdrawn_identity_is_rejected
    (actualGeneration : Option Nat) (expectedGeneration : Nat) :
    admissionDecision none actualGeneration expectedGeneration = none := by
  cases actualGeneration <;> rfl

theorem missing_generation_is_rejected
    (revision expectedGeneration : Nat) :
    admissionDecision (some revision) none expectedGeneration = none := by
  rfl

theorem wrong_generation_is_rejected
    (revision actualGeneration expectedGeneration : Nat)
    (different : actualGeneration ≠ expectedGeneration) :
    admissionDecision (some revision) (some actualGeneration) expectedGeneration = none := by
  simp [admissionDecision, different]

end PeerIdentityRotationQualification
