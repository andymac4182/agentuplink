import Std

namespace FsProvider

inductive Decision where
  | dispatch
  | grantDenied
  | revisionChanged
  | expired
  deriving DecidableEq

def decide (revisionMatches fresh primitivesPermitted : Bool) : Decision :=
  if !revisionMatches then .revisionChanged
  else if !fresh then .expired
  else if !primitivesPermitted then .grantDenied
  else .dispatch

theorem revision_change_has_highest_precedence (fresh permitted : Bool) :
    decide false fresh permitted = .revisionChanged := by
  cases fresh <;> cases permitted <;> rfl

theorem expiry_precedes_primitive_refusal (permitted : Bool) :
    decide true false permitted = .expired := by
  cases permitted <;> rfl

theorem dispatch_requires_all_rechecks (revisionMatches fresh permitted : Bool) :
    decide revisionMatches fresh permitted = .dispatch ↔
      revisionMatches = true ∧ fresh = true ∧ permitted = true := by
  cases revisionMatches <;> cases fresh <;> cases permitted <;> simp [decide]

end FsProvider
