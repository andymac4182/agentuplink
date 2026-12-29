import Std

namespace AcpFixtureRules

inductive IdKind where
  | stringValue
  | otherValue
  deriving DecidableEq

def typedKey (kind : IdKind) (payload : Nat) : IdKind × Nat := (kind, payload)

theorem string_and_nonstring_ids_are_disjoint (payload : Nat) :
    typedKey .stringValue payload ≠ typedKey .otherValue payload := by
  simp [typedKey]

theorem same_namespace_retains_payload_identity (kind : IdKind) (left right : Nat)
    (same : typedKey kind left = typedKey kind right) : left = right := by
  simp [typedKey] at same
  exact same

inductive StopReason where
  | cancelled
  | refusal
  | endTurn
  deriving DecidableEq

def stopReason (cancelled rejected : Bool) : StopReason :=
  if cancelled then .cancelled else if rejected then .refusal else .endTurn

theorem cancellation_precedes_rejection : stopReason true true = .cancelled := by
  rfl

theorem rejection_finishes_as_refusal : stopReason false true = .refusal := by
  rfl

theorem other_permission_outcomes_finish_turn : stopReason false false = .endTurn := by
  rfl

def validName (bytes : List Nat) : Bool :=
  !bytes.isEmpty && !(bytes.contains 10) && !(bytes.contains 13)

def appendMarker (bytes : List Nat) : Option (List Nat) :=
  if validName bytes then some (bytes ++ [10]) else none

theorem valid_marker_name_is_nonempty_without_linebreaks (bytes : List Nat) :
    validName bytes = true ↔ (bytes ≠ [] ∧ 10 ∉ bytes) ∧ 13 ∉ bytes := by
  simp [validName]

theorem accepted_marker_is_one_payload_and_one_newline (bytes : List Nat)
    (valid : validName bytes = true) : appendMarker bytes = some (bytes ++ [10]) := by
  simp [appendMarker, valid]

theorem empty_and_embedded_linebreak_markers_are_refused :
    appendMarker [] = none ∧ appendMarker [97, 10, 98] = none ∧
      appendMarker [97, 13, 98] = none := by
  decide

end AcpFixtureRules
