import Std

namespace DeadmanWatch

inductive Decision where
  | standDown
  | fire
  | nothingWatched
  deriving DecidableEq

def token : List Nat := [115, 116, 97, 110, 100, 45, 100, 111, 119, 110, 10]

def decide (watched : Bool) (payload : List Nat) : Decision :=
  if payload = token then .standDown else if watched then .fire else .nothingWatched

def status : Decision → Option Nat
  | .standDown => some 0
  | .fire => none
  | .nothingWatched => some 11

theorem exact_token_stands_down (watched : Bool) : decide watched token = .standDown := by
  simp [decide]

theorem exact_token_precedes_missing_group : decide false token = .standDown := by
  rfl

theorem watched_non_token_fires (payload : List Nat) (different : payload ≠ token) :
    decide true payload = .fire := by
  simp [decide, different]

theorem unwatched_non_token_reports_no_target (payload : List Nat)
    (different : payload ≠ token) : decide false payload = .nothingWatched := by
  simp [decide, different]

theorem fire_requires_watched_non_token (watched : Bool) (payload : List Nat)
    (fires : decide watched payload = .fire) : watched = true ∧ payload ≠ token := by
  by_cases exactToken : payload = token
  · simp [decide, exactToken] at fires
  · cases watched with
    | false => simp [decide, exactToken] at fires
    | true =>
        simp [decide, exactToken] at fires
        exact ⟨rfl, exactToken⟩

theorem stand_down_requires_exact_token (watched : Bool) (payload : List Nat)
    (stands : decide watched payload = .standDown) : payload = token := by
  by_cases exactToken : payload = token
  · exact exactToken
  · cases watched <;> simp [decide, exactToken] at stands

theorem exit_statuses_are_distinct : status .standDown ≠ status .nothingWatched := by
  decide

theorem fire_has_no_stand_down_status : status .fire = none := by
  rfl

end DeadmanWatch
