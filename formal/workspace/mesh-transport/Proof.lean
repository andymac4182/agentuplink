import Std

namespace PeerSilence

inductive Heard where
  | answering
  | silent
  | gone
  deriving DecidableEq

def classify (received outstanding : Bool) (elapsed rtt notice : Nat)
    (followup : Option Nat) : Heard :=
  if received || !outstanding then .answering
  else
    match followup with
    | some waited =>
        if max (4 * rtt) 500 ≤ waited then .gone
        else if max notice (4 * rtt) ≤ elapsed then .silent else .answering
    | none =>
        if max notice (4 * rtt) ≤ elapsed then .silent else .answering

theorem progress_resets_suspicion (outstanding : Bool) (elapsed rtt notice : Nat)
    (followup : Option Nat) :
    classify true outstanding elapsed rtt notice followup = .answering := by
  simp [classify]

theorem idle_connection_stays_answering (received : Bool) (elapsed rtt notice : Nat)
    (followup : Option Nat) :
    classify received false elapsed rtt notice followup = .answering := by
  simp [classify]

theorem no_followup_cannot_close (elapsed rtt notice : Nat) :
    classify false true elapsed rtt notice none ≠ .gone := by
  by_cases due : max notice (4 * rtt) ≤ elapsed <;> simp [classify, due]

theorem followup_must_outlast_both_answer_bounds
    (elapsed rtt notice waited : Nat)
    (gone : classify false true elapsed rtt notice (some waited) = .gone) :
    4 * rtt ≤ waited ∧ 500 ≤ waited := by
  by_cases due : max (4 * rtt) 500 ≤ waited
  · exact ⟨Nat.le_trans (Nat.le_max_left _ _) due, Nat.le_trans (Nat.le_max_right _ _) due⟩
  · by_cases noticeDue : max notice (4 * rtt) ≤ elapsed <;>
      simp [classify, due, noticeDue] at gone

end PeerSilence
