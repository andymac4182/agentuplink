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

namespace CarrierBackoff

def cap (initial : Nat) : Nat := initial * 20

def nextWait (current initial : Nat) : Nat := min (current * 2) (cap initial)

def afterRecoveredFailure (current initial activeFor : Nat) : Nat :=
  if cap initial < activeFor then initial else nextWait current initial

theorem next_wait_is_capped (current initial : Nat) :
    nextWait current initial ≤ cap initial := by
  exact Nat.min_le_right _ _

theorem next_wait_does_not_shrink (current initial : Nat) (current_large : initial ≤ current) :
    initial ≤ nextWait current initial := by
  unfold nextWait cap
  have current_bound : initial ≤ current * 2 := by omega
  have cap_bound : initial ≤ initial * 20 := by omega
  exact le_min current_bound cap_bound

theorem long_recovery_resets (current initial activeFor : Nat)
    (long_enough : cap initial < activeFor) :
    afterRecoveredFailure current initial activeFor = initial := by
  simp [afterRecoveredFailure, long_enough]

theorem short_recovery_keeps_backoff (current initial activeFor : Nat)
    (short_enough : activeFor ≤ cap initial) :
    afterRecoveredFailure current initial activeFor = nextWait current initial := by
  simp [afterRecoveredFailure, Nat.not_lt.mpr short_enough]

end CarrierBackoff
