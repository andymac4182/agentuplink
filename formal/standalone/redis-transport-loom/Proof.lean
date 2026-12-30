import Std.Tactic

namespace RedisTransportWords

structure Usage where
  commands : Nat
  bytes : Nat
  callers : Nat
  deriving DecidableEq

def take (used : Usage) (commandLimit byteLimit callerLimit : Nat)
    (commands bytes : Nat) : Option Usage :=
  if used.commands + commands ≤ commandLimit ∧
      used.bytes + bytes ≤ byteLimit ∧
      used.callers < callerLimit then
    some {
      commands := used.commands + commands
      bytes := used.bytes + bytes
      callers := used.callers + 1
    }
  else none

theorem admitted_share_updates_all_budgets
    (used next : Usage) (commandLimit byteLimit callerLimit commands bytes : Nat)
    (h : take used commandLimit byteLimit callerLimit commands bytes = some next) :
    next.commands = used.commands + commands ∧
    next.commands ≤ commandLimit ∧
    next.bytes = used.bytes + bytes ∧
    next.bytes ≤ byteLimit ∧
    next.callers = used.callers + 1 ∧
    next.callers ≤ callerLimit := by
  unfold take at h
  by_cases fits : used.commands + commands ≤ commandLimit ∧
      used.bytes + bytes ≤ byteLimit ∧ used.callers < callerLimit
  · simp [fits] at h
    subst next
    exact ⟨rfl, fits.1, rfl, fits.2.1, rfl, fits.2.2⟩
  · simp [fits] at h

theorem command_exhaustion_refuses_a_share
    (used : Usage) (commandLimit byteLimit callerLimit commands bytes : Nat)
    (hfull : used.commands + commands > commandLimit) :
    take used commandLimit byteLimit callerLimit commands bytes = none := by
  unfold take
  have hnot : ¬ (used.commands + commands ≤ commandLimit ∧
      used.bytes + bytes ≤ byteLimit ∧ used.callers < callerLimit) := by
    omega
  simp [hnot]

theorem byte_exhaustion_refuses_a_share
    (used : Usage) (commandLimit byteLimit callerLimit commands bytes : Nat)
    (hfull : used.bytes + bytes > byteLimit) :
    take used commandLimit byteLimit callerLimit commands bytes = none := by
  unfold take
  have hnot : ¬ (used.commands + commands ≤ commandLimit ∧
      used.bytes + bytes ≤ byteLimit ∧ used.callers < callerLimit) := by
    omega
  simp [hnot]

def turnAllows (waiting head : Bool) : Prop :=
  head = true ∨ waiting = false

theorem non_head_caller_cannot_bypass_waiting_turn
    (waiting : Bool) (hwaiting : waiting = true) :
    ¬ turnAllows waiting false := by
  simp [turnAllows, hwaiting]

theorem fifo_head_can_use_a_returned_turn (waiting : Bool) :
    turnAllows waiting true := by
  simp [turnAllows]

def tell (pending : Bool) : Bool × Bool := (!pending, true)

def hear : Bool := false

theorem repeated_left_notice_is_coalesced :
    (tell (tell false).2).1 = false := by
  simp [tell]

theorem heard_left_notice_rearms_the_next_signal :
    (tell hear).1 = true := by
  simp [tell, hear]

inductive Dispatch where
  | waiting
  | withdrawn
  | sent
  deriving DecidableEq

def decide (state : Dispatch) (next : Dispatch) : Option Dispatch :=
  if state = .waiting then some next else none

theorem first_dispatch_decision_wins
    (next other : Dispatch) (hnext : next ≠ .waiting) :
    decide next other = none := by
  cases next <;> simp [decide] at *

theorem send_and_withdraw_cannot_both_claim_waiting :
    decide .waiting .sent = some .sent ∧
    decide .sent .withdrawn = none ∧
    decide .waiting .withdrawn = some .withdrawn ∧
    decide .withdrawn .sent = none := by
  simp [decide]

theorem a_sent_or_withdrawn_request_is_terminal
    (next : Dispatch) (h : next = .sent ∨ next = .withdrawn) :
    decide next .sent = none ∧ decide next .withdrawn = none := by
  rcases h with hsent | hwithdrawn <;> subst next <;> simp [decide]

end RedisTransportWords
