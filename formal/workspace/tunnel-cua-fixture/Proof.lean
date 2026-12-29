import Std

namespace CuaFixtureRules

inductive Fault where
  | none
  | successFalse
  | truncate
  | drop
  | rejection (status : Nat)
  | unavailable
  | successAbsent
  | hang
  | override
  deriving DecidableEq

def encode (fault : Fault) : Nat :=
  match fault with
  | .none => 0
  | .successFalse => 1
  | .truncate => 2
  | .drop => 3
  | .rejection status => 4 + 256 * status
  | .unavailable => 5
  | .successAbsent => 6
  | .hang => 7
  | .override => 8

def decode (word : Nat) : Fault :=
  match word % 256 with
  | 1 => .successFalse
  | 2 => .truncate
  | 3 => .drop
  | 4 => .rejection (min (word / 256) 65535)
  | 5 => .unavailable
  | 6 => .successAbsent
  | 7 => .hang
  | 8 => .override
  | _ => .none

def rejectionStatus : Fault → Option Nat
  | .rejection status => some status
  | .unavailable => some 503
  | _ => none

def preDispatch (fault : Fault) : Bool := (rejectionStatus fault).isSome

theorem none_round_trips : decode (encode .none) = .none := by rfl
theorem success_false_round_trips : decode (encode .successFalse) = .successFalse := by rfl
theorem truncate_round_trips : decode (encode .truncate) = .truncate := by rfl
theorem drop_round_trips : decode (encode .drop) = .drop := by rfl

theorem rejection_status_round_trips (status : Nat) (bounded : status ≤ 65535) :
    decode (encode (.rejection status)) = .rejection status := by
  simp [decode, encode, Nat.mod_eq_of_lt]
  omega

theorem unavailable_round_trips : decode (encode .unavailable) = .unavailable := by rfl
theorem success_absent_round_trips : decode (encode .successAbsent) = .successAbsent := by rfl
theorem hang_round_trips : decode (encode .hang) = .hang := by rfl
theorem override_round_trips : decode (encode .override) = .override := by rfl

theorem pre_dispatch_exactly_matches_rejection_faults (fault : Fault) :
    preDispatch fault = true ↔
      (match fault with | .rejection _ | .unavailable => True | _ => False) := by
  cases fault <;> simp [preDispatch, rejectionStatus]

theorem unavailable_status_is_fixed : rejectionStatus .unavailable = some 503 := by rfl

def pointerClicks (command : Nat) : Nat :=
  if command = 2 then 2 else if command = 0 || command = 1 then 1 else 0

theorem double_click_counts_two_effects : pointerClicks 2 = 2 := by rfl
theorem single_click_counts_one_effect : pointerClicks 0 = 1 ∧ pointerClicks 1 = 1 := by decide
theorem non_click_commands_count_no_pointer_effect (command : Nat)
    (notClick : command ≠ 0) (notRightClick : command ≠ 1) (notDouble : command ≠ 2) :
    pointerClicks command = 0 := by
  simp [pointerClicks, notClick, notRightClick, notDouble]

end CuaFixtureRules
