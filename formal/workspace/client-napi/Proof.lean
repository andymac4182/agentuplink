import Std

namespace ClientNapi

inductive OverflowAction where
  | enqueue
  | replaceStatus (index : Nat)
  | dropIncoming
  | replaceOldest
  deriving DecidableEq

def backlogAction (len capacity : Nat) (oldestStatus : Option Nat)
    (incomingStatus : Bool) : OverflowAction :=
  if len < capacity then
    .enqueue
  else
    match oldestStatus, incomingStatus with
    | some index, _ => .replaceStatus index
    | none, true => .dropIncoming
    | none, false => .replaceOldest

theorem queue_capacity_is_128 : 32 + 64 + 32 = 128 := by omega

theorem below_capacity_appends (len capacity : Nat) (below : len < capacity)
    (oldestStatus : Option Nat) (incomingStatus : Bool) :
    backlogAction len capacity oldestStatus incomingStatus = .enqueue := by
  simp [backlogAction, below]

theorem full_with_status_replaces_that_status (len capacity index : Nat)
    (full : capacity ≤ len) (incomingStatus : Bool) :
    backlogAction len capacity (some index) incomingStatus = .replaceStatus index := by
  simp [backlogAction, Nat.not_lt.mpr full]

theorem full_without_status_drops_incoming_status (len capacity : Nat)
    (full : capacity ≤ len) :
    backlogAction len capacity none true = .dropIncoming := by
  simp [backlogAction, Nat.not_lt.mpr full]

theorem full_without_status_replaces_oldest_transition (len capacity : Nat)
    (full : capacity ≤ len) :
    backlogAction len capacity none false = .replaceOldest := by
  simp [backlogAction, Nat.not_lt.mpr full]

end ClientNapi
