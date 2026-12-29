import Std

namespace McpFixtureRules

inductive Route where
  | setsid
  | daemon
  deriving DecidableEq

def routeText : Route → String
  | .setsid => "setsid"
  | .daemon => "daemon"

def parseRoute (text : String) : Option Route :=
  if text = "setsid" then some .setsid
  else if text = "daemon" then some .daemon
  else none

theorem setsid_route_round_trips : parseRoute (routeText .setsid) = some .setsid := by
  rfl

theorem daemon_route_round_trips : parseRoute (routeText .daemon) = some .daemon := by
  rfl

theorem unknown_route_is_refused : parseRoute "daemon " = none := by
  rfl

theorem route_spellings_are_distinct : routeText .setsid ≠ routeText .daemon := by
  decide

def workerIndex (markerPrefix : String) : Option Nat :=
  if markerPrefix = "warm-a-mcp-" then some 0
  else if markerPrefix = "probe-m0-" then some 1
  else if markerPrefix = "probe-m1-" then some 2
  else none

def receiptRange (worker sequence : Nat) : Bool :=
  decide (worker < 3 && 0 < sequence && sequence ≤ 1_000_000)

theorem warm_worker_prefix_maps_to_zero : workerIndex "warm-a-mcp-" = some 0 := by
  rfl

theorem probe_m0_prefix_maps_to_one : workerIndex "probe-m0-" = some 1 := by
  rfl

theorem probe_m1_prefix_maps_to_two : workerIndex "probe-m1-" = some 2 := by
  rfl

theorem receipt_range_iff_worker_and_sequence_are_valid (worker sequence : Nat) :
    receiptRange worker sequence = true ↔
      (worker < 3 ∧ 0 < sequence) ∧ sequence ≤ 1_000_000 := by
  simp [receiptRange]

theorem first_sequence_is_valid (worker : Nat) (validWorker : worker < 3) :
    receiptRange worker 1 = true := by
  simp [receiptRange, validWorker]

theorem last_sequence_is_valid (worker : Nat) (validWorker : worker < 3) :
    receiptRange worker 1_000_000 = true := by
  simp [receiptRange, validWorker]

theorem zero_sequence_is_invalid (worker : Nat) : receiptRange worker 0 = false := by
  simp [receiptRange]

theorem sequence_above_limit_is_invalid (worker : Nat) :
    receiptRange worker 1_000_001 = false := by
  simp [receiptRange]

theorem unknown_worker_is_invalid (worker sequence : Nat) (outOfRange : 3 ≤ worker) :
    receiptRange worker sequence = false := by
  simp [receiptRange]
  intro workerValid _
  omega

end McpFixtureRules
