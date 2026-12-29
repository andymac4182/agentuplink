import Std

namespace ChildProcess

inductive Phase where
  | running
  | killRequested
  | exitedNaturally
  | exitedAfterStop
  deriving DecidableEq

inductive Event where
  | killRequested
  | reaped
  deriving DecidableEq

def step : Phase → Event → Option Phase
  | .running, .killRequested => some .killRequested
  | .running, .reaped => some .exitedNaturally
  | .killRequested, .reaped => some .exitedAfterStop
  | .exitedNaturally, .killRequested => some .exitedAfterStop
  | _, _ => none

theorem kill_before_reap_is_remembered :
    step .killRequested .reaped = some .exitedAfterStop := by
  rfl

theorem kill_after_natural_reap_is_remembered :
    step .exitedNaturally .killRequested = some .exitedAfterStop := by
  rfl

theorem repeated_kill_is_refused :
    step .killRequested .killRequested = none := by
  rfl

theorem second_reap_is_refused :
    step .exitedNaturally .reaped = none ∧ step .exitedAfterStop .reaped = none := by
  constructor <;> rfl

end ChildProcess
