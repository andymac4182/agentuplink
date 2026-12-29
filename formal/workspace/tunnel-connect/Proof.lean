import Std

namespace ConnectUpgrade

inductive Form where
  | websocket | capsules
  deriving DecidableEq

def choose (enabled websocket capsules : Bool) : Option Form :=
  if enabled then
    if websocket then some .websocket else if capsules then some .capsules else none
  else none

theorem extended_requires_connect (websocket capsules : Bool) :
    choose false websocket capsules = none := rfl

theorem legacy_requires_get_and_connection_upgrade
    (get connectionUpgrade websocket capsules : Bool)
    (refused : get = false ∨ connectionUpgrade = false) :
    choose (get && connectionUpgrade) websocket capsules = none := by
  rcases refused with h | h <;> simp [h, choose]

theorem websocket_precedes_capsules (capsules : Bool) :
    choose true true capsules = some .websocket := rfl

theorem capsules_require_matching_token :
    choose true false true = some .capsules ∧ choose true false false = none := by
  decide

end ConnectUpgrade
