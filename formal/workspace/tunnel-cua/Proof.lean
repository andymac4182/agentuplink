import Std

namespace BackendEndpoint

def v4Loopback (address : Nat) : Prop :=
  address / 16777216 = 127

def v6Loopback (address : Nat) : Prop :=
  address = 1 ∨ address / 4294967296 = 65535 ∧ v4Loopback (address % 4294967296)

theorem mapped_ipv6_acceptance_matches_ipv4 (address : Nat) (range : address < 4294967296) :
    v6Loopback (65535 * 4294967296 + address) ↔ v4Loopback address := by
  unfold v6Loopback v4Loopback
  omega

theorem unbound_port_cannot_dispatch (validAddress : Prop) (port : Nat)
    (allowed : port > 0 ∧ validAddress) : port ≠ 0 := by
  omega

end BackendEndpoint

namespace InputWarning

inductive Hazard where
  | button | key | partialEffect
  deriving DecidableEq

inductive Input where
  | click | doubleClick | move | drag | scroll | typeText | pressKey | hotkey
  deriving DecidableEq

def possible : Input → Hazard → Bool
  | .click, .button | .doubleClick, .button | .drag, .button => true
  | .pressKey, .key | .hotkey, .key => true
  | .drag, .partialEffect | .scroll, .partialEffect | .typeText, .partialEffect => true
  | _, _ => false

def warning (history : List Input) (hazard : Hazard) : Bool :=
  history.any (fun action => possible action hazard)

theorem interruption_survives_union (history : List Input) (action : Input) (hazard : Hazard)
    (included : action ∈ history) (couldRemain : possible action hazard = true) :
    warning history hazard = true := by
  exact List.any_eq_true.mpr ⟨action, included, couldRemain⟩

def allInputs : List Input :=
  [.click, .doubleClick, .move, .drag, .scroll, .typeText, .pressKey, .hotkey]

theorem every_input_is_considered (action : Input) : action ∈ allInputs := by
  cases action <;> decide

theorem unknown_prior_input_warns_for_every_hazard (hazard : Hazard) :
    warning allInputs hazard = true := by
  cases hazard <;> decide

end InputWarning
