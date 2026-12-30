import Std

namespace AcpLifecycle

inductive Phase where
  | starting
  | ready
  | draining
  | stopped
  | failed
  deriving DecidableEq

inductive Event where
  | initialized
  | drainRequested
  | reaped
  | failed
  deriving DecidableEq

def admits : Phase → Prop
  | .ready => True
  | _ => False

def terminal : Phase → Prop
  | .stopped | .failed => True
  | _ => False

def advance : Phase → Event → Option Phase
  | .starting, .initialized => some .ready
  | .starting, .drainRequested => some .draining
  | .ready, .drainRequested => some .draining
  | .draining, .reaped => some .stopped
  | .starting, .reaped => some .failed
  | .ready, .reaped => some .failed
  | .starting, .failed => some .failed
  | .ready, .failed => some .failed
  | .draining, .failed => some .failed
  | _, _ => none

theorem terminal_states_do_not_admit (phase : Phase) (isTerminal : terminal phase) :
    ¬ admits phase := by
  cases phase <;> simp_all [terminal, admits]

theorem stopped_only_follows_draining (phase : Phase) (event : Event)
    (stopped : advance phase event = some .stopped) : phase = .draining := by
  cases phase <;> cases event <;> simp [advance] at stopped ⊢

theorem reaped_before_drain_fails :
    advance .starting .reaped = some .failed ∧
    advance .ready .reaped = some .failed := by
  constructor <;> rfl

theorem draining_reap_stops : advance .draining .reaped = some .stopped := by
  rfl

end AcpLifecycle

namespace AcpSessionOptions

inductive SetupDecision where
  | omitted
  | validate
  | refuseUnadvertised
  deriving DecidableEq

inductive AppliedDecision where
  | omit
  | agentValues
  deriving DecidableEq

def setupOptionsAdmission (advertised present : Bool) : SetupDecision :=
  if !present then .omitted else if advertised then .validate else .refuseUnadvertised

def mayParseAgentResponse (advertised : Bool) : Bool := advertised

def selectAppliedOptions (advertised agentReturnedOptions : Bool) : AppliedDecision :=
  if advertised && agentReturnedOptions then .agentValues else .omit

theorem omitted_options_need_no_advertisement (advertised : Bool) :
    setupOptionsAdmission advertised false = .omitted := by
  cases advertised <;> rfl

theorem advertised_options_are_validated :
    setupOptionsAdmission true true = .validate := rfl

theorem unadvertised_options_are_refused :
    setupOptionsAdmission false true = .refuseUnadvertised := rfl

theorem separate_connections_make_independent_admission (first second : Bool)
    (different : first ≠ second) :
    setupOptionsAdmission first true ≠ setupOptionsAdmission second true := by
  cases first <;> cases second <;> simp_all [setupOptionsAdmission]

theorem unadvertised_response_is_not_parsed_or_selected (agentReturnedOptions : Bool) :
    mayParseAgentResponse false = false ∧
    selectAppliedOptions false agentReturnedOptions = .omit := by
  cases agentReturnedOptions <;> rfl

theorem agent_response_is_parsed_iff_advertised (advertised : Bool) :
    mayParseAgentResponse advertised = true ↔ advertised = true := by
  cases advertised <;> rfl

theorem applied_options_are_selected_iff_advertised_and_returned
    (advertised agentReturnedOptions : Bool) :
    selectAppliedOptions advertised agentReturnedOptions = .agentValues ↔
      advertised = true ∧ agentReturnedOptions = true := by
  cases advertised <;> cases agentReturnedOptions <;> simp [selectAppliedOptions]

theorem missing_agent_values_are_not_synthesized :
    selectAppliedOptions true false = .omit := rfl

theorem actual_agent_values_can_be_selected :
    selectAppliedOptions true true = .agentValues := rfl

end AcpSessionOptions
