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
