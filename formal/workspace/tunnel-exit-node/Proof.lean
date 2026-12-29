import Std

namespace Supervisor

inductive Phase where
  | starting
  | connecting (attempt : Option Nat)
  | ready (attempt session : Option Nat)
  | sessionStopping (attempt session : Option Nat)
  | backoff (attempt delay : Nat)
  | shutdown (attempt : Option Nat)

inductive Event where
  | connect
  | ready
  | snapshot (session : Nat)
  | ending
  | backoff (attempt delay : Nat)
  | shutdown

def attempt : Phase → Option Nat
  | .starting => none
  | .connecting n | .ready n _ | .sessionStopping n _ | .shutdown n => n
  | .backoff n _ => some n

def delay : Phase → Option Nat
  | .backoff _ wait => some wait
  | _ => none

def session : Phase → Option Nat
  | .ready _ snapshot | .sessionStopping _ snapshot => snapshot
  | _ => none

def step (phase : Phase) (event : Event) : Option Phase :=
  match phase, event with
  | .shutdown _, _ => none
  | _, .shutdown => some (.shutdown (attempt phase))
  | .starting, .connect => some (.connecting none)
  | .backoff n _, .connect => some (.connecting (some n))
  | .connecting n, .ready => some (.ready n none)
  | .ready n _, .snapshot s => some (.ready n (some s))
  | .connecting n, .ending => some (.sessionStopping n none)
  | .ready n s, .ending => some (.sessionStopping n s)
  | .connecting _, .backoff n wait | .sessionStopping _ _, .backoff n wait =>
    some (.backoff n wait)
  | _, _ => none

theorem shutdown_keeps_attempt_and_drops_live_state (before after : Phase)
    (accepted : step before .shutdown = some after) :
    attempt after = attempt before ∧ delay after = none ∧ session after = none := by
  cases before <;> simp [step, attempt] at accepted <;> subst after <;>
    simp [attempt, delay, session]

theorem shutdown_is_terminal (n : Option Nat) (event : Event) :
    step (.shutdown n) event = none := by
  cases event <;> rfl

end Supervisor
