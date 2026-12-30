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

namespace SessionRetention

inductive Decision where
  | keep
  | releaseLease
  | evictable (idleNs : Nat)

def decideRetention (idle : Option Nat) (held ambiguous : Bool) : Decision :=
  match idle with
  | none => .keep
  | some ns =>
    if !held then .evictable ns
    else if !ambiguous ∧ 300000000000 ≤ ns then .releaseLease
    else .keep

theorem active_is_protected (held ambiguous : Bool) :
    decideRetention none held ambiguous = .keep := rfl

theorem eviction_preserves_idle_time (idle : Option Nat) (held ambiguous : Bool) (elapsed : Nat) :
    decideRetention idle held ambiguous = .evictable elapsed ↔
      held = false ∧ idle = some elapsed := by
  cases idle <;> cases held <;> cases ambiguous <;> simp [decideRetention]
  split <;> simp

theorem release_requires_completed_idle (idle : Option Nat) (held ambiguous : Bool) :
    decideRetention idle held ambiguous = .releaseLease ↔
      held = true ∧ ambiguous = false ∧ ∃ ns, idle = some ns ∧ 300000000000 ≤ ns := by
  cases idle <;> cases held <;> cases ambiguous <;> simp [decideRetention]

end SessionRetention

namespace BackendMonitor

inductive State where
  | ready | confirming | draining

inductive Observation where
  | working | probeFailed | exited

def step : State → Observation → State
  | .draining, _ | _, .exited => .draining
  | _, .working => .ready
  | .ready, .probeFailed => .confirming
  | .confirming, .probeFailed => .draining

theorem admission_needs_health (s : State) (o : Observation) :
    step s o = .ready ↔ s ≠ .draining ∧ o = .working := by
  cases s <;> cases o <;> simp [step]

theorem confirm_one_missed_read (s : State) (o : Observation) :
    step s o = .confirming ↔ s = .ready ∧ o = .probeFailed := by
  cases s <;> cases o <;> simp [step]

theorem draining_is_final (events : List Observation) :
    events.foldl step .draining = .draining := by
  induction events with
  | nil => rfl
  | cons e _ ih => cases e <;> exact ih

end BackendMonitor

namespace CuaRevocationWord

def highBit : Nat := 9223372036854775808
def activeMask : Nat := 9223372036854775807

structure Word where
  ended : Bool
  active : Nat
  active_valid : active ≤ activeMask

def admission (word : Word) : Option Nat :=
  if word.ended then none
  else if word.active = activeMask then none
  else some (word.active + 1)

def newlySealed (word : Word) : Bool := !word.ended

def endWord (word : Word) : Word := { word with ended := true }

def activityDropNotifies (word : Word) : Bool :=
  word.ended && word.active == 1

theorem active_mask_precedes_high_bit : activeMask + 1 = highBit := by decide

theorem sealed_admission_is_refused (active : Nat) (valid : active ≤ activeMask) :
    admission ⟨true, active, valid⟩ = none := by
  simp [admission]

theorem capacity_admission_is_refused :
    admission ⟨false, activeMask, Nat.le_refl activeMask⟩ = none := by
  simp [admission]

theorem admitted_increment_stays_below_high_bit (active : Nat)
    (valid : active ≤ activeMask) (notFull : active ≠ activeMask) :
    admission ⟨false, active, valid⟩ = some (active + 1) ∧ active + 1 ≤ activeMask := by
  have belowCapacity : active < activeMask := Nat.lt_of_le_of_ne valid notFull
  constructor
  · simp [admission, notFull]
  · simpa using Nat.succ_le_of_lt belowCapacity

theorem final_open_slot_reaches_capacity :
    admission ⟨false, 9223372036854775806, by decide⟩ =
      some 9223372036854775807 := by
  decide

theorem end_sets_seal_and_preserves_count (word : Word) :
    (endWord word).ended = true ∧ (endWord word).active = word.active := by
  cases word
  simp [endWord]

theorem end_is_idempotent (word : Word) : endWord (endWord word) = endWord word := by
  cases word
  rfl

theorem repeated_end_is_not_new (word : Word) : newlySealed (endWord word) = false := by
  cases word
  rfl

theorem end_reports_newly_sealed_iff_open (word : Word) :
    newlySealed word = true ↔ word.ended = false := by
  cases word with
  | mk ended active valid => cases ended <;> simp [newlySealed]

theorem completion_notifies_iff_last_sealed_activity (word : Word) :
    activityDropNotifies word = true ↔ word.ended = true ∧ word.active = 1 := by
  cases word with
  | mk ended active valid => cases ended <;> simp [activityDropNotifies]

theorem only_exact_last_sealed_boundary_notifies :
    activityDropNotifies ⟨true, 1, by decide⟩ = true ∧
      activityDropNotifies ⟨false, 1, by decide⟩ = false ∧
      activityDropNotifies ⟨true, 0, by decide⟩ = false ∧
      activityDropNotifies ⟨true, 2, by decide⟩ = false ∧
      activityDropNotifies ⟨true, activeMask, Nat.le_refl activeMask⟩ = false := by
  decide

end CuaRevocationWord
