import Std

namespace RefusalWindow

def admit (start used now width burst : Nat) : Option (Nat × Nat) :=
  let (slot, count) := if width ≤ now - start then (now, 0) else (start, used)
  if count < burst then some (slot, count + 1) else none

theorem fresh_window (start used now width burst : Nat) (expired : width ≤ now - start) :
    admit start used now width burst = (if 0 < burst then some (now, 1) else none) := by
  simp [admit, expired]

theorem existing_window (start used now width burst : Nat) (active : now - start < width) :
    admit start used now width burst = (if used < burst then some (start, used + 1) else none) := by
  simp [admit, Nat.not_le.mpr active]

theorem admitted_count_stays_bounded (start used now width burst nextStart nextCount : Nat)
    (accepted : admit start used now width burst = some (nextStart, nextCount)) :
    0 < nextCount ∧ nextCount ≤ burst := by
  by_cases expired : width ≤ now - start
  · rw [fresh_window start used now width burst expired] at accepted
    split at accepted
    next positive =>
      cases accepted
      omega
    next => contradiction
  · rw [existing_window start used now width burst (Nat.lt_of_not_ge expired)] at accepted
    split at accepted
    next room =>
      cases accepted
      omega
    next => contradiction

end RefusalWindow

namespace PeerDrain

inductive Listener where
  | serving
  | closed
  | draining (deadline : Nat)
  deriving DecidableEq

inductive Command where
  | close
  | beginDrain (deadline : Nat)

-- The signal retains its current state after a refused command.
def publish : Listener → Command → Listener
  | .serving, .close => .closed
  | .closed, .beginDrain deadline => .draining deadline
  | state, _ => state

theorem no_early_deadline (deadline : Nat) :
    publish .serving (.beginDrain deadline) = .serving := rfl

theorem admission_stays_closed (s : Listener) (h : s ≠ .serving) (events : List Command) :
    events.foldl publish s ≠ .serving := by
  induction events generalizing s with
  | nil => exact h
  | cons e rest ih =>
    apply ih (publish s e)
    cases s <;> cases e <;> simp_all [publish]

theorem deadline_is_published_once (d : Nat) (suffix : List Command) :
    (Command.close :: .beginDrain d :: suffix).foldl publish .serving = .draining d := by
  change suffix.foldl publish (.draining d) = .draining d
  induction suffix with
  | nil => rfl
  | cons event rest ih =>
    cases event <;> exact ih

-- Project the accepted connection events to the ordered shutdown milestones.
-- Abort reasons and task outcomes remain distinct in the Rust checks.
inductive Stage where
  | serving | requested | sent | completed | returned | interrupted
  | joined (planned : Bool) | watcherLost (planned : Bool)
  deriving DecidableEq

inductive Event where
  | request | emergency | sent | finishH3 | returned | interrupt | join | loseWatcher
  deriving DecidableEq

def step : Stage → Event → Option Stage
  | .serving, .request => some .requested
  | .serving, .emergency => some .interrupted
  | .requested, .sent => some .sent
  | .sent, .finishH3 => some .completed
  | .completed, .returned => some .returned
  | .requested, .interrupt | .sent, .interrupt | .completed, .interrupt => some .interrupted
  | .returned, .join => some (.joined true)
  | .interrupted, .join => some (.joined false)
  | .joined planned, .loseWatcher => some (.watcherLost planned)
  | _, _ => none

def run : Stage → List Event → Option Stage
  | state, [] => some state
  | state, event :: rest => (step state event).bind (fun next => run next rest)

-- The only successful sequence from each milestone. The interrupted route
-- cannot rejoin the planned route, even if its tasks later join cleanly.
def remaining : Stage → Option (List Event)
  | .serving => some [.request, .sent, .finishH3, .returned, .join]
  | .requested => some [.sent, .finishH3, .returned, .join]
  | .sent => some [.finishH3, .returned, .join]
  | .completed => some [.returned, .join]
  | .returned => some [.join]
  | .joined true => some []
  | _ => none

theorem planned_join_iff (s : Stage) (events : List Event) :
    run s events = some (.joined true) ↔ remaining s = some events := by
  induction events generalizing s with
  | nil =>
    cases s <;> simp [run, remaining]
    all_goals
      rename_i planned
      cases planned <;> simp
  | cons e rest ih =>
    cases s <;> cases e <;> simp [run, step, ih, remaining]
    all_goals
      rename_i planned
      cases planned <;> simp

theorem planned_order (events : List Event) :
    run .serving events = some (.joined true) ↔
      events = [.request, .sent, .finishH3, .returned, .join] := by
  rw [planned_join_iff]
  simp [remaining, eq_comm]

theorem interrupted_never_counts_as_planned (events : List Event) :
    run .interrupted events ≠ some (.joined true) := by
  simp [Ne, planned_join_iff, remaining]

theorem watcher_loss_preserves_route (planned : Bool) (event : Event) :
    step (.joined planned) event =
      (if event = .loseWatcher then some (.watcherLost planned) else none) := by
  cases event <;> rfl

theorem no_new_work_after_watcher_loss (planned : Bool) (event : Event) :
    step (.watcherLost planned) event = none := by
  cases event <;> rfl

end PeerDrain

namespace StreamRefusal

inductive Reason where
  | capacity
  | goAway
  deriving DecidableEq

inductive Head where
  | unseen
  | settled (reason : Option Reason)

def observe (state : Head) (next : Option Reason) : Head :=
  match state with
  | .unseen => .settled next
  | .settled _ => state

def evidence (state : Head) (cancelled : Bool) : Option Reason :=
  match state, cancelled with
  | .settled reason, false => reason
  | _, _ => none

def history (state : Head) (events : List (Option Reason)) : Head :=
  events.foldl observe state

theorem first_head_is_final (first : Option Reason) (rest : List (Option Reason)) :
    history (.settled first) rest = .settled first := by
  induction rest with
  | nil => rfl
  | cons event rest ih => exact ih

theorem refusal_requires_first_head (first : Option Reason) (rest : List (Option Reason)) :
    evidence (history .unseen (first :: rest)) false = first := by
  change evidence (history (.settled first) rest) false = first
  rw [first_head_is_final]
  rfl

theorem cancelled_write_keeps_its_error (state : Head) :
    evidence state true = none := by
  cases state <;> rfl

theorem no_read_no_evidence (cancelled : Bool) :
    evidence .unseen cancelled = none := by
  cases cancelled <;> rfl

end StreamRefusal
