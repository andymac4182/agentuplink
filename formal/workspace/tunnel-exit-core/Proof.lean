import Std

namespace ExitAdmission

inductive State where
  | open
  | frozen
  | closing

inductive Event where
  | freeze
  | resume
  | goAway

def flags : State → Bool × Bool
  | .open => (true, false)
  | .frozen => (false, true)
  | .closing => (false, false)

def step (state : State) : Event → State
  | .freeze => .frozen
  | .resume => .open
  | .goAway => match state with
    | .frozen => .frozen
    | _ => .closing

def stepFlags (before : Bool × Bool) : Event → Bool × Bool
  | .freeze => (false, true)
  | .resume => (true, false)
  | .goAway => (false, before.2)

theorem step_refinement (state : State) (event : Event) :
    flags (step state event) = stepFlags (flags state) event := by
  cases state <;> cases event <;> rfl

theorem trace_refinement (events : List Event) (initial : State) :
    flags (events.foldl step initial) = events.foldl stepFlags (flags initial) := by
  induction events generalizing initial with
  | nil => rfl
  | cons event rest ih =>
    simp only [List.foldl_cons]
    rw [ih, step_refinement]

theorem a_trace_never_opens_and_freezes_together (events : List Event) (initial : State) :
    let result := flags (events.foldl step initial)
    (result.1 && result.2) = false := by
  cases events.foldl step initial <;> rfl

end ExitAdmission

namespace CursorReport

def validCounts (total limit reported omitted entries : Nat) : Prop :=
  reported = min total limit ∧ omitted = total - min total limit ∧ entries = reported

theorem counts_are_exact (total limit reported omitted entries : Nat) :
    validCounts total limit reported omitted entries ↔
      entries = reported ∧ reported ≤ limit ∧ (omitted = 0 ∨ reported = limit) ∧
      reported + omitted = total := by
  unfold validCounts
  omega

def confirmed (fence : Option Nat) (accepted : Bool) : Option Nat :=
  if accepted then fence else none

theorem exact_ack (fence : Option Nat) (accepted : Bool) (cursor : Nat) :
    confirmed fence accepted = some cursor ↔ accepted = true ∧ fence = some cursor := by
  cases accepted <;> simp [confirmed]

end CursorReport
