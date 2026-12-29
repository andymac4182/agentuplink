import Std

namespace AppBinding

inductive Binding where
  | provisional (active : Nat) | retained
  deriving DecidableEq

inductive Attempt where
  | started | notSent | possiblySent

def step (binding : Binding) (attempt : Attempt) : Binding :=
  match binding, attempt with
  | .provisional n, .started => .provisional (n + 1)
  | .provisional n, .notSent => .provisional (n - 1)
  | _, _ => .retained

theorem an_ambiguous_attempt_retains_the_binding (binding : Binding) :
    step binding .possiblySent = .retained := by
  cases binding <;> rfl

theorem retention_is_permanent (attempt : Attempt) :
    step .retained attempt = .retained := by
  cases attempt <;> rfl

theorem a_definite_unsent_attempt_only_releases_its_own_opening (active : Nat) :
    step (step (.provisional active) .started) .notSent = .provisional active := by
  simp [step]

end AppBinding
