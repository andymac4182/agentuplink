import Std.Tactic

namespace MeshCache

def reserveModel (used charge limit : Nat) : Option Nat :=
  if used + charge ≤ limit then some (used + charge) else none

theorem reserve_success_is_bounded {used charge limit next : Nat}
    (h : reserveModel used charge limit = some next) :
    next = used + charge ∧ next ≤ limit := by
  by_cases hbound : used + charge ≤ limit
  · simp [reserveModel, hbound] at h
    subst next
    exact ⟨rfl, hbound⟩
  · simp [reserveModel, hbound] at h

theorem reserve_rejection_is_over_limit {used charge limit : Nat}
    (h : reserveModel used charge limit = none) :
    limit < used + charge := by
  by_cases hbound : used + charge ≤ limit
  · simp [reserveModel, hbound] at h
  · exact Nat.lt_of_not_ge hbound

def observe (prior : Option Nat) (deadlineAt : Nat) : Option Nat :=
  match prior with
  | none => some deadlineAt
  | some previous => some (Nat.min previous deadlineAt)

theorem observing_two_deadlines_records_the_minimum (a b : Nat) :
    observe (observe none a) b = some (Nat.min a b) := by
  simp [observe]

def dueModel (deadline now : Nat) : Bool := decide (deadline ≤ now)

theorem deadline_is_due_at_equality (deadline : Nat) :
    dueModel deadline deadline = true := by
  simp [dueModel]

theorem deadline_is_not_due_before_it (deadline now : Nat) (h : now < deadline) :
    dueModel deadline now = false := by
  simp [dueModel]
  omega

end MeshCache
