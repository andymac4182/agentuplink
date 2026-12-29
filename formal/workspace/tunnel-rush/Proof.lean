import Std

namespace RushReservation

abbrev eligible (next earliest arrival last between limit : Nat) : Prop :=
  max next earliest ≤ last ∧ arrival ≤ last ∧ max next earliest + between ≤ limit

def advance (next earliest arrival last between limit : Nat) : Option Nat :=
  if eligible next earliest arrival last between limit then
    some (max next earliest + between)
  else
    none

theorem refusal_iff_ineligible (next earliest arrival last between limit : Nat) :
    advance next earliest arrival last between limit = none ↔
      ¬ eligible next earliest arrival last between limit := by
  unfold advance
  split <;> simp_all

theorem accepted_slot_and_successor (next earliest arrival last between limit successor : Nat)
    (accepted : advance next earliest arrival last between limit = some successor) :
    arrival ≤ last ∧ max next earliest ≤ last ∧ successor = max next earliest + between ∧
      successor ≤ limit := by
  unfold advance at accepted
  split at accepted
  next available =>
    rcases available with ⟨slot, arrived, bounded⟩
    cases accepted
    exact ⟨arrived, slot, rfl, bounded⟩
  next => contradiction

end RushReservation
