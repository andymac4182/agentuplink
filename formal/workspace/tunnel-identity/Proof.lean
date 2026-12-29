import Std

namespace CertificateRoles

def accepted (markers : Nat) (empty : Bool) : Bool :=
  !empty && (markers == 1)

theorem accepting_requires_one_nonempty_marker (markers : Nat) (empty : Bool) :
    accepted markers empty = true ↔ markers = 1 ∧ empty = false := by
  cases empty <;> simp [accepted]

theorem a_second_marker_refuses (markers : Nat) (atLeastOne : 1 ≤ markers) (empty : Bool) :
    accepted (markers + 1) empty = false := by
  have nonzero : markers ≠ 0 := by omega
  simp [accepted, nonzero]

theorem unrelated_names_do_not_supply_a_role : accepted 0 false = false := rfl

end CertificateRoles
