import Std

namespace DeviceReferenceLayout

def fits (headerBytes payload suffix capacity : Nat) : Prop :=
  0 < payload ∧ headerBytes + payload + suffix ≤ capacity

theorem admitted_envelope_contains_both_complete_segments (headerBytes payload suffix capacity : Nat)
    (admitted : fits headerBytes payload suffix capacity) :
    headerBytes < headerBytes + payload ∧ headerBytes + payload ≤ headerBytes + payload + suffix ∧
    headerBytes + payload + suffix ≤ capacity := by
  rcases admitted with ⟨nonempty, bounded⟩
  exact ⟨by omega, Nat.le_add_right _ _, bounded⟩

theorem empty_provider_record_is_refused (headerBytes suffix capacity : Nat) :
    ¬ fits headerBytes 0 suffix capacity := by
  simp [fits]

theorem exact_capacity_is_accepted (headerBytes payload suffix : Nat) (nonempty : 0 < payload) :
    fits headerBytes payload suffix (headerBytes + payload + suffix) := ⟨nonempty, Nat.le_refl _⟩

end DeviceReferenceLayout
