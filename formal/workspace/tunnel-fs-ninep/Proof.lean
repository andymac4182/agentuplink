import Std

namespace FsNineP

def openAccepted
    (access : Nat) (directory truncate append unsupported : Bool) : Prop :=
  access < 3 ∧
    unsupported = false ∧
    (directory = false ∨ (access = 0 ∧ truncate = false ∧ append = false)) ∧
    (access ≠ 0 ∨ (truncate = false ∧ append = false))

theorem read_only_truncation_is_refused (directory append : Bool) :
    ¬ openAccepted 0 directory true append false := by
  cases directory <;> cases append <;> simp [openAccepted]

theorem directory_mutation_is_refused (access : Nat) (truncate append : Bool)
    (writing : access ≠ 0) :
    ¬ openAccepted access true truncate append false := by
  intro accepted
  rcases accepted with ⟨_, _, directoryGate, _⟩
  cases directoryGate with
  | inl notDirectory => simp at notDirectory
  | inr readOnly => exact writing readOnly.1

theorem invalid_access_mode_is_refused (directory truncate append : Bool) :
    ¬ openAccepted 3 directory truncate append false := by
  simp [openAccepted]

def setattrClasses (mode size times : Bool) : Nat :=
  (if mode then 1 else 0) + (if size then 1 else 0) + (if times then 1 else 0)

def setattrMaskHasEffect (mode size atime mtime atimeSet mtimeSet : Bool) : Bool :=
  mode || size || atime || mtime || atimeSet || mtimeSet

theorem valid_setattr_mask_has_exact_primitive_classes
    (mode size atime mtime atimeSet mtimeSet : Bool)
    (effectful : setattrMaskHasEffect mode size atime mtime atimeSet mtimeSet = true) :
    setattrClasses mode size (atime || mtime || atimeSet || mtimeSet) > 0 := by
  cases mode <;> cases size <;> cases atime <;> cases mtime <;>
    cases atimeSet <;> cases mtimeSet <;> simp_all [setattrMaskHasEffect, setattrClasses]

end FsNineP
