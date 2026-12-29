import Std

namespace AuthorityPublication

inductive Phase where
  | unpublished
  | stale (version : Nat)
  | fresh (version : Nat)
  | fatal
  deriving DecidableEq

def confirm (phase : Phase) (version : Nat) : Option Phase :=
  match phase with
  | .fatal => none
  | .unpublished => some (.fresh version)
  | .stale old | .fresh old => if old < version then some (.fresh version) else none

def persistenceFailure (phase : Phase) : Option Phase :=
  match phase with
  | .fatal => none
  | _ => some .fatal

theorem fatal_never_releases_a_publication (version : Nat) :
    confirm .fatal version = none ∧ persistenceFailure .fatal = none := by
  exact ⟨rfl, rfl⟩

theorem restored_publication_requires_a_newer_version (old version : Nat) :
    confirm (.stale old) version = some (.fresh version) ↔ old < version := by
  simp [confirm]

theorem a_fresh_publication_cannot_regress (old version : Nat) :
    confirm (.fresh old) version = some (.fresh version) ↔ old < version := by
  simp [confirm]

end AuthorityPublication
