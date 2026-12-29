import Std

namespace RecoveryVersion

inductive Decision where
  | advance | rollback | conflict
  deriving DecidableEq

def decideVersion (highest : Option Nat) (received : Nat) : Decision :=
  match highest with
  | none => .advance
  | some last => if received < last then .rollback else if received = last then .conflict else .advance

theorem an_existing_anchor_advances_strictly (highest received : Nat) :
    decideVersion (some highest) received = .advance ↔ highest < received := by
  simp only [decideVersion]
  split <;> rename_i h
  · simp
    omega
  · split <;> simp <;> omega

theorem the_same_version_conflicts (version : Nat) :
    decideVersion (some version) version = .conflict := by
  simp [decideVersion]

theorem an_advancing_chain_cannot_accept_its_oldest_version
    (older anchor newest : Nat)
    (first : decideVersion (some older) anchor = .advance)
    (second : decideVersion (some anchor) newest = .advance) :
    decideVersion (some newest) older = .rollback := by
  have firstOrder := (an_existing_anchor_advances_strictly older anchor).mp first
  have secondOrder := (an_existing_anchor_advances_strictly anchor newest).mp second
  simp [decideVersion, Nat.lt_trans firstOrder secondOrder]

end RecoveryVersion
