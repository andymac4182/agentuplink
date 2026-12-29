import Std

namespace FsCore

inductive Capability where
  | read
  | write
  | list
  | delete
  deriving DecidableEq

def permits
    (nonempty : Bool)
    (grant required : Capability → Bool)
    (needsFeature feature : Bool) : Prop :=
  nonempty = true ∧
    (∀ capability, required capability = true → grant capability = true) ∧
    (needsFeature = false ∨ feature = true)

theorem permit_has_nonempty_grant
    (nonempty : Bool) (grant required : Capability → Bool)
    (needsFeature feature : Bool)
    (allowed : permits nonempty grant required needsFeature feature) :
    nonempty = true := by
  exact allowed.1

theorem permit_requires_each_named_capability
    (nonempty : Bool) (grant required : Capability → Bool)
    (needsFeature feature : Bool)
    (allowed : permits nonempty grant required needsFeature feature)
    (capability : Capability) (needed : required capability = true) :
    grant capability = true := by
  exact allowed.2.1 capability needed

def grantExtends (before after : Capability → Bool) : Prop :=
  ∀ capability, before capability = true → after capability = true

theorem grant_strengthening_preserves_permission
    (nonempty : Bool) (before after required : Capability → Bool)
    (needsFeature feature : Bool)
    (allowed : permits nonempty before required needsFeature feature)
    (grows : grantExtends before after) :
    permits nonempty after required needsFeature feature := by
  rcases allowed with ⟨admitted, capabilities, featureGate⟩
  exact ⟨admitted, fun capability needed => grows capability (capabilities capability needed), featureGate⟩

def everyPrimitivePermitted (checks : List Bool) : Prop :=
  ∀ check, check ∈ checks → check = true

theorem operation_advertisement_requires_each_primitive
    (checks : List Bool)
    (advertised : everyPrimitivePermitted checks)
    (requiredCheck : Bool)
    (isRequired : requiredCheck ∈ checks) :
    requiredCheck = true := by
  exact advertised requiredCheck isRequired

def reductionAccepted (current requested : Nat) : Prop :=
  requested ≤ current

theorem successful_reduction_never_raises
    (current requested : Nat)
    (accepted : reductionAccepted current requested) :
    requested ≤ current := by
  exact accepted

theorem raised_limit_is_rejected (current requested : Nat)
    (raised : current < requested) :
    ¬ reductionAccepted current requested := by
  unfold reductionAccepted
  omega

end FsCore
