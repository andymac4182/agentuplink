import Std

namespace PublicTenantLabel

def AddressBudget (labelLen addressLen separatorLen dnsLimit : Nat) : Prop :=
  labelLen ≤ dnsLimit - separatorLen - addressLen

theorem accepted_lengths_fit_one_dns_label (labelLen addressLen separatorLen dnsLimit : Nat)
    (hasRoom : separatorLen + addressLen ≤ dnsLimit)
    (allowed : AddressBudget labelLen addressLen separatorLen dnsLimit) :
    addressLen + separatorLen + labelLen ≤ dnsLimit := by
  unfold AddressBudget at allowed
  omega

def Accepts (syntaxFits reserved separatorFits : Bool) : Bool :=
  syntaxFits && !reserved && separatorFits

theorem reserved_name_refused (syntaxFits separatorFits : Bool) :
    Accepts syntaxFits true separatorFits = false := by
  simp [Accepts]

theorem accepted_label_has_no_separator (syntaxFits reserved separatorFits : Bool)
    (accepted : Accepts syntaxFits reserved separatorFits = true) : separatorFits = true := by
  cases syntaxFits <;> cases reserved <;> cases separatorFits <;> simp_all [Accepts]

end PublicTenantLabel
