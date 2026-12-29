import Std

namespace FsHost

def refusesHardLinkWrite
    (hardLinksAdvertised sizeChanging regularFile : Bool)
    (links : Nat) : Prop :=
  hardLinksAdvertised = false ∧
    sizeChanging = true ∧
    regularFile = true ∧
    1 < links

theorem hard_link_refusal_has_all_four_conditions
    (hardLinksAdvertised sizeChanging regularFile : Bool) (links : Nat)
    (refused : refusesHardLinkWrite hardLinksAdvertised sizeChanging regularFile links) :
    hardLinksAdvertised = false ∧ sizeChanging = true ∧ regularFile = true ∧ 1 < links := by
  exact refused

theorem advertised_hard_links_bypass_refusal
    (sizeChanging regularFile : Bool) (links : Nat) :
    ¬ refusesHardLinkWrite true sizeChanging regularFile links := by
  simp [refusesHardLinkWrite]

theorem non_size_change_is_unaffected
    (hardLinksAdvertised regularFile : Bool) (links : Nat) :
    ¬ refusesHardLinkWrite hardLinksAdvertised false regularFile links := by
  simp [refusesHardLinkWrite]

end FsHost
