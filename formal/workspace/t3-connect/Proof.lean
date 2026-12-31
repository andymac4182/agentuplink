import Std

namespace HostRequestRetention

def useSender (sender largest : Nat) : Prop := largest - 1 ≤ sender

theorem next_request_determines_the_eviction_group (sender largest : Nat) :
    useSender sender largest ↔ largest ≤ sender + 1 := by
  unfold useSender
  exact Nat.sub_le_iff_le_add

theorem one_behind_eviction_stays_with_sender (sender : Nat) :
    useSender sender (sender + 1) := by
  simp [useSender]

theorem a_smaller_network_keeps_its_own_requests (sender largest : Nat)
    (smaller : sender + 1 < largest) : ¬ useSender sender largest := by
  rw [next_request_determines_the_eviction_group]
  exact Nat.not_le_of_gt smaller

end HostRequestRetention

namespace EndpointOwnership

inductive Binding where
  | legacy
  | assigned (device : Nat)
  | unavailable

def reuse (managed : Bool) (binding : Binding) (found : Nat) : Bool :=
  managed && match binding with
    | .legacy => true
    | .assigned expected => expected == found
    | .unavailable => false

theorem new_link_never_adopts (binding : Binding) (found : Nat) :
    reuse false binding found = false := by
  simp [reuse]

theorem assigned_device_is_exact (expected found : Nat) :
    reuse true (.assigned expected) found = true ↔ expected = found := by
  simp [reuse]

theorem pending_or_released_never_reused (managed : Bool) (found : Nat) :
    reuse managed .unavailable found = false := by
  simp [reuse]

theorem legacy_device_requires_managed_link (managed : Bool) (found : Nat) :
    reuse managed .legacy found = managed := by
  simp [reuse]

end EndpointOwnership

namespace MachineJoin

def remove (same : Bool) (linked current : Option Nat) : Bool :=
  same && linked == current

theorem different_machine_keeps_its_join (linked current : Option Nat) :
    remove false linked current = false := by
  simp [remove]

theorem rejoin_requires_exact_generation (linked current : Nat) :
    remove true (some linked) (some current) = true ↔ linked = current := by
  simp [remove]

theorem legacy_is_never_a_wildcard (current : Option Nat) :
    remove true none current = true ↔ current = none := by
  cases current <;> simp [remove]

theorem tagged_link_cannot_remove_legacy (linked : Nat) :
    remove true (some linked) none = false := by
  simp [remove]

end MachineJoin
