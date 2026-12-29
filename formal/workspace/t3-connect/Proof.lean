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
