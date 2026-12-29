import Std

namespace RelayDescriptors

def own (serving refusals waiting : Nat) (masque : Bool) : Nat :=
  2 * (serving + refusals + waiting) + if masque then 1 else 0

def total (listener publicSockets devices capacity : Nat) : Nat :=
  min (listener + publicSockets + devices) capacity

theorem each_tcp_listener_has_a_full_allowance (serving refusals waiting : Nat) :
    own serving refusals waiting false = 2 * (serving + refusals + waiting) := by
  simp [own]

theorem masque_adds_one_socket (serving refusals waiting : Nat) :
    own serving refusals waiting true = own serving refusals waiting false + 1 := by
  simp [own]

theorem descriptor_floor_is_exact_when_it_fits
    (listener publicSockets devices capacity : Nat) (fits : listener + publicSockets + devices ≤ capacity) :
    total listener publicSockets devices capacity = listener + publicSockets + devices := by
  simp [total, Nat.min_eq_left fits]

end RelayDescriptors
