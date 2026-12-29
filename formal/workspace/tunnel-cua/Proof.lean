import Std

namespace BackendEndpoint

def v4Loopback (address : Nat) : Prop :=
  address / 16777216 = 127

def v6Loopback (address : Nat) : Prop :=
  address = 1 ∨ address / 4294967296 = 65535 ∧ v4Loopback (address % 4294967296)

theorem mapped_ipv6_acceptance_matches_ipv4 (address : Nat) (range : address < 4294967296) :
    v6Loopback (65535 * 4294967296 + address) ↔ v4Loopback address := by
  unfold v6Loopback v4Loopback
  omega

theorem unbound_port_cannot_dispatch (validAddress : Prop) (port : Nat)
    (allowed : port > 0 ∧ validAddress) : port ≠ 0 := by
  omega

end BackendEndpoint
