import Std.Tactic

namespace RedisContractRace

def pairedStart (eligible workload widths widthIndex pair : Nat) : Nat :=
  (workload * widths + widthIndex + pair) % eligible

def reversePairedRound (round : Nat) : Prop :=
  round % 2 = 1

theorem paired_start_is_in_bounds (eligible workload widths widthIndex pair : Nat)
    (eligiblePositive : 0 < eligible) :
    pairedStart eligible workload widths widthIndex pair < eligible := by
  exact Nat.mod_lt _ eligiblePositive

theorem three_offsets_rotate_distinct_starts (base : Nat) :
    base % 3 ≠ (base + 1) % 3 ∧
    base % 3 ≠ (base + 2) % 3 ∧
    (base + 1) % 3 ≠ (base + 2) % 3 := by
  omega

theorem three_client_pairs_rotate_distinct_starts
    (workload widths widthIndex : Nat) :
    pairedStart 3 workload widths widthIndex 0 ≠ pairedStart 3 workload widths widthIndex 1 ∧
    pairedStart 3 workload widths widthIndex 0 ≠ pairedStart 3 workload widths widthIndex 2 ∧
    pairedStart 3 workload widths widthIndex 1 ≠ pairedStart 3 workload widths widthIndex 2 := by
  simpa [pairedStart] using three_offsets_rotate_distinct_starts
    (workload * widths + widthIndex)

theorem two_clients_alternate (workload widths widthIndex pair : Nat) :
    pairedStart 2 workload widths widthIndex pair ≠
      pairedStart 2 workload widths widthIndex (pair + 1) := by
  unfold pairedStart
  omega

theorem even_round_runs_forward (pair : Nat) :
    ¬ reversePairedRound (pair * 2) := by
  unfold reversePairedRound
  omega

theorem odd_round_runs_reversed (pair : Nat) :
    reversePairedRound (pair * 2 + 1) := by
  unfold reversePairedRound
  omega

end RedisContractRace
