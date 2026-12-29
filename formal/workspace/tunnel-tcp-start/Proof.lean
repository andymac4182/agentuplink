import Std

namespace TcpStart

inductive Startup where
  | waiting
  | systemNoRtt
  deriving DecidableEq

def noRtt (written tries : Nat) : Startup :=
  if 65536 ≤ written ∨ 16 ≤ tries then .systemNoRtt else .waiting

def retryReady (first now : Nat) : Prop :=
  1000 ≤ now - first

theorem waiting_iff_both_budgets_remain (written tries : Nat) :
    noRtt written tries = .waiting ↔ written < 65536 ∧ tries < 16 := by
  unfold noRtt
  split <;> simp_all <;> omega

theorem retry_ready_iff_deadline_passed (first now : Nat) :
    retryReady first now ↔ first + 1000 ≤ now := by
  unfold retryReady
  omega

theorem retry_ready_persists (first now later : Nat) (order : now ≤ later)
    (ready : retryReady first now) : retryReady first later := by
  rw [retry_ready_iff_deadline_passed] at ready ⊢
  exact Nat.le_trans ready order

end TcpStart
