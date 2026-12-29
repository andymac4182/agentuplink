import Std

namespace RedisReplyAllowance

def declaredItemsFit (bytes count size overhead : Nat) : Prop :=
  overhead ≤ bytes ∧ count * size ≤ bytes - overhead

def laterRepliesFit (owed bytes values : Nat) : Prop :=
  owed - 1 ≤ bytes / 3 ∧ owed - 1 ≤ values

theorem declared_items_require_their_full_wire_budget (bytes count size overhead : Nat) :
    declaredItemsFit bytes count size overhead ↔ count * size + overhead ≤ bytes := by
  constructor
  · intro ⟨overheadFits, items⟩
    exact Nat.add_le_of_le_sub overheadFits items
  · intro fits
    exact ⟨Nat.le_trans (Nat.le_add_left overhead (count * size)) fits,
      Nat.le_sub_of_add_le fits⟩

theorem later_replies_require_bytes_and_values (owed bytes values : Nat) :
    laterRepliesFit owed bytes values ↔ 3 * (owed - 1) ≤ bytes ∧ owed - 1 ≤ values := by
  unfold laterRepliesFit
  rw [Nat.le_div_iff_mul_le (by decide : 0 < 3), Nat.mul_comm (owed - 1) 3]

theorem final_reply_can_exhaust_both_budgets :
    laterRepliesFit 1 0 0 := by
  simp [laterRepliesFit]

end RedisReplyAllowance
