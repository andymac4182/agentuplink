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

namespace RedisResp2

def resp2Marker (marker : Nat) : Bool :=
  marker == 43 || marker == 45 || marker == 58 || marker == 36 || marker == 42

def resp3Marker (marker : Nat) : Bool :=
  marker == 95 || marker == 35 || marker == 44 || marker == 40 || marker == 37 ||
    marker == 126 || marker == 33 || marker == 61 || marker == 62 || marker == 124

theorem resp2_marker_set_is_exact (marker : Nat) :
    resp2Marker marker = true ↔
      marker = 43 ∨ marker = 45 ∨ marker = 58 ∨ marker = 36 ∨ marker = 42 := by
  simp [resp2Marker, or_assoc]

theorem resp3_markers_are_disjoint_from_resp2 (marker : Nat) :
    resp3Marker marker = true → resp2Marker marker = false := by
  intro h
  simp [resp3Marker] at h
  simp [resp2Marker]
  omega

end RedisResp2
