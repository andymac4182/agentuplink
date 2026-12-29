import Std.Tactic

namespace MeshCacheDistributed

def insertTopTwo (first second candidate : Nat) : Nat × Nat :=
  if candidate < second then
    if candidate < first then (candidate, first) else (first, candidate)
  else
    (first, second)

theorem insertion_keeps_the_pair_sorted
    (first second candidate : Nat) (hfirst : first ≤ second) :
    (insertTopTwo first second candidate).1 ≤ (insertTopTwo first second candidate).2 := by
  unfold insertTopTwo
  by_cases hsecond : candidate < second
  · by_cases hcandidate : candidate < first
    · simp [hsecond, hcandidate]
      omega
    · simp [hsecond, hcandidate]
      omega
  · simp [hsecond]
    exact hfirst

theorem insertion_head_is_minimum_of_previous_head_and_candidate
    (first second candidate : Nat) (hfirst : first ≤ second) :
    (insertTopTwo first second candidate).1 ≤ first ∧
      (insertTopTwo first second candidate).1 ≤ candidate := by
  unfold insertTopTwo
  by_cases hcandidate : candidate < first
  · have hsecond : candidate < second := Nat.lt_of_lt_of_le hcandidate hfirst
    simp [hsecond, hcandidate]
    omega
  · have hfirstCandidate : first ≤ candidate := Nat.le_of_not_gt hcandidate
    by_cases hsecond : candidate < second
    · simp [hsecond, hcandidate]
      omega
    · simp [hsecond]
      omega

def rank (score peerId : Nat) : Nat := score * 4 + peerId

theorem equal_scores_break_ties_by_peer_id
    (score smallerId largerId : Nat)
    (hsmall : smallerId < largerId) :
    rank score smallerId < rank score largerId := by
  simp [rank]
  omega

def preferDiscovered (approved observed : List Nat) (limit : Nat) : List Nat :=
  let eligible := (approved.take limit).eraseDups
  let holders := ((observed.take limit).filter (fun peer => peer ∈ eligible)).eraseDups
  holders ++ eligible.filter (fun peer => peer ∉ holders)

private theorem mem_of_mem_eraseDups {peer : Nat} {items : List Nat}
    (membership : peer ∈ items.eraseDups) : peer ∈ items := by
  have subsetLoop (remaining seen : List Nat)
      (found : peer ∈ List.eraseDupsBy.loop (· == ·) remaining seen) :
      peer ∈ remaining ∨ peer ∈ seen := by
    induction remaining generalizing seen with
    | nil => exact Or.inr (List.mem_reverse.mp found)
    | cons head tail ih =>
      simp only [List.eraseDupsBy.loop] at found
      split at found
      · rcases ih seen found with htail | hseen
        · exact Or.inl (List.mem_cons_of_mem head htail)
        · exact Or.inr hseen
      · rcases ih (head :: seen) found with htail | hseen
        · exact Or.inl (List.mem_cons_of_mem head htail)
        · rcases List.mem_cons.mp hseen with rfl | hin
          · exact Or.inl List.mem_cons_self
          · exact Or.inr hin
  simpa using subsetLoop items [] membership

theorem preferred_candidates_are_approved
    (approved observed : List Nat) (limit : Nat) :
    ∀ peer ∈ preferDiscovered approved observed limit, peer ∈ approved.take limit := by
  intro peer hpeer
  simp only [preferDiscovered, List.mem_append, List.mem_filter] at hpeer
  rcases hpeer with hholder | ⟨hallowed, _⟩
  · have hfiltered :
        peer ∈ (observed.take limit).filter
          (fun candidate => candidate ∈ (approved.take limit).eraseDups) :=
      mem_of_mem_eraseDups hholder
    exact mem_of_mem_eraseDups (of_decide_eq_true (List.mem_filter.mp hfiltered).2)
  · exact mem_of_mem_eraseDups hallowed

def inlineLimit : Nat := 65536

def referenceStageBytes (expected maximum : Nat) : Option Nat :=
  if expected ≤ inlineLimit || maximum < expected then none else some expected

theorem accepted_reference_stage_is_above_inline_limit
    {expected maximum bytes : Nat}
    (h : referenceStageBytes expected maximum = some bytes) :
    inlineLimit < bytes := by
  simp [referenceStageBytes, inlineLimit] at h
  change 65536 < bytes
  omega

theorem accepted_reference_stage_is_within_trusted_maximum
    {expected maximum bytes : Nat}
    (h : referenceStageBytes expected maximum = some bytes) :
    bytes ≤ maximum := by
  simp [referenceStageBytes] at h
  omega

def referencePayloadFits (encoded tagLength : Nat) : Bool :=
  decide (encoded + tagLength ≤ 65536)

theorem accepted_reference_payload_stays_within_64k
    {encoded tagLength : Nat}
    (h : referencePayloadFits encoded tagLength = true) :
    encoded + tagLength ≤ 65536 := by
  simp [referencePayloadFits] at h
  exact h

end MeshCacheDistributed
