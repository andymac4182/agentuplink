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

theorem preferred_candidates_are_approved
    (approved observed : List Nat) (limit : Nat) :
    ∀ peer ∈ preferDiscovered approved observed limit, peer ∈ approved.take limit := by
  intro peer hpeer
  simp only [preferDiscovered, List.mem_append, List.mem_filter] at hpeer
  rcases hpeer with hholder | ⟨hallowed, _⟩
  · have hfiltered :
        peer ∈ (observed.take limit).filter
          (fun candidate => candidate ∈ (approved.take limit).eraseDups) :=
      List.mem_eraseDups.mp hholder
    exact List.mem_eraseDups.mp (List.mem_filter.mp hfiltered).2
  · exact List.mem_eraseDups.mp hallowed

end MeshCacheDistributed
