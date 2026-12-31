import Std

namespace PeerSilence

inductive Heard where
  | answering
  | silent
  | gone
  deriving DecidableEq

def classify (received outstanding : Bool) (elapsed rtt notice : Nat)
    (followup : Option Nat) : Heard :=
  if received || !outstanding then .answering
  else
    match followup with
    | some waited =>
        if max (4 * rtt) 500 ≤ waited then .gone
        else if max notice (4 * rtt) ≤ elapsed then .silent else .answering
    | none =>
        if max notice (4 * rtt) ≤ elapsed then .silent else .answering

theorem progress_resets_suspicion (outstanding : Bool) (elapsed rtt notice : Nat)
    (followup : Option Nat) :
    classify true outstanding elapsed rtt notice followup = .answering := by
  simp [classify]

theorem idle_connection_stays_answering (received : Bool) (elapsed rtt notice : Nat)
    (followup : Option Nat) :
    classify received false elapsed rtt notice followup = .answering := by
  simp [classify]

theorem no_followup_cannot_close (elapsed rtt notice : Nat) :
    classify false true elapsed rtt notice none ≠ .gone := by
  by_cases due : max notice (4 * rtt) ≤ elapsed <;> simp [classify, due]

theorem followup_must_outlast_both_answer_bounds
    (elapsed rtt notice waited : Nat)
    (gone : classify false true elapsed rtt notice (some waited) = .gone) :
    4 * rtt ≤ waited ∧ 500 ≤ waited := by
  by_cases due : max (4 * rtt) 500 ≤ waited
  · exact ⟨Nat.le_trans (Nat.le_max_left _ _) due, Nat.le_trans (Nat.le_max_right _ _) due⟩
  · by_cases noticeDue : max notice (4 * rtt) ≤ elapsed <;>
      simp [classify, due, noticeDue] at gone

end PeerSilence

namespace CarrierSetup

/-- Duration in integral ticks with a caller-supplied maximum. -/
def headStart (remaining waiting maximum : Nat) : Nat :=
  min (remaining / (waiting + 1)) maximum

theorem head_start_capped (remaining waiting maximum : Nat) :
    headStart remaining waiting maximum ≤ maximum := by
  exact Nat.min_le_right _ _

theorem later_carriers_keep_their_share (remaining waiting maximum : Nat) :
    headStart remaining waiting maximum * (waiting + 1) ≤ remaining := by
  have limit := Nat.div_mul_le_self remaining (waiting + 1)
  exact Nat.le_trans (Nat.mul_le_mul_right _ (Nat.min_le_left _ _)) limit

theorem fallback_precedes_deadline (remaining waiting maximum : Nat)
    (time : 0 < remaining) (pending : 0 < waiting) :
    headStart remaining waiting maximum < remaining := by
  have h := Nat.div_lt_self time (show 1 < waiting + 1 by omega)
  exact Nat.lt_of_le_of_lt (Nat.min_le_left _ _) h

end CarrierSetup

namespace CarrierBackoff

def cap (initial : Nat) : Nat := initial * 20

def nextWait (current initial : Nat) : Nat := min (current * 2) (cap initial)

def afterRecoveredFailure (current initial activeFor : Nat) : Nat :=
  if cap initial < activeFor then initial else nextWait current initial

theorem next_wait_is_capped (current initial : Nat) :
    nextWait current initial ≤ cap initial := by
  exact Nat.min_le_right _ _

theorem next_wait_does_not_shrink (current initial : Nat) (current_large : initial ≤ current) :
    initial ≤ nextWait current initial := by
  unfold nextWait cap
  have current_bound : initial ≤ current * 2 := by omega
  have cap_bound : initial ≤ initial * 20 := by omega
  omega

theorem long_recovery_resets (current initial activeFor : Nat)
    (long_enough : cap initial < activeFor) :
    afterRecoveredFailure current initial activeFor = initial := by
  simp [afterRecoveredFailure, long_enough]

theorem short_recovery_keeps_backoff (current initial activeFor : Nat)
    (short_enough : activeFor ≤ cap initial) :
    afterRecoveredFailure current initial activeFor = nextWait current initial := by
  simp [afterRecoveredFailure, Nat.not_lt.mpr short_enough]

end CarrierBackoff

namespace PeerAdmission

def nextUsed (used requested maximum : Nat) : Option Nat :=
  if requested = 0 then none
  else if used + requested ≤ maximum then some (used + requested)
  else none

theorem accepted_reservation_is_nonzero_bounded
    (used requested maximum next : Nat)
    (accepted : nextUsed used requested maximum = some next) :
    0 < requested ∧ next = used + requested ∧ next ≤ maximum := by
  by_cases zero : requested = 0
  · simp [nextUsed, zero] at accepted
  · by_cases fits : used + requested ≤ maximum
    · simp [nextUsed, zero, fits] at accepted
      omega
    · simp [nextUsed, zero, fits] at accepted

theorem zero_reservation_is_rejected (used maximum : Nat) :
    nextUsed used 0 maximum = none := by
  simp [nextUsed]

theorem over_limit_reservation_is_rejected
    (used requested maximum : Nat)
    (nonzero : 0 < requested)
    (over : maximum < used + requested) :
    nextUsed used requested maximum = none := by
  simp [nextUsed, Nat.ne_of_gt nonzero, Nat.not_le_of_gt over]

-- The current request can encounter a competing peer reservation before
-- the global decision. The final release subtracts only the original amount.
def reservePair (peer total amount peerLimit globalLimit other : Nat) :
    Bool × Nat × Nat :=
  match nextUsed peer amount peerLimit with
  | none => (false, peer, total)
  | some charged =>
    let held := (nextUsed charged other peerLimit).getD charged
    match nextUsed total amount globalLimit with
    | none => (false, held - amount, total)
    | some accepted => (true, held, accepted)

theorem refused_peer_preserves_both_counters
    (peer total amount peerLimit globalLimit other : Nat)
    (refused : nextUsed peer amount peerLimit = none) :
    reservePair peer total amount peerLimit globalLimit other = (false, peer, total) := by
  simp [reservePair, refused]

theorem refused_global_preserves_other_charges
    (peer total amount peerLimit globalLimit other charged : Nat)
    (peerOK : nextUsed peer amount peerLimit = some charged)
    (globalFull : nextUsed total amount globalLimit = none) :
    reservePair peer total amount peerLimit globalLimit other =
      (false, peer + (if (nextUsed charged other peerLimit).isSome then other else 0), total) := by
  obtain ⟨_, amountEq, _⟩ := accepted_reservation_is_nonzero_bounded _ _ _ _ peerOK
  cases concurrent : nextUsed charged other peerLimit with
  | none =>
    simp [reservePair, peerOK, globalFull, concurrent]
    omega
  | some next =>
    obtain ⟨_, nextEq, _⟩ := accepted_reservation_is_nonzero_bounded _ _ _ _ concurrent
    simp [reservePair, peerOK, globalFull, concurrent]
    omega

theorem accepted_pair_is_bounded
    (peer total amount peerLimit globalLimit other finalPeer finalTotal : Nat)
    (ok : reservePair peer total amount peerLimit globalLimit other =
        (true, finalPeer, finalTotal)) :
    0 < amount ∧ peer + amount ≤ finalPeer ∧ finalPeer ≤ peerLimit ∧
      finalTotal = total + amount ∧ finalTotal ≤ globalLimit := by
  cases peerOK : nextUsed peer amount peerLimit with
  | none => simp [reservePair, peerOK] at ok
  | some charged =>
    cases globalOK : nextUsed total amount globalLimit with
    | none => simp [reservePair, peerOK, globalOK] at ok
    | some accepted =>
      have globalFacts := accepted_reservation_is_nonzero_bounded _ _ _ _ globalOK
      have peerFacts := accepted_reservation_is_nonzero_bounded _ _ _ _ peerOK
      cases concurrent : nextUsed charged other peerLimit with
      | none =>
        simp [reservePair, peerOK, globalOK, concurrent] at ok
        omega
      | some next =>
        have otherFacts := accepted_reservation_is_nonzero_bounded _ _ _ _ concurrent
        simp [reservePair, peerOK, globalOK, concurrent] at ok
        omega

end PeerAdmission

namespace PeerIsolation

def acquire (held maximum : Nat) : Option Nat :=
  if held < maximum then some (held + 1) else none

def release (held : Nat) : Option Nat :=
  if held = 0 then none else some (held - 1)

theorem acquired_slots_return_without_leaking (held maximum next : Nat)
    (accepted : acquire held maximum = some next) :
    next ≤ maximum ∧ release next = some held := by
  unfold acquire at accepted
  split at accepted
  · simp at accepted
    subst next
    simp [release]
    omega
  · contradiction

theorem class_limits_preserve_shared_bound (rpc bulk rpcCap bulkCap ceiling : Nat)
    (withinRpc : rpc ≤ rpcCap) (withinBulk : bulk ≤ bulkCap)
    (partition : rpcCap + bulkCap ≤ ceiling) :
    rpc + bulk ≤ ceiling := by
  omega

theorem bulk_saturation_preserves_rpc_capacity (rpc bulk rpcCap bulkCap ceiling : Nat)
    (room : rpc < rpcCap) (bounded : bulk ≤ bulkCap)
    (partition : rpcCap + bulkCap ≤ ceiling) :
    rpc + 1 + bulk ≤ ceiling := by
  omega

def turnWidth (maximum semaphoreLimit : Nat) : Nat :=
  min (min maximum semaphoreLimit) 4294967295

theorem turns_fit_both_limits (maximum semaphoreLimit : Nat)
    (slots : 0 < maximum) (capacity : 0 < semaphoreLimit) :
    0 < turnWidth maximum semaphoreLimit ∧
    turnWidth maximum semaphoreLimit ≤ maximum ∧
    turnWidth maximum semaphoreLimit ≤ semaphoreLimit ∧
    turnWidth maximum semaphoreLimit ≤ 4294967295 := by
  unfold turnWidth
  omega

theorem parallel_probes_fit (maximum semaphoreLimit : Nat)
    (slots : 2 ≤ maximum) (capacity : 2 ≤ semaphoreLimit) :
    2 ≤ turnWidth maximum semaphoreLimit := by
  unfold turnWidth
  omega

end PeerIsolation

namespace H2SenderWindow

def U32Max : Nat := 4294967295

def capped (weight capacity : Nat) : Nat :=
  if weight ≤ capacity then weight else capacity

def senderWeight (bytes wordMax : Nat) (lowCredit : Bool) : Nat :=
  if lowCredit then capped (2 * bytes) wordMax else bytes

def senderUnits (bytes capacity wordMax : Nat) (lowCredit : Bool) : Nat :=
  capped (senderWeight bytes wordMax lowCredit) capacity

theorem capped_le_capacity (weight capacity : Nat) :
    capped weight capacity ≤ capacity := by
  unfold capped
  split <;> omega

theorem capped_le_weight (weight capacity : Nat) :
    capped weight capacity ≤ weight := by
  unfold capped
  split <;> omega

theorem capped_positive (weight capacity : Nat)
    (weightPositive : 0 < weight) (capacityPositive : 0 < capacity) :
    0 < capped weight capacity := by
  unfold capped
  split <;> omega

theorem capped_is_weight_when_admissible (weight capacity : Nat)
    (admissible : weight ≤ capacity) :
    capped weight capacity = weight := by
  simp [capped, admissible]

theorem capped_is_capacity_when_over (weight capacity : Nat)
    (over : capacity < weight) :
    capped weight capacity = capacity := by
  simp [capped, Nat.not_le_of_gt over]

theorem capped_is_capacity_when_at_least (weight capacity : Nat)
    (atLeast : capacity ≤ weight) :
    capped weight capacity = capacity := by
  by_cases fits : weight ≤ capacity
  · have equal : weight = capacity := Nat.le_antisymm fits atLeast
    simp [capped, equal]
  · simp [capped, fits]

theorem saturating_double_is_bounded (bytes wordMax : Nat) :
    capped (2 * bytes) wordMax ≤ wordMax := by
  exact capped_le_capacity (2 * bytes) wordMax

theorem saturating_double_is_exact_when_it_fits (bytes wordMax : Nat)
    (fits : 2 * bytes ≤ wordMax) :
    capped (2 * bytes) wordMax = 2 * bytes := by
  exact capped_is_weight_when_admissible (2 * bytes) wordMax fits

theorem saturating_double_uses_word_limit_when_it_overflows (bytes wordMax : Nat)
    (overflows : wordMax < 2 * bytes) :
    capped (2 * bytes) wordMax = wordMax := by
  exact capped_is_capacity_when_over (2 * bytes) wordMax overflows

theorem validated_capacity_fits_representable_permits
    (bytes capacity wordMax : Nat) (lowCredit : Bool)
    (capacityFitsU32 : capacity ≤ U32Max) :
    senderUnits bytes capacity wordMax lowCredit ≤ capacity ∧
      senderUnits bytes capacity wordMax lowCredit ≤ U32Max := by
  constructor
  · exact capped_le_capacity (senderWeight bytes wordMax lowCredit) capacity
  · exact Nat.le_trans
      (capped_le_capacity (senderWeight bytes wordMax lowCredit) capacity)
      capacityFitsU32

theorem positive_nonempty_request_gets_positive_permits
    (bytes capacity wordMax : Nat) (lowCredit : Bool)
    (bytesPositive : 0 < bytes) (capacityPositive : 0 < capacity)
    (capacityFitsU32 : capacity ≤ U32Max) (capacityFitsWord : capacity ≤ wordMax) :
    0 < senderUnits bytes capacity wordMax lowCredit ∧
      senderUnits bytes capacity wordMax lowCredit ≤ U32Max := by
  have wordPositive : 0 < wordMax := by omega
  have weightPositive : 0 < senderWeight bytes wordMax lowCredit := by
    cases lowCredit with
    | false => simpa [senderWeight] using bytesPositive
    | true =>
        exact capped_positive (2 * bytes) wordMax (by omega) wordPositive
  exact ⟨
    capped_positive (senderWeight bytes wordMax lowCredit) capacity
      weightPositive capacityPositive,
    Nat.le_trans
      (capped_le_capacity (senderWeight bytes wordMax lowCredit) capacity)
      capacityFitsU32⟩

theorem unpressured_admissible_request_is_exact
    (bytes capacity wordMax : Nat) (admissible : bytes ≤ capacity) :
    senderUnits bytes capacity wordMax false = bytes := by
  unfold senderUnits senderWeight
  exact capped_is_weight_when_admissible bytes capacity admissible

theorem low_credit_three_writes_leave_half_headroom
    (capacity wordMax first second third : Nat)
    (capacityFitsWord : capacity ≤ wordMax)
    (firstHalf : first ≤ capacity / 2)
    (secondHalf : second ≤ capacity / 2)
    (thirdHalf : third ≤ capacity / 2)
    (allHeld : senderUnits first capacity wordMax true +
      senderUnits second capacity wordMax true +
      senderUnits third capacity wordMax true ≤ capacity) :
    first + second + third ≤ capacity / 2 := by
  have firstFits : 2 * first ≤ capacity := by omega
  have secondFits : 2 * second ≤ capacity := by omega
  have thirdFits : 2 * third ≤ capacity := by omega
  have firstFitsWord : 2 * first ≤ wordMax := Nat.le_trans firstFits capacityFitsWord
  have secondFitsWord : 2 * second ≤ wordMax := Nat.le_trans secondFits capacityFitsWord
  have thirdFitsWord : 2 * third ≤ wordMax := Nat.le_trans thirdFits capacityFitsWord
  have firstUnits : senderUnits first capacity wordMax true = 2 * first := by
    simp [senderUnits, senderWeight, capped, firstFits, firstFitsWord]
  have secondUnits : senderUnits second capacity wordMax true = 2 * second := by
    simp [senderUnits, senderWeight, capped, secondFits, secondFitsWord]
  have thirdUnits : senderUnits third capacity wordMax true = 2 * third := by
    simp [senderUnits, senderWeight, capped, thirdFits, thirdFitsWord]
  rw [firstUnits, secondUnits, thirdUnits] at allHeld
  omega

theorem oversized_low_credit_write_uses_full_queue
    (bytes capacity wordMax : Nat) (capacityFitsWord : capacity ≤ wordMax)
    (oversized : capacity / 2 < bytes) :
    senderUnits bytes capacity wordMax true = capacity := by
  have doubleOverCapacity : capacity < 2 * bytes := by omega
  have saturatedWeightKeepsCapacity :
      capacity ≤ capped (2 * bytes) wordMax := by
    unfold capped
    split <;> omega
  change capped (capped (2 * bytes) wordMax) capacity = capacity
  exact capped_is_capacity_when_at_least
    (capped (2 * bytes) wordMax) capacity saturatedWeightKeepsCapacity

end H2SenderWindow
