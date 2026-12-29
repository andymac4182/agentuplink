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

namespace RedisPubSub

inductive Mode where
  | channels
  | patterns
  | shards
  deriving DecidableEq

inductive Action where
  | subscribe
  | unsubscribe
  deriving DecidableEq

def labelFamily (label : Nat) : Option Mode :=
  if label < 3 then some .channels
  else if label < 6 then some .patterns
  else if label < 9 then some .shards
  else none

def acceptsLabel (mode : Mode) (label : Nat) : Prop :=
  labelFamily label = some mode

theorem low_labels_are_channel_family (label : Nat) (low : label < 3) :
    labelFamily label = some .channels := by
  simp [labelFamily, low]

theorem middle_labels_are_pattern_family
    (label : Nat) (low : 3 ≤ label) (high : label < 6) :
    labelFamily label = some .patterns := by
  have notLow : ¬ label < 3 := Nat.not_lt.mpr low
  simp [labelFamily, notLow, high]

theorem high_labels_are_shard_family
    (label : Nat) (low : 6 ≤ label) (high : label < 9) :
    labelFamily label = some .shards := by
  have notLow : ¬ label < 3 := by omega
  have notMiddle : ¬ label < 6 := Nat.not_lt.mpr low
  simp [labelFamily, notLow, notMiddle, high]

theorem one_label_cannot_classify_as_two_families
    (label : Nat) (first second : Mode)
    (firstAccepted : acceptsLabel first label)
    (secondAccepted : acceptsLabel second label) :
    first = second := by
  have same : some first = some second := firstAccepted.symm.trans secondAccepted
  simpa using same

inductive State where
  | fresh
  | selected (mode : Mode) (active : Nat) (pending : Option (Action × Nat))
  | closed
  deriving DecidableEq

inductive Event where
  | begin (mode : Mode) (action : Action) (acknowledgements : Nat)
  | acknowledged (mode : Mode) (action : Action) (active : Nat)
  | message (mode : Mode)
  | failed

def transition (state : State) (event : Event) (maximum : Nat) : Option State :=
  match state, event with
  | _, .failed => some .closed
  | .fresh, .begin mode .subscribe acknowledgements =>
      if 0 < acknowledgements && acknowledgements ≤ maximum then
        some (.selected mode 0 (some (.subscribe, acknowledgements)))
      else none
  | .selected current active none, .begin mode action acknowledgements =>
      if current = mode && 0 < acknowledgements && acknowledgements ≤ maximum &&
          (action = .unsubscribe || active + acknowledgements ≤ maximum) then
        some (.selected mode active (some (action, acknowledgements)))
      else none
  | .selected current _ (some (pending, remaining)), .acknowledged mode action active =>
      if current = mode && pending = action && active ≤ maximum then
        some (.selected mode active
          (if remaining ≤ 1 then none else some (action, remaining - 1)))
      else none
  | .selected current active pending, .message mode =>
      if current = mode then some (.selected current active pending) else none
  | _, _ => none

theorem begin_refuses_a_different_subscription_family
    (mode other : Mode) (action : Action) (count maximum : Nat)
    (different : other ≠ mode) :
    transition (.selected mode 0 none) (.begin other action count) maximum = none := by
  have modes : mode ≠ other := Ne.symm different
  cases action <;> simp [transition, modes]

theorem one_ack_clears_the_pending_operation
    (mode : Mode) (action : Action) (active maximum : Nat)
    (bounded : active ≤ maximum) :
    transition (.selected mode 0 (some (action, 1)))
      (.acknowledged mode action active) maximum = some (.selected mode active none) := by
  simp [transition, bounded]

theorem an_ack_after_completion_is_refused
    (mode : Mode) (action : Action) (active maximum : Nat) :
    transition (.selected mode active none)
      (.acknowledged mode action active) maximum = none := by
  simp [transition]

end RedisPubSub


namespace RedisRequestArity

def finishOffset (offset previousWidth countWidth : Nat) : Nat :=
  offset + (countWidth - previousWidth)

theorem refinishing_keeps_the_body_offset
    (offset previousWidth countWidth : Nat) :
    finishOffset (finishOffset offset previousWidth countWidth) countWidth countWidth =
      finishOffset offset previousWidth countWidth := by
  simp [finishOffset]

theorem growing_the_count_moves_only_the_body
    (start previousWidth countWidth : Nat) (grows : previousWidth ≤ countWidth) :
    finishOffset (start + previousWidth) previousWidth countWidth = start + countWidth := by
  unfold finishOffset
  omega

end RedisRequestArity

namespace RedisMonitor

inductive State where
  | fresh
  | busy
  | active
  | closed
  deriving DecidableEq

inductive Event where
  | start
  | started
  | next
  | record
  | failed
  deriving DecidableEq

def transition (state : State) (event : Event) : Option State :=
  match state, event with
  | _, .failed => some .closed
  | .fresh, .start => some .busy
  | .busy, .started => some .active
  | .busy, .record => some .active
  | .active, .next => some .busy
  | _, _ => none

theorem startup_acknowledgement_activates_the_owned_socket :
    transition .busy .started = some .active := by
  rfl

theorem each_record_read_returns_to_active :
    transition .busy .record = some .active := by
  rfl

theorem record_reads_require_the_active_socket :
    transition .fresh .record = none ∧ transition .closed .record = none :=
  ⟨rfl, rfl⟩

theorem a_second_start_is_refused :
    transition .active .start = none := by
  rfl

theorem failed_or_cancelled_operations_close_the_socket (state : State) :
    transition state .failed = some .closed := by
  cases state <;> rfl

end RedisMonitor

namespace RedisReplyControl

inductive State where
  | on
  | off
  | busyOn
  | busyOff
  | busyRun
  | busySkip
  | busySuppress
  | closed
  deriving DecidableEq

inductive Operation where
  | setOn
  | setOff
  | run
  | skip
  | suppress
  deriving DecidableEq

inductive Event where
  | begin (operation : Operation)
  | acknowledged
  | replyRead
  | noReplyWritten
  | failed
  deriving DecidableEq

def transition (state : State) (event : Event) : Option State :=
  match state, event with
  | _, .failed => some .closed
  | .on, .begin .setOn => some .busyOn
  | .on, .begin .setOff => some .busyOff
  | .on, .begin .run => some .busyRun
  | .on, .begin .skip => some .busySkip
  | .off, .begin .setOn => some .busyOn
  | .off, .begin .suppress => some .busySuppress
  | .busyOn, .acknowledged => some .on
  | .busyRun, .replyRead => some .on
  | .busyOff, .noReplyWritten => some .off
  | .busySkip, .noReplyWritten => some .closed
  | .busySuppress, .noReplyWritten => some .closed
  | _, _ => none

theorem only_acknowledged_on_restores_on :
    transition .busyOn .acknowledged = some .on := by
  rfl

theorem off_is_a_replyless_transition :
    transition .busyOff .noReplyWritten = some .off := by
  rfl

theorem a_complete_reply_keeps_the_on_socket :
    transition .busyRun .replyRead = some .on := by
  rfl

theorem skipped_command_retires_its_socket :
    transition .busySkip .noReplyWritten = some .closed := by
  rfl

theorem suppressed_command_retires_its_socket :
    transition .busySuppress .noReplyWritten = some .closed := by
  rfl

theorem skip_requires_on_mode :
    transition .off (.begin .skip) = none := by
  rfl

theorem cancellation_or_failure_closes_the_socket (state : State) :
    transition state .failed = some .closed := by
  cases state <;> rfl

end RedisReplyControl

namespace RedisModes

def oneCommand (commands : Nat) : Bool := commands == 1

theorem asking_target_iff_one (commands : Nat) :
    oneCommand commands = true ↔ commands = 1 := by
  simp [oneCommand]

end RedisModes

namespace RedisReplication

def snapshotProgress (seen additional maximum : Nat) : Option Nat :=
  if seen + additional ≤ maximum then some (seen + additional) else none

def fixedPull (remaining requested : Nat) : Nat := min remaining requested

theorem accepted_snapshot_progress_is_within_limit
    (seen additional maximum total : Nat)
    (h : snapshotProgress seen additional maximum = some total) :
    total ≤ maximum := by
  unfold snapshotProgress at h
  split at h
  · simp_all
  · simp_all

theorem fixed_pull_respects_remaining_and_request
    (remaining requested : Nat) :
    fixedPull remaining requested ≤ remaining ∧
      fixedPull remaining requested ≤ requested := by
  unfold fixedPull
  exact ⟨Nat.min_le_left _ _, Nat.min_le_right _ _⟩

end RedisReplication
