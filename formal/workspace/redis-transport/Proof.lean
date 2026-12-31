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

def wireCount (family : Mode) (channels patterns shards : Nat) : Nat :=
  match family with
  | .channels => channels + patterns
  | .patterns => channels + patterns
  | .shards => shards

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

theorem channel_acknowledgement_counts_channels_and_patterns
    (channels patterns shards : Nat) :
    wireCount .channels channels patterns shards = channels + patterns := by
  rfl

theorem pattern_acknowledgement_counts_channels_and_patterns
    (channels patterns shards : Nat) :
    wireCount .patterns channels patterns shards = channels + patterns := by
  rfl

theorem shard_acknowledgement_counts_only_shard_channels
    (channels patterns shards : Nat) :
    wireCount .shards channels patterns shards = shards := by
  rfl

def registryCount (family : Mode) (channels patterns shards : Nat) : Nat :=
  match family with
  | .channels => channels
  | .patterns => patterns
  | .shards => shards

inductive State where
  | fresh
  | selected (channels patterns shards : Nat)
      (pending : Option (Mode × Action × Nat))
  | closed
  deriving DecidableEq

inductive Event where
  | begin (family : Mode) (action : Action) (acknowledgements : Nat)
  | acknowledged (family : Mode) (action : Action) (familyCount wireCount : Nat)
  | message (family : Mode)
  | failed

def transition (state : State) (event : Event) (maximum : Nat) : Option State :=
  match state, event with
  | _, .failed => some .closed
  | .fresh, .begin family action acknowledgements =>
      if 0 < acknowledgements && acknowledgements ≤ maximum then
        some (.selected 0 0 0 (some (family, action, acknowledgements)))
      else none
  | .selected channels patterns shards none, .begin family action acknowledgements =>
      if 0 < acknowledgements && acknowledgements ≤ maximum &&
          (action = .unsubscribe ∨ channels + patterns + shards + acknowledgements ≤ maximum) then
        some (.selected channels patterns shards (some (family, action, acknowledgements)))
      else none
  | .selected channels patterns shards (some (pendingFamily, pendingAction, remaining)),
      .acknowledged family action familyCount reported =>
      let nextChannels := if family = .channels then familyCount else channels
      let nextPatterns := if family = .patterns then familyCount else patterns
      let nextShards := if family = .shards then familyCount else shards
      if pendingFamily = family && pendingAction = action && familyCount ≤ maximum &&
          reported = wireCount family nextChannels nextPatterns nextShards then
        some (.selected nextChannels nextPatterns nextShards
          (if remaining ≤ 1 then none else some (family, action, remaining - 1)))
      else none
  | .selected channels patterns shards pending, .message family =>
      if 0 < registryCount family channels patterns shards then
        some (.selected channels patterns shards pending)
      else none
  | _, _ => none

theorem begin_allows_another_family_after_prior_acknowledgements :
    transition (.selected 1 0 0 none) (.begin .patterns .subscribe 1) 4 =
      some (.selected 1 0 0 (some (.patterns, .subscribe, 1))) := by
  simp [transition]

theorem begin_refuses_subscriptions_that_exceed_the_total_bound
    (channels patterns shards acknowledgements maximum : Nat)
    (tooMany : channels + patterns + shards + acknowledgements > maximum) :
    transition (.selected channels patterns shards none)
      (.begin .shards .subscribe acknowledgements) maximum = none := by
  simp [transition]
  omega

theorem empty_family_unsubscribe_schedules_one_null_ack :
    transition .fresh (.begin .channels .unsubscribe 1) 4 =
      some (.selected 0 0 0 (some (.channels, .unsubscribe, 1))) := by
  simp [transition]

theorem one_channel_pattern_ack_updates_the_shared_count
    (patterns shards maximum : Nat) (bounded : 1 + patterns ≤ maximum) :
    transition (.selected 0 patterns shards (some (.channels, .subscribe, 1)))
      (.acknowledged .channels .subscribe 1 (1 + patterns)) maximum =
        some (.selected 1 patterns shards none) := by
  have oneBound : 1 ≤ maximum := by omega
  simp [transition, wireCount, oneBound]

theorem an_ack_after_completion_is_refused
    (channels patterns shards count maximum : Nat) :
    transition (.selected channels patterns shards none)
      (.acknowledged .channels .subscribe count count) maximum = none := by
  simp [transition]

theorem message_requires_an_active_subscription_in_its_family (maximum : Nat) :
    transition (.selected 0 1 0 none) (.message .channels) maximum = none ∧
    transition (.selected 0 1 0 none) (.message .patterns) maximum =
      some (.selected 0 1 0 none) := by
  simp [transition, registryCount]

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

-- The one-byte string "2" has ASCII value 50.
def helloAccepted : Option (List Nat) → Bool
  | none => true
  | some bytes => bytes == [50]

theorem hello_preserves_resp2 (protocol : Option (List Nat)) :
    helloAccepted protocol = true ↔ protocol = none ∨ protocol = some [50] := by
  cases protocol <;> simp [helloAccepted]

def oneCommand (commands : Nat) : Bool := commands == 1

theorem asking_target_iff_one (commands : Nat) :
    oneCommand commands = true ↔ commands = 1 := by
  simp [oneCommand]

inductive ClientMode where
  | on
  | off
  deriving DecidableEq

inductive ClientSetting where
  | noEvict (mode : ClientMode)
  | noTouch (mode : ClientMode)
  | importSource (mode : ClientMode)
  | capaRedirect
  deriving DecidableEq

def clientModeArgument : ClientMode → String
  | .on => "ON"
  | .off => "OFF"

def clientCommand : ClientSetting → String × String
  | .noEvict mode => ("NO-EVICT", clientModeArgument mode)
  | .noTouch mode => ("NO-TOUCH", clientModeArgument mode)
  | .importSource mode => ("IMPORT-SOURCE", clientModeArgument mode)
  | .capaRedirect => ("CAPA", "redirect")

theorem client_settings_map_to_one_exact_command (setting : ClientSetting) :
    clientCommand setting =
      match setting with
      | .noEvict .on => ("NO-EVICT", "ON")
      | .noEvict .off => ("NO-EVICT", "OFF")
      | .noTouch .on => ("NO-TOUCH", "ON")
      | .noTouch .off => ("NO-TOUCH", "OFF")
      | .importSource .on => ("IMPORT-SOURCE", "ON")
      | .importSource .off => ("IMPORT-SOURCE", "OFF")
      | .capaRedirect => ("CAPA", "redirect") := by
  cases setting with
  | noEvict mode | noTouch mode | importSource mode => cases mode <;> rfl
  | capaRedirect => rfl

inductive Shutdown where
  | stop
  | abort

inductive ShutdownSignal where
  | closedAfterDispatch
  | ok
  | other

inductive ShutdownOutcome where
  | unconfirmed
  | aborted

def shutdownOutcome : Shutdown → ShutdownSignal → Option ShutdownOutcome
  | .stop, .closedAfterDispatch => some .unconfirmed
  | .abort, .ok => some .aborted
  | _, _ => none

theorem abort_requires_an_exact_ack (command : Shutdown) (signal : ShutdownSignal) :
    shutdownOutcome command signal = some .aborted ↔ command = .abort ∧ signal = .ok := by
  cases command <;> cases signal <;> simp [shutdownOutcome]

theorem shutdown_closure_is_unconfirmed (command : Shutdown) (signal : ShutdownSignal) :
    shutdownOutcome command signal = some .unconfirmed ↔
      command = .stop ∧ signal = .closedAfterDispatch := by
  cases command <;> cases signal <;> simp [shutdownOutcome]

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

def ackAllowed (limit base delivered : Nat) (lastSent : Option Nat) (candidate : Nat) : Prop :=
  base ≤ candidate ∧ candidate ≤ base + delivered ∧ candidate ≤ limit ∧
    match lastSent with
    | none => True
    | some previous => previous ≤ candidate

theorem ack_offset_stays_within_the_delivered_history
    (limit base delivered : Nat) (lastSent : Option Nat) (candidate : Nat)
    (h : ackAllowed limit base delivered lastSent candidate) :
    base ≤ candidate ∧ candidate ≤ base + delivered ∧ candidate ≤ limit := by
  exact ⟨h.1, h.2.1, h.2.2.1⟩

theorem ack_offset_does_not_regress
    (limit base delivered previous candidate : Nat)
    (h : ackAllowed limit base delivered (some previous) candidate) :
    previous ≤ candidate := by
  exact h.2.2.2

def deliveredAfter (limit base delivered additional : Nat) : Option Nat :=
  let next := delivered + additional
  if base + next ≤ limit then some next else none

theorem accepted_delivery_stays_within_signed_limit
    (limit base delivered additional next : Nat)
    (h : deliveredAfter limit base delivered additional = some next) :
    next = delivered + additional ∧ base + next ≤ limit := by
  change (if base + (delivered + additional) ≤ limit then
    some (delivered + additional) else none) = some next at h
  split at h <;> simp_all

end RedisReplication

namespace RedisTracking

inductive State where
  | ready
  | busy
  | closed
  deriving DecidableEq

inductive Event where
  | begin
  | complete
  | failed
  deriving DecidableEq

def transition (state : State) (event : Event) : Option State :=
  match state, event with
  | _, .failed => some .closed
  | .ready, .begin => some .busy
  | .busy, .complete => some .ready
  | _, _ => none

def validClientId (clientId : Int) : Prop := clientId > 0

def cachedRequestAllowed (commands : Nat) (ordinary : Bool) : Bool :=
  commands == 1 && ordinary

def invalidationCountAllowed (count maximum : Nat) : Bool :=
  decide (0 < count) && decide (count ≤ maximum)

inductive Mode where
  | default
  | optin
  | optout
  | broadcast
  deriving DecidableEq

inductive CacheMark where
  | yes
  | no
  deriving DecidableEq

def cacheMarkAllowed (mode : Mode) (mark : CacheMark) : Bool :=
  match mode, mark with
  | .optin, .yes => true
  | .optout, .no => true
  | _, _ => false

inductive Lifecycle where
  | active
  | disabled
  | lost
  deriving DecidableEq

inductive LifecycleEvent where
  | disabled
  | lost
  deriving DecidableEq

def lifecycleTransition (lifecycle : Lifecycle) (event : LifecycleEvent) : Lifecycle :=
  match lifecycle, event with
  | .active, .disabled => .disabled
  | .active, .lost => .lost
  | terminal, _ => terminal

theorem one_operation_begins_only_when_ready (state : State) :
    transition state .begin = (if state = .ready then some .busy else none) := by
  cases state <;> rfl

theorem completion_returns_only_a_busy_socket :
    transition .busy .complete = some .ready := by
  rfl

theorem failed_or_cancelled_operation_closes_every_state (state : State) :
    transition state .failed = some .closed := by
  cases state <;> rfl

theorem redirected_client_id_must_be_positive (clientId : Int) :
    validClientId clientId ↔ 0 < clientId := by
  rfl

theorem optin_caching_requires_one_ordinary_command (commands : Nat) :
    cachedRequestAllowed commands true = true ↔ commands = 1 := by
  simp [cachedRequestAllowed]

theorem optin_caching_rejects_nonordinary_commands (commands : Nat) :
    cachedRequestAllowed commands false = false := by
  simp [cachedRequestAllowed]

theorem invalidation_batches_are_nonempty_and_bounded (count maximum : Nat) :
    invalidationCountAllowed count maximum = true ↔ 0 < count ∧ count ≤ maximum := by
  simp [invalidationCountAllowed]

theorem invalidation_batches_reject_empty_frames (maximum : Nat) :
    invalidationCountAllowed 0 maximum = false := by
  simp [invalidationCountAllowed]

theorem optin_is_the_only_mode_that_admits_caching_yes (mode : Mode) :
    cacheMarkAllowed mode .yes = true ↔ mode = .optin := by
  cases mode <;> simp [cacheMarkAllowed]

theorem optout_is_the_only_mode_that_admits_caching_no (mode : Mode) :
    cacheMarkAllowed mode .no = true ↔ mode = .optout := by
  cases mode <;> simp [cacheMarkAllowed]

theorem tracking_lifecycle_keeps_the_first_terminal_reason
    (lifecycle : Lifecycle) (event : LifecycleEvent) :
    lifecycleTransition lifecycle event =
      match lifecycle, event with
      | .active, .disabled => .disabled
      | .active, .lost => .lost
      | terminal, _ => terminal := by
  cases lifecycle <;> cases event <;> rfl

theorem each_binary_broadcast_prefix_has_at_least_eighteen_wire_bytes
    (prefixCount payloadBytes lengthDigits : Nat)
    (hasLengthField : prefixCount ≤ lengthDigits) :
    18 * prefixCount ≤ 12 * prefixCount + 5 * prefixCount + lengthDigits + payloadBytes := by
  omega

end RedisTracking

namespace RedisScriptDebug

inductive Mode where
  | yes
  | sync
  | no
  deriving DecidableEq

inductive Persistence where
  | forkedRollback
  | synchronousRetained
  deriving DecidableEq

def persistence : Mode → Option Persistence
  | .yes => some .forkedRollback
  | .sync => some .synchronousRetained
  | .no => none

inductive Phase where
  | setting
  | eval
  | logs
  | command
  | finalReply
  | abandoned
  deriving DecidableEq

inductive Previous where
  | disabled
  | enabled (mode : Mode)
  | rejected (mode : Mode)
  deriving DecidableEq

inductive State where
  | disabled
  | setting (mode : Mode) (previous : Previous)
  | enabled (mode : Mode)
  | writingEval (mode : Mode)
  | awaitingOutput (mode : Mode)
  | readingOutput (mode : Mode)
  | awaitingCommand (mode : Mode)
  | writingCommand (mode : Mode)
  | awaitingFinalReply (mode : Mode)
  | readingFinalReply (mode : Mode)
  | complete (mode : Mode)
  | rejected (mode : Mode)
  | uncertain (mode : Mode) (phase : Phase)
  deriving DecidableEq

inductive Event where
  | set (mode : Mode)
  | setAcknowledged
  | setRejected
  | beginEval
  | evalWritten
  | evalUnsent
  | beginRead
  | logsRead
  | endMarkerRead
  | evalRejected
  | beginCommand
  | commandWritten
  | commandUnsent
  | beginFinalReply
  | finalReplyRead
  | failed
  | abandoned
  deriving DecidableEq

def transition : State → Event → Option State
  | .disabled, .set mode => some (.setting mode .disabled)
  | .enabled previous, .set mode => some (.setting mode (.enabled previous))
  | .rejected previous, .set mode => some (.setting mode (.rejected previous))
  | .setting .yes _, .setAcknowledged => some (.enabled .yes)
  | .setting .sync _, .setAcknowledged => some (.enabled .sync)
  | .setting .no _, .setAcknowledged => some .disabled
  | .setting _ .disabled, .setRejected => some .disabled
  | .setting _ (.enabled previous), .setRejected => some (.enabled previous)
  | .setting _ (.rejected previous), .setRejected => some (.rejected previous)
  | .enabled mode, .beginEval => some (.writingEval mode)
  | .writingEval mode, .evalWritten => some (.awaitingOutput mode)
  | .writingEval mode, .evalUnsent => some (.enabled mode)
  | .awaitingOutput mode, .beginRead => some (.readingOutput mode)
  | .readingOutput mode, .logsRead => some (.awaitingCommand mode)
  | .readingOutput mode, .endMarkerRead => some (.awaitingFinalReply mode)
  | .readingOutput mode, .evalRejected => some (.rejected mode)
  | .awaitingCommand mode, .beginCommand => some (.writingCommand mode)
  | .writingCommand mode, .commandWritten => some (.awaitingOutput mode)
  | .writingCommand mode, .commandUnsent => some (.awaitingCommand mode)
  | .awaitingFinalReply mode, .beginFinalReply => some (.readingFinalReply mode)
  | .readingFinalReply mode, .finalReplyRead => some (.complete mode)
  | state, .failed => match state with
      | .setting mode _ => some (.uncertain mode .setting)
      | .writingEval mode => some (.uncertain mode .eval)
      | .awaitingOutput mode | .readingOutput mode => some (.uncertain mode .logs)
      | .awaitingCommand mode | .writingCommand mode => some (.uncertain mode .command)
      | .awaitingFinalReply mode | .readingFinalReply mode => some (.uncertain mode .finalReply)
      | _ => none
  | state, .abandoned => match state with
      | .setting mode _ | .enabled mode | .writingEval mode | .awaitingOutput mode
      | .readingOutput mode | .awaitingCommand mode | .writingCommand mode
      | .awaitingFinalReply mode | .readingFinalReply mode => some (.uncertain mode .abandoned)
      | _ => none
  | _, _ => none

theorem yes_sync_and_no_keep_distinct_persistence :
    persistence .yes = some .forkedRollback ∧
    persistence .sync = some .synchronousRetained ∧ persistence .no = none := by
  exact ⟨rfl, rfl, rfl⟩

theorem end_marker_requires_a_separate_final_reply :
    transition (.readingOutput .sync) .endMarkerRead = some (.awaitingFinalReply .sync) ∧
    transition (.awaitingFinalReply .sync) .finalReplyRead = none ∧
    transition (.awaitingFinalReply .sync) .beginFinalReply = some (.readingFinalReply .sync) := by
  exact ⟨rfl, rfl, rfl⟩

theorem final_reply_keeps_the_selected_mode :
    transition (.readingFinalReply .yes) .finalReplyRead = some (.complete .yes) ∧
    transition (.readingFinalReply .sync) .finalReplyRead = some (.complete .sync) ∧
    transition (.complete .sync) (.set .no) = none ∧
    transition (.setting .no (.rejected .yes)) .setRejected = some (.rejected .yes) := by
  exact ⟨rfl, rfl, rfl, rfl⟩

theorem one_debugger_command_returns_to_output_phase :
    transition (.awaitingCommand .yes) .beginCommand = some (.writingCommand .yes) ∧
    transition (.writingCommand .yes) .commandWritten = some (.awaitingOutput .yes) ∧
    transition (.writingCommand .yes) .commandUnsent = some (.awaitingCommand .yes) := by
  exact ⟨rfl, rfl, rfl⟩

theorem failure_preserves_mode_and_terminal_phase :
    transition (.readingFinalReply .yes) .failed = some (.uncertain .yes .finalReply) ∧
    transition (.awaitingCommand .sync) .abandoned = some (.uncertain .sync .abandoned) := by
  exact ⟨rfl, rfl⟩

end RedisScriptDebug

namespace RedisRequestPlacement

inductive Place where
  | shared
  | leased
  | setup
  | refused
  deriving DecidableEq

def rank : Place → Nat
  | .shared => 0
  | .leased => 1
  | .setup => 2
  | .refused => 3

def combine (left right : Place) : Place :=
  if rank left ≤ rank right then right else left

theorem combine_has_maximum_rank (left right : Place) :
    rank (combine left right) = max (rank left) (rank right) := by
  cases left <;> cases right <;> rfl

theorem appending_a_command_preserves_placement_order
    (weaker stronger appended : Place)
    (ordered : rank weaker ≤ rank stronger) :
    rank (combine weaker appended) ≤ rank (combine stronger appended) := by
  cases weaker <;> cases stronger <;> cases appended <;>
    simp_all [combine, rank]

/-- GROUP denotes the two-operand option of XREADGROUP. Only arguments
in option position are interpreted. The remaining words are opaque. -/
inductive Word where
  | block | streams | group | other

def streamReadPlace : List Word → Place
  | [] => .shared
  | .streams :: _ => .shared
  | .block :: _ => .leased
  | .group :: _ :: _ :: rest => streamReadPlace rest
  | _ :: rest => streamReadPlace rest

theorem group_names_do_not_affect_placement (groupName consumer : Word) (rest : List Word) :
    streamReadPlace (.group :: groupName :: consumer :: rest) = streamReadPlace rest := by
  rfl

/-- Each bit represents an ordinary option or BLOCK. The suffix can contain
arbitrary stream names, including BLOCK, STREAMS or GROUP. -/
def optionWord (blocking : Bool) : Word := if blocking then .block else .other

theorem stream_reads_block_only_before_streams (options : List Bool) (suffix : List Word) :
    streamReadPlace (options.map optionWord ++ .streams :: suffix) = .leased ↔
      true ∈ options := by
  induction options with
  | nil => simp [streamReadPlace]
  | cons head tail ih =>
    cases head <;> simp [optionWord, streamReadPlace] at ih ⊢
    exact ih

end RedisRequestPlacement
