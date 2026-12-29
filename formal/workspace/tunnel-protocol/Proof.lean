namespace TunnelProtocol

def headerLength : Nat := 64
def maximumPayload : Nat := 64 * 1024
def maximumFrame : Nat := headerLength + maximumPayload

inductive FrameKind where
  | data
  | fin
  | ack
  | windowUpdate
  | reset
  deriving DecidableEq

-- This is the kind-specific portion of Frame::validate. The generic version,
-- flags, stream-id, and payload ceiling checks are included as well.
def frameValid
    (kind : FrameKind)
    (version flags streamId sequence ack window payloadLength : Nat) : Prop :=
  version = 1 ∧ flags = 0 ∧ streamId ≠ 0 ∧ payloadLength ≤ maximumPayload ∧
    match kind with
    | .data => sequence ≠ 0 ∧ window = 0
    | .fin => sequence ≠ 0 ∧ payloadLength = 0 ∧ window = 0
    | .ack => sequence = 0 ∧ payloadLength = 0 ∧ window = 0
    | .windowUpdate => sequence = 0 ∧ payloadLength = 0 ∧ ack = 0
    | .reset => sequence ≠ 0 ∧ payloadLength = 2 ∧ window = 0

theorem encoded_length_respects_frame_ceiling
    (payloadLength : Nat)
    (payloadBound : payloadLength ≤ maximumPayload) :
    headerLength + payloadLength ≤ maximumFrame := by
  change headerLength + payloadLength ≤ headerLength + maximumPayload
  exact Nat.add_le_add_left payloadBound headerLength

theorem window_update_validation_contract
    (version flags streamId sequence ack window payloadLength : Nat) :
    frameValid .windowUpdate version flags streamId sequence ack window payloadLength ↔
      version = 1 ∧ flags = 0 ∧ streamId ≠ 0 ∧ sequence = 0 ∧ ack = 0 ∧ payloadLength = 0 := by
  constructor
  · rintro ⟨versionOk, flagsOk, streamOk, _payloadBound, sequenceZero, payloadEmpty, ackZero⟩
    exact ⟨versionOk, flagsOk, streamOk, sequenceZero, ackZero, payloadEmpty⟩
  · rintro ⟨versionOk, flagsOk, streamOk, sequenceZero, ackZero, payloadEmpty⟩
    refine ⟨versionOk, flagsOk, streamOk, ?_, sequenceZero, payloadEmpty, ackZero⟩
    rw [payloadEmpty]
    exact Nat.zero_le _

theorem data_validation_contract
    (version flags streamId sequence ack window payloadLength : Nat) :
    frameValid .data version flags streamId sequence ack window payloadLength ↔
      version = 1 ∧ flags = 0 ∧ streamId ≠ 0 ∧ payloadLength ≤ maximumPayload ∧
        sequence ≠ 0 ∧ window = 0 := by
  rfl

end TunnelProtocol
