import Std.Tactic

namespace MeshHttp

inductive ReserveResult where
  | accepted
  | chunkRefused
  | streamRefused
  | connectionRefused
  deriving DecidableEq

def reserveModel (stream connection length maxChunk maxStream maxConnection : Nat) :
    ReserveResult × Nat × Nat :=
  if length > maxChunk then
    (.chunkRefused, stream, connection)
  else if stream + length > maxStream then
    (.streamRefused, stream, connection)
  else if connection + length > maxConnection then
    (.connectionRefused, stream, connection)
  else
    (.accepted, stream + length, connection + length)

theorem connection_refusal_rolls_back_stream
    (stream connection length maxChunk maxStream maxConnection : Nat)
    (hchunk : length ≤ maxChunk)
    (hstream : stream + length ≤ maxStream)
    (hconnection : maxConnection < connection + length) :
    reserveModel stream connection length maxChunk maxStream maxConnection =
      (.connectionRefused, stream, connection) := by
  have hchunk' : ¬ maxChunk < length := Nat.not_lt.mpr hchunk
  have hstream' : ¬ maxStream < stream + length := Nat.not_lt.mpr hstream
  simp [reserveModel, hchunk', hstream', hconnection]

theorem accepted_state_respects_both_limits
    (stream connection length maxChunk maxStream maxConnection : Nat)
    (stream' connection' : Nat)
    (h : reserveModel stream connection length maxChunk maxStream maxConnection =
      (.accepted, stream', connection')) :
    length ≤ maxChunk ∧ stream' ≤ maxStream ∧ connection' ≤ maxConnection := by
  by_cases hchunk : maxChunk < length
  · simp [reserveModel, hchunk] at h
  by_cases hstream : maxStream < stream + length
  · simp [reserveModel, hchunk, hstream] at h
  by_cases hconnection : maxConnection < connection + length
  · simp [reserveModel, hchunk, hstream, hconnection] at h
  · simp [reserveModel, hchunk, hstream, hconnection] at h
    rcases h with ⟨_, hstreamEq, hconnectionEq⟩
    exact ⟨Nat.le_of_not_gt hchunk, by omega, by omega⟩

end MeshHttp
