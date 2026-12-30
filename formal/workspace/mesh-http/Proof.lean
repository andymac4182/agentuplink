import Std.Tactic

namespace MeshHttp

inductive ReserveResult where
  | accepted
  | chunkRefused
  | streamRefused
  | connectionRefused
  | sharedRefused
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

-- A shared limit is consulted only once both local counters fit.
def reserveWithShared (stream connection shared length maxChunk maxStream
    maxConnection maxShared : Nat) : ReserveResult × Nat × Nat × Nat :=
  match reserveModel stream connection length maxChunk maxStream maxConnection with
  | (.accepted, s, c) =>
    if length = 0 then (.accepted, s, c, shared)
    else if shared + length > maxShared then (.sharedRefused, stream, connection, shared)
    else (.accepted, s, c, shared + length)
  | (failure, _, _) => (failure, stream, connection, shared)

theorem shared_refusal_restores_local_counters
    (s c p n a b d e : Nat)
    (localFit : reserveModel s c n a b d = (.accepted, s + n, c + n))
    (positive : n ≠ 0) (over : e < p + n) :
    reserveWithShared s c p n a b d e = (.sharedRefused, s, c, p) := by
  simp [reserveWithShared, localFit, positive, over]

theorem zero_bytes_skip_shared_reservation
    (s c p a b d e : Nat)
    (localFit : reserveModel s c 0 a b d = (.accepted, s, c)) :
    reserveWithShared s c p 0 a b d e = (.accepted, s, c, p) := by
  simp [reserveWithShared, localFit]

theorem accepted_and_released_recovers_all_three
    (s c p n a b d e x y z : Nat)
    (valid : p ≤ e)
    (result : reserveWithShared s c p n a b d e = (.accepted, x, y, z)) :
    x ≤ b ∧ y ≤ d ∧ z ≤ e ∧ x - n = s ∧ y - n = c ∧ z - n = p := by
  by_cases chunk : a < n
  · simp [reserveWithShared, reserveModel, chunk] at result
  by_cases stream : b < s + n
  · simp [reserveWithShared, reserveModel, chunk, stream] at result
  by_cases connection : d < c + n
  · simp [reserveWithShared, reserveModel, chunk, stream, connection] at result
  have fit : reserveModel s c n a b d = (.accepted, s + n, c + n) := by
    simp [reserveModel, chunk, stream, connection]
  unfold reserveWithShared at result
  rw [fit] at result
  by_cases zero : n = 0
  · simp [zero] at result
    omega
  by_cases over : e < p + n
  · simp [zero, over] at result
  · simp [zero, over] at result
    omega

end MeshHttp
