import Std

namespace RedisContractProbe

inductive Answer where
  | notDispatched
  | outcomeUnknown
  | other
  deriving DecidableEq

def accepted (requestBytes expectedWritten observedWritten : Nat) (answer : Answer) : Bool :=
  decide (expectedWritten ≤ requestBytes ∧ observedWritten = expectedWritten ∧
    (answer = .outcomeUnknown ∨ (expectedWritten = 0 ∧ answer = .notDispatched)))

theorem accepted_iff_contract (requestBytes expectedWritten observedWritten : Nat)
    (answer : Answer) :
    accepted requestBytes expectedWritten observedWritten answer = true ↔
      expectedWritten ≤ requestBytes ∧ observedWritten = expectedWritten ∧
        (answer = .outcomeUnknown ∨ (expectedWritten = 0 ∧ answer = .notDispatched)) := by
  simp [accepted]

theorem definite_non_dispatch_requires_empty_cut (requestBytes expectedWritten observedWritten : Nat)
    (acceptedCut : accepted requestBytes expectedWritten observedWritten .notDispatched = true) :
    expectedWritten = 0 ∧ observedWritten = 0 := by
  have contract := (accepted_iff_contract requestBytes expectedWritten observedWritten .notDispatched).mp acceptedCut
  rcases contract with ⟨_, bytesMatch, answerRule⟩
  rcases answerRule with unknown | ⟨empty, notDispatched⟩
  · cases unknown
  · exact ⟨empty, bytesMatch.trans empty⟩

theorem unknown_outcome_is_accepted_at_every_valid_cut
    (requestBytes expectedWritten observedWritten : Nat)
    (inBounds : expectedWritten ≤ requestBytes)
    (bytesMatch : observedWritten = expectedWritten) :
    accepted requestBytes expectedWritten observedWritten .outcomeUnknown = true := by
  apply (accepted_iff_contract requestBytes expectedWritten observedWritten .outcomeUnknown).mpr
  exact ⟨inBounds, bytesMatch, Or.inl rfl⟩

end RedisContractProbe
