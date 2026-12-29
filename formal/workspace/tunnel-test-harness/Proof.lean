import Std

namespace FixtureResponseHead

inductive Progress where
  | complete | limit | readByte
  deriving DecidableEq

def progress (bytes limit : Nat) (terminated : Bool) : Progress :=
  if limit < bytes then .limit
  else if terminated then .complete
  else if bytes = limit then .limit
  else .readByte

theorem a_read_needs_space_and_no_terminator (bytes limit : Nat) (terminated : Bool) :
    progress bytes limit terminated = .readByte ↔ bytes < limit ∧ terminated = false := by
  cases terminated <;> unfold progress <;> split <;> simp_all <;> omega

theorem a_terminator_at_the_limit_is_complete (limit : Nat) :
    progress limit limit true = .complete := by
  simp [progress]

theorem a_full_unterminated_head_is_refused (limit : Nat) :
    progress limit limit false = .limit := by
  simp [progress]

end FixtureResponseHead
