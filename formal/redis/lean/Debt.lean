import Reuse
import Wire

/- One active index and its own remaining reply group. A frame here means
   one complete FIFO frame for this index, never one for an earlier owner.
   Closing the connection destroys the entire index. -/
namespace Redis.Debt

structure Active where
  owner : Reuse.Slot
  group : Option Wire.Slot

inductive Event
  | control (event : Reuse.Event) (extra : Nat)
  | frame
  | close

def vacant (epoch : Nat) : Option Active := some ⟨⟨epoch, .vacant⟩, none⟩
def live (epoch n : Nat) : Option Active := some ⟨⟨epoch, .live⟩, some ⟨epoch, n, true⟩⟩
def owed (epoch n : Nat) : Option Active := some ⟨⟨epoch, .draining⟩, some ⟨epoch, n, false⟩⟩

def control (s : Active) (e : Reuse.Event) (extra : Nat) : Active :=
  let next := Reuse.step .active s.owner e
  match s.group, e with
  | some _, .remove | some _, .install => s
  | none, .install => ⟨next, some ⟨next.epoch, extra, true⟩⟩
  | group, _ =>
    match next.phase with
    | .draining => ⟨next, group.map fun g => {g with live := false}⟩
    | _ => ⟨next, group⟩

def step : Option Active → Event → Option Active
  | none, _ | _, .close => none
  | some s, .control e n => some (control s e n)
  | some s, .frame =>
    match s.group with
    | none => none
    | some g =>
      match (Wire.consume g []).2 with
      | [] => some ⟨Reuse.step .active s.owner .remove, none⟩
      | g' :: _ => some ⟨s.owner, some g'⟩

def run (s : Option Active) : List Event → Option Active
  | [] => s
  | e :: es => run (step s e) es

def frames : List Event → Nat
  | [] => 0
  | .frame :: es => (frames es).succ
  | .control _ _ :: es | .close :: es => frames es

theorem detach (epoch n : Nat) :
    step (live epoch n) (.control .expire 0) = owed epoch n ∧
    run (live epoch n) [.control (.withdraw epoch) 0, .control .hint 0] = owed epoch n := by
  constructor
  · rfl
  · unfold live
    rw [run, step]
    unfold control Reuse.step
    dsimp only
    rw [if_pos (rfl : epoch = epoch)]
    rfl

-- There is no hypothesis forbidding removal attempts. The remaining
-- physical count controls whether such an attempt can release this index.
theorem beforeLast (epoch n : Nat) (xs : List Event) (connected : Event.close ∉ xs)
    (pending : frames xs ≤ n) :
    run (owed epoch n) xs = owed epoch (n - frames xs) := by
  induction xs generalizing n with
  | nil => rfl
  | cons e xs ih =>
    have rest : Event.close ∉ xs := fun h => connected (.tail e h)
    cases e with
    | close => exact False.elim (connected (.head xs))
    | control op extra =>
      rw [run, frames]
      have keeps : step (owed epoch n) (.control op extra) = owed epoch n := by
        cases op <;> rfl
      rw [keeps]
      exact ih _ rest pending
    | frame =>
      rw [frames] at pending
      cases n with
      | zero => cases pending
      | succ n =>
        rw [run, frames, Nat.succ_sub_succ_eq_sub]
        exact ih n rest (Nat.le_of_succ_le_succ pending)

theorem finalFrame (epoch n : Nat) (xs : List Event) (connected : Event.close ∉ xs)
    (last : frames xs = n) :
    step (run (owed epoch n) xs) .frame = vacant epoch := by
  rw [beforeLast epoch n xs connected (Nat.le_of_eq last), last, Nat.sub_self]
  rfl

theorem nextOwner (epoch n extra : Nat) (xs : List Event)
    (connected : Event.close ∉ xs) (last : frames xs = n) :
    step (step (run (owed epoch n) xs) .frame) (.control .install extra) =
      live (epoch+1) extra := by
  rw [finalFrame epoch n xs connected last]
  rfl

theorem shutdown (s : Option Active) (xs : List Event) : run s (.close :: xs) = none := by
  have dead : run none xs = none := by
    induction xs with
    | nil => rfl
    | cons e _ ih => cases e <;> exact ih
  cases s <;> exact dead

example : run (live 3 1) [.control .expire 0, .control .remove 0, .control .install 1,
    .frame, .control .install 0] = owed 3 0 := rfl
example : run (live 3 1) [.frame, .control .expire 0, .frame, .control .install 0,
    .control .hint 0, .control (.withdraw 3) 0] = live 4 0 := rfl

#print axioms detach
#print axioms beforeLast
#print axioms finalFrame
#print axioms nextOwner
#print axioms shutdown
end Redis.Debt
