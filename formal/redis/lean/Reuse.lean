/- A single physical index in Twin's waiting or active map. An epoch labels
   successive owners in the proof. Rust uses different Cell references,
   not a generation field in the cancellation bitmap. Hints carry no epoch. -/
namespace Redis.Reuse

inductive MapKind | waiting | active
inductive Phase | vacant | live | withdrawn | draining
structure Slot where
  epoch : Nat
  phase : Phase

inductive Event
  | install
  | withdraw (epoch : Nat)
  | hint
  | expire
  | remove

-- Expiry and removal concern the current occupant. Removal on the active
-- side requires the driver to have consumed its full reply or disconnected.
def retire : MapKind → Phase
  | .waiting => .vacant
  | .active => .draining

def step (k : MapKind) (s : Slot) : Event → Slot
  | .install => match s.phase with
    | .vacant => ⟨s.epoch + 1, .live⟩
    | _ => s
  | .withdraw owner => match s.phase with
    | .live => if owner = s.epoch then ⟨owner, .withdrawn⟩ else s
    | _ => s
  | .hint => match s.phase with
    | .withdrawn => ⟨s.epoch, retire k⟩
    | _ => s
  | .expire => match s.phase with
    | .live | .withdrawn => ⟨s.epoch, retire k⟩
    | _ => s
  | .remove => ⟨s.epoch, .vacant⟩

def run (k : MapKind) (s : Slot) : List Event → Slot
  | [] => s
  | e :: rest => run k (step k s e) rest

theorem withdrawHint (k : MapKind) (n : Nat) :
    run k ⟨n, .live⟩ [.withdraw n, .hint] = ⟨n, retire k⟩ := by
  rw [run, step, if_pos (rfl : n = n)]
  rfl

-- Any number of delayed hints, attempts to install into a full index and
-- withdrawals belonging to earlier owners leave the new owner undisturbed.
def stale (n : Nat) : List Event → Prop
  | [] => True
  | .hint :: rest | .install :: rest => stale n rest
  | .withdraw i :: rest => i < n ∧ stale n rest
  | _ => False

theorem staleHarmless (k : MapKind) (n : Nat) (es : List Event) (h : stale n es) :
    run k ⟨n, .live⟩ es = ⟨n, .live⟩ := by
  induction es with
  | nil => rfl
  | cons e rest ih =>
    cases e with
    | install | hint => exact ih h
    | withdraw i =>
      rw [run, step, if_neg (Nat.ne_of_lt h.1)]
      exact ih h.2
    | expire | remove => cases h

theorem drainBlocksReuse (n : Nat) (es : List Event) (debt : Event.remove ∉ es) :
    run .active ⟨n, .draining⟩ es = ⟨n, .draining⟩ := by
  induction es with
  | nil => rfl
  | cons e rest ih =>
    have shorter : Event.remove ∉ rest := fun mem => debt (.tail e mem)
    cases e with
    | install | hint | expire | withdraw => exact ih shorter
    | remove => exact False.elim (debt (.head rest))

-- Beginning with a released index, an occupied position must belong to
-- a later epoch. A subsequent removal cannot roll the epoch back.
theorem noReadmission (k : MapKind) (n : Nat) (s : Slot) (es : List Event)
    (start : n < s.epoch ∨ s = ⟨n, .vacant⟩) :
    n < (run k s es).epoch ∨ run k s es = ⟨n, .vacant⟩ := by
  induction es generalizing s with
  | nil => exact start
  | cons e rest ih =>
    rw [run]
    apply ih
    cases start with
    | inr eq =>
      cases eq
      cases e with
      | install => exact Or.inl (Nat.lt_succ_self _)
      | _ => exact Or.inr rfl
    | inl later =>
      apply Or.inl
      obtain ⟨i, p⟩ := s
      cases e with
      | install =>
        cases p
        · exact Nat.lt_trans later (Nat.lt_succ_self _)
        all_goals exact later
      | withdraw owner =>
        cases p
        · exact later
        · rw [step]
          dsimp only
          split
          · rename_i eq
            rw [eq]
            exact later
          · exact later
        all_goals exact later
      | _ => cases p <;> exact later

example : run .active ⟨3, .live⟩
    [.withdraw 3, .hint, .install, .remove, .install, .hint, .withdraw 3, .hint]
    = ⟨4, .live⟩ := rfl
example : run .waiting ⟨3, .live⟩ [.withdraw 3, .hint, .install, .hint]
    = ⟨4, .live⟩ := rfl

#print axioms withdrawHint
#print axioms staleHarmless
#print axioms drainBlocksReuse
#print axioms noReadmission
end Redis.Reuse
