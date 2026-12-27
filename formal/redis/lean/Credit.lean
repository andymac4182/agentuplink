/- One admission charges all three dimensions, but staging and releasing a
   response may return them at different times. The transport client uses zero
   for caller slots. A Twin pipeline uses one item, regardless of command count. -/
namespace Redis.Credit

inductive Resource | items | bytes | callers
abbrev Amount := Resource → Nat

structure Gate where
  closed : Bool
  held : Amount
  taken : Amount
  given : Amount

def empty : Gate := ⟨false, fun _ => 0, fun _ => 0, fun _ => 0⟩

inductive Op
  | enter (n : Amount)
  | release (n : Amount)
  | close

def step (cap : Amount) (g : Gate) : Op → Gate
  | .close => { g with closed := true }
  | .enter n =>
    let after := fun r => g.held r + n r
    if g.closed then g
    else if after .items ≤ cap .items ∧ after .bytes ≤ cap .bytes ∧ after .callers ≤ cap .callers
    then { g with held := after, taken := fun r => g.taken r + n r }
    else g
  | .release n =>
    { g with held := fun r => g.held r - n r, given := fun r => g.given r + n r }

def run (cap : Amount) (g : Gate) : List Op → Gate
  | [] => g
  | op :: ops => run cap (step cap g op) ops

-- Model the owner's obligation explicitly. The Rust fetch_sub does not
-- check that the caller is returning credit it still owns.
def permitted (g : Gate) : Op → Prop
  | .release n => ∀ r, n r ≤ g.held r
  | _ => True

def legal (cap : Amount) (g : Gate) : List Op → Prop
  | [] => True
  | op :: ops => permitted g op ∧ legal cap (step cap g op) ops

def valid (cap : Amount) (g : Gate) : Prop :=
  ∀ r, g.held r ≤ cap r ∧ g.given r + g.held r = g.taken r

theorem restore (n held : Nat) (h : n ≤ held) : n + (held - n) = held := by
  induction n generalizing held with
  | zero => exact Nat.zero_add _
  | succ n ih =>
    cases held with
    | zero => cases h
    | succ held =>
      rw [Nat.succ_sub_succ_eq_sub, Nat.succ_add]
      exact congrArg Nat.succ (ih _ (Nat.le_of_succ_le_succ h))

theorem preserve (cap : Amount) (g : Gate) (op : Op) (ok : valid cap g)
    (own : permitted g op) : valid cap (step cap g op) := by
  cases op with
  | close => exact ok
  | enter n =>
    unfold step
    dsimp only
    split
    · exact ok
    split
    · rename_i fits
      intro r
      constructor
      · cases r
        · exact fits.1
        · exact fits.2.1
        · exact fits.2.2
      · change g.given r + (g.held r + n r) = g.taken r + n r
        rw [← Nat.add_assoc, (ok r).2]
    · exact ok
  | release n =>
    intro r
    constructor
    · exact Nat.le_trans (Nat.sub_le _ _) (ok r).1
    · change g.given r + n r + (g.held r - n r) = g.taken r
      rw [Nat.add_assoc, restore _ _ (own r), (ok r).2]

theorem conservation (cap : Amount) (g : Gate) (ops : List Op) (ok : valid cap g)
    (h : legal cap g ops) : valid cap (run cap g ops) := by
  induction ops generalizing g with
  | nil => exact ok
  | cons op ops ih => exact ih _ (preserve cap g op ok h.1) h.2

theorem fromEmpty (cap : Amount) (ops : List Op) (h : legal cap empty ops) :
    valid cap (run cap empty ops) :=
  conservation cap empty ops (fun _ => ⟨Nat.zero_le _, rfl⟩) h

theorem refusedAfterClose (cap : Amount) (g : Gate) (ops : List Op) (n : Amount)
    (closed : g.closed = true) :
    step cap (run cap g ops) (.enter n) = run cap g ops := by
  induction ops generalizing g with
  | nil =>
    rw [run, step, closed]
    rfl
  | cons op ops ih =>
    rw [run]
    apply ih
    cases op with
    | close => rfl
    | release _ => exact closed
    | enter _ =>
      rw [step, closed]
      exact closed

def charge (count size slots : Nat) : Amount
  | .items => count
  | .bytes => size
  | .callers => slots

-- Queue occupancy is zero after staging, yet the retained response still
-- blocks a second admission. Releasing just the slot admits the next call.
example : (run (charge 1 9 1) empty
    [.enter (charge 1 9 1), .release (charge 1 9 0), .enter (charge 1 5 1)]).held .bytes = 0 := rfl
example : (run (charge 1 9 1) empty
    [.enter (charge 1 9 1), .release (charge 1 9 0), .release (charge 0 0 1),
     .enter (charge 1 5 1)]).held .bytes = 5 := rfl

#print axioms restore
#print axioms preserve
#print axioms conservation
#print axioms fromEmpty
#print axioms refusedAfterClose
end Redis.Credit
