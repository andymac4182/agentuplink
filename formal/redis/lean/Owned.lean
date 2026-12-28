import Credit

/- Each successful admission appends one logical owner. A returned component
   is zeroed in place. Physical storage may be reused, but the old logical
   identity is never reassigned. No operation supplies a raw refund amount. -/
namespace Redis.Owned
open Credit

inductive Part | queue | caller | all

def selected : Part → Resource → Bool
  | .queue, .items | .queue, .bytes | .caller, .callers | .all, _ => true
  | _, _ => false

def pick (p : Part) (a : Amount) : Amount := fun r => if selected p r then a r else 0
def keep (p : Part) (a : Amount) : Amount := fun r => if selected p r then 0 else a r

def total : List Amount → Amount
  | [] => fun _ => 0
  | a :: rest => fun r => a r + total rest r

def owner : List Amount → Nat → Amount
  | [], _ => fun _ => 0
  | a :: _, 0 => a
  | _ :: rest, i+1 => owner rest i

def clear (p : Part) : List Amount → Nat → List Amount
  | [], _ => []
  | a :: rest, 0 => keep p a :: rest
  | a :: rest, i+1 => a :: clear p rest i

theorem sumAppend (xs : List Amount) (a : Amount) (r : Resource) :
    total (xs ++ [a]) r = total xs r + a r := by
  induction xs with
  | nil => exact (Nat.zero_add _).symm
  | cons b xs ih =>
    change b r + total (xs ++ [a]) r = (b r + total xs r) + a r
    rw [ih, Nat.add_assoc]

theorem splitBill (p : Part) (xs : List Amount) (i : Nat) (r : Resource) :
    total xs r = pick p (owner xs i) r + total (clear p xs i) r := by
  induction xs generalizing i with
  | nil => cases p <;> cases r <;> rfl
  | cons a xs ih =>
    cases i with
    | zero =>
      change a r + total xs r = pick p a r + (keep p a r + total xs r)
      unfold pick keep
      split <;> rw [Nat.zero_add]
    | succ i =>
      change a r + total xs r = pick p (owner xs i) r + (a r + total (clear p xs i) r)
      rw [ih i, ← Nat.add_assoc, Nat.add_comm (a r), Nat.add_assoc]

theorem otherOwner (p : Part) (xs : List Amount) (i j : Nat) (different : i ≠ j) :
    owner (clear p xs i) j = owner xs j := by
  induction xs generalizing i j with
  | nil => rfl
  | cons a xs ih =>
    cases i <;> cases j
    · exact False.elim (different rfl)
    · rfl
    · rfl
    · exact ih _ _ (fun same => different (congrArg Nat.succ same))

theorem sameOwner (p : Part) (xs : List Amount) (i : Nat) (r : Resource) :
    owner (clear p xs i) i r = keep p (owner xs i) r := by
  induction xs generalizing i with
  | nil => cases p <;> cases r <;> rfl
  | cons a xs ih =>
    cases i
    · rfl
    · exact ih _

theorem lengthClear (p : Part) (xs : List Amount) (i : Nat) :
    (clear p xs i).length = xs.length := by
  induction xs generalizing i with
  | nil => rfl
  | cons a xs ih =>
    cases i
    · rfl
    · exact congrArg Nat.succ (ih _)

theorem lengthAdmit (xs : List Amount) (a : Amount) :
    (xs ++ [a]).length = xs.length + 1 := by
  induction xs with
  | nil => rfl
  | cons _ xs ih => exact congrArg Nat.succ ih

theorem older (xs : List Amount) (a : Amount) (i : Nat) (known : i < xs.length) :
    owner (xs ++ [a]) i = owner xs i := by
  induction xs generalizing i with
  | nil => cases known
  | cons b xs ih =>
    cases i
    · rfl
    · exact ih _ (Nat.lt_of_succ_lt_succ known)

structure Book where
  gate : Gate
  owners : List Amount

inductive Action
  | admit (a : Amount)
  | refund (i : Nat) (p : Part)
  | close

def update (cap : Amount) (b : Book) : Action → Book
  | .admit a =>
    if b.gate.closed then b
    else if b.gate.held .items + a .items ≤ cap .items ∧
            b.gate.held .bytes + a .bytes ≤ cap .bytes ∧
            b.gate.held .callers + a .callers ≤ cap .callers
    then ⟨step cap b.gate (.enter a), b.owners ++ [a]⟩
    else b
  | .refund i p =>
    ⟨step cap b.gate (.release (pick p (owner b.owners i))), clear p b.owners i⟩
  | .close => ⟨step cap b.gate .close, b.owners⟩

def run (cap : Amount) (b : Book) : List Action → Book
  | [] => b
  | e :: es => run cap (update cap b e) es

def balanced (cap : Amount) (b : Book) : Prop :=
  valid cap b.gate ∧ ∀ r, b.gate.held r = total b.owners r

theorem removeCharge (a b : Nat) : a + b - a = b := by
  induction a with
  | zero => exact Nat.zero_add _
  | succ a ih => rw [Nat.succ_add, Nat.succ_sub_succ_eq_sub, ih]

theorem preserveBook (cap : Amount) (b : Book) (e : Action) (ok : balanced cap b) :
    balanced cap (update cap b e) := by
  cases e with
  | close => exact ok
  | admit a =>
    rw [update]
    split
    · exact ok
    rename_i openGate
    split
    · rename_i fits
      refine ⟨preserve cap b.gate (.enter a) ok.1 trivial, ?_⟩
      intro r
      change (step cap b.gate (.enter a)).held r = total (b.owners ++ [a]) r
      rw [step, if_neg openGate, if_pos fits]
      change b.gate.held r + a r = _
      rw [ok.2, sumAppend]
    · exact ok
  | refund i p =>
    have own : permitted b.gate (.release (pick p (owner b.owners i))) := by
      intro r
      rw [ok.2, splitBill p b.owners i]
      exact Nat.le_add_right _ _
    refine ⟨preserve cap _ _ ok.1 own, ?_⟩
    intro r
    change b.gate.held r - pick p (owner b.owners i) r = total (clear p b.owners i) r
    rw [ok.2, splitBill p b.owners i, removeCharge]

-- Even repeated, stale, out-of-range or partially overlapping refunds
-- generate only legal subtractions for the aggregate gate.
theorem fromEmptyBook (cap : Amount) (es : List Action) :
    balanced cap (run cap ⟨empty, []⟩ es) := by
  have go (b : Book) (ok : balanced cap b) : balanced cap (run cap b es) := by
    induction es generalizing b with
    | nil => exact ok
    | cons e _ ih => exact ih _ (preserveBook cap _ e ok)
  exact go _ ⟨fun _ => ⟨Nat.zero_le _, rfl⟩, fun _ => rfl⟩

def settled (b : Book) (i : Nat) (r : Resource) : Prop :=
  i < b.owners.length ∧ owner b.owners i r = 0

theorem staysSettled (cap : Amount) (b : Book) (i : Nat) (r : Resource)
    (paid : settled b i r) (e : Action) : settled (update cap b e) i r := by
  cases e with
  | close => exact paid
  | admit a =>
    rw [update]
    split
    · exact paid
    split
    · constructor
      · change i < (b.owners ++ [a]).length
        rw [lengthAdmit]
        exact Nat.lt_succ_of_lt paid.1
      · change owner (b.owners ++ [a]) i r = 0
        rw [older _ _ i paid.1, paid.2]
    · exact paid
  | refund j p =>
    change i < (clear p b.owners j).length ∧ owner (clear p b.owners j) i r = 0
    rw [lengthClear]
    refine ⟨paid.1, ?_⟩
    by_cases eq : j = i
    · rw [eq, sameOwner]
      unfold keep
      rw [paid.2]
      split <;> rfl
    · rw [otherOwner p _ j i eq, paid.2]

theorem noSecondRefund (cap : Amount) (b : Book) (i : Nat) (r : Resource) (p : Part)
    (known : i < b.owners.length) (chosen : selected p r = true) (es : List Action) :
    settled (run cap (update cap b (.refund i p)) es) i r := by
  have go (s : Book) (paid : settled s i r) : settled (run cap s es) i r := by
    induction es generalizing s with
    | nil => exact paid
    | cons e _ ih => exact ih _ (staysSettled cap s i r paid e)
  apply go
  change i < (clear p b.owners i).length ∧ owner (clear p b.owners i) i r = 0
  rw [lengthClear, sameOwner]
  exact ⟨known, if_pos chosen⟩

-- Two equal charges. A's second queue return must not spend B's credit.
example : (run (charge 2 14 2) ⟨empty, []⟩
    [.admit (charge 1 7 1), .admit (charge 1 7 1), .refund 0 .queue,
     .refund 0 .queue, .refund 0 .caller, .close, .admit (charge 1 7 1)]).gate.held .bytes = 7 := rfl

#print axioms sumAppend
#print axioms splitBill
#print axioms otherOwner
#print axioms sameOwner
#print axioms lengthClear
#print axioms lengthAdmit
#print axioms older
#print axioms removeCharge
#print axioms preserveBook
#print axioms fromEmptyBook
#print axioms staysSettled
#print axioms noSecondRefund
end Redis.Owned
