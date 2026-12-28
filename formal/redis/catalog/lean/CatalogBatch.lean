import CatalogTicket

/- A finite queue in receive order. Each entry carries the observations
   made when it is considered for dispatch. A deferred head keeps its
   place and is sampled only on the later gather that considers it. -/
namespace Redis.CatalogBatch

inductive Work where
  | single (bytes : Nat)
  | pipeline (offset count : Nat)

structure Entry where
  id : Nat
  work : Work
  live : Bool
  tick : Nat
  due : Option Nat
  ticket : CatalogTicket.Word

def wins (x : Entry) : Bool :=
  match (CatalogTicket.step x.ticket (.gather x.live x.tick x.due)).2 with
  | .dispatch => true
  | _ => false

def accepted : List Entry → List Entry
  | [] => []
  | x :: xs => if wins x then x :: accepted xs else accepted xs

-- none is an empty batch. some n means at least one selected single,
-- even if the estimated size n is zero. The first item may be oversized.
def fits (limit : Nat) : Option Nat → Work → Bool
  | none, _ => true
  | some _, .pipeline _ _ => false
  | some n, .single bytes => decide (n + bytes ≤ limit)

-- The returned suffix begins with left_over, if any. Each candidate costs
-- one scan step, including a refusal. Only winners use a command slot.
def gather (limit : Nat) : List Entry → Nat → Nat → Option Nat → List Entry × List Entry
  | [], _, _, _ => ([], [])
  | x :: xs, 0, _, _ => ([], x :: xs)
  | x :: xs, _+1, 0, _ => ([], x :: xs)
  | x :: xs, k+1, scan+1, used =>
    if fits limit used x.work then
      if wins x then
        match x.work with
        | .pipeline _ _ => ([x], xs)
        | .single n =>
          let tail := gather limit xs k scan (some (used.getD 0 + n))
          (x :: tail.1, tail.2)
      else gather limit xs (k+1) scan used
    else ([], x :: xs)

theorem defer (limit k scan bytes : Nat) (x : Entry) (xs : List Entry)
    (full : fits limit (some bytes) x.work = false) :
    gather limit (x :: xs) (k+1) (scan+1) (some bytes) = ([], x :: xs) := by
  rw [gather, full]
  rfl

-- Removing the selected prefix from the accepted FIFO leaves exactly
-- the accepted projection of the still unprocessed suffix.
theorem fifo (limit k scan : Nat) (used : Option Nat) (q : List Entry) :
    (gather limit q k scan used).1 ++ accepted (gather limit q k scan used).2 = accepted q := by
  induction q generalizing k scan used with
  | nil => rfl
  | cons x xs ih =>
    cases k with
    | zero => rfl
    | succ k =>
      cases scan with
      | zero => rfl
      | succ scan =>
        rw [gather]
        cases fits limit used x.work with
        | false => rfl
        | true =>
          rw [accepted]
          cases wins x with
          | false => exact ih (k+1) scan used
          | true =>
            cases x.work with
            | pipeline => rfl
            | single n => exact congrArg (List.cons x) (ih k scan (some (used.getD 0 + n)))

-- Refilling a queue beyond the scan budget cannot affect this round.
-- An item deferred for size still precedes the entire unexamined suffix.
theorem scanLimit (limit k : Nat) (used : Option Nat) (front rest : List Entry) :
    gather limit (front ++ rest) k front.length used =
      let r := gather limit front k front.length used
      (r.1, r.2 ++ rest) := by
  induction front generalizing k used with
  | nil => cases rest <;> cases k <;> rfl
  | cons x xs ih =>
    cases k with
    | zero => rfl
    | succ k =>
      rw [List.cons_append, List.length_cons, gather, gather]
      cases fits limit used x.work with
      | false => rfl
      | true =>
        cases wins x with
        | false => exact ih (k+1) used
        | true =>
          cases x.work with
          | pipeline => rfl
          | single n =>
            exact congrArg (fun r : List Entry × List Entry => (x :: r.1, r.2))
              (ih k (some (used.getD 0 + n)))

def singles : List Entry → Prop
  | [] => True
  | x :: xs => match x.work with
    | .single _ => singles xs
    | .pipeline _ _ => False

def valid (used : Option Nat) (batch : List Entry) : Prop :=
  singles batch ∨ (used = none ∧ ∃ x, batch = [x])

theorem shape (limit k scan : Nat) (used : Option Nat) (q : List Entry) :
    valid used (gather limit q k scan used).1 := by
  induction q generalizing k scan used with
  | nil => exact .inl True.intro
  | cons x xs ih =>
    cases k with
    | zero => exact .inl True.intro
    | succ k =>
      cases scan with
      | zero => exact .inl True.intro
      | succ scan =>
        rw [gather]
        cases h : fits limit used x.work with
        | false => exact .inl True.intro
        | true =>
          cases wins x with
          | false => exact ih (k+1) scan used
          | true =>
            cases kind : x.work with
            | pipeline =>
              rw [kind] at h
              cases used with
              | none => exact .inr ⟨rfl, x, rfl⟩
              | some => cases h
            | single n =>
              apply Or.inl
              change singles (x :: (gather limit xs k scan (some (used.getD 0 + n))).1)
              rw [singles, kind]
              cases ih k scan (some (used.getD 0 + n)) with
              | inl good => exact good
              | inr bad => cases bad.1

theorem bounds (limit k scan : Nat) (used : Option Nat) (q : List Entry) :
    (gather limit q k scan used).1.length ≤ k ∧
    (gather limit q k scan used).2.length ≤ q.length := by
  induction q generalizing k scan used with
  | nil => exact ⟨Nat.zero_le _, Nat.le_refl _⟩
  | cons x xs ih =>
    cases k with
    | zero => exact ⟨Nat.le_refl _, Nat.le_refl _⟩
    | succ k =>
      cases scan with
      | zero => exact ⟨Nat.zero_le _, Nat.le_refl _⟩
      | succ scan =>
        rw [gather]
        cases fits limit used x.work with
        | false => exact ⟨Nat.zero_le _, Nat.le_refl _⟩
        | true =>
          cases wins x with
          | false =>
            have h := ih (k+1) scan used
            exact ⟨h.1, Nat.le.step h.2⟩
          | true =>
            cases x.work with
            | pipeline =>
              exact ⟨Nat.succ_le_succ (Nat.zero_le _), Nat.le_succ _⟩
            | single n =>
              have h := ih k scan (some (used.getD 0 + n))
              exact ⟨Nat.succ_le_succ h.1, Nat.le.step h.2⟩

theorem progress (limit k scan : Nat) (x : Entry) (xs : List Entry) :
    (gather limit (x :: xs) (k+1) (scan+1) none).2.length ≤ xs.length := by
  rw [gather, fits]
  cases wins x with
  | false => exact (bounds limit (k+1) scan none xs).2
  | true =>
    cases x.work with
    | pipeline => exact Nat.le_refl _
    | single n => exact (bounds limit k scan (some (0+n)) xs).2

-- Repeating gather, even if one round produced an empty batch, consumes
-- a finite, already available queue in at most its initial length rounds.
def drain (limit k scan : Nat) : Nat → List Entry → List Entry
  | 0, _ | _, [] => []
  | n+1, x :: xs =>
    let r := gather limit (x :: xs) (k+1) (scan+1) none
    r.1 ++ drain limit k scan n r.2

theorem drainFifo (limit k scan n : Nat) (q : List Entry) (enough : q.length ≤ n) :
    drain limit k scan n q = accepted q := by
  induction n generalizing q with
  | zero =>
    cases q with
    | nil => rfl
    | cons => cases enough
  | succ n ih =>
    cases q with
    | nil => rfl
    | cons x xs =>
      have bound := Nat.le_trans (progress limit k scan x xs) (Nat.le_of_succ_le_succ enough)
      rw [drain]
      rw [ih _ bound]
      exact fifo limit (k+1) (scan+1) none (x :: xs)

#print axioms defer
#print axioms fifo
#print axioms scanLimit
#print axioms shape
#print axioms bounds
#print axioms progress
#print axioms drainFifo
end Redis.CatalogBatch
