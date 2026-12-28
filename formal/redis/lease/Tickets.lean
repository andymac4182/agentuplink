/- Logical IDs are positions in an append-only history. The history is proof
   state only. Rust moves a future or a lease instead of indexing a table. -/
namespace Redis.Lease.Tickets

variable {α σ ε : Type}

def run (step : σ → ε → σ) (s : σ) : List ε → σ
  | [] => s
  | e :: es => run step (step s e) es

theorem invariant {step : σ → ε → σ} {P : σ → Prop}
    (keep : ∀ s e, P s → P (step s e)) (s : σ) (es : List ε) (h : P s) :
    P (run step s es) := by
  induction es generalizing s with
  | nil => exact h
  | cons e es ih => exact ih _ (keep s e h)

def read (absent : α) : List α → Nat → α
  | [], _ => absent
  | a :: _, 0 => a
  | _ :: xs, i+1 => read absent xs i

def put : List α → Nat → α → List α
  | [], _, _ => []
  | _ :: xs, 0, a => a :: xs
  | b :: xs, i+1, a => b :: put xs i a

def total (w : α → Nat) : List α → Nat
  | [] => 0
  | a :: xs => total w xs + w a

theorem issue (w : α → Nat) (xs : List α) (a : α) :
    total w (xs ++ [a]) = total w xs + w a := by
  induction xs with
  | nil => rfl
  | cons b xs ih =>
    change total w (xs ++ [a]) + w b = total w xs + w b + w a
    rw [ih, Nat.add_right_comm]

-- Neither out-of-range indices nor already retired tickets may gain credit.
theorem frame (w : α → Nat) (absent : α) (xs : List α) (i : Nat) (a : α)
    (noCreate : read absent xs i = absent → a = absent) (zero : w absent = 0) :
    ∃ rest, total w xs = rest + w (read absent xs i) ∧
      total w (put xs i a) = rest + w a := by
  induction xs generalizing i with
  | nil =>
    rw [noCreate rfl]
    exact ⟨0, by rw [read, zero]; rfl, by rw [zero]; rfl⟩
  | cons b xs ih =>
    cases i with
    | zero => exact ⟨total w xs, rfl, rfl⟩
    | succ i =>
      obtain ⟨rest, old, new⟩ := ih i noCreate
      refine ⟨rest + w b, ?_, ?_⟩
      · rw [total, old, Nat.add_right_comm, read]
      · rw [put, total, new, Nat.add_right_comm]

theorem other (absent : α) (xs : List α) (i j : Nat) (a : α) (ne : i ≠ j) :
    read absent (put xs i a) j = read absent xs j := by
  induction xs generalizing i j with
  | nil => rfl
  | cons b xs ih =>
    cases i <;> cases j
    · exact False.elim (ne rfl)
    · rfl
    · rfl
    · exact ih _ _ (fun h => ne (congrArg Nat.succ h))

theorem same (absent : α) (xs : List α) (i : Nat) (a : α)
    (noCreate : read absent xs i = absent → a = absent) :
    read absent (put xs i a) i = a := by
  induction xs generalizing i with
  | nil => exact (noCreate rfl).symm
  | cons b xs ih =>
    cases i with
    | zero => rfl
    | succ i => exact ih i noCreate

theorem older (absent : α) (xs : List α) (i : Nat) (a : α)
    (old : read absent xs i ≠ absent) :
    read absent (xs ++ [a]) i = read absent xs i := by
  induction xs generalizing i with
  | nil => exact False.elim (old rfl)
  | cons b xs ih =>
    cases i with
    | zero => rfl
    | succ i => exact ih i old

theorem totalBound (f g : α → Nat) (le : ∀ a, f a ≤ g a) (xs : List α) :
    total f xs ≤ total g xs := by
  induction xs with
  | nil => exact Nat.le_refl 0
  | cons a xs ih => exact Nat.add_le_add ih (le a)

-- Nonzero Tokio channel limit, including when logical waiting is zero.
def capacity (maximum requested : Nat) : Nat :=
  if requested = 0 then 1 else if requested < maximum then requested else maximum

theorem clamp (maximum n : Nat) (positive : 0 < maximum) :
    0 < capacity maximum n ∧ capacity maximum n ≤ maximum ∧
    (n ≠ 0 → capacity maximum n ≤ n) := by
  unfold capacity
  split
  · rename_i zero
    exact ⟨Nat.succ_pos _, positive, fun h => False.elim (h zero)⟩
  · rename_i nz
    split
    · rename_i lt
      exact ⟨Nat.pos_of_ne_zero nz, Nat.le_of_lt lt, fun _ => Nat.le_refl _⟩
    · rename_i ge
      exact ⟨positive, Nat.le_refl _, fun _ => Nat.le_of_not_lt ge⟩

-- Leases::pair clamps connections before channel() clamps it again.
theorem sameCapacity (maximum requested : Nat) (positive : 0 < maximum) :
    capacity maximum (capacity maximum requested) = capacity maximum requested := by
  let n := capacity maximum requested
  have h := clamp maximum requested positive
  have nz : n ≠ 0 := Nat.ne_of_gt h.1
  change capacity maximum n = n
  rw [capacity, if_neg nz]
  split
  · rfl
  · rename_i ge
    exact Nat.le_antisymm (Nat.le_of_not_lt ge) h.2.1

end Redis.Lease.Tickets
