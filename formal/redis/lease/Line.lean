/- Line::run after the ordered reply fix. Inputs are decoded command names
   and corresponding *top-level* reply classes, never Redis side effects. -/
namespace Redis.Lease.Line

inductive Tx | clear | watch | multi
inductive Command | watch | multi | exec | discard | unwatch | other
inductive Reply | ok | array | nullArray | execAbort | queued | error | other

abbrev Pair := Command × Reply
abbrev Exchange := List Pair

structure Bits where
  busy : Bool := false
  tx : Tx := .clear

def clean (b : Bits) :=
  !b.busy && match b.tx with
    | .clear => true
    | _ => false

def quiet (b : Bits) (pendingRead : Bool) := !b.busy && pendingRead
def payload (b : Bits) : Option Bits := if clean b then some b else none

def after (s : Tx) : Pair → Tx
  | (.multi, _) => .multi
  | (.watch, _) => match s with | .multi => .multi | _ => .watch
  | (.unwatch, .ok) => match s with | .multi => .multi | _ => .clear
  | (.discard, .ok) => .clear
  | (.exec, .array) | (.exec, .nullArray) | (.exec, .execAbort) => .clear
  | _ => s

def scan (s : Tx) : Exchange → Tx
  | [] => s
  | p :: xs => scan (after s p) xs

inductive Outcome
  | refused
  | interrupted
  | complete (xs : Exchange)

-- Preflight refusal does not touch the line. Failed quiet check, I/O
-- error, timeout during the turn or a dropped turn leave busy set.
def use (b : Bits) (result : Outcome) : Bits :=
  match result with
  | .refused => b
  | .interrupted => { b with busy := true }
  | .complete xs =>
    if b.busy then b else { tx := scan b.tx xs }

theorem classified (b : Bits) : clean b = true ↔ b = {} := by
  cases b with
  | mk busy tx =>
    cases busy <;> cases tx <;> constructor <;> intro h <;> first | rfl | cases h

theorem filtered (b : Bits) :
    match payload b with
    | some v => v = b ∧ b = {}
    | none => b ≠ {} := by
  by_cases ok : clean b = true
  · rw [payload, if_pos ok]
    exact ⟨rfl, (classified b).mp ok⟩
  · rw [payload, if_neg ok]
    exact fun h => ok ((classified b).mpr h)

theorem poisoned (b : Bits) (h : b.busy = true) (xs : List Outcome) :
    (xs.foldl use b).busy = true := by
  induction xs generalizing b with
  | nil => exact h
  | cons x xs ih =>
    apply ih
    cases x with
    | refused => exact h
    | interrupted => rfl
    | complete pairs => rw [use, h]; exact h

theorem interrupted (b : Bits) (xs : List Outcome) :
    payload (xs.foldl use (use b .interrupted)) = none := by
  have stuck := poisoned (use b .interrupted) rfl xs
  rw [payload, clean, stuck]
  rfl

-- An EXEC array may contain errors. EXECABORT means an exact code match.
-- A queued reply is never a terminal result, including for UNWATCH.
def terminal (s : Tx) : Pair → Prop
  | (.discard, .ok) | (.exec, .array) | (.exec, .nullArray) | (.exec, .execAbort) => True
  | (.unwatch, .ok) => s = .watch
  | _ => False

theorem evidence (s : Tx) (p : Pair) (dirty : s ≠ .clear) :
    after s p = .clear ↔ terminal s p := by
  cases s with
  | clear => exact False.elim (dirty rfl)
  | watch | multi =>
    cases p with
    | mk cmd reply =>
      cases cmd <;> cases reply <;> constructor <;> intro h <;>
        first | rfl | exact True.intro | cases h

theorem ordered (s : Tx) (xs ys : Exchange) :
    scan s (xs ++ ys) = scan (scan s xs) ys := by
  induction xs generalizing s with
  | nil => rfl
  | cons p xs ih => exact ih (after s p)

-- Starting dirty, a clean result has a concrete end at its own position.
-- Re-opening later in the pipeline still has to leave a clear suffix.
theorem endWitness (s : Tx) (xs : Exchange) (dirty : s ≠ .clear)
    (clear : scan s xs = .clear) :
    ∃ before p rest, xs = before ++ (p :: rest) ∧
      scan s before ≠ .clear ∧ terminal (scan s before) p ∧ scan .clear rest = .clear := by
  induction xs generalizing s with
  | nil => exact False.elim (dirty clear)
  | cons p xs ih =>
    rw [scan] at clear
    have choice (x : Tx) : x = .clear ∨ x ≠ .clear := by
      cases x <;> first | exact .inl rfl | exact .inr (by intro h; cases h)
    rcases choice (after s p) with ends | ends
    · rw [ends] at clear
      exact ⟨[], p, xs, rfl, dirty, (evidence s p dirty).mp ends, clear⟩
    · obtain ⟨before, q, rest, parts, openAt, endAt, final⟩ := ih _ ends clear
      exact ⟨p :: before, q, rest, congrArg (List.cons p) parts, openAt, endAt, final⟩

theorem multiPersists (xs : Exchange) (noEnd : ∀ p, p ∈ xs → ¬ terminal .multi p) :
    scan .multi xs = .multi := by
  induction xs with
  | nil => rfl
  | cons p xs ih =>
    have failed := noEnd p (.head _)
    have unchanged : after .multi p = .multi := by
      cases p with
      | mk cmd reply =>
        cases cmd <;> cases reply <;> first | rfl | exact False.elim (failed True.intro)
    rw [scan, unchanged]
    exact ih (fun q h => noEnd q (.tail _ h))

end Redis.Lease.Line
