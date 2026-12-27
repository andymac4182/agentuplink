/- FIFO refinement. A slot represents one request with one or more whole
   replies still owed. The reference queue instead has one id per command. -/
namespace Redis.Wire

structure Slot where
  id : Nat
  extra : Nat  -- remaining replies minus one
  live : Bool

inductive Event
  | dispatch (id extra : Nat)
  | expire (id : Nat)
  | frame
  | close

def retire (id : Nat) : List Slot → List Slot
  | [] => []
  | s :: tail =>
    (if s.id = id then { s with live := false } else s) :: retire id tail

-- The physical position survives expiry. No delivery before the last frame.
def consume : Slot → List Slot → Option Nat × List Slot
  | ⟨id, 0, live⟩, rest => (if live then some id else none, rest)
  | ⟨id, k+1, live⟩, rest => (none, ⟨id, k, live⟩ :: rest)

-- A closed connection is none. An empty live connection is some [].
def step : Option (List Slot) → Event → Option (List Slot)
  | none, _ => none
  | some q, e =>
    match e with
    | .close => none
    | .dispatch id extra => some (q ++ [⟨id, extra, true⟩])
    | .expire id => some (retire id q)
    | .frame => match q with
      | [] => none
      | s :: rest => some (consume s rest).2

def expand : List Slot → List Nat
  | [] => []
  | s :: slots => List.replicate (s.extra + 1) s.id ++ expand slots

def spec : Option (List Nat) → Event → Option (List Nat)
  | none, _ => none
  | some ids, e =>
    match e with
    | .close => none
    | .dispatch id extra => some (ids ++ List.replicate (extra+1) id)
    | .expire _ => some ids
    | .frame => match ids with
      | [] => none
      | _ :: rest => some rest

theorem expiryPreservesDebt (id : Nat) (q : List Slot) :
    expand (retire id q) = expand q := by
  induction q with
  | nil => rfl
  | cons s rest ih =>
    rw [retire, expand, ih, expand]
    split <;> rfl

-- Constructive list lemmas keep the final dependency audit empty.
theorem appendAssoc (xs ys zs : List Nat) :
    (xs ++ ys) ++ zs = xs ++ (ys ++ zs) := by
  induction xs with
  | nil => rfl
  | cons x xs ih => exact congrArg (List.cons x) ih

theorem appendEmpty (xs : List Nat) : xs ++ [] = xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih => exact congrArg (List.cons x) ih

theorem enqueue (s : Slot) (q : List Slot) :
    expand (q ++ [s]) = expand q ++ List.replicate (s.extra + 1) s.id := by
  induction q with
  | nil => exact appendEmpty _
  | cons t rest ih =>
    change _ ++ expand (rest ++ [s]) = (_ ++ expand rest) ++ _
    rw [ih, appendAssoc]

theorem oneStep (q : Option (List Slot)) (e : Event) :
    (step q e).map expand = spec (q.map expand) e := by
  cases q with
  | none => rfl
  | some q =>
    cases e with
    | dispatch id extra => exact congrArg some (enqueue ⟨id,extra,true⟩ q)
    | expire id => exact congrArg some (expiryPreservesDebt id q)
    | close => rfl
    | frame =>
      cases q with
      | nil => rfl
      | cons s rest =>
        obtain ⟨id, k, live⟩ := s
        cases k <;> rfl

def run {α : Type} (f : α → Event → α) (s : α) : List Event → α
  | [] => s
  | e :: es => run f (f s e) es

theorem fifo (q : Option (List Slot)) (es : List Event) :
    (run step q es).map expand = run spec (q.map expand) es := by
  induction es generalizing q with
  | nil => rfl
  | cons e es ih => rw [run, ih, oneStep, run]

theorem closed (es : List Event) : run step none es = none := by
  induction es with
  | nil => rfl
  | cons _ _ ih => exact ih

theorem unasked (es : List Event) : run step (some []) (.frame :: es) = none :=
  closed es

-- Enumerate only deliveries, not discarded frames or partial pipelines.
def readMany : Nat → List Slot → List Nat × List Slot
  | 0, q => ([], q)
  | _+1, [] => ([], [])
  | n+1, s :: rest =>
    let (delivered, q) := consume s rest
    let (later, tail) := readMany n q
    (delivered.toList ++ later, tail)

theorem drainHead (id extra : Nat) (live : Bool) (rest : List Slot) :
    readMany (extra + 1) (⟨id, extra, live⟩ :: rest) =
      (if live then [id] else [], rest) := by
  induction extra with
  | zero => cases live <;> rfl
  | succ _ ih => exact ih

theorem lateCannotReachNext (id extra : Nat) (rest : List Slot) :
    readMany (extra + 1) (retire id (⟨id, extra, true⟩ :: rest)) =
      ([], retire id rest) := by
  rw [retire, if_pos (rfl : id = id)]
  exact drainHead id extra false _

example : readMany 3 [⟨4, 1, false⟩, ⟨5, 0, true⟩] = ([5], []) := rfl

#print axioms expiryPreservesDebt
#print axioms appendAssoc
#print axioms appendEmpty
#print axioms enqueue
#print axioms oneStep
#print axioms fifo
#print axioms closed
#print axioms unasked
#print axioms drainHead
#print axioms lateCannotReachNext
end Redis.Wire
