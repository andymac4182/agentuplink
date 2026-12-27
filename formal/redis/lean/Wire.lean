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

-- Each live group carries one possible delivery, however many frames it
-- owes. Count actual outputs of consume separately from this potential.
def mark (id owner : Nat) : Nat := if owner = id then 1 else 0

def available (id : Nat) : List Slot → Nat
  | [] => 0
  | s :: q => (if s.live then mark id s.id else 0) + available id q

def pending (id : Nat) : Option (List Slot) → Nat
  | none => 0
  | some q => available id q

def issued (id : Nat) : Event → Nat
  | .dispatch owner _ => mark id owner
  | _ => 0

def output (id : Nat) (q : Option (List Slot)) : Event → Nat
  | .frame => match q with
    | some (s :: tail) => match (consume s tail).1 with
      | none => 0
      | some owner => mark id owner
    | _ => 0
  | _ => 0

theorem expireLess (id owner : Nat) (q : List Slot) :
    available id (retire owner q) ≤ available id q := by
  induction q with
  | nil => exact Nat.le_refl _
  | cons s rest ih =>
    rw [retire, available, available]
    split
    · exact Nat.add_le_add (Nat.zero_le _) ih
    · exact Nat.add_le_add (Nat.le_refl _) ih

theorem expireAll (id : Nat) (q : List Slot) : available id (retire id q) = 0 := by
  induction q with
  | nil => rfl
  | cons s rest ih =>
    rw [retire, available, ih]
    split
    · rfl
    · rename_i different
      unfold mark
      rw [if_neg different]
      split <;> rfl

theorem addOwner (id owner extra : Nat) (q : List Slot) :
    available id (q ++ [⟨owner, extra, true⟩]) = available id q + mark id owner := by
  induction q with
  | nil => exact (Nat.zero_add _).symm
  | cons s rest ih =>
    change _ + available id (rest ++ _) = (_ + available id rest) + _
    rw [ih, Nat.add_assoc]

theorem balance (id : Nat) (q : Option (List Slot)) (e : Event) :
    output id q e + pending id (step q e) ≤ pending id q + issued id e := by
  cases q with
  | none => cases e <;> exact Nat.zero_le _
  | some q =>
    cases e with
    | close => exact Nat.zero_le _
    | dispatch owner extra =>
      change 0 + available id (q ++ [⟨owner, extra, true⟩]) ≤ available id q + mark id owner
      rw [Nat.zero_add, addOwner]
      exact Nat.le_refl _
    | expire owner =>
      change 0 + available id (retire owner q) ≤ available id q
      rw [Nat.zero_add]
      exact expireLess id owner q
    | frame =>
      cases q with
      | nil => exact Nat.zero_le _
      | cons s rest =>
        obtain ⟨owner, extra, live⟩ := s
        cases extra with
        | zero => cases live <;> exact Nat.le_refl _
        | succ n => exact Nat.le_of_eq (Nat.zero_add _)

def sends (id : Nat) : List Event → Nat
  | [] => 0
  | e :: es => issued id e + sends id es

def deliveries (id : Nat) (q : Option (List Slot)) : List Event → Nat
  | [] => 0
  | e :: es => output id q e + deliveries id (step q e) es

theorem deliveryBound (id : Nat) (q : Option (List Slot)) (es : List Event) :
    deliveries id q es ≤ pending id q + sends id es := by
  induction es generalizing q with
  | nil => exact Nat.zero_le _
  | cons e es ih =>
    rw [deliveries, sends, ← Nat.add_assoc]
    have h := Nat.add_le_add (Nat.le_refl (output id q e)) (ih (step q e))
    rw [← Nat.add_assoc] at h
    exact Nat.le_trans h (Nat.add_le_add (balance id q e) (Nat.le_refl _))

theorem atMostOnce (id : Nat) (es : List Event) (fresh : sends id es ≤ 1) :
    deliveries id (some []) es ≤ 1 := by
  have h := deliveryBound id (some []) es
  change _ ≤ 0 + sends id es at h
  rw [Nat.zero_add] at h
  exact Nat.le_trans h fresh

theorem noLateDelivery (id : Nat) (q : List Slot) (es : List Event)
    (fresh : sends id es = 0) :
    deliveries id (some (retire id q)) es = 0 := by
  have h := deliveryBound id (some (retire id q)) es
  rw [pending, expireAll, fresh] at h
  exact Nat.le_antisymm h (Nat.zero_le _)

example : deliveries 5 (some []) [.dispatch 4 1, .dispatch 5 0, .frame,
    .expire 4, .frame, .frame, .frame] = 1 := rfl
example : deliveries 4 (some []) [.dispatch 4 1, .dispatch 5 0, .frame,
    .expire 4, .frame, .frame, .frame] = 0 := rfl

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
#print axioms expireLess
#print axioms expireAll
#print axioms addOwner
#print axioms balance
#print axioms deliveryBound
#print axioms atMostOnce
#print axioms noLateDelivery
end Redis.Wire
