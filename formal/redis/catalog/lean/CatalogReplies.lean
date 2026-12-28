import CatalogBatch

/- A Range labels a *whole* returned group. Its half-open interval is
   relative to one call, not to a global byte stream. The environment
   supplies exactly the requested, ordered values for a successful call. -/
namespace Redis.CatalogReplies
open CatalogBatch

structure Range where
  start : Nat
  count : Nat

-- Reference assignment in submission order. For singles the position is
-- the number of preceding accepted items, even if some later give up.
def requested (i : Nat) : Work → Range
  | .single _ => ⟨i, 1⟩
  | .pipeline offset count => ⟨offset, count⟩

def ranges (i : Nat) : List Entry → List Range
  | [] => []
  | x :: xs => requested i x.work :: ranges (i+1) xs

theorem position (i : Nat) (pre : List Entry) (x : Entry) (post : List Entry) :
    (ranges i (pre ++ x :: post)).drop pre.length =
      requested (i + pre.length) x.work :: ranges (i + pre.length + 1) post := by
  induction pre generalizing i with
  | nil => rfl
  | cons h t ih =>
    change (ranges (i+1) (t ++ x :: post)).drop t.length = _
    rw [ih, Nat.succ_add]
    rfl

-- request's multi-item branch appends only singles. Mixing a pipeline
-- into that branch would lose a group, so the shape premise is essential.
def singlesOnly (i : Nat) : List Entry → List Range
  | [] => []
  | x :: xs => match x.work with
    | .single _ => ⟨i, 1⟩ :: singlesOnly (i+1) xs
    | .pipeline _ _ => singlesOnly i xs

def groups : List Entry → List Range
  | [x] => match x.work with
    | .single _ => [⟨0, 1⟩]
    | .pipeline offset count => [⟨offset, count⟩]
  | xs => singlesOnly 0 xs

theorem singlesMatch (i : Nat) (xs : List Entry) (h : singles xs) :
    singlesOnly i xs = ranges i xs := by
  induction xs generalizing i with
  | nil => rfl
  | cons x xs ih =>
    rw [singles] at h
    rw [singlesOnly, ranges]
    cases k : x.work with
    | pipeline => rw [k] at h; cases h
    | single => rw [k] at h; exact congrArg (List.cons _) (ih (i+1) h)

theorem groupShape (xs : List Entry) (h : valid none xs) :
    groups xs = ranges 0 xs := by
  match xs with
  | [] => rfl
  | [x] => rw [groups, ranges]; cases x.work <;> rfl
  | x :: y :: ys =>
    cases h with
    | inl ok => exact singlesMatch 0 _ ok
    | inr bad => obtain ⟨_, z, eq⟩ := bad; cases eq

def backwards {α : Type} : List α → List α → List α
  | [], tail => tail
  | x :: xs, tail => backwards xs (x :: tail)

abbrev Delivery := Nat × Option Range

-- send visits senders in reverse order and pops a group even on a failed
-- send. Nothing is observable by a receiver which is gone at delivery.
def pop (live : Nat → Bool) : List Entry → List Range → List Delivery
  | [], _ => []
  | x :: xs, [] =>
    let tail := pop live xs []
    if live x.id then (x.id, none) :: tail else tail
  | x :: xs, r :: rs =>
    let tail := pop live xs rs
    if live x.id then (x.id, some r) :: tail else tail

-- Independent forward traversal. Compute the position without looking at
-- any replies. Prepending each delivery puts the list in send-attempt order.
def plan (live : Nat → Bool) (i : Nat) : List Entry → List Delivery → List Delivery
  | [], seen => seen
  | x :: xs, seen =>
    let got := (x.id, some (requested i x.work))
    plan live (i+1) xs (if live x.id then got :: seen else seen)

theorem pairing (live : Nat → Bool) (i : Nat) (xs rest : List Entry) (rs : List Range) :
    pop live (backwards xs rest) (backwards (ranges i xs) rs) =
      plan live i xs (pop live rest rs) := by
  induction xs generalizing i rest rs with
  | nil => rfl
  | cons x xs ih =>
    rw [backwards, ranges, backwards, ih, pop, plan]

-- Selection, request grouping and delivery compose, including a deferred
-- pipeline with a nonzero offset and the loss of any subset of receivers.
theorem exactRanges (limit k scan : Nat) (q : List Entry) (live : Nat → Bool) :
    let batch := (gather limit q k scan none).1
    pop live (backwards batch []) (backwards (groups batch) []) = plan live 0 batch [] := by
  dsimp only
  rw [groupShape _ (shape limit k scan none q)]
  exact pairing live 0 _ [] []

-- Witness the limit of the successful-reply assumption. If only A's group
-- came back for [A, B], it would go to B, with a missing group for A.
theorem shortSuccess (a b : Entry) (r : Range) :
    pop (fun _ => true) (backwards [a,b] []) [r] =
      [(b.id, some r), (a.id, none)] := rfl

#print axioms position
#print axioms singlesMatch
#print axioms groupShape
#print axioms pairing
#print axioms exactRanges
#print axioms shortSuccess
end Redis.CatalogReplies
