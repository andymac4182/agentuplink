import Waiting

/- One publication turn for every entrant. Registration, permission,
   publication and the owner's offer are independent linearization points.
   A delayed head is allowed to keep its turn indefinitely. -/
namespace Redis.Lease.Order
open Tickets
open Waiting (Ticket)

structure State where
  joined : List Ticket := []
  turns : List Ticket := []
  granted : List Ticket := []
  releasing : Bool := false
  closed : Bool := false
  sent : List Ticket := []
  box : List Ticket := []
  line : List Ticket := []
  offered : List Ticket := []

-- Cancellations can remove any position. For the owner this also projects
-- expiry, failures and closed receivers. None may reorder the survivors.
def erase : List Ticket → Nat → List Ticket
  | [], _ => []
  | _ :: rest, 0 => rest
  | x :: rest, i+1 => x :: erase rest i

inductive Event
  | join (t : Ticket) | grant (id : Nat) | send (id now : Nat) | release
  | leave (position : Nat) | abandon | close
  | receive | prune (position : Nat) | offer

def step (s : State) : Event → State
  | .join i =>
    if s.closed then s else { s with joined := s.joined ++ [i], turns := s.turns ++ [i] }
  | .grant i =>
    match s.turns with
    | [] => s
    | x :: xs =>
      if i == x.id && s.granted.isEmpty && !s.releasing then
        { s with granted := x :: s.granted, turns := xs }
      else s
  | .send i now =>
    match s.granted with
    | [] => s
    | x :: xs =>
      if i == x.id then
        match Waiting.submit x now with
        | none => { s with granted := [] }
        | some packet =>
          { s with granted := xs, releasing := true,
                   sent := s.sent ++ [packet], box := s.box ++ [packet] }
      else s
  | .release => { s with releasing := false }
  | .leave k => { s with turns := erase s.turns k }
  | .abandon => { s with granted := [] }
  | .close => { s with closed := true, turns := [] }
  | .receive =>
    match s.box with
    | [] => s
    | x :: xs => { s with line := s.line ++ [x], box := xs }
  | .prune k => { s with line := erase s.line k }
  | .offer =>
    if s.closed then s else
    match s.line with
    | [] => s
    | x :: xs => { s with offered := s.offered ++ [x], line := xs }

def visible (s : State) := s.offered ++ (s.line ++ s.box)
def pending (s : State) := s.granted ++ s.turns

def valid (s : State) : Prop :=
  s.granted.length ≤ 1 ∧ (visible s).Sublist s.sent ∧
  (s.sent ++ pending s).Sublist s.joined ∧ (s.closed = true → s.turns = [])

theorem assoc {α : Type} (xs ys zs : List α) :
    (xs ++ ys) ++ zs = xs ++ (ys ++ zs) := by
  induction xs with
  | nil => rfl
  | cons a xs ih => exact congrArg (List.cons a) ih

theorem eraseOrder (xs : List Ticket) (k : Nat) : (erase xs k).Sublist xs := by
  induction xs generalizing k with
  | nil => exact .slnil
  | cons a xs ih =>
    cases k with
    | zero => exact .cons _ (.refl _)
    | succ k => exact .cons₂ _ (ih k)

theorem preserve (s : State) (e : Event) (h : valid s) : valid (step s e) := by
  have ⟨one, fifo, turn, stopped⟩ := h
  unfold pending at turn
  cases e <;> rw [step]
  case join i =>
    split
    · exact h
    · rename_i openGate
      have after := turn.append_right [i]
      rw [assoc, assoc s.granted] at after
      exact ⟨one, fifo, after, fun no => False.elim (openGate no)⟩
  case grant i =>
    split
    · exact h
    · rename_i x xs eq
      split
      · rename_i allowed
        cases free : s.granted with
        | nil =>
          rw [eq, free] at turn
          refine ⟨Nat.le_refl _, fifo, turn, ?_⟩
          intro closed
          cases eq.symm.trans (stopped closed)
        | cons y ys =>
          rw [free] at allowed
          cases test : (i == x.id) <;> rw [test] at allowed <;> cases allowed
      · exact h
  case send i now =>
    split
    · exact h
    · rename_i x xs eq
      split
      · rw [Waiting.submitted]
        by_cases early : now < x.deadline
        · rw [if_pos early]
          rw [eq] at turn one
          refine ⟨Nat.le_trans (Nat.le_succ _) one, ?_, ?_, stopped⟩
          · have more := fifo.append_right [x]
            unfold visible at more
            rw [assoc, assoc s.line] at more
            exact more
          · change ((s.sent ++ [x]) ++ (xs ++ s.turns)).Sublist s.joined
            rw [assoc]
            exact turn
        · rw [if_neg early]
          exact ⟨Nat.zero_le _, fifo,
            ((List.sublist_append_right _ _).append_left _).trans turn, stopped⟩
      · exact h
  case release => exact h
  case leave k =>
    refine ⟨one, fifo, (((eraseOrder s.turns k).append_left s.granted).append_left _).trans turn, ?_⟩
    intro closed
    change erase s.turns k = []
    rw [stopped closed]
    rfl
  case abandon =>
    exact ⟨Nat.zero_le _, fifo, ((List.sublist_append_right _ _).append_left _).trans turn, stopped⟩
  case close =>
    exact ⟨one, fifo, (((List.nil_sublist _).append_left _).append_left _).trans turn, fun _ => rfl⟩
  case receive =>
    split
    · exact h
    · rename_i x xs eq
      unfold visible at fifo
      rw [eq] at fifo
      refine ⟨one, ?_, turn, stopped⟩
      change (s.offered ++ ((s.line ++ [x]) ++ xs)).Sublist s.sent
      rw [assoc]
      exact fifo
  case prune k =>
    exact ⟨one, (((eraseOrder s.line k).append_right s.box).append_left _).trans fifo, turn, stopped⟩
  case offer =>
    split
    · exact h
    split
    · exact h
    · rename_i x xs eq
      unfold visible at fifo
      rw [eq] at fifo
      refine ⟨one, ?_, turn, stopped⟩
      change ((s.offered ++ [x]) ++ (xs ++ s.box)).Sublist s.sent
      rw [assoc]
      exact fifo

theorem reachable (es : List Event) : valid (run step {} es) :=
  invariant preserve {} es ⟨Nat.zero_le _, .slnil, .slnil, fun _ => rfl⟩

-- Including pending callers excludes an offer to a younger survivor while
-- an older one still waits at any earlier stage of the pipeline.
theorem order (es : List Event) :
    let s := run step {} es
    (visible s ++ pending s).Sublist s.joined := by
  have ⟨_, fifo, turns, _⟩ := reachable es
  exact (fifo.append_right _).trans turns

theorem offers (es : List Event) :
    let s := run step {} es
    s.offered.Sublist s.joined :=
  (List.sublist_append_left _ _).trans ((List.sublist_append_left _ _).trans (order es))

theorem wholeCohort (es : List Event) :
    let s := run step {} es
    s.offered.length = s.joined.length → s.offered = s.joined :=
  (offers es).eq_of_length

theorem untilRelease (s : State) (i : Nat) (h : s.releasing = true) :
    step s (.grant i) = s := by
  rw [step]
  split
  · rfl
  · rename_i x xs _
    rw [h]
    cases i == x.id <;> cases s.granted.isEmpty <;> rfl

theorem closeFollowers (s : State) (i : Ticket) :
    let closed := step s .close
    closed.turns = [] ∧ closed.granted = s.granted ∧
    step closed (.join i) = closed ∧ step closed (.grant i.id) = closed :=
  ⟨rfl, rfl, rfl, rfl⟩

-- Once an ID is registered, its position cannot be reused by later callers.
theorem beforePending (t : Ticket) (prior later issued rest : List Ticket)
    (fresh : t ∉ later) (waits : t ∈ rest)
    (ordered : (issued ++ rest).Sublist (prior ++ (t :: later))) :
    issued.Sublist prior := by
  induction prior generalizing issued with
  | nil =>
    cases issued with
    | nil => exact .slnil
    | cons i is =>
      change (i :: (is ++ rest)).Sublist (t :: later) at ordered
      cases ordered with
      | cons _ h =>
        exact False.elim (fresh (h.subset (.tail _ (List.mem_append_right is waits))))
      | cons₂ _ h => exact False.elim (fresh (h.subset (List.mem_append_right is waits)))
  | cons p ps ih =>
    cases issued with
    | nil => exact List.nil_sublist _
    | cons i is =>
      change (i :: (is ++ rest)).Sublist (p :: (ps ++ (t :: later))) at ordered
      cases ordered with
      | cons _ h => exact .cons _ (ih (i :: is) h)
      | cons₂ _ h => exact .cons₂ _ (ih is h)

def outstanding (s : State) := (s.line ++ s.box) ++ pending s

theorem noBypass (es : List Event) (t : Ticket) (prior later : List Ticket) :
    let s := run step {} es
    s.joined = prior ++ (t :: later) → t ∉ later → t ∈ outstanding s →
    s.offered.Sublist prior ∧ s.offered.length ≤ prior.length := by
  intro s registrations uniqueId waits
  have fifo : (s.offered ++ (s.line ++ s.box) ++ pending s).Sublist s.joined := order es
  rw [registrations, assoc] at fifo
  have earlier := beforePending _ _ _ _ _ uniqueId waits fifo
  exact ⟨earlier, earlier.length_le⟩

end Redis.Lease.Order
