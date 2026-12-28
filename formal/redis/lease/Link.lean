import Waiting
import Pool
import Guard

/- Refine each ticket move to a guarded channel operation. Visibility and
   guard release are separate. A receiver can collect, reissue a lease and
   see another return before an earlier publisher leaves send. -/
namespace Redis.Lease.Link
open Tickets

inductive Place | outside | reserved | posted

def held : Place → Nat
  | .reserved => 1
  | _ => 0

def queued : Place → Nat
  | .posted => 1
  | _ => 0

def events : Place → Place → List Guard.Event
  | .outside, .reserved => [.reserve, .protect]
  | .reserved, .posted => [.beginSend, .publish]
  | .reserved, .outside => [.abandon]
  | .posted, .outside => [.receive]
  | _, _ => []

def possible (cap used : Nat) : Place → Place → Prop
  | .outside, .reserved => used < cap
  | .outside, .posted | .posted, .reserved => False
  | _, _ => True

-- A guard after visibility has no slot. Its owner still has to drop it.
def inbox (a q tails sent freed : Nat) : Guard.State :=
  { armed := a, queued := q, tail := tails, strong := tails + a + 1,
    posted := sent, released := freed }

def nextTail (n : Nat) : Place → Place → Nat
  | .reserved, .posted | .reserved, .outside => n+1
  | _, _ => n

def finish (c : Nat) (g : Guard.State) := Guard.step c g .finish

-- Repeat the guard operations for one slot with each sender stopped
-- inside send after publication. Receive the item and recycle the slot.
def cycles : Nat → Guard.State
  | 0 => {}
  | n+1 => run (Guard.step 1) (cycles n)
      (events .outside .reserved ++ events .reserved .posted ++ events .posted .outside)

theorem publicationTail (c a q n sent freed : Nat) :
    run (Guard.step c) (inbox (a+1) q n sent freed) (events .reserved .posted) =
      inbox a (q+1) (n+1) (sent+1) freed := by
  have shift : n+1+a = (n+a)+1 := Nat.succ_add n a
  unfold inbox
  rewrite [shift]
  rfl

theorem abandonedTail (c a q n sent freed : Nat) :
    run (Guard.step c) (inbox (a+1) q n sent freed) (events .reserved .outside) =
      inbox a q (n+1) sent freed := by
  have shift : n+1+a = (n+a)+1 := Nat.succ_add n a
  unfold inbox
  rewrite [shift]
  rfl

theorem finishOpen (c a q n sent freed : Nat) :
    finish c (inbox a q n sent freed) = inbox a q n.pred sent freed := by
  cases n with
  | zero => rfl
  | succ k =>
    unfold inbox
    rewrite [Nat.succ_add k a]
    rfl

theorem surviving (n : Nat) : cycles n = inbox 0 0 n n n := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rewrite [cycles, ih]
    rfl

theorem independent (n : Nat) :
    Guard.occupied (cycles n) = 0 ∧ (cycles n).tail = n ∧ (cycles n).strong = n+1 := by
  rw [surviving]
  exact ⟨rfl, rfl, rfl⟩

-- All guard operations must actually succeed, including Weak::upgrade.
theorem localStep (c a q tails sent freed : Nat) (x y : Place)
    (can : possible c (a + held x + (q + queued x)) x y) :
    ∃ sent' freed',
      run (Guard.step c) (inbox (a + held x) (q + queued x) tails sent freed) (events x y) =
        inbox (a + held y) (q + queued y) (nextTail tails x y) sent' freed' := by
  cases x <;> cases y <;> first
    | exact ⟨sent, freed, rfl⟩
    | exact ⟨sent+1, freed, publicationTail c a q tails sent freed⟩
    | exact ⟨sent, freed, abandonedTail c a q tails sent freed⟩
    | exact ⟨sent, freed+1, rfl⟩
    | exact False.elim can
    | skip
  refine ⟨sent, freed, ?_⟩
  change a + q < c at can
  have room : Guard.occupied (inbox (a+0) (q+0) tails sent freed) < c := by
    dsimp only [Guard.occupied, inbox]
    rw [Nat.zero_add, Nat.zero_add]
    exact can
  dsimp only [events, run, Guard.step, inbox, held, queued]
  unfold inbox at room
  rw [if_pos room]
  rfl

variable {α : Type}

def matchBox (whereIs : α → Place) (xs : List α) (g : Guard.State) : Prop :=
  ∃ tails sent freed,
    g = inbox (total (held ∘ whereIs) xs) (total (queued ∘ whereIs) xs) tails sent freed

theorem finishBox (loc : α → Place) (xs : List α) (c : Nat) (g : Guard.State)
    (h : matchBox loc xs g) : matchBox loc xs (finish c g) := by
  obtain ⟨n, sent, freed, eq⟩ := h
  rw [eq]
  exact ⟨n.pred, sent, freed, finishOpen _ _ _ _ _ _⟩

theorem partition (loc : α → Place) (w : α → Nat)
    (piece : ∀ x, w x = held (loc x) + queued (loc x)) (xs : List α) :
    total w xs = total (held ∘ loc) xs + total (queued ∘ loc) xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    rw [total, total, total, ih, piece]
    rw [← Nat.add_assoc, Nat.add_right_comm _ _ (held (loc x)), Nat.add_assoc]
    rfl

theorem matched (loc : α → Place) (w : α → Nat)
    (piece : ∀ x, w x = held (loc x) + queued (loc x)) (xs : List α)
    (g : Guard.State) (h : matchBox loc xs g) : Guard.occupied g = total w xs := by
  obtain ⟨tails, sent, freed, eq⟩ := h
  rw [eq, partition loc w piece]
  dsimp only [Guard.occupied, inbox]
  rw [Nat.zero_add, Nat.zero_add]

theorem append (loc : α → Place) (xs : List α) (a : α) (g : Guard.State)
    (h : matchBox loc xs g) (new : loc a = .outside) : matchBox loc (xs ++ [a]) g := by
  obtain ⟨tails, sent, freed, eq⟩ := h
  refine ⟨tails, sent, freed, ?_⟩
  rw [issue, issue]
  dsimp only [Function.comp]
  rw [new]
  exact eq

theorem replace (loc : α → Place) (absent : α) (zero : loc absent = .outside)
    (xs : List α) (i : Nat) (a : α) (g : Guard.State) (c : Nat)
    (noCreate : read absent xs i = absent → a = absent) (h : matchBox loc xs g)
    (can : possible c (Guard.occupied g) (loc (read absent xs i)) (loc a)) :
    matchBox loc (put xs i a)
      (run (Guard.step c) g (events (loc (read absent xs i)) (loc a))) := by
  obtain ⟨tails, sent, freed, eq⟩ := h
  obtain ⟨b, oldB, newB⟩ := frame (held ∘ loc) absent xs i a noCreate (by
    change held (loc absent) = 0
    rw [zero]; rfl)
  obtain ⟨q, oldQ, newQ⟩ := frame (queued ∘ loc) absent xs i a noCreate (by
    change queued (loc absent) = 0
    rw [zero]; rfl)
  unfold matchBox
  rw [eq, oldB, oldQ, newB, newQ]
  rw [eq, oldB, oldQ] at can
  dsimp only [Guard.occupied, inbox] at can
  rw [Nat.zero_add, Nat.zero_add] at can
  exact ⟨nextTail tails (loc (read absent xs i)) (loc a), localStep _ _ _ _ _ _ _ _ can⟩

def incoming : Waiting.Phase → Place
  | .reserved | .sampled _ => .reserved
  | .posted _ | .stale _ => .posted
  | _ => .outside

def returned (t : Pool.Claim) : Place :=
  match t.phase with
  | .reserved => .reserved
  | .posted => .posted
  | _ => .outside

theorem waitingSlots (x : Waiting.Phase) :
    Waiting.physical x = held (incoming x) + queued (incoming x) := by
  cases x <;> rfl

theorem returnSlots (t : Pool.Claim) :
    Pool.slot t = held (returned t) + queued (returned t) := by
  cases t with
  | mk phase _ _ _ => cases phase <;> rfl

theorem waitPossible (c used : Nat) (x : Waiting.Phase) (op : Waiting.Op) :
    possible c used (incoming x)
      (incoming (Waiting.move (decide (used < c)) x op).next) := by
  have holds (b : Bool) (room : b = true → used < c) :
      possible c used (incoming x) (incoming (Waiting.move b x op).next) := by
    cases x <;> cases op <;> cases b <;> first
      | exact True.intro
      | exact room rfl
      | dsimp only [Waiting.move]; split <;> exact True.intro
  exact holds _ of_decide_eq_true

theorem poolPossible (c : Nat) (s : Pool.State) (i : Nat) (op : Pool.Op)
    (h : Pool.valid c s) :
    possible c s.used (returned (Pool.claim s i))
      (returned (Pool.move (Pool.claim s i) op).next) := by
  have holds (t : Pool.Claim) (room : t.phase = .held → s.used < c) :
      possible c s.used (returned t) (returned (Pool.move t op).next) := by
    cases t with
    | mk phase _ _ _ =>
      cases phase <;> cases op <;> first | exact True.intro | exact room rfl
  exact holds _ (Pool.room c s i h)

def waitEvents (maximum w : Nat) (s : Waiting.State) : Waiting.Event → List Guard.Event
  | .act i op =>
    let x := Waiting.attempt s i
    events (incoming x)
      (incoming (Waiting.move (decide (s.used < capacity maximum w)) x op).next)
  | _ => []

def poolEvents (s : Pool.State) : Pool.Event → List Guard.Event
  | .act i op =>
    let t := Pool.claim s i
    events (returned t) (returned (Pool.move t op).next)
  | _ => []

theorem waitBox (m w : Nat) (s : Waiting.State) (g : Guard.State) (e : Waiting.Event)
    (hs : Waiting.valid m w s) (hg : matchBox incoming s.calls g) :
    matchBox incoming (Waiting.step m w s e).calls
      (run (Guard.step (capacity m w)) g (waitEvents m w s e)) := by
  cases e with
  | enter =>
    rw [Waiting.step]
    split
    · exact append incoming _ .seeking _ hg rfl
    · exact hg
  | refusedDrop => exact hg
  | act i op =>
    let room := decide (s.used < capacity m w)
    let a := (Waiting.move room (Waiting.attempt s i) op).next
    apply replace incoming .done rfl s.calls i a g (capacity m w) _ hg
    · rw [matched _ _ waitingSlots _ _ hg, ← hs.2.1]
      exact waitPossible _ _ _ _
    · intro gone
      change (Waiting.move room (read .done s.calls i) op).next = .done
      rw [gone, Waiting.stopped]

theorem poolBox (c : Nat) (s : Pool.State) (g : Guard.State) (e : Pool.Event)
    (hs : Pool.valid c s) (hg : matchBox returned s.leases g) :
    matchBox returned (Pool.step c s e).leases
      (run (Guard.step c) g (poolEvents s e)) := by
  cases e with
  | start demand => rw [Pool.step]; split <;> exact hg
  | connected b => rw [Pool.step]; split <;> exact hg
  | failed | expire => exact hg
  | offer _ =>
    rw [Pool.step]
    split
    · exact hg
    · split
      · exact append returned _ Pool.fresh _ hg rfl
      · exact hg
  | act i op =>
    rw [Pool.commitSucceeds c s i op hs]
    let a := (Pool.move (Pool.claim s i) op).next
    apply replace returned Pool.empty rfl s.leases i a g c _ hg
    · rw [matched _ _ returnSlots _ _ hg, ← hs.2.1]
      exact poolPossible c s i op hs
    · intro gone
      change (Pool.move (read Pool.empty s.leases i) op).next = Pool.empty
      rw [gone, Pool.outside]

def paired {σ ε : Type} (c : Nat) (step : σ → ε → σ) (emit : σ → ε → List Guard.Event)
    (p : σ × Guard.State) (e : ε) : σ × Guard.State :=
  (step p.1 e, run (Guard.step c) p.2 (emit p.1 e))

-- The publisher can leave send at any later step. Tail guards are
-- interchangeable for Arc counts and carry no packet or checkout credit.
inductive Event (ε : Type) | call (e : ε) | finish

def interleave {σ ε : Type} (c : Nat) (step : σ → ε → σ)
    (emit : σ → ε → List Guard.Event) (p : σ × Guard.State) : Event ε → σ × Guard.State
  | .call e => paired c step emit p e
  | .finish => (p.1, finish c p.2)

theorem acquisitions (m w : Nat) (es : List (Event Waiting.Event)) :
    let c := capacity m w
    let p := run (interleave c (Waiting.step m w) (waitEvents m w)) ({}, {}) es
    Waiting.valid m w p.1 ∧ Guard.valid c p.2 ∧ matchBox incoming p.1.calls p.2 := by
  let c := capacity m w
  let P := fun p : Waiting.State × Guard.State =>
    Waiting.valid m w p.1 ∧ Guard.valid c p.2 ∧ matchBox incoming p.1.calls p.2
  apply invariant (P := P)
  · intro p e h
    cases e with
    | finish =>
      exact ⟨h.1, Guard.preserve c _ .finish h.2.1, finishBox incoming _ _ _ h.2.2⟩
    | call e =>
      exact ⟨Waiting.preserve m w p.1 e h.1,
        invariant (Guard.preserve c) p.2 _ h.2.1, waitBox _ _ _ _ _ h.1 h.2.2⟩
  · exact ⟨Waiting.reachable m w [], Guard.reachable c [], 0, 0, 0, rfl⟩

theorem returns (c : Nat) (es : List (Event Pool.Event)) :
    let p := run (interleave c (Pool.step c) poolEvents) ({}, {}) es
    Pool.valid c p.1 ∧ Guard.valid c p.2 ∧ matchBox returned p.1.leases p.2 := by
  let P := fun p : Pool.State × Guard.State =>
    Pool.valid c p.1 ∧ Guard.valid c p.2 ∧ matchBox returned p.1.leases p.2
  apply invariant (P := P)
  · intro p e h
    cases e with
    | finish =>
      exact ⟨h.1, Guard.preserve c _ .finish h.2.1, finishBox returned _ _ _ h.2.2⟩
    | call e =>
      exact ⟨Pool.preserve c p.1 e h.1,
        invariant (Guard.preserve c) p.2 _ h.2.1, poolBox _ _ _ _ h.1 h.2.2⟩
  · exact ⟨Pool.reachable c [], Guard.reachable c [], 0, 0, 0, rfl⟩

theorem actualSpace (c : Nat) (es : List (Event Pool.Event)) (i : Nat) :
    let p := run (interleave c (Pool.step c) poolEvents) ({}, {}) es
    (Pool.claim p.1 i).phase = .held → Guard.occupied p.2 < c := by
  have h := returns c es
  dsimp only
  intro heldNow
  rw [matched _ _ returnSlots _ _ h.2.2, ← h.1.2.1]
  exact Pool.room c _ i h.1 heldNow

-- After any open prefix, including outstanding tails, refine further permit, send,
-- guard and close steps. No raw permit can undo the last release.
theorem shutdown (c : Nat) (es : List (Event Pool.Event)) (race later : List Guard.Event) :
    let p := run (interleave c (Pool.step c) poolEvents) ({}, {}) es
    let g := run (Guard.step c) p.2 race
    g.mode = .detached → Guard.guards g = 0 →
      Guard.drained g.posted (run (Guard.step c) g later) := by
  intro p g gone none
  have ok := invariant (Guard.preserve c) p.2 race (returns c es).2.1
  exact Guard.sealedForever c _ g later (Guard.cleanup c g ok gone none)

end Redis.Lease.Link
