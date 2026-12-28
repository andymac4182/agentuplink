import Service

/- Refine Pool.idle to the contents of the owner's deque, newest first.
   Track both the flags at the source and those received in the packet.
   The quiet probe by itself would not detect an open transaction. -/
namespace Redis.Lease.Idle
open Tickets Line

structure Item where
  source : Bits
  received : Bits

def insert (xs : List Item) (source : Bits) : Option Bits → List Item
  | some b => ⟨source, b⟩ :: xs
  | none => xs

def evict : List Item → List Item
  | [] => []
  | [_] => []
  | a :: b :: xs => a :: evict (b :: xs)

def update (p : Pool.State) (xs : List Item) : Pool.Event → List Item
  | .connected b =>
    match p.making with
    | 0 => xs
    | _+1 => insert xs b (payload b)
  | .act i op =>
    let t := Pool.claim p i
    match (Pool.move t op).effect with
    | .receive packet => insert xs t.line packet
    | _ => xs
  | .offer _ => xs.tail
  | .expire => evict xs
  | _ => xs

def step (c : Nat) (s : Pool.State × List Item) (e : Pool.Event) :=
  (Pool.step c s.1 e, update s.1 s.2 e)

def clear : Nat → List Item
  | 0 => []
  | n+1 => ⟨{}, {}⟩ :: clear n

theorem insertClean (n : Nat) (b : Bits) :
    insert (clear n) b (payload b) = clear (Pool.rest n (payload b)) := by
  have ok := filtered b
  cases eq : payload b
  · rfl
  · rw [eq] at ok
    rw [ok.1, ok.2]
    rfl

theorem oldest (n : Nat) : evict (clear n) = clear n.pred := by
  induction n with
  | zero => rfl
  | succ n ih =>
    cases n
    · rfl
    · exact congrArg (List.cons ⟨{}, {}⟩) ih

theorem preserve (c : Nat) (p : Pool.State) (e : Pool.Event) (ok : Pool.valid c p) :
    update p (clear p.idle) e = clear (Pool.step c p e).idle := by
  cases e with
  | start _ => rw [Pool.step]; split <;> rfl
  | failed => rfl
  | expire => exact oldest _
  | connected b =>
    rw [Pool.step, update]
    cases p.making
    · rfl
    · exact insertClean _ _
  | offer q =>
    rw [Pool.step, update]
    cases eq : p.idle
    · change [] = clear p.idle
      rw [eq]
      rfl
    · dsimp only
      split <;> rfl
  | act i op =>
    rw [Pool.commitSucceeds c _ _ _ ok]
    let t := Pool.claim p i
    change (match (Pool.move t op).effect with
            | .receive packet => insert (clear p.idle) t.line packet
            | _ => clear p.idle) =
      clear (Pool.reuse p.idle (Pool.move t op).effect)
    have sound : Pool.sound t := ok.2.2.2.2 i
    cases eq : (Pool.move t op).effect with
    | stay | take => rfl
    | receive packet =>
      obtain ⟨posted, same⟩ := (Pool.transfer t op 0 0 sound).2.2.2.2 packet eq
      rw [Pool.sound, posted] at sound
      rw [same, sound.2]
      exact insertClean _ _

theorem reachable (c : Nat) (es : List Pool.Event) :
    let s := run (step c) ({}, []) es
    Pool.valid c s.1 ∧ s.2 = clear s.1.idle := by
  let P := fun s : Pool.State × List Item => Pool.valid c s.1 ∧ s.2 = clear s.1.idle
  apply invariant (P := P)
  · intro s e h
    refine ⟨Pool.preserve c s.1 e h.1, ?_⟩
    change update s.1 s.2 e = _
    rw [h.2]
    exact preserve _ _ _ h.1
  · exact ⟨Pool.reachable c [], rfl⟩

-- Any actual increase in in_use on an offer consumes the newest clean
-- packet and keeps its exact flags. A dirty source cannot be that packet.
theorem checkout (c : Nat) (es : List Pool.Event) (pending : Bool) :
    let s := run (step c) ({}, []) es
    let r := step c s (.offer pending)
    s.1.inUse < r.1.inUse →
      pending = true ∧ ∃ item, s.2 = item :: r.2 ∧ item.source = {} ∧ item.received = {} ∧
        (Pool.claim r.1 s.1.leases.length).line = item.received := by
  intro s r more
  have stack : s.2 = clear s.1.idle := (reachable c es).2
  change s.1.inUse < (Pool.step c s.1 (.offer pending)).inUse at more
  rw [Pool.step] at more
  cases eq : s.1.idle <;> rw [eq] at more stack
  · exact False.elim (Nat.lt_irrefl _ more)
  cases pending
  · exact False.elim (Nat.lt_irrefl _ more)
  refine ⟨rfl, ⟨{}, {}⟩, ?_, rfl, rfl, ?_⟩
  · change s.2 = _ :: s.2.tail
    rw [stack]
    rfl
  · change (Pool.claim (Pool.step c s.1 (.offer true)) _).line = _
    rw [Pool.step, eq]
    change (read Pool.empty (s.1.leases ++ [Pool.fresh]) s.1.leases.length).line = _
    rw [Service.minted]
    rfl

end Redis.Lease.Idle
