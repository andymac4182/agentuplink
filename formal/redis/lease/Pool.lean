import Tickets
import Line

/- Owner accounting while the return inbox is open. Every checkout mints
   a fresh ticket, including one lost in a failed oneshot send. A packet
   records the actual Option sent. The ticket keeps the original flag bits
   as evidence after Leased::drop has consumed the connection. -/
namespace Redis.Lease.Pool
open Tickets Line

inductive Phase | absent | held | reserved | posted | retired

structure Claim where
  phase : Phase := .absent
  line : Bits := {}
  packet : Option Bits := none
  posts : Nat := 0

def empty : Claim := {}
def fresh : Claim := { phase := .held }

def counted (t : Claim) : Nat :=
  match t.phase with
  | .held | .reserved | .posted => 1
  | _ => 0

def slot (t : Claim) : Nat :=
  match t.phase with
  | .reserved | .posted => 1
  | _ => 0

def sound (t : Claim) : Prop :=
  match t.phase with
  | .absent | .held => t.posts = 0 ∧ t.packet = none
  | .reserved => t.posts = 0 ∧ t.packet = payload t.line
  | .posted | .retired => t.posts = 1 ∧ t.packet = payload t.line

inductive Op | run (result : Outcome) | reserve | send | collect
inductive Effect | stay | take | receive (packet : Option Bits)

structure Move where
  next : Claim
  effect : Effect

def move (t : Claim) (op : Op) : Move :=
  match t.phase, op with
  | .held, .run r => ⟨{ t with line := use t.line r }, .stay⟩
  | .held, .reserve => ⟨{ t with phase := .reserved, packet := payload t.line }, .take⟩
  | .reserved, .send => ⟨{ t with phase := .posted, posts := t.posts + 1 }, .stay⟩
  | .posted, .collect => ⟨{ t with phase := .retired }, .receive t.packet⟩
  | _, _ => ⟨t, .stay⟩

def charge (n : Nat) : Effect → Nat
  | .receive _ => n.pred
  | _ => n

def occupancy (n : Nat) : Effect → Nat
  | .take => n + 1
  | .receive _ => n.pred
  | .stay => n

def rest (idle : Nat) : Option Bits → Nat
  | some _ => idle + 1
  | none => idle

def reuse (idle : Nat) : Effect → Nat
  | .receive packet => rest idle packet
  | _ => idle

structure State where
  leases : List Claim := []
  making : Nat := 0
  idle : Nat := 0
  inUse : Nat := 0
  used : Nat := 0
  missed : Nat := 0

def claim (s : State) (i : Nat) := read empty s.leases i
def size (s : State) := s.inUse + s.idle + s.making

def applyMove (s : State) (i : Nat) (m : Move) : State :=
  { s with leases := put s.leases i m.next, inUse := charge s.inUse m.effect,
           used := occupancy s.used m.effect, idle := reuse s.idle m.effect }

def commit (limit : Nat) (s : State) (i : Nat) (m : Move) : State :=
  match m.effect with
  | .take =>
    if s.used < limit then applyMove s i m else { s with missed := s.missed + 1 }
  | _ => applyMove s i m

inductive Event
  | start (demand : Nat)
  | connected (b : Bits)
  | failed
  | expire
  | offer (pendingRead : Bool)
  | act (id : Nat) (op : Op)

-- The idle stack is projected to its length. Only clear flags can enter
-- it (see cleanReturn and cleanFactory), so every checkout starts clear.
def step (limit : Nat) (s : State) : Event → State
  | .start demand =>
    if s.making < demand ∧ size s < limit then { s with making := s.making + 1 } else s
  | .connected b =>
    match s.making with
    | 0 => s
    | n+1 => { s with making := n, idle := rest s.idle (payload b) }
  | .failed => { s with making := s.making.pred }
  | .expire => { s with idle := s.idle.pred }
  | .offer pendingRead =>
    match s.idle with
    | 0 => s
    | n+1 =>
      if quiet {} pendingRead then
        { s with idle := n, inUse := s.inUse + 1, leases := s.leases ++ [fresh] }
      else { s with idle := n }
  | .act i op => commit limit s i (move (claim s i) op)

def valid (limit : Nat) (s : State) : Prop :=
  s.inUse = total counted s.leases ∧ s.used = total slot s.leases ∧
  size s ≤ limit ∧ s.missed = 0 ∧ ∀ i, sound (claim s i)

theorem transfer (t : Claim) (op : Op) (n p : Nat) (h : sound t) :
    let m := move t op
    sound m.next ∧
    charge (n + counted t) m.effect = n + counted m.next ∧
    occupancy (p + slot t) m.effect = p + slot m.next ∧
    (m.effect = .take → t.phase = .held) ∧
    (∀ packet, m.effect = .receive packet → t.phase = .posted ∧ packet = t.packet) := by
  cases t with
  | mk phase line packet posts =>
    cases phase <;> cases op <;>
      refine ⟨?_, rfl, rfl, ?_, ?_⟩
    all_goals first
      | exact h
      | exact ⟨h.1, rfl⟩
      | exact ⟨congrArg Nat.succ h.1, h.2⟩
      | intro eq; cases eq <;> rfl
      | intro packet eq; cases eq <;> exact ⟨rfl, rfl⟩

theorem outside (op : Op) : (move empty op).next = empty := by
  cases op <;> rfl

theorem cover (t : Claim) : slot t ≤ counted t := by
  cases t with
  | mk phase _ _ _ =>
    cases phase <;> first | exact Nat.le_refl _ | exact Nat.zero_le _

-- Remove the selected live ticket from *both* sums. It contributes one
-- to inUse and zero to occupied slots, even when every other lease returns.
theorem room (limit : Nat) (s : State) (i : Nat) (h : valid limit s)
    (held : (claim s i).phase = .held) : s.used < limit := by
  obtain ⟨count, slots, cap, _⟩ := h
  obtain ⟨l, l₀, l₁⟩ := frame counted empty s.leases i empty (fun _ => rfl) rfl
  obtain ⟨p, p₀, p₁⟩ := frame slot empty s.leases i empty (fun _ => rfl) rfl
  have le := totalBound slot counted cover (put s.leases i empty)
  rw [p₁, l₁] at le
  change p ≤ l at le
  change total counted s.leases = l + counted (claim s i) at l₀
  change total slot s.leases = p + slot (claim s i) at p₀
  rw [counted, held] at l₀
  rw [slot, held] at p₀
  have inPool : s.inUse ≤ size s :=
    Nat.le_trans (Nat.le_add_right _ s.idle) (Nat.le_add_right _ s.making)
  have bound := Nat.le_trans inPool cap
  rw [count, l₀] at bound
  rw [slots, p₀]
  exact Nat.le_trans (Nat.succ_le_succ le) bound

theorem commitSucceeds (limit : Nat) (s : State) (i : Nat) (op : Op) (h : valid limit s) :
    step limit s (.act i op) = applyMove s i (move (claim s i) op) := by
  rw [step, commit]
  split
  · rename_i take
    exact if_pos (room limit s i h ((transfer _ op 0 0 (h.2.2.2.2 i)).2.2.2.1 take))
  · rfl

theorem giveBack (t : Claim) (op : Op) (n idle : Nat) :
    let e := (move t op).effect
    charge (n + counted t) e + reuse idle e ≤ n + counted t + idle := by
  cases t with
  | mk phase line packet posts =>
    cases phase <;> cases op <;> first | exact Nat.le_refl _ | skip
    cases packet with
    | none => exact Nat.add_le_add_right (Nat.le_succ _) _
    | some b =>
      change n + (idle + 1) ≤ n.succ + idle
      rw [Nat.succ_add]
      exact Nat.le_refl _

theorem issuedSound (xs : List Claim) (ok : ∀ i, sound (read empty xs i)) :
    ∀ i, sound (read empty (xs ++ [fresh]) i) := by
  induction xs with
  | nil =>
    intro i
    cases i <;> exact ⟨rfl, rfl⟩
  | cons a xs ih =>
    intro i
    cases i with
    | zero => exact ok 0
    | succ i => exact ih (fun j => ok (j+1)) i

theorem preserveMove (c : Nat) (s : State) (i : Nat) (op : Op) (h : valid c s) :
    valid c (step c s (.act i op)) := by
  rw [commitSucceeds _ _ _ _ h]
  obtain ⟨count, slots, cap, noMiss, ok⟩ := h
  let t := claim s i
  let m := move t op
  have noCreate : read empty s.leases i = empty → m.next = empty := by
    intro gone
    change (move (read empty s.leases i) op).next = empty
    rw [gone, outside]
  obtain ⟨n, n₀, n₁⟩ := frame counted empty s.leases i m.next noCreate rfl
  obtain ⟨p, p₀, p₁⟩ := frame slot empty s.leases i m.next noCreate rfl
  have flow := transfer t op n p (ok i)
  refine ⟨?_, ?_, ?_, noMiss, ?_⟩
  · change charge s.inUse m.effect = _
    rw [count, n₀]
    exact flow.2.1.trans n₁.symm
  · change occupancy s.used m.effect = _
    rw [slots, p₀]
    exact flow.2.2.1.trans p₁.symm
  · apply Nat.le_trans _ cap
    change charge s.inUse m.effect + reuse s.idle m.effect + s.making ≤
      s.inUse + s.idle + s.making
    rw [count, n₀]
    exact Nat.add_le_add_right (giveBack t op n s.idle) _
  · intro j
    change sound (read empty (put s.leases i m.next) j)
    by_cases eq : i = j
    · rw [← eq, same _ _ _ _ noCreate]
      exact flow.1
    · rw [other _ _ _ _ _ eq]
      exact ok j

theorem preserve (c : Nat) (s : State) (e : Event) (h : valid c s) :
    valid c (step c s e) := by
  have ⟨count, slots, cap, noMiss, ok⟩ := h
  unfold size at cap
  cases e with
  | act i op => exact preserveMove c s i op h
  | start demand =>
    rw [step]
    split
    · rename_i enabled
      exact ⟨count, slots, enabled.2, noMiss, ok⟩
    · exact h
  | failed =>
    exact ⟨count, slots, Nat.le_trans (Nat.add_le_add_left (Nat.pred_le _) _) cap, noMiss, ok⟩
  | expire =>
    exact ⟨count, slots, Nat.le_trans
      (Nat.add_le_add_right (Nat.add_le_add_left (Nat.pred_le _) _) _) cap, noMiss, ok⟩
  | connected b =>
    rw [step]
    split
    · exact h
    · rename_i n eq
      rw [eq] at cap
      refine ⟨count, slots, ?_, noMiss, ok⟩
      change s.inUse + rest s.idle (payload b) + n ≤ c
      cases payload b with
      | none => exact Nat.le_trans (Nat.le_succ _) cap
      | some _ => rw [rest, Nat.add_succ, Nat.succ_add]; exact cap
  | offer quietRead =>
    rw [step]
    split
    · exact h
    · rename_i n eq
      rw [eq] at cap
      split
      · refine ⟨?_, ?_, ?_, noMiss, issuedSound _ ok⟩
        · dsimp only
          rw [issue, count]
          rfl
        · dsimp only
          rw [issue, slots]
          rfl
        · change s.inUse + 1 + n + s.making ≤ c
          rw [Nat.add_right_comm s.inUse 1]
          exact cap
      · exact ⟨count, slots, Nat.le_trans
          (Nat.add_le_add_right (Nat.le_succ _) _) cap, noMiss, ok⟩

theorem reachable (c : Nat) (es : List Event) : valid c (Tickets.run (step c) {} es) :=
  invariant (preserve c) {} es ⟨rfl, rfl, Nat.zero_le _, rfl, fun _ => ⟨rfl, rfl⟩⟩

theorem selected (c : Nat) (s : State) (i : Nat) (op : Op) (h : valid c s) :
    claim (step c s (.act i op)) i = (move (claim s i) op).next := by
  rw [commitSucceeds _ _ _ _ h]
  apply same
  intro absent
  change (move (read empty s.leases i) op).next = empty
  rw [absent, outside]

theorem atMostOnce (c : Nat) (es : List Event) (i : Nat) :
    (claim (Tickets.run (step c) {} es) i).posts ≤ 1 := by
  have h := (reachable c es).2.2.2.2 i
  unfold sound at h
  split at h <;> rw [h.1] <;> first | exact Nat.zero_le _ | exact Nat.le_refl _

-- Neither reserving nor posting consumes the owner's in_use count.
theorem returnOnce (c : Nat) (s : State) (i : Nat) (h : valid c s)
    (held : (claim s i).phase = .held) :
    let r := step c s (.act i .reserve)
    let p := step c r (.act i .send)
    r.inUse = s.inUse ∧ p.inUse = s.inUse ∧ p.used = s.used + 1 ∧
    (claim p i).phase = .posted ∧ (claim p i).posts = 1 ∧
    (claim p i).packet = payload (claim s i).line ∧ (claim p i).line = (claim s i).line := by
  let r := step c s (.act i .reserve)
  have hr := preserveMove c s i .reserve h
  have reserved : claim r i = { claim s i with
      phase := .reserved, packet := payload (claim s i).line } := by
    rw [selected _ _ _ _ h]
    unfold move
    rw [held]
  have before := h.2.2.2.2 i
  rw [sound, held] at before
  dsimp only
  rw [selected c r i .send hr, commitSucceeds c r i .send hr]
  change r.inUse = _ ∧ charge r.inUse (move (claim r i) .send).effect = _ ∧
    occupancy r.used (move (claim r i) .send).effect = _ ∧ _
  rw [reserved]
  have charged : r.inUse = s.inUse ∧ r.used = s.used + 1 := by
    unfold r
    rw [commitSucceeds _ _ _ _ h]
    unfold move
    rw [held]
    exact ⟨rfl, rfl⟩
  exact ⟨charged.1, charged.1, charged.2, rfl, congrArg Nat.succ before.1, rfl, rfl⟩

theorem collection (c : Nat) (s : State) (i : Nat) (h : valid c s)
    (posted : (claim s i).phase = .posted) :
    let after := step c s (.act i .collect)
    after.inUse + 1 = s.inUse ∧ after.used + 1 = s.used ∧
    after.idle = rest s.idle (claim s i).packet ∧ (claim after i).phase = .retired := by
  have pos (f : Claim → Nat) (zero : f empty = 0) (one : f (claim s i) = 1) :
      (total f s.leases).pred + 1 = total f s.leases := by
    obtain ⟨n, old, _⟩ := frame f empty s.leases i empty (fun _ => rfl) zero
    change total f s.leases = n + f (claim s i) at old
    rw [old, one]
    rfl
  dsimp only
  rw [selected _ _ _ _ h, commitSucceeds _ _ _ _ h]
  unfold move
  rw [posted]
  refine ⟨?_, ?_, rfl, rfl⟩
  · change s.inUse.pred + 1 = s.inUse
    rw [h.1]
    exact pos counted rfl (by rw [counted, posted])
  · change s.used.pred + 1 = s.used
    rw [h.2.1]
    exact pos slot rfl (by rw [slot, posted])

theorem cleanEntry (b : Bits) (idle : Nat) (more : idle < rest idle (payload b)) :
    b = {} := by
  have filter := filtered b
  cases eq : payload b with
  | none => rw [eq] at more; exact False.elim (Nat.lt_irrefl _ more)
  | some x =>
    rw [eq] at filter
    exact filter.2

theorem cleanReturn (c : Nat) (s : State) (i : Nat) (op : Op) (h : valid c s)
    (more : s.idle < (step c s (.act i op)).idle) :
    (claim s i).phase = .posted ∧ (claim s i).line = {} := by
  rw [commitSucceeds _ _ _ _ h] at more
  change s.idle < reuse s.idle (move (claim s i) op).effect at more
  have ok := h.2.2.2.2 i
  cases eq : (move (claim s i) op).effect with
  | stay | take =>
    rw [eq] at more
    exact False.elim (Nat.lt_irrefl _ more)
  | receive packet =>
    have ⟨posted, samePacket⟩ := (transfer _ op 0 0 ok).2.2.2.2 _ eq
    rw [sound, posted] at ok
    rw [eq, reuse, samePacket, ok.2] at more
    exact ⟨posted, cleanEntry _ _ more⟩

theorem cleanFactory (c : Nat) (s : State) (b : Bits)
    (more : s.idle < (step c s (.connected b)).idle) : b = {} := by
  rw [step] at more
  split at more
  · exact False.elim (Nat.lt_irrefl _ more)
  · exact cleanEntry b s.idle more

-- A posted ticket can only retire. Future leases append without overwriting
-- this identifier, even if the same connection goes through many owners.
def fixed (t : Claim) (b : Bits) : Prop :=
  (t.phase = .posted ∨ t.phase = .retired) ∧ t.posts = 1 ∧ t.line = b ∧ t.packet = payload b

theorem noReplay (c : Nat) (s : State) (i : Nat) (b : Bits) (es : List Event)
    (h : valid c s) (done : fixed (claim s i) b) :
    fixed (claim (Tickets.run (step c) s es) i) b := by
  induction es generalizing s with
  | nil => exact done
  | cons e es ih =>
    apply ih _ (preserve c s e h)
    cases e <;> rw [step]
    case start => split <;> exact done
    case connected => split <;> exact done
    case failed | expire => exact done
    case offer =>
      split
      · exact done
      · split
        · change fixed (read empty (s.leases ++ [fresh]) i) b
          have existed : read empty s.leases i ≠ empty := by
            intro eq
            have sent : (read empty s.leases i).posts = 1 := done.2.1
            rw [eq] at sent
            cases sent
          rw [older _ _ _ _ existed]
          exact done
        · exact done
    case act j op =>
      change fixed (claim (step c s (.act j op)) i) b
      by_cases sameId : j = i
      · rw [sameId, selected _ _ _ _ h]
        rcases done.1 with phase | phase
        · unfold move
          rw [phase]
          cases op <;>
            first | exact done | exact ⟨.inr rfl, done.2⟩
        · unfold move
          rw [phase]
          cases op <;> exact done
      · rw [commitSucceeds _ _ _ _ h]
        change fixed (read empty (put s.leases j _ ) i) b
        rw [other _ _ _ _ _ sameId]
        exact done

-- Compose reachability, successful drop and permanence for a particular
-- checkout. No obligation on the order or number of later operations.
theorem lifetime (c i : Nat) (before later : List Event) :
    let s := Tickets.run (step c) {} before
    let p := Tickets.run (step c) s [.act i .reserve, .act i .send]
    let f := Tickets.run (step c) p later
    (claim s i).phase = .held →
      fixed (claim f i) (claim s i).line ∧
      ((claim s i).line ≠ {} →
        (claim f i).packet = none ∧ ∀ op, (step c f (.act i op)).idle ≤ f.idle) := by
  intro s p f held
  have h := reachable c before
  have validP : valid c p := preserveMove c _ i .send (preserveMove c s i .reserve h)
  obtain ⟨_, _, _, posted, one, packet, line⟩ := returnOnce _ _ _ h held
  have fixedF : fixed (claim f i) (claim s i).line :=
    noReplay c p i _ later validP ⟨.inl posted, one, line, packet⟩
  refine ⟨fixedF, ?_⟩
  intro dirty
  constructor
  · rw [fixedF.2.2.2, payload, if_neg (fun ok => dirty ((classified _).mp ok))]
  · intro op
    apply Nat.le_of_not_lt
    intro more
    have validF := invariant (preserve c) p later validP
    have clear := (cleanReturn c f i op validF more).2
    exact dirty (fixedF.2.2.1.symm.trans clear)

def independent (i : Nat) : Event → Prop
  | .act j _ => j ≠ i
  | _ => True

-- Publishers may be preempted after obtaining a permit. Work on other
-- tickets cannot move that permit or change the packet to be published.
theorem untouched (c i : Nat) (s : State) (pause : List Event)
    (existsNow : claim s i ≠ empty) (separate : ∀ e, e ∈ pause → independent i e) :
    claim (Tickets.run (step c) s pause) i = claim s i := by
  induction pause generalizing s with
  | nil => rfl
  | cons e es ih =>
    have held := separate e (.head _)
    have unchanged : claim (step c s e) i = claim s i := by
      cases e <;> rw [step]
      case start => split <;> rfl
      case connected => split <;> rfl
      case failed | expire => rfl
      case offer =>
        split
        · rfl
        · split
          · exact older _ _ _ _ existsNow
          · rfl
      case act j op =>
        have otherClaim : ∀ m, claim (applyMove s j m) i = claim s i :=
          fun m => other _ _ _ _ _ held
        rw [commit]
        split
        · split
          · exact otherClaim _
          · rfl
        · exact otherClaim _
    exact (ih _ (fun h => existsNow (unchanged.symm.trans h))
      (fun e h => separate e (.tail _ h))).trans unchanged

theorem pausedReturn (c i : Nat) (before pause later : List Event)
    (separate : ∀ e, e ∈ pause → independent i e) :
    let s := Tickets.run (step c) {} before
    let r := step c s (.act i .reserve)
    let d := Tickets.run (step c) r pause
    let p := step c d (.act i .send)
    (claim s i).phase = .held →
      counted (claim d i) = 1 ∧ slot (claim d i) = 1 ∧
      p.inUse = d.inUse ∧ p.used = d.used ∧
      fixed (claim (Tickets.run (step c) p later) i) (claim s i).line := by
  intro s r d p held
  have ok := reachable c before
  have reserved : claim r i = { claim s i with
      phase := .reserved, packet := payload (claim s i).line } := by
    rw [selected _ _ _ _ ok]
    unfold move
    rw [held]
  have existsNow : claim r i ≠ empty := by
    rw [reserved]
    intro h; cases h
  have sameClaim := (untouched c i r pause existsNow separate).trans reserved
  have validD : valid c d := invariant (preserve c) r pause (preserveMove c s i .reserve ok)
  have beforeSend := ok.2.2.2.2 i
  rw [sound, held] at beforeSend
  have sent : fixed (claim p i) (claim s i).line := by
    rw [selected _ _ _ _ validD, sameClaim]
    exact ⟨.inl rfl, congrArg Nat.succ beforeSend.1, rfl, rfl⟩
  have final := noReplay c p i _ later (preserveMove _ _ _ _ validD) sent
  have charged : p.inUse = d.inUse ∧ p.used = d.used := by
    unfold p
    rw [commitSucceeds c d i .send validD, sameClaim]
    exact ⟨rfl, rfl⟩
  rw [sameClaim]
  exact ⟨rfl, rfl, charged.1, charged.2, final⟩

end Redis.Lease.Pool
