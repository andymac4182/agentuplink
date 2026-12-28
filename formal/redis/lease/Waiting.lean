import Tickets

/- Per-attempt accounting. We let the owner pick *any* message here, so the
   bound does not rely on FIFO, regular polling or timely cancellation scans. -/
namespace Redis.Lease.Waiting
open Tickets

-- The publication turn and the oneshot belong to one acquisition. Carry
-- its original absolute deadline through the mailbox and owner line.
structure Ticket where
  id : Nat
  deadline : Nat

inductive Phase
  | seeking | reserved
  | sampled (t : Ticket) | posted (t : Ticket) | stale (t : Ticket)
  | lined (t : Ticket) | abandoned (t : Ticket) | answered | done

def charged : Phase → Nat
  | .seeking | .reserved | .sampled _ | .posted _ | .lined _ | .answered => 1
  | _ => 0

def physical : Phase → Nat
  | .reserved | .sampled _ | .posted _ | .stale _ => 1
  | _ => 0

def message : Phase → Nat
  | .posted _ | .stale _ => 1
  | _ => 0

def onLine : Phase → Nat
  | .lined _ | .abandoned _ => 1
  | _ => 0

inductive Op
  | reserve | sample (now : Nat) (t : Ticket) | publish | collect | respond | leave

inductive Change | take | keep | give

def adjust (n : Nat) : Change → Nat
  | .take => n + 1
  | .keep => n
  | .give => n.pred

structure Move where
  next : Phase
  refund : Bool
  slot : Change

-- Waits::drop refunds once. It cannot pull a published oneshot out of mpsc.
def move (room : Bool) (x : Phase) (op : Op) : Move :=
  match x, op with
  | .seeking, .reserve =>
    if room then ⟨.reserved, false, .take⟩ else ⟨x, false, .keep⟩
  | .reserved, .sample now t =>
    if now < t.deadline then ⟨.sampled t, false, .keep⟩ else ⟨.done, true, .give⟩
  | .sampled t, .publish => ⟨.posted t, false, .keep⟩
  | .posted t, .collect => ⟨.lined t, false, .give⟩
  | .stale t, .collect => ⟨.abandoned t, false, .give⟩
  | .lined _, .respond => ⟨.answered, false, .keep⟩
  | .abandoned _, .respond => ⟨.done, false, .keep⟩
  | .seeking, .leave | .answered, .leave => ⟨.done, true, .keep⟩
  | .reserved, .leave | .sampled _, .leave => ⟨.done, true, .give⟩
  | .posted t, .leave => ⟨.stale t, true, .keep⟩
  | .lined t, .leave => ⟨.abandoned t, true, .keep⟩
  | _, _ => ⟨x, false, .keep⟩

def refund (n : Nat) (m : Move) : Nat := if m.refund then n.pred else n

-- Order.send starts with a permit. Its only input after registration is
-- the clock sample. Extract exactly the packet produced by the two moves.
def submit (t : Ticket) (now : Nat) : Option Ticket :=
  let checked := (move true .reserved (.sample now t)).next
  match (move true checked .publish).next with
  | .posted packet => some packet
  | _ => none

structure State where
  calls : List Phase := []
  live : Nat := 0
  rejecting : Nat := 0
  used : Nat := 0

inductive Event
  | enter | refusedDrop | act (id : Nat) (op : Op)

def attempt (s : State) (i : Nat) := read .done s.calls i
def raw (s : State) := s.live + s.rejecting

def update (s : State) (i : Nat) (m : Move) : State :=
  { s with calls := put s.calls i m.next, live := refund s.live m,
           used := adjust s.used m.slot }

def step (maximum waiting : Nat) (s : State) : Event → State
  | .enter =>
    if raw s < waiting then { s with live := s.live + 1, calls := s.calls ++ [.seeking] }
    else { s with rejecting := s.rejecting + 1 }
  | .refusedDrop => { s with rejecting := s.rejecting.pred }
  | .act i op =>
    update s i (move (decide (s.used < capacity maximum waiting)) (attempt s i) op)

def valid (maximum waiting : Nat) (s : State) : Prop :=
  s.live = total charged s.calls ∧ s.used = total physical s.calls ∧
  s.live ≤ waiting ∧ s.used ≤ capacity maximum waiting ∧ (waiting = 0 → s.calls = [])

theorem transfer (room : Bool) (x : Phase) (op : Op) (l p : Nat) :
    let m := move room x op
    refund (l + charged x) m = l + charged m.next ∧
    adjust (p + physical x) m.slot = p + physical m.next ∧
    (m.slot = .take → room = true) := by
  cases x <;> cases op <;> cases room <;>
    first
    | exact ⟨rfl, rfl, fun h => by cases h; rfl⟩
    | exact ⟨rfl, rfl, fun h => by cases h⟩
    | dsimp only [move]; split <;> exact ⟨rfl, rfl, fun h => by cases h⟩

theorem stopped (room : Bool) (op : Op) : (move room .done op).next = .done := by
  cases op <;> rfl

theorem reserveBound (x : Phase) (op : Op) (n cap : Nat) (h : n ≤ cap) :
    adjust n (move (decide (n < cap)) x op).slot ≤ cap := by
  cases eq : (move (decide (n < cap)) x op).slot with
  | give => exact Nat.le_trans (Nat.pred_le _) h
  | keep => exact h
  | take => exact of_decide_eq_true ((transfer _ _ _ 0 0).2.2 eq)

theorem preserve (maximum w : Nat) (s : State) (e : Event) (h : valid maximum w s) :
    valid maximum w (step maximum w s e) := by
  obtain ⟨live, used, hl, hu, hz⟩ := h
  cases e with
  | enter =>
    rw [step]
    split
    · rename_i room
      refine ⟨?_, ?_, Nat.lt_of_le_of_lt (Nat.le_add_right _ _) room, hu, ?_⟩
      · dsimp only
        rw [issue, live]
        rfl
      · dsimp only
        rw [issue, used]
        rfl
      · intro z
        rw [z] at room
        cases room
    · exact ⟨live, used, hl, hu, hz⟩
  | refusedDrop => exact ⟨live, used, hl, hu, hz⟩
  | act i op =>
    let room := decide (s.used < capacity maximum w)
    let m := move room (attempt s i) op
    have noCreate : read .done s.calls i = .done → m.next = .done := by
      intro gone
      change (move room (read .done s.calls i) op).next = .done
      rw [gone, stopped]
    obtain ⟨l, l₀, l₁⟩ := frame charged .done s.calls i m.next noCreate rfl
    obtain ⟨p, p₀, p₁⟩ := frame physical .done s.calls i m.next noCreate rfl
    have t := transfer room (attempt s i) op l p
    change valid maximum w (update s i m)
    refine ⟨?_, ?_, ?_, reserveBound _ _ _ _ hu, ?_⟩
    · change refund s.live m = _
      rw [live, l₀]
      exact t.1.trans l₁.symm
    · change adjust s.used m.slot = _
      rw [used, p₀]
      exact t.2.1.trans p₁.symm
    · change refund s.live m ≤ w
      unfold refund
      split
      · exact Nat.le_trans (Nat.pred_le _) hl
      · exact hl
    · intro z
      change put s.calls i m.next = []
      rw [hz z]
      rfl

theorem reachable (maximum w : Nat) (events : List Event) :
    valid maximum w (run (step maximum w) {} events) :=
  invariant (preserve maximum w) {} events ⟨rfl, rfl, Nat.zero_le _, Nat.zero_le _, fun _ => rfl⟩

theorem bounded (maximum w : Nat) (events : List Event) (positive : 0 < maximum) :
    let s := run (step maximum w) {} events
    s.live ≤ w ∧ total message s.calls ≤ s.used ∧ s.used ≤ w ∧ s.used ≤ maximum := by
  let s := run (step maximum w) {} events
  obtain ⟨_, used, hl, hu, hz⟩ := reachable maximum w events
  have hc := clamp maximum w positive
  refine ⟨hl, ?_, ?_, Nat.le_trans hu hc.2.1⟩
  · rw [used]
    exact totalBound message physical (by
      intro x
      cases x <;> first | exact Nat.zero_le _ | exact Nat.le_refl _) s.calls
  · by_cases z : w = 0
    · rw [used, hz z]
      exact Nat.zero_le _
    · exact Nat.le_trans hu (hc.2.2 z)

theorem cancellation (maximum w : Nat) (s : State) (i : Nat)
    (ok : valid maximum w s) (live : charged (attempt s i) = 1) :
    let after := step maximum w s (.act i .leave)
    after.live + 1 = s.live ∧ after.used ≤ s.used ∧
    (∀ t, attempt s i = .posted t → after.used = s.used ∧ attempt after i = .stale t) := by
  obtain ⟨rest, old, _⟩ := frame charged .done s.calls i .done (fun _ => rfl) rfl
  have pos : s.live = rest + 1 := ok.1.trans (old.trans (congrArg (rest + ·) live))
  let room := decide (s.used < capacity maximum w)
  let m := move room (attempt s i) .leave
  have lost : m.refund = true ∧ adjust s.used m.slot ≤ s.used := by
    unfold m
    cases eq : attempt s i <;> rw [eq] at live <;>
      first | exact ⟨rfl, Nat.le_refl _⟩ | exact ⟨rfl, Nat.pred_le _⟩ | cases live
  change refund s.live m + 1 = _ ∧ adjust s.used m.slot ≤ _ ∧ _
  refine ⟨?_, lost.2, ?_⟩
  · rw [refund, lost.1, pos]
    rfl
  · intro t sent
    change adjust s.used m.slot = s.used ∧ read .done (put s.calls i m.next) i = .stale t
    have stale : m = ⟨.stale t, true, .keep⟩ := by unfold m; rw [sent]; rfl
    rw [stale]
    exact ⟨rfl, same .done s.calls i (.stale t) (fun h => by cases h.symm.trans sent)⟩

theorem expired (room : Bool) (now : Nat) (t : Ticket) (late : t.deadline ≤ now) :
    move room .reserved (.sample now t) = ⟨.done, true, .give⟩ := by
  rw [move, if_neg (Nat.not_lt_of_ge late)]

theorem submitted (t : Ticket) (now : Nat) :
    submit t now = if now < t.deadline then some t else none := by
  by_cases early : now < t.deadline
  · have checked : move true .reserved (.sample now t) = ⟨.sampled t, false, .keep⟩ := by
      rw [move, if_pos early]
    rewrite [submit, checked, if_pos early]
    rfl
  · rewrite [submit, expired true now t (Nat.le_of_not_lt early), if_neg early]
    rfl

theorem collected (t : Ticket) :
    (move true (.posted t) .collect).next = .lined t ∧
    (move true (move true (.posted t) .leave).next .collect).next = .abandoned t :=
  ⟨rfl, rfl⟩

theorem refused (m w : Nat) (s : State) (full : w ≤ raw s) :
    let rejected := step m w s .enter
    rejected.live = s.live ∧ rejected.used = s.used ∧
    rejected.calls = s.calls ∧ step m w rejected .refusedDrop = s := by
  dsimp only
  rw [step, if_neg (Nat.not_lt_of_ge full)]
  exact ⟨rfl, rfl, rfl, rfl⟩

theorem noOverbooking (m w : Nat) (s : State) (i : Nat)
    (full : capacity m w ≤ s.used) (waiting : attempt s i = .seeking) :
    let r := step m w s (.act i .reserve)
    r.used = s.used ∧ attempt r i = .seeking := by
  have blocked : decide (s.used < capacity m w) = false :=
    decide_eq_false (Nat.not_lt_of_ge full)
  dsimp only
  rw [step, blocked, waiting]
  refine ⟨rfl, ?_⟩
  exact same .done s.calls i .seeking (fun gone => by cases gone.symm.trans waiting)

end Redis.Lease.Waiting
