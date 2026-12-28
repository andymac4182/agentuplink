import Tickets

/- inbox.rs, shared by acquisition and return. A raw permit has no Arc.
   While inside Permit::send, a publisher can hide later entries from recv.
   Even after the message becomes visible the guard lives until send returns. -/
namespace Redis.Lease.Guard
open Tickets

inductive Mode | open | closing | parked | detached

structure State where
  mode : Mode := .open
  raw : Nat := 0
  armed : Nat := 0
  inside : Nat := 0
  tail : Nat := 0
  queued : Nat := 0
  strong : Nat := 1
  posted : Nat := 0
  released : Nat := 0

def owner : Mode → Nat
  | .detached => 0
  | _ => 1

def guards (s : State) := s.armed + (s.inside + s.tail)
def occupied (s : State) := s.raw + (s.armed + (s.inside + s.queued))

def valid (cap : Nat) (s : State) : Prop :=
  occupied s ≤ cap ∧ s.strong = guards s + owner s.mode ∧
  s.released + s.queued = s.posted ∧ (s.strong = 0 → s.queued = 0)

-- Arc drop destroys the saved receiver and its remaining messages. Weak
-- Outbox clones, including those in other live leases, cannot defer this.
def release (s : State) : State :=
  if s.strong = 1 then
    { s with strong := 0, released := s.released + s.queued, queued := 0 }
  else { s with strong := s.strong.pred }

def remove (s : State) : State :=
  match s.queued with
  | 0 => s
  | n+1 => { s with queued := n, released := s.released + 1 }

inductive Event
  | reserve | protect | dropRaw
  | abandon | beginSend | publish | finish
  | receive | close | poll (ready : Bool) | dropOwner

def step (cap : Nat) (s : State) : Event → State
  | .reserve =>
    match s.mode with
    | .open => if occupied s < cap then { s with raw := s.raw + 1 } else s
    | _ => s
  | .protect =>
    match s.raw with
    | 0 => s
    | n+1 =>
      if s.strong = 0 then { s with raw := n }
      else { s with raw := n, armed := s.armed + 1, strong := s.strong + 1 }
  | .dropRaw => { s with raw := s.raw.pred }
  | .abandon =>
    match s.armed with
    | 0 => s
    | n+1 => { s with armed := n, tail := s.tail + 1 }
  | .beginSend =>
    match s.armed with
    | 0 => s
    | n+1 => { s with armed := n, inside := s.inside + 1 }
  | .publish =>
    match s.inside with
    | 0 => s
    | n+1 => { s with inside := n, tail := s.tail + 1,
                       queued := s.queued + 1, posted := s.posted + 1 }
  | .finish =>
    match s.tail with
    | 0 => s
    | n+1 => release { s with tail := n }
  | .receive =>
    match s.mode with
    | .open => remove s
    | _ => s
  | .close =>
    match s.mode with
    | .open => { s with mode := .closing }
    | _ => s
  | .poll ready =>
    match s.mode with
    | .closing =>
      if ready && s.queued != 0 then remove s else { s with mode := .parked }
    | _ => s
  | .dropOwner =>
    match s.mode with
    | .parked => release { s with mode := .detached }
    | _ => s

theorem lastRef (cap : Nat) (s : State) (space : occupied s ≤ cap)
    (refs : s.strong = guards s + owner s.mode + 1)
    (balance : s.released + s.queued = s.posted) : valid cap (release s) := by
  unfold release
  split
  · rename_i last
    rw [last] at refs
    refine ⟨?_, Nat.succ.inj refs, balance, fun _ => rfl⟩
    exact Nat.le_trans (Nat.add_le_add_left (Nat.add_le_add_left
      (Nat.add_le_add_left (Nat.zero_le _) _) _) _) space
  · rename_i notLast
    refine ⟨space, congrArg Nat.pred refs, balance, ?_⟩
    intro noRefs
    change s.strong.pred = 0 at noRefs
    rw [refs] at noRefs notLast
    exact False.elim (notLast (congrArg Nat.succ noRefs))

theorem removed (cap : Nat) (s : State) (h : valid cap s) : valid cap (remove s) := by
  obtain ⟨space, refs, balance, empty⟩ := h
  rw [remove]
  split
  · exact ⟨space, refs, balance, empty⟩
  · rename_i n eq
    unfold occupied at space
    rw [eq] at space balance empty
    refine ⟨Nat.le_trans (Nat.le_succ _) space, refs, ?_, ?_⟩
    · change s.released.succ + n = _
      rw [Nat.succ_add]
      exact balance
    · intro gone
      cases empty gone

theorem preserve (cap : Nat) (s : State) (e : Event) (h : valid cap s) :
    valid cap (step cap s e) := by
  have ⟨space, refs, balance, empty⟩ := h
  unfold occupied at space
  unfold guards at refs
  cases e <;> rw [step]
  case reserve =>
    split
    · split
      · rename_i room
        refine ⟨?_, refs, balance, empty⟩
        dsimp only [occupied]
        rw [Nat.succ_add]
        exact room
      · exact h
    · exact h
  case protect =>
    split
    · exact h
    · rename_i n eq
      rw [eq, Nat.succ_add] at space
      split
      · exact ⟨Nat.le_trans (Nat.le_succ _) space, refs, balance, empty⟩
      · refine ⟨?_, ?_, balance, fun no => by cases no⟩
        · dsimp only [occupied]
          rw [Nat.succ_add]
          exact space
        · dsimp only [guards]
          rw [refs, Nat.succ_add, Nat.succ_add]
  case dropRaw =>
    exact ⟨Nat.le_trans (Nat.add_le_add_right (Nat.pred_le _) _) space, refs, balance, empty⟩
  case abandon =>
    split
    · exact h
    · rename_i n eq
      rw [eq, Nat.succ_add] at space refs
      refine ⟨Nat.le_trans (Nat.le_succ _) space, ?_, balance, empty⟩
      dsimp only [guards]
      exact refs
  case beginSend =>
    split
    · exact h
    · rename_i n eq
      rw [eq, Nat.succ_add] at space refs
      refine ⟨?_, ?_, balance, empty⟩
      · dsimp only [occupied]
        rw [Nat.succ_add]
        exact space
      · dsimp only [guards]
        rw [Nat.succ_add]
        exact refs
  case publish =>
    split
    · exact h
    · rename_i n eq
      rw [eq, Nat.succ_add] at space refs
      refine ⟨space, refs, congrArg Nat.succ balance, ?_⟩
      intro zero
      change s.strong = 0 at zero
      rw [zero, Nat.add_succ, Nat.succ_add] at refs
      cases refs
  case finish =>
    split
    · exact h
    · rename_i n eq
      rw [eq, Nat.add_succ, Nat.add_succ, Nat.succ_add] at refs
      exact lastRef cap _ space refs balance
  case receive =>
    split
    · exact removed cap s h
    · exact h
  case close =>
    split
    · rename_i eq
      rw [eq] at refs
      exact ⟨space, refs, balance, empty⟩
    · exact h
  case poll =>
    split
    · rename_i eq
      split
      · exact removed cap s h
      · rw [eq] at refs
        exact ⟨space, refs, balance, empty⟩
    · exact h
  case dropOwner =>
    split
    · rename_i eq
      rw [eq] at refs
      exact lastRef cap _ space refs balance
    · exact h

theorem reachable (cap : Nat) (es : List Event) : valid cap (run (step cap) {} es) :=
  invariant (preserve cap) {} es
    ⟨Nat.zero_le _, rfl, rfl, fun _ => rfl⟩

theorem noNewPermit (c : Nat) (s : State) (closed : s.mode ≠ .open) :
    step c s .reserve = s := by
  rw [step]
  split
  · rename_i opened
    exact False.elim (closed opened)
  · rfl

-- Unconstrained recv consumes each ready head. At the first Pending (or
-- Ready None) there is no second poll, even if a sender has not finished.
theorem readyHead (c : Nat) (s : State) (n : Nat) (closing : s.mode = .closing)
    (ready : s.queued = n+1) :
    let r := step c s (.poll true)
    r.mode = .closing ∧ r.queued = n ∧ r.released = s.released + 1 := by
  dsimp only
  rw [step, closing, ready]
  have pos : (true && n.succ != 0) = true := by rfl
  rw [if_pos pos, remove, ready]
  exact ⟨closing, rfl, rfl⟩

theorem stopAtPending (c : Nat) (s : State) (closing : s.mode = .closing) (ready : Bool) :
    let r := step c s (.poll false)
    r.mode = .parked ∧ r.queued = s.queued ∧ step c r (.poll ready) = r := by
  dsimp only
  rw [step, closing]
  exact ⟨rfl, rfl, rfl⟩

-- No condition on s.raw. A permit between reserve and Weak::upgrade is
-- allowed to succeed after close only if another strong reference survives.
theorem protection (c : Nat) (s : State) (n : Nat) (permit : s.raw = n+1) :
    let r := step c s .protect
    (s.strong = 0 → r.armed = s.armed ∧ r.raw = n) ∧
    (s.strong ≠ 0 → r.armed = s.armed + 1 ∧ r.strong = s.strong + 1) := by
  dsimp only
  rw [step, permit]
  dsimp only [Nat.add_one]
  constructor
  · intro gone
    rw [if_pos gone]
    exact ⟨rfl, rfl⟩
  · intro active
    rw [if_neg active]
    exact ⟨rfl, rfl⟩

def drained (n : Nat) (s : State) : Prop :=
  s.mode = .detached ∧ s.strong = 0 ∧ guards s = 0 ∧
  s.queued = 0 ∧ s.released = n ∧ s.posted = n

theorem cleanup (cap : Nat) (s : State) (h : valid cap s) (gone : s.mode = .detached)
    (none : guards s = 0) : drained s.posted s := by
  have refs := h.2.1
  rw [gone, none] at refs
  have q := h.2.2.2 refs
  have balance := h.2.2.1
  rw [q] at balance
  exact ⟨gone, refs, none, q, balance, rfl⟩

theorem ownerLast (cap : Nat) (s : State) (h : valid cap s) (parked : s.mode = .parked)
    (none : guards s = 0) : drained s.posted (step cap s .dropOwner) := by
  have last : s.strong = 1 := by rw [h.2.1, none, parked]; rfl
  rw [step, parked, release]
  dsimp only
  rw [if_pos last]
  exact ⟨rfl, rfl, none, rfl, h.2.2.1, rfl⟩

theorem publisherLast (cap : Nat) (s : State) (h : valid cap s)
    (gone : s.mode = .detached) (last : s.strong = 1) (ending : 0 < s.tail) :
    drained s.posted (step cap s .finish) := by
  have ok := preserve cap s .finish h
  rw [step] at ok ⊢
  split at ok
  · rename_i eq
    rw [eq] at ending
    cases ending
  · rename_i n eq
    rw [eq, release, if_pos last] at *
    have refs := ok.2.1
    exact ⟨gone, rfl, by dsimp only at refs; rw [gone] at refs; exact refs.symm,
      rfl, h.2.2.1, rfl⟩

theorem retainUntilLast (c : Nat) (s : State) (n : Nat) (ending : s.tail = n+1)
    (more : s.strong ≠ 1) :
    let r := step c s .finish
    r.queued = s.queued ∧ r.strong = s.strong.pred := by
  dsimp only
  rw [step, ending]
  dsimp only [Nat.add_one, release]
  rw [if_neg more]
  exact ⟨rfl, rfl⟩

theorem sealedStep (c n : Nat) (s : State) (e : Event) (done : drained n s) :
    drained n (step c s e) := by
  obtain ⟨mode, refs, none, q, r, p⟩ := done
  have armed := Nat.eq_zero_of_add_eq_zero_right none
  have rest := Nat.eq_zero_of_add_eq_zero_left none
  have inside := Nat.eq_zero_of_add_eq_zero_right rest
  have tail := Nat.eq_zero_of_add_eq_zero_left rest
  have stay : drained n s := ⟨mode, refs, none, q, r, p⟩
  cases e <;> rw [step]
  case protect =>
    rw [refs]
    cases s.raw
    · exact stay
    · exact ⟨mode, rfl, none, q, r, p⟩
  case dropRaw => exact ⟨mode, refs, none, q, r, p⟩
  case abandon | beginSend => rw [armed]; exact stay
  case publish => rw [inside]; exact stay
  case finish => rw [tail]; exact stay
  all_goals rw [mode]; exact stay

theorem sealedForever (c n : Nat) (s : State) (es : List Event) (done : drained n s) :
    drained n (run (step c) s es) :=
  invariant (sealedStep c n) s es done

-- After close no one can add a permit. Each ready poll consumes a slot,
-- and the only other poll exits the loop. Count even polls that would
-- become ready during the drain as publishers run on another thread.
def polling : Mode → Nat
  | .closing => 1
  | _ => 0

def tick (s : State) : Event → Nat
  | .poll _ => polling s.mode
  | _ => 0

def budget (s : State) := occupied s + polling s.mode

def polls (c : Nat) (s : State) : List Event → Nat
  | [] => 0
  | e :: es => polls c (step c s e) es + tick s e

theorem releaseBudget (s : State) :
    (release s).mode = s.mode ∧ budget (release s) ≤ budget s := by
  rw [release]
  split
  · exact ⟨rfl, Nat.add_le_add_right (Nat.add_le_add_left (Nat.add_le_add_left
      (Nat.add_le_add_left (Nat.zero_le _) _) _) _) _⟩
  · exact ⟨rfl, Nat.le_refl _⟩

theorem pays (c : Nat) (s : State) (e : Event) (closed : s.mode ≠ .open) :
    (step c s e).mode ≠ .open ∧ budget (step c s e) + tick s e ≤ budget s := by
  cases e
  case reserve => rw [noNewPermit _ _ closed]; exact ⟨closed, Nat.le_refl _⟩
  case close | receive =>
    rw [step]
    split
    · rename_i eq
      exact False.elim (closed eq)
    · exact ⟨closed, Nat.le_refl _⟩
  case dropRaw =>
    exact ⟨closed, Nat.add_le_add_right (Nat.add_le_add_right (Nat.pred_le _) _) _⟩
  case abandon =>
    rw [step]
    split
    · exact ⟨closed, Nat.le_refl _⟩
    · rename_i n eq
      refine ⟨closed, ?_⟩
      dsimp only [budget, occupied, tick]
      rw [eq]
      exact Nat.add_le_add_right (Nat.add_le_add_left (Nat.add_le_add_right
        (Nat.le_succ _) _) _) _
  case protect =>
    rw [step]
    split
    · exact ⟨closed, Nat.le_refl _⟩
    · rename_i n eq
      split
      · refine ⟨closed, ?_⟩
        dsimp only [budget, occupied, tick]
        rw [eq, Nat.add_zero]
        exact Nat.add_le_add_right (Nat.add_le_add_right (Nat.le_succ _) _) _
      · refine ⟨closed, ?_⟩
        dsimp only [budget, occupied, tick]
        rw [eq, Nat.succ_add, Nat.succ_add]
        exact Nat.le_refl _
  case beginSend | publish =>
    rw [step]
    split
    · exact ⟨closed, Nat.le_refl _⟩
    · rename_i n eq
      refine ⟨closed, ?_⟩
      dsimp only [budget, occupied, tick]
      rw [eq, Nat.succ_add]
      first | exact Nat.le_refl _ | rw [Nat.succ_add]; exact Nat.le_refl _
  case finish =>
    rw [step]
    split
    · exact ⟨closed, Nat.le_refl _⟩
    · rename_i n _
      have h := releaseBudget { s with tail := n }
      exact ⟨fun eq => closed (h.1.symm.trans eq), h.2⟩
  case dropOwner =>
    rw [step]
    split
    · rename_i eq
      have h := releaseBudget { s with mode := .detached }
      refine ⟨(fun bad => by cases h.1.symm.trans bad), Nat.le_trans h.2 ?_⟩
      dsimp only [budget, tick]
      rw [eq]
      exact Nat.le_refl _
    · exact ⟨closed, Nat.le_refl _⟩
  case poll ready =>
    rw [step]
    cases eq : s.mode
    · exact False.elim (closed eq)
    · dsimp only
      split
      · rename_i isReady
        rw [remove]
        cases count : s.queued
        · rw [count] at isReady
          cases ready <;> cases isReady
        · refine ⟨closed, ?_⟩
          dsimp only [budget, tick, occupied]
          rw [eq, count]
          exact Nat.le_refl _
      · refine ⟨(by intro h; cases h), ?_⟩
        dsimp only [budget, tick]
        rw [eq]
        exact Nat.le_refl _
    all_goals
      refine ⟨closed, ?_⟩
      rw [tick, eq]
      exact Nat.le_refl _

theorem pollBound (c : Nat) (s : State) (es : List Event)
    (ok : valid c s) (closing : s.mode = .closing) :
    polls c s es ≤ c + 1 := by
  have bound (t : State) (closed : t.mode ≠ .open) : polls c t es ≤ budget t := by
    induction es generalizing t with
    | nil => exact Nat.zero_le _
    | cons e es ih =>
      have pay := pays c t e closed
      exact Nat.le_trans (Nat.add_le_add_right (ih _ pay.1) _) pay.2
  apply Nat.le_trans (bound s (by rw [closing]; intro h; cases h))
  rw [budget, closing]
  exact Nat.succ_le_succ ok.1

end Redis.Lease.Guard
