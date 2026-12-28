import Service

/- A joint driver for short owner schedules. One selected event, then the
   quiet probes, then the common sweep and dial loop. Receipt is separate.
   Model successful dials, posted returns and uncontended publications.
   Other projections cover the turn queue and the failure paths. -/
namespace Redis.Lease.Owner
open Tickets
open Waiting (Ticket)

abbrev Reply := Service.Action × Nat

structure State where
  order : Order.State := {}
  pool : Pool.State := {}
  serving : Bool := false
  replies : List Reply := []
  observed : List (Option Deadline.Outcome) := []

inductive Input
  | arrival (t : Ticket) (sample : Nat)
  | connected
  | returned (index : Nat)

inductive Event
  | select (input : Input)
  | probe (quiet closed : Bool) (now : Nat)
  | sweep (now : Nat) (closed : List Nat)
  | observe (atTick : Option Nat)

-- A turn can finish only after the probe loop exhausts one side.
def settled (s : State) := s.order.line.isEmpty || s.pool.idle == 0
def selectable (s : State) := !s.serving && settled s

-- Only a posted message or an outstanding dial can win select. The
-- arrival shorthand covers one successful, uncontended publication.
def ready (s : State) : Input → Bool
  | .arrival t sample =>
    !s.order.closed && !s.order.releasing && s.order.granted.isEmpty &&
      s.order.turns.isEmpty && s.order.box.isEmpty && (Waiting.submit t sample).isSome
  | .connected => s.pool.making != 0
  | .returned i =>
    match (Pool.claim s.pool i).phase with
    | .posted => true
    | _ => false

def accept (c : Nat) (s : State) : Input → State
  | .arrival t sample =>
    let o := run Order.step s.order [.join t, .grant t.id, .send t.id sample, .release, .receive]
    { s with order := o }
  | .connected => { s with pool := Pool.step c s.pool (.connected {}) }
  | .returned i => { s with pool := Pool.step c s.pool (.act i .collect) }

def offer (c : Nat) (s : State) (a : Service.Action) : State :=
  let replies := match a with
    | .give _ | .skip _ (some _) => s.replies ++ [(a, s.pool.leases.length)]
    | _ => s.replies
  { s with order := Service.advance s.order a, pool := Service.checkout c s.pool a,
           replies := replies }

-- Expiry during retain_mut uses the same attempted error as a head probe.
-- The dummy checkout index on an error is never used by deliver.
def sweepLine (now : Nat) (closed : List Nat) :
    List Ticket → List Ticket × List Reply
  | [] => ([], [])
  | t :: ts =>
    let rest := sweepLine now closed ts
    match Deadline.waiting ⟨t.id, t.deadline, closed.contains t.id⟩ now with
    | .abandoned => rest
    | .expired reason => (rest.1, (.skip t (some reason), 0) :: rest.2)
    | .live => (t :: rest.1, rest.2)

-- At most demand successful starts are possible. Pool.start itself checks
-- both the outstanding dial count and the full pool limit on every try.
def fill (c demand : Nat) (p : Pool.State) : Nat → Pool.State
  | 0 => p
  | n+1 => fill c demand (Pool.step c p (.start demand)) n

def complete (c : Nat) (s : State) (now : Nat) (closed : List Nat) : State :=
  let kept := sweepLine now closed s.order.line
  let demand := kept.1.length
  { s with order := { s.order with line := kept.1 }, pool := fill c demand s.pool demand,
           serving := false, replies := s.replies ++ kept.2 }

-- These particular schedules consume answers in line order. The caller
-- supplies a receipt time or abandons the answer, never a new deadline.
def observe (c : Nat) (s : State) (atTick : Option Nat) : State :=
  match s.replies with
  | [] => s
  | (a, index) :: rest =>
    let result := Service.deliver a index atTick
    { s with replies := rest, pool := run (Pool.step c) s.pool result.2,
             observed := s.observed ++ [result.1] }

def step (c : Nat) (s : State) : Event → State
  | .select e =>
    if selectable s && ready s e then { (accept c s e) with serving := true } else s
  | .probe quiet closed now =>
    if s.serving then offer c s (Service.decideHead s.order s.pool quiet closed now) else s
  | .sweep now closed =>
    if s.serving && settled s then complete c s now closed else s
  | .observe atTick => observe c s atTick

theorem mustServe (c : Nat) (s : State) (e : Input) (busy : s.serving = true) :
    step c s (.select e) = s := by
  rewrite [step, selectable, busy]
  rfl

theorem noPhantom (c : Nat) (s : State) (e : Input) (absent : ready s e = false) :
    step c s (.select e) = s := by
  rewrite [step, absent]
  cases selectable s <;> rfl

theorem oneAtATime (c : Nat) (s : State) (e next : Input)
    (changed : step c s (.select e) ≠ s) :
    let after := step c s (.select e)
    step c after (.select next) = after := by
  intro after
  have busy : after.serving = true := by
    unfold after
    rw [step]
    split
    · rfl
    · rename_i blocked
      exact False.elim (changed (by rw [step, if_neg blocked]))
  exact mustServe c after next busy

theorem finishProbes (c : Nat) (s : State) (t : Ticket) (ts : List Ticket)
    (n now : Nat) (closed : List Nat) (head : s.order.line = t :: ts)
    (idle : s.pool.idle = n+1) :
    step c s (.sweep now closed) = s := by
  rw [step, settled, head, idle]
  cases s.serving <;> rfl

theorem sweepExpiry (t : Ticket) (ts : List Ticket) (now : Nat)
    (closed : List Nat) (waiting : closed.contains t.id = false) (late : t.deadline ≤ now) :
    let rest := sweepLine now closed ts
    sweepLine now closed (t :: ts) =
      (rest.1, (.skip t (some .timedOutLeaseNo), 0) :: rest.2) := by
  have expired := Deadline.expiryResponse ⟨t.id, t.deadline, closed.contains t.id⟩ now waiting late
  dsimp only
  rewrite [sweepLine, expired]
  rfl

-- Even *inside* serve, a long line cannot face two idle connections.
-- A single receive can add one caller to an empty line or one connection
-- to an empty idle deque. Probes and receipt cannot grow either side.
def narrow (s : State) : Prop := s.order.line.length ≤ 1 ∨ s.pool.idle ≤ 1

theorem oneArrival (o : Order.State) (t : Ticket) (sample : Nat) (empty : o.line = []) :
    (run Order.step o [.join t, .grant t.id, .send t.id sample,
      .release, .receive]).line.length ≤ 1 := by
  let registered := Order.step o (.join t)
  let granted := Order.step registered (.grant t.id)
  let sent := Order.step granted (.send t.id sample)
  let released := Order.step sent .release
  have afterJoin : registered.line = [] := by
    unfold registered
    rw [Order.step]
    split <;> exact empty
  have afterGrant : granted.line = [] := by
    unfold granted
    rw [Order.step]
    split
    · exact afterJoin
    · split <;> exact afterJoin
  have afterSend : sent.line = [] := by
    unfold sent
    rw [Order.step]
    split
    · exact afterGrant
    · split
      · split <;> exact afterGrant
      · exact afterGrant
  have afterRelease : released.line = [] := afterSend
  change (Order.step released .receive).line.length ≤ 1
  rw [Order.step]
  split
  · rw [afterRelease]
    exact Nat.zero_le _
  · dsimp only
    rw [afterRelease]
    exact Nat.le_refl _

theorem selected (c : Nat) (s : State) (e : Input) (done : settled s = true) :
    narrow (accept c s e) := by
  unfold settled at done
  cases line : s.order.line with
  | nil =>
    left
    cases e with
    | arrival t sample => exact oneArrival s.order t sample line
    | connected | returned _ =>
      change s.order.line.length ≤ 1
      rw [line]
      exact Nat.zero_le _
  | cons t ts =>
    right
    have idle : s.pool.idle = 0 := by
      rw [line] at done
      cases count : s.pool.idle with
      | zero => rfl
      | succ n => rw [count] at done; cases done
    suffices growth : (accept c s e).pool.idle ≤ s.pool.idle + 1 by
      rw [idle] at growth
      exact growth
    cases e with
    | arrival _ _ => exact Nat.le_succ _
    | connected =>
      change (Pool.step c s.pool (.connected {})).idle ≤ _
      rw [Pool.step]
      split <;> first | exact Nat.le_succ _ | exact Nat.le_refl _
    | returned i =>
      change (Pool.step c s.pool (.act i .collect)).idle ≤ _
      rw [Pool.step, Pool.move]
      cases (Pool.claim s.pool i).phase <;> first | exact Nat.le_succ _ | skip
      change Pool.rest s.pool.idle (Pool.claim s.pool i).packet ≤ _
      cases (Pool.claim s.pool i).packet <;> first | exact Nat.le_succ _ | exact Nat.le_refl _

theorem probed (c : Nat) (s : State) (a : Service.Action) (h : narrow s) :
    narrow (offer c s a) := by
  rcases h with short | few
  · left
    refine Nat.le_trans ?_ short
    change (Service.advance s.order a).line.length ≤ s.order.line.length
    cases a with
    | stop | discard => exact Nat.le_refl _
    | skip _ _ => exact (Order.eraseOrder s.order.line 0).length_le
    | give _ =>
      rw [Service.advance, Order.step]
      split
      · exact Nat.le_refl _
      split
      · exact Nat.le_refl _
      · rename_i t ts line
        rw [line]
        exact Nat.le_succ _
  · right
    have pop (quiet : Bool) : (Pool.step c s.pool (.offer quiet)).idle ≤ s.pool.idle := by
      rw [Pool.step]
      split
      · exact Nat.le_refl _
      · rename_i n idle
        split <;> rw [idle] <;> exact Nat.le_succ _
    refine Nat.le_trans ?_ few
    cases a with
    | give _ => exact pop true
    | discard => exact pop false
    | _ => exact Nat.le_refl _

theorem kept (ts : List Ticket) (now : Nat) (closed : List Nat) :
    (sweepLine now closed ts).1.Sublist ts := by
  induction ts with
  | nil => exact .slnil
  | cons t ts ih =>
    rw [sweepLine]
    cases Deadline.waiting ⟨t.id, t.deadline, closed.contains t.id⟩ now <;>
      first | exact .cons _ ih | exact .cons₂ _ ih

theorem fillIdle (c demand n : Nat) (p : Pool.State) :
    (fill c demand p n).idle = p.idle := by
  induction n generalizing p with
  | zero => rfl
  | succ n ih =>
    rw [fill, ih, Pool.step]
    split <;> rfl

theorem receiptIdle (c : Nat) (p : Pool.State) (a : Service.Action) (i : Nat) (atTick : Option Nat) :
    (run (Pool.step c) p (Service.deliver a i atTick).2).idle = p.idle := by
  have send (q : Pool.State) : (Pool.step c q (.act i .send)).idle = q.idle := by
    rw [Pool.step, Pool.move]
    cases (Pool.claim q i).phase <;> rfl
  have post : (run (Pool.step c) p [.act i .reserve, .act i .send]).idle = p.idle := by
    change (Pool.step c (Pool.step c p (.act i .reserve)) (.act i .send)).idle = _
    rw [send, Pool.step, Pool.move]
    cases (Pool.claim p i).phase <;> first | rfl | dsimp only [Pool.commit]; split <;> rfl
  cases a with
  | give t =>
    cases atTick with
    | none => exact post
    | some now =>
      dsimp only [Service.deliver, Deadline.receive]
      split
      · exact post
      · rfl
  | skip _ reply =>
    cases reply with
    | none => cases atTick <;> rfl
    | some reason => cases reason <;> cases atTick <;> rfl
  | _ => cases atTick <;> rfl

theorem preserve (c : Nat) (s : State) (e : Event) (h : narrow s) :
    narrow (step c s e) := by
  cases e <;> rw [step]
  case select input =>
    split
    · rename_i go
      have ok : (selectable s && ready s input) = true → settled s = true := by
        unfold selectable
        cases s.serving <;> cases settled s <;> cases ready s input <;>
          intro eq <;> first | rfl | cases eq
      exact selected c s input (ok go)
    · exact h
  case probe =>
    split
    · exact probed c s _ h
    · exact h
  case sweep now closed =>
    split
    · rcases h with short | few
      · exact Or.inl (Nat.le_trans (kept s.order.line now closed).length_le short)
      · right
        dsimp only [complete]
        rw [fillIdle]
        exact few
    · exact h
  case observe =>
    rw [observe]
    split
    · exact h
    · rcases h with short | few
      · exact Or.inl short
      · right
        dsimp only
        rw [receiptIdle]
        exact few

theorem reachable (c : Nat) (es : List Event) : narrow (run (step c) {} es) :=
  invariant (preserve c) {} es (Or.inl (Nat.zero_le _))

theorem fillValid (c demand n : Nat) (p : Pool.State) (ok : Pool.valid c p) :
    Pool.valid c (fill c demand p n) := by
  induction n generalizing p with
  | zero => exact ok
  | succ n ih => exact ih _ (Pool.preserve c p (.start demand) ok)

-- The order and pool invariants used by Service.handoff hold together
-- after every owner prefix, including sweeps and intervening receipts.
theorem projections (c : Nat) (es : List Event) :
    let s := run (step c) {} es
    Order.valid s.order ∧ Pool.valid c s.pool := by
  let P := fun s : State => Order.valid s.order ∧ Pool.valid c s.pool
  apply invariant (P := P)
  · intro s e h
    cases e <;> rw [step]
    case select input =>
      split
      · cases input with
        | arrival t sample =>
          exact ⟨invariant Order.preserve s.order
            [.join t, .grant t.id, .send t.id sample, .release, .receive] h.1, h.2⟩
        | connected => exact ⟨h.1, Pool.preserve c s.pool (.connected {}) h.2⟩
        | returned i => exact ⟨h.1, Pool.preserve c s.pool (.act i .collect) h.2⟩
      · exact h
    case probe =>
      split
      · have applyAction (a : Service.Action) : P (offer c s a) := by
          cases a with
          | stop => exact h
          | discard => exact ⟨h.1, Pool.preserve c s.pool (.offer false) h.2⟩
          | skip _ _ => exact ⟨Order.preserve s.order (.prune 0) h.1, h.2⟩
          | give _ =>
            exact ⟨Order.preserve s.order .offer h.1, Pool.preserve c s.pool (.offer true) h.2⟩
        exact applyAction _
      · exact h
    case sweep now closed =>
      split
      · have sub := ((kept s.order.line now closed).append_right s.order.box).append_left
          s.order.offered
        let demand := (sweepLine now closed s.order.line).1.length
        exact ⟨⟨h.1.1, sub.trans h.1.2.1, h.1.2.2⟩, fillValid c demand demand s.pool h.2⟩
      · exact h
    case observe =>
      rw [observe]
      split
      · exact h
      · exact ⟨h.1, invariant (Pool.preserve c) s.pool _ h.2⟩
  · exact ⟨Order.reachable [], Pool.reachable c []⟩

theorem queued (c : Nat) (es : List Event) (quiet closed : Bool) (now : Nat) (t : Ticket) :
    let s := run (step c) {} es
    s.serving = true →
    Service.decideHead s.order s.pool quiet closed now = .give t →
      t ∈ s.order.joined ∧ t ∈ s.order.sent ∧ now < t.deadline ∧
      (step c s (.probe quiet closed now)).replies =
        s.replies ++ [(.give t, s.pool.leases.length)] := by
  intro s busy give
  have ok := projections c es
  have issued := Service.handoff c s.order s.pool quiet closed now t none ok.1 ok.2 give
  refine ⟨issued.2.2.2.2.1, issued.2.2.2.1, issued.2.2.1, ?_⟩
  rewrite [step, busy, give]
  rfl

theorem observedHead (c : Nat) (s : State) (a : Service.Action) (i : Nat)
    (rest : List Reply) (atTick : Option Nat) (head : s.replies = (a, i) :: rest) :
    let after := step c s (.observe atTick)
    let receipt := Service.deliver a i atTick
    after.replies = rest ∧ after.observed = s.observed ++ [receipt.1] ∧
    after.pool = run (Pool.step c) s.pool receipt.2 := by
  dsimp only
  rw [step, observe, head]
  exact ⟨rfl, rfl, rfl⟩

end Redis.Lease.Owner
