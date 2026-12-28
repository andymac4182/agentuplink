import Pool

/- Want::waiting, the decision shared by serve, the idle-free sweep and
   fail. Times are samples, not a promise about scheduler latency. -/
namespace Redis.Lease.Deadline
open Tickets

structure Want where
  id : Nat
  deadline : Nat
  closed : Bool := false

-- The rejection is an attempted oneshot send. Both errors are unsent at
-- Stage::Lease. A receiver that has already left gets no attempted reply.
inductive LeaseError | timedOutLeaseNo | closedLeaseNo
inductive Verdict | abandoned | expired (reply : LeaseError) | live

def waiting (w : Want) (now : Nat) : Verdict :=
  if w.closed then .abandoned
  else if w.deadline ≤ now then .expired .timedOutLeaseNo else .live

-- One quiet connection, or one dial failure while another chance remains.
-- Sample the clock again for *each* head, after any stream probe.
abbrev Visit := Want × Nat

def choose : List Visit → Option Visit
  | [] => none
  | v :: vs =>
    match waiting v.1 v.2 with
    | .live => some v
    | _ => choose vs

def skipped : List Visit → Prop
  | [] => True
  | v :: vs => waiting v.1 v.2 ≠ .live ∧ skipped vs

-- No idle connection. A common sample is used by retain_mut.
def sweep (now : Nat) : List Want → List Want
  | [] => []
  | w :: ws =>
    match waiting w now with
    | .live => w :: sweep now ws
    | _ => sweep now ws

def earliest : List Want → Option Nat
  | [] => none
  | w :: ws =>
    match earliest ws with
    | none => some w.deadline
    | some d => some (if w.deadline < d then w.deadline else d)

inductive Answer | failure (cause : Nat) | lease (id : Nat)
inductive Outcome | failed (cause : Nat) | timedOut | closed | success (id : Nat)

-- A ready error is already established. Only a late success is converted.
-- The second component records any Leased::drop caused by that decision.
def receive (deadline now : Nat) : Answer → Outcome × List Pool.Event
  | .failure cause => (.failed cause, [])
  | .lease i =>
    if deadline ≤ now then (.timedOut, [.act i .reserve, .act i .send])
    else (.success i, [])

theorem eligible (w : Want) (now : Nat) :
    waiting w now = .live ↔ w.closed = false ∧ now < w.deadline := by
  unfold waiting
  cases eq : w.closed
  · rw [if_neg (by intro h; cases h)]
    split
    · rename_i late
      constructor
      · intro h; cases h
      · intro h; exact False.elim (Nat.not_lt_of_ge late h.2)
    · rename_i early
      exact ⟨fun _ => ⟨rfl, Nat.lt_of_not_ge early⟩, fun _ => rfl⟩
  · constructor
    · intro h; cases h
    · intro h; cases h.1

theorem expiryResponse (w : Want) (now : Nat) (openReply : w.closed = false)
    (late : w.deadline ≤ now) : waiting w now = .expired .timedOutLeaseNo := by
  rw [waiting, openReply, if_neg (by intro h; cases h), if_pos late]

theorem first (vs : List Visit) (v : Visit) (selected : choose vs = some v) :
    ∃ before rest, vs = before ++ (v :: rest) ∧ skipped before ∧
      v.1.closed = false ∧ v.2 < v.1.deadline := by
  induction vs with
  | nil => cases selected
  | cons u us ih =>
    rw [choose] at selected
    cases eq : waiting u.1 u.2 <;> rw [eq] at selected
    case live =>
      have same := Option.some.inj selected
      rw [← same]
      exact ⟨[], us, rfl, True.intro, (eligible _ _).mp eq⟩
    all_goals
      obtain ⟨before, rest, parts, gone, ok⟩ := ih selected
      refine ⟨u :: before, rest, congrArg (List.cons u) parts, ⟨?_, gone⟩, ok⟩
      rw [eq]
      intro h; cases h

theorem firstLive (before rest : List Visit) (v : Visit) (skip : skipped before)
    (live : waiting v.1 v.2 = .live) : choose (before ++ v :: rest) = some v := by
  induction before with
  | nil =>
    change choose (v :: rest) = _
    rw [choose, live]
  | cons u us ih =>
    change choose (u :: (us ++ v :: rest)) = _
    rw [choose]
    cases eq : waiting u.1 u.2
    · exact ih skip.2
    · exact ih skip.2
    · exact False.elim (skip.1 eq)

theorem sweepOrder (now : Nat) (ws : List Want) :
    (sweep now ws).Sublist ws ∧
    ∀ w, w ∈ sweep now ws ↔ w ∈ ws ∧ waiting w now = .live := by
  induction ws with
  | nil => exact ⟨.slnil, fun _ => ⟨fun h => (by cases h), fun h => h.1⟩⟩
  | cons v vs ih =>
    rw [sweep]
    cases eq : waiting v now
    case live =>
      refine ⟨.cons₂ _ ih.1, ?_⟩
      intro w
      constructor
      · intro mem
        cases mem with
        | head => exact ⟨.head _, eq⟩
        | tail _ tail =>
          have keep := (ih.2 w).mp tail
          exact ⟨.tail _ keep.1, keep.2⟩
      · rintro ⟨mem, ok⟩
        cases mem with
        | head => exact .head _
        | tail _ tail => exact .tail _ ((ih.2 w).mpr ⟨tail, ok⟩)
    all_goals
      refine ⟨.cons _ ih.1, ?_⟩
      intro w
      constructor
      · intro mem
        have keep := (ih.2 w).mp mem
        exact ⟨.tail _ keep.1, keep.2⟩
      · rintro ⟨mem, ok⟩
        cases mem with
        | head => rw [eq] at ok; cases ok
        | tail _ tail => exact (ih.2 w).mpr ⟨tail, ok⟩

theorem timer (ws : List Want) :
    match earliest ws with
    | none => ws = []
    | some d => (∃ w, w ∈ ws ∧ w.deadline = d) ∧ ∀ w, w ∈ ws → d ≤ w.deadline := by
  induction ws with
  | nil => rfl
  | cons w ws ih =>
    rw [earliest]
    cases eq : earliest ws <;> rw [eq] at ih
    case none =>
      refine ⟨⟨w, .head _, rfl⟩, ?_⟩
      intro x mem
      cases mem with
      | head => exact Nat.le_refl _
      | tail _ tail => rw [show ws = [] from ih] at tail; cases tail
    case some d =>
      dsimp only
      by_cases sooner : w.deadline < d
      · rw [if_pos sooner]
        refine ⟨⟨w, .head _, rfl⟩, ?_⟩
        intro x mem
        cases mem with
        | head => exact Nat.le_refl _
        | tail _ tail => exact Nat.le_trans (Nat.le_of_lt sooner) (ih.2 x tail)
      · rw [if_neg sooner]
        obtain ⟨x, mem, time⟩ := ih.1
        refine ⟨⟨x, .tail _ mem, time⟩, ?_⟩
        intro v hv
        cases hv with
        | head => exact Nat.le_of_not_lt sooner
        | tail _ tail => exact ih.2 v tail

theorem beforeDeadline (vs : List Visit) (v : Visit) (now i : Nat)
    (selected : choose vs = some v)
    (delivered : (receive v.1.deadline now (.lease i)).1 = .success i) :
    v.2 < v.1.deadline ∧ now < v.1.deadline := by
  obtain ⟨_, _, _, _, _, assigned⟩ := first vs v selected
  rw [receive] at delivered
  split at delivered
  · cases delivered
  · rename_i early
    exact ⟨assigned, Nat.lt_of_not_ge early⟩

theorem lateReturn (c : Nat) (s : Pool.State) (i due now : Nat)
    (h : Pool.valid c s) (held : (Pool.claim s i).phase = .held) (late : due ≤ now) :
    let result := receive due now (.lease i)
    let p := run (Pool.step c) s result.2
    result.1 = .timedOut ∧ p.inUse = s.inUse ∧
    (Pool.claim p i).phase = .posted ∧ (Pool.claim p i).posts = 1 := by
  dsimp only
  rw [receive, if_pos late]
  have back := Pool.returnOnce c s i h held
  exact ⟨rfl, back.2.1, back.2.2.2.1, back.2.2.2.2.1⟩

theorem priorFailure (due now why : Nat) :
    receive due now (.failure why) = (.failed why, []) := rfl

end Redis.Lease.Deadline
