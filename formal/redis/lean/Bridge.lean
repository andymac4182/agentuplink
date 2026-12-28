import Lifecycle
import Wire

/- Follow one logical submission, numbered zero. Other submissions have
   positive identities and may be arbitrarily interleaved. A frame is a
   physical input. Observing a result at the caller is a separate event. -/
namespace Redis.Bridge

inductive Input
  | client (event : Lifecycle.Event) (extra : Nat)
  | other (owner extra : Nat)
  | detachOther (owner : Nat)
  | frame
  | close

def events : List Input → List Lifecycle.Event
  | [] => []
  | .client e _ :: rest => e :: events rest
  | _ :: rest => events rest

-- Only the winning handoff creates a position. A rejected attempt cannot
-- acquire a position merely because it has not previously used this id.
def emit (extra : Nat) (tail : List Wire.Event) : Lifecycle.Effect → List Wire.Event
  | .commit => .dispatch 0 extra :: tail
  | .finish .withdrawn | .finish .uncertain | .finish .unsent => .expire 0 :: tail
  | _ => tail

def project (p : Lifecycle.Phase) : List Input → List Wire.Event
  | [] => []
  | .client e n :: rest =>
    let (next, effect) := Lifecycle.step p e
    emit n (project next rest) effect
  | .other i n :: rest => .dispatch (i+1) n :: project p rest
  | .detachOther i :: rest => .expire (i+1) :: project p rest
  | .frame :: rest => .frame :: project p rest
  | .close :: rest => .close :: project p rest

theorem emitted (a : Lifecycle.Audit) (effect : Lifecycle.Effect)
    (n : Nat) (tail : List Wire.Event) :
    (Lifecycle.record a effect).commits + Wire.sends 0 tail =
      a.commits + Wire.sends 0 (emit n tail effect) := by
  cases effect with
  | commit => exact Nat.add_assoc a.commits 1 _
  | finish v =>
    cases v
    all_goals first | rfl | exact congrArg (Nat.add a.commits) (Nat.zero_add _).symm
  | _ => rfl

theorem dispatchCount (p : Lifecycle.Phase) (a : Lifecycle.Audit) (xs : List Input) :
    (Lifecycle.run p a (events xs)).2.commits =
      a.commits + Wire.sends 0 (project p xs) := by
  induction xs generalizing p a with
  | nil => rfl
  | cons x xs ih =>
    cases x with
    | client e n =>
      rw [events, Lifecycle.run, ih]
      exact emitted a (Lifecycle.step p e).2 n _
    | other | detachOther | frame | close =>
      change (Lifecycle.run p a (events xs)).2.commits =
        a.commits + (0 + Wire.sends 0 (project p xs))
      rw [Nat.zero_add, ih]

theorem oneDelivery (xs : List Input) :
    Wire.deliveries 0 (some []) (project .fresh xs) ≤ 1 := by
  apply Wire.atMostOnce
  have limits := Lifecycle.atMostOnce (events xs)
  have h := dispatchCount .fresh (Lifecycle.expected .fresh) xs
  change (Lifecycle.observed _).commits = 0 + _ at h
  rw [Nat.zero_add] at h
  rw [← h]
  exact Nat.le_trans limits.2.1 limits.1

theorem unchanged (a b : Nat) (h : a + b = a) : b = 0 := by
  induction a with
  | zero => rw [Nat.zero_add] at h; exact h
  | succ a ih =>
    rw [Nat.succ_add] at h
    exact ih (Nat.succ.inj h)

theorem noReplay (p : Lifecycle.Phase) (xs : List Input)
    (done : (Lifecycle.expected p).terminals = 1) :
    Wire.sends 0 (project p xs) = 0 := by
  have h := dispatchCount p (Lifecycle.expected p) xs
  rw [Lifecycle.terminalStable p _ done] at h
  exact unchanged _ _ h.symm

theorem retired (p : Lifecycle.Phase) (q : List Wire.Slot) (xs : List Input)
    (done : (Lifecycle.expected p).terminals = 1) :
    Wire.deliveries 0 (some (Wire.retire 0 q)) (project p xs) = 0 :=
  Wire.noLateDelivery 0 q _ (noReplay p xs done)

theorem cutoff (q : List Wire.Slot) (now due n : Nat) (late : due ≤ now)
    (xs : List Input) :
    Wire.deliveries 0 (some q)
      (project .waiting (.client (Lifecycle.sendAt now due) n :: xs)) = 0 := by
  rw [project, (Lifecycle.deadline now due late).1]
  change 0 + Wire.deliveries 0 (some (Wire.retire 0 q)) (project .rejected xs) = 0
  rw [Nat.zero_add, retired .rejected q xs rfl]

-- The dispatch CAS and withdrawal CAS linearize in one of these orders.
-- A later cancellation detaches the consumer but never erases the debt.
theorem arbitration (n : Nat) (xs : List Input) :
    Wire.sends 0 (project .waiting (.client .cancel 0 :: .client .handoff n :: xs)) = 0 ∧
    Wire.sends 0 (project .waiting (.client .handoff n :: .client .cancel 0 :: xs)) = 1 := by
  constructor
  · change 0 + Wire.sends 0 (project .cancelledBefore xs) = 0
    rw [Nat.zero_add, noReplay .cancelledBefore xs rfl]
  · change 1 + (0 + Wire.sends 0 (project .drainingCancel xs)) = 1
    rw [noReplay .drainingCancel xs rfl]

-- Reject the formerly possible raw trace [expire, dispatch, frame].
example : Wire.deliveries 0 (some []) (project .fresh
    [.client .timeout 0, .client .admit 0, .client .handoff 0, .frame]) = 0 := rfl
example : Wire.deliveries 0 (some []) (project .fresh
    [.client .admit 0, .client .handoff 1, .frame, .frame]) = 1 := rfl
example : Wire.deliveries 1 (some []) (project .waiting
    [.client .handoff 1, .frame, .client .cancel 0, .other 0 0, .frame, .frame]) = 1 := rfl

#print axioms emitted
#print axioms dispatchCount
#print axioms oneDelivery
#print axioms unchanged
#print axioms noReplay
#print axioms retired
#print axioms cutoff
#print axioms arbitration
end Redis.Bridge
