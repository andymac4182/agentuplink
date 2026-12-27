/- One physical submission. The driver observes events in order. A timeout
   need not coincide with the moment the peer executes the command. -/
namespace Redis.Lifecycle

inductive Phase
  | fresh | refusedAtGate | leftAtGate | waiting | sent
  | rejected | cancelledBefore
  | drainingTimeout | drainingCancel
  | unknown | cancelledAfter | answered

inductive Event
  | admit | handoff | timeout | cancel | reply | lateReply | disconnect

inductive Verdict
  | unsent | uncertain | withdrawn | answer

inductive Effect
  | none | enqueue | commit | finish (v : Verdict)

open Phase Event in
def step : Phase → Event → Phase × Effect
  | fresh, admit               => (waiting, .enqueue)
  | fresh, timeout
  | fresh, disconnect          => (refusedAtGate, .finish .unsent)
  | fresh, cancel              => (leftAtGate, .finish .withdrawn)
  | waiting, handoff           => (sent, .commit)
  | waiting, cancel            => (cancelledBefore, .finish .withdrawn)
  | waiting, timeout
  | waiting, disconnect        => (rejected, .finish .unsent)
  | sent, cancel               => (drainingCancel, .finish .withdrawn)
  | sent, timeout              => (drainingTimeout, .finish .uncertain)
  | sent, disconnect
  | sent, lateReply            => (unknown, .finish .uncertain)
  | sent, reply                => (answered, .finish .answer)
  | drainingTimeout, reply
  | drainingTimeout, lateReply
  | drainingTimeout, disconnect => (unknown, .none)
  | drainingCancel, reply
  | drainingCancel, lateReply
  | drainingCancel, disconnect => (cancelledAfter, .none)
  | p, _                       => (p, .none)

-- The cutoffs are instants sampled by the driver, including the equality case.
def sendAt (now due : Nat) : Event := if now < due then .handoff else .timeout
def finishAt (now due : Nat) : Event := if now < due then .reply else .lateReply

theorem deadline (now due : Nat) (late : due ≤ now) :
    step .waiting (sendAt now due) = (.rejected, .finish .unsent) ∧
    step .sent (finishAt now due) = (.unknown, .finish .uncertain) := by
  unfold sendAt finishAt
  rw [if_neg (Nat.not_lt_of_ge late), if_neg (Nat.not_lt_of_ge late)]
  exact ⟨rfl, rfl⟩

-- An independent observer counts what was emitted. It never reads the phase.
structure Audit where
  admissions : Nat
  commits : Nat
  terminals : Nat
  last : Option Verdict

def record (a : Audit) : Effect → Audit
  | .none => a
  | .enqueue => { a with admissions := a.admissions + 1 }
  | .commit => { a with commits := a.commits + 1 }
  | .finish v => { a with terminals := a.terminals + 1, last := some v }

def expected : Phase → Audit
  | .fresh => ⟨0, 0, 0, none⟩
  | .refusedAtGate => ⟨0, 0, 1, some .unsent⟩
  | .leftAtGate => ⟨0, 0, 1, some .withdrawn⟩
  | .waiting => ⟨1, 0, 0, none⟩
  | .sent => ⟨1, 1, 0, none⟩
  | .rejected => ⟨1, 0, 1, some .unsent⟩
  | .cancelledBefore => ⟨1, 0, 1, some .withdrawn⟩
  | .drainingTimeout | .unknown => ⟨1, 1, 1, some .uncertain⟩
  | .drainingCancel | .cancelledAfter => ⟨1, 1, 1, some .withdrawn⟩
  | .answered => ⟨1, 1, 1, some .answer⟩

theorem oneStep (p : Phase) (e : Event) :
    record (expected p) (step p e).2 = expected (step p e).1 := by
  cases p <;> cases e <;> rfl

def run (p : Phase) (a : Audit) : List Event → Phase × Audit
  | [] => (p, a)
  | e :: rest => run (step p e).1 (record a (step p e).2) rest

theorem accounting (p : Phase) (es : List Event) :
    (run p (expected p) es).2 = expected (run p (expected p) es).1 := by
  induction es generalizing p with
  | nil => rfl
  | cons e rest ih =>
    rw [run, oneStep]
    exact ih _

def observed (es : List Event) : Audit := (run .fresh (expected .fresh) es).2

theorem atMostOnce (es : List Event) :
    (observed es).admissions ≤ 1 ∧
    (observed es).commits ≤ (observed es).admissions ∧
    (observed es).terminals ≤ 1 := by
  unfold observed
  rw [accounting]
  cases (run .fresh (expected .fresh) es).1 <;> exact ⟨by decide, by decide, by decide⟩

theorem classification (es : List Event) :
    ((observed es).last = some .unsent → (observed es).commits = 0) ∧
    ((observed es).last = some .uncertain → (observed es).commits = 1) ∧
    ((observed es).last = some .answer → (observed es).commits = 1) := by
  unfold observed
  rw [accounting]
  cases (run .fresh (expected .fresh) es).1 <;>
    refine ⟨?_, ?_, ?_⟩ <;> intro v <;> cases v <;> rfl

-- A terminal submission cannot be admitted again, even after its wire
-- position is drained. Cancel, timeout and reply can repeat in any order.
theorem terminalStable (p : Phase) (es : List Event) (terminal : (expected p).terminals = 1) :
    (run p (expected p) es).2 = expected p := by
  induction es generalizing p with
  | nil => rfl
  | cons e rest ih =>
    have same : expected (step p e).1 = expected p := by
      cases p <;> cases e <;> first | rfl | cases terminal
    rw [run, oneStep, ih _ (same.symm ▸ terminal), same]

-- Once the caller has observed failure or withdrawn before admission,
-- no later capacity return can revive this submission.
theorem gateTerminal (es : List Event) :
    observed (.timeout :: es) = ⟨0, 0, 1, some .unsent⟩ ∧
    observed (.disconnect :: es) = ⟨0, 0, 1, some .unsent⟩ ∧
    observed (.cancel :: es) = ⟨0, 0, 1, some .withdrawn⟩ :=
  ⟨terminalStable .refusedAtGate es rfl, terminalStable .refusedAtGate es rfl,
    terminalStable .leftAtGate es rfl⟩

example : observed [.timeout, .admit, .handoff, .reply] = ⟨0, 0, 1, some .unsent⟩ := rfl
example : observed [.admit, .handoff, .timeout, .reply, .admit, .handoff, .reply]
    = ⟨1, 1, 1, some .uncertain⟩ := rfl
example : observed [.admit, .cancel, .handoff, .reply] = ⟨1, 0, 1, some .withdrawn⟩ := rfl
example : observed [.admit, .handoff, .reply, .reply] = ⟨1, 1, 1, some .answer⟩ := rfl

#print axioms deadline
#print axioms oneStep
#print axioms accounting
#print axioms atMostOnce
#print axioms classification
#print axioms terminalStable
#print axioms gateTerminal
end Redis.Lifecycle
