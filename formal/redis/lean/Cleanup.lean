/- Commands remaining in the shared mailbox after ending the connection.
   A prefix can be rejected by the driver and the suffix by the last
   publisher. Each list position is one accepted but unsent request. -/
namespace Redis.Cleanup

structure Bill where
  owner : Nat
  commands : Nat
  bytes : Nat

inductive Mail
  | command (bill : Bill)
  | sweep
  | drain

inductive Reason | closed | timedOut

def reject (timeout ending : Bool) : List Mail → List (Bill × Reason)
  | [] => []
  | .sweep :: rest => reject timeout ending rest
  | .drain :: rest => reject timeout true rest
  | .command bill :: rest =>
      (bill, if timeout && !ending then .timedOut else .closed) :: reject timeout ending rest

def cutoff (ending : Bool) : List Mail → Bool
  | [] => ending
  | .sweep :: rest | .command _ :: rest => cutoff ending rest
  | .drain :: rest => cutoff true rest

def bills : List Mail → List Bill
  | [] => []
  | .command bill :: rest => bill :: bills rest
  | .sweep :: rest | .drain :: rest => bills rest

theorem handoff (timeout ending : Bool) (prefixMail suffix : List Mail) :
    reject timeout ending (prefixMail ++ suffix) =
      reject timeout ending prefixMail ++ reject timeout (cutoff ending prefixMail) suffix := by
  induction prefixMail generalizing ending with
  | nil => rfl
  | cons mail rest ih =>
    cases mail with
    | sweep => exact ih ending
    | drain => exact ih true
    | command bill =>
      exact congrArg (List.cons (bill, if timeout && !ending then Reason.timedOut else .closed)) (ih ending)

theorem charges (timeout ending : Bool) (xs : List Mail) :
    (reject timeout ending xs).map Prod.fst = bills xs := by
  induction xs generalizing ending with
  | nil => rfl
  | cons mail rest ih =>
    cases mail with
    | sweep => exact ih ending
    | drain => exact ih true
    | command bill => exact congrArg (List.cons bill) (ih ending)

theorem exactRefund (timeout ending : Bool) (before after : List Mail) :
    (reject timeout ending before ++ reject timeout (cutoff ending before) after).map Prod.fst =
      bills (before ++ after) := by
  rw [← handoff, charges]

theorem afterDrain (timeout : Bool) (xs : List Mail) :
    reject timeout true xs = (bills xs).map fun b => (b, Reason.closed) := by
  induction xs with
  | nil => rfl
  | cons mail rest ih =>
    cases mail with
    | sweep | drain => exact ih
    | command bill =>
      cases timeout <;> exact congrArg (List.cons (bill, Reason.closed)) ih

theorem beforeDrain (b : Bill) (xs : List Mail) :
    reject true false (.command b :: .drain :: xs) =
      (b, Reason.timedOut) :: (bills xs).map fun item => (item, Reason.closed) :=
  congrArg (List.cons (b, Reason.timedOut)) (afterDrain true xs)

-- After refilling the expected free space, the joint probe alone can
-- reject because only one component is full. A unit probe of each
-- component recovers the exact pre-fill charge in both coordinates.
theorem probe (held free cap expected : Nat)
    (target : expected + free = cap)
    (fits : held + free ≤ cap) (full : ¬ held + free + 1 ≤ cap) :
    held = expected := by
  have same : held + free = cap := Nat.le_antisymm fits (Nat.le_of_not_lt full)
  have add : held + free = expected + free := same.trans target.symm
  clear fits full same target
  induction free with
  | zero => exact add
  | succ n ih => exact ih (Nat.succ.inj add)

theorem independent (hc hb fc fb cc cb ec eb : Nat)
    (targetC : ec + fc = cc) (targetB : eb + fb = cb)
    (fits : hc + fc ≤ cc ∧ hb + fb ≤ cb)
    (noCmd : ¬ (hc + fc + 1 ≤ cc ∧ hb + fb ≤ cb))
    (noByte : ¬ (hc + fc ≤ cc ∧ hb + fb + 1 ≤ cb)) :
    hc = ec ∧ hb = eb := by
  exact ⟨probe _ _ _ _ targetC fits.1 (fun more => noCmd ⟨more, fits.2⟩),
    probe _ _ _ _ targetB fits.2 (fun more => noByte ⟨fits.1, more⟩)⟩

-- Over-refunding one byte leaves (1, 13), then a refill reaches (2, 27).
example : (1+1 ≤ 2 ∧ 13+14 ≤ 28) ∧
    ¬ (2+1 ≤ 2 ∧ 27+14 ≤ 28) ∧ (2 ≤ 2 ∧ 27+1 ≤ 28) := by decide
example : reject true false [.command ⟨7, 1, 14⟩, .drain, .sweep, .command ⟨8, 1, 14⟩] =
    [(⟨7, 1, 14⟩, .timedOut), (⟨8, 1, 14⟩, .closed)] := rfl

#print axioms handoff
#print axioms charges
#print axioms exactRefund
#print axioms afterDrain
#print axioms beforeDrain
#print axioms probe
#print axioms independent
end Redis.Cleanup
