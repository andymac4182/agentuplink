/- One ticket, between resets. Order the two kinds of strong compare-exchange
   by their linearization points. A closed receiver or a late sample skips the
   driver's compare-exchange entirely. Neither condition writes GIVEN_UP. -/
namespace Redis.CatalogTicket

inductive Word where
  | waiting | sent | givenUp

inductive Event where
  | gather (openAtCheck : Bool) (now : Nat) (due : Option Nat)
  | classify

inductive Effect where
  | skip | dispatch | unsent | ambiguous

def settle : Word → Word → Word × Bool
  | .waiting, choice => (choice, true)
  | w, _ => (w, false)

def early (now : Nat) : Option Nat → Bool
  | none => true
  | some due => if now < due then true else false

def step (w : Word) : Event → Word × Effect
  | .gather live now due =>
    if live && early now due then
      let (w', won) := settle w .sent
      (w', if won then .dispatch else .skip)
    else (w, .skip)
  | .classify =>
    let (w', won) := settle w .givenUp
    (w', if !won && (match w' with | .sent => true | _ => false)
          then .ambiguous else .unsent)

theorem deadline (w : Word) (live : Bool) (now due : Nat) (late : due ≤ now) :
    step w (.gather live now (some due)) = (w, .skip) := by
  rw [step, early]
  rw [if_neg (Nat.not_lt_of_ge late)]
  cases live <;> rfl

theorem closed (w : Word) (now : Nat) (due : Option Nat) :
    step w (.gather false now due) = (w, .skip) := rfl

theorem inTime (now due : Nat) (before : now < due) :
    step .waiting (.gather true now (some due)) = (.sent, .dispatch) := by
  rw [step, early]
  rw [if_pos before]
  rfl

def add (n : Nat) : Effect → Nat
  | .dispatch => n + 1
  | _ => n

def sent : Word → Nat
  | .sent => 1
  | _ => 0

def run (w : Word) (count : Nat) : List Event → Word × Nat
  | [] => (w, count)
  | e :: rest => run (step w e).1 (add count (step w e).2) rest

theorem oneStep (w : Word) (e : Event) :
    add (sent w) (step w e).2 = sent (step w e).1 := by
  cases e with
  | gather live now due =>
    rw [step]
    cases live && early now due <;> cases w <;> rfl
  | classify => cases w <;> rfl

theorem count (w : Word) (es : List Event) :
    (run w (sent w) es).2 = sent (run w (sent w) es).1 := by
  induction es generalizing w with
  | nil => rfl
  | cons e es ih => rw [run, oneStep, ih]

theorem atMostOnce (es : List Event) : (run .waiting 0 es).2 ≤ 1 := by
  change (run .waiting (sent .waiting) es).2 ≤ 1
  rw [count]
  cases (run .waiting (sent .waiting) es).1 <;> decide

-- Neither a second dispatch attempt nor another observer can change the
-- winning byte. This also covers events between a failed CAS and the load.
theorem finalWord (es : List Event) (n : Nat) :
    run .givenUp n es = (.givenUp, n) ∧ run .sent n es = (.sent, n) := by
  induction es with
  | nil => exact ⟨rfl, rfl⟩
  | cons e es ih =>
    cases e with
    | classify => exact ih
    | gather live now due =>
      rw [run, run]
      rw [step, step]
      cases live && early now due <;> exact ih

-- Classify a lost answer after an arbitrary prefix, then allow any suffix.
-- A definite refusal rules out even a later, otherwise timely gather.
theorem classification (events later : List Event) :
    let p := run .waiting 0 events
    let c := step p.1 .classify
    (c.2 = .unsent ∧ p.2 = 0 ∧ run c.1 p.2 later = (.givenUp, 0)) ∨
    (c.2 = .ambiguous ∧ p.2 = 1 ∧ run c.1 p.2 later = (.sent, 1)) := by
  have eq : (run .waiting 0 events).2 = sent (run .waiting 0 events).1 :=
    count .waiting events
  dsimp only
  rw [eq]
  cases (run .waiting 0 events).1 with
  | sent => exact .inr ⟨rfl, rfl, (finalWord later 1).2⟩
  | waiting | givenUp => exact .inl ⟨rfl, rfl, (finalWord later 0).1⟩

#print axioms deadline
#print axioms closed
#print axioms inTime
#print axioms oneStep
#print axioms count
#print axioms atMostOnce
#print axioms finalWord
#print axioms classification
end Redis.CatalogTicket
