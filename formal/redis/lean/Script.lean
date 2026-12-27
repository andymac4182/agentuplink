/- One prepared-script call after submitting EVALSHA. Only the first credible
   top-level NOSCRIPT can cause another submission. The driver or Redis may
   supply no answer at all. -/
namespace Redis.Script

inductive Result | miss | otherReply | unsent | unknown
inductive Stage | hash | source | done
inductive Action | sendSource | stop | ignore

def step : Stage → Result → Stage × Action
  | .hash, .miss => (.source, .sendSource)
  | .done, _ => (.done, .ignore)
  | _, _ => (.done, .stop)

def retries (p : Stage) : List Result → Nat
  | [] => 0
  | r :: rest =>
    let (next, act) := step p r
    let n := retries next rest
    match act with
    | .sendSource => n + 1
    | _ => n

theorem doneSilent (rs : List Result) : retries .done rs = 0 := by
  induction rs with
  | nil => rfl
  | cons r _ ih => cases r <;> exact ih

theorem sourceOnce (rs : List Result) : retries .source rs = 0 := by
  cases rs with
  | nil => rfl
  | cons r rest => cases r <;> exact doneSilent rest

theorem exactFallback (r : Result) (rs : List Result) :
    retries .hash (r :: rs) = (match r with | .miss => 1 | _ => 0) := by
  cases r with
  | miss => exact congrArg Nat.succ (sourceOnce rs)
  | otherReply | unsent | unknown => exact doneSilent rs

theorem neverRetryUnknown (p : Stage) (rs : List Result) :
    retries p (.unknown :: rs) = 0 := by
  cases p <;> exact doneSilent rs

example : retries .hash [.miss, .miss, .unknown, .miss] = 1 := rfl
example : retries .hash [.unknown, .miss] = 0 := rfl

#print axioms doneSilent
#print axioms sourceOnce
#print axioms exactFallback
#print axioms neverRetryUnknown
end Redis.Script
