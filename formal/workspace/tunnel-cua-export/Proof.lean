import Std

namespace CuaVerdict

inductive Health where
  | notStarted | started | working | unhealthy | exited
  deriving DecidableEq

def permitsDispatch : Health → Bool
  | .working => true
  | _ => false

def running : Health → Bool
  | .started | .working | .unhealthy => true
  | _ => false

theorem dispatch_requires_working (health : Health) :
    permitsDispatch health = true ↔ health = .working := by
  cases health <;> decide

theorem dispatch_requires_running (health : Health)
    (permitted : permitsDispatch health = true) : running health = true := by
  rw [(dispatch_requires_working health).mp permitted]
  rfl

theorem lifecycle_alone_cannot_permit_dispatch :
    running .started = true ∧ permitsDispatch .started = false ∧
    running .unhealthy = true ∧ permitsDispatch .unhealthy = false := by
  decide

end CuaVerdict
