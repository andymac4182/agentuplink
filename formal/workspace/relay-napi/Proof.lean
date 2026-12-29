import Std

namespace RelayNapi

inductive RequestVersion where
  | http10
  | http11
  | http2
  deriving DecidableEq

def fromNode (reported : Option String) : RequestVersion :=
  if reported = some "2.0" then .http2
  else if reported = some "1.0" then .http10
  else .http11

theorem node_http2_is_preserved : fromNode (some "2.0") = .http2 := by
  rfl

theorem node_http10_is_preserved : fromNode (some "1.0") = .http10 := by
  rfl

theorem node_http11_is_defaulted : fromNode (some "1.1") = .http11 := by
  rfl

theorem absent_or_other_version_uses_http11 (reported : Option String)
    (not_http2 : reported ≠ some "2.0") (not_http10 : reported ≠ some "1.0") :
    fromNode reported = .http11 := by
  simp [fromNode, not_http2, not_http10]

end RelayNapi
