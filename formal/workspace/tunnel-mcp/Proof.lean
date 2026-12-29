import Std

namespace McpLimits

def maxRequest : Nat := 16 * 1024 * 1024
def maxJsonResponse : Nat := 64 * 1024 * 1024
def maxSseResponse : Nat := 1024 * 1024 * 1024

def valid (request jsonResponse sseResponse : Nat) : Prop :=
  0 < request ∧ request ≤ maxRequest ∧
  0 < jsonResponse ∧ jsonResponse ≤ maxJsonResponse ∧
  0 < sseResponse ∧ sseResponse ≤ maxSseResponse ∧
  jsonResponse ≤ sseResponse

def accepts (request jsonResponse sseResponse : Nat) : Bool :=
  decide (0 < request) && decide (request ≤ maxRequest) &&
  decide (0 < jsonResponse) && decide (jsonResponse ≤ maxJsonResponse) &&
  decide (0 < sseResponse) && decide (sseResponse ≤ maxSseResponse) &&
  decide (jsonResponse ≤ sseResponse)

theorem accepts_iff_valid (request jsonResponse sseResponse : Nat) :
    accepts request jsonResponse sseResponse = true ↔
      valid request jsonResponse sseResponse := by
  simp [accepts, valid, and_assoc]

theorem accepted_json_response_does_not_exceed_sse
    (request jsonResponse sseResponse : Nat)
    (accepted : accepts request jsonResponse sseResponse = true) :
    jsonResponse ≤ sseResponse := by
  exact (accepts_iff_valid request jsonResponse sseResponse).mp accepted |>.2.2.2.2.2.2

theorem zero_request_limit_is_invalid (jsonResponse sseResponse : Nat) :
    ¬ valid 0 jsonResponse sseResponse := by
  simp [valid]

end McpLimits
