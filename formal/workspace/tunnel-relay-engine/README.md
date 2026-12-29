# Early HTTP/1.1 refusal drain

Lean proves that a drain requires a known length and no expectation of
an intermediate response. It proves that frame accounting preserves the
byte cap, including when the previous frame used the remaining allowance.
Kani compiles the relay's admission and accounting functions and checks
every declared and accumulated length, including machine overflow.

The HTTP fixture tests check the caller's status and protocol conditions,
the 100 ms deadline and the response received over a real HTTP/1.1 socket.
The production proxy acceptance gate checks that the refused upload
does not reach its configured backend.
