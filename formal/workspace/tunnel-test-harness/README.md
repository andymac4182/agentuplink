# Held-response head bounds

Lean proves that one more byte is read only before the terminator and
strictly below the cap. Kani compiles the decision used by the HTTP/1
fixture and exhausts native byte counts and both terminator states. It
checks exact-cap completion and refusal of a full unterminated head.

The harness feeds the observed CRLF terminator into the decision and reads
one byte per step so the following response is left for its own read.
Real socket gates exercise the fixture with the relay.
