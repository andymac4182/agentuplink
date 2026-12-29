# Backend response framing

Lean proves that a declared length requires a complete identity body and that a
chunk fits only when the received bytes include both separator bytes. Kani
compiles the two production length checks and exhausts the native integer
inputs, including overflow, truncation and exact boundaries.

These are bounds used by the device before classifying a backend response.
The existing HTTP fixture and parser tests exercise headers, separator contents,
terminal chunks and outcome reporting through the complete code path.
