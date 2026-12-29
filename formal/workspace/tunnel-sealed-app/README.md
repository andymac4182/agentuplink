# Invitation binding lifetime

Lean proves that a possibly sent opening retains its binding, retention is
permanent, and settling an unsent opening reverses its own count increment.
Kani compiles the app owner's production transition and checks every count
for which a new opening can be represented, together with all later outcomes.
A settlement in the harness belongs to an opening that was started.

These checks cover the binding transition. The app's existing tests cover
the owner and gateway paths that start and settle openings.
