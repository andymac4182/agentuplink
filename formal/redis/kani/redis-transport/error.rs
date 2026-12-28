use super::*;
use crate::words::Gone;

#[kani::proof]
#[kani::unwind(3)]
fn transport_lost_reply() {
    let sent = Gone::new();
    // A kept caller must lose the previous submission's marker on hand_over.
    if kani::any() {
        assert!(sent.set());
    }
    sent.reset();
    let committed: bool = kani::any();
    if committed {
        assert!(sent.set());
    }
    let why = if kani::any() {
        Kind::Closed
    } else {
        Kind::TimedOut
    };
    let lost = if sent.get() {
        Error::unanswered(why)
    } else {
        Error::unsent(why, Stage::Queue)
    };
    assert!(
        (lost.sent() == Sent::Unknown) == committed,
        "dispatch ambiguity lost"
    );
    assert!((lost.sent() == Sent::No) != committed);
    assert!(
        !lost.is_noscript(),
        "lost reply cannot authorize script fallback"
    );
    kani::cover!(committed && lost.timed_out(), "timeout after dispatch");
    kani::cover!(!committed && !lost.timed_out(), "closed while queued");
}

// A complete top-level server error may authorize source fallback. The
// last byte distinguishes a cache miss from a different application error.
#[kani::proof]
#[kani::unwind(10)]
fn transport_script_code() {
    let miss: bool = kani::any();
    let text = if miss { b"NOSCRIPT" } else { b"NOSCRIPX" };
    let reply = Error::answered(ErrorLine::new(text));
    assert!(reply.sent() == Sent::Answered);
    assert!(reply.is_noscript() == miss, "unexpected source fallback");
    kani::cover!(miss, "server cache miss");
    kani::cover!(!miss, "near miss");
}
