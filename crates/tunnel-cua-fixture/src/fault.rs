//! Synthetic command faults and their dispatch boundary.

/// A pathological behaviour the fixture can be told to perform for one
/// command name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    /// Behave correctly.
    None,
    /// Record the ledger entry, then answer 200 with framed `success: false`.
    /// The trap: a classifier reading the status calls this a success.
    SuccessFalse,
    /// Record the ledger entry, then answer 200 with a `data: ` prefix and no
    /// terminator. The command **was** dispatched; the answer is lost.
    TruncateAfterLedger,
    /// Record the ledger entry, then close the connection with no response at
    /// all. Dispatched, and the outcome is unknown.
    DropAfterLedger,
    /// Answer a pre-dispatch `HTTPException` — a real 400 or 401 with **no**
    /// `data:` framing — and record **nothing**. Never dispatched.
    PreDispatchRejection { status: u16 },
    /// Answer 503, as `UNAVAILABLE_WITHOUT_CONTAINER_NAME` does, and record
    /// nothing. Deliberately unavailable, never dispatched.
    Unavailable,
    /// Record the ledger entry, then answer 200 with a framed payload that has
    /// **no `success` member at all**. Absent is not true.
    SuccessAbsent,
    /// Record the ledger entry, then **answer nothing and hold the connection
    /// open** until [`HANG_LIFETIME`] expires.
    ///
    /// The hung backend a supervisor exists to restart. It is deliberately
    /// different from [`Fault::DropAfterLedger`]: that one ends the exchange
    /// itself, so the outcome is decided before any supervisor could act. This
    /// one leaves the exchange outstanding, so a restart is what ends it, and
    /// the effect the backend already performed is recorded in the journal
    /// before the restart happens. That ordering is the whole point — a fault
    /// injected before the ledger entry would make "the effect happened once"
    /// unmeasurable.
    ///
    /// The lifetime is bounded so a fixture process that nobody restarts still
    /// exits: an unbounded hang would leave a process behind on every failed
    /// test run.
    HangAfterLedger,
    /// Record the ledger entry, then answer 200 with a framed payload that
    /// **looks like a successful capture** but whose `success` is `false` —
    /// the `{"success": True, **result}` shape the pin records, after the
    /// merge.
    ///
    /// **This cannot be byte-distinct from [`Fault::SuccessFalse`] in the way
    /// that matters, and the first review was right to say so.** The envelope
    /// merge happens inside the *server*: by the time anything reaches a
    /// socket there is exactly one `success` member, and a client cannot tell
    /// an overriding handler result from a plain failure. That is the whole
    /// hazard — there is no wire signal to key on — so the fault differs in
    /// the only way it can, by carrying a success-shaped payload (`image`,
    /// dimensions, no `error`) instead of an error string. What the test
    /// built on it shows is narrower than "the override is detected": it is
    /// that a payload which reads as a success in every other respect is still
    /// classified as a failure on the strength of `success` alone.
    ResultOverridesEnvelope,
}

impl Fault {
    /// One word per fault: the variant in the low byte, and the status of a
    /// [`Fault::PreDispatchRejection`] above it. Zero is [`Fault::None`], so a
    /// freshly zeroed table behaves correctly.
    pub(crate) fn encode(self) -> u32 {
        match self {
            Self::None => 0,
            Self::SuccessFalse => 1,
            Self::TruncateAfterLedger => 2,
            Self::DropAfterLedger => 3,
            Self::PreDispatchRejection { status } => 4 | (u32::from(status) << 8),
            Self::Unavailable => 5,
            Self::SuccessAbsent => 6,
            Self::HangAfterLedger => 7,
            Self::ResultOverridesEnvelope => 8,
        }
    }

    pub(crate) fn decode(word: u32) -> Self {
        match word & 0xFF {
            1 => Self::SuccessFalse,
            2 => Self::TruncateAfterLedger,
            3 => Self::DropAfterLedger,
            4 => Self::PreDispatchRejection {
                status: u16::try_from(word >> 8).unwrap_or(u16::MAX),
            },
            5 => Self::Unavailable,
            6 => Self::SuccessAbsent,
            7 => Self::HangAfterLedger,
            8 => Self::ResultOverridesEnvelope,
            _ => Self::None,
        }
    }

    /// A status exists only for the two faults returned before the fixture
    /// records its authoritative ledger entry.
    #[must_use]
    pub(crate) const fn rejection_status(self) -> Option<u16> {
        match self {
            Self::PreDispatchRejection { status } => Some(status),
            Self::Unavailable => Some(503),
            _ => None,
        }
    }
}
