//! Small production rules shared with the ACP fixture's formal suite.

use std::io::{Error, ErrorKind, Write};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IdentifierKind {
    String,
    Other,
}

/// Prefix a JSON-RPC identifier with its JSON type before it enters the
/// permission waiter table.
#[must_use]
pub(crate) const fn identifier_prefix(kind: IdentifierKind) -> &'static str {
    match kind {
        IdentifierKind::String => "s:",
        IdentifierKind::Other => "n:",
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StopReason {
    Cancelled,
    Refusal,
    EndTurn,
}

impl StopReason {
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::Refusal => "refusal",
            Self::EndTurn => "end_turn",
        }
    }
}

/// Classify the final ACP v1 stop reason from the outcome the agent actually
/// received. Cancellation takes precedence over an option identifier.
#[must_use]
pub(crate) const fn permission_stop_reason(cancelled: bool, rejected_option: bool) -> StopReason {
    if cancelled {
        StopReason::Cancelled
    } else if rejected_option {
        StopReason::Refusal
    } else {
        StopReason::EndTurn
    }
}

/// A fixture ledger name occupies one complete record and cannot inject a
/// second line. UTF-8 continuation bytes cannot equal either ASCII newline
/// byte, so checking the string's bytes is equivalent to checking its chars.
#[must_use]
pub(crate) fn marker_name_bytes_valid(bytes: &[u8]) -> bool {
    !bytes.is_empty() && !bytes.contains(&b'\r') && !bytes.contains(&b'\n')
}

/// Append one indivisible ledger record. A name cannot create a second line
/// or an empty record, and the name plus delimiter are passed to the writer in
/// one call so concurrent fixture prompts cannot merge partial records.
pub(crate) fn append_marker(writer: &mut impl Write, name: &str) -> std::io::Result<()> {
    if !marker_name_bytes_valid(name.as_bytes()) {
        return Err(Error::from(ErrorKind::InvalidInput));
    }
    let mut line = Vec::with_capacity(name.len() + 1);
    line.extend_from_slice(name.as_bytes());
    line.push(b'\n');
    let written = writer.write(&line)?;
    if written != line.len() {
        return Err(Error::from(ErrorKind::WriteZero));
    }
    Ok(())
}
