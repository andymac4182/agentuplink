//! Bounded idempotency within one validated control attempt.
//!
//! The caller first authenticates the session and validates the attempt identity,
//! then journals the canonical encoded control message before applying effects.
//! Check the current phase only for a new message: an identical retained retry
//! may legitimately arrive after its original transition advanced the phase.
//! Entries are never evicted while the attempt is live. The entire journal
//! expires at its original deadline; runtime attempt tombstones must reject
//! late traffic before constructing a new journal. This is transport state,
//! not durable application idempotency.

use std::{borrow::Cow, collections::BTreeMap, fmt};

use bytes::Bytes;

use sha2::{Digest, Sha256};

use crate::control::{
    ControlError, ControlMessage, MAX_CONTROL_MESSAGE_BYTES, MAX_IDENTIFIER_BYTES,
};

// Charge stored values plus conservative per-entry tree bookkeeping. The
// independent entry cap also bounds allocator/node overhead.
const ENTRY_OVERHEAD: usize = size_of::<Entry>() + size_of::<String>() + 64;
// Responses are retained as an ordered prefix. Include the record and owned
// string/vector bookkeeping so a zero-byte response still consumes bounded
// journal capacity; the identifier length is charged separately below.
const RESPONSE_OVERHEAD: usize = size_of::<ResponseRecord>() + 32;
pub const MAX_JOURNAL_ENTRIES: usize = 128;
pub const MAX_JOURNAL_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    New,
    PendingDuplicate,
    CompletedDuplicate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JournalError {
    InvalidLimits,
    Expired,
    ClockReversed,
    InvalidIdentifier,
    OversizedMessage,
    Capacity,
    ConflictingMessage,
    MissingMessage,
    ConflictingResponse,
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLimits => "invalid control journal limits",
            Self::Expired => "control attempt retention expired",
            Self::ClockReversed => "control journal monotonic clock reversed",
            Self::InvalidIdentifier => "invalid control message identifier",
            Self::OversizedMessage => "control message exceeds journal wire bound",
            Self::Capacity => "control journal capacity exhausted",
            Self::ConflictingMessage => "control message identifier reused with different content",
            Self::MissingMessage => "control response has no journaled request",
            Self::ConflictingResponse => "control request already has a different response",
        })
    }
}

impl std::error::Error for JournalError {}

/// Identity of canonical control bytes. Keep the encoded length for
/// journals whose admission budget charges the entire wire request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestFingerprint {
    digest: [u8; 32],
    encoded_len: usize,
}

impl RequestFingerprint {
    /// Apply the same validation and length limit as the control encoder.
    /// Serialize directly into the journal's digest writer.
    pub fn new(message: &ControlMessage, maximum: usize) -> Result<Self, ControlError> {
        message.validate_with_roster_limit(maximum)?;
        let (digest, encoded_len) = fingerprint_json(message)?;
        message.check_encoded_len(encoded_len)?;
        Ok(Self {
            digest,
            encoded_len,
        })
    }

    /// Fingerprint already encoded bytes. This does not validate a message.
    #[must_use]
    pub fn from_encoded(bytes: &[u8]) -> Self {
        Self {
            digest: Sha256::digest(bytes).into(),
            encoded_len: bytes.len(),
        }
    }

    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        self.encoded_len
    }
}

/// Canonical request identity bound to a validated message. The fields
/// stay private so a caller cannot pair a digest with another message ID.
pub struct CanonicalRequest<'a> {
    id: &'a str,
    fingerprint: [u8; 32],
}

impl<'a> CanonicalRequest<'a> {
    /// Apply the wire codec's validation and byte limits before a journal
    /// is opened or changed. Use the roster limit negotiated for the session.
    pub fn new(message: &'a ControlMessage, maximum: usize) -> Result<Self, ControlError> {
        let identity = RequestFingerprint::new(message, maximum)?;
        Ok(Self {
            id: message.idempotency_key(),
            fingerprint: identity.digest,
        })
    }
}

/// Serialize using the wire codec's compact JSON representation. Count
/// every byte, including quoting and escapes, without keeping a second
/// encoded roster in memory.
pub(crate) fn fingerprint_json(
    value: &impl serde::Serialize,
) -> Result<([u8; 32], usize), ControlError> {
    #[derive(Default)]
    struct DigestWriter {
        hash: Sha256,
        len: usize,
    }
    impl std::io::Write for DigestWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.hash.update(bytes);
            self.len += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut output = DigestWriter::default();
    serde_json::to_writer(&mut output, value).map_err(ControlError::Json)?;
    Ok((output.hash.finalize().into(), output.len))
}

struct Entry {
    fingerprint: [u8; 32],
    responses: Vec<ResponseRecord>,
}

struct ResponseRecord {
    response_id: Box<str>,
    bytes: Bytes,
}

/// One attempt's immutable-deadline journal. Debug intentionally omits content.
pub struct ControlJournal {
    entries: BTreeMap<String, Entry>,
    max_entries: usize,
    max_bytes: usize,
    used_bytes: usize,
    response_items: usize,
    last_now: u64,
    deadline: u64,
}

impl fmt::Debug for ControlJournal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlJournal")
            .field("entries", &self.entries.len())
            .field("used_bytes", &self.used_bytes)
            .field("deadline", &self.deadline)
            .finish()
    }
}

impl ControlJournal {
    /// Ticks use the runtime's monotonic clock and must have one common unit.
    pub fn new(
        max_entries: usize,
        max_bytes: usize,
        now: u64,
        deadline: u64,
    ) -> Result<Self, JournalError> {
        if max_entries == 0
            || max_entries > MAX_JOURNAL_ENTRIES
            || !(ENTRY_OVERHEAD..=MAX_JOURNAL_BYTES).contains(&max_bytes)
            || deadline <= now
        {
            return Err(JournalError::InvalidLimits);
        }
        Ok(Self {
            entries: BTreeMap::new(),
            max_entries,
            max_bytes,
            used_bytes: 0,
            response_items: 0,
            last_now: now,
            deadline,
        })
    }

    fn check_time(&mut self, now: u64) -> Result<(), JournalError> {
        if now < self.last_now {
            return Err(JournalError::ClockReversed);
        }
        self.last_now = now;
        if now >= self.deadline {
            return Err(JournalError::Expired);
        }
        Ok(())
    }

    /// `canonical` includes the complete validated envelope, including identity.
    pub fn observe(
        &mut self,
        message_id: &str,
        canonical: &[u8],
        now: u64,
    ) -> Result<Observation, JournalError> {
        self.check_time(now)?;
        if message_id.is_empty() || message_id.len() > MAX_IDENTIFIER_BYTES {
            return Err(JournalError::InvalidIdentifier);
        }
        if canonical.is_empty() || canonical.len() > MAX_CONTROL_MESSAGE_BYTES {
            return Err(JournalError::OversizedMessage);
        }
        self.observe_fingerprint(
            message_id,
            RequestFingerprint::from_encoded(canonical).digest,
        )
    }

    /// Observe a typed, validated envelope without staging a wire buffer.
    /// The byte and typed paths share duplicate and capacity decisions.
    pub fn observe_request(
        &mut self,
        request: CanonicalRequest<'_>,
        now: u64,
    ) -> Result<Observation, JournalError> {
        self.check_time(now)?;
        self.observe_fingerprint(request.id, request.fingerprint)
    }

    fn observe_fingerprint(
        &mut self,
        message_id: &str,
        fingerprint: [u8; 32],
    ) -> Result<Observation, JournalError> {
        if let Some(entry) = self.entries.get(message_id) {
            if entry.fingerprint != fingerprint {
                return Err(JournalError::ConflictingMessage);
            }
            return Ok(if entry.responses.is_empty() {
                Observation::PendingDuplicate
            } else {
                Observation::CompletedDuplicate
            });
        }
        let charge = ENTRY_OVERHEAD + message_id.len();
        if self.entries.len() >= self.max_entries || charge > self.max_bytes - self.used_bytes {
            return Err(JournalError::Capacity);
        }
        self.entries.insert(
            message_id.to_owned(),
            Entry {
                fingerprint,
                responses: Vec::new(),
            },
        );
        self.used_bytes += charge;
        Ok(Observation::New)
    }

    /// Record a bounded encoded reply before sending it. An empty reply records
    /// a completed transition that deliberately has no response message.
    ///
    /// This is the legacy one-shot completion operation. Progressive phase
    /// replies for one request belong in [`Self::append_response`], which keeps
    /// the complete response prefix available for replay.
    pub fn complete(
        &mut self,
        message_id: &str,
        response: &[u8],
        now: u64,
    ) -> Result<(), JournalError> {
        self.record_completion(message_id, Cow::Borrowed(response), now)
            .map(|_| ())
    }

    /// End a one-way transition if its handler did not produce a reply.
    /// A pre-existing reply already passed the deadline check when it was
    /// committed. Returning from that handler must neither read its contents
    /// nor attempt a second completion after the deadline.
    pub fn complete_unanswered(&mut self, message_id: &str, now: u64) -> Result<(), JournalError> {
        if self
            .entries
            .get(message_id)
            .is_some_and(|entry| !entry.responses.is_empty())
        {
            return Ok(());
        }
        self.complete(message_id, &[], now)
    }

    /// Store a freshly encoded reply and share its exact bytes with the
    /// writer. Accept a vector rather than a shared slice so a short reply
    /// cannot retain an uncharged parent allocation.
    pub fn complete_owned(
        &mut self,
        message_id: &str,
        response: Vec<u8>,
        now: u64,
    ) -> Result<Bytes, JournalError> {
        self.record_completion(message_id, Cow::Owned(response), now)
            .cloned()
    }

    fn record_completion(
        &mut self,
        message_id: &str,
        response: Cow<'_, [u8]>,
        now: u64,
    ) -> Result<&Bytes, JournalError> {
        self.check_time(now)?;
        if response.len() > MAX_CONTROL_MESSAGE_BYTES {
            return Err(JournalError::OversizedMessage);
        }
        let entry = self
            .entries
            .get_mut(message_id)
            .ok_or(JournalError::MissingMessage)?;
        if entry.responses.is_empty() {
            let charge = RESPONSE_OVERHEAD
                .checked_add(response.len())
                .ok_or(JournalError::Capacity)?;
            if self.response_items >= self.max_entries || charge > self.max_bytes - self.used_bytes
            {
                return Err(JournalError::Capacity);
            }
            // A one-shot response needs only one slot. Discard any unused
            // growth capacity in the encoder before charging the wire length.
            entry.responses = vec![ResponseRecord {
                response_id: Box::default(),
                bytes: Bytes::from(response.into_owned().into_boxed_slice()),
            }];
            self.used_bytes += charge;
            self.response_items += 1;
        } else {
            let previous = &entry.responses[0];
            if !previous.response_id.is_empty() || previous.bytes.as_ref() != response.as_ref() {
                return Err(JournalError::ConflictingResponse);
            }
        }
        Ok(&entry.responses[0].bytes)
    }

    /// Append one progressive encoded reply for a request.
    ///
    /// A request may move from pending to completed with its first appended
    /// response. Later phase replies append to the same ordered prefix. The
    /// response identifier is the stable message ID of that reply: repeating
    /// an identifier with identical bytes is idempotent, while reusing it for
    /// different bytes is rejected. The total number of retained response
    /// items shares the journal's bounded item limit, and response identifiers
    /// count toward the immutable byte budget even for empty response bodies.
    pub fn append_response(
        &mut self,
        message_id: &str,
        response_id: &str,
        response: &[u8],
        now: u64,
    ) -> Result<(), JournalError> {
        self.append_record(
            message_id,
            response_id,
            response,
            Bytes::copy_from_slice,
            now,
        )
    }

    /// Journal the bytes of an already reserved write. On first insertion,
    /// both owners share one compact allocation. A shared slice or a vector
    /// with spare capacity cannot pin extra storage in the journal. An
    /// error leaves the writer's bytes intact, including on expiry.
    pub fn append_shared_response(
        &mut self,
        message_id: &str,
        response_id: &str,
        response: &mut Bytes,
        now: u64,
    ) -> Result<(), JournalError> {
        self.append_record(
            message_id,
            response_id,
            response,
            |writer| {
                let owned = Vec::from(std::mem::take(writer));
                *writer = Bytes::from(owned.into_boxed_slice());
                writer.clone()
            },
            now,
        )
    }

    fn append_record<R: AsRef<[u8]>>(
        &mut self,
        message_id: &str,
        response_id: &str,
        response: R,
        store: impl FnOnce(R) -> Bytes,
        now: u64,
    ) -> Result<(), JournalError> {
        self.check_time(now)?;
        let data = response.as_ref();
        if response_id.is_empty() || response_id.len() > MAX_IDENTIFIER_BYTES {
            return Err(JournalError::InvalidIdentifier);
        }
        if data.len() > MAX_CONTROL_MESSAGE_BYTES {
            return Err(JournalError::OversizedMessage);
        }
        let entry = self
            .entries
            .get_mut(message_id)
            .ok_or(JournalError::MissingMessage)?;
        if let Some(previous) = entry
            .responses
            .iter()
            .find(|previous| previous.response_id.as_ref() == response_id)
        {
            return if previous.bytes == data {
                Ok(())
            } else {
                Err(JournalError::ConflictingResponse)
            };
        }
        let charge = RESPONSE_OVERHEAD
            .checked_add(response_id.len())
            .and_then(|charge| charge.checked_add(data.len()))
            .ok_or(JournalError::Capacity)?;
        if self.response_items >= self.max_entries || charge > self.max_bytes - self.used_bytes {
            return Err(JournalError::Capacity);
        }
        entry.responses.push(ResponseRecord {
            response_id: response_id.into(),
            bytes: store(response),
        });
        self.used_bytes += charge;
        self.response_items += 1;
        Ok(())
    }

    /// Borrow the response so retransmission does not allocate a second cache.
    pub fn response(&mut self, message_id: &str, now: u64) -> Result<Option<&[u8]>, JournalError> {
        Ok(self.response_bytes(message_id, now)?.map(Bytes::as_ref))
    }

    /// A writer may clone the handle and retain the immutable encoding
    /// without borrowing the journal across queue admission.
    pub fn response_bytes(
        &mut self,
        message_id: &str,
        now: u64,
    ) -> Result<Option<&Bytes>, JournalError> {
        self.check_time(now)?;
        Ok(self
            .entries
            .get(message_id)
            .ok_or(JournalError::MissingMessage)?
            .responses
            .first()
            .map(|response| &response.bytes))
    }

    /// Visit the retained prefix directly in publication order. A pending
    /// entry yields an empty iterator, a one-way completion one empty slice.
    pub fn response_slices(
        &mut self,
        message_id: &str,
        now: u64,
    ) -> Result<impl ExactSizeIterator<Item = &[u8]>, JournalError> {
        Ok(self.response_handles(message_id, now)?.map(Bytes::as_ref))
    }

    /// A queued retransmission may outlive the borrow, or the attempt itself.
    /// Clone the byte handles in publication order, retaining only the exact
    /// journal encodings. The writer still accounts for every queued byte.
    pub fn response_handles(
        &mut self,
        message_id: &str,
        now: u64,
    ) -> Result<impl ExactSizeIterator<Item = &Bytes>, JournalError> {
        self.check_time(now)?;
        let entry = self
            .entries
            .get(message_id)
            .ok_or(JournalError::MissingMessage)?;
        Ok(entry.responses.iter().map(|response| &response.bytes))
    }

    /// Borrow all retained replies in their append order for prefix replay.
    /// The returned prefix is bounded by the journal's total response-item and
    /// byte limits; no response is evicted while the attempt is live.
    pub fn responses(
        &mut self,
        message_id: &str,
        now: u64,
    ) -> Result<Option<Vec<&[u8]>>, JournalError> {
        let replies = self.response_slices(message_id, now)?;
        Ok((replies.len() != 0).then(|| replies.collect()))
    }

    #[must_use]
    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_fingerprint_matches_validated_wire_bytes_and_length() {
        use crate::control::{MAX_LIST_ENTRIES, MAX_METADATA_VALUE_BYTES, Open, encode_control};
        let mut open = Open::new(
            "open-1",
            "session",
            1,
            1,
            "operation",
            "echo",
            "echo_stream",
            1024,
            1024,
        );
        let fingerprint = |open: &Open| {
            let message = ControlMessage::Open(open.clone());
            let encoded = encode_control(&message).unwrap();
            let typed = RequestFingerprint::new(&message, MAX_LIST_ENTRIES).unwrap();
            assert_eq!(typed.encoded_len(), encoded.len());
            assert_eq!(typed, RequestFingerprint::from_encoded(&encoded));
            typed
        };
        let empty = fingerprint(&open);
        open.metadata.insert(
            "resource".into(),
            "a\\b\"".repeat(MAX_METADATA_VALUE_BYTES / 4),
        );
        let escaped = fingerprint(&open);
        assert_ne!(empty, escaped);
        open.metadata
            .get_mut("resource")
            .unwrap()
            .replace_range(0..1, "z");
        let changed = fingerprint(&open);
        assert_eq!(changed.encoded_len(), escaped.encoded_len());
        assert_ne!(changed, escaped);
        open.metadata.get_mut("resource").unwrap().push('x');
        let invalid = ControlMessage::Open(open);
        assert!(encode_control(&invalid).is_err());
        assert!(RequestFingerprint::new(&invalid, MAX_LIST_ENTRIES).is_err());
    }

    #[test]
    fn duplicate_requests_never_become_new_and_conflicts_preserve_reply() {
        let mut journal = ControlJournal::new(2, 1024, 0, 20).unwrap();
        assert_eq!(journal.observe("id", b"prepare", 1), Ok(Observation::New));
        assert_eq!(
            journal.observe("id", b"prepare", 2),
            Ok(Observation::PendingDuplicate)
        );
        journal.complete("id", b"prepared", 3).unwrap();
        let bytes = journal.used_bytes();
        assert_eq!(
            journal.observe("id", b"prepare", 4),
            Ok(Observation::CompletedDuplicate)
        );
        assert_eq!(
            journal.observe("id", b"commit", 5),
            Err(JournalError::ConflictingMessage)
        );
        assert_eq!(
            journal.complete("id", b"changed", 6),
            Err(JournalError::ConflictingResponse)
        );
        journal.complete("id", b"prepared", 7).unwrap();
        assert_eq!(
            journal.response("id", 8).unwrap(),
            Some(b"prepared".as_slice())
        );
        assert_eq!(journal.used_bytes(), bytes);
    }

    #[test]
    fn owned_completions_share_exact_bytes_and_keep_the_first_reply_and_deadline() {
        let mut journal = ControlJournal::new(2, 4096, 0, 20).unwrap();
        journal.observe("r", b"request", 1).unwrap();
        assert_eq!(journal.response_slices("r", 1).unwrap().len(), 0);
        let bytes = vec![3; 2048];
        let pointer = bytes.as_ptr();
        let written = journal.complete_owned("r", bytes, 2).unwrap();
        assert_eq!(pointer, written.as_ptr());
        let charge = journal.used_bytes();
        assert_eq!(
            journal.response_bytes("r", 3).unwrap().unwrap().as_ptr(),
            pointer
        );
        assert_eq!(
            journal
                .complete_owned("r", vec![3; 2048], 4)
                .unwrap()
                .as_ptr(),
            pointer
        );
        assert_eq!(
            journal.complete_owned("r", vec![4; 2048], 5),
            Err(JournalError::ConflictingResponse)
        );
        assert_eq!(journal.complete("r", &written, 6), Ok(()));
        assert_eq!(journal.used_bytes(), charge);
        assert_eq!(journal.response_bytes("r", 20), Err(JournalError::Expired));
        drop(journal);
        assert_eq!(written.as_ref(), &[3; 2048]);
    }

    #[test]
    fn returning_from_a_handler_only_completes_unanswered_requests() {
        let mut journal = ControlJournal::new(3, 4096, 0, 10).unwrap();
        for request in ["sent", "silent", "late"] {
            journal.observe(request, b"body", 1).unwrap();
        }
        journal.complete("sent", b"reply", 2).unwrap();
        journal.complete_unanswered("silent", 3).unwrap();
        let charge = journal.used_bytes();
        for id in ["sent", "silent"] {
            journal.complete_unanswered(id, 4).unwrap();
        }
        assert_eq!(
            journal.response("sent", 5).unwrap(),
            Some(b"reply".as_slice())
        );
        assert_eq!(journal.response("silent", 5).unwrap(), Some([].as_slice()));
        assert_eq!(journal.complete_unanswered("sent", 10), Ok(()));
        assert_eq!(
            journal.complete_unanswered("late", 10),
            Err(JournalError::Expired)
        );
        assert_eq!(journal.response("sent", 10), Err(JournalError::Expired));
        assert_eq!(journal.used_bytes(), charge);
    }

    #[test]
    fn count_and_byte_caps_do_not_evict_or_mutate_pending_entries() {
        let max_bytes = ENTRY_OVERHEAD + "id".len() + RESPONSE_OVERHEAD + 4;
        let mut journal = ControlJournal::new(1, max_bytes, 0, 20).unwrap();
        journal.observe("id", b"prepare", 1).unwrap();
        assert_eq!(
            journal.observe("next", b"prepare", 2),
            Err(JournalError::Capacity)
        );
        assert_eq!(
            journal.complete("id", b"12345", 3),
            Err(JournalError::Capacity)
        );
        assert_eq!(journal.response("id", 4).unwrap(), None);
        journal.complete("id", b"1234", 5).unwrap();
        assert_eq!(journal.used_bytes(), max_bytes);
        assert_eq!(
            journal.observe("id", b"prepare", 6),
            Ok(Observation::CompletedDuplicate)
        );
    }

    #[test]
    fn progressive_responses_are_ordered_and_replayable() {
        let mut journal = ControlJournal::new(4, 4096, 0, 20).unwrap();
        journal.observe("rotate", b"prepare", 1).unwrap();
        journal
            .append_response("rotate", "frozen", b"frozen", 2)
            .unwrap();
        journal
            .append_response("rotate", "drained", b"drained", 3)
            .unwrap();

        assert_eq!(
            journal.observe("rotate", b"prepare", 4),
            Ok(Observation::CompletedDuplicate)
        );
        assert_eq!(
            journal.response("rotate", 5).unwrap(),
            Some(b"frozen".as_slice())
        );
        assert_eq!(
            journal.responses("rotate", 6).unwrap(),
            Some(vec![b"frozen".as_slice(), b"drained".as_slice()])
        );
    }

    #[test]
    fn progressive_writer_shares_compact_replies_and_keeps_unsent_bytes_on_error() {
        let mut journal = ControlJournal::new(3, 4096, 0, 20).unwrap();
        journal.observe("rotate", b"prepare", 1).unwrap();
        let parent = Bytes::from(vec![7; 64 * 1024]);
        let mut frame = parent.slice(8..88);
        journal
            .append_shared_response("rotate", "frozen", &mut frame, 2)
            .unwrap();
        assert_ne!(frame.as_ptr(), parent[8..].as_ptr());
        assert_eq!(
            frame.as_ptr(),
            journal.response("rotate", 3).unwrap().unwrap().as_ptr()
        );
        let used = journal.used_bytes();
        journal
            .append_shared_response("rotate", "frozen", &mut frame, 4)
            .unwrap();
        assert_eq!(journal.used_bytes(), used);
        let mut conflict = Bytes::from_static(b"different");
        for (now, error) in [
            (5, JournalError::ConflictingResponse),
            (20, JournalError::Expired),
        ] {
            assert_eq!(
                journal.append_shared_response("rotate", "frozen", &mut conflict, now),
                Err(error)
            );
            assert_eq!(conflict.as_ref(), b"different");
            assert_eq!(journal.used_bytes(), used);
        }
        drop(journal);
        let payload = Vec::from(frame);
        assert_eq!(payload, [7; 80]);
        assert_eq!(payload.capacity(), payload.len());
    }

    #[test]
    fn progressive_response_ids_are_idempotent_and_conflicts_are_rejected() {
        let mut journal = ControlJournal::new(4, 4096, 0, 20).unwrap();
        journal.observe("rotate", b"prepare", 1).unwrap();
        journal
            .append_response("rotate", "frozen", b"frozen", 2)
            .unwrap();
        let used_bytes = journal.used_bytes();
        assert_eq!(
            journal.append_response("rotate", "frozen", b"frozen", 3),
            Ok(())
        );
        assert_eq!(journal.used_bytes(), used_bytes);
        assert_eq!(
            journal.append_response("rotate", "frozen", b"changed", 4),
            Err(JournalError::ConflictingResponse)
        );
        journal
            .append_response("rotate", "drained", b"drained", 5)
            .unwrap();
        assert_eq!(
            journal.responses("rotate", 6).unwrap(),
            Some(vec![b"frozen".as_slice(), b"drained".as_slice()])
        );
    }

    #[test]
    fn progressive_response_items_and_identifiers_share_hard_bounds() {
        let mut journal = ControlJournal::new(2, 4096, 0, 20).unwrap();
        journal.observe("rotate", b"prepare", 1).unwrap();
        journal
            .append_response("rotate", "frozen", b"frozen", 2)
            .unwrap();
        journal
            .append_response("rotate", "drained", b"drained", 3)
            .unwrap();
        assert_eq!(
            journal.append_response("rotate", "committed", b"committed", 4),
            Err(JournalError::Capacity)
        );
        assert_eq!(
            journal.append_response("rotate", "", b"empty-id", 5),
            Err(JournalError::InvalidIdentifier)
        );
        assert_eq!(
            journal.append_response(
                "rotate",
                &"x".repeat(MAX_IDENTIFIER_BYTES + 1),
                b"too-long-id",
                6,
            ),
            Err(JournalError::InvalidIdentifier)
        );
        assert_eq!(
            journal.append_response(
                "rotate",
                "oversized",
                &vec![0; MAX_CONTROL_MESSAGE_BYTES + 1],
                7,
            ),
            Err(JournalError::OversizedMessage)
        );
        assert_eq!(
            journal.responses("rotate", 8).unwrap(),
            Some(vec![b"frozen".as_slice(), b"drained".as_slice()])
        );

        let max_bytes = ENTRY_OVERHEAD + "id".len() + RESPONSE_OVERHEAD + 1;
        let mut zero_body = ControlJournal::new(2, max_bytes, 0, 20).unwrap();
        zero_body.observe("id", b"prepare", 1).unwrap();
        zero_body
            .append_response("id", "a", b"", 2)
            .expect("identifier and response bookkeeping fit");
        assert_eq!(
            zero_body.append_response("id", "b", b"", 3),
            Err(JournalError::Capacity)
        );
    }

    #[test]
    fn original_deadline_is_not_extended_by_duplicates_or_responses() {
        let mut journal = ControlJournal::new(2, 1024, 5, 10).unwrap();
        journal.observe("id", b"prepare", 5).unwrap();
        journal.complete("id", b"ready", 9).unwrap();
        assert_eq!(
            journal.observe("id", b"prepare", 10),
            Err(JournalError::Expired)
        );
        assert_eq!(journal.response("id", 11), Err(JournalError::Expired));
        assert_eq!(
            journal.observe("new", b"prepare", 12),
            Err(JournalError::Expired)
        );
        assert_eq!(
            journal.observe("new", b"prepare", 8),
            Err(JournalError::ClockReversed)
        );
    }
}
