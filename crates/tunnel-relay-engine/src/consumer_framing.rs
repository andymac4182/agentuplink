//! Bounded public echo record framing shared by every consumer ingress path.
//!
//! A public echo stream carries length-prefixed records: a four-byte
//! big-endian body length followed by the body.  Three relay code paths parse
//! that framing: the owner-local WebSocket handler, the non-owner ingress that
//! forwards public frames over the length-prefixed peer stream, and the owner
//! side of that peer stream.  They must reach the same bounded decision for
//! every record boundary, so the decision lives here exactly once:
//!
//! * [`ConsumerRecordLimit::admit_input`] bounds how many unconsumed bytes of
//!   the current record plus one incoming frame may exist, before any of the
//!   incoming bytes are copied.
//! * [`ConsumerRecordLimit::admit_prefix`] rejects a length prefix above the
//!   body limit as soon as its four bytes are available, before any buffer is
//!   sized by the attacker-supplied length and before any forwarding.
//!
//! [`ConsumerRecordAssembler`] applies both decisions while buffering complete
//! records for the paths that dispatch them.  [`ConsumerRecordCursor`] applies
//! the same decisions to a pass-through byte stream for the ingress that only
//! forwards, holding back at most three bytes of an incomplete prefix so the
//! decision is always taken on a complete prefix.

use std::cmp::min;

use bytes::{Bytes, BytesMut};

/// Length of the public record prefix.
pub(crate) const RECORD_PREFIX_LEN: usize = 4;

/// Typed rejection of a public record, shared by every ingress path.
///
/// Only sizes are carried: no record bytes are retained for diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConsumerRecordRejection {
    /// A complete length prefix declared more body bytes than the limit.
    DeclaredLengthExceedsLimit { declared: usize, limit: usize },
    /// Unconsumed bytes of the current record plus one incoming frame exceed
    /// one bounded record window.
    InputExceedsLimit {
        buffered: usize,
        incoming: usize,
        limit: usize,
    },
}

impl ConsumerRecordRejection {
    /// Stable payload-free phase label for diagnostics.
    pub(crate) const fn phase(self) -> &'static str {
        match self {
            Self::DeclaredLengthExceedsLimit { .. } => "consumer_record_declared_limit",
            Self::InputExceedsLimit { .. } => "consumer_record_input_limit",
        }
    }
}

/// The single bounded body-limit decision for public echo records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ConsumerRecordLimit {
    max_body: usize,
}

impl ConsumerRecordLimit {
    pub(crate) const fn new(max_body: usize) -> Self {
        Self { max_body }
    }

    /// Largest admissible complete record, prefix included.
    pub(crate) const fn max_record(self) -> usize {
        self.max_body.saturating_add(RECORD_PREFIX_LEN)
    }

    /// Grow from received bytes. Once the prefix is present, cap the last
    /// step at this record's end, including its prefix. If the push also
    /// carries a successor, the ordinary input bound still applies.
    fn joined_capacity(self, previous: &[u8], required: usize, growth: usize) -> usize {
        let max_body = previous
            .first_chunk::<RECORD_PREFIX_LEN>()
            .map(|prefix| u32::from_be_bytes(*prefix) as usize)
            .filter(|&body| {
                body <= self.max_body && required <= body.saturating_add(RECORD_PREFIX_LEN)
            })
            .unwrap_or(self.max_body);
        if growth >= max_body {
            max_body.saturating_add(RECORD_PREFIX_LEN)
        } else {
            growth
        }
    }

    /// Decide whether `incoming` frame bytes may join `buffered` unconsumed
    /// bytes of the current record.  Taken before any copy.
    pub(crate) fn admit_input(
        self,
        buffered: usize,
        incoming: usize,
    ) -> Result<(), ConsumerRecordRejection> {
        if buffered.saturating_add(incoming) > self.max_record() {
            return Err(ConsumerRecordRejection::InputExceedsLimit {
                buffered,
                incoming,
                limit: self.max_record(),
            });
        }
        Ok(())
    }

    /// Decide whether a complete prefix declares an admissible body length.
    /// Taken as soon as the prefix is complete, before the body is read.
    pub(crate) fn admit_prefix(
        self,
        prefix: [u8; RECORD_PREFIX_LEN],
    ) -> Result<usize, ConsumerRecordRejection> {
        let declared = u32::from_be_bytes(prefix) as usize;
        if declared > self.max_body {
            return Err(ConsumerRecordRejection::DeclaredLengthExceedsLimit {
                declared,
                limit: self.max_body,
            });
        }
        Ok(declared)
    }
}

/// One validated record. Keep its prefix so a uniquely owned WebSocket
/// message can move directly into DATA replay without rebuilding the record.
#[derive(Debug)]
pub(crate) struct ConsumerRecord(Bytes);

impl ConsumerRecord {
    pub(crate) fn body(&self) -> &[u8] {
        &self.0[RECORD_PREFIX_LEN..]
    }

    pub(crate) fn framed_len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn into_framed(self) -> Vec<u8> {
        let mut bytes = Vec::from(self.0);
        // A slice can hide the capacity of an earlier coalesced record.
        // Never put that spare capacity into long-lived replay storage.
        if bytes.capacity() > bytes.len() + RECORD_PREFIX_LEN {
            bytes.shrink_to_fit();
        }
        bytes
    }
}

/// Buffering assembler for paths that dispatch complete record bodies.
#[derive(Debug)]
pub(crate) struct ConsumerRecordAssembler {
    limit: ConsumerRecordLimit,
    input: ConsumerInput,
}

/// Retain an incoming immutable frame until joining fragments requires a
/// mutable window. Once mutable, growth is amortized across pushes.
#[derive(Debug)]
enum ConsumerInput {
    Empty,
    Owned { bytes: Bytes, parent_len: usize },
    Mutable(Vec<u8>),
}

impl ConsumerInput {
    fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Owned { bytes, .. } => bytes.len(),
            Self::Mutable(bytes) => bytes.len(),
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Empty => &[],
            Self::Owned { bytes, .. } => bytes,
            Self::Mutable(bytes) => bytes,
        }
    }
}

impl ConsumerRecordAssembler {
    pub(crate) fn new(limit: ConsumerRecordLimit) -> Self {
        Self {
            limit,
            input: ConsumerInput::Empty,
        }
    }

    /// Unconsumed bytes currently buffered.
    pub(crate) fn buffered(&self) -> usize {
        self.input.len()
    }

    /// Admit one frame into the buffer.  The prefix decision is taken here as
    /// well, so an over-limit prefix is rejected even when its body never
    /// arrives.
    #[cfg(test)]
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Result<(), ConsumerRecordRejection> {
        self.limit.admit_input(self.buffered(), bytes.len())?;
        self.push_owned(Bytes::copy_from_slice(bytes))
    }

    /// Admit an owned frame, retaining its allocation when it starts an empty
    /// input window.  The bounded input check always precedes joining bytes.
    pub(crate) fn push_owned(&mut self, bytes: Bytes) -> Result<(), ConsumerRecordRejection> {
        let buffered = self.buffered();
        self.limit.admit_input(buffered, bytes.len())?;
        if buffered == 0 {
            let parent_len = bytes.len();
            self.input = ConsumerInput::Owned { bytes, parent_len };
        } else if !bytes.is_empty() {
            let required = buffered + bytes.len();
            let mut joined = match std::mem::replace(&mut self.input, ConsumerInput::Empty) {
                ConsumerInput::Owned { bytes: first, .. } if first.is_unique() => Vec::from(first),
                ConsumerInput::Owned { bytes: first, .. } => {
                    let mut joined =
                        Vec::with_capacity(self.limit.joined_capacity(&first, required, required));
                    joined.extend_from_slice(&first);
                    joined
                }
                ConsumerInput::Mutable(previous) => previous,
                ConsumerInput::Empty => unreachable!("nonempty input window"),
            };
            if required > joined.capacity() {
                let growth = joined.capacity().saturating_mul(2).max(required);
                let capacity = self.limit.joined_capacity(&joined, required, growth);
                joined.reserve_exact(capacity - buffered);
            }
            joined.extend_from_slice(&bytes);
            self.input = ConsumerInput::Mutable(joined);
        }
        self.peek_declared().map(|_| ())
    }

    fn peek_declared(&self) -> Result<Option<usize>, ConsumerRecordRejection> {
        if self.buffered() < RECORD_PREFIX_LEN {
            return Ok(None);
        }
        let mut prefix = [0; RECORD_PREFIX_LEN];
        prefix.copy_from_slice(&self.input.as_slice()[..RECORD_PREFIX_LEN]);
        self.limit.admit_prefix(prefix).map(Some)
    }

    /// Take a complete record only after both prefix and body pass admission.
    pub(crate) fn next_record(
        &mut self,
    ) -> Result<Option<ConsumerRecord>, ConsumerRecordRejection> {
        let Some(declared) = self.peek_declared()? else {
            return Ok(None);
        };
        let total = declared + RECORD_PREFIX_LEN;
        if self.buffered() < total {
            return Ok(None);
        }
        let input = std::mem::replace(&mut self.input, ConsumerInput::Empty);
        let (mut bytes, parent_len) = match input {
            ConsumerInput::Empty => return Ok(None),
            ConsumerInput::Owned { bytes, parent_len } => (bytes, parent_len),
            ConsumerInput::Mutable(input) => {
                let capacity = input.capacity();
                (Bytes::from(input), capacity)
            }
        };
        // The common case keeps the entire allocation, including the length.
        // Copy a small record or suffix out of a much larger coalesced parent.
        if bytes.len() > total {
            let mut tail = bytes.split_off(total);
            let mut parent_len = parent_len;
            if tail.len() < parent_len / 2 {
                tail = Bytes::copy_from_slice(&tail);
                parent_len = tail.len();
            }
            self.input = ConsumerInput::Owned {
                bytes: tail,
                parent_len,
            };
        }
        let framed = if declared == 0 {
            Bytes::from_static(&[0; RECORD_PREFIX_LEN])
        } else if parent_len > total.saturating_mul(2) {
            Bytes::copy_from_slice(&bytes)
        } else {
            bytes
        };
        Ok(Some(ConsumerRecord(framed)))
    }
}

/// Pass-through cursor for the forwarding ingress.
///
/// It tracks record boundaries without buffering bodies, validates every
/// prefix as soon as it is complete, and reports the bytes that may be
/// forwarded from each frame.  At most three bytes of an incomplete prefix
/// are held between frames.
#[derive(Debug)]
pub(crate) struct ConsumerRecordCursor {
    limit: ConsumerRecordLimit,
    prefix: [u8; RECORD_PREFIX_LEN],
    prefix_len: usize,
    declared: usize,
    body_remaining: usize,
}

impl ConsumerRecordCursor {
    pub(crate) fn new(limit: ConsumerRecordLimit) -> Self {
        Self {
            limit,
            prefix: [0; RECORD_PREFIX_LEN],
            prefix_len: 0,
            declared: 0,
            body_remaining: 0,
        }
    }

    /// Bytes of the current incomplete record already accepted, which is
    /// exactly what the buffering assembler would hold at this point.
    pub(crate) fn buffered(&self) -> usize {
        if self.body_remaining > 0 {
            RECORD_PREFIX_LEN + (self.declared - self.body_remaining)
        } else {
            self.prefix_len
        }
    }

    /// Validate one public frame and return the bytes that may be forwarded
    /// now: any held prefix bytes completed by this frame, followed by the
    /// frame up to the last complete prefix decision.  A trailing partial
    /// prefix is held until it completes.
    #[cfg(test)]
    pub(crate) fn forward(&mut self, frame: &[u8]) -> Result<Bytes, ConsumerRecordRejection> {
        self.limit.admit_input(self.buffered(), frame.len())?;
        self.forward_owned(Bytes::copy_from_slice(frame))
    }

    /// Validate and forward one owned WebSocket frame. A complete frame with
    /// no held prefix passes through without allocating a second body buffer.
    pub(crate) fn forward_owned(&mut self, frame: Bytes) -> Result<Bytes, ConsumerRecordRejection> {
        self.limit.admit_input(self.buffered(), frame.len())?;
        let held_at_entry = self.prefix_len;
        // Scanning can fill this same array with a later prefix. Keep the
        // prefix that belongs at the beginning of this forwarded frame.
        let held_prefix = self.prefix;
        let mut offset = 0;
        let mut forwardable_end = 0;
        while offset < frame.len() {
            if self.body_remaining > 0 {
                let take = min(self.body_remaining, frame.len() - offset);
                self.body_remaining -= take;
                offset += take;
                forwardable_end = offset;
                continue;
            }
            let need = RECORD_PREFIX_LEN - self.prefix_len;
            let take = min(need, frame.len() - offset);
            self.prefix[self.prefix_len..self.prefix_len + take]
                .copy_from_slice(&frame[offset..offset + take]);
            self.prefix_len += take;
            offset += take;
            if self.prefix_len == RECORD_PREFIX_LEN {
                let declared = self.limit.admit_prefix(self.prefix)?;
                self.declared = declared;
                self.body_remaining = declared;
                self.prefix_len = 0;
                forwardable_end = offset;
            }
        }
        if forwardable_end == 0 {
            return Ok(Bytes::new());
        }
        if held_at_entry == 0 && forwardable_end == frame.len() {
            return Ok(frame);
        }
        if held_at_entry == 0 {
            return Ok(retain_slice_or_copy(&frame, 0..forwardable_end));
        }
        let mut out = BytesMut::with_capacity(held_at_entry + forwardable_end);
        out.extend_from_slice(&held_prefix[..held_at_entry]);
        out.extend_from_slice(&frame[..forwardable_end]);
        Ok(out.freeze())
    }
}

fn retain_slice_or_copy(parent: &Bytes, range: std::ops::Range<usize>) -> Bytes {
    let len = range.end - range.start;
    if len == 0 {
        Bytes::new()
    } else if parent.len() > len.saturating_mul(2) {
        Bytes::copy_from_slice(&parent[range])
    } else {
        parent.slice(range)
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::{
        ConsumerRecordAssembler, ConsumerRecordCursor, ConsumerRecordLimit,
        ConsumerRecordRejection, RECORD_PREFIX_LEN,
    };

    const LIMIT: usize = 64;

    fn limit() -> ConsumerRecordLimit {
        ConsumerRecordLimit::new(LIMIT)
    }

    fn record(body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    /// The typed outcome both ingress paths must agree on for one frame
    /// sequence.
    #[derive(Debug, PartialEq, Eq)]
    enum Outcome {
        /// Complete bodies observed, in order, with the stream still open.
        Bodies(Vec<Vec<u8>>),
        Rejected(ConsumerRecordRejection),
    }

    /// Owner-local / owner-side path: buffer every frame, drain bodies.
    fn assemble(frames: &[impl AsRef<[u8]>]) -> Outcome {
        let mut assembler = ConsumerRecordAssembler::new(limit());
        let mut bodies = Vec::new();
        for frame in frames {
            if let Err(rejection) = assembler.push(frame.as_ref()) {
                return Outcome::Rejected(rejection);
            }
            loop {
                match assembler.next_record() {
                    Ok(Some(body)) => bodies.push(body.body().to_vec()),
                    Ok(None) => break,
                    Err(rejection) => return Outcome::Rejected(rejection),
                }
            }
        }
        Outcome::Bodies(bodies)
    }

    /// Non-owner ingress path: validate and forward, then decode what the
    /// owner would receive with the same assembler.
    fn cursor_then_owner(frames: &[Vec<u8>]) -> Outcome {
        let mut cursor = ConsumerRecordCursor::new(limit());
        let mut forwarded = Vec::new();
        for frame in frames {
            match cursor.forward(frame) {
                Ok(bytes) => {
                    if !bytes.is_empty() {
                        forwarded.push(bytes);
                    }
                }
                Err(rejection) => return Outcome::Rejected(rejection),
            }
        }
        assemble(&forwarded)
    }

    #[test]
    fn both_paths_share_one_bounded_body_limit_decision() {
        let at_limit = vec![0x5a; LIMIT];
        let over_limit_prefix = ((LIMIT + 1) as u32).to_be_bytes().to_vec();
        let two_legal = {
            let mut frame = record(&[1; 10]);
            frame.extend_from_slice(&record(&[2; 10]));
            frame
        };
        let over_window = {
            // Two individually legal records whose single frame exceeds one
            // bounded record window (limit + prefix).
            let mut frame = record(&[3; 40]);
            frame.extend_from_slice(&record(&[4; 40]));
            frame
        };
        let cases: Vec<(&str, Vec<Vec<u8>>, Outcome)> = vec![
            (
                "limit",
                vec![record(&at_limit)],
                Outcome::Bodies(vec![at_limit.clone()]),
            ),
            (
                "limit split prefix/body",
                vec![(LIMIT as u32).to_be_bytes().to_vec(), at_limit.clone()],
                Outcome::Bodies(vec![at_limit.clone()]),
            ),
            (
                "limit plus one",
                vec![over_limit_prefix.clone()],
                Outcome::Rejected(ConsumerRecordRejection::DeclaredLengthExceedsLimit {
                    declared: LIMIT + 1,
                    limit: LIMIT,
                }),
            ),
            (
                "limit plus one with body bytes",
                vec![[over_limit_prefix.clone(), vec![0; 8]].concat()],
                Outcome::Rejected(ConsumerRecordRejection::DeclaredLengthExceedsLimit {
                    declared: LIMIT + 1,
                    limit: LIMIT,
                }),
            ),
            (
                "limit plus one split across frames",
                vec![
                    over_limit_prefix[..2].to_vec(),
                    over_limit_prefix[2..].to_vec(),
                ],
                Outcome::Rejected(ConsumerRecordRejection::DeclaredLengthExceedsLimit {
                    declared: LIMIT + 1,
                    limit: LIMIT,
                }),
            ),
            (
                "limit plus one after a legal record",
                vec![[record(&[9; 3]), over_limit_prefix.clone()].concat()],
                Outcome::Rejected(ConsumerRecordRejection::DeclaredLengthExceedsLimit {
                    declared: LIMIT + 1,
                    limit: LIMIT,
                }),
            ),
            ("zero", vec![record(&[])], Outcome::Bodies(vec![vec![]])),
            (
                "zero then legal",
                vec![[record(&[]), record(&[7; 2])].concat()],
                Outcome::Bodies(vec![vec![], vec![7; 2]]),
            ),
            (
                "truncated prefix",
                vec![vec![0, 0]],
                Outcome::Bodies(vec![]),
            ),
            (
                "truncated body",
                vec![record(&[1; 8])[..6].to_vec()],
                Outcome::Bodies(vec![]),
            ),
            (
                "coalesced legal",
                vec![two_legal.clone()],
                Outcome::Bodies(vec![vec![1; 10], vec![2; 10]]),
            ),
            (
                "coalesced over window",
                vec![over_window.clone()],
                Outcome::Rejected(ConsumerRecordRejection::InputExceedsLimit {
                    buffered: 0,
                    incoming: over_window.len(),
                    limit: LIMIT + RECORD_PREFIX_LEN,
                }),
            ),
            (
                "partial body then over window frame",
                vec![
                    record(&at_limit)[..40].to_vec(),
                    [record(&at_limit)[40..].to_vec(), vec![0; 12]].concat(),
                ],
                Outcome::Rejected(ConsumerRecordRejection::InputExceedsLimit {
                    buffered: 40,
                    incoming: LIMIT + RECORD_PREFIX_LEN - 40 + 12,
                    limit: LIMIT + RECORD_PREFIX_LEN,
                }),
            ),
            (
                "empty frame",
                vec![vec![], record(&[5; 1])],
                Outcome::Bodies(vec![vec![5]]),
            ),
        ];
        for (name, frames, expected) in cases {
            let local = assemble(&frames);
            let remote = cursor_then_owner(&frames);
            assert_eq!(local, expected, "owner-local path: {name}");
            assert_eq!(remote, expected, "remote ingress path: {name}");
        }
    }

    #[test]
    fn cursor_holds_at_most_a_partial_prefix_and_never_a_body() {
        let mut cursor = ConsumerRecordCursor::new(limit());
        let body = vec![0xab; 10];
        let frame = record(&body);
        // One byte at a time: nothing is forwardable until the prefix is
        // complete, then every body byte passes through immediately.
        let mut forwarded = Vec::new();
        for (index, byte) in frame.iter().enumerate() {
            let out = cursor.forward(&[*byte]).expect("legal byte");
            if index < RECORD_PREFIX_LEN - 1 {
                assert!(out.is_empty(), "prefix byte {index} was forwarded early");
                assert_eq!(cursor.buffered(), index + 1);
            } else if index == RECORD_PREFIX_LEN - 1 {
                assert_eq!(out, frame[..RECORD_PREFIX_LEN]);
                assert_eq!(cursor.buffered(), RECORD_PREFIX_LEN);
            } else {
                assert_eq!(out, vec![*byte]);
            }
            forwarded.extend_from_slice(&out);
        }
        assert_eq!(forwarded, frame);
        assert_eq!(cursor.buffered(), 0);
    }

    #[test]
    fn over_limit_prefix_is_rejected_before_any_body_is_read_or_forwarded() {
        let over = ((LIMIT + 1) as u32).to_be_bytes();
        let mut cursor = ConsumerRecordCursor::new(limit());
        assert!(
            cursor
                .forward(&over[..3])
                .expect("partial prefix")
                .is_empty()
        );
        let rejection = cursor.forward(&over[3..]).expect_err("over-limit prefix");
        assert_eq!(rejection.phase(), "consumer_record_declared_limit");

        let mut assembler = ConsumerRecordAssembler::new(limit());
        assert_eq!(assembler.push(&over[..3]), Ok(()));
        assert_eq!(assembler.buffered(), 3);
        assert_eq!(
            assembler.push(&over[3..]),
            Err(ConsumerRecordRejection::DeclaredLengthExceedsLimit {
                declared: LIMIT + 1,
                limit: LIMIT
            })
        );
    }

    #[test]
    fn input_window_is_decided_before_any_copy() {
        let mut assembler = ConsumerRecordAssembler::new(limit());
        let rejection = assembler
            .push(&[0; LIMIT + RECORD_PREFIX_LEN + 1])
            .expect_err("over-window frame");
        assert_eq!(rejection.phase(), "consumer_record_input_limit");
        assert_eq!(assembler.buffered(), 0, "rejected bytes were not copied");
    }

    #[test]
    fn owned_forwarding_reuses_a_wholly_forwardable_frame() {
        let frame = Bytes::from(record(&[0x5a; 16]));
        let ptr = frame.as_ptr();
        let mut cursor = ConsumerRecordCursor::new(limit());

        let forwarded = cursor.forward_owned(frame).expect("legal complete frame");

        assert_eq!(forwarded.as_ptr(), ptr);
        let expected = record(&[0x5a; 16]);
        assert_eq!(&forwarded[..], expected.as_slice());
    }

    #[test]
    fn complete_record_moves_its_prefix_and_body_into_replay() {
        let mut input = Vec::with_capacity(20);
        input.extend_from_slice(&record(&[0x62; 16]));
        let allocation = input.as_ptr();
        let mut assembler = ConsumerRecordAssembler::new(limit());
        assembler.push_owned(input.into()).unwrap();
        let framed = assembler.next_record().unwrap().unwrap().into_framed();
        assert_eq!(framed.as_ptr(), allocation);
        assert_eq!(framed, record(&[0x62; 16]));
    }

    #[test]
    fn small_partial_tail_does_not_pin_a_completed_coalesced_record() {
        let mut input = record(&[7; 1024]);
        input.extend_from_slice(&[0, 0, 0]);
        let mut assembler = ConsumerRecordAssembler::new(ConsumerRecordLimit::new(2048));
        assembler.push_owned(input.into()).unwrap();
        let first = assembler.next_record().unwrap().unwrap();
        assert_eq!(first.body(), &[7; 1024]);
        let super::ConsumerInput::Owned { parent_len, .. } = &assembler.input else {
            panic!("partial header must remain");
        };
        assert_eq!(*parent_len, 3);
        assembler.push_owned(Bytes::from_static(&[1, 8])).unwrap();
        assert_eq!(assembler.next_record().unwrap().unwrap().body(), &[8]);
    }

    #[test]
    fn assembler_slices_a_body_without_copying_its_parent() {
        let input = Bytes::from(record(&[0x6b; 16]));
        let body_ptr = input.as_ptr().wrapping_add(RECORD_PREFIX_LEN);
        let mut assembler = ConsumerRecordAssembler::new(limit());
        assembler
            .push_owned(input)
            .expect("bounded complete record");

        let body = assembler
            .next_record()
            .expect("valid prefix")
            .expect("complete body");

        assert_eq!(body.body().as_ptr(), body_ptr);
        assert_eq!(body.body(), &[0x6b; 16]);
    }

    #[test]
    fn assembler_copies_a_small_body_out_of_an_oversized_parent() {
        let mut input = record(&[0x7c]);
        input.extend_from_slice(&[0; 95]);
        let input = Bytes::from(input);
        let parent_ptr = input.as_ptr();
        let mut assembler = ConsumerRecordAssembler::new(ConsumerRecordLimit::new(128));
        assembler.push_owned(input).expect("bounded input frame");

        let body = assembler
            .next_record()
            .expect("valid prefix")
            .expect("complete body");

        assert_ne!(
            body.body().as_ptr(),
            parent_ptr.wrapping_add(RECORD_PREFIX_LEN)
        );
        assert_eq!(body.body(), &[0x7c]);
    }

    #[test]
    fn assembler_copies_a_small_body_out_of_spare_mutable_capacity() {
        let frame = record(&[0x8d; 16]);
        let mut input = Vec::with_capacity(256);
        input.extend_from_slice(&frame);
        let parent_body_ptr = input.as_ptr().wrapping_add(RECORD_PREFIX_LEN);
        let mut assembler = ConsumerRecordAssembler::new(limit());
        assembler.input = super::ConsumerInput::Mutable(input);

        let body = assembler
            .next_record()
            .expect("valid prefix")
            .expect("complete body");

        assert_ne!(body.body().as_ptr(), parent_body_ptr);
        assert_eq!(body.body(), &[0x8d; 16]);
    }

    #[test]
    fn every_single_split_matches_the_unsplit_record_stream() {
        let mut stream = record(&[0x11; 13]);
        stream.extend_from_slice(&record(&[0x22; 8]));
        stream.extend_from_slice(&record(&[0x33; 21]));
        let expected = Outcome::Bodies(vec![vec![0x11; 13], vec![0x22; 8], vec![0x33; 21]]);
        assert_eq!(cursor_then_owner(&[stream.clone()]), expected);

        for split in 0..=stream.len() {
            assert_eq!(
                cursor_then_owner(&[stream[..split].to_vec(), stream[split..].to_vec()]),
                expected,
                "split at byte {split}"
            );
        }
    }

    #[test]
    fn a_prefix_alone_never_grows_the_window_to_the_declared_length() {
        let mut assembler = ConsumerRecordAssembler::new(ConsumerRecordLimit::new(65536));
        assembler.push(&65536_u32.to_be_bytes()).unwrap();
        assembler.push(&[1]).unwrap();
        let super::ConsumerInput::Mutable(input) = &assembler.input else {
            panic!("the window has two fragments");
        };
        assert!(input.capacity() <= 2 * RECORD_PREFIX_LEN);
    }

    #[test]
    fn fragmented_records_stop_growing_at_their_own_bound() {
        for len in [64, 1024, 16384, 32768] {
            let mut assembler = ConsumerRecordAssembler::new(ConsumerRecordLimit::new(65536));
            let frame = record(&vec![0xa3; len]);
            for fragment in frame.chunks(len / 2) {
                assembler.push(fragment).unwrap();
            }
            let super::ConsumerInput::Mutable(input) = &assembler.input else {
                panic!("a joined record uses a mutable window");
            };
            assert_eq!(input.capacity(), frame.len());
            assert_eq!(
                assembler.next_record().unwrap().unwrap().into_framed(),
                frame
            );
        }
    }

    #[test]
    fn a_short_record_bound_still_allows_coalesced_successors() {
        let mut assembler = ConsumerRecordAssembler::new(ConsumerRecordLimit::new(65536));
        let first = record(&[1; 16]);
        let second = record(&[2; 127]);
        assembler.push(&first[..8]).unwrap();
        assembler.push(&[&first[8..], &second].concat()).unwrap();
        assert_eq!(
            assembler.next_record().unwrap().unwrap().into_framed(),
            first
        );
        assert_eq!(
            assembler.next_record().unwrap().unwrap().into_framed(),
            second
        );
    }

    #[test]
    fn fragmented_maximum_record_does_not_double_on_its_last_four_bytes() {
        let mut assembler = ConsumerRecordAssembler::new(ConsumerRecordLimit::new(65536));
        let frame = record(&vec![0x58; 65536]);
        for chunk in frame.chunks(32768) {
            assembler.push_owned(Bytes::copy_from_slice(chunk)).unwrap();
        }
        let super::ConsumerInput::Mutable(input) = &assembler.input else {
            panic!("expected joined input");
        };
        assert_eq!(input.capacity(), frame.len());
        assert_eq!(
            assembler.next_record().unwrap().unwrap().into_framed(),
            frame
        );
    }

    #[test]
    fn fragmented_assembler_reuses_its_mutable_window() {
        let frame = record(&[0x4d; 32]);
        let mut assembler = ConsumerRecordAssembler::new(limit());
        let mut body = None;
        let mut previous_capacity = 0;

        for (index, byte) in frame.iter().enumerate() {
            assembler
                .push_owned(Bytes::copy_from_slice(std::slice::from_ref(byte)))
                .expect("one-byte fragment stays inside the record window");
            if index >= 1 {
                let super::ConsumerInput::Mutable(input) = &assembler.input else {
                    panic!("joined fragments must stay in the reusable mutable window");
                };
                assert!(input.capacity() >= previous_capacity);
                previous_capacity = input.capacity();
            }
            if let Some(complete) = assembler.next_record().expect("valid prefix") {
                body = Some(complete);
            }
        }

        assert_eq!(
            body.expect("complete fragmented record").body(),
            &[0x4d; 32][..]
        );
        assert_eq!(assembler.buffered(), 0);
    }

    #[test]
    fn completed_saved_prefix_survives_a_later_partial_prefix_in_the_frame() {
        let first = record(&[0xa5; 256]);
        assert_eq!(&first[..3], &[0, 0, 1]);
        let mut second_frame = first[3..].to_vec();
        second_frame.extend_from_slice(&record(&[0xb6])[..3]);
        let record_limit = ConsumerRecordLimit::new(512);
        let mut cursor = ConsumerRecordCursor::new(record_limit);
        let mut owner = ConsumerRecordAssembler::new(record_limit);

        let held = cursor.forward(&first[..3]).expect("partial saved prefix");
        assert!(held.is_empty());
        let completed = cursor
            .forward(&second_frame)
            .expect("complete first record and save the next prefix");
        owner
            .push_owned(completed)
            .expect("forwarded record is within the owner limit");

        let body = owner
            .next_record()
            .expect("valid retained prefix")
            .expect("complete first record");
        assert_eq!(body.body(), &[0xa5; 256]);
        assert_eq!(owner.buffered(), 0);
    }
}
