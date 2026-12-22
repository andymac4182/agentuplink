//! A bounded capsule codec for the Agent Uplink logical UDP service.
//!
//! The transport is HTTP/3 or HTTP/2 CONNECT-UDP. Logical messages travel
//! in RFC 9297 DATAGRAM capsules.  A capsule has a QUIC varint type and length;
//! the value of a DATAGRAM capsule starts with a QUIC varint context id.  Only
//! context zero belongs to this service.  Other capsule types and contexts are
//! consumed and ignored, as required by the capsule protocol.
//!
//! The datagram bytes use a deliberately small WebSocket-like fragment header:
//! `END | START | OPCODE`.  Data messages are fragmented at 8 KiB and the
//! complete message is bounded before any message buffer is grown.  There is
//! no interleaving: a fragmented data message must be completed before the
//! next logical message (including a control message) starts.

use std::mem;

use bytes::{Buf, Bytes};

use super::{Error, Message, Role};

const CAPSULE_DATAGRAM: u64 = 0;
const MAX_FRAGMENT: usize = 8_192;
const MAX_DATA_MESSAGE: usize = tunnel_protocol::MAX_FRAME_LEN;
const MAX_CONTROL_PAYLOAD: usize = 125;

const FLAG_END: u8 = 0x80;
const FLAG_START: u8 = 0x40;

const OPCODE_CONTINUATION: u8 = 0;
const OPCODE_TEXT: u8 = 1;
const OPCODE_BINARY: u8 = 2;
const OPCODE_CLOSE: u8 = 8;
const OPCODE_PING: u8 = 9;
const OPCODE_PONG: u8 = 10;

/// The incremental RFC 9297 capsule parser.
///
/// [`Capsules::push`] yields one context-zero DATAGRAM payload at a time. The
/// returned bytes include the Agent Uplink fragment flag and exclude the
/// context-id varint. Unknown capsule types and non-zero contexts are skipped
/// without allocating their declared value.
pub(crate) struct Capsules {
    state: CapsuleState,
}

impl Default for Capsules {
    fn default() -> Self {
        Self {
            state: CapsuleState::Type(VarInt::new()),
        }
    }
}

impl Capsules {
    /// Consume capsules until one context-zero DATAGRAM payload is complete.
    pub(crate) fn push(&mut self, input: &mut impl Buf) -> Result<Option<Bytes>, Error> {
        loop {
            let state = mem::replace(&mut self.state, CapsuleState::Type(VarInt::new()));
            match state {
                CapsuleState::Type(mut varint) => {
                    let Some(capsule_type) = read_varint(input, &mut varint) else {
                        self.state = CapsuleState::Type(varint);
                        return Ok(None);
                    };
                    self.state = CapsuleState::Length {
                        capsule_type,
                        varint: VarInt::new(),
                    };
                }
                CapsuleState::Length {
                    capsule_type,
                    mut varint,
                } => {
                    let Some(length) = read_varint(input, &mut varint) else {
                        self.state = CapsuleState::Length {
                            capsule_type,
                            varint,
                        };
                        return Ok(None);
                    };

                    if capsule_type == CAPSULE_DATAGRAM {
                        // A DATAGRAM value must contain at least one context-id
                        // byte. This is known from the declared length alone.
                        if length == 0 {
                            return Err(Error::Protocol);
                        }
                        self.state = CapsuleState::Context {
                            remaining: length,
                            varint: VarInt::new(),
                        };
                    } else {
                        self.state = CapsuleState::Skip { remaining: length };
                    }
                }
                CapsuleState::Skip { mut remaining } => {
                    let to_skip = remaining.min(input.remaining() as u64) as usize;
                    if to_skip != 0 {
                        input.advance(to_skip);
                        remaining -= to_skip as u64;
                    }
                    if remaining != 0 {
                        self.state = CapsuleState::Skip { remaining };
                        return Ok(None);
                    }
                }
                CapsuleState::Context {
                    mut remaining,
                    mut varint,
                } => {
                    let Some(context) = read_bounded_varint(input, &mut remaining, &mut varint)?
                    else {
                        self.state = CapsuleState::Context { remaining, varint };
                        return Ok(None);
                    };

                    if context != 0 {
                        // Unknown contexts are opaque, including an arbitrarily
                        // large declared payload. Do not reserve it.
                        self.state = CapsuleState::Skip { remaining };
                    } else if remaining == 0 {
                        // Context zero with no fragment flag is malformed.
                        return Err(Error::Protocol);
                    } else if remaining > (MAX_FRAGMENT + 1) as u64 {
                        // The flag is part of the raw DATAGRAM payload. Reject
                        // before allocating the declared value.
                        return Err(Error::Limit);
                    } else {
                        let length = usize::try_from(remaining).map_err(|_| Error::Limit)?;
                        if input.chunk().len() >= length {
                            self.state = CapsuleState::Type(VarInt::new());
                            return Ok(Some(input.copy_to_bytes(length)));
                        }
                        let mut payload = Vec::new();
                        try_reserve(&mut payload, length)?;
                        self.state = CapsuleState::Datagram {
                            remaining: length,
                            payload,
                        };
                    }
                }
                CapsuleState::Datagram {
                    mut remaining,
                    mut payload,
                } => {
                    append_from_buf(input, &mut remaining, &mut payload)?;
                    if remaining != 0 {
                        self.state = CapsuleState::Datagram { remaining, payload };
                        return Ok(None);
                    }
                    self.state = CapsuleState::Type(VarInt::new());
                    return Ok(Some(Bytes::from(payload)));
                }
            }
        }
    }

    /// Finish the capsule stream at EOF.
    pub(crate) fn finish(&self) -> Result<(), Error> {
        if matches!(self.state, CapsuleState::Type(ref varint) if varint.is_empty()) {
            Ok(())
        } else {
            Err(Error::Closed)
        }
    }
}

/// Wrap one Agent Uplink fragment payload in a context-zero DATAGRAM capsule.
///
/// `payload` includes the fragment flag and therefore must contain at least
/// one byte and at most one flag plus the 8 KiB fragment limit.
pub(crate) fn append_capsule(output: &mut Vec<u8>, payload: &[u8]) -> Result<(), Error> {
    append_header(output, payload.len())?;
    output.extend_from_slice(payload);
    Ok(())
}

fn append_header(output: &mut Vec<u8>, payload_len: usize) -> Result<(), Error> {
    if payload_len == 0 {
        return Err(Error::Protocol);
    }
    if payload_len > MAX_FRAGMENT + 1 {
        return Err(Error::Limit);
    }
    let capsule_length = payload_len + 1;
    output
        .try_reserve_exact(capsule_size(payload_len)?)
        .map_err(|_| Error::Limit)?;
    output.push(CAPSULE_DATAGRAM as u8);
    put_varint(output, capsule_length as u64)?;
    output.push(0); // CONNECT-UDP context id zero.
    Ok(())
}

#[cfg(test)]
fn capsule(payload: Bytes) -> Result<Bytes, Error> {
    let mut output = Vec::new();
    append_capsule(&mut output, &payload)?;
    Ok(Bytes::from(output))
}

/// An incremental decoder for logical messages carried by DATAGRAM capsules.
pub(crate) struct Decoder {
    role: Role,
    max_message: usize,
    capsules: Capsules,
    current: Option<CurrentMessage>,
    closed: bool,
}

impl Decoder {
    /// Construct a decoder with the caller's message bound.
    pub(crate) fn new(role: Role, max_message: usize) -> Self {
        Self {
            role,
            max_message,
            capsules: Capsules::default(),
            current: None,
            closed: false,
        }
    }

    /// Feed as much of `input` as is needed to produce one message.
    ///
    /// Unknown capsule types and non-zero DATAGRAM contexts are skipped in
    /// place. If a capsule or fragment is split across calls, only its small
    /// parser state and the already-authorized message bytes are retained.
    pub(crate) fn push(&mut self, input: &mut impl Buf) -> Result<Option<Message>, Error> {
        if self.closed {
            return if input.has_remaining() {
                Err(Error::Closed)
            } else {
                Ok(None)
            };
        }

        loop {
            let Some(payload) = self.capsules.push(input)? else {
                return Ok(None);
            };
            if let Some(message) = self.datagram(&payload)? {
                return Ok(Some(message));
            }
        }
    }

    /// Decode one already-extracted raw UDP payload.
    pub(crate) fn datagram(&mut self, payload: &[u8]) -> Result<Option<Message>, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if payload.is_empty() {
            return Err(Error::Protocol);
        }
        if payload.len() > MAX_FRAGMENT + 1 {
            return Err(Error::Limit);
        }

        let flag = payload[0];
        let frame = self.begin_frame(flag, (payload.len() - 1) as u64)?;
        append_frame_slice(&mut self.current, frame, &payload[1..])
            .map(|frame| self.finish_frame(frame))?
    }

    /// Finish the stream at EOF.
    pub(crate) fn finish(&self) -> Result<(), Error> {
        self.capsules.finish()?;
        if self.current.is_none() {
            Ok(())
        } else {
            Err(Error::Closed)
        }
    }

    fn message_limit(&self) -> usize {
        match self.role {
            Role::Control => self.max_message,
            Role::Data => self.max_message.min(MAX_DATA_MESSAGE),
        }
    }

    fn begin_frame(&mut self, flag: u8, data_len: u64) -> Result<Frame, Error> {
        let end = flag & FLAG_END != 0;
        let start = flag & FLAG_START != 0;
        let opcode = flag & 0x3f;

        match opcode {
            OPCODE_TEXT | OPCODE_BINARY => {
                if self.current.is_some() || !start {
                    return Err(Error::Protocol);
                }
                let kind = if opcode == OPCODE_TEXT {
                    if !matches!(self.role, Role::Control) {
                        return Err(Error::Protocol);
                    }
                    DataKind::Text
                } else {
                    if !matches!(self.role, Role::Data) {
                        return Err(Error::Protocol);
                    }
                    DataKind::Binary
                };
                self.check_data_fragment(data_len, end, 0)?;
                let len = usize::try_from(data_len).map_err(|_| Error::Limit)?;
                let mut data = Vec::new();
                try_reserve(&mut data, len)?;
                self.current = Some(CurrentMessage { kind, data });
                Ok(Frame::Data { end })
            }
            OPCODE_CONTINUATION => {
                if start {
                    return Err(Error::Protocol);
                }
                let prior_len = self
                    .current
                    .as_ref()
                    .ok_or(Error::Protocol)
                    .map(|current| current.data.len())?;
                self.check_data_fragment(data_len, end, prior_len)?;
                let len = usize::try_from(data_len).map_err(|_| Error::Limit)?;
                let message_limit = self.message_limit();
                let current = self.current.as_mut().ok_or(Error::Protocol)?;
                let new_len = current.data.len().checked_add(len).ok_or(Error::Limit)?;
                // A nonterminal fragment is exactly 8 KiB. Avoid moving
                // the growing prefix on every fragment. Never reserve
                // past the role-specific cap or trust a wire size hint.
                // A short final fragment needs only its exact length.
                let target = if end {
                    new_len
                } else {
                    new_len.saturating_mul(2).min(message_limit)
                };
                if current.data.capacity() < new_len {
                    try_reserve(&mut current.data, target - prior_len)?;
                }
                Ok(Frame::Data { end })
            }
            OPCODE_CLOSE | OPCODE_PING | OPCODE_PONG => {
                if self.current.is_some() || !start || !end {
                    return Err(Error::Protocol);
                }
                if data_len > MAX_CONTROL_PAYLOAD as u64 {
                    return Err(Error::Limit);
                }
                let len = usize::try_from(data_len).map_err(|_| Error::Limit)?;
                if len > self.message_limit() {
                    return Err(Error::Limit);
                }
                let kind = match opcode {
                    OPCODE_CLOSE => ControlKind::Close,
                    OPCODE_PING => ControlKind::Ping,
                    OPCODE_PONG => ControlKind::Pong,
                    _ => unreachable!(),
                };
                let mut data = Vec::new();
                try_reserve(&mut data, len)?;
                Ok(Frame::Control { kind, data })
            }
            _ => Err(Error::Protocol),
        }
    }

    fn check_data_fragment(&self, data_len: u64, end: bool, prior_len: usize) -> Result<(), Error> {
        if data_len > MAX_FRAGMENT as u64 {
            return Err(Error::Limit);
        }
        if !end && data_len != MAX_FRAGMENT as u64 {
            return Err(Error::Protocol);
        }
        if prior_len != 0 && end && data_len == 0 {
            return Err(Error::Protocol);
        }
        let len = usize::try_from(data_len).map_err(|_| Error::Limit)?;
        let total = prior_len.checked_add(len).ok_or(Error::Limit)?;
        if total > self.message_limit() {
            return Err(Error::Limit);
        }
        Ok(())
    }

    fn finish_frame(&mut self, frame: Frame) -> Result<Option<Message>, Error> {
        match frame {
            Frame::Data { end } => {
                if !end {
                    return Ok(None);
                }
                let Some(current) = self.current.take() else {
                    return Err(Error::Protocol);
                };
                let message = match current.kind {
                    DataKind::Text => {
                        Message::Text(String::from_utf8(current.data).map_err(|_| Error::Protocol)?)
                    }
                    DataKind::Binary => Message::Binary(Bytes::from(current.data)),
                };
                Ok(Some(message))
            }
            Frame::Control { kind, data } => {
                let message = match kind {
                    ControlKind::Ping => Message::Ping(Bytes::from(data)),
                    ControlKind::Pong => Message::Pong(Bytes::from(data)),
                    ControlKind::Close => {
                        let close = decode_close(&data)?;
                        self.closed = true;
                        Message::Close(close)
                    }
                };
                Ok(Some(message))
            }
        }
    }
}

/// A validated message split into borrowed fragments. There is always
/// one initial fragment, even when the payload is empty.
pub(crate) struct Fragments {
    opcode: u8,
    body: Bytes,
}

impl Fragments {
    pub(crate) fn new(role: Role, max_message: usize, message: Message) -> Result<Self, Error> {
        let limit = match role {
            Role::Control => max_message,
            Role::Data => max_message.min(MAX_DATA_MESSAGE),
        };

        let (opcode, body) = match message {
            Message::Text(text) => {
                if !matches!(role, Role::Control) {
                    return Err(Error::Protocol);
                }
                (OPCODE_TEXT, Bytes::from(text))
            }
            Message::Binary(bytes) => {
                if !matches!(role, Role::Data) {
                    return Err(Error::Protocol);
                }
                (OPCODE_BINARY, bytes)
            }
            Message::Ping(bytes) => (OPCODE_PING, bytes),
            Message::Pong(bytes) => (OPCODE_PONG, bytes),
            Message::Close(close) => {
                let mut control_body = Vec::new();
                if let Some((code, reason)) = close {
                    if !valid_close_code(code) {
                        return Err(Error::Protocol);
                    }
                    if reason.len() > MAX_CONTROL_PAYLOAD - 2 {
                        return Err(Error::Limit);
                    }
                    control_body
                        .try_reserve_exact(2 + reason.len())
                        .map_err(|_| Error::Limit)?;
                    control_body.extend_from_slice(&code.to_be_bytes());
                    control_body.extend_from_slice(reason.as_bytes());
                }
                (OPCODE_CLOSE, Bytes::from(control_body))
            }
        };

        if body.len() > limit {
            return Err(Error::Limit);
        }
        let is_control = matches!(opcode, OPCODE_CLOSE | OPCODE_PING | OPCODE_PONG);
        if is_control && body.len() > MAX_CONTROL_PAYLOAD {
            return Err(Error::Limit);
        }

        Ok(Self { opcode, body })
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (u8, &[u8])> {
        let count = self.body.len().div_ceil(MAX_FRAGMENT).max(1);
        (0..count).map(move |index| {
            let start = index * MAX_FRAGMENT;
            let end = (start + MAX_FRAGMENT).min(self.body.len());
            let mut flag = if index == 0 {
                FLAG_START | self.opcode
            } else {
                OPCODE_CONTINUATION
            };
            if index + 1 == count {
                flag |= FLAG_END;
            }
            (flag, &self.body[start..end])
        })
    }

    /// Reserve the exact wire size once for the validated fragments.
    /// The service hop must preserve their lengths and contents.
    pub(crate) fn capsule_buffer(&self) -> Result<Vec<u8>, Error> {
        let total = self.iter().try_fold(0usize, |total, (_, data)| {
            total
                .checked_add(capsule_size(data.len() + 1)?)
                .ok_or(Error::Limit)
        })?;
        let mut output = Vec::new();
        output.try_reserve_exact(total).map_err(|_| Error::Limit)?;
        Ok(output)
    }
}

/// Encode straight into the outgoing HTTP buffer. Only the server,
/// which actually forwards UDP, needs separate raw datagram storage.
pub(crate) fn encode(role: Role, max_message: usize, message: Message) -> Result<Bytes, Error> {
    let fragments = Fragments::new(role, max_message, message)?;
    let mut output = fragments.capsule_buffer()?;
    for (flag, data) in fragments.iter() {
        append_header(&mut output, data.len() + 1)?;
        output.push(flag);
        output.extend_from_slice(data);
    }
    Ok(Bytes::from(output))
}

#[derive(Clone, Copy)]
enum DataKind {
    Text,
    Binary,
}

#[derive(Clone, Copy)]
enum ControlKind {
    Close,
    Ping,
    Pong,
}

enum Frame {
    Data { end: bool },
    Control { kind: ControlKind, data: Vec<u8> },
}

struct CurrentMessage {
    kind: DataKind,
    data: Vec<u8>,
}

enum CapsuleState {
    Type(VarInt),
    Length { capsule_type: u64, varint: VarInt },
    Skip { remaining: u64 },
    Context { remaining: u64, varint: VarInt },
    Datagram { remaining: usize, payload: Vec<u8> },
}

#[derive(Clone, Copy)]
struct VarInt {
    bytes: [u8; 8],
    len: usize,
    needed: usize,
}

impl VarInt {
    const fn new() -> Self {
        Self {
            bytes: [0; 8],
            len: 0,
            needed: 0,
        }
    }

    const fn is_empty(self) -> bool {
        self.len == 0
    }

    fn push(&mut self, byte: u8) -> Option<u64> {
        if self.len == 0 {
            self.needed = 1usize << ((byte >> 6) as usize);
        }
        self.bytes[self.len] = byte;
        self.len += 1;
        if self.len != self.needed {
            return None;
        }

        let mut value = (self.bytes[0] & 0x3f) as u64;
        for byte in &self.bytes[1..self.needed] {
            value = (value << 8) | u64::from(*byte);
        }
        Some(value)
    }
}

fn read_varint(input: &mut impl Buf, varint: &mut VarInt) -> Option<u64> {
    while input.has_remaining() {
        if let Some(value) = varint.push(input.get_u8()) {
            return Some(value);
        }
    }
    None
}

fn read_bounded_varint(
    input: &mut impl Buf,
    remaining: &mut u64,
    varint: &mut VarInt,
) -> Result<Option<u64>, Error> {
    while *remaining != 0 && input.has_remaining() {
        *remaining -= 1;
        if let Some(value) = varint.push(input.get_u8()) {
            return Ok(Some(value));
        }
    }
    if *remaining == 0 {
        Err(Error::Protocol)
    } else {
        Ok(None)
    }
}

fn append_from_buf(
    input: &mut impl Buf,
    remaining: &mut usize,
    target: &mut Vec<u8>,
) -> Result<(), Error> {
    let take = (*remaining).min(input.remaining());
    if take == 0 {
        return Ok(());
    }
    let old_len = target.len();
    target.try_reserve_exact(take).map_err(|_| Error::Limit)?;
    target.resize(old_len + take, 0);
    input.copy_to_slice(&mut target[old_len..]);
    *remaining -= take;
    Ok(())
}

fn append_frame_slice(
    current: &mut Option<CurrentMessage>,
    frame: Frame,
    data: &[u8],
) -> Result<Frame, Error> {
    match frame {
        Frame::Data { end } => {
            let target = current
                .as_mut()
                .ok_or(Error::Protocol)
                .map(|message| &mut message.data)?;
            target
                .try_reserve_exact(data.len())
                .map_err(|_| Error::Limit)?;
            target.extend_from_slice(data);
            Ok(Frame::Data { end })
        }
        Frame::Control {
            kind,
            data: mut target,
        } => {
            target
                .try_reserve_exact(data.len())
                .map_err(|_| Error::Limit)?;
            target.extend_from_slice(data);
            Ok(Frame::Control { kind, data: target })
        }
    }
}

fn try_reserve(buffer: &mut Vec<u8>, additional: usize) -> Result<(), Error> {
    buffer
        .try_reserve_exact(additional)
        .map_err(|_| Error::Limit)
}

fn decode_close(data: &[u8]) -> Result<Option<(u16, String)>, Error> {
    match data.len() {
        0 => Ok(None),
        1 => Err(Error::Protocol),
        _ => {
            let code = u16::from_be_bytes([data[0], data[1]]);
            if !valid_close_code(code) {
                return Err(Error::Protocol);
            }
            let reason = std::str::from_utf8(&data[2..]).map_err(|_| Error::Protocol)?;
            Ok(Some((code, reason.to_owned())))
        }
    }
}

fn valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

fn capsule_size(payload_len: usize) -> Result<usize, Error> {
    let length = payload_len.checked_add(1).ok_or(Error::Limit)?;
    1usize
        .checked_add(varint_len(length as u64))
        .and_then(|size| size.checked_add(length))
        .ok_or(Error::Limit)
}

fn put_varint(output: &mut Vec<u8>, value: u64) -> Result<(), Error> {
    if value <= 0x3f {
        output.push(value as u8);
    } else if value <= 0x3fff {
        let encoded = (value as u16) | 0x4000;
        output.extend_from_slice(&encoded.to_be_bytes());
    } else if value <= 0x3fff_ffff {
        let encoded = (value as u32) | 0x8000_0000;
        output.extend_from_slice(&encoded.to_be_bytes());
    } else if value <= 0x3fff_ffff_ffff_ffff {
        let encoded = value | 0xc000_0000_0000_0000;
        output.extend_from_slice(&encoded.to_be_bytes());
    } else {
        return Err(Error::Limit);
    }
    Ok(())
}

fn varint_len(value: u64) -> usize {
    if value <= 0x3f {
        1
    } else if value <= 0x3fff {
        2
    } else if value <= 0x3fff_ffff {
        4
    } else {
        8
    }
}

#[cfg(test)]
mod tests {
    use bytes::{Buf, Bytes, BytesMut};

    use super::*;

    fn datagrams(role: Role, limit: usize, message: Message) -> Result<Vec<Bytes>, Error> {
        let mut encoded = encode(role, limit, message)?;
        let mut parser = Capsules::default();
        let mut raw = Vec::new();
        while let Some(payload) = parser.push(&mut encoded)? {
            raw.push(payload);
        }
        parser.finish()?;
        Ok(raw)
    }

    fn round_trip(role: Role, message: Message, max: usize) -> Message {
        let encoded = encode(role, max, message).expect("encode");
        let mut decoder = Decoder::new(role, max);
        let mut input = encoded.clone();
        let decoded = decoder.push(&mut input).expect("decode").expect("message");
        assert!(!input.has_remaining());
        decoder.finish().expect("complete");
        decoded
    }

    #[test]
    fn round_trips_control_and_data_roles() {
        assert_eq!(
            round_trip(Role::Control, Message::Text("hello".to_owned()), 32_768),
            Message::Text("hello".to_owned())
        );
        assert_eq!(
            round_trip(
                Role::Data,
                Message::Binary(Bytes::from_static(b"hello")),
                MAX_DATA_MESSAGE,
            ),
            Message::Binary(Bytes::from_static(b"hello"))
        );
        assert_eq!(
            round_trip(
                Role::Control,
                Message::Ping(Bytes::from_static(b"p")),
                32_768
            ),
            Message::Ping(Bytes::from_static(b"p"))
        );
        assert_eq!(
            round_trip(
                Role::Data,
                Message::Close(Some((1000, "bye".to_owned()))),
                MAX_DATA_MESSAGE,
            ),
            Message::Close(Some((1000, "bye".to_owned())))
        );
    }

    #[test]
    fn capsules_yield_raw_datagram_payloads() {
        let raw = Bytes::from_static(&[FLAG_START | FLAG_END | OPCODE_BINARY, b'x']);
        let wrapped = capsule(raw.clone()).expect("capsule");
        let mut parser = Capsules::default();
        let mut input = wrapped;
        assert_eq!(parser.push(&mut input).expect("parse"), Some(raw));
        assert!(!input.has_remaining());
        parser.finish().expect("complete");
    }

    #[test]
    fn append_capsule_preserves_wire_at_length_varint_boundaries() {
        for payload_len in [1, 62, 63, MAX_FRAGMENT + 1] {
            let payload = vec![FLAG_START | FLAG_END | OPCODE_BINARY; payload_len];
            let mut output = Vec::new();
            append_capsule(&mut output, &payload).expect("append capsule");

            let mut expected = Vec::new();
            expected.push(CAPSULE_DATAGRAM as u8);
            put_varint(&mut expected, (payload_len + 1) as u64).expect("length varint");
            expected.push(0);
            expected.extend_from_slice(&payload);
            assert_eq!(output, expected, "payload length {payload_len}");
            assert_eq!(
                output.len(),
                capsule_size(payload_len).expect("capsule size")
            );
            assert_eq!(
                capsule(Bytes::from(payload)).expect("capsule").as_ref(),
                output.as_slice()
            );
        }

        assert!(matches!(
            append_capsule(&mut Vec::new(), &[]),
            Err(Error::Protocol)
        ));
        assert!(matches!(
            append_capsule(&mut Vec::new(), &vec![0; MAX_FRAGMENT + 2]),
            Err(Error::Limit)
        ));
    }

    #[test]
    fn contiguous_bytes_take_complete_capsule_payload_without_copying() {
        let payload = Bytes::from(vec![FLAG_START | FLAG_END | OPCODE_BINARY; 63]);
        let wrapped = capsule(payload).expect("capsule");
        let source = wrapped.clone();
        let payload_offset = 1 + varint_len(64) + 1;
        let mut input = wrapped;
        let mut parser = Capsules::default();

        let raw = parser.push(&mut input).expect("parse").expect("payload");
        assert_eq!(raw.len(), 63);
        assert_eq!(raw.as_ptr(), source[payload_offset..].as_ptr());
        assert!(!input.has_remaining());
        parser.finish().expect("complete");
    }

    #[test]
    fn fragmented_capsule_payload_still_accumulates_and_decodes() {
        let payload = Bytes::from(vec![FLAG_START | FLAG_END | OPCODE_BINARY; 63]);
        let wrapped = capsule(payload.clone()).expect("capsule");
        let split = wrapped.len() - 17;
        let mut first = wrapped.slice(..split);
        let mut second = wrapped.slice(split..);
        let mut parser = Capsules::default();

        assert_eq!(parser.push(&mut first).expect("first fragment"), None);
        assert_eq!(
            parser.push(&mut second).expect("second fragment"),
            Some(payload)
        );
        parser.finish().expect("complete");
    }

    #[test]
    fn empty_messages_keep_one_flag_payload_on_the_wire() {
        let control =
            datagrams(Role::Control, 32_768, Message::Text(String::new())).expect("empty text");
        assert_eq!(
            control,
            vec![Bytes::from_static(&[FLAG_START | FLAG_END | OPCODE_TEXT])]
        );
        assert_eq!(
            round_trip(Role::Control, Message::Text(String::new()), 32_768),
            Message::Text(String::new())
        );

        let data = datagrams(Role::Data, MAX_DATA_MESSAGE, Message::Binary(Bytes::new()))
            .expect("empty binary");
        assert_eq!(
            data,
            vec![Bytes::from_static(&[FLAG_START | FLAG_END | OPCODE_BINARY])]
        );
        assert_eq!(
            round_trip(Role::Data, Message::Binary(Bytes::new()), MAX_DATA_MESSAGE),
            Message::Binary(Bytes::new())
        );
    }

    #[test]
    fn split_capsule_header_context_flag_and_payload() {
        let encoded = encode(
            Role::Data,
            MAX_DATA_MESSAGE,
            Message::Binary(Bytes::from_static(b"split")),
        )
        .expect("encode");
        for split in 1..encoded.len() {
            let mut decoder = Decoder::new(Role::Data, MAX_DATA_MESSAGE);
            let mut first = encoded.slice(..split);
            assert_eq!(decoder.push(&mut first).expect("first"), None);
            let mut second = encoded.slice(split..);
            assert_eq!(
                decoder.push(&mut second).expect("second"),
                Some(Message::Binary(Bytes::from_static(b"split")))
            );
            decoder.finish().expect("complete");
        }
    }

    #[test]
    fn merged_capsules_leave_following_message_for_next_push() {
        let first = encode(
            Role::Data,
            MAX_DATA_MESSAGE,
            Message::Binary(Bytes::from_static(b"one")),
        )
        .expect("first");
        let second = encode(
            Role::Data,
            MAX_DATA_MESSAGE,
            Message::Binary(Bytes::from_static(b"two")),
        )
        .expect("second");
        let mut input = BytesMut::new();
        input.extend_from_slice(&first);
        input.extend_from_slice(&second);
        let mut input = input.freeze();
        let mut decoder = Decoder::new(Role::Data, MAX_DATA_MESSAGE);
        assert_eq!(
            decoder.push(&mut input).expect("first decode"),
            Some(Message::Binary(Bytes::from_static(b"one")))
        );
        assert!(input.has_remaining());
        assert_eq!(
            decoder.push(&mut input).expect("second decode"),
            Some(Message::Binary(Bytes::from_static(b"two")))
        );
        decoder.finish().expect("complete");
    }

    #[test]
    fn direct_encoding_matches_service_capsules_at_fragment_boundaries() {
        for len in [
            0,
            1,
            61,
            62,
            MAX_FRAGMENT - 1,
            MAX_FRAGMENT,
            MAX_FRAGMENT + 1,
            MAX_FRAGMENT * 2,
            MAX_DATA_MESSAGE,
        ] {
            let body = Bytes::from((0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>());
            let message = Message::Binary(body.clone());
            let fragments = Fragments::new(Role::Data, MAX_DATA_MESSAGE, message.clone()).unwrap();
            let mut wrapped = fragments.capsule_buffer().unwrap();
            let reserved = wrapped.as_ptr();
            for (i, (flag, data)) in fragments.iter().enumerate() {
                let start = MAX_FRAGMENT * i;
                let end = len.min(start + MAX_FRAGMENT);
                assert_eq!(data, &body[start..end]);
                assert_eq!(flag & FLAG_START != 0, i == 0);
                assert_eq!(flag & FLAG_END != 0, end == len);
                assert_eq!(
                    flag & 0x3f,
                    if i == 0 {
                        OPCODE_BINARY
                    } else {
                        OPCODE_CONTINUATION
                    }
                );
                let mut response = vec![flag];
                response.extend_from_slice(data);
                append_capsule(&mut wrapped, &response).unwrap();
                assert_eq!(wrapped.as_ptr(), reserved);
            }
            assert_eq!(
                encode(Role::Data, MAX_DATA_MESSAGE, message).unwrap(),
                wrapped
            );
        }
    }

    #[test]
    fn reassembly_grows_in_bounded_steps_and_honors_a_non_aligned_limit() {
        let limit = 3 * MAX_FRAGMENT + 17;
        let mut decoder = Decoder::new(Role::Data, limit);
        let mut fragment = vec![FLAG_START | OPCODE_BINARY; MAX_FRAGMENT + 1];
        assert!(decoder.datagram(&fragment).unwrap().is_none());
        fragment[0] = OPCODE_CONTINUATION;
        assert!(decoder.datagram(&fragment).unwrap().is_none());
        let space = &decoder.current.as_ref().unwrap().data;
        let storage = space.as_ptr();
        assert_eq!(space.capacity(), limit);
        assert!(decoder.datagram(&fragment).unwrap().is_none());
        assert_eq!(decoder.current.as_ref().unwrap().data.as_ptr(), storage);
        fragment[0] = FLAG_END;
        assert!(matches!(
            decoder.datagram(&fragment[..19]),
            Err(Error::Limit)
        ));
        let Some(Message::Binary(data)) = decoder.datagram(&fragment[..18]).unwrap() else {
            panic!("incomplete reassembly");
        };
        assert_eq!(data.len(), limit);
        assert_eq!(data.as_ptr(), storage);
    }

    #[test]
    fn data_uses_full_nonfinal_fragments_and_round_trips_limit() {
        let data = Bytes::from(vec![0x5a; MAX_DATA_MESSAGE]);
        let encoded =
            encode(Role::Data, MAX_DATA_MESSAGE, Message::Binary(data.clone())).expect("encode");
        let raw = datagrams(Role::Data, MAX_DATA_MESSAGE, Message::Binary(data.clone()))
            .expect("datagrams");
        assert_eq!(raw.len(), 9);
        assert!(
            raw[..8]
                .iter()
                .all(|payload| payload.len() == MAX_FRAGMENT + 1)
        );
        assert_eq!(raw[8].len(), 65);
        let mut decoder = Decoder::new(Role::Data, MAX_DATA_MESSAGE);
        let mut input = encoded.clone();
        assert_eq!(
            decoder.push(&mut input).expect("decode"),
            Some(Message::Binary(data))
        );
        assert!(!input.has_remaining());
        decoder.finish().expect("complete");
    }

    #[test]
    fn rejects_oversize_before_allocating_message() {
        // DATAGRAM length 8,195 (context + flag + 8,193 data), encoded as a
        // two-byte QUIC varint. Capsules rejects it before reserving payload.
        let input = BytesMut::from(&[0, 0x60, 0x03, 0, FLAG_START | FLAG_END | OPCODE_BINARY][..]);
        let mut input = input.freeze();
        let mut decoder = Decoder::new(Role::Data, MAX_DATA_MESSAGE);
        assert!(matches!(decoder.push(&mut input), Err(Error::Limit)));
    }

    #[test]
    fn respects_control_max_and_rejects_invalid_close() {
        let text = Message::Text("12345".to_owned());
        assert!(matches!(encode(Role::Control, 4, text), Err(Error::Limit)));
        assert!(matches!(
            encode(
                Role::Data,
                MAX_DATA_MESSAGE,
                Message::Close(Some((1005, String::new())))
            ),
            Err(Error::Protocol)
        ));
    }

    #[test]
    fn accepts_nonminimal_varints_and_skips_unknown_capsules_and_contexts() {
        let encoded = encode(
            Role::Data,
            MAX_DATA_MESSAGE,
            Message::Binary(Bytes::from_static(b"ok")),
        )
        .expect("encode");
        let mut input = BytesMut::new();
        // Unknown capsule type 1 encoded non-minimally as a two-byte varint,
        // length 3, and three bytes of opaque value.
        input.extend_from_slice(&[0x40, 1, 3, 1, 2, 3]);
        // DATAGRAM with non-zero context 7 and one opaque byte.
        input.extend_from_slice(&[0, 2, 7, 0xff]);
        input.extend_from_slice(&encoded);
        let mut input = input.freeze();
        let mut decoder = Decoder::new(Role::Data, MAX_DATA_MESSAGE);
        assert_eq!(
            decoder.push(&mut input).expect("decode"),
            Some(Message::Binary(Bytes::from_static(b"ok")))
        );
        decoder.finish().expect("complete");
    }

    #[test]
    fn truncated_capsule_is_closed_at_eof() {
        let encoded = encode(
            Role::Data,
            MAX_DATA_MESSAGE,
            Message::Binary(Bytes::from_static(b"truncated")),
        )
        .expect("encode");
        let mut input = encoded.slice(..encoded.len() - 1);
        let mut decoder = Decoder::new(Role::Data, MAX_DATA_MESSAGE);
        assert_eq!(decoder.push(&mut input).expect("partial"), None);
        assert!(matches!(decoder.finish(), Err(Error::Closed)));
    }
}
