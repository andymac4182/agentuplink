//! The fixed eight-byte `http-forward/1` record header and record encoders.

use crate::error::CodecError;

/// Every record begins with this many header bytes.
pub const RECORD_HEADER_LEN: usize = 8;
/// The largest complete record, header included.
pub const MAX_RECORD_LEN: usize = 65_536;
/// The largest BODY payload.
pub const MAX_BODY_PAYLOAD_LEN: usize = MAX_RECORD_LEN - RECORD_HEADER_LEN;
/// The largest REQUEST_HEAD or RESPONSE_HEAD payload (16 KiB).
pub const MAX_HEAD_PAYLOAD_LEN: usize = 16 * 1024;
/// The fewest original bytes one BODY_ZSTD record can carry.
pub const MIN_ZSTD_RAW_LEN: usize = 512;
/// The most original bytes one BODY_ZSTD record can carry (16 KiB).
pub const MAX_ZSTD_RAW_LEN: usize = 16 * 1024;
/// The most original bytes each BODY_ZSTD payload byte can stand for.
pub const MAX_ZSTD_RATIO: usize = 32;
/// The first bytes of a BODY_ZSTD payload, fully determined by its header.
pub const ZSTD_FRAME_PREFIX_LEN: usize = 10;

/// The record kinds. BODY_ZSTD is only legal after negotiation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum RecordKind {
    RequestHead = 0x01,
    ResponseHead = 0x02,
    Body = 0x03,
    End = 0x04,
    /// BODY octets as one zstd frame.
    BodyZstd = 0x05,
}

impl RecordKind {
    /// The registry byte used on the wire.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Decode a kind byte.
    ///
    /// # Errors
    /// Returns [`CodecError::UnknownKind`] for unassigned bytes.
    pub const fn from_code(code: u8) -> Result<Self, CodecError> {
        match code {
            0x01 => Ok(Self::RequestHead),
            0x02 => Ok(Self::ResponseHead),
            0x03 => Ok(Self::Body),
            0x04 => Ok(Self::End),
            0x05 => Ok(Self::BodyZstd),
            other => Err(CodecError::UnknownKind(other)),
        }
    }
}

/// A validated fixed record header.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct RecordHeader {
    kind: RecordKind,
    raw_len: u16,
    payload_len: u32,
}

impl RecordHeader {
    /// Build a header, enforcing the kind-specific payload length.
    ///
    /// # Errors
    /// Returns the same length errors as [`RecordHeader::decode`], and
    /// [`CodecError::InvalidZstdHeader`] for BODY_ZSTD, which needs
    /// [`RecordHeader::new_body_zstd`].
    pub const fn new(kind: RecordKind, payload_len: u32) -> Result<Self, CodecError> {
        match check_length(kind, payload_len) {
            Ok(()) => Ok(Self {
                kind,
                raw_len: 0,
                payload_len,
            }),
            Err(error) => Err(error),
        }
    }

    /// Build a BODY_ZSTD header for `raw_len` original bytes compressed to
    /// `payload_len` bytes.
    ///
    /// # Errors
    /// [`CodecError::InvalidZstdHeader`] when the lengths break a limit.
    pub const fn new_body_zstd(raw_len: usize, payload_len: usize) -> Result<Self, CodecError> {
        if raw_len < MIN_ZSTD_RAW_LEN
            || raw_len > MAX_ZSTD_RAW_LEN
            || payload_len >= raw_len
            || raw_len > MAX_ZSTD_RATIO * payload_len
        {
            return Err(CodecError::InvalidZstdHeader);
        }
        // Both lengths are at most MAX_ZSTD_RAW_LEN here, so neither cast
        // can truncate.
        Ok(Self {
            kind: RecordKind::BodyZstd,
            raw_len: raw_len as u16,
            payload_len: payload_len as u32,
        })
    }

    #[must_use]
    pub const fn kind(&self) -> RecordKind {
        self.kind
    }

    #[must_use]
    pub const fn payload_len(&self) -> u32 {
        self.payload_len
    }

    /// The original size of a BODY_ZSTD record, and 0 for other kinds.
    #[must_use]
    pub const fn raw_len(&self) -> u16 {
        self.raw_len
    }

    /// The HTTP body bytes this record stands for: the payload of BODY, the
    /// original size of BODY_ZSTD, and 0 for other kinds.
    #[must_use]
    pub const fn body_len(&self) -> u32 {
        match self.kind {
            RecordKind::Body => self.payload_len,
            RecordKind::BodyZstd => self.raw_len as u32,
            RecordKind::RequestHead | RecordKind::ResponseHead | RecordKind::End => 0,
        }
    }

    /// Decode and validate eight header bytes.  All checks run before any
    /// payload byte is read or allocated. The caller decides whether
    /// BODY_ZSTD is allowed.
    ///
    /// # Errors
    /// Unknown kind, nonzero flags, nonzero reserved bytes, or a
    /// kind-specific invalid length.
    pub const fn decode(bytes: [u8; RECORD_HEADER_LEN]) -> Result<Self, CodecError> {
        let kind = match RecordKind::from_code(bytes[0]) {
            Ok(kind) => kind,
            Err(error) => return Err(error),
        };
        if bytes[1] != 0 {
            return Err(CodecError::NonzeroFlags);
        }
        let payload_len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if matches!(kind, RecordKind::BodyZstd) {
            // Reject on u32 first, so no `usize` width can truncate.
            if payload_len >= MAX_ZSTD_RAW_LEN as u32 {
                return Err(CodecError::InvalidZstdHeader);
            }
            let raw_len = u16::from_be_bytes([bytes[2], bytes[3]]);
            return Self::new_body_zstd(raw_len as usize, payload_len as usize);
        }
        if bytes[2] != 0 || bytes[3] != 0 {
            return Err(CodecError::NonzeroReserved);
        }
        Self::new(kind, payload_len)
    }

    /// Encode the header in network byte order.
    #[must_use]
    pub const fn encode(&self) -> [u8; RECORD_HEADER_LEN] {
        let raw = self.raw_len.to_be_bytes();
        let len = self.payload_len.to_be_bytes();
        [
            self.kind.code(),
            0,
            raw[0],
            raw[1],
            len[0],
            len[1],
            len[2],
            len[3],
        ]
    }
}

/// The only bytes a BODY_ZSTD payload can start with, for the lengths of a
/// valid header: the zstd magic, a frame header without checksum or
/// dictionary, the original size, and one last compressed block that fills
/// the payload. Compare them before passing the payload to a decompressor.
#[must_use]
pub const fn zstd_frame_prefix(raw_len: u16, payload_len: u32) -> [u8; ZSTD_FRAME_PREFIX_LEN] {
    // Valid headers never wrap. Other input gives a prefix no frame matches.
    let size = raw_len.wrapping_sub(256).to_le_bytes();
    let block = ((payload_len.wrapping_sub(ZSTD_FRAME_PREFIX_LEN as u32) << 3) | 5).to_le_bytes();
    [
        0x28, 0xb5, 0x2f, 0xfd, 0x60, size[0], size[1], block[0], block[1], block[2],
    ]
}

const fn check_length(kind: RecordKind, payload_len: u32) -> Result<(), CodecError> {
    // Compare in u64 so no platform `usize` width can truncate.
    let len = payload_len as u64;
    match kind {
        RecordKind::RequestHead | RecordKind::ResponseHead => {
            if len == 0 {
                Err(CodecError::EmptyHead)
            } else if len > MAX_HEAD_PAYLOAD_LEN as u64 {
                Err(CodecError::HeadTooLarge)
            } else {
                Ok(())
            }
        }
        RecordKind::Body => {
            if len == 0 {
                Err(CodecError::EmptyBody)
            } else if len > MAX_BODY_PAYLOAD_LEN as u64 {
                Err(CodecError::RecordTooLarge)
            } else {
                Ok(())
            }
        }
        RecordKind::End => {
            if len == 0 {
                Ok(())
            } else {
                Err(CodecError::EndWithPayload)
            }
        }
        // The original length is needed too: see `new_body_zstd`.
        RecordKind::BodyZstd => Err(CodecError::InvalidZstdHeader),
    }
}

/// The complete END record.
pub const END_RECORD: [u8; RECORD_HEADER_LEN] = [RecordKind::End.code(), 0, 0, 0, 0, 0, 0, 0];

/// Append one HEAD or BODY record with an already bounded payload.
///
/// # Errors
/// Returns a length error if the payload violates the kind's bounds,
/// [`CodecError::EndWithPayload`] for a nonempty END, or
/// [`CodecError::InvalidZstdHeader`] for BODY_ZSTD.
pub fn encode_record(
    kind: RecordKind,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    let payload_len = u32::try_from(payload.len()).map_err(|_| match kind {
        RecordKind::RequestHead | RecordKind::ResponseHead => CodecError::HeadTooLarge,
        RecordKind::Body => CodecError::RecordTooLarge,
        RecordKind::End => CodecError::EndWithPayload,
        RecordKind::BodyZstd => CodecError::InvalidZstdHeader,
    })?;
    let header = RecordHeader::new(kind, payload_len)?;
    out.reserve(RECORD_HEADER_LEN + payload.len());
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(payload);
    Ok(())
}

/// Append body octets as consecutive maximum-size BODY records.  Empty input
/// appends nothing, since BODY records are never empty.
pub fn encode_body(body: &[u8], out: &mut Vec<u8>) {
    for chunk in body.chunks(MAX_BODY_PAYLOAD_LEN) {
        // Invariant: `chunks` yields 1..=MAX_BODY_PAYLOAD_LEN bytes, which
        // always fits u32 and is always a valid BODY length.  The input is
        // the local sender's body, never decoded peer data.
        let len = u32::try_from(chunk.len()).expect("BODY chunk length fits u32");
        let header =
            RecordHeader::new(RecordKind::Body, len).expect("BODY chunk length is within bounds");
        out.extend_from_slice(&header.encode());
        out.extend_from_slice(chunk);
    }
}
