//! Only datagrams routed to existing connections cross the event queue.
//! Move the cursor intact, including the position chosen by the CID parser.

use std::{io, net::SocketAddr};

use bytes::BytesMut;

use super::{PartialDecode, ProtectedHeader};
use crate::{ConnectionId, EcnCodepoint, Instant, shared::DatagramConnectionEvent};

#[cfg_attr(test, derive(Clone))]
#[derive(Debug)]
pub(crate) struct QueuedDatagram {
    now: Instant,
    remote: SocketAddr,
    buf: io::Cursor<BytesMut>,
    metadata: Metadata,
}

// ECN fits in each variant. Keeping it outside this pointer-aligned
// enum cost one more word per event on the measured 64-bit layout.
#[cfg_attr(test, derive(Clone))]
#[derive(Debug)]
enum Metadata {
    Short {
        spin: bool,
        dst_cid: ConnectionId,
        ecn: Option<EcnCodepoint>,
    },
    Long {
        header: Box<ProtectedHeader>,
        ecn: Option<EcnCodepoint>,
    },
    Coalesced {
        packet: Box<(ProtectedHeader, BytesMut)>,
        ecn: Option<EcnCodepoint>,
    },
}

impl QueuedDatagram {
    pub(crate) fn pack(event: DatagramConnectionEvent) -> Self {
        let PartialDecode { plain_header, buf } = event.first_decode;
        let ecn = event.ecn;
        // A short header consumes the datagram. Never discard a tail or
        // allocate separately for it, even if that rule changes.
        let metadata = match (plain_header, event.remaining) {
            (ProtectedHeader::Short { spin, dst_cid }, None) => {
                Metadata::Short { spin, dst_cid, ecn }
            }
            (header, None) => Metadata::Long {
                header: Box::new(header),
                ecn,
            },
            (header, Some(rest)) => Metadata::Coalesced {
                packet: Box::new((header, rest)),
                ecn,
            },
        };
        Self {
            now: event.now,
            remote: event.remote,
            buf,
            metadata,
        }
    }

    pub(crate) fn unpack(self) -> DatagramConnectionEvent {
        let (plain_header, remaining, ecn) = match self.metadata {
            Metadata::Short { spin, dst_cid, ecn } => {
                (ProtectedHeader::Short { spin, dst_cid }, None, ecn)
            }
            Metadata::Long { header, ecn } => (*header, None, ecn),
            Metadata::Coalesced { packet, ecn } => {
                let (header, rest) = *packet;
                (header, Some(rest), ecn)
            }
        };
        DatagramConnectionEvent {
            now: self.now,
            remote: self.remote,
            ecn,
            first_decode: PartialDecode {
                plain_header,
                buf: self.buf,
            },
            remaining,
        }
    }
}
