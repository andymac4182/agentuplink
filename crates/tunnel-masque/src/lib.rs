//! Agent Uplink's device-only MASQUE profile.
//!
//! One mTLS HTTP/3 or HTTP/2 connection carries one RFC 9298 CONNECT-UDP association.
//! The relay allocates the UDP service locally. The client cannot name another
//! destination. RFC 9297 DATAGRAM capsules on the reliable request stream keep
//! application order and apply transport flow control even for large DATA records.
#![forbid(unsafe_code)]

mod client;
mod codec;
mod handshake;
mod server;
mod socket;
mod target;
mod tcp;

pub use client::connect;
pub use server::{Handler, Incoming, Server};
pub use socket::Socket;
pub use tcp::{connect_h2, serve_h2};

use bytes::Bytes;
use std::{sync::Arc, time::Duration};

/// A device keeps independent connections for control and data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Control,
    Data,
}

impl Role {
    fn protocol(self) -> &'static str {
        match self {
            Self::Control => tunnel_protocol::CONTROL_SUBPROTOCOL,
            Self::Data => tunnel_protocol::DATA_SUBPROTOCOL,
        }
    }

    fn check_limit(self, max: usize) -> Result<(), Error> {
        let bound = match self {
            Self::Control => tunnel_protocol::MAX_CONTROL_MESSAGE_BYTES,
            Self::Data => tunnel_protocol::MAX_FRAME_LEN,
        };
        if max == 0 || max > bound {
            Err(Error::Limit)
        } else {
            Ok(())
        }
    }
}

/// Message boundaries seen by the existing control and data state machines.
/// Keep diagnostics independent of the contents of a message.
#[derive(Clone, Eq, PartialEq)]
pub enum Message {
    Text(String),
    Binary(Bytes),
    Ping(Bytes),
    Pong(Bytes),
    Close(Option<(u16, String)>),
}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Text(_) => "Text",
            Self::Binary(_) => "Binary",
            Self::Ping(_) => "Ping",
            Self::Pong(_) => "Pong",
            Self::Close(_) => "Close",
        })
    }
}

/// Bounded failure categories. Only an explicit admission refusal proves
/// that a ticket could not have been redeemed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid device capsule or negotiation")]
    Protocol,
    #[error("device transport bound exceeded")]
    Limit,
    #[error("device association closed")]
    Closed,
    #[error("device carrier unavailable before admission")]
    Unavailable,
    #[error("device transport failed")]
    Transport,
    #[error("device admission refused (HTTP {status})")]
    Refused {
        status: u16,
        retry_after_ms: Option<u64>,
    },
    #[error("device transport TLS failed")]
    Tls(rustls::Error),
}

const SETUP: Duration = Duration::from_secs(10);
const HEADER_LIMIT: u64 = 40 * 1024;
const PROFILE: &str = "agent-tunnel-protocol";
const CAPSULE: &str = "capsule-protocol";
const OFFER: &str = "/v1/tunnel/masque";
const TARGET_PORT: &str = "agent-tunnel-udp-port";

fn target(port: u16) -> String {
    format!("/.well-known/masque/udp/127.0.0.1/{port}/")
}

fn quic_config() -> Arc<quinn::TransportConfig> {
    let mut config = quinn::TransportConfig::default();
    config
        .max_concurrent_bidi_streams(2u32.into())
        .max_concurrent_uni_streams(4u32.into())
        .stream_receive_window((256 * 1024u32).into())
        .receive_window((512 * 1024u32).into())
        .send_window(512 * 1024)
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0)
        .max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(
            60_000,
        ))))
        .keep_alive_interval(Some(Duration::from_secs(15)));
    Arc::new(config)
}

fn single<'a>(headers: &'a http::HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn is_capsule(headers: &http::HeaderMap) -> bool {
    single(headers, CAPSULE) == Some("?1")
        && !headers.contains_key(http::header::CONTENT_LENGTH)
        && !headers.contains_key(http::header::CONTENT_TYPE)
        && !headers.contains_key(http::header::TRANSFER_ENCODING)
}
