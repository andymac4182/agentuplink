#![forbid(unsafe_code)]
//! A connection from an app to a machine that the relay between them carries
//! and cannot read (docs/end-to-end-encryption.md).
//!
//! It is an experiment: the protocol is version 0, may change without notice
//! and was not reviewed by anyone outside.
//!
//! From the outside in:
//!
//! 1. A WebSocket at [`PATH`] of the machine's address, whose binary messages
//!    are a byte stream ([`link`]).
//! 2. TLS 1.3 with the machine's own key, which the app knows from an
//!    [`Invite`] and never from the relay.
//! 3. A [`Hello`] from the app, which proves its key on this connection, and
//!    an [`Answer`].  Nothing else of the app's is read before.
//! 4. HTTP/2.  Each request goes on to the one service on the machine.

pub mod app;
mod ask;
mod direct;
mod invite;
pub mod link;
mod machine;
mod packed;
mod pass;
mod pass_on;
mod private;
mod room;
mod share;
mod store;
mod upload;

use std::fmt;

use aws_lc_rs::digest::{SHA256, digest};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub use direct::{DirectActivity, Place};
pub use invite::{Invite, InviteError, is_direct};
pub use machine::{Asked, Ended, Machine, PortRequest};
pub use store::{Approved, Store};

/// Where a machine takes these connections.
pub const PATH: &str = "/agentuplink/sealed/0";

const ALPN: &[u8] = b"agentuplink-sealed/0";
const EXPORTER: &[u8] = b"EXPORTER-agentuplink-sealed-app-0";
/// The largest [`Hello`] or [`Answer`].
const MAX_FRAME: u16 = 4096;
/// How many interface addresses an app sends or a machine considers.
const MOST_HERE: usize = 32;
/// What each end takes as one HTTP/2 frame: with its head, four whole TLS
/// records.  HTTP/2 begins with 16 KiB, which is one and a bit.
const LARGE_FRAME: u32 = 4 * 16_384 - 9;

/// The SHA-256 of a public key: a machine's `SubjectPublicKeyInfo`, or the
/// uncompressed point of an app's P-256 key.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    #[must_use]
    pub fn of(key: &[u8]) -> Self {
        let mut hash = [0; 32];
        hash.copy_from_slice(digest(&SHA256, key).as_ref());
        Self(hash)
    }

    /// The text [`fmt::Display`] gives.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
        bytes.try_into().ok().map(Self)
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&URL_SAFE_NO_PAD.encode(self.0))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

/// The first thing an app says.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Hello {
    /// The app's P-256 key as an uncompressed point, base64url.
    key: String,
    /// Over [`to_sign`], as `r || s`, base64url: what `WebCrypto` makes.
    signature: String,
    /// Of an invite, from an app the machine does not know yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invite: Option<String>,
    /// What people call the app's device.  Only read with an invite.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    /// The app can unpack bodies ([`packed`]).
    #[serde(default)]
    zstd: bool,
    /// The app would like to come to the machine itself, and has these
    /// addresses.  One that cannot be read is no reason to refuse it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    here: Option<Vec<String>>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
enum Answer {
    Welcome {
        /// The machine can unpack bodies ([`packed`]).
        #[serde(default)]
        zstd: bool,
        /// For the app to show the relay, each once, when no place is left at
        /// this machine.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tickets: Vec<String>,
        /// Where the machine itself takes connections now ([`Invite::direct`]).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        direct: Vec<String>,
        /// These were opened because this app asked, and close again.  It is
        /// to use them now and never keep them.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        passing: bool,
    },
    Refused {
        why: Refusal,
    },
}

/// An app may send how its TLS begins with its request for the WebSocket, as
/// base64url, which saves a round trip.  A machine that read it says so in the
/// same header, and otherwise the app sends it again as its first message.
/// Anyone can read it there, as anywhere else.
const FIRST: &str = "x-sealed-hello";
const FIRST_READ: &str = "read";

/// Why a machine lets an app no further.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// The hello cannot be read, or its signature is not of this connection.
    BadHello,
    /// The machine does not know this app.
    NotApproved,
    /// The invite was used, ran out, or never was one.
    InviteInvalid,
    /// The machine cannot use its own files now.
    Unavailable,
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::BadHello => "the machine could not check this app's key",
            Self::NotApproved => "the machine has not approved this app",
            Self::InviteInvalid => "the invite was used or ran out",
            Self::Unavailable => "the machine cannot answer now",
        })
    }
}

/// What an app signs: a value that only the two ends of this one connection
/// know, so a signature is of no use on any other.
fn to_sign(exported: &[u8; 32]) -> Vec<u8> {
    [EXPORTER, b"\0", exported].concat()
}

async fn write_frame<T: serde::Serialize>(
    io: &mut (impl AsyncWrite + Unpin),
    value: &T,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(value)?;
    let length = u16::try_from(body.len())
        .ok()
        .filter(|length| *length <= MAX_FRAME)
        .ok_or_else(|| std::io::Error::other("too long"))?;
    let mut frame = length.to_be_bytes().to_vec();
    frame.extend(body);
    io.write_all(&frame).await?;
    io.flush().await
}

async fn read_frame<T: serde::de::DeserializeOwned>(
    io: &mut (impl AsyncRead + Unpin),
) -> std::io::Result<T> {
    let length = io.read_u16().await?;
    if length > MAX_FRAME {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; length.into()];
    io.read_exact(&mut body).await?;
    Ok(serde_json::from_slice(&body)?)
}

/// The one key exchange both ends use: X25519 with ML-KEM-768.
fn provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs;
    std::sync::Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    })
}

#[cfg(test)]
mod tests;
