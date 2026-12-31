//! No redirects, environment endpoints, shared connection state or detached
//! tasks. Dropping the exchange drops the socket, the buffers and its permit.

use super::{
    Refusal,
    protocol::{MAX_REPLY_BYTES, MAX_REQUEST_BYTES, Reply, Request},
};
use serde::Deserialize;
use std::path::Path;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Denial {
    version: u8,
    request_id: uuid::Uuid,
    accepted: bool,
}

pub(super) async fn exchange(
    path: &Path,
    uid: u32,
    request: &Request<'_>,
) -> Result<Reply, Refusal> {
    let mut socket = UnixStream::connect(path)
        .await
        .map_err(|_| Refusal::Unavailable)?;
    // Authenticate the actual connection before sending any credential.
    // Looking up ownership of a path would race a socket replacement.
    if socket.peer_cred().map_err(|_| Refusal::Unavailable)?.uid() != uid {
        return Err(Refusal::UntrustedVerifier);
    }
    // Credential bytes are visible ASCII without JSON escapes. Allow for
    // worst-case escaping of the audience and all fixed protocol fields so
    // serialization cannot reallocate after copying a credential.
    let capacity = request.credential.len()
        + request.user_context.map_or(0, str::len)
        + 2 * request.audience.len()
        + 1024;
    let mut frame = Zeroizing::new(Vec::with_capacity(capacity));
    serde_json::to_writer(&mut *frame, request).map_err(|_| Refusal::InvalidInput)?;
    if frame.len() > MAX_REQUEST_BYTES {
        return Err(Refusal::InvalidInput);
    }
    socket
        .write_u32(frame.len() as u32)
        .await
        .map_err(|_| Refusal::Unavailable)?;
    socket
        .write_all(&frame)
        .await
        .map_err(|_| Refusal::Unavailable)?;
    drop(frame);
    let length = socket.read_u32().await.map_err(|_| Refusal::Unavailable)? as usize;
    if !(1..=MAX_REPLY_BYTES).contains(&length) {
        return Err(Refusal::InvalidReply);
    }
    let mut bytes = Zeroizing::new(vec![0; length]);
    socket
        .read_exact(&mut bytes)
        .await
        .map_err(|_| Refusal::Unavailable)?;
    serde_json::from_slice(&bytes).map_err(|_| match serde_json::from_slice::<Denial>(&bytes) {
        Ok(denial)
            if denial.version == request.version
                && denial.request_id == request.request_id
                && !denial.accepted =>
        {
            Refusal::Rejected
        }
        _ => Refusal::InvalidReply,
    })
}
