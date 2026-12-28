use super::*;

/// The opening hint is never a substitute for checking the actual HTTP
/// records. Only a clean END can yield None. A chunk, reset or truncated
/// body fails closed before the export (including a custom handler) runs.
/// The ordinary streaming path never waits for this check.
pub(super) async fn verify_bodyless_read(
    request: &mut http::Request<tunnel_http_bridge::ChannelBody>,
) -> Result<(), crate::http_forward::HttpHandlerError> {
    use http_body_util::BodyExt as _;
    if !matches!(*request.method(), http::Method::GET | http::Method::HEAD)
        || request.body_mut().frame().await.is_some()
        || request
            .extensions()
            .get::<tunnel_http_bridge::HandlerCancellation>()
            .is_some_and(|signal| signal.0.is_cancelled())
    {
        return Err(crate::http_forward::HttpHandlerError);
    }
    Ok(())
}

/// A reserved write must be complete and match both declared lengths
/// before dispatch. The stream slot bounds the extra staging allocation to
/// one 64 KiB body. Ordinary uploads continue streaming unchanged.
pub(super) async fn verify_fixed_post(
    request: &mut http::Request<tunnel_http_bridge::ChannelBody>,
    expected: usize,
) -> Result<(), crate::http_forward::HttpHandlerError> {
    use crate::http_forward::HttpHandlerError;
    use http_body::Body as _;
    use http_body_util::BodyExt as _;
    if request.method() != http::Method::POST
        || !(1..=tunnel_protocol::http_open::MAX_POST_BODY).contains(&expected)
        || request.body().size_hint().exact() != Some(expected as u64)
    {
        return Err(HttpHandlerError);
    }
    let mut received = bytes::BytesMut::with_capacity(expected);
    while let Some(frame) = request.body_mut().frame().await {
        let data = frame
            .map_err(|_| HttpHandlerError)?
            .into_data()
            .map_err(|_| HttpHandlerError)?;
        if data.len() > expected - received.len() {
            return Err(HttpHandlerError);
        }
        received.extend_from_slice(&data);
    }
    if received.len() != expected
        || request
            .extensions()
            .get::<tunnel_http_bridge::HandlerCancellation>()
            .is_some_and(|signal| signal.0.is_cancelled())
    {
        return Err(HttpHandlerError);
    }
    *request.body_mut() = tunnel_http_bridge::ChannelBody::full(received.freeze());
    Ok(())
}

/// A larger write keeps streaming, as it does without a reservation. Check
/// the declared shape here. The caller then waits for a live grant, so no
/// byte reaches the service on the strength of the reservation alone.
pub(super) fn verify_upload(
    request: &http::Request<tunnel_http_bridge::ChannelBody>,
    expected: u64,
) -> Result<(), crate::http_forward::HttpHandlerError> {
    use http_body::Body as _;
    if request.method() != http::Method::POST
        || request.body().size_hint().exact() != Some(expected)
    {
        return Err(crate::http_forward::HttpHandlerError);
    }
    Ok(())
}

/// Check the whole request against its reservation, then the live grant.
pub(super) async fn prepare_reserved(
    shape: tunnel_protocol::http_open::InitialRequest,
    grant: tokio::sync::watch::Receiver<Option<DualDeadline>>,
    request: &mut http::Request<tunnel_http_bridge::ChannelBody>,
) -> Result<(), crate::http_forward::HttpHandlerError> {
    use tunnel_protocol::http_open::InitialRequest;
    match shape {
        InitialRequest::BodylessRead => verify_bodyless_read(request).await?,
        InitialRequest::FixedPost(bytes) => verify_fixed_post(request, bytes).await?,
        InitialRequest::Upload { bytes, .. } => verify_upload(request, bytes)?,
    }
    check_reserved_dispatch(grant, request).await
}

/// A reserved request can finish buffering just as the actor pauses for
/// renewal. Recheck the actor's live grant *after* the last body await, so
/// suspension, cancellation or a queued END cannot stretch authorization.
/// The actor is the sole publisher. It drops the sender on abort.
pub(super) async fn check_reserved_dispatch(
    mut grant: tokio::sync::watch::Receiver<Option<DualDeadline>>,
    request: &http::Request<tunnel_http_bridge::ChannelBody>,
) -> Result<(), crate::http_forward::HttpHandlerError> {
    use crate::http_forward::HttpHandlerError;
    loop {
        let current = *grant.borrow_and_update();
        if let Some(deadline) = current {
            match grant.has_changed() {
                Ok(true) => continue,
                Err(_) => return Err(HttpHandlerError),
                Ok(false) => {}
            }
            if deadline.expired()
                || request
                    .extensions()
                    .get::<tunnel_http_bridge::HandlerCancellation>()
                    .is_some_and(|signal| signal.0.is_cancelled())
            {
                return Err(HttpHandlerError);
            }
            return Ok(());
        }
        grant.changed().await.map_err(|_| HttpHandlerError)?;
    }
}

/// Opaque, authenticated HTTP origin-pool identity supplied by the relay.
///
/// It is intentionally private to the exit's HTTP adapter: handlers may use
/// it for connection reuse, but it is not a public request header or an
/// authorization primitive.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HttpPoolScope(pub(super) [u8; 32]);

impl HttpPoolScope {
    pub(super) fn parse(value: &str) -> Option<Self> {
        if value.len() != 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        {
            return None;
        }
        let mut bytes = [0_u8; 32];
        for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let high = pair[0] - if pair[0] <= b'9' { b'0' } else { b'a' - 10 };
            let low = pair[1] - if pair[1] <= b'9' { b'0' } else { b'a' - 10 };
            bytes[index] = (high << 4) | low;
        }
        Some(Self(bytes))
    }

    #[doc(hidden)]
    #[must_use]
    pub fn for_test(value: u8) -> Self {
        Self([value; 32])
    }
}
