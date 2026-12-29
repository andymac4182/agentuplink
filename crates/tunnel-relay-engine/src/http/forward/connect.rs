//! HTTP CONNECT through the HTTP proxy, for services that allow it
//! (docs/connect.md).
//!
//! The relay ends the caller's CONNECT and sends one of its own through the
//! tunnel, as one ordinary exchange whose two bodies are the connection.
//! Everything a request goes through before it is dispatched applies to it as
//! well, but the grant and the token have to name another operation: whoever
//! may only send HTTP requests opens nothing.  Where to is for the device's
//! owner to allow.

use std::{collections::HashMap, sync::Arc, time::Duration};

use axum::body::Body;
use chrono::Utc;
use http::{Method, StatusCode, Version, header, request::Parts};
use tokio::{sync::watch, time::Instant};
use tunnel_catalog::AuthenticatedConsumer;
use tunnel_connect::{Asked, Form, Refusal, carrier, carry, refused, token};
use tunnel_connector::{TEMPLATE, Target, TunnelIo, write_channel};
use tunnel_http_bridge::{Addressed, FromDevice};
use tunnel_http_forward::proxy;
use uuid::Uuid;

use super::{HttpState, PublicForwardTarget, Request, Response, http_forward_route_inner};
use crate::RelayLimits;

/// How often an open connection asks whether it may go on.
const ASK_AGAIN: Duration = Duration::from_secs(10);
/// How long it goes on while nobody can say.
const WITHOUT_ANSWER: Duration = Duration::from_secs(60);

/// Marks the CONNECT that the relay sends for a caller's.  A consumer cannot
/// set it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Opening;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Share {
    All,
    Caller(Uuid, Uuid),
    Exit(Uuid),
    CallerAtExit(Uuid, Uuid, Uuid),
}

/// How many connections callers of the proxy hold.
///
/// A request gives its place back when it is answered, and a connection may
/// keep one for a day.  So they get only a part of what requests have: half
/// of the relay's and of an exit's places, and half of those for one caller.
#[derive(Debug)]
pub(crate) struct Places(watch::Sender<HashMap<Share, usize>>);

impl Default for Places {
    fn default() -> Self {
        Self(watch::Sender::new(HashMap::new()))
    }
}

/// Given back when dropped.
#[derive(Debug)]
pub(super) struct Place {
    counts: watch::Sender<HashMap<Share, usize>>,
    shares: [Share; 4],
}

impl Places {
    pub(super) fn take(
        &self,
        limits: &RelayLimits,
        (tenant, principal): (Uuid, Uuid),
        exit: Uuid,
    ) -> Option<Place> {
        let all = (limits.max_pending_operations / 2).max(1);
        let of_exit = (limits.max_pending_operations_per_owner / 2).max(1);
        let caller_at_exit = Share::CallerAtExit(tenant, principal, exit);
        let wanted = [
            (Share::All, all),
            (Share::Caller(tenant, principal), (all / 2).max(1)),
            (Share::Exit(exit), of_exit),
            (caller_at_exit, (of_exit / 2).max(1)),
        ];
        let taken = self.0.send_if_modified(|counts| {
            let fits = wanted
                .iter()
                .all(|(share, most)| counts.get(share).is_none_or(|count| count < most));
            if fits {
                for (share, _) in wanted {
                    *counts.entry(share).or_default() += 1;
                }
            }
            fits
        });
        taken.then(|| Place {
            counts: self.0.clone(),
            shares: wanted.map(|(share, _)| share),
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.counts.send_modify(|counts| {
            for share in &self.shares {
                if let Some(count) = counts.get_mut(share) {
                    *count -= 1;
                    if *count == 0 {
                        counts.remove(share);
                    }
                }
            }
        });
    }
}

/// Who opened a connection, and through what.
#[derive(Clone, Debug)]
pub(super) struct Admitted {
    pub consumer: AuthenticatedConsumer,
    pub device_id: Uuid,
    pub service_id: Uuid,
    /// Held until the connection has ended.
    pub place: Option<Arc<Place>>,
}

/// Say with an answer whose it is, if it is a connection's.
pub(super) fn admit(mut response: Response, admitted: Option<Admitted>) -> Response {
    if let Some(admitted) = admitted {
        response.extensions_mut().insert(admitted);
    }
    response
}

/// A caller's request to connect, or the request as it was.
#[allow(clippy::result_large_err)] // The request goes on its way.
pub(super) fn asked(request: Request) -> Result<(Asked, Parts), Request> {
    if request.extensions().get::<Addressed>().is_some() {
        return Err(request);
    }
    let (parts, body) = request.into_parts();
    match tunnel_connect::asked(&parts) {
        // An origin may have a WebSocket of its own at any path.
        Some(asked) if asked.form != Form::WebSocket || names_connect(&parts) => Ok((asked, parts)),
        _ => Err(Request::from_parts(parts, body)),
    }
}

/// Whether the subprotocols that a WebSocket offers include ours.
fn names_connect(parts: &Parts) -> bool {
    let Some((protocol, _)) = Target::in_path(parts.uri.path()) else {
        return false;
    };
    parts
        .headers
        .get_all(header::SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|offered| offered.trim() == protocol.upgrade_token())
}

pub(super) async fn serve(state: HttpState, asked: Asked, parts: Parts) -> Response {
    let Asked { form, target } = asked;
    let version = parts.version;
    let Some(request) = opening(form, target.as_ref(), &parts) else {
        return Refusal::BadTarget.answer(form, version);
    };
    let (sender, body) = write_channel();
    let request = request.map(|()| Body::new(body));
    let mut response =
        http_forward_route_inner(state.clone(), request, PublicForwardTarget::HttpProxy).await;
    if response.extensions().get::<FromDevice>().is_none() {
        // The relay's own refusal, in its own words.
        return refused(response, form, version);
    }
    let admitted = response.extensions_mut().remove::<Admitted>();
    let (Some(admitted), Some(target)) = (admitted, target) else {
        return Refusal::BadTarget.answer(form, version);
    };
    let Admitted {
        device_id,
        service_id,
        ..
    } = admitted;
    let named = target.to_string();
    if response.status() != StatusCode::OK {
        let refusal = Refusal::of_device(response.status());
        tracing::info!(
            %device_id, %service_id, target = named, form = form.name(),
            "http proxy: connect refused: {}", refusal.code()
        );
        return refusal.answer(form, version);
    }
    let mut stream = TunnelIo::new(response.into_body(), sender);
    tunnel_connect::accept(form, target.protocol, parts, move |client| async move {
        let (form, since) = (form.name(), Instant::now());
        let _place = admitted.place.clone();
        let principal = admitted.consumer.principal_id;
        tracing::info!(
            %principal, %device_id, %service_id, target = named, form,
            "http proxy: connect opened"
        );
        let carried = carry(client, &mut stream, ends(state, admitted)).await;
        if !carried.done {
            stream.abort();
        }
        tracing::info!(
            %principal, %device_id, %service_id, target = named, form,
            sent = carried.sent, received = carried.received,
            seconds = since.elapsed().as_secs(),
            "http proxy: connect closed: {}", carried.why
        );
    })
    .await
}

/// The CONNECT that goes through the tunnel for a caller's.
fn opening(form: Form, target: Option<&Target>, parts: &Parts) -> Option<http::Request<()>> {
    // A target that cannot be read is for the end: strangers learn nothing.
    let path = target.map_or_else(|| TEMPLATE.to_owned(), Target::path);
    let mut request = http::Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_11)
        .uri(path)
        .extension(Opening);
    // The caller's connection keeps its place on a full listener once the
    // token on this request is accepted.
    if let Some(connection) = parts
        .extensions
        .get::<tunnel_transport::ConnectionStanding>()
    {
        request = request.extension(connection.clone());
    }
    if let Some(token) = token(&parts.headers, &carrier(form)) {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    for name in [
        proxy::EXIT_NODE_ID,
        proxy::EXIT_NODE_GROUP_ID,
        proxy::SERVICE_ID,
    ] {
        for value in parts.headers.get_all(name) {
            request = request.header(name, value);
        }
    }
    request.body(()).ok()
}

/// Returns when the connection must end, and says why.  The end of the token
/// ends it as well: the exchange has that as its deadline.
async fn ends(state: HttpState, admitted: Admitted) -> &'static str {
    let mut answered = Instant::now();
    loop {
        tokio::time::sleep(ASK_AGAIN).await;
        let Some(catalog) = state.catalog.as_ref() else {
            return "access could not be checked";
        };
        let now = Utc::now();
        let grant = catalog.authorize(
            &admitted.consumer,
            admitted.device_id,
            admitted.service_id,
            now,
            tunnel_catalog::wall_clock_since(now),
        );
        let permits = |grant: &tunnel_catalog::GrantSnapshot| {
            grant.permits(
                &admitted.consumer,
                admitted.device_id,
                admitted.service_id,
                crate::HTTP_CONNECT_OPERATION,
                now,
            )
        };
        match grant.await {
            Ok(grant) if grant.as_ref().is_some_and(permits) => answered = Instant::now(),
            Ok(_) => return "access ended",
            Err(_) if answered.elapsed() > WITHOUT_ANSWER => {
                return "access could not be checked";
            }
            Err(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(builder: http::request::Builder) -> Request {
        builder.body(Body::empty()).unwrap()
    }

    #[test]
    fn one_caller_leaves_room_for_others_and_requests() {
        let limits = RelayLimits::default();
        let (places, id) = (Places::default(), Uuid::from_u128);
        let take = |caller, exit| places.take(&limits, (id(1), id(caller)), id(exit));
        let count = |caller: u128, exits: std::ops::Range<u128>| {
            let mut held = Vec::new();
            for exit in exits {
                while let Some(place) = take(caller, exit) {
                    held.push(place);
                }
            }
            held
        };
        // One exit, then as many as there are.
        let mut first = count(1, 10..11);
        assert_eq!(first.len(), 16);
        let other = count(2, 10..11);
        assert_eq!(other.len(), 16, "the exit has places for other callers");
        assert!(take(3, 10).is_none(), "the exit has places for requests");
        drop(other);
        first.extend(count(1, 11..99));
        assert_eq!(first.len(), limits.max_pending_operations / 4);
        let second = count(2, 11..99);
        assert_eq!(second.len(), limits.max_pending_operations / 4);
        assert!(take(3, 200).is_none(), "the relay has places for requests");
        drop(first);
        assert!(take(3, 200).is_some());
        drop(second);
        assert!(places.0.borrow().is_empty());
    }

    #[test]
    fn an_origins_own_websocket_is_left_alone() {
        let path = "/.well-known/masque/tcp/localhost/5900/";
        let opening = || {
            http::Request::get(path)
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
        };
        assert!(asked(request(opening())).is_err());
        let binary = opening().header("sec-websocket-protocol", "binary");
        assert!(asked(request(binary)).is_err());
        let ours = opening().header("sec-websocket-protocol", "binary, connect-tcp");
        assert!(asked(request(ours)).is_ok());
        assert!(asked(request(http::Request::get(path))).is_err());
    }

    #[test]
    fn only_the_selectors_and_the_token_go_on() {
        let (asked, parts) = asked(request(
            http::Request::builder()
                .method(Method::CONNECT)
                .uri("localhost:5900")
                .header("proxy-authorization", "Bearer abc")
                .header("authorization", "Bearer for-someone-else")
                .header("cookie", "a=b")
                .header(proxy::SERVICE_ID, "one"),
        ))
        .unwrap();
        let sent = opening(asked.form, asked.target.as_ref(), &parts).unwrap();
        assert_eq!(sent.uri(), "/.well-known/masque/tcp/localhost/5900/");
        assert_eq!(sent.headers()[header::AUTHORIZATION], "Bearer abc");
        assert_eq!(sent.headers()[proxy::SERVICE_ID], "one");
        assert_eq!(sent.headers().len(), 2);
    }
}
