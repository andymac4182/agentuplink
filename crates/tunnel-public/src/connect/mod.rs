//! HTTP CONNECT to a device of one's own (docs/connect.md).
//!
//! A device's address is a proxy for its owner.  The relay ends the client's
//! HTTP, whichever form it has, and asks the device to open the target; the
//! device's own rules decide whether it does.  The client hears of a success
//! only once the device has the connection, and whatever it sends before
//! that goes no further.
//!
//! An address that anyone may open is still its owner's alone here.

mod carry;
mod request;
mod websocket;

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    body::Body,
    extract::{FromRequestParts, WebSocketUpgrade},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use http::{HeaderMap, HeaderValue, Request, StatusCode, Version, header, request::Parts};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};
use tunnel_catalog::PublicAddress;
use tunnel_connector::{CapsuleIo, Protocol, TunnelIo};

pub(crate) use request::{Asked, Form, asked, is_connect};

use crate::{
    edge::mark_error,
    identity::AccessError,
    share::{Held, Shares},
    signin::Client,
    tenant::{ClientAddress, Tenant},
    tunnels::{ConnectError, TunnelError},
    visit,
};

/// The app that people sign in to for this.  Its tokens stand for nothing
/// else, and no other app's tokens connect.
pub const CLIENT_ID: &str = tunnel_connector::CONNECT_CLIENT_ID;

/// How often an open connection asks whether it may go on.
const ASK_AGAIN: Duration = Duration::from_secs(10);
/// How long it goes on while nobody can say.
const WITHOUT_ANSWER: Duration = Duration::from_secs(60);

pub(crate) fn client() -> Client {
    Client {
        id: CLIENT_ID,
        name: Some("Agent Uplink connections"),
        answers: Vec::new(),
        device: true,
    }
}

/// Why a client gets no connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Problem {
    /// The request names no target.
    BadTarget,
    SignIn,
    /// No device of this person's, and nobody learns whether of another's.
    NotYours,
    NotAllowed,
    TooOld,
    Tunnel(TunnelError),
    Store,
}

impl From<AccessError> for Problem {
    fn from(error: AccessError) -> Self {
        match error {
            AccessError::Invalid | AccessError::NotAuthorized => Self::SignIn,
            AccessError::Store | AccessError::Internal => Self::Store,
        }
    }
}

impl From<ConnectError> for Problem {
    fn from(error: ConnectError) -> Self {
        match error {
            ConnectError::Tunnel(error) => Self::Tunnel(error),
            ConnectError::NotAllowed => Self::NotAllowed,
            ConnectError::TooOld => Self::TooOld,
        }
    }
}

impl Problem {
    /// The status, our name for it, the one of RFC 9209, and words.
    const fn about(self) -> (StatusCode, &'static str, &'static str, &'static str) {
        match self {
            Self::BadTarget => (
                StatusCode::BAD_REQUEST,
                "bad_target",
                "http_request_error",
                "name a host and a port, such as localhost:5900",
            ),
            Self::SignIn => (
                StatusCode::UNAUTHORIZED,
                "sign_in_required",
                "http_request_denied",
                "sign in as the device's owner; `tunnel-exit-node forward` does it for you",
            ),
            Self::NotYours => (
                StatusCode::FORBIDDEN,
                "not_your_device",
                "http_request_denied",
                "you have no device of this name",
            ),
            Self::NotAllowed => (
                StatusCode::FORBIDDEN,
                "not_allowed",
                "destination_ip_prohibited",
                "the device does not open this; `tunnel-exit-node allow` on it does",
            ),
            Self::TooOld => (
                StatusCode::BAD_GATEWAY,
                "device_too_old",
                "proxy_configuration_error",
                "the device's program is too old for this; update it",
            ),
            Self::Tunnel(TunnelError::Down) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "device_offline",
                "destination_unavailable",
                "the device is not connected",
            ),
            Self::Tunnel(TunnelError::OriginUnreachable) => (
                StatusCode::BAD_GATEWAY,
                "service_unreachable",
                "connection_refused",
                "nothing answers there",
            ),
            Self::Tunnel(TunnelError::Timeout) => (
                StatusCode::GATEWAY_TIMEOUT,
                "device_timeout",
                "connection_timeout",
                "the device did not get an answer in time",
            ),
            Self::Tunnel(TunnelError::Busy) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "busy",
                "connection_limit_reached",
                "too many connections",
            ),
            Self::Store => (
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "proxy_internal_error",
                "the relay cannot look this up now",
            ),
        }
    }

    pub fn answer(self, form: Form, version: Version) -> Response {
        let (status, code, error, words) = self.about();
        let proxy = form == Form::Classic;
        let status = if proxy && status == StatusCode::UNAUTHORIZED {
            StatusCode::PROXY_AUTHENTICATION_REQUIRED
        } else {
            status
        };
        let mut response = (
            status,
            [
                (header::CONTENT_TYPE, "text/plain; charset=UTF-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            format!("{words}\n"),
        )
            .into_response();
        let headers = response.headers_mut();
        mark_error(headers, code);
        if let Ok(value) = HeaderValue::try_from(format!("agentuplink; error={error}")) {
            headers.insert("proxy-status", value);
        }
        if self == Self::SignIn {
            let name = if proxy {
                header::PROXY_AUTHENTICATE
            } else {
                header::WWW_AUTHENTICATE
            };
            for scheme in ["Bearer realm=\"device\"", "Basic realm=\"device\""] {
                headers.append(&name, HeaderValue::from_static(scheme));
            }
        }
        if self == Self::Tunnel(TunnelError::Busy) {
            headers.insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        // A client may have sent bytes for the connection it hoped to have.
        // They must not be read as its next request (CVE-2025-64763).
        if version < Version::HTTP_2 {
            headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        response
    }
}

/// The connections that share one of HTTP/2.
#[derive(Clone, Default)]
pub(crate) struct Streams(Arc<AtomicUsize>);

impl Streams {
    pub fn any(&self) -> bool {
        self.0.load(Ordering::Relaxed) > 0
    }

    fn open(self) -> Counted {
        self.0.fetch_add(1, Ordering::Relaxed);
        Counted(self)
    }
}

struct Counted(Streams);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What let someone in, to be asked again while the connection lasts.
enum Proof {
    /// A sign-in to [`CLIENT_ID`].
    SignIn(String),
    /// A browser's session at the address.
    Visit(String),
}

struct Permit {
    tenant: Arc<Tenant>,
    account: String,
    proof: Proof,
    address: PublicAddress,
}

/// The token in a header: a bearer's, or the password of clients that know
/// nothing but names and passwords.
fn token(headers: &HeaderMap, name: &header::HeaderName) -> Option<String> {
    let (scheme, value) = headers.get(name)?.to_str().ok()?.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        return Some(value.trim().to_owned());
    }
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let pair = String::from_utf8(STANDARD.decode(value.trim()).ok()?).ok()?;
    pair.split_once(':')
        .map(|(_, password)| password.to_owned())
}

impl Permit {
    /// Decide who asks and whether the address is theirs.
    async fn of(
        tenant: Arc<Tenant>,
        name: &str,
        form: Form,
        parts: &Parts,
    ) -> Result<Self, Problem> {
        let carrier = if form == Form::Classic {
            header::PROXY_AUTHORIZATION
        } else {
            header::AUTHORIZATION
        };
        let own = |found: Option<PublicAddress>, account: &str| {
            found
                .filter(|address| address.account == account)
                .ok_or(Problem::NotYours)
        };
        if let Some(token) = token(&parts.headers, &carrier) {
            let grants = tenant.identity.grants();
            let found = grants.named_by_access_token(&token).await;
            let (id, grant) = found
                .map_err(|error| Problem::from(AccessError::from(error)))?
                .filter(|(_, grant)| grant.client_id == CLIENT_ID)
                .ok_or(Problem::SignIn)?;
            let allowed = tenant
                .identity
                .is_allowed_since(&grant.account, grant.created_at)
                .await
                .map_err(|error| Problem::from(AccessError::from(error)))?;
            if !allowed {
                return Err(Problem::SignIn);
            }
            let address = own(tenant.address(name).await?, &grant.account)?;
            return Ok(Self {
                account: grant.account,
                proof: Proof::SignIn(id),
                address,
                tenant,
            });
        }
        // Only a browser has nothing else to show, and it has only WebSockets.
        if form != Form::WebSocket {
            return Err(Problem::SignIn);
        }
        let address = tenant.address(name).await?.ok_or(Problem::SignIn)?;
        let (id, account) = visit::visitor(&tenant, &address, parts)
            .await?
            .ok_or(Problem::SignIn)?;
        let address = own(Some(address), &account)?;
        Ok(Self {
            account,
            proof: Proof::Visit(id),
            address,
            tenant,
        })
    }

    async fn still_holds(&self) -> Result<bool, AccessError> {
        let device = self.address.device_id;
        let Some(address) = self.tenant.address_of(device).await? else {
            return Ok(false);
        };
        if address.account != self.account {
            return Ok(false);
        }
        match &self.proof {
            Proof::SignIn(id) => {
                let Some(grant) = self.tenant.identity.grants().by_id(id).await? else {
                    return Ok(false);
                };
                let since = grant.created_at;
                let identity = &self.tenant.identity;
                Ok(identity.is_allowed_since(&self.account, since).await?)
            }
            Proof::Visit(id) => {
                let account = visit::account_of(&self.tenant, &address, id).await?;
                Ok(account.as_ref() == Some(&self.account))
            }
        }
    }

    /// Returns when the connection must end, and says why.
    async fn ends(self) -> &'static str {
        let mut answered = Instant::now();
        loop {
            tokio::select! {
                () = self.tenant.streams.cancelled() => return "the relay closed it",
                () = tokio::time::sleep(ASK_AGAIN) => {}
            }
            match self.still_holds().await {
                Ok(true) => answered = Instant::now(),
                Ok(false) => return "access ended",
                Err(_) if answered.elapsed() > WITHOUT_ANSWER => {
                    return "access could not be checked";
                }
                Err(_) => {}
            }
        }
    }
}

/// Serve one request to connect through the device called `name`.
pub(crate) async fn serve(
    tenant: Arc<Tenant>,
    shares: &Shares,
    name: &str,
    ClientAddress(client): ClientAddress,
    Asked { form, target }: Asked,
    request: Request<Body>,
) -> Response {
    let version = request.version();
    let (mut parts, _) = request.into_parts();
    let opened = async {
        // Who asks comes first: strangers learn nothing about targets.
        let permit = Permit::of(tenant, name, form, &parts).await?;
        let mut target = target.ok_or(Problem::BadTarget)?;
        let own = permit.tenant.public_host(name);
        request::name_device(&mut target, own.split(':').next().unwrap_or_default());
        let (id, account) = (permit.tenant.id, &permit.account);
        let device = permit.address.device_id;
        let held = shares
            .connect(client, id, account, device)
            .ok_or(Problem::Tunnel(TunnelError::Busy))?;
        let stream = permit.tenant.tunnels.connect(device, &target).await;
        let stream = stream.map_err(|error| {
            let problem = Problem::from(error);
            tracing::info!(
                device_id = %device, target = %target, form = form.name(),
                "public: connect refused: {}", problem.about().1
            );
            problem
        })?;
        Ok::<_, Problem>((permit, target, held, stream))
    };
    let (permit, target, held, stream) = match opened.await {
        Ok(opened) => opened,
        Err(problem) => return problem.answer(form, version),
    };
    let open = Open {
        counted: parts.extensions.remove::<Streams>().map(Streams::open),
        form,
        protocol: target.protocol,
        target: target.to_string(),
        permit,
        held,
        stream,
    };
    if form == Form::WebSocket {
        // A name some clients ask for and some require (websockify).
        return match WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
            Ok(upgrade) => websocket::limits(upgrade)
                .protocols([websocket::CAPSULES, "binary"])
                .on_upgrade(move |socket| async move {
                    if open.protocol == Protocol::Udp {
                        return open.carry(websocket::Datagrams::new(socket)).await;
                    }
                    let bytes = websocket::Bytes::new(socket);
                    if bytes.has_capsules() {
                        open.carry(CapsuleIo::new(bytes)).await;
                    } else {
                        open.carry(bytes).await;
                    }
                }),
            Err(refused) => {
                let mut response = refused.into_response();
                let close = HeaderValue::from_static("close");
                response.headers_mut().insert(header::CONNECTION, close);
                response
            }
        };
    }
    let Some(upgrade) = parts.extensions.remove::<hyper::upgrade::OnUpgrade>() else {
        return Problem::BadTarget.answer(form, version);
    };
    tokio::spawn(async move {
        // The client may leave before it has the answer.
        let Ok(client) = upgrade.await else { return };
        let client = TokioIo::new(client);
        match form {
            Form::Capsules if open.protocol == Protocol::Tcp => {
                open.carry(CapsuleIo::new(client)).await;
            }
            Form::Classic if version == Version::HTTP_2 => {
                open.carry(carry::Whole::new(client)).await;
            }
            // UDP is in capsules already, which the device reads itself.
            _ => open.carry(client).await,
        }
    });
    let mut response = StatusCode::OK.into_response();
    let headers = response.headers_mut();
    if form == Form::Capsules {
        headers.insert("capsule-protocol", HeaderValue::from_static("?1"));
        if version < Version::HTTP_2 {
            headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            let token = HeaderValue::from_static(target.protocol.upgrade_token());
            headers.insert(header::UPGRADE, token);
            *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        }
    }
    response
}

struct Open {
    counted: Option<Counted>,
    form: Form,
    protocol: Protocol,
    target: String,
    permit: Permit,
    held: Held,
    stream: TunnelIo,
}

impl Open {
    async fn carry(self, client: impl AsyncRead + AsyncWrite) {
        let (_held, _counted) = (self.held, self.counted);
        let (device_id, target) = (self.permit.address.device_id, self.target);
        let (form, since) = (self.form.name(), Instant::now());
        tracing::info!(%device_id, target, form, "public: connect opened");
        let mut stream = self.stream;
        let carried = carry::carry(client, &mut stream, self.permit.ends()).await;
        if !carried.done {
            stream.abort();
        }
        tracing::info!(
            %device_id, target, form,
            sent = carried.sent, received = carried.received,
            seconds = since.elapsed().as_secs(),
            "public: connect closed: {}", carried.why
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_a_bearers_or_a_password() {
        let read = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::PROXY_AUTHORIZATION,
                HeaderValue::try_from(value).unwrap(),
            );
            token(&headers, &header::PROXY_AUTHORIZATION)
        };
        assert_eq!(read("Bearer abc").as_deref(), Some("abc"));
        let basic = STANDARD.encode("anyone:a:b");
        assert_eq!(read(&format!("basic {basic}")).as_deref(), Some("a:b"));
        for wrong in ["abc", "Digest abc", "Basic ???", "Basic YWJj"] {
            assert_eq!(read(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_refusal_leaves_no_connection_to_smuggle_in() {
        for (version, closes) in [(Version::HTTP_11, true), (Version::HTTP_2, false)] {
            let refused = Problem::NotAllowed.answer(Form::Classic, version);
            assert_eq!(refused.headers().contains_key(header::CONNECTION), closes);
        }
        let classic = Problem::SignIn.answer(Form::Classic, Version::HTTP_11);
        assert_eq!(classic.status().as_u16(), 407);
        assert!(classic.headers().contains_key(header::PROXY_AUTHENTICATE));
        let other = Problem::SignIn.answer(Form::WebSocket, Version::HTTP_11);
        assert_eq!(other.status().as_u16(), 401);
        assert!(other.headers().contains_key(header::WWW_AUTHENTICATE));
    }
}
