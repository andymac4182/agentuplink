//! HTTP CONNECT to a device of one's own (docs/connect.md).
//!
//! A device's address is a proxy for its owner.  The relay ends the client's
//! HTTP, whichever form it has, and asks the device to open the target; the
//! device's own rules decide whether it does.  The client hears of a success
//! only once the device has the connection, and whatever it sends before
//! that goes no further.
//!
//! An address that anyone may open is still its owner's alone here.

use std::{sync::Arc, time::Duration};

use axum::{body::Body, response::Response};
use http::{Request, Version, request::Parts};
use tokio::{sync::watch, time::Instant};
use tunnel_catalog::PublicAddress;
use tunnel_connect::{
    Asked, Client as Connection, Form, Refusal, carrier, carry, name_device, token,
};
use tunnel_connector::TunnelIo;

use crate::{
    edge::mark_error,
    identity::AccessError,
    share::{Held, Shares},
    signin::Client,
    tenant::{ClientAddress, Tenant},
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

impl From<AccessError> for Refusal {
    fn from(error: AccessError) -> Self {
        match error {
            AccessError::Invalid | AccessError::NotAuthorized => Self::SignIn,
            AccessError::Store | AccessError::Internal => Self::Unavailable,
        }
    }
}

/// Say no, under both names that an address has for it.
pub(crate) fn refuse(refusal: Refusal, form: Form, version: Version) -> Response {
    let mut response = refusal.answer(form, version);
    mark_error(response.headers_mut(), refusal.code());
    response
}

/// The connections that share one of HTTP/2.
#[derive(Clone, Default)]
pub(crate) struct Streams(Arc<watch::Sender<usize>>);

impl Streams {
    /// Returns once there was none for `idle`, however short the last was.
    pub async fn unused(&self, idle: Duration) {
        let mut open = self.0.subscribe();
        loop {
            let changed = if *open.borrow_and_update() > 0 {
                open.changed().await.is_ok()
            } else {
                matches!(tokio::time::timeout(idle, open.changed()).await, Ok(Ok(())))
            };
            if !changed {
                return;
            }
        }
    }

    fn open(self) -> Counted {
        self.0.send_modify(|open| *open += 1);
        Counted(self)
    }
}

struct Counted(Streams);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.0.send_modify(|open| *open -= 1);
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

impl Permit {
    /// Decide who asks and whether the address is theirs.
    async fn of(
        tenant: Arc<Tenant>,
        name: &str,
        form: Form,
        parts: &Parts,
    ) -> Result<Self, Refusal> {
        let own = |found: Option<PublicAddress>, account: &str| {
            found
                .filter(|address| address.account == account)
                .ok_or(Refusal::NotYours)
        };
        if let Some(token) = token(&parts.headers, &carrier(form)) {
            let grants = tenant.identity.grants();
            let found = grants.named_by_access_token(&token).await;
            let (id, grant) = found
                .map_err(|error| Refusal::from(AccessError::from(error)))?
                .filter(|(_, grant)| grant.client_id == CLIENT_ID)
                .ok_or(Refusal::SignIn)?;
            let allowed = tenant
                .identity
                .is_allowed_since(&grant.account, grant.created_at)
                .await
                .map_err(|error| Refusal::from(AccessError::from(error)))?;
            if !allowed {
                return Err(Refusal::SignIn);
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
            return Err(Refusal::SignIn);
        }
        let address = tenant.address(name).await?.ok_or(Refusal::SignIn)?;
        let (id, account) = visit::visitor(&tenant, &address, parts)
            .await?
            .ok_or(Refusal::SignIn)?;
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
        until_ended(&self.tenant.streams, || self.still_holds()).await
    }
}

/// Keep watching for shutdown and for the last answer to expire even while
/// a check is waiting for the store.
async fn until_ended<F: Future<Output = Result<bool, AccessError>>>(
    streams: &tokio_util::sync::CancellationToken,
    check: impl Fn() -> F,
) -> &'static str {
    let mut deadline = Instant::now() + WITHOUT_ANSWER;
    loop {
        let next = async {
            tokio::time::sleep(ASK_AGAIN).await;
            check().await
        };
        let answer = tokio::select! {
            biased;
            () = streams.cancelled() => return "the relay closed it",
            () = tokio::time::sleep_until(deadline) => return "access could not be checked",
            answer = next => answer,
        };
        match answer {
            Ok(true) => deadline = Instant::now() + WITHOUT_ANSWER,
            Ok(false) => return "access ended",
            Err(_) => {}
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
    let streams = parts.extensions.remove::<Streams>();
    let opened = async {
        // Who asks comes first: strangers learn nothing about targets.
        let permit = Permit::of(tenant, name, form, &parts).await?;
        // Theirs counts from here.  Strangers do not keep a connection.
        let counted = streams.map(Streams::open);
        let mut target = target.ok_or(Refusal::BadTarget)?;
        let own = permit.tenant.public_host(name);
        name_device(&mut target, own.split(':').next().unwrap_or_default());
        let (id, account) = (permit.tenant.id, &permit.account);
        let device = permit.address.device_id;
        let held = shares
            .connect(client, id, account, device)
            .ok_or(Refusal::Busy)?;
        let stream = permit.tenant.tunnels.connect(device, &target).await;
        let stream = stream.inspect_err(|refusal| {
            tracing::info!(
                device_id = %device, target = %target, form = form.name(),
                "public: connect refused: {}", refusal.code()
            );
        })?;
        Ok::<_, Refusal>((permit, target, held, stream, counted))
    };
    let (permit, target, held, stream, counted) = match opened.await {
        Ok(opened) => opened,
        Err(refusal) => return refuse(refusal, form, version),
    };
    let open = Open {
        counted,
        form,
        target: target.to_string(),
        permit,
        held,
        stream,
    };
    let carry = move |client| open.carry(client);
    tunnel_connect::accept(form, target.protocol, parts, carry).await
}

struct Open {
    counted: Option<Counted>,
    form: Form,
    target: String,
    permit: Permit,
    held: Held,
    stream: TunnelIo,
}

impl Open {
    async fn carry(self, client: Connection) {
        let (_held, _counted) = (self.held, self.counted);
        let (device_id, target) = (self.permit.address.device_id, self.target);
        let (form, since) = (self.form.name(), Instant::now());
        tracing::info!(%device_id, target, form, "public: connect opened");
        let mut stream = self.stream;
        let carried = carry(client, &mut stream, self.permit.ends()).await;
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

    #[tokio::test(start_paused = true)]
    async fn tenant_shutdown_interrupts_a_pending_connect_check() {
        let streams = tokio_util::sync::CancellationToken::new();
        let checking = tokio::sync::Notify::new();
        let ends = until_ended(&streams, || {
            checking.notify_one();
            std::future::pending()
        });
        let close = async {
            checking.notified().await;
            streams.cancel();
        };
        let (why, ()) = tokio::time::timeout(ASK_AGAIN + Duration::from_secs(1), async {
            tokio::join!(ends, close)
        })
        .await
        .expect("the relay can close a connection while the check is pending");
        assert_eq!(why, "the relay closed it");
    }

    async fn check_expires<F: Future<Output = Result<bool, AccessError>>>(
        deadline: Instant,
        check: impl Fn() -> F,
    ) {
        let streams = tokio_util::sync::CancellationToken::new();
        let ends = until_ended(&streams, check);
        let why = tokio::time::timeout_at(deadline + ASK_AGAIN, ends)
            .await
            .expect("an unanswered check must not extend the deadline");
        assert_eq!(why, "access could not be checked");
        // Leave room only for timer rounding under the paused clock.
        assert!((deadline..deadline + Duration::from_millis(10)).contains(&Instant::now()));
    }

    #[tokio::test(start_paused = true)]
    async fn connect_without_an_answer_stops_at_the_deadline() {
        check_expires(Instant::now() + WITHOUT_ANSWER, || async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            Err(AccessError::Store)
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_connect_check_expires_at_the_deadline() {
        check_expires(Instant::now() + WITHOUT_ANSWER, std::future::pending).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_connect_check_at_expiry_cannot_extend_the_deadline() {
        let deadline = Instant::now() + WITHOUT_ANSWER;
        check_expires(deadline, || async {
            tokio::time::sleep_until(deadline).await;
            Ok(true)
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_connect_check_just_before_expiry_renews_the_full_minute() {
        let answered = Instant::now() + WITHOUT_ANSWER - Duration::from_millis(100);
        check_expires(answered + WITHOUT_ANSWER, || async {
            if Instant::now() >= answered {
                return std::future::pending().await;
            }
            tokio::time::sleep_until(answered).await;
            Ok(true)
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_successful_connect_check_renews_the_deadline() {
        let streams = tokio_util::sync::CancellationToken::new();
        let began = Instant::now();
        let why = until_ended(&streams, || {
            let elapsed = began.elapsed();
            std::future::ready(
                if elapsed.as_secs() == (WITHOUT_ANSWER - ASK_AGAIN).as_secs() {
                    Ok(true)
                } else if elapsed >= WITHOUT_ANSWER + ASK_AGAIN {
                    Ok(false)
                } else {
                    Err(AccessError::Store)
                },
            )
        })
        .await;
        assert_eq!(why, "access ended");
        assert_eq!(
            began.elapsed().as_secs(),
            (WITHOUT_ANSWER + ASK_AGAIN).as_secs()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_was_just_used_is_not_unused() {
        const IDLE: Duration = Duration::from_secs(30);
        let started = Instant::now();
        let streams = Streams::default();
        let unused = async {
            streams.unused(IDLE).await;
            started.elapsed()
        };
        let used = async {
            // Over before anybody could look.
            tokio::time::sleep(Duration::from_secs(29)).await;
            drop(streams.clone().open());
            tokio::time::sleep(Duration::from_secs(29)).await;
            let open = streams.clone().open();
            tokio::time::sleep(Duration::from_secs(300)).await;
            drop(open);
        };
        let (after, ()) = tokio::join!(unused, used);
        assert_eq!(after.as_secs(), 29 + 29 + 300 + 30);
    }
}
