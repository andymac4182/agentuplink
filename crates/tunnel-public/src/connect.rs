//! HTTP CONNECT to a device of one's own (docs/connect.md).
//!
//! A device's address is a proxy for its owner.  The relay ends the client's
//! HTTP, whichever form it has, and asks the device to open the target; the
//! device's own rules decide whether it does.  The client hears of a success
//! only once the device has the connection, and whatever it sends before
//! that goes no further.
//!
//! An address that anyone may open is still its owner's alone here.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};

use axum::{body::Body, response::Response};
use http::{Request, Version, request::Parts};
use tokio::sync::Notify;
use tokio::time::Instant;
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
pub(crate) struct Streams(Arc<StreamsInner>);

#[derive(Default)]
struct StreamsInner {
    open: AtomicUsize,
    activity: AtomicU64,
    changed: Notify,
}

impl Streams {
    /// Returns once there was none for `idle`, however short the last was.
    pub async fn unused(&self, idle: Duration) {
        loop {
            let notified = self.0.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let activity = self.0.activity.load(SeqCst);
            if self.0.open.load(SeqCst) > 0 {
                notified.await;
                continue;
            }
            match tokio::time::timeout(idle, notified).await {
                Ok(()) => continue,
                Err(_)
                    if self.0.open.load(SeqCst) == 0
                        && self.0.activity.load(SeqCst) == activity =>
                {
                    return;
                }
                Err(_) => {}
            }
        }
    }

    fn open(self) -> Counted {
        self.0.activity.fetch_add(1, SeqCst);
        if self.0.open.fetch_add(1, SeqCst) == 0 {
            self.0.changed.notify_waiters();
        }
        Counted(self)
    }
}

struct Counted(Streams);

impl Drop for Counted {
    fn drop(&mut self) {
        if self.0.0.open.fetch_sub(1, SeqCst) == 1 {
            self.0.0.changed.notify_waiters();
        }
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

    #[tokio::test(start_paused = true)]
    async fn a_rapid_connection_restarts_the_idle_timer() {
        const IDLE: Duration = Duration::from_secs(30);
        let streams = Streams::default();
        let waiting = streams.clone();
        let unused = tokio::spawn(async move { waiting.unused(IDLE).await });
        tokio::task::yield_now().await;

        tokio::time::advance(Duration::from_secs(29)).await;
        tokio::task::yield_now().await;
        drop(streams.clone().open());
        tokio::task::yield_now().await;

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(!unused.is_finished());

        tokio::time::advance(Duration::from_secs(29)).await;
        tokio::task::yield_now().await;
        unused.await.unwrap();
    }
}
