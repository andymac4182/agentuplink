//! All machines that an app reaches this way.
//!
//! The app's own side of this is `SealedMachineGateway` in T3 Code, and what
//! goes in and out is what its desktop app has for the same
//! (`apps/desktop/src/sealed/SealedMachines.ts` there).

use std::{
    collections::{HashMap, hash_map::Entry},
    io,
    path::PathBuf,
    sync::Arc,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tunnel_sealed::{Fingerprint, Invite, app::AppKey};
use zeroize::Zeroizing;

use crate::{
    dial,
    door::Address,
    gateway::{Failed, Gateway, Options},
    tickets::Tickets,
};

#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    /// A file of the app's own ([`crate::tickets`]).
    #[serde(default)]
    pub tickets: Option<PathBuf>,
    /// More certificates that may vouch for a relay, as PEM.
    #[serde(default)]
    pub roots: Option<String>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, serde::Deserialize)]
pub struct Machine {
    pub hostname: String,
    /// The [`Fingerprint`] of its key.  Only the machine itself may say it.
    pub key: String,
}

impl Machine {
    fn id(&self) -> String {
        format!("{}/{}", self.hostname, self.key)
    }
}

#[derive(Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Open {
    pub machine: Machine,
    /// This app's own key at the machine, as an answer gave it.  Without one
    /// a key is made.
    #[serde(default)]
    pub app_key: Option<String>,
    /// Of a link that the machine made.  It lets one app in, once.
    #[serde(default)]
    pub invite_secret: Option<String>,
    /// What the machine calls this device in its list.
    #[serde(default)]
    pub device_name: String,
}

/// What an app can ask for.
#[derive(Clone, serde::Deserialize)]
#[serde(tag = "call", rename_all = "kebab-case")]
pub enum Call {
    Open(Open),
    Close {
        machine: Machine,
    },
    /// The app is no longer in front.
    Away,
    /// It is in front again.
    Back,
    /// The device is on another network.
    Redial,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Failure {
    /// Whoever answered does not hold the machine's key.  Nothing of the
    /// app's was sent to it.
    WrongKey,
    /// The machine does not know this app, or removed it.
    NotApproved,
    /// The link was used or ran out.
    LinkInvalid,
    /// No sealed connection came about.  The reason can be the network, or
    /// whoever carries it.
    Unreachable,
}

#[derive(Clone, serde::Serialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum Answer {
    Open {
        http_base_url: String,
        ws_base_url: String,
        app_key: String,
    },
    Failed {
        failure: Failure,
        detail: String,
    },
    Done,
}

impl From<Failed> for Answer {
    fn from(failed: Failed) -> Self {
        Self::Failed {
            failure: failed.failure,
            detail: failed.detail.to_string(),
        }
    }
}

enum Ask {
    Call(Call, oneshot::Sender<Reply>),
    /// Only the owner may replace a working gateway or answer a pending open.
    Finished(String, broadcast::Sender<Answer>, Result<Address, Failed>),
}

enum Reply {
    Now(Answer),
    Opening(broadcast::Receiver<Answer>),
}

#[derive(Clone)]
struct Opened {
    app_key: Arc<Zeroizing<String>>,
    invite: Option<String>,
    gateway: Gateway,
}

impl Opened {
    fn matches(&self, key: &str, invite: Option<&str>) -> bool {
        self.app_key.as_str() == key && (invite.is_none() || self.invite.as_deref() == invite)
    }

    fn answer(&self, address: &Address) -> Answer {
        Answer::Open {
            http_base_url: address.base_url("http"),
            ws_base_url: address.base_url("ws"),
            app_key: self.app_key.to_string(),
        }
    }
}

struct Opening {
    candidate: Opened,
    /// After a redial, a failure says nothing about the previous connection.
    first_network: Option<watch::Receiver<()>>,
    /// Each caller holds its own receiver for the single answer.
    answer: broadcast::Sender<Answer>,
}

struct LinkKey {
    app_key: Arc<Zeroizing<String>>,
    binding: Binding,
}

/// Different machine addresses can use one invitation. Callers sharing an
/// opening count once. A single uncertain or accepted attempt keeps the key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Binding {
    Provisional(usize),
    Retained,
}

enum Attempt {
    Started,
    NotSent,
    PossiblySent,
}

impl Binding {
    fn after(self, attempt: Attempt) -> Self {
        match (self, attempt) {
            (Self::Provisional(n), Attempt::Started) => Self::Provisional(n + 1),
            (Self::Provisional(n), Attempt::NotSent) => Self::Provisional(n - 1),
            (Self::Retained, _) | (_, Attempt::PossiblySent) => Self::Retained,
        }
    }
}

/// Each clone is the same app.  All of it ends with the last one.
#[derive(Clone)]
pub struct App(mpsc::Sender<Ask>);

impl App {
    /// Within a Tokio runtime.
    ///
    /// # Errors
    /// Roots that cannot be read.
    pub fn start(config: &Config) -> io::Result<Self> {
        let (asks, asked) = mpsc::channel(64);
        let owner = Owner {
            tls: dial::tls(config.roots.as_deref())?,
            tickets: Tickets::kept_in(config.tickets.clone()),
            machines: HashMap::new(),
            opening: HashMap::new(),
            away: false,
            keys_of_links: HashMap::new(),
            asks: asks.downgrade(),
            stop: CancellationToken::new(),
        };
        tokio::spawn(owner.run(asked));
        Ok(Self(asks))
    }

    /// Resolves once `call` has its turn, with what waits for its answer.
    pub async fn ask(&self, call: Call) -> impl Future<Output = Answer> + Send + use<> {
        let (tell, told) = oneshot::channel();
        // Not sent is not answered either.
        let _ = self.0.send(Ask::Call(call, tell)).await;
        async move {
            let answer = match told.await {
                Ok(Reply::Now(answer)) => Some(answer),
                Ok(Reply::Opening(mut opening)) => opening.recv().await.ok(),
                Err(_) => None,
            };
            answer.unwrap_or_else(|| Failed::new(Failure::Unreachable, "the app ends").into())
        }
    }

    pub async fn call(&self, call: Call) -> Answer {
        self.ask(call).await.await
    }
}

struct Owner {
    tls: Arc<rustls::ClientConfig>,
    tickets: Tickets,
    machines: HashMap<String, Opened>,
    opening: HashMap<String, Opening>,
    away: bool,
    /// A machine may let this app in and the answer get lost.  The same link
    /// then works again, but only for the same key.
    keys_of_links: HashMap<String, LinkKey>,
    asks: mpsc::WeakSender<Ask>,
    /// Ends all gateways, also those that nothing is kept of yet.
    stop: CancellationToken,
}

impl Owner {
    async fn run(mut self, mut asked: mpsc::Receiver<Ask>) {
        while let Some(ask) = asked.recv().await {
            match ask {
                Ask::Call(call, tell) => self.call(call, tell).await,
                Ask::Finished(id, answer, result) => self.finish(id, &answer, result),
            }
        }
        self.stop.cancel();
    }

    async fn call(&mut self, call: Call, tell: oneshot::Sender<Reply>) {
        let answer = match call {
            Call::Open(open) => {
                self.open(open, tell).await;
                return;
            }
            Call::Close { machine } => {
                let id = machine.id();
                if let Some(opening) = self.opening.remove(&id) {
                    self.cancel(opening);
                }
                if let Some(opened) = self.machines.remove(&id) {
                    opened.gateway.close();
                }
                self.tickets.forget(&id).await;
                Answer::Done
            }
            Call::Away => {
                self.away = true;
                for gateway in self.gateways() {
                    gateway.away().await;
                }
                Answer::Done
            }
            Call::Back => {
                self.away = false;
                for gateway in self.gateways() {
                    gateway.back().await;
                }
                Answer::Done
            }
            Call::Redial => {
                for gateway in self.gateways() {
                    gateway.redial().await;
                }
                Answer::Done
            }
        };
        let _ = tell.send(Reply::Now(answer));
    }

    /// An opening already owns a listener and may be dialing.
    fn gateways(&self) -> impl Iterator<Item = &Gateway> {
        self.machines
            .values()
            .chain(self.opening.values().map(|opening| &opening.candidate))
            .map(|opened| &opened.gateway)
    }

    fn cancel(&mut self, opening: Opening) {
        self.settle_link(&opening, None);
        opening.candidate.gateway.close();
        let _ = opening
            .answer
            .send(Failed::new(Failure::Unreachable, "put away").into());
    }

    fn settle_link(&mut self, opening: &Opening, failure: Option<&Failed>) {
        let (Some(secret), Some(network)) = (&opening.candidate.invite, &opening.first_network)
        else {
            return;
        };
        let Some(link) = self.keys_of_links.get_mut(secret) else {
            return;
        };
        let outcome = if failure.is_some_and(|failed| failed.before_send)
            && matches!(network.has_changed(), Ok(false))
        {
            Attempt::NotSent
        } else {
            Attempt::PossiblySent
        };
        link.binding = link.binding.after(outcome);
        if link.binding == Binding::Provisional(0) {
            self.keys_of_links.remove(secret);
        }
    }

    fn finish(
        &mut self,
        id: String,
        answer: &broadcast::Sender<Answer>,
        result: Result<Address, Failed>,
    ) {
        // Close or another replacement may have taken its turn while this opened.
        let Entry::Occupied(entry) = self.opening.entry(id) else {
            return;
        };
        if !entry.get().answer.same_channel(answer) {
            return;
        }
        let (id, opening) = entry.remove_entry();
        self.settle_link(&opening, result.as_ref().err());
        let candidate = opening.candidate;
        let reply = match result {
            Ok(address) => {
                let reply = candidate.answer(&address);
                if let Some(previous) = self.machines.insert(id, candidate) {
                    previous.gateway.close();
                }
                reply
            }
            Err(failed) => {
                candidate.gateway.close();
                failed.into()
            }
        };
        let _ = answer.send(reply);
    }

    async fn open(&mut self, open: Open, tell: oneshot::Sender<Reply>) {
        let id = open.machine.id();
        let (app_key, options) = match self.options(&open) {
            Ok(options) => options,
            Err(failed) => {
                let _ = tell.send(Reply::Now(failed.into()));
                return;
            }
        };
        // The machine can have accepted the first key before we hear its
        // welcome. A conflicting call must leave that key and waiter alone.
        if let Some(secret) = &open.invite_secret
            && let Some(bound) = self.keys_of_links.get(secret)
            && bound.app_key != app_key
        {
            let failed = Failed::new(Failure::LinkInvalid, "this link belongs to another app key");
            let _ = tell.send(Reply::Now(failed.into()));
            return;
        }
        // A saved key alone can still use its working gateway while a fresh
        // invitation for that very key is waiting for a welcome.
        let matches = |it: &Opened| it.matches(&app_key, open.invite_secret.as_deref());
        if let Some(opened) = self.machines.get(&id).filter(|it| matches(it)).cloned() {
            tokio::spawn(async move {
                let answer = match opened.gateway.open().await {
                    Ok(address) => opened.answer(&address),
                    Err(failed) => failed.into(),
                };
                let _ = tell.send(Reply::Now(answer));
            });
            return;
        }
        if let Some(opening) = self.opening.get(&id)
            && matches(&opening.candidate)
        {
            let _ = tell.send(Reply::Opening(opening.answer.subscribe()));
            return;
        }

        // A saved key can be refused too. Keep the current address working
        // until the owner sees this particular replacement succeed.
        let gateway = match Gateway::start(options, &self.stop, self.away).await {
            Ok(gateway) => gateway,
            Err(error) => {
                let failed = Failed::new(Failure::Unreachable, error);
                let _ = tell.send(Reply::Now(failed.into()));
                return;
            }
        };
        let first_network = open.invite_secret.as_ref().and_then(|secret| {
            let link = self
                .keys_of_links
                .entry(secret.clone())
                .or_insert_with(|| LinkKey {
                    app_key: app_key.clone(),
                    binding: Binding::Provisional(0),
                });
            link.binding = link.binding.after(Attempt::Started);
            (link.binding != Binding::Retained).then(|| gateway.watch_network())
        });
        let candidate = Opened {
            app_key,
            invite: open.invite_secret,
            gateway: gateway.clone(),
        };
        let (answer, waiting) = broadcast::channel(1);
        let opening = Opening {
            candidate,
            first_network,
            answer: answer.clone(),
        };
        if let Some(previous) = self.opening.insert(id.clone(), opening) {
            self.cancel(previous);
        }
        let _ = tell.send(Reply::Opening(waiting));
        let asks = self.asks.clone();
        tokio::spawn(async move {
            let result = gateway.open().await;
            if let Some(asks) = asks.upgrade() {
                let _ = asks.send(Ask::Finished(id, answer, result)).await;
            }
        });
    }

    fn options(&self, open: &Open) -> Result<(Arc<Zeroizing<String>>, Options), Failed> {
        let unreadable = |what: &str| Failed::new(Failure::LinkInvalid, what);
        let link = open
            .invite_secret
            .as_ref()
            .map(|secret| {
                let Machine { hostname, key } = &open.machine;
                Invite::decode(&format!("agentuplink-sealed-0://{hostname}/{key}.{secret}"))
                    .map_err(|error| unreadable(&error.to_string()))
            })
            .transpose()?;
        let machine = Fingerprint::parse(&open.machine.key)
            .ok_or_else(|| unreadable("this is no machine's key"))?;
        let known = match (&open.app_key, &open.invite_secret) {
            (Some(key), _) => Some(Arc::new(Zeroizing::new(key.clone()))),
            (None, Some(secret)) => self
                .keys_of_links
                .get(secret)
                .map(|link| link.app_key.clone()),
            (None, None) => None,
        };
        let no_key = |error| Failed::new(Failure::NotApproved, error);
        let (app_key, key) = match known {
            Some(text) => {
                let der = URL_SAFE_NO_PAD.decode(text.as_bytes()).map(Zeroizing::new);
                let der = der.map_err(|error| no_key(io::Error::other(error)))?;
                let key = AppKey::from_pkcs8(&der).map_err(no_key)?;
                (text, key)
            }
            None => {
                let key = AppKey::generate().map_err(no_key)?;
                let der = key.to_pkcs8().map_err(no_key)?;
                (Arc::new(Zeroizing::new(URL_SAFE_NO_PAD.encode(&*der))), key)
            }
        };
        let options = Options {
            id: open.machine.id(),
            hostname: open.machine.hostname.clone(),
            machine,
            key,
            invite: link.map(|link| (link, open.device_name.clone())),
            tickets: self.tickets.clone(),
            tls: self.tls.clone(),
        };
        Ok((app_key, options))
    }
}

#[cfg(test)]
mod tests {
    use super::{Attempt, Binding};

    #[test]
    fn a_binding_is_released_only_if_every_opening_failed_before_sending() {
        use Attempt::{NotSent, PossiblySent, Started};
        use Binding::{Provisional, Retained};

        for (before, attempt, after) in [
            (Provisional(0), Started, Provisional(1)),
            (Provisional(1), Started, Provisional(2)),
            (Provisional(2), NotSent, Provisional(1)),
            (Provisional(1), NotSent, Provisional(0)),
            (Provisional(1), PossiblySent, Retained),
            (Provisional(2), PossiblySent, Retained),
            (Retained, Started, Retained),
            (Retained, NotSent, Retained),
            (Retained, PossiblySent, Retained),
        ] {
            assert_eq!(before.after(attempt), after);
        }
    }
}
