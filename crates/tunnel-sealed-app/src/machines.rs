//! All machines that an app reaches this way.
//!
//! The app's own side of this is `SealedMachineGateway` in T3 Code, and what
//! goes in and out is what its desktop app has for the same
//! (`apps/desktop/src/sealed/SealedMachines.ts` there).

use std::{collections::HashMap, io, path::PathBuf, sync::Arc};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tunnel_sealed::{Fingerprint, Invite, app::AppKey};
use zeroize::Zeroizing;

use crate::{
    dial,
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
    Call(Call, oneshot::Sender<Answer>),
    /// A link let the app in, so this is the machine's gateway now.
    Keep(String, Opened),
}

#[derive(Clone)]
struct Opened {
    app_key: Arc<Zeroizing<String>>,
    gateway: Gateway,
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
            told.await
                .unwrap_or_else(|_| Failed::new(Failure::Unreachable, "the app ends").into())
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
    /// A machine may let this app in and the answer get lost.  The same link
    /// then works again, but only for the same key.
    keys_of_links: HashMap<String, Arc<Zeroizing<String>>>,
    asks: mpsc::WeakSender<Ask>,
    /// Ends all gateways, also those that nothing is kept of yet.
    stop: CancellationToken,
}

impl Owner {
    async fn run(mut self, mut asked: mpsc::Receiver<Ask>) {
        while let Some(ask) = asked.recv().await {
            match ask {
                Ask::Call(call, tell) => self.call(call, tell).await,
                Ask::Keep(id, opened) => self.keep(id, opened),
            }
        }
        self.stop.cancel();
    }

    async fn call(&mut self, call: Call, tell: oneshot::Sender<Answer>) {
        let answer = match call {
            Call::Open(open) => match self.open(open, tell).await {
                None => return,
                Some((tell, failed)) => {
                    let _ = tell.send(failed.into());
                    return;
                }
            },
            Call::Close { machine } => {
                let id = machine.id();
                if let Some(opened) = self.machines.remove(&id) {
                    opened.gateway.close();
                }
                self.tickets.forget(&id).await;
                Answer::Done
            }
            Call::Away => {
                for opened in self.machines.values() {
                    opened.gateway.away().await;
                }
                Answer::Done
            }
            Call::Back => {
                for opened in self.machines.values() {
                    opened.gateway.back().await;
                }
                Answer::Done
            }
            Call::Redial => {
                for opened in self.machines.values() {
                    opened.gateway.redial().await;
                }
                Answer::Done
            }
        };
        let _ = tell.send(answer);
    }

    fn keep(&mut self, id: String, opened: Opened) {
        let replaced = self.machines.insert(id, opened);
        if let Some(replaced) = replaced {
            replaced.gateway.close();
        }
    }

    /// Answers by itself later, unless it gives `tell` back.
    async fn open(
        &mut self,
        open: Open,
        tell: oneshot::Sender<Answer>,
    ) -> Option<(oneshot::Sender<Answer>, Failed)> {
        let id = open.machine.id();
        let (app_key, options) = match self.options(&open) {
            Ok(options) => options,
            Err(failed) => return Some((tell, failed)),
        };
        if let Some(secret) = &open.invite_secret {
            self.keys_of_links.insert(secret.clone(), app_key.clone());
        }
        let current = self.machines.get(&id).cloned();
        let current = current.filter(|it| **it.app_key == **app_key);
        let is_new = current.is_none();
        let opened = match current {
            Some(opened) => opened,
            None => match Gateway::start(options, &self.stop).await {
                Ok(gateway) => Opened { app_key, gateway },
                Err(error) => {
                    return Some((tell, Failed::new(Failure::Unreachable, error)));
                }
            },
        };
        // A link that turns out to be used must not cut off the connection
        // that works.  With a saved key the address is kept from the start.
        let by_link = open.invite_secret.is_some();
        if is_new && !by_link {
            self.keep(id.clone(), opened.clone());
        }
        let asks = self.asks.clone();
        tokio::spawn(async move {
            let answer = match opened.gateway.open().await {
                Ok(address) => {
                    if is_new
                        && by_link
                        && let Some(asks) = asks.upgrade()
                    {
                        let _ = asks.send(Ask::Keep(id, opened.clone())).await;
                    }
                    Answer::Open {
                        http_base_url: address.base_url("http"),
                        ws_base_url: address.base_url("ws"),
                        app_key: opened.app_key.to_string(),
                    }
                }
                Err(failed) => {
                    if is_new && by_link {
                        opened.gateway.close();
                    }
                    failed.into()
                }
            };
            let _ = tell.send(answer);
        });
        None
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
            (None, Some(secret)) => self.keys_of_links.get(secret).cloned(),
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
