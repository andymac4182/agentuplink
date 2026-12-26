//! The machine's end.

use std::{io, sync::Arc, time::Duration};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::HeaderValue;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rcgen::PublicKeyData;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::watch,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_tungstenite::tungstenite::handshake;
use tunnel_connector::{Door, LoopbackOrigin};

use crate::{
    ALPN, Answer, Approved, EXPORTER, FIRST, FIRST_READ, Fingerprint, Hello, Refusal, Store,
    invite::MOST_DIRECT,
    link::{self, Io},
    pass::PASS,
    pass_on::Service,
    provider, read_frame,
    room::{Guest, Room},
    to_sign, write_frame,
};

/// For the request that a connection begins with.  A relay has all of it
/// before it opens one.
pub(crate) const ASK: Duration = Duration::from_secs(5);
/// For each of TLS and the hello, from someone unknown.
const STEP: Duration = Duration::from_secs(15);
/// For an app to read why it was refused.
const LEAVE: Duration = Duration::from_secs(5);
/// How soon a removed app is out.
const CHECK_APPROVAL: Duration = Duration::from_secs(3);
/// An app that is gone without a word, such as a phone that lost its network.
const ASK_IF_THERE: Duration = Duration::from_secs(60);

/// What one connection may have on its way to the machine.
const STREAM_WINDOW: u32 = 8 << 20;
const CONNECTION_WINDOW: u32 = 16 << 20;
const STREAMS: u32 = 256;
/// What an app gets with each connection.  It needs one for each time that it
/// finds no place at the relay.
const TICKETS: usize = 8;

/// How an app's TLS begins, from the header of its request.
fn read_first(header: &HeaderValue) -> Option<Vec<u8>> {
    let first = URL_SAFE_NO_PAD.decode(header).ok()?;
    (first.first() == Some(&0x16)).then_some(first)
}

/// How a connection ended.
#[derive(Debug)]
pub enum Ended {
    /// It was open, and either side ended it.
    Closed,
    /// Its app was removed.
    Removed(Fingerprint),
    /// The machine let it no further.
    Refused(Refusal),
    /// It broke before anyone was let in.  A relay that changes a byte ends
    /// here too.
    Failed(io::Error),
    /// Others came, and this one had been there the longest: of its app, or
    /// of those that had not shown who they are.
    Crowded,
}

/// Takes connections of the apps it approved, and no others.
pub struct Machine {
    tls: TlsAcceptor,
    store: Store,
    fingerprint: Fingerprint,
    origin: LoopbackOrigin,
    pub(crate) room: Room,
    direct: watch::Sender<Vec<String>>,
    let_in: Arc<dyn Fn(&Approved) + Send + Sync>,
}

impl std::fmt::Debug for Machine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Machine")
            .field("fingerprint", &self.fingerprint)
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl Machine {
    /// With the key in `store`, made when there is none.  Whoever is let in
    /// reaches `origin`, whatever a relay says.  `let_in` hears of each app
    /// that used an invite, at least once: those that an earlier run let in
    /// and could not say are said here.
    ///
    /// # Errors
    /// A key or directory that cannot be used.
    pub fn open(
        store: Store,
        origin: LoopbackOrigin,
        let_in: impl Fn(&Approved) + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let key = store.key()?;
        // Apps know the key.  Names and dates mean nothing here.
        let certificate = rcgen::CertificateParams::default()
            .self_signed(&key)
            .map_err(io::Error::other)?;
        let private = PrivatePkcs8KeyDer::from(key.serialize_der());
        let mut config = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], private.into())
            .map_err(io::Error::other)?;
        config.alpn_protocols = vec![ALPN.to_vec()];
        // Every connection proves both keys anew.
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        for app in store.unannounced()? {
            let_in(&app);
            store.announced(&app)?;
        }
        Ok(Self {
            tls: TlsAcceptor::from(Arc::new(config)),
            fingerprint: Fingerprint::of(&key.subject_public_key_info()),
            store,
            origin,
            room: Room::default(),
            direct: watch::Sender::default(),
            let_in: Arc::new(let_in),
        })
    }

    #[must_use]
    pub const fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    #[cfg(test)]
    pub(crate) const fn origin(&self) -> LoopbackOrigin {
        self.origin
    }

    /// Remember the machine's public name for the invites to come.
    ///
    /// # Errors
    /// A directory that cannot be used.
    pub async fn at(&self, hostname: &str) -> io::Result<()> {
        let (store, hostname) = (self.store.clone(), hostname.to_owned());
        tokio::task::spawn_blocking(move || store.set_hostname(&hostname))
            .await
            .map_err(io::Error::other)?
    }

    /// Tell the apps that are let in from now on, and those with an invite,
    /// where the machine itself takes connections.  The relay never hears it.
    ///
    /// # Errors
    /// A directory that cannot be used.
    pub async fn at_directly(&self, mut direct: Vec<String>) -> io::Result<()> {
        direct.truncate(MOST_DIRECT);
        self.direct.send_replace(direct.clone());
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || store.set_direct(&direct))
            .await
            .map_err(io::Error::other)?
    }

    /// What the relay is to know the tickets of this machine's apps by.
    ///
    /// # Errors
    /// Files that cannot be used.
    pub async fn door(&self) -> io::Result<Door> {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || store.door())
            .await
            .map_err(io::Error::other)?
    }

    /// None when they cannot be made now: an app can do without.
    async fn tickets(&self, app: Fingerprint) -> Vec<String> {
        let store = self.store.clone();
        let made = tokio::task::spawn_blocking(move || store.tickets(app, TICKETS)).await;
        let tickets = made.ok().and_then(Result::ok).unwrap_or_default();
        tickets
            .iter()
            .map(|it| URL_SAFE_NO_PAD.encode(it))
            .collect()
    }

    /// Serve one connection that begins with a request for the WebSocket at
    /// [`crate::PATH`].
    pub async fn serve_websocket(&self, io: impl Io + 'static, hostname: &str) -> Ended {
        self.websocket(io, hostname, self.room.enter()).await
    }

    /// The same for one that came to this machine itself, at `address`.
    pub async fn serve_directly(&self, io: impl Io + 'static, address: &str) -> Ended {
        self.websocket(io, address, self.room.enter_directly())
            .await
    }

    async fn websocket(&self, io: impl Io + 'static, hostname: &str, guest: Guest<'_>) -> Ended {
        let (mut first, mut pass) = (Vec::new(), None);
        let accepting = tokio_tungstenite::accept_hdr_async_with_config(
            io,
            |request: &handshake::server::Request, mut answer: handshake::server::Response| {
                if let Some(read) = request.headers().get(FIRST).and_then(read_first) {
                    first = read;
                    pass = request.headers().get(PASS).cloned();
                    let said = HeaderValue::from_static(FIRST_READ);
                    answer.headers_mut().insert(FIRST, said);
                }
                Ok(answer)
            },
            Some(link::limits()),
        );
        let accepted = tokio::select! {
            () = guest.has_to_leave() => return Ended::Crowded,
            accepted = timeout(ASK, accepting) => accepted,
        };
        match accepted {
            Ok(Ok(socket)) => {
                let known = match pass {
                    Some(pass) => self.whose(pass, first.clone()).await,
                    None => None,
                };
                guest.came(known);
                let (read, write) = tokio::io::split(link::stream(socket));
                let read = io::Cursor::new(first).chain(read);
                let io = tokio::io::join(read, write);
                self.serve(io, hostname, &guest).await
            }
            Ok(Err(error)) => Ended::Failed(io::Error::other(error)),
            Err(_) => Ended::Failed(io::ErrorKind::TimedOut.into()),
        }
    }

    /// Serve one connection that begins with TLS, for a relay that passes it
    /// on by its server name alone.
    pub async fn serve_tls(&self, io: impl Io + 'static, hostname: &str) -> Ended {
        let guest = self.room.enter();
        guest.came(None);
        self.serve(io, hostname, &guest).await
    }

    async fn serve(&self, io: impl Io + 'static, hostname: &str, guest: &Guest<'_>) -> Ended {
        let let_in = tokio::select! {
            () = guest.has_to_leave() => return Ended::Crowded,
            let_in = self.let_in(io) => let_in,
        };
        let (tls, app, unpacks) = match let_in {
            Ok(found) => found,
            Err(ended) => return ended,
        };
        guest.is(app);
        let Ok(host) = HeaderValue::try_from(hostname) else {
            return Ended::Failed(io::ErrorKind::InvalidInput.into());
        };
        let service = Service::new(self.origin, host, unpacks);
        let _guard = service.guard();
        let mut http = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        http.timer(TokioTimer::new())
            .initial_stream_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_send_buf_size(1 << 20)
            .max_concurrent_streams(STREAMS)
            .keep_alive_interval(ASK_IF_THERE)
            .keep_alive_timeout(ASK_IF_THERE)
            .enable_connect_protocol();
        let connection = http.serve_connection(
            TokioIo::new(tls),
            service_fn(|request| {
                let service = service.clone();
                async move { Ok::<_, std::convert::Infallible>(service.pass_on(request).await) }
            }),
        );
        let ended = tokio::select! {
            _ = connection => Ended::Closed,
            () = self.until_removed(app) => Ended::Removed(app),
            () = guest.has_to_leave() => Ended::Crowded,
        };
        service.end().await;
        ended
    }

    /// The app or invite that a pass is of, if this machine knows it.
    async fn whose(&self, pass: HeaderValue, first: Vec<u8>) -> Option<Fingerprint> {
        let pass = URL_SAFE_NO_PAD.decode(pass).ok()?;
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || crate::pass::whose(&pass, &first, store.expected()))
            .await
            .ok()?
    }

    async fn until_removed(&self, app: Fingerprint) {
        loop {
            tokio::time::sleep(CHECK_APPROVAL).await;
            // Files that cannot be read now say nothing about the app.
            if matches!(self.approved(app).await, Ok(false)) {
                return;
            }
        }
    }

    async fn approved(&self, app: Fingerprint) -> io::Result<bool> {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || store.is_approved(app))
            .await
            .map_err(io::Error::other)?
    }

    /// TLS, and an app that proves a key this machine approved.
    async fn let_in<S: Io + 'static>(
        &self,
        io: S,
    ) -> Result<(TlsStream<S>, Fingerprint, bool), Ended> {
        let in_time = |_| Ended::Failed(io::ErrorKind::TimedOut.into());
        let mut tls = timeout(STEP, self.tls.accept(io))
            .await
            .map_err(in_time)?
            .map_err(Ended::Failed)?;
        let hello: Hello = timeout(STEP, read_frame(&mut tls))
            .await
            .map_err(in_time)?
            .map_err(Ended::Failed)?;
        let exported = tls
            .get_ref()
            .1
            .export_keying_material([0; 32], EXPORTER, None)
            .map_err(|error| Ended::Failed(io::Error::other(error)))?;
        let unpacks = hello.zstd;
        let app = self.check(&exported, hello).await;
        let answer = match app {
            Ok(app) => Answer::Welcome {
                zstd: true,
                tickets: self.tickets(app).await,
                direct: self.direct.borrow().clone(),
            },
            Err(why) => Answer::Refused { why },
        };
        timeout(STEP, write_frame(&mut tls, &answer))
            .await
            .map_err(in_time)?
            .map_err(Ended::Failed)?;
        match app {
            Ok(app) => Ok((tls, app, unpacks)),
            Err(why) => {
                // An end that leaves while the app still writes can take the
                // answer with it.
                let leave = async {
                    let _ = tls.shutdown().await;
                    let _ = tokio::io::copy(&mut tls, &mut tokio::io::sink()).await;
                };
                let _ = timeout(LEAVE, leave).await;
                Err(Ended::Refused(why))
            }
        }
    }

    async fn check(&self, exported: &[u8; 32], hello: Hello) -> Result<Fingerprint, Refusal> {
        let key = URL_SAFE_NO_PAD
            .decode(&hello.key)
            .map_err(|_| Refusal::BadHello)?;
        let signature = URL_SAFE_NO_PAD
            .decode(&hello.signature)
            .map_err(|_| Refusal::BadHello)?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &key)
            .verify(&to_sign(exported), &signature)
            .map_err(|_| Refusal::BadHello)?;
        let app = Fingerprint::of(&key);
        match self.approved(app).await {
            Ok(true) => return Ok(app),
            Ok(false) => {}
            Err(_) => return Err(Refusal::Unavailable),
        }
        let Some(secret) = hello.invite else {
            return Err(Refusal::NotApproved);
        };
        let (store, name) = (self.store.clone(), hello.name.unwrap_or_default());
        let let_in = self.let_in.clone();
        // It goes on when this connection has to leave, so that no app gets in
        // without a word.
        let redeem = move || {
            let approved = store.redeem(&secret, app, &name)?;
            if let Some(app) = &approved {
                let_in(app);
                // Said twice is better than not said.
                let _ = store.announced(app);
            }
            Ok::<_, io::Error>(approved)
        };
        match tokio::task::spawn_blocking(redeem).await {
            Ok(Ok(Some(_))) => Ok(app),
            // Another connection of the same app may have used it meanwhile.
            Ok(Ok(None)) => match self.approved(app).await {
                Ok(true) => Ok(app),
                Ok(false) => Err(Refusal::InviteInvalid),
                Err(_) => Err(Refusal::Unavailable),
            },
            _ => Err(Refusal::Unavailable),
        }
    }
}
