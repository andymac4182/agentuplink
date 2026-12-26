//! Whether this relay can answer anyone, for a check from outside.
//!
//! `https://relay.<domain>/health` says 200, or 503 with the reason.  A relay
//! whose Redis cannot be used authorizes nothing, however well it listens,
//! and one that ended for it would not say why to anyone outside.  So a
//! relay with public addresses stays, answers 503 to everything, and tries
//! again.

use std::{convert::Infallible, sync::Arc, time::Duration};

use axum::{
    Json,
    body::Body,
    response::{IntoResponse, Response},
};
use http::{Request, StatusCode, header};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tunnel_catalog::{Catalog, CatalogConnectionFailure, RedisCatalog};

use crate::{
    config::ServiceConfig,
    service::{self, StartError, Tls},
    store::Store,
};

/// On the relay's own name.
pub const PATH: &str = "/health";
const INTERVAL: Duration = Duration::from_secs(2);
/// A check that takes longer has failed.
const DEADLINE: Duration = Duration::from_secs(5);
const MAX_WAITING_CONNECTIONS: usize = 256;

type Pins = Arc<[String]>;

/// `None`, or why Redis cannot be used, by a fixed word.
pub type Trouble = Option<&'static str>;

/// What the check found last.  One that ended finds nothing any more.
pub(crate) fn latest(trouble: &watch::Receiver<Trouble>) -> Trouble {
    if trouble.has_changed().is_err() {
        return Some("check_ended");
    }
    *trouble.borrow()
}

/// The answer to [`PATH`].
pub fn answer(trouble: Trouble) -> Response {
    let Some(reason) = trouble else {
        return (
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({ "ok": true })),
        )
            .into_response();
    };
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::RETRY_AFTER, "5"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        ],
        Json(json!({
            "ok": false,
            "error": "authority_unavailable",
            "reason": reason,
        })),
    )
        .into_response()
}

/// Ask Redis from time to time, so that nobody outside can make the relay
/// ask.
pub(crate) async fn follow(
    catalog: Arc<RedisCatalog>,
    store: Store,
    trouble: watch::Sender<Trouble>,
) {
    loop {
        let check = async {
            let authority = catalog.check_authority().await;
            authority.map_err(|error| CatalogConnectionFailure::classify(&error).as_str())?;
            // People, addresses and tenants are read over a connection of
            // their own.
            store.ping().await.map_err(|_| "io")
        };
        let found = match tokio::time::timeout(DEADLINE, check).await {
            Ok(found) => found.err(),
            Err(_) => Some(CatalogConnectionFailure::Timeout.as_str()),
        };
        trouble.send_if_modified(|trouble| {
            let changed = *trouble != found;
            *trouble = found;
            changed
        });
        tokio::time::sleep(INTERVAL).await;
    }
}

/// The public listener of a relay that cannot start yet.
pub struct Waiting {
    trouble: watch::Sender<Trouble>,
    stop: CancellationToken,
    tasks: TaskTracker,
}

impl Waiting {
    /// Answer 503 with `reason` on the address the relay will serve.
    ///
    /// # Errors
    /// Certificates or an address that cannot be used.
    pub async fn start(config: &ServiceConfig, reason: &'static str) -> Result<Self, StartError> {
        let certificates = service::certificates(config, service::Listens::ToAll)?;
        let listener = service::bind_when_free(config.bind).await?;
        let waiting = Self {
            trouble: watch::Sender::new(Some(reason)),
            stop: CancellationToken::new(),
            tasks: TaskTracker::new(),
        };
        let tls = certificates.map(|(tls, reload)| {
            waiting.tasks.spawn(service::until(&waiting.stop, reload));
            tls
        });
        let pins = config
            .cloudfront
            .as_ref()
            .map(|cloudfront| cloudfront.origin_client_spki_sha256.clone().into());
        waiting.tasks.spawn(service::until(
            &waiting.stop,
            accept(
                listener,
                tls,
                pins,
                waiting.trouble.subscribe(),
                waiting.tasks.clone(),
                waiting.stop.clone(),
            ),
        ));
        Ok(waiting)
    }

    pub fn because(&self, reason: &'static str) {
        self.trouble.send_replace(Some(reason));
    }

    /// Give the address back.
    pub async fn end(self) {
        self.stop.cancel();
        self.tasks.close();
        self.tasks.wait().await;
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

async fn accept(
    listener: TcpListener,
    tls: Option<Tls>,
    pins: Option<Pins>,
    trouble: watch::Receiver<Trouble>,
    tasks: TaskTracker,
    stop: CancellationToken,
) {
    let places = Arc::new(Semaphore::new(MAX_WAITING_CONNECTIONS));
    loop {
        let Ok(place) = places.clone().acquire_owned().await else {
            return;
        };
        let Ok((socket, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let tls = tls.as_ref().map(|tls| tls.borrow().clone());
        let (pins, trouble) = (pins.clone(), trouble.clone());
        // One answer, and not much time for it.
        let answered = async move {
            let _place = place;
            let _ = tokio::time::timeout(DEADLINE, refuse(socket, tls, pins, trouble)).await;
        };
        tasks.spawn(service::until(&stop, answered));
    }
}

async fn refuse(
    socket: TcpStream,
    tls: Option<Arc<rustls::ServerConfig>>,
    pins: Option<Pins>,
    trouble: watch::Receiver<Trouble>,
) {
    let service = hyper::service::service_fn(move |_: Request<Incoming>| {
        let answer: http::Response<Body> = answer(*trouble.borrow());
        async move { Ok::<_, Infallible>(answer) }
    });
    let mut http = hyper::server::conn::http1::Builder::new();
    http.keep_alive(false);
    match tls {
        Some(tls) => {
            let acceptor = tokio_rustls::TlsAcceptor::from(tls);
            if let Ok(stream) = acceptor.accept(socket).await
                && pins.is_none_or(|pins| service::has_pinned_key(&stream, &pins))
            {
                let _ = http.serve_connection(TokioIo::new(stream), service).await;
            }
        }
        None => {
            let _ = http.serve_connection(TokioIo::new(socket), service).await;
        }
    }
}
