//! The device's service as an ordinary `http-proxy-v1` export.
//!
//! The same export that a configuration file describes, with the origin of the
//! moment: a relay may move it while the session goes on.

use std::sync::Arc;

use http::{Request, Response};
use tokio::sync::watch;
use tunnel_connector::LoopbackOrigin;
use tunnel_http_bridge::{ChannelBody, PASSED_ERROR};
use tunnel_http_forward::proxy::Options;

use super::Shared;
use crate::{
    http_forward::{HttpBody, HttpExport, HttpHandler, HttpHandlerError, HttpHandlerFuture},
    http_proxy::HttpProxyConfig,
};

/// What a configuration file would say about the service.
pub(super) fn config(origin: LoopbackOrigin, hostname: &str, options: &Options) -> HttpProxyConfig {
    HttpProxyConfig {
        upstream: origin.url(),
        // What the service sees through any other proxy at its address.
        host_header: Some(hostname.to_owned()),
        options: options.clone(),
        ..HttpProxyConfig::default()
    }
}

pub(super) fn export(
    shared: Arc<Shared>,
    hostname: &str,
    options: &Options,
) -> Result<HttpExport, &'static str> {
    let origin = shared.origin.borrow().ok_or("no origin")?;
    let first = config(origin, hostname, options).export()?;
    let service = Arc::new(Service {
        shared,
        hostname: hostname.to_owned(),
        options: options.clone(),
        current: watch::Sender::new((origin, first.handler)),
    });
    Ok(HttpExport {
        profile: first.profile,
        config: first.config,
        handler: Arc::new(move |request| -> HttpHandlerFuture {
            let service = service.clone();
            Box::pin(async move { service.serve(request).await })
        }),
    })
}

struct Service {
    shared: Arc<Shared>,
    hostname: String,
    options: Options,
    /// With an origin go its idle connections.
    current: watch::Sender<(LoopbackOrigin, Arc<dyn HttpHandler>)>,
}

impl Service {
    fn handler(&self, origin: LoopbackOrigin) -> Result<Arc<dyn HttpHandler>, &'static str> {
        let (known, handler) = self.current.borrow().clone();
        if known == origin {
            return Ok(handler);
        }
        let handler = config(origin, &self.hostname, &self.options)
            .export()?
            .handler;
        self.current.send_replace((origin, handler.clone()));
        Ok(handler)
    }

    async fn serve(
        &self,
        request: Request<ChannelBody>,
    ) -> Result<Response<HttpBody>, HttpHandlerError> {
        let origin = self.shared.origin.borrow().ok_or(HttpHandlerError)?;
        let handler = self.handler(origin).map_err(|_| HttpHandlerError)?;
        let answer = handler.call(request).await;
        if let Ok(answer) = &answer
            && answer.headers().contains_key(PASSED_ERROR)
        {
            let note = format!("cannot reach {}", origin.url());
            self.shared.observer.note(&note);
        }
        answer
    }
}
