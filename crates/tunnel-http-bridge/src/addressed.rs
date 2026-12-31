//! A request whose target was decided in this process.

use std::{any::Any, fmt, future::Future, pin::Pin, sync::Arc};

use tokio_util::sync::CancellationToken;

/// The header in which a device says that it answers in the place of a service
/// it cannot reach.  Only for services that pass answers through, whose own
/// answers never have it.
pub use tunnel_http_forward::proxy::PASSED_ERROR;

/// In-process routing facts from an HTTPS edge, independent of the headers
/// it received. Only an addressed pass-through service may receive these.
/// They never participate in caller authentication or tenant selection.
#[derive(Clone)]
pub struct ForwardedOrigin {
    /// The transport address the edge established for this request.
    pub client: std::net::IpAddr,
    /// The host selected by the edge's routing table.
    pub host: http::HeaderValue,
}

impl ForwardedOrigin {
    /// Replace the routing fields with the values established by the edge.
    pub fn write_headers(&self, headers: &mut http::HeaderMap) {
        if let Ok(address) = http::HeaderValue::try_from(self.client.to_canonical().to_string()) {
            headers.insert("x-forwarded-for", address);
        }
        headers.insert("x-forwarded-proto", http::HeaderValue::from_static("https"));
        headers.insert("x-forwarded-host", self.host.clone());
    }
}

/// Which other relays take such a request.
pub trait Relays: Send + Sync {
    /// Whether the process `boot_id` of the relay `node_id` does.
    fn take_it(
        &self,
        node_id: &str,
        boot_id: &str,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>>;
}

/// Request extension: which service the request is for, and in whose name.
///
/// A consumer names a service in headers of its request, and proves who it is
/// in another.  Whoever finds the service by the name a request was sent to
/// needs neither, and has to leave every header as the client wrote it.  An
/// extension cannot come from outside, so only code in the relay's own process
/// attaches this.  Everything a request goes through before it is dispatched
/// applies to it as well: the credential is verified, and the grant is read.
#[derive(Clone)]
pub struct Addressed {
    /// The catalog's identifiers, as text.
    pub device_id: String,
    pub service_id: String,
    /// The bearer token of the consumer in whose name it is sent.
    pub bearer: Arc<str>,
    /// Ends a WebSocket that this request opened.
    pub ended: CancellationToken,
    /// Dropped when such a WebSocket has ended.
    pub held: Option<Arc<dyn Any + Send + Sync>>,
    /// Asked about the relay that the device is connected to, just before the
    /// request is opened there.  `None` where there are no others.
    pub relays: Option<Arc<dyn Relays>>,
}

impl fmt::Debug for Addressed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Addressed")
            .field("device_id", &self.device_id)
            .field("service_id", &self.service_id)
            .finish_non_exhaustive()
    }
}
