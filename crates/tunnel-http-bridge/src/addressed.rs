//! A request whose target was decided in this process.

use std::{any::Any, fmt, sync::Arc};

use tokio_util::sync::CancellationToken;

/// The header in which a device says that it answers in the place of a service
/// it cannot reach.  Only for services that pass answers through, whose own
/// answers never have it.
pub const PASSED_ERROR: &str = "agent-uplink-error";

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
    /// Whether its bodies may be compressed in the tunnel, if the service and
    /// every hop allow it too.
    pub body_zstd: bool,
    /// Ends a WebSocket that this request opened.
    pub ended: CancellationToken,
    /// Dropped when such a WebSocket has ended.
    pub held: Option<Arc<dyn Any + Send + Sync>>,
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
