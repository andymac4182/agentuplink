use mesh_transport::pool::{self, LinkUsage, Pool, PoolAdapter, PoolError, PoolLink};

struct Link {
    usage: LinkUsage,
    cancel: tokio_util::sync::CancellationToken,
}

impl PoolLink for Link {
    type Error = PoolError;
    fn usage(&self) -> &LinkUsage {
        &self.usage
    }
    fn cancelled(&self) -> &tokio_util::sync::CancellationToken {
        &self.cancel
    }
    fn is_closed(&self) -> bool {
        self.cancel.is_cancelled()
    }
    fn close(&self) {
        self.cancel.cancel();
    }
    async fn shutdown(&self, _: tokio::time::Instant) -> Result<(), PoolError> {
        self.close();
        Ok(())
    }
}

struct Trust;

impl pool::Admission<Link> for Trust {
    fn admits(&self, _: &Link) -> bool {
        true
    }
}

struct Adapter;

impl PoolAdapter for Adapter {
    type Destination = &'static str;
    type Policy = &'static str;
    type Link = Link;
    type Admission = Trust;
}

fn main() {
    let _: Option<Pool<Adapter>> = None;
    let _: Option<mesh_transport::pins::PinUpdates<u8>> = None;
    let _: Option<mesh_transport::flow::StreamLease> = None;
    let _ = mesh_transport::ListenerTimeouts::default();
}
