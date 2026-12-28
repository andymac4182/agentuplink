//! Test-only Transport dial and identity checks shared by the two test harnesses.
use super::disposable::{Owner, Redis};
use super::redis_transport::{Dial, Endpoint, Error, Fresh, Request, Value};
use tokio::time::Instant;

// Factory logs in before Verify. Confirm the original child is still alive
// after this dial, before AUTH or SELECT can be sent on it.
pub(super) struct OwnedEndpoint<D = Endpoint> {
    pub(super) owner: Owner,
    pub(super) endpoint: D,
}

impl<D: Dial> Dial for OwnedEndpoint<D> {
    type Stream = D::Stream;

    async fn dial(&self, deadline: Instant) -> Result<Self::Stream, Error> {
        let gone = |_| Error::refused("Redis child unavailable");
        self.owner.live(deadline).await.map_err(gone)?;
        let stream = self.endpoint.dial(deadline).await?;
        self.owner.live(deadline).await.map_err(gone)?;
        Ok(stream)
    }
}

impl Redis {
    pub(super) fn plain(&self) -> Endpoint {
        Endpoint::new("127.0.0.1", self.addr.port(), None).unwrap()
    }
}

// Check the session that the factory will actually hand to the caller.
pub(super) async fn child_run(owner: &Owner, connection: &mut Fresh<'_>) -> Result<String, Error> {
    let reply = connection.run(Request::new("INFO").arg("server")).await?;
    let Value::Bulk(text) = reply.value() else {
        return Err(Error::refused("no information"));
    };
    owner
        .verify(text)
        .ok_or(Error::refused("another Redis child"))
}
