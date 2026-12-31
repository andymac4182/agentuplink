use std::{ffi::OsStr, future::Future, io, thread};

use tokio::{
    runtime::Handle,
    sync::{Semaphore, oneshot},
};

use super::HANDSHAKES;

static HELPER: Semaphore = Semaphore::const_new(1);

/// Run an admitted TCP TLS handshake with the usual pacing measurement.
///
/// The isolated stack experiment may move the poll to a temporary helper.
/// The original listener still owns admission, deadlines and the verified
/// stream's subsequent authorization.
///
/// # Errors
///
/// Returns the TLS error or an I/O error if the experiment's helper cannot
/// start or exits without returning a result.
#[doc(hidden)]
pub async fn run_tcp_handshake<T>(
    handshake: impl Future<Output = io::Result<T>> + Send + 'static,
) -> io::Result<T>
where
    T: Send + 'static,
{
    let handshake = HANDSHAKES.run(handshake);
    if std::env::var_os("AGENTUPLINK_PROFILE_TLS_HELPER").as_deref() == Some(OsStr::new("1")) {
        run_on_helper(handshake).await
    } else {
        handshake.await
    }
}

async fn run_on_helper<T>(
    handshake: impl Future<Output = io::Result<T>> + Send + 'static,
) -> io::Result<T>
where
    T: Send + 'static,
{
    let permit = HELPER.acquire().await.map_err(io::Error::other)?;
    let runtime = Handle::current();
    let (mut reply, result) = oneshot::channel();
    let helper = thread::Builder::new()
        .name("uplink-tls-probe".to_owned())
        .spawn(move || {
            runtime.block_on(async move {
                let _permit = permit;
                let outcome = tokio::select! {
                    biased;
                    () = reply.closed() => return,
                    outcome = handshake => outcome,
                };
                let _ = reply.send(outcome);
            });
        })?;
    // Detach so that waiting for the helper never blocks the reactor.
    drop(helper);
    result.await.map_err(io::Error::other)?
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use tokio::time::timeout;

    use super::*;

    #[tokio::test]
    async fn helper_releases_the_handshake_when_the_listener_cancels() {
        let caller = thread::current().id();
        let (started, running) = oneshot::channel();
        let (dropped, released) = oneshot::channel::<()>();
        let task = tokio::spawn(run_on_helper(async move {
            let _dropped = dropped;
            started.send(thread::current().id()).unwrap();
            pending::<io::Result<()>>().await
        }));
        let limit = std::time::Duration::from_secs(5);
        assert_ne!(timeout(limit, running).await.unwrap().unwrap(), caller);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(timeout(limit, released).await.unwrap().is_err());
        assert_eq!(
            timeout(limit, run_on_helper(async { Ok(7) }))
                .await
                .unwrap()
                .unwrap(),
            7
        );
    }
}
