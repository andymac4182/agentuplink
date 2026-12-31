use std::{cell::RefCell, ffi::OsStr, future::Future, io, pin::Pin, thread, time::Duration};

use tokio::{
    runtime::{Handle, Id, RuntimeFlavor},
    sync::{mpsc, oneshot},
    task::{JoinSet, LocalSet},
};

use super::HANDSHAKES;

const MAX_ACTIVE: usize = 64;
const MAX_QUEUED: usize = 64;
const IDLE: Duration = Duration::from_millis(250);

type Handshake = Pin<Box<dyn Future<Output = ()> + Send>>;

struct Helper {
    runtime: Id,
    jobs: mpsc::Sender<Handshake>,
}

thread_local! {
    static HELPER: RefCell<Option<Helper>> = const { RefCell::new(None) };
}

/// Run an admitted TCP TLS handshake with the usual pacing measurement.
///
/// The isolated single-thread stack experiment may move the poll to a
/// temporary helper. The original listener still owns admission, deadlines
/// and the verified stream's subsequent authorization.
///
/// # Errors
///
/// Returns the TLS error or an I/O error if the helper cannot start or exits
/// without returning a result.
#[doc(hidden)]
pub async fn run_tcp_handshake<T>(
    handshake: impl Future<Output = io::Result<T>> + Send + 'static,
) -> io::Result<T>
where
    T: Send + 'static,
{
    let handshake = HANDSHAKES.run(handshake);
    if std::env::var_os("AGENTUPLINK_PROFILE_TLS_HELPER").as_deref() == Some(OsStr::new("1"))
        && Handle::current().runtime_flavor() == RuntimeFlavor::CurrentThread
    {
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
    let (mut reply, result) = oneshot::channel();
    let job: Handshake = Box::pin(async move {
        let outcome = tokio::select! {
            biased;
            () = reply.closed() => return,
            outcome = handshake => outcome,
        };
        let _ = reply.send(outcome);
    });
    let runtime = Handle::current();
    if let Err(closed) = sender(&runtime)?.send(job).await {
        // The old helper can finish its idle shutdown between the sender
        // lookup and the send. The closed send returns the unpolled job.
        sender(&runtime)?
            .send(closed.0)
            .await
            .map_err(|_| io::Error::other("TLS helper stopped before accepting handshake"))?;
    }
    result.await.map_err(io::Error::other)?
}

fn sender(runtime: &Handle) -> io::Result<mpsc::Sender<Handshake>> {
    HELPER.with_borrow_mut(|slot| {
        if let Some(helper) = slot
            && helper.runtime == runtime.id()
            && !helper.jobs.is_closed()
        {
            return Ok(helper.jobs.clone());
        }

        let (jobs, queue) = mpsc::channel(MAX_QUEUED);
        let driver = runtime.clone();
        let helper = thread::Builder::new()
            .name("uplink-tls-probe".to_owned())
            .spawn(move || {
                let tasks = LocalSet::new();
                driver.block_on(tasks.run_until(drive(queue)));
            })?;
        drop(helper);
        *slot = Some(Helper {
            runtime: runtime.id(),
            jobs: jobs.clone(),
        });
        Ok(jobs)
    })
}

async fn drive(mut queue: mpsc::Receiver<Handshake>) {
    let mut active = JoinSet::new();
    let mut receiving = true;
    while receiving || !active.is_empty() {
        if active.is_empty() {
            let job = tokio::select! {
                biased;
                job = queue.recv() => job,
                () = tokio::time::sleep(IDLE) => {
                    // Close before draining to recover sends that raced
                    // the idle deadline without accepting an endless stream.
                    queue.close();
                    queue.recv().await
                }
            };
            let Some(job) = job else { break };
            active.spawn_local(job);
        } else {
            tokio::select! {
                _ = active.join_next() => {}
                job = queue.recv(), if receiving && active.len() < MAX_ACTIVE => {
                    if let Some(job) = job {
                        active.spawn_local(job);
                    } else {
                        receiving = false;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, duplex},
        time::timeout,
    };

    use super::*;

    #[tokio::test]
    async fn slow_handshake_does_not_block_other_handshakes_and_cancels_cleanly() {
        let caller = thread::current().id();
        let (started, running) = oneshot::channel();
        let (dropped, released) = oneshot::channel::<()>();
        let slow = tokio::spawn(run_on_helper(async move {
            let _dropped = dropped;
            started.send(thread::current().id()).unwrap();
            pending::<io::Result<()>>().await
        }));

        let limit = Duration::from_secs(5);
        let helper = timeout(limit, running).await.unwrap().unwrap();
        assert_ne!(helper, caller);
        let second = timeout(limit, run_on_helper(async { Ok(thread::current().id()) }))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(second, helper);

        slow.abort();
        assert!(slow.await.unwrap_err().is_cancelled());
        assert!(timeout(limit, released).await.unwrap().is_err());
    }

    #[tokio::test]
    async fn helper_exchanges_io_and_a_new_worker_starts_after_idle() {
        let runtime = Handle::current();
        let original = sender(&runtime).unwrap();
        let (mut caller, mut peer) = duplex(4);
        let limit = Duration::from_secs(5);
        let (handled, observed) = timeout(limit, async {
            tokio::join!(
                run_on_helper(async move {
                    let mut request = [0; 4];
                    peer.read_exact(&mut request).await?;
                    assert_eq!(&request, b"ping");
                    peer.write_all(b"pong").await?;
                    Ok(thread::current().id())
                }),
                async {
                    caller.write_all(b"ping").await.unwrap();
                    let mut response = [0; 4];
                    caller.read_exact(&mut response).await.unwrap();
                    response
                },
            )
        })
        .await
        .unwrap();
        assert_eq!(&observed, b"pong");

        timeout(limit, original.closed()).await.unwrap();
        let replacement = timeout(limit, run_on_helper(async { Ok(thread::current().id()) }))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(handled.unwrap(), replacement);
    }

    fn identity(
        name: &str,
    ) -> (
        rustls::pki_types::CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let certificate = rcgen::CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (
            certificate.der().clone(),
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
    }

    #[tokio::test]
    async fn helper_returns_a_verified_tls_stream_and_rejects_a_missing_client_identity() {
        use rustls::pki_types::ServerName;
        use std::sync::Arc;

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let (server_certificate, server_key) = identity("localhost");
        let (client_certificate, client_key) = identity("fixture-device");

        let mut device_roots = rustls::RootCertStore::empty();
        device_roots.add(client_certificate.clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(device_roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![server_certificate.clone()], server_key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));

        let mut relay_roots = rustls::RootCertStore::empty();
        relay_roots.add(server_certificate).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(relay_roots);
        let anonymous = client.clone().with_no_client_auth();
        let identified = client
            .with_client_auth_cert(vec![client_certificate.clone()], client_key)
            .unwrap();

        let limit = Duration::from_secs(10);
        for (configured_client, trusted) in [(anonymous, false), (identified, true)] {
            let (left, right) = duplex(4096);
            let connector = tokio_rustls::TlsConnector::from(Arc::new(configured_client));
            let connected = connector.connect(ServerName::try_from("localhost").unwrap(), left);
            let accepted = run_on_helper(acceptor.accept(right));
            let (accepted, connected) = timeout(limit, async { tokio::join!(accepted, connected) })
                .await
                .unwrap();
            if trusted {
                let mut server = accepted.unwrap();
                let mut client = connected.unwrap();
                assert_eq!(
                    server.get_ref().1.peer_certificates().unwrap(),
                    std::slice::from_ref(&client_certificate),
                );
                assert_eq!(
                    server.get_ref().1.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_3),
                );
                let received = timeout(limit, async {
                    let mut bytes = [0; 4];
                    let (write, read) =
                        tokio::join!(client.write_all(b"ping"), server.read_exact(&mut bytes));
                    write.unwrap();
                    read.unwrap();
                    bytes
                })
                .await
                .unwrap();
                assert_eq!(&received, b"ping");
            } else {
                let error = accepted.expect_err("TLS accepted an anonymous client");
                assert_eq!(
                    error
                        .get_ref()
                        .and_then(|cause| cause.downcast_ref::<rustls::Error>()),
                    Some(&rustls::Error::NoCertificatesPresented),
                );
            }
        }
    }
}
