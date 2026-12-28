//! M6-C946: a full listener for devices has room for one with a certificate.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{Extension, Router, routing::get};
use mesh_test_support::http1::{closed_within, get_http1};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, mpsc},
    time::{Instant, timeout},
};
use tokio_rustls::{TlsConnector, server::TlsStream as BufferedTlsStream};
use tokio_util::sync::CancellationToken;
use tunnel_tcp_start::StartStream;
use tunnel_transport::{
    AcceptedSocketOptions, AuthenticatedH2, DeviceH2, DeviceTlsAcceptor, ListenerCapacity,
    ListenerTimeouts, TlsIdentity, TlsStream, require_root_certificates,
    serve_with_authenticated_h2, serve_with_listener_options,
};

const PLACES: usize = 3;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn device_tls(alpn: &[u8]) -> TestResult<(Arc<rustls::ServerConfig>, TlsConnector)> {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_pem = ca.self_signed(&ca_key)?.pem();
    let issuer = Issuer::from_params(&ca, &ca_key);
    let issued = |name: &str| -> TestResult<_> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
        let mut params = CertificateParams::new(vec![name.to_owned()])?;
        params.distinguished_name.push(DnType::CommonName, name);
        let role = format!("urn:agent-tunnel:device:{name}");
        params
            .subject_alt_names
            .push(SanType::URI(role.try_into()?));
        Ok((params.signed_by(&key, &issuer)?, key.serialize_pem()))
    };
    let (server, server_key) = issued("localhost")?;
    let (device, device_key) = issued("device")?;
    let tls = tunnel_transport::load_server_config_from_pem(
        server.pem().as_bytes(),
        server_key.as_bytes(),
        Some(ca_pem.as_bytes()),
    )?;
    let mut client = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(require_root_certificates(ca_pem.as_bytes())?)
    .with_client_auth_cert(
        vec![device.der().clone()],
        PrivateKeyDer::from_pem_slice(device_key.as_bytes())?,
    )?;
    client.alpn_protocols = vec![alpn.to_vec()];
    Ok((tls, TlsConnector::from(Arc::new(client))))
}

/// Three connections that never finish the handshake hold all places of a
/// listener without turnover. Devices still join, one after another, and none
/// of them has to leave for the next or for a stranger, though none has sent a
/// request yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_shows_who_a_device_is() -> TestResult {
    let (tls, connector) = device_tls(b"http/1.1")?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let address = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let long = Duration::from_secs(60);
    let served = tokio::spawn(serve_with_listener_options(
        listener,
        Router::new().route("/", get(|| async { "here" })),
        tls,
        cancel.clone(),
        AcceptedSocketOptions {
            listener: Some("device-room"),
            capacity: ListenerCapacity {
                max_connections: PLACES,
                refusal_margin: 1,
                ..ListenerCapacity::default()
            },
            strangers_make_room: true,
            ..AcceptedSocketOptions::default()
        },
        ListenerTimeouts {
            handshake_timeout: long,
            pre_request_timeout: long,
            http1_header_read_timeout: long,
        },
    ));

    let mut strangers = Vec::new();
    for _ in 0..PLACES {
        let mut stranger = TcpStream::connect(address).await?;
        // The start of a hello that never ends.
        stranger.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00]).await?;
        strangers.push(stranger);
    }
    let mut devices = Vec::new();
    for _ in 0..PLACES {
        let began = Instant::now();
        let stream = TcpStream::connect(address).await?;
        let join = connector.connect("localhost".try_into()?, stream);
        devices.push(timeout(Duration::from_secs(5), join).await??);
        assert!(began.elapsed() < Duration::from_secs(3));
    }
    for stranger in &mut strangers {
        assert!(closed_within(stranger, Duration::from_secs(1)).await);
    }
    // Longer than a stranger has. One more finds no place now.
    let mut late = TcpStream::connect(address).await?;
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    late.shutdown().await?;
    for device in &mut devices {
        assert_eq!(get_http1(device, "/").await?.status, 200);
    }
    drop(devices);
    cancel.cancel();
    timeout(Duration::from_secs(10), served).await???;
    Ok(())
}

// Router::clone shares the route table. Adding ConnectionStanding to that
// table clones the services, including this extension. Count both the copies
// made and the copies still alive so skipping the layer cannot pass the test.
struct RouteProbe(Arc<AtomicUsize>);

impl Clone for RouteProbe {
    fn clone(&self) -> Self {
        self.0.fetch_add(1, Ordering::Relaxed);
        Self(self.0.clone())
    }
}

#[tokio::test]
async fn h2_router_and_listener_permit_lifetimes() -> TestResult {
    check_h2_lifetimes(None).await
}

#[tokio::test]
async fn h2_router_and_listener_permit_lifetimes_device_buffered() -> TestResult {
    check_h2_lifetimes(Some(false)).await
}

#[tokio::test]
async fn h2_router_and_listener_permit_lifetimes_device_quiet() -> TestResult {
    check_h2_lifetimes(Some(true)).await
}

async fn hold_h2_connection<IO>(
    stream: IO,
    permit: OwnedSemaphorePermit,
    mut admitted: mpsc::Receiver<()>,
) {
    admitted.recv().await.expect("admission sender dropped");
    drop(permit);
    // Keep the receiver with the connection so the test can observe
    // the callback's lifetime independently of the router and slot.
    let _open = (stream, admitted);
    std::future::pending().await
}

// None exercises the original typed API. Both explicit settings go through
// the relay's DeviceH2 handoff with ConnectionStanding enabled.
async fn check_h2_lifetimes(device_quiet_tls: Option<bool>) -> TestResult {
    let (tls, connector) = device_tls(b"h2")?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let address = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let copies = Arc::new(AtomicUsize::new(0));
    let router = Router::new()
        .route("/", get(|| async { "here" }))
        .layer(Extension(RouteProbe(copies.clone())));
    let baseline = Arc::strong_count(&copies);
    let live = Arc::downgrade(&copies);
    let (arrived, mut arrivals) = mpsc::channel(1);
    // Sample the routes synchronously at callback entry, before polling
    // the future that holds the connection open.
    let on_entry =
        move |identity: TlsIdentity, alpn: Option<&[u8]>, permit: &OwnedSemaphorePermit| {
            assert!(identity.role().is_device());
            assert_eq!(alpn, Some(b"h2".as_slice()));
            assert_eq!(permit.num_permits(), 1);
            let (admit, admitted) = mpsc::channel(1);
            arrived
                .try_send((live.strong_count(), permit.semaphore().clone(), admit))
                .expect("one callback per dial");
            admitted
        };
    let options = AcceptedSocketOptions {
        listener: Some("device"),
        strangers_make_room: true,
        capacity: ListenerCapacity {
            max_connections: 1,
            refusal_margin: 2,
            ..ListenerCapacity::default()
        },
        ..AcceptedSocketOptions::default()
    };
    let server = async {
        if let Some(quiet) = device_quiet_tls {
            let handler: DeviceH2 = Arc::new(move |stream, identity, permit| {
                assert!(matches!(
                    (&stream, quiet),
                    (TlsStream::Usual(_), false) | (TlsStream::Quiet(_), true)
                ));
                let admitted = on_entry(identity, stream.get_ref().1.alpn_protocol(), &permit);
                Box::pin(hold_h2_connection(stream, permit, admitted))
            });
            DeviceTlsAcceptor::new(tls, quiet)
                .serve_with_authenticated_h2(
                    listener,
                    router.clone(),
                    cancel.clone(),
                    options,
                    Some(handler),
                )
                .await?;
        } else {
            let handler: AuthenticatedH2 = Arc::new(
                move |stream: BufferedTlsStream<StartStream>, identity, permit| {
                    let admitted = on_entry(identity, stream.get_ref().1.alpn_protocol(), &permit);
                    Box::pin(hold_h2_connection(stream, permit, admitted))
                },
            );
            serve_with_authenticated_h2(
                listener,
                router.clone(),
                tls,
                cancel.clone(),
                options,
                Some(handler),
            )
            .await?;
        }
        TestResult::Ok(())
    };
    let client = async {
        let dial = || async {
            let tcp = TcpStream::connect(address).await?;
            TestResult::Ok(connector.connect("localhost".try_into()?, tcp).await?)
        };
        let before = copies.load(Ordering::Relaxed);
        let _first = dial().await?;
        let (at_entry, slots, admit) = arrivals.recv().await.ok_or("first callback missing")?;
        assert!(copies.load(Ordering::Relaxed) > before);
        if cfg!(feature = "h2-release-router") {
            assert_eq!(at_entry, baseline);
        } else {
            assert!(at_entry > baseline);
        }
        assert_eq!(Arc::strong_count(&copies), at_entry);
        assert_eq!(slots.available_permits(), 0);

        // Admission returns the only slot. The first callback stays pending,
        // so its route count must not change when the permit is dropped.
        admit.try_send(()).expect("first callback still running");
        drop(slots.acquire().await?);
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(Arc::strong_count(&copies), at_entry);
        let _second = dial().await?;
        let (second, pool, pending) = arrivals.recv().await.ok_or("second callback missing")?;
        assert!(Arc::ptr_eq(&pool, &slots));
        assert_eq!(slots.available_permits(), 0);
        let copies_per_connection = at_entry - baseline;
        assert_eq!(second, baseline + 2 * copies_per_connection);
        assert_eq!(Arc::strong_count(&copies), second);
        assert!(!admit.is_closed() && !pending.is_closed());
        cancel.cancel();
        TestResult::Ok((slots, admit, pending))
    };
    // A failed dial skips cancellation. Propagate errors from either side
    // immediately and keep the deadline for a stalled handoff.
    let ((), (slots, admitted, pending)) = timeout(Duration::from_secs(10), async {
        tokio::try_join!(server, client)
    })
    .await??;
    assert!(admitted.is_closed() && pending.is_closed());
    assert_eq!(slots.available_permits(), 1);
    assert_eq!(Arc::strong_count(&copies), baseline);
    Ok(())
}
