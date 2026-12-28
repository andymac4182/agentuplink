//! The TCP listener acts as a tripwire. Neither a TLS failure nor an
//! explicit refusal may cause a second control request or a ticket replay.
use super::DeviceTransport;
use crate::{
    CONTROL_SUBPROTOCOL, ClientError, ConnectionTransport, DATA_SUBPROTOCOL,
    open_socket_noting_refusal,
};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, SanType};
use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, time::timeout};
use tokio_util::sync::CancellationToken;
use tunnel_masque::{Role, Server};
use tunnel_protocol::{MAX_CONTROL_MESSAGE_BYTES, MAX_FRAME_LEN};
use url::Url;

fn credentials() -> (Arc<rustls::ServerConfig>, DeviceTransport) {
    let _ = tunnel_identity::install_process_crypto_provider();
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
    let mut issuer = CertificateParams::default();
    issuer.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = issuer.self_signed(&ca_key).unwrap();
    let leaf = |mut cert: CertificateParams, usage| {
        cert.extended_key_usages.push(usage);
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        (
            cert.signed_by(
                &key,
                &rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key)
                    .expect("synthetic certificate authority"),
            )
            .unwrap()
            .pem(),
            key.serialize_pem(),
        )
    };
    let mut device = CertificateParams::default();
    device.subject_alt_names.push(SanType::URI(
        "urn:agent-tunnel:device:auto-test".try_into().unwrap(),
    ));
    let (server_cert, server_key) = leaf(
        CertificateParams::new(vec!["127.0.0.1".into()]).unwrap(),
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (device_cert, device_key) = leaf(device, ExtendedKeyUsagePurpose::ClientAuth);
    let roots = ca.pem();
    let server = tunnel_identity::load_server_config_from_pem(
        server_cert.as_bytes(),
        server_key.as_bytes(),
        Some(roots.as_bytes()),
    )
    .unwrap();
    let client = tunnel_identity::load_client_config_from_pem(
        device_cert.as_bytes(),
        device_key.as_bytes(),
        roots.as_bytes(),
    )
    .unwrap();
    let mut transport = DeviceTransport::from(client);
    transport.transport = ConnectionTransport::Auto;
    (server, transport)
}

#[derive(Debug, Clone, Copy)]
enum Case {
    WrongIssuer,
    Unauthorized,
    Busy,
    DataTicket,
    LostResponse,
}

#[tokio::test]
async fn auto_only_falls_back_on_pre_admission_unavailability() {
    for case in [
        Case::WrongIssuer,
        Case::Unauthorized,
        Case::Busy,
        Case::DataTicket,
        Case::LostResponse,
    ] {
        timeout(Duration::from_secs(12), check(case))
            .await
            .unwrap_or_else(|_| panic!("{case:?} timed out"));
    }
}

async fn check(case: Case) {
    let (server, mut transport) = credentials();
    if matches!(case, Case::WrongIssuer) {
        transport = credentials().1;
    }
    let (server, tcp) = bind_masque_listeners(&server).await;
    let addr = tcp.local_addr().unwrap();
    let control = Url::parse(&format!("wss://{addr}/v1/tunnel/control")).unwrap();
    let stop = CancellationToken::new();
    let shutdown = stop.clone();
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = requests.clone();
    let task = tokio::spawn(server.serve(
        Arc::new(move |incoming| {
            seen.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                match (case, incoming.role()) {
                    (Case::DataTicket, Role::Control) => {
                        let _socket = incoming.accept(MAX_CONTROL_MESSAGE_BYTES).await.unwrap();
                        // Keep the successful control path live while data admission is refused.
                        std::future::pending::<()>().await;
                    }
                    (Case::DataTicket, Role::Data) => {
                        assert_eq!(incoming.ticket(), Some("synthetic"));
                        incoming.reject(429).await.unwrap();
                    }
                    (Case::Unauthorized, _) => incoming.reject(401).await.unwrap(),
                    (Case::Busy, _) => incoming.reject(503).await.unwrap(),
                    (Case::LostResponse, _) => drop(incoming),
                    _ => panic!("untrusted connection reached admission"),
                }
            })
        }),
        CancellationToken::new(),
        shutdown,
    ));
    let scenario = async {
        let cancel = CancellationToken::new();
        let mut dial = crate::reach::Dial::default();
        let result = open_socket_noting_refusal(
            &control,
            transport.clone(),
            None,
            CONTROL_SUBPROTOCOL,
            MAX_CONTROL_MESSAGE_BYTES,
            &cancel,
            &mut dial,
        )
        .await;
        match case {
            Case::DataTicket => {
                let _control = result.unwrap();
                assert_eq!(transport.transport(), ConnectionTransport::Masque);
                let data = crate::data_url_for(&control);
                let result = open_socket_noting_refusal(
                    &data,
                    transport.clone(),
                    Some("synthetic"),
                    DATA_SUBPROTOCOL,
                    MAX_FRAME_LEN,
                    &cancel,
                    &mut dial,
                )
                .await;
                assert!(matches!(
                    result,
                    Err(ClientError::RetryAfter { status: 429, .. })
                ));
                let hint = refused(&dial);
                assert_eq!((hint.status, hint.retry_after_ms), (429, Some(1_000)));
            }
            Case::Busy => {
                assert!(matches!(
                    result,
                    Err(ClientError::RetryAfter { status: 503, .. })
                ));
                assert_eq!(refused(&dial).status, 503);
            }
            Case::Unauthorized => {
                assert!(matches!(
                    result,
                    Err(ClientError::Transport {
                        scope: "masque admission",
                        ..
                    })
                ));
                assert!(dial.not_opened.is_none());
            }
            Case::LostResponse | Case::WrongIssuer => {
                assert!(result.is_err());
                assert!(dial.not_opened.is_none());
            }
        }
        let count = match case {
            Case::WrongIssuer => 0,
            Case::DataTicket => 2,
            _ => 1,
        };
        assert_eq!(requests.load(Ordering::SeqCst), count, "{case:?}");
    };
    tokio::select! {
        biased;
        _=tcp.accept()=>panic!("unexpected TCP fallback after {case:?}"),
        ()=scenario=>{},
    }
    stop.cancel();
    task.await.unwrap().unwrap();
}

// Automatic fallback must trip the TCP listener on the exact QUIC port.
// Let the OS select a usable TCP port first (some are reserved on Windows).
// Only retry UDP listener setup, before any authentication or dial.
fn refused(dial: &crate::reach::Dial) -> crate::m2_runtime::UpgradeRefusal {
    match dial.not_opened {
        Some(crate::m2_runtime::NotOpened::Refused(refusal)) => refusal,
        other => panic!("not a refusal: {other:?}"),
    }
}

async fn bind_masque_listeners(tls: &Arc<rustls::ServerConfig>) -> (Server, TcpListener) {
    for _ in 0..16 {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind TCP MASQUE test listener");
        let addr = tcp.local_addr().unwrap();
        match Server::bind(addr, tls.clone(), 5) {
            Ok(udp) => return (udp, tcp),
            Err(tunnel_masque::Error::Transport) => continue,
            Err(error) => panic!("bind UDP MASQUE test listener on {addr}: {error}"),
        }
    }
    panic!("could not bind UDP on the TCP fallback port in 16 attempts")
}

#[tokio::test]
async fn carrier_credit_requires_matching_endpoints_and_a_permit_on_both_transports() {
    use tunnel_masque::WindowProfile::{Large, Standard};
    for mode in [ConnectionTransport::Masque, ConnectionTransport::MasqueH2] {
        for (client, server, permit, expected) in [
            (Standard, Standard, true, Standard),
            (Standard, Large, true, Standard),
            (Large, Standard, true, Standard),
            (Large, Large, false, Standard),
            (Large, Large, true, Large),
        ] {
            timeout(
                Duration::from_secs(10),
                check_carrier_credit(mode, client, server, permit, expected),
            )
            .await
            .unwrap_or_else(|_| panic!("{mode:?} {client:?}/{server:?} permit={permit} timed out"));
        }
    }
}

async fn check_carrier_credit(
    mode: ConnectionTransport,
    client: tunnel_masque::WindowProfile,
    server: tunnel_masque::WindowProfile,
    permit: bool,
    expected: tunnel_masque::WindowProfile,
) {
    use futures_util::{SinkExt, StreamExt};
    use tunnel_masque::{Message, WindowProfile};

    let (tls, mut transport) = credentials();
    transport.transport = mode;
    transport.masque_windows = client;
    let handler: tunnel_masque::Handler = Arc::new(move |incoming| {
        Box::pin(async move {
            assert_eq!(incoming.role(), Role::Data);
            assert_eq!(incoming.ticket(), Some("synthetic"));
            let granted = if permit {
                server
            } else {
                WindowProfile::Standard
            };
            let mut socket = incoming
                .accept_with_profile(MAX_FRAME_LEN, granted)
                .await
                .unwrap();
            assert_eq!(socket.window_profile(), expected);
            while let Some(Ok(message)) = socket.next().await {
                socket.send(message).await.unwrap();
            }
        })
    });
    let (addr, driver): (_, std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>) =
        if mode == ConnectionTransport::MasqueH2 {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let local = listener.local_addr().unwrap();
            let mut options = (*tls).clone();
            options.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(options));
            (
                local,
                Box::pin(async move {
                    let (socket, _) = listener.accept().await.unwrap();
                    let io = acceptor.accept(socket).await.unwrap();
                    let identity = tunnel_identity::parse_leaf_identity(
                        io.get_ref().1.peer_certificates().unwrap(),
                    )
                    .unwrap();
                    tunnel_masque::serve_h2(io, identity, local, handler, Box::new(()))
                        .await
                        .unwrap();
                }),
            )
        } else {
            let listener =
                Server::bind_with_profile((Ipv4Addr::LOCALHOST, 0).into(), tls, 4, server).unwrap();
            (
                listener.local_addr(),
                Box::pin(async move {
                    listener
                        .serve(handler, CancellationToken::new(), CancellationToken::new())
                        .await
                        .unwrap();
                }),
            )
        };
    let scenario = async {
        let control = Url::parse(&format!("wss://{addr}/v1/tunnel/control")).unwrap();
        let socket = open_socket_noting_refusal(
            &crate::data_url_for(&control),
            transport,
            Some("synthetic"),
            DATA_SUBPROTOCOL,
            MAX_FRAME_LEN,
            &CancellationToken::new(),
            &mut crate::reach::Dial::default(),
        )
        .await
        .unwrap();
        let crate::ClientWebSocket::Masque(mut socket) = socket else {
            panic!("explicit transport fell back to WebSocket");
        };
        assert_eq!(socket.window_profile(), expected);
        // Exercise more than one standard credit window in each direction.
        for i in 0..8 {
            let message = Message::Binary(vec![i; 48 * 1024].into());
            socket.send(message.clone()).await.unwrap();
            assert_eq!(socket.next().await.unwrap().unwrap(), message);
        }
    };
    tokio::select! {
        () = driver => panic!("carrier shut down before the echo completed"),
        () = scenario => {}
    }
}

/// A device's data carrier over HTTP/3 or HTTP/2, both ends, and the task
/// that serves the far one.
pub(crate) async fn data_pair(
    mode: ConnectionTransport,
) -> (
    crate::ClientWebSocket,
    crate::ClientWebSocket,
    tokio_util::task::AbortOnDropHandle<()>,
) {
    let (tls, mut transport) = credentials();
    transport.transport = mode;
    let (accepted, mut far) = tokio::sync::mpsc::channel(1);
    let handler: tunnel_masque::Handler = Arc::new(move |incoming| {
        let accepted = accepted.clone();
        Box::pin(async move {
            let socket = incoming.accept(MAX_FRAME_LEN).await.unwrap();
            let _ = accepted.send(socket).await;
            std::future::pending::<()>().await;
        })
    });
    let (addr, driver) = if mode == ConnectionTransport::MasqueH2 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let local = listener.local_addr().unwrap();
        let mut options = (*tls).clone();
        options.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(options));
        let driver = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let io = acceptor.accept(socket).await.unwrap();
            let certificates = io.get_ref().1.peer_certificates().unwrap();
            let identity = tunnel_identity::parse_leaf_identity(certificates).unwrap();
            let _ = tunnel_masque::serve_h2(io, identity, local, handler, Box::new(())).await;
        });
        (local, driver)
    } else {
        let listener = Server::bind((Ipv4Addr::LOCALHOST, 0).into(), tls, 4).unwrap();
        let local = listener.local_addr();
        let driver = tokio::spawn(async move {
            let _ = listener
                .serve(handler, CancellationToken::new(), CancellationToken::new())
                .await;
        });
        (local, driver)
    };
    let driver = tokio_util::task::AbortOnDropHandle::new(driver);
    let control = Url::parse(&format!("wss://{addr}/v1/tunnel/control")).unwrap();
    let near = open_socket_noting_refusal(
        &crate::data_url_for(&control),
        transport,
        Some("synthetic"),
        DATA_SUBPROTOCOL,
        MAX_FRAME_LEN,
        &CancellationToken::new(),
        &mut crate::reach::Dial::default(),
    )
    .await
    .unwrap();
    let far = far.recv().await.expect("an accepted carrier");
    (near, crate::ClientWebSocket::Masque(far), driver)
}
