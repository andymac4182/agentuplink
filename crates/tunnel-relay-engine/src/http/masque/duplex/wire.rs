//! Standard CONNECT flow control, real mTLS and synthetic messages only.
use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, SanType};
use tokio::{net::TcpListener, sync::Notify, time::timeout};
use tokio_rustls::TlsAcceptor;
use tunnel_masque::{Handler, Message, Role, Socket};
use tunnel_protocol::MAX_FRAME_LEN;
use tunnel_transport::{
    leaf_identity_from_der, load_direct_device_client_config_from_pem_with_alpn,
    load_direct_device_server_config_from_pem_with_alpn,
};

fn certificates() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let _ = tunnel_transport::install_process_crypto_provider();
    let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = params.self_signed(&key).unwrap();
    let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &key).unwrap();
    let make_leaf = |mut params: CertificateParams, usage| {
        let pair = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        params.extended_key_usages.push(usage);
        (
            params.signed_by(&pair, &issuer).unwrap().pem(),
            pair.serialize_pem(),
        )
    };
    let (server_cert, server_key) = make_leaf(
        CertificateParams::new(vec!["127.0.0.1".into(), "localhost".into()]).unwrap(),
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let mut device = CertificateParams::default();
    device.subject_alt_names.push(SanType::URI(
        "urn:agent-tunnel:device:test-device".try_into().unwrap(),
    ));
    let (client_cert, client_key) = make_leaf(device, ExtendedKeyUsagePurpose::ClientAuth);
    let roots = ca.pem();
    let server = load_direct_device_server_config_from_pem_with_alpn(
        server_cert.as_bytes(),
        server_key.as_bytes(),
        roots.as_bytes(),
        &[b"h2"],
    )
    .unwrap();
    let client = load_direct_device_client_config_from_pem_with_alpn(
        client_cert.as_bytes(),
        client_key.as_bytes(),
        roots.as_bytes(),
        &[b"h2"],
    )
    .unwrap();
    (server, client)
}

fn packet(tag: u8) -> Message {
    Message::Binary(Bytes::from(vec![tag; 64 * 1024]))
}

fn marker() -> Message {
    Message::Binary(Bytes::from_static(b"marker"))
}

// A 256 KiB stream window admits three 64 KiB messages. The fourth
// cannot finish until the receiver reads, because each capsule also
// uses stream credit. The receiver refuses to read until the relay
// processes the marker. Waiting for send() first would deadlock.
async fn relay(mut socket: Socket, allow_read: Arc<Notify>) {
    for tag in 1..=3 {
        socket.send(packet(tag)).await.unwrap();
    }
    let mut seen = 0;
    super::send_with_reads(&mut socket, packet(4), |bytes| {
        assert_eq!(Message::Binary(bytes), marker());
        seen += 1;
        allow_read.notify_one();
        std::future::ready(())
    })
    .await
    .unwrap();
    assert_eq!(seen, 1);
    // Prove the fourth was flushed and the peer received it exactly once.
    socket.send(marker()).await.unwrap();
    // Keep the CONNECT alive while the peer checks the last marker.
    std::future::pending::<()>().await;
}

fn handler(allow_read: Arc<Notify>) -> Handler {
    Arc::new(move |incoming| {
        let allow_read = allow_read.clone();
        Box::pin(async move {
            let socket = incoming.accept(MAX_FRAME_LEN).await.unwrap();
            relay(socket, allow_read).await;
        })
    })
}

async fn peer(mut socket: Socket, allow_read: Arc<Notify>) {
    // Pings must neither displace the blocked send nor stop subsequent reads.
    for value in [1, 2] {
        socket
            .send(Message::Ping(Bytes::from(vec![value])))
            .await
            .unwrap();
    }
    socket.send(marker()).await.unwrap();
    allow_read.notified().await;
    for tag in 1..=4 {
        assert_eq!(socket.next().await.unwrap().unwrap(), packet(tag));
    }
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        Message::Pong(Bytes::from_static(&[2]))
    );
    assert_eq!(socket.next().await.unwrap().unwrap(), marker());
}

#[tokio::test]
async fn h2_full_send_window_still_delivers_inbound_data() {
    timeout(Duration::from_secs(15), async {
        let (tls, client) = certificates();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let allow_read = Arc::new(Notify::new());
        let handler = handler(allow_read.clone());
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            let stream = TlsAcceptor::from(tls).accept(stream).await.unwrap();
            let identity =
                leaf_identity_from_der(stream.get_ref().1.peer_certificates().unwrap()[0].as_ref())
                    .unwrap();
            tunnel_masque::serve_h2(stream, identity, addr, handler, Box::new(())).await
        };
        let exit = async {
            let socket = tunnel_masque::connect_h2(
                "127.0.0.1",
                addr.port(),
                client,
                Role::Data,
                Some("fixture"),
                MAX_FRAME_LEN,
            )
            .await
            .unwrap();
            peer(socket, allow_read).await;
        };
        tokio::select! {
            result = server => panic!("H2 server ended before peer checks: {result:?}"),
            () = exit => {}
        }
    })
    .await
    .expect("H2 data stalled");
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn h3_full_send_window_still_delivers_inbound_data() {
    timeout(Duration::from_secs(15), async {
        let (tls, client) = certificates();
        let server = tunnel_masque::Server::bind((Ipv4Addr::LOCALHOST, 0).into(), tls, 1).unwrap();
        let port = server.local_addr().port();
        let allow_read = Arc::new(Notify::new());
        let handler = handler(allow_read.clone());
        let exit = async {
            let socket = tunnel_masque::connect("127.0.0.1", port, client, Role::Data, Some("fixture"), MAX_FRAME_LEN).await.unwrap();
            peer(socket, allow_read).await;
        };
        tokio::select! {
            result = server.serve(handler, Default::default(), Default::default()) => panic!("H3 server ended before peer checks: {result:?}"),
            () = exit => {}
        }
    }).await.expect("H3 data stalled");
}
