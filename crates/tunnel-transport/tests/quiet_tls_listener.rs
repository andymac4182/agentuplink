//! Direct device listener compatibility across the two TCP TLS implementations.

use std::{sync::Arc, time::Duration};

use axum::Router;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, KeyUsagePurpose,
    SanType,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};
use tokio_rustls::{TlsConnector, server::TlsStream};
use tokio_util::sync::CancellationToken;
use tunnel_tcp_start::StartStream;
use tunnel_transport::{
    AcceptedSocketOptions, AuthenticatedH2, DeviceH2, DeviceTlsAcceptor, TlsIdentity,
    load_direct_device_client_config_from_pem_with_alpn,
    load_direct_device_server_config_from_pem_with_alpn, serve_with_authenticated_h2,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn configs() -> TestResult<(Arc<rustls::ServerConfig>, TlsConnector)> {
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?)?;
    let issue = |name: &str| -> TestResult<_> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
        let mut params = CertificateParams::new(vec![name.to_owned()])?;
        params.distinguished_name.push(DnType::CommonName, name);
        if name == "device" {
            params
                .subject_alt_names
                .push(SanType::URI("urn:agent-tunnel:device:fixture".try_into()?));
        }
        Ok((params.signed_by(&key, &ca)?.pem(), key.serialize_pem()))
    };
    let (server, server_key) = issue("localhost")?;
    let (device, device_key) = issue("device")?;
    let server = load_direct_device_server_config_from_pem_with_alpn(
        server.as_bytes(),
        server_key.as_bytes(),
        ca.pem().as_bytes(),
        &[b"h2"],
    )?;
    let client = load_direct_device_client_config_from_pem_with_alpn(
        device.as_bytes(),
        device_key.as_bytes(),
        ca.pem().as_bytes(),
        &[b"h2"],
    )?;
    Ok((server, TlsConnector::from(client)))
}

#[tokio::test]
async fn existing_typed_h2_caller_receives_tokio_rustls() -> TestResult {
    check_handoff(None).await
}

#[tokio::test]
async fn only_an_explicit_opt_in_selects_unbuffered_tls() -> TestResult {
    for quiet in [false, true] {
        check_handoff(Some(quiet)).await?;
    }
    Ok(())
}

async fn check_handoff(quiet: Option<bool>) -> TestResult {
    // Deliberately use a complete pre-opt-in literal and a concrete parameter.
    let options = AcceptedSocketOptions {
        send_buffer_bytes: None,
        diagnostics: None,
        listener: Some("device"),
        capacity: Default::default(),
        turnover: None,
        strangers_make_room: false,
        stop_accepting: None,
        congestion: None,
        tcp_start: Default::default(),
    };
    let (tx, mut rx) = mpsc::channel(1);
    let (config, connector) = configs()?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let address = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server = async move {
        if let Some(quiet) = quiet {
            let handler: DeviceH2 = Arc::new(move |stream, identity, _permit| {
                let unbuffered = matches!(stream, tunnel_transport::TlsStream::Quiet(_));
                let valid = unbuffered == quiet
                    && stream.get_ref().1.alpn_protocol() == Some(b"h2")
                    && identity.role().is_device();
                tx.try_send(valid).expect("once");
                Box::pin(async {})
            });
            DeviceTlsAcceptor::new(config, quiet)
                .serve_with_authenticated_h2(
                    listener,
                    Router::new(),
                    server_cancel,
                    options,
                    Some(handler),
                )
                .await?;
        } else {
            let handler: AuthenticatedH2 = Arc::new(
                move |stream: TlsStream<StartStream>, identity: TlsIdentity, _permit| {
                    let session: &rustls::ServerConnection = stream.get_ref().1;
                    let valid =
                        session.alpn_protocol() == Some(b"h2") && identity.role().is_device();
                    tx.try_send(valid).expect("once");
                    Box::pin(async {})
                },
            );
            serve_with_authenticated_h2(
                listener,
                Router::new(),
                config,
                server_cancel,
                options,
                Some(handler),
            )
            .await?;
        }
        TestResult::Ok(())
    };
    let client = async {
        let socket = TcpStream::connect(address).await?;
        let _tls = connector.connect("localhost".try_into()?, socket).await?;
        assert_eq!(rx.recv().await, Some(true), "quiet setting {quiet:?}");
        cancel.cancel();
        TestResult::Ok(())
    };
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(server, client)
    })
    .await??;
    Ok(())
}
