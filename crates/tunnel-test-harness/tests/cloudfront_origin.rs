//! Run the serving example through both file loaders. A TLS connection
//! authenticates the edge only. Each HTTP request has its own viewer.

use std::{fs, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt as _, Empty};
use hyper_util::rt::TokioIo;
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tunnel_catalog::{ApprovedJwk, MemoryCatalog, OidcConfig, OidcVerifier};
use tunnel_relay::{RelayOptions, ServeConfig, startup};
use tunnel_test_harness::{CertificateMaterial, CertificateProfile, FixturePki};
use uuid::Uuid;

fn client_cert_field(certificate: &CertificateMaterial) -> String {
    let encoded: String = certificate
        .certificate_pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    format!(":{encoded}:")
}

#[test]
fn every_forwarded_certificate_must_be_a_complete_der_object() -> Result<(), startup::StartupError>
{
    use rustls::pki_types::CertificateDer;
    let pki = FixturePki::new()?;
    let viewer = pki.issue_device(Uuid::new_v4(), Uuid::new_v4())?;
    let verifier = tunnel_transport::KeyProofVerifier::from_client_ca_pem(
        pki.device_ca.certificate_pem.as_bytes(),
    )?;
    let leaf = CertificateDer::from(viewer.certificate_der);
    let now = std::time::SystemTime::now();
    verifier.verify_forwarded_device_chain(std::slice::from_ref(&leaf), now)?;
    // Even an extra certificate not used to establish the chain must parse.
    let mut trailing = pki.device_ca.certificate_der.clone();
    trailing.push(0);
    assert!(
        verifier
            .verify_forwarded_device_chain(&[leaf, CertificateDer::from(trailing)], now)
            .is_err()
    );
    Ok(())
}

#[test]
fn forwarded_intermediates_must_match_the_verified_path_in_order() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
    let ca = |name: &str| {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
    };
    let root_key = KeyPair::generate().unwrap();
    let root = ca("device root").self_signed(&root_key).unwrap();
    let root_issuer = Issuer::from_ca_cert_der(root.der(), &root_key).unwrap();
    let upper_key = KeyPair::generate().unwrap();
    let upper = ca("upper").signed_by(&upper_key, &root_issuer).unwrap();
    let upper_issuer = Issuer::from_ca_cert_der(upper.der(), &upper_key).unwrap();
    let lower_key = KeyPair::generate().unwrap();
    let lower = ca("lower").signed_by(&lower_key, &upper_issuer).unwrap();
    let issuer = Issuer::from_ca_cert_der(lower.der(), &lower_key).unwrap();
    let mut params = CertificateParams::default();
    params.subject_alt_names.push(SanType::URI(
        format!("urn:agent-tunnel:device:{}", Uuid::new_v4())
            .try_into()
            .unwrap(),
    ));
    let viewer = params
        .signed_by(&KeyPair::generate().unwrap(), &issuer)
        .unwrap();
    let verifier =
        tunnel_transport::KeyProofVerifier::from_client_ca_pem(root.pem().as_bytes()).unwrap();
    let now = std::time::SystemTime::now();
    let mut ordered = vec![
        viewer.der().clone(),
        lower.der().clone(),
        upper.der().clone(),
    ];
    verifier
        .verify_forwarded_device_chain(&ordered, now)
        .unwrap();
    ordered.push(root.der().clone());
    verifier
        .verify_forwarded_device_chain(&ordered, now)
        .unwrap();
    ordered.swap(1, 2);
    assert!(
        verifier
            .verify_forwarded_device_chain(&ordered, now)
            .is_err()
    );
    ordered.swap(1, 2);
    ordered[3] = ca("unrelated")
        .self_signed(&KeyPair::generate().unwrap())
        .unwrap()
        .der()
        .clone();
    assert!(
        verifier
            .verify_forwarded_device_chain(&ordered, now)
            .is_err()
    );
}

#[tokio::test]
async fn a_pooled_origin_connection_must_authenticate_each_viewer()
-> Result<(), startup::StartupError> {
    let viewers = FixturePki::new()?;
    let edge = FixturePki::new()?;
    let server = edge.issue_server("origin")?;
    let mut edge_profile = CertificateProfile::device(Uuid::new_v4(), Uuid::new_v4());
    edge_profile.uri_san = None;
    let edge_client = edge.issue(edge_profile)?;
    let viewer = viewers.issue_device(Uuid::new_v4(), Uuid::new_v4())?;
    let wrong_issuer = edge.issue_device(Uuid::new_v4(), Uuid::new_v4())?;

    let dir = tempfile::tempdir()?;
    let mut config = ServeConfig::parse(include_str!("../../../examples/cloudfront-relay.toml"))?;
    config.device_tls_cert_chain = dir.path().join("server.pem");
    config.device_tls_private_key = dir.path().join("server-key.pem");
    config.device_tls_client_ca = dir.path().join("viewer-ca.pem");
    fs::write(&config.device_tls_cert_chain, &server.certificate_pem)?;
    fs::write(&config.device_tls_private_key, &server.private_key_pem)?;
    fs::write(
        &config.device_tls_client_ca,
        &viewers.device_ca.certificate_pem,
    )?;
    let profile = config.cloudfront.as_mut().unwrap();
    profile.origin_client_ca = dir.path().join("edge-ca.pem");
    profile.origin_client_spki_sha256 = vec![
        wrong_issuer.spki_fingerprint_sha256()?,
        edge_client.spki_fingerprint_sha256()?,
    ];
    fs::write(&profile.origin_client_ca, &edge.device_ca.certificate_pem)?;
    let origin_tls = startup::device_listener_tls(&config)?;
    assert_eq!(origin_tls.alpn_protocols.as_slice(), [b"http/1.1"]);
    let consumer_tls = tunnel_transport::load_consumer_server_config_from_pem(
        server.certificate_pem.as_bytes(),
        server.private_key_pem.as_bytes(),
        None,
    )?;
    let oidc = OidcVerifier::new(OidcConfig::new(
        &config.oidc_issuer,
        config.oidc_audience.clone(),
        vec![ApprovedJwk::from_ed25519_der("fixture", &[0; 32])?],
    )?)?;
    let relay = config
        .start(
            RelayOptions::new(Arc::new(oidc)),
            Arc::new(MemoryCatalog::new()),
            TcpListener::bind(("127.0.0.1", 0)).await?,
            TcpListener::bind(("127.0.0.1", 0)).await?,
            consumer_tls,
            origin_tls,
        )
        .await?;

    let client = tunnel_transport::load_client_config_from_pem_with_alpn(
        edge_client.certificate_pem.as_bytes(),
        edge_client.private_key_pem.as_bytes(),
        edge.server_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )?;
    let connection = TcpStream::connect(relay.device_addr).await?;
    let stream = TlsConnector::from(client)
        .connect("localhost".try_into()?, connection)
        .await?;
    let (mut send, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    let task = tokio::spawn(connection);
    // A valid viewer reaches the ordinary data handler, which requires
    // a ticket. Omitting the ticket keeps the connection in HTTP mode.
    for (identity, expected) in [
        (Some(&viewer), StatusCode::UNAUTHORIZED),
        (None, StatusCode::FORBIDDEN),
        (Some(&wrong_issuer), StatusCode::FORBIDDEN),
        (Some(&viewer), StatusCode::UNAUTHORIZED),
    ] {
        let mut request = Request::get("/v1/tunnel/data")
            .header("host", "localhost")
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header(
                "sec-websocket-key",
                tokio_tungstenite::tungstenite::handshake::client::generate_key(),
            )
            .header("sec-websocket-version", "13")
            .header("sec-websocket-protocol", tunnel_protocol::DATA_SUBPROTOCOL)
            .header("cloudfront-viewer-cert-present", "1")
            .header("x-forwarded-client-cert", client_cert_field(&viewer));
        if let Some(cert) = identity {
            request = request.header("client-cert", client_cert_field(cert));
        }
        let response = timeout(
            Duration::from_secs(5),
            send.send_request(request.body(Empty::<Bytes>::new())?),
        )
        .await??;
        assert_eq!(response.status(), expected);
        let body = response.into_body().collect().await?.to_bytes();
        if expected == StatusCode::UNAUTHORIZED {
            assert!(String::from_utf8_lossy(&body).contains("DATA_TICKET_REQUIRED"));
        } else {
            assert!(body.is_empty());
        }
    }
    drop(send);
    timeout(Duration::from_secs(5), task).await???;
    relay.shutdown().await?;
    Ok(())
}
