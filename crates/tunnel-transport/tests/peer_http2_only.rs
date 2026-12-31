//! The default peer API runs mutual TLS and HTTP/2 on TCP without a QUIC
//! endpoint or accept task.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use tokio::{net::TcpListener, time::timeout};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    ApprovedPeerPins, PeerCarrier, PeerClient, PeerDestination, PeerServer, PeerServerStream,
    PeerTcpListener, PeerTransportError, PeerTransportLimits, RotatingPeerIdentity, SpkiSha256,
    TlsIdentity, spki_sha256_from_der,
};

const SERVER_NAME: &str = "relay.test";
const BOUND: Duration = Duration::from_secs(10);

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Leaf {
    chain: String,
    key: String,
    pin: SpkiSha256,
}

struct Pki {
    ca: CertifiedIssuer<'static, KeyPair>,
}

impl Pki {
    fn new() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("CA key");
        Self {
            ca: CertifiedIssuer::self_signed(params, key).expect("CA certificate"),
        }
    }

    fn relay(&self, node: &str) -> Leaf {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("relay key");
        let mut params = CertificateParams::new(vec![SERVER_NAME.to_owned()]).expect("parameters");
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:peer:{node}")
                .try_into()
                .expect("peer role"),
        ));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let certificate = params.signed_by(&key, &self.ca).expect("relay certificate");
        Leaf {
            chain: format!("{}{}", certificate.pem(), self.ca.pem()),
            key: key.serialize_pem(),
            pin: spki_sha256_from_der(certificate.der()).expect("relay pin"),
        }
    }

    fn identity(&self, leaf: &Leaf) -> Arc<RotatingPeerIdentity> {
        RotatingPeerIdentity::from_pem(
            leaf.chain.as_bytes(),
            leaf.key.as_bytes(),
            self.ca.pem().as_bytes(),
        )
        .expect("peer identity")
    }
}

async fn echo(mut stream: PeerServerStream) -> Result<(), PeerTransportError> {
    stream.send_response(Response::new(())).await?;
    let (mut send, mut recv) = stream.split();
    while let Some(chunk) = recv.recv_chunk().await? {
        send.send_chunk(chunk.into_bytes()).await?;
    }
    send.finish().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mutual_tls_http2_roundtrip_without_http3() -> TestResult {
    let pki = Pki::new();
    let server_leaf = pki.relay("relay-server");
    let client_leaf = pki.relay("relay-client");
    let server_identity = pki.identity(&server_leaf);
    let client_identity = pki.identity(&client_leaf);
    let limits = PeerTransportLimits::default();

    #[cfg(not(feature = "http3"))]
    {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let unsupported = PeerTcpListener::try_new(
            listener,
            server_identity.tcp_server_config(pki.ca.pem().as_bytes())?,
            &[PeerCarrier::Http3],
        );
        assert!(matches!(
            unsupported,
            Err(PeerTransportError::Http3Unavailable)
        ));
    }

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let listener = PeerTcpListener::try_new(
        listener,
        server_identity.tcp_server_config(pki.ca.pem().as_bytes())?,
        &[PeerCarrier::Http2],
    )?;
    let address = listener.local_addr()?;
    let server = PeerServer::new_http2(
        listener,
        ApprovedPeerPins::new([client_leaf.pin])?,
        limits.clone(),
        |identity: &TlsIdentity, _: &Request<()>| identity.role_id() == "relay-client",
        |identity: TlsIdentity, request: Request<()>, stream: PeerServerStream| async move {
            if identity.role_id() != "relay-client" || request.uri().path() != "/echo" {
                return Err(PeerTransportError::PolicyRejected);
            }
            echo(stream).await
        },
    )?;
    let stop = CancellationToken::new();
    let server_task = tokio::spawn(server.serve(stop.clone()));

    let client = PeerClient::new_http2(
        ApprovedPeerPins::new([server_leaf.pin])?,
        limits,
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    )?
    .with_carriers(
        &[PeerCarrier::Http2],
        client_identity.tcp_client_config(pki.ca.pem().as_bytes())?,
    )?
    .with_local_identity(client_identity);

    let request = Request::post(format!("https://{SERVER_NAME}/echo"))
        .body(())
        .expect("request");
    let stream = client
        .open(PeerDestination::new(address, SERVER_NAME), request)
        .await?;
    let (mut send, mut recv) = stream.split();
    let body = Bytes::from_static(b"h2 only loopback");
    let sending = async {
        send.send_chunked(&body).await?;
        send.finish().await
    };
    let receiving = async {
        recv.recv_response().await?;
        let mut response = Vec::new();
        while let Some(chunk) = recv.recv_chunk().await? {
            response.extend_from_slice(chunk.as_bytes());
        }
        Ok::<_, PeerTransportError>(response)
    };
    let ((), response) = tokio::try_join!(sending, receiving)?;
    assert_eq!(response, body);

    timeout(BOUND, client.shutdown()).await??;
    stop.cancel();
    timeout(BOUND, server_task).await???;
    Ok(())
}
