//! What the peer pool costs its callers, measured through [`PeerClient`]
//! alone so the same test runs on either side of a change to the pool
//! (issue #334).

use std::{net::SocketAddr, time::Duration};

use http::Request;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use tokio::{
    task::JoinSet,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    ApprovedPeerPins, PeerClient, PeerDestination, PeerServer, PeerServerDiagnostics,
    PeerServerStream, PeerTransportError, PeerTransportLimits, TlsIdentity,
    load_peer_client_config_from_pem, load_peer_server_config_from_pem, spki_sha256_from_der,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const NAME: &str = "relay.test";
const BOUND: Duration = Duration::from_secs(60);

struct Fixture {
    client: PeerClient,
    destination: PeerDestination,
    accepted: std::sync::Arc<PeerServerDiagnostics>,
    stop: CancellationToken,
    server: tokio::task::JoinHandle<Result<(), PeerTransportError>>,
}

impl Fixture {
    fn new(limits: &PeerTransportLimits) -> TestResult<Self> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca =
            CertifiedIssuer::self_signed(params, KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?)?;
        let relay = |node: &str| -> TestResult<(String, String, ApprovedPeerPins)> {
            let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
            let mut params = CertificateParams::new(vec![NAME.to_owned()])?;
            params.subject_alt_names.push(SanType::URI(
                format!("urn:agent-tunnel:peer:{node}").try_into()?,
            ));
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ];
            let leaf = params.signed_by(&key, &ca)?;
            Ok((
                format!("{}{}", leaf.pem(), ca.pem()),
                key.serialize_pem(),
                ApprovedPeerPins::new([spki_sha256_from_der(leaf.der())?])?,
            ))
        };
        let any: SocketAddr = "127.0.0.1:0".parse()?;
        let ca_pem = ca.pem();
        let (chain, key, owner_pins) = relay("relay-b")?;
        let mut config =
            load_peer_server_config_from_pem(chain.as_bytes(), key.as_bytes(), ca_pem.as_bytes())?;
        limits.apply_to_server_config(&mut config)?;
        let endpoint = quinn::Endpoint::server(config, any)?;
        let destination = PeerDestination::new(endpoint.local_addr()?, NAME);
        let (chain, key, client_pins) = relay("relay-a")?;
        let mut config =
            load_peer_client_config_from_pem(chain.as_bytes(), key.as_bytes(), ca_pem.as_bytes())?;
        limits.apply_to_client_config(&mut config)?;
        let mut local = quinn::Endpoint::client(any)?;
        local.set_default_client_config(config);
        let server = PeerServer::new(
            endpoint,
            client_pins,
            limits.clone(),
            |_: &TlsIdentity, _: &Request<()>| true,
            |_: TlsIdentity, _: Request<()>, _: PeerServerStream| async { Ok(()) },
        )?;
        let accepted = server.diagnostics();
        let stop = CancellationToken::new();
        Ok(Self {
            client: PeerClient::new(local, owner_pins, limits.clone())?,
            destination,
            accepted,
            server: tokio::spawn(server.serve(stop.clone())),
            stop,
        })
    }

    async fn end(self) -> TestResult {
        timeout(BOUND, self.client.shutdown()).await??;
        self.stop.cancel();
        timeout(BOUND, self.server).await???;
        Ok(())
    }
}

/// Every checkout that arrives while the first one is dialing gets the
/// connection of that one dial.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_cold_checkouts_share_one_dial() -> TestResult {
    const CALLERS: usize = 256;
    let fixture = Fixture::new(&PeerTransportLimits::default())?;
    let mut callers = JoinSet::new();
    for _ in 0..CALLERS {
        let (client, destination) = (fixture.client.clone(), fixture.destination.clone());
        callers.spawn(async move { client.connect(destination).await });
    }
    let mut handles = Vec::new();
    while let Some(connected) = timeout(BOUND, callers.join_next()).await? {
        handles.push(connected??);
    }
    assert_eq!(handles.len(), CALLERS);
    let first = handles[0].incarnation();
    assert!(handles.iter().all(|it| it.incarnation() == first));
    // The listener may count the connection a moment after its dialer does.
    let dials = timeout(BOUND, async {
        loop {
            match fixture.accepted.snapshot().connections.len() {
                0 => tokio::time::sleep(Duration::from_millis(1)).await,
                dials => break dials,
            }
        }
    })
    .await?;
    println!("cold dials for {CALLERS} concurrent checkouts: {dials}");
    assert_eq!(dials, 1);
    drop(handles);
    fixture.end().await
}

/// Run alone in a release build:
/// `cargo test --release --locked -p tunnel-transport --test
/// peer_pool_checkout -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "a measurement"]
async fn warm_checkout_cost() -> TestResult {
    const ROUNDS: usize = 21;
    const CHECKOUTS: u32 = 50_000;
    for spread in [false, true] {
        let mut limits = PeerTransportLimits::default();
        if spread {
            limits = limits.spreading_over(16);
        }
        let fixture = Fixture::new(&limits)?;
        let kept = fixture.client.connect(fixture.destination.clone()).await?;
        let mut rounds = Vec::new();
        for _ in 0..ROUNDS {
            let start = Instant::now();
            for _ in 0..CHECKOUTS {
                let destination = fixture.destination.clone();
                let link = fixture.client.connect_for_request(destination).await?;
                assert_eq!(link.incarnation(), kept.incarnation());
            }
            rounds.push(start.elapsed() / CHECKOUTS);
        }
        rounds.sort();
        println!(
            "warm checkout, spread={spread}: median {:?}, fastest {:?}, slowest {:?}",
            rounds[ROUNDS / 2],
            rounds[0],
            rounds[ROUNDS - 1]
        );
        drop(kept);
        fixture.end().await?;
    }
    Ok(())
}
