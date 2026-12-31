//! Against disposable Redis children on IPv4 loopback.
//!
//! `cargo test --locked -p redis-transport --test real -- --ignored`

#[path = "support/disposable.rs"]
mod disposable;
#[path = "support/owned.rs"]
mod owned;
#[path = "support/resp2_inventory.rs"]
mod resp2_inventory;
#[path = "support/semantics/mod.rs"]
mod semantics;
#[path = "support/tls.rs"]
mod tls;

use owned::OwnedEndpoint;
use tls::TlsDial;

use std::{io::ErrorKind, net::TcpListener, sync::Arc, time::Duration};

use disposable::{Owner, Redis, TlsFiles};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use redis_transport::{
    self, ClientMode, ConnectConfig, Dial, Endpoint, Error, Factory, Fresh, Kind, LeaseConfig,
    Leases, Login, Place, Request, Script, Sent, SharedConfig, Stage, TlsFailure, Value, Verify,
};
use tokio::time::{Instant, sleep};
use tokio_rustls::rustls::{
    ClientConfig, RootCertStore, SupportedProtocolVersion,
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    version::{TLS12, TLS13},
};

type LiveLease = redis_transport::Leased<redis_transport::Stream, String>;

const SECOND: Duration = Duration::from_secs(1);

fn soon() -> Instant {
    Instant::now() + 5 * SECOND
}

/// An authority that signs for the server and for its clients.
struct Authority {
    issuer: Issuer<'static, KeyPair>,
    certificate: String,
}

impl Authority {
    fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut parameters = CertificateParams::new(Vec::new()).unwrap();
        // Or each certificate it signs would seem to have signed itself.
        parameters
            .distinguished_name
            .push(DnType::CommonName, "authority");
        parameters.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let certificate = parameters.self_signed(&key).unwrap().pem();
        Self {
            issuer: Issuer::new(parameters, key),
            certificate,
        }
    }

    fn sign(&self, name: &str) -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let parameters = CertificateParams::new(vec![name.to_owned()]).unwrap();
        let certificate = parameters.signed_by(&key, &self.issuer).unwrap();
        (certificate.pem(), key.serialize_pem())
    }

    fn files<'a>(&'a self, (chain, key): &'a (String, String)) -> TlsFiles<'a> {
        TlsFiles {
            ca: &self.certificate,
            chain,
            key,
        }
    }

    async fn tls_server(&self, name: &str) -> Redis {
        Redis::launch(
            &["--tls-auth-clients", "yes"],
            Some(self.files(&self.sign(name))),
        )
        .await
    }

    fn client(
        &self,
        identity: Option<&(String, String)>,
        version: &'static SupportedProtocolVersion,
    ) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        let certificate = |pem: &str| CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        roots.add(certificate(&self.certificate)).unwrap();
        let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots);
        Arc::new(match identity {
            None => config.with_no_client_auth(),
            Some((chain, key)) => config
                .with_client_auth_cert(
                    vec![certificate(chain)],
                    PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
                )
                .unwrap(),
        })
    }
}

impl Redis {
    fn checked<D: Dial>(
        &self,
        endpoint: D,
        login: Login,
        expected: Option<String>,
    ) -> Factory<RunId, OwnedEndpoint<D>> {
        let dial = OwnedEndpoint {
            owner: self.owner.clone(),
            endpoint,
        };
        let check = RunId {
            owner: self.owner.clone(),
            expected,
        };
        Factory::new(dial, login, check, ConnectConfig::default())
    }

    fn factory(&self, login: Login) -> Factory<RunId, OwnedEndpoint> {
        self.checked(self.plain(), login, None)
    }

    fn encrypted(&self, tls: Arc<ClientConfig>) -> Factory<RunId, OwnedEndpoint<TlsDial>> {
        self.encrypted_over(self.plain(), tls)
    }

    fn encrypted_over<D: Dial>(
        &self,
        raw: D,
        tls: Arc<ClientConfig>,
    ) -> Factory<RunId, OwnedEndpoint<TlsDial<D>>> {
        let (dial, login) = self.tls_over(raw, tls, 2);
        self.checked(dial, login, None)
    }
}

async fn check_occupied_port(tls: Option<TlsFiles<'_>>) {
    // Keep a second handle listening across the handoff to redis-server.
    let held = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let attempt = Redis::launch_on(&[], tls, held.try_clone().unwrap()).await;
    held.set_nonblocking(true).unwrap();
    assert_eq!(held.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    assert!(
        attempt.is_none(),
        "Redis reported ready on an occupied port"
    );
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn occupied_plain_port_is_never_probed() {
    check_occupied_port(None).await;
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn occupied_tls_port_is_never_probed() {
    let authority = Authority::new();
    check_occupied_port(Some(authority.files(&authority.sign("127.0.0.1")))).await;
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn replacement_before_login_or_reconnect_gets_no_connection() {
    for connect_first in [false, true] {
        let original = Redis::launch(&[], None).await;
        let factory = Arc::new(original.factory(Login::default()));
        let leases = Leases::new(
            factory.clone(),
            LeaseConfig {
                connections: 1,
                ..LeaseConfig::default()
            },
        );
        if connect_first {
            let first = factory.connect(soon()).await.unwrap();
            assert_eq!(first.identity().len(), 40);
            let mut lease = leases.lease(soon()).await.unwrap();
            assert_eq!(lease.identity(), Some(first.identity()));
            // Dropping an open transaction forces this same pool to redial.
            lease.run(Request::new("MULTI"), soon()).await.unwrap();
        }
        let login = original.factory(Login {
            password: Some("synthetic".into()),
            ..Login::default()
        });
        original.kill_child().await;
        let held = TcpListener::bind(original.addr).unwrap();
        let gone = Kind::Refused("Redis child unavailable");
        assert_eq!(login.connect(soon()).await.unwrap_err().kind(), &gone);
        assert_eq!(factory.connect(soon()).await.unwrap_err().kind(), &gone);
        assert_eq!(leases.lease(soon()).await.unwrap_err().kind(), &gone);
        held.set_nonblocking(true).unwrap();
        assert_eq!(held.accept().unwrap_err().kind(), ErrorKind::WouldBlock);

        let replacement = Redis::launch_on(&[], None, held).await.unwrap();
        assert_eq!(original.addr, replacement.addr);
        assert_eq!(factory.connect(soon()).await.unwrap_err().kind(), &gone);
        original.close().unwrap();
        assert_eq!(leases.lease(soon()).await.unwrap_err().kind(), &gone);
        let own = replacement
            .factory(Login::default())
            .connect(soon())
            .await
            .unwrap();
        assert_eq!(own.identity().len(), 40);
        drop(own);
        replacement.close().unwrap();
    }
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn loss_during_dial_prevents_tls_and_login_bytes() {
    use tokio::io::{AsyncReadExt, DuplexStream, duplex};
    use tokio::sync::mpsc;

    // The child is alive on entry. Lose it after opening a stream but
    // before the first TLS handshake or AUTH and SELECT setup commands.
    struct LoseChild(Arc<Redis>, mpsc::Sender<DuplexStream>);
    impl Dial for LoseChild {
        type Stream = DuplexStream;
        async fn dial(&self, _: Instant) -> Result<Self::Stream, Error> {
            let (client, witness) = duplex(256);
            self.1.try_send(witness).unwrap();
            self.0.kill_child().await;
            Ok(client)
        }
    }
    for tls in [false, true] {
        let server = Arc::new(Redis::launch(&[], None).await);
        let (tx, mut rx) = mpsc::channel(1);
        let raw = LoseChild(server.clone(), tx);
        let error = if tls {
            let config = Authority::new().client(None, &TLS13);
            server
                .encrypted_over(raw, config)
                .connect(soon())
                .await
                .unwrap_err()
        } else {
            let login = Login {
                password: Some("synthetic".into()),
                database: 2,
                ..Login::default()
            };
            server
                .checked(raw, login, None)
                .connect(soon())
                .await
                .unwrap_err()
        };
        assert_eq!(error.kind(), &Kind::Refused("Redis child unavailable"));
        let mut witness = rx.try_recv().unwrap();
        assert_eq!(
            tokio::time::timeout_at(soon(), witness.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        Arc::into_inner(server).unwrap().close().unwrap();
    }
}

// The only network hop is the bridge to its own one-shot listener. The
// raw peer is a duplex stream. No Redis process or service is involved.
#[tokio::test]
async fn cancelled_tls_dial_cannot_redirect_a_reconnect() {
    use std::task::{Context, Wake, Waker};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
        sync::{Notify, mpsc},
    };
    use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};

    struct Scripted(mpsc::Sender<DuplexStream>);
    impl Dial for Scripted {
        type Stream = DuplexStream;
        async fn dial(&self, _: Instant) -> Result<DuplexStream, Error> {
            let (stream, peer) = duplex(4096);
            self.0.try_send(peer).unwrap();
            Ok(stream)
        }
    }

    struct Ready(Notify);
    impl Wake for Ready {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }

    let authority = Authority::new();
    let (chain, key) = authority.sign("127.0.0.1");
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(chain.as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let (tx, mut rx) = mpsc::channel(1);
    let run = "a".repeat(40);
    let factory = Factory::new(
        tls::Bridge {
            raw: Scripted(tx),
            tls: authority.client(None, &TLS13),
        },
        Login::default(),
        RunId {
            owner: Owner::disconnected(41),
            expected: Some(run.clone()),
        },
        ConnectConfig::default(),
    );
    let deadline = soon();
    tokio::time::timeout_at(deadline, async {
        // The bridge polls accept on its empty listener first. Wait for
        // the dial's I/O wakeup without polling accept a second time.
        let mut before = {
            let mut pending = std::pin::pin!(factory.connect(deadline));
            let ready = Arc::new(Ready(Notify::new()));
            let waker = Waker::from(ready.clone());
            assert!(
                pending
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            tokio::time::timeout(SECOND, ready.0.notified())
                .await
                .unwrap();
            rx.try_recv().unwrap()
        };
        assert_eq!(before.read(&mut [0]).await.unwrap(), 0);

        // Cancel the next attempt after the bridge forwards a ClientHello.
        let mut during = tokio::select! {
            _ = factory.connect(deadline) => panic!("unexpected TLS reply"),
            peer = async {
                let mut peer = rx.recv().await.unwrap();
                assert_eq!(peer.read_u8().await.unwrap(), 22);
                peer
            } => peer,
        };
        let mut chunk = [0; 4096];
        while during.read(&mut chunk).await.unwrap() != 0 {}
        assert_eq!(
            during.write_all(b"x").await.unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );

        // A fresh dial on the very same factory must complete TLS and
        // verify the scripted child on the third stream only.
        let (result, ()) = tokio::join!(factory.connect(deadline), async {
            let mut peer = acceptor.accept(rx.recv().await.unwrap()).await.unwrap();
            for expected in [
                b"*2\r\n$5\r\nHELLO\r\n$1\r\n2\r\n".as_slice(),
                b"*1\r\n$5\r\nHELLO\r\n",
            ] {
                let mut hello = vec![0; expected.len()];
                peer.read_exact(&mut hello).await.unwrap();
                assert_eq!(hello, expected);
                peer.write_all(b"*2\r\n$5\r\nproto\r\n:2\r\n")
                    .await
                    .unwrap();
                peer.flush().await.unwrap();
            }

            const INFO: &[u8] = b"*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n";
            let mut request = [0; INFO.len()];
            peer.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..], INFO);
            let body = format!("process_id:41\r\nrun_id:{run}\r\n");
            let answer = format!("${}\r\n{body}\r\n", body.len());
            peer.write_all(answer.as_bytes()).await.unwrap();
            peer.flush().await.unwrap();
        });
        assert_eq!(result.unwrap().identity(), &run);
        assert!(rx.try_recv().is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn tls_first_dial_and_reconnect_avoid_a_replacement_listener() {
    let authority = Authority::new();
    let mine = authority.sign("relay");
    for connect_first in [false, true] {
        let server = authority.tls_server("127.0.0.1").await;
        let factory = server.encrypted(authority.client(Some(&mine), &TLS13));
        if connect_first {
            drop(factory.connect(soon()).await.unwrap());
        }
        server.kill_child().await;
        let held = TcpListener::bind(server.addr).unwrap();
        assert_eq!(
            factory.connect(soon()).await.unwrap_err().kind(),
            &Kind::Refused("Redis child unavailable")
        );
        held.set_nonblocking(true).unwrap();
        assert_eq!(held.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        server.close().unwrap();
    }
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn another_live_redis_cannot_supply_the_first_run_id() {
    let first = Redis::launch(&[], None).await;
    let other = Redis::launch(&[], None).await;
    // Deliberately cross two owned endpoints to exercise the PID check,
    // independent of the supervisor's live-child check.
    let crossed = first.checked(other.plain(), Login::default(), None);
    let error = crossed.connect(soon()).await.unwrap_err();
    assert_eq!(error.kind(), &Kind::Refused("another Redis child"));
    // HELLO 2, HELLO and INFO each answered. The refused HELLO 3
    // never reached this child and cannot advance the reply count.
    assert_eq!(error.stage(), Stage::Verify(3));
    let factory = first.factory(Login::default());
    let run = factory.connect(soon()).await.unwrap().identity().clone();
    assert_eq!(factory.connect(soon()).await.unwrap().identity(), &run);
    assert_eq!(
        crossed.connect(soon()).await.unwrap_err().kind(),
        error.kind()
    );
    other.close().unwrap();
    first.close().unwrap();
}

/// As the catalog does it: the server says which run it is.
struct RunId {
    owner: Owner,
    expected: Option<String>,
}

fn hello_selects_resp2(value: Value<'_>) -> bool {
    let Value::Array(mut fields) = value else {
        return false;
    };
    while let Some(key) = fields.next() {
        let Some(value) = fields.next() else {
            return false;
        };
        if matches!(key, Value::Bulk(name) if name == b"proto") {
            return matches!(value, Value::Integer(2))
                || matches!(value, Value::Bulk(number) if number == b"2");
        }
    }
    false
}

impl Verify for RunId {
    type Identity = String;

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<String, Error> {
        let hello = connection.setup(Request::new("HELLO").arg("2")).await?;
        if !hello_selects_resp2(hello.value()) {
            return Err(Error::refused("HELLO 2 did not select RESP2"));
        }
        let current = connection.setup(Request::new("HELLO")).await?;
        if !hello_selects_resp2(current.value()) {
            return Err(Error::refused("HELLO did not report RESP2"));
        }
        let hello_three = connection.setup(Request::new("HELLO").arg("3")).await;
        let refused = match hello_three {
            Err(error) => error,
            Ok(_) => return Err(Error::refused("HELLO 3 was not refused")),
        };
        if !matches!(refused.kind(), Kind::Refused(_)) || refused.sent() != Sent::No {
            return Err(Error::refused("HELLO 3 was not refused before dispatch"));
        }

        let run = owned::child_run(&self.owner, connection).await?;
        match &self.expected {
            Some(wanted) if *wanted != run => Err(Error::refused("another run")),
            _ => Ok(run),
        }
    }
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn only_the_right_certificates_get_a_connection() {
    let authority = Authority::new();
    // Vary the certificate, keeping every dial on the exact bound address.
    let server = authority.tls_server("127.0.0.1").await;
    let wrong_name = authority.tls_server("localhost").await;
    let mine = authority.sign("relay");
    for version in [&TLS12, &TLS13] {
        let good = authority.client(Some(&mine), version);
        let connection = server
            .encrypted(Arc::clone(&good))
            .connect(soon())
            .await
            .unwrap();
        let (shared, run) = connection.share(SharedConfig::default());
        assert_eq!(run.len(), 40);
        let reply = shared
            .run(Request::new("CLIENT").arg("INFO"), soon())
            .await
            .unwrap();
        let Value::Bulk(info) = reply.value() else {
            panic!("{reply:?}")
        };
        assert!(String::from_utf8_lossy(info).contains(" db=2 "));

        // Another name than the certificate has.
        let factory = wrong_name.encrypted(good);
        let error = factory.connect(soon()).await.unwrap_err();
        assert_eq!(
            (error.kind(), error.stage()),
            (&Kind::Tls(TlsFailure::Certificate), Stage::Tls)
        );

        // Another authority than the server's.
        let other = Authority::new().client(Some(&mine), version);
        let factory = server.encrypted(other);
        let error = factory.connect(soon()).await.unwrap_err();
        assert_eq!(
            (error.kind(), error.stage()),
            (&Kind::Tls(TlsFailure::Certificate), Stage::Tls)
        );

        // No certificate, or one of somebody else.  With TLS 1.3 the server
        // says so only after the handshake.
        let stranger = Authority::new().sign("relay");
        for identity in [None, Some(&stranger)] {
            let factory = server.encrypted(authority.client(identity, version));
            let error = factory.connect(soon()).await.unwrap_err();
            assert!(
                matches!(error.stage(), Stage::Tls | Stage::Setup),
                "{error}"
            );
            // Redis can close the TLS 1.3 socket during client
            // authentication before any setup bytes leave the factory.
            let closed_during_setup = std::ptr::eq(version, &TLS13)
                && error.kind() == &Kind::Closed
                && error.stage() == Stage::Setup
                && error.sent() == Sent::No;
            assert!(
                error.kind() == &Kind::Tls(TlsFailure::Alert) || closed_during_setup,
                "{error}"
            );
        }

        // Check the same listener and TLS version after the negative cases.
        server
            .encrypted(authority.client(Some(&mine), version))
            .connect(soon())
            .await
            .unwrap();
    }
    // A server that does not speak TLS.
    let plain = Redis::launch(&[], None).await;
    let tls = authority.client(Some(&mine), &TLS13);
    let factory = plain.encrypted(tls);
    assert_eq!(
        factory.connect(soon()).await.unwrap_err().stage(),
        Stage::Tls
    );
    plain.close().unwrap();
    wrong_name.close().unwrap();
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn a_user_a_password_and_a_run_are_checked() {
    let server = Redis::launch(
        &[
            "--requirepass",
            "general",
            "--user",
            "relay",
            "on",
            ">secret",
            "~mine:*",
            "+@all",
            "-flushall",
        ],
        None,
    )
    .await;
    let login = |user: Option<&str>, password: Option<&str>| Login {
        user: user.map(Into::into),
        password: password.map(Into::into),
        database: 0,
    };
    let connect = |login| {
        let factory = server.factory(login);
        async move { factory.connect(soon()).await }
    };
    let connection = connect(login(Some("relay"), Some("secret"))).await.unwrap();
    let (shared, run) = connection.share(SharedConfig::default());
    for (request, allowed) in [
        (Request::new("SET").arg("mine:a").arg("1"), true),
        (Request::new("SET").arg("other").arg("1"), false),
        (Request::new("FLUSHALL"), false),
    ] {
        let answer = shared.run(request, soon()).await;
        let code = answer.err().and_then(|error| {
            let code = error.server().and_then(|error| error.code());
            code.map(str::to_owned)
        });
        assert_eq!(code.as_deref(), (!allowed).then_some("NOPERM"));
    }
    connect(login(None, Some("general"))).await.unwrap();
    for (login, code) in [
        (login(Some("relay"), Some("general")), "WRONGPASS"),
        (login(Some("nobody"), Some("secret")), "WRONGPASS"),
        (login(None, Some("secret")), "WRONGPASS"),
        // The check hears of it.
        (login(None, None), "NOAUTH"),
    ] {
        let error = connect(login).await.unwrap_err();
        assert_eq!(error.server().and_then(|error| error.code()), Some(code));
    }

    let login = login(None, Some("general"));
    let same = server.checked(server.plain(), login.clone(), Some(run));
    same.connect(soon()).await.unwrap();
    let other = server.checked(server.plain(), login, Some("0".repeat(40)));
    let error = other.connect(soon()).await.unwrap_err();
    assert_eq!(error.kind(), &Kind::Refused("another run"));

    // Reserve a client port on our own Redis connection. A bound but
    // unconnected socket can time out instead of refusing on macOS.
    let client = server.login_stream(soon()).await.unwrap();
    let nobody = Endpoint::new("127.0.0.1", client.local_addr().unwrap().port(), None).unwrap();
    let factory = server.checked(nobody, Login::default(), None);
    let error = factory.connect(soon()).await.unwrap_err();
    assert_eq!(
        (error.kind(), error.stage()),
        (&Kind::Io(ErrorKind::ConnectionRefused), Stage::Connect)
    );
    drop((shared, client));
    server.close().unwrap();
}

/// Redis says of itself which commands block, which belong to a transaction
/// and which change the connection.
#[tokio::test]
#[ignore = "requires redis-server"]
async fn every_command_of_this_redis_has_a_place() {
    let server = Redis::launch(&[], None).await;
    let factory = server.factory(Login::default());
    let (shared, _) = factory
        .connect(soon())
        .await
        .unwrap()
        .share(SharedConfig::default());

    // RESP2's five wire types and binary bulk payloads survive the shared
    // path. A lone error is returned directly; errors inside a multi-reply
    // request stay in command order.
    for hello in [Request::new("HELLO"), Request::new("HELLO").arg("2")] {
        let error = shared.run(hello, soon()).await.unwrap_err();
        assert!(matches!(error.kind(), Kind::Refused(_)));
        assert_eq!(error.sent(), Sent::No);
    }
    assert!(matches!(
        shared
            .run(Request::new("PING"), soon())
            .await
            .unwrap()
            .value(),
        Value::Status(b"PONG")
    ));
    let binary = b"resp2\0line\r\n\xff";
    assert!(matches!(
        shared
            .run(Request::new("ECHO").arg(binary.as_slice()), soon())
            .await
            .unwrap()
            .value(),
        Value::Bulk(bytes) if bytes == binary
    ));
    assert!(matches!(
        shared
            .run(Request::new("GET").arg("resp2:missing"), soon())
            .await
            .unwrap()
            .value(),
        Value::Null
    ));
    shared
        .run(Request::new("SET").arg("resp2:string").arg("value"), soon())
        .await
        .unwrap();
    let wrong_type = shared
        .run(Request::new("LPUSH").arg("resp2:string").arg("x"), soon())
        .await
        .unwrap_err();
    assert_eq!(
        wrong_type.server().and_then(|error| error.code()),
        Some("WRONGTYPE")
    );
    assert_eq!(wrong_type.sent(), Sent::Answered);
    let integer = shared
        .run(Request::new("INCR").arg("resp2:counter"), soon())
        .await
        .unwrap();
    assert!(matches!(integer.value(), Value::Integer(1)));
    let array = shared
        .run(
            Request::new("MGET")
                .arg("resp2:string")
                .arg("resp2:missing"),
            soon(),
        )
        .await
        .unwrap();
    let Value::Array(mut values) = array.value() else {
        panic!("{array:?}")
    };
    assert!(matches!(values.next(), Some(Value::Bulk(b"value"))));
    assert!(matches!(values.next(), Some(Value::Null)));
    let pipeline = shared
        .run(
            Request::new("INCR")
                .arg("resp2:pipeline")
                .and("INCR")
                .arg("resp2:pipeline"),
            soon(),
        )
        .await
        .unwrap();
    let mut values = pipeline.values();
    assert!(matches!(values.next(), Some(Value::Integer(1))));
    assert!(matches!(values.next(), Some(Value::Integer(2))));
    assert!(values.next().is_none());

    let reply = shared.run(Request::new("COMMAND"), soon()).await.unwrap();
    let Value::Array(commands) = reply.value() else {
        panic!("{reply:?}")
    };
    let text = |value: Value<'_>| match value {
        Value::Bulk(text) | Value::Status(text) => String::from_utf8_lossy(text).into_owned(),
        _ => panic!("{value:?}"),
    };
    let mut rows: Vec<_> = commands.collect();
    let top_level = rows.len();
    let mut names = std::collections::BTreeSet::new();
    let mut generic = Vec::new();
    while let Some(command) = rows.pop() {
        let Value::Array(mut parts) = command else {
            panic!("missing COMMAND row")
        };
        let name = text(parts.next().unwrap());
        // Name, arity, flags, three key positions, categories.
        let Some(Value::Array(categories)) = parts.nth(5) else {
            panic!("missing ACL categories for {name}")
        };
        // Redis 7+ also reports tips, key specs and the nested subcommands.
        if let Some(subcommands) = parts.nth(2) {
            let Value::Array(subcommands) = subcommands else {
                panic!("invalid subcommands for {name}")
            };
            rows.extend(subcommands);
        }
        let categories: Vec<_> = categories.map(text).collect();
        let is = |category: &str| categories.iter().any(|one| one == category);
        let expected = match name.as_str() {
            "xread" | "xreadgroup" => Place::Shared, // BLOCK is checked separately.
            "wait" | "waitaof" => Place::Leased,
            "auth" | "select" | "hello" | "client|setname" | "client|setinfo" => Place::Setup,
            // Valkey's CAPA and IMPORT-SOURCE change the current socket.
            // Neither may leak to a generic shared, pooled or pipelined call.
            "client|capa" | "client|import-source" => Place::Refused,
            "client" | "client|reply" | "client|caching" | "client|tracking"
            | "client|no-evict" | "client|no-touch" | "script|debug" | "monitor" | "psync"
            | "sync" | "replconf" | "shutdown" | "quit" | "reset" | "asking" | "readonly"
            | "readwrite" => Place::Refused,
            _ if is("@pubsub") && name.contains("subscribe") => Place::Refused,
            _ if is("@blocking") || is("@transaction") => Place::Leased,
            _ => Place::Shared,
        };
        // Redis uses a vertical bar in COMMAND output. On the wire each
        // subcommand is its own bulk string, including in a pipeline.
        let mut words = name.split('|');
        let verb = words.next().unwrap();
        assert_eq!(
            Request::new(verb).args(words.clone()).place(),
            expected,
            "{name}"
        );
        assert_eq!(
            Request::new("PING")
                .and(verb)
                .args(words)
                .and("PING")
                .place(),
            expected,
            "pipeline with {name}"
        );
        if matches!(expected, Place::Shared | Place::Leased) {
            generic.push((name.clone(), expected));
        }
        assert!(names.insert(name), "duplicate COMMAND entry");
    }
    assert!(top_level > 200, "{top_level}");
    if names.contains("command|list") {
        let list = shared
            .run(Request::new("COMMAND").arg("LIST"), soon())
            .await
            .unwrap();
        let Value::Array(advertised) = list.value() else {
            panic!("COMMAND LIST did not return names")
        };
        assert_eq!(names, advertised.map(text).collect());
    }
    // Inventory names are only serialized against synthetic duplex peers.
    // The real Redis connection above saw fixed semantic operations and the
    // COMMAND / COMMAND LIST discovery requests only.
    resp2_inventory::exercise(&generic).await;
    println!(
        "RESP2 COMMAND routing: {top_level} commands, {} subcommands, {} pipeline placements",
        names.len() - top_level,
        names.len()
    );
    drop(shared);
    server.close().unwrap();
}

/// Fixed collection, stream and ranked operations through the same real RESP2
/// path on both the shared and leased client APIs. Newer command/context
/// variants are checked against INFO and a fixed COMMAND INFO allowlist before
/// use.
#[tokio::test]
#[ignore = "requires disposable redis-server or valkey-server"]
async fn live_resp2_collection_stream_and_ranked_semantics_on_shared_and_leased_lanes() {
    let shared_server = Redis::launch(&[], None).await;
    let factory = shared_server.factory(Login::default());
    let connection = factory.connect(soon()).await.unwrap();
    let (shared, _) = connection.share(SharedConfig::default());
    semantics::shared(&shared).await;
    drop((shared, factory));
    shared_server.close().unwrap();

    let leased_server = Redis::launch(&[], None).await;
    let leases = Leases::new(
        Arc::new(leased_server.factory(Login::default())),
        LeaseConfig::default(),
    );
    let mut lease = leases.lease(soon()).await.unwrap();
    semantics::leased(&mut lease).await;
    drop((lease, leases));
    leased_server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn transactions_blocking_reads_and_replicas_work_on_leased_connections() {
    let server = Redis::launch(&["--repl-diskless-sync-delay", "0"], None).await;
    let leases = Leases::new(
        Arc::new(server.factory(Login::default())),
        LeaseConfig::default(),
    );
    let (mut one, mut two) = (
        leases.lease(soon()).await.unwrap(),
        leases.lease(soon()).await.unwrap(),
    );
    let set = |value: &str| Request::new("SET").arg("k").arg(value);
    let transaction = |value: &str| {
        Request::new("MULTI")
            .and("SET")
            .arg("k")
            .arg(value)
            .and("INCR")
            .arg("k")
            .and("EXEC")
    };
    // Nobody touched the key, and then somebody did.
    one.run(Request::new("WATCH").arg("k"), soon())
        .await
        .unwrap();
    let reply = one.run(transaction("4"), soon()).await.unwrap();
    let Some(Value::Array(mut results)) = reply.values().last() else {
        panic!("{reply:?}")
    };
    assert!(matches!(results.nth(1), Some(Value::Integer(5))));
    one.run(Request::new("WATCH").arg("k"), soon())
        .await
        .unwrap();
    two.run(set("7"), soon()).await.unwrap();
    let reply = one.run(transaction("8"), soon()).await.unwrap();
    assert!(matches!(reply.values().last(), Some(Value::NullArray)));

    // One command in it is wrong, and Redis gives up the whole.
    let wrong = Request::new("MULTI").and("NONSENSE").and("EXEC");
    let reply = one.run(wrong, soon()).await.unwrap();
    assert!(matches!(
        reply.values().last(),
        Some(Value::Error(error)) if error.code() == Some("EXECABORT")
    ));

    // The other one wakes it.
    let pop = tokio::spawn(async move {
        let request = Request::new("BLPOP").arg("list").arg("4");
        let popped = one.run(request, soon()).await.unwrap();
        assert!(matches!(popped.value(), Value::Array(values) if values.len() == 2));
        one
    });
    sleep(SECOND / 20).await;
    let push = Request::new("LPUSH").arg("list").arg("x");
    two.run(push, soon()).await.unwrap();
    let mut one = pop.await.unwrap();

    let wait = |wait: &str| Request::new("WAIT").arg("1").arg(wait);
    one.run(set("9"), soon()).await.unwrap();
    let reply = one.run(wait("20"), soon()).await.unwrap();
    assert!(matches!(reply.value(), Value::Integer(0)));
    let advertised = one
        .run(Request::new("COMMAND").arg("INFO").arg("WAITAOF"), soon())
        .await
        .unwrap();
    let Value::Array(mut commands) = advertised.value() else {
        panic!("COMMAND INFO WAITAOF must return a RESP2 array");
    };
    if matches!(commands.next(), Some(Value::Array(_))) {
        assert_aof_wait(&mut one).await;
        println!("RESP2 WAITAOF passed on leased lane");
    }
    let replica = server.replica(&[]).await;
    let mut there = false;
    for _ in 0..50 {
        // A write and the wait for it, on one connection and in one piece.
        let reply = one
            .run(set("10").and("WAIT").arg("1").arg("200"), soon())
            .await
            .unwrap();
        there = matches!(reply.values().last(), Some(Value::Integer(1)));
        if there {
            break;
        }
    }
    assert!(there, "no replica");
    assert_ne!(replica.replication_port.unwrap(), server.addr.port());
    drop((one, two, leases));
    replica.close().unwrap();
    server.close().unwrap();
}

async fn assert_aof_wait(connection: &mut LiveLease) {
    // Enable persistence only on this disposable primary. Its supervisor
    // owns the working directory and removes the resulting files.
    for (setting, value) in [("appendfsync", "always"), ("appendonly", "yes")] {
        let request = Request::new("CONFIG").args(["SET", setting, value]);
        let reply = connection.run(request, soon()).await.unwrap();
        assert!(matches!(reply.value(), Value::Status(b"OK")));
    }
    let local = Request::new("SET")
        .args(["semantics:lease:aof", "first"])
        .and("WAITAOF")
        .args(["1", "0", "2000"]);
    let reply = connection.run(local, soon()).await.unwrap();
    assert_aof_counts(&reply);

    let request = Request::new("SET")
        .arg("semantics:lease:aof")
        .arg("synced")
        .and("WAITAOF")
        .args(["1", "1", "50"]);
    assert_eq!(request.place(), Place::Leased);
    let reply = connection.run(request, soon()).await.unwrap();
    assert_aof_counts(&reply);
}

fn assert_aof_counts(reply: &redis_transport::Reply) {
    let mut values = reply.values();
    assert!(matches!(values.next(), Some(Value::Status(b"OK"))));
    let Some(Value::Array(mut counts)) = values.next() else {
        panic!("WAITAOF must return local and replica counts");
    };
    assert!(matches!(counts.next(), Some(Value::Integer(1))));
    assert!(matches!(counts.next(), Some(Value::Integer(0))));
    assert!(counts.next().is_none());
    assert!(values.next().is_none());
}

#[tokio::test]
#[ignore = "requires a disposable Redis 7 or later"]
async fn exclusive_resp2_subscriptions_deliver_binary_messages() {
    use redis_transport::{PubSubConfig, PubSubFrameKind, PubSubMode};

    let redis = Redis::launch(&[], None).await;
    let factory = redis.factory(Login::default());
    let (producer, _) = factory
        .connect(soon())
        .await
        .unwrap()
        .share(SharedConfig::default());
    let channel = b"topic:\0\xff";
    let payload = b"message\r\n\x00\xfe";

    for (mode, subject, publish, label) in [
        (
            PubSubMode::Channels,
            channel.as_slice(),
            "PUBLISH",
            b"message".as_slice(),
        ),
        (
            PubSubMode::Patterns,
            b"topic:*".as_slice(),
            "PUBLISH",
            b"pmessage".as_slice(),
        ),
        (
            PubSubMode::Shards,
            channel.as_slice(),
            "SPUBLISH",
            b"smessage".as_slice(),
        ),
    ] {
        let mut subscriber = factory
            .connect(soon())
            .await
            .unwrap()
            .pubsub(PubSubConfig::default());
        subscriber
            .subscribe(mode, &[subject], soon())
            .await
            .unwrap();
        let acknowledgement = subscriber.next(soon()).await.unwrap();
        assert_eq!(acknowledgement.kind(), PubSubFrameKind::Subscribed(mode));
        assert_eq!(subscriber.active_subscriptions(), 1);

        let count = producer
            .run(Request::new(publish).arg(channel).arg(payload), soon())
            .await
            .unwrap();
        assert!(matches!(count.value(), Value::Integer(1)));
        let message = subscriber.next(soon()).await.unwrap();
        assert_eq!(message.kind(), PubSubFrameKind::Message(mode));
        let Value::Array(mut fields) = message.value() else {
            panic!("expected a RESP2 subscription array");
        };
        assert!(matches!(fields.next(), Some(Value::Bulk(bytes)) if bytes == label));
        if mode == PubSubMode::Patterns {
            assert!(matches!(fields.next(), Some(Value::Bulk(bytes)) if bytes == subject));
        }
        assert!(matches!(fields.next(), Some(Value::Bulk(bytes)) if bytes == channel));
        assert!(matches!(fields.next(), Some(Value::Bulk(bytes)) if bytes == payload));
        assert!(fields.next().is_none());

        subscriber
            .unsubscribe(mode, &[subject], soon())
            .await
            .unwrap();
        let acknowledgement = subscriber.next(soon()).await.unwrap();
        assert_eq!(acknowledgement.kind(), PubSubFrameKind::Unsubscribed(mode));
        assert_eq!(subscriber.active_subscriptions(), 0);
    }

    drop(producer);
    drop(factory);
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires a disposable Redis 7 or later"]
async fn exclusive_resp2_subscriptions_mix_families_and_unsubscribe_all() {
    use redis_transport::{PubSubConfig, PubSubFamily, PubSubFrame, PubSubFrameKind};

    fn check_ack(frame: &PubSubFrame, target: Option<&[u8]>, count: i64) {
        let Value::Array(mut fields) = frame.value() else {
            panic!("expected a RESP2 Pub/Sub acknowledgement array");
        };
        assert!(matches!(fields.next(), Some(Value::Bulk(_))));
        match target {
            Some(expected) => {
                assert!(matches!(fields.next(), Some(Value::Bulk(actual)) if actual == expected))
            }
            None => assert!(matches!(fields.next(), Some(Value::Null))),
        }
        assert!(matches!(fields.next(), Some(Value::Integer(actual)) if actual == count));
        assert!(fields.next().is_none());
    }

    let redis = Redis::launch(&[], None).await;
    let factory = redis.factory(Login::default());
    let (producer, _) = factory
        .connect(soon())
        .await
        .unwrap()
        .share(SharedConfig::default());
    let mut subscriber = factory
        .connect(soon())
        .await
        .unwrap()
        .pubsub(PubSubConfig::default());

    subscriber
        .subscribe(PubSubFamily::Channels, &[b"topic:channel"], soon())
        .await
        .unwrap();
    let channel_ack = subscriber.next(soon()).await.unwrap();
    assert_eq!(
        channel_ack.kind(),
        PubSubFrameKind::Subscribed(PubSubFamily::Channels)
    );
    check_ack(&channel_ack, Some(b"topic:channel"), 1);

    subscriber
        .subscribe(PubSubFamily::Patterns, &[b"topic:*"], soon())
        .await
        .unwrap();
    let pattern_ack = subscriber.next(soon()).await.unwrap();
    assert_eq!(
        pattern_ack.kind(),
        PubSubFrameKind::Subscribed(PubSubFamily::Patterns)
    );
    check_ack(&pattern_ack, Some(b"topic:*"), 2);

    subscriber
        .subscribe(PubSubFamily::Shards, &[b"topic:shard"], soon())
        .await
        .unwrap();
    let shard_ack = subscriber.next(soon()).await.unwrap();
    assert_eq!(
        shard_ack.kind(),
        PubSubFrameKind::Subscribed(PubSubFamily::Shards)
    );
    check_ack(&shard_ack, Some(b"topic:shard"), 1);
    assert_eq!(subscriber.active_subscriptions_by_mode(), (1, 1, 1));
    assert_eq!(subscriber.active_subscriptions(), 1);

    producer
        .run(
            Request::new("PUBLISH").arg("topic:channel").arg("payload"),
            soon(),
        )
        .await
        .unwrap();
    let mut channel_message = false;
    let mut pattern_message = false;
    for _ in 0..2 {
        let message = subscriber.next(soon()).await.unwrap();
        let Value::Array(mut fields) = message.value() else {
            panic!("expected a RESP2 Pub/Sub message array");
        };
        match message.kind() {
            PubSubFrameKind::Message(PubSubFamily::Channels) => {
                assert!(matches!(fields.next(), Some(Value::Bulk(b"message"))));
                assert!(matches!(fields.next(), Some(Value::Bulk(b"topic:channel"))));
                assert!(matches!(fields.next(), Some(Value::Bulk(b"payload"))));
                channel_message = true;
            }
            PubSubFrameKind::Message(PubSubFamily::Patterns) => {
                assert!(matches!(fields.next(), Some(Value::Bulk(b"pmessage"))));
                assert!(matches!(fields.next(), Some(Value::Bulk(b"topic:*"))));
                assert!(matches!(fields.next(), Some(Value::Bulk(b"topic:channel"))));
                assert!(matches!(fields.next(), Some(Value::Bulk(b"payload"))));
                pattern_message = true;
            }
            kind => panic!("unexpected Pub/Sub frame kind: {kind:?}"),
        }
        assert!(fields.next().is_none());
    }
    assert!(channel_message && pattern_message);

    producer
        .run(
            Request::new("SPUBLISH")
                .arg("topic:shard")
                .arg("shard-payload"),
            soon(),
        )
        .await
        .unwrap();
    let shard_message = subscriber.next(soon()).await.unwrap();
    assert_eq!(
        shard_message.kind(),
        PubSubFrameKind::Message(PubSubFamily::Shards)
    );
    let Value::Array(mut fields) = shard_message.value() else {
        panic!("expected a RESP2 shard message array");
    };
    assert!(matches!(fields.next(), Some(Value::Bulk(b"smessage"))));
    assert!(matches!(fields.next(), Some(Value::Bulk(b"topic:shard"))));
    assert!(matches!(fields.next(), Some(Value::Bulk(b"shard-payload"))));
    assert!(fields.next().is_none());

    for (family, target, remaining_count) in [
        (PubSubFamily::Channels, b"topic:channel".as_slice(), 1),
        (PubSubFamily::Patterns, b"topic:*".as_slice(), 0),
        (PubSubFamily::Shards, b"topic:shard".as_slice(), 0),
    ] {
        subscriber.unsubscribe(family, &[], soon()).await.unwrap();
        let acknowledgement = subscriber.next(soon()).await.unwrap();
        assert_eq!(
            acknowledgement.kind(),
            PubSubFrameKind::Unsubscribed(family)
        );
        check_ack(&acknowledgement, Some(target), remaining_count);
    }
    assert_eq!(subscriber.active_subscriptions_by_mode(), (0, 0, 0));

    for family in [
        PubSubFamily::Channels,
        PubSubFamily::Patterns,
        PubSubFamily::Shards,
    ] {
        subscriber.unsubscribe(family, &[], soon()).await.unwrap();
        let acknowledgement = subscriber.next(soon()).await.unwrap();
        assert_eq!(
            acknowledgement.kind(),
            PubSubFrameKind::Unsubscribed(family)
        );
        check_ack(&acknowledgement, None, 0);
    }

    drop((producer, subscriber, factory));
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn exclusive_resp2_monitor_observes_commands_on_a_separate_socket() {
    use redis_transport::MonitorConfig;

    let redis = Redis::launch(&[], None).await;
    let factory = redis.factory(Login::default());
    let (producer, _) = factory
        .connect(soon())
        .await
        .unwrap()
        .share(SharedConfig::default());
    let mut monitor = factory
        .connect(soon())
        .await
        .unwrap()
        .monitor(MonitorConfig::default());
    monitor.start(soon()).await.unwrap();

    for command in [
        Request::new("SET").arg("monitor:fixture").arg("synthetic"),
        Request::new("GET").arg("monitor:fixture"),
    ] {
        producer.run(command, soon()).await.unwrap();
    }

    for suffix in [
        b" \"SET\" \"monitor:fixture\" \"synthetic\"".as_slice(),
        b" \"GET\" \"monitor:fixture\"".as_slice(),
    ] {
        let record = monitor.next(soon()).await.unwrap();
        assert!(matches!(record.value(), Value::Status(bytes) if bytes.ends_with(suffix)));
    }

    drop((monitor, producer, factory));
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn exclusive_resp2_tracking_redirects_key_and_flush_invalidations() {
    use redis_transport::{Invalidation, TrackingConfig};

    let redis = Redis::launch(&[], None).await;
    let factory = redis.factory(Login::default());
    let config = TrackingConfig::default();
    let subscriber = factory
        .connect(soon())
        .await
        .unwrap()
        .client_invalidations(config, soon())
        .await
        .unwrap();
    let (mut data, mut invalidations) = factory
        .connect(soon())
        .await
        .unwrap()
        .client_tracking(subscriber, config, soon())
        .await
        .unwrap()
        .split();
    let (producer, _) = factory
        .connect(soon())
        .await
        .unwrap()
        .share(SharedConfig::default());

    let key = "tracking:fixture";
    producer
        .run(Request::new("SET").arg(key).arg("before"), soon())
        .await
        .unwrap();
    assert!(matches!(
        data.cache_next(Request::new("GET").arg(key), soon())
            .await
            .unwrap()
            .value(),
        Value::Bulk(b"before")
    ));
    producer
        .run(Request::new("SET").arg(key).arg("after"), soon())
        .await
        .unwrap();
    assert_eq!(
        invalidations.next(soon()).await.unwrap(),
        Invalidation::Keys(vec![key.as_bytes().to_vec()])
    );

    assert!(matches!(
        data.cache_next(Request::new("GET").arg(key), soon())
            .await
            .unwrap()
            .value(),
        Value::Bulk(b"after")
    ));
    producer.run(Request::new("FLUSHDB"), soon()).await.unwrap();
    assert_eq!(invalidations.next(soon()).await.unwrap(), Invalidation::All);

    drop((data, invalidations, producer, factory));
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn exclusive_resp2_tracking_default_mode_invalidates_reads_on_owned_redis() {
    use redis_transport::{Invalidation, TrackingConfig, TrackingMode, TrackingOptions};

    let redis = Redis::launch(&[], None).await;
    let factory = redis.factory(Login::default());
    let config = TrackingConfig::default();
    let subscriber = factory
        .connect(soon())
        .await
        .unwrap()
        .client_invalidations(config, soon())
        .await
        .unwrap();
    let (mut data, mut invalidations) = factory
        .connect(soon())
        .await
        .unwrap()
        .client_tracking_with_options(
            subscriber,
            config,
            TrackingOptions::new(TrackingMode::Default),
            soon(),
        )
        .await
        .unwrap()
        .split();
    let (writer, _) = factory
        .connect(soon())
        .await
        .unwrap()
        .share(SharedConfig::default());

    let key = b"tracking:default";
    writer
        .run(Request::new("SET").arg(key).arg("before"), soon())
        .await
        .unwrap();
    assert!(matches!(
        data.run(Request::new("GET").arg(key), soon())
            .await
            .unwrap()
            .value(),
        Value::Bulk(b"before")
    ));
    writer
        .run(Request::new("SET").arg(key).arg("after"), soon())
        .await
        .unwrap();
    assert_eq!(
        invalidations.next(soon()).await.unwrap(),
        Invalidation::Keys(vec![key.to_vec()])
    );

    drop((data, invalidations, writer, factory));
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn exclusive_resp2_tracking_optout_caching_no_skips_only_one_owned_read() {
    use redis_transport::{Invalidation, TrackingConfig, TrackingMode, TrackingOptions};

    let redis = Redis::launch(&[], None).await;
    let factory = redis.factory(Login::default());
    let config = TrackingConfig::default();
    let subscriber = factory
        .connect(soon())
        .await
        .unwrap()
        .client_invalidations(config, soon())
        .await
        .unwrap();
    let (mut data, mut invalidations) = factory
        .connect(soon())
        .await
        .unwrap()
        .client_tracking_with_options(
            subscriber,
            config,
            TrackingOptions::new(TrackingMode::OptOut),
            soon(),
        )
        .await
        .unwrap()
        .split();
    let (writer, _) = factory
        .connect(soon())
        .await
        .unwrap()
        .share(SharedConfig::default());

    let skipped = b"tracking:optout:skip";
    let followed = b"tracking:optout:followed";
    writer
        .run(Request::new("SET").arg(skipped).arg("before"), soon())
        .await
        .unwrap();
    writer
        .run(Request::new("SET").arg(followed).arg("before"), soon())
        .await
        .unwrap();
    assert!(matches!(
        data.do_not_cache_next(Request::new("GET").arg(skipped), soon())
            .await
            .unwrap()
            .value(),
        Value::Bulk(b"before")
    ));
    assert!(matches!(
        data.run(Request::new("GET").arg(followed), soon())
            .await
            .unwrap()
            .value(),
        Value::Bulk(b"before")
    ));
    writer
        .run(Request::new("SET").arg(skipped).arg("after"), soon())
        .await
        .unwrap();
    writer
        .run(Request::new("SET").arg(followed).arg("after"), soon())
        .await
        .unwrap();
    assert_eq!(
        invalidations.next(soon()).await.unwrap(),
        Invalidation::Keys(vec![followed.to_vec()])
    );
    let no_second_message = invalidations
        .next(Instant::now() + Duration::from_millis(100))
        .await
        .unwrap_err();
    assert!(no_second_message.timed_out());

    drop((data, invalidations, writer, factory));
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn exclusive_resp2_tracking_broadcast_prefix_filters_binary_keys_on_owned_redis() {
    use redis_transport::{Invalidation, TrackingConfig, TrackingMode, TrackingOptions};

    let redis = Redis::launch(&[], None).await;
    let factory = redis.factory(Login::default());
    let config = TrackingConfig::default();
    let prefix = b"tracking:bcast:\0";
    let subscriber = factory
        .connect(soon())
        .await
        .unwrap()
        .client_invalidations(config, soon())
        .await
        .unwrap();
    let (data, mut invalidations) = factory
        .connect(soon())
        .await
        .unwrap()
        .client_tracking_with_options(
            subscriber,
            config,
            TrackingOptions::new(TrackingMode::Broadcast {
                prefixes: vec![prefix.to_vec()],
            }),
            soon(),
        )
        .await
        .unwrap()
        .split();
    let (writer, _) = factory
        .connect(soon())
        .await
        .unwrap()
        .share(SharedConfig::default());

    let mut tracked = prefix.to_vec();
    tracked.extend_from_slice(b"key");
    writer
        .run(
            Request::new("SET").arg(b"tracking:bcast:other").arg("no"),
            soon(),
        )
        .await
        .unwrap();
    writer
        .run(Request::new("SET").arg(&tracked).arg("yes"), soon())
        .await
        .unwrap();
    assert_eq!(
        invalidations.next(soon()).await.unwrap(),
        Invalidation::Keys(vec![tracked])
    );

    drop((data, invalidations, writer, factory));
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn exclusive_resp2_tracking_noloop_suppresses_own_writes_on_owned_redis() {
    use redis_transport::{Invalidation, TrackingConfig, TrackingMode, TrackingOptions};

    let redis = Redis::launch(&[], None).await;
    let factory = redis.factory(Login::default());
    let config = TrackingConfig::default();
    let subscriber = factory
        .connect(soon())
        .await
        .unwrap()
        .client_invalidations(config, soon())
        .await
        .unwrap();
    let (mut data, mut invalidations) = factory
        .connect(soon())
        .await
        .unwrap()
        .client_tracking_with_options(
            subscriber,
            config,
            TrackingOptions::new(TrackingMode::Default).no_loop(),
            soon(),
        )
        .await
        .unwrap()
        .split();
    let (writer, _) = factory
        .connect(soon())
        .await
        .unwrap()
        .share(SharedConfig::default());

    let own_key = b"tracking:noloop:own";
    let external_key = b"tracking:noloop:external";
    data.run(Request::new("GET").arg(own_key), soon())
        .await
        .unwrap();
    data.run(Request::new("GET").arg(external_key), soon())
        .await
        .unwrap();
    data.run(Request::new("SET").arg(own_key).arg("own"), soon())
        .await
        .unwrap();
    writer
        .run(
            Request::new("SET").arg(external_key).arg("external"),
            soon(),
        )
        .await
        .unwrap();
    assert_eq!(
        invalidations.next(soon()).await.unwrap(),
        Invalidation::Keys(vec![external_key.to_vec()])
    );

    data.run(Request::new("GET").arg(own_key), soon())
        .await
        .unwrap();
    writer
        .run(Request::new("SET").arg(own_key).arg("after-read"), soon())
        .await
        .unwrap();
    assert_eq!(
        invalidations.next(soon()).await.unwrap(),
        Invalidation::Keys(vec![own_key.to_vec()])
    );

    drop((data, invalidations, writer, factory));
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn exclusive_resp2_tracking_off_acknowledges_on_the_owned_socket() {
    use redis_transport::{InvalidationLifecycle, TrackingConfig, TrackingMode, TrackingOptions};

    let redis = Redis::launch(&[], None).await;
    let factory = redis.factory(Login::default());
    let config = TrackingConfig::default();
    let subscriber = factory
        .connect(soon())
        .await
        .unwrap()
        .client_invalidations(config, soon())
        .await
        .unwrap();
    let (mut data, mut invalidations) = factory
        .connect(soon())
        .await
        .unwrap()
        .client_tracking_with_options(
            subscriber,
            config,
            TrackingOptions::new(TrackingMode::Default),
            soon(),
        )
        .await
        .unwrap()
        .split();
    let (writer, _) = factory
        .connect(soon())
        .await
        .unwrap()
        .share(SharedConfig::default());

    data.disable(soon()).await.unwrap();
    assert_eq!(
        data.invalidation_lifecycle(),
        InvalidationLifecycle::Disabled
    );
    writer
        .run(Request::new("SET").arg("tracking:off").arg("after"), soon())
        .await
        .unwrap();
    assert!(matches!(
        invalidations.next(soon()).await.unwrap_err().kind(),
        Kind::Closed
    ));
    assert_eq!(invalidations.lifecycle(), InvalidationLifecycle::Disabled);

    drop((data, invalidations, writer, factory));
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn exclusive_resp2_client_eviction_and_touch_modes_toggle_on_owned_redis() {
    fn assert_mode_flags(reply: redis_transport::Reply, enabled: bool) {
        let Value::Bulk(info) = reply.value() else {
            panic!("CLIENT INFO must return a bulk string");
        };
        let flags = info
            .split(|byte| byte.is_ascii_whitespace())
            .find_map(|field| field.strip_prefix(b"flags="))
            .expect("Redis must report client flags");
        assert_eq!(flags.contains(&b'e'), enabled);
        assert_eq!(flags.contains(&b'T'), enabled);
    }

    let redis = Redis::launch(&[], None).await;
    let factory = redis.factory(Login::default());
    let mut connection = factory.connect_exclusive(soon()).await.unwrap();

    assert!(matches!(
        connection
            .client_no_evict(ClientMode::On, soon())
            .await
            .unwrap()
            .value(),
        Value::Status(b"OK")
    ));
    assert!(matches!(
        connection
            .client_no_touch(ClientMode::On, soon())
            .await
            .unwrap()
            .value(),
        Value::Status(b"OK")
    ));
    assert_mode_flags(
        connection
            .run(Request::new("CLIENT").arg("INFO"), soon())
            .await
            .unwrap(),
        true,
    );
    assert!(matches!(
        connection
            .client_no_touch(ClientMode::Off, soon())
            .await
            .unwrap()
            .value(),
        Value::Status(b"OK")
    ));
    assert!(matches!(
        connection
            .client_no_evict(ClientMode::Off, soon())
            .await
            .unwrap()
            .value(),
        Value::Status(b"OK")
    ));
    assert_mode_flags(
        connection
            .run(Request::new("CLIENT").arg("INFO"), soon())
            .await
            .unwrap(),
        false,
    );
    assert!(matches!(
        connection
            .run(Request::new("PING"), soon())
            .await
            .unwrap()
            .value(),
        Value::Status(b"PONG")
    ));

    drop((connection, factory));
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires a disposable redis-server or valkey-server"]
async fn exclusive_resp2_valkey_client_modes_are_socket_scoped() {
    fn supported(entry: Option<Value<'_>>) -> bool {
        match entry {
            Some(Value::Array(fields)) => !fields.is_empty(),
            Some(Value::Null | Value::NullArray) => false,
            _ => panic!("expected a COMMAND INFO description or a missing entry"),
        }
    }

    fn answered(error: &Error) {
        assert_eq!(error.sent(), Sent::Answered);
        assert_eq!(error.server().unwrap().code(), Some("ERR"));
    }

    fn check_flags(reply: &redis_transport::Reply, redirect: bool, importing: bool) {
        let Value::Bulk(info) = reply.value() else {
            panic!("expected CLIENT INFO");
        };
        let field = |name: &[u8]| {
            info.split(u8::is_ascii_whitespace)
                .find_map(|entry| entry.strip_prefix(name))
        };
        assert_eq!(field(b"capa=").is_some_and(|v| v.contains(&b'r')), redirect);
        assert_eq!(field(b"flags=").unwrap().contains(&b'I'), importing);
    }

    let server = Redis::launch(&[], None).await;
    let factory = server.factory(Login::default());
    let mut client = factory.connect_exclusive(soon()).await.unwrap();
    let mut other = factory.connect_exclusive(soon()).await.unwrap();
    let info = || Request::new("CLIENT").arg("INFO");
    let reply = client
        .run(
            Request::new("COMMAND").args(["INFO", "CLIENT|CAPA", "CLIENT|IMPORT-SOURCE"]),
            soon(),
        )
        .await
        .unwrap();
    let Value::Array(mut entries) = reply.value() else {
        panic!("expected COMMAND INFO array");
    };
    assert_eq!(entries.len(), 2);
    let redirect = supported(entries.next());
    let import = supported(entries.next());
    check_flags(&client.run(info(), soon()).await.unwrap(), false, false);

    let result = client.client_capa_redirect(soon()).await;
    if redirect {
        assert!(matches!(result.unwrap().value(), Value::Status(b"OK")));
    } else {
        answered(&result.unwrap_err());
    }
    check_flags(&client.run(info(), soon()).await.unwrap(), redirect, false);

    // This fresh, private server starts outside import mode. A rejected ON
    // must not change server configuration or compromise the next reply.
    let error = client
        .client_import_source(ClientMode::On, soon())
        .await
        .unwrap_err();
    answered(&error);
    if import {
        assert!(
            error
                .server()
                .unwrap()
                .line()
                .text()
                .ends_with(b"not in import mode")
        );
        let configure = |value| Request::new("CONFIG").args(["SET", "import-mode", value]);
        assert!(matches!(
            other.run(configure("yes"), soon()).await.unwrap().value(),
            Value::Status(b"OK")
        ));
        assert!(matches!(
            client
                .client_import_source(ClientMode::On, soon())
                .await
                .unwrap()
                .value(),
            Value::Status(b"OK")
        ));
        check_flags(&client.run(info(), soon()).await.unwrap(), redirect, true);
        check_flags(&other.run(info(), soon()).await.unwrap(), false, false);
        assert!(matches!(
            client
                .client_import_source(ClientMode::Off, soon())
                .await
                .unwrap()
                .value(),
            Value::Status(b"OK")
        ));
        assert!(matches!(
            other.run(configure("no"), soon()).await.unwrap().value(),
            Value::Status(b"OK")
        ));
    } else {
        answered(
            &client
                .client_import_source(ClientMode::Off, soon())
                .await
                .unwrap_err(),
        );
    }
    check_flags(&client.run(info(), soon()).await.unwrap(), redirect, false);
    check_flags(&other.run(info(), soon()).await.unwrap(), false, false);
    assert!(matches!(
        client
            .run(Request::new("PING"), soon())
            .await
            .unwrap()
            .value(),
        Value::Status(b"PONG")
    ));
    drop((client, other, factory));
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn exclusive_resp2_replication_reads_fixed_and_diskless_snapshots() {
    use redis_transport::{
        PsyncCursor, ReplicationAck, ReplicationChunkKind, ReplicationLimits, ReplicationRequest,
        ReplicationResponse, SnapshotFraming,
    };

    // Start with SYNC, which advertises no EOF capability and must
    // therefore return a fixed-length snapshot in the native format.
    let mut native_valkey = false;
    for (command, diskless) in [
        (ReplicationRequest::Sync, false),
        (ReplicationRequest::Psync(PsyncCursor::Fresh), false),
        (ReplicationRequest::Psync(PsyncCursor::Fresh), true),
    ] {
        let diskless_config = if diskless { "yes" } else { "no" };
        let redis = Redis::launch(
            &[
                "--repl-diskless-sync",
                diskless_config,
                "--repl-diskless-sync-delay",
                "0",
            ],
            None,
        )
        .await;
        let factory = redis.factory(Login::default());
        let (writer, _) = factory
            .connect(soon())
            .await
            .unwrap()
            .share(SharedConfig::default());
        let key = b"rdbfixturekey";
        let seeded = writer
            .run(Request::new("SET").arg(key).arg("rdb-fixture"), soon())
            .await
            .unwrap();
        assert!(matches!(seeded.value(), Value::Status(b"OK")));

        let limits = ReplicationLimits {
            chunk_bytes: 37,
            max_snapshot_bytes: 1024 * 1024,
            ..ReplicationLimits::default()
        };
        let deadline = soon();
        let mut session = factory
            .connect(deadline)
            .await
            .unwrap()
            .replicate(command, limits, deadline)
            .await
            .unwrap();
        let ReplicationResponse::Full {
            replication_id,
            offset,
            snapshot,
        } = *session.response()
        else {
            panic!("fresh replication should receive a full snapshot");
        };
        assert_eq!(
            replication_id.is_some(),
            command != ReplicationRequest::Sync
        );
        assert_eq!(offset.is_some(), command != ReplicationRequest::Sync);
        // Valkey 9 serves RDB 11 to this PSYNC client, which declares
        // EOF support but no server version. Converting the native file
        // forces an EOF-framed transfer even with diskless sync disabled.
        let converted = native_valkey && command != ReplicationRequest::Sync;
        let expect_eof = diskless || converted;
        assert_eq!(matches!(snapshot, SnapshotFraming::DisklessEof), expect_eof);
        let mut rdb = Vec::new();
        loop {
            let chunk = session.pull(deadline).await.unwrap();
            assert_eq!(chunk.kind, ReplicationChunkKind::Snapshot);
            assert!(chunk.bytes.len() <= limits.chunk_bytes);
            rdb.extend(chunk.bytes);
            assert!(rdb.len() <= 1024 * 1024);
            if chunk.snapshot_complete {
                break;
            }
        }
        // Both snapshot formats start with nine bytes. Redis and older
        // Valkey use REDIS plus four digits. Valkey 9 can write VALKEY
        // followed by three digits. Keep the framing and payload checks.
        let header = rdb.get(..9).expect("complete RDB header");
        let version = header
            .strip_prefix(b"REDIS")
            .or_else(|| header.strip_prefix(b"VALKEY"))
            .expect("Redis or Valkey RDB signature");
        assert!(version.iter().all(u8::is_ascii_digit));
        if command == ReplicationRequest::Sync {
            native_valkey = header.starts_with(b"VALKEY");
        } else if converted {
            assert_eq!(header, b"REDIS0011");
        }
        assert!(rdb.windows(key.len()).any(|field| field == key));
        if let SnapshotFraming::FixedLength { bytes } = snapshot {
            assert_eq!(rdb.len() as u64, bytes);
        }
        if expect_eof {
            let boundary = offset.expect("PSYNC full sync offset");
            let deadline = soon();
            // Redis reports the replica online when the background snapshot
            // work has ended. Observe that boundary on the producer socket
            // before acknowledging the verified snapshot.
            loop {
                let info = writer
                    .run(Request::new("INFO").arg("replication"), deadline)
                    .await
                    .unwrap();
                if matches!(info.value(), Value::Bulk(bytes)
                    if bytes.windows(b"state=online".len()).any(|field| field == b"state=online"))
                {
                    break;
                }
                sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(
                session
                    .acknowledge_applied(boundary, deadline)
                    .await
                    .unwrap(),
                ReplicationAck::SentUnconfirmed { offset: boundary }
            );
            let replicated_key = b"rdb:post-sync";
            writer
                .run(
                    Request::new("SET").arg(replicated_key).arg("incremental"),
                    deadline,
                )
                .await
                .unwrap();

            let mut resumed = factory
                .connect(deadline)
                .await
                .unwrap()
                .replicate(
                    ReplicationRequest::Psync(PsyncCursor::Resume {
                        replication_id: replication_id.expect("PSYNC history"),
                        offset: boundary + 1,
                    }),
                    limits,
                    deadline,
                )
                .await
                .unwrap();
            assert!(matches!(
                resumed.response(),
                ReplicationResponse::Partial { .. }
            ));
            let too_early = resumed
                .acknowledge_applied(boundary + 1, deadline)
                .await
                .unwrap_err();
            assert_eq!(too_early.sent(), Sent::No);
            for (phase, source) in [
                ("diskless continuation", &mut session),
                ("partial resume", &mut resumed),
            ] {
                let mut stream = Vec::new();
                while !stream
                    .windows(replicated_key.len())
                    .any(|field| field == replicated_key)
                {
                    let chunk = source.pull(deadline).await.unwrap_or_else(|error| {
                        panic!(
                            "{phase} stopped after {} stream bytes: {error}",
                            stream.len()
                        )
                    });
                    assert_eq!(chunk.kind, ReplicationChunkKind::Stream);
                    assert!(chunk.bytes.len() <= limits.chunk_bytes);
                    stream.extend(chunk.bytes);
                    assert!(stream.len() <= 8192);
                }
            }
        }
        drop((session, writer, factory));
        redis.close().unwrap();
    }
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn terminal_resp2_commands_acknowledge_and_retire_verified_sockets() {
    let redis = Redis::launch(&[], None).await;
    let factory = redis.factory(Login::default());
    let initial = factory.connect(soon()).await.unwrap();
    assert_eq!(initial.generation(), 1);
    initial.reset(soon()).await.unwrap();

    let successor = factory.connect(soon()).await.unwrap();
    assert_eq!(successor.generation(), 2);
    successor.quit(soon()).await.unwrap();
    // The factory verifies this fixture's PID and Redis run ID on the
    // actual socket. No address or client supplied by the environment is used.
    use redis_transport::{Shutdown, ShutdownOutcome, ShutdownSave};
    let abort = factory
        .connect(soon())
        .await
        .unwrap()
        .shutdown(Shutdown::Abort, soon())
        .await
        .unwrap_err();
    assert_eq!(abort.sent(), Sent::Answered);
    assert!(abort.server().is_some());
    let stop = Shutdown::Stop {
        save: ShutdownSave::ServerDefault,
        now: false,
        force: false,
    };
    let outcome = factory
        .connect(soon())
        .await
        .unwrap()
        .shutdown(stop, soon())
        .await
        .unwrap();
    assert_eq!(outcome, ShutdownOutcome::Unconfirmed);
    // Only the process supervisor can attest to actual termination.
    let deadline = soon();
    tokio::time::timeout_at(deadline, async {
        while redis.owner.live(deadline).await.is_ok() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(Instant::now() < deadline);
    drop(factory);
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn exclusive_resp2_reply_modes_preserve_reply_alignment() {
    use redis_transport::{ReplyControlConfig, ReplyControlOutcome, ReplyMode, ReplyUnconfirmed};

    let redis = Redis::launch(&[], None).await;
    let factory = redis.factory(Login::default());
    let mut on = factory
        .connect(soon())
        .await
        .unwrap()
        .reply_control(ReplyControlConfig::default());
    assert_eq!(
        on.set_mode(ReplyMode::Off, soon()).await.unwrap(),
        ReplyControlOutcome::Unconfirmed(ReplyUnconfirmed::ModeOff)
    );
    assert_eq!(
        on.set_mode(ReplyMode::On, soon()).await.unwrap(),
        ReplyControlOutcome::ConfirmedOn
    );
    assert!(matches!(
        on.run(Request::new("PING"), soon()).await.unwrap().value(),
        Value::Status(b"PONG")
    ));

    let mut off = factory
        .connect(soon())
        .await
        .unwrap()
        .reply_control(ReplyControlConfig::default());
    off.set_mode(ReplyMode::Off, soon()).await.unwrap();
    assert_eq!(
        off.suppress(Request::new("INCR").arg("reply:off"), soon())
            .await
            .unwrap(),
        ReplyControlOutcome::Unconfirmed(ReplyUnconfirmed::SuppressedCommand)
    );

    let mut skip = factory
        .connect(soon())
        .await
        .unwrap()
        .reply_control(ReplyControlConfig::default());
    assert_eq!(
        skip.skip(Request::new("INCR").arg("reply:skip"), soon())
            .await
            .unwrap(),
        ReplyControlOutcome::Unconfirmed(ReplyUnconfirmed::SkippedCommand)
    );

    for key in ["reply:off", "reply:skip"] {
        let deadline = soon();
        loop {
            let response = on
                .run(Request::new("GET").arg(key), deadline)
                .await
                .unwrap();
            if matches!(response.value(), Value::Bulk(b"1")) {
                break;
            }
            assert!(matches!(response.value(), Value::Null));
            sleep(Duration::from_millis(5)).await;
        }
    }
    drop((on, off, skip, factory));
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn a_script_is_known_after_the_first_time_and_its_errors_are_redis_s() {
    let server = Redis::launch(&[], None).await;
    let factory = server.factory(Login::default());
    let (shared, _) = factory
        .connect(soon())
        .await
        .unwrap()
        .share(SharedConfig::default());
    let source = "return redis.call('INCR', KEYS[1])";
    let run = async |hash: &str| {
        let script = Script { source, hash };
        let reply = shared.script(script, &["count"], &[] as &[&str], soon());
        reply.await.map(|reply| match reply.value() {
            Value::Integer(count) => count,
            other => panic!("{other:?}"),
        })
    };
    let load = Request::new("SCRIPT").arg("LOAD").arg(source);
    let reply = shared.run(load, soon()).await.unwrap();
    let Value::Bulk(hash) = reply.value() else {
        panic!("{reply:?}")
    };
    let hash = std::str::from_utf8(hash).unwrap().to_owned();
    drop(reply);
    shared
        .run(Request::new("SCRIPT").arg("FLUSH"), soon())
        .await
        .unwrap();
    // Unknown, so its source goes, and runs once.
    assert_eq!(run(&hash).await.unwrap(), 1);
    assert_eq!(run(&hash).await.unwrap(), 2);
    let set = Request::new("SET").arg("count").arg("x");
    shared.run(set, soon()).await.unwrap();
    assert!(run(&hash).await.unwrap_err().server().is_some());
    drop(shared);
    server.close().unwrap();
}

/// Callers that leave, callers whose time is up and scripts that hold Redis
/// up, all on one connection: whoever hears an answer hears its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires redis-server"]
async fn callers_that_leave_or_are_late_mix_no_answers_up() {
    const KEYS: u64 = 500;
    const SLOW: &str = "local n = 0 for i = 1, 100000 do n = n + i end \
                        return redis.call('GET', KEYS[1])";
    let server = Redis::launch(&[], None).await;
    let factory = server.factory(Login::default());
    let (shared, _) = factory
        .connect(soon())
        .await
        .unwrap()
        .share(SharedConfig::default());
    let mut set = Request::new("PING");
    for key in 0..KEYS {
        set = set.and("SET").arg(key.to_string()).arg(key.to_string());
    }
    shared.run(set, soon()).await.unwrap();
    let end = Instant::now() + 3 * SECOND;
    let mut callers = tokio::task::JoinSet::new();
    for caller in 0..64_u64 {
        let shared = shared.clone();
        callers.spawn(async move {
            let mut dice = caller * 7919 + 1;
            let (mut own, mut late, mut left) = (0_u64, 0_u64, 0_u64);
            while Instant::now() < end {
                dice = dice
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let key = ((dice >> 33) % KEYS).to_string();
                let moment = Duration::from_micros((dice >> 40) % 1500);
                let get = || Request::new("GET").arg(&key);
                let answer = match (dice >> 20) % 200 {
                    0 => {
                        let slow = Request::new("EVAL").arg(SLOW).arg("1").arg(&key);
                        shared.run(slow, soon()).await
                    }
                    1..=30 => shared.run(get(), Instant::now() + moment).await,
                    31..=60 => {
                        let asked = tokio::time::timeout(moment, shared.run(get(), soon()));
                        let Ok(answer) = asked.await else {
                            left += 1;
                            continue;
                        };
                        answer
                    }
                    _ => shared.run(get(), soon()).await,
                };
                match answer {
                    Ok(reply) => {
                        assert!(matches!(reply.value(), Value::Bulk(got) if got == key.as_bytes()));
                        own += 1;
                    }
                    Err(error) => {
                        assert_eq!(error.kind(), &Kind::TimedOut);
                        late += 1;
                    }
                }
            }
            (own, late, left)
        });
    }
    let (mut own, mut late, mut left) = (0, 0, 0);
    for (one, two, three) in callers.join_all().await {
        (own, late, left) = (own + one, late + two, left + three);
    }
    eprintln!("{own} heard their own answer, {late} were late, {left} left");
    assert!(own > 1000 && late > 100 && left > 100);
    assert!(!shared.is_lost());
    drop(shared);
    server.close().unwrap();
}

/// A held reply occupies the only retained slot. Cancel a write after it
/// reaches the owner and before shared admission. Check both sockets so a
/// stale queued write cannot hide behind a locally cancelled future.
#[tokio::test]
#[ignore = "requires redis-server"]
async fn issue_390_cancelled_incr_does_not_change_real_redis() {
    use redis_transport::{Owner as ConnectionOwner, OwnerConfig};

    let server = Redis::launch(&[], None).await;
    let factory = Arc::new(server.factory(Login::default()));
    let owner = ConnectionOwner::new(
        factory.clone(),
        OwnerConfig {
            shared: SharedConfig {
                retained_replies: 1,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let (observer, _) = factory
        .connect(soon())
        .await
        .unwrap()
        .share(SharedConfig::default());
    let read = || Request::new("GET").arg("cancelled-counter");
    let held = owner.run(read(), soon()).await.unwrap();
    assert!(matches!(held.value(), Value::Null));
    let diagnostics = owner.diagnostics();
    let before = diagnostics.snapshot();
    assert_eq!(before.retained_reply_slots.current, 1);

    let writer = owner.clone();
    let job = tokio::spawn(async move {
        writer
            .run(Request::new("INCR").arg("cancelled-counter"), soon())
            .await
    });
    // Admission timing is recorded immediately after publishing to the
    // owner's mailbox. A task that never polled the write is insufficient.
    tokio::time::timeout_at(soon(), async {
        while diagnostics.snapshot().admission_wait.count == before.admission_wait.count {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("write did not reach the owner");
    job.abort();
    assert!(job.await.unwrap_err().is_cancelled());
    assert_eq!(
        diagnostics.snapshot().reasons.cancellation,
        before.reasons.cancellation + 1
    );
    let still_absent = observer.run(read(), soon()).await.unwrap();
    assert!(matches!(still_absent.value(), Value::Null));

    // On the single lane, the next read is a barrier behind the cancelled write.
    drop(held);
    let after = owner.run(read(), soon()).await.unwrap();
    assert!(matches!(after.value(), Value::Null));
    drop(after);
    owner.shutdown(soon()).await.unwrap();
    let final_read = observer.run(read(), soon()).await.unwrap();
    assert!(matches!(final_read.value(), Value::Null));
}
