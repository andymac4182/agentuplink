//! Against disposable Redis children on IPv4 loopback.
//!
//! `cargo test --locked -p redis-transport --test real -- --ignored`

#[path = "support/disposable.rs"]
mod disposable;

use std::{io::ErrorKind, net::TcpListener, sync::Arc, time::Duration};

use disposable::{Redis, TlsFiles};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use redis_transport::{
    ConnectConfig, Endpoint, Error, Factory, Fresh, Kind, LeaseConfig, Leases, Login, Place,
    Request, Script, SharedConfig, Stage, TlsFailure, Value, Verify,
};
use tokio::{
    net::TcpSocket,
    time::{Instant, sleep},
};
use tokio_rustls::rustls::{
    ClientConfig, RootCertStore, SupportedProtocolVersion,
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    version::{TLS12, TLS13},
};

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
    fn plain(&self) -> Endpoint {
        Endpoint::new("127.0.0.1", self.addr.port(), None).unwrap()
    }

    fn factory(&self, login: Login) -> Factory<RunId> {
        Factory::new(self.plain(), login, RunId(None), ConnectConfig::default())
    }

    fn encrypted(&self, tls: Arc<ClientConfig>) -> Factory<RunId> {
        let url = format!("rediss://{}/2", self.addr);
        let (endpoint, login) = Endpoint::from_url(&url, Some(tls)).unwrap();
        Factory::new(endpoint, login, RunId(None), ConnectConfig::default())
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

/// As the catalog does it: the server says which run it is.
struct RunId(Option<String>);

impl Verify for RunId {
    type Identity = String;

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<String, Error> {
        let reply = connection.run(Request::new("INFO").arg("server")).await?;
        let Value::Bulk(text) = reply.value() else {
            return Err(Error::refused("no information"));
        };
        let run = std::str::from_utf8(text)
            .ok()
            .and_then(|text| text.lines().find_map(|line| line.strip_prefix("run_id:")))
            .ok_or(Error::refused("no run"))?;
        match &self.0 {
            Some(wanted) if wanted != run => Err(Error::refused("another run")),
            _ => Ok(run.to_owned()),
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
            assert_eq!(error.kind(), &Kind::Tls(TlsFailure::Alert), "{error}");
        }
    }
    // A server that does not speak TLS.
    let plain = Redis::launch(&[], None).await;
    let url = format!("rediss://{}", plain.addr);
    let tls = authority.client(Some(&mine), &TLS13);
    let (endpoint, login) = Endpoint::from_url(&url, Some(tls)).unwrap();
    let factory = Factory::new(endpoint, login, RunId(None), ConnectConfig::default());
    assert_eq!(
        factory.connect(soon()).await.unwrap_err().stage(),
        Stage::Tls
    );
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
    let config = ConnectConfig::default();
    let same = Factory::new(server.plain(), login.clone(), RunId(Some(run)), config);
    same.connect(soon()).await.unwrap();
    let other = Factory::new(server.plain(), login, RunId(Some("0".repeat(40))), config);
    let error = other.connect(soon()).await.unwrap_err();
    assert_eq!(error.kind(), &Kind::Refused("another run"));

    // Reserve a client port on our own Redis connection. A bound but
    // unconnected socket can time out instead of refusing on macOS.
    let bound = TcpSocket::new_v4().unwrap();
    bound.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let client = tokio::time::timeout_at(soon(), bound.connect(server.addr))
        .await
        .unwrap()
        .unwrap();
    let nobody = Endpoint::new("127.0.0.1", client.local_addr().unwrap().port(), None).unwrap();
    let factory = Factory::new(nobody, Login::default(), RunId(None), config);
    let error = factory.connect(soon()).await.unwrap_err();
    assert_eq!(
        (error.kind(), error.stage()),
        (&Kind::Io(ErrorKind::ConnectionRefused), Stage::Connect)
    );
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
    let reply = shared.run(Request::new("COMMAND"), soon()).await.unwrap();
    let Value::Array(commands) = reply.value() else {
        panic!("{reply:?}")
    };
    let text = |value: Value<'_>| match value {
        Value::Bulk(text) | Value::Status(text) => String::from_utf8_lossy(text).into_owned(),
        _ => panic!("{value:?}"),
    };
    let mut wrong = Vec::new();
    let mut seen = 0;
    for command in commands {
        let Value::Array(mut parts) = command else {
            panic!("{command:?}")
        };
        let name = text(parts.next().unwrap());
        // Name, arity, flags, three positions of keys, categories.
        let Some(Value::Array(categories)) = parts.nth(5) else {
            panic!("{name}")
        };
        let categories: Vec<_> = categories.map(text).collect();
        let is = |category: &str| categories.iter().any(|one| one == category);
        let place = Request::new(&name).place();
        let fits = match name.as_str() {
            // They block only when they are asked to.
            "xread" | "xreadgroup" => place == Place::Shared,
            // What it does depends on its next word, and its unit test has
            // those.
            "client" => place == Place::Refused,
            // It blocks, and not every Redis says so.
            "wait" | "waitaof" => place == Place::Leased,
            // Harmless ones of the group that is about connections.
            "ping" | "echo" | "command" | "lolwut" => place == Place::Shared,
            _ if is("@blocking") || is("@transaction") => place == Place::Leased,
            _ if is("@connection") || is("@pubsub") && name.contains("subscribe") => {
                place >= Place::Setup
            }
            "monitor" | "psync" | "sync" | "replconf" => place == Place::Refused,
            _ => place == Place::Shared,
        };
        if !fits {
            wrong.push((name, place, categories));
        }
        seen += 1;
    }
    assert!(seen > 200, "{seen}");
    assert!(wrong.is_empty(), "{wrong:#?}");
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
    let source = format!("127.0.0.1 {}", server.addr.port());
    let _replica = Redis::launch(&["--replicaof", &source], None).await;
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
}
