//! Independent certificate-to-ACL cases from redis-rs. See
//! tests/redis-transport-contract/upstream for the pin and notices.
#[path = "support/disposable.rs"]
mod disposable;

use disposable::{Redis, TlsFiles};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use redis_transport::{Endpoint, Error, Factory, Fresh, Request, Shared, Value, Verify};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;
use tokio_rustls::rustls::{
    ClientConfig, RootCertStore, crypto::aws_lc_rs::default_provider, pki_types::PrivatePkcs8KeyDer,
};

fn end() -> Instant {
    Instant::now() + Duration::from_secs(3)
}

struct User;
impl Verify for User {
    type Identity = Vec<u8>;
    async fn verify(&self, c: &mut Fresh<'_>) -> Result<Vec<u8>, Error> {
        let reply = c.run(Request::new("ACL").arg("WHOAMI")).await?;
        match reply.value() {
            Value::Bulk(user) => Ok(user.to_vec()),
            _ => Err(Error::refused("unexpected ACL reply")),
        }
    }
}

struct Fixture {
    server: Redis,
    ca: Issuer<'static, KeyPair>,
    roots: RootCertStore,
}

impl Fixture {
    async fn start() -> Self {
        let signing = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "Fixture CA");
        let cert = params.self_signed(&signing).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let ca = Issuer::new(params, signing);
        let key = KeyPair::generate().unwrap();
        let server_cert = CertificateParams::new(vec!["127.0.0.1".to_string()])
            .unwrap()
            .signed_by(&key, &ca)
            .unwrap();
        let server = Redis::launch(
            &["--tls-auth-clients", "yes", "--tls-auth-clients-user", "CN"],
            Some(TlsFiles {
                ca: &cert.pem(),
                chain: &server_cert.pem(),
                key: &key.serialize_pem(),
            }),
        )
        .await;
        Self { server, ca, roots }
    }

    async fn login(&self, cn: &str, expected: &[u8]) -> Shared {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.distinguished_name.push(DnType::CommonName, cn);
        let identity = params.signed_by(&key, &self.ca).unwrap();
        let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(self.roots.clone())
            .with_client_auth_cert(
                vec![identity.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        let addr = format!("rediss://{}", self.server.addr);
        let (endpoint, login) = Endpoint::from_url(&addr, Some(Arc::new(config))).unwrap();
        let verified = Factory::new(endpoint, login, User, Default::default())
            .connect(end())
            .await
            .unwrap();
        assert_eq!(verified.identity(), expected);
        verified.share(Default::default()).0
    }
}

async fn round_trip(lane: &Shared) {
    let values = lane
        .run(
            Request::new("SET").args(["k", "stone"]).and("GET").arg("k"),
            end(),
        )
        .await
        .unwrap();
    assert!(matches!(
        &values.values().collect::<Vec<_>>()[..],
        [Value::Status(b"OK"), Value::Bulk(b"stone")]
    ));
}

#[tokio::test]
#[ignore = "requires redis-server 8.6+ with TLS"]
async fn certificate_user_and_fallback() {
    let fixture = Fixture::start().await;
    let admin = fixture.login("fixture-operator", b"default").await;
    let has_member = |r: &redis_transport::Reply| {
        let Value::Array(mut users) = r.value() else {
            panic!("missing users")
        };
        users.any(|u| matches!(u, Value::Bulk(b"member")))
    };
    let users = Request::new("ACL").arg("USERS");
    assert!(!has_member(&admin.run(users, end()).await.unwrap()));
    let unknown = fixture.login("member", b"default").await;
    round_trip(&unknown).await;
    let tagged = unknown
        .run(
            Request::new("SET")
                .args(["{p}a", "first"])
                .and("SET")
                .args(["{p}b", "second"])
                .and("MGET")
                .args(["{p}a", "{p}b"]),
            end(),
        )
        .await
        .unwrap();
    let mut replies = tagged.values();
    for _ in 0..2 {
        assert!(matches!(replies.next(), Some(Value::Status(b"OK"))));
    }
    let Some(Value::Array(values)) = replies.next() else {
        panic!("expected tagged pair")
    };
    assert!(matches!(
        &values.collect::<Vec<_>>()[..],
        [Value::Bulk(b"first"), Value::Bulk(b"second")]
    ));
    assert!(replies.next().is_none());
    drop(unknown);
    let setup = Request::new("ACL").args([
        "SETUSER",
        "member",
        "on",
        "nopass",
        "~*",
        "+get",
        "+set",
        "+ping",
        "+acl|whoami",
    ]);
    assert!(matches!(
        admin.run(setup, end()).await.unwrap().value(),
        Value::Status(b"OK")
    ));
    assert!(has_member(
        &admin
            .run(Request::new("ACL").arg("USERS"), end())
            .await
            .unwrap()
    ));
    let member = fixture.login("member", b"member").await;
    round_trip(&member).await;
    let Err(denied) = member.run(Request::new("DEL").arg("k"), end()).await else {
        panic!("unexpected delete")
    };
    assert_eq!(denied.server().unwrap().code(), Some("NOPERM"));
    assert!(matches!(
        member
            .run(Request::new("GET").arg("k"), end())
            .await
            .unwrap()
            .value(),
        Value::Bulk(b"stone")
    ));
}
