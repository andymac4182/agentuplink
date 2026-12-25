//! T3 Connect in a relay that has listeners, a provider and devices of its
//! own.

use std::sync::Arc;

use http::{Request, StatusCode, header};
use t3_connect_core::jwt::SigningKey;
use tokio::net::TcpListener;
use tunnel_catalog::{ApprovedJwk, OidcConfig, OidcVerifier, RedisCatalog};
use tunnel_relay::{RelayOptions, RunningRelay, ServeConfig};

use crate::{
    links::{connector, hostname, link},
    support::{Deployment, Host},
};

/// The settings a relay's own listeners need.  The files are not read here.
pub const OWN_LISTENERS: &str = r#"
oidc_issuer = "https://issuer.example.test/"
oidc_audience = ["relay"]
oidc_jwks_path = "/not/read"
device_tls_cert_chain = "/not/read"
device_tls_private_key = "/not/read"
device_tls_client_ca = "/not/read"
consumer_tls_cert_chain = "/not/read"
consumer_tls_private_key = "/not/read"
"#;

/// A certificate for `localhost`, its key and its CA, for devices.
fn device_listener() -> [String; 3] {
    let key = || rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("a key");
    let (ca_key, key) = (key(), key());
    let mut ca = rcgen::CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca.self_signed(&ca_key).expect("a CA");
    let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key).expect("an issuer");
    let leaf = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .expect("a name")
        .signed_by(&key, &issuer)
        .expect("a certificate");
    [leaf.pem(), key.serialize_pem(), ca.pem()]
}

/// What a relay with its own listeners starts with.
pub struct Listeners {
    pub options: RelayOptions,
    pub consumer: Arc<rustls::ServerConfig>,
    pub devices: Arc<rustls::ServerConfig>,
}

pub fn listeners(config: &ServeConfig) -> Listeners {
    let pem = SigningKey::generate_pem().expect("a key");
    let public = SigningKey::from_pem(&pem).expect("a key").public();
    let key = ApprovedJwk::from_ed25519_der("own", public.as_bytes()).expect("a key");
    let provider = OidcConfig::new(config.oidc_issuer.clone(), ["relay".to_owned()], vec![key]);
    let provider = OidcVerifier::new(provider.expect("a provider")).expect("a verifier");
    let t3_connect = config.t3_connect.as_ref().expect("the table");
    let read = |path: &Option<_>| {
        let path: &std::path::PathBuf = path.as_ref().expect("a path");
        std::fs::read(path).expect("a file")
    };
    let consumer = tunnel_transport::load_consumer_server_config_from_pem(
        &read(&t3_connect.tls_cert_chain),
        &read(&t3_connect.tls_private_key),
        None,
    );
    let [chain, key, ca] = device_listener();
    let devices = tunnel_transport::load_direct_device_server_config_from_pem(
        chain.as_bytes(),
        key.as_bytes(),
        ca.as_bytes(),
    );
    Listeners {
        options: RelayOptions::new(Arc::new(provider)),
        consumer: consumer.expect("consumer TLS"),
        devices: devices.expect("device TLS"),
    }
}

pub async fn bind() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.expect("bind")
}

/// The relay that `serve` runs for a configuration with its own listeners.
pub async fn start_relay(config: &ServeConfig, catalog: Arc<RedisCatalog>) -> RunningRelay {
    let Listeners {
        options,
        consumer,
        devices,
    } = listeners(config);
    config
        .start(
            options,
            catalog,
            bind().await,
            bind().await,
            consumer,
            devices,
        )
        .await
        .expect("relay")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn one_relay_serves_it_beside_its_own_listeners() {
    let mut deployment = Deployment::with(OWN_LISTENERS).await;
    deployment.add("home", "").await;
    let (session, host, linked) = {
        let home = deployment.tenant("home");
        let session = home.session("ann").await;
        let host = Host::start(&home.relay_url).await;
        let linked = link(&home, &session, &host).await;
        (session, host, linked)
    };
    let name = hostname(&linked);
    for restart in [false, true] {
        if restart {
            deployment.restart().await;
        }
        let home = deployment.tenant("home");
        deployment.until_status("home", StatusCode::OK).await;
        let running = connector(&home, &linked);
        running.ready().await;
        let seen = deployment.send(&name, Request::get("/seen"), "").await;
        assert_eq!(seen.status, StatusCode::OK);
        assert_eq!(home.lists(&session).await, StatusCode::OK);

        // The relay's own listener has none of it, whatever name it is asked
        // for, and T3 Connect's has none of the relay's.
        let own = deployment.relay().consumer_addr;
        let ask = async |host: &str, path: &str| {
            let request = Request::get(path)
                .header(header::HOST, host)
                .header(header::AUTHORIZATION, format!("Bearer {session}"));
            deployment
                .send_to(own, "localhost", request, "")
                .await
                .status
        };
        assert_eq!(ask("localhost", "/readyz").await, StatusCode::OK);
        assert_eq!(
            ask("localhost", "/v1/devices").await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(ask(&name, "/seen").await, StatusCode::NOT_FOUND);
        for path in ["/v1/environments", "/oauth/jwks"] {
            assert_eq!(ask(&home.host, path).await, StatusCode::NOT_FOUND, "{path}");
        }
        for path in ["/v1/devices", "/v1/tunnel/control", "/readyz"] {
            let answer = home.get(path).await;
            assert_eq!(answer.status, StatusCode::NOT_FOUND, "{path}");
        }
        running.stop().await;
    }
    host.stop();
    deployment.stop().await;
}
