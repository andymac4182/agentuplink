//! A whole deployment in one process: the server on real sockets with TLS,
//! an identity provider, T3 Code's side of the contract on a loopback
//! listener, and the connector between them.

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use aws_lc_rs::{
    rand::SystemRandom,
    rsa::KeySize,
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair,
    },
};
use axum::{
    Router,
    body::Bytes,
    extract::{
        Path, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::HeaderMap,
    response::{IntoResponse, Json, Response},
    routing::{any, get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use t3_connect_connector::{ConnectorOptions, ConnectorState, Log};
use t3_connect_core::{
    base64url,
    jwt::{
        HEALTH_REQUEST_TYP, HEALTH_RESPONSE_TYP, LINK_PROOF_TYP, MINT_REQUEST_TYP,
        MINT_RESPONSE_TYP, SigningKey, decode_unverified,
    },
    sha256,
    time::iso,
};
use t3_connect_server::{Config, Server, initialize};
use t3_connect_tunnel::ConnectorToken;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub const TUNNEL_DOMAIN: &str = "tunnels.test";
pub const ENVIRONMENT_ID: &str = "env-one";

pub struct Deployment {
    pub server: Option<Server>,
    pub address: SocketAddr,
    pub relay_url: String,
    pub directory: PathBuf,
    provider: Provider,
    client_tls: Arc<rustls::ClientConfig>,
}

struct Provider {
    issuer: String,
    key: RsaKeyPair,
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("a free port")
        .local_addr()
        .expect("address")
        .port()
}

impl Deployment {
    pub async fn start() -> Self {
        let _ = tunnel_identity::install_process_crypto_provider();
        let redis = std::env::var("TUNNEL_CATALOG_REDIS_URL")
            .expect("deployment tests require TUNNEL_CATALOG_REDIS_URL");
        let directory = std::env::temp_dir().join(format!("t3-connect-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&directory).expect("directory");
        let ca_key = rcgen::KeyPair::generate().expect("CA key");
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "test CA");
        let ca = ca.self_signed(&ca_key).expect("CA");
        let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key).expect("issuer");
        let key = rcgen::KeyPair::generate().expect("server key");
        let certificate = rcgen::CertificateParams::new(vec![
            "localhost".to_owned(),
            format!("*.{TUNNEL_DOMAIN}"),
        ])
        .expect("names")
        .signed_by(&key, &issuer)
        .expect("server certificate");
        std::fs::write(directory.join("ca.pem"), ca.pem()).expect("write");
        std::fs::write(directory.join("server.pem"), certificate.pem()).expect("write");
        std::fs::write(directory.join("server-key.pem"), key.serialize_pem()).expect("write");

        let provider = Provider::start(&certificate.pem(), &key.serialize_pem()).await;
        let port = free_port();
        let relay_url = format!("https://localhost:{port}");
        let config = Config::parse(&format!(
            r#"
relay_url = "{relay_url}"
tunnel_domain = "{TUNNEL_DOMAIN}"
state_dir = "{directory}/state"
max_tunnels_per_user = 2
[listen]
address = "127.0.0.1:{port}"
tls_cert_chain = "{directory}/server.pem"
tls_private_key = "{directory}/server-key.pem"
[redis]
url = "{redis}"
namespace = "test-{namespace}"
[identity]
issuer = "{issuer}"
ca_file = "{directory}/ca.pem"
oauth_client_ids = ["cli"]
[[identity.user]]
subject = "ann"
emails = ["Ann@example.test"]
[[identity.user]]
subject = "bob"
"#,
            directory = directory.display(),
            namespace = Uuid::new_v4().simple(),
            issuer = provider.issuer,
        ))
        .expect("configuration");
        initialize(&config).await.expect("init");
        initialize(&config).await.expect("init is repeatable");
        let server = Server::start(config).await.expect("server");
        let client_tls = tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(
            ca.pem().as_bytes(),
            &[b"http/1.1"],
        )
        .expect("client TLS");
        Self {
            address: server.address(),
            server: Some(server),
            relay_url,
            directory,
            provider,
            client_tls,
        }
    }

    pub async fn stop(mut self) {
        if let Some(server) = self.server.take() {
            server.shutdown().await;
        }
        std::fs::remove_dir_all(&self.directory).expect("clean up");
    }

    /// A signed-in user's session token.
    pub fn session(&self, subject: &str) -> String {
        self.provider.token(
            json!({"alg": "RS256", "typ": "JWT", "kid": "one"}),
            json!({"sub": subject, "aud": "t3-code-relay"}),
        )
    }

    pub fn token(&self, header: Value, claims: Value) -> String {
        self.provider.token(header, claims)
    }

    /// TLS to the server under any of its names.
    pub async fn dial(&self, name: &str) -> tokio_rustls::client::TlsStream<TcpStream> {
        let tcp = TcpStream::connect(self.address).await.expect("dial");
        tokio_rustls::TlsConnector::from(self.client_tls.clone())
            .connect(name.to_owned().try_into().expect("name"), tcp)
            .await
            .expect("TLS")
    }

    pub async fn send(&self, host: &str, request: http::request::Builder, body: &str) -> Answer {
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(self.dial(host).await))
                .await
                .expect("HTTP");
        let driver = tokio::spawn(connection);
        let request: Request<Full<Bytes>> = request
            .header(header::HOST, host)
            .body(Full::new(Bytes::from(body.to_owned())))
            .expect("request");
        let response = sender.send_request(request).await.expect("response");
        let (parts, body) = response.into_parts();
        let body = body.collect().await.expect("body").to_bytes();
        driver.abort();
        Answer {
            status: parts.status,
            headers: parts.headers,
            body,
        }
    }

    /// A request to the relay API with a bearer token.
    pub async fn api(&self, method: &str, path: &str, token: &str, body: Value) -> Answer {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json");
        self.send("localhost", request, &body.to_string()).await
    }

    /// Start the connector with a token the server gave out.
    pub fn connect_host(&self, token: &str) -> Connector {
        let state = ConnectorState::default();
        let stop = CancellationToken::new();
        let (lines, log) = mpsc::unbounded_channel();
        let options = ConnectorOptions {
            token: ConnectorToken::decode(token).expect("connector token"),
            metrics: "127.0.0.1:0".parse().expect("address"),
            ca_file: Some(self.directory.join("ca.pem")),
            extra_ca_file: None,
        };
        let running = t3_connect_connector::run(
            options,
            state.clone(),
            Log::new(move |_, line| {
                let _ = lines.send(line.to_owned());
            }),
            stop.clone(),
        );
        Connector {
            state,
            stop,
            log,
            task: tokio::spawn(running),
        }
    }
}

#[derive(Debug)]
pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Answer {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|_| panic!("not JSON: {} {:?}", self.status, self.body))
    }

    /// The body of a success.
    pub fn ok(&self) -> Value {
        assert_eq!(self.status, StatusCode::OK, "{:?}", self.body);
        self.json()
    }

    pub fn refused(&self, status: u16) -> Value {
        assert_eq!(self.status.as_u16(), status, "{:?}", self.body);
        self.json()
    }
}

pub struct Connector {
    pub state: ConnectorState,
    stop: CancellationToken,
    log: mpsc::UnboundedReceiver<String>,
    task: tokio::task::JoinHandle<Result<(), String>>,
}

impl Connector {
    pub async fn ready(&self) {
        let ready = async {
            while !self.state.connected() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), ready)
            .await
            .expect("the connector registers");
    }

    /// Wait for a log line that contains `text`.
    pub async fn logged(&mut self, text: &str) {
        let found = async {
            while let Some(line) = self.log.recv().await {
                if line.contains(text) {
                    return;
                }
            }
            panic!("the connector ended without logging {text}");
        };
        tokio::time::timeout(Duration::from_secs(20), found)
            .await
            .unwrap_or_else(|_| panic!("the connector never logged {text}"));
    }

    pub async fn stop(self) {
        self.stop.cancel();
        self.task.await.expect("join").expect("connector");
    }
}

impl Provider {
    async fn start(certificate: &str, key: &str) -> Self {
        let signing = RsaKeyPair::generate(KeySize::Rsa2048).expect("RSA key");
        let public = signing.public_key();
        let part = |bytes: &[u8]| base64url(bytes);
        let jwks = json!({"keys": [{
            "kty": "RSA", "kid": "one", "use": "sig", "alg": "RS256",
            "n": part(public.modulus().big_endian_without_leading_zero()),
            "e": part(public.exponent().big_endian_without_leading_zero()),
        }]});
        let tls = tunnel_identity::load_server_config_from_pem_with_alpn(
            certificate.as_bytes(),
            key.as_bytes(),
            None,
            &[b"http/1.1"],
        )
        .expect("provider TLS");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let app = Router::new().route(
            "/.well-known/jwks.json",
            get(move || {
                let jwks = jwks.clone();
                async move { Json(jwks) }
            }),
        );
        tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.expect("accept");
                let (tls, app) = (tls.clone(), app.clone());
                tokio::spawn(async move {
                    if let Ok(stream) = tokio_rustls::TlsAcceptor::from(tls).accept(socket).await {
                        let service = hyper_util::service::TowerToHyperService::new(app);
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    }
                });
            }
        });
        Self {
            issuer: format!("https://localhost:{port}"),
            key: signing,
        }
    }

    fn token(&self, header: Value, mut claims: Value) -> String {
        let now = Utc::now().timestamp();
        for (name, value) in [
            ("iss", json!(self.issuer)),
            ("iat", json!(now)),
            ("exp", json!(now + 60)),
        ] {
            if claims.get(name).is_none() {
                claims[name] = value;
            }
        }
        let signed = format!(
            "{}.{}",
            base64url(header.to_string().as_bytes()),
            base64url(claims.to_string().as_bytes())
        );
        let mut signature = vec![0; self.key.public_modulus_len()];
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                signed.as_bytes(),
                &mut signature,
            )
            .expect("sign");
        format!("{signed}.{}", base64url(&signature))
    }
}

/// T3 Code on a host, as far as the relay sees it.
pub struct Host {
    pub key: Arc<SigningKey>,
    pub port: u16,
    /// Hook ids in the order they arrived.
    pub hooks: watch::Sender<Vec<String>>,
    relay_url: String,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Clone)]
struct HostState {
    key: Arc<SigningKey>,
    relay_url: String,
    hooks: watch::Sender<Vec<String>>,
}

impl Host {
    pub async fn start(relay_url: &str) -> Self {
        let key = SigningKey::from_pem(&SigningKey::generate_pem().expect("key")).expect("key");
        Self::with_key(relay_url, Arc::new(key)).await
    }

    pub async fn with_key(relay_url: &str, key: Arc<SigningKey>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let hooks = watch::Sender::new(Vec::new());
        let state = HostState {
            hooks: hooks.clone(),
            key: key.clone(),
            relay_url: relay_url.to_owned(),
        };
        let app = Router::new()
            .route("/api/t3-connect/health", post(health))
            .route("/api/t3-connect/mint-credential", post(mint))
            .route("/ws", any(socket))
            .route("/seen", any(seen))
            .route("/large", post(|body: Bytes| async move { body }))
            .route("/api/hooks/{hook}/{token}", any(hook))
            .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024))
            .with_state(state);
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("host");
        });
        Self {
            key,
            port,
            hooks,
            relay_url: relay_url.to_owned(),
            task,
        }
    }

    pub fn stop(self) {
        self.task.abort();
    }

    pub fn origin(&self) -> Value {
        json!({"localHttpHost": "127.0.0.1", "localHttpPort": self.port})
    }

    pub fn descriptor() -> Value {
        json!({
            "environmentId": ENVIRONMENT_ID, "label": "Ann's laptop",
            "platform": {"os": "linux", "arch": "x64"}, "serverVersion": "0.0.1",
            "capabilities": {"repositoryIdentity": true},
        })
    }

    pub fn link_claims(&self, challenge: &str) -> Value {
        let now = Utc::now().timestamp();
        json!({
            "iss": format!("t3-env:{ENVIRONMENT_ID}"), "aud": self.relay_url,
            "sub": ENVIRONMENT_ID, "jti": Uuid::new_v4().to_string(),
            "iat": now, "exp": now + 300,
            "challenge": challenge, "descriptor": Self::descriptor(),
            "environmentId": ENVIRONMENT_ID,
            "environmentPublicKey": self.key.public().to_pem(),
            "endpoint": {"httpBaseUrl": "http://127.0.0.1/", "wsBaseUrl": "ws://127.0.0.1/ws",
                "providerKind": "manual"},
            "origin": self.origin(),
            "scopes": ["agent_activity_notifications", "managed_tunnels"],
        })
    }

    pub fn link_proof(&self, challenge: &str) -> String {
        self.sign(LINK_PROOF_TYP, &self.link_claims(challenge))
    }

    pub fn sign(&self, typ: &str, claims: &Value) -> String {
        self.key.sign(typ, claims).expect("sign")
    }

    /// Registered claims for a proof of this environment.
    pub fn claims(&self, extra: Value) -> Value {
        let now = Utc::now().timestamp();
        let mut claims = json!({
            "iss": format!("t3-env:{ENVIRONMENT_ID}"), "aud": self.relay_url,
            "sub": ENVIRONMENT_ID, "jti": Uuid::new_v4().to_string(),
            "iat": now, "exp": now + 300, "environmentId": ENVIRONMENT_ID,
        });
        claims
            .as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("object").clone());
        claims
    }
}

/// The claims of a request the relay signed.  A real host verifies them
/// against the key it was given when it was linked.
fn relay_claims(state: &HostState, body: &Bytes, typ: &str) -> Value {
    let body: Value = serde_json::from_slice(body).expect("JSON");
    let proof = body["proof"].as_str().expect("proof");
    let header = proof.split('.').next().expect("header");
    let header: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).expect("header")).expect("header");
    assert_eq!(header["typ"], typ);
    let claims: Value = decode_unverified(proof).expect("claims");
    assert_eq!(claims["iss"], state.relay_url);
    assert_eq!(claims["aud"], format!("t3-env:{ENVIRONMENT_ID}"));
    claims
}

fn answer(state: &HostState, typ: &str, mut claims: Value, exp: i64) -> String {
    let now = Utc::now().timestamp();
    for (name, value) in [
        ("iss", json!(format!("t3-env:{ENVIRONMENT_ID}"))),
        ("aud", json!(state.relay_url)),
        ("sub", json!(ENVIRONMENT_ID)),
        ("jti", json!(Uuid::new_v4().to_string())),
        ("iat", json!(now)),
        ("exp", json!(exp)),
        ("environmentId", json!(ENVIRONMENT_ID)),
    ] {
        claims[name] = value;
    }
    state.key.sign(typ, &claims).expect("sign")
}

async fn health(State(state): State<HostState>, body: Bytes) -> Json<Value> {
    let request = relay_claims(&state, &body, HEALTH_REQUEST_TYP);
    let checked_at = iso(Utc::now());
    let proof = answer(
        &state,
        HEALTH_RESPONSE_TYP,
        json!({"requestNonce": request["nonce"], "status": "online",
            "descriptor": Host::descriptor(), "checkedAt": checked_at}),
        Utc::now().timestamp() + 120,
    );
    Json(json!({"environmentId": ENVIRONMENT_ID, "status": "online",
        "descriptor": Host::descriptor(), "checkedAt": checked_at, "proof": proof}))
}

async fn mint(State(state): State<HostState>, body: Bytes) -> Json<Value> {
    let request = relay_claims(&state, &body, MINT_REQUEST_TYP);
    let expires_at = Utc::now() + chrono::Duration::minutes(5);
    let thumbprint = &request["clientProofKeyThumbprint"];
    let proof = answer(
        &state,
        MINT_RESPONSE_TYP,
        json!({"requestNonce": request["nonce"], "clientProofKeyThumbprint": thumbprint,
            "credential": "minted"}),
        expires_at.timestamp(),
    );
    Json(json!({"credential": "minted", "expiresAt": iso(expires_at), "proof": proof}))
}

async fn socket(upgrade: WebSocketUpgrade) -> Response {
    upgrade.on_upgrade(|mut socket: WebSocket| async move {
        while let Some(Ok(message)) = socket.recv().await {
            if matches!(message, Message::Text(_) | Message::Binary(_))
                && socket.send(message).await.is_err()
            {
                return;
            }
        }
    })
}

/// A webhook.  The one called `busy` has no room.
async fn hook(
    State(state): State<HostState>,
    Path((id, _)): Path<(String, String)>,
    request: axum::extract::Request,
) -> Response {
    let busy = id == "busy";
    state.hooks.send_modify(|hooks| hooks.push(id));
    if busy {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    seen(request).await
}

/// Repeat what arrived.
async fn seen(request: axum::extract::Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = body.collect().await.expect("body").to_bytes();
    let headers: serde_json::Map<String, Value> = parts
        .headers
        .iter()
        .map(|(name, value)| (name.to_string(), json!(value.to_str().unwrap_or(""))))
        .collect();
    Json(
        json!({"method": parts.method.as_str(), "uri": parts.uri.to_string(),
        "headers": headers, "body": String::from_utf8_lossy(&body)}),
    )
    .into_response()
}

/// A client's DPoP key.
pub struct Dpop(EcdsaKeyPair);

impl Dpop {
    pub fn new() -> Self {
        Self(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("key"))
    }

    pub fn proof(&self, method: &str, url: &str, access_token: Option<&str>) -> String {
        let point = self.0.public_key().as_ref();
        let jwk = json!({"kty": "EC", "crv": "P-256",
            "x": base64url(&point[1..33]), "y": base64url(&point[33..65])});
        let mut claims = json!({"htm": method, "htu": url, "jti": Uuid::new_v4().to_string(),
            "iat": Utc::now().timestamp()});
        if let Some(token) = access_token {
            claims["ath"] = base64url(&sha256(token.as_bytes())).into();
        }
        let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk});
        let signed = format!(
            "{}.{}",
            base64url(header.to_string().as_bytes()),
            base64url(claims.to_string().as_bytes())
        );
        let signature = self
            .0
            .sign(&SystemRandom::new(), signed.as_bytes())
            .expect("sign");
        format!("{signed}.{}", base64url(signature.as_ref()))
    }
}
