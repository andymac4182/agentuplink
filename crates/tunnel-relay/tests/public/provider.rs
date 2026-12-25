//! An identity provider that signs in whoever a test names, and that can be
//! told to misbehave.

use std::{collections::HashMap, sync::Arc};

use aws_lc_rs::{
    rand::SystemRandom,
    rsa::KeySize,
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
        RSA_PKCS1_SHA256, RsaKeyPair,
    },
};
use axum::{
    Form, Router,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Json, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use http::{StatusCode, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use t3_connect::contract::{base64url, sha256};
use tokio::{net::TcpListener, sync::watch};
use url::Url;
use uuid::Uuid;

/// What the provider does differently from a correct one.
#[derive(Clone, Default)]
pub struct Behaviour {
    /// `RS256` when empty.
    pub algorithm: &'static str,
    /// Members of the ID token to replace, or to leave out when null.
    pub id_token: Value,
    /// Claims to be another subject at the user information endpoint.
    pub information_about: Option<&'static str>,
}

struct Keys {
    rsa: RsaKeyPair,
    ec: EcdsaKeyPair,
    ed: Ed25519KeyPair,
}

struct Shared {
    issuer: String,
    keys: Keys,
    behaviour: watch::Sender<Behaviour>,
    /// Codes that were given out, and access tokens.
    codes: watch::Sender<HashMap<String, Given>>,
}

#[derive(Clone)]
struct Given {
    person: String,
    query: HashMap<String, String>,
}

pub struct Provider {
    pub issuer: String,
    shared: Arc<Shared>,
}

fn sign(keys: &Keys, algorithm: &str, typ: &str, claims: &Value) -> String {
    let header = json!({ "alg": algorithm, "typ": typ, "kid": algorithm });
    let signed = format!(
        "{}.{}",
        base64url(header.to_string().as_bytes()),
        base64url(claims.to_string().as_bytes())
    );
    let random = SystemRandom::new();
    let signature = match algorithm {
        "ES256" => {
            let signature = keys.ec.sign(&random, signed.as_bytes()).expect("sign");
            signature.as_ref().to_vec()
        }
        "EdDSA" => keys.ed.sign(signed.as_bytes()).as_ref().to_vec(),
        // `none` and `HS256` get a signature that cannot be right.
        _ => {
            let mut signature = vec![0; keys.rsa.public_modulus_len()];
            keys.rsa
                .sign(
                    &RSA_PKCS1_SHA256,
                    &random,
                    signed.as_bytes(),
                    &mut signature,
                )
                .expect("sign");
            signature
        }
    };
    format!("{signed}.{}", base64url(&signature))
}

/// `claims` with `changes` made to it.
fn altered(mut claims: Value, changes: &Value) -> Value {
    for (name, value) in changes.as_object().into_iter().flatten() {
        if value.is_null() {
            claims.as_object_mut().expect("object").remove(name);
        } else {
            claims[name] = value.clone();
        }
    }
    claims
}

impl Provider {
    pub async fn start(certificate: &str, key: &str) -> Self {
        let tls = tunnel_identity::load_server_config_from_pem_with_alpn(
            certificate.as_bytes(),
            key.as_bytes(),
            None,
            &[b"http/1.1"],
        )
        .expect("provider TLS");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let issuer = format!("https://localhost:{port}");
        let shared = Arc::new(Shared {
            issuer: issuer.clone(),
            keys: Keys {
                rsa: RsaKeyPair::generate(KeySize::Rsa2048).expect("RSA key"),
                ec: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("EC key"),
                ed: Ed25519KeyPair::generate().expect("Ed25519 key"),
            },
            behaviour: watch::Sender::default(),
            codes: watch::Sender::default(),
        });
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            // Clerk's keys are found from its issuer alone.
            .route("/.well-known/jwks.json", get(keys))
            .route("/token", post(token))
            .route("/userinfo", get(information))
            .route("/user", get(plain_user))
            .route("/user/emails", get(plain_addresses))
            .with_state(shared.clone());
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
        Self { issuer, shared }
    }

    pub fn behave(&self, behaviour: Behaviour) {
        self.shared.behaviour.send_replace(behaviour);
    }

    /// What the person does at `/authorize`.  The answer is the address the
    /// browser goes on to, without its origin.
    pub fn approve(&self, address: &str, person: &str) -> String {
        let url = Url::parse(address).expect("an address");
        assert_eq!(
            url.origin().ascii_serialization(),
            self.issuer,
            "sent somewhere else"
        );
        assert_eq!(url.path(), "/authorize");
        let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["client_id"], "agentuplink");
        assert_eq!(query["code_challenge_method"], "S256");
        let code = Uuid::new_v4().to_string();
        let back = Url::parse(&query["redirect_uri"]).expect("a redirect address");
        let state = query["state"].clone();
        self.shared.codes.send_modify(|codes| {
            codes.insert(
                code.clone(),
                Given {
                    person: person.to_owned(),
                    query,
                },
            );
        });
        format!("{}?code={code}&state={state}", back.path())
    }

    /// A token as Clerk signs them.
    pub fn clerk_token(&self, typ: &str, claims: &Value) -> String {
        let now = Utc::now().timestamp();
        let claims = altered(
            json!({ "iss": self.issuer, "iat": now, "exp": now + 60 }),
            claims,
        );
        sign(&self.shared.keys, "RS256", typ, &claims)
    }
}

type Provided = State<Arc<Shared>>;

async fn discovery(State(shared): Provided) -> Json<Value> {
    let issuer = &shared.issuer;
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
    }))
}

async fn keys(State(shared): Provided) -> Json<Value> {
    let Keys { rsa, ec, ed } = &shared.keys;
    let public = rsa.public_key();
    let point = ec.public_key().as_ref();
    Json(json!({ "keys": [
        { "kty": "RSA", "kid": "RS256", "use": "sig", "alg": "RS256",
          "n": base64url(public.modulus().big_endian_without_leading_zero()),
          "e": base64url(public.exponent().big_endian_without_leading_zero()) },
        // Not every provider names a key's algorithm.
        { "kty": "EC", "kid": "ES256", "crv": "P-256",
          "x": base64url(&point[1..33]), "y": base64url(&point[33..65]) },
        { "kty": "OKP", "kid": "EdDSA", "use": "sig", "crv": "Ed25519",
          "x": base64url(ed.public_key().as_ref()) },
        // One this relay cannot use does not spoil the others.
        { "kty": "future", "kid": "future" },
    ] }))
}

async fn token(
    State(shared): Provided,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let refused =
        |error: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response();
    let expected = format!("Basic {}", STANDARD.encode("agentuplink:s3cret"));
    if headers
        .get(header::AUTHORIZATION)
        .is_none_or(|value| value.as_bytes() != expected.as_bytes())
    {
        return refused("invalid_client");
    }
    let mut given = None;
    shared
        .codes
        .send_modify(|codes| given = codes.remove(&form["code"]));
    let Some(given) = given else {
        return refused("invalid_grant");
    };
    if base64url(&sha256(form["code_verifier"].as_bytes())) != given.query["code_challenge"]
        || form["redirect_uri"] != given.query["redirect_uri"]
    {
        return refused("invalid_grant");
    }
    let access_token = Uuid::new_v4().to_string();
    let now = Utc::now().timestamp();
    let behaviour = shared.behaviour.borrow().clone();
    let claims = json!({
        "iss": shared.issuer, "aud": "agentuplink", "sub": given.person,
        "iat": now, "exp": now + 60, "nonce": given.query.get("nonce"),
    });
    let algorithm = match behaviour.algorithm {
        "" => "RS256",
        algorithm => algorithm,
    };
    let id_token = sign(
        &shared.keys,
        algorithm,
        "JWT",
        &altered(claims, &behaviour.id_token),
    );
    shared.codes.send_modify(|codes| {
        codes.insert(access_token.clone(), given);
    });
    // As GitHub has it, `scope` is there and an ID token is not.
    Json(json!({
        "access_token": access_token, "token_type": "bearer", "id_token": id_token,
    }))
    .into_response()
}

fn person(shared: &Shared, headers: &HeaderMap) -> Option<String> {
    let token = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let codes = shared.codes.borrow();
    Some(codes.get(token.strip_prefix("Bearer ")?)?.person.clone())
}

async fn information(State(shared): Provided, headers: HeaderMap) -> Response {
    let Some(person) = person(&shared, &headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let subject = shared.behaviour.borrow().information_about;
    Json(json!({
        "sub": subject.unwrap_or(&person), "name": person,
        "email": format!("{person}@Example.test"),
        "email_verified": person != "mallory",
    }))
    .into_response()
}

/// A provider that knows OAuth 2.0 and nothing of OpenID.
async fn plain_user(State(shared): Provided, headers: HeaderMap) -> Response {
    let Some(person) = person(&shared, &headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    // Its ids are numbers, and it does not say whether an address is
    // verified.
    Json(json!({
        "id": person.len(), "login": person, "email": "someone@example.test",
    }))
    .into_response()
}

async fn plain_addresses(State(shared): Provided, headers: HeaderMap) -> Response {
    let Some(person) = person(&shared, &headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    Json(json!([
        { "email": "someone@example.test", "verified": false, "primary": false },
        { "email": format!("{person}@example.test"), "verified": true, "primary": true },
    ]))
    .into_response()
}
