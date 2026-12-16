use super::{MAX_SOURCES, REFRESH, parse_documents, parse_jwks, refresh};
use crate::{OidcJwksSource, ServeConfig};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tunnel_catalog::{OidcConfig, OidcVerifier};

/// JWK `n` of a throwaway 2048-bit RSA key.  Only the public modulus is used.
const RSA_2048_MODULUS: &str = "wpzxK4YhVbeIGQkBFuC8Lwc5iX4NpKHeWN6c1zg6xBCJ2oDK-KD_Q19VR-_OeOcQvzeWHPnHM1c6Mg2vrBm-6obc5R4gNQd-CZz9H4QS6SUQ-S2rjWVzCWpx0SWIzS4Uw7_yu_qHsoUWQVBVZIBQ49AUBNLg6pCr-r6dwkxcr67-m5Jjw1-E9-Vq54tgGMzRocZWU79N75jXzLRzDOLbOJex-CrCcek2owQ-Cv5f61-5gacszQjnu8kjt2Zsmnr0PVzNcaBwvbt66qJLAnXLZghu6JmWEGoeGYpG7XjX9S_A8n_9pA58xDnrsxSNnlRTy3LQMUtlDcDCd0jLvBLw3w";
/// JWK `n` of a throwaway 1024-bit RSA key, rejected by the catalog.
const RSA_1024_MODULUS: &str = "0bud3ILQKZXasKMJB10Q-QJZ1O9Ru63NITg3Zt2opp9wK5I985oc65LYKTCmIKPkFGNSa7CZyTbUbqyKoaz8E0nGY0ZoZj8G301LpcSbCV3wE9bE_dVjqvdUqapSDIxzsiCFKojsDnDai1YQnxGnMGeQ8yaJhadKAC9QpMFRaxE";

fn jwks(keys: &[Value]) -> Vec<u8> {
    serde_json::to_vec(&json!({ "keys": keys })).expect("synthetic JWKS")
}

fn rsa_jwk(kid: &str, modulus: &str) -> Value {
    json!({
        "kid": kid,
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "n": modulus,
        "e": "AQAB"
    })
}

fn serve_toml(source_key: &str, source: &str) -> String {
    format!(
        r#"
oidc_issuer = "https://issuer.example.test/"
oidc_audience = ["agent-tunnel"]
{source_key} = {source}
redis_namespace = "synthetic-jwks-tests"
device_tls_client_ca = "synthetic-device-ca.pem"
"#
    )
}

#[test]
fn raw_toml_accepts_file_one_https_and_aliases() {
    let local: ServeConfig = toml::from_str(&serve_toml(
        "oidc_jwks_path",
        "\"synthetic-oidc-jwks.json\"",
    ))
    .expect("local JWKS source");
    assert!(
        local
            .oidc_jwks_path
            .resolve()
            .expect("local source shape")
            .is_none()
    );

    let one: ServeConfig = toml::from_str(&serve_toml(
        "oidc_jwks_path",
        "\"https://keys.example.test/.well-known/jwks.json\"",
    ))
    .expect("one HTTPS JWKS source");
    let one_urls = one
        .oidc_jwks_path
        .resolve()
        .expect("one URL shape")
        .expect("remote source");
    assert_eq!(one_urls.len(), 1);
    assert_eq!(one_urls[0].scheme_str(), Some("https"));

    let alias: ServeConfig = toml::from_str(&serve_toml(
        "jwks_path",
        "[\"https://one.example.test/jwks\", \"https://two.example.test/jwks\"]",
    ))
    .expect("jwks_path alias");
    assert_eq!(
        alias
            .oidc_jwks_path
            .resolve()
            .expect("alias URL shape")
            .expect("alias remote source")
            .len(),
        2
    );

    let legacy_alias: ServeConfig = toml::from_str(&serve_toml(
        "oidc_jwks_urls",
        "[\"https://one.example.test/jwks\"]",
    ))
    .expect("oidc_jwks_urls alias");
    assert!(legacy_alias.oidc_jwks_path.resolve().is_ok());
}

#[test]
fn remote_url_source_is_bounded_distinct_and_https_only() {
    let urls = (0..MAX_SOURCES)
        .map(|index| format!("https://keys-{index}.example.test/jwks"))
        .collect::<Vec<_>>();
    let source = OidcJwksSource::Urls(urls.clone());
    assert_eq!(
        source.resolve().expect("maximum URL list").unwrap().len(),
        MAX_SOURCES
    );

    let too_many = OidcJwksSource::Urls(
        (0..=MAX_SOURCES)
            .map(|index| format!("https://keys-{index}.example.test/jwks"))
            .collect(),
    );
    assert!(too_many.resolve().is_err());

    let duplicate = OidcJwksSource::Urls(vec![urls[0].clone(), urls[0].clone()]);
    assert!(duplicate.resolve().is_err());

    for source in [
        OidcJwksSource::Urls(vec!["http://keys.example.test/jwks".to_owned()]),
        OidcJwksSource::One(PathBuf::from("https://localhost/jwks")),
        OidcJwksSource::One(PathBuf::from("https://keys.example.test/jwks?query")),
        OidcJwksSource::One(PathBuf::from("https://keys.example.test/jwks#fragment")),
    ] {
        assert!(source.resolve().is_err(), "invalid URL source was accepted");
    }
}

#[test]
fn remote_documents_merge_identical_keys_but_reject_conflicts() {
    let first = jwks(&[rsa_jwk("shared", RSA_2048_MODULUS)]);
    let second = jwks(&[
        rsa_jwk("shared", RSA_2048_MODULUS),
        rsa_jwk("next", RSA_2048_MODULUS),
    ]);
    let merged = parse_documents(&[first, second], true).expect("identical remote key");
    assert_eq!(merged.len(), 2);

    let conflict = [
        jwks(&[rsa_jwk("shared", RSA_2048_MODULUS)]),
        jwks(&[rsa_jwk("shared", RSA_1024_MODULUS)]),
    ];
    assert!(parse_documents(&conflict, true).is_err());

    let local_duplicate = jwks(&[
        rsa_jwk("shared", RSA_2048_MODULUS),
        rsa_jwk("shared", RSA_2048_MODULUS),
    ]);
    assert!(parse_jwks(&local_duplicate).is_err());
}

#[test]
fn remote_policy_uses_sig_and_verify_and_ignores_mixed_algorithms() {
    let accepted = rsa_jwk("accepted", RSA_2048_MODULUS);
    let ignored_use = json!({
        "kid": "encryption",
        "kty": "RSA",
        "alg": "RS256",
        "use": "enc",
        "n": RSA_2048_MODULUS,
        "e": "AQAB"
    });
    let ignored_ops = json!({
        "kid": "signing-only",
        "kty": "RSA",
        "alg": "RS256",
        "key_ops": ["sign"],
        "n": RSA_2048_MODULUS,
        "e": "AQAB"
    });
    let ignored_algorithm = json!({
        "kid": "ec",
        "kty": "EC",
        "alg": "ES256",
        "crv": "P-256",
        "x": "AA",
        "y": "AA"
    });
    let document = jwks(&[
        accepted,
        ignored_use.clone(),
        ignored_ops,
        ignored_algorithm,
    ]);
    assert_eq!(
        parse_documents(std::slice::from_ref(&document), true)
            .unwrap()
            .len(),
        1
    );
    assert!(parse_jwks(&document).is_err());

    let verify_ops = json!({
        "kid": "verify",
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "key_ops": ["verify"],
        "n": RSA_2048_MODULUS,
        "e": "AQAB"
    });
    assert_eq!(parse_jwks(&jwks(&[verify_ops])).unwrap().len(), 1);

    let only_ignored = jwks(&[ignored_use]);
    assert!(parse_documents(&[only_ignored], true).is_err());
}

#[test]
fn private_jwk_material_is_rejected_before_remote_filtering() {
    let private = json!({
        "kid": "private",
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "n": RSA_2048_MODULUS,
        "e": "AQAB",
        "d": "synthetic-private-component"
    });
    assert!(parse_documents(&[jwks(&[private])], true).is_err());

    let octet = json!({
        "kid": "octet",
        "kty": "oct",
        "alg": "HS256",
        "k": "synthetic-private-secret"
    });
    assert!(parse_documents(&[jwks(&[octet])], true).is_err());
}

#[tokio::test(start_paused = true)]
async fn refresh_waits_for_interval_on_failure_has_no_token_trigger_and_stops() {
    let keys = parse_jwks(&jwks(&[rsa_jwk("bootstrap", RSA_2048_MODULUS)])).expect("bootstrap key");
    let config = OidcConfig::new(
        "https://issuer.example.test/",
        ["agent-tunnel".to_owned()],
        keys,
    )
    .expect("OIDC policy");
    let (verifier, publisher) = OidcVerifier::new_refreshable(config, Duration::from_secs(900))
        .expect("refreshable verifier");

    let loads = Arc::new(AtomicUsize::new(0));
    let refresh_loads = Arc::clone(&loads);
    let task = tokio::spawn(refresh(publisher, move || {
        let refresh_loads = Arc::clone(&refresh_loads);
        async move {
            refresh_loads.fetch_add(1, Ordering::SeqCst);
            Err::<Vec<_>, crate::startup::StartupError>("synthetic refresh failure".into())
        }
    }));

    tokio::task::yield_now().await;
    assert!(verifier.validate_token("synthetic-not-a-token").is_err());
    assert_eq!(loads.load(Ordering::SeqCst), 0);

    tokio::time::advance(REFRESH - Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(loads.load(Ordering::SeqCst), 0);

    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(loads.load(Ordering::SeqCst), 1);

    // A failed update neither retries in a tight loop nor extends the
    // installed snapshot.  Dropping the last verifier wakes the refresh task.
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(loads.load(Ordering::SeqCst), 1);
    drop(verifier);
    tokio::task::yield_now().await;
    assert!(
        task.is_finished(),
        "refresh task did not observe verifier drop"
    );
    task.await.expect("refresh task");
}
