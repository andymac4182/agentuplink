//! A synthetic authorization server for the embedded mount. These handlers
//! belong to the test host, outside the relay's routes.
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{Form, Json, Router, http::StatusCode, routing::post};
use serde_json::json;
use tunnel_exit_node::oauth::{
    AccessTokenProvider, AuthError, DeviceCodeClient, DeviceCodeSession,
};

type Fields = HashMap<String, String>;

pub(super) fn issuer() -> Router {
    let polls = Arc::new(AtomicUsize::new(0));
    Router::new()
        .route("/issuer/start", post(|Form(fields): Form<Fields>| async move {
            assert_eq!(fields["client_id"], "local-client");
            assert_eq!(fields["audience"], "service audience");
            assert_eq!(fields["scope"], "offline_access http:invoke");
            assert_eq!(fields.len(), 3);
            Json(json!({
                "user_code": "ABCD-EFGH",
                "device_code": "private-device-code",
                "verification_uri": "https://issuer.example.test/check",
                "expires_in": 60,
                "interval": 1
            }))
        }))
        .route("/issuer/exchange", post(move |Form(fields): Form<Fields>| {
            let polls = polls.clone();
            async move {
                assert_eq!(fields["client_id"], "local-client");
                assert_eq!(fields.len(), 3);
                if fields["grant_type"] == "refresh_token" {
                    return match fields["refresh_token"].as_str() {
                        "refresh-one" => (StatusCode::OK, Json(json!({
                            "access_token": super::CALLER_TOKEN, "token_type": "Bearer",
                            "expires_in": 300, "refresh_token": "refresh-two"
                        }))),
                        _ => (StatusCode::BAD_REQUEST, Json(json!({"error":"invalid_grant"}))),
                    };
                }
                assert_eq!(fields["grant_type"], "urn:ietf:params:oauth:grant-type:device_code");
                assert_eq!(fields["device_code"], "private-device-code");
                match polls.fetch_add(1, Ordering::SeqCst) {
                    0 => (StatusCode::BAD_REQUEST, Json(json!({"error":"authorization_pending"}))),
                    1 => (StatusCode::BAD_REQUEST, Json(json!({"error":"slow_down"}))),
                    2 => (StatusCode::OK, Json(json!({
                        "access_token":"first-token", "token_type":"bearer",
                        "expires_in": 300, "refresh_token":"refresh-one", "scope":"http:invoke"
                    }))),
                    _ => panic!("unexpected polling after success"),
                }
            }
        }))
        .route("/issuer/denied", post(|| async {
            (StatusCode::BAD_REQUEST, Json(json!({
                "error": "access_denied", "error_description": "untrusted text"
            })))
        }))
        .route("/issuer/redirect", post(|| async {
            axum::response::Redirect::temporary("/issuer/start")
        }))
}

pub(super) async fn sign_in(origin: &str, tls: Arc<rustls::ClientConfig>) -> DeviceCodeSession {
    let configured = |start: &str, token: &str| {
        DeviceCodeClient::with_tls(
            &format!("{origin}/issuer/{start}"),
            &format!("{origin}/issuer/{token}"),
            "local-client",
            tls.clone(),
        )
        .unwrap()
        .with_scope("offline_access http:invoke")
        .unwrap()
        .with_audience("service audience")
        .unwrap()
    };
    let redirected = configured("redirect", "exchange")
        .authorize(|_| panic!("redirect followed"))
        .await;
    assert_eq!(redirected.unwrap_err(), AuthError::InvalidResponse);
    let refused = configured("start", "denied").authorize(|_| {}).await;
    assert_eq!(refused.unwrap_err(), AuthError::Denied);
    let before = Instant::now();
    let mut session = configured("start", "exchange")
        .sign_in(origin, |prompt| {
            assert_eq!(prompt.user_code, "ABCD-EFGH");
            assert_eq!(prompt.verification_uri_complete, prompt.verification_uri);
            assert!(!format!("{prompt:?}").contains("ABCD"));
        })
        .await
        .expect("device authorization");
    assert!(
        before.elapsed() >= Duration::from_secs(8),
        "poll at 1, 2 and 8 seconds"
    );
    assert_eq!(
        session
            .access_token("https://other.example.test", false)
            .await
            .unwrap_err(),
        AuthError::WrongOrigin
    );
    assert_eq!(
        session.access_token(origin, false).await.unwrap().expose(),
        "first-token"
    );
    session
}

pub(super) async fn invalid_grant(origin: &str, mut session: DeviceCodeSession) {
    assert_eq!(
        session.grant().refresh.as_ref().unwrap().as_str(),
        "refresh-two"
    );
    assert_eq!(session.grant().scope.as_deref(), Some("http:invoke"));
    assert_eq!(
        session.access_token(origin, true).await.unwrap_err(),
        AuthError::SignedOut
    );
    assert!(session.grant().refresh.is_none());
    assert_eq!(
        session.access_token(origin, false).await.unwrap_err(),
        AuthError::SignedOut
    );
}
