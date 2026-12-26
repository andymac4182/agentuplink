//! How the device classifies the relay's closes during the key proof.
//!
//! The rule: only the exact terminal close (`1008 DEVICE_PROOF_REJECTED`) is
//! a terminal credential error.  Every other close during the exchange is a
//! retryable transport error, which the supervisor retries with its bounded
//! backoff (`TransportError` is `ReconnectClass::Retryable`; see the class
//! table in `supervisor.rs`).

use tokio::net::TcpListener;
use tokio_tungstenite::{
    accept_async, connect_async,
    tungstenite::protocol::{CloseFrame, frame::coding::CloseCode},
};
use tunnel_protocol::device_proof::{
    DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_CODE,
    DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_REASON, DEVICE_PROOF_INCOMPLETE_CLOSE_CODE,
    DEVICE_PROOF_INCOMPLETE_CLOSE_REASON, DEVICE_PROOF_REJECTED_CLOSE_CODE,
    DEVICE_PROOF_REJECTED_CLOSE_REASON,
};

use super::next_proof_message;
use crate::{
    ClientError, ClientWebSocket,
    credentials::CredentialError,
    supervisor::{Cause, SupervisorError, attempt_error},
};

/// How the stand-in relay ends the socket where the challenge belongs.
enum Ending {
    /// A control message, after which the socket stays open for a moment.
    Message(Box<tunnel_protocol::ControlMessage>),
    /// A close frame with this code and reason.
    Close(u16, &'static str),
    /// A close frame with no code or reason.
    BareClose,
    /// The TCP connection ends with no close frame.
    Drop,
}

/// A device socket whose relay ends it with `ending` during the key proof.
async fn socket_ended_with(ending: Ending) -> ClientWebSocket {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut socket = accept_async(stream).await.expect("upgrade");
        match ending {
            Ending::Close(code, reason) => {
                let _ = socket
                    .close(Some(CloseFrame {
                        code: CloseCode::from(code),
                        reason: reason.into(),
                    }))
                    .await;
            }
            Ending::BareClose => {
                let _ = socket.close(None).await;
            }
            Ending::Drop => {}
            Ending::Message(message) => {
                let bytes = crate::encode_control(&message).expect("control message");
                let text = String::from_utf8(bytes).expect("JSON");
                let _ = socket.send(Message::Text(text.into())).await;
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        }
    });
    let (socket, _) = connect_async(format!("ws://{address}/"))
        .await
        .expect("connect");
    #[cfg(feature = "masque")]
    return socket.into();
    #[cfg(not(feature = "masque"))]
    socket
}

async fn classified(ending: Ending) -> ClientError {
    let mut socket = socket_ended_with(ending).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        next_proof_message(&mut socket),
    )
    .await
    .expect("the close is observed")
    .expect_err("a close is not a proof message")
}

#[tokio::test]
async fn only_the_rejected_close_is_a_terminal_credential_error() {
    let error = classified(Ending::Close(
        DEVICE_PROOF_REJECTED_CLOSE_CODE,
        DEVICE_PROOF_REJECTED_CLOSE_REASON,
    ))
    .await;
    assert!(
        matches!(
            error,
            ClientError::Credential(CredentialError::RelayRefusedKeyProof)
        ),
        "{error:?}"
    );
    let error = SupervisorError::from_client(error);
    assert_eq!(error.cause, Cause::CredentialError);
    assert!(!error.retryable);
}

#[tokio::test]
async fn every_other_close_during_the_proof_is_a_retryable_transport_error() {
    for ending in [
        // The relay judged no proof: deadline, stream failure, not a proof.
        Ending::Close(
            DEVICE_PROOF_INCOMPLETE_CLOSE_CODE,
            DEVICE_PROOF_INCOMPLETE_CLOSE_REASON,
        ),
        // A reason this client has never heard of, under the same code.
        Ending::Close(1008, "SOME_LATER_REASON"),
        // The terminal reason under another code is not the terminal close.
        Ending::Close(1011, DEVICE_PROOF_REJECTED_CLOSE_REASON),
        Ending::Close(1013, "SOCKET_LIMIT"),
        Ending::BareClose,
        Ending::Drop,
    ] {
        let error = classified(ending).await;
        assert!(
            matches!(
                error,
                ClientError::Transport {
                    scope: "device key proof",
                    ..
                }
            ),
            "{error:?}"
        );
        let error = SupervisorError::from_client(error);
        assert_eq!(error.cause, Cause::TransportError, "{error:?}");
        assert!(error.retryable, "{error:?}");
    }
}

/// A profile whose device certificate is valid from `not_before` to
/// `not_after` (each a year, month and day).  The returned directory holds
/// the certificate file and must outlive the configuration's use.
fn profile_with_certificate(
    not_before: (i32, u8, u8),
    not_after: (i32, u8, u8),
) -> (tempfile::TempDir, crate::ConnectConfig) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("key");
    let mut params = rcgen::CertificateParams::default();
    params.not_before = rcgen::date_time_ymd(not_before.0, not_before.1, not_before.2);
    params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
    let certificate = params.self_signed(&key).expect("certificate");
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("device.pem");
    std::fs::write(&path, certificate.pem()).expect("write certificate");
    let mut config = crate::ConnectConfig::default();
    config.credentials.client_certificate = path;
    (directory, config)
}

/// 2026-01-01T00:00:00Z as unix seconds: "now" on this device's clock.
const NOW: i64 = 1_767_225_600;

/// The relay's "certificate not current" close is the key-proof profile's
/// `certificate_expired` alert: it carries the same transport scope, so the
/// supervisor's one rule for that scope decides in both profiles.  It is
/// retried while the certificate is not expired on this device's own clock
/// (the relay's clock differs, or the certificate is not valid yet), and it
/// is a terminal credential error once the certificate is expired here too.
#[tokio::test]
async fn the_not_current_close_is_retried_unless_the_certificate_is_expired_here() {
    let closed = || async {
        classified(Ending::Close(
            DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_CODE,
            DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_REASON,
        ))
        .await
    };
    let error = closed().await;
    assert!(
        matches!(
            error,
            ClientError::Transport {
                scope: crate::DEVICE_CERTIFICATE_NOT_CURRENT_SCOPE,
                ..
            }
        ),
        "{error:?}"
    );

    // Valid on this device's clock: the relay's clock differs.  Retry.
    let (_directory, config) = profile_with_certificate((2025, 1, 1), (2030, 1, 1));
    let decided = attempt_error(closed().await, &config, NOW);
    assert_eq!(decided.cause, Cause::TransportError, "{decided:?}");
    assert!(decided.retryable, "{decided:?}");
    assert!(
        decided.message.contains("valid on this host's clock"),
        "{decided:?}"
    );

    // Not valid yet on this clock either (an issuer clock ahead).  Retry.
    let (_directory, config) = profile_with_certificate((2027, 1, 1), (2030, 1, 1));
    let decided = attempt_error(closed().await, &config, NOW);
    assert_eq!(decided.cause, Cause::TransportError, "{decided:?}");
    assert!(decided.retryable, "{decided:?}");

    // Expired on this clock too: no retry fixes that.
    let (_directory, config) = profile_with_certificate((2020, 1, 1), (2025, 1, 1));
    let decided = attempt_error(closed().await, &config, NOW);
    assert_eq!(decided.cause, Cause::CredentialError, "{decided:?}");
    assert!(!decided.retryable, "{decided:?}");

    // The terminal rejection is not softened by a valid certificate.
    let (_directory, config) = profile_with_certificate((2025, 1, 1), (2030, 1, 1));
    let rejected = classified(Ending::Close(
        DEVICE_PROOF_REJECTED_CLOSE_CODE,
        DEVICE_PROOF_REJECTED_CLOSE_REASON,
    ))
    .await;
    let decided = attempt_error(rejected, &config, NOW);
    assert_eq!(decided.cause, Cause::CredentialError, "{decided:?}");
    assert!(!decided.retryable, "{decided:?}");
}

// ---------------------------------------------------------------------
// Review round 2, item 3: frames that are not the key proof's.
//
// A connection that reached something other than this relay -- another
// backend during a rolling deploy, a proxy that upgrades anything -- sends
// whatever it sends where the challenge or the acceptance belongs.  None of
// that is a statement about this device, so none of it is terminal: only
// the relay's `DEVICE_PROOF_REJECTED` close is.

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use tunnel_protocol::device_proof::{
    DeviceProofAccepted, DeviceProofChallenge, DeviceProofMessage, encode_device_proof_message,
};

/// What the stand-in relay says during the exchange.
enum Script {
    /// One frame where the challenge belongs.
    First(Message),
    /// A well-formed challenge, then -- once the proof has arrived -- this.
    AfterProof(Box<dyn Fn(&str) -> Message + Send>),
}

fn proof_text(message: &DeviceProofMessage) -> Message {
    let bytes = encode_device_proof_message(message).expect("encode");
    Message::Text(String::from_utf8(bytes).expect("JSON").into())
}

fn challenge() -> Message {
    proof_text(&DeviceProofMessage::DeviceProofChallenge(
        DeviceProofChallenge::new("challenge-1", &[7; 32]),
    ))
}

fn accepted(reply_to: &str) -> Message {
    proof_text(&DeviceProofMessage::DeviceProofAccepted(
        DeviceProofAccepted {
            message_id: "accepted-1".to_owned(),
            reply_to: reply_to.to_owned(),
        },
    ))
}

/// A key-proof transport with a freshly generated key.  Its TLS
/// configuration is never used: the socket is already open.
fn key_proof_transport() -> super::DeviceTransport {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("key");
    let der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    super::DeviceTransport {
        tls: std::sync::Arc::new(tls),
        key_proof: Some(std::sync::Arc::new(super::KeyProofIdentity {
            connector_id: "00000000-0000-4000-8000-000000000001".to_owned(),
            relay_hostname: "relay.example.test".to_owned(),
            chain: vec![vec![0x30, 0x00]],
            signer: tunnel_transport::KeyProofSigner::new(&der).expect("signer"),
        })),
        proxy: None,
        transport: crate::ConnectionTransport::WebSocket,
        #[cfg(feature = "masque")]
        masque_windows: tunnel_masque::WindowProfile::Standard,
        #[cfg(feature = "masque")]
        masque_congestion: Default::default(),
        auto_selected: std::sync::Arc::new(std::sync::OnceLock::new()),
        tcp_congestion: Default::default(),
        #[cfg(feature = "masque")]
        follow_network: false,
    }
}

/// Run the device's side of the key proof against `script`.
async fn proved(script: Script) -> Result<(), ClientError> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut socket = accept_async(stream).await.expect("upgrade");
        match script {
            Script::First(frame) => {
                let _ = socket.send(frame).await;
            }
            Script::AfterProof(answer) => {
                let _ = socket.send(challenge()).await;
                let Some(Ok(Message::Text(proof))) = socket.next().await else {
                    return;
                };
                let proof: serde_json::Value = serde_json::from_str(&proof).expect("proof JSON");
                let id = proof["message_id"].as_str().expect("proof id").to_owned();
                let _ = socket.send(answer(&id)).await;
            }
        }
        // Stay open: the device must not be waiting for a close.
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    });
    let (socket, _) = connect_async(format!("ws://{address}/"))
        .await
        .expect("connect");
    #[cfg(feature = "masque")]
    let mut socket: ClientWebSocket = socket.into();
    #[cfg(not(feature = "masque"))]
    let mut socket = socket;
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        key_proof_transport().prove(
            &mut socket,
            crate::CONTROL_SUBPROTOCOL,
            None,
            &tokio_util::sync::CancellationToken::new(),
        ),
    )
    .await
    .expect("the exchange ends without waiting for its deadline")
}

#[tokio::test]
async fn the_stand_in_completes_a_well_formed_key_proof() {
    // The control: the same stand-in, answering as the relay does.
    proved(Script::AfterProof(Box::new(accepted)))
        .await
        .expect("accepted");
}

#[tokio::test]
async fn a_frame_that_is_not_the_key_proof_is_a_retryable_transport_error() {
    let cases: Vec<(&str, Script)> = vec![
        (
            "an acceptance where the challenge belongs",
            Script::First(accepted("nothing")),
        ),
        (
            "a binary frame",
            Script::First(Message::Binary(b"not this relay".to_vec().into())),
        ),
        (
            "text that is not a key proof message",
            Script::First(Message::Text(r#"{"type":"WELCOME"}"#.into())),
        ),
        (
            "text that is not JSON",
            Script::First(Message::Text("<html>502 Bad Gateway</html>".into())),
        ),
        (
            "a challenge whose nonce is not one",
            Script::First(Message::Text(
                r#"{"type":"DEVICE_PROOF_CHALLENGE","message_id":"c","nonce":"zz"}"#.into(),
            )),
        ),
        (
            "an acceptance of another proof",
            Script::AfterProof(Box::new(|_| accepted("another-socket's-proof"))),
        ),
        (
            "a second challenge where the acceptance belongs",
            Script::AfterProof(Box::new(|_| challenge())),
        ),
        (
            "a binary frame where the acceptance belongs",
            Script::AfterProof(Box::new(|_| Message::Binary(vec![1, 2, 3].into()))),
        ),
    ];
    for (label, script) in cases {
        let error = proved(script).await.expect_err(label);
        assert!(
            matches!(
                error,
                ClientError::Transport {
                    scope: crate::DEVICE_KEY_PROOF_UNEXPECTED_SCOPE,
                    ..
                }
            ),
            "{label}: {error:?}"
        );
        assert!(error.retryable(), "{label}");
        // The host is told what happened, in this crate's words only.
        let shown = error.to_string();
        assert!(shown.contains("key proof"), "{label}: {shown}");
        assert!(
            !shown.contains("Bad Gateway") && !shown.contains("WELCOME"),
            "{label}: {shown}"
        );
        let error = SupervisorError::from_client(error);
        assert_eq!(error.cause, Cause::TransportError, "{label}");
        assert!(error.retryable, "{label}");
    }
}

/// M6-C895: the relay admits a device and ends its session before the data
/// socket is ready, as it does when its Redis was away.  The device reported a
/// protocol violation and stayed away for good.
#[tokio::test]
async fn a_session_that_ends_before_it_is_ready_is_a_retryable_transport_error() {
    let rejected = tunnel_protocol::Rejected::new(
        "closing".to_owned(),
        "welcome".to_owned(),
        "session".to_owned(),
        1,
        1,
        "session".to_owned(),
        "AUTHORITY_UNAVAILABLE".to_owned(),
        "device session closed".to_owned(),
    );
    let rejected = tunnel_protocol::ControlMessage::Rejected(rejected);
    let mut socket = socket_ended_with(Ending::Message(Box::new(rejected))).await;
    let cancellation = tokio_util::sync::CancellationToken::new();
    let error = crate::receive_data_ready(&mut socket, &cancellation)
        .await
        .expect_err("the session ended");
    assert!(matches!(error, ClientError::Transport { .. }), "{error:?}");
    let error = SupervisorError::from_client(error);
    assert_eq!(error.cause, Cause::TransportError);
    assert!(error.retryable);
}
