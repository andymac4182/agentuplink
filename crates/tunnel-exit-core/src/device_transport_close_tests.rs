//! How the device classifies the relay's closes during the key proof.
//!
//! The rule: only the exact terminal close (`1008 DEVICE_PROOF_REJECTED`) is
//! a terminal credential error. Every other close during the exchange is a
//! retryable transport error.

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio_tungstenite::{
    accept_async,
    tungstenite::{
        Message,
        protocol::{CloseFrame, frame::coding::CloseCode},
    },
};
use tunnel_protocol::device_proof::{
    DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_CODE,
    DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_REASON, DEVICE_PROOF_INCOMPLETE_CLOSE_CODE,
    DEVICE_PROOF_INCOMPLETE_CLOSE_REASON, DEVICE_PROOF_REJECTED_CLOSE_CODE,
    DEVICE_PROOF_REJECTED_CLOSE_REASON, DeviceProofAccepted, DeviceProofChallenge,
    DeviceProofMessage, encode_device_proof_message,
};

use super::next_proof_message;
use crate::{ClientError, ClientWebSocket};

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
    crate::plain_test_socket(address).await.expect("connect")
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
        matches!(error, ClientError::RelayRefusedKeyProof),
        "{error:?}"
    );
    assert_eq!(error.code(), "CREDENTIAL_ERROR");
    assert!(!error.retryable());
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
        assert_eq!(error.code(), "TRANSPORT_ERROR", "{error:?}");
        assert!(error.retryable(), "{error:?}");
    }
}

#[tokio::test]
async fn the_not_current_close_carries_the_device_certificate_validity_scope() {
    let error = classified(Ending::Close(
        DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_CODE,
        DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_REASON,
    ))
    .await;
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
    assert_eq!(error.code(), "TRANSPORT_ERROR");
    assert!(error.retryable());
}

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

/// A key-proof transport with a freshly generated key. Its TLS configuration
/// is never used: the socket is already open.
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
        viewer_tls: None,
        viewer_tls_provider: None,
        client_auth_origin: None,
        gateway_origin: None,
        gateway_credential_callback: None,
        attachment_ticket_header: http::header::HeaderName::from_static("authorization"),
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
        tcp_start: Default::default(),
        gateway_credential_provider: None,
        gateway_credential_scope: None,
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
    let mut socket = crate::plain_test_socket(address).await.expect("connect");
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
        assert_eq!(error.code(), "TRANSPORT_ERROR", "{label}");
        assert!(error.retryable(), "{label}");
        let shown = error.to_string();
        assert!(shown.contains("key proof"), "{label}: {shown}");
        assert!(
            !shown.contains("Bad Gateway") && !shown.contains("WELCOME"),
            "{label}: {shown}"
        );
    }
}

/// M6-C895: the relay admits a device and ends its session before the data
/// socket is ready, as it does when its Redis was away. The device reported a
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
    assert_eq!(error.code(), "TRANSPORT_ERROR");
    assert!(error.retryable());
}
