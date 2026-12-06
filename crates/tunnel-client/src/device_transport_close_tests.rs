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
        }
    });
    let (socket, _) = connect_async(format!("ws://{address}/"))
        .await
        .expect("connect");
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
    let key = rcgen::KeyPair::generate().expect("key");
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
