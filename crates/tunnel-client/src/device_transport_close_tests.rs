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
    DEVICE_PROOF_INCOMPLETE_CLOSE_CODE, DEVICE_PROOF_INCOMPLETE_CLOSE_REASON,
    DEVICE_PROOF_REJECTED_CLOSE_CODE, DEVICE_PROOF_REJECTED_CLOSE_REASON,
};

use super::next_proof_message;
use crate::{
    ClientError, ClientWebSocket,
    credentials::CredentialError,
    supervisor::{Cause, SupervisorError},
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
