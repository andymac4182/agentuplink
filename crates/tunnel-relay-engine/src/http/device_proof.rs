//! Key proof in protocol on the device routes (task row E1-04).
//!
//! When TLS is terminated before the relay, a device socket arrives with no
//! TLS identity.  Under the `+keyproof` subprotocols, and only when the relay
//! was configured for it, the relay accepts the upgrade, sends a single-use
//! nonce and requires the device's certificate chain and a signature over the
//! transcript defined in `tunnel_protocol::device_proof`.  A verified proof
//! is answered `DEVICE_PROOF_ACCEPTED` and yields the same [`TlsIdentity`]
//! the mTLS listener extracts; the socket then continues on the unchanged
//! control or data path.  A proof refused on its merits is answered with the
//! terminal typed close; a socket that never produced a proof to judge is
//! answered with a non-terminal one (see [`ProofRefusal::close`]).
//!
//! The relay verifies against its own view of every signed field: the nonce
//! it generated for this socket, a hostname from its configuration, the role
//! of the route that was upgraded, its protocol major and the ticket the
//! upgrade carried.  The proof message's copies of those fields select
//! nothing; they are compared, and the signature is checked over the relay's
//! values.

use std::{sync::Arc, time::SystemTime};

use axum::extract::ws::{CloseFrame, Message, WebSocket};
use futures_util::StreamExt;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout_at,
};
use tunnel_protocol::device_proof::{
    DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_CODE,
    DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_REASON, DEVICE_PROOF_INCOMPLETE_CLOSE_CODE,
    DEVICE_PROOF_INCOMPLETE_CLOSE_REASON, DEVICE_PROOF_NONCE_BYTES,
    DEVICE_PROOF_REJECTED_CLOSE_CODE, DEVICE_PROOF_REJECTED_CLOSE_REASON,
    DEVICE_PROOF_SOCKET_LIMIT_CLOSE_CODE, DEVICE_PROOF_SOCKET_LIMIT_CLOSE_REASON,
    DEVICE_PROOF_TIMEOUT, DeviceProof, DeviceProofAccepted, DeviceProofChallenge,
    DeviceProofMessage, DeviceProofRole, DeviceProofTranscript, decode_device_proof_message,
    encode_device_proof_message, normalize_relay_hostname,
};
use tunnel_transport::{KeyProofError, KeyProofVerifier, TlsIdentity};
use uuid::Uuid;

use crate::actor::scheduled_rotations_preparing;

/// The device identity a trusted embedded host requires a socket to prove.
/// This is request-scoped policy, not identity: the socket still has to
/// complete a fresh key proof against the configured device CA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ExpectedDeviceId(pub(crate) Uuid);

/// How many device sockets one relay holds in their key proof at once: the
/// budget for sockets that have been upgraded and have not yet proved a key.
///
/// It is separate from the device socket permits (`2 * max_devices`), which
/// a key-proof socket takes only after its proof verifies.  Before a proof
/// there is no identity to bound by, so without a budget of its own anyone
/// who can reach the relay could hold every device socket permit with
/// sockets that offer `+keyproof` and then say nothing, and every real
/// device would be refused `429 SOCKET_LIMIT`.  (The mTLS listener has no
/// such state: a client certificate is verified before a request exists.)
///
/// This is the least number.  `pending_device_proofs` raises it with the
/// data replacements a large relay prepares at once, because each of those
/// dials a socket that owes a proof:
///
/// * what it bounds is unauthenticated memory and tasks: each socket holds at
///   most one buffered message up to its socket's read limit;
/// * an honest proof occupies a slot for one round trip and one signature
///   check (milliseconds to a network round trip), so 32 slots admit
///   hundreds of proofs per second, and a device refused for want of a slot
///   retries with backoff, as for any `429 SOCKET_LIMIT`;
/// * a silent socket holds its slot for at most [`DEVICE_PROOF_TIMEOUT`] plus
///   the bounded sends around it.
///
/// What it does not do: tell honest sockets from hostile ones.  Someone who
/// keeps 32 silent sockets open still delays key-proof upgrades (they are
/// refused `429` and retried) until the deadline frees slots; limiting
/// connections per source is the terminating load balancer's or the host
/// server's job, since only they see the source.  It no longer costs any
/// attached or mTLS device anything, and it cannot hold device capacity.
pub const MAX_PENDING_DEVICE_PROOFS: usize = 32;

/// Extra data-socket headroom per ingress pool while an authenticated
/// replacement drains. The actor admits at most one candidate per session;
/// this relay-wide headroom is [`scheduled_rotations_preparing`], so a
/// skewed ingress cannot turn the per-device third-socket allowance into an
/// unbounded process-wide exception. Initial data may consume the same
/// headroom because HTTP sees only an opaque ticket; the actor remains the
/// authority for ticket kind, session pairing and candidate state.
pub(super) fn device_socket_pool(max_devices: usize) -> Arc<Semaphore> {
    Arc::new(Semaphore::new(
        max_devices
            .saturating_mul(2)
            .saturating_add(scheduled_rotations_preparing(max_devices)),
    ))
}

/// How many device sockets a relay for `max_devices` holds in their key proof
/// at once: two for each data replacement it prepares at once, so that half
/// are left for devices that connect, and [`MAX_PENDING_DEVICE_PROOFS`] at
/// least.
pub(crate) fn pending_device_proofs(max_devices: usize) -> usize {
    MAX_PENDING_DEVICE_PROOFS.max(2 * scheduled_rotations_preparing(max_devices))
}

/// Largest number of relay hostnames a key-proof configuration may name.
pub const MAX_KEY_PROOF_HOSTNAMES: usize = 16;

/// Enables key proof in protocol on a relay's device routes.
///
/// It holds the device certificate authority the proofs must chain to (the
/// bundle an mTLS device listener is given as its client CA) and the public
/// hostnames devices dial this deployment by.  A relay without this value
/// accepts device sockets only with a TLS identity.
#[derive(Clone, Debug)]
pub struct DeviceKeyProofConfig {
    verifier: Arc<KeyProofVerifier>,
    relay_hostnames: Arc<[String]>,
}

/// The key-proof profile as one device router runs it: the configuration
/// and that router's budget of sockets still in their proof
/// ([`pending_device_proofs`]).
#[derive(Clone, Debug)]
pub(crate) struct DeviceKeyProof {
    config: DeviceKeyProofConfig,
    pending: Arc<Semaphore>,
    /// One aggregate pool for all key-proof device sockets. It includes the
    /// steady-state capacity plus the bounded data overlap headroom. Control
    /// proofs acquire through [`try_device_socket_permit`] so the last `overlap`
    /// permits remain available to data proofs at a skewed ingress.
    admission: Arc<Semaphore>,
    /// Of those, how many only data sockets may take.
    overlap: usize,
}

impl DeviceKeyProof {
    pub(crate) fn new(config: DeviceKeyProofConfig, max_devices: usize) -> Self {
        Self {
            config,
            pending: Arc::new(Semaphore::new(pending_device_proofs(max_devices))),
            admission: device_socket_pool(max_devices),
            overlap: scheduled_rotations_preparing(max_devices),
        }
    }

    /// Reserve one pending-proof slot for a socket about to be upgraded, or
    /// `None` when the budget is spent.  Never waits.
    pub(crate) fn try_begin(&self) -> Option<PendingProof> {
        let permit = self.pending.clone().try_acquire_owned().ok()?;
        Some(PendingProof {
            config: self.config.clone(),
            admission: Arc::clone(&self.admission),
            overlap: self.overlap,
            _permit: permit,
        })
    }
}

/// One socket's slot in the pending-proof budget.  The slot is released
/// when this value is dropped: when [`Self::prove`] returns, whatever the
/// outcome, or when an upgrade that never completes drops its handler.
pub(crate) struct PendingProof {
    config: DeviceKeyProofConfig,
    admission: Arc<Semaphore>,
    overlap: usize,
    _permit: OwnedSemaphorePermit,
}

impl PendingProof {
    /// Run the exchange on the freshly upgraded `socket`.
    ///
    /// A device socket permit is taken from the aggregate key-proof pool only
    /// once the proof has verified, and before `DEVICE_PROOF_ACCEPTED` is
    /// sent, so the device never hears "accepted" on a socket the relay has
    /// no room for. The aggregate has `2 * max_devices` permits and the overlap
    /// headroom. Data
    /// proofs may consume the headroom (an initial attachment and
    /// a candidate are indistinguishable at this HTTP boundary); controls
    /// reserve the headroom and one permit atomically and keep one.
    /// Returns the proven identity and that permit; on any refusal the
    /// socket has been answered with its typed close and the caller drops
    /// it.  The pending slot is released on return either way.
    pub(crate) async fn prove(
        self,
        socket: &mut WebSocket,
        role: DeviceProofRole,
        attachment_ticket: Option<&str>,
        viewer: Option<&TlsIdentity>,
        expected_device: Option<ExpectedDeviceId>,
    ) -> Option<(TlsIdentity, OwnedSemaphorePermit)> {
        prove_device(
            socket,
            &self.config,
            role,
            attachment_ticket,
            viewer,
            expected_device,
            (&self.admission, self.overlap),
        )
        .await
    }
}

/// Why a [`DeviceKeyProofConfig`] could not be built.
#[derive(Debug)]
pub enum DeviceKeyProofConfigError {
    /// The device certificate authority bundle was refused.
    Authority(String),
    /// No hostname, too many, or one that is not a plain host name.
    Hostnames,
}

impl std::fmt::Display for DeviceKeyProofConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authority(error) => {
                write!(formatter, "device certificate authority refused: {error}")
            }
            Self::Hostnames => write!(
                formatter,
                "key proof needs 1..={MAX_KEY_PROOF_HOSTNAMES} relay hostnames, each a host name without a port"
            ),
        }
    }
}

impl std::error::Error for DeviceKeyProofConfigError {}

impl DeviceKeyProofConfig {
    /// Build the configuration from the device CA bundle and the hostnames
    /// devices use for this deployment.  Hostnames are normalized (ASCII
    /// lower-case, no trailing dot) and must not carry a port.
    pub fn new<I, S>(
        device_ca_pem: &[u8],
        relay_hostnames: I,
    ) -> Result<Self, DeviceKeyProofConfigError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let verifier = KeyProofVerifier::from_ml_dsa_65_client_ca_pem(device_ca_pem)
            .map_err(|error| DeviceKeyProofConfigError::Authority(error.to_string()))?;
        let mut hostnames = Vec::new();
        for hostname in relay_hostnames {
            let hostname = normalize_relay_hostname(hostname.as_ref())
                .ok_or(DeviceKeyProofConfigError::Hostnames)?;
            if !hostnames.contains(&hostname) {
                hostnames.push(hostname);
            }
        }
        if hostnames.is_empty() || hostnames.len() > MAX_KEY_PROOF_HOSTNAMES {
            return Err(DeviceKeyProofConfigError::Hostnames);
        }
        Ok(Self {
            verifier: Arc::new(verifier),
            relay_hostnames: hostnames.into(),
        })
    }

    /// The normalized hostnames a proof may be bound to.
    #[must_use]
    pub fn relay_hostnames(&self) -> &[String] {
        &self.relay_hostnames
    }
}

/// Why a key proof socket was closed without an identity.  Each maps to one
/// fixed log label and to one typed close.
///
/// Only a `DEVICE_PROOF` the relay received and refused on its merits gets
/// the terminal `DEVICE_PROOF_REJECTED`.  The first four causes judged no
/// proof at all, so they get the non-terminal `DEVICE_PROOF_INCOMPLETE`: a
/// device whose link stalled between challenge and proof must reconnect, not
/// be told its credentials are bad.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProofRefusal {
    /// No proof arrived inside the deadline.
    NoProof,
    /// The device closed the socket, or it ended, before a proof.
    PeerClosed,
    /// The socket failed before a proof (including a frame over the limit).
    StreamError,
    /// A frame arrived that is not a bounded, well-formed `DEVICE_PROOF`.
    NotAProof,
    /// A `DEVICE_PROOF` whose chain or signature field does not decode.
    Malformed,
    /// It did not answer this socket's challenge.
    WrongChallenge,
    /// It was made for the other socket role.
    WrongRole,
    /// It named another protocol major.
    WrongProtocol,
    /// It was bound to a hostname this relay is not configured for.
    WrongHostname,
    /// The chain is expired or not yet valid on this relay's clock.
    CertificateNotCurrent,
    /// The chain, device role or signature did not verify.
    Unverified,
    /// The certificate's device is not the one the proof named.
    DeviceMismatch,
    /// The proof verified, but every device socket permit is in use.
    SocketLimit,
}

impl ProofRefusal {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::NoProof => "proof_not_received",
            Self::PeerClosed => "proof_peer_closed",
            Self::StreamError => "proof_stream_error",
            Self::NotAProof => "proof_not_a_proof_message",
            Self::Malformed => "proof_malformed",
            Self::WrongChallenge => "proof_wrong_challenge",
            Self::WrongRole => "proof_wrong_role",
            Self::WrongProtocol => "proof_wrong_protocol",
            Self::WrongHostname => "proof_wrong_hostname",
            Self::CertificateNotCurrent => "proof_certificate_not_current",
            Self::Unverified => "proof_unverified",
            Self::DeviceMismatch => "proof_device_mismatch",
            Self::SocketLimit => "proof_socket_limit",
        }
    }

    /// The typed close this cause is answered with: code and reason.
    pub(crate) const fn close(self) -> (u16, &'static str) {
        match self {
            // No proof was judged.
            Self::NoProof | Self::PeerClosed | Self::StreamError | Self::NotAProof => (
                DEVICE_PROOF_INCOMPLETE_CLOSE_CODE,
                DEVICE_PROOF_INCOMPLETE_CLOSE_REASON,
            ),
            // The proof's certificate is outside its validity window on
            // this relay's clock.  The mTLS listener answers that with the
            // TLS `certificate_expired` alert, which a device retries unless
            // the certificate is expired on its own clock too (a relay clock
            // behind a fresh `notBefore` is the usual cause).  Only that
            // verifier result gets this close, so it reveals what the alert
            // reveals and nothing else about the chain.
            Self::CertificateNotCurrent => (
                DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_CODE,
                DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_REASON,
            ),
            // Nothing is wrong with the proof; capacity returns.
            Self::SocketLimit => (
                DEVICE_PROOF_SOCKET_LIMIT_CLOSE_CODE,
                DEVICE_PROOF_SOCKET_LIMIT_CLOSE_REASON,
            ),
            // A proof was received and refused on its merits: terminal.
            Self::Malformed
            | Self::WrongChallenge
            | Self::WrongRole
            | Self::WrongProtocol
            | Self::WrongHostname
            | Self::Unverified
            | Self::DeviceMismatch => (
                DEVICE_PROOF_REJECTED_CLOSE_CODE,
                DEVICE_PROOF_REJECTED_CLOSE_REASON,
            ),
        }
    }
}

/// One socket's outstanding challenge: the nonce and message identifier the
/// relay generated for it.  It is consumed by the single verification it
/// permits, so a nonce is never accepted twice.
pub(crate) struct IssuedChallenge {
    message_id: String,
    nonce: [u8; DEVICE_PROOF_NONCE_BYTES],
}

impl IssuedChallenge {
    /// A fresh challenge, or `None` when the system random source failed.
    ///
    /// Every nonce byte comes from the operating system's generator through
    /// the relay's TLS crypto provider: [`DEVICE_PROOF_NONCE_BYTES`] bytes
    /// are that many bytes of entropy.  (Version-4 UUIDs, which the relay
    /// uses for identifiers, fix six bits in every sixteen bytes.)
    pub(crate) fn generate() -> Option<Self> {
        let mut nonce = [0_u8; DEVICE_PROOF_NONCE_BYTES];
        rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut nonce)
            .ok()?;
        Some(Self {
            message_id: Uuid::new_v4().to_string(),
            nonce,
        })
    }

    pub(crate) fn message(&self) -> DeviceProofMessage {
        DeviceProofMessage::DeviceProofChallenge(DeviceProofChallenge::new(
            self.message_id.clone(),
            &self.nonce,
        ))
    }

    /// Verify the one proof this challenge admits.  Taking `self` by value is
    /// what makes the nonce single-use: there is no second call.
    pub(crate) fn verify(
        self,
        config: &DeviceKeyProofConfig,
        role: DeviceProofRole,
        attachment_ticket: Option<&str>,
        proof: &DeviceProof,
        now: SystemTime,
    ) -> Result<TlsIdentity, ProofRefusal> {
        if proof.reply_to != self.message_id {
            return Err(ProofRefusal::WrongChallenge);
        }
        if proof.role != role {
            return Err(ProofRefusal::WrongRole);
        }
        if proof.protocol_major != u16::from(crate::PROTOCOL_MAJOR) {
            return Err(ProofRefusal::WrongProtocol);
        }
        let Some(relay_hostname) = config
            .relay_hostnames
            .iter()
            .find(|hostname| **hostname == proof.relay_hostname)
        else {
            return Err(ProofRefusal::WrongHostname);
        };
        let chain = proof.chain_der().map_err(|_| ProofRefusal::Malformed)?;
        let signature = proof
            .signature_bytes()
            .map_err(|_| ProofRefusal::Malformed)?;
        let chain = chain
            .into_iter()
            .map(rustls::pki_types::CertificateDer::from)
            .collect::<Vec<_>>();
        let transcript = DeviceProofTranscript {
            nonce: &self.nonce,
            connector_id: &proof.connector_id,
            relay_hostname,
            role,
            protocol_major: u16::from(crate::PROTOCOL_MAJOR),
            attachment_ticket,
        }
        .to_bytes();
        let identity = config
            .verifier
            .verify_device(&chain, proof.signature_scheme, &signature, &transcript, now)
            .map_err(|error| match error {
                KeyProofError::NotCurrent => ProofRefusal::CertificateNotCurrent,
                _ => ProofRefusal::Unverified,
            })?;
        if identity.role_id() != proof.connector_id {
            return Err(ProofRefusal::DeviceMismatch);
        }
        Ok(identity)
    }
}

/// One bounded, payload-free line per refused key proof.
///
/// The device a refused proof names is the device's own claim: no
/// certificate has been verified, so it is logged as
/// `claimed_device_unverified` and never as `certificate_device`, the field
/// that carries a verified certificate's identifier on every other
/// `device session refused` line.  It is logged only when it parses as a
/// device identifier, re-rendered in canonical form; anything else a client
/// put there is not logged at all.
fn log_proof_refusal(stage: &'static str, refusal: ProofRefusal, claimed_device: &str) {
    match claimed_device.parse::<Uuid>() {
        Ok(claimed_device) => tracing::info!(
            phase = "device_refused",
            stage,
            refusal = refusal.label(),
            claimed_device_unverified = %claimed_device,
            "device session refused"
        ),
        Err(_) => tracing::info!(
            phase = "device_refused",
            stage,
            refusal = refusal.label(),
            "device session refused"
        ),
    }
}

fn refusal_close(refusal: ProofRefusal) -> Message {
    let (code, reason) = refusal.close();
    Message::Close(Some(CloseFrame {
        code,
        reason: reason.into(),
    }))
}

/// Wait for the one `DEVICE_PROOF` this socket owes, until `deadline`.
///
/// WebSocket Ping and Pong frames are not part of the exchange and are
/// skipped (the socket layer answers a Ping); they do not extend the
/// deadline, which is absolute.  Anything else that is not a `DEVICE_PROOF`
/// ends the wait without a proof having been judged.
async fn receive_proof(
    socket: &mut WebSocket,
    deadline: tokio::time::Instant,
) -> Result<DeviceProof, ProofRefusal> {
    loop {
        match timeout_at(deadline, socket.next()).await {
            Err(_) => return Err(ProofRefusal::NoProof),
            Ok(None | Some(Ok(Message::Close(_)))) => return Err(ProofRefusal::PeerClosed),
            Ok(Some(Err(_))) => return Err(ProofRefusal::StreamError),
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {}
            Ok(Some(Ok(Message::Text(text)))) => {
                return match decode_device_proof_message(text.as_bytes()) {
                    Ok(DeviceProofMessage::DeviceProof(proof)) => Ok(proof),
                    _ => Err(ProofRefusal::NotAProof),
                };
            }
            Ok(Some(Ok(Message::Binary(_)))) => return Err(ProofRefusal::NotAProof),
        }
    }
}

/// Run the exchange on a freshly upgraded socket.  On refusal the socket is
/// answered with the cause's typed close and `None` is returned; the caller
/// drops it.  See [`PendingProof::prove`].
async fn prove_device(
    socket: &mut WebSocket,
    config: &DeviceKeyProofConfig,
    role: DeviceProofRole,
    attachment_ticket: Option<&str>,
    viewer: Option<&TlsIdentity>,
    expected_device: Option<ExpectedDeviceId>,
    (admission, overlap): (&Arc<Semaphore>, usize),
) -> Option<(TlsIdentity, OwnedSemaphorePermit)> {
    let stage = match role {
        DeviceProofRole::Control => "control_proof",
        DeviceProofRole::Data => "data_proof",
    };
    let challenge = IssuedChallenge::generate()?;
    let encoded = encode_device_proof_message(&challenge.message())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())?;
    if !super::send_socket(socket, Message::Text(encoded.into())).await {
        return None;
    }
    let deadline = tokio::time::Instant::now() + DEVICE_PROOF_TIMEOUT;
    let outcome = match receive_proof(socket, deadline).await {
        Ok(proof) => challenge
            .verify(config, role, attachment_ticket, &proof, SystemTime::now())
            // Check before acknowledging the proof, reserving device capacity
            // or consuming an attachment ticket. A valid key for another
            // certificate (even for the same device ID) is insufficient.
            .and_then(|identity| {
                if !identity_matches_expected_device(&identity, expected_device)
                    || viewer.is_some_and(|expected| expected != &identity)
                {
                    Err(ProofRefusal::DeviceMismatch)
                } else {
                    Ok(identity)
                }
            })
            .map_err(|refusal| (refusal, proof.connector_id.clone()))
            .and_then(|identity| {
                // The device is authenticated: only now does it take a
                // device socket permit.  The verified identity is not a
                // claim, so the capacity refusal logs no claimed device.
                //
                // Data may use the bounded overlap headroom. The ticket is
                // intentionally not treated as a candidate marker: initial
                // data has one too, and the actor remains authoritative for
                // ticket kind, session pairing and rotation state.
                try_device_socket_permit(admission, role, overlap)
                    .map(|permit| (identity, permit, proof.message_id.clone()))
                    .ok_or((ProofRefusal::SocketLimit, String::new()))
            }),
        Err(refusal) => Err((refusal, String::new())),
    };
    match outcome {
        Ok((identity, permit, proof_id)) => {
            let accepted = DeviceProofMessage::DeviceProofAccepted(DeviceProofAccepted {
                message_id: Uuid::new_v4().to_string(),
                reply_to: proof_id,
            });
            let encoded = encode_device_proof_message(&accepted)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())?;
            super::send_socket(socket, Message::Text(encoded.into()))
                .await
                .then_some((identity, permit))
        }
        Err((refusal, claimed_device)) => {
            log_proof_refusal(stage, refusal, &claimed_device);
            let _ = super::send_socket(socket, refusal_close(refusal)).await;
            None
        }
    }
}

/// Match a verified certificate to a target identity selected by trusted
/// request policy. An absent target leaves the existing proof policy alone.
pub(crate) fn identity_matches_expected_device(
    identity: &TlsIdentity,
    expected_device: Option<ExpectedDeviceId>,
) -> bool {
    expected_device.is_none_or(|expected| identity.role_id() == expected.0.to_string())
}

/// Take an authenticated device permit from one aggregate socket pool. Data can
/// consume the `overlap` permits on top; controls must atomically acquire those
/// and one more and split one, so they stop at the steady `2 * max_devices` ceiling while the
/// data headroom remains available. The mTLS path calls this before upgrade,
/// the embedded path after a successful key proof. Only the actor can redeem
/// the ticket or admit a replacement for the live data socket.
pub(super) fn try_device_socket_permit(
    admission: &Arc<Semaphore>,
    role: DeviceProofRole,
    overlap: usize,
) -> Option<OwnedSemaphorePermit> {
    if role == DeviceProofRole::Data {
        return admission.clone().try_acquire_owned().ok();
    }

    let mut reserved = admission
        .clone()
        .try_acquire_many_owned(
            u32::try_from(overlap + 1)
                .expect("rotation overlap bound fits a semaphore permit count"),
        )
        .ok()?;
    reserved.split(1)
}

#[cfg(test)]
#[path = "device_proof_tests.rs"]
pub(super) mod tests;
