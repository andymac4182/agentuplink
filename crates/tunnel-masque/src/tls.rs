//! The relay's TLS sessions for HTTP/3 devices.
//!
//! quinn's own session keeps the whole rustls connection for as long as the
//! QUIC connection is open: the client's certificate chain and a buffer that
//! once held its handshake, about 60 KiB with ML-DSA-65 certificates. This
//! listener sends no session tickets and takes no early data, so TLS has
//! nothing left to do after the handshake. What remains is the verified
//! identity and the secrets for the next key updates.

use quinn::{
    ConnectionId, Side, TransportErrorCode,
    crypto::{
        self, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, ServerConfig as _,
        UnsupportedVersion,
        rustls::{HandshakeData, QuicServerConfig},
    },
};
use quinn_proto::{TransportError, transport_parameters::TransportParameters};
use rustls::quic::{KeyChange, Secrets, ServerConnection, Version};
use std::{any::Any, sync::Arc};
use tunnel_identity::TlsIdentity;

/// The alert for a message that TLS does not expect (RFC 8446, section 6.2).
const UNEXPECTED_MESSAGE: u8 = 10;

/// TLS settings of the listener. Initial keys and retry tags are quinn's.
pub(crate) struct ServerTls {
    rustls: Arc<rustls::ServerConfig>,
    quinn: Arc<QuicServerConfig>,
}

impl ServerTls {
    /// `None` when these settings cannot serve QUIC. Tickets and early data
    /// are switched off, because a session here ends with the handshake.
    pub(crate) fn new(mut tls: rustls::ServerConfig) -> Option<Self> {
        tls.max_early_data_size = 0;
        tls.send_tls13_tickets = 0;
        let rustls = Arc::new(tls);
        let quinn = Arc::new(QuicServerConfig::try_from(Arc::clone(&rustls)).ok()?);
        Some(Self { rustls, quinn })
    }
}

impl crypto::ServerConfig for ServerTls {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        self.quinn.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.quinn.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        // quinn asks for `initial_keys` first, and that has refused every
        // other version.
        let quic = match version {
            0xff00_001d..=0xff00_0020 => Version::V1Draft,
            _ => Version::V1,
        };
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        let connection = ServerConnection::new(Arc::clone(&self.rustls), quic, encoded)
            .expect("`ServerTls::new` checked that these settings serve QUIC");
        Box::new(Session {
            config: self,
            version,
            announced: false,
            secrets: None,
            state: State::Handshake(Box::new(connection)),
        })
    }
}

enum State {
    Handshake(Box<ServerConnection>),
    /// TLS is over. `None` when the device's certificate names no identity.
    Done(Option<Box<TlsIdentity>>),
}

struct Session {
    config: Arc<ServerTls>,
    version: u32,
    /// Whether `read_handshake` has said that `handshake_data` is there.
    announced: bool,
    secrets: Option<Secrets>,
    state: State,
}

impl crypto::Session for Session {
    /// Only a client asks this of its session, after a retry.
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        let Keys { header, packet } = self
            .config
            .quinn
            .initial_keys(self.version, dst_cid)
            .unwrap_or_else(|_| unreachable!("the version was accepted before"));
        if side.is_server() {
            return Keys { header, packet };
        }
        Keys {
            header: KeyPair {
                local: header.remote,
                remote: header.local,
            },
            packet: KeyPair {
                local: packet.remote,
                remote: packet.local,
            },
        }
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        let State::Handshake(tls) = &self.state else {
            return None;
        };
        self.announced.then(|| {
            Box::new(HandshakeData {
                protocol: tls.alpn_protocol().map(Into::into),
                server_name: tls.server_name().map(Into::into),
            }) as Box<dyn Any>
        })
    }

    /// The device's [`TlsIdentity`], once the handshake is complete.
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        match &self.state {
            State::Done(Some(identity)) => Some(identity.clone()),
            State::Done(None) | State::Handshake(_) => None,
        }
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        match &self.state {
            State::Handshake(tls) => tls.is_handshaking(),
            State::Done(_) => false,
        }
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let State::Handshake(tls) = &mut self.state else {
            // A client has nothing to say here: QUIC forbids TLS key updates
            // (RFC 9001, section 6), and rustls refuses all else too.
            return Err(TransportError {
                code: TransportErrorCode::crypto(UNEXPECTED_MESSAGE),
                frame: None,
                reason: "TLS message after the handshake".into(),
            });
        };
        // As quinn's own session does. The space is not known here.
        #[expect(deprecated)]
        let read = tls.read_hs(buf);
        read.map_err(|error| match tls.alert() {
            Some(alert) => TransportError {
                code: TransportErrorCode::crypto(alert.into()),
                frame: None,
                reason: error.to_string(),
            },
            None => TransportError {
                code: TransportErrorCode::PROTOCOL_VIOLATION,
                frame: None,
                reason: format!("TLS error: {error}"),
            },
        })?;
        let ready = tls.alpn_protocol().is_some() || tls.server_name().is_some();
        if self.announced || !(ready || !tls.is_handshaking()) {
            return Ok(false);
        }
        self.announced = true;
        Ok(true)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        // As a server, quinn asks once: while it handles the device's first
        // flight, when TLS still waits for the certificate. If a new quinn
        // asked later, it would refuse the connection for want of them.
        let State::Handshake(tls) = &self.state else {
            debug_assert!(false, "transport parameters read after the handshake");
            return Ok(None);
        };
        let Some(mut encoded) = tls.quic_transport_parameters() else {
            return Ok(None);
        };
        Ok(Some(TransportParameters::read(Side::Server, &mut encoded)?))
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let State::Handshake(tls) = &mut self.state else {
            return None;
        };
        let written = buf.len();
        let keys = match tls.write_hs(buf) {
            Some(KeyChange::Handshake { keys }) => keys,
            Some(KeyChange::OneRtt { keys, next }) => {
                self.secrets = Some(next);
                keys
            }
            None => {
                if !tls.is_handshaking() && self.secrets.is_some() && buf.len() == written {
                    let identity = tls
                        .peer_certificates()
                        .and_then(|chain| tunnel_identity::parse_leaf_identity(chain).ok());
                    self.state = State::Done(identity.map(Box::new));
                }
                return None;
            }
        };
        Some(Keys {
            header: KeyPair {
                local: Box::new(keys.local.header),
                remote: Box::new(keys.remote.header),
            },
            packet: KeyPair {
                local: Box::new(keys.local.packet),
                remote: Box::new(keys.remote.packet),
            },
        })
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let keys = self.secrets.as_mut()?.next_packet_keys();
        Some(KeyPair {
            local: Box::new(keys.local),
            remote: Box::new(keys.remote),
        })
    }

    /// Only a client gets a retry.
    fn is_valid_retry(&self, _: &ConnectionId, _: &[u8], _: &[u8]) -> bool {
        false
    }

    /// Always fails for these connections, even during the handshake: nothing
    /// here exports keys, and what they would come from goes with TLS. Whoever
    /// needs `quinn::Connection::export_keying_material` for a device has to
    /// keep the exporter in [`State::Done`] first.
    fn export_keying_material(
        &self,
        _: &mut [u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        Err(ExportKeyingMaterialError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto::ClientConfig as _;
    use quinn::crypto::rustls::QuicClientConfig;
    use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair as Pair, SanType};

    const VERSION: u32 = 1;

    /// Settings of a listener, and of a device whose certificate names `role`.
    fn settings(role: &str) -> (rustls::ServerConfig, rustls::ClientConfig) {
        let _ = tunnel_identity::install_process_crypto_provider();
        let key = Pair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = params.self_signed(&key).unwrap();
        let issuer = rcgen::Issuer::from_ca_cert_der(ca.der(), &key).unwrap();
        let leaf = |mut params: CertificateParams, usage| {
            let pair = Pair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
            params.extended_key_usages.push(usage);
            let certificate = params.signed_by(&pair, &issuer).unwrap();
            (certificate.pem(), pair.serialize_pem())
        };
        let names = CertificateParams::new(vec!["localhost".into()]).unwrap();
        let mut device = CertificateParams::default();
        let name = format!("urn:agent-tunnel:{role}:test-device");
        device
            .subject_alt_names
            .push(SanType::URI(name.try_into().unwrap()));
        let (cert, key) = leaf(names, ExtendedKeyUsagePurpose::ServerAuth);
        let roots = ca.pem();
        let server = tunnel_identity::load_server_config_from_pem(
            cert.as_bytes(),
            key.as_bytes(),
            Some(roots.as_bytes()),
        );
        let (cert, key) = leaf(device, ExtendedKeyUsagePurpose::ClientAuth);
        let client = tunnel_identity::load_client_config_from_pem(
            cert.as_bytes(),
            key.as_bytes(),
            roots.as_bytes(),
        );
        let mut server = (*server.unwrap()).clone();
        let mut client = (*client.unwrap()).clone();
        server.alpn_protocols = vec![b"h3".to_vec()];
        client.alpn_protocols = vec![b"h3".to_vec()];
        (server, client)
    }

    type End = Box<dyn crypto::Session>;

    /// Both ends after a whole handshake with `server`.
    fn shake(server: Arc<dyn crypto::ServerConfig>, client: rustls::ClientConfig) -> (End, End) {
        let params = TransportParameters::read(Side::Client, &mut &[][..]).unwrap();
        let client = Arc::new(QuicClientConfig::try_from(client).unwrap());
        let mut client = client.start_session(VERSION, "localhost", &params).unwrap();
        let mut server = server.start_session(VERSION, &params);
        let mut told = 0;
        for _ in 0..4 {
            told += u8::from(pass(&mut client, &mut server));
            pass(&mut server, &mut client);
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(told, 1, "handshake data is announced once");
        (client, server)
    }

    /// Give all that one end has to say to the other, like quinn does: until
    /// nothing is written and no keys change.
    fn pass(from: &mut End, to: &mut End) -> bool {
        let mut told = false;
        loop {
            let mut bytes = Vec::new();
            let keys = from.write_handshake(&mut bytes);
            if bytes.is_empty() && keys.is_none() {
                return told;
            }
            if !bytes.is_empty() {
                told |= to.read_handshake(&bytes).unwrap();
            }
        }
    }

    #[test]
    fn only_the_identity_and_the_next_keys_outlive_the_handshake() {
        let (server, client) = settings("device");
        let tls = Arc::new(ServerTls::new(server).unwrap());
        let (mut client, mut server) = shake(tls.clone(), client);
        let identity = server.peer_identity().unwrap();
        let identity = identity.downcast::<TlsIdentity>().unwrap();
        assert!(identity.role().is_device());
        assert_eq!(identity.role_id(), "test-device");
        assert!(
            server.handshake_data().is_none(),
            "the TLS connection is gone"
        );
        // The test's own one, and the session's.
        assert_eq!(Arc::strong_count(&tls), 2);
        assert_eq!(Arc::strong_count(&tls.rustls), 2);

        // Every later key update still fits the client's.
        for packet in 0..5 {
            let ours = server.next_1rtt_keys().unwrap();
            let theirs = client.next_1rtt_keys().unwrap();
            for (seal, open) in [(ours.local, theirs.remote), (theirs.local, ours.remote)] {
                let mut sealed = b"headbody".to_vec();
                sealed.resize(sealed.len() + seal.tag_len(), 0);
                seal.encrypt(packet, &mut sealed, 4);
                assert_ne!(&sealed[4..8], b"body");
                let mut body = bytes::BytesMut::from(&sealed[4..]);
                open.decrypt(packet, b"head", &mut body).unwrap();
                assert_eq!(&body[..], b"body");
            }
        }
    }

    #[test]
    fn a_tls_message_after_the_handshake_is_refused_as_before() {
        let key_update = [24, 0, 0, 1, 0];
        let finished = [20, 0, 0, 1, 0];
        let hello = [1, 0, 0, 1, 0];
        for message in [&key_update[..], &finished, &hello] {
            let (server, client) = settings("device");
            let quinns = QuicServerConfig::try_from(server.clone()).unwrap();
            let (_, mut before) = shake(Arc::new(quinns), client.clone());
            let (_, mut now) = shake(Arc::new(ServerTls::new(server).unwrap()), client);
            assert!(before.read_handshake(message).is_err());
            let error = now.read_handshake(message).unwrap_err();
            assert_eq!(error.code, TransportErrorCode::crypto(UNEXPECTED_MESSAGE));
            let mut bytes = Vec::new();
            assert!(now.write_handshake(&mut bytes).is_none() && bytes.is_empty());
        }
    }

    #[test]
    fn a_certificate_without_an_identity_has_none() {
        let (server, client) = settings("nobody");
        let (_, server) = shake(Arc::new(ServerTls::new(server).unwrap()), client);
        assert!(server.peer_identity().is_none());
    }
}
