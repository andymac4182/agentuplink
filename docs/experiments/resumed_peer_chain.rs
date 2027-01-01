use std::sync::Arc;

use rcgen::generate_simple_self_signed;
use rustls::client::Resumption;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::server::ServerSessionMemoryCache;
use rustls::{
    ClientConfig, ClientConnection, Connection, HandshakeKind, RootCertStore, ServerConfig,
    ServerConnection, SupportedProtocolVersion, version,
};

fn transfer(sender: &mut Connection, receiver: &mut Connection) -> usize {
    let mut bytes = Vec::new();
    while sender.wants_write() {
        assert!(sender.write_tls(&mut bytes).expect("record") > 0);
    }
    let mut input = bytes.as_slice();
    while !input.is_empty() {
        assert!(receiver.read_tls(&mut input).expect("record") > 0);
        receiver.process_new_packets().expect("verified record");
    }
    bytes.len()
}

fn establish(client: Arc<ClientConfig>, server: Arc<ServerConfig>) -> Connection {
    let name = ServerName::try_from("localhost").expect("server name");
    let mut client = Connection::Client(ClientConnection::new(client, name).expect("client"));
    let mut server = Connection::Server(ServerConnection::new(server).expect("server"));
    for _ in 0..32 {
        if !client.is_handshaking()
            && !server.is_handshaking()
            && !client.wants_write()
            && !server.wants_write()
        {
            return client;
        }
        let sent = transfer(&mut client, &mut server) + transfer(&mut server, &mut client);
        assert!(sent > 0, "handshake did not make progress");
    }
    panic!("handshake exceeded the flight bound");
}

fn check_version(version: &'static SupportedProtocolVersion) {
    let identity = generate_simple_self_signed(vec!["localhost".into()]).expect("test identity");
    let end_entity = identity.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let mut roots = RootCertStore::empty();
    roots.add(end_entity.clone()).expect("test trust root");
    let roots = Arc::new(roots);
    let provider = Arc::new(aws_lc_rs::default_provider());
    let client_config = || {
        ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[version])
            .expect("TLS version")
            .with_root_certificates(roots.clone())
            .with_no_client_auth()
    };
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .expect("TLS version")
        .with_no_client_auth()
        .with_single_cert(vec![end_entity], key.into())
        .expect("test identity");
    server.session_storage = ServerSessionMemoryCache::new(8);
    server.send_tls13_tickets = 1;
    let server = Arc::new(server);
    let mut client = client_config();
    client.resumption = Resumption::in_memory_sessions(1);

    let original = establish(Arc::new(client.clone()), server.clone());
    assert!(matches!(
        original.handshake_kind(),
        Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
    ));
    let chain = original.peer_certificates().expect("verified chain");
    let resumed = establish(Arc::new(client.clone()), server.clone());
    assert_eq!(resumed.handshake_kind(), Some(HandshakeKind::Resumed));
    let resumed_chain = resumed.peer_certificates().expect("resumed chain");
    assert_eq!(chain, resumed_chain);
    assert_eq!(chain.as_ptr(), resumed_chain.as_ptr());

    let mut different_verifier = client_config();
    different_verifier.resumption = client.resumption;
    let verified_again = establish(Arc::new(different_verifier), server);
    assert!(matches!(
        verified_again.handshake_kind(),
        Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
    ));
    let fresh_chain = verified_again.peer_certificates().expect("fresh chain");
    assert_eq!(chain, fresh_chain);
    assert_ne!(chain.as_ptr(), fresh_chain.as_ptr());
}

#[test]
fn tls12_chain_is_shared_only_across_compatible_resumptions() {
    check_version(&version::TLS12);
}

#[test]
fn tls13_chain_is_shared_only_across_compatible_resumptions() {
    check_version(&version::TLS13);
}
