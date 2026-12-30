//! Which certificates an exit sends, and that a relay admits it with them.
//!
//! Both direct client loaders and the relay omit their own authority's
//! self-signed root. Use the compatibility loader to exercise a legacy
//! client that presents the complete chain from the file.

use std::sync::Arc;

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65, SanType,
};
use rustls::{
    ClientConfig, ClientConnection, ServerConfig, ServerConnection, pki_types::ServerName,
};
use tunnel_identity::{
    TlsConfigError, load_client_config_from_pem_with_alpn,
    load_direct_device_client_config_from_pem_with_alpn,
    load_direct_device_client_config_from_signing_key_with_alpn,
    load_direct_device_server_config_from_pem_with_alpn,
};

const ALPN: &[&[u8]] = &[b"http/1.1"];

struct Authority {
    certificate: Certificate,
    issuer: Issuer<'static, KeyPair>,
}

fn key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ML_DSA_65).expect("key")
}

fn authority_params(name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

/// An authority signed by itself, or by `above`.
fn authority(name: &str, above: Option<&Authority>) -> Authority {
    let (key, params) = (key(), authority_params(name));
    let certificate = match above {
        None => params.self_signed(&key),
        Some(above) => params.signed_by(&key, &above.issuer),
    };
    Authority {
        certificate: certificate.expect("authority"),
        issuer: Issuer::new(params, key),
    }
}

/// A certificate and key, as PEM.
fn leaf(above: &Authority, server: bool) -> (String, String) {
    let key = key();
    let names = if server {
        vec!["relay.test".to_owned()]
    } else {
        vec![]
    };
    let mut params = CertificateParams::new(names).expect("names");
    params.distinguished_name.push(DnType::CommonName, "leaf");
    params.extended_key_usages = vec![if server {
        ExtendedKeyUsagePurpose::ServerAuth
    } else {
        params.subject_alt_names.push(SanType::URI(
            "urn:agent-tunnel:device:exit".try_into().expect("role"),
        ));
        ExtendedKeyUsagePurpose::ClientAuth
    }];
    let certificate = params.signed_by(&key, &above.issuer).expect("leaf");
    (certificate.pem(), key.serialize_pem())
}

/// The relay, which trusts `root` alone.
fn relay(root: &Authority) -> (Arc<ServerConfig>, String) {
    let own = authority("relay", None);
    let rollover = authority("relay", Some(&own));
    let (certificate, key) = leaf(&rollover, true);
    let chain = certificate + &rollover.certificate.pem() + &own.certificate.pem();
    let config = load_direct_device_server_config_from_pem_with_alpn(
        chain.as_bytes(),
        key.as_bytes(),
        root.certificate.pem().as_bytes(),
        ALPN,
    );
    (config.expect("relay"), own.certificate.pem())
}

fn new_exit(chain: &str, key: &str, relay_ca: &str) -> Arc<ClientConfig> {
    let key = rustls::pki_types::pem::PemObject::from_pem_slice(key.as_bytes()).expect("PEM");
    let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).expect("signer");
    load_direct_device_client_config_from_signing_key_with_alpn(
        chain.as_bytes(),
        key,
        relay_ca.as_bytes(),
        ALPN,
    )
    .expect("new exit")
}

fn pem_exit(chain: &str, key: &str, relay_ca: &str) -> Arc<ClientConfig> {
    load_direct_device_client_config_from_pem_with_alpn(
        chain.as_bytes(),
        key.as_bytes(),
        relay_ca.as_bytes(),
        ALPN,
    )
    .expect("direct PEM exit")
}

fn old_exit(chain: &str, key: &str, relay_ca: &str) -> Arc<ClientConfig> {
    load_client_config_from_pem_with_alpn(
        chain.as_bytes(),
        key.as_bytes(),
        relay_ca.as_bytes(),
        ALPN,
    )
    .expect("old exit")
}

/// How many certificates the relay was sent, or why it refused the exit.
fn admitted(relay: &Arc<ServerConfig>, exit: Arc<ClientConfig>) -> Result<usize, rustls::Error> {
    let name = ServerName::try_from("relay.test").expect("name");
    let mut exit = ClientConnection::new(exit, name).expect("exit");
    let mut relay = ServerConnection::new(relay.clone()).expect("relay");
    for _ in 0..10 {
        let mut wire = Vec::new();
        while exit.wants_write() {
            exit.write_tls(&mut wire).expect("write");
        }
        let mut rest = &wire[..];
        while !rest.is_empty() {
            relay.read_tls(&mut rest).expect("read");
            relay.process_new_packets()?;
        }
        let mut wire = Vec::new();
        while relay.wants_write() {
            relay.write_tls(&mut wire).expect("write");
        }
        let mut rest = &wire[..];
        while !rest.is_empty() {
            exit.read_tls(&mut rest).expect("read");
            exit.process_new_packets()
                .expect("the exit trusts the relay");
        }
        if !relay.is_handshaking() && !exit.is_handshaking() {
            // Keep the same-name rollover certificate the client needs.
            let presented = exit.peer_certificates().expect("server certificates");
            assert_eq!(presented.len(), 2, "relay leaf and rollover issuer");
            let chain = relay.peer_certificates().expect("an exit has certificates");
            let identity = tunnel_identity::parse_leaf_identity(chain).expect("identity");
            assert!(identity.role().is_device());
            return Ok(chain.len());
        }
    }
    panic!("the handshake doesn't end");
}

#[test]
fn even_an_omitted_root_must_meet_the_local_certificate_policy() {
    let trusted = authority("root", None);
    let ca = trusted.certificate.pem();
    let classical = authority_params("classical")
        .self_signed(&KeyPair::generate().expect("classical key"))
        .expect("classical root")
        .pem();
    let (leaf_pem, key) = leaf(&trusted, true);
    let chain = leaf_pem + &classical;
    assert!(matches!(
        load_direct_device_server_config_from_pem_with_alpn(
            chain.as_bytes(),
            key.as_bytes(),
            ca.as_bytes(),
            ALPN,
        ),
        Err(TlsConfigError::CertificatePolicy(_))
    ));
    let (leaf_pem, key) = leaf(&trusted, false);
    let chain = leaf_pem + &classical;
    assert!(matches!(
        load_direct_device_client_config_from_pem_with_alpn(
            chain.as_bytes(),
            key.as_bytes(),
            ca.as_bytes(),
            ALPN,
        ),
        Err(TlsConfigError::CertificatePolicy(_))
    ));
}

#[test]
fn an_exit_gets_in_with_every_kind_of_authority() {
    let root = authority("root", None);
    let middle = authority("middle", Some(&root));
    // The root's next key, under its own name, signed by the key that relays
    // trust today. It looks like a root and is needed like an intermediate.
    let next = authority("root", Some(&root));
    let below_next = authority("middle", Some(&next));
    let (relay, relay_ca) = relay(&root);
    let pem = |authority: &Authority| authority.certificate.pem();

    // Whose signature the exit has, what its file holds behind its own
    // certificate, and how many certificates a new exit sends.
    let cases = [
        ("straight from the root", &root, vec![pem(&root)], 1),
        ("the same without the root", &root, vec![], 1),
        ("in between", &middle, vec![pem(&middle), pem(&root)], 2),
        (
            "in between, without the root",
            &middle,
            vec![pem(&middle)],
            2,
        ),
        ("the next key", &next, vec![pem(&next), pem(&root)], 2),
        (
            "in between, below the next key",
            &below_next,
            vec![pem(&below_next), pem(&next), pem(&root)],
            3,
        ),
    ];
    for (what, above, behind, sent) in cases {
        let (certificate, key) = leaf(above, false);
        let chain = certificate + &behind.concat();
        let new = admitted(&relay, new_exit(&chain, &key, &relay_ca));
        assert_eq!(new, Ok(sent), "a new exit, {what}");
        let pem = admitted(&relay, pem_exit(&chain, &key, &relay_ca));
        assert_eq!(pem, Ok(sent), "a PEM exit, {what}");
        let old = admitted(&relay, old_exit(&chain, &key, &relay_ca));
        assert_eq!(old, Ok(1 + behind.len()), "an old exit, {what}");
    }
}

/// Leaving the root out opens nothing: whoever was refused still is.
#[test]
fn an_exit_of_another_authority_stays_out() {
    let root = authority("root", None);
    let (relay, relay_ca) = relay(&root);
    // The same name, another key.
    let impostor = authority("root", None);
    let (certificate, key) = leaf(&impostor, false);
    for behind in [&impostor, &root] {
        let chain = certificate.clone() + &behind.certificate.pem();
        for exit in [new_exit, pem_exit, old_exit] {
            let result = admitted(&relay, exit(&chain, &key, &relay_ca));
            assert!(result.is_err(), "{result:?}");
        }
    }
    // An intermediate that the file forgot was needed before, too.
    let middle = authority("middle", Some(&root));
    let (certificate, key) = leaf(&middle, false);
    let chain = certificate + &root.certificate.pem();
    for exit in [new_exit, pem_exit, old_exit] {
        let result = admitted(&relay, exit(&chain, &key, &relay_ca));
        assert!(result.is_err(), "{result:?}");
    }
}
