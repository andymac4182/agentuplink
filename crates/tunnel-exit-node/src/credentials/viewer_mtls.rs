//! A reverse proxy may authenticate its own client independently of the
//! relay's device key proof. Only the viewer key enters this TLS config.

use super::{
    CredentialError, MAX_CERTIFICATE_PEM_BYTES, certificates_from_pem, read_bounded,
    verify_certificate_signing_key,
};
use crate::ViewerMtlsConfig;
use rustls::{ClientConfig, pki_types::CertificateDer, sign::SigningKey};
use std::{
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub(super) fn client_config(
    viewer: &ViewerMtlsConfig,
    device: &CertificateDer<'_>,
    server_ca: &[u8],
    now: SystemTime,
) -> Result<Arc<ClientConfig>, CredentialError> {
    let pem = Zeroizing::new(read_bounded(
        &viewer.client_certificate,
        MAX_CERTIFICATE_PEM_BYTES,
        "viewer certificate PEM",
    )?);
    // A chain is often public. Do not accept a combined key and chain file.
    if pem
        .windows(b"PRIVATE KEY-----".len())
        .any(|part| part == b"PRIVATE KEY-----")
    {
        return Err(CredentialError::InvalidPem(
            "viewer certificate file contains a key".into(),
        ));
    }
    let chain = certificates_from_pem(&pem)
        .map_err(|_| CredentialError::InvalidPem("invalid viewer certificate PEM".into()))?;
    let device_pin = tunnel_identity::spki_sha256_from_der(device)
        .map_err(|_| CredentialError::CertificateUnparseable("device certificate".into()))?;
    let now = now
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .ok_or_else(|| CredentialError::Tls("invalid clock for viewer certificate".into()))?;
    for certificate in &chain {
        let invalid = || CredentialError::CertificateUnparseable("viewer certificate".into());
        let pin = tunnel_identity::spki_sha256_from_der(certificate).map_err(|_| invalid())?;
        if pin == device_pin {
            return Err(CredentialError::Tls(
                "viewer and device identities must use different keys".into(),
            ));
        }
        let (start, end) =
            crate::certificate_validity::validity(certificate).ok_or_else(invalid)?;
        if !(start..end).contains(&now) {
            return Err(CredentialError::Tls(
                "viewer certificate is not current on this host's clock".into(),
            ));
        }
    }
    let signer = load_key(&viewer.client_key)?;
    verify_certificate_signing_key(&chain, Arc::clone(&signer))?;
    tunnel_identity::load_client_config_from_signing_key_with_alpn(
        &pem,
        signer,
        server_ca,
        &[b"http/1.1"],
    )
    .map_err(|_| CredentialError::Tls("invalid viewer mTLS identity or server trust bundle".into()))
}

#[cfg(unix)]
fn load_key(path: &Path) -> Result<Arc<dyn SigningKey>, CredentialError> {
    use super::MAX_PRIVATE_KEY_BYTES;
    use crate::gateway_credential::{owner_only, same_owner_only_file};
    use rustix::fs::OFlags;
    use std::{
        fs,
        io::{self, Read},
        os::unix::fs::OpenOptionsExt,
    };

    let insecure = || {
        CredentialError::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "viewer_mtls.client_key must be an owner-only regular file (0400 or 0600)",
        ))
    };
    let before = fs::symlink_metadata(path).map_err(CredentialError::Io)?;
    if !owner_only(&before) {
        return Err(insecure());
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC).bits() as i32)
        .open(path)
        .map_err(CredentialError::Io)?;
    let opened = file.metadata().map_err(CredentialError::Io)?;
    let after = fs::symlink_metadata(path).map_err(CredentialError::Io)?;
    if !same_owner_only_file(&before, &opened, &after) {
        return Err(insecure());
    }
    // Allocate the bound up front. A growing buffer would leave copies of
    // the private key behind even if the final allocation were wiped.
    let mut pem = Zeroizing::new(Vec::with_capacity(MAX_PRIVATE_KEY_BYTES + 1));
    file.take((MAX_PRIVATE_KEY_BYTES + 1) as u64)
        .read_to_end(&mut pem)
        .map_err(CredentialError::Io)?;
    if pem.len() > MAX_PRIVATE_KEY_BYTES {
        return Err(CredentialError::InputTooLarge("viewer private key"));
    }
    let invalid = || CredentialError::InvalidPem("expected one viewer private key".into());
    let mut unread = &pem[..];
    let key = Zeroizing::new(
        tunnel_identity::pem::private_key(&mut unread)
            .map_err(|_| invalid())?
            .ok_or_else(invalid)?,
    );
    if tunnel_identity::pem::private_key(&mut unread)
        .map_err(|_| invalid())?
        .map(Zeroizing::new)
        .is_some()
    {
        return Err(invalid());
    }
    rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|_| {
        CredentialError::UnsupportedPrivateKey("unsupported viewer private key".into())
    })
}

#[cfg(not(unix))]
fn load_key(_path: &Path) -> Result<Arc<dyn SigningKey>, CredentialError> {
    Err(CredentialError::UnsupportedPlatform(
        "viewer mTLS requires owner-only file permission checks on this platform",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{
        ConnectConfig, ConnectOptions, DeviceAuth,
        credentials::{
            PinnedCredentials, check_viewer_mtls, load_key_proof_client_config_for_profile,
        },
    };
    use rcgen::{CertificateParams, KeyPair};
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        time::Duration,
    };

    fn profile(dir: &Path) -> ConnectConfig {
        let mut config = ConnectConfig::default();
        config.connection.device_auth = DeviceAuth::KeyProof;
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let cert = CertificateParams::default()
            .self_signed(&key)
            .unwrap()
            .pem();
        config.credentials.pinned = Some(
            PinnedCredentials::from_pem(
                cert.as_bytes(),
                key.serialize_pem().as_bytes(),
                cert.as_bytes(),
            )
            .unwrap(),
        );
        let viewer = ViewerMtlsConfig {
            client_certificate: dir.join("viewer-cert.pem"),
            client_key: dir.join("viewer-key.pem"),
        };
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::default().self_signed(&key).unwrap();
        fs::write(&viewer.client_certificate, cert.pem()).unwrap();
        fs::write(&viewer.client_key, key.serialize_pem()).unwrap();
        fs::set_permissions(&viewer.client_key, fs::Permissions::from_mode(0o600)).unwrap();
        config.viewer_mtls = Some(viewer);
        config
    }

    #[test]
    fn viewer_mtls_is_optional_and_does_not_change_device_proof_or_server_verification() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = profile(dir.path());
        let tls = load_key_proof_client_config_for_profile(&config).unwrap();
        assert!(tls.client_auth_cert_resolver.has_certs());
        assert!(tls.enable_sni && !tls.enable_early_data);
        assert_eq!(tls.alpn_protocols, [b"http/1.1".to_vec()]);
        config.viewer_mtls = None;
        let plain = load_key_proof_client_config_for_profile(&config).unwrap();
        assert!(!plain.client_auth_cert_resolver.has_certs());
        assert_eq!(plain.alpn_protocols, tls.alpn_protocols);
        assert_eq!(plain.enable_sni, tls.enable_sni);
    }

    #[tokio::test]
    async fn viewer_mtls_rejects_unusable_private_keys_before_opening_a_socket() {
        let dir = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut config = profile(dir.path());
        config.relay_url = format!(
            "wss://localhost:{}/v1/tunnel/control",
            listener.local_addr().unwrap().port()
        );
        let key = &config.viewer_mtls.as_ref().unwrap().client_key;
        let expect_refusal = || async {
            let result = crate::connect(ConnectOptions::new(config.clone())).await;
            let Err(crate::ClientError::Credential(reason)) = result else {
                panic!("expected a local credential error");
            };
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            let diagnostic = format!("{reason} {reason:?}");
            for forbidden in [
                "viewer-key.pem",
                "BEGIN",
                "synthetic-bad-key",
                "PRIVATE KEY",
            ] {
                assert!(!diagnostic.contains(forbidden));
            }
            reason
        };
        for mode in [0o644, 0o640, 0o601, 0o700, 0o200] {
            fs::set_permissions(key, fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(expect_refusal().await, CredentialError::Io(err) if err.kind() == std::io::ErrorKind::PermissionDenied)
            );
        }
        fs::set_permissions(key, fs::Permissions::from_mode(0o600)).unwrap();
        let pem = fs::read_to_string(key).unwrap();
        fs::write(key, KeyPair::generate().unwrap().serialize_pem()).unwrap();
        assert!(matches!(
            expect_refusal().await,
            CredentialError::KeyMismatch(_)
        ));
        fs::write(
            key,
            concat!(
                "-----BEGIN ",
                "PRIVATE KEY-----\nsynthetic-bad-key\n-----END PRIVATE KEY-----\n"
            ),
        )
        .unwrap();
        assert!(matches!(
            expect_refusal().await,
            CredentialError::InvalidPem(_)
        ));
        fs::write(key, pem.repeat(2)).unwrap();
        assert!(matches!(
            expect_refusal().await,
            CredentialError::InvalidPem(_)
        ));
        fs::write(key, vec![0; super::super::MAX_PRIVATE_KEY_BYTES + 1]).unwrap();
        assert!(matches!(
            expect_refusal().await,
            CredentialError::InputTooLarge(_)
        ));
        fs::write(key, pem).unwrap();
        let real = key.with_extension("real");
        fs::rename(key, &real).unwrap();
        symlink(&real, key).unwrap();
        assert!(matches!(expect_refusal().await, CredentialError::Io(_)));
    }

    #[test]
    fn viewer_mtls_checks_the_entire_chain_and_refuses_the_devices_own_key() {
        let dir = tempfile::tempdir().unwrap();
        let config = profile(dir.path());
        let viewer = config.viewer_mtls.as_ref().unwrap();
        let leaf = fs::read_to_string(&viewer.client_certificate).unwrap();
        let mut params = CertificateParams::default();
        params.not_before = rcgen::date_time_ymd(2024, 1, 1);
        params.not_after = rcgen::date_time_ymd(2025, 1, 1);
        let intermediate = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
        let (start, end) = crate::certificate_validity::validity(intermediate.der()).unwrap();
        fs::write(
            &viewer.client_certificate,
            format!("{leaf}{}", intermediate.pem()),
        )
        .unwrap();
        for (time, valid) in [
            (start - 1, false),
            (start, true),
            (end - 1, true),
            (end, false),
        ] {
            let result = check_viewer_mtls(&config, UNIX_EPOCH + Duration::from_secs(time as u64));
            assert_eq!(result.is_ok(), valid, "{time}");
        }
        let pinned = config.credentials.pinned.as_ref().unwrap();
        fs::write(&viewer.client_certificate, &pinned.certificate_pem).unwrap();
        fs::write(&viewer.client_key, &pinned.key_pem[..]).unwrap();
        assert!(
            matches!(check_viewer_mtls(&config, SystemTime::now()), Err(CredentialError::Tls(reason)) if reason.contains("different keys"))
        );
        fs::write(
            &viewer.client_certificate,
            format!("{leaf}{}", KeyPair::generate().unwrap().serialize_pem()),
        )
        .unwrap();
        assert!(matches!(
            check_viewer_mtls(&config, SystemTime::now()),
            Err(CredentialError::InvalidPem(_))
        ));
    }
}
