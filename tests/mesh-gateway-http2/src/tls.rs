//! The gateway owns the test CA, TLS settings and peer pins.
use crate::{FixtureError, FixtureResult};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use std::sync::Arc;
#[derive(Clone)]
pub(super) struct Credential {
    pub(super) certificate: CertificateDer<'static>,
    private_key: Vec<u8>,
}

impl Credential {
    pub(super) fn pin(&self) -> Vec<u8> {
        self.certificate.as_ref().to_vec()
    }
}

pub(super) struct SyntheticPki {
    root: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

impl SyntheticPki {
    pub(super) fn new() -> FixtureResult<Self> {
        let root_key = KeyPair::generate().map_err(|_| FixtureError::Code("root_key"))?;
        let mut root_params = CertificateParams::default();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let root_cert = root_params
            .self_signed(&root_key)
            .map_err(|_| FixtureError::Code("root_certificate"))?;
        let issuer = Issuer::new(root_params, root_key);
        Ok(Self {
            root: root_cert.der().clone(),
            issuer,
        })
    }

    pub(super) fn issue(
        &self,
        name: &str,
        usage: ExtendedKeyUsagePurpose,
    ) -> FixtureResult<Credential> {
        let key = KeyPair::generate().map_err(|_| FixtureError::Code("leaf_key"))?;
        let mut params = CertificateParams::new(vec![name.to_owned()])
            .map_err(|_| FixtureError::Code("leaf_parameters"))?;
        params.extended_key_usages = vec![usage];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let certificate = params
            .signed_by(&key, &self.issuer)
            .map_err(|_| FixtureError::Code("leaf_certificate"))?;
        Ok(Credential {
            certificate: certificate.der().clone(),
            private_key: key.serialize_der(),
        })
    }

    pub(super) fn server_config(&self, server: &Credential) -> FixtureResult<Arc<ServerConfig>> {
        let mut client_roots = RootCertStore::empty();
        client_roots
            .add(self.root.clone())
            .map_err(|_| FixtureError::Code("client_root"))?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
                .build()
                .map_err(|_| FixtureError::Code("client_verifier"))?;
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| FixtureError::Code("server_tls_versions"))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![server.certificate.clone(), self.root.clone()],
                key_der(server),
            )
            .map_err(|_| FixtureError::Code("server_tls_identity"))?;
        Ok(Arc::new(config))
    }

    pub(super) fn client_config(&self, client: &Credential) -> FixtureResult<Arc<ClientConfig>> {
        let mut server_roots = RootCertStore::empty();
        server_roots
            .add(self.root.clone())
            .map_err(|_| FixtureError::Code("server_root"))?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| FixtureError::Code("client_tls_versions"))?
            .with_root_certificates(server_roots)
            .with_client_auth_cert(
                vec![client.certificate.clone(), self.root.clone()],
                key_der(client),
            )
            .map_err(|_| FixtureError::Code("client_tls_identity"))?;
        Ok(Arc::new(config))
    }
}

fn key_der(credential: &Credential) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(credential.private_key.clone()))
}
