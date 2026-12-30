//! Real HTTP/2 and HTTP/3 admission, class queues, and refusal certainty.

mod isolation;
mod refusal;

use http::Request;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use std::sync::Arc;
use tunnel_transport::{
    RotatingPeerIdentity, SpkiSha256, StagedPeerIdentity, spki_sha256_from_der,
};

const SERVER_NAME: &str = "relay.test";

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Leaf {
    chain: String,
    key: String,
    pin: SpkiSha256,
}

struct Pki {
    ca: CertifiedIssuer<'static, KeyPair>,
}

impl Pki {
    fn new() -> TestResult<Self> {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "peer admission test CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        Ok(Self {
            ca: CertifiedIssuer::self_signed(
                params,
                KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?,
            )?,
        })
    }

    fn relay(&self, node: &str) -> TestResult<Leaf> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
        let mut params = CertificateParams::new(vec![SERVER_NAME.to_owned()])?;
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:peer:{node}").try_into()?,
        ));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let certificate = params.signed_by(&key, &self.ca)?;
        Ok(Leaf {
            chain: format!("{}{}", certificate.pem(), self.ca.pem()),
            key: key.serialize_pem(),
            pin: spki_sha256_from_der(certificate.der())?,
        })
    }

    fn staged(&self, leaf: &Leaf) -> TestResult<StagedPeerIdentity> {
        Ok(StagedPeerIdentity::from_pem(
            leaf.chain.as_bytes(),
            leaf.key.as_bytes(),
            self.ca.pem().as_bytes(),
        )?)
    }

    fn identity(&self, leaf: &Leaf) -> TestResult<Arc<RotatingPeerIdentity>> {
        Ok(RotatingPeerIdentity::new(self.staged(leaf)?))
    }
}

fn post(path: &str) -> Request<()> {
    Request::post(format!("https://{SERVER_NAME}{path}"))
        .body(())
        .expect("test request is valid")
}
