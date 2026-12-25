//! What the relay must keep secret and keep.
//!
//! Every key of every tenant comes from one root secret, so there is one
//! thing to back up and every relay with it agrees.  A lost root secret
//! unlinks every environment.  The device authority is beside it: connectors
//! of all tenants open their sessions at one name.

use std::{
    fmt,
    io::Write,
    path::{Path, PathBuf},
};

use aws_lc_rs::hmac;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Datelike, Duration, Utc};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PublicKeyData, SanType,
};
use t3_connect_core::jwt::SigningKey;
use tunnel_connector::{DeviceRequest, SECRET_LEN};
use uuid::Uuid;
use zeroize::Zeroizing;

const DEVICE_CA_KEY: &str = "device-ca-key.pem";
const DEVICE_CA: &str = "device-ca.pem";
const ROOT_SECRET: &str = "root-secret";

const CA_YEARS: i32 = 30;
/// A connector enrolls before every session, so a certificate only has to
/// outlive one.
const DEVICE_CERTIFICATE_DAYS: i64 = 30;

#[derive(Debug)]
pub enum KeysError {
    Io(PathBuf, std::io::Error),
    /// The directory already holds some of the files.
    Exists(PathBuf),
    Invalid(&'static str),
}

impl fmt::Display for KeysError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(path, error) => write!(formatter, "{}: {error}", path.display()),
            Self::Exists(path) => write!(
                formatter,
                "{} already exists; new keys would unlink every environment",
                path.display()
            ),
            Self::Invalid(what) => write!(formatter, "the {what} cannot be used"),
        }
    }
}

impl std::error::Error for KeysError {}

/// The files of `t3_connect.state_dir`.
pub struct State {
    root: hmac::Key,
    device_ca_pem: String,
    device_ca_key: KeyPair,
}

impl fmt::Debug for State {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("State").finish_non_exhaustive()
    }
}

impl State {
    /// Whether a directory already holds a relay's keys.
    #[must_use]
    pub fn exists(directory: &Path) -> bool {
        directory.join(ROOT_SECRET).exists()
    }

    /// Create every file.  Nothing is overwritten.
    ///
    /// # Errors
    /// A file that exists or cannot be written.
    pub fn create(directory: &Path) -> Result<(), KeysError> {
        std::fs::create_dir_all(directory)
            .map_err(|error| KeysError::Io(directory.to_owned(), error))?;
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)
            .map_err(|_| KeysError::Invalid("new device authority"))?;
        let now = Utc::now();
        let mut ca = CertificateParams::default();
        ca.distinguished_name
            .push(DnType::CommonName, "T3 Connect device authority");
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        set_validity(
            &mut ca,
            now,
            now + Duration::days(i64::from(CA_YEARS) * 365),
        );
        let ca = ca
            .self_signed(&ca_key)
            .map_err(|_| KeysError::Invalid("new device authority"))?;
        let mut secret = Zeroizing::new([0_u8; SECRET_LEN]);
        aws_lc_rs::rand::fill(&mut *secret).map_err(|_| KeysError::Invalid("random source"))?;

        write_new(directory, DEVICE_CA_KEY, &ca_key.serialize_pem())?;
        write_new(directory, DEVICE_CA, &ca.pem())?;
        // Last, because `exists` looks for it.
        write_new(directory, ROOT_SECRET, &URL_SAFE_NO_PAD.encode(*secret))
    }

    /// # Errors
    /// A file that is missing or is not what [`Self::create`] wrote.
    pub fn load(directory: &Path) -> Result<Self, KeysError> {
        let read = |name: &str| {
            let path = directory.join(name);
            std::fs::read_to_string(&path)
                .map(Zeroizing::new)
                .map_err(|error| KeysError::Io(path, error))
        };
        let secret = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(read(ROOT_SECRET)?.trim())
                .ok()
                .filter(|secret| secret.len() == SECRET_LEN)
                .ok_or(KeysError::Invalid("root secret"))?,
        );
        Ok(Self {
            root: hmac::Key::new(hmac::HMAC_SHA256, &secret),
            device_ca_key: KeyPair::from_pem(&read(DEVICE_CA_KEY)?)
                .map_err(|_| KeysError::Invalid("device authority key"))?,
            device_ca_pem: read(DEVICE_CA)?.to_string(),
        })
    }

    /// What device certificates chain to.
    #[must_use]
    pub fn device_ca_pem(&self) -> &str {
        &self.device_ca_pem
    }

    /// The key the edge proves itself to the relay with.
    pub(crate) fn edge_key(&self) -> Result<SigningKey, KeysError> {
        signing_key(&derive(&self.root, "edge", ""))
    }

    pub(crate) fn tenant(&self, tenant: Uuid, generation: u32) -> Result<Keys, KeysError> {
        let secret = derive(&self.root, "tenant", &format!("{tenant}:{generation}"));
        let secret = hmac::Key::new(hmac::HMAC_SHA256, &*secret);
        Ok(Keys {
            mint: signing_key(&derive(&secret, "mint", ""))?,
            sign_in: signing_key(&derive(&secret, "sign-in", ""))?,
            secret,
        })
    }

    /// A certificate for the key a device showed.
    pub(crate) fn device_certificate(
        &self,
        request: &DeviceRequest,
        tunnel_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<rcgen::Certificate, KeysError> {
        const FAILED: KeysError = KeysError::Invalid("device certificate");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "T3 Connect host");
        params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:device:{tunnel_id}")
                .try_into()
                .map_err(|_| FAILED)?,
        ));
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        set_validity(
            &mut params,
            now,
            now + Duration::days(DEVICE_CERTIFICATE_DAYS),
        );
        let issuer = Issuer::from_ca_cert_pem(&self.device_ca_pem, &self.device_ca_key)
            .map_err(|_| FAILED)?;
        params
            .signed_by(&RequestedKey(&request.public_key), &issuer)
            .map_err(|_| FAILED)
    }
}

/// The public half of a key only its device has.
struct RequestedKey<'a>(&'a [u8]);

impl PublicKeyData for RequestedKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ML_DSA_65
    }
}

/// One tenant's keys.  None of them is any other tenant's.
pub(crate) struct Keys {
    /// Signs what environments and clients check.
    pub(crate) mint: SigningKey,
    /// Signs ID tokens and nothing an environment would take.
    pub(crate) sign_in: SigningKey,
    secret: hmac::Key,
}

impl Keys {
    /// A keyed digest for one purpose.
    pub(crate) fn derive(&self, purpose: &str, value: &str) -> [u8; SECRET_LEN] {
        *derive(&self.secret, purpose, value)
    }

    /// The secret of a tunnel's connector.  It is not stored: whoever holds
    /// Redis but not the state directory cannot impersonate a host.
    pub(crate) fn connector_secret(&self, tunnel_id: Uuid) -> Zeroizing<[u8; SECRET_LEN]> {
        derive(&self.secret, "connector", &tunnel_id.simple().to_string())
    }

    /// 16 hex characters that name an environment's public endpoint.
    pub(crate) fn endpoint_key(&self, user_id: &str, environment_id: &str) -> String {
        let digest = self.derive(
            "endpoint",
            &format!("{}:{user_id}{environment_id}", user_id.len()),
        );
        digest[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

fn derive(key: &hmac::Key, purpose: &str, value: &str) -> Zeroizing<[u8; SECRET_LEN]> {
    let mut context = hmac::Context::with_key(key);
    context.update(&(purpose.len() as u64).to_be_bytes());
    context.update(purpose.as_bytes());
    context.update(value.as_bytes());
    let mut digest = Zeroizing::new([0; SECRET_LEN]);
    digest.copy_from_slice(context.sign().as_ref());
    digest
}

fn signing_key(seed: &[u8; SECRET_LEN]) -> Result<SigningKey, KeysError> {
    SigningKey::from_seed(seed).map_err(|_| KeysError::Invalid("derived key"))
}

/// Whole days, starting yesterday so that a host whose clock is behind
/// accepts the certificate.
fn set_validity(params: &mut CertificateParams, from: DateTime<Utc>, to: DateTime<Utc>) {
    let date = |at: DateTime<Utc>| {
        rcgen::date_time_ymd(
            at.year(),
            u8::try_from(at.month()).unwrap_or(1),
            u8::try_from(at.day()).unwrap_or(1),
        )
    };
    params.not_before = date(from - Duration::days(1));
    params.not_after = date(to);
}

fn write_new(directory: &Path, name: &str, contents: &str) -> Result<(), KeysError> {
    let path = directory.join(name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options.open(&path).and_then(|mut file| {
        file.write_all(contents.as_bytes())?;
        file.sync_all()
    });
    written.map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            KeysError::Exists(path)
        } else {
            KeysError::Io(path, error)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_secret_gives_every_tenant_its_own_keys() {
        let directory = std::env::temp_dir().join(format!("t3-connect-keys-{}", Uuid::new_v4()));
        assert!(!State::exists(&directory));
        State::create(&directory).unwrap();
        assert!(State::exists(&directory));
        assert!(matches!(
            State::create(&directory),
            Err(KeysError::Exists(_))
        ));
        let state = State::load(&directory).unwrap();
        let (ann, bob, id) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let keys = |tenant, generation| state.tenant(tenant, generation).unwrap();
        let first = keys(ann, 1);
        let again = State::load(&directory).unwrap().tenant(ann, 1).unwrap();
        assert_eq!(first.mint.public(), again.mint.public());
        assert_eq!(first.connector_secret(id), again.connector_secret(id));
        assert_ne!(first.mint.public(), first.sign_in.public());
        for other in [keys(bob, 1), keys(ann, 2)] {
            assert_ne!(first.mint.public(), other.mint.public());
            assert_ne!(first.sign_in.public(), other.sign_in.public());
            assert_ne!(first.connector_secret(id), other.connector_secret(id));
            assert_ne!(first.endpoint_key("u", "e"), other.endpoint_key("u", "e"));
        }
        assert_eq!(first.endpoint_key("u", "e").len(), 16);
        assert_ne!(first.endpoint_key("u", "e"), first.endpoint_key("ue", ""));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file = std::fs::metadata(directory.join(ROOT_SECRET)).unwrap();
            assert_eq!(file.permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
