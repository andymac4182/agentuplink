//! What the server must keep secret and keep: a lost mint key unlinks every
//! environment, and a lost connector secret stops every connector.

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
    KeyUsagePurpose, SanType,
};
use t3_connect_core::jwt::SigningKey;
use t3_connect_tunnel::{SECRET_LEN, device_key_pem};
use uuid::Uuid;
use zeroize::Zeroizing;

const MINT_KEY: &str = "mint-key.pem";
const DEVICE_CA_KEY: &str = "device-ca-key.pem";
const DEVICE_CA: &str = "device-ca.pem";
const SERVER_SECRET: &str = "server-secret";
const INCARNATION: &str = "deployment-incarnation";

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
                "{} already exists; a new key would unlink every environment",
                path.display()
            ),
            Self::Invalid(what) => write!(formatter, "the {what} cannot be used"),
        }
    }
}

impl std::error::Error for KeysError {}

pub struct Keys {
    pub(crate) mint: SigningKey,
    pub(crate) device_ca_pem: String,
    device_ca_key: KeyPair,
    secret: hmac::Key,
    pub(crate) incarnation: String,
}

impl fmt::Debug for Keys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Keys").finish_non_exhaustive()
    }
}

impl Keys {
    /// Whether a directory already holds this server's keys.
    pub fn exist(directory: &Path) -> bool {
        directory.join(MINT_KEY).exists()
    }

    /// Create every file.  Nothing is overwritten.
    pub fn create(directory: &Path) -> Result<(), KeysError> {
        std::fs::create_dir_all(directory)
            .map_err(|error| KeysError::Io(directory.to_owned(), error))?;
        let mint = SigningKey::generate_pem().map_err(|_| KeysError::Invalid("new mint key"))?;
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

        write_new(directory, SERVER_SECRET, &URL_SAFE_NO_PAD.encode(*secret))?;
        write_new(directory, INCARNATION, &Uuid::new_v4().to_string())?;
        write_new(directory, DEVICE_CA_KEY, &ca_key.serialize_pem())?;
        write_new(directory, DEVICE_CA, &ca.pem())?;
        // Last, because `exist` looks for it.
        write_new(directory, MINT_KEY, &mint)
    }

    pub fn load(directory: &Path) -> Result<Self, KeysError> {
        let read = |name: &str| {
            let path = directory.join(name);
            std::fs::read_to_string(&path)
                .map(Zeroizing::new)
                .map_err(|error| KeysError::Io(path, error))
        };
        let secret = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(read(SERVER_SECRET)?.trim())
                .ok()
                .filter(|secret| secret.len() == SECRET_LEN)
                .ok_or(KeysError::Invalid("server secret"))?,
        );
        Ok(Self {
            mint: SigningKey::from_pem(&read(MINT_KEY)?)
                .map_err(|_| KeysError::Invalid("mint key"))?,
            device_ca_key: KeyPair::from_pem(&read(DEVICE_CA_KEY)?)
                .map_err(|_| KeysError::Invalid("device authority key"))?,
            device_ca_pem: read(DEVICE_CA)?.to_string(),
            secret: hmac::Key::new(hmac::HMAC_SHA256, &secret),
            incarnation: read(INCARNATION)?.trim().to_owned(),
        })
    }

    /// A keyed digest for one purpose.
    pub(crate) fn derive(&self, purpose: &str, value: &str) -> [u8; SECRET_LEN] {
        let mut context = hmac::Context::with_key(&self.secret);
        context.update(&(purpose.len() as u64).to_be_bytes());
        context.update(purpose.as_bytes());
        context.update(value.as_bytes());
        let mut digest = [0; SECRET_LEN];
        digest.copy_from_slice(context.sign().as_ref());
        digest
    }

    /// The secret of a tunnel's connector.  It is not stored: whoever holds
    /// Redis but not this directory cannot impersonate a host.
    pub(crate) fn connector_secret(&self, tunnel_id: Uuid) -> Zeroizing<[u8; SECRET_LEN]> {
        Zeroizing::new(self.derive("connector", &tunnel_id.simple().to_string()))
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

    /// A certificate for the key a tunnel's connector derives.
    pub(crate) fn device_certificate(
        &self,
        tunnel_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<rcgen::Certificate, KeysError> {
        const FAILED: KeysError = KeysError::Invalid("device certificate");
        let key = KeyPair::from_pem(&device_key_pem(&self.connector_secret(tunnel_id)))
            .map_err(|_| FAILED)?;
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
        params.signed_by(&key, &issuer).map_err(|_| FAILED)
    }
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
    fn keys_are_created_once_and_read_back() {
        let directory = std::env::temp_dir().join(format!("t3-connect-keys-{}", Uuid::new_v4()));
        assert!(!Keys::exist(&directory));
        Keys::create(&directory).unwrap();
        assert!(Keys::exist(&directory));
        assert!(matches!(
            Keys::create(&directory),
            Err(KeysError::Exists(_))
        ));
        let (first, second) = (
            Keys::load(&directory).unwrap(),
            Keys::load(&directory).unwrap(),
        );
        let id = Uuid::new_v4();
        assert_eq!(*first.connector_secret(id), *second.connector_secret(id));
        assert_ne!(
            *first.connector_secret(id),
            *first.connector_secret(Uuid::new_v4())
        );
        assert_eq!(first.endpoint_key("u", "e").len(), 16);
        assert_ne!(first.endpoint_key("u", "e"), first.endpoint_key("ue", ""));
        first.device_certificate(id, Utc::now()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(directory.join(MINT_KEY))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
