//! What the relay must keep secret and keep.
//!
//! Every key of every tenant comes from one root secret, so there is one
//! thing to back up and every relay with it agrees.  A lost root secret
//! ends every address and sign-in.  The device authority is beside it: connectors
//! of all tenants open their sessions at one name.

use std::{
    fmt,
    io::Write,
    path::{Path, PathBuf},
};

use crate::jwt::SigningKey;
use aws_lc_rs::hmac;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Datelike, Duration, Utc};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PublicKeyData, SanType,
};
use tunnel_connector::{DeviceRequest, SECRET_LEN};
use uuid::Uuid;
use zeroize::Zeroizing;

const DEVICE_CA_KEY: &str = "device-ca-key.pem";
const DEVICE_CA: &str = "device-ca.pem";
const ROOT_SECRET: &str = "root-secret";
/// The directory with the keys of tenants that came from another server.
const MOVED_KEYS: &str = "moved-keys";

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
                "{} already exists; new keys would end every address",
                path.display()
            ),
            Self::Invalid(what) => write!(formatter, "the {what} cannot be used"),
        }
    }
}

impl std::error::Error for KeysError {}

/// The files of `public.state_dir`.
pub struct State {
    directory: PathBuf,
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
            .push(DnType::CommonName, "Agent Uplink device authority");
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
        let secret = read_secret(&read(ROOT_SECRET)?)?;
        Ok(Self {
            directory: directory.to_owned(),
            root: hmac::Key::new(hmac::HMAC_SHA256, &*secret),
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
    pub fn edge_key(&self) -> Result<SigningKey, KeysError> {
        signing_key(&derive(&self.root, "edge", ""))
    }

    /// The keys of a tenant.  `moved` is the generation of those it came with
    /// from another server.
    ///
    /// # Errors
    /// The file of a key that came along, when it is missing or damaged.
    pub fn tenant(
        &self,
        tenant: Uuid,
        generation: u32,
        moved: Option<u32>,
    ) -> Result<Keys, KeysError> {
        let secret = self.tenant_secret(tenant, generation, moved)?;
        let secret = hmac::Key::new(hmac::HMAC_SHA256, &*secret);
        Ok(Keys {
            sign_in: signing_key(&derive(&secret, "sign-in", ""))?,
            secret,
        })
    }

    /// What all keys of a tenant come from.
    pub(crate) fn tenant_secret(
        &self,
        tenant: Uuid,
        generation: u32,
        moved: Option<u32>,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, KeysError> {
        if moved != Some(generation) {
            return Ok(derive(
                &self.root,
                "tenant",
                &format!("{tenant}:{generation}"),
            ));
        }
        let path = self.moved_key(tenant, generation);
        let text = std::fs::read_to_string(&path)
            .map(Zeroizing::new)
            .map_err(|error| KeysError::Io(path, error))?;
        read_secret(&text)
    }

    fn moved_key(&self, tenant: Uuid, generation: u32) -> PathBuf {
        let name = format!("{}-{generation}", tenant.simple());
        self.directory.join(MOVED_KEYS).join(name)
    }

    /// Keep the key that a tenant came with from another server.  Every relay
    /// needs the file.
    ///
    /// # Errors
    /// A file that cannot be written, or that holds another key.
    pub(crate) fn keep_key(
        &self,
        tenant: Uuid,
        generation: u32,
        secret: &[u8; SECRET_LEN],
    ) -> Result<(), KeysError> {
        let directory = self.directory.join(MOVED_KEYS);
        std::fs::create_dir_all(&directory)
            .map_err(|error| KeysError::Io(directory.clone(), error))?;
        let path = self.moved_key(tenant, generation);
        if path.exists() {
            let kept = self.tenant_secret(tenant, generation, Some(generation))?;
            return if *kept == *secret {
                Ok(())
            } else {
                Err(KeysError::Exists(path))
            };
        }
        let name = format!("{}-{generation}", tenant.simple());
        write_new(&directory, &name, &URL_SAFE_NO_PAD.encode(secret))
    }

    /// A certificate for the key a device showed.
    pub fn device_certificate(
        &self,
        request: &DeviceRequest,
        tunnel_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<rcgen::Certificate, KeysError> {
        const FAILED: KeysError = KeysError::Invalid("device certificate");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "Agent Uplink device");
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
pub struct Keys {
    /// Signs ID and access tokens, and nothing else.
    pub sign_in: SigningKey,
    secret: hmac::Key,
}

impl Keys {
    /// A keyed digest for one purpose.
    pub fn derive(&self, purpose: &str, value: &str) -> [u8; SECRET_LEN] {
        *derive(&self.secret, purpose, value)
    }

    /// The secret of a tunnel's connector.  It is not stored: whoever holds
    /// Redis but not the state directory cannot impersonate a host.
    pub fn connector_secret(&self, tunnel_id: Uuid) -> Zeroizing<[u8; SECRET_LEN]> {
        derive(&self.secret, "connector", &tunnel_id.simple().to_string())
    }

    /// A signing key of its own for each purpose an adapter has.
    ///
    /// # Errors
    /// Never for a key this relay derived.
    pub fn signing_key(&self, purpose: &str) -> Result<SigningKey, KeysError> {
        signing_key(&derive(&self.secret, "adapter-key", purpose))
    }
}

/// A secret as [`write_new`] was given it.
pub(crate) fn read_secret(text: &str) -> Result<Zeroizing<[u8; SECRET_LEN]>, KeysError> {
    let bytes = URL_SAFE_NO_PAD.decode(text.trim()).map(Zeroizing::new);
    let bytes = bytes.map_err(|_| KeysError::Invalid("secret"))?;
    let mut secret = Zeroizing::new([0; SECRET_LEN]);
    if bytes.len() != SECRET_LEN {
        return Err(KeysError::Invalid("secret"));
    }
    secret.copy_from_slice(&bytes);
    Ok(secret)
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
        let directory = std::env::temp_dir().join(format!("public-keys-{}", Uuid::new_v4()));
        assert!(!State::exists(&directory));
        State::create(&directory).unwrap();
        assert!(State::exists(&directory));
        assert!(matches!(
            State::create(&directory),
            Err(KeysError::Exists(_))
        ));
        let state = State::load(&directory).unwrap();
        let (ann, bob, id) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let keys = |tenant, generation| state.tenant(tenant, generation, None).unwrap();
        let first = keys(ann, 1);
        let again = State::load(&directory)
            .unwrap()
            .tenant(ann, 1, None)
            .unwrap();
        assert_eq!(first.sign_in.public(), again.sign_in.public());
        assert_eq!(first.connector_secret(id), again.connector_secret(id));
        let mint = first.signing_key("mint").unwrap();
        assert_ne!(mint.public(), first.sign_in.public());
        for other in [keys(bob, 1), keys(ann, 2)] {
            assert_ne!(mint.public(), other.signing_key("mint").unwrap().public());
            assert_ne!(first.sign_in.public(), other.sign_in.public());
            assert_ne!(first.connector_secret(id), other.connector_secret(id));
        }

        // Bob moves here with his own.
        let other = std::env::temp_dir().join(format!("public-keys-{}", Uuid::new_v4()));
        State::create(&other).unwrap();
        let there = State::load(&other).unwrap();
        assert!(there.tenant(bob, 1, Some(1)).is_err());
        there
            .keep_key(bob, 1, &state.tenant_secret(bob, 1, None).unwrap())
            .unwrap();
        there
            .keep_key(bob, 1, &state.tenant_secret(bob, 1, None).unwrap())
            .unwrap();
        assert!(matches!(
            there.keep_key(bob, 1, &[7; SECRET_LEN]),
            Err(KeysError::Exists(_))
        ));
        let moved = there.tenant(bob, 1, Some(1)).unwrap();
        assert_eq!(moved.sign_in.public(), keys(bob, 1).sign_in.public());
        assert_eq!(
            moved.connector_secret(id),
            keys(bob, 1).connector_secret(id)
        );
        let next = there.tenant(bob, 2, Some(1)).unwrap();
        assert_ne!(next.sign_in.public(), keys(bob, 2).sign_in.public());
        std::fs::remove_dir_all(&other).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file = std::fs::metadata(directory.join(ROOT_SECRET)).unwrap();
            assert_eq!(file.permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
