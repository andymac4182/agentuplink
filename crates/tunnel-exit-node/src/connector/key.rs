//! The device's own key, which never leaves this machine.

use std::{io::Write, path::Path};

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ML_DSA_65};
use uuid::Uuid;
use zeroize::Zeroizing;

/// A key and the request that shows it to the relay.
pub(super) struct DeviceKey {
    pub(super) pem: Zeroizing<String>,
    pub(super) request: String,
}

/// The key of `device` in `directory`, made when there is none.
///
/// # Errors
/// A directory or file that cannot be used, or that others can read.
pub(super) fn load_or_create(directory: &Path, device: Uuid) -> Result<DeviceKey, String> {
    let path = directory.join(format!("device-{device}.key"));
    let at = |error: std::io::Error| format!("{}: {error}", path.display());
    let pem = match read(&path) {
        Ok(pem) => pem,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            create(directory, &path).map_err(at)?;
            // Of two connectors that started together, one key was kept.
            read(&path).map_err(at)?
        }
        Err(error) => return Err(at(error)),
    };
    let key = KeyPair::from_pem(&pem)
        .ok()
        .filter(|key| key.is_compatible(&PKCS_ML_DSA_65))
        .ok_or_else(|| format!("{}: not an ML-DSA-65 key", path.display()))?;
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, format!("device/{device}"));
    let request = params
        .serialize_request(&key)
        .and_then(|request| request.pem())
        .map_err(|error| format!("certificate request: {error}"))?;
    Ok(DeviceKey { pem, request })
}

fn read(path: &Path) -> std::io::Result<Zeroizing<String>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
            return Err(std::io::Error::other("others can read this key"));
        }
    }
    std::fs::read_to_string(path).map(Zeroizing::new)
}

/// Write a new key beside `path` and link it into place, so a key there is
/// always whole and never replaced.
fn create(directory: &Path, path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(directory)?;
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(std::io::Error::other)?;
    let pem = Zeroizing::new(key.serialize_pem());
    let staged = directory.join(format!(".key-{}", Uuid::new_v4()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options.open(&staged).and_then(|mut file| {
        file.write_all(pem.as_bytes())?;
        file.sync_all()?;
        match std::fs::hard_link(&staged, path) {
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            linked => linked,
        }
    });
    let _ = std::fs::remove_file(&staged);
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_connector::DeviceRequest;

    #[test]
    fn a_device_keeps_the_key_it_made() {
        let home = tempfile::tempdir().expect("directory");
        let directory = home.path().join("state");
        let device = Uuid::from_u128(7);
        let first = load_or_create(&directory, device).expect("made");
        let again = load_or_create(&directory, device).expect("kept");
        assert_eq!(*first.pem, *again.pem);
        let shown = DeviceRequest::verify(device, &first.request).expect("a request");
        assert_eq!(
            shown,
            DeviceRequest::verify(device, &again.request).expect("a request")
        );
        let other = load_or_create(&directory, Uuid::from_u128(8)).expect("another");
        assert_ne!(*first.pem, *other.pem);
        // One file for each device, and nothing staged.
        assert_eq!(std::fs::read_dir(&directory).expect("list").count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn a_key_that_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().expect("directory");
        let device = Uuid::from_u128(7);
        load_or_create(home.path(), device).expect("made");
        let path = home.path().join(format!("device-{device}.key"));
        let open = std::fs::Permissions::from_mode(0o644);
        std::fs::set_permissions(&path, open).expect("chmod");
        assert!(load_or_create(home.path(), device).is_err());
    }
}
