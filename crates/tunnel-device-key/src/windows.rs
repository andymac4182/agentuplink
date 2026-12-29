//! TPM-backed P-256 signing through the Microsoft Platform Crypto Provider.
//!
//! The CNG handles are deliberately kept behind this small module.  The only
//! unsafe code here is the pointer-based Windows FFI; every call is made with
//! lengths derived from fixed-size buffers or bounded property buffers, and
//! the owning `Key` releases the key before its provider.

use super::Error;
use aws_lc_rs::digest;
use std::mem::size_of;
use std::ptr::{null, null_mut};
use uuid::Uuid;
use windows_sys::Win32::Foundation::{NTE_BAD_PROVIDER, NTE_PROV_TYPE_NOT_DEF};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, MS_PLATFORM_CRYPTO_PROVIDER,
    NCRYPT_ALGORITHM_PROPERTY, NCRYPT_ALLOW_SIGNING_FLAG, NCRYPT_ECDSA_P256_ALGORITHM,
    NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_IMPL_HARDWARE_FLAG, NCRYPT_IMPL_SOFTWARE_FLAG,
    NCRYPT_IMPL_TYPE_PROPERTY, NCRYPT_KEY_HANDLE, NCRYPT_KEY_TYPE_PROPERTY,
    NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_NAME_PROPERTY, NCRYPT_PERSIST_FLAG, NCRYPT_PROV_HANDLE,
    NCRYPT_PROVIDER_HANDLE_PROPERTY, NCRYPT_SILENT_FLAG, NCryptCreatePersistedKey, NCryptDeleteKey,
    NCryptExportKey, NCryptFinalizeKey, NCryptFreeObject, NCryptGetProperty, NCryptOpenKey,
    NCryptOpenStorageProvider, NCryptSetProperty, NCryptSignHash,
};

const REFERENCE_MAGIC: &[u8] = b"agentuplink/windows-cng-p256/v1:";
const KEY_NAME_PREFIX: &str = "AgentUplink-DeviceKey-P256-v1-";
const P256_COORDINATE_LEN: usize = 32;
const P1363_SIGNATURE_LEN: usize = P256_COORDINATE_LEN * 2;
const ECC_PUBLIC_BLOB_LEN: usize = 8 + P1363_SIGNATURE_LEN;
const SEC1_PUBLIC_KEY_LEN: usize = 1 + P1363_SIGNATURE_LEN;
const MAX_PROPERTY_BYTES: u32 = 4096;
const PROVIDER_NAME: &str = "Microsoft Platform Crypto Provider";
const ALGORITHM_NAME: &str = "ECDSA_P256";

/// A persisted key and the provider handle through which it was opened.
pub(super) struct Key {
    provider: NCRYPT_PROV_HANDLE,
    handle: NCRYPT_KEY_HANDLE,
    // New keys stay provisional until the portable wrapper has successfully
    // signed a challenge, verified it and encoded the reference.
    provisional: bool,
}

impl Key {
    /// Create a fresh current-user key.  The generated reference contains no
    /// caller-chosen key name; the name is reconstructed from its UUID.
    pub(super) fn create() -> Result<(Self, Vec<u8>), Error> {
        let provider = open_provider()?;
        let uuid = Uuid::new_v4();
        let reference = reference_for(uuid);
        let key_name = key_name(uuid);
        let mut handle = 0;

        // SAFETY: `provider` is a live handle from `open_provider`, `handle`
        // points to initialized storage, and `key_name` is NUL-terminated and
        // alive for the duration of the call.  No overwrite flag is supplied.
        let status = unsafe {
            NCryptCreatePersistedKey(
                provider,
                &mut handle,
                NCRYPT_ECDSA_P256_ALGORITHM,
                key_name.as_ptr(),
                0,
                0,
            )
        };
        if status != 0 || handle == 0 {
            if handle != 0 {
                delete_or_free_key(handle);
            }
            free_handle(provider);
            return Err(Error::OperationFailed);
        }

        if let Err(error) = configure_and_finalize(handle) {
            delete_or_free_key(handle);
            free_handle(provider);
            return Err(error);
        }

        let key = Self {
            provider,
            handle,
            provisional: true,
        };
        key.verify_identity()?;
        Ok((key, reference))
    }

    pub(super) fn retain(mut self) -> Self {
        self.provisional = false;
        self
    }

    /// Reopen only a reference produced by `create`; arbitrary CNG key names
    /// are never accepted from the caller.
    pub(super) fn open(reference: &[u8]) -> Result<Self, Error> {
        let uuid = uuid_from_reference(reference)?;
        let provider = open_provider()?;
        let key_name = key_name(uuid);
        let mut handle = 0;

        // SAFETY: `provider` is live, `key_name` is a validated internal name,
        // and `handle` is an initialized out-parameter.  Silent mode prevents
        // a provider UI prompt from escaping this non-interactive API.
        let status = unsafe {
            NCryptOpenKey(
                provider,
                &mut handle,
                key_name.as_ptr(),
                0,
                NCRYPT_SILENT_FLAG,
            )
        };
        if status != 0 || handle == 0 {
            if handle != 0 {
                free_handle(handle);
            }
            free_handle(provider);
            return Err(Error::OperationFailed);
        }

        let key = Self {
            provider,
            handle,
            provisional: false,
        };
        key.verify_identity().map(|_| key)
    }

    /// Return the 65-byte SEC1 uncompressed public point.
    pub(super) fn public_key(&self) -> Result<Vec<u8>, Error> {
        export_public_key(self.handle)
    }

    /// Hash with SHA-256, sign with CNG ECDSA P-256, and return strict DER.
    pub(super) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let digest = digest::digest(&digest::SHA256, message);
        let mut signature = [0u8; P1363_SIGNATURE_LEN];
        let mut result = 0u32;

        // SAFETY: all pointers refer to live, fixed-size buffers for the call;
        // CNG consumes the precomputed SHA-256 digest and writes at most 64
        // bytes for a P-256 IEEE-P1363 signature.
        let status = unsafe {
            NCryptSignHash(
                self.handle,
                null(),
                digest.as_ref().as_ptr(),
                digest.as_ref().len() as u32,
                signature.as_mut_ptr(),
                signature.len() as u32,
                &mut result,
                NCRYPT_SILENT_FLAG,
            )
        };
        if status != 0 || result as usize != P1363_SIGNATURE_LEN {
            return Err(Error::OperationFailed);
        }
        super::p1363_to_der(&signature)
    }

    /// Delete this persisted key.  Dropping a `Key` only releases handles and
    /// intentionally retains the key for a later `open`.
    pub(super) fn delete(mut self) -> Result<(), Error> {
        if self.handle == 0 {
            return Err(Error::OperationFailed);
        }

        // SAFETY: `self.handle` is owned by this value and is not used again
        // after a successful NCryptDeleteKey call.
        let status = unsafe { NCryptDeleteKey(self.handle, NCRYPT_SILENT_FLAG) };
        if status == 0 {
            self.handle = 0;
            Ok(())
        } else {
            Err(Error::OperationFailed)
        }
    }

    fn verify_identity(&self) -> Result<Vec<u8>, Error> {
        verify_key_provider(self.handle)?;

        let algorithm = get_property(self.handle, NCRYPT_ALGORITHM_PROPERTY)?;
        if !utf16_property_equals(&algorithm, ALGORITHM_NAME) {
            return Err(Error::OperationFailed);
        }

        let usage = get_u32_property(self.handle, NCRYPT_KEY_USAGE_PROPERTY)?;
        if usage != NCRYPT_ALLOW_SIGNING_FLAG {
            return Err(Error::OperationFailed);
        }

        let export_policy = get_u32_property(self.handle, NCRYPT_EXPORT_POLICY_PROPERTY)?;
        if export_policy != 0 {
            return Err(Error::OperationFailed);
        }

        // Creation uses no NCRYPT_MACHINE_KEY_FLAG, so a reopened key must be
        // scoped to the current user rather than silently switching stores.
        let key_type = get_u32_property(self.handle, NCRYPT_KEY_TYPE_PROPERTY)?;
        if key_type != 0 {
            return Err(Error::OperationFailed);
        }

        export_public_key(self.handle)
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        if self.provisional && self.handle != 0 {
            delete_or_free_key(self.handle);
            self.handle = 0;
        }
        // SAFETY: these are the two handles owned by this value.  The key is
        // released first because the provider remains needed by the key.
        unsafe {
            if self.handle != 0 {
                let _ = NCryptFreeObject(self.handle);
                self.handle = 0;
            }
            if self.provider != 0 {
                let _ = NCryptFreeObject(self.provider);
                self.provider = 0;
            }
        }
    }
}

fn provider_open_error(status: i32) -> Error {
    // Only absence of a registered provider permits a first-enrollment
    // fallback. Permissions, TPM readiness and unexpected failures are not
    // evidence that the machine lacks hardware.
    match status {
        NTE_BAD_PROVIDER | NTE_PROV_TYPE_NOT_DEF => Error::Unavailable,
        _ => Error::OperationFailed,
    }
}

fn open_provider() -> Result<NCRYPT_PROV_HANDLE, Error> {
    let mut provider = 0;
    // SAFETY: `provider` is a valid out-parameter and the provider identifier
    // is a static, NUL-terminated Windows string supplied by windows-sys.
    let status =
        unsafe { NCryptOpenStorageProvider(&mut provider, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
    if status != 0 || provider == 0 {
        free_handle(provider);
        return Err(provider_open_error(status));
    }
    if let Err(error) = verify_provider(provider) {
        free_handle(provider);
        return Err(error);
    }
    Ok(provider)
}

fn verify_provider(provider: NCRYPT_PROV_HANDLE) -> Result<(), Error> {
    let name = get_property(provider, NCRYPT_NAME_PROPERTY)?;
    let flags = get_u32_property(provider, NCRYPT_IMPL_TYPE_PROPERTY)?;
    if !utf16_property_equals(&name, PROVIDER_NAME)
        || flags & NCRYPT_IMPL_HARDWARE_FLAG == 0
        || flags & NCRYPT_IMPL_SOFTWARE_FLAG != 0
    {
        return Err(Error::OperationFailed);
    }
    Ok(())
}

fn configure_and_finalize(handle: NCRYPT_KEY_HANDLE) -> Result<(), Error> {
    let usage = NCRYPT_ALLOW_SIGNING_FLAG.to_ne_bytes();
    set_property(handle, NCRYPT_KEY_USAGE_PROPERTY, &usage)?;
    let export_policy = 0u32.to_ne_bytes();
    set_property(handle, NCRYPT_EXPORT_POLICY_PROPERTY, &export_policy)?;

    // SAFETY: `handle` is the live, not-yet-finalized key from
    // NCryptCreatePersistedKey.  Silent mode is the only requested flag.
    let status = unsafe { NCryptFinalizeKey(handle, NCRYPT_SILENT_FLAG) };
    if status == 0 {
        Ok(())
    } else {
        Err(Error::OperationFailed)
    }
}

fn set_property(
    handle: NCRYPT_KEY_HANDLE,
    property: windows_sys::core::PCWSTR,
    value: &[u8],
) -> Result<(), Error> {
    // SAFETY: `value` is a live byte slice whose length is passed exactly to
    // CNG; the property name is a static NUL-terminated Windows string.
    let status = unsafe {
        NCryptSetProperty(
            handle,
            property,
            value.as_ptr(),
            value.len() as u32,
            NCRYPT_PERSIST_FLAG | NCRYPT_SILENT_FLAG,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(Error::OperationFailed)
    }
}

fn export_public_key(handle: NCRYPT_KEY_HANDLE) -> Result<Vec<u8>, Error> {
    let mut size = 0u32;
    // SAFETY: this is the documented size-query form; all optional pointers
    // are null and `size` is a valid out-parameter.
    let status = unsafe {
        NCryptExportKey(
            handle,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            null(),
            null_mut(),
            0,
            &mut size,
            NCRYPT_SILENT_FLAG,
        )
    };
    if status != 0 || size as usize != ECC_PUBLIC_BLOB_LEN {
        return Err(Error::OperationFailed);
    }

    let mut blob = vec![0u8; ECC_PUBLIC_BLOB_LEN];
    let mut actual = 0u32;
    // SAFETY: `blob` has exactly the size returned by the bounded query and
    // `actual` is a valid out-parameter.
    let status = unsafe {
        NCryptExportKey(
            handle,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            null(),
            blob.as_mut_ptr(),
            blob.len() as u32,
            &mut actual,
            NCRYPT_SILENT_FLAG,
        )
    };
    if status != 0 || actual as usize != ECC_PUBLIC_BLOB_LEN {
        return Err(Error::OperationFailed);
    }
    public_blob_to_sec1(&blob)
}

fn public_blob_to_sec1(blob: &[u8]) -> Result<Vec<u8>, Error> {
    if blob.len() != ECC_PUBLIC_BLOB_LEN {
        return Err(Error::OperationFailed);
    }
    let magic = u32::from_le_bytes(blob[0..4].try_into().expect("fixed blob header"));
    let coordinate_len = u32::from_le_bytes(blob[4..8].try_into().expect("fixed blob header"));
    if magic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC || coordinate_len as usize != P256_COORDINATE_LEN {
        return Err(Error::OperationFailed);
    }

    let mut public_key = Vec::with_capacity(SEC1_PUBLIC_KEY_LEN);
    public_key.push(0x04);
    public_key.extend_from_slice(&blob[8..]);
    Ok(public_key)
}

fn get_property(handle: usize, property: windows_sys::core::PCWSTR) -> Result<Vec<u8>, Error> {
    let mut size = 0u32;
    // SAFETY: this is the documented size-query form.  The property name is
    // static and `size` is a valid out-parameter.
    let status = unsafe {
        NCryptGetProperty(
            handle,
            property,
            null_mut(),
            0,
            &mut size,
            NCRYPT_SILENT_FLAG,
        )
    };
    if status != 0 || size == 0 || size > MAX_PROPERTY_BYTES {
        return Err(Error::OperationFailed);
    }

    let mut value = vec![0u8; size as usize];
    let mut actual = 0u32;
    // SAFETY: `value` is bounded by `MAX_PROPERTY_BYTES` and its exact length
    // is supplied to CNG; `actual` is a valid out-parameter.
    let status = unsafe {
        NCryptGetProperty(
            handle,
            property,
            value.as_mut_ptr(),
            value.len() as u32,
            &mut actual,
            NCRYPT_SILENT_FLAG,
        )
    };
    if status != 0 || actual == 0 || actual > size {
        return Err(Error::OperationFailed);
    }
    value.truncate(actual as usize);
    Ok(value)
}

fn get_u32_property(handle: usize, property: windows_sys::core::PCWSTR) -> Result<u32, Error> {
    let value = get_property(handle, property)?;
    if value.len() != size_of::<u32>() {
        return Err(Error::OperationFailed);
    }
    Ok(u32::from_ne_bytes(
        value.try_into().expect("fixed property size"),
    ))
}

fn verify_key_provider(handle: NCRYPT_KEY_HANDLE) -> Result<(), Error> {
    let value = get_property(handle, NCRYPT_PROVIDER_HANDLE_PROPERTY)?;
    if value.len() != size_of::<usize>() {
        return Err(Error::OperationFailed);
    }
    let mut bytes = [0u8; size_of::<usize>()];
    bytes.copy_from_slice(&value);
    let provider = usize::from_ne_bytes(bytes);
    if provider == 0 {
        return Err(Error::OperationFailed);
    }

    // The property returns another owned provider handle. Verify the
    // provider while that handle is live. Handles need not be equal.
    let checked = verify_provider(provider);
    // SAFETY: CNG returned this owned provider reference.
    let status = unsafe { NCryptFreeObject(provider) };
    if status != 0 {
        return Err(Error::OperationFailed);
    }
    checked
}

fn utf16_property_equals(value: &[u8], expected: &str) -> bool {
    let (units, rest) = value.as_chunks::<2>();
    rest.is_empty()
        && units
            .strip_suffix(&[[0, 0]])
            .unwrap_or(units)
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .eq(expected.encode_utf16())
}

fn reference_for(uuid: Uuid) -> Vec<u8> {
    let mut reference = Vec::with_capacity(REFERENCE_MAGIC.len() + 16);
    reference.extend_from_slice(REFERENCE_MAGIC);
    reference.extend_from_slice(uuid.as_bytes());
    reference
}

fn uuid_from_reference(reference: &[u8]) -> Result<Uuid, Error> {
    if reference.len() != REFERENCE_MAGIC.len() + 16 || !reference.starts_with(REFERENCE_MAGIC) {
        return Err(Error::InvalidReference);
    }
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&reference[REFERENCE_MAGIC.len()..]);
    let uuid = Uuid::from_bytes(bytes);
    let uuid_bytes = uuid.as_bytes();
    if uuid.is_nil() || uuid_bytes[6] & 0xf0 != 0x40 || uuid_bytes[8] & 0xc0 != 0x80 {
        return Err(Error::InvalidReference);
    }
    Ok(uuid)
}

fn key_name(uuid: Uuid) -> Vec<u16> {
    KEY_NAME_PREFIX
        .encode_utf16()
        .chain(uuid.hyphenated().to_string().encode_utf16())
        .chain(std::iter::once(0))
        .collect()
}

fn free_handle(handle: usize) {
    if handle != 0 {
        // SAFETY: callers pass an owned provider or key handle that was not
        // transferred to NCryptDeleteKey.
        unsafe {
            let _ = NCryptFreeObject(handle);
        }
    }
}

fn delete_or_free_key(handle: NCRYPT_KEY_HANDLE) {
    // SAFETY: `handle` is an owned persisted key handle.  NCryptDeleteKey
    // releases it on success; on failure the documented fallback is to free
    // the still-owned handle explicitly.
    let status = unsafe { NCryptDeleteKey(handle, NCRYPT_SILENT_FLAG) };
    if status != 0 {
        free_handle(handle);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_properties_allow_only_one_optional_utf16_terminator() {
        let expected = "TPM";
        let mut bytes: Vec<_> = expected.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(utf16_property_equals(&bytes, expected));
        bytes.push(0);
        assert!(!utf16_property_equals(&bytes, expected));
        bytes.push(0);
        assert!(utf16_property_equals(&bytes, expected));
        assert!(!utf16_property_equals(&bytes, "T"));
        bytes.extend_from_slice(&[0, 0]);
        assert!(!utf16_property_equals(&bytes, expected));
    }

    #[test]
    fn hardware_provider_errors_cannot_enable_software_fallback() {
        use windows_sys::Win32::Foundation::{NTE_DEVICE_NOT_READY, NTE_NO_MEMORY, NTE_PERM};
        for status in [0, NTE_DEVICE_NOT_READY, NTE_PERM, NTE_NO_MEMORY] {
            assert_eq!(provider_open_error(status), Error::OperationFailed);
        }
        assert_eq!(provider_open_error(NTE_BAD_PROVIDER), Error::Unavailable);
    }

    #[test]
    fn reference_is_internal_and_requires_uuid_v4() {
        let uuid = Uuid::from_bytes([
            0x10, 0x20, 0x30, 0x40, 0x50, 0x64, 0x47, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0,
            0xf0, 0x01,
        ]);
        let reference = reference_for(uuid);
        assert!(matches!(uuid_from_reference(&reference), Ok(found) if found == uuid));

        let mut wrong_magic = reference.clone();
        wrong_magic[0] ^= 1;
        assert!(matches!(
            uuid_from_reference(&wrong_magic),
            Err(Error::InvalidReference)
        ));

        let mut wrong_version = reference;
        wrong_version[REFERENCE_MAGIC.len() + 6] = 0x14;
        assert!(matches!(
            uuid_from_reference(&wrong_version),
            Err(Error::InvalidReference)
        ));
    }

    #[test]
    fn public_blob_is_exact_p256_to_sec1_conversion() {
        let mut blob = vec![0u8; ECC_PUBLIC_BLOB_LEN];
        blob[0..4].copy_from_slice(&BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes());
        blob[4..8].copy_from_slice(&(P256_COORDINATE_LEN as u32).to_le_bytes());
        blob[8] = 1;
        blob[8 + P256_COORDINATE_LEN] = 2;
        let public_key = public_blob_to_sec1(&blob).expect("valid P-256 blob");
        assert_eq!(public_key.len(), SEC1_PUBLIC_KEY_LEN);
        assert_eq!(public_key[0], 0x04);
        assert_eq!(public_key[1], 1);
        assert_eq!(public_key[1 + P256_COORDINATE_LEN], 2);

        blob[0] = 0;
        assert!(matches!(
            public_blob_to_sec1(&blob),
            Err(Error::OperationFailed)
        ));
    }

    #[test]
    fn key_name_is_derived_from_the_reference_uuid() {
        let uuid = Uuid::from_bytes([
            0x10, 0x20, 0x30, 0x40, 0x50, 0x64, 0x47, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0,
            0xf0, 0x01,
        ]);
        let name = key_name(uuid);
        assert_eq!(name.last(), Some(&0));
        assert!(name.len() < 128);
        assert!(
            String::from_utf16(&name[..name.len() - 1])
                .expect("ASCII key name")
                .starts_with(KEY_NAME_PREFIX)
        );
    }
}
