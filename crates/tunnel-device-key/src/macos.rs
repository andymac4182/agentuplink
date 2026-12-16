use super::Error;

const MAX_REFERENCE: usize = 8 * 1024;
const PUBLIC_KEY_LENGTH: usize = 65;
const MAX_SIGNATURE_LENGTH: usize = 128;

const STATUS_OK: i32 = 0;
const STATUS_UNAVAILABLE: i32 = 1;
const STATUS_INVALID_REFERENCE: i32 = 2;

// The Swift implementation owns every Secure Enclave object. These C ABI
// calls exchange only caller-owned byte buffers and scalar lengths; no
// Objective-C or Core Foundation object crosses this boundary.
unsafe extern "C" {
    fn tunnel_device_key_swift_create(
        reference_out: *mut u8,
        reference_capacity: u64,
        reference_length_out: *mut u64,
        public_key_out: *mut u8,
        public_key_capacity: u64,
        public_key_length_out: *mut u64,
    ) -> i32;
    fn tunnel_device_key_swift_public_key(
        reference: *const u8,
        reference_length: u64,
        public_key_out: *mut u8,
        public_key_capacity: u64,
        public_key_length_out: *mut u64,
    ) -> i32;
    fn tunnel_device_key_swift_sign(
        reference: *const u8,
        reference_length: u64,
        message: *const u8,
        message_length: u64,
        signature_out: *mut u8,
        signature_capacity: u64,
        signature_length_out: *mut u64,
    ) -> i32;
}

/// An opaque CryptoKit Secure Enclave key representation and its public key.
pub(super) struct Key {
    reference: Vec<u8>,
    public_key: [u8; PUBLIC_KEY_LENGTH],
}

impl Drop for Key {
    fn drop(&mut self) {
        self.reference.fill(0);
    }
}

impl Key {
    pub(super) fn create() -> Result<(Self, Vec<u8>), Error> {
        let mut reference = SensitiveBuffer::<MAX_REFERENCE>::default();
        let mut reference_length = 0;
        let mut public_key = [0; PUBLIC_KEY_LENGTH];
        let mut public_key_length = 0;

        // SAFETY: all pointers refer to live, writable Rust buffers for the
        // exact capacities passed to Swift. Swift never retains these pointers
        // and reports lengths through the corresponding out-parameters.
        let status = unsafe {
            tunnel_device_key_swift_create(
                reference.bytes.as_mut_ptr(),
                MAX_REFERENCE as u64,
                &mut reference_length,
                public_key.as_mut_ptr(),
                PUBLIC_KEY_LENGTH as u64,
                &mut public_key_length,
            )
        };
        map_status(status)?;

        let reference_length = checked_output_length(reference_length, MAX_REFERENCE)?;
        let public_key_length = checked_output_length(public_key_length, PUBLIC_KEY_LENGTH)?;
        if reference_length == 0 || public_key_length != PUBLIC_KEY_LENGTH || public_key[0] != 0x04
        {
            return Err(Error::OperationFailed);
        }

        let reference = reference.bytes[..reference_length].to_vec();
        let key = Self {
            reference,
            public_key,
        };
        let reference_copy = key.reference.clone();
        Ok((key, reference_copy))
    }

    pub(super) fn open(reference: &[u8]) -> Result<Self, Error> {
        if reference.is_empty() || reference.len() > MAX_REFERENCE {
            return Err(Error::InvalidReference);
        }
        let reference_length = checked_input_length(reference.len())?;

        let mut public_key = [0; PUBLIC_KEY_LENGTH];
        let mut public_key_length = 0;
        // SAFETY: `reference` and `public_key` remain borrowed for the call,
        // and the Swift side copies the input before constructing CryptoKit's
        // value type. No pointer escapes this call.
        let status = unsafe {
            tunnel_device_key_swift_public_key(
                reference.as_ptr(),
                reference_length,
                public_key.as_mut_ptr(),
                PUBLIC_KEY_LENGTH as u64,
                &mut public_key_length,
            )
        };
        map_status(status)?;

        let public_key_length = checked_output_length(public_key_length, PUBLIC_KEY_LENGTH)?;
        if public_key_length != PUBLIC_KEY_LENGTH || public_key[0] != 0x04 {
            return Err(Error::InvalidReference);
        }

        Ok(Self {
            reference: reference.to_vec(),
            public_key,
        })
    }

    pub(super) fn public_key(&self) -> Result<Vec<u8>, Error> {
        if self.public_key[0] != 0x04 {
            return Err(Error::OperationFailed);
        }
        Ok(self.public_key.to_vec())
    }

    pub(super) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let reference_length = checked_input_length(self.reference.len())?;
        let message_length = checked_input_length(message.len())?;
        let mut signature = [0; MAX_SIGNATURE_LENGTH];
        let mut signature_length = 0;
        // SAFETY: the input and output buffers are valid for the lengths sent
        // to Swift. Swift copies both inputs and does not retain their pointers.
        let status = unsafe {
            tunnel_device_key_swift_sign(
                self.reference.as_ptr(),
                reference_length,
                message.as_ptr(),
                message_length,
                signature.as_mut_ptr(),
                MAX_SIGNATURE_LENGTH as u64,
                &mut signature_length,
            )
        };
        map_status(status)?;

        let signature_length = checked_output_length(signature_length, MAX_SIGNATURE_LENGTH)?;
        let signature = signature[..signature_length].to_vec();
        if !is_strict_ecdsa_der(&signature) {
            return Err(Error::OperationFailed);
        }
        Ok(signature)
    }
}

struct SensitiveBuffer<const N: usize> {
    bytes: [u8; N],
}

impl<const N: usize> Default for SensitiveBuffer<N> {
    fn default() -> Self {
        Self { bytes: [0; N] }
    }
}

impl<const N: usize> Drop for SensitiveBuffer<N> {
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}

fn map_status(status: i32) -> Result<(), Error> {
    match status {
        STATUS_OK => Ok(()),
        STATUS_UNAVAILABLE => Err(Error::Unavailable),
        STATUS_INVALID_REFERENCE => Err(Error::InvalidReference),
        _ => Err(Error::OperationFailed),
    }
}

fn checked_output_length(length: u64, capacity: usize) -> Result<usize, Error> {
    let length = usize::try_from(length).map_err(|_| Error::OperationFailed)?;
    if length > capacity {
        return Err(Error::OperationFailed);
    }
    Ok(length)
}

fn checked_input_length(length: usize) -> Result<u64, Error> {
    u64::try_from(length).map_err(|_| Error::OperationFailed)
}

fn is_strict_ecdsa_der(signature: &[u8]) -> bool {
    let mut cursor = 0;
    let Some(sequence) = read_der_tlv(signature, &mut cursor, 0x30) else {
        return false;
    };
    if cursor != signature.len() {
        return false;
    }

    let mut values = 0;
    let Some(r) = read_der_tlv(sequence, &mut values, 0x02) else {
        return false;
    };
    let Some(s) = read_der_tlv(sequence, &mut values, 0x02) else {
        return false;
    };
    values == sequence.len() && strict_positive_integer(r) && strict_positive_integer(s)
}

fn read_der_tlv<'a>(input: &'a [u8], cursor: &mut usize, tag: u8) -> Option<&'a [u8]> {
    if *input.get(*cursor)? != tag {
        return None;
    }
    *cursor += 1;
    let length = read_der_length(input, cursor)?;
    let end = cursor.checked_add(length)?;
    let value = input.get(*cursor..end)?;
    *cursor = end;
    Some(value)
}

fn read_der_length(input: &[u8], cursor: &mut usize) -> Option<usize> {
    let first = *input.get(*cursor)?;
    *cursor += 1;
    if first & 0x80 == 0 {
        return Some(first as usize);
    }

    let octets = (first & 0x7f) as usize;
    if octets == 0 || octets > 2 {
        return None;
    }
    let end = cursor.checked_add(octets)?;
    let bytes = input.get(*cursor..end)?;
    if bytes.first() == Some(&0) {
        return None;
    }
    *cursor = end;
    let mut length = 0usize;
    for byte in bytes {
        length = length.checked_mul(256)?.checked_add(*byte as usize)?;
    }
    (length >= 128).then_some(length)
}

fn strict_positive_integer(value: &[u8]) -> bool {
    if value.is_empty() || value.len() > 33 {
        return false;
    }
    if value[0] == 0 {
        value.len() > 1 && value[1] & 0x80 != 0
    } else {
        value[0] & 0x80 == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_lengths_are_bounded() {
        assert_eq!(checked_output_length(0, MAX_REFERENCE), Ok(0));
        assert_eq!(
            checked_output_length(MAX_REFERENCE as u64, MAX_REFERENCE),
            Ok(MAX_REFERENCE)
        );
        assert_eq!(
            checked_output_length(MAX_REFERENCE as u64 + 1, MAX_REFERENCE),
            Err(Error::OperationFailed)
        );
    }

    #[test]
    fn strict_der_accepts_canonical_ecdsa_signature() {
        let mut signature = vec![0x30, 0x44, 0x02, 0x20];
        signature.extend([0x11; 32]);
        signature.extend([0x02, 0x20]);
        signature.extend([0x22; 32]);
        assert!(is_strict_ecdsa_der(&signature));

        let mut non_canonical = signature;
        non_canonical[1] = 0x81;
        assert!(!is_strict_ecdsa_der(&non_canonical));
    }
}
