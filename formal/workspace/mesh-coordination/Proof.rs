use std::sync::Arc;

// BEGIN SOURCE: namespace_limit
pub const MAX_NAMESPACE_BYTES: usize = 128;
// END SOURCE: namespace_limit

// BEGIN SOURCE: name_limit
pub const MAX_NAME_BYTES: usize = 512;
// END SOURCE: name_limit

// BEGIN SOURCE: internal_namespace
const INTERNAL_NAMESPACE: &str = "__mesh_coordination_internal_v1";
// END SOURCE: internal_namespace

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
// BEGIN SOURCE: key_error
pub enum LeaseKeyError {
    EmptyNamespace,
    EmptyName,
    NamespaceTooLong,
    NameTooLong,
    ReservedNamespace,
    InvalidNamespaceCharacter,
    InvalidNameCharacter,
}
// END SOURCE: key_error

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
// BEGIN SOURCE: lease_key_struct
pub struct LeaseKey {
    namespace: Arc<str>,
    name: Arc<str>,
    internal: bool,
}
// END SOURCE: lease_key_struct

impl LeaseKey {
    // BEGIN SOURCE: key_new
    pub fn new(namespace: impl AsRef<str>, name: impl AsRef<str>) -> Result<Self, LeaseKeyError> {
        let namespace = namespace.as_ref();
        let name = name.as_ref();

        if namespace.is_empty() {
            return Err(LeaseKeyError::EmptyNamespace);
        }
        if name.is_empty() {
            return Err(LeaseKeyError::EmptyName);
        }
        if namespace.len() > MAX_NAMESPACE_BYTES {
            return Err(LeaseKeyError::NamespaceTooLong);
        }
        if name.len() > MAX_NAME_BYTES {
            return Err(LeaseKeyError::NameTooLong);
        }
        if namespace.starts_with(INTERNAL_NAMESPACE) {
            return Err(LeaseKeyError::ReservedNamespace);
        }
        if !valid_segment(namespace) {
            return Err(LeaseKeyError::InvalidNamespaceCharacter);
        }
        if !valid_segment(name) {
            return Err(LeaseKeyError::InvalidNameCharacter);
        }

        Ok(Self {
            namespace: Arc::from(namespace),
            name: Arc::from(name),
            internal: false,
        })
    }
    // END SOURCE: key_new
}

// BEGIN SOURCE: valid_segment
fn valid_segment(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/'))
}
// END SOURCE: valid_segment

const NAMESPACE_CASE_BYTES: [u8; MAX_NAMESPACE_BYTES + 1] = {
    let mut bytes = [b'a'; MAX_NAMESPACE_BYTES + 1];
    bytes[0] = b' ';
    bytes
};
const NAMESPACE_CASE: &str = match std::str::from_utf8(&NAMESPACE_CASE_BYTES) {
    Ok(value) => value,
    Err(_) => panic!("ASCII proof fixture must be UTF-8"),
};
const NAME_CASE_BYTES: [u8; MAX_NAME_BYTES + 1] = {
    let mut bytes = [b'b'; MAX_NAME_BYTES + 1];
    bytes[0] = b' ';
    bytes
};
const NAME_CASE: &str = match std::str::from_utf8(&NAME_CASE_BYTES) {
    Ok(value) => value,
    Err(_) => panic!("ASCII proof fixture must be UTF-8"),
};

#[kani::proof]
#[kani::unwind(10)]
fn public_lease_key_lengths_and_precedence_are_enforced() {
    let namespace_case = kani::any::<u8>() % 4;
    let name_case = kani::any::<u8>() % 4;
    let namespace = match namespace_case {
        0 => "",
        1 => "a",
        2 => &NAMESPACE_CASE[..MAX_NAMESPACE_BYTES],
        _ => NAMESPACE_CASE,
    };
    let name = match name_case {
        0 => "",
        1 => "b",
        2 => &NAME_CASE[..MAX_NAME_BYTES],
        _ => NAME_CASE,
    };
    let result = LeaseKey::new(namespace, name);

    if namespace_case == 0 {
        assert!(matches!(&result, Err(LeaseKeyError::EmptyNamespace)));
    } else if name_case == 0 {
        assert!(matches!(&result, Err(LeaseKeyError::EmptyName)));
    } else if namespace_case == 3 {
        assert!(matches!(&result, Err(LeaseKeyError::NamespaceTooLong)));
    } else if name_case == 3 {
        assert!(matches!(&result, Err(LeaseKeyError::NameTooLong)));
    } else if namespace_case == 2 {
        assert!(matches!(
            &result,
            Err(LeaseKeyError::InvalidNamespaceCharacter)
        ));
    } else if name_case == 2 {
        assert!(matches!(&result, Err(LeaseKeyError::InvalidNameCharacter)));
    } else {
        let key = result.as_ref().unwrap();
        assert_eq!(key.namespace.as_ref(), namespace);
        assert_eq!(key.name.as_ref(), name);
        assert!(!key.internal);
    }

    kani::cover!(namespace_case == 1 && name_case == 1);
    kani::cover!(namespace_case == 0);
    kani::cover!(namespace_case != 0 && name_case == 0);
    kani::cover!(namespace_case == 3 && name_case != 0);
    kani::cover!(namespace_case == 1 && name_case == 3);
    kani::cover!(namespace_case == 2 && name_case == 1);
    kani::cover!(namespace_case == 1 && name_case == 2);
}

#[kani::proof]
#[kani::unwind(40)]
fn reserved_namespace_and_invalid_segments_are_refused() {
    let reserved_result = LeaseKey::new(
        concat!("__mesh_coordination_internal_v1", "/tenant"),
        "object",
    );
    assert!(matches!(
        &reserved_result,
        Err(LeaseKeyError::ReservedNamespace)
    ));
    let invalid_namespace = LeaseKey::new("tenant space", "object");
    assert!(matches!(
        &invalid_namespace,
        Err(LeaseKeyError::InvalidNamespaceCharacter)
    ));
    let invalid_name = LeaseKey::new("tenant", "object space");
    assert!(matches!(
        &invalid_name,
        Err(LeaseKeyError::InvalidNameCharacter)
    ));
    kani::cover!(matches!(&reserved_result, Err(LeaseKeyError::ReservedNamespace)));
    kani::cover!(matches!(&invalid_namespace, Err(LeaseKeyError::InvalidNamespaceCharacter)));
    kani::cover!(matches!(&invalid_name, Err(LeaseKeyError::InvalidNameCharacter)));
}
