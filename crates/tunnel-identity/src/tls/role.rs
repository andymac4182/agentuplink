pub(super) const DEVICE_ROLE_PREFIX: &str = "urn:agent-tunnel:device:";
pub(super) const PEER_ROLE_PREFIX: &str = "urn:agent-tunnel:peer:";

/// The authenticated role encoded by a leaf certificate's URI SAN.
///
/// The URI SAN is an identity hint only.  A relay must still map the
/// fingerprint and role identifier to its authoritative credential record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CertificateRole {
    /// A desktop/connector device identity.
    Device {
        /// Stable device identifier from the URI SAN.
        id: String,
    },
    /// A private relay peer identity.
    Peer {
        /// Stable relay-node identifier from the URI SAN.
        id: String,
    },
}

impl CertificateRole {
    /// Return the role's stable catalogue identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Device { id } | Self::Peer { id } => id,
        }
    }

    /// Return whether this is a device role.
    #[must_use]
    pub const fn is_device(&self) -> bool {
        matches!(self, Self::Device { .. })
    }

    /// Return whether this is a peer role.
    #[must_use]
    pub const fn is_peer(&self) -> bool {
        matches!(self, Self::Peer { .. })
    }
}

/// A parsed Subject Alternative Name value retained for audit and policy
/// checks.  The raw certificate remains outside the application request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SanName {
    /// DNS SAN.
    Dns(String),
    /// URI SAN.
    Uri(String),
    /// RFC 822/e-mail SAN.
    Rfc822(String),
    /// IP address SAN represented as lower-case hexadecimal bytes.
    Ip(String),
    /// Directory name SAN.
    Directory(String),
    /// Other or unsupported GeneralName values rendered for diagnostics.
    Other(String),
}

impl SanName {
    fn as_role_uri(&self) -> Option<&str> {
        match self {
            Self::Uri(uri) => Some(uri),
            _ => None,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum InvalidRole {
    Empty,
    MissingOrMultiple,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum RoleRef<'a> {
    Device(&'a str),
    Peer(&'a str),
}

pub(super) fn extract(sans: &[SanName]) -> Result<CertificateRole, InvalidRole> {
    let candidates = sans
        .iter()
        .filter_map(SanName::as_role_uri)
        .filter_map(classify);
    unique(candidates).map(|role| match role {
        RoleRef::Device(id) => CertificateRole::Device { id: id.to_owned() },
        RoleRef::Peer(id) => CertificateRole::Peer { id: id.to_owned() },
    })
}

fn classify(uri: &str) -> Option<RoleRef<'_>> {
    if let Some(id) = uri.strip_prefix(DEVICE_ROLE_PREFIX) {
        return Some(RoleRef::Device(id));
    }
    uri.strip_prefix(PEER_ROLE_PREFIX).map(RoleRef::Peer)
}

pub(super) fn unique<'a>(
    candidates: impl IntoIterator<Item = RoleRef<'a>>,
) -> Result<RoleRef<'a>, InvalidRole> {
    let mut role = None;
    for candidate in candidates {
        let (RoleRef::Device(id) | RoleRef::Peer(id)) = candidate;
        if id.is_empty() {
            return Err(InvalidRole::Empty);
        }
        if role.replace(candidate).is_some() {
            return Err(InvalidRole::MissingOrMultiple);
        }
    }
    role.ok_or(InvalidRole::MissingOrMultiple)
}
